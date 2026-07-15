//! FFI (Foreign Function Interface) layer for GhostLink Core
//!
//! Provides C-compatible functions for use from Dart/Flutter via dart:ffi.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_uint, c_ulonglong};
use std::ptr;
use std::sync::Arc;
use std::net::SocketAddr;

use crate::crypto::{GhostAddress, Cipher};
use crate::session::{CallSession, CallType, CallState, ConnectionToken};
use crate::transport::UdpTransport;

/// Opaque handle to a CallSession
pub struct GhostCallSession {
    pub session: CallSession,
    pub rt: tokio::runtime::Runtime,
}

/// Opaque handle to UdpTransport
pub struct GhostTransport {
    pub transport: Arc<UdpTransport>,
    pub rt: tokio::runtime::Runtime,
}

/// Result structure for FFI calls
#[repr(C)]
pub struct GhostResult {
    pub code: c_int,
    pub message: *mut c_char,
    pub data: *mut u8,
    pub data_len: c_int,
}

/// Create a new GhostAddress (random)
#[no_mangle]
pub extern "C" fn ghostlink_address_random(out: *mut u8) -> c_int {
    if out.is_null() {
        return -1;
    }
    let addr = GhostAddress::random();
    let bytes = addr.to_bytes();
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out, 16);
    }
    0
}

/// Create GhostAddress from UUID string
#[no_mangle]
pub extern "C" fn ghostlink_address_from_uuid(s: *const c_char, out: *mut u8) -> c_int {
    if s.is_null() || out.is_null() {
        return -1;
    }
    let c_str = unsafe { CStr::from_ptr(s) };
    let uuid_str = match c_str.to_str() {
        Ok(s) => s,
        Err(_) => return -2,
    };
    let addr = match GhostAddress::from_uuid_string(uuid_str) {
        Some(a) => a,
        None => return -3,
    };
    let bytes = addr.to_bytes();
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out, 16);
    }
    0
}

/// Generate a 32-byte encryption key
#[no_mangle]
pub extern "C" fn ghostlink_generate_key(out: *mut u8) -> c_int {
    if out.is_null() {
        return -1;
    }
    let key = Cipher::generate_key();
    unsafe {
        ptr::copy_nonoverlapping(key.as_ptr(), out, 32);
    }
    0
}

/// Bind UDP transport, returns handle pointer
#[no_mangle]
pub extern "C" fn ghostlink_transport_bind(port: c_uint) -> *mut GhostTransport {
    let addr: SocketAddr = match format!("0.0.0.0:{}", port).parse() {
        Ok(a) => a,
        Err(_) => return ptr::null_mut(),
    };

    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(_) => return ptr::null_mut(),
    };

    let transport = match rt.block_on(UdpTransport::bind(addr)) {
        Ok(t) => Arc::new(t),
        Err(_) => return ptr::null_mut(),
    };

    Box::into_raw(Box::new(GhostTransport { transport, rt }))
}

/// Bind UDP transport to any available port
#[no_mangle]
pub extern "C" fn ghostlink_transport_bind_any() -> *mut GhostTransport {
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(_) => return ptr::null_mut(),
    };

    let transport = match rt.block_on(UdpTransport::bind_any()) {
        Ok(t) => Arc::new(t),
        Err(_) => return ptr::null_mut(),
    };

    Box::into_raw(Box::new(GhostTransport { transport, rt }))
}

/// Get local port of transport
#[no_mangle]
pub extern "C" fn ghostlink_transport_port(handle: *mut GhostTransport) -> c_int {
    if handle.is_null() {
        return -1;
    }
    let t = unsafe { &*handle };
    // Use Transport trait method
    use crate::transport::Transport;
    match t.transport.local_addr() {
        Ok(addr) => addr.port() as c_int,
        Err(_) => -1,
    }
}

/// Free transport handle
#[no_mangle]
pub extern "C" fn ghostlink_transport_free(handle: *mut GhostTransport) {
    if !handle.is_null() {
        unsafe { drop(Box::from_raw(handle)); }
    }
}

/// Create an outgoing call
/// Returns call session handle, and fills call_id_out (36 bytes UUID string)
#[no_mangle]
pub extern "C" fn ghostlink_create_call(
    transport: *mut GhostTransport,
    local_addr: *const u8,
    remote_addr: *const u8,
    encryption_key: *const u8,
    call_type: c_int,
    call_id_out: *mut c_char,
) -> *mut GhostCallSession {
    if transport.is_null() || local_addr.is_null() || remote_addr.is_null() || encryption_key.is_null() {
        return ptr::null_mut();
    }

    let t = unsafe { &*transport };
    let local_bytes = unsafe { std::slice::from_raw_parts(local_addr, 16) };
    let remote_bytes = unsafe { std::slice::from_raw_parts(remote_addr, 16) };
    let key_bytes = unsafe { std::slice::from_raw_parts(encryption_key, 32) };

    let local_ghost = GhostAddress::from_bytes(local_bytes.try_into().unwrap());
    let remote_ghost = GhostAddress::from_bytes(remote_bytes.try_into().unwrap());
    let mut key = [0u8; 32];
    key.copy_from_slice(key_bytes);

    let ct = match call_type {
        1 => CallType::Voice,
        2 => CallType::Video,
        _ => CallType::Voice,
    };

    let call_id = uuid::Uuid::new_v4().to_string();

    // Write call_id to output
    if !call_id_out.is_null() {
        let c_call_id = CString::new(call_id.clone()).unwrap();
        let bytes = c_call_id.as_bytes_with_nul();
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), call_id_out as *mut u8, bytes.len().min(37));
        }
    }

    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(_) => return ptr::null_mut(),
    };

    let (session, _event_rx) = rt.block_on(CallSession::create_call(
        call_id,
        ct,
        local_ghost,
        remote_ghost,
        key,
        t.transport.clone(),
    ));

    Box::into_raw(Box::new(GhostCallSession { session, rt }))
}

/// Generate ConnectionToken for outgoing call
/// Returns JSON string (caller must free with ghostlink_string_free)
#[no_mangle]
pub extern "C" fn ghostlink_generate_token(session: *mut GhostCallSession) -> *mut c_char {
    if session.is_null() {
        return ptr::null_mut();
    }
    let s = unsafe { &*session };
    let token = s.session.generate_token();
    let json = token.to_json();
    match CString::new(json) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Accept an incoming call from a ConnectionToken JSON
#[no_mangle]
pub extern "C" fn ghostlink_accept_call(
    transport: *mut GhostTransport,
    local_addr: *const u8,
    remote_addr: *const u8,
    token_json: *const c_char,
    call_id_out: *mut c_char,
) -> *mut GhostCallSession {
    if transport.is_null() || local_addr.is_null() || remote_addr.is_null() || token_json.is_null() {
        return ptr::null_mut();
    }

    let t = unsafe { &*transport };
    let local_bytes = unsafe { std::slice::from_raw_parts(local_addr, 16) };
    let remote_bytes = unsafe { std::slice::from_raw_parts(remote_addr, 16) };
    let c_str = unsafe { CStr::from_ptr(token_json) };

    let json_str = match c_str.to_str() {
        Ok(s) => s,
        Err(_) => return ptr::null_mut(),
    };

    let token = match ConnectionToken::from_json(json_str) {
        Some(t) => t,
        None => return ptr::null_mut(),
    };

    let local_ghost = GhostAddress::from_bytes(local_bytes.try_into().unwrap());
    let remote_ghost = GhostAddress::from_bytes(remote_bytes.try_into().unwrap());

    let call_id = token.call_id.clone();

    if !call_id_out.is_null() {
        let c_call_id = CString::new(call_id.clone()).unwrap();
        let bytes = c_call_id.as_bytes_with_nul();
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), call_id_out as *mut u8, bytes.len().min(37));
        }
    }

    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(_) => return ptr::null_mut(),
    };

    let result = rt.block_on(CallSession::accept_call(
        call_id,
        CallType::Voice, // Will be overridden by token
        local_ghost,
        remote_ghost,
        &token,
        t.transport.clone(),
    ));

    match result {
        Ok((session, _event_rx)) => {
            Box::into_raw(Box::new(GhostCallSession { session, rt }))
        }
        Err(_) => ptr::null_mut(),
    }
}

/// Send media data through the call session
/// Returns 0 on success, negative on error
#[no_mangle]
pub extern "C" fn ghostlink_send_media(
    session: *mut GhostCallSession,
    data: *const u8,
    data_len: c_int,
) -> c_int {
    if session.is_null() || data.is_null() || data_len <= 0 {
        return -1;
    }
    let s = unsafe { &mut *session };
    let bytes = unsafe { std::slice::from_raw_parts(data, data_len as usize) };

    match s.rt.block_on(s.session.send_media(bytes)) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Get current call state
/// Returns: 0=Initializing, 1=Ringing, 2=Connecting, 3=Connected, 4=Ended
#[no_mangle]
pub extern "C" fn ghostlink_call_state(session: *mut GhostCallSession) -> c_int {
    if session.is_null() {
        return -1;
    }
    let s = unsafe { &*session };
    match s.rt.block_on(s.session.state()) {
        CallState::Initializing => 0,
        CallState::Ringing => 1,
        CallState::Connecting => 2,
        CallState::Connected => 3,
        CallState::Ended => 4,
    }
}

/// Get call duration in seconds
#[no_mangle]
pub extern "C" fn ghostlink_call_duration(session: *mut GhostCallSession) -> c_ulonglong {
    if session.is_null() {
        return 0;
    }
    let s = unsafe { &*session };
    s.session.duration().as_secs()
}

/// Hang up the call
#[no_mangle]
pub extern "C" fn ghostlink_hangup(session: *mut GhostCallSession, reason: *const c_char) {
    if session.is_null() {
        return;
    }
    let s = unsafe { &*session };
    let reason_str = if reason.is_null() {
        "user_hangup"
    } else {
        unsafe { CStr::from_ptr(reason) }.to_str().unwrap_or("user_hangup")
    };
    s.rt.block_on(s.session.hangup(reason_str));
}

/// Free call session handle
#[no_mangle]
pub extern "C" fn ghostlink_call_free(session: *mut GhostCallSession) {
    if !session.is_null() {
        unsafe { drop(Box::from_raw(session)); }
    }
}

/// Free a C string allocated by GhostLink
#[no_mangle]
pub extern "C" fn ghostlink_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe { drop(CString::from_raw(s)); }
    }
}

/// Get GhostLink protocol version
#[no_mangle]
pub extern "C" fn ghostlink_version() -> c_int {
    crate::PROTOCOL_VERSION as c_int
}
