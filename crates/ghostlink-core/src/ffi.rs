//! FFI (Foreign Function Interface) layer for GhostLink Core
//!
//! Provides C-compatible functions for use from Dart/Flutter via dart:ffi.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_uint, c_ulonglong};
use std::ptr;
use std::sync::Arc;
use std::net::SocketAddr;

use tracing::{info, warn};

use crate::crypto::{GhostAddress, Cipher};
use crate::session::{CallSession, CallType, CallState, CallEvent, ConnectionToken};
use crate::transport::UdpTransport;

/// Callback for media data received from the remote peer.
/// Params: data pointer, data length, user_data
pub type MediaCallback = extern "C" fn(data: *const u8, len: c_int, user_data: *mut std::ffi::c_void);

/// Callback for call state changes.
/// Params: new state (int), user_data
pub type StateCallback = extern "C" fn(state: c_int, user_data: *mut std::ffi::c_void);

/// Callback for log messages from Rust.
/// Params: message (null-terminated string), user_data
pub type LogCallback = extern "C" fn(msg: *const c_char, user_data: *mut std::ffi::c_void);

/// Global log callback (shared across all sessions)
static mut GLOBAL_LOG_CB: Option<(LogCallback, *mut std::ffi::c_void)> = None;

/// Set a global log callback for Rust to send messages to Dart
#[no_mangle]
pub extern "C" fn ghostlink_set_log_callback(
    callback: LogCallback,
    user_data: *mut std::ffi::c_void,
) {
    unsafe {
        GLOBAL_LOG_CB = Some((callback, user_data));
    }
}

/// Send a log message to Dart via the registered callback.
/// Permanently leaks the CString because the Dart listener callback executes asynchronously.
pub fn rust_log(msg: &str) {
    unsafe {
        if let Some((cb, ud)) = GLOBAL_LOG_CB {
            if let Ok(c_msg) = CString::new(msg) {
                // Leak: the Dart listener callback runs later, so the string must outlive this call
                let ptr = c_msg.into_raw();
                cb(ptr, ud);
                // DO NOT reclaim — the listener callback hasn't executed yet
            }
        }
    }
}

/// Opaque handle to a CallSession
pub struct GhostCallSession {
    pub session: CallSession,
    pub rt: tokio::runtime::Runtime,
    pub media_cb: Option<MediaCallback>,
    pub state_cb: Option<StateCallback>,
    pub user_data: *mut std::ffi::c_void,
    pub local_ip: Option<String>,
    pub forward_handle: Option<tokio::task::JoinHandle<()>>,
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
    media_cb: Option<MediaCallback>,
    state_cb: Option<StateCallback>,
    user_data: *mut std::ffi::c_void,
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
    rust_log(&format!("create_call: key={:02x}{:02x}{:02x}{:02x}..., len={}", key[0], key[1], key[2], key[3], key_bytes.len()));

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

    let (session, event_rx) = rt.block_on(CallSession::create_call(
        call_id,
        ct,
        local_ghost,
        remote_ghost,
        key,
        t.transport.clone(),
    ));

    // Auto-transition to Connected since path probing is not yet implemented
    // Start receiving UDP packets — MUST be inside block_on for tokio context
    rt.block_on(async {
        session.set_state(CallState::Connected).await;
        session.start_recv_loop();
    });

    let mut handle = Box::new(GhostCallSession {
        session,
        rt,
        media_cb,
        state_cb,
        user_data,
        local_ip: None,
        forward_handle: None,
    });

    // Spawn event forwarding task
    let session_ptr = &*handle as *const GhostCallSession as usize;
    let fwd_handle = handle.rt.spawn(forward_events(event_rx, session_ptr));
    handle.forward_handle = Some(fwd_handle);

    Box::into_raw(handle)
}

/// Generate ConnectionToken for outgoing call
/// Returns JSON string (caller must free with ghostlink_string_free)
#[no_mangle]
pub extern "C" fn ghostlink_generate_token(session: *mut GhostCallSession) -> *mut c_char {
    if session.is_null() {
        return ptr::null_mut();
    }
    let s = unsafe { &*session };
    let mut token = s.session.generate_token();

    // If local IP was set, add it as an endpoint (replaces 0.0.0.0)
    if let Some(ref ip) = s.local_ip {
        if let Ok(addr) = format!("{}:{}", ip, s.session.transport_port()).parse::<SocketAddr>() {
            // Clear the useless 0.0.0.0 endpoint and add the real one
            token.sender_endpoints.clear();
            token.add_endpoint(addr, "host", crate::packet::endpoint::NatType::Host);
        }
    }

    let json = token.to_json();
    match CString::new(json) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Send a test UDP packet to verify connectivity.
/// ip: target IP, port: target port
/// Returns 0 on success
#[no_mangle]
pub extern "C" fn ghostlink_test_send(
    session: *mut GhostCallSession,
    ip: *const c_char,
    port: c_uint,
) -> c_int {
    if session.is_null() || ip.is_null() {
        return -1;
    }
    let s = unsafe { &*session };
    let ip_str = match unsafe { CStr::from_ptr(ip) }.to_str() {
        Ok(s) => s,
        Err(_) => return -2,
    };
    let addr: SocketAddr = match format!("{}:{}", ip_str, port).parse() {
        Ok(a) => a,
        Err(_) => return -3,
    };

    let test_data = b"ghostlink_test_packet";
    let transport = s.session.get_transport();
    use crate::transport::Transport;
    match s.rt.block_on(Transport::send_to(&*transport, test_data, addr)) {
        Ok(()) => {
            println!("[GhostLink-Rust] test_send: OK, sent {} bytes to {}", test_data.len(), addr);
            0
        }
        Err(e) => {
            println!("[GhostLink-Rust] test_send: FAILED to send to {}: {}", addr, e);
            -4
        }
    }
}

/// Set the local IP address for the session (used in token generation).
/// ip: null-terminated IP string (e.g., "192.168.2.5")
#[no_mangle]
pub extern "C" fn ghostlink_set_local_ip(
    session: *mut GhostCallSession,
    ip: *const c_char,
) -> c_int {
    if session.is_null() || ip.is_null() {
        return -1;
    }
    let s = unsafe { &mut *session };
    let ip_str = match unsafe { CStr::from_ptr(ip) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return -2,
    };
    s.local_ip = Some(ip_str);
    0
}

/// Accept an incoming call from a ConnectionToken JSON
#[no_mangle]
pub extern "C" fn ghostlink_accept_call(
    transport: *mut GhostTransport,
    local_addr: *const u8,
    remote_addr: *const u8,
    token_json: *const c_char,
    call_id_out: *mut c_char,
    media_cb: Option<MediaCallback>,
    state_cb: Option<StateCallback>,
    user_data: *mut std::ffi::c_void,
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
        Ok((session, event_rx)) => {
            // Auto-transition to Connected state since path probing is not yet implemented
            // Start receiving UDP packets — MUST be inside block_on for tokio context
            rt.block_on(async {
                session.set_state(CallState::Connected).await;
                session.start_recv_loop();
            });

            let mut handle = Box::new(GhostCallSession {
                session,
                rt,
                media_cb,
                state_cb,
                user_data,
                local_ip: None,
                forward_handle: None,
            });

            // Spawn event forwarding task
            let session_ptr = &*handle as *const GhostCallSession as usize;
            let fwd_handle = handle.rt.spawn(forward_events(event_rx, session_ptr));
            handle.forward_handle = Some(fwd_handle);

            Box::into_raw(handle)
        }
        Err(_) => ptr::null_mut(),
    }
}

/// Set call state to Connected (for testing or when signaling confirms connection)
#[no_mangle]
pub extern "C" fn ghostlink_set_connected(session: *mut GhostCallSession) -> c_int {
    if session.is_null() {
        return -1;
    }
    let s = unsafe { &*session };
    s.rt.block_on(s.session.set_state(CallState::Connected));
    0
}

/// Add a remote endpoint path for media transport.
/// ip: null-terminated IP string (e.g., "192.168.2.5")
/// port: remote port number
/// Returns 0 on success
#[no_mangle]
pub extern "C" fn ghostlink_add_path(
    session: *mut GhostCallSession,
    ip: *const c_char,
    port: c_uint,
) -> c_int {
    if session.is_null() || ip.is_null() {
        return -1;
    }
    let s = unsafe { &*session };
    let ip_str = match unsafe { CStr::from_ptr(ip) }.to_str() {
        Ok(s) => s,
        Err(_) => return -2,
    };
    let addr: SocketAddr = match format!("{}:{}", ip_str, port).parse() {
        Ok(a) => a,
        Err(_) => return -3,
    };
    s.session.add_path(addr);
    info!("Added path to {}:{}", ip_str, port);
    0
}

/// Register media data callback
#[no_mangle]
pub extern "C" fn ghostlink_on_media(
    session: *mut GhostCallSession,
    callback: MediaCallback,
    user_data: *mut std::ffi::c_void,
) {
    if session.is_null() {
        return;
    }
    let s = unsafe { &mut *session };
    s.media_cb = Some(callback);
    s.user_data = user_data;
}

/// Register state change callback
#[no_mangle]
pub extern "C" fn ghostlink_on_state(
    session: *mut GhostCallSession,
    callback: StateCallback,
    user_data: *mut std::ffi::c_void,
) {
    if session.is_null() {
        return;
    }
    let s = unsafe { &mut *session };
    s.state_cb = Some(callback);
}

/// Background task to forward events from the session to callbacks
async fn forward_events(
    mut event_rx: tokio::sync::mpsc::UnboundedReceiver<CallEvent>,
    session_ptr: usize,
) {
    while let Some(event) = event_rx.recv().await {
        // Safety: we hold a raw pointer to the session. The session must outlive this task.
        let session_ref = unsafe { &*(session_ptr as *const GhostCallSession) };

        match event {
            CallEvent::MediaReceived { data } => {
                rust_log(&format!("forward_events: MediaReceived {} bytes, cb={}", data.len(), session_ref.media_cb.is_some()));
                if let Some(cb) = session_ref.media_cb {
                    cb(data.as_ptr(), data.len() as c_int, session_ref.user_data);
                } else {
                    rust_log("forward_events: WARNING media callback not set!");
                }
            }
            CallEvent::StateChanged(state) => {
                if let Some(cb) = session_ref.state_cb {
                    let state_int = match state {
                        CallState::Initializing => 0,
                        CallState::Ringing => 1,
                        CallState::Connecting => 2,
                        CallState::Connected => 3,
                        CallState::Ended => 4,
                    };
                    cb(state_int, session_ref.user_data);
                }
            }
            _ => {} // Ignore other events for now
        }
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
        warn!("ghostlink_send_media: null pointer or zero length");
        return -1;
    }
    let s = unsafe { &mut *session };
    let bytes = unsafe { std::slice::from_raw_parts(data, data_len as usize) };

    // Send raw encrypted data directly via UDP (skip DnaPacket to avoid truncation)
    match s.rt.block_on(s.session.send_media_raw(bytes)) {
        Ok(()) => 0,
        Err(e) => {
            rust_log(&format!("send_media FAILED: {}", e));
            -2
        }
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
        unsafe {
            let mut s = Box::from_raw(session);
            // Abort the forward_events task before dropping the session
            if let Some(h) = s.forward_handle.take() {
                h.abort();
            }
            // Drop the session (this frees the memory)
            drop(s);
        }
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
