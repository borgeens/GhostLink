use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use dashmap::DashMap;
use tokio::net::UdpSocket;
use tracing::{info, warn, debug};
use clap::Parser;

use ghostlink_core::packet::{DnaPacket, PacketType};
use ghostlink_core::crypto::GhostAddress;

/// GhostLink Heartbeat Server
#[derive(Parser, Debug)]
#[command(name = "ghostlink-server")]
#[command(about = "GhostLink heartbeat and signaling server")]
struct Args {
    /// Listen address
    #[arg(short, long, default_value = "0.0.0.0:7200")]
    listen: String,
}

/// Registered device information
#[derive(Debug, Clone)]
struct DeviceInfo {
    ghost: GhostAddress,
    external_addr: SocketAddr,
    last_heartbeat: Instant,
}

/// Per-IP rate limiter
struct RateLimiter {
    requests: DashMap<SocketAddr, (u32, Instant)>,
    max_per_second: u32,
}

impl RateLimiter {
    fn new(max_per_second: u32) -> Self {
        Self {
            requests: DashMap::new(),
            max_per_second,
        }
    }

    fn check(&self, addr: &SocketAddr) -> bool {
        let now = Instant::now();
        let mut entry = self.requests.entry(*addr).or_insert((0, now));
        let (count, last_reset) = entry.value_mut();

        if now.duration_since(*last_reset) > Duration::from_secs(1) {
            *count = 1;
            *last_reset = now;
            true
        } else if *count < self.max_per_second {
            *count += 1;
            true
        } else {
            false
        }
    }

    fn cleanup(&self) {
        let now = Instant::now();
        self.requests.retain(|_, (_, last)| {
            now.duration_since(*last) < Duration::from_secs(10)
        });
    }
}

/// Server state
struct Server {
    devices: DashMap<GhostAddress, DeviceInfo>,
    rate_limiter: RateLimiter,
}

impl Server {
    fn new() -> Self {
        Self {
            devices: DashMap::new(),
            rate_limiter: RateLimiter::new(20), // 20 requests per second per IP
        }
    }

    /// Handle a received packet
    fn handle_packet(&self, data: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        // Rate limiting
        if !self.rate_limiter.check(&from) {
            warn!("Rate limited: {}", from);
            return None;
        }

        let packet = DnaPacket::decode(data).ok()?;

        match packet.packet_type {
            PacketType::Heartbeat => {
                self.handle_heartbeat(&packet, from);
                Some(data.to_vec())
            }
            PacketType::Ping => {
                debug!("Ping from {} ({})", packet.sender, from);
                let pong = DnaPacket::new(
                    PacketType::Pong,
                    ghostlink_core::packet::PacketPriority::Critical,
                    packet.packet_id,
                    packet.connection_id,
                    packet.receiver,
                    packet.sender,
                    bytes::Bytes::new(),
                );
                Some(pong.encode().to_vec())
            }
            PacketType::Probe => {
                debug!("Probe from {} ({})", packet.sender, from);
                let pong = DnaPacket::new(
                    PacketType::Pong,
                    ghostlink_core::packet::PacketPriority::Critical,
                    packet.packet_id,
                    packet.connection_id,
                    packet.receiver,
                    packet.sender,
                    bytes::Bytes::new(),
                );
                Some(pong.encode().to_vec())
            }
            _ => {
                debug!("Ignoring {:?} from {}", packet.packet_type, from);
                None
            }
        }
    }

    fn handle_heartbeat(&self, packet: &DnaPacket, from: SocketAddr) {
        let ghost = packet.sender;
        let info = DeviceInfo {
            ghost,
            external_addr: from,
            last_heartbeat: Instant::now(),
        };
        self.devices.insert(ghost, info);
        debug!("Heartbeat from {} ({})", ghost, from);
    }

    fn cleanup_stale(&self) {
        let stale_threshold = Duration::from_secs(60);
        let stale_keys: Vec<GhostAddress> = self.devices.iter()
            .filter(|e| e.value().last_heartbeat.elapsed() > stale_threshold)
            .map(|e| *e.key())
            .collect();

        for key in stale_keys {
            self.devices.remove(&key);
            info!("Device {} went offline", key);
        }

        self.rate_limiter.cleanup();
    }

    fn device_count(&self) -> usize {
        self.devices.len()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("ghostlink_server=info")
        .init();

    let args = Args::parse();
    let server = Arc::new(Server::new());

    info!("GhostLink Server starting on {}", args.listen);

    let socket = Arc::new(UdpSocket::bind(&args.listen).await?);
    info!("UDP listening on {}", args.listen);

    // Spawn cleanup task
    let server_clone = server.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            server_clone.cleanup_stale();
            info!("Online devices: {}", server_clone.device_count());
        }
    });

    // Main UDP loop
    let mut buf = vec![0u8; 2048];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((len, from)) => {
                if let Some(response) = server.handle_packet(&buf[..len], from) {
                    if let Err(e) = socket.send_to(&response, from).await {
                        warn!("Failed to send to {}: {}", from, e);
                    }
                }
            }
            Err(e) => {
                warn!("UDP recv error: {}", e);
            }
        }
    }
}
