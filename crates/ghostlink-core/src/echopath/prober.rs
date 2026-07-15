use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use bytes::Bytes;
use dashmap::DashMap;
use tracing::{debug, info};

use crate::packet::{DnaPacket, PacketType, PacketPriority};
use crate::crypto::GhostAddress;
use crate::transport::{Transport, UdpTransport};

/// Result of a path probe
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub endpoint: SocketAddr,
    pub rtt: Duration,
    pub success: bool,
}

/// EchoPath prober - sends probes to all candidate endpoints simultaneously
/// and returns the first successful path.
///
/// Unlike ICE which checks candidates serially, EchoPath sends to ALL candidates
/// in parallel. The first response wins.
pub struct EchoProber {
    local_ghost: GhostAddress,
    transport: Arc<UdpTransport>,
    pending: Arc<DashMap<u64, Instant>>,
}

impl EchoProber {
    pub fn new(local_ghost: GhostAddress, transport: Arc<UdpTransport>) -> Self {
        Self {
            local_ghost,
            transport,
            pending: Arc::new(DashMap::new()),
        }
    }

    /// Probe all endpoints and return the first successful result.
    /// Timeout after the specified duration.
    pub async fn probe(
        &self,
        target_ghost: GhostAddress,
        endpoints: &[SocketAddr],
        timeout: Duration,
    ) -> Option<ProbeResult> {
        if endpoints.is_empty() {
            return None;
        }

        let packet_id = rand::random::<u64>();
        let connection_id = rand::random::<u128>();

        // Create probe packet
        let probe = DnaPacket::new(
            PacketType::Probe,
            PacketPriority::Critical,
            packet_id,
            connection_id,
            self.local_ghost,
            target_ghost,
            Bytes::new(),
        );

        let encoded = probe.encode();

        // Send to ALL endpoints simultaneously
        self.pending.insert(packet_id, Instant::now());

        for &ep in endpoints {
            let transport = self.transport.clone();
            let data = encoded.clone();
            tokio::spawn(async move {
                if let Err(e) = transport.send_to(&data, ep).await {
                    debug!("Failed to send probe to {}: {}", ep, e);
                }
            });
        }

        // Wait for first Pong response
        let deadline = Instant::now() + timeout;
        loop {
            if Instant::now() >= deadline {
                self.pending.remove(&packet_id);
                return None;
            }

            let remaining = deadline.duration_since(Instant::now());
            match tokio::time::timeout(remaining, self.transport.recv_from()).await {
                Ok(Ok((data, from))) => {
                    if let Ok(pkt) = DnaPacket::decode(&data) {
                        if pkt.packet_type == PacketType::Pong
                            && pkt.receiver == self.local_ghost
                            && pkt.packet_id == packet_id
                        {
                            let rtt = self
                                .pending
                                .remove(&packet_id)
                                .map(|(_, start)| start.elapsed())
                                .unwrap_or(Duration::from_millis(0));

                            info!("Probe success: {} RTT {:?}", from, rtt);
                            return Some(ProbeResult {
                                endpoint: from,
                                rtt,
                                success: true,
                            });
                        }
                    }
                }
                Ok(Err(e)) => {
                    debug!("Probe recv error: {}", e);
                }
                Err(_) => {
                    // Timeout on this recv attempt, loop continues
                }
            }
        }
    }

    /// Create a Pong response for a received Probe
    pub fn create_pong(&self, probe: &DnaPacket) -> DnaPacket {
        DnaPacket::new(
            PacketType::Pong,
            PacketPriority::Critical,
            probe.packet_id,
            probe.connection_id,
            self.local_ghost,
            probe.sender,
            Bytes::new(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn test_probe_timeout() {
        let ghost = GhostAddress::random();
        let transport = Arc::new(UdpTransport::bind_any().await.unwrap());
        let prober = EchoProber::new(ghost, transport);

        let target = GhostAddress::random();
        let fake_endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9999);

        let result = prober
            .probe(target, &[fake_endpoint], Duration::from_millis(100))
            .await;

        assert!(result.is_none()); // Should timeout
    }
}
