use std::net::SocketAddr;
use std::time::{Duration, Instant};
use clap::{Parser, Subcommand};

use ghostlink_core::crypto::{GhostAddress, Cipher};
use ghostlink_core::packet::{DnaPacket, PacketType, PacketPriority};
use ghostlink_core::transport::{Transport, UdpTransport};
use ghostlink_core::echopath::EchoProber;
use ghostlink_core::session::ConnectionToken;

/// GhostLink CLI - Testing and debugging tool
#[derive(Parser)]
#[command(name = "ghostlink")]
#[command(about = "GhostLink P2P protocol testing tool")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Test NAT traversal by probing a remote endpoint
    Probe {
        /// Target address to probe (ip:port)
        #[arg(short = 't', long)]
        target: SocketAddr,

        /// Timeout in milliseconds
        #[arg(long, default_value = "2000")]
        timeout: u64,
    },

    /// Run as a simple echo server for testing
    Listen {
        /// Listen address
        #[arg(short, long, default_value = "0.0.0.0:7200")]
        listen: String,
    },

    /// Benchmark packet encode/decode performance
    Bench {
        /// Number of packets to process
        #[arg(short, long, default_value = "100000")]
        count: u64,
    },

    /// Generate a ConnectionToken and print it as JSON
    Token {
        /// Sender ghost address (auto-generated if not provided)
        #[arg(long)]
        sender: Option<String>,

        /// Receiver ghost address (auto-generated if not provided)
        #[arg(long)]
        receiver: Option<String>,
    },

    /// Show protocol info and version
    Info,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("ghostlink=info")
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Probe { target, timeout } => {
            cmd_probe(target, timeout).await?;
        }
        Commands::Listen { listen } => {
            cmd_listen(&listen).await?;
        }
        Commands::Bench { count } => {
            cmd_bench(count);
        }
        Commands::Token { sender, receiver } => {
            cmd_token(sender, receiver);
        }
        Commands::Info => {
            cmd_info();
        }
    }

    Ok(())
}

async fn cmd_probe(target: SocketAddr, timeout_ms: u64) -> anyhow::Result<()> {
    let ghost = GhostAddress::random();
    let transport = std::sync::Arc::new(UdpTransport::bind_any().await?);
    let prober = EchoProber::new(ghost, transport);

    println!("Probing {} (timeout: {}ms)...", target, timeout_ms);
    println!("Local ghost: {}", ghost);

    let start = Instant::now();
    let result = prober
        .probe(GhostAddress::random(), &[target], Duration::from_millis(timeout_ms))
        .await;

    match result {
        Some(probe) => {
            println!("✅ Path found!");
            println!("   Endpoint: {}", probe.endpoint);
            println!("   RTT: {:?}", probe.rtt);
            println!("   Total time: {:?}", start.elapsed());
        }
        None => {
            println!("❌ No response (timeout after {:?})", start.elapsed());
            println!("   Possible causes:");
            println!("   - Target is not running ghostlink-server");
            println!("   - NAT/firewall blocking UDP");
            println!("   - Wrong address");
        }
    }

    Ok(())
}

async fn cmd_listen(addr: &str) -> anyhow::Result<()> {
    let ghost = GhostAddress::random();
    let transport = UdpTransport::bind(addr.parse()?).await?;

    println!("Ghost address: {}", ghost);
    println!("Listening on {}", addr);
    println!("Waiting for packets...");

    loop {
        let (data, from) = transport.recv_from().await?;
        match DnaPacket::decode(&data) {
            Ok(packet) => {
                println!("[{}] {:?} from {} ({} bytes)",
                    packet.packet_id,
                    packet.packet_type,
                    from,
                    data.len(),
                );

                if packet.packet_type == PacketType::Probe
                    || packet.packet_type == PacketType::Ping
                {
                    let pong = DnaPacket::new(
                        PacketType::Pong,
                        PacketPriority::Critical,
                        packet.packet_id,
                        packet.connection_id,
                        ghost,
                        packet.sender,
                        bytes::Bytes::new(),
                    );
                    transport.send_to(&pong.encode(), from).await?;
                    println!("  → Sent Pong to {}", from);
                }
            }
            Err(e) => {
                println!("[invalid] from {}: {}", from, e);
            }
        }
    }
}

fn cmd_bench(count: u64) {
    let sender = GhostAddress::random();
    let receiver = GhostAddress::random();

    println!("Benchmarking {} packets...", count);

    // Benchmark encode
    let start = Instant::now();
    let mut total_bytes = 0u64;
    for i in 0..count {
        let packet = DnaPacket::new(
            PacketType::Data,
            PacketPriority::Video,
            i,
            0x1234,
            sender,
            receiver,
            bytes::Bytes::from(vec![0u8; 200]),
        );
        let encoded = packet.encode();
        total_bytes += encoded.len() as u64;
    }
    let encode_time = start.elapsed();

    // Benchmark decode
    let packet = DnaPacket::new(
        PacketType::Data,
        PacketPriority::Video,
        0,
        0x1234,
        sender,
        receiver,
        bytes::Bytes::from(vec![0u8; 200]),
    );
    let encoded = packet.encode();
    let encoded_vec = encoded.to_vec();

    let start = Instant::now();
    for _ in 0..count {
        let _ = DnaPacket::decode(&encoded_vec).unwrap();
    }
    let decode_time = start.elapsed();

    // Benchmark crypto
    let key = Cipher::generate_key();
    let cipher = Cipher::new(&key);
    let plaintext = vec![0u8; 200];

    let start = Instant::now();
    for _ in 0..count {
        let _ = cipher.encrypt(&plaintext).unwrap();
    }
    let encrypt_time = start.elapsed();

    let encrypted = cipher.encrypt(&plaintext).unwrap();
    let start = Instant::now();
    for _ in 0..count {
        let _ = cipher.decrypt(&encrypted).unwrap();
    }
    let decrypt_time = start.elapsed();

    println!("\n=== Results ===");
    println!("Encode:   {:?} ({:.0} pkt/s, {:.1} MB/s)",
        encode_time,
        count as f64 / encode_time.as_secs_f64(),
        total_bytes as f64 / encode_time.as_secs_f64() / 1_000_000.0,
    );
    println!("Decode:   {:?} ({:.0} pkt/s)",
        decode_time,
        count as f64 / decode_time.as_secs_f64(),
    );
    println!("Encrypt:  {:?} ({:.0} pkt/s)",
        encrypt_time,
        count as f64 / encrypt_time.as_secs_f64(),
    );
    println!("Decrypt:  {:?} ({:.0} pkt/s)",
        decrypt_time,
        count as f64 / decrypt_time.as_secs_f64(),
    );
}

fn cmd_token(sender: Option<String>, receiver: Option<String>) {
    let sender = sender
        .and_then(|s| GhostAddress::from_uuid_string(&s))
        .unwrap_or_else(GhostAddress::random);
    let receiver = receiver
        .and_then(|s| GhostAddress::from_uuid_string(&s))
        .unwrap_or_else(GhostAddress::random);

    let key = Cipher::generate_key();
    let token = ConnectionToken::new(
        uuid::Uuid::new_v4().to_string(),
        sender,
        receiver,
        key.to_vec(),
    );

    println!("{}", token.to_json());
}

fn cmd_info() {
    println!("GhostLink P2P Protocol");
    println!("Version: {}", env!("CARGO_PKG_VERSION"));
    println!("Protocol version: {}", ghostlink_core::PROTOCOL_VERSION);
    println!("Max packet size: {} bytes", ghostlink_core::MAX_PACKET_SIZE);
    println!("MTU: {} bytes", ghostlink_core::MTU);
    println!();
    println!("Components:");
    println!("  - DNA Packet: self-contained, self-routing packets");
    println!("  - EchoPath: parallel NAT traversal probing");
    println!("  - Quantum Tunnel: pre-built tunnels for zero-latency connect");
    println!("  - Multi-path: parallel transport with adaptive redundancy");
    println!("  - FEC: Reed-Solomon forward error correction");
    println!("  - Crypto: ChaCha20-Poly1305 + X25519 + Ed25519");
}
