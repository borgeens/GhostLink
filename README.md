# GhostLink

A lightweight P2P protocol library for real-time audio/video communication, written in Rust.

## Overview

GhostLink provides a simple, fast way to establish peer-to-peer connections for real-time media streaming. It handles NAT traversal, encryption, and multi-path transport so you can focus on your application logic.

### Key Features

- **Fast connection setup** — parallel path probing across all candidate endpoints
- **Pre-built tunnels** — maintain background connections to known peers for instant calls
- **Multi-path transport** — send data over multiple network paths simultaneously with automatic failover
- **Adaptive FEC** — forward error correction that adjusts to network conditions
- **Per-packet encryption** — ChaCha20-Poly1305 with X25519 key exchange
- **Low server overhead** — heartbeat server uses minimal bandwidth; media flows peer-to-peer

## Architecture

```
Application (Opus/H.264/Signaling)
    ↓
Session (CallSession, ConnectionToken)
    ↓
Multi-path (PathManager, PathScorer, Reassembler)
    ↓
Tunnel (QuantumTunnel, EchoPath, NAT Detection)
    ↓
Packet (DnaPacket, CompressedHeader, FEC)
    ↓
Crypto (ChaCha20-Poly1305, X25519, Ed25519)
    ↓
Transport (UDP, TCP, WebSocket)
```

## Quick Start

```bash
# Build
cargo build --release

# Run tests
cargo test

# CLI tools
cargo run --bin ghostlink-cli -- info
cargo run --bin ghostlink-cli -- listen -l 0.0.0.0:7200
cargo run --bin ghostlink-cli -- probe -t 192.168.1.100:7200
cargo run --bin ghostlink-cli -- bench
cargo run --bin ghostlink-cli -- token

# Heartbeat server
cargo run --bin ghostlink-server -- -l 0.0.0.0:7200
```

## Project Structure

```
crates/
  ghostlink-core/     # Protocol library
    src/
      packet/         # DNA packet encoding
      crypto/         # Encryption and key exchange
      transport/      # UDP/TCP/WS transports
      echopath/       # NAT traversal
      tunnel/         # Pre-built tunnels
      multipath/      # Multi-path scheduling
      fec/            # Forward error correction
      session/        # Call session management
  ghostlink-server/   # Heartbeat server
  ghostlink-cli/      # CLI testing tool
```

## DNA Packet Format

Each packet is self-contained with its own routing and encryption:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Magic (0x474C)           |  Ver  | Type  |   Priority    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Packet ID (64-bit)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Connection ID (128-bit)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Sender Ghost Address (128-bit)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                Receiver Ghost Address (128-bit)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Timestamp (64-bit μs)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  TTL  | Hop | Endpoint Data ... | Auth Tag (16B) | Payload   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Audio packets use a compressed 21-byte header to reduce overhead.

## Performance (release build)

| Operation | Throughput |
|-----------|-----------|
| Packet encode | ~9M pkt/s |
| Packet decode | ~29M pkt/s |
| ChaCha20 encrypt | ~640K pkt/s |
| ChaCha20 decrypt | ~640K pkt/s |

## Dependencies

- `tokio` — async runtime
- `chacha20poly1305` — encryption
- `x25519-dalek` — key exchange
- `ed25519-dalek` — signatures
- `dashmap` — concurrent hash map
- `bytes` — buffer management

## License

MIT OR Apache-2.0
