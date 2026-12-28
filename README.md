<p align="center">
  <img src="logo.svg" alt="Aetheria Stealth QUIC Protocol" width="460">
</p>

<p align="center">
  <b>English</b> | <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  QUIC proxy fork of Hysteria 2 with an RFC 7983 WebRTC (STUN / DTLS 1.2 / SRTP) transport layer.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go" alt="Go">
  <img src="https://img.shields.io/badge/Transport-QUIC%20%2F%20RFC%209000-00F5A0?style=flat-square" alt="QUIC">
  <img src="https://img.shields.io/badge/Layer%200-RFC%207983%20WebRTC-00F2FE?style=flat-square" alt="WebRTC">
  <img src="https://img.shields.io/badge/CC-Smart--Brutal-FF5252?style=flat-square" alt="Smart-Brutal">
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="License">
</p>

---

## Overview

**Aetheria** is a fork of Hysteria 2 that wraps QUIC traffic in an RFC 7983 WebRTC framing layer (STUN, DTLS 1.2 via `pion/dtls/v3`, and SRTP `AEAD_AES_128_GCM`). It is aimed at networks where plain HTTP/3 over UDP/443 is blocked, actively probed, or throttled, and at lossy mobile links (LTE/5G).

Instead of sending raw QUIC packets on port 443, the server and client multiplex STUN, DTLS 1.2, and SRTP RTP packets (tagged as VP8 PT 96 / Opus PT 111) on VoIP-style UDP ports (`3478`, `19302`, or a configured range). Inside SRTP runs standard Hysteria 2 over QUIC/HTTP/3.

See [PROTOCOL.md](PROTOCOL.md) for the wire format, rate limits, and trust boundary notes.

---

## Differences from upstream Hysteria 2

| Area | Upstream Hysteria 2 | Aetheria |
| :--- | :--- | :--- |
| **Outer transport** | HTTP/3 masquerading (UDP 443) | RFC 7983 WebRTC framing (`STUN` + `DTLS 1.2` + `SRTP`) |
| **Active probing** | HTTP/3 / TLS behavior | Fail-closed STUN `MESSAGE-INTEGRITY` gate with silent drop in `strict` mode |
| **Congestion control** | Brutal (fixed target rate) | Smart-Brutal (dampens pacing when loss > 20% or RTT spikes) |
| **Multi-port listening** | Single port or OS firewall rules | Userspace multi-port router (no root required, up to 512 aux ports) |
| **Long sessions** | Single stream/SSRC lifetime | Periodic SSRC / sequence rotation (ICE restart style) and seamless port migration |
| **Admin tooling** | HTTP stats API / CLI | Built-in Telegram bot and web traffic dashboard |

---

## Key Modules

### WebRTC Layer (`extras/webrtc/`)
- **RFC 7983 demux** on a single UDP socket: STUN (`0x00..0x03`), DTLS 1.2 (`0x14..0x3F`), SRTP/SRTCP (`0x80..0xBF`). Other packets are dropped silently in `strict` mode.
- **STUN gate & migration**: derives the STUN secret via `HMAC-SHA256("aetheria-webrtc-stun-v1", password)`. Validated `USERNAME` + `MESSAGE-INTEGRITY` probes allow port migration without re-running DTLS. Per-IP rate limits (25 STUN/s, 15 DTLS/s, capped at 10,000 tracked IPs) protect against reflection and state-table exhaustion.
- **DTLS 1.2 & SRTP**: uses `pion/dtls/v3` with ephemeral self-signed ECDSA P-256 certificates, 32-byte CSPRNG handshake randoms (no `gmt_unix_time` prefix), per-session GREASE tuples, and `use_srtp` key export (`SRTP_AEAD_AES_128_GCM`) with ROC estimation and sliding-window anti-replay.
- **Media framing & trace**: bulk traffic maps to VP8 (PT 96) and small control/DNS packets to Opus (PT 111), with periodic RTCP SR/RR and TWCC feedback. `wiretrace.go` provides a live packet dissector for inspecting ClientHello, GREASE, entropy, and SRTCP locally.

> Note: Layer 0 DTLS has no SDP fingerprint or CA chain and uses `WithInsecureSkipVerify(true)`. Cryptographic server authentication against MITM is handled by Layer 1 (QUIC TLS).

### Smart-Brutal Congestion Control (`core/internal/congestion/brutal/`)
- Evaluates packet health over a 5-second rolling window (minimum 50 samples).
- When `ACK rate < 0.80` (>20% loss), effective pacing scales linearly from `1.0x` down to `0.40x` instead of inflating throughput.
- When `minRTT > 10ms`, `smoothedRTT > 2.5 * minRTT`, and `smoothedRTT > 120ms`, pacing is reduced by an additional `0.85x` to drain queues early.

### Userspace Multi-Port Router (`app/internal/firewall/`)
- Binds multiple UDP ports in userspace (up to 512 auxiliary ports) without root or `iptables`/`nftables`.
- Tracks client-to-socket mappings with a bounded table (4096 entries, TTL + oldest-entry eviction) so spoofed floods do not flush active routes.

### Admin, Control API & Monitoring (`app/cmd/dynamic_auth.go`, `extras/trafficlogger/`)
- HTTP/JSON Control API requiring the `Authorization` header (constant-time check): `/health`, `/traffic`, `/traffic/history`, `/online`, `/dump/streams`, `/kick`, and runtime user management (`GET /users`, `POST /users`, `DELETE /users/{id}`).
- Optional `trafficStats.hideReqAddr: true` redacts destination hostnames/IPs (`[redacted]`) directly in `/dump/streams` JSON and plain-text outputs.
- Adding or revoking dynamic users updates WebRTC STUN secrets in memory without restarting the server.
- Standalone management plane with web UI, persistent storage, privacy mode, and managed Telegram bot: [`Aetheria-Panel`](https://github.com/nxvr443/Aetheria-Panel).
- The legacy embedded Telegram bot was removed in `v2.2.0`; use [`Aetheria-Panel`](https://github.com/nxvr443/Aetheria-Panel) for bot and user management. The minimal HTML dashboard remains available on the local stats endpoint.

---

## Quick Start (Server)

### Download prebuilt binary
```bash
# Linux amd64 (swap amd64 for arm64 on ARM servers)
curl -fSL -o aetheria https://github.com/nxvr443/Aetheria/releases/latest/download/aetheria-linux-amd64
chmod +x aetheria
```

Or build from source: `git clone https://github.com/nxvr443/Aetheria.git && cd Aetheria && go build -trimpath -ldflags="-s -w" -o aetheria ./app`

### Quick setup
`quick-setup` detects the server's public IPv4, generates TLS certificates, writes `server.yaml`, prints an `aetheria://` URI, and renders a terminal QR code:

```bash
# Configure and install as a systemd service:
sudo ./aetheria quick-setup --preset webrtc --service

# Or run manually:
./aetheria quick-setup --preset webrtc
./aetheria server -c server.yaml

# One-line VPS bootstrap:
curl -fsSL https://raw.githubusercontent.com/nxvr443/Aetheria/main/scripts/install.sh | sudo bash
```

### Docker (`ghcr.io`)
```bash
# Run with Docker Compose (expects ./server.yaml and ./certs):
docker compose up -d

# Or run directly:
docker run -d --name aetheria --restart unless-stopped --network host \
  -v $(pwd)/server.yaml:/etc/aetheria/server.yaml:ro \
  -v $(pwd)/certs:/etc/aetheria/certs:ro \
  ghcr.io/nxvr443/aetheria:latest
```

---

## Documentation

- [PROTOCOL.md](PROTOCOL.md) — protocol specification, framing, limits, and trust boundary.
- [Quick Start & Deployment Guide](docs/en/QUICKSTART.md) — auto-detection, `--ip`, systemd service, and multi-port setup.
- [CLI Command Reference](docs/en/CLI.md) — `quick-setup`, `server`, `client`, `share`, `speedtest`, and bot commands.

---

### Example `server.yaml`

```yaml
listen: :3478

obfs:
  type: webrtc
  strict: true

auth:
  type: password
  password: "YOUR_SECURE_PASSWORD"

tls:
  cert: server.crt
  key: server.key

bot:
  enabled: true
  token: "YOUR_TELEGRAM_BOT_TOKEN"
  admin_ids:
    - 123456789
```

---

## Clients

- **Android ([`Aetheria-Client-A`](https://github.com/nxvr443/Aetheria-Client-A))**: Kotlin + Jetpack Compose client with gVisor TUN stack.
- **Windows GUI ([`Aetheria-Client-W`](https://github.com/nxvr443/Aetheria-Client-W))**: Wails v2 desktop client with TUN, System Proxy, routing v2, and native per-process bypass (`tun.route.excludeProcess`).
- **CLI**: Go binary built from this repository for Linux, Windows, and macOS.

---

## Star History

<a href="https://www.star-history.com/?repos=nxvr443%2Faetheria&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=nxvr443/aetheria&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=nxvr443/aetheria&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=nxvr443/aetheria&type=date&legend=top-left" />
 </picture>
</a>

---

## Donate

- **USDT (TRC-20):** `TVi5b9ioysW1kfhqiCb3ReY1VWQzkzSzFs`
- **USDT (TON):** `UQDL0nQNi9xhM1cCHO74zKY2mTitE61KFcYGGr4u22cPDDSq`
- **XMR (Monero):** `46Z6K6aZgXhJdA3bgZyX2UAQ6Pm3XeZHH5KSnDv8DAxdbEytJCpuYLdhcLT7S3k7h9P8bu4LeKSp2RprCNRfBwS9R3Xqvtp`

---

## License

[MIT License](LICENSE.md).
