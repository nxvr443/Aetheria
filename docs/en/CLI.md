# 💻 Aetheria CLI Command Reference

Comprehensive command-line interface (CLI) reference for **Aetheria**.

---

## 📋 General Syntax
```bash
./aetheria [command] [flags]
```

---

## 🛠️ Commands

### 1. `quick-setup` (alias: `init-pair`)
Quickly generates paired server and client configs, self-signed TLS certificates, and shareable links:
```bash
# Automated setup with public IPv4 auto-detection:
./aetheria quick-setup --preset webrtc

# Setup with custom domain or IP:
./aetheria quick-setup --ip vpn.example.com --preset webrtc

# Setup with custom SNI and password:
./aetheria quick-setup --sni cloudflare.com --auth "MySuperPass123" --preset webrtc
```

**Flags:**
* `--ip <string>`: Server IP or hostname (default: auto-detected).
* `--preset <string>`: Evasion preset (`webrtc` for STUN/DTLS/RTP emulation).
* `--port <int>`: Listen port (default: `443`, or `3478` for WebRTC).
* `--sni <string>`: Masquerade SNI domain (default: `bing.com`).
* `--auth <string>`: Client auth token (default: random hex string).
* `--dir <path>`: Output directory (default: `.`).
* `--qr`: Display terminal QR code (default: `true`).
* `--service`: Automatically install and enable as a 24/7 Systemd daemon (default: `false`, Linux only, requires sudo).
* `--overwrite`: Overwrite existing files (default: `false`).

---

### 2. `service` (Systemd Daemon Manager)
Manage persistent background service on Linux:
```bash
# Install and enable service from current directory:
sudo ./aetheria service install

# Install specifying a custom config path:
sudo ./aetheria service install -c /etc/aetheria/server.yaml

# Check running status:
sudo aetheria service status

# Follow real-time service logs:
sudo aetheria service logs

# Restart service:
sudo aetheria service restart

# Stop service:
sudo aetheria service stop

# Completely remove service from systemd:
sudo aetheria service uninstall
```

---

### 3. `server`
Runs Aetheria in server mode:
```bash
# Start with config file:
./aetheria server -c /etc/aetheria/server.yaml

# Start with debug log level:
./aetheria server -c server.yaml --log-level debug
```

**Key `server.yaml` Sections:**
* `listen`: Listen address (`:3478`, `:443`, etc.).
* `webrtc`: WebRTC morphing settings (enabled, port pool, ICE restart interval).
* `auth`: Auth type (`password` or user database).
* `tls`: Paths to certificate and private key.
* `trafficStats`: Built-in HTTP session inspector and web dashboard.
* `bot`: Integrated Telegram bot for user management and key generation.

---

### 4. `client`
Runs Aetheria in local proxy client mode (Linux / Windows / macOS):
```bash
# Start from config file:
./aetheria client -c client.yaml

# Start directly from URI:
./aetheria client -s "aetheria://token@198.51.100.24:3478/?obfs=webrtc"
```
Starts local SOCKS5 (default `127.0.0.1:1080`) and HTTP proxy (`127.0.0.1:8080`) listeners.

---

### 5. `share`
Generates an `aetheria://` link and terminal QR code from an existing client config:
```bash
./aetheria share -c client.yaml --qr
```

---

### 6. `speedtest`
Performs an in-tunnel bandwidth and latency speedtest without third-party services:
```bash
./aetheria speedtest -c client.yaml
```

---

### 7. `version`
Displays current core and protocol version information:
```bash
./aetheria version
```

---

## 🤖 Built-in Telegram Bot (Administration)

When the `bot` section is enabled in `server.yaml`, the server launches an administrative Telegram bot:
* `/start` — Server status and welcome message.
* `/add <name>` — Generates a new client with credentials, `aetheria://` link, and QR code.
* `/revoke <name>` — Revokes user access and blocks authentication.
* `/list` — Lists all registered users and issued keys.
* `/kick <ip>` — Drops a live active session in real-time.
