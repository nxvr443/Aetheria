# 🚀 Aetheria Quick Start Guide

Step-by-step guide to deploying and configuring an **Aetheria Stealth QUIC Protocol** node.

---

## ⚡ 1. One-Minute Zero-Touch Deployment

Aetheria features **automatic public IPv4 detection** querying resilient independent providers (`ipify`, `icanhazip`, `ifconfig.me`). 

You no longer need to look up your server IP manually or write complex YAML files!

### Step 1: Clone & Build
```bash
# Clone the repository
git clone https://github.com/nxvr443/Aetheria.git
cd Aetheria

# Build release binary
go build -ldflags="-s -w" -o aetheria ./app
```

### Step 2: Automated Config Generation
Run the automated quick-setup:
```bash
./aetheria quick-setup --preset webrtc
```

**What happens under the hood:**
1. 🌐 Aetheria automatically detects the server's public IPv4.
2. 🔒 Generates self-signed TLS certificates masquerading as `bing.com` (or any custom SNI) and computes the certificate `pinSHA256` hash.
3. 🛡️ Enables the **WebRTC v2 Stealth Preset** (RFC 7983): opens ports `3478`, `19302`, and range `50000-50050` to bypass ISP deep packet inspection.
4. 📄 Produces paired, ready-to-run `server.yaml` and `client.yaml` files.
5. 📱 Prints the shareable `aetheria://` link and a **terminal QR code** for instant mobile import!

### Step 3: Start Server
```bash
./aetheria server -c server.yaml
```
Scan the displayed QR code with the **Aetheria Android** app, and your stealth tunnel is immediately active! 🚀

---

## ⚙️ 2. When to Specify the `--ip` Flag

The `--ip` flag is **completely optional**. If omitted, Aetheria auto-detects your server's public IP address.

However, specifying `--ip` is useful in the following scenarios:

| Scenario | Example Command | Purpose |
| :--- | :--- | :--- |
| **Domain or DDNS** | `./aetheria quick-setup --ip vpn.example.com --preset webrtc` | Connect clients by domain name instead of a raw IP |
| **Multi-IP VPS** | `./aetheria quick-setup --ip 198.51.100.24 --preset webrtc` | Bind to a specific network interface or public IP |
| **Server Behind NAT** | `./aetheria quick-setup --ip 203.0.113.50 --preset webrtc` | Router WAN IP when running behind port-forwarding |
| **Local Testing** | `./aetheria quick-setup --ip 127.0.0.1 --preset webrtc` | Local debugging between client and server on one machine |

---

## 🎛️ 3. Useful `aetheria quick-setup` Flags

* `--ip <string>` — Server IP or hostname (default: auto-detected).
* `--preset <string>` — Evasion preset:
  * `webrtc` (recommended) — Standard VoIP/STUN ports (3478, 19302) and 50000–50050 pool.
* `--sni <domain>` — SNI masquerade domain (default: `bing.com`).
* `--port <int>` — Primary listen port (default: `443`, or `3478` for WebRTC).
* `--auth <password>` — Client auth password (default: securely generated 24-char hex token).
* `--dir <path>` — Destination directory for configs (default: current directory `.`).
* `--qr=false` — Disable terminal QR code printing.
* `--service` — Automatically install and activate as a persistent 24/7 Systemd daemon (requires sudo).
* `--strict` — Strict stealth mode (default: `true`). Silently drops unmasked QUIC packets to neutralize active DPI probes.
* `--overwrite` — Overwrite existing config files if present.

---

## 🛡️ 4. Systemd Service (Zero-Downtime Daemon)

To keep the server running 24/7 in the background with auto-restart, Aetheria provides full zero-touch Systemd automation:

### Option 1: One Command During Setup (Recommended)
```bash
# Auto-detects public IP, creates keys, sets up systemd service, and starts running in the background:
sudo ./aetheria quick-setup --preset webrtc --service
```

### Option 2: For Existing Configurations
If you already generated `server.yaml`:
```bash
sudo ./aetheria service install
```
Aetheria automatically:
* Copies executable to `/usr/local/bin/aetheria`
* Copies configs & certificates to `/etc/aetheria/`
* Writes `/etc/systemd/system/aetheria.service` with `LimitNOFILE=65535`
* Runs `systemctl daemon-reload` and `systemctl enable --now aetheria`

### Service Controls
```bash
sudo aetheria service status      # View running status
sudo aetheria service logs        # Stream real-time logs
sudo aetheria service restart     # Graceful restart
sudo aetheria service stop        # Stop service
sudo aetheria service uninstall   # Completely remove service
```

### Option 3: Clean VPS 1-Click Bootstrap
```bash
curl -fsSL https://raw.githubusercontent.com/nxvr443/Aetheria/main/scripts/install.sh | sudo bash
```
