# Aetheria Quick Start

Deployment and configuration guide for an Aetheria node.

## 1. Setup

Download a prebuilt binary from [GitHub Releases](https://github.com/nxvr443/Aetheria/releases) or build from source:

```bash
git clone https://github.com/nxvr443/Aetheria.git
cd Aetheria

go build -trimpath -ldflags="-s -w" -o aetheria ./app
```

Generate a paired server/client config:

```bash
./aetheria quick-setup --preset webrtc
```

`quick-setup` performs the following:

1. Detects the server's public IPv4 (via `ipify`, `icanhazip`, or `ifconfig.me`).
2. Generates self-signed ECDSA TLS certificates with `bing.com` SNI (or custom `--sni`) and computes `pinSHA256`.
3. Configures WebRTC framing (`obfs.type: webrtc`, `strict: true`) on UDP `3478` (or a custom `--port` / `--ports` range).
4. Writes `server.yaml` and `client.yaml`.
5. Prints the `aetheria://` URI and a terminal QR code.

Start the server:

```bash
./aetheria server -c server.yaml
```

You can scan the QR code with [`Aetheria-Client-A`](https://github.com/nxvr443/Aetheria-Client-A) on Android or run `./aetheria client -c client.yaml` on desktop.

---

## 2. Using `--ip` and `--ports`

Both flags are optional:

- Without `--ip`, `quick-setup` auto-detects the public IPv4.
- Without `--ports`, `--preset webrtc` listens on single UDP port `3478`. Adding `--ports 20000-20050` enables userspace multi-port listening and STUN/TOTP port-hopping migration.

| Scenario | Command | Notes |
| :--- | :--- | :--- |
| Domain / DDNS | `./aetheria quick-setup --ip vpn.example.com --preset webrtc` | Clients connect via hostname instead of IP |
| Port hopping | `./aetheria quick-setup --preset webrtc --ports 20000-20050` | Enables multi-port STUN migration and TOTP backup hopping |
| Multi-IP VPS | `./aetheria quick-setup --ip 198.51.100.24 --preset webrtc` | Selects a specific public IP |
| Behind NAT | `./aetheria quick-setup --ip 203.0.113.50 --preset webrtc` | Router WAN IP when port-forwarding is used |
| Localhost test | `./aetheria quick-setup --ip 127.0.0.1 --preset webrtc` | Local debugging on one machine |

---

## 3. Common `quick-setup` Flags

- `--ip <string>` — server IP or hostname (default: auto-detected)
- `--preset <string>` — `webrtc` or `voice` (defaults to WebRTC on UDP `3478`)
- `--obfs <string>` — `webrtc` or `none` (default: `webrtc`)
- `--sni <domain>` — SNI masquerade domain (default: `bing.com`)
- `--port <int>` — primary listen port (default: `443`, or `3478` with `--preset webrtc`)
- `--ports <string>` — optional UDP port-hopping range (e.g. `20000-20050`, up to 512 auxiliary ports in userspace)
- `--auth <password>` — client auth password (default: generated 24-char hex string)
- `--dir <path>` — output directory (default: `.`)
- `--qr=false` — disable terminal QR code output
- `--service` — install and start a systemd service (Linux, requires root)
- `--strict` — drop unauthenticated / unmasked packets silently (default: `true`)
- `--overwrite` — overwrite existing config files

---

## 4. Systemd Service

To configure and start the systemd unit in one command:

```bash
sudo ./aetheria quick-setup --preset webrtc --service
```

Or install from an existing `server.yaml`:

```bash
sudo ./aetheria service install
```

This copies the binary to `/usr/local/bin/aetheria`, places configs and certificates in `/etc/aetheria/`, writes `/etc/systemd/system/aetheria.service`, and enables the unit.

Service management:

```bash
sudo aetheria service status
sudo aetheria service logs
sudo aetheria service restart
sudo aetheria service stop
sudo aetheria service uninstall
```

One-line VPS bootstrap:

```bash
curl -fsSL https://raw.githubusercontent.com/nxvr443/Aetheria/main/scripts/install.sh | sudo bash
```

---

## 5. Companion Panel and Clients

- **Management Panel & Telegram Bot:** [`Aetheria-Panel`](https://github.com/nxvr443/Aetheria-Panel) — connects to the node's `trafficStats` Control API (supports `trafficStats.hideReqAddr: true`).
- **Android:** [`Aetheria-Client-A`](https://github.com/nxvr443/Aetheria-Client-A).
- **Windows GUI:** [`Aetheria-Client-W`](https://github.com/nxvr443/Aetheria-Client-W) — Wails v2 desktop client with TUN, System Proxy, routing v2, and `tun.route.excludeProcess`.
