# Aetheria CLI Reference

Command-line reference for `aetheria`.

## Syntax

```bash
./aetheria [command] [flags]
```

Common global flags:

- `-c`, `--config <path>` — config file path
- `--log-level <debug|info|warn|error>` — log verbosity
- `--webrtc-trace <file>` — write WebRTC wire packet dissection trace
- `--webrtc-trace-max <int>` — maximum packets recorded in wire trace

---

## Commands

### `quick-setup` (alias: `init-pair`)

Generates paired `server.yaml` and `client.yaml` configs, self-signed ECDSA TLS certificates, and an `aetheria://` URI:

```bash
# Auto-detect public IPv4, UDP 3478, WebRTC obfuscation
./aetheria quick-setup --preset webrtc

# Custom domain and UDP port-hopping range
./aetheria quick-setup --ip vpn.example.com --preset webrtc --ports 20000-20050

# Custom SNI, password, and systemd unit installation (Linux)
sudo ./aetheria quick-setup --sni cloudflare.com --auth "MySuperPass123" --preset webrtc --service
```

Flags:

- `--ip <string>` — server IP or hostname (default: auto-detected public IPv4)
- `--preset <string>` — preset (`webrtc` or `voice`; defaults to WebRTC on UDP `3478`)
- `--obfs <string>` — obfuscation type: `webrtc` or `none` (default: `webrtc`)
- `--port <int>` — primary listen port (default: `443`, or `3478` with `--preset webrtc`)
- `--ports <string>` — optional UDP port-hopping range (e.g. `20000-20050`)
- `--sni <string>` — masquerade SNI domain (default: `bing.com`)
- `--auth <string>` — client password (default: random hex string)
- `--strict` — drop unmasked/unauthenticated packets silently (default: `true`)
- `--dir <path>` — output directory (default: `.`)
- `--qr` — print terminal QR code (default: `true`)
- `--service` — install and enable systemd service on Linux (default: `false`, requires root)
- `--overwrite` — overwrite existing files (default: `false`)

---

### `service`

Manages the systemd unit on Linux:

```bash
sudo ./aetheria service install
sudo ./aetheria service install -c /etc/aetheria/server.yaml

sudo aetheria service status
sudo aetheria service logs
sudo aetheria service restart
sudo aetheria service stop
sudo aetheria service uninstall
```

---

### `server`

Runs Aetheria in server mode:

```bash
./aetheria server -c /etc/aetheria/server.yaml
./aetheria server -c server.yaml --log-level debug
```

Main `server.yaml` sections:

- `listen` — listen address and optional port-hopping ranges (e.g. `:3478` or `:3478,20000-20050`)
- `obfs` — transport framing (`type: webrtc`, `strict: true`)
- `auth` — static authentication (`password`, `userpass`, `http`, or `command`)
- `tls` — certificate paths and SNI guard (`cert`, `key`, `sniGuard`)
- `masquerade` — HTTP/proxy fallback for TCP probes
- `trafficStats` — local HTTP/JSON Control API and web monitor (`listen`, `secret`, `hideReqAddr: true`)

---

### `client`

Runs Aetheria in client mode (SOCKS5, HTTP proxy, and TUN on Linux / Windows / macOS):

```bash
./aetheria client -c client.yaml
./aetheria client -c client.yaml --qr
```

Supports local SOCKS5, HTTP proxy, TUN (including `tun.route.excludeProcess`), STUN port-hopping migration, and reactive TOTP backup port hopping when a port range is configured.

---

### `share`

Prints an `aetheria://` URI and optional terminal QR code from an existing config:

```bash
./aetheria share -c client.yaml --qr
```

---

### `speedtest`

Runs an in-tunnel bandwidth and latency test:

```bash
./aetheria speedtest -c client.yaml
```

---

### `version`

Prints binary version and build metadata:

```bash
./aetheria version
```

---

## Control API & Management (`Aetheria-Panel`)

The legacy embedded Telegram bot was removed in `v2.2.0` to keep the transport binary minimal.

When `trafficStats` is enabled in `server.yaml`, the node exposes an HTTP/JSON Control API authenticated via the `Authorization` header:

- `GET /health` — node status, version, `obfs`, `strict`, `hide_req_addr`, and `uptime_sec`
- `GET /users`, `POST /users`, `DELETE /users/{id}` — runtime dynamic user management in memory (refreshes WebRTC STUN secrets and kicks revoked sessions)
- `GET /traffic`, `GET /traffic/history`, `GET /online`, `GET /dump/streams`, `POST /kick` — telemetry and stream inspection (set `trafficStats.hideReqAddr: true` to redact destination addresses as `[redacted]`)

For a persistent user database, web admin UI, subscriptions, and Telegram bot management, use [`Aetheria-Panel`](https://github.com/nxvr443/Aetheria-Panel).
