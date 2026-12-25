# Aetheria Protocol Specification (Hardened Hysteria 2 with WebRTC Layer)

Aetheria is an adversarial-resistant transport proxy protocol based on QUIC, specifically engineered to withstand deep packet inspection (DPI), state firewalls (such as GFW and TSPU), and lossy mobile networks. 

This document describes the two-layer architecture:
1. **The WebRTC Stealth & Demultiplexing Layer (Layer 0)**: RFC 7983 multiplexing, STUN gate, ephemeral DTLS 1.2, and SRTP carrier framing.
2. **The Core QUIC Transport & Proxy Protocol (Layer 1)**: Authenticated QUIC v1 with Unreliable Datagrams (RFC 9221) and Smart-Brutal congestion control.

## Requirements Language

The keywords "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://tools.ietf.org/html/rfc2119).

---

## Layer 0: WebRTC Stealth Transport & Anti-Probe Defense

When obfuscation mode is set to `webrtc` (default), all UDP traffic is framed as RFC 7983 conformant WebRTC media flows.

```
                  +--------------------------------+
                  |   RFC 7983 Demultiplexer       |
                  +--------------------------------+
                                  |
            +---------------------+---------------------+
            |                     |                     |
     [0x00 .. 0x03]        [0x14 .. 0x3F]        [0x80 .. 0xBF]
     STUN Binding           DTLS Handshake        SRTP / Opus / VP8
     (Integrity Gate)      (Ephemeral ECDSA)     (Encrypted Tunnel)
```

### 1. RFC 7983 Packet Demultiplexing
All packets sharing the UDP socket MUST be classified by their first octet:
* **`0x00 .. 0x03`**: STUN Binding Request / Response.
* **`0x14 .. 0x3F`**: DTLS 1.2 Handshake (Content types 20-23: change_cipher_spec, alert, handshake, application_data).
* **`0x80 .. 0xBF`**: SRTP / SRTCP Media Packets carrying encrypted QUIC payload.
* **Other octets**: In `strict` mode (default), MUST be silently dropped without error or response.

### 2. STUN Gate & Active Probe Blackholing
To eliminate scanner oracles and fingerprinting:
* The client derives a 128-bit STUN secret: `HMAC-SHA256(Key="aetheria-webrtc-stun-v1", Data=password)`.
* The client MUST initiate connection with a STUN Binding Request carrying `MESSAGE-INTEGRITY` (RFC 5389 Section 15.4) and `USERNAME` (RFC 5389 Section 15.3).
* In `strict` mode, any probe with an invalid or missing `MESSAGE-INTEGRITY` attribute MUST be **silently blackholed** (no 401 Unauthorized or ICMP unreachables are emitted) before any session state or DTLS handshake is allocated.
* To mitigate STUN reflection/amplification and state-table exhaustion, the server enforces bounded per-IP rate limiting (25 STUN requests/sec per remote IP, 15 DTLS handshake attempts/sec per remote IP, hard-capped at 10,000 tracked IPs per limiter with TTL and oldest-entry eviction), plus global limits of 50,000 active sessions and 2,000 concurrent DTLS handshakes.

### 3. Ephemeral DTLS 1.2 Handshake & Trust Boundary
* The server generates fresh ephemeral self-signed ECDSA P-256 certificates (`CommonName: "WebRTC"`) with randomized 128-bit positive serial numbers and dynamic 30-day validity windows on each DTLS handshake via `pion/dtls/v3`.
* Both `ClientRandom` and `ServerRandom` are filled with 32 bytes of CSPRNG output (matching Chromium/BoringSSL rather than embedding a 32-bit `gmt_unix_time` prefix). ClientHello construction applies per-session GREASE tuples derived from the call persona.
* SRTP master keying material is exported via RFC 5764 (`use_srtp` extension) using `SRTP_AEAD_AES_128_GCM` (separate TX/RX keys and salts) with rollover counter (ROC) estimation and sliding-window anti-replay protection.
* **Trust Boundary**: Because Layer 0 operates without SDP fingerprint signaling or a CA chain, the client enables `WithInsecureSkipVerify(true)` alongside structural x509/ECDSA callback checks. Layer 0 DTLS provides wire-format mimicry, ephemeral transport encryption, and anti-probe obfuscation; **cryptographic server authentication against active MITM is enforced at Layer 1 (QUIC TLS)**.

### 4. Seamless Port Hopping without Re-handshake
* When the client hops across UDP ports, it sends a STUN Consent Check Probe with the authenticated `USERNAME` and `MESSAGE-INTEGRITY` to the new target address.
* The server recognizes the authenticated session, updates its socket-to-session routing table, and preserves existing DTLS/SRTP cipher keys without initiating a new DTLS handshake.

### 5. Carrier Media Framing & Telemetry
QUIC datagrams are framed into RFC 3550 RTP packets:
* Bulk data is tagged as **VP8 Video (PT 96)** with RFC 7741 descriptors and slice marker scheduling.
* Control, DNS, and latency-sensitive frames are tagged as **Opus Audio (PT 111)** with RFC 6716 TOC headers.
* Active sessions emit periodic SRTP/SRTCP compound Sender/Receiver Reports and Transport-Wide Congestion Control (TWCC) feedback to match real WebRTC media flow dynamics.
* Periodic session rotation (analogous to ICE Restart) rotates SSRC values and sequence streams on long-lived connections.

---

## Layer 1: Core Protocol & HTTP/3 Authentication

One of the key features of the Hysteria protocol is that to a third party without proper authentication credentials (whether it's a middleman or an active prober), a Hysteria proxy server behaves just like a standard HTTP/3 web server. Additionally, the encrypted traffic between the client and the server appears indistinguishable from normal HTTP/3 traffic.

Therefore, a Hysteria server MUST implement an HTTP/3 server (as defined by [RFC 9114](https://datatracker.ietf.org/doc/rfc9114/)) and handle HTTP requests as any standard web server would. To prevent active probers from detecting common response patterns in Hysteria servers, implementations SHOULD advise users to either host actual content or set it up as a reverse proxy for other sites.

An actual Hysteria client, upon connection, MUST send the following HTTP/3 request to the server:

```
:method: POST
:path: /auth
:host: hysteria
Hysteria-Auth: [string]
Hysteria-CC-RX: [uint]
Hysteria-Padding: [string]
```

`Hysteria-Auth`: Authentication credentials.

`Hysteria-CC-RX`: Client's maximum receive rate in bytes per second. A value of 0 indicates unknown.

`Hysteria-Padding`: A random padding string of variable length.

The Hysteria server MUST identify this special request, and, instead of attempting to serve content or forwarding it to an upstream site, it MUST authenticate the client using the provided information. If authentication is successful, the server MUST send the following response (HTTP status code 233):

```
:status: 233 HyOK
Hysteria-UDP: [true/false]
Hysteria-CC-RX: [uint/"auto"]
Hysteria-Padding: [string]
```

`Hysteria-UDP`: Whether the server supports UDP relay.

`Hysteria-CC-RX`: Server's maximum receive rate in bytes per second. A value of 0 indicates unlimited; "auto" indicates the server refuses to provide a value and ask the client to use congestion control to determine the rate on its own.

`Hysteria-Padding`: A random padding string of variable length.

See the Congestion Control section for more information on how to use the `Hysteria-CC-RX` values.

`Hysteria-Padding` is optional and is only intended to obfuscate the request/response pattern. It SHOULD be ignored by both sides.

If authentication fails, the server MUST either act like a standard web server that does not understand the request, or in the case of being a reverse proxy, forward the request to the upstream site and return the response to the client.

The client MUST check the status code to determine if the authentication was successful. If the status code is anything other than 233, the client MUST consider authentication to have failed and disconnect from the server.

After (and only after) a client passes authentication, the server MUST consider this QUIC connection to be a Hysteria proxy connection. It MUST then start processing proxy requests from the client as described in the next section.

## Proxy Requests

### TCP

For each TCP connection, the client MUST create a new QUIC bidirectional stream and send the following TCPRequest message:

```
[varint] 0x401 (TCPRequest ID)
[varint] Address length
[bytes] Address string (host:port)
[varint] Padding length
[bytes] Random padding
```

The server MUST respond with a TCPResponse message:

```
[uint8] Status (0x00 = OK, 0x01 = Error)
[varint] Message length
[bytes] Message string
[varint] Padding length
[bytes] Random padding
```

If the status is OK, the server MUST then begin forwarding data between the client and the specified TCP address until either side closes the connection. If the status is Error, the server MUST close the QUIC stream.

### UDP

UDP packets MUST be encapsulated in the following UDPMessage format and sent over QUIC's unreliable datagram (for both client-to-server and server-to-client):

```
[uint32] Session ID
[uint16] Packet ID
[uint8] Fragment ID
[uint8] Fragment count
[varint] Address length
[bytes] Address string (host:port)
[bytes] Payload
```

The client MUST use a unique Session ID for each UDP session. The server SHOULD assign a unique UDP port to each Session ID, unless it has another mechanism to differentiate packets from different sessions (e.g., symmetric NAT, varying outbound IP addresses, etc.).

The protocol does not provide an explicit way to close a UDP session. While a client can retain and reuse a Session ID indefinitely, the server SHOULD release and reassign the port associated with the Session ID after a period of inactivity or some other criteria. If the client sends a UDP packet to a Session ID that is no longer recognized by the server, the server MUST treat it as a new session and assign a new port.

If a server does not support UDP relay, it SHOULD silently discard all UDP messages received from the client.

#### Fragmentation

Due to the limit imposed by QUIC's unreliable datagram channel, any UDP packet that exceeds QUIC's maximum datagram size MUST either be fragmented or discarded.

For fragmented packets, each fragment MUST carry the same unique Packet ID. The Fragment ID, starting from 0, indicates the index out of the total Fragment Count. Both the server and client MUST wait for all fragments of a fragmented packet to arrive before processing them. If one or more fragments of a packet are lost, the entire packet MUST be discarded.

For packets that are not fragmented, the Fragment Count MUST be set to 1. In this case, the values of Packet ID and Fragment ID are irrelevant.

## Congestion Control

A unique feature of Hysteria is the ability to set the tx/rx (upload/download) rate on the client side. During authentication, the client sends its rx rate to the server via the `Hysteria-CC-RX` header. The server can use this to determine its transmission rate to the client, and vice versa by returning its rx rate to the client through the same header.

Three special cases are:

- If the client sends 0, it doesn't know its own rx rate. The server MUST use a congestion control algorithm (e.g., BBR, Cubic) to adjust its transmission rate.
- If the server responds with 0, it has no bandwidth limit. The client MAY transmit at any rate it wants.
- If the server responds with "auto", it chooses not to specify a rate. The client MUST use a congestion control algorithm to adjust its transmission rate.

### Smart-Brutal Congestion Control (`core/internal/congestion/brutal/`)
When Brutal is selected with loss compensation enabled (minimum sample threshold: 50 packets over a 5-second rolling window):
- When `ACK rate < 0.80` (>20% packet loss), `ackRate` is clamped to `0.80` and `pacingMultiplier` is scaled so the effective transmission rate (`pacingMultiplier / ackRate`) is dampened linearly from `1.0x` down to `0.40x` (`0.4 + 0.6 * (rate / 0.80)`), preventing throughput inflation on degraded links.
- When `minRTT > 10ms`, `smoothedRTT > 2.5 * minRTT`, and `smoothedRTT > 120ms`, an additional `0.85x` pacing relief factor is applied to drain bottleneck queues prior to packet loss.

## "Salamander" Obfuscation

The Hysteria protocol supports an optional obfuscation layer codenamed "Salamander".

"Salamander" encapsulates all QUIC packets in the following format:

```
[8 bytes] Salt
[bytes] Payload
```

For each QUIC packet, the obfuscator MUST calculate the BLAKE2b-256 hash of a randomly generated 8-byte salt appended to a user-provided pre-shared key.

```
hash = BLAKE2b-256(key + salt)
```

The hash is then used to obfuscate the payload using the following algorithm:

```
for i in range(0, len(payload)):
    payload[i] ^= hash[i % 32]
```

The deobfuscator MUST use the same algorithms to calculate the salted hash and deobfuscate the payload. Any invalid packet MUST be discarded.

---

## Node Control HTTP API (`extras/trafficlogger/`)

When `trafficStats.listen` is configured, the server exposes an HTTP/JSON control API intended to bind on loopback (`127.0.0.1`) or inside a private tunnel. All API routes require the `Authorization` header (verified via `crypto/subtle.ConstantTimeCompare`); tokens MUST NOT be passed in query parameters.

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Node status, version, `obfs`, `strict`, `hide_req_addr`, and `uptime_sec`. |
| `GET` | `/traffic` | Per-user TX/RX byte counters (`?clear=true` resets counters). |
| `GET` | `/traffic/history` | Speed and byte time-series (`?range=live` or `24h`). |
| `GET` | `/online` | Active connection count per user ID. |
| `GET` | `/dump/streams` | Active stream metadata (`req_addr` and `hooked_req_addr` are replaced with `[redacted]` when `trafficStats.hideReqAddr: true`). |
| `POST` | `/kick` | Disconnects listed user IDs (JSON string array). |
| `GET` | `/users` | Lists dynamically managed user IDs (raw passwords are never returned). |
| `POST` | `/users` | Adds or updates a dynamic user credential (`{"id","password"}`) in memory and refreshes derived WebRTC STUN secrets. |
| `DELETE` | `/users/{id}` | Revokes a dynamic user credential and queues active sessions for disconnect. |

Dynamic users are kept in memory only; external management planes such as `Aetheria-Panel` persist authoritative state on disk and re-sync on core startup or restart (detected via `uptime_sec` regression on `GET /health`).
