# preface-relay

Lightweight, zero-dependency, protocol-agnostic TCP relay that wraps and strips a client-first connection preface (`ssh` or `h2c`) across DPI-policed links — with **zero modifications** to your existing client or upstream TLS server.

```
[Any TCP/TLS Client]
        │  (raw unmodified TLS / gRPC / HTTPS)
        ▼
[preface-relay -mode client -preface ssh]
        │  (SSH-2.0 banner + raw TLS over ISP)
        ▼
[preface-relay -mode server]   ◄── auto-detects ssh, h2c, or plain passthrough
        │  (raw unmodified TLS / gRPC / HTTPS)
        ▼
[Upstream TLS Server]
```

Once the opening preface is stripped, `preface-relay` hands the raw `*net.TCPConn` directly to `io.Copy`, keeping Linux kernel `splice(2)` zero-copy forwarding active on the hot path.

---

## Background: Residential ISP Upload DPI Findings

Many residential broadband ISPs deploy **allowlist/classifier-based DPI policers** on outbound (upload) traffic to curb P2P/CDN abuse — even when the underlying upload line is 30–50+ Mbps.

### Symptoms Observed in Packet Captures

- **Download** into the home network is unthrottled (300–600+ Mbps across IPv4 and IPv6).
- **Upload** from the home network (both domestic cross-ISP and international, over both IPv4 and IPv6) hits a **hard ~5 Mbps token-bucket policer** on TLS, HTTP/1.1, raw TCP, and UDP:
  - TCP `cwnd` collapses to 3–5 segments with 4%–18% retransmissions and frequent RTOs.
  - SACK timestamps show bursts dropped and surviving 1440-byte packets arriving at a strict cadence of **1 packet every ~2.3–2.5 ms** (`1440 × 8 / 0.00235 s ≈ 4.9 Mbps`).
  - Meanwhile, `iperf3` or `ssh` over the exact same hosts and port sustains the full **~48–50 Mbps** line rate.

### Controlled Protocol Classification Matrix

All tests below were run over the **exact same port, host pair, and upload direction** (50 Mbps nominal residential upload with a ~2 s burst allowance):

#### Unthrottled (~45–52 Mbps sustained)

| Opening Handshake / Classification | 3s Burst | 8–10s Sustained (+ TLS 1.3 payload) |
|---|---|---|
| **SSH-2.0 banner** (`SSH-2.0-...`) → TLS 1.3 | 68.3 Mbps | **41–51 Mbps avg** (35–48 Mbps steady) |
| **HTTP/2 cleartext (`h2c`) preface** → TLS 1.3 | 66.4 Mbps | **52.0 Mbps avg** (42–45 Mbps steady) |
| **SMTP `STARTTLS`** → TLS 1.3 | 66.2 Mbps | **47.2 Mbps avg** (34–54 Mbps steady) |
| **MySQL SSL handshake** → TLS 1.3 | 66.3 Mbps | **52.1 Mbps avg** (47–49 Mbps steady) |
| **FTP banner/login** | 66.2 Mbps | *(unthrottled)* |
| **TLS 1.3 with whitelisted SNI** (e.g. `speedtest.*`, major OS/carrier domains) | 48–61 Mbps | **54.6 Mbps avg** (47–52 Mbps steady) |

#### Throttled (~2–7 Mbps policed)

| Opening Handshake / Traffic | Observed Speed |
|---|---|
| Raw TCP (repeated bytes / random ciphertext / short ASCII cookie) | 2.2–3.1 Mbps |
| Plain HTTP/1.1 (`application/octet-stream`, `video/mp4`, WebSocket `101` Upgrade) | 3.4–6.5 Mbps |
| TLS 1.2 & TLS 1.3 (arbitrary SNI, missing SNI, or TCP-fragmented ClientHello) | 1.9–6.5 Mbps |
| RDP + TLS 1.3 / PostgreSQL `SSLRequest` + TLS 1.3 / IMAP `STARTTLS` + TLS 1.3 | 7.5–7.7 Mbps |
| Redis RESP / SMB2 / RTMP | 2.2–3.5 Mbps |
| UDP (e.g. WireGuard) | ~2–3 Mbps |

### Key Takeaways

1. **ClientHello fragmentation does not help** — fragmented TLS falls into the unrecognized/raw TCP bucket (~2 Mbps).
2. **The DPI inspects the opening handshake and stops once classified** — if a TCP stream begins with a recognized bidirectional `SSH-2.0` banner or `h2c` preface/SETTINGS exchange, it is placed in the unthrottled class even when standard TLS 1.3 immediately follows.
3. **Zero modifications to client or origin server** — pairing `preface-relay -mode client` and `preface-relay -mode server` around the policed hop keeps both the client and upstream server speaking 100% standard TLS 1.3.

---

## Wire Protocol

The server side peeks the first 4 bytes on each accepted connection:

- **`ssh`** (starts with `SSH-`):
  1. Client sends `SSH-2.0-OpenSSH_9.6\r\n` (any `SSH-2.0-...\n` line up to 255 bytes is accepted).
  2. Server consumes the line and replies `SSH-2.0-OpenSSH_9.6\r\n`.
  3. Remaining bytes are forwarded verbatim in both directions.
- **`h2c`** (starts with `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`):
  1. Client sends the 24-byte HTTP/2 connection preface followed by a SETTINGS frame (typically the 9-byte empty frame `00 00 00 04 00 00 00 00 00`).
  2. Server consumes the preface + SETTINGS frame and replies with an empty 9-byte SETTINGS frame.
  3. Remaining bytes are forwarded verbatim in both directions.
- **Passthrough** (anything else, e.g. plain TLS `16 03 ...`):
  1. All peeked bytes are preserved and forwarded untouched.

---

## Build

Requires Go (standard library only, no external dependencies):

```bash
# Native build
go build -trimpath -ldflags="-s -w" -o preface-relay .

# Static Linux amd64 build (~2.3 MB)
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o preface-relay .
```

## Usage

### Server Side (strip preface & forward to upstream)

```bash
./preface-relay \
  -mode server \
  -listen 127.0.0.1:9000 \
  -upstream upstream.example.com:443
```

For IPv6 upstreams, wrap the address in brackets:

```bash
./preface-relay \
  -mode server \
  -listen 127.0.0.1:9000 \
  -upstream '[2001:db8::1]:443'
```

### Client Side (inject preface before sending over DPI link)

```bash
./preface-relay \
  -mode client \
  -preface ssh \
  -listen 127.0.0.1:9443 \
  -upstream gateway.example.com:8443
```

Then point your unmodified TLS/TCP client to `127.0.0.1:9443` (keeping its original TLS hostname / SNI).

### Single-Command Launch (`-- <command> [args...]`)

Append `--` followed by your client command to start `preface-relay` and launch the client in a single command. The listener is guaranteed to be bound before the child starts, stdin/stdout/stderr are inherited (so interactive TUIs work normally), and when the child exits, `preface-relay` shuts down cleanly and returns the child's exit code:

```bash
./preface-relay \
  -mode client \
  -preface h2c \
  -listen 127.0.0.1:9443 \
  -upstream gateway.example.com:8443 \
  -- ./my-client -c config.json
```

### Flags

| Flag | Default | Description |
|---|---|---|
| `-mode` | `server` | Role: `server` (auto-detect & strip) or `client` (inject) |
| `-preface` | `ssh` | Preface to inject in `client` mode: `ssh`, `h2c`, or `none` |
| `-listen` | `127.0.0.1:9000` | TCP address to listen on |
| `-upstream` | *(required)* | Upstream `host:port` to dial |
| `-handshake-timeout` | `5s` | Max time to complete preface handshake |
| `-dial-timeout` | `5s` | Max time to dial upstream |
| `-max-conns` | `4096` | Maximum concurrent relayed connections |
| `-v` | `false` | Log each connection and mode |

---

## Deployment Examples

### systemd (Server)

```ini
[Unit]
Description=Preface Stripper TCP Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/preface-relay -mode server -listen 127.0.0.1:9000 -upstream upstream.example.com:443
Restart=always
RestartSec=2s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

### HAProxy (`mode tcp` front-end)

```haproxy
frontend relay-in
    bind :::8443 v4v6
    mode tcp
    default_backend preface-relay

backend preface-relay
    mode tcp
    server relay-local 127.0.0.1:9000 maxconn 4096
```

## Testing

```bash
go test -v -race ./...
```
