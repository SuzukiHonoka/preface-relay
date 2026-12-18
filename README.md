# preface-relay

Lightweight, zero-dependency, protocol-agnostic TCP and UDP-over-TCP relay that wraps and strips a client-first connection preface (`ssh` or `h2c`) across DPI-policed links — with **zero modifications** to your existing TCP/TLS or UDP (e.g. WireGuard) client or server.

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

### UDP-over-TCP Framing (`-proto udp`)

When `-proto udp` is enabled on both client and server, the preface exchange runs identically on the opening TCP bytes, and all subsequent data is framed as a sequence of length-prefixed datagrams:

```
+-------------------+-------------------------------+
| uint16 big-endian |   UDP datagram payload        |
| (2 bytes: N)      |   (N bytes, 0 <= N <= 65507)  |
+-------------------+-------------------------------+
```

- `N == 0` is treated as a no-op keepalive frame.
- Each local UDP peer (`ip:port`) on the client maps to an independent TCP tunnel and a dedicated connected UDP socket on the server, preserving peer isolation and WireGuard roaming.
- Idle sessions close after `-udp-idle-timeout` (default `2m`) and transparently reconnect on the next datagram.
- On Linux (`amd64`/`arm64`), UDP sockets automatically use native `recvmmsg`/`sendmmsg` batching (up to 32 datagrams/syscall, up to 9000B jumbo frames) with pooled buffers and `writev` TCP batching.
- TCP sockets use `KeepAliveConfig` (`15s` idle + `3 × 5s` probes) to detect silently dropped NAT/PPPoE tunnels in ~30s instead of Linux's ~5-minute default.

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

### UDP-over-TCP Mode (e.g. WireGuard Peering)

Wrap UDP datagrams (such as WireGuard) inside a prefaced TCP stream to bypass residential ISP aggregate UDP upload policers (~2.5 Mbps → full ~48 Mbps line rate):

```
[Local WireGuard]
        │  UDP datagrams -> 127.0.0.1:51820
        ▼
[preface-relay -mode client -proto udp -preface ssh]
        │  (SSH-2.0 banner + 2-byte length-prefixed UDP frames over TCP)
        ▼
[preface-relay -mode server -proto udp]
        │  (dedicated local UDP socket per tunnel)
        ▼
[Remote WireGuard (127.0.0.1:51820)]
```

Server side (e.g. homelab NAS):

```bash
./preface-relay \
  -mode server \
  -proto udp \
  -require-preface \
  -listen 0.0.0.0:5201 \
  -upstream 127.0.0.1:51820
```

Client side (e.g. office Mac / laptop):

```bash
./preface-relay \
  -mode client \
  -proto udp \
  -preface ssh \
  -listen 127.0.0.1:51820 \
  -upstream router.example.com:5201
```

Then set your WireGuard peer `Endpoint = 127.0.0.1:51820` (with `PersistentKeepalive = 25` to keep the tunnel warm across NATs).

### Flags

| Flag | Default | Description |
|---|---|---|
| `-mode` | `server` | Role: `server` (auto-detect & strip) or `client` (inject) |
| `-proto` | `tcp` | Payload protocol to relay: `tcp` or `udp` (UDP-over-TCP) |
| `-preface` | `ssh` | Preface to inject in `client` mode: `ssh`, `h2c`, or `none` |
| `-require-preface` | `false` | In `server` mode, reject connections without an `ssh` or `h2c` preface (recommended for public ports) |
| `-listen` | `127.0.0.1:9000` | Address to listen on (TCP, or UDP in `client -proto udp` mode) |
| `-upstream` | *(required)* | Upstream `host:port` to dial (TCP, or UDP in `server -proto udp` mode) |
| `-handshake-timeout` | `5s` | Max time to complete preface handshake |
| `-dial-timeout` | `5s` | Max time to dial upstream |
| `-udp-idle-timeout` | `2m` | Close idle UDP-over-TCP sessions after this duration (`0` disables) |
| `-max-conns` | `4096` | Maximum concurrent relayed connections / UDP sessions |
| `-v` | `false` | Log each connection and mode |

---

## Performance Benchmarks

### Linux Loopback (Intel N100 4-core, Linux 7.0, client + server on same host)

| Benchmark (`-preface ssh -require-preface`) | Direct Loopback | `preface-relay` | Notes |
|---|---:|---:|---|
| **TCP (`iperf3`, `-proto tcp`)** | `37.1 Gbps` | **30.8 Gbps** | Linux `splice(2)` zero-copy, `0` retr |
| **Framing engine (`BenchmarkUDPFrameRelay`, 1380B)** | — | **17.75 Gbps** (`2,219 MB/s`) | `622 ns/op`, **`0 allocs/op`** |
| **UDP 1380B UL (`-proto udp`, client → server)** | `2,141 Mbps` (`194k pps`) | **2,087 Mbps** (`189k pps`) | **97.5%** of direct UDP, `0.06%` loss |
| **UDP 1380B DL (`-proto udp`, server → client)** | `2,141 Mbps` (`194k pps`) | **1,425 Mbps** (`129k pps`) | **`0.00%` loss** (`387,704 / 387,704`), `0` ooo |
| **UDP 128B DL (small-packet PPS)** | `190.7k pps` (`195 Mbps`) | **141.0k pps** (`144 Mbps`) | **`0.00%` loss** (`423,025 / 423,025`) |
| **UDP 1380B × 4 parallel peers** | — | **1,300 Mbps total** (`118k pps`) | **`0.00%` loss** across all 4 peers |
| **UDP RTT (128B, 200 pkts)** | `0.11 ms` avg (`p99 0.25 ms`) | **`0.20 ms` avg** (`p99 0.30 ms`) | **+0.09 ms** for both hops combined |

### WAN Residential ISP Upload DPI (50 Mbps Unicom → Telecom, 1380B WireGuard-shaped UDP)

| Direction | Direct UDP | `preface-relay -proto udp -preface ssh` | Packet Loss |
|---|---:|---:|---:|
| **Homelab → Office** (policed upload) | 2.42 Mbps (90–95% loss) | **48.01 Mbps** (~20× speedup) | **0.00%** (`34,784 / 34,784`) |
| **Office → Homelab** (unpoliced download) | 50.0 Mbps (`0.003%` loss) | **100.0 Mbps** (test sender cap) | **0.00%** (`45,290 / 45,290`) |

---

## Deployment Examples

### systemd (TCP Server)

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

### systemd (UDP-over-TCP Server for WireGuard)

```ini
[Unit]
Description=Preface Stripper UDP-over-TCP Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/preface-relay -mode server -proto udp -require-preface -listen 0.0.0.0:5201 -upstream 127.0.0.1:51820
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

## Testing & Linting

```bash
# Unit & race tests
go test -v -race ./...

# Framing micro-benchmark
go test -run=^$ -bench=BenchmarkUDPFrameRelay -benchmem .

# Lint & security checks (includes gosec)
golangci-lint run ./...
```
