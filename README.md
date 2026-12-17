# corplink-pure-rs

A **fully self-contained, pure-Rust** CorpLink / feilian client. No Go, no
`libwg`, no CGO, no TUN device, no root — a single `cargo build`.

Two crates:

- **`tunnel/`** (`corplink-tunnel`) — the userspace WireGuard-over-TCP datapath:
  a `connect()` API returning `AsyncRead + AsyncWrite` streams, and a SOCKS5 server.
- **`client/`** (`corplink-client`) — login (company lookup, password / 2FA, session
  keepalive, terminal logout) that produces a `WgConf`, then brings up the tunnel and
  exposes a local SOCKS5 proxy.

It brings up a WireGuard session over the CorpLink TCP transport using
[boringtun](https://github.com/cloudflare/boringtun) for the crypto and
[smoltcp](https://github.com/smoltcp-rs/smoltcp) for a userspace TCP/IP stack,
then lets you either:

- open connections programmatically — `Tunnel::connect(ip, port) -> TunnelStream`
  (an `AsyncRead + AsyncWrite` stream), or
- expose a local **SOCKS5** proxy that forwards through the tunnel.

## How it works

```
your app / SOCKS5  ──▶  smoltcp (userspace TCP/IP, holds the tunnel IP)
                          │  IP packets
                          ▼
                        boringtun  (WireGuard encrypt/decrypt)
                          │  WG packets
                          ▼
                        CorpLink TCP transport  (u32-LE length-prefixed frames)
                          │
                          ▼
                        TCP  ──▶  WireGuard endpoint
```

Two protocol details make CorpLink differ from stock WireGuard, both handled here:

1. **Transport**: WireGuard runs over TCP with a 4-byte little-endian length
   prefix per packet (instead of UDP).
2. **Handshake identifier**: the Noise `IDENTIFIER` constant is
   `"CorpLink v1 vpn@feilian-----------"` instead of the stock WireGuard one.
   `tunnel/` passes it to the fork at
   [wilinz/boringtun](https://github.com/wilinz/boringtun), which makes the
   identifier caller-configurable (`Tunn::new_with_identifier`); the fork is one
   commit on top of upstream 0.7.1.

## Quick start (self-contained client)

```bash
cargo run --release -p corplink-client -- config.json
# then point any client at the SOCKS5 proxy from your config
```

`config.json`:

```json
{
  "company_name": "<feilian company code>",
  "username": "<user>",
  "password": "<pass>",
  "platform": "feilian_v1",
  "device_id": "<stable id>",
  "device_name": "corplink-client",
  "socks5_listen": "127.0.0.1:1080",
  "socks5_username": "u",
  "socks5_password": "p"
}
```

### Sign in from a background service

For Feishu or OIDC sign-in, omit the password and the `feilian_v1` override
from the example above. When stdin is not a terminal, open the newest
`vpn_auth` link in the service's stderr log and approve it within three
minutes. The client checks every five seconds and resumes automatically.
The link is logged at warning level. Keep the log private.

In a terminal, approve the link and press Enter. The QR code is printed
only when stdout is a terminal.

## Recovery and UDP relay

The CLI keeps its SOCKS5 listener bound during recovery. If the gateway TCP
stream closes or WireGuard expires, it reconnects using the current Feilian
login and requests fresh tunnel settings. On macOS, route notifications also
trigger recovery when the source address used to reach the gateway changes.
A generation becomes available to new requests after its WireGuard handshake.
Existing streams and UDP associations close when their tunnel ends. Clients
can retry on the same proxy address.

UDP-capable SOCKS5 clients can use UDP ASSOCIATE with the same authentication
as CONNECT. The relay returns its bound address and port in the SOCKS reply.
It accepts IPv4 destinations and hostnames resolved through the tunnel.
The TCP control connection owns the association. SOCKS5-level fragmentation
and IPv6 tunnel destinations are unsupported.

## Library usage (datapath only)

You supply a `WgConf` (private/peer keys, endpoint, tunnel address, DNS, MTU),
typically obtained from a CorpLink login handshake:

```rust
use corplink_tunnel::{Tunnel, WgConf};

let conf: WgConf = serde_json::from_slice(&std::fs::read("wgconf.json")?)?;
let tun = Tunnel::start(conf).await?;

// direct stream
let mut s = tun.connect_host("example.internal", 443).await?; // resolves via tunnel DNS
// ... use s as an AsyncRead + AsyncWrite ...

// or a SOCKS5 proxy
corplink_tunnel::socks5::serve(tun, "127.0.0.1:1080").await?;
```

### WgConf JSON

```json
{
  "address": "10.0.0.2/24",
  "peer_address": "192.0.2.1:443",
  "mtu": 1400,
  "private_key": "<base64>",
  "peer_key": "<base64>",
  "dns": "10.0.0.1",
  "protocol": 1
}
```

## Binaries (manual testing)

```bash
# SOCKS5 proxy on 127.0.0.1:1080
cargo run --release --bin socks5d -- wgconf.json 127.0.0.1:1080

# one-shot: connect + TLS + HTTP GET through the tunnel
cargo run --release --bin test-conn -- wgconf.json <ip> <port> <sni> [path]
```

## Docker

```bash
docker build -t corplink-pure-rs .
docker run --rm -p 1080:1080 -v "$PWD/data:/data" corplink-pure-rs
```

The container runs `corplink-client /data/config.json`; `config.json` and the
`corplink_cookies.json` the client writes next to it live in the mounted
directory. Inside the container set `socks5_listen` to `0.0.0.0:1080` if you
want to publish the port. A different config path can be passed as the command:
`docker run … corplink-pure-rs /data/other.json`.

CI publishes `ghcr.io/wilinz/corplink-pure-rs:latest` on every push to `main`
(and `v*` tags / manual runs). Pull it with:

```bash
docker pull ghcr.io/wilinz/corplink-pure-rs:latest
```

## Keeping up with upstream boringtun

`tunnel/Cargo.toml` pins [wilinz/boringtun](https://github.com/wilinz/boringtun)
at tag `corplink-0.7.1.1`. The fork's `corplink` branch is upstream tag
`boringtun-0.7.1` plus one commit (a caller-configurable handshake identifier,
used here for CorpLink's). To move to a newer upstream release:

```bash
git clone https://github.com/wilinz/boringtun && cd boringtun
git remote add upstream https://github.com/cloudflare/boringtun
git fetch upstream --tags
git rebase boringtun-<new-version>
# check that Tunn::new_with_identifier and NoiseParams still thread the identifier
git tag corplink-<new-version>
git push origin corplink corplink-<new-version>
```

Then bump the tag in `tunnel/Cargo.toml` and run `cargo update -p boringtun`.

## License

MIT (this crate). `boringtun` is BSD-3-Clause, © Cloudflare, Inc.; it is used
from [wilinz/boringtun](https://github.com/wilinz/boringtun), a fork with a
single commit making the handshake identifier caller-configurable.
