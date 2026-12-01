<p align="center">
  <img src="./barbican.png" alt="Barbican logo" width="240">
</p>

# Barbican

A Rust web server and reverse proxy targeting nginx configuration compatibility on
Debian 13 (x86_64/aarch64), with macOS supported for development.

**Pre-alpha.** Barbican serves static HTML over HTTP/1 on configurable loopback
listeners. The minimum static HTTP phase has passed its compatibility checks. The server runs unprivileged on macOS and Linux.

Phase 3 now serves HTTP reverse-proxy locations with numeric upstream
addresses and configurable upstream HTTP/1.0 or HTTP/1.1. The nginx comparison covers prefix replacement, binary POST,
request header overrides, response filtering, duplicate cookies, frontend keep-alive, redirect rewriting, origin error interception and configured gateway error pages. [Configuration example](docs/configuration.md#literal-http-reverse-proxy) ·
[Proxy verification](docs/validation.md#http-reverse-proxy-reference)

Named HTTP upstreams support weighted round robin, `least_conn`, `ip_hash`,
and keyed `hash` with optional consistent placement. Peer settings include
`max_conns`, `down` and `backup` for the supported algorithms. With weights 3:1 both daemons chose the same peer for every request,
and the backup served the next request when the primary stopped listening.
On restoring the primary, both servers resumed traffic according to its
`max_fails` threshold and `fail_timeout` interval. Locations can cap attempts per request
with `proxy_next_upstream_tries`, including attempts to reach a backup.
`proxy_next_upstream` selects which failures and HTTP statuses trigger another
attempt. A POST, PATCH or LOCK already sent requires explicit `non_idempotent`
before Barbican can replay it. `proxy_next_upstream_timeout` bounds the
window for starting another attempt. A named upstream can reuse HTTP/1.1 connections
across locations. The [nginx comparison](docs/validation.md#upstream-persistent-connection-reference) covers idle eviction and connection retirement.
Locations can set separate connect, send and read timeouts for origin traffic.
The blocked-write comparison checks which origin receives a complete upload after a retry.
The proxy now delivers large origin responses progressively. With `proxy_buffering off;`, a client can read an eight-byte prefix while the origin is still preparing the rest. With buffering enabled, both daemons held that prefix and delivered a 64 KiB prefix early. [Buffering comparison](docs/validation.md#origin-response-buffering-reference) [Upstream verification](docs/validation.md#named-upstream-reference) · [Timeout comparison](docs/validation.md#upstream-read-timeout-reference)

`proxy_buffers` now controls how far the proxy can read ahead of a slow client.
With temporary files disabled and the client paused, an origin finished sending
6 MiB with `128 64k` buffers. It had to wait with `4 64k` or `128 4k`.
With an 8 MiB temporary-file limit, both daemons also finished reading the
origin with just four memory buffers. Each client received every byte, including
when the operator sent `-s quit` while the download was paused.
[Read-ahead comparison](docs/validation.md#origin-read-ahead-capacity) · [Temporary-file comparison](docs/validation.md#origin-temporary-file-reference)

Barbican can proxy WebSockets to a configured HTTP/1.1 origin. The [nginx
comparison](docs/validation.md#websocket-upgrade-reference) exchanged
fragmented text, binary frames and ping/pong, then completed the WebSocket
close handshake during `-s quit`. Both servers logged 76,842 tunneled bytes.

Use `map` in the HTTP block to derive upstream headers, including the WebSocket
`Connection` field. Fourteen requests through six maps produced the same
origin headers on both servers. Upstream `hash` can also read a map result
to choose a backend. [Map comparison](docs/validation.md#http-map-reference)

Barbican can use trusted forwarding headers to identify clients. The origin and
combined logs agreed with nginx for IPv4, IPv6 and repeated forwarded-for
fields. [Real IP comparison](docs/validation.md#trusted-client-address-reference)

HTTP listeners accept PROXY protocol v1 and v2 from a load balancer. The
[comparison with nginx](docs/validation.md#http-listener-proxy-protocol) covers
IPv4, IPv6 and per-server trust on persistent connections.

Use `geo` to classify a client network and select a request header or backend
hash key. Fourteen IPv4 and IPv6 cases matched nginx. [Geo comparison](docs/validation.md#http-geo-cidr-reference)

The [conditional return reference](docs/validation.md#conditional-returns) covers server and location rewrite conditions.

## Try it locally

Install the 8-bit PCRE2 development library (10.49 or newer) and pkg-config.
On macOS with Homebrew, use `brew install pcre2 pkgconf`. The
[dependency notes](docs/dependencies.md) include a pinned build for older systems.
From the repository root, validate the example and start the foreground server.

```sh
cargo build --locked --bin barbican
./target/debug/barbican -t -p "$PWD/examples/static" -c nginx.conf
./target/debug/barbican -p "$PWD/examples/static" -c nginx.conf
```

Open [the local site](http://127.0.0.1:18081/) or run
`curl -i http://127.0.0.1:18081/` in a second terminal. The response carries
`Server: Barbican`. Edit [index.html](examples/static/html/index.html) and
refresh to see the change. Press Ctrl-C in the server terminal to stop it.
The [example configuration](examples/static/nginx.conf) also works with nginx.
The gallery serves four NASA Apollo 11 photographs from the local document root.
Open **Pruebas HTTP** and select **Ejecutar pruebas** to inspect live status codes,
media types, received bytes and timings for the page, images, HEAD and a missing file.

To request only the first 32 bytes of the running example, use
`curl -i -H 'Range: bytes=0-31' http://127.0.0.1:18081/`.
The response carries status 206 and a Content-Range header.

## Phase 2 progress

The [Debian static benchmark](benches/README.md#debian-static-http-comparison)
measures complete galleries and the 1 KiB HTTP/1.1 release workload against
nginx at 32, 128 and 256 active connections. With four nginx workers, gallery throughput
reached 98–104% of nginx across the two native runners. For 1 KiB responses
amd64 reached 95–106% and arm64 reached 57–61%. The 90% release target
remains open on arm64. [Raw trials and results](docs/validation.md#final-phase-2-static-comparison)

| Implemented | Verified behavior |
| --- | --- |
| Static HTTP/1 and keep-alive | Bounded concurrent reads and responses, GET and HEAD, fresh file reads |
| Multiple listen endpoints | IPv4 and IPv6 can serve distinct roots on the same port. Each socket selects its own default and named hosts. Reload can add and retire sockets while downloads finish. |
| TCP listen backlog | A live reload resizes the accept queue on the same socket. Compared with nginx on Debian. |
| Virtual hosts, locations and MIME tables | Host and path selection, ordered index files, internal redirects and configured media types compared with nginx |
| Ranges and cache validation | Single and multipart ranges, ETag and date preconditions |
| Static aliases | File and directory targets, numbered and named regex captures, directory redirects, index selection and MIME by URI |
| `try_files` | Ordered file and directory probes, URI and named fallbacks, query variables and status codes |
| `return` | Server and location precedence, status and text responses, redirects with request variables and silent close (444) |
| Custom error pages | Inherited mappings, status overrides, local and named handlers, external redirects and bounded recursive handling |
| Error logs | Severity thresholds, main and per-location files, stderr, inherited destinations and log rotation |
| Combined access logs | Inherited destinations, per-location overrides, multiple files and `off` |
| PID and log rotation | Default and configured PID paths, `-s reopen` and uninterrupted keep-alive during rotation |

The example writes to `examples/static/logs/access.log`. To inspect a request
while it serves the gallery, use the following commands.

```sh
curl -s -o /dev/null 'http://127.0.0.1:18081/?view=gallery'
tail -n 1 examples/static/logs/access.log
```

With identical requests and configuration, 16 combined records matched nginx
1.28.0 byte for byte, including local timestamps and GET/HEAD for a custom
404 document. The built-in 404 page was 149 bytes in Barbican and 153 in
nginx because their HTML footers identify the server. Each logged its wire length. See the [access log configuration](docs/configuration.md#combined-access-logging)
and [verification results](docs/validation.md#combined-access-logs).
After renaming the log, run the following command from the repository root
while the server is running. Subsequent requests go to the reopened path.

```sh
./target/debug/barbican -p "$PWD/examples/static" -c nginx.conf -s reopen
```

Use `-s quit` to finish active downloads before exiting, or `-s stop` for
immediate shutdown. Both commands close the listeners and idle keep-alive sockets.
See the [in-flight download measurements](docs/validation.md#fast-and-graceful-shutdown).
Use `-s reload` to apply edited configuration and includes while existing
downloads finish. If loading fails, the current generation stays in service.
An unprivileged standalone process supports binary replacement via SIGUSR2.
The original process keeps its listeners open while the successor starts.
The successor serves on the same ports while the original process finishes its
downloads. Both servers recovered their original PID after failed exec, invalid
configuration and early successor exit in the [nginx comparison](docs/validation.md#binary-upgrade-reference-behavior).
Linux service supervision uses systemd readiness and reload notifications.
The hardened unit runs as an unprivileged dynamic user and supports optional
socket activation. On binary replacement, systemd keeps the original MainPID
through rollback and adopts the ready successor when the original retires.
Linux root startup also supports `user www-data;`: it binds
the sockets and permanently drops credentials before opening content or logs.
After SIGUSR2, the successor retains the service identity and can accept on the
original low ports.
See the [service setup](packaging/README.md). The [roadmap](docs/roadmap.md) tracks the release gates.

## Build and verify

Rust 1.100.1 is pinned for development. MSRV is 1.98 (tested at 1.98.1), stable
minus two minor versions as of 2026-11-30; advances require an explicit review.
See the [official release history](https://blog.rust-lang.org/releases/).

```sh
cargo build --locked
cargo test --locked --workspace
cargo run -p barbican-cli -- -v
# Explicit syntax/loading check; warnings do not imply serving support:
cargo run -p barbican-cli -- -t -p "$PWD/tests/configs" -c nginx-org/nginx.conf -g "barbican_compat lenient;"
cargo install cargo-deny --version 0.22.2 --locked
cargo install cargo-audit --version 0.23.0 --locked
sh scripts/check.sh
```

CI runs formatting, strict Clippy, tests, release builds, MSRV, license/source/
duplicate checks and RustSec auditing. Local commands use the same gates.

The workspace has 15 crates, including `barbican-control` and `barbican-admin`.
ACME and the administration CLI are required for v1.0, scheduled for phases 4–6.
See the [administration contract](docs/administration.md).

## Configuration parsing

The byte-oriented lexer/parser retains original source bytes and locations,
expands literal/glob includes with cycle/resource checks, and offers -t/-T,
-c/-p/-g, -v/-V and -q. Includes are relative to the main configuration directory,
as nginx resolves them. -T preserves raw file contents, including non-UTF-8 bytes.

Strict -t validates the supported static configuration and rejects unimplemented
semantics. Explicit barbican_compat lenient checks syntax and loading with
warnings. Startup always requires a supported configuration. TLS and the administration CLI are scheduled for later phases.
See [parser scope and limits](docs/configuration.md), [phase 1 status](docs/phase-1-status.md)
and [executed verification](docs/validation.md). No 100% compatibility claim is made.

## Design

- [Roadmap and acceptance gates](docs/roadmap.md)
- [Architecture decisions](docs/adr/README.md)
- [Threat model](docs/security.md)
- [Compatibility matrix](docs/compat-matrix.md)
- [Dependency review](docs/dependencies.md)

Security takes precedence over compatibility and speed. The static implementation
serves files up to 1 MiB with GET and HEAD. It supports single and multipart
byte ranges, ETag and Last-Modified validation, and If-Range using nginx's
default static-file policy. Each listener selects among its own virtual hosts, which can serve a
different document root, index and default MIME type by Host and location.
See the [routing example](docs/configuration.md#static-routing) and the rules
for [loading nginx MIME tables](docs/configuration.md#mime-tables).

Licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
Package names are local only (`publish = false`); crates.io publication is undecided.
On 2026-11-30, the crates.io API reported `barbican` already registered (0.2.4)
and `barbican-server` not found. No name has been reserved or published; the
published name needs owner approval before release.
