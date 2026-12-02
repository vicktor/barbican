# Architecture decisions

| ADR | Decision |
| --- | --- |
| [001](001-runtime.md) | tokio + hyper 1.x as the baseline; benchmark before replacing it |
| [002](002-cryptography.md) | rustls + aws-lc-rs; FIPS is a separate validated build |
| [003](003-regex.md) | PCRE2 for semantic fidelity; no automatic regex substitution yet |
| [004](004-process-model.md) | One multithreaded process, systemd supervision, generation-based reload |
| [005](005-administration-boundaries.md) | Separate admin/control/shared ACME libraries; preserve source bytes; defer persistent formats |
| [006](006-static-file-access.md) | Resolve static files relative to an open document root through safe Unix APIs |
| [007](007-pending-static-gets.md) | Share queued full static GETs before opening the file |
| [008](008-static-routing.md) | Compile virtual hosts and locations for one socket and match within the bounded file pool |
| [009](009-shared-read-scheduling.md) | Schedule overlapping full static GETs within the existing freshness and concurrency bounds |
| [010](010-listener-sets.md) | Publish all listening sockets and their per-address routes as one generation |
| [011](011-binary-handoff.md) | Transfer listening descriptors and confirm readiness through a private socket pair |
| [012](012-upstream-connection-reuse.md) | Cache idle HTTP connections in their named upstream group and serving generation |
| [013](013-origin-io-deadlines.md) | Apply origin socket timers independently of frontend response deadlines |
| [014](014-origin-response-streaming.md) | Keep active upstream sockets and peer reservations with streamed response bodies |
| [015](015-buffered-origin-read-ahead.md) | Bound buffered read-ahead by configured count and byte size |
| [016](016-origin-temporary-files.md) | Spill blocked origin responses to private, size-limited files |
| [017](017-websocket-handoff.md) | Hand negotiated WebSocket connections to a bounded duplex relay |
| [018](018-forwarded-client-identity.md) | Keep forwarded client identity within an HTTP request |
| [019](019-http-proxy-preamble.md) | Read load balancer metadata at connection acceptance |
| [020](020-request-rewrite-variables.md) | Evaluate assignments in request-local rewrite order |
| [021](021-uri-rewrite-dispatch.md) | Distinguish location selection from URI internal redirects |
| [022](022-persistent-administration-formats.md) | Store transaction snapshots and per-CA ACME accounts in separate versioned records |
| [023](023-local-administration-control.md) | Authenticate local administration requests and acknowledge the active generation |
| [024](024-http-challenge-leases.md) | Serve HTTP-01 proofs within configured virtual hosts for the lifetime of an authenticated local connection |
| [025](025-native-renewal-profiles.md) | Store native renewal policy and import a stable Certbot revision |
| [026](026-renewal-scheduling.md) | Coordinate the daemon and timer using the active generation |
| [027](027-ocsp-stapling.md) | Authenticate issuer and delegated OCSP responses and refresh them outside the handshake |
| [028](028-local-php-fpm.md) | Serve PHP through a bounded local FastCGI responder connection |
| [029](029-fastcgi-keepalive.md) | Reuse local FastCGI connections in a named upstream |
| [030](030-local-application-gateways.md) | Serve bounded uwsgi and SCGI requests over local sockets |
| [031](031-request-rate-zones.md) | Share bounded per-client request rate state across listeners and reloads |
| [032](032-staged-site-transactions.md) | Recover HTTP-01 site provisioning under one history ID |
| [033](033-managed-security-measures.md) | Undo an individual site security measure using feature-specific comments |
| [034](034-shared-header-inheritance.md) | Share inherited response headers between browser policy and HSTS |
| [035](035-permission-transactions.md) | Bind permission transactions and rollback to filesystem identity |
| [036](036-concurrent-request-zones.md) | Hold per-client request slots through frontend delivery |
| [037](037-php-pool-write-subtrees.md) | Declare PHP pool write subtrees in a private per-site profile |
| [038](038-http-basic-authentication.md) | Verify bcrypt htpasswd entries outside the routing and file-read workers |
| [039](039-linux-static-sandbox.md) | Install Landlock and seccomp before serving static sites on Linux |
| [040](040-sandbox-tcp-php-pools.md) | Grant configured TCP pool ports to confined PHP frontends |
| [041](041-sandbox-tcp-http-proxy.md) | Confine TCP HTTP upstreams and response spooling |
| [042](042-sandbox-unix-php-pools.md) | Pin the PHP-FPM Unix socket inode in the Linux sandbox |
| [043](043-sandbox-systemd-control.md) | Prepare systemd control descriptors before installing the daemon sandbox |
| [044](044-cloudflare-edge-cache.md) | Validate and cache Cloudflare edge ranges before applying per-site trust |
| [047](047-stream-listeners.md) | Share TCP listener ownership and process lifecycle across HTTP and stream |
| [048](048-direct-http-origin-dispatch.md) | Prepare HTTP origin requests without a filesystem worker when routing cannot redirect |
| [049](049-coalesced-static-worker-delivery.md) | Deliver coalesced static GETs directly from the bounded file worker on Linux arm64 |
| [050](050-static-connection-scheduling.md) | Poll three Linux arm64 static connections per Tokio task |

Phases 0–1 established the baseline. The first phase 2 listener uses Tokio,
Hyper and descriptor-relative file access.
