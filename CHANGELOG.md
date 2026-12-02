# Changelog

## Phase 7 transport

- Serve dedicated TCP and UDP listeners, preserve active connections across reloads, route TLS by SNI, and apply per-address access rules and session limits. TCP listeners accept PROXY v1/v2 and can send v1 upstream.
- Offer authenticated HTTP/1.1 CONNECT on a dedicated TLS socket for explicitly configured numeric loopback endpoints.

## Unreleased

### Phase 0

- Establish the 13-crate workspace, pinned development toolchain and MSRV policy.
- Add strict formatting/lint/test/release and supply-chain CI gates.
- Record runtime, crypto, regex and process decisions and the initial threat model.
- Refuse server startup until a serving implementation exists.
- Confirm MIT OR Apache-2.0 licensing; keep all packages unpublished.

### Revised phase 0 scope

- Add barbican-control and barbican-admin boundaries (15 crates total).
- Move ACME, Cloudflare DNS-01, cert commands and renewal into v1.0 / phase 4.
- Record the transactional administration contract and expanded threat model.
- Retain ADRs 001–004; add ADR 005 for the administration/control boundaries.

### Phase 1

- Add a byte-preserving nginx lexer, recursive AST parser and original source spans.
- Expand relative/literal/glob includes with canonical cycle checks and bounded
  bytes, tokens, nesting, file reads and total expanded directives.
- Add strict -t and raw -T output, prefix/config/global options and explicit
  lenient warnings. Unimplemented serving, signals and admin commands fail clearly.
- Generate compatibility metadata from code, without claiming nginx serving semantics.
- Add eight portable deployment cases and original nginx/Debian/Certbot source fixtures.
- Add property, process and nginx differential tests plus three bounded fuzz targets
  with committed seeds and scheduled smoke CI.
- Load includes from global options and process nested files in source order.
- Match wildcard filenames as bytes with a shared directory-scan budget.
- Match reference locations for token boundaries, incomplete input and invalid
  worker directive headers. Preserve original bytes in dump headers.
- Use explicit lenient mode for the phase 1 corpus gate and check the separate
  strict result for each configuration, as confirmed by the owner.
- Pass the agreed corpus and source-location gates and complete a 3,601-second
  parser fuzz campaign. See docs/phase-1-status.md.

### Phase 2 — minimum static HTTP

- Complete the differential and measurement gate for the documented static
  configuration. Publish paired native Debian gallery and 1 KiB trials. The
  90% release throughput target remains open on arm64.
- Replace a standalone or systemd-supervised binary using SIGUSR2, retaining
  the bound sockets and the old generation until graceful takeover. Preserve
  dropped Linux credentials across exec and restore the old PID on failure.
- Serve generated HTML for static lookup errors and record transmitted bytes
  in combined logs, including zero response body bytes for HEAD.

- Serve multiple numeric loopback addresses with per-socket virtual hosts and transactional listener-set reload.

- Group busy Linux arm64 reads by request key while keeping distinct files concurrent.
- Serve ordered literal directory indexes and reselect the matching location.
- Apply explicit TCP listen backlogs at startup and on live reload.
- Improved concurrent full static GET throughput on Linux x86-64 by giving ready
  clients one scheduling turn to share a pending disk read before lookup.
- Publish native Debian amd64 and arm64 gallery and 1 KiB throughput trials.
  The sustained 1 KiB comparison remains below the 90% nginx target.

- Route daemon and static request error logs by scope and severity. Reopen
  regular-file error destinations on USR1 and send packaged service notices to the journal.

- Route special responses through configured `error_page` documents, named handlers
  and external redirects. Support bounded `recursive_error_pages`.

- Serve unconditional `return` responses and redirects and log silent 444 closes.

- Resolve `try_files` candidates and fallback statuses, URIs and named locations.

- Redirect slashless directories to their public URI with a trailing slash.

- Serve literal alias paths beneath pinned directories in static locations,
  including numbered and named captures in regex aliases.

- Bind a loopback socket and permanently drop to an explicit Linux service
  account before opening content, logs or PID files.

- Supply a hardened dynamic-user systemd service with readiness and reload
  notifications, graceful stop and optional single-listener socket activation.

- Apply static configuration reloads on HUP and retain the active generation
  on failure. Support positive `listen sndbuf` sizes for backpressured sockets.

- Implement fast stop and graceful quit for the foreground static server.

- Support main-context `pid` and `-s reopen` (SIGUSR1). Reopen access logs for
  append during rotation and retain the previous file if a destination fails.

- Reuse HTTP/1 connections for up to 1,000 validated requests, with a 15-second
  idle timeout and bounded response and filesystem concurrency.
- Compare the gallery on persistent connections with single-worker and
  automatic-worker nginx under both active and mixed idle/active loads.

- Serve local static files with Tokio and Hyper through the normal CLI.
- Add strict compilation of the single-server loopback configuration, safe
  descriptor-relative file reads, GET/HEAD, index files and basic MIME types.
- Include a runnable local HTML example and an HTTP differential against nginx.

- Serve single and multipart byte ranges and evaluate static HTTP preconditions
  with nginx-default ETag and Last-Modified validators. HEAD and 304 responses
  use descriptor metadata, and partial GETs read only the selected intervals.

- Route by Host and normalized path on one listener, including wildcard names,
  exact and nested prefix locations, ordered PCRE2 patterns and index redirects.
- Load nginx MIME tables at HTTP, server and location scope, including empty
  overrides and mappings used by index redirects and byte-range responses.
- Write file-based combined access logs with the original request, local time,
  escaped fields and measured body bytes, observing the final location's policy.

### Phase 3 — HTTP reverse proxy

- Proxy to numeric HTTP origins and named groups with configurable upstream
  HTTP version, request and response headers, URI mapping and error handling.
- Support weighted round robin, least connections, IP and key hashing,
  consistent placement, passive failure accounting, retry budgets and
  upstream keep-alive. Apply connect, read and send deadlines.
- Stream origin responses with bounded read-ahead and private temporary
  files. Relay negotiated WebSocket connections through graceful shutdown.
- Accept PROXY v1/v2 connection metadata and trusted real IP headers.
  Resolve request-local assignments, maps and CIDR geo classifications.
- Evaluate ordered conditional returns and bounded PCRE2 URI rewrites.
  Publish the [phase 3 acceptance results](docs/validation.md#phase-3-acceptance).


### Phase 4 — TLS and certificates

- Serve TLS 1.2 and 1.3, select certificates by SNI, negotiate HTTP/2 per virtual server, and support client certificates, bounded session caches, tickets and verified OCSP stapling.
- Issue, inspect, renew, revoke and import certificates with the native CLI. Support HTTP-01, TLS-ALPN-01, Cloudflare DNS-01, ARI and external account binding.
- Deploy certificates through the authenticated control socket, validate the running leaf, and roll back failed deployments. Bootstrap a stopped daemon with a temporary HTTP-01 listener and verify the resulting local site.
- Import Certbot webroot and nginx lineages without changing their source. Supply a portable TLS profile for Certbot’s nginx installer. Schedule native renewals through the daemon or the packaged timer.
- Verify public staging issuance, linked replacement and both revocations in GitHub Actions. [Phase 4 acceptance](docs/validation.md#phase-4-acceptance)

### Phase 5 — application protocols and sites

- Add opt-in FastCGI keepalive for named single-peer local PHP-FPM upstreams, with bounded idle sockets and no request replay. [Configuration](docs/configuration.md#serve-php-directly-with-php-fpm)
- Serve local PHP-FPM pools over FastCGI using Unix sockets or loopback TCP, with Debian PHP parameters, PATH_INFO and front-controller routing. [Example](docs/configuration.md#serve-php-directly-with-php-fpm) · [nginx comparison](docs/validation.md#direct-php-fpm)
- Serve local uwsgi and SCGI applications. Generate all seven supported site types and manage them through journaled edits, activation and removal.
- Provision HTTPS sites in one command with a recoverable v2 history record, HTTP/2, canonical HTTP redirects and pinned health checks. Read existing v1 records. [Phase 5 acceptance](docs/validation.md#phase-5-acceptance)
