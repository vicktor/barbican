<p align="center">
  <img src="./barbican.png" alt="Barbican logo" width="240">
</p>

# Barbican

A Rust web server and reverse proxy targeting nginx configuration compatibility on
Debian 13 (x86_64/aarch64), with macOS supported for development.

**Pre-alpha.** Barbican serves static files and proxies HTTP on configurable loopback listeners. HTTPS supports HTTP/1.1 and HTTP/2. The static server, HTTP reverse proxy and phase 4 certificate lifecycle have passed their acceptance gates on the documented configurations. [Static results](docs/validation.md#phase-2-acceptance) · [Proxy results](docs/validation.md#phase-3-acceptance) · [TLS and ACME results](docs/validation.md#phase-4-acceptance)

Barbican serves HTTP reverse-proxy locations with numeric upstream
addresses or literal Unix sockets and configurable upstream HTTP/1.0 or HTTP/1.1. The nginx comparison covers prefix replacement, binary POST,
request header overrides, response filtering, duplicate cookies, frontend keep-alive, redirect rewriting, origin error interception and configured gateway error pages. [Configuration example](docs/configuration.md#literal-http-reverse-proxy) ·
[Proxy verification](docs/validation.md#http-reverse-proxy-reference)

Barbican serves PHP directly through a local PHP-FPM pool. Use an absolute Unix socket, a numeric loopback TCP address or a named local upstream in `fastcgi_pass`. To reuse a PHP-FPM connection across requests, enable `fastcgi_keep_conn` and configure upstream `keepalive`. The included example runs on port 18083. Tests compare GET, HEAD, binary POST, front-controller routing and HTTP/2 against nginx using the same PHP scripts and pool. [Run the PHP example](docs/configuration.md#serve-php-directly-with-php-fpm) · [Verification](docs/validation.md#direct-php-fpm) · [PHP throughput and latency on macOS](benches/results/2026-12-01-m4-max-php-keepalive.md)

Barbican also connects directly to local uWSGI and SCGI applications. The standard nginx parameter includes, Unix sockets and loopback TCP endpoints passed a differential with nginx, including a real uWSGI Python application. [Application gateway configuration](docs/configuration.md#local-uwsgi-and-scgi-applications)

A running local daemon can install PHP and Laravel virtual hosts with `barbican site new DOMAIN --type php --https off` or `--type laravel`. The Laravel template serves the project’s public directory and routes application requests through its front controller. The command previews the config and enable link, checks that document roots exclude private configuration and state, records the changes in history, reloads the daemon and probes the application. Use `site list` and `site show DOMAIN` to inspect activation on disk. Use `site edit DOMAIN --dry-run` to preview an editor change. Editing, enabling, disabling and removing managed sites support journaled rollback. Certificate issuance and renewal preserve the site’s enable link. [PHP site creation](docs/administration.md#create-a-php-site)

The site CLI also generates HTTP reverse-proxy, Python and permanent redirect configurations. A Python application can receive HTTP and WebSocket traffic over a Unix socket or TCP. [Proxy and redirect sites](docs/administration.md#create-a-proxy-or-redirect-site)

`site new DOMAIN --type static --https off --root DIRECTORY` serves a static site with a seven-day cache lifetime for common assets. It negotiates existing gzip files with the client, including conditional and range requests. [Static site verification](tests/admin/static_site.py)

Use `fastcgi_hide_header X-Powered-By;` in an HTTP, server or location block to omit the PHP version from responses. The same configuration passed with PHP-FPM over Unix sockets and TCP in nginx and Barbican. [PHP-FPM comparison](tests/compat/php_fpm.py)

Preview `barbican secure DOMAIN --only php --dry-run` on a managed PHP, Laravel or WordPress site. It protects scripts under `uploads` URL directories and suppresses the PHP signature while preserving application field filters. [Protect a PHP application](docs/administration.md#protect-a-php-application)

Use `limit_conn_zone` and `limit_conn` to cap active HTTP/1 requests and HTTP/2 streams per client address. A route can share one zone with other sites and apply an additional zone to its own downloads. An upload holds its slot from complete request headers through delivery of the response. Idle keep-alive sockets use no slot. [Connection limits](docs/configuration.md#concurrent-requests-per-client)

The WordPress template serves PHP through the selected pool, blocks XML-RPC and PHP in uploads, and rate-limits the login per client. A real WordPress installation served its homepage and login through Barbican and nginx with the same configuration. [WordPress site](docs/administration.md#create-a-wordpress-site)

A running Barbican daemon can create any of the seven site types with HTTPS in one command. For example, `barbican site new app.example.test --type php --root /srv/app/public --php-fpm /run/php/php-fpm.sock` provisions HTTP-01, redirects HTTP to the canonical hostname and serves the application over HTTP/2. Use `--dry-run` to preview it offline or `--staging` for Let’s Encrypt staging. A local Pebble comparison verified all 14 primary and alias names, renewal, rollback and recovery after interruption. nginx served the same files. [Create an HTTPS site](docs/administration.md#create-an-https-site) · [Phase 5 acceptance](docs/validation.md#phase-5-acceptance)

Use `allow` and `deny` to restrict HTTP content by client IPv4 or IPv6 address. Barbican matched nginx on 17 access decisions and 32 concurrent requests mixing allowed and denied clients. [Address-based access](docs/configuration.md#allow-or-deny-http-clients-by-address)

Use `server_tokens off;` to keep version identifiers out of the built-in Server field and generated page signatures. The `add_header` directive supports literal security headers such as CSP Report-Only, HSTS and Referrer-Policy. The nginx comparison covers inheritance, repeated fields and `always` on errors. [Security response headers](docs/configuration.md#add-security-response-headers)

For a managed site, `barbican secure DOMAIN --only headers --dry-run` previews missing browser security headers. Apply with `--yes`. Use `--undo headers` to remove that measure and preserve later application edits. Use `secure --all` in place of a domain to preview or commit the same measure across managed sites in one transaction. [Apply or undo security headers](docs/administration.md#apply-or-undo-security-headers)

Use `barbican secure DOMAIN --undo --dry-run` to preview removing all managed security measures together. Applying with `--yes` creates one reversible history entry. [Undo managed measures](docs/administration.md#undo-all-managed-security-measures)

Preview HSTS with `barbican secure DOMAIN --only hsts --dry-run`. The first stage advertises five minutes on HTTPS. Later stages and preload require explicit selection. HSTS and browser headers can be removed independently while preserving inherited fields. [Stage HSTS](docs/administration.md#stage-http-strict-transport-security) · [Test your hostname on loopback](docs/validation.md#reproduce-a-public-hostname-on-loopback)

The local TLS comparison uses a private CA and separate TLS 1.2 and 1.3 handshakes. It checks all five managed fields on the HTTPS application and its alias, including a 404, and compares the HTTP redirect and a second tenant with nginx. [Local TLS and header verification](docs/validation.md#phase-6-local-tls-and-header-verification)

Preview a method policy with `barbican secure DOMAIN --only methods --allow-methods GET,HEAD --dry-run`. The guard runs before the application and can be undone independently of browser headers. [Conditional returns](docs/configuration.md#conditional-returns)

The `hide` measure returns 404 for hidden paths and backup files, while allowing normal discovery files under `/.well-known/`. Preview with `barbican secure DOMAIN --only hide --dry-run`. [Private paths](docs/administration.md#hide-private-paths-and-backup-files) · [Debian ARM64 verification](docs/validation.md#debian-13-arm64-cross-check)

Use `barbican secure DOMAIN --only redirect --dry-run` to preview a permanent HTTP 301 to the site's canonical HTTPS name. [Managed HTTPS redirection](docs/administration.md#redirect-http-to-the-canonical-https-site)

Preview `barbican secure DOMAIN --only fs --dry-run` to see which document roots and alias directories allow group or other writes, and which managed ACME keys need service ownership or mode `0600`. On Linux, the supplied sysusers rule provisions a stable UID for the daemon and renewal timer. A private per-site PHP-FPM profile can also protect nested code directories while preserving explicitly listed upload or cache subtrees. External TLS keys stay under their existing custodian. The v3 journal checks filesystem identity before restoring permissions. [Directory permissions and recovery](docs/administration.md#manage-content-directory-permissions)

For a site behind Cloudflare, refresh the private range cache with `barbican secure --update-cloudflare-ips`, then preview `barbican secure DOMAIN --only realip --dry-run`. [Cloudflare client addresses](docs/administration.md#trust-cloudflare-client-addresses)

Use `--staple-file /absolute/status.der` with the TLS measure to serve a verified OCSP response. The strict TLS profile can request client certificates with `--client-ca /absolute/client-ca.pem`. [TLS policy](docs/administration.md#apply-or-undo-a-tls-policy)

Browser security profiles start with report-only CSP. Use `--csp-report-path /csp-reports` to send reports to an application endpoint and `--csp-enforce` to promote the reviewed policy. [Browser policy options](docs/administration.md#select-browser-policy-options)

The default HTTP service rejects CONNECT before routing to an application. Static directories serve a configured index or return 403. Portable site configurations can explicitly set `autoindex off;`.

Use `client_header_timeout` in `http` or `server` to bound the time to receive initial request headers. Virtual hosts sharing a listener must agree on this value.

Preview upload size, read timeout, rate and connection limits with `barbican secure DOMAIN --only limits --dry-run`. [Site admission limits](docs/administration.md#apply-site-admission-limits)

Create a protected static site with `barbican site new DOMAIN --type static --secure intermediate --dry-run`. Review the generated policy and replace `--dry-run` with `--yes` to issue the certificate and activate the site in one recoverable transaction. [Site security profiles](docs/administration.md#apply-a-named-site-profile)

Check the TLS handshake and root response seen by a client with `barbican audit --external https://example.org --json`. [Observe the HTTPS endpoint](docs/administration.md#observe-the-https-endpoint)

Run `barbican audit --all --json --fail-on high` to check the active local configuration, including private-path guards, metrics access, HTTPS redirection, TLS versions and cipher suites, certificate names, dates and issuer signatures, browser permissions, framing, referrer policy, CSP, file permissions and plaintext upstream addresses. [Audit the local configuration](docs/administration.md#audit-the-local-configuration)

Before migrating an nginx installation, run `barbican migrate --from /etc/nginx --json` to see each directive's matrix entry and the first strict compilation blocker with its source location. [Assess an nginx configuration](docs/administration.md#assess-an-nginx-configuration)

The Linux daemon and scheduled renewal service share systemd restrictions on system calls, kernel settings, clock changes and namespace creation. [Packaged units](packaging/README.md)

Protect a site or location with `auth_basic` and a bcrypt `auth_basic_user_file`. Relative password files resolve beside the main configuration. Password rotation takes effect on the next request. The Debian comparison covers HTTP/1.1, HTTP/2 over TLS and a protected proxy upload. [Configuration and supported forms](docs/configuration.md#http-basic-authentication)

On Linux, static sites, HTTP reverse proxies, local PHP-FPM sites and local uwsgi or SCGI applications can opt into Landlock and seccomp with `barbican_sandbox on;`. The kernel restricts outbound TCP to configured upstream ports. For a pathname Unix HTTP, PHP-FPM, uwsgi or SCGI backend, start the backend first. Barbican grants its socket inode on Landlock ABI 9 or later. Buffered proxies use a dedicated temporary directory. The packaged systemd unit supports authenticated `control status` and `control reload` under confinement. Use separate configuration, content and writable runtime directories. [Sandbox setup and limits](docs/security.md#linux-static-sandbox)

Preview managed TLS settings with `barbican secure DOMAIN --only tls --profile intermediate --dry-run`. Modern and strict use TLS 1.3. [TLS policy and undo](docs/administration.md#apply-or-undo-a-tls-policy)

Run `barbican doctor --json` to check the local daemon, listener reachability, managed TLS key ownership against the live service UID, htpasswd permissions and placement, document-root and alias directory modes, certificate expiry, renewal scheduling and pending site recovery. The command reports a stopped service without starting it. [Operational diagnostics](docs/administration.md#check-the-local-installation)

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
window for starting another attempt, measured from the first attempt. A named upstream can reuse HTTP/1.1 connections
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
`Connection` field. Sixteen requests through six maps produced the same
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

Server and location `if` blocks can return a response, including the host-based
HTTPS redirect generated by Certbot. [Conditional return comparison](docs/validation.md#conditional-returns)

Use `set` in server and location blocks to calculate request-local values for
conditions, returns and upstream headers. A `volatile` map tracks later
assignments. [Assignment comparison](docs/validation.md#request-local-rewrite-variables)

Use `rewrite` for internal URI changes or HTTP redirects. Fifteen cases
matched nginx, including paths received by proxied origins after `break` and
`last`. [Rewrite comparison](docs/validation.md#uri-rewrite-flags)


Dedicated TCP and UDP reverse proxies can use a numeric loopback listener and origin, alone or alongside HTTP. Use `ssl_preread on` with an exact `map $ssl_preread_server_name` to select a configured origin without terminating TLS. Stream session limits remain in force across reloads. TCP supports the incoming and outgoing PROXY protocol. Authenticated HTTP/1.1 CONNECT requires a dedicated TLS listener, `auth_basic` and an explicit `barbican_connect_allow IP:PORT` for each loopback destination. [TCP and UDP configuration](docs/configuration.md#relay-tcp-and-udp-on-local-ports) · [Transport status](docs/roadmap.md#phase-7-transport-verification)

The Debian development package includes systemd units, log rotation and a local test site. Both amd64 and arm64 passed reproducible offline builds, installation, HTTP, log rotation and graceful stop. Each package build checks that the executable depends only on glibc at runtime and produces a CycloneDX inventory. [Debian packages and verification](packaging/README.md#build-and-test-a-debian-package)

## TLS and certificates

Phase 4 is complete. Native ACME issued, renewed and revoked against Let’s Encrypt staging in GitHub Actions. A native renewal also replaced a certificate imported from a real Certbot installation. [Acceptance evidence](docs/validation.md#phase-4-acceptance)

A dedicated loopback listener serves HTTPS with `listen 127.0.0.1:18443 ssl;`.
Place one `ssl_certificate` and one `ssl_certificate_key` in the same server
with absolute PEM paths readable by the service account. Strict `-t` checks
the pair. TLS 1.2 and 1.3 negotiate HTTP/1.1 in the [nginx comparison](tests/compat/tls_http.py).

Multiple virtual servers can share a TLS socket. Specify `ssl` on each declaration. SNI selects the certificate, and the HTTP Host selects the content. The [paired comparison](tests/compat/tls_sni.py) checks exact names, wildcards, unknown names and the explicit default.

Set `ssl_protocols TLSv1.3;` in `http` or the default server to require TLS 1.3. The default permits TLS 1.2 and 1.3. The [protocol comparison](tests/compat/tls_protocols.py) checks negotiation with and without SNI.

For TLS 1.2, `ssl_ciphers` accepts explicit ECDHE-ECDSA and ECDHE-RSA suites using AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305. Set `ssl_prefer_server_ciphers on;` to use the configured order. Both directives inherit from `http` and can be overridden per SNI server. [Cipher comparison](tests/compat/tls_ciphers.py)

Barbican accepts `ssl_dhparam FILE;` in `http` and `server` and emits a notice. The supported ECDHE suites do not use that file. The TLS comparison covers Certbot’s parameter file and checks the different result for a missing file. [nginx comparison](tests/compat/tls_ciphers.py)

After renewing a certificate, use `-s reload` to publish the new pair. Both servers finished a 1 MiB download over the old connection, and both retained the last valid certificate when a later reload supplied a mismatched key. [Rotation test](tests/compat/tls_reload.py)

Enable `http2 on;` in a TLS virtual server to offer HTTP/2 and HTTP/1.1 over ALPN. The frontend shares the existing host routing, static handler, proxy and combined logger. The nginx comparison covers multiplexing and graceful reload. [HTTP/2 comparison](tests/compat/tls_h2.py)


Barbican supports `ssl_session_tickets` and `ssl_session_timeout`. The nginx comparison verified immediate reuse and expiration on TLS 1.2 and 1.3. Keys are generated per TLS virtual server and replaced on reload. With tickets disabled and no session cache, neither server resumed. nginx can still send an unusable TLS 1.3 ticket in this mode. [Session comparison](tests/compat/tls_sessions.py)

`ssl_session_cache shared:sites:1m;` enables a bounded cache shared across listeners in the active generation. TLS 1.2 and TLS 1.3 both resumed with stateless tickets disabled. For stateful TLS 1.3 tickets rustls advertises a 24-hour hint, while Barbican enforces the configured expiry on the server. [Stateful session test](tests/compat/tls_sessions.py)

Certbot 5.10.0 issued and renewed a certificate using its webroot plugin against local Pebble with Barbican serving the challenges. The same Certbot client revoked the renewed certificate. [ACME integration test](tests/acme/certbot_webroot.py) Certbot also passed issuance, forced renewal and revocation on Let’s Encrypt staging through an existing nginx webroot. [Public staging result](docs/validation.md#public-http-01-staging-reference)

Certbot can also authenticate through `certonly --nginx` against the running daemon. Issuance, forced renewal and revocation passed against local Pebble. [Certbot adapter](docs/administration.md#using-certbots-nginx-authenticator)

For `certbot --nginx` installation, use the packaged [TLS template](packaging/certbot/options-ssl-nginx.conf). The full installer and forced renewal served the expected leaves over TLS and passed both Barbican and nginx configuration checks. [Installer setup](docs/administration.md#installing-https-with-certbot)

Use `barbican history --json` to list configuration transaction identifiers and states. A fresh installation returns `[]`. [Administration commands](docs/administration.md)

The native ACME library can restore accounts after restart. Two separate local CAs accepted signed orders with the original keys, including after an interrupted registration. [Account recovery test](tests/acme/native_account.py) Its standalone HTTP-01 responder has issued two-name certificates with ECDSA P-256, RSA-2048 and RSA-3072. Pebble confirmed revocation of all three. [Native lifecycle test](tests/acme/native_lifecycle.py) The library also reads the CA renewal window and links replacement orders to the previous certificate. [Renewal test](tests/acme/native_renewal.py) Standalone TLS-ALPN-01 also passed two-name issuance against Pebble.

Inspect the public certificates referenced by a configuration with `barbican cert list -c FILE` and `barbican cert show DOMAIN -c FILE --json`. These commands work offline, including with a service account that cannot read the private key. [Inventory comparison](tests/acme/cert_inventory.py)

The administration library can now commit and recover multi-file configuration changes using the approved history format. Tests interrupt both an apply and an explicit rollback, restore file contents and link targets, and reject concurrent writers and unrelated edits. If the restored files fail verification, the journal reinstalls and rechecks the last committed version. [Transaction tests](crates/barbican-admin/src/journal_tests.rs) The packaged service exposes `barbican control status` and `barbican control reload --json` over its Unix socket. Replies identify the generation actually serving HTTP. [Control integration test](tests/admin/control.py)

The shared ACME client can also use an existing HTTP server. A local Pebble test registered challenges on a running Barbican listener, completed issuance, renewal and revocation, and checked that both token files were removed. [Existing-listener test](tests/acme/published_http.py) This client completed the same cycle with Let’s Encrypt staging through a shared nginx server. [Native staging result](docs/validation.md#native-public-staging-lifecycle) Offline DNS-01 testing also covers a wildcard and its base domain in the same order. [DNS-01 comparison](tests/acme/native_dns.py) The Cloudflare DNS adapter passed an offline test with an existing TXT at the challenge name and a lost API response. [Provider integration test](tests/acme/cloudflare_dns.py)

With the control socket enabled, the ACME client can serve HTTP-01 challenges directly from a running Barbican instance. A local Pebble test issued, renewed and revoked a certificate on a listener shared by two sites. Only the requested host served the proof, and its normal route resumed when the client disconnected. [Virtual host isolation test](tests/acme/daemon_http.py)

For mutual TLS, configure `ssl_client_certificate` and `ssl_verify_client on;` or `optional`. Additional issuers can be trusted through `ssl_trusted_certificate`. Protected virtual hosts check the negotiated identity on each request. [nginx comparison](tests/compat/tls_clients.py)


The native CLI supports `cert issue`, `cert renew`, `cert revoke` and `cert import --from-certbot`. A macOS integration test imported an actual Certbot lineage, renewed it through Barbican and retrieved the replacement leaf over TLS. The original Certbot files remained byte-identical. [Certificate administration](docs/administration.md#managed-certificate-deployment) · [Integration test](tests/acme/managed_certificates.py)

The [manual public staging check](.github/workflows/acme-staging.yml) runs native issuance, linked renewal and revocation on GitHub Actions. Supply a dedicated hostname and serve each challenge artifact’s `value` at `/.well-known/acme-challenge/<publish>` until the run completes, then remove the files.

OCSP stapling supports signed DER files and automatic refresh from the certificate’s HTTP responder. Both modes were compared with nginx over TLS 1.2 and TLS 1.3. [OCSP test](tests/compat/tls_ocsp.py)

A first `cert issue` can run with the daemon stopped. The CLI serves HTTP-01 on port 80, checks the installed certificate through a temporary HTTPS listener and leaves the service stopped. [Offline issuance test](tests/acme/offline_issue.py)

`cert list` and `cert show` display the saved renewal time for the installed leaf and identify the expiry fallback when a matching schedule is unavailable. [Certificate administration](docs/administration.md)

For a CA requiring external account binding, supply `--eab-kid ID --eab-key-file PATH` on first issuance. To import a Certbot lineage with EAB, also specify the exact issuer with `--ca DIRECTORY`. Pebble required a valid HS256 binding and accepted a subsequent renewal after the registration credential had been removed. [EAB integration test](tests/acme/external_account.py)


Set `barbican_acme on;` to renew managed certificates in the running daemon. Linux installations can use the twice-daily randomized systemd timer. Both honor the CA renewal window and check which scheduler owns renewal before placing an order. [Scheduling](docs/administration.md#automatic-renewal)

Use `barbican rollback ID --dry-run` to inspect the paths a certificate deployment would restore. Applying the rollback checks the configuration, reloads the daemon and probes the restored site. [Rollback commands](docs/administration.md#restoring-a-deployment)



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

The Debian 13 arm64 package improved 1 KiB GET throughput by 0.9%, 1.5% and 0.9% at 32, 128 and 256 clients against the previous package. It served 98,658–114,453 requests/s, reaching 57.6–62.0% of nginx with four workers. A separate experiment reduced the median wait for a published file response from 65 to 45.5 µs at 256 clients, at a cost of 7.7% of throughput. The 90% throughput target and the wake-up optimization remain open. [Paired package measurements](docs/validation.md#arm64-static-delivery-admission-and-keep-alive)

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
downloads finish. A connection accepted just before reload can complete its
first request under the previous configuration, within the header deadline.
If loading fails, the current generation stays in service.
The Debian release check holds eight 1 MiB downloads open during reload and verifies every byte after a fresh connection sees the new document root. [Packaged reload test](docs/validation.md#graceful-reload-of-the-installed-debian-package)

An unprivileged standalone process supports binary replacement via SIGUSR2.
The original process keeps its listeners open while the successor starts.
The successor serves on the same ports while the original process finishes its
downloads. Both servers recovered their original PID after failed exec, invalid
configuration and early successor exit in the [nginx comparison](docs/validation.md#binary-upgrade-reference-behavior).
Linux service supervision uses systemd readiness and reload notifications.
The hardened unit runs as an unprivileged dynamic user and supports optional
socket activation. On binary replacement, systemd keeps the original MainPID
through rollback and adopts the ready successor when the original retires.
When started directly on Linux, the daemon disables process dumps and sets
`no_new_privs` before loading the configuration. The replacement process reapplies
the dump protection after exec.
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
Native certificate administration is available. The site CLI and security administration commands are scheduled for phases 5 and 6.
See the [administration contract](docs/administration.md).

## Configuration parsing

The byte-oriented lexer/parser retains original source bytes and locations,
expands literal/glob includes with cycle/resource checks, and offers -t/-T,
-c/-p/-g, -v/-V and -q. Includes are relative to the main configuration directory,
as nginx resolves them. -T preserves raw file contents, including non-UTF-8 bytes.

Strict -t validates the supported static configuration and rejects unimplemented
semantics. Explicit barbican_compat lenient checks syntax and loading with
warnings. Startup always requires a supported configuration. The compatibility matrix records the TLS and HTTP directives that passed differential tests.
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
