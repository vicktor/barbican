# Delivery roadmap

The product target is one Linux binary accepting nginx configuration without
rewrites. Syntax and directive semantics are separate contracts. A directive is
supported only after differential tests; ignored directives require notice;
unsupported directives require errors, except explicit barbican_compat lenient.

| Phase | Scope | Acceptance gate |
| --- | --- | --- |
| 0 | Workspace, CI, pinned MSRV, ADRs 001–004, threat model | Foundation CI gates pass |
| 1 | nginx lexer/parser, source positions, includes, -t/-T, representative corpus | Unmodified corpus passes explicit lenient -t for syntax/loading, default -t rejects unsupported semantics, nginx syntax error file/line parity, one hour parser fuzzing |
| 2 | Static HTTP, host/location selection, MIME/ranges/conditionals, logs, signals, reload, systemd, privileges | Differential semantics and documented static benchmark |
| 3 | HTTP proxy, upstream algorithms, WebSockets, real IP, PROXY protocol, rewrite/if/set/map/geo | Differential coverage for claimed support |
| 4 — complete | TLS, control socket, admin transactions/history, shared ACME, Cloudflare DNS-01, cert CLI and renewal timer | Issue/renew/revoke against staging and offline Pebble; import real Certbot renewal state |
| 5 — complete | FastCGI, uwsgi, SCGI and site CLI with all seven templates and automatic HTTPS | Applications end to end; each site type works with HTTPS in one command; generated configs pass nginx -t |
| 6 | Limits, auth, sandbox, migration, secure/audit/doctor | Maximum local audit score; undo restores original bytes; public A+ deferred by owner |
| 7 — locally verified | TCP/UDP stream, ssl_preread, authenticated destination-restricted CONNECT | No open forward proxy; protocol tests |
| 8 — in progress | Debian packaging, SBOM, reproducibility, migration docs, benchmarks | Measured release gates on both Linux architectures |
| Later | HTTP/3, caching, proxy-wasm, reverse tunnel, active health checks, additional DNS providers and wizard | Separate ADRs and acceptance tests |

### Phase 2 acceptance

Static serving, persistent connections, name and location selection, configured
MIME tables, ranges, conditional requests, combined access logging, PID files
and log rotation via `-s reopen` have executable comparisons against nginx.
Fast and graceful shutdown have download and idle-connection comparisons.
Graceful reload preserves in-flight downloads and the first request on an already
accepted connection. It replaces a listener and retains
the active configuration on parse, log-open and bind errors in nginx comparisons.
The systemd units support readiness, supervised reloads and optional socket
activation with an unprivileged service account. The Linux root-start path drops to the configured account before serving.
Literal and capture-based aliases have differential coverage. Terminal `return` responses cover bodies, redirects and 444. Custom error pages cover local and named targets, external redirects, status
overrides and bounded recursion. `error_log` has differential coverage for file and stderr routing, severity thresholds, internal redirects and rotation. File and directory
probes, status fallbacks, URI redirects and named locations have `try_files` comparisons.
The native Debian comparison and differential suites complete the phase 2 gate
for the [documented minimum static server](validation.md#phase-2-acceptance).
On the final paired run the gallery reached 98–104% of nginx across both
architectures. The 1 KiB release threshold passed on amd64 and failed on arm64.
[Results and release limits](validation.md#final-phase-2-static-comparison)

Explicit TCP backlogs have startup and live-reload differential coverage.
Ordered literal index lists, inheritance and index redirects have nginx
comparisons. Per-socket Host selection, listener-set reload and bind-failure
rollback passed the macOS and Debian comparisons. Unprivileged standalone SIGUSR2 replacement passed the nginx comparison on two ports, including PID recovery and draining the original process. The Debian root-start comparison also passed with two privileged ports and permanent credential reduction across exec. The packaged systemd unit passed takeover, rollback and successor reload with both direct and activated listeners.

### Phase 3 acceptance

The HTTP/1 reverse proxy passed the [phase 3 compatibility gate](validation.md#phase-3-acceptance) for the documented forms.

A macOS integration check served two loopback ports in one Barbican process and forwarded GET and POST to a PHP-FPM application through a local nginx HTTP origin. Phase 5 adds a direct path to PHP-FPM. [Two-port configuration](configuration.md#proxy-a-php-site-on-two-ports)

Literal numeric HTTP `proxy_pass` works from the CLI through the compiled
location table. The differential observes the origin and the client for URI
mapping, binary uploads, duplicate cookies, origin 404 and unavailable origin
502. Simultaneous GETs to the same URI retain their own forwarded headers. The
origin also sees the configured HTTP/1.0 or HTTP/1.1 version across inherited
and overridden http, server and location settings. Response field filtering
has differential coverage for independent hide/pass lists, precedence,
duplicate cookies and forwarding the origin Server and Date. Request header
overrides cover inheritance, repeated fields, suppression, the original Host,
the peer address and the forwarded-for chain. Origin status interception
and local gateway error pages have HTTP differential coverage. Default and
literal proxy redirect rewriting have paired Location and Refresh checks. Named HTTP upstreams now match the nginx sequence for weighted peers and
fall back to a backup after refusal, with one shared pool across locations.
Weighted least-connections selection and per-peer connection caps have
differential coverage with live, partially delivered responses. IP affinity
matches nginx over IPv4 and IPv6, including fallback from a capped peer.
Key hashing and consistent placement matched the backend selected by nginx
for every request in the same-port comparison. Passive failure tracking has
paired refusal, restart and timed readmission tests for single and multi-peer groups. The per-request
attempt limit matched nginx across 30 primary and backup routes. Retry policies
have paired origin traces for six methods, seven HTTP statuses, upstream
disconnects, invalid response headers and a primary that withholds its body.
A three-origin comparison verifies that the retry window starts at the first
attempt and preserves the response from an attempt already in progress. Measured origin timestamps distinguish a cumulative deadline from a single delayed attempt.
Named upstreams now reuse HTTP connections across locations. Both daemons
matched on idle cache eviction, request count, age, idle timeout, and an
active exchange alongside a full cache. [Connection comparison](validation.md#upstream-persistent-connection-reference)
[Supported forms and limits](configuration.md#literal-http-reverse-proxy)

Origin read timeouts cover header completion, body progress, failover,
incomplete transfers and response waits beyond 15 seconds. [Timeout comparison](validation.md#upstream-read-timeout-reference)

The TCP connect deadline and failover policy matched nginx in a Debian
network with an unassigned test address and a live backup. [Connect timeout comparison](validation.md#upstream-connect-timeouts)

Origin write deadlines have a Debian comparison for stalled and progressing
uploads, inheritance, and complete request bodies on retry. [Send timeout comparison](validation.md#upstream-send-timeouts)

Both daemons passed the [response buffering comparison](validation.md#origin-response-buffering-reference) for inherited settings, origin overrides, early delivery and complete multi-megabyte responses. Configured read-ahead count, buffer size, inheritance and unbuffered delivery also passed a [paused-client comparison](validation.md#origin-read-ahead-capacity). The [disk-backed comparison](validation.md#origin-temporary-file-reference) covers default, disabled and size-limited temporary files, hashed directory levels, location-specific warning logs, client cancellation and graceful shutdown.

HTTP/1.1 WebSocket tunnels passed the [paired comparison](validation.md#websocket-upgrade-reference) for handshake and rejection, cached-origin upgrade, bidirectional frames, upstream occupancy, idle timeout, byte accounting and graceful shutdown.

HTTP maps now supply upstream request headers. The [paired map comparison](validation.md#http-map-reference) covers exact, wildcard and regex selection, includes, captures, chaining and empty fields. Invalid map and geo rows retain their source location and omit row keys and values from diagnostics. The WebSocket comparison also uses a mapped Connection header. Both upstream hash algorithms accept map-derived key fragments and match the reference peer for each tested request.

Numeric trust lists, header selection and recursive real IP lookup passed the [paired comparison](validation.md#trusted-client-address-reference) for effective client identity, original peer and combined logs. HTTP listeners support PROXY protocol v1/v2 metadata and per-virtual-server trust on persistent connections. Both daemons passed the [load balancer comparison](validation.md#http-listener-proxy-protocol).

CIDR geo variables now classify IPv4 and IPv6 addresses for proxy headers, maps and upstream hash keys. Both daemons passed the [geo comparison](validation.md#http-geo-cidr-reference).

Server and location `if` blocks containing a single `return` support truth, equality and inequality. The [paired comparison](validation.md#conditional-returns) covers Certbot-style redirection, declaration order and internal dispatch.

Request-local `set` assignments now run in declaration order with conditional returns. Maps retain evaluated values across assignments unless declared volatile. The [paired set comparison](validation.md#request-local-rewrite-variables) covers proxy and static-only configurations, internal redirects and concurrent callers.

Bounded PCRE2 URI rewrites now support continuation, `last`, `break`, `redirect` and `permanent`. The [paired rewrite comparison](validation.md#uri-rewrite-flags) checks file selection, generated status and Location, query ordering, proxy targets and cyclic dispatch.

### Phase 4 acceptance

Completed on 2026-12-01. The public staging workflow issued a leaf, renewed it through a linked order and revoked both certificates. The offline gate used Pebble, a real Certbot lineage and a running Barbican listener to verify that migration preserved the source and that native renewal changed the served certificate. [Phase 4 verification record](validation.md#phase-4-acceptance)

### Phase 4 implementation status

The owner approved both persistent formats for history and ACME accounts.
[Storage decision](adr/022-persistent-administration-formats.md) · [Administration contract](administration.md#phase-4-storage-and-control-review)


Dedicated TLS loopback listeners now pass the nginx 1.28.0 comparison for certificate/key pairing, TLS 1.2 and 1.3, HTTP/1.1 ALPN, persistent requests, HTTPS redirects and the scheme variable.

Both daemons matched on the peer certificate and response body for all 16 SNI/Host combinations, including a non-first default server and wildcard names.

The symlinked certificate rotation comparison verified successful HUP, delivery of a held 1 MiB TLS response, and retention of the previous certificate and PID after an invalid reload.

The `ssl_protocols` comparison passed 18 handshakes across HTTP-level inheritance and default-server overrides. Older TLS versions are rejected by Barbican at config-test time.

Certbot 5.10.0 completed issuance, forced renewal and revocation against Pebble 2.10.3, with two distinct HTTP-01 challenges served by Barbican and a real symlinked Certbot lineage. Native CLI migration and renewal are covered by the acceptance test below.

The first implemented administration command, `history`, reads approved v1 manifests without opening snapshot contents. Its CLI tests cover JSON output, missing stores, incompatible records and symlinks.

The cipher comparison passed 18 TLS handshakes across ECDSA and RSA keys with per-SNI TLS 1.2 suite selection, client/server ordering, refusal without a common suite, and independent TLS 1.3 negotiation.

The native ACME library registers and restores P-256 accounts from private v1 metadata and separate PKCS#8 keys. Two local Pebble authorities accepted signed orders after fresh registration, restart and recovery from missing registration metadata.

The native library now completes standalone HTTP-01 issuance for multiple names and account-signed revocation. Pebble confirmed three distinct key sizes/algorithms, a valid certificate for each name, and revocation reason 4.

The native ACME library queried real ARI windows, selected an in-window renewal time, used a 30-day expiry fallback for an inverted window, skipped ARI for an expired leaf, and renewed with a fresh key. Pebble recorded the new order as a replacement. [Renewal comparison](../tests/acme/native_renewal.py)

The standalone TLS-ALPN-01 listener now presents an ephemeral challenge certificate for each active DNS name, only when the client offers the validation protocol. Real Pebble validation succeeded for a two-name order. Six ClientHello cases exercise protocol and SNI isolation.

Certbot 4.0.0 also passed the public HTTP-01 reference test with Let’s Encrypt staging on 2026-12-01. The CA issued a replacement with a different serial and acknowledged both revocations. Native Barbican staging passed separately. [Staging evidence](validation.md#public-http-01-staging-reference)

The read-only `cert list` and `cert show` commands inspect configured certificate chains. An OpenSSL comparison verified SAN matching, SHA-256 fingerprints, expiry, OCSP responder URIs and inspection with the private key removed.

The native ACME publisher waits for confirmation that each HTTP-01 token is served and releases it after validation or cancellation. The existing-listener test exercised issuance, linked renewal and revocation without rebinding Barbican’s listener. The daemon socket integration is verified below.

The native client completed public HTTP-01 issuance, linked renewal and revocation against Let’s Encrypt staging. Both certificates had the authorized SAN and different serial numbers. The shared nginx master kept its PID. [Native public staging evidence](validation.md#native-public-staging-lifecycle)

The DNS-01 publisher supports wildcard and base-domain authorizations at a shared TXT owner. Pebble validated two independent TXT digests and the issued leaf contained exactly the two requested SANs. The Cloudflare adapter has now passed a local HTTPS API double paired with Pebble’s real DNS validator. It preserves unrelated TXT values, recovers a successful create after a lost response and checks propagation before requesting validation. Real Cloudflare zone writes were outside this test.

The administration library now journals multi-path changes before replacing any target. The Mac tests covered idempotence, writer exclusion, cancellation by process exit, recovery of mixed states, snapshot digest checks, independent file edits and verification after rollback. A failed explicit rollback also reinstalls and rechecks the committed files. A process-exit test verifies recovery in this direction.

The daemon now answers status and reload requests over a bounded Unix socket. The real CLI comparison verifies generation changes, failed reload retention, HUP, takeover by a new binary and restoration after the successor exits. The packaged unit enables the socket; custom paths use owner-only mode.

The native client now publishes HTTP-01 proofs through the running daemon’s Unix socket. Local Pebble issued, renewed and revoked through a shared HTTP listener with an empty webroot. The integration test verified both virtual hosts, a reload that removed the participating name, and recovery of normal routing when the lease closed. [Daemon challenge test](../tests/acme/daemon_http.py)

Certbot’s `ssl_dhparam` directive is accepted with a notice. A local comparison used the same DH parameters and all 18 TLS negotiations per server, and checked rejection of duplicate, misplaced and malformed declarations. nginx requires the file on a TLS listener. Barbican uses ECDHE and leaves the path unopened. [Cipher and DH parameter comparison](../tests/compat/tls_ciphers.py)

The four native certificate mutation commands now deploy through the journal and control socket. Certbot import and autonomous renewal were verified with a real webroot lineage, original files protected, and served SNI leaf inspected before and after renewal. Failed TLS listener activation restored the plaintext site. [Acceptance test](../tests/acme/managed_certificates.py)

Automatic renewal now runs when the active generation enables `barbican_acme`. A local Pebble comparison forced a due ARI window for each of two certificates and observed replacement leaves through TLS, first using the daemon and then the external scheduler. Linux packaging includes a randomized twice-daily timer. [Scheduler test](../tests/acme/managed_certificates.py) · [Service test](../tests/service/systemd.py)

The public `rollback ID` command now restores managed deployments. The integration test restored the previous SNI leaf and the original plaintext configuration, then renewed a certificate whose replacement Pebble had already issued. [Rollback acceptance](../tests/acme/managed_certificates.py)

Certbot's nginx authenticator issued and renewed through a running Barbican instance. The two HTTP-01 proofs were served through the plugin's temporary configuration edits and the original file was restored byte for byte. The plugin's capture-only rewrite and exact challenge location also passed the nginx differential test. [Plugin test](../tests/acme/certbot_webroot.py) · [Rewrite comparison](../tests/compat/http_rewrite.py)

TLS 1.2 and TLS 1.3 both resumed using encrypted tickets on Barbican and nginx 1.28.0. Disabling tickets prevented resumption with the default cache. Both servers advertised the configured ticket lifetime and rejected the two-second ticket after expiry. [Session comparison](../tests/compat/tls_sessions.py)

With `ssl_session_cache shared:sites:1m` and tickets disabled, both servers resumed TLS 1.2 by session ID and TLS 1.3 by a stateful ticket. Both rejected reuse after the configured two-second expiry. A unit test verifies that hosts sharing a zone compete for its budget while their sessions remain isolated.

Native account registration now supports HS256 external account binding. A local Pebble authority rejected an unbound registration and an incorrect key. It accepted a valid registration, renewed using the saved account and revoked the replacement. [EAB integration](../tests/acme/external_account.py)

Certbot's full nginx installer installed HTTPS and renewed the served certificate against Pebble using the approved portable TLS template. The same generated configuration passed strict Barbican and nginx checks. Adding a DHE-RSA suite still failed Barbican's strict check. A neighbouring virtual host served its original response. [Installer comparison](../tests/acme/certbot_installer.py)

Client authentication now supports required, optional and disabled verification, advertised client CAs and additional trust anchors. Both servers accepted clients from two trusted CAs, returned 400 for a missing required identity and returned 421 for an SNI/Host mismatch targeting a protected site. For an untrusted client certificate Barbican terminates TLS and nginx returns HTTP 400. [mTLS comparison](../tests/compat/tls_clients.py)

With `http2 on;`, TLS listeners now negotiate HTTP/2 per virtual server. Four simultaneous streams on one connection returned a range, a HEAD, a second virtual host and a proxied POST without Content-Length. Both servers returned a conditional 304 and completed a rate-limited 1 MiB HTTP/2 transfer across HUP. [HTTP/2 differential](../tests/compat/tls_h2.py)

The manual public staging workflow runs the native ACME client on GitHub Actions. The operator publishes the public HTTP-01 artifacts in the dedicated hostname’s challenge directory. The runner receives no access to the web server. [Staging workflow](../.github/workflows/acme-staging.yml)

OCSP stapling now accepts fresh issuer-signed and delegated responses from a file or the certificate’s HTTP AIA. Barbican and nginx served the same leaf status under TLS 1.2 and 1.3. Barbican rejects malformed, mismatched and revoked file responses. [OCSP comparison](../tests/compat/tls_ocsp.py)

The first native issuance can bootstrap a stopped server. The CLI locks the inactive PID file across the HTTP-01 order and transactional verification. Failed startup rolls the site back. [Offline CLI test](../tests/acme/offline_issue.py)

The inventory test now checks the selected ARI time, stale-fingerprint fallback, revoked state and read-only access to an absent cache. [Scheduler and inventory test](../tests/acme/managed_certificates.py)

Certbot migration also passed against an EAB-required Pebble CA. The importer required an exact CA match, then the native account renewed the imported lineage twice, including after removal of its registration credential. [EAB migration test](../tests/acme/external_account.py)

### Phase 5 implementation status

Direct PHP-FPM service passed the first phase 5 milestone on 2026-12-01.
The same configuration served the same PHP application through nginx and
Barbican over a Unix socket and loopback TCP. The tests cover the Debian PHP
snippet, front controllers and HTTP/2 POST. [PHP-FPM verification](validation.md#direct-php-fpm)

The initial PHP benchmark on the M4 Max measured about 29,000–30,000 successful
requests/s for Barbican. nginx delivered more successful requests/s at all three
loads and returned 502 for 19.39% at 256 connections. [Measured PHP results](../benches/results/2026-12-01-m4-max-php-fpm.md)

The optimized FastCGI path delivered 57,334–62,425 successful requests/s and
zero errors on the same Mac. Its p95 was lower than nginx at each tested load.
nginx kept the lead in successful throughput and median latency. [Paired results](../benches/results/2026-12-01-m4-max-php-io.md)

Opt-in FastCGI connection reuse passed against nginx over Unix and loopback
TCP. With 32 PHP-FPM children on the M4 Max it reduced Barbican p50 by
10–17% across 1, 32, 128 and 256 connections. At 32–256 connections
Barbican delivered a lower p95 in all six paired rounds and zero errors.
nginx retained the p50 lead. [FastCGI keepalive measurements](../benches/results/2026-12-01-m4-max-php-keepalive.md)

The first `site new` milestone installs HTTP PHP sites through the journal and verifies their primary and alias hosts after reload. The same template served front-controller and PATH_INFO requests under nginx and Barbican on macOS. A failed pool probe restored the previous configuration. Creation also rejects a root that would expose private state, loaded configuration or configured TLS keys. [Integration test](../tests/admin/php_site.py)
Read-only `site list` and `site show` distinguish enabled, disabled, generated and unmanaged configurations. Offline Pebble issuance, renewal and rollback now also exercise the same-name Debian enable link. [ACME integration](../tests/acme/managed_certificates.py)

The Laravel HTTP template passed against nginx and Barbican on the Mac with
Laravel 13.44.1 and PHP-FPM 8.6.0. A real route received its path parameter
and query string, the static asset matched, and other PHP entry points and
dotfiles returned 404. CI uses the dependency-free front-controller fixture.

Generated HTTP proxy and redirect sites passed both configuration checks. The differential checked POST bytes, the original target and forwarded headers at the origin, and the 308 Location including the encoded query. [Comparison](../tests/admin/http_sites.py)

Site enable, disable and remove passed live activation, idempotence, dry-run,
and rollback checks. An incorrect TLS alias restored the disabled state.
Removal preserved unmanaged content by refusing the operation. Site editing now
handles relative includes and disabled configurations, preserves operator bytes,
and rejects a stale editor copy. A failed PHP probe restored the previous file
and live service. [Editor integration](../tests/admin/site_edit.py)

The Python HTTP template passed against nginx with a local Python application
over a Unix socket. Both servers preserved the binary POST and forwarded
headers, completed the WebSocket handshake and exchanged binary frames.
Direct Unix HTTP origins also matched the default Host, URI replacement and
missing-socket 502. Five of seven HTTP templates have differential coverage.
[Application comparison](../tests/admin/http_sites.py)

Direct uwsgi and SCGI passed GET, HEAD and binary POST over both Unix sockets
and TCP with the same configuration as nginx. uWSGI 2.0.31 also executed a
Python WSGI application through both servers. [Verification](../tests/compat/application_gateways.py)

The static site template passed gzip negotiation, cache expiry, identity and
gzip ETags, HEAD, conditional requests, a byte range of compressed data and
96 mixed concurrent requests on the Mac. Six HTTP templates have passed the
nginx comparison. [Static differential](../tests/admin/static_site.py)

WordPress 7.1.5 with PHP-FPM and a disposable SQLite database served its
homepage and login through both servers. XML-RPC, the config file and upload
PHP were denied. The fourth immediate login from the same IP received 503,
another client could reach the login page, and the limit survived a reload.
[WordPress differential](../tests/admin/wordpress_site.py)

The seven site types passed single-command HTTPS creation using a running daemon
and a private Pebble CA. All fourteen names matched nginx for certificate,
application, HTTP/2 and canonical redirect. A failed application probe restored
the previous generation. A killed CLI left a recoverable v2 record that restored
the original site layout after a daemon restart. The two-command workflow and
v1 history remain supported. [Phase 5 acceptance](validation.md#phase-5-acceptance)

### Phase 6 implementation status

Ordered IPv4 and IPv6 access rules passed the nginx differential for first
match, scope inheritance, trusted real-IP selection, IPv4-mapped IPv6, rewrite
returns and mixed traffic. Eleven security response-header comparisons covered
inheritance, duplicate CSP, internal error pages, conditional and range responses.
Explicit `server_tokens off` also matched nginx version suppression in the
Server field and generated redirect page across HTTP, server and location scopes.
The first `secure` measure applies and selectively removes browser headers using
feature-specific comments and v1 history. The byte comparison preserves later
application edits. Batch apply and undo across enabled and disabled managed sites
use one transaction. A 503 from the second application restored every file and
the previous live headers. [Selective undo](../tests/admin/secure_headers.py)

`doctor` distinguishes a stopped service, a pending journal entry, insecure
key or state permissions and certificate expiry. [Doctor checks](../tests/admin/doctor.py)

TLS 1.2 and TLS 1.3 handshakes against both servers verified the five managed
browser fields, the alias's error response, a neighbouring tenant and the HTTP
redirect. The public TLS and header grade awaits an isolated public endpoint. [Local TLS evidence](validation.md#phase-6-local-tls-and-header-verification)

`migrate --from DIRECTORY` now inventories nginx configuration files and
reports the strict compiler's first blocker alongside per-directive matrix
scope. The differential covers accepted nginx configurations with unsupported
directives and unsupported values. [Migration assessment](../tests/admin/migrate.py)

Debian 13 systemd 257.13 verified the hardened daemon and renewal unit files.
Both limit system calls to native architecture and restrict namespace creation,
real-time scheduling and set-ID files. The service integration checks the live
filter while exercising socket activation and binary upgrades.
[systemd packaging](../packaging/README.md)

Capture-free expressions in return conditions can restrict application
methods. All four nginx regex operators passed the live differential,
including case sensitivity and a method allowlist. The managed `methods` measure
now installs this guard before application returns. Independent undo preserves
the `headers` measure in either removal order. [Conditional requests](../tests/compat/conditional_return.py)

The managed `hide` rule passed the same nginx comparison for hidden and backup
paths, regular discovery files and tenant isolation. Removing either the hide
or method block preserved the other measure and later operator-owned settings.
Pebble renewed the certificate with all three measures active and the original site
bytes were recovered after selective undo. The method, hide and header comparisons
also passed on Debian 13.8 ARM64. [Debian checks](validation.md#debian-13-arm64-cross-check)

The managed `redirect` measure selects the site's canonical HTTPS name and
configured port. It preserves paths and repeated query arguments for the
primary name and aliases. The tests cover split and combined HTTP/TLS
servers, renewal with the guard active, and byte-exact selective undo.
[HTTPS redirection test](../tests/acme/site_templates.py)

The HSTS measure starts at five minutes and supports explicit weekly, monthly
and annual lifetimes. Seven policy snapshots matched nginx for the primary name,
alias, HTTP redirect and errors, including both removal orders and migration of
older v1 header blocks. The shared block preserves repeated inherited fields
and their status-specific behavior. [HSTS differential](../tests/admin/secure_hsts.py)

PHP-FPM response filtering matched nginx on Unix sockets and TCP, including
HTTP/2, HTTP/server/location overrides, and suppression of repeated cookies.
An application can use `fastcgi_hide_header X-Powered-By;` independently of
the FPM pool's PHP configuration. [PHP-FPM differential](../tests/compat/php_fpm.py)

The managed PHP measure passed against nginx with a PHP application, Laravel
and WordPress on PHP-FPM. Regular uploads and valid path info remained
available. Both daemons rejected PHP uploads and suppressed the application
signature. Selective undo restored the original site bytes while retaining an
independent method guard. [PHP and Laravel](../tests/admin/php_site.py) · [WordPress](../tests/admin/wordpress_site.py)

Full `secure DOMAIN --undo` restores the configuration across measures in
one v1 transaction. A later operator edit survives, and a rollback reinstates
the combined policy byte for byte. The multi-site comparison also covered
disabled sites and operator-owned files. The HSTS differential independently
passed on Debian 13 ARM64 with nginx 1.28.0.
[Full undo and rollback](../tests/admin/secure_hsts.py) · [Batch undo](../tests/admin/secure_headers.py)

The read-only filesystem diagnostic checks Unix mode bits on each distinct
document root and alias base. It reports world-writable or missing directories
as errors, flags group writes for review and detects replacement with a
symlink. [Filesystem diagnostic test](../tests/admin/doctor.py)

The v3 permission journal pins each directory by device, inode and creation
time and records owner, group and mode. Apply, selective undo, full undo and
transaction rollback passed on local fixtures. Both macOS and Debian 13 ARM64
recovered a prepared transaction after process exit and refused a replacement
directory. [Permission transaction](adr/035-permission-transactions.md)

Both the read-only key diagnostic and managed ACME key repair use the authenticated service UID and mode
`0600`. Local tests cover issuance, drift detection, selective undo, full
rollback and renewal with Pebble. An external TLS key retained its bytes,
owner, group and mode throughout the nginx differential. The systemd sample
includes a sysusers rule for a stable service UID across restarts.
[ACME lifecycle](../tests/acme/site_templates.py) · [External custody](../tests/admin/secure_hsts.py)

The binary-address connection limit matched nginx 1.28 for an occupied HTTP/1
request, an idle keep-alive socket, location override, trusted address,
compatible reload and two simultaneous HTTP/2 streams. A flow-controlled
stream held its slot across both listeners until cancellation. Multiple zones
on one location also matched nginx. A refusal in a later zone released the
slot acquired in the first, and a location with its own list replaced the parent rules.
A proxy upload held the slot after `100 Continue` while a second client
remained eligible. Tests also cover a PHP front controller and HTTP/2 uploads
without a Content-Length field.
[Connection limits](../tests/compat/http_connection_limits.py)

A private PHP-FPM filesystem profile declares the pool account and writable
subtrees per managed site. Directory repairs use the v3 journal. Validation
rejects paths outside that site's roots and refuses an unexpected replacement
at rollback. On Debian 13 ARM64 a PHP-FPM 8.4 worker created a file in its
declared uploads directory and was denied the same write in the application
directory. The public TLS gate awaits a dedicated IP for the test subdomain
on the shared hosting server. [PHP pool permissions](../tests/admin/php_writable.py)

On Debian 13 ARM64, a direct unprivileged start and its SIGUSR2 successor
kept process dumps disabled and no-new-privileges enabled while serving two
listeners. The root-start comparison also exercised credential dropping on
two low ports. [Binary replacement test](../tests/compat/binary_upgrade.py)

The first Linux sandbox profile covers foreground static HTTP and TLS, signal-based reload and log rotation. Its native Linux gate compares portable site behavior against nginx and checks the additional confinement. The Debian arm64 seccomp test accepts a queued TCP request, refuses outbound connect and refuses IPv6 socket creation for an IPv4-only site. The PHP profile adds kernel-enforced destination port grants for loopback TCP pools. Its checks exercise a real PHP-FPM pool, a second reachable port outside the grant and continued PHP service after a rejected pool change. TCP HTTP proxies reuse upstream port grants and confine buffered responses to dedicated spool directories. The differential covers direct and named origins, sharded storage, cancellation and graceful shutdown. PHP-FPM pathname Unix sockets have inode-specific grants on Landlock ABI 9. The real-pool differential checks normal responses, keepalive reuse and expiry, replacing a live pool at the same path, reload refusal and restored service. [Unix pool isolation](adr/042-sandbox-unix-php-pools.md)

Literal Unix-domain HTTP proxy origins use the same inode-specific grants as PHP-FPM. The differential checks GET and binary POST with URI rewriting, replaces the socket with a second live origin, checks reload refusal and restores the original socket. [Unix proxy differential](../tests/compat/proxy_unix_sandbox.py)

The packaged systemd control socket supports authenticated status and reload under the Linux sandbox. The service test checks the live HTTP generation, group access, refusal of a wider filesystem grant and a manager-initiated reload. The packaged timer uses an external worker to renew due certificates while the serving daemon remains confined. The integration gate checks Pebble HTTP-01, an expired ARI window, the live replacement leaf, and an unchanged daemon instance. [Confined timer test](../tests/acme/confined_timer.py) [Packaged control test](../tests/service/systemd_control.py) [Design and scope](adr/039-linux-static-sandbox.md)

Literal HTTP Basic authentication with bcrypt matched nginx 1.28.0 on Debian
13 ARM64 for 31 cases plus 32 concurrent requests per server. The comparison
used identical realms, files and requests across hosts, internal redirects,
HTTP/2 over TLS and a proxy upload. Password rotation took effect without a
reload. A nested include selected the relative password file beside the main
configuration, even with other files of that name under the prefix and include
directory. Both servers preserved the original directive in `-T`. Variable realms
and legacy hashes are outside the implemented subset. [Basic authentication comparison](../tests/compat/http_basic_auth.py)

The read-only doctor check also detects an htpasswd file located inside a
served alias through a parent symlink, unsafe Unix modes, missing files and
unexpected links. It reports metadata without reading account entries.
[Local diagnostic test](../tests/admin/doctor.py)

The managed TLS measure has a dedicated-listener differential for intermediate
(TLS 1.2/1.3), modern and strict (TLS 1.3). It protects neighbouring sites
during apply and undo. [TLS profile handshakes](../tests/admin/secure_tls.py)

The release owner approved separate HSTS checks for phase 6. A newly secured
site must send `max-age=300`. On the isolated public test host, advance through
the week, month and year stages before recording the SSL Labs grade. Record the
actual grade and date. The [SSL Labs rating guide](https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide)
requires at least six months of HSTS for A+. A macOS run mapped the designated
public hostname to loopback for each client and matched nginx on all four HSTS
stages at TLS 1.2 and 1.3. The public grade remains pending because nginx owns
the shared server’s port 443. [Loopback verification](validation.md#reproduce-a-public-hostname-on-loopback)

The owner deferred the public A+ assessment for phase progression. No public grade has been recorded. The local auditor evaluates effective virtual-host policies, certificate identity and validity, file mode bits and HTTP upstream addresses. Its per-site score covers the rules listed in its output. [Local audit checks](../tests/admin/audit.py)

A new static site created with `--secure intermediate` earned 100% on the
currently implemented local rules after issuance by offline Pebble. The test
checked the initial five-minute HSTS response, idempotent creation and profile
application, nginx configuration acceptance and byte-exact undo. The score
covers the rules listed by the command. [Profile integration](../tests/acme/site_templates.py)

Managed admission limits matched nginx on the login burst, 503 rejection and an
unaffected ordinary request. The local auditor checks whether the application
scope selected for either login path has a request limit. Selective undo restored
the original site bytes. [Admission differential](../tests/admin/secure_limits.py)

The owner-approved Cloudflare cache fetched 22 verified provider ranges on the Mac.
A repeat was unchanged. Trusted and untrusted forwarding headers matched nginx
on the selected site and a neighbour after replacing the cached ranges.
[Trust differential](../tests/admin/secure_realip.py) · [Cache decision](adr/044-cloudflare-edge-cache.md)

A hand-written origin guard using `geo $realip_remote_addr` matched nginx on a shared listener. Both servers accepted the trusted peer, returned 403 to a direct client with or without a claimed edge address, and served the neighbouring site. [Peer address comparison](../tests/compat/http_geo.py)

The HTTPS observation command authenticated the site name at TLS 1.2 and 1.3
with a temporary CA on loopback. It identified HSTS and nosniff changes in ten
policy snapshots on both servers and failed for an untrusted CA and a wrong SNI
name. [Observation differential](../tests/admin/secure_hsts.py)

The owner accepted local file canaries against nginx and authenticated HTTPS root observations as the phase 6 evidence for sensitive paths and live TLS.

Local policy checks now evaluate the serving rewrite and access decisions for six
synthetic private or backup paths and for a canonical HTTPS redirect carrying a
query. A temporary site containing harmless files returned 404 for all six paths
and 200 for its well-known fixture under both servers. The intermediate HTTPS
creation test passed with the additional audit rules.
[Local file fixtures](../tests/admin/audit_routes.py)

Positive `client_max_body_size` settings up to the existing 1 MiB upload cap
matched nginx across HTTP, host and location inheritance. Twelve cases covered
the exact limits, HTTP/2 streams without a declared length, 413 responses, upstream payload integrity and server
redirect precedence. The limits measure preserves existing ceilings and
otherwise emits 1 MiB. [Body size comparison](../tests/compat/client_body_size.py)

Both servers silently closed a stalled upload and recorded 408 with zero response body bytes. Three uploads that continued within the configured interval reached the origin intact, including HTTP and location overrides. [Read timeout comparison](../tests/compat/client_read_timeouts.py)

Plain HTTP, authenticated TLS and the first HTTP/2 request matched nginx with explicit header deadlines on two listeners. A healthy request to a second virtual host still succeeded. [Header deadline comparison](../tests/compat/client_header_timeout.py)

Local and authenticated HTTPS audits now check framing, referrer policy, permissions and CSP. A nested location that shadowed the fields produced findings. The live comparison covered ten policy snapshots on both servers and the newly secured static site retained its maximum local score. [Audit regression](../tests/admin/audit.py)

A harmless metrics fixture appeared and disappeared twice under the same configuration. The offline audit matched the HTTP 200 and 404 results from Barbican and nginx. An unguarded proxied telemetry route also produced a finding without an upstream request. [Telemetry fixture](../tests/admin/audit_routes.py)

Debian ARM64 with Landlock ABI 8 served confined TCP uwsgi and SCGI requests. Both frontends matched on GET, binary POST, HEAD, duplicate cookies and unavailable applications. A reload requesting a new SCGI port left the original application serving and the replacement saw zero connections. [Application gateway differential](../tests/compat/application_gateways.py)

A Debian 7.3.6 ARM64 kernel emulated on the Mac verified pathname uwsgi and SCGI sockets under Landlock and seccomp. Both servers served the real uWSGI application. After socket replacement, nginx reached the new inode and Barbican returned 502. A sandboxed reload refused the replacement, which received zero connections. Restoring the original socket restored service. [Unix gateway isolation](adr/046-sandbox-unix-application-gateways.md)

The Unix comparison also passed as an unprivileged user with umask 0000. Its dedicated PID and log directory is created with mode 0700.

Report-only CSP, same-origin reporting and explicit enforcement matched nginx at the site root and in a child location. Opt-in COOP, CORP and COEP survived reapplication. The neighbouring site retained its original fields and selective undo preserved a later application edit. [Browser policy differential](../tests/admin/secure_headers.py)

The audit lists the configured TLS versions and ordered suites for each listener. Eighteen RSA and ECDSA negotiation cases per server checked SNI overrides, offered suites and client/server preference. Local chain checks rejected an issuer with the same subject and a different signing key. [Cipher comparison](../tests/compat/tls_ciphers.py)

Explicit `autoindex off` matched nginx for a directory with an index and one with only a non-index fixture. Strict validation rejects `autoindex on`. Live auditing also detected the versioned nginx Server header and the versionless Barbican header across ten TLS policy snapshots. [HTTP comparison](../tests/compat/security_headers.py)

The strict TLS profile can request optional client certificates from an explicit CA. Both servers accepted anonymous clients and the trusted identity. An unrelated certificate received a TLS alert from Barbican and HTTP 400 from nginx. Reapplication preserved the option and undo restored the original site bytes. [Client CA integration](../tests/admin/secure_tls.py)

Both TLS endpoints stapled the configured, issuer-signed OCSP response. Applying a response for another serial preserved the previous configuration and live staple. Reapplication retained TLS 1.3 and undo kept the operator trust bundle. [Managed staple comparison](../tests/admin/secure_tls.py)

Default HTTP CONNECT handling matched nginx before static files, server returns and reverse proxy handling. Neither daemon contacted the local application. The local report describes this native policy separately from the site's score. [CONNECT default comparison](../tests/compat/connect_default.py)

The local check for a newly created intermediate site and byte-exact undo has passed. The optional Cloudflare direct-origin rejection still needs a positive application health check when the administration probe itself is denied. Phase 7 transport evidence and phase 8 release gates are recorded below. The public A+ grade remains deferred by the owner. [Header differential](../tests/compat/security_headers.py) [HTTP access test](../tests/compat/http_access.py)

### Phase 7 transport verification

The [TCP and UDP example](configuration.md#relay-tcp-and-udp-on-local-ports) passed strict configuration checks in Barbican and nginx 1.28. Dedicated TCP stream listeners work alone or beside HTTP. Local comparisons with nginx 1.28 covered a 256 KiB binary exchange, a server-first protocol, inherited IP access rules, idle expiry, and an existing stream retaining its upstream across a reload that also added an HTTP site. [TCP integration](../tests/compat/stream_tcp.py)

The stream SNI map selected between two independently keyed local TLS origins. Both servers passed six certificate-verified sessions (TLS 1.2/1.3, named, unknown and absent SNI) and relayed the initial plaintext bytes to the fallback. [SNI passthrough comparison](../tests/compat/stream_preread.py)

UDP listeners preserve datagram boundaries and upstream socket affinity per client. Two simultaneous clients received multiple replies to each request, including an 8 KiB binary exchange. A local comparison checked idle expiry and inherited address denial. UDP binary handoff remains unsupported. [Datagram comparison](../tests/compat/stream_udp.py)

The explicitly enabled HTTP/1.1 CONNECT extension requires a dedicated TLS listener, bcrypt proxy credentials and a configured numeric loopback destination. Local checks verified 407, 403, a successful 200 tunnel, buffered initial data and subsequent traffic. The default rejection still matched nginx. [Authenticated tunnel](../tests/compat/connect_authenticated.py) · [Default policy](../tests/compat/connect_default.py)

Both servers accepted incoming PROXY v1/v2 on TCP, emitted a v1 upstream preamble with the actual frontend socket endpoints and preserved 3,200 bytes submitted with each incoming preamble. [Preamble comparison](../tests/compat/stream_preamble.py)

TCP and UDP connection zones matched nginx. A live TCP reservation survived reload and released on close. A third UDP client exceeded its two-session zone while the two admitted clients continued receiving replies. These comparisons complete the local phase 7 protocol gate for the documented numeric loopback scope.

### Phase 8 release verification

Two clean, network-isolated Debian 13 arm64 builds of the same transport revision (`02cfc24`) and packaging inputs produced identical .deb and CycloneDX 1.6 files. The executable was 8,337,552 bytes. The install comparison served the packaged page under the service account, rotated a live access log, and shut down gracefully. The package is named `barbican-web` and declares a conflict with Debian OpenStack's `barbican-common`, which uses the same service identity and configuration namespace. Both native GitHub runners subsequently reproduced the package and SBOM byte for byte at `b9a323a`. Each installed the package, served HTTP, rotated its log and stopped cleanly. [Verified amd64 and arm64 artifacts](https://github.com/vicktor/barbican/actions/runs/46910122624) [Build and install](../packaging/README.md) · [Native CI](../.github/workflows/debian-package.yml)

The arm64 package with a statically linked GCC unwinder passed two further byte-for-byte package and SBOM comparisons, installation, HTTP, log rotation and graceful stop. Its ELF dynamic dependencies were libm and libc from glibc. The build checks these dependencies on the extracted executable and records the unwinder archive hash in the inventory.

Both native runners verified the optimized Debian package at `da646d6`. The two independent builds on each host produced byte-identical .deb and SBOM files. The packaged executables measured 10,398,856 bytes on amd64 and 8,403,200 on arm64. Both hashes matched the published inventories. [Verified packages](https://github.com/vicktor/barbican/actions/runs/46913909266)

The first phase 8 native static runs completed on both architectures. Gallery medians ranged from 94.7% to 105.0% of nginx; the 1 KiB medians ranged from 51.9% to 77.0%, below the required 90%. [Native results](validation.md#phase-8-native-debian-static-comparison)

The arm64 package passed the local size, idle RSS, startup and reverse proxy p99 thresholds. Incremental idle connection memory exceeded the target. [Method and measurements](../benches/README.md#release-resources-and-reverse-proxy-latency)

The HTTP/1 connection task now releases active response state while waiting for the next request. Four paired rounds on Debian arm64 reduced incremental idle RSS from 8.02 to 2.63 KiB per connection. The memory and 1 KiB throughput gates remain open. [Paired results](validation.md#http1-idle-memory-on-debian-arm64)

The native benchmark uploads the full trials before checking size, startup, idle RSS, incremental RSS per connection, proxy p99 and the three 1 KiB throughput targets. [Release threshold check](../benches/debian/check_release.py)

The native rerun of the smaller HTTP/1 task passed startup and idle RSS on both architectures. Remaining gates are 1 KiB throughput, incremental idle memory, proxy p99 and the size of the amd64 executable (10,364,680 bytes). [Native results and raw trials](validation.md#phase-8-native-rerun-after-the-http1-memory-reduction)

At `40f4877`, the native amd64 and arm64 executables and idle connection memory passed their release limits. The 1 KiB throughput and proxy p99 targets remain open. Both package builds were reproducible and passed installation and log rotation. [Measurements](validation.md#native-release-thresholds-at-40f4877)

At `954065c`, reverse proxy p99 met its target on amd64 and measured 13.5% above nginx on arm64, against the 10% limit. Both architectures passed the size and memory limits. The 1 KiB throughput target remains open on both. Packaging now enforces the size limit on the extracted executable. [Native trials and CPU cost](validation.md#native-http-and-proxy-measurements-at-954065c)

The final package comparison at `6c5808a` verified two of the four performance gates on both architectures. Both passed executable size and incremental idle connection memory. The 1 KiB gate passed on amd64 and reached 54.3–57.4% of nginx on arm64. The proxy p99 gate passed on arm64 and measured 22.9% above nginx on amd64. Both measured executables matched the SHA-256 from the reproducible packages. Phase 8 remains open. [Packaged binary measurements](validation.md#release-gates-on-the-packaged-executables)

The arm64 static worker delivered grouped reads with 19.6% fewer futex calls per GET in a local paired trace. The proxy also eliminated a redundant socket shutdown on ordinary origin responses. [Local traces](validation.md#paired-static-and-proxy-syscall-traces)

At `6cfe363`, the arm64 package improved 1 KiB throughput in all 18 same-host comparisons with its predecessor (+4.4%, +1.5% and +4.5% in the medians). The amd64 proxy p99 fell from 2.5695 to 2.5295 ms, with nginx at 2.0070 ms. Phase 8 remains open for arm64 1 KiB throughput, amd64 1 KiB at 32 clients on this runner, and amd64 proxy p99. Both architectures passed size, startup and memory. [Paired Debian package results](validation.md#same-host-comparison-of-debian-packages-at-6cfe363)

At `1a1258e`, replacing the arm64 file reader’s multi-update channel with one publication reduced server CPU per 1 KiB GET at all three loads. Throughput rose by 0.5%, 1.7% and 1.8% against the previous package. The 90% throughput threshold remains open on arm64 at all three loads and on amd64 at 32 clients. Proxy p99 passed on both hosts in this run. Local timing puts the largest measured delay between publication and resumption of the HTTP task. [Package trials and local timings](validation.md#single-publication-static-reads-on-arm64)

Polling three static connections per task reduced median arm64 wake latency under load, but the native package lost 3.5% and 4.8% of its 1 KiB throughput at 128 and 256 clients. The release retains independent connection tasks. [Grouped connection measurements](validation.md#grouped-static-connections-on-linux-arm64)

At `f1e65ef`, reusing the keep-alive buffer on ready sockets and removing duplicate header setup improved arm64 1 KiB throughput in 17 of 18 paired trials. The selected package reached 57.6%, 61.5% and 62.0% of nginx at 32, 128 and 256 clients. At 256 clients, a separate 24-delivery limit reduced local median resumption from 65 to 45.5 µs and native HTTP p99 from 3.970 to 3.615 ms, but lost 7.7% of native throughput. A twenty-response limit also delayed small GETs behind slow downloads. The release keeps independent tasks and the existing admission limits. Reducing wake latency while sustaining throughput remains open. [Local timings, mixed downloads and package comparisons](validation.md#arm64-static-delivery-admission-and-keep-alive)

The installed Debian 13 packages passed the graceful reload gate on native amd64 and arm64 with eight concurrent 1 MiB downloads per architecture. A fresh client must receive the new root before the test finishes the eight original responses and compares every byte. [Installed-package verification](validation.md#graceful-reload-of-the-installed-debian-package)

## Release requirements

- nginx CLI flags -c/-t/-T/-s/-p/-g/-v/-V; PID and signal behavior, including
  reload, graceful/fast shutdown, log reopen and binary upgrade.
- Byte-compatible combined access logs, explicit compatibility registry,
  nginx wrapper for Certbot, direct /etc/nginx layout support.
- tokio/hyper, immutable compiled routing with atomic reload; rustls without
  OpenSSL; PCRE-compatible patterns, bounded parsing and request work.
- Strict HTTP framing, time/size limits, no traversal, no unsafe in owned crates,
  dropped privileges, memory clearing, no core dumps, optional derived sandbox.
- Hardened systemd notify service, optional socket activation, .deb/logrotate.
- Release size <10 MB, idle RSS <15 MB, idle connection memory <= nginx+20%,
  static requests/s >=90% nginx, proxy p99 <= nginx+10%, startup <50 ms,
  reload with no lost in-flight requests. All must be measured, not assumed.

No phase is finished merely because scaffolding exists. Track actual verification
and unfulfilled gates in docs/validation.md and CHANGELOG.md.

## Revised administration scope

See [administration.md](administration.md) for the full command and safety
contract. ACME is required for v1.0. Certbot compatibility remains for operators
who choose it. The control protocol and persistent history/account formats are
not frozen in phase 0; they require review before implementation.

External grading services and their criteria change. Record service/version,
endpoint, timestamp, CDN path and results; never infer an external A+ from a local
score. Production CA credentials and real-domain issuance are not part of phase 0–1.

## Phase 2 connection capacity

Track active downloads separately from established idle connections. The
development target is throughput parity with nginx on comparable hardware,
followed by improvements without loss of correctness or bounded resource use.
Record nginx worker settings, gallery throughput, tail latency and successful
reuse at multiple concurrency levels. Confirm on Debian with sustained traffic
before treating a short macOS result as a release property.
