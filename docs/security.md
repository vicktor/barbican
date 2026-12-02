# Initial threat model

This is a design and acceptance checklist, not a claim that future defenses exist.
Current surface: local CLI arguments, configuration input, loopback HTTP/1
listeners and files beneath the configured document root. The development server
serves requests under an unprivileged account. On Linux an explicitly
root-started CLI may bind a loopback listener before permanently dropping
credentials. The configuration, account directory and binary must be trusted
by the administrator. The service account needs read access to config/includes
for reload and write access to its PID and log directories. It limits headers
to 8 KiB and 64 fields, allows up to 512 connections and 32 simultaneous
responses, and caps each file at 1 MiB. The filesystem pool permits eight concurrent reads on Linux. On macOS it permits four when PHP-FPM is configured at startup and two otherwise. Header reading has a five-second deadline
and frontend response work has a 15-second deadline. Origin exchanges use
separate I/O timers and retain their admission slot while awaiting the origin. Buffered origin reads use a bounded queue sized by the administrator. The default read-ahead budget is eight OS pages per buffered response, plus the active header/body batch and transport buffers. A blocked client can consume up to the configured per-response file limit
(default 1 GiB) as well as that memory. Concurrent disk use scales with
active buffered responses and available filesystem space. Temporary files
are descriptor-relative, exclusive, private and immediately unlinked.
Unbuffered reads follow downstream demand. The static reader opens path
components relative to the retained root descriptor and refuses symlinks in
request paths. Use a document root whose contents are intended for local clients.

## Assets and trust boundaries

Protect private keys, credentials, upstream identity, configuration integrity,
filesystem content, log integrity and service availability. Remote clients are
hostile. An upstream may be compromised. Config is administrator-controlled but
may contain mistakes or untrusted generated snippets. Included files cross a
filesystem boundary; symlinks can escape a directory and files can change while
loading. Parsing is not an authorization sandbox.

## Threats and required controls

| Threat | Required controls and verification |
| --- | --- |
| Config exhaustion/cycles | Bound bytes, token count, nesting, include expansion; canonical cycle checks; fuzz malformed input |
| Request smuggling | Strict CL/TE, duplicate CL, chunks, whitespace and obs-fold rejection; raw-socket differential security tests |
| Slowloris/resource exhaustion | Header/body/write deadlines, header/URI/count/body limits, backpressure and connection/request limits |
| Traversal/symlink escape | nginx-compatible decoding with explicit policy, filesystem containment and race-aware safe opens |
| SSRF/open proxy | Fixed configured upstreams; CONNECT off by default, authentication and destination allowlists |
| TLS downgrade/key disclosure | rustls >=TLS1.2, explicit safe ciphers, zeroize keys, no key logs or dumps, certificate verification |
| Privilege escape | Unprivileged service/socket activation, irreversible drop before accept, no native module loading |
| Filesystem/syscall abuse | Config-derived Landlock and optional seccomp on Linux; verify denied outside-path accesses |
| Regex DoS | PCRE execution budgets, bounded subjects, adversarial patterns and engine differential tests |
| Log injection/secrets | Escape untrusted fields; combined-format byte tests; no credentials/private keys in diagnostics |
| Reload race | Validate before publish, immutable generations, retain in-flight config, transactional failure |
| Supply chain | Lockfile, license/source/duplicate/advisory gates, no OpenSSL, minimal reviewed dependencies, release SBOM |
| Local control socket misuse | Unix peer authentication and root/group permissions, bounded framing, explicit operation results |
| Partial admin writes/crashes | Exclusive writer coordination, recoverable snapshots/journal, validation/reload/probe, tested rollback |
| Unmanaged config destruction | Retain raw bytes/spans; marker-scoped edits; byte-exact undo; explicit --force for other changes |
| ACME/DNS credential theft | 0700 state, 0600 scoped tokens, no secret output/history leaks, DNS cleanup and staging-only tests |
| Irreversible certificate side effects | CA/CT publication and revocation are not file rollback; report and compensate where possible |
| Admin command/hook injection | Strict domain/path handling, explicit hooks, no shell expansion of untrusted values |
| Security profile lockout | Explain risky changes, explicit confirmation, staged HSTS, CSP Report-Only first |
| External audit abuse/misleading scores | Operator-selected targets, bounded probes, no local-data upload, distinguish origin and CDN evidence |

All owned crates forbid unsafe. Any exceptional FFI requires a new ADR and an
isolated barbican-sys crate with focused tests. panic=abort makes resource limits
and fuzzing essential; memory safety does not mean availability.

## Deployment and disclosure

Do not deploy this pre-alpha as a server. Debian 13 x86_64/aarch64 is the reference;
macOS is development-only. On Linux the serving process sets
`PR_SET_DUMPABLE=0` and `PR_SET_NO_NEW_PRIVS` before reading the configuration.
It disables dumps again after a UID change and on entry to a replacement
process after exec. These protections apply to direct starts and systemd.
The packaged units also restrict paths, capabilities and address families. Report suspected vulnerabilities privately to [bauber.xyz@gmail.com](mailto:bauber.xyz@gmail.com).

### Client certificate authentication

Barbican verifies certificate chains and handshake signatures with rustls. The client CA file supplies the advertised issuer names. The trusted CA file adds issuers without advertising them. Required verification returns HTTP 400 for an anonymous connection. A protected HTTP host that conflicts with the negotiated SNI returns 421. An untrusted client certificate triggers a TLS alert before routing. Client-authenticated sites perform a fresh handshake on each connection. Supported verification modes are `on`, `optional` and `off`. [Comparison with nginx](../tests/compat/tls_clients.py)

HTTP/2 is opt-in on dedicated TLS listeners. Each connection allows 16 concurrent streams, an 8 KiB decoded header list and 1,000 requests before retirement. The global response semaphore also applies to multiplexed requests. Request bodies in proxy mode use the existing bounded collector. A connection with a stalled stream reaches its inactivity deadline and releases its stream resources. A generation change sends GOAWAY so existing streams can finish.

### OCSP stapling

Responses are bound to the leaf and its issuer, signed by the issuer or an authorized OCSP signer, and checked for freshness before use. Set `ssl_stapling_verify on;` and `ssl_trusted_certificate` to validate the server chain against an explicit trust bundle. An absolute `ssl_stapling_file` loads a DER response on startup or reload. Otherwise the first handshake starts a background HTTP request to the responder named in the leaf. The process permits eight simultaneous five-second fetches with a 64 KiB response limit. A failed refresh or expired proof leaves the handshake without a staple. An invalid configured response fails strict validation. The default is off.

### PHP-FPM pools and script trees

Place PHP scripts in an administrator-controlled document root. Barbican checks
the normalized script beneath the open root without following symlinks before
dispatch. PHP-FPM then opens the script by pathname in its own process. Both
processes must see the same tree. Keep upload directories and all script path
components outside the control of untrusted writers. Protect Unix sockets and
their parent directories or restrict access to the loopback TCP pool. Use a
separate unprivileged pool identity where sites have different owners.

By default the client opens one connection per request. It forwards only verified regular
`.php` files. Incoming Proxy headers and header names with underscores are
excluded from CGI header variables. Configure PHP settings in the pool.
Barbican rejects `PHP_VALUE`, `PHP_ADMIN_VALUE` and `HTTP_PROXY` parameters.
Named FastCGI caches isolate groups and configuration generations. A failed or cancelled exchange closes the socket, including after a partially written POST. Only a validated reply permits reuse. Each request still verifies its script. Malformed or oversized replies fail the exchange. FastCGI stderr stays out of
the HTTP response. [Exchange limits](configuration.md#serve-php-directly-with-php-fpm)

## Linux static sandbox

Local uwsgi and SCGI applications over TCP use the same Landlock port grants as PHP-FPM. A reload that needs a new application port requires a supervised restart. Pathname Unix application sockets require ABI 9 or later and retain the startup inode grant through reload. [TCP application isolation](adr/045-sandbox-application-gateways.md) [Unix application isolation](adr/046-sandbox-unix-application-gateways.md)

Place `barbican_sandbox on;` in the main configuration or supply
`-g 'barbican_sandbox on;'` when sharing site configuration with nginx. Run
`barbican -t` with the same options and service identity as the daemon. Both
the checker and the server require kernel enforcement of Landlock ABI 3 and
seccomp filters. The default is off, including on macOS.

Keep the main configuration and all includes together, for example in
`/etc/barbican`. Put site content under a dedicated root, logs under a private
log directory and the PID under a private runtime directory. The daemon needs
ordinary Unix permissions on each resource. Every file in a granted directory
inherits that directory's sandbox access. Keep unrelated data outside it.
For local log timestamps the daemon grants read access to the system time-zone
file or the installed IANA zone selected by `TZ`. Use `TZ=UTC0` for UTC.

Signal-based reload can replace an include within the existing configuration
tree. Reopen can create a fresh log after rotation. Restart when changing a
granted directory or atomically replacing a credential granted as an individual
file outside a read tree. A rejected reload preserves the active generation.

For PHP-FPM over TCP, configure a numeric loopback pool. This requires Landlock ABI 4.
The kernel restricts TCP destination ports and Barbican selects the configured
loopback address. Restart the frontend when changing pool endpoints. Use a
loopback-only network namespace if kernel enforcement of the destination IP is
also required. PHP extensions and application file access belong to the separate
PHP-FPM process. [TCP pool isolation](adr/040-sandbox-tcp-php-pools.md)

For PHP-FPM over Unix sockets, configure `fastcgi_pass unix:/run/php/site.sock;`
and start the pool before running `barbican -t` or starting Barbican. Linux
7.1 introduced the required Landlock ABI 9. The service account needs ordinary
connect permission on the socket. Keep sockets separate from Barbican's writable
spool, log and PID directories. If PHP-FPM recreates its socket, restart Barbican
after the new pool is ready. Restoring the original socket inode also restores
access. [Unix pool isolation](adr/042-sandbox-unix-php-pools.md)

For HTTP reverse proxies, a literal `proxy_pass http://unix:/run/app/http.sock;`
grants the existing socket inode under the same ABI 9 rules as PHP-FPM. Restart
Barbican after the origin rebinds its socket. A numeric TCP origin or a named
group of TCP peers can also be used. Landlock grants the active and backup peers' destination ports. Create
each configured `proxy_temp_path` directory before startup (the default is
`proxy_temp` under the prefix), give the service account write access and keep
it separate from logs, PID, configuration and content. Use
`proxy_max_temp_file_size 0;` to run without a spool grant.
[Proxy isolation](adr/041-sandbox-tcp-http-proxy.md)

The packaged systemd service can publish its authenticated control socket with
`barbican_sandbox on;`. Use `barbican control status --json` to read the live
generation and `barbican control reload --json` to wait for the next one.
Changing a resource grant requires a restart. The packaged endpoint retains mode
`0660` and checks peer credentials. Supplementary members of the local
`barbican` group are resolved using read grants on `/etc/passwd` and
`/etc/group`. Restart after replacing either account file. A custom endpoint
uses mode `0600` in a protected directory owned by the daemon.
[Control socket isolation](adr/043-sandbox-systemd-control.md)

The manager notification datagram and private control listener are opened before
confinement. A notified daemon with outbound upstream connections requires
Landlock ABI 9, including TCP-only backends. Static sites retain the ABI 3
minimum. Use an external renewal process and a supervised restart for binary
upgrades. Online OCSP, in-process ACME and offline deployment probes require
further sandbox profiles. [Permission model](adr/039-linux-static-sandbox.md)
