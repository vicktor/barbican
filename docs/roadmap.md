# Delivery roadmap

The product target is one Linux binary accepting nginx configuration without
rewrites. Syntax and directive semantics are separate contracts. A directive is
supported only after differential tests; ignored directives require notice;
unsupported directives require errors, except explicit barbican_compat lenient.

| Phase | Scope | Acceptance gate |
| --- | --- | --- |
| 0 | Workspace, CI, pinned MSRV, ADRs 001–004, threat model | Foundation CI gates pass |
| 1 | nginx lexer/parser, source positions, includes, -t/-T, representative corpus | Corpus acceptance, nginx error file/line parity, one hour parser fuzzing |
| 2 | Static HTTP, host/location selection, MIME/ranges/conditionals, logs, signals, reload, systemd, privileges | Differential semantics and documented static benchmark |
| 3 | HTTP proxy, upstream algorithms, WebSockets, real IP, PROXY protocol, rewrite/if/set/map/geo | Differential coverage for claimed support |
| 4 | rustls, SNI/ALPN/h2, cipher translation, OCSP/mTLS, Certbot | TLS and Certbot integration tests |
| 5 | FastCGI, uwsgi, SCGI | Unmodified WordPress/Laravel configs and FastAPI/gunicorn end to end |
| 6 | Limits, auth, ACLs, Landlock/seccomp, security headers, migration report | Security regression tests on Debian 13 |
| 7 | TCP/UDP stream, ssl_preread, authenticated destination-restricted CONNECT | No open forward proxy; protocol tests |
| 8 | Debian packaging, SBOM, reproducibility, migration docs, benchmarks | Measured release gates on both Linux architectures |
| Later | ACME, HTTP/3, caching, proxy-wasm, reverse tunnel, active health checks | Separate ADRs and acceptance tests |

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
