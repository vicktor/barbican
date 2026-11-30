# Phase 1 handoff

Phase 0 and its revised scope passed hosted CI before implementation began.
Phase 1 is started, not closed. No work from serving phases 2–8 is implemented.

## Delivered

- Lexer/parser for nginx byte syntax, nested blocks and source locations.
- Unmodified source retention for future safe managed-block edits.
- Bounded include loading, symlink-cycle detection, raw -T dumps and strict/lenient -t.
- Eight portable complete configs plus original nginx.org, Debian and Certbot inputs.
- Property/unit/process tests, generated compatibility matrix and nginx differential harness.
- Config lexer/parser fuzz targets, seed corpus and CI smoke campaigns.

## Required before closing phase 1

1. Run and retain the full one-hour parser fuzz campaign; short smoke runs are not
   enough. Extend filesystem/include expansion fuzzing and broaden adversarial inputs.
2. Expand nginx differential coverage beyond the current reference: malformed
   globs/escapes, non-UTF-8 globs, long tokens, EOF/error precedence, -g includes,
   context/arity validation and exact diagnostic wording/stream behavior.
3. Add actual emitted Certbot installation snapshots in addition to upstream
   parser fixtures and the representative managed-output example. Keep provenance
   and normalization explicit. Real import/renewal is a phase 4 gate.
4. Resolve the brief's phase-1 gate tension explicitly: strict -t must reject
   unimplemented serving directives, while the corpus contains future-phase
   directives. Current syntax/loading tests and explicit lenient CLI checks pass;
   default strict -t deliberately fails the corpus. Do not close this gate by
   silently treating future semantics as supported. Agree on syntax-only acceptance
   or implement the corresponding semantics before claiming strict corpus success.
5. Complete the compatibility registry's context/argument metadata and ignored
   directive checks as semantic implementation expands. Include loading remains
   marked unsupported for full nginx parity despite the implemented common subset.

## Risks

The parser is not a production configuration validator, a filesystem sandbox or
an HTTP server. PCRE expressions and variables are retained, not executed. Limits
intentionally bound exceptionally large configurations. Immutable snapshots for
transactional administration and stable persistent formats are not designed yet;
format approval is still needed before phase 4 implementation. Performance,
FIPS compliance, TLS/ACME behavior and security-profile grades are unmeasured.

## Repository layout

```text
barbican/
├── Cargo.toml / Cargo.lock / rust-toolchain.toml / deny.toml
├── AGENTS.md / README.md / CHANGELOG.md / LICENSE-{MIT,APACHE}
├── .github/workflows/{ci,fuzz}.yml
├── crates/
│   ├── barbican-config/   # AST, lexer, parser, loader, compatibility + tests
│   ├── barbican-cli/      # actual validation CLI + process tests
│   ├── barbican-core/     # remaining crates reserve boundaries only
│   ├── barbican-http/
│   ├── barbican-static/
│   ├── barbican-proxy/
│   ├── barbican-fastcgi/
│   ├── barbican-uwsgi/
│   ├── barbican-stream/
│   ├── barbican-tls/
│   ├── barbican-acme/
│   ├── barbican-limits/
│   ├── barbican-log/
│   ├── barbican-control/
│   └── barbican-admin/
├── tests/{configs,compat,e2e,support}/
├── fuzz/{fuzz_targets,corpus}/ + separate lockfile and license policy
├── scripts/{check,build-nginx-reference}.sh
├── benches/ / packaging/  # future work, no fake implementation
└── docs/
    ├── adr/001–005 + template
    ├── administration.md / configuration.md / security.md
    ├── compat-matrix.md / dependencies.md / roadmap.md
    └── phase-1-status.md / validation.md
```
