# Phase 1 handoff

Phase 0 and its revised scope passed hosted CI before implementation began.
Phase 1 passed its acceptance gate on 2026-11-30.

## Delivered

- Lexer/parser for nginx byte syntax, nested blocks and source locations.
- Unmodified source retention for future safe managed-block edits.
- Source-ordered includes in files and global options, bounded byte globs,
  symlink-cycle detection, raw -T dumps and strict/lenient -t.
- Eight portable complete configs including actual output from the Certbot nginx plugin, plus original upstream inputs.
- Property/unit/process tests, generated compatibility matrix and nginx differential harness.
- Config lexer, parser and filesystem include fuzz targets, seed corpus and CI smoke campaigns.

## Acceptance results

The revised parser completed 74,200,201 executions in 3,601 seconds with ASan
and zero failure artifacts. See the [run record](validation/parser-hour.txt) and
[compressed full log](validation/parser-hour.log.gz).
The nginx differentials now cover token-buffer boundaries, EOF and include error
order, glob and dump edge cases, and the contexts and arguments of the ignored
worker settings. The generated matrix identifies the tested scope of include loading.

The owner confirmed the phase 1 corpus criterion on 2026-11-30. Test the eight
unmodified configurations with `-t -g 'barbican_compat lenient;'` for syntax
and include loading. Default `-t` must still reject unsupported semantics. Keep
both outcomes in the verification record as runtime support evolves.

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
