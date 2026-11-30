# Architecture decisions

| ADR | Decision |
| --- | --- |
| [001](001-runtime.md) | tokio + hyper 1.x as the baseline; benchmark before replacing it |
| [002](002-cryptography.md) | rustls + aws-lc-rs; FIPS is a separate validated build |
| [003](003-regex.md) | PCRE2 for semantic fidelity; no automatic regex substitution yet |
| [004](004-process-model.md) | One multithreaded process, systemd supervision, generation-based reload |
| [005](005-administration-boundaries.md) | Separate admin/control/shared ACME libraries; preserve source bytes; defer persistent formats |

These select future architecture; phases 0–1 do not implement the serving runtime.
