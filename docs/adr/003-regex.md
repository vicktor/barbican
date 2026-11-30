# 003 — PCRE compatibility before optimization

- Status: Accepted
- Date: 2026-11-30

## Context

nginx patterns may use lookarounds and backreferences. The Rust regex crate
cannot represent all PCRE syntax. Configuration parsing must retain pattern bytes
without attempting to evaluate them.

## Options

PCRE2 everywhere; Rust regex only; or per-pattern dual-engine selection.

## Decision

Use pcre2 through its safe API as the initial semantic authority when routing and
rewrites are implemented. Enable JIT where supported with a tested fallback.
Do not add it during parsing-only work. Defer automatic regex fast paths until
both match and capture semantics are proven equivalent per pattern class.

## Consequences

PCRE2 is native code and backtracking can be expensive. Set match/depth/heap
budgets, bound subject lengths, and test adversarial patterns before network use.
If the safe wrapper cannot expose required limits, evaluate an isolated, reviewed
barbican-sys crate in a new ADR; never add unsafe casually to the parser.
Native linkage and PCRE2's license must be included in release/SBOM review.

## Validation and revisit criteria

Compare captures, case folding, empty matches and rewrite substitutions against
nginx PCRE2. Benchmark compile/JIT and worst-case execution; no performance claim
or claim of supported regex semantics exists until these tests pass.

## Sources

- https://github.com/BurntSushi/rust-pcre2
- https://www.pcre.org/current/doc/html/pcre2limits.html
- https://docs.rs/regex/latest/regex/#syntax
