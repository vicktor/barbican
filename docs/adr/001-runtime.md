# 001 — Runtime baseline

- Status: Accepted (performance comparison pending)
- Date: 2026-11-30

## Context

nginx compatibility spans HTTP, filesystem operations, Unix sockets, TLS and
reload. Linux is the deployment platform; macOS must remain usable for development.
There is no serving implementation or benchmark yet.

## Options

1. tokio + hyper 1.x: shared ecosystem and portable async I/O; scheduling and
   allocation costs must be measured.
2. monoio/glommio thread-per-core with io_uring: possible locality and file-I/O
   advantages; Linux-specific execution and resource-sharing complexity.
3. pingora-core: reusable proxy machinery; integrating nginx semantics and
   selecting an OpenSSL-free TLS graph still require evaluation.

## Decision

Use tokio + hyper 1.x as the product-specified reference implementation. Keep
protocol/configuration code independent of executor types. Do not add runtime
crates until phase 2. This is a portability and integration decision, not a
claim that this option wins a performance comparison.

## Consequences

Blocking filesystem/PCRE work must not monopolize reactor threads. Static sendfile
and bounded buffer pools require measurement and safe APIs. Proxy implementation
must explicitly implement policies rather than inheriting nginx claims from a library.

## Validation and revisit criteria

Before optimizing, benchmark all candidates on the same Debian 13 machine, fixed
compiler, CPU affinity, config, file-cache state and workload. Record binary size,
RSS, idle connection memory, static 1 KB throughput and proxy p50/p99 with oha/wrk
and h2load, plus startup/reload. Reconsider with a new ADR if the baseline misses
release gates; do not select thread-per-core or Pingora on intuition.

## Sources

- https://tokio.rs/tokio/tutorial
- https://hyper.rs/
- https://github.com/bytedance/monoio
- https://github.com/DataDog/glommio
- https://github.com/cloudflare/pingora
