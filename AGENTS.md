# Barbican engineering instructions

Priority: security, then correctness and demonstrated nginx compatibility, then performance.
Read README.md, docs/roadmap.md, docs/administration.md, docs/security.md and docs/adr/ before changing architecture.

- Prefer codebase-memory-mcp search_graph, trace_path and get_code_snippet for code discovery;
  index the repository first if necessary. Use text search for non-code or insufficient graph results.
- Work phase by phase. Do not start a phase until the previous acceptance gate passes.
- Every owned Rust crate and target must forbid unsafe code. No OpenSSL dependencies.
- Do not add fake success, reachable todo!(), or claims without executed tests.
- Code, comments, commits and technical documentation are in English.
- Use rustfmt and clippy with pedantic and -D warnings; justify individual exceptions.
- Library errors use thiserror. anyhow is permitted only in the CLI. No unwrap/expect on request paths.
- Check dependency license, maintenance and advisories before adding it; explain additions in commits.
- Runtime logging uses tracing. Compatibility CLI output must preserve the documented streams.
- An unsupported directive fails -t with its source and a suggested alternative; never silently ignore it.
- Mark directive semantics supported only with nginx differential evidence. Update the generated matrix
  and CHANGELOG.md at phase boundaries. Syntax acceptance is not runtime compatibility.
- Record architecture decisions in new numbered ADRs; do not silently overturn old decisions.
- Use small Conventional Commits. Do not publish crates without confirming names with the owner.
- Include executed checks, remaining work and risks in task handoffs.

License: MIT OR Apache-2.0, confirmed by the owner. Packages remain unpublished.

Administration requirements (revised product brief):
- ACME v2 and Cloudflare DNS-01 belong in phase 4 / v1.0, not post-1.0.
- Admin commands must preserve unmanaged bytes, be idempotent, support --dry-run
  and --json, and validate/reload/health-check with rollback and history.
- Generated site configurations must also pass nginx -t. Keep Barbican-specific
  daemon policy separate from generated portable site configuration.
- Confirm irreversible persistent formats before implementation. Existing ADRs
  are not silently replaced; ADR 005 records the new boundaries.
- Never contact a production CA in tests. Use Pebble locally and staging for
  network integration; credentials must not be committed or logged.
