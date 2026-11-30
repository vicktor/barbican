# Changelog

## Unreleased

### Phase 0

- Establish the 13-crate workspace, pinned development toolchain and MSRV policy.
- Add strict formatting/lint/test/release and supply-chain CI gates.
- Record runtime, crypto, regex and process decisions and the initial threat model.
- Refuse server startup until a serving implementation exists.
- Confirm MIT OR Apache-2.0 licensing; keep all packages unpublished.

### Revised phase 0 scope

- Add barbican-control and barbican-admin boundaries (15 crates total).
- Move ACME, Cloudflare DNS-01, cert commands and renewal into v1.0 / phase 4.
- Record the transactional administration contract and expanded threat model.
- Retain ADRs 001–004; add ADR 005 for the administration/control boundaries.

### Phase 1 (in progress)

- Add a byte-preserving nginx lexer, recursive AST parser and original source spans.
- Expand relative/literal/glob includes with canonical cycle checks and bounded
  bytes, tokens, nesting, file reads and total expanded directives.
- Add strict -t and raw -T output, prefix/config/global options and explicit
  lenient warnings. Unimplemented serving, signals and admin commands fail clearly.
- Generate compatibility metadata from code, without claiming nginx serving semantics.
- Add eight portable deployment cases and original nginx/Debian/Certbot source fixtures.
- Add property, process and nginx differential tests plus two bounded fuzz targets
  with committed seeds and scheduled smoke CI.
- Keep the full phase 1 acceptance gate open; see docs/phase-1-status.md.
