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

Phase 1 parsing, corpus and configuration CLI remain to be implemented.
