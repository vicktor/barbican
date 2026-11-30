<p align="center">
  <img src="./barbican.png" alt="Barbican logo" width="240">
</p>

# Barbican

A Rust web server and reverse proxy targeting nginx configuration compatibility on
Debian 13 (x86_64/aarch64), with macOS supported for development.

**Pre-alpha: configuration parsing works; this is not a functioning web server.**
No nginx runtime directive is currently claimed compatible. No performance results
are available. The CLI fails rather than pretending to serve traffic.

## Build and verify

Rust 1.100.1 is pinned for development. MSRV is 1.98 (tested at 1.98.1), stable
minus two minor versions as of 2026-11-30; advances require an explicit review.
See the [official release history](https://blog.rust-lang.org/releases/).

```sh
cargo build --locked
cargo test --locked --workspace
cargo run -p barbican-cli -- -v
# Explicit syntax/loading check; warnings do not imply serving support:
cargo run -p barbican-cli -- -t -p "$PWD/tests/configs" -c nginx-org/nginx.conf -g "barbican_compat lenient;"
cargo install cargo-deny --version 0.22.2 --locked
cargo install cargo-audit --version 0.23.0 --locked
sh scripts/check.sh
```

CI runs formatting, strict Clippy, tests, release builds, MSRV, license/source/
duplicate checks and RustSec auditing. Local commands use the same gates.

The workspace has 15 crates, including `barbican-control` and `barbican-admin`.
ACME and the administration CLI are required for v1.0, scheduled for phases 4–6.
See the [administration contract](docs/administration.md).

## Configuration parsing

The byte-oriented lexer/parser retains original source bytes and locations,
expands literal/glob includes with cycle/resource checks, and offers -t/-T,
-c/-p/-g, -v/-V and -q. Includes are relative to the main configuration directory,
as nginx resolves them. -T preserves raw file contents, including non-UTF-8 bytes.

Strict -t rejects unimplemented semantics. Explicit barbican_compat lenient
emits warnings and checks syntax/loading only. There is no server, ACME client,
control socket or administration behavior yet; those commands fail clearly.
See [parser scope and limits](docs/configuration.md), [phase 1 status](docs/phase-1-status.md)
and [executed verification](docs/validation.md). No 100% compatibility claim is made.

## Design

- [Roadmap and acceptance gates](docs/roadmap.md)
- [Architecture decisions](docs/adr/README.md)
- [Threat model](docs/security.md)
- [Compatibility matrix](docs/compat-matrix.md)
- [Dependency review](docs/dependencies.md)

Security takes precedence over compatibility; both take precedence over speed.
Runtime crates deliberately have no public implementation yet. Empty crates reserve
module boundaries; they do not return fake success. Future dependencies are not
linked until the corresponding implementation needs them.

Licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
Package names are local only (`publish = false`); crates.io publication is undecided.
On 2026-11-30, the crates.io API reported `barbican` already registered (0.2.4)
and `barbican-server` not found. No name has been reserved or published; the
published name needs owner approval before release.
