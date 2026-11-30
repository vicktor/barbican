# Barbican

A Rust web server and reverse proxy targeting nginx configuration compatibility on
Debian 13 (x86_64/aarch64), with macOS supported for development.

**Pre-alpha: this is a foundation workspace, not a functioning web server.**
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
cargo install cargo-deny --version 0.22.2 --locked
cargo install cargo-audit --version 0.23.0 --locked
sh scripts/check.sh
```

CI runs formatting, strict Clippy, tests, release builds, MSRV, license/source/
duplicate checks and RustSec auditing. Local commands use the same gates.

The workspace has 15 crates, including `barbican-control` and `barbican-admin`.
ACME and the administration CLI are required for v1.0, scheduled for phases 4–6.
See the [administration contract](docs/administration.md).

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
