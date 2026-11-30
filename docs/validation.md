# Verification record

## Foundation gate (2026-11-30)

Local macOS aarch64, Rust 1.100.1, MSRV Rust 1.98.1:

- `cargo fmt --all -- --check`: passed.
- `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`: passed.
- `cargo test --locked --workspace --all-features`: passed; two process-level CLI tests.
  Empty future crates have no tests and are not counted as implemented features.
- `cargo deny check`: advisories, bans, licenses and sources passed.
- `cargo audit --deny warnings`: passed, no advisory exceptions.
- `cargo build --locked --workspace --release`: passed.
- `cargo +1.98.1 test --locked --workspace --all-features`: passed.

The official macOS Rust 1.100.1 toolchain reported an LLVM dynamic-library lookup
warning during stripping; compilation succeeded. This is not Linux binary-size
or reproducibility evidence. Homebrew Rust 1.100.0 also passed the same checks.
Hosted CI must pass before phase 1 work begins; its run will be recorded here.
