#!/bin/sh
set -eu
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny check
cargo audit --deny warnings
cargo deny --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check
cargo audit --file fuzz/Cargo.lock --deny warnings
cargo build --locked --workspace --release
