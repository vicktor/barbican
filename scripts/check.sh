#!/bin/sh
set -eu
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny check
cargo audit --deny warnings
cargo build --locked --workspace --release
