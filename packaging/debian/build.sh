#!/bin/sh
# Build inside a clean Linux checkout with the pinned release tools on PATH.
set -eu
out=${1:?supply an absolute output directory}
case "$out" in /*) ;; *) echo 'supply an absolute output directory' >&2; exit 1 ;; esac
: "${SOURCE_DATE_EPOCH:?use the source commit timestamp}"
test "$(pkg-config --modversion libpcre2-8)" = 10.49
mkdir -p "$out"
export CARGO_INCREMENTAL=0
arch=$(dpkg --print-architecture)
sh packaging/debian/link-release.sh
unwinder=$(cc -print-file-name=libgcc_eh.a)
cargo deb --no-build -p barbican-cli -o "$out/barbican-web_$arch.deb"
cargo cyclonedx --manifest-path crates/barbican-cli/Cargo.toml --all --describe binaries --format json --spec-version 1.6
python3 packaging/debian/sbom.py crates/barbican-cli/barbican_bin.cdx.json "$out/barbican-web_$arch.deb" "$out/barbican-web_$arch.cdx.json" "$unwinder"
