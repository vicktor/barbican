#!/bin/sh
# Build the pinned 8-bit interpreter for CI or a host with an older system PCRE2.
set -eu
prefix=${1:?usage: build-routing-pcre2.sh /absolute/prefix}
case "$prefix" in /*) ;; *) echo "use an absolute prefix" >&2; exit 1 ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
archive=https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.49/pcre2-10.49.tar.gz
# Release downloads redirect to expiring signed URLs. Fetch a fresh redirect if
# a proxy serves an expired one; the archive digest below pins both attempts.
fetch() {
  curl --fail --location --proto '=https' --tlsv1.2 --retry 2 "$1" -o pcre2.tar.gz
}
fetch "$archive" || fetch "$archive?retry=$(date +%s)"
printf '%s  %s\n' 929f0b20e62879252a15886b06c89f1edef61a363cbd5826fb041080a5e557ae pcre2.tar.gz | shasum -a 256 -c -
tar -xzf pcre2.tar.gz
cd pcre2-10.49
./configure --prefix="$prefix" --disable-shared --enable-static --disable-jit
make -j2
make install
