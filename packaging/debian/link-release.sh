#!/bin/sh
# Use the Debian package's glibc-only link for both distribution and benchmarks.
set -eu
unwinder=$(cc -print-file-name=libgcc_eh.a)
test -f "$unwinder"
exec cargo rustc --release --locked -p barbican-cli --bin barbican -- -L "native=$(dirname "$unwinder")" -l static=gcc_eh
