# Configuration fuzzing

The standalone, unpublished workspace contains byte-oriented config_lexer,
config_parser and config_includes targets. All forbid unsafe in owned code. Committed seeds
include real nginx syntax, variables/PCRE-shaped values, malformed quotes and
non-UTF-8 comments. The parser and lexer operate in memory. The include target
generates four files in a fresh temporary directory. Eight input bytes select
literal, wildcard, repeated, missing and cyclic includes from fixed paths. An
independent graph traversal checks success, directive order and unique dump order.

```sh
rustup toolchain install nightly-2026-11-29 --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
ASAN_OPTIONS=quarantine_size_mb=64 cargo +nightly-2026-11-29 fuzz run config_parser -- -max_total_time=3600 -max_len=65536
ASAN_OPTIONS=quarantine_size_mb=64 cargo +nightly-2026-11-29 fuzz run config_lexer -- -max_total_time=3600 -max_len=65536
ASAN_OPTIONS=quarantine_size_mb=64 cargo +nightly-2026-11-29 fuzz run config_includes -- -max_total_time=60 -max_len=8
```

Run from the repository root. CI runs brief bounded smoke campaigns daily and
on changes; a smoke test is not the phase 1 one-hour acceptance gate. Record
compiler, sanitizer, command, seed revision and elapsed duration with results.
With the pinned nightly and cargo-fuzz on PATH, `sh scripts/fuzz-parser-hour.sh`
saves the metadata, log, evolving corpus and any finding in a fresh temporary
directory, keeping the committed seeds intact.
HTTP/FastCGI/uwsgi/rewrite/location targets follow their implementations.

libfuzzer-sys 0.4.13 is test tooling only, reviewed 2026-11-30: maintained by
rust-fuzz/libfuzzer (registry updated 2026-06-04, not yanked), license
(MIT OR Apache-2.0) AND NCSA. The NCSA/LLVM permissive-license exception is scoped
to that crate in fuzz/deny.toml; it does not enter the shipped workspace. Audit
this separate lockfile as well as the main one. No RustSec package advisory was
present at dependency review; use current cargo-deny and cargo-audit before use.

AddressSanitizer remains enabled. Its freed-allocation quarantine is set to
64 MiB to keep instrumented runs bounded. A local run with the default quarantine
hit a 512 MiB RSS limit (25 MiB live allocations, 241 MiB quarantined); replaying
its saved 1,108-byte input 100 times succeeded. The rerun with a 64 MiB quarantine
completed. Keep the failed run in verification history rather than calling it a
pass or removing sanitizer checks.
