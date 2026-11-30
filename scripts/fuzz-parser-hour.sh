#!/bin/sh
# Run from the repository root with the fuzz nightly and cargo-fuzz on PATH.
set -eu
run_dir=$(mktemp -d "${TMPDIR:-/tmp}/barbican-parser-hour.XXXXXX")
echo "Parser fuzz evidence: $run_dir"
mkdir "$run_dir/corpus" "$run_dir/artifacts"
cp fuzz/corpus/config_parser/* "$run_dir/corpus/"
export ASAN_OPTIONS=quarantine_size_mb=64
set -- cargo fuzz run config_parser "$run_dir/corpus" -- -max_total_time=3600 \
    -max_len=65536 -timeout=10 -rss_limit_mb=1024 -print_final_stats=1 \
    "-artifact_prefix=$run_dir/artifacts/"
{
    date -u '+start=%Y-%m-%dT%H:%M:%SZ'
    git rev-parse HEAD
    git status --short -- crates/barbican-config/src fuzz
    for path in crates/barbican-config/src/ast.rs crates/barbican-config/src/lexer.rs \
        crates/barbican-config/src/parser.rs fuzz/fuzz_targets/config_parser.rs \
        fuzz/corpus/config_parser/*; do
        printf '%s %s\n' "$(git hash-object "$path")" "$path"
    done
    rustc -vV
    cargo fuzz --version
    uname -sm
    echo "ASAN_OPTIONS=$ASAN_OPTIONS"
    echo "$*"
} > "$run_dir/metadata.txt"
status=0
"$@" > "$run_dir/run.log" 2>&1 || status=$?
{
    date -u '+end=%Y-%m-%dT%H:%M:%SZ'
    echo "exit=$status"
} >> "$run_dir/metadata.txt"
tail -n 8 "$run_dir/run.log"
exit "$status"
