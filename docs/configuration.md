# Configuration implementation scope

## APIs and source preservation

barbican-config exports lex, parse, parse_with_limits and load. Syntax parsing is
independent of directive semantics and filesystem I/O. Words are byte vectors:
nginx does not require UTF-8. Quoting and escape decoding are nginx-shaped, not
shell parsing. Variables and PCRE patterns remain unevaluated. Source retains
all raw bytes and Span uses half-open byte ranges with one-based line/byte-column
positions. Comments and managed markers remain in source even though they are
not semantic AST nodes. This enables future range-based administration; no
editing, transaction or rollback implementation is claimed yet.

Includes expand in place, in deterministic path order. The -p prefix resolves a
relative -c path; relative includes use the resulting main file's directory,
including when a nested include resides elsewhere. Missing globs match no files;
missing literal files fail. Canonical paths detect active recursion (including
symlinks), while repeated nonrecursive includes still expand repeatedly. -T dumps
unique loaded filenames in encounter order with unmodified bytes.

## Current default limits

| Resource | Limit |
| --- | --- |
| Source bytes per file | 4 MiB |
| Total bytes read, including repeated includes | 16 MiB |
| Original bytes per token | 4096 |
| Tokens per file | 100,000 |
| Block nesting, including expanded blocks | 128 |
| Active include depth | 32 |
| Total file reads / glob matches | 1024 |
| Total expanded directives | 100,000 |

Library callers can tune limits; recursion still has hard caps. Oversized input
returns a located error. Configuration files are trusted administrator input:
this is not a filesystem containment sandbox. Symlink/change races and snapshots
for privileged administration require further design in phase 4. Normal reads
are limited even if file contents grow after metadata was checked.

## CLI policy and intentional limitations

-t validates loading plus the implemented policy; -T additionally dumps sources.
-c and -p accept joined or separate values; -g accepts simple global directives,
with blocks and includes explicitly rejected in this initial implementation.
-q hides successful summaries but preserves warnings/notices. -v/-V, -h/--help
are available. The CLI uses exit 0 for a completed check and exit 1 for errors.
-s recognizes reload/stop/quit/reopen but fails without sending signals. All
future administration commands fail without changes. No server can start.

Strict is the default. All serving semantics fail with source and an alternative.
barbican_compat lenient at top level, including through -g, downgrades unsupported
semantics to warnings, not syntax errors, I/O failures or malformed policy. A
notice explicitly says this is a syntax/loading check. worker_processes and
worker_connections have basic shape/value/context checks and emit ignored notices.
Data rows in map/geo/types are not mistaken for directive names; those blocks'
semantics remain unsupported. Arguments are omitted from compatibility diagnostics
to avoid printing credentials. -T intentionally exposes configuration contents,
as nginx does, and should not be published for secret-bearing configurations.

Glob edge behavior (invalid bracket expressions, escapes, locale ordering and
non-UTF-8 patterns) is not fully equivalent to libc glob. Literal non-UTF-8 paths
work on Unix. Consecutive '*' characters are collapsed to prevent the glob crate's
recursive '**' extension from changing nginx behavior. Full semantic context,
argument validation, resource opening and diagnostic wording parity remain
pending; the generic parser accepts some inputs nginx rejects semantically.
No 100% syntax or serving-compatibility claim is made on the initial test corpus.
