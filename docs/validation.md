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
Hosted CI passed before phase 1 implementation began:
https://github.com/vicktor/barbican/actions/runs/46440693532 (commit be5c777).
Linux x86_64, Linux aarch64, macOS, MSRV and supply-chain jobs all succeeded.

## Revised foundation gate (2026-11-30)

The revised 15-crate workspace passed the same local formatting, strict lint,
workspace test, cargo-deny, cargo-audit, release and MSRV gates. ADR 005 and
docs/administration.md record the added scope without claiming implementation.

The revised foundation's hosted CI also passed before continuing phase 1:
https://github.com/vicktor/barbican/actions/runs/46442164035 (commit fa8e3a3).

## Initial phase 1 verification (2026-11-30)

- Pinned Rust 1.100.1: formatting (main and fuzz workspaces), Clippy with
  all/pedantic and -D warnings, workspace tests and release build passed.
- 36 meaningful integration/property/process tests passed; no failures or skips.
  The two property tests each use 512 generated inputs. Empty reserved crates
  contribute no test coverage and are not counted as implemented behavior.
- MSRV 1.98.1 tests passed (final hosted run also checks this).
- Main and fuzz lockfiles passed cargo-deny and cargo-audit without advisory
  exceptions. Unicode data and the tooling-only libFuzzer NCSA license are explicit.
- `python3 tests/compat/config_syntax.py --nginx <nginx-1.28.0>`: 30 passed.
  This includes 12 matched syntax-error filename/line cases, eight positive
  lexical cases, byte-identical include -T output, an included-file error,
  and eight portable corpus configurations. No server is started.
- Corpus default strict -t: 8/8 rejected for unimplemented semantics, as required
  by the strict policy. With `-g 'barbican_compat lenient;'`: 8/8 accepted with
  warnings and an explicit syntax/loading-only notice.
- Local fuzz smoke, nightly-2026-11-29 + AddressSanitizer, 64 MiB quarantine,
  max_len=8192, RSS cap 512 MiB: parser 951,434 executions in 31 seconds; lexer
  1,679,882 executions in 31 seconds, no crashes. This is not the one-hour gate.
- An earlier parser smoke with the default ASan quarantine hit its 512 MiB RSS
  cap after about 642k iterations: 25 MiB live heap and 241 MiB quarantined.
  The saved 1,108-byte input passed 100 replays. The bounded-quarantine rerun
  completed at 190 MiB RSS. No sanitizer was disabled or parser crash suppressed.

The local toolchains and reference binary were installed only under /private/tmp;
no system nginx service, CA order, DNS record or production configuration was changed.
The release strip warning in the initial toolchain was resolved locally for the
final build by linking its existing libLLVM into the rust-objcopy lookup directory
inside the temporary toolchain. This
is development-host evidence only, not the release performance acceptance gate.

The Certbot case uses a byte-for-byte snapshot generated offline by the official
nginx plugin. The Debian and Certbot fixtures use unprivileged ports so Linux CI
can validate both binaries without root. See [phase-1-status.md](phase-1-status.md)
for remaining criteria.

Raw command outputs (repository paths normalized):

- [cargo test](validation/cargo-test.txt)
- [barbican -t over the corpus, strict and lenient](validation/corpus-cli.txt)
- [nginx differential results](validation/nginx-differential.json)

## Phase 1 parser and include verification (2026-11-30)

The owner approved the unmodified corpus in explicit lenient mode for syntax
and loading. The harness also requires default strict validation to reject each
corpus configuration with its source and an alternative for unsupported semantics.

- On macOS arm64, pinned Rust 1.100.1 and MSRV 1.98.1 each passed all 49 tests.
  Formatting, pedantic Clippy with warnings denied, release build and supply-chain
  checks for the main and fuzz lockfiles passed.
- The nginx 1.28.0 harness passed 93 checks on macOS, including eight corpus
  successes and eight expected strict failures. Cases exercise diagnostics and
  streams, include ordering, unchanged dump bytes and filename patterns. Linux
  adds an invalid-UTF-8 filename fixture on a filesystem that accepts it.
- The revised lexer completed 1,794,784 ASan fuzz executions in 61 seconds.
  The filesystem include model completed 80,253 in 61 seconds. Peak RSS was
  211 MiB and 150 MiB respectively with a 64 MiB ASan quarantine.

The linked command outputs above reflect this verification. The earlier counts
describe the initial implementation.

The parser completed **74,200,201 executions in 3,601 seconds** with exit 0
and zero failure artifacts. Peak RSS was 277 MiB. The source and seed blobs
match commit cf7290d. The [run record](validation/parser-hour.txt) contains the
command, seed, compiler, source hashes and counters. The [full compressed
log](validation/parser-hour.log.gz) retains the output with local paths normalized.

Hosted [cross-platform CI](https://github.com/vicktor/barbican/actions/runs/46451107797)
and [fuzz smoke](https://github.com/vicktor/barbican/actions/runs/46451108129)
passed. Linux ran 94 differential checks, including a raw, non-UTF-8 matched
filename. GitHub retried the macOS job after a runner capacity cancellation.

## First native static HTTP slice (2026-11-30)

On macOS arm64, the example passed strict `barbican -t`. The normal foreground
command bound 127.0.0.1:18081 and returned HTTP 200, `Server: Barbican`,
`Content-Type: text/html` and the example's exact 603 bytes. A separate nginx
listener on port 18080 returned the same bytes.

The [static differential](../tests/compat/static_http.py) passed 18 HTTP cases
across four configurations on both nginx 1.28.0 and Barbican. Checks include
GET and HEAD, missing files, re-reading edited content, built-in and fallback
media types, and inherited and overridden roots and index names. The macOS
configuration differential still passed all 93 checks.

Pinned Rust 1.100.1 and MSRV 1.98.1 each passed 61 workspace tests on macOS.
Both formatting checks, strict Clippy, both lockfile audits/license checks and
the release build passed. Host and location selection, full MIME tables, ranges,
conditional requests, access logging, reload, systemd and performance comparison
remain open for phase 2.

## Persistent HTTP and connection load (2026-11-30)

On macOS arm64 the release server reused a socket for HEAD and a 262,221-byte
gallery JPEG and closed it after 15 seconds idle. The nginx differential
checked reuse across 200 and 404 responses, pipelined request order, explicit
close, and close on request 1,000. The static content cases passed alongside
the workspace tests, strict lint, release build and both lockfile audits.

The [keep-alive benchmark](../benches/results/2026-11-30-m4-max-keepalive-86dffd4.md)
isolates the initial change. The [connection load results](../benches/results/2026-11-30-m4-max-connections-b4ae741.md)
compare the final listener with one nginx worker and with automatic workers.

The [256-connection comparison](../benches/results/2026-11-30-m4-max-256-929d32c.md)
records the macOS scheduler and file-buffer experiments, followed by 12 balanced
rounds against the previous release build and nginx with 16 workers. For the six-
gallery burst, revision 929d32c served 4,945 galleries/s with a 58.83 ms gallery
p95. The same host ran all 61 workspace tests, strict Clippy, rustfmt, the release
build and the 22-case static HTTP differential successfully.

The [three-load gallery comparison](../benches/results/2026-11-30-m4-max-readers-2889344.md)
profiles macOS file scheduling and compares release 2889344 with the previous
binary and nginx with 16 observed workers. At 32 active connections its
six-gallery bursts reached 5,689 galleries/s, against 4,716 before and 4,791
for nginx. The release also passed the 61 workspace tests, strict Clippy,
formatting and all 22 static HTTP differential cases on this Mac.

## Static ranges and preconditions

On macOS arm64, the release binary and nginx 1.28.0 matched on 112 GET/HEAD
cases using the same files, configuration and fixed modification times. The
differential checks 200, 206, 304, 412 and 416, representation headers,
lengths and body bytes, accounting for multipart boundary tokens and server
identity in error pages. It also checks connection reuse across partial HEAD,
304, partial GET and full GET.

The comparison covers closed, open-ended, suffix, clipped, unsatisfiable and
multipart byte ranges. If-Match and If-Unmodified-Since run before cache
validation. When both If-Modified-Since and If-None-Match are present, nginx
requires both to match to return 304. If-Range requires the exact strong ETag
or modification date. A same-size replacement with a new mtime invalidated
the old tag. As in nginx, tags have whole-second mtime and size granularity.

This covers the default policy for static files within the existing 1 MiB
limit. Barbican bounds multipart framing separately, falling back to the full
representation when its estimated overhead exceeds 1 MiB. Configurable
`max_ranges`, `etag` and `if_modified_since` are outside this comparison.

The same run verified duplicate-field handling (first Range wins, duplicate
preconditions return 400), all 22 earlier static HTTP cases and descriptor
reads across file replacement and truncation. Header dates cover standard HTTP
formats and invalid input cases. Nonstandard date spellings accepted by nginx's
permissive parser are outside the evidence.

Ordinary GET throughput was also measured with the existing three-server
gallery runner, 12 rounds and six galleries per connection on the same Mac.
Results are median completed galleries/s. Both servers used a warm filesystem
cache and nginx had 16 observed workers.

| Active connections | Previous Barbican | With validators | nginx 1.28.0 |
| ---: | ---: | ---: | ---: |
| 32 | 5,205 | 4,982 | 4,537 |
| 128 | 3,639 | 3,526 | 3,526 |
| 256 | 3,329 | 3,244 | 3,232 |

### Ordinary GETs after optimizing queued reads

On the same M4 Max, e46189a improved six-gallery burst throughput over e279ffa
by 4.1%, 4.3% and 3.3% at 32, 128 and 256 active connections. In the same rounds
it beat nginx 1.28.0 with 16 workers by 14.4%, 11.1% and 3.8%. With 30 galleries
per socket the respective leads over nginx were 14.9%, 9.5% and 5.0%. The
median round-level gallery p95 also fell at all three loads in both matrices.
The release passed the same 112 range/conditional and 22 static HTTP cases.
The [benchmark report](../benches/results/2026-11-30-m4-max-ordinary-e46189a.md)
includes the interleaved comparison, per-stage timings and a distinct-path control.

## Static virtual hosts and locations

On macOS arm64, Barbican and nginx 1.28.0 each accepted and served the same two
configuration files on the same socket, in turn. Each configured nine servers.
One chose an explicit default server and the other used declaration order.
The routing differential compares expected file bytes and HTTP representation
headers. Its 88 cases cover aliases, Host with a port or trailing dot, longest
wildcards, regex order, HTTP/1.0 without Host, exact and nested locations,
normalized paths, PCRE2 backreferences, case folding, index redirection across
roots, inherited MIME type, HEAD, Range, conditional GET and missing files.
Each process also served 64 concurrent-client GETs per configuration, with
identical paths on different virtual hosts. Host changes on a reused connection
selected the correct file on every request.

The same release passed 112 range and conditional cases, 22 previous static
HTTP cases and 93 configuration differential cases. The new selector tests
also check strict rejection of invalid configurations and the PCRE2 depth
budget. The reference checks run in the existing static differential CI job.
[Routing fixture and assertions](../tests/compat/routing_http.py)

## Configured static MIME types

On macOS arm64, Barbican and nginx 1.28.0 loaded the same configuration, the
corpus `mime.types` file and a second file containing inline table rows.
All 131 responses matched, including every one of the corpus table's 110
extensions. The harness compared status, representation headers and body
bytes, normalizing the per-response multipart boundary. It covered inheritance
across hosts and nested locations, empty tables, duplicate mappings across
blocks, case folding, index redirection, conditional GET, HEAD and byte ranges.
Both strict configuration checks warned about the duplicate extension.
[Executable comparison](../tests/compat/mime_http.py)

## Combined access logs

The macOS arm64 release and nginx 1.28.0 served identical requests from the same
config and port in turn. Both ran in Europe/Madrid within one real clock second.
The comparison checked four complete files, including pre-existing contents and
14 new lines, byte for byte. It also checked the local timestamp independently.
The cases cover the default destination, explicit and implicit combined format,
multiple logs, host and location inheritance, suppression, index redirects,
query bytes, Basic usernames, absent/empty/repeated headers and hexadecimal
escaping. The same keep-alive socket carried 200, 206, 304 and HEAD 404 responses.

Initially the default GET 404 had an empty body in Barbican. The current
static handler returns the generated HTML error page. The macOS comparison
now matches 16 records, including GET and HEAD for a configured 96-byte
error document. The built-in 404 responses measured 149 bytes for Barbican and
153 for nginx 1.28.0, with only the server signature differing. Each log counts
the bytes actually sent. An interrupted-write unit
case checks the byte counter across header fragments and partial body data.
The harness also checks both strict config checkers against unavailable log
paths. [Executable comparison](../tests/compat/access_log.py)

## PID files and access log rotation

On macOS arm64, Barbican and nginx 1.28.0 each served the same configuration
and requests with a default PID path, a prefix-relative path, and an absolute
path set with `-g`. Each PID file identified the live foreground process.
A configuration test preserved the running PID, and TERM removed it at shutdown.

For each configuration the client held one HTTP/1.1 connection open, renamed
both logs, and sent a marked GET that still appeared in both archived files.
After `-s reopen`, one log switched to the new file while the destination with
a missing directory kept accepting records in the old file. A second reopen
after restoring the directory appended to a prepopulated replacement.
The final request appeared exactly once in both active files, and both
archives kept their previous bytes. [Executable comparison](../tests/compat/reopen.py)

## Fast and graceful shutdown

The macOS arm64 differential sends a real command after receiving the headers
and first byte of a 1 MiB download. Both daemons use `listen ... sndbuf=32k` and the client sets a small TCP
receive window. A receive window alone allowed Linux to queue the entire
response before TERM in an earlier run. For both Barbican and nginx 1.28.0, `stop` exited before the reader resumed,
leaving a prefix of the file. The prefix length depends on socket buffering.
With `quit`, the listener and an idle keep-alive socket closed while the
download was still active. Both processes delivered all 1,048,576 bytes in order
and removed their PID file. [Download and signal harness](../tests/compat/shutdown.py)

In the 2026-12-01 macOS arm64 release rerun, the client received 343,586 bytes
from Barbican and 376,572 from nginx after fast shutdown. Both graceful runs
delivered all 1,048,576 bytes. The rotation and reload comparisons also passed.

## Ordered directory indexes

The macOS and Debian arm64 differentials checked 20 GET and HEAD responses
for ordered candidates, repeated directives, inheritance, aliases, directory
probes, MIME selection, missing indexes and internal redirects with arguments.
After deleting the first candidate, both servers selected the next file on the
existing connection. An index that named a directory produced the same slash
redirect in the multi-index fixture. [Executable comparison](../tests/compat/index_http.py)

## Multiple HTTP listeners

On macOS and Debian arm64, Barbican and nginx 1.28.0 selected a shared virtual host,
separate defaults, and port-specific roots for the same Host over persistent
connections. Directory redirects used the port that accepted the request.
A failed attempt to add two ports kept both original listeners serving and
released the socket staged before the failed bind. A subsequent HUP kept one
port, added two, removed the fourth, and delivered every byte of the held 1 MiB
download from the retired port under the original PID. The Linux service tests
also verified a manager-supplied listener alongside a directly bound socket,
and two low ports serving with the configured unprivileged credentials.
[HTTP differential](../tests/compat/listen_endpoints.py)

## TCP listen backlog

nginx 1.28.0 and Barbican accepted socket options on one declaration of a
shared address and rejected split or duplicate declarations and malformed
backlog values. On Debian arm64, `ss` showed an effective queue of 7 after
`backlog=2 backlog=7`, 23 after a live reload, and 511 after removing the
option. Each reload also switched the served index. The syntax and live
content comparisons passed on macOS arm64.
[Backlog comparison](../tests/compat/listen_backlog.py)

## Configuration reload

The macOS arm64 release and nginx 1.28.0 accepted an edited include on HUP.
New connections returned the new root's marker while the held download from
the previous root finished byte for byte. Invalid syntax, an unavailable log
directory and an occupied replacement port each produced a diagnostic while
the previous root remained reachable. After releasing the port, both daemons
moved to it, closed the old listener and kept the same PID.

A Debian arm64 reload probe also exposed an intermittent reset from Barbican on
a newly accepted connection. The regression opens a fresh socket before the
held download confirms admission, waits for a new connection to serve the new
root, then checks that the first socket serves the old root once and closes.
The first request retains its header deadline. Idle keep-alive connections
still retire on reload. After the fix, 24 consecutive Debian arm64 comparisons
passed two backlog changes per daemon, including the kernel queue checks.
[Reload comparison](../tests/compat/reload.py)

## Service supervision

The notification harness passes a bound listener and records the UNIX datagrams
from the actual server. It checks readiness after PID publication, monotonic
reload timestamps, success and failure status, graceful shutdown, and startup
failure for a mismatched activated listener. The system-manager CI test installs
isolated copies of the packaged units on its disposable Linux runner and checks
systemctl reload, activation and the running process credentials.
[Protocol test](../tests/service/notify.py) and [manager test](../tests/service/systemd.py)

The Linux/amd64 release passed the static HTTP suite in a Debian 13 container
on the arm64 development host. With the bounded send buffer, stop delivered
69,632 bytes on nginx and 61,222 on Barbican in this run. Quit delivered the
full MiB on each. Reopen, reload rollback, manager protocol notifications and
unit-file verification also passed. The combined log fixture waits for its
readiness HEAD to be logged before sending requests over a separate connection.

The GitHub Linux system-manager job passed direct startup, socket activation,
two generations of HTTP responses, reload failure reporting and dynamic-user
checks with journal output explicit for the activated unit.
The fixture now stages its executable in a temporary directory under `/opt`.
The runner had rejected execution from `/run` during unit verification. The
unit files and PID still use `/run`. [Linux rerun](https://github.com/vicktor/barbican/actions/runs/46535977639)

## Linux privilege drop

In a Debian 13 test container, root-started Barbican and nginx 1.28.0 served a
public file on loopback port 800 and returned 403 for a root-only file. Both
the short `user www-data;` and explicit group form yielded the same real,
effective, saved and filesystem IDs in Barbican and the nginx worker.
Barbican also had no permitted, effective, inheritable or ambient capabilities
and had set no-new-privileges. Root, missing identities and missing explicit
account configuration failed before PID publication.
[Identity comparison](../tests/service/credentials.py)

## Static aliases

The literal-path comparison checks 26 responses from each daemon. It covers
prefix replacement (including partial filename prefixes), exact and regex
locations, relative and absolute targets, nested inheritance and root overrides,
single decoding, index redirection to a different file under the same directory,
MIME by public filename, GET, HEAD, a partial response and a missing file.
[Alias comparison](../tests/compat/alias_http.py)

A further 12 GET/HEAD responses exercise numbered and named PCRE2 captures,
braced names, nested regex inheritance, absent optional groups, literal
percent signs in filenames. The complete alias fixture
compares 38 responses per server.

Six further GET/HEAD cases compare directory 301 responses, including an exact
alias, a nested directory, an escaped space and a query. The Location header
uses the normalized Host and actual listener port. HEAD has the same entity
length as GET within each server; each server identifies itself in the body.

## Ordered static file probes

A macOS arm64 release and nginx 1.28.0 matched on 37 requests using one
configuration. GET and HEAD verified ordered hits, own-location MIME types,
server and child scope, file permission errors, directory redirects and index
reselection. Other cases covered alias candidates, named and URI fallbacks,
query replacement and clearing, missing files, explicit statuses, a redirect
cycle and a ranged download. The fixture checks error status, successful file
bytes and headers, and redirect destinations.
[Executable comparison](../tests/compat/try_files.py)

## Terminal rewrite responses

On macOS arm64, release Barbican and nginx 1.28.0 handled 53 requests with the
same configuration. The comparison covers generated and custom error bodies,
GET and HEAD, bodyless POST, redirects, variables before and after internal
routing, an HTTP/1.0 request without Host, and conditional GETs. In both
servers, GET and HEAD with `return 444;` closed the socket before a response
and logged status 444 with zero body bytes.

The fixture compares status, destination, media type, entity length and bytes,
normalizing the product signature in generated HTML. For explicit `return
304;`, both send an empty body and the configured media type. nginx includes
`Content-Length: 0` and Barbican's HTTP encoder omits that header on GET.
[Executable comparison](../tests/compat/return_http.py)

## Custom error pages

A macOS arm64 release and nginx 1.28.0 matched on 53 requests to the same
configuration. The fixture compares status, body, length, media type, redirect
destination, range headers, ETag and Last-Modified. Cases include static
files and aliases, preserved and replaced statuses, failed documents, named
handlers, external URLs, repeated mappings, bounded recursion and successful
range and conditional responses when the replacement status is 200.
Generated HTML comparisons account for the product signature. Separate log
assertions verify that an internal redirect uses the final location's log
destination and retains the original client request line.
[Executable comparison](../tests/compat/error_page.py)

## Error log routing and rotation

Release builds on macOS arm64 and in Debian 13 amd64 on the development Mac
passed the same error-log fixture against nginx 1.28.0. It checks which files
receive error and info records, including the implicit `logs/error.log`, HTTP
and server overrides, nested locations, repeated destinations and stderr.
Both servers logged lookup failures in the originating location through an
internal redirect, skipped configured 404 responses and unsuccessful
`try_files` probes, and logged a keep-alive disconnect at info. Both rejected
a declared destination with a missing parent during `-t`.

After a rename, a request reached the old inode until `-s reopen` switched
the destination. Subsequent requests reached the new file and left the
archived bytes unchanged. The comparison checks severity, client request and
destination. Diagnostic text, PIDs and timestamps are implementation-specific.
Barbican omits the original query and authorization header from request diagnostics.
[Executable comparison](../tests/compat/error_log.py)


## Debian static performance

The native Debian 13 CI comparison used four logical CPUs and four nginx
workers on each architecture. A second native arm64 run used two vCPUs and
two nginx workers in a Linux VM on the development Mac. Both servers shared
each host with the client. The release executable's SHA-256 matched between
the arm64 VM and the arm64 CI runner. nginx was 1.28.0 in all three runs.

Each cell gives the median rate for Barbican / nginx and Barbican's percentage
of nginx. Six rounds alternated server order after warm-up. The gallery unit
is one HTML response plus four images. The 1 KiB unit is one HTTP/1.1 GET.
Asset digests matched before measurement. wrk's response callback checked
the status and all 1,024 bytes for every completed request.

| Host | Workload | 32 active | 128 active | 256 active |
| --- | --- | ---: | ---: | ---: |
| ci-amd64 | gallery (galleries/s) | 2,744 / 2,764 (99.3%) | 2,205 / 2,126 (103.7%) | 1,961 / 2,059 (95.2%) |
| ci-amd64 | 1KiB (requests/s) | 147,715 / 212,429 (69.5%) | 154,839 / 218,507 (70.9%) | 153,509 / 222,549 (69.0%) |
| ci-arm64 | gallery (galleries/s) | 2,244 / 2,104 (106.7%) | 1,699 / 1,734 (97.9%) | 1,835 / 1,849 (99.3%) |
| ci-arm64 | 1KiB (requests/s) | 91,155 / 161,356 (56.5%) | 102,991 / 177,827 (57.9%) | 105,181 / 177,512 (59.3%) |
| local-arm64 | gallery (galleries/s) | 4,891 / 6,387 (76.6%) | 4,445 / 5,576 (79.7%) | 5,135 / 5,598 (91.7%) |
| local-arm64 | 1KiB (requests/s) | 219,969 / 291,871 (75.4%) | 206,585 / 308,298 (67.0%) | 192,365 / 307,125 (62.6%) |

The 1 KiB release target is 90% of nginx. Both CI jobs completed the workloads,
uploaded their raw data and failed the throughput check at all three counts.
Phase 2 performance work remains open. The raw artifacts include per-trial
rates and latency, the median and range, server/client CPU seconds, connection
errors and the observed CPU and worker counts.

[CI run](https://github.com/vicktor/barbican/actions/runs/46534043024) ·
[amd64 trials](../benches/results/2026-12-01-debian13-ci-amd64.json) ·
[arm64 trials](../benches/results/2026-12-01-debian13-ci-arm64.json) ·
[arm64 VM trials](../benches/results/2026-12-01-debian13-local-arm64.json)

On the two-vCPU VM, four alternating trials compared the same binary with one
Tokio I/O worker and the normal two. At 256 connections, one worker improved
median gallery throughput from 4,832 to 5,317 galleries/s, while 1 KiB throughput
fell from 215,878 to 166,267 requests/s. In a separate comparison, raising the
response admission limit from 32 to 64 yielded 218,113 versus 226,073 requests/s
at that concurrency. Neither setting improved sustained small-file throughput.
A sequential in-memory Hyper measurement serving the same 1 KiB response
200,000 times per trial measured about 357 ns/request with a new HTTP connection
per request and 253 ns/request with connection reuse. This isolates parser and
writer setup and excludes file access, socket I/O and task scheduling.

A separate 12-second CPU profile on the local arm64 VM used a release build
with symbols and frame pointers. At 32 and 256 connections, respectively,
the server accumulated 3,379 and 3,428 samples. The response flush stack
accounted for 27.0% and 26.4% of samples, including the write stack at 19.9%
and 19.4%. Blocking task submission appeared in 8.3% and 9.6%.
These inclusive shares overlap and measure sampled CPU time. The client
verified all 2,824,745 and 2,602,263 responses in the two runs.

### Scheduling concurrent reads

A Linux candidate gave runnable connections one scheduling turn to join a
pending full GET before submitting its disk read. The worker seals the group
before opening the file, so a later request still sees completed edits. Ranges,
conditional requests and HEAD retain their independent reads.

| Candidate host | Workload, relative to nginx | 32 active | 128 active | 256 active |
| --- | --- | ---: | ---: | ---: |
| CI amd64 | gallery | 101.0% | 99.1% | 96.9% |
| CI amd64 | 1 KiB | 75.8% | 79.3% | 76.4% |
| CI arm64 | gallery | 102.6% | 96.5% | 94.5% |
| CI arm64 | 1 KiB | 52.9% | 58.8% | 56.3% |

On amd64 the 1 KiB medians rose to 159,541, 171,608 and 167,828 requests/s
from 147,715, 154,839 and 153,509 in the baseline run. Each ratio uses nginx
measured on the same runner as that Barbican binary. The two revisions ran in
separate jobs. On arm64 the candidate lost relative throughput at 32 and 256
connections. The scheduling change therefore applies only to Linux x86-64.
Both jobs completed six alternating rounds per workload and concurrency
without response errors. Both failed the 90% throughput threshold.

[Benchmark run](https://github.com/vicktor/barbican/actions/runs/46535570690) ·
[amd64 trials](../benches/results/2026-12-01-debian13-yield-amd64.json) ·
[arm64 trials](../benches/results/2026-12-01-debian13-yield-arm64.json)

### Published release binary on a second runner

The main-branch run of `ad4eabf` produced these medians. Each cell gives
Barbican's rate as a percentage of the nginx rate on that same runner.

| Host and workload | 32 active | 128 active | 256 active |
| --- | ---: | ---: | ---: |
| amd64 gallery | 99.8% | 97.0% | 101.0% |
| amd64 1 KiB | 92.5% | 101.5% | 100.6% |
| arm64 gallery | 105.3% | 98.3% | 97.0% |
| arm64 1 KiB | 56.4% | 58.6% | 59.8% |

All 144 timed trials completed; the 1 KiB throughput gate passed on amd64 and
failed on arm64. The amd64 Barbican and nginx executable digests matched their
respective digests from the candidate run. Both runners exposed four CPUs.
The first amd64 host reported an AWS kernel and the second an Azure kernel.
At 32 connections nginx delivered 210,486 versus 109,394 requests/s across
those hosts; Barbican delivered 159,541 versus 101,204. The difference in
relative throughput between those two runs cannot establish a software gain.
The arm64 release retains the baseline scheduling behavior. The regular CI
passed on all three platforms, including the Linux system-manager check.

[Native benchmark](https://github.com/vicktor/barbican/actions/runs/46536614935) ·
[amd64 trials](../benches/results/2026-12-01-debian13-ad4eabf-amd64.json) ·
[arm64 trials](../benches/results/2026-12-01-debian13-ad4eabf-arm64.json) ·
[Main CI](https://github.com/vicktor/barbican/actions/runs/46536508082)

### Same-host comparison with the previous Barbican release

Each four-vCPU runner measured nginx 1.28.0, the pre-optimization Barbican
control at `759dd06` and the candidate at `0f0b05b` in all six server orders.
The candidate used a scheduler yield for shared GETs on Linux x86-64 and
per-key read serialization under load on Linux arm64. This run preceded the
backlog and ordered-index commits.

| 1 KiB requests/s | Active | Control | Candidate | nginx | Gain over control | Candidate / nginx |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| amd64 | 32 | 146,857 | 157,387 | 206,106 | +7.2% | 76.4% |
| amd64 | 128 | 151,949 | 171,547 | 214,372 | +12.9% | 80.0% |
| amd64 | 256 | 151,393 | 168,220 | 218,730 | +11.1% | 76.9% |
| arm64 | 32 | 89,301 | 91,410 | 160,926 | +2.4% | 56.8% |
| arm64 | 128 | 99,625 | 107,932 | 173,036 | +8.3% | 62.4% |
| arm64 | 256 | 100,096 | 105,923 | 172,447 | +5.8% | 61.4% |

In the same order of connection counts, complete galleries per second reached
97.6%, 99.0% and 96.4% of nginx on amd64 and 102.2%, 102.5% and 98.2% on
arm64. The client validated all 216 trials. Both runners failed the release
threshold for 1 KiB throughput.

On the two-vCPU arm64 development VM, four interleaved rounds also exercised
512 rotating file paths. With 32 connections their median fell from 138,633
to 134,771 requests/s under per-key scheduling; at 256 it rose from 129,434
to 130,265. For the shared 1 KiB file those medians rose from 234,230 to
264,921 and from 239,851 to 286,794. The improvement depends on concurrent
requests sharing an actual representation.

[Paired benchmark](https://github.com/vicktor/barbican/actions/runs/46538044690) ·
[amd64 trials](../benches/results/2026-12-01-debian13-paired-amd64.json) ·
[arm64 trials](../benches/results/2026-12-01-debian13-paired-arm64.json) ·
[Compatibility CI](https://github.com/vicktor/barbican/actions/runs/46538045707)

### Binary upgrade reference behavior

On macOS arm64, a two-listener descriptor-transfer test closed the sender's
copies before the successor acknowledged receipt. It failed twice in 60 runs.
Keeping the listeners through acknowledgement, as the serving process does,
passed 250 consecutive runs. The separate binary-upgrade differential on the
same host completed the 1 MiB download in both daemons and recovered the PID
after a failed exec, invalid successor configuration and early successor quit.


On macOS and Debian arm64, nginx 1.28.0 recovered the original PID and served
the original root after each of three SIGUSR2 outcomes: a missing executable,
an invalid replacement configuration and a serving successor receiving SIGQUIT.
During a successful takeover, the original PID moved to `.oldbin`, the new PID
served the edited root on the same socket, and the original generation finished
a backpressured 1,048,576-byte download after SIGQUIT. The harness verifies the
full body and the removal of both PID files at their respective shutdowns.
Run `python3 tests/compat/binary_upgrade.py --nginx /path/to/nginx`.
The unprivileged standalone Barbican CLI passed the same sequence on two
listening ports on macOS and Debian arm64. Both generations ran from a real
copy of the executable. Additional Barbican cases verified recovery after
SIGKILL of the successor, a replacement that never signals readiness, and a
backlog change rejected before modifying the shared listener.

Barbican's PID-file tests exercise the underlying handoff on macOS and Linux.
The original generation holds the same locked inode across rename and rollback.
Restoration rejects a live successor, a symlink and a different recorded PID.
It can recover a reaped child's stale record or the empty file left by a
concurrent configuration test. Finishing the old generation removes only its
own record. Run `cargo test --locked -p barbican-control`.

The same command runs a two-process listener transfer test on macOS and
Debian arm64. After exec, the receiver verifies close-on-exec on both received
descriptors, acknowledges readiness and serves distinct bytes on each port
after the sender closes its copies. The malformed-record tests cover a missing
descriptor, a truncated marker, a datagram socket and an invalid acknowledgement.

### Binary upgrade after Linux root startup

Debian 13 arm64 ran the binary upgrade differential with
`net.ipv4.ip_unprivileged_port_start=1024` and two loopback ports below 1024.
nginx workers and both Barbican generations served as www-data. The old
generation finished the 1 MiB download and the successor denied access to
a root-only file on both ports. Barbican retained empty capability sets,
no_new_privs, reduced real/effective/saved IDs and disabled dumps. A replacement
configured for a different account failed and returned the PID to the original.
The successor also rejected a subsequent account change on reload.
Run `sudo python3 tests/compat/binary_upgrade.py --root-start --nginx /path/to/nginx`.

### Address-family isolation on one port

On macOS and Debian arm64, nginx 1.28.0 and Barbican bound 127.0.0.1 and ::1
on the same port. Three Host values on each persistent connection selected the
address-specific default or shared root. Each server used the accepting port
and a bracketed IPv6 address in its absolute directory redirect and preserved
the query string. The static HTTP differential runs these cases.

### Binary upgrade under systemd

The packaged unit passed direct and socket-activated binary replacement with
a real system manager on Ubuntu 24.04. Each mode kept the original MainPID
after a ready successor was killed, then adopted the next successor at graceful
takeover. While MainPID changed, the original process completed a 1 MiB
download. The successor served both ports, reloaded via systemctl and retained
an active unit with zero restarts. Removing the activated socket from the
replacement configuration exercised rollback.
[Hosted systemd test](https://github.com/vicktor/barbican/actions/runs/46542818264/job/142285662437)

## Phase 2 acceptance

The gate covers the minimum static HTTP server. The following comparisons use
the same configuration and requests for nginx 1.28.0 and Barbican. The
[directive matrix](compat-matrix.md) records the supported forms.

| Requirement | Executed comparison |
| --- | --- |
| Listen, server names and locations | IPv4/IPv6 address isolation, per-socket defaults, wildcard and regex names, nested exact/prefix/^~/ordered regex selection, and named internal jumps. See [routing](../tests/compat/routing_http.py) and [listener sets](../tests/compat/listen_endpoints.py). |
| Static content | GET/HEAD, literal roots, prefix and capture aliases, ordered indexes, file and directory probes, URI and named fallbacks, returns and error pages. See the [static suite](../tests/compat/static_http.py). |
| Representations | 131 MIME cases and 112 conditional and range cases, including multipart ranges, HEAD and same-size file replacement. |
| Logging | Combined records with timestamps, escaping, per-location destinations, transmitted byte counts and rotation. Error severity, inheritance and reopen have a separate differential. |
| Signals and reload | Stop interrupts a stalled transfer. Quit drains it. HUP preserves it across successful reload, and retains the old configuration on failure. USR1 reopens renamed logs. USR2 transfers sockets, restores the old PID on failure and drains the old generation on takeover. |
| Linux service | Packaged direct and activated units, readiness, supervised reload, MainPID handoff, rollback and zero restarts. A root-started successor runs under the configured account and reuses low ports. |
| Measurement | Native Debian 13 amd64 and arm64 runs measure both the complete gallery and 1 KiB HTTP/1.1 at 32, 128 and 256 active connections. Raw trials accompany the [Debian comparison](#debian-static-performance). |

The CLI serves numeric loopback endpoints. Wildcard binds, Unix-domain HTTP
listeners, TLS, custom log formats, precompressed static files and other
unimplemented forms remain outside this minimum-server gate. The release
throughput target remains 90% of nginx on the 1 KiB workload on both
architectures. The project still needs release-wide resource, transport and
security validation before production use.

### Final phase 2 static comparison

The native Debian 13 jobs measured commit `cdbef33` against nginx 1.28.0
and control `4c64d99` on the same hosts. Each host used four logical CPUs,
four nginx workers and six rounds in alternating server order. All 108 trials
per architecture completed. The client verified the five gallery assets and
each 1 KiB response. The table shows ratios of median throughput.

| Architecture and workload | 32 active | 128 active | 256 active |
| --- | ---: | ---: | ---: |
| amd64, galleries/s | 98.4% | 98.4% | 100.2% |
| arm64, galleries/s | 103.7% | 101.0% | 97.9% |
| amd64, 1 KiB requests/s | 94.8% | 106.4% | 105.1% |
| arm64, 1 KiB requests/s | 57.3% | 61.1% | 60.5% |

For 1 KiB the change from the same-host Barbican control ranged from −2.5%
to +0.1% on amd64 and +0.4% to +1.2% on arm64. The benchmark workflow failed
its release threshold on arm64. The minimum static phase required a documented
comparison and passing differential tests. Those checks are complete for the
forms listed above. The release-wide 90% throughput requirement remains open.

[Benchmark run](https://github.com/vicktor/barbican/actions/runs/46543103358) ·
[amd64 raw trials](../benches/results/2026-12-01-debian13-phase2-amd64.json) ·
[arm64 raw trials](../benches/results/2026-12-01-debian13-phase2-arm64.json) ·
[Compatibility and Rust CI](https://github.com/vicktor/barbican/actions/runs/46543484055)

## HTTP reverse proxy reference

On macOS and Debian 13 arm64, nginx 1.28.0 served six requests through the same
client connection. A local HTTP server observed the escaped original URI when
`proxy_pass` had no URI, and normalized prefix replacement when it did. Both
forms retained the query bytes. The origin received HTTP/1.0, its configured
authority in Host, Connection: close, and the original binary POST body. The
client received the origin status (201 or 404), both Set-Cookie fields and the
body, with HEAD preserving Content-Length and sending zero bytes. After the
origin stopped listening the same client received 502.

Run `python3 tests/compat/proxy_http.py --nginx /path/to/nginx`. Add
`--barbican /path/to/barbican` to run the same assertions against Barbican.

Both CLIs passed the original six-request sequence and refusal check on macOS
and Debian 13 arm64. The extended harness also checks a 64 KiB binary upload
and 16 concurrent clients requesting the same URI with distinct headers. Each
client must receive its own value and the origin must see all 16 requests.
The full static HTTP and configuration comparisons passed on macOS after
integrating the proxy.

The version differential checks four explicit selections. With HTTP/1.1 set
at HTTP scope the default server forwarded HTTP/1.1, and a second server
overriding the setting forwarded HTTP/1.0. A location inherited HTTP/1.1
from its parent and a sibling explicitly selected HTTP/1.0. In all four
requests the origin saw Connection: close. Both CLIs rejected an unsupported
version and a duplicate declaration with `-t`.

Four response-header locations shared the same origin. Both servers hid X-Pad,
replaced the upstream Server and Date by default, and exposed those three
fields when configured. A child hide list replaced the parent hide list and
removed both Set-Cookie fields. A separate child pass list re-enabled a field
hidden by its parent while restoring default filtering for Server, Date and
X-Pad. Case-insensitive names and the two cookies were checked on the wire.

The request-header comparison inspected the fields at the TCP origin. In the
inheriting location both daemons replaced Host with the lowercase hostname,
preserved the original authority in a custom header, appended 127.0.0.1 to
the incoming forwarded-for chain and generated two values for the same
field. They omitted the configured empty fields and an absent client header.
In the sibling with one local override, both restored the normal Host and
Connection defaults and forwarded the original unrelated client fields.

Origin error handling matched nginx in four live response cases. An intercepted
404 rendered the configured local file as 418, an explicit off forwarded the
origin's 404, and a 410 without a mapping retained the origin body. A mapped
401 retained both WWW-Authenticate challenges. After the origin stopped,
both servers used the same local 502 page for GET, HEAD and POST, preserved
POST in a named fallback, and terminated a recursive gateway error with 500.
The baseline without any mapping returned 502.

Seven redirect cases compared Location and Refresh together. Both servers
mapped a matching origin URL back to the public host and port, preserved a
mixed-case location prefix, and rewrote Refresh without expanding its relative
URL. The implicit and explicit defaults agreed. The no-URI form retained the
origin path, off preserved the origin URL, and the first inherited literal
rule won. Unmatched relative and foreign redirects passed through unchanged.

### Named upstream reference

nginx 1.28.0 on macOS and Debian arm64 produced the same twelve-request
sequence with weights 3:1: `AABAAABAAABA`. Requests alternated between two
locations sharing the group, with the group's name in the upstream Host
field. The peer marked down received no requests. In a separate group the
primary served the first request. After its listening socket closed, the
backup served the next two requests on the existing frontend connection.
Run `python3 tests/compat/upstream_http.py --nginx /path/to/nginx`.

Barbican passed the same sequence and failover assertions through its normal
CLI on macOS and Debian 13 arm64. The CI differential runs both executables. Add
`--barbican /path/to/barbican` to the command above to repeat the comparison.

### Active connections in an upstream group

The origin harness holds the response body open after sending its headers.
With weights 3:1, four overlapping requests reached A, B, A and A under
`least_conn`. Releasing B alone sent two successive probes to B. With two
primary peers and one backup capped at one active exchange each, the first
three requests reached A, B and C. The next received 502 until A completed
its response, after which A served the next probe. The cap sequence runs
under both weighted round robin and least connections.

### IP affinity in an upstream group

On macOS and Debian arm64 both servers selected A for 127.0.0.1 and B for ::1
with weights 1:3. Reconnecting and changing the path retained the assignment,
including when a forwarded-for header named another address. With A held at
its limit, another IPv4 request reached B, then returned to A after release.
Debian also bound clients to four other loopback addresses and checked that
changing the last IPv4 octet retained the assignment within the same /24.

### Key-based upstream placement

The differential runs nginx and Barbican on the same frontend port with the
same live origins. It checks all 1040 individual selections per daemon. The
64 keys combine a request header, hostname and query argument. Reversing
request order retained every assignment. A map that builds the same key prefix
retained every assignment in both ordinary and consistent hash groups.
A geo-based classification produced the same peer sequence as the equivalent header. Both hash modes selected alternate
peers for disabled entries and used weighted round robin for empty keys.
Adding a third consistent-hash peer moved keys only to the new peer.
Run `python3 tests/compat/upstream_hash.py --nginx /path/to/nginx --barbican /path/to/barbican`.

### Passive upstream failures

Run `python3 tests/compat/upstream_failures.py --nginx /path/to/nginx --barbican /path/to/barbican`.
Four groups share the same primary socket. The test stops and restarts the
primary twice on its original port. With thresholds of one, two and zero,
the first restart sent traffic to the standby, primary and primary respectively.
After the second restart, only the zero-threshold group used the primary
immediately. A fourth, single-peer group returned 502 during both outages
and served the primary immediately after each restart. After the configured
two-second failure window, all four groups served the primary. The fixture
also checks the exit status of eight valid and invalid parameter forms with `-t`.

### Upstream attempt limits

Run `python3 tests/compat/upstream_tries.py --nginx /path/to/nginx --barbican /path/to/barbican`.
Thirty fresh upstream groups place the responding origin first, second or
third, behind zero, one or two refused connections. In both daemons each
request reached the live origin exactly when its position fit the configured
budget, including a standby in the final position. The fixture checks limits
of zero through three and inheritance at HTTP, server and location scope.

### Upstream retry decisions

Run `python3 tests/compat/proxy_retries.py --nginx /path/to/nginx --barbican /path/to/barbican`.
The two local origins record the method and complete body for each attempt.
The 41 cases cover all seven supported HTTP status conditions, an origin
disconnect before headers, an invalid response header, explicit disabling,
combined policy declarations and a limit of one attempt. Replays of POST,
PATCH and LOCK preserved their binary bodies and required an explicit opt-in
after the first origin received the request. A primary held its 503 response
body until the backup received the next request. Seven follow-up probes also
matched the expected effect of the first status on passive failure tracking.

### Elapsed time across upstream attempts

Run `python3 tests/compat/proxy_retry_time.py --nginx /path/to/nginx --barbican /path/to/barbican`.
Three origins record each attempt and delay their response headers. A 40 ms
window preserved both a 200 and a 503 returned after 120 ms and suppressed
another attempt after a delayed disconnect. With a two-second window, two 1.2-second
attempts returned the second origin's 503 without contacting the third.
The fixture records when each origin starts and releases its response and
checks that both individual waits fit inside the window.
A zero or longer window reached the third origin. Eight live cases cover
inheritance and location overrides. Seven configuration probes check time
units, descending order and overflow.

### Upstream persistent connection reference

Run `python3 tests/compat/upstream_keepalive.py --nginx /path/to/nginx --barbican /path/to/barbican`.
In the paired tests, two proxy locations in one group reused
the same origin TCP socket. A separate group to the same address opened
a different socket. Alternating between two origins produced six connections
with a one-slot cache and two with a two-slot cache. A three-request limit
split seven requests across three connections. The origin observed the
150 ms idle timeout without a follow-up request. A connection past its
maximum age was still reused once, then closed after that exchange.
Both daemons opened a second connection while the first was occupied, then
retired the idle connection when the first completed in a one-slot group.
Both replaced sockets after an explicit origin close and after an origin
closed unexpectedly between requests.

### Upstream read timeout reference

Run `python3 tests/compat/proxy_io_time.py --nginx /path/to/nginx --barbican /path/to/barbican --long`.
nginx 1.28.0 on macOS applied the 650 ms deadline to the complete origin
response header, including a header sent in smaller fragments. After the
headers, body data every 360 ms kept the response alive past 650 ms. With
a 1.1 second gap after two of four bytes, the client received the origin's
200 headers followed by an incomplete body. Neither buffered byte reached
the client in this small response. The backup received no request after
the origin headers were accepted. An explicit 25 second interval allowed
a response after 16 seconds.
The paired tests cover the same behavior and the 300 ms timer update
granularity. A short 180 ms interval expired despite body fragments every
80 ms. A chunked response with the same long gap retained the two received
payload bytes and ended without a final chunk. The fixture checks the
origin trace, status, framing and client-visible body.

### Upstream connect timeouts

The Debian arm64 differential used a temporary internal network containing
only the test container. The reserved address 192.0.2.2 did not answer the TCP
handshake. With a 100 ms HTTP-level setting, nginx returned 504 after 109 ms
and Barbican after 106 ms. With a 600 ms server override the measurements
were 612 ms and 606 ms. A location restored the shorter deadline. Both used
the backup when `timeout` was enabled, returned 504 with `error` alone,
and served the reachable origin immediately. These elapsed times are from
one local run. CI creates a fresh Linux network namespace and runs the same
six cases. [Executable comparison](../tests/compat/proxy_connect_time.py)

### Upstream send timeouts

On Debian arm64, a test-local network namespace limited TCP send buffers
to 16 KiB, and the receiving socket used a small receive buffer. Both
servers returned 504 when a 960 KiB upload stopped making progress past
the configured 160 ms limit. The wide server override completed the upload.
A timeout could replay a PUT to the backup. A partially sent POST required
the explicit `non_idempotent` condition. Each backup verified the full
983,040-byte payload. The primary also verified its actual received prefix.
Reading in 128 KiB increments allowed an upload to last over 1.5 seconds
with a 750 ms send interval and a 180 ms header read interval.

The fixture uses the Linux namespace settings from CI. In native macOS
loopback trials the kernel sometimes queued the whole upload before the
origin resumed, so those trials could not consistently exercise a blocked
write. [Executable comparison](../tests/compat/proxy_send_time.py)

### Origin response buffering reference

Run `python3 tests/compat/proxy_buffering.py --nginx /path/to/nginx --barbican "$PWD/target/debug/barbican"`.
The origin writes its headers and a prefix, then waits for the test to
release the suffix. On macOS and Debian arm64, nginx 1.28.0
held an eight-byte prefix with buffering enabled. With buffering disabled,
the client received the prefix while the origin was still waiting.
A 64 KiB prefix produced early data even with default buffering enabled.
The seven cases also check inheritance, location overrides, origin
`X-Accel-Buffering` overrides in both directions, and the complete final body.

On macOS and Debian arm64, both servers passed eleven combinations on the serving path,
including a 2 MiB binary suffix, fixed-length responses, HTTP/1.1 chunked
responses and bodies delimited by origin close. It reads one decoded byte
before releasing the suffix and verifies the entire decoded response.
The long timeout fixture also holds back the last two body bytes for
16 seconds with buffering disabled and a 25-second origin read timeout.

### Origin read-ahead capacity

With `proxy_max_temp_file_size 0;`, the origin sends 6 MiB while the client
holds its receive window full. In five scenarios the test checks whether
the origin's write completes before the client reads and verifies the entire
binary response afterward. Both daemons blocked the origin with four 64 KiB
buffers, 128 4 KiB buffers, or buffering disabled. With 128 64 KiB buffers
at server or location scope the origin finished while the client was paused.
The fixture uses the same restricted socket buffers for both daemons.
Fifteen configuration checks cover the page-size-dependent minimum, invalid
counts and sizes, units, zero temporary-file size and duplicate declarations.
[Executable comparison](../tests/compat/proxy_buffers.py)

### Origin temporary-file reference

The fixture pauses a client during a 6 MiB download with four 64 KiB memory
buffers and a private temporary directory. On macOS and Debian arm64,
Barbican and nginx 1.28.0 both let the origin finish with the default
file limit and with an explicit 8 MiB limit. With 256 KiB they warned about
the spill and then blocked the origin. A zero limit and unbuffered delivery
kept the origin blocked without a spill warning. All six transfers completed
in order. The sharded path produced one warning in the location's log and
left only subdirectories.

The fixture also abandons an active spill and observes the origin socket
closing. It then sends `-s quit` during another disk-backed response and
checks the entire download before waiting for a successful daemon exit.
Twelve configuration checks compare path levels, duplicates, size units and
minimum sizes after inheritance. The Rust file test verifies a zero link
count and private mode on a live file descriptor.

Run `python3 tests/compat/proxy_temp_files.py --nginx /path/to/nginx --barbican "$PWD/target/debug/barbican"`.
[Executable comparison](../tests/compat/proxy_temp_files.py)

### WebSocket upgrade reference

On macOS and Debian arm64, Barbican and nginx 1.28.0 forwarded a WebSocket handshake
to a named HTTP/1.1 upstream using explicit Upgrade and Connection overrides.
A plain proxy location suppressed the client's upgrade fields. An origin
rejection remained an ordinary 403 with its body. A successful 101 retained
the selected subprotocol and the first frame sent with the origin headers.
The tunnel carried fragmented text, an interleaved ping/pong, and a 76,800-byte
binary frame. The active tunnel occupied the only allowed peer connection.
The successful upgrade reused the same origin TCP connection as an earlier
ordinary HTTP request. With a 450 ms read interval an idle tunnel closed in
about 0.45 seconds. After `-s quit` the peers exchanged close frames and
each daemon exited. Both combined logs counted exactly 76,842 bytes sent
downstream after the 101 response head.
[Executable comparison](../tests/compat/proxy_websocket.py)

### HTTP map reference

On macOS and Debian arm64, sixteen requests exercised the same six maps on nginx 1.28.0
and Barbican. The origin observed the value of Connection with and without a client
upgrade, an exact case-insensitive match from an included file, an empty
key, an absent default, a named regex capture, ordered regexes, a composite
source, and the result of a second map keyed by the first. Hostname cases
distinguish an exact name, the longest leading or trailing wildcard, and
regex fallback. A data key spelled `try_files` also expanded the request method. Both origins received the same selected field values.
[Executable comparison](../tests/compat/http_map.py)

### Trusted client address reference

Barbican and nginx 1.28.0 received 16 requests with identical trust settings
on macOS and Debian arm64.
The origin reported both the effective client and the original TCP peer.
Combined log addresses agreed on every request, including a static file.
The cases cover an untrusted peer, location-specific trust, default and
custom headers, IPv4 and IPv6 values with ports, invalid input, repeated
forwarded-for headers, recursive and single-hop lookup, server processing
before a location override, an IPv6 hop inside and outside the configured /48, and keep-alive requests
with changed headers.
[Executable comparison](../tests/compat/real_ip.py)

### HTTP listener PROXY protocol

On macOS and Debian arm64, both nginx 1.28.0 and Barbican accepted text and binary preambles carrying
IPv4 and IPv6 endpoints, a binary header with an extra TLV, text UNKNOWN
and binary LOCAL. Eighteen HTTP requests reused the six connections.
A text IPv6 preamble sent in a separate write also worked.
The origin saw constant connection metadata while the selected virtual
server determined whether to adopt the claimed client. An HTTP request
without a preamble on the designated port closed before a response.
[Executable comparison](../tests/compat/proxy_protocol.py)

### HTTP geo CIDR reference

On macOS and Debian arm64, fourteen requests to each daemon reported identical
geo classifications at the origin. Both
address families selected the longest prefix. An individual host overrode
its network, a deleted host fell back to its network, and a mapped IPv6
address used the IPv4 table. Invalid and missing sources selected the
IPv4 broadcast entry. One geo read the transport peer and another read
a map variable. A final map embedded the selected class in a header.
[Executable comparison](../tests/compat/http_geo.py)

### Conditional returns

Barbican and nginx 1.28.0 matched on macOS and Debian arm64 for fourteen
server and location responses covering
truth tests, bytewise equality, inequality and declaration order. Cases
include the host condition in a Certbot redirect and another server with a
terminal fallback. A URI redirect re-entered the server rewrite phase and a
named redirect evaluated the target location's conditions.
[Executable comparison](../tests/compat/conditional_return.py)

### Request-local rewrite variables

On macOS and Debian arm64, both nginx and Barbican ran the same proxy and
static-only configurations. Eight requests on each connection checked assignment order, an unset
variable, map caching across reassignment, a conditional early return, an
upstream header, and the difference between URI and named redirects. A
volatile map observed a later assignment while a nonvolatile map that had
already read it retained its original value.
In each configuration 32 concurrent requests to the same URI each received their own
header-derived value. [Executable comparison](../tests/compat/rewrite_set.py)

### URI rewrite flags

On macOS and Debian arm64, fifteen requests to each daemon compared server
and location rewrites, sequential
rules, `last` location selection, `break` retaining the current root,
argument append and discard, 301 and 302 targets, and a bounded rewrite
cycle. The response bodies expose the current URI, current arguments and
original request target. A local origin also checked the complete rewritten
URI after `break` and the selected prefix replacement after `last`. The
comparison includes encoded spaces in a redirect and a captured query value.
[Executable comparison](../tests/compat/http_rewrite.py)

## Phase 3 acceptance

Commit `40c04d1` passed the phase 3 gate for the HTTP/1 reverse proxy and
configuration forms in the compatibility matrix. The consolidated Debian
arm64 run built the Barbican CLI offline and ran 21 comparison harnesses with
nginx 1.28.0 on loopback. The comparison processes ran without root. The
static regression included reopen, stop, quit, reload, routing and custom
errors. During the Debian shutdown comparison, the client received 61,222
bytes from Barbican and 61,194 from nginx with fast stop. With graceful quit
it received the complete 1,048,576 bytes from each. macOS comparisons also
exercised reload, shutdown, rotation, HTTP forwarding and URI rewrites through
the normal CLI.

| Area | Observed behavior |
| --- | --- |
| HTTP forwarding | Request target, method, body, origin HTTP version, generated headers, response filtering, interception and redirect rewriting |
| Upstreams | Weighted and least-connections schedules, IP affinity, 1040 keyed selections per daemon, failure accounting, attempt limits, retry policy and idle socket reuse |
| I/O and upgrades | Connection and upload deadlines in the Linux CI namespace, response progress, bounded memory and disk buffering, and bidirectional WebSocket frames during graceful shutdown |
| Client identity | Six PROXY v1/v2 connections carrying 18 requests, plus 16 real IP cases checked against the origin and combined log |
| Request variables and rewriting | Map and geo selection, set and volatile behavior, request isolation, conditional returns, four rewrite flags, original and changed queries, and targets observed by the backend |

The Linux CI differential also ran the connect and send timeout fixtures in
their dedicated network namespaces. Rust formatting, lint, workspace tests
and release builds passed on the Linux x86-64, Linux arm64 and macOS runners.
The MSRV and supply-chain jobs passed.
[CI run for the tested commit](https://github.com/vicktor/barbican/actions/runs/46561624008)

The gate covers cleartext HTTP/1 on the documented listeners and origins.
TLS origins depend on phase 4. Request upload streaming, Unix and DNS origin
addresses, full rewrite-module syntax, geo ranges and PROXY TLV variables
are outside these measurements. The outstanding arm64 static release
performance threshold remains tracked separately.

## Public HTTP-01 staging reference

On 2026-12-01 a dedicated test hostname resolved directly to the operator’s Debian server. After retrieving a unique temporary challenge file from outside the server, Certbot 4.0.0 completed HTTP-01 issuance, forced renewal and revocation against the explicit Let’s Encrypt staging directory. The old and new leaf had different serials and the issuer identified itself as staging. The CA acknowledged revocation of both leaves.

The existing nginx process served the token files. Certbot used isolated configuration, work and log directories, webroot mode and disabled directory hooks. Afterward the temporary state and newly created challenge directories were removed, and nginx remained active. This run measures the Certbot reference client. Native library protocol coverage is recorded separately with the Pebble tests.

## Native public staging lifecycle

On 2026-12-01 the native `barbican-acme` library ran on macOS, with a temporary local account and the public Let’s Encrypt staging directory. Its published-HTTP test driver issued a P-256 certificate, submitted a linked replacement order and received successful revocation responses for both leaves. OpenSSL confirmed the authorized DNS SAN and two distinct serials and staging issuers.

Only the public HTTP-01 challenge material was delivered to the shared Debian server. The driver checked the public HTTP response before acknowledging publication and verified the content before removing its token. Newly created empty directories were removed. The nginx master PID matched before and after the test. The public endpoint remained on nginx. This run exercises the shared client library; installation, managed rollback and scheduled renewal are covered by the phase 4 acceptance tests below.


## Native public staging in GitHub Actions

On 2026-12-01 the GitHub-hosted runner issued a P-256 certificate for the dedicated staging hostname, sent a linked renewal and revoked both leaves. The serials were `2C3C2E4DBFB9920E799F06CFFBB6836578D8` and `2C800C7A7D3AF778BA4A32AAC5B2D48DA84B`. The client verified the staging issuer and exact SAN on each leaf. The CA reused the first authorization. The Mac published one challenge, removed its file and newly created empty directories, and checked that the nginx master retained PID 733. CI held no SSH or DNS provider credentials. [Successful workflow run](https://github.com/vicktor/barbican/actions/runs/46603390873)


## Phase 4 acceptance

| Gate | Executed evidence |
| --- | --- |
| Public ACME lifecycle | A GitHub-hosted runner issued and replaced a certificate on Let’s Encrypt staging and revoked both serials. Only public HTTP-01 material went to the dedicated webroot. [Run and serials](#native-public-staging-in-github-actions) |
| Offline ACME and recovery | Local Pebble validated HTTP-01, TLS-ALPN-01 and wildcard DNS-01. An isolated Debian ARM64 container tested real port-80 issuance with the target stopped, occupied TLS port rollback, later startup with the issued leaf and rejection of an uncontrolled live daemon. [Offline CLI test](../tests/acme/offline_issue.py) |
| Existing Certbot installation | A real Certbot webroot lineage retained its original files across import, native renewal and rollback. The served SNI leaf changed on renewal. An EAB-required issuer also accepted native renewal after migration. [Import and rollback](../tests/acme/managed_certificates.py) · [EAB migration](../tests/acme/external_account.py) |
| Certbot plugins | Webroot and nginx authentication passed issuance and forced renewal. The full nginx installer installed HTTPS on one site using the portable TLS template while the second site stayed available. Both strict configuration checks passed. [Installer test](../tests/acme/certbot_installer.py) |
| TLS policy | nginx and Barbican served the expected SNI leaf, resumed sessions, checked client identities and returned OCSP staples over TLS 1.2 and 1.3. An OCSP proof expiring during service disappeared on the next full handshake. HTTP/2 multiplexing and a held download across reload passed. [OCSP](../tests/compat/tls_ocsp.py) · [HTTP/2](../tests/compat/tls_h2.py) · [mTLS](../tests/compat/tls_clients.py) |
| Renewal ownership | A past ARI window triggered replacement through each scheduler. The inventory reported the selected time for the matching leaf and retired it on replacement or revocation. [Scheduler test](../tests/acme/managed_certificates.py) |

The native HTTP publisher test also exercised two challenges and a forced authorization reuse with one challenge. Both paths checked separate leaf certificates, successful revocation of both leaves and removal of every published token. The final macOS verification passed 95 Rust tests, strict Clippy, rustfmt and the release build. The generated compatibility matrix matched the registry. Cargo-deny and cargo-audit passed the locked dependency graph.

Public staging used HTTP-01. Cloudflare record creation and cleanup were exercised against a local API double with Pebble’s DNS validator. A live Cloudflare token was outside the test. For a client certificate from an untrusted CA, Barbican terminates TLS and nginx returns HTTP 400.

## Direct PHP-FPM

On 2026-12-01, the macOS comparison ran nginx 1.28.0 and Barbican against the
same PHP-FPM 8.6.0 pool, document root and Debian include files. Each frontend
served 15 cases per transport, first over a Unix socket and then over loopback
TCP. The checks compared status, application output, CGI variables, both
Set-Cookie fields and the redirect location. Error pages were compared by
status. Ephemeral client ports were checked for validity.

The cases cover an encoded query, directory index, PATH_INFO, a front-controller
fallback, binary POST to each entry point, HEAD, a FastCGI index, a redirect,
a 160,000-byte response, a missing script, an unavailable pool and an adjacent
static file. A TLS HTTP/2 POST checked the body hash and HTTPS indicator.
Barbican also rejected an external symlink and oversized output, and omitted
the client Proxy header from the PHP environment.

Run the comparison as an unprivileged user with a curl build supporting HTTP/2.

```sh
python3 tests/compat/php_fpm.py --barbican "$PWD/target/release/barbican" \
  --nginx /path/to/nginx --php-fpm /path/to/php-fpm
```

The PHP differential also places a counting relay between each frontend and real
PHP-FPM. It checks exact backend connection counts over Unix and loopback TCP,
sharing across two locations, isolation across named groups at the same endpoint,
rotation after two requests, timed idle release, inherited settings, an explicit
`off` location and a literal pass. PHP echoes a distinct query and POST body for
every exchange.

A separate local reload check changed the Unix socket behind a named group
and observed both frontends close the old idle socket and send new requests
to the replacement. With a 100 ms `keepalive_time`, each retired an aged
socket after its next exchange. The configuration corpus also checks that
an HTTP `proxy_pass` targeting a Unix group receives a located diagnostic.

## Phase 5 acceptance

All seven site types were created one at a time with the default HTTPS mode
against a private Pebble HTTP-01 authority on macOS. A second run used explicit
HTTP creation, certificate issuance and site editing. Both runs compared
the deployed configuration byte-for-byte with the offline preview, verified
the leaf and application at every primary and alias name on one shared TLS
port, checked HTTP/2 and preserved redirects with a query string. nginx 1.28.0
passed `-t` and served the same files. A forced renewal changed the served leaf.

Repeated creation did not append history. Rolling back a site removed its
certificate and link. An unavailable application rolled back after issuance,
and a separate CLI killed while awaiting its CA could be recovered after
restarting the daemon. Other tenants continued to serve their certificates.
The application suites separately exercised real PHP-FPM, Laravel, WordPress,
uWSGI and SCGI protocol fixtures. [Seven-site comparison](../tests/acme/site_templates.py) · [Gateway differential](../tests/compat/application_gateways.py) · [WordPress differential](../tests/admin/wordpress_site.py)

## Phase 6 local TLS and header verification

On macOS, the ACME site-template test trusted its private Pebble root, pinned
each client handshake to TLS 1.2 or TLS 1.3, and verified the requested DNS
name. The same managed files ran under Barbican and nginx 1.28.0.

| Request | Observed policy |
| --- | --- |
| HTTPS primary, HEAD / | 200 with all five managed headers, each present once |
| HTTPS alias, HEAD /missing | 404 with the same five header values |
| HTTPS neighbouring PHP site, HEAD / | 200 with its original policy |
| HTTP primary, HEAD / | 308 to HTTPS with the redirect's original policy |

The test checked CSP Report-Only, framing, MIME sniffing, referrer and permissions
policies. Selective undo restored the original site bytes and removed all five
fields from the live response. The existing HTTP/2, certificate renewal and
crash-recovery checks also passed. Public TLS and header grades require separate
evidence from the designated isolated endpoint. [Reproducible test](../tests/acme/site_templates.py)

### Reproduce a public hostname on loopback

The following macOS run used nginx 1.28.0 and the same site files for both servers.
Supply the nginx reference binary that was built with the HTTP SSL module.

```sh
cargo build --locked --bin barbican
python3 tests/admin/secure_hsts.py --domain barbican.bauber.xyz \
  --barbican "$PWD/target/debug/barbican" --nginx /path/to/nginx
```

The test binds ephemeral loopback ports, issues a leaf for the requested host and
its www alias from a temporary CA, and passes the CA directly to each client.
At each HSTS stage, curl uses `--resolve` and verifies the peer IP is 127.0.0.1.
Python independently pins TLS 1.2 and 1.3, verifies the hostname and checks the
HTTP redirect, the HTTPS success response and the alias's 404. Both servers sent
`max-age=300`, `604800`, `2592000` and `31536000` in sequence. The run matched
ten policy snapshots including selective undo. DNS, the system trust store and
the host's shared nginx configuration need no changes. The public SSL Labs grade
remains unmeasured.

### Debian 13 ARM64 cross-check

Source commit `2d0859b` also built from the locked, vendored dependencies in
a Debian 13.8 ARM64 container with networking disabled. Both servers ran as an
unprivileged user on loopback. The run covered migration reports, batch header
rollback, method and private-path guards, 19 conditional requests per server
and 11 response-header sets per server. The nginx reference was 1.28.0.
These functional checks complement the macOS and GitHub runs. The production
benchmark and package gates are tracked separately.


### Phase 8 native Debian static comparison

The phase 7 binary at `02cfc24` completed six alternating rounds on each native Debian 13 runner. The table shows each median as a percentage of nginx 1.28 throughput. The release gate requires 90% on the 1 KiB workload at every concurrency. Both architectures missed that gate. [Workflow, per-runner logs and trial artifacts](https://github.com/vicktor/barbican/actions/runs/46908813437)

| Architecture and workload | 32 active | 128 active | 256 active |
| --- | ---: | ---: | ---: |
| amd64 gallery | 96.7% | 100.0% | 99.0% |
| arm64 gallery | 105.0% | 101.2% | 94.7% |
| amd64 1 KiB | 74.3% | 77.0% | 76.2% |
| arm64 1 KiB | 51.9% | 56.7% | 55.8% |


For the separately built arm64 development package at `02cfc24`, a local Debian VM measured 8,337,552 executable bytes, 6,982 KiB median idle RSS and 1.76 ms to the first verified response. Median proxy p99 was 1.92 ms against nginx's 2.42 ms at 32 clients. Incremental RSS per established idle HTTP connection measured 7.95 KiB against nginx's 1.58 KiB, above the 20% allowance. All 1,005,856 timed responses matched the reference body. These four-round VM measurements are distinct from the native CI throughput comparison. [Raw resource trials](../benches/results/2026-12-02-debian13-package-arm64-resources.json)

### HTTP/1 idle memory on Debian arm64

Four alternating rounds on one local Debian VM compared the previous HTTP implementation, the smaller HTTP/1 connection task and nginx 1.28. Each used two workers. All 256 connections served a second request on the original socket. Static and proxy measurements validated every response. The table shows medians. [Trial data and executable hashes](../benches/results/2026-12-02-debian13-arm64-http1-idle.json)

| Metric | Previous Barbican | Updated Barbican | nginx |
| --- | ---: | ---: | ---: |
| Incremental RSS per idle connection, KiB | 8.02 | 2.63 | 1.84 |
| Local proxy p99, ms | 1.33 | 1.47 | 1.56 |
| 1 KiB responses/s, 32 clients | 222,140 | 220,424 | 303,931 |
| 1 KiB responses/s, 128 clients | 257,034 | 242,245 | 301,294 |
| 1 KiB responses/s, 256 clients | 230,681 | 247,714 | 331,439 |

The change reduced idle connection memory by 67%. It remained 43% above nginx against a 20% allowance. Static throughput improved at 256 clients and declined at 32 and 128. All three remained below the 90% target. Proxy p99 increased relative to the previous Barbican, and remained within the nginx allowance.

### Phase 8 native rerun after the HTTP/1 memory reduction

Both runners completed the gallery, 1 KiB static and local reverse proxy workloads at `2f57c40`. The table shows medians on each host. The gallery and 1 KiB rows give throughput relative to nginx in order of 32, 128 and 256 clients. [GitHub run](https://github.com/vicktor/barbican/actions/runs/46913490413)

| Metric | amd64 | arm64 |
| --- | ---: | ---: |
| Gallery throughput | 97.8% / 97.0% / 98.0% | 103.8% / 98.6% / 96.8% |
| 1 KiB throughput | 71.2% / 71.2% / 69.7% | 51.9% / 55.8% / 54.7% |
| Idle KiB/connection, Barbican / nginx | 2.21 / 1.45 | 2.20 / 1.58 |
| Proxy p99 ms, Barbican / nginx | 1.406 / 1.1845 | 2.9295 / 2.299 |
| Barbican startup, ms | 1.94 | 3.61 |
| Barbican idle RSS, KiB | 8,716 | 7,042 |
| Benchmark executable, bytes | 10,364,680 | 8,337,664 |

Both passed startup and idle RSS. Both exceeded the per-connection memory and proxy p99 allowances and fell below the 1 KiB throughput threshold. The amd64 benchmark executable also exceeded 10,000,000 bytes. The local arm64 proxy latency result did not carry over to either native runner. [amd64 throughput](../benches/results/2026-12-02-debian13-2f57c40-amd64.json) · [amd64 resources](../benches/results/2026-12-02-debian13-2f57c40-amd64-resources.json) · [arm64 throughput](../benches/results/2026-12-02-debian13-2f57c40-arm64.json) · [arm64 resources](../benches/results/2026-12-02-debian13-2f57c40-arm64-resources.json)

### Native release thresholds at 40f4877

The native Debian 13 runners measured the same gallery and 1 KiB files over HTTP/1.1 at 32, 128 and 256 clients. Idle connection memory used 256 independently reused connections. [Benchmark](https://github.com/vicktor/barbican/actions/runs/46925926085) · [Reproducible packages and SBOMs](https://github.com/vicktor/barbican/actions/runs/46925923071)

| Metric | amd64 | arm64 |
| --- | ---: | ---: |
| Executable size (bytes) | 9,839,312 | 7,747,920 |
| Incremental idle KiB/connection (Barbican / nginx) | 1.81 / 1.54 | 1.78 / 1.59 |
| Proxy p99 ms (Barbican / nginx) | 1.30 / 1.13 | 2.64 / 2.26 |
| Gallery throughput relative to nginx | 100.6% / 96.8% / 97.9% | 105.1% / 98.7% / 96.5% |
| 1 KiB throughput relative to nginx | 70.5% / 71.2% / 69.8% | 52.4% / 57.1% / 55.8% |

Size, idle memory, startup and idle RSS passed on both architectures. Static 1 KiB throughput and proxy p99 remain open. [amd64 throughput](../benches/results/2026-12-02-debian13-40f4877-amd64.json) · [amd64 resources](../benches/results/2026-12-02-debian13-40f4877-amd64-resources.json) · [arm64 throughput](../benches/results/2026-12-02-debian13-40f4877-arm64.json) · [arm64 resources](../benches/results/2026-12-02-debian13-40f4877-arm64-resources.json)

### Native HTTP and proxy measurements at 954065c

The HTTP/1 task releases its active response state while waiting for the next request. Static GETs share formatted validators derived from fresh file metadata. The proxy consumes ready origin data in the frontend task and creates spool state when the origin body requires it. The native runners measured the following medians. Static throughput is relative to nginx at 32, 128 and 256 clients, respectively. [Benchmark](https://github.com/vicktor/barbican/actions/runs/46930255658) · [Verified packages](https://github.com/vicktor/barbican/actions/runs/46930239900)

| Metric | amd64 | arm64 |
| --- | ---: | ---: |
| Packaged executable, bytes | 9,869,232 | 7,747,920 |
| Incremental idle KiB/connection, Barbican / nginx | 1.73 / 2.23 | 1.64 / 1.58 |
| Proxy p99 ms, Barbican / nginx | 1.235 / 1.215 | 2.563 / 2.258 |
| Gallery throughput | 100.3% / 98.2% / 99.4% | 103.7% / 101.7% / 99.0% |
| 1 KiB throughput | 72.0% / 72.0% / 71.1% | 54.7% / 60.2% / 58.7% |

At 32 clients, median server CPU time per 1 KiB request was 13.9 µs for Barbican and 10.6 µs for nginx on amd64. On arm64 it was 24.7 µs and 15.1 µs. A local Debian trial assigned each connection to one event-loop thread for its lifetime. Throughput rose at 32 clients but fell at 128, and proxy tail latency regressed. The candidate retained the shared runtime. [amd64 throughput](../benches/results/2026-12-02-debian13-954065c-amd64.json) · [amd64 resources](../benches/results/2026-12-02-debian13-954065c-amd64-resources.json) · [arm64 throughput](../benches/results/2026-12-02-debian13-954065c-arm64.json) · [arm64 resources](../benches/results/2026-12-02-debian13-954065c-arm64-resources.json)

### CPU and synchronization in 1 KiB GETs

At `728a95b`, the AMD EPYC 7763 runner passed every release threshold. Static throughput was 92.6%, 98.3% and 95.2% of nginx, and proxy p99 was 3.787 ms against 3.5165 ms. On arm64, static throughput was 53.5%, 58.3% and 57.8%, with proxy p99 at 2.706 ms against 2.239 ms. The earlier amd64 run at `954065c` used an Intel Xeon 6975P-C. The revisions and CPUs both differed between those runs. [Workflow](https://github.com/vicktor/barbican/actions/runs/46930879380) · [amd64 throughput](../benches/results/2026-12-02-debian13-728a95b-amd64.json) · [amd64 resources](../benches/results/2026-12-02-debian13-728a95b-amd64-resources.json) · [arm64 throughput](../benches/results/2026-12-02-debian13-728a95b-arm64.json) · [arm64 resources](../benches/results/2026-12-02-debian13-728a95b-arm64-resources.json)

On the local four-CPU Debian arm64 VM, separate 12-second profiles sampled 2,433 stacks at 32 clients and 2,383 at 256. The response flush accounted for 24.3% and 27.5% of inclusive samples. A separate four-second syscall trace at 32 clients counted 165,781 futex calls and 23,048 file opens for 201,302 validated Barbican requests. nginx issued 19 futex calls and 144,881 opens for 144,836 requests. Each server used about one socket write per response. The tracing overhead affects throughput, so the release ratios above come from uninstrumented runs. [CPU and syscall measurements](../benches/results/2026-12-02-local-arm64-http-profile.json)

### Release gates on the packaged executables

The native benchmark at `6c5808a` used the same linker invocation as the Debian package. On each architecture the SHA-256 in both benchmark reports matched the extracted ELF and its CycloneDX inventory from the independent package build at `2ea7af8`. Both packages and inventories reproduced byte for byte, and both installations served HTTP, rotated logs and stopped gracefully. [Native benchmarks](https://github.com/vicktor/barbican/actions/runs/46932178911) · [Package verification](https://github.com/vicktor/barbican/actions/runs/46931847154)

| Gate | Native amd64 (AMD EPYC 7763) | Native arm64 |
| --- | ---: | ---: |
| Executable <10,000,000 bytes | 9,867,376 | 7,747,920 |
| Incremental idle KiB/connection ≤120% of nginx, Barbican / nginx | 1.61 / 1.56 | 1.66 / 1.58 |
| 1 KiB throughput ≥90% of nginx at 32 / 128 / 256 clients | 92.4% / 97.5% / 95.0% | 54.3% / 57.4% / 56.2% |
| Proxy p99 ≤110% of nginx at 32 clients, Barbican / nginx | 3.766 / 3.063 ms | 2.443 / 2.296 ms |
| Startup <50 ms | 3.20 ms | 3.50 ms |
| Idle RSS <15 MB | 7,634 KiB | 6,376 KiB |

The complete gallery reached 91.9%, 97.2% and 98.0% of nginx on amd64 and 109.4%, 98.4% and 100.1% on arm64. The outstanding criteria are arm64 throughput for 1 KiB GETs and amd64 proxy p99. The previous benchmark build passed proxy p99 on amd64 and missed it on arm64, so each reported outcome applies to its own trials. [amd64 throughput](../benches/results/2026-12-02-debian13-6c5808a-amd64.json) · [amd64 resources](../benches/results/2026-12-02-debian13-6c5808a-amd64-resources.json) · [arm64 throughput](../benches/results/2026-12-02-debian13-6c5808a-arm64.json) · [arm64 resources](../benches/results/2026-12-02-debian13-6c5808a-arm64-resources.json)

### Paired static and proxy syscall traces

A four-CPU Debian 13 arm64 VM ran a validated 1 KiB GET with 32 clients. Four-second traces alternated the previous package and the candidate in control, candidate, candidate, control order. Median futex calls per request fell from 0.794 to 0.639 (19.6%). File opens rose from 0.104 to 0.182 per request. A fresh lookup serves each sealed group. The Linux unit test also checks cancellation, file-worker saturation, an independent byte range and atomic file replacement.

With a local nginx 1.28.0 HTTP origin, one four-second frontend trace per binary counted 31,558 socket shutdowns for 31,528 verified responses in the previous package and zero for 43,748 in the candidate. Total system calls per request fell from 11.41 to 10.46. The uninstrumented native package benchmark measures throughput and p99 separately. [Raw trace counts and binary hashes](../benches/results/2026-12-02-local-arm64-paired-syscalls.json)

### Same-host comparison of Debian packages at 6cfe363

Each native Debian 13 runner used the executables from packages built at `2ea7af8` (control) and `6cfe363` (candidate), and nginx 1.28.0. All six server orders ran on the same host. Each architecture recorded 108 timed static trials and 18 proxy trials. Every 1 KiB response passed the status and full-body checks. Both package builds reproduced byte for byte, passed installation and log rotation, and matched their executable hashes in both benchmark reports. The arm64 candidate also matches the binary from the paired syscall trace. [Package workflow and artifacts](https://github.com/vicktor/barbican/actions/runs/46933709331)

| Native workload | Previous package | Candidate | nginx | Candidate change vs previous |
| --- | ---: | ---: | ---: | ---: |
| arm64 1 KiB, 32 clients, requests/s | 94,220 | 98,336 | 167,037 | +4.4% |
| arm64 1 KiB, 128 clients, requests/s | 110,173 | 111,867 | 181,233 | +1.5% |
| arm64 1 KiB, 256 clients, requests/s | 108,065 | 112,901 | 182,868 | +4.5% |
| amd64 proxy, 32 clients, p99 ms | 2.5695 | 2.5295 | 2.0070 | −1.6% |
| amd64 proxy, 32 clients, requests/s | 18,832 | 19,383 | 26,038 | +2.9% |

The arm64 candidate beat the previous package in all 18 paired 1 KiB trials. On the AMD EPYC 9V74, proxy p99 improved in four of six pairs. The 0.040 ms median improvement is small relative to round-to-round variation. The candidate remained 26.0% above nginx against a 10% limit. Arm64 proxy p99 passed at 2.079 ms against 2.051 ms. [amd64 proxy and memory trials](../benches/results/2026-12-02-debian13-6cfe363-amd64-resources.json) · [arm64 proxy and memory trials](../benches/results/2026-12-02-debian13-6cfe363-arm64-resources.json)

At 32, 128 and 256 clients the candidate reached 58.9%, 61.7% and 61.7% of nginx on arm64 for the 1 KiB workload, and 87.2%, 96.4% and 95.1% on amd64. At 32 clients both amd64 packages missed the 90% threshold on this runner. The gallery reached 104.9%, 102.4% and 101.7% of nginx on arm64 and 100.0%, 105.5% and 98.7% on amd64. Size, startup, idle RSS and incremental idle connection memory passed on both architectures. Both package jobs failed only in the final performance threshold check. [amd64 static trials](../benches/results/2026-12-02-debian13-6cfe363-amd64.json) · [arm64 static trials](../benches/results/2026-12-02-debian13-6cfe363-arm64.json)

The extracted arm64 package matched nginx on 112 range and conditional responses, proxy forwarding, origin timeouts, upstream keepalive and WebSocket upgrade and shutdown. Workspace tests and Clippy passed on Linux amd64, Linux arm64 and macOS.

### Single-publication static reads on arm64

Each bounded arm64 file worker publishes the result of a fresh lookup once. Waiting HTTP tasks observe that result, and the last owner can take the response headers directly. Dropping a publisher before a response is ready wakes waiters to resume ordinary routing. Tests cover publication before and after a receiver waits, an abandoned publisher, cancellation of the first client, file replacement and independent ranges.

Native Debian 13 runners compared the packages at `6cfe363` and `1a1258e` with nginx 1.28.0 in all six server orders. The arm64 candidate improved in 17 of 18 paired 1 KiB trials. All measured responses passed payload checks. CPU values below are medians of the per-trial server CPU time divided by completed requests. [Package verification and benchmark](https://github.com/vicktor/barbican/actions/runs/46945751622)

| arm64 clients | Previous requests/s | Candidate requests/s | nginx requests/s | Change vs previous | Server µs/GET, previous → candidate |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 32 | 90,224 | 90,714 | 162,030 | +0.5% | 24.09 → 23.61 |
| 128 | 102,087 | 103,847 | 174,386 | +1.7% | 23.85 → 23.00 |
| 256 | 102,749 | 104,629 | 175,504 | +1.8% | 23.99 → 23.13 |

The arm64 candidate reached 56.0%, 59.5% and 59.6% of nginx for 1 KiB GETs and 104.2%, 102.5% and 99.9% for the gallery. On amd64 it reached 82.7%, 96.5% and 95.4% on the 1 KiB workload. Proxy p99 passed on both hosts, at 2.233 ms versus nginx’s 2.157 ms on arm64 and 1.910 ms versus 2.080 ms on amd64. The delivery change is specific to Linux arm64. The earlier amd64 run used a different EPYC processor. Both Debian jobs failed only their final static throughput checks. Both passed reproducible packaging, installation, startup, executable size and memory limits. The extracted arm64 package matched nginx on 112 range and conditional responses. [arm64 static](../benches/results/2026-12-02-debian13-1a1258e-arm64.json) · [arm64 resources](../benches/results/2026-12-02-debian13-1a1258e-arm64-resources.json) · [amd64 static](../benches/results/2026-12-02-debian13-1a1258e-amd64.json) · [amd64 resources](../benches/results/2026-12-02-debian13-1a1258e-amd64-resources.json) · [Compatibility CI](https://github.com/vicktor/barbican/actions/runs/46946301658)

A separate four-CPU Debian arm64 VM sampled one in 256 new read groups on each submitting thread. Instrumented builds counted timings in memory and reported them at shutdown. At 32, 128 and 256 clients, median worker lookup and response preparation took 2 µs in the candidate. Median delay from publication to observation by an HTTP task was 26, 59 and 58 µs, compared with 27, 65 and 65 µs in the preceding implementation. Group lookup counts each group once, while resumption counts each receiving client. The publication interval includes notification and scheduling under load. [Sampling method, counts and percentiles](../benches/results/2026-12-02-local-arm64-static-delivery.json)

## Grouped static connections on Linux arm64

At `5c61afc` one Tokio task polls up to three eligible plaintext static connections. A separate four-CPU Debian arm64 VM instrumented the same publication and observation points as the previous 58 µs measurement. Each of four paired rounds ran six seconds per load and reversed the server order in alternating rounds. The table gives the median of the four per-run percentiles in microseconds. [Local trials, sample counts and binary hashes](../benches/results/2026-12-02-local-arm64-static-connections.json)

| Connections | Resume p50, previous → candidate | Resume p95, previous → candidate | Resume p99, previous → candidate |
| ---: | ---: | ---: | ---: |
| 32 | 27.5 → 27 | 68.5 → 68 | 99.5 → 110 |
| 128 | 61 → 52 | 162 → 145 | 235 → 200.5 |
| 256 | 61 → 55.5 | 153.5 → 160.5 | 215 → 237.5 |

The 128-client run improved across all three percentiles. At 256 the median fell by 9% while p95 and p99 rose. At 32 the median moved by less than one microsecond.

The extracted arm64 package matched nginx on 112 range and conditional responses, kept serving while a sibling socket held a partial header, completed a download across reload and preserved graceful shutdown. In a separate local static-only configuration, 400 idle sockets each served a second verified GET on the same connection. Median incremental RSS across six server orders was 1.51 KiB per connection for the candidate, 1.73 for the previous package and 2.69 for nginx. One control RSS sample fell below its warm baseline. The raw report retains all six rounds.

On that same VM, six server orders with the uninstrumented packages produced 209,936, 228,028 and 226,316 requests/s at 32, 128 and 256 clients. The changes from the previous package were −1.3%, −1.2% and +1.3%. Median per-trial HTTP p99 increased at all three loads in these short VM runs. The local report includes all 54 trials.

On the native arm64 runner the candidate delivered 89,990, 99,551 and 97,269 GETs/s, against 90,060, 103,174 and 102,173 for the preceding package. nginx 1.28.0 with four workers delivered 163,279, 173,854 and 174,245. The candidate lost all six paired rounds at both 128 and 256 clients and used more server CPU per request. Grouped polling was rejected for the release. Both package builds were reproducible and passed installation and memory checks. The proxy p99 exceeded the release threshold for both the candidate and the control on both hosts. [Native package run](https://github.com/vicktor/barbican/actions/runs/46955440023) · [arm64 static](../benches/results/2026-12-02-debian13-5c61afc-arm64.json) · [arm64 resources](../benches/results/2026-12-02-debian13-5c61afc-arm64-resources.json) · [amd64 static](../benches/results/2026-12-02-debian13-5c61afc-amd64.json) · [amd64 resources](../benches/results/2026-12-02-debian13-5c61afc-amd64-resources.json)

## Arm64 static delivery admission and keep-alive

Three candidates retained one Tokio task per connection. Each native Debian run compared the candidate with the same previous package (`1a1258e`) and nginx 1.28.0 in all six server orders. The hosts differed between runs. Relative throughput below uses the control from the same runner.

- `f1e65ef` reuses a ready socket’s request buffer, frees it when the socket waits, and passes a complete, validated head to Hyper with the header deadline and count already enforced by Barbican. The arm64 package gained 0.9%, 1.5% and 0.9% at 32, 128 and 256 clients and used less server CPU per request at every load. Four local paired rounds measured median publication-to-observation delays of 27, 61 and 64 µs versus 27, 59 and 64 µs for the control. The extracted package passed the header-count boundary, plaintext and TLS header deadlines, 112 range and conditional responses, and the static reload and shutdown suite. [Native package run](https://github.com/vicktor/barbican/actions/runs/46959497126) · [Local timing trials](../benches/results/2026-12-02-local-arm64-keepalive.json)
- `f5291bd` admits up to twenty responses on a plaintext static-only listener. Its slot covers the file read and socket write. When twenty clients paused 1 MiB downloads with 8 KiB receive buffers and a 32 KiB server send buffer, another client could not fetch 1 KiB within one second. It succeeded after the downloads drained. [Native package run](https://github.com/vicktor/barbican/actions/runs/46960960035)
- `1fd9cf0` limits only the number of eligible plaintext static GETs awaiting the coalesced reader to 24 per listener and generation. A slot is released on completion, fallback or cancellation, before any socket write. The process can still admit 32 responses, open eight files concurrently and serve up to 512 connections. The small GET completed while all twenty downloads were paused, as it did with the control and nginx. All downloads subsequently returned their full, verified bodies. [Native package run](https://github.com/vicktor/barbican/actions/runs/46961325907)

In a separate four-CPU arm64 VM, the two admission candidates and the previous instrumented binary ran in all six server orders. The delay starts immediately before the file worker publishes and ends when the receiving HTTP task observes the result. A request can also wait for admission before this interval. Client throughput and HTTP p99 come from the uninstrumented package runs.

| Connections | Control resume p50 | Twenty responses p50 | File delivery limit p50 | Control resume p99 | File delivery limit p99 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 32 | 28.5 µs | 29 µs | 27 µs | 99.5 µs | 98.5 µs |
| 128 | 61 µs | 41.5 µs | 44.5 µs | 196 µs | 175 µs |
| 256 | 65 µs | 43 µs | 45.5 µs | 288.5 µs | 177.5 µs |

Each cell is the median of six per-trial percentiles. The earlier 58 µs observation was a single 256-client trial. [Local trials, sample counts, binary hashes and download checks](../benches/results/2026-12-02-local-arm64-delivery-admission.json)

| arm64 candidate, GETs/s relative to its paired control | 32 clients | 128 clients | 256 clients |
| --- | ---: | ---: | ---: |
| [Keep-alive buffer and header setup](../benches/results/2026-12-02-debian13-f1e65ef-arm64.json) | +0.9% | +1.5% | +0.9% |
| [Limit twenty whole responses](../benches/results/2026-12-02-debian13-f5291bd-arm64.json) | −2.8% | −5.5% | −5.5% |
| [Limit 24 pending file deliveries](../benches/results/2026-12-02-debian13-1fd9cf0-arm64.json) | −1.2% | −4.3% | −7.7% |

The file delivery limit also reduced native HTTP p99 from 2.125 to 2.023 ms at 128 clients and from 3.970 to 3.615 ms at 256. At both loads it lost throughput in every paired round. The release keeps the keep-alive change, which increased throughput in 17 of 18 arm64 trials. Reducing the publication-to-observation delay while sustaining throughput remains open.

| Connections | Previous package GET/s | Selected package GET/s | nginx GET/s | Selected / nginx | HTTP p99, selected / nginx |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 32 | 97,753 | 98,658 | 171,421 | 57.6% | 0.594 / 1.261 ms |
| 128 | 111,452 | 113,084 | 183,840 | 61.5% | 1.968 / 2.052 ms |
| 256 | 113,446 | 114,453 | 184,727 | 62.0% | 3.749 / 4.064 ms |

The runner used four nginx workers. All measured 1 KiB responses passed body and status checks. With the selected arm64 package, gallery throughput reached 106.6%, 105.8% and 99.7% of nginx, or −0.5%, −2.3% and +0.3% versus the paired package control. Size, startup, idle memory, incremental memory and proxy p99 passed on both architectures. Both package jobs failed the final 90% static throughput gate. On the local static-only VM, 400 idle connections reused their sockets with median incremental RSS of 1.70 KiB per connection for the selected package, 1.78 for the control and 2.71 for nginx. [arm64 release metrics](../benches/results/2026-12-02-debian13-f1e65ef-arm64-resources.json) · [amd64 static](../benches/results/2026-12-02-debian13-f1e65ef-amd64.json) · [amd64 release metrics](../benches/results/2026-12-02-debian13-f1e65ef-amd64-resources.json)

Both Linux CI checks and the nginx differential job passed for the selected revision. The hosted macOS job was cancelled. The full workspace tests, rustfmt and Clippy passed locally on macOS. [Selected revision CI](https://github.com/vicktor/barbican/actions/runs/46959469157)

## Graceful reload of the installed Debian package

The install check runs `/usr/sbin/barbican` as the packaged service account in a disposable Debian 13 container. Eight clients start 1 MiB GETs with 8 KiB receive buffers and a 32 KiB server send buffer. Each reads the first body byte and pauses. The test changes the document root, sends `-s reload` and waits for a new connection to read the new index. Each original client must then read the exact remaining 1,048,575 bytes on the same socket. The PID must match the one recorded before reload. The check restores the shipped configuration, fetches its default page and shuts down gracefully. [Package test](../tests/packaging/debian-reload.py)

The same eight-download fixture also passed against nginx 1.28.0 and Barbican on macOS and Linux arm64. The differential checked that rejected configuration, log-open and bind changes preserved service and that a valid listener migration succeeded. [Differential test](../tests/compat/reload.py)

At `42e5ada`, both native Debian package jobs produced reproducible packages and inventories and passed installation, log rotation, the eight-download reload check and graceful stop. All sixteen in-flight downloads completed across the two jobs. [Native package run](https://github.com/vicktor/barbican/actions/runs/46965294454)
