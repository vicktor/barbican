# Dependency policy

Phase 0 has no external production or test dependencies. Reserved runtime crates
do not pull future frameworks into the graph. MIT/Apache/BSD/ISC dependencies are
preferred; Unicode data terms are allowlisted for tooling only when applicable.

Before each addition inspect the upstream license, current maintenance and RustSec
advisories, then record purpose, exact resolved version and review evidence here
and in the commit. Run cargo-deny and cargo-audit on the resulting lockfile.
Build tools are separate from the shipped dependency graph: cargo-deny 0.22.2 and
cargo-audit 0.23.0 are installed with their published lockfiles. CI installs pinned
versions; updating them is an explicit maintenance change.

## Phase 1 additions (reviewed 2026-11-30)

| Crate | Scope and reason | License | Maintenance evidence |
| --- | --- | --- | --- |
| thiserror 2.0.21 | Production: typed source-aware library errors; project-required error strategy | MIT OR Apache-2.0 | dtolnay/thiserror; registry updated 2026-09-23; not yanked; MSRV 1.77 |
| glob 0.3.4 | Production: portable filesystem glob matching through a safe API | MIT OR Apache-2.0 | rust-lang/glob; registry updated 2026-10-08; not yanked; MSRV 1.63 |
| proptest 1.12.0 | Tests only: arbitrary-byte safety and lossless decoding properties; std feature only, no fork/timeout dependencies | MIT OR Apache-2.0 | proptest-rs/proptest; updated 2026-10-10; not yanked; MSRV 1.88 |

Registry API metadata and upstream repository links were checked before adding
these crates. The downloaded RustSec database had no package advisories for
these three crates; the complete resolved graph must also pass cargo-audit and
cargo-deny. Cargo.lock pins all transitives. Unicode-3.0 is required by
unicode-ident's Unicode data in the thiserror proc-macro graph; it is explicitly
allowlisted. None of the future serving, TLS, crypto or regex dependencies is
linked yet.

The phase 1 include changes removed glob 0.3.4 from both lockfiles. nginx glob
patterns operate on filename bytes. The former dependency required Unicode for
some wildcard matches and hidden-file checks. The loader now scans entries
through safe standard-library APIs and compares bytes within each component.

## First phase 2 static listener (reviewed 2026-11-30)

| Dependency | Use | Upstream review |
| --- | --- | --- |
| tokio 1.54.1 | Bounded async listener, deadlines and blocking file reads | MIT, release 2026-10-21 with the RUSTSEC-2026-0384 fix |
| hyper 1.13.0 | HTTP/1 server and response serialization | MIT, release 2026-11-23 |
| hyper-util 0.1.21 | Tokio I/O and timer adapter for Hyper | MIT, release 2026-09-24 |
| http-body-util 0.1.5 | Bounded in-memory response body | MIT, release 2026-08-12 |
| rustix 1.1.6 | Safe descriptor-relative filesystem operations and Unix user ID checks | MIT option, release 2026-10-27, patched for RUSTSEC-2026-0486 |
| tracing 0.1.44 | Runtime diagnostics | MIT, release 2025-12-18 |
| tracing-subscriber 0.3.23 | Foreground server diagnostics on stderr | MIT, release 2026-03-13, patched for RUSTSEC-2025-0055 |

The review used crates.io version metadata and the RustSec advisory database.
The workspace pins the resolved graph in Cargo.lock. The existing thiserror
dependency supplies the library error types.

Static validators use [httpdate](https://github.com/pyfisch/httpdate) 1.0.3
directly for HTTP-date formatting and parsing. Hyper already brings this
version into the locked dependency graph. Its license is MIT OR Apache-2.0
and it has no runtime dependencies. Formatting is guarded to its supported
four-digit year range.

## Routing

Routing uses the safe API of `pcre2` 0.2.11 and `pcre2-sys` 0.2.10 (MIT
option for both). The native 8-bit PCRE2 library uses BSD-3-Clause with the
PCRE2 exception. The build checks for PCRE2 10.49 or newer using pkg-config
0.3.34 (MIT or Apache-2.0). The bindings' bundled 10.46 predates upstream
security fixes. System library discovery is required, including when linking
a static library. On musl set `PCRE2_SYS_STATIC=0` to use that discovery path.
[Upstream security history](https://github.com/PCRE2Project/pcre2/blob/main/SECURITY.md)

On a host with an older development package, build the checksum-pinned 10.49
archive with a C compiler and make before running Cargo. The build retries a
failed release download with a fresh redirect and verifies the archive digest. CI uses the same script.

```sh
sh scripts/build-routing-pcre2.sh "$PWD/target/routing-pcre2"
export PKG_CONFIG_PATH="$PWD/target/routing-pcre2/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
```

The configuration compiler uses the `http` 1.5.0 header type directly to
validate and store MIME response values at startup. Hyper already uses this
version in the release graph. Its license is MIT OR Apache-2.0. The workspace
and fuzz lockfiles passed the license and advisory checks.

Access log formatting uses `time` 0.3.55 with local-offset support for the
host's timezone and daylight-saving transitions, and `base64` 0.22.1 for the
Basic username field. Both crates offer the MIT or Apache-2.0 license. The
decoder accepts nginx's unpadded input and the formatter emits only the
username. Workspace and fuzz dependency checks use their committed lockfiles.

Unix signal handling enables Tokio's `signal` feature and uses `select!` to
stop the accept loop on shutdown. This adds `signal-hook-registry` 1.4.8
(MIT OR Apache-2.0) and Tokio's `tokio-macros` 2.7.2 (MIT) to the locked
workspace graph. The control crate uses the existing rustix dependency for
Unix file flags, process checks and signal delivery.

Linux CLI startup uses nix 0.32.0 (MIT), with only the user and process features,
for NSS account lookup, supplementary groups, setresuid/setresgid and prctl.
The lockfile adds its build dependency cfg_aliases 0.2.2. Workspace license and
advisory checks cover both. [Upstream](https://github.com/nix-rust/nix)

The HTTP runtime also uses the existing MIT-licensed nix 0.32.0 `process`
feature on Linux and macOS for `posix_spawn` with file actions. This avoids
running application code between fork and exec in a multithreaded daemon.

## HTTP origin transport

The proxy uses the HTTP/1 client feature of the existing Hyper 1.13.0 release
and the existing Tokio adapter. This adds want 0.3.2 (published October 2026)
and try-lock 0.2.5 (published December 2023) to the workspace lockfile. Both
are MIT-licensed. try-lock has no runtime dependencies. The resolved graph
passed cargo-deny and cargo-audit. [want upstream](https://github.com/seanmonstar/want) ·
[try-lock upstream](https://github.com/seanmonstar/try-lock)


The config crate also uses the reviewed rustix 1.1.6 `param` feature to read
the OS page size. nginx uses that value when validating proxy buffer counts.
The parser fuzz lockfile includes the same dependency.


## Phase 4 TLS listener

The listener uses tokio-rustls 0.26.6 (MIT or Apache-2.0) with the AWS-LC and
TLS 1.2 features. rustls 0.23.46 also negotiates TLS 1.3. The application
explicitly selects the AWS-LC provider from ADR 002. Private key input uses
zeroize's drop guard for the PEM bytes and the decoded private DER.
[Tokio integration](https://github.com/rustls/tokio-rustls) · [Provider](https://github.com/aws/aws-lc-rs)

The resolved provider uses aws-lc-rs 1.19.0 and aws-lc-sys 0.47.0. Preserve
their ISC, BSD, MIT and Apache notices with redistributions. The license
exceptions in deny.toml apply to these crates and the ISC/BSD validation
dependencies. Cargo's release graph keeps the OpenSSL bans and uses the
standard provider build. The reference test uses the openssl executable to
create short-lived local certificates.


The history reader uses serde 1.0.229 and serde_json 1.0.154 (MIT or
Apache-2.0) from the Serde project to read and emit the approved JSON v1
metadata. It decodes only public fields and caps manifest input at 1 MiB.
[Serde](https://github.com/serde-rs/serde) · [serde_json](https://github.com/serde-rs/json)


The ACME library uses instant-acme 0.8.5 (Apache-2.0) for RFC 8555 signing,
nonces and orders. A hyper-rustls 0.27.10 HTTP/1 client uses the existing
AWS-LC provider and caps responses at 1 MiB and 30 seconds. Public roots
come from webpki-roots 1.0.12 (CDLA-Permissive-2.0). A private CA bundle
replaces that trust store in the local test. instant-acme's AWS-LC feature
also pulls in rcgen 0.14.10. The upstream version constraints currently require
two base64 and untrusted versions; deny.toml exempts just the pinned redundant
versions from its duplicate check. Advisory checking covers both versions.
[ACME client](https://github.com/djc/instant-acme) · [HTTPS connector](https://github.com/rustls/hyper-rustls) · [Trust data](https://github.com/rustls/webpki-roots)

Standalone ACME issuance uses the existing rcgen 0.14 dependency directly for PKCS#10 signing with AWS-LC, including explicit RSA sizes. Its zeroize feature clears the serialized leaf key held by the signing object. No new package is needed.

ARI enables the upstream time and X.509 features in instant-acme. The locked x509-parser 0.18.1 (MIT/Apache-2.0) also reads the leaf validity period for the expiry fallback. Its parser derives require build-time syn 2 alongside syn 3. The duplicate exception is limited to syn 2.0.119.

The standalone TLS-ALPN-01 responder reuses the existing tokio-rustls 0.26 transport and rcgen ACME identifier extension.

The administration journal reuses AWS-LC for SHA-256 snapshot integrity and random transaction IDs. Original configuration buffers use the existing zeroize dependency.

The control protocol uses the workspace versions of Tokio for Unix streams and deadlines, serde/serde_json for bounded frames and nix for local Unix account/group lookups.

## Phase 5 FastCGI

The native responder client reuses the workspace's locked Tokio I/O, bytes,
http, httparse and thiserror packages. This milestone adds no third-party
packages to the lockfile. PHP-FPM and nginx are external test programs.

The Unix FastCGI send path also uses the existing locked socket2 and rustix
packages for nonblocking socket creation and the in-progress connect error.
The connection remains owned by Rust values through registration with Tokio.

## Phase 6 HTTP Basic authentication

bcrypt 0.19.3 (MIT) verifies existing htpasswd entries in-process. Upstream
labels the crate passively maintained and has released a fix for non-ASCII
hash input. This version includes that fix. The adapter bounds the hash cost
and validates the encoding before verification. Cargo audit passed on the
locked graph and cargo-deny passed its license, source and duplicate checks.
[Upstream](https://github.com/Keats/rust-bcrypt) · [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0199.html)
