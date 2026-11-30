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
