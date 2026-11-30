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
