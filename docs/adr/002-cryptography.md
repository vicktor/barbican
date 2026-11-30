# 002 — TLS and cryptographic provider

- Status: Accepted
- Date: 2026-11-30

## Context

The product forbids OpenSSL, needs TLS >=1.2 and must make any FIPS claims
precise. Own crates forbid unsafe; audited dependencies can contain native code.

## Options

rustls with aws-lc-rs, or rustls with ring. Both avoid OpenSSL linkage. The former
provides the rustls-documented FIPS integration path; neither makes Barbican
itself certified merely by adding a Cargo dependency.

## Decision

Use rustls with an explicitly selected aws-lc-rs provider in phase 4. Audit the
full feature graph and pin the lockfile then. Default builds make no FIPS claim.
A FIPS build requires the appropriate validated module, supported environment,
startup provider/config checks and a documented operational security policy.

## Consequences

AWS-LC introduces C/assembly build tooling, binary-size and cross-compilation
costs. Rustls and AWS-LC are not OpenSSL. Keep all raw interfaces outside owned
crates. Zeroize private-key buffers and never log key material. Unsupported
OpenSSL cipher names must produce actionable errors, not weakened policy.

## Validation and revisit criteria

Benchmark handshakes, resumption and bulk traffic for both providers on x86_64
and aarch64; record binary size and build reproducibility. Performance superiority
is not asserted. Revisit only through a new ADR if measured costs violate gates.
Review current provider advisories and validation status at integration time.

## Sources

- https://docs.rs/rustls/latest/rustls/manual/_06_fips/index.html
- https://github.com/aws/aws-lc-rs
- https://github.com/rustls/rustls
