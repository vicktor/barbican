//! Shared ACME v2 client and certificate lifecycle for the daemon and CLI.
//!
//! Reserved boundary; HTTP-01, TLS-ALPN-01 and Cloudflare DNS-01 are scheduled
//! for phase 4 and are required for v1.0.
#![forbid(unsafe_code)]
