//! Configuration-only success must never imply serving compatibility.
#![forbid(unsafe_code)]

use barbican_config::{
    compatibility::{self, Severity, Status},
    parse,
};
use std::path::Path;

#[test]
fn strict_is_default_and_lenient_is_explicit() {
    let doc = parse(Path::new("site.conf"), b"http { server { listen 8080; } }").unwrap();
    let strict = compatibility::validate(&doc.directives).unwrap();
    assert_eq!(strict.len(), 3);
    assert!(strict.iter().all(|d| d.severity == Severity::Error));
    let doc = parse(
        Path::new("site.conf"),
        b"http { server { listen 8080; } } barbican_compat lenient;",
    )
    .unwrap();
    let lenient = compatibility::validate(&doc.directives).unwrap();
    assert!(lenient.iter().all(|d| d.severity == Severity::Warning));
}

#[test]
fn workers_emit_notices_and_validate_values_and_context() {
    let doc = parse(
        Path::new("workers.conf"),
        b"worker_processes auto; events { worker_connections 64; }",
    )
    .unwrap();
    let diagnostics = compatibility::validate(&doc.directives).unwrap();
    assert_eq!(
        diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Notice)
            .count(),
        2
    );
    for input in [
        "worker_processes nope;",
        "worker_processes 0;",
        "worker_connections 10;",
        "events { worker_processes 2; }",
    ] {
        let doc = parse(Path::new("bad.conf"), input.as_bytes()).unwrap();
        assert!(compatibility::validate(&doc.directives).is_err());
    }
}

#[test]
fn malformed_policy_cannot_weaken_validation() {
    for input in [
        "barbican_compat other;",
        "barbican_compat lenient; barbican_compat strict;",
        "http { barbican_compat lenient; }",
        "barbican_compat lenient {}",
    ] {
        let doc = parse(Path::new("bad.conf"), input.as_bytes()).unwrap();
        assert!(compatibility::validate(&doc.directives).is_err());
    }
}

#[test]
fn arbitrary_data_rows_are_not_reported_as_directives_or_secrets() {
    let doc = parse(
        Path::new("map.conf"),
        b"map $a $b { secret_token hidden_password; } types { text/html html; }",
    )
    .unwrap();
    let diagnostics = compatibility::validate(&doc.directives).unwrap();
    assert_eq!(diagnostics.len(), 2);
    assert!(
        diagnostics
            .iter()
            .all(|d| !d.message.contains("secret_token") && !d.message.contains("hidden_password"))
    );
}

#[test]
fn matrix_is_generated_and_makes_no_nginx_support_claims() {
    let registry = compatibility::registry();
    assert!(
        registry
            .iter()
            .filter(|entry| entry.status == Status::Supported)
            .all(|entry| entry.name.starts_with("barbican_"))
    );
    for pair in registry.windows(2) {
        assert!(pair[0].name < pair[1].name);
    }
    assert_eq!(
        compatibility::markdown(),
        include_str!("../../../docs/compat-matrix.md")
    );
}
