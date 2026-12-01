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
    assert_eq!(strict.len(), 1);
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
        "worker_processes -1;",
        "worker_processes +1;",
        "worker_processes 9223372036854775808;",
        "events { worker_connections 0; }",
        "worker_connections 10;",
        "events { worker_processes 2; }",
    ] {
        let doc = parse(Path::new("bad.conf"), input.as_bytes()).unwrap();
        assert!(compatibility::validate(&doc.directives).is_err());
    }
}

#[test]
fn worker_header_errors_point_to_the_terminator_and_do_not_echo_values() {
    for (input, line, reason) in [
        ("worker_processes\n1 2;", 2, "invalid number of arguments"),
        (
            "worker_processes 0;\nworker_processes 1;",
            2,
            "is duplicate",
        ),
        ("worker_processes 1\n{\n}", 2, "is not terminated"),
        (
            "events { worker_connections 2; worker_connections\n2; }",
            2,
            "is duplicate",
        ),
        ("worker_processes private-value;", 1, "invalid value"),
        ("'' { worker_processes 2; }", 1, "is not allowed here"),
    ] {
        let doc = parse(Path::new("workers.conf"), input.as_bytes()).unwrap();
        let error = compatibility::validate(&doc.directives).unwrap_err();
        assert_eq!(error.span.start.line, line);
        assert!(error.message.contains(reason), "{error}");
        assert!(!error.message.contains("private-value"));
    }
    for value in ["0", "4294967296", "9223372036854775807"] {
        let input = format!("worker_processes {value};");
        let doc = parse(Path::new("workers.conf"), input.as_bytes()).unwrap();
        assert_eq!(
            compatibility::validate(&doc.directives).unwrap()[0].severity,
            Severity::Notice
        );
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
fn table_errors_locate_rows_without_displaying_their_data() {
    for declaration in ["map $host $label", "geo $label"] {
        let config =
            format!("events {{}} http {{ {declaration} {{\nprivate_key private_value extra; }} }}");
        let doc = parse(Path::new("table.conf"), config.as_bytes()).unwrap();
        let err = barbican_config::compile_static(&doc.directives, Path::new(".")).unwrap_err();
        assert_eq!(err.span.start.line, 2);
        assert!(err.message.contains("retain nginx"));
        assert!(!err.message.contains("private_"));
    }
}

#[test]
fn matrix_matches_the_implemented_include_policy_and_static_scope() {
    let registry = compatibility::registry();
    assert_eq!(
        registry
            .iter()
            .filter(|entry| entry.status == Status::Supported)
            .map(|entry| entry.name)
            .collect::<Vec<_>>(),
        [
            "access_log",
            "add_header",
            "alias",
            "allow",
            "barbican_acme",
            "barbican_acme_email",
            "barbican_compat",
            "default_type",
            "deny",
            "error_log",
            "error_page",
            "events",
            "expires",
            "fastcgi_hide_header",
            "fastcgi_index",
            "fastcgi_keep_conn",
            "fastcgi_param",
            "fastcgi_pass",
            "fastcgi_split_path_info",
            "geo",
            "gzip_static",
            "gzip_vary",
            "hash",
            "http",
            "http2",
            "if",
            "include",
            "index",
            "ip_hash",
            "keepalive",
            "keepalive_requests",
            "keepalive_time",
            "keepalive_timeout",
            "least_conn",
            "limit_conn",
            "limit_conn_zone",
            "limit_req",
            "limit_req_zone",
            "listen",
            "location",
            "map",
            "pid",
            "proxy_buffering",
            "proxy_buffers",
            "proxy_connect_timeout",
            "proxy_hide_header",
            "proxy_http_version",
            "proxy_intercept_errors",
            "proxy_max_temp_file_size",
            "proxy_next_upstream",
            "proxy_next_upstream_timeout",
            "proxy_next_upstream_tries",
            "proxy_pass",
            "proxy_pass_header",
            "proxy_read_timeout",
            "proxy_redirect",
            "proxy_send_timeout",
            "proxy_set_header",
            "proxy_temp_path",
            "real_ip_header",
            "real_ip_recursive",
            "recursive_error_pages",
            "return",
            "rewrite",
            "root",
            "scgi_param",
            "scgi_pass",
            "server",
            "server_name",
            "server_tokens",
            "set",
            "set_real_ip_from",
            "ssl_certificate",
            "ssl_certificate_key",
            "ssl_ciphers",
            "ssl_client_certificate",
            "ssl_prefer_server_ciphers",
            "ssl_protocols",
            "ssl_session_cache",
            "ssl_session_tickets",
            "ssl_session_timeout",
            "ssl_stapling",
            "ssl_stapling_file",
            "ssl_stapling_verify",
            "ssl_trusted_certificate",
            "ssl_verify_client",
            "try_files",
            "types",
            "upstream",
            "user",
            "uwsgi_param",
            "uwsgi_pass",
        ]
    );
}

#[test]
fn generated_matrix_matches_sorted_registry() {
    let registry = compatibility::registry();
    for pair in registry.windows(2) {
        assert!(pair[0].name < pair[1].name);
    }
    assert_eq!(
        compatibility::markdown(),
        include_str!("../../../docs/compat-matrix.md")
    );
}

#[test]
fn validating_an_unexpanded_include_explains_how_to_load_it() {
    let document = parse(Path::new("main.conf"), b"include file.conf;").unwrap();
    let error = compatibility::validate(&document.directives).unwrap_err();
    assert!(error.message.contains("load the configuration"));
    assert_eq!(error.span.start.line, 1);
}
