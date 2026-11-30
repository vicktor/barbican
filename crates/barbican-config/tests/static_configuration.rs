//! The strict checker and the serving compiler accept the same static subset.
#![forbid(unsafe_code)]

use std::path::Path;

use barbican_config::{Directive, compatibility, compile_static, parse};

fn directives(source: &str) -> Vec<Directive> {
    parse(Path::new("site.conf"), source.as_bytes())
        .unwrap()
        .directives
}

#[test]
fn single_static_server_compiles_with_nginx_defaults() {
    let nodes = directives(
        "worker_processes auto; events { worker_connections 64; }
        http { server { listen 127.0.0.1:18081; root html; } }",
    );
    let prefix = Path::new("/srv/demo");
    let config = compile_static(&nodes, prefix).unwrap();
    assert_eq!(config.root, prefix.join("html"));
    assert_eq!(config.listen.to_string(), "127.0.0.1:18081");
    assert_eq!(config.index, "index.html");
    assert_eq!(config.default_type, "text/plain");
    let checked = compatibility::validate_for_test(&nodes, prefix).unwrap();
    assert_eq!(checked.static_config, Some(config));
    assert_eq!(checked.diagnostics.len(), 2);
    assert!(
        checked
            .diagnostics
            .iter()
            .all(|d| d.severity == compatibility::Severity::Notice)
    );
}

#[test]
fn http_defaults_are_independently_inherited_or_overridden() {
    let prefix = Path::new("/srv/demo");
    let nodes = directives(
        "events {} http {
        server { listen [::1]:18081; default_type text/html; }
        root /srv/www; index home.htm; default_type application/octet-stream;
    }",
    );
    let config = compile_static(&nodes, prefix).unwrap();
    assert_eq!(config.root, Path::new("/srv/www"));
    assert_eq!(config.index, "home.htm");
    assert_eq!(config.default_type, "text/html");
    let nodes = directives(
        "events {} http {
        root /srv/www; index home.htm; default_type application/octet-stream;
        server { listen [::1]:18081; root local; index about.html; }
    }",
    );
    let config = compile_static(&nodes, prefix).unwrap();
    assert_eq!(config.root, prefix.join("local"));
    assert_eq!(config.index, "about.html");
    assert_eq!(config.default_type, "application/octet-stream");
}

#[test]
fn incomplete_or_unsupported_settings_cannot_start_even_in_lenient_mode() {
    for body in [
        "listen 127.0.0.1:18081;",
        "root docs;",
        "root docs; listen 18081;",
        "root docs; listen 127.0.0.1:0;",
        "root docs; listen 127.0.0.1:80;",
        "root docs; listen 0.0.0.0:18081;",
        "root docs; listen [::]:18081;",
        "root docs; listen [::1%3]:18081;",
        "root docs; listen 127.0.0.1:18081 ssl;",
        "root docs; listen 127.0.0.1:18081; listen 127.0.0.1:18082;",
        "root $host; listen 127.0.0.1:18081;",
        "root docs; root other; listen 127.0.0.1:18081;",
        "root docs; index a b; listen 127.0.0.1:18081;",
        "root docs; index ../private; listen 127.0.0.1:18081;",
        "root docs; default_type 'text/html\r\nX:yes'; listen 127.0.0.1:18081;",
        "root docs; listen 127.0.0.1:18081; location /private { deny all; }",
    ] {
        for lenient in [false, true] {
            let policy = if lenient {
                "barbican_compat lenient;"
            } else {
                ""
            };
            let nodes = directives(&format!(
                "{policy} events {{}} http {{ server {{\n{body}\n}} }}"
            ));
            let checked = compatibility::validate_for_test(&nodes, Path::new("/srv/demo")).unwrap();
            assert!(checked.static_config.is_none(), "{body}");
            let expected = if lenient {
                compatibility::Severity::Warning
            } else {
                compatibility::Severity::Error
            };
            assert!(
                checked.diagnostics.iter().any(|d| d.severity == expected),
                "{body}"
            );
            let error = compile_static(&nodes, Path::new("/srv/demo")).unwrap_err();
            assert_eq!(error.span.file.as_path(), Path::new("site.conf"));
            assert!(error.message.contains("retain nginx"), "{error}");
        }
    }
}

#[test]
fn contexts_duplicates_and_command_line_policy_are_checked_on_start() {
    for input in [
        "",
        "worker_processes 1;",
        "events {} http {}",
        "http { server { listen 127.0.0.1:18081; root html; } }",
        "events {} events {} http {}",
        "events {} http { server {} server {} }",
        "events {} http {} http {}",
        "events { listen 127.0.0.1:18081; }",
        "events {} http { listen 127.0.0.1:18081; }",
        "events {} http { server named {} }",
        "events {} http { server; }",
        "barbican_compat invalid; events {}",
    ] {
        assert!(
            compile_static(&directives(input), Path::new("/")).is_err(),
            "{input}"
        );
    }
}
