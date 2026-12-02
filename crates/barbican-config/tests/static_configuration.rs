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
    assert_eq!(config.files()[0].root, Some(prefix.join("html")));
    assert_eq!(config.listeners()[0].listen.to_string(), "127.0.0.1:18081");
    assert_eq!(config.files()[0].index, "index.html");
    assert_eq!(config.files()[0].default_type, "text/plain");
    let checked = compatibility::validate_for_test(&nodes, prefix).unwrap();
    assert_eq!(checked.static_config.unwrap().files(), config.files());
    assert_eq!(checked.diagnostics.len(), 2);
    assert!(
        checked
            .diagnostics
            .iter()
            .all(|d| d.severity == compatibility::Severity::Notice)
    );
}

#[test]
fn repeated_index_directives_share_one_probe_limit() {
    let names = " x".repeat(127);
    for (extra, valid) in [("", true), (" y", false)] {
        let nodes = directives(&format!(
            "events {{}} http {{ root html; server {{ listen 127.0.0.1:8080; index first; index{names}{extra}; }} }}"
        ));
        assert_eq!(compile_static(&nodes, Path::new(".")).is_ok(), valid);
    }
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
    assert_eq!(
        config.files()[0].root.as_deref(),
        Some(Path::new("/srv/www"))
    );
    assert_eq!(config.files()[0].index, "home.htm");
    assert_eq!(config.files()[0].default_type, "text/html");
    let nodes = directives(
        "events {} http {
        root /srv/www; index home.htm; default_type application/octet-stream;
        server { listen [::1]:18081; root local; index about.html; }
    }",
    );
    let config = compile_static(&nodes, prefix).unwrap();
    assert_eq!(config.files()[0].root, Some(prefix.join("local")));
    assert_eq!(config.files()[0].index, "about.html");
    assert_eq!(config.files()[0].default_type, "application/octet-stream");
}

#[test]
fn incomplete_or_unsupported_settings_cannot_start_even_in_lenient_mode() {
    for body in [
        "listen 127.0.0.1:18081;",
        "root docs;",
        "root docs; listen 18081;",
        "root docs; listen 127.0.0.1:0;",
        "root docs; listen 127.0.0.1:0;",
        "root docs; listen 0.0.0.0:18081;",
        "root docs; listen [::]:18081;",
        "root docs; listen [::1%3]:18081;",
        "root docs; listen 127.0.0.1:18081 ssl;",
        "root docs; listen 127.0.0.1:18081; listen 127.0.0.1:18081;",
        "root $host; listen 127.0.0.1:18081;",
        "root docs; root other; listen 127.0.0.1:18081;",
        "root docs; index; listen 127.0.0.1:18081;",
        "root docs; index ../private; listen 127.0.0.1:18081;",
        "root docs; default_type 'text/html\r\nX:yes'; listen 127.0.0.1:18081;",
        "root docs; listen 127.0.0.1:18081; location /private { deny invalid; }",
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

#[test]
fn unsupported_or_ambiguous_routes_fail_at_the_directive() {
    for declaration in [
        "location /outer { location @internal {} }",
        "location @internal { location /child {} }",
        "error_log;",
        "error_log syslog:server=localhost;",
        "error_log memory:32k;",
        "error_log logs/foo debug_http;",
        "error_log stderr error notice;",
        "error_log $name;",
        "error_page;",
        "error_page 200 /doc;",
        "error_page = /doc;",
        "error_page 404 =bad /doc;",
        "error_page 404 =200;",
        "error_page 404 /$unknown;",
        "recursive_error_pages always;",
        "return;",
        "return /local;",
        "return 600;",
        "return 200 a b;",
        "return 200 $unknown;",
        "return 200 ok; return invalid;",
        "try_files /only;",
        "try_files /file =404; try_files /another =410;",
        "try_files /$unsupported =404;",
        "try_files /file =444;",
        "location = /file { location /file/x {} }",
        "location /one { location /two {} }",
        "location /twice {} location ^~ /twice {}",
        "location ~ ( {}",
        "location ~ '(*LIMIT_DEPTH=1024)abc' {}",
        "server_name invalid.*.test;",
        "server_name a.test; server_name A.test;",
        "server_name;",
        "server_name host { }",
        "location /file;",
    ] {
        let config = format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:18081; root html;\n{declaration}\n}} }}"
        );
        let err = compile_static(&directives(&config), Path::new("/")).unwrap_err();
        assert_eq!(err.span.start.line, 2, "{err}");
        assert!(err.message.contains("retain nginx"), "{err}");
    }
    {
        let second = "127.0.0.1:18081 default_server";
        let config = format!(
            "events {{}} http {{ root html; server {{ listen 127.0.0.1:18081 default_server; }} server {{\nlisten {second}; }} }}"
        );
        let err = compile_static(&directives(&config), Path::new("/")).unwrap_err();
        assert_eq!(err.span.start.line, 2, "{err}");
    }
}

#[test]
fn nested_parenthesis_match_obeys_the_interpreter_depth_budget() {
    // A recursive PCRE2 pattern matches balanced text, up to the router's budget.
    let cfg = compile_static(
        &directives(
            r"events {} http { server { listen 127.0.0.1:18081; root html;
            location ~ '^/(?<pair>[(](?&pair)?[)])$' { root math; } } }",
        ),
        Path::new("/"),
    )
    .unwrap();
    let server = cfg.listeners()[0].server("").unwrap();
    let nested = format!("/{}{}", "(".repeat(512), ")".repeat(512));
    assert_ne!(server.select(b"/(())").unwrap(), server.files);
    assert!(server.select(nested.as_bytes()).is_err());
}

#[test]
fn rejects_malformed_mime_tables_and_locates_invalid_rows() {
    for declaration in [
        "types;",
        "types unexpected {}",
        "types { application/json { json; } }",
        "types { bad-media-type json; }",
        "types { 'text/plain\r\nHeader: value' txt; }",
        "types { text/plain 'two words'; }",
    ] {
        let config = format!(
            "events {{}} http {{\n{declaration}\nserver {{ listen 127.0.0.1:18081; root html; }} }}"
        );
        let nodes = directives(&config);
        let err = compile_static(&nodes, Path::new("/")).unwrap_err();
        assert_eq!(err.span.start.line, 2, "{err}");
        assert!(!err.message.contains("Header: value"));
    }
}

#[test]
fn rejects_unsupported_access_log_forms_at_their_source() {
    for declaration in [
        "access_log;",
        "access_log off combined;",
        "access_log name custom;",
        "access_log name combined buffer=4k;",
        "access_log syslog:server=localhost;",
        "access_log logs/$host;",
        "access_log file {}",
        "access_log '' ;",
    ] {
        let config = format!(
            "events {{}} http {{\n{declaration}\nserver {{ listen 127.0.0.1:18081; root html; }} }}"
        );
        let err = compile_static(&directives(&config), Path::new("/prefix")).unwrap_err();
        assert_eq!(err.span.start.line, 2, "{err}");
        assert!(err.message.contains("access_log off"), "{err}");
    }
}

#[test]
fn rejects_duplicate_misplaced_and_nonliteral_pid_directives() {
    for text in [
        "pid first; pid next; events {}",
        "pid; events {}",
        "pid a b; events {}",
        "pid a {} events {}",
        "pid '$name'; events {}",
        "events { pid wrong; }",
        "events {} http { pid wrong; server { listen 127.0.0.1:18081; root .; } }",
        "pid logs/access.log; events {} http { server { listen 127.0.0.1:18081; root .; } }",
    ] {
        let checked =
            compatibility::validate_for_test(&directives(text), Path::new("/prefix")).unwrap();
        assert!(
            checked
                .diagnostics
                .iter()
                .any(|d| d.severity == compatibility::Severity::Error),
            "{text}"
        );
    }
}

#[test]
fn named_fastcgi_pools_reject_unsupported_peers_and_excess_idle_capacity() {
    for (group, valid) in [
        ("server unix:/tmp/fpm; keepalive 32;", true),
        ("server unix:relative;", false),
        ("server 192.0.2.1:9000;", false),
        ("server unix:/tmp/fpm; server 127.0.0.1:9000;", false),
        ("server 127.0.0.1:9000 max_conns=2;", false),
        ("server unix:/tmp/fpm; least_conn;", false),
        ("server unix:/tmp/fpm; keepalive 33;", false),
    ] {
        let nodes = directives(&format!(
            "events {{}} http {{ upstream app {{ {group} }} server {{ listen 127.0.0.1:8080; root html;
             location / {{ fastcgi_pass app; fastcgi_keep_conn on;
             fastcgi_param SCRIPT_FILENAME $request_filename; }} }} }}"
        ));
        assert_eq!(
            compile_static(&nodes, Path::new(".")).is_ok(),
            valid,
            "{group}"
        );
    }
}
