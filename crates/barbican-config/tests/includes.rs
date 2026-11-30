//! Filesystem expansion and availability boundaries.
#![forbid(unsafe_code)]

#[path = "../../../tests/support/mod.rs"]
mod support;

use barbican_config::{Limits, load};
use std::path::Path;
use support::TempDir;

#[test]
fn relative_includes_use_main_config_directory_and_globs_are_ordered() {
    let temp = TempDir::new();
    temp.write("conf/nginx.conf", b"http { include sites/*.conf; }");
    temp.write("conf/sites/b.conf", b"name b;");
    temp.write("conf/sites/a.conf", b"include shared.conf; name a;");
    temp.write("conf/shared.conf", b"name shared;");
    temp.write("conf/sites/.hidden.conf", b"should_not_load yes;");
    let loaded = load(Path::new("conf/nginx.conf"), temp.path(), Limits::default()).unwrap();
    let nodes = loaded.directives[0].children.as_ref().unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|n| n.arguments[0].value.as_slice())
            .collect::<Vec<_>>(),
        [b"shared".as_slice(), b"a", b"b"]
    );
    assert_eq!(loaded.sources.len(), 4);
    assert!(loaded.sources[1].path.ends_with("sites/a.conf"));
}

#[test]
fn repeated_includes_expand_twice_but_dump_once() {
    let temp = TempDir::new();
    temp.write("nginx.conf", b"include item.conf; include item.conf;");
    temp.write("item.conf", b"name value;");
    let config = load(Path::new("nginx.conf"), temp.path(), Limits::default()).unwrap();
    assert_eq!(config.directives.len(), 2);
    assert_eq!(config.sources.len(), 2);
}

#[test]
fn unmatched_glob_is_allowed_but_missing_literal_fails_at_include() {
    let temp = TempDir::new();
    temp.write(
        "nginx.conf",
        b"include missing/*.conf;\ninclude absent.conf;",
    );
    let error = load(Path::new("nginx.conf"), temp.path(), Limits::default()).unwrap_err();
    assert_eq!(error.span.start.line, 2);
    assert!(error.message.contains("absent.conf"));
}

#[test]
fn included_syntax_error_retains_child_filename_and_line() {
    let temp = TempDir::new();
    temp.write("nginx.conf", b"include broken.conf;");
    let child = temp.write("broken.conf", b"# child\n}");
    let error = load(Path::new("nginx.conf"), temp.path(), Limits::default()).unwrap_err();
    assert_eq!(*error.span.file, child);
    assert_eq!(error.span.start.line, 2);
}

#[test]
fn include_cycles_are_detected() {
    let temp = TempDir::new();
    temp.write("nginx.conf", b"include a.conf;");
    temp.write("a.conf", b"include nginx.conf;");
    let error = load(Path::new("nginx.conf"), temp.path(), Limits::default()).unwrap_err();
    assert!(error.message.contains("include cycle"));
    assert!(error.span.file.ends_with("a.conf"));
}

#[cfg(unix)]
#[test]
fn symlinks_cannot_bypass_cycle_detection() {
    let temp = TempDir::new();
    temp.write("nginx.conf", b"include alias.conf;");
    std::os::unix::fs::symlink("nginx.conf", temp.path().join("alias.conf")).unwrap();
    assert!(
        load(Path::new("nginx.conf"), temp.path(), Limits::default())
            .unwrap_err()
            .message
            .contains("include cycle")
    );
}

#[test]
fn repeated_include_reads_count_against_budgets() {
    let temp = TempDir::new();
    temp.write("nginx.conf", b"include x; include x;");
    temp.write("x", b"value one;");
    for limits in [
        Limits {
            files: 2,
            ..Limits::default()
        },
        Limits {
            total_bytes: 35,
            ..Limits::default()
        },
        Limits {
            include_depth: 1,
            ..Limits::default()
        },
    ] {
        assert!(load(Path::new("nginx.conf"), temp.path(), limits).is_err());
    }
}

#[test]
fn includes_cannot_bypass_block_depth_limits() {
    let temp = TempDir::new();
    temp.write("nginx.conf", b"outer { include child.conf; }");
    temp.write("child.conf", b"inner {}");
    let limits = Limits {
        nesting: 1,
        ..Limits::default()
    };
    assert!(
        load(Path::new("nginx.conf"), temp.path(), limits)
            .unwrap_err()
            .message
            .contains("nesting limit")
    );
}

#[test]
fn invalid_include_shapes_and_directories_fail() {
    let temp = TempDir::new();
    for input in [
        "include;",
        "include a b;",
        "include a {}",
        "include '';",
        "include .;",
    ] {
        temp.write("nginx.conf", input);
        assert!(
            load(Path::new("nginx.conf"), temp.path(), Limits::default()).is_err(),
            "{input}"
        );
    }
}

#[test]
fn include_expansion_has_a_global_node_budget() {
    let temp = TempDir::new();
    temp.write("nginx.conf", b"include x; include x; include x;");
    temp.write("x", b"name value;");
    let limits = Limits {
        directives: 2,
        ..Limits::default()
    };
    let error = load(Path::new("nginx.conf"), temp.path(), limits).unwrap_err();
    assert!(error.message.contains("directive count limit"));
}
