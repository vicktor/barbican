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
fn global_includes_and_main_file_share_all_loading_budgets() {
    let temp = TempDir::new();
    let main = temp.write("main.conf", b"one;");
    temp.write("global.conf", b"two;");
    let globals = b"include global.conf;";
    let limits = Limits {
        files: 2,
        directives: 2,
        total_bytes: globals.len() + 8,
        ..Limits::default()
    };
    let load = |limits| barbican_config::load_with_globals(&main, temp.path(), globals, limits);
    assert!(load(limits).is_ok());
    for reduced in [
        Limits { files: 1, ..limits },
        Limits {
            directives: 1,
            ..limits
        },
        Limits {
            total_bytes: limits.total_bytes - 1,
            ..limits
        },
    ] {
        assert!(load(reduced).is_err());
    }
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

#[test]
fn glob_order_compares_entire_paths_bytewise() {
    let temp = TempDir::new();
    temp.write("nginx.conf", b"include parts/d*/x.conf;");
    temp.write("parts/d/x.conf", b"value second;");
    temp.write("parts/d-/x.conf", b"value first;");
    let config = load(Path::new("nginx.conf"), temp.path(), Limits::default()).unwrap();
    assert_eq!(config.directives[0].arguments[0].value, b"first");
    assert_eq!(config.directives[1].arguments[0].value, b"second");
}

#[test]
fn unsuccessful_globs_share_a_directory_scan_budget() {
    let temp = TempDir::new();
    temp.write(
        "nginx.conf",
        b"include parts/*/missing*.conf;\ninclude parts/*/missing*.conf;",
    );
    temp.write("parts/a/file", b"");
    temp.write("parts/b/file", b"");
    // Each include examines four names in parts and three in each of a and b,
    // including the two special directory entries '.' and '..'.
    let limits = Limits {
        glob_entries: 20,
        ..Limits::default()
    };
    let read = |limits| load(Path::new("nginx.conf"), temp.path(), limits);
    assert_eq!(read(limits).unwrap().directives.len(), 0);
    let err = read(Limits {
        glob_entries: 19,
        ..limits
    })
    .unwrap_err();
    assert_eq!(err.span.start.line, 2);
    assert!(err.message.contains("glob scan limit"));
}

#[cfg(target_os = "linux")]
#[test]
fn unix_globs_match_arbitrary_filename_bytes() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let temp = TempDir::new();
    let bytes_name = OsStr::from_bytes(b"\xff.conf");
    std::fs::write(temp.path().join(bytes_name), b"raw;").unwrap();
    temp.write("nginx.conf", b"include ?.conf; include \xff*.conf;");
    let config = load(Path::new("nginx.conf"), temp.path(), Limits::default()).unwrap();
    assert_eq!(config.sources.len(), 2);
    assert_eq!(config.sources[1].path.file_name().unwrap(), bytes_name);
    assert_eq!(config.directives.len(), 2);
}

#[test]
fn escaped_collation_markers_remain_literal_filenames() {
    let temp = TempDir::new();
    temp.write(
        "nginx.conf",
        br"include parts/\[\[=a=]].conf; include parts/\[\[.ch.]].conf;",
    );
    temp.write("parts/[[=a=]].conf", b"first;");
    temp.write("parts/[[.ch.]].conf", b"second;");
    let config = load(Path::new("nginx.conf"), temp.path(), Limits::default()).unwrap();
    assert_eq!(config.directives[0].name.value, b"first");
    assert_eq!(config.directives[1].name.value, b"second");
}

#[cfg(target_os = "linux")]
#[test]
fn unimplemented_glibc_collation_forms_report_the_include_site() {
    let temp = TempDir::new();
    for pattern in ["[[=a=]].conf", "[[.ch.]].conf", "[a-[.c.]].conf"] {
        temp.write("nginx.conf", format!("\ninclude parts/{pattern};"));
        let err = load(Path::new("nginx.conf"), temp.path(), Limits::default()).unwrap_err();
        assert_eq!(err.span.start.line, 2);
        assert!(err.message.contains("use literal includes"));
    }
}

#[cfg(target_os = "macos")]
#[test]
fn darwin_glob_treats_collation_markers_as_ordinary_bracket_data() {
    let temp = TempDir::new();
    temp.write(
        "nginx.conf",
        b"include parts/[[=a=]].conf; include parts/[[.ch.]].conf;",
    );
    temp.write("parts/a.conf", b"unexpected;");
    temp.write("parts/a].conf", b"first;");
    temp.write("parts/c].conf", b"second;");
    let config = load(Path::new("nginx.conf"), temp.path(), Limits::default()).unwrap();
    assert_eq!(config.directives.len(), 2);
    assert_eq!(config.directives[0].name.value, b"first");
    assert_eq!(config.directives[1].name.value, b"second");
}
