#![forbid(unsafe_code)]
//! Process-level CLI contracts.

use std::process::Command;

#[test]
fn reports_version_on_stderr() {
    let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
        .arg("-v")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"");
    assert!(String::from_utf8_lossy(&output.stderr).starts_with("barbican version:"));
}

#[test]
fn missing_configuration_prevents_startup() {
    let temp = TempDir::new();
    let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
        .arg("-c")
        .arg(temp.path().join("missing.conf"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing.conf"));
}

#[path = "../../../tests/support/mod.rs"]
mod support;

use std::path::Path;
use support::TempDir;

#[cfg(unix)]
#[test]
fn attached_global_options_accept_unix_bytes() {
    use std::os::unix::ffi::OsStrExt;

    let temp = TempDir::new();
    temp.write("nginx.conf", b"events {}\n");
    let arg = std::ffi::OsStr::from_bytes(b"-qTgbarbican_compat lenient; env RAW=\xff;");
    let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
        .arg(arg)
        .arg("-c")
        .arg(temp.path().join("nginx.conf"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stdout.ends_with(b"events {}\n\n"));
    assert!(!output.stderr.contains(&0xff));
}

#[test]
fn strict_validation_fails_with_source_and_alternative() {
    let temp = TempDir::new();
    temp.write("nginx.conf", b"http { server { listen 8080; } }");
    let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
        .args(["-t", "-p"])
        .arg(temp.path())
        .args(["-c", "nginx.conf"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("nginx.conf:1:1"));
    assert!(stderr.contains("retain nginx"));
    assert!(stderr.contains("test failed"));
    assert!(!stderr.contains("test is successful"));
    assert_eq!(output.stdout, b"");
}

#[test]
fn lenient_dump_preserves_raw_sources_and_stderr_explains_limits() {
    let temp = TempDir::new();
    let main = temp.write(
        "nginx.conf",
        b"# managed marker\r\nhttp { include child.conf; }\n",
    );
    let child = temp.write("child.conf", b"# \xff\nserver { listen 8080; }\n");
    let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
        .args(["-T", "-p"])
        .arg(temp.path())
        .args(["-cnginx.conf", "-g", "barbican_compat lenient;"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut expected = Vec::new();
    for path in [main, child] {
        expected
            .extend_from_slice(format!("# configuration file {}:\n", path.display()).as_bytes());
        expected.extend_from_slice(&std::fs::read(path).unwrap());
        expected.push(b'\n');
    }
    assert_eq!(output.stdout, expected);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("[warn]"));
    assert!(stderr.contains("syntax/loading check only"));
    assert!(stderr.contains("test is successful"));
}

#[test]
fn syntax_errors_fail_even_in_lenient_mode() {
    let temp = TempDir::new();
    let file = temp.write("bad.conf", b"http {\n");
    let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
        .args(["-t", "-c"])
        .arg(file)
        .args(["-g", "barbican_compat lenient;"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("bad.conf:2:1"));
}

#[test]
fn command_line_includes_share_dump_order_and_main_directory() {
    let temp = TempDir::new();
    let prelude = temp.write(
        "conf/global/settings.conf",
        b"barbican_compat lenient; include shared.conf; events {}\n",
    );
    let shared = temp.write("conf/shared.conf", b"# shared\r\n");
    let main = temp.write("conf/main.conf", b"include shared.conf; http {}\n");
    let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
        .args(["-T", "-p"])
        .arg(temp.path())
        .args(["-c", "conf/main.conf", "-g", "include global/*.conf;"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let mut expected = Vec::new();
    for path in [prelude, shared, main] {
        expected.extend(format!("# configuration file {}:\n", path.display()).as_bytes());
        expected.extend(std::fs::read(path).unwrap());
        expected.push(b'\n');
    }
    assert_eq!(output.stdout, expected);
}

#[test]
fn command_line_errors_precede_main_file_loading() {
    let temp = TempDir::new();
    for (globals, expected, position) in [
        (
            "events {}",
            "block directives are not supported in -g option",
            "<command line>:1:8",
        ),
        (
            "events {\n",
            "block directives are not supported in -g option",
            "<command line>:1:8",
        ),
        ("include absent.conf;", "absent.conf", "<command line>:1:20"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
            .args(["-T", "-p"])
            .arg(temp.path())
            .args(["-c", "missing.conf", "-g", globals])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, b"");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
        assert!(stderr.contains(position), "{stderr}");
    }
}

#[test]
fn all_corpus_configs_succeed_only_with_explicit_lenient_policy() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/configs")
        .canonicalize()
        .unwrap();
    for case in include_str!("../../../tests/configs/cases.txt").lines() {
        for lenient in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_barbican"));
            command.args(["-t", "-p"]).arg(&root).args(["-c", case]);
            if lenient {
                command.args(["-g", "barbican_compat lenient;"]);
            }
            let output = command.output().unwrap();
            assert_eq!(
                output.status.success(),
                lenient,
                "{case}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn invalid_arguments_signals_and_admin_commands_never_report_success() {
    for args in [
        vec!["-c"],
        vec!["-s", "bogus"],
        vec!["-s", "reload"],
        vec!["-Z"],
        vec!["site", "new", "example.test"],
        vec!["cert", "issue", "example.test"],
        vec!["secure", "--all"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("test is successful"));
    }
}

#[test]
fn quiet_mode_keeps_security_warnings() {
    let temp = TempDir::new();
    let file = temp.write("nginx.conf", b"barbican_compat lenient; http {}");
    let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
        .args(["-tq", "-c"])
        .arg(file)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("[warn]"));
    assert!(!stderr.contains("test is successful"));
}

#[test]
fn history_lists_only_public_fields_and_never_initializes_the_store() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let tmp = TempDir::new();
    let state = tmp.path().join("state");
    let list = || {
        Command::new(env!("CARGO_BIN_EXE_barbican"))
            .args(["history", "--json", "--state-dir"])
            .arg(&state)
            .output()
            .unwrap()
    };
    let empty = list();
    assert!(empty.status.success());
    assert_eq!(empty.stdout, b"[]\n");
    assert!(!state.exists());
    let history = state.join("history");
    let entry = history.join("tx-1");
    fs::create_dir_all(&entry).unwrap();
    for dir in [&state, &history, &entry] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let file = entry.join("manifest.json");
    fs::write(
        &file,
        br#"{"version":1,"id":"tx-1","status":"prepared","snapshots":["private-bytes"]}"#,
    )
    .unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let result = list();
    assert!(result.status.success());
    assert_eq!(
        result.stdout,
        b"[{\"version\":1,\"id\":\"tx-1\",\"status\":\"prepared\"}]\n"
    );

    for invalid in [
        br#"{"version":4,"id":"tx-1","status":"prepared"}"#.as_slice(),
        br#"{"version":1,"id":"other","status":"prepared"}"#,
        b"private-bytes",
    ] {
        fs::write(&file, invalid).unwrap();
        let failure = list();
        assert!(!failure.status.success());
        assert_eq!(failure.stdout, b"");
        assert!(!String::from_utf8_lossy(&failure.stderr).contains("private-bytes"));
    }
    fs::rename(&file, entry.join("original")).unwrap();
    std::os::unix::fs::symlink("original", &file).unwrap();
    assert!(!list().status.success());
}
