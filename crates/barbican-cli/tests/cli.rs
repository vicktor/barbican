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
fn does_not_pretend_to_serve() {
    let output = Command::new(env!("CARGO_BIN_EXE_barbican"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("not implemented"));
}

#[path = "../../../tests/support/mod.rs"]
mod support;

use std::path::Path;
use support::TempDir;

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
