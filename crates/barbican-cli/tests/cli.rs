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
