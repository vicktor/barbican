#![forbid(unsafe_code)]
//! PID record ownership while two daemon generations overlap.
#[path = "../../../tests/support/mod.rs"]
mod support;

use barbican_control::PidFile;
use std::{fs, os::unix::fs::MetadataExt};
use support::TempDir;

#[test]
fn the_locked_inode_moves_back_and_forth() {
    let dir = TempDir::new();
    let path = dir.path().join("custom.pid");
    let backup = dir.path().join("custom.pid.oldbin");
    let mut owner = PidFile::publish(path.clone()).unwrap();
    let inode = path.metadata().unwrap().ino();
    owner.begin_upgrade().unwrap();
    assert!(owner.begin_upgrade().is_err());
    assert!(!path.exists());
    assert_eq!(backup.metadata().unwrap().ino(), inode);
    assert!(fs::File::open(&backup).unwrap().try_lock_shared().is_err());
    let successor = PidFile::publish(path.clone()).unwrap();
    assert!(
        owner
            .restore_after_upgrade(Some(std::process::id()))
            .is_err()
    );
    drop(successor);
    owner.restore_after_upgrade(None).unwrap();
    assert_eq!(path.metadata().unwrap().ino(), inode);
    assert!(!backup.exists());
    drop(owner);
    assert!(!path.exists());
}

#[test]
fn rollback_only_reclaims_the_exited_successor() {
    let dir = TempDir::new();
    let path = dir.path().join("custom.pid");
    let backup = dir.write("custom.pid.oldbin", b"unrelated");
    let mut owner = PidFile::publish(path.clone()).unwrap();
    assert!(owner.begin_upgrade().is_err());
    assert_eq!(fs::read(&backup).unwrap(), b"unrelated");
    fs::remove_file(&backup).unwrap();
    owner.begin_upgrade().unwrap();

    let mut child = std::process::Command::new("true").spawn().unwrap();
    assert!(child.wait().unwrap().success());
    fs::write(&path, format!("{}\n", child.id())).unwrap();
    assert!(owner.restore_after_upgrade(None).is_err());
    owner.restore_after_upgrade(Some(child.id())).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap().trim(),
        std::process::id().to_string()
    );
    owner.begin_upgrade().unwrap();
    let successor = PidFile::publish(path.clone()).unwrap();
    drop(owner);
    assert!(!backup.exists());
    assert!(path.exists());
    drop(successor);
}

#[test]
fn rollback_preserves_an_unrelated_path_and_recovers_after_a_config_test() {
    let dir = TempDir::new();
    let path = dir.path().join("custom.pid");
    let other = dir.write("unrelated", b"42\n");
    let mut owner = PidFile::publish(path.clone()).unwrap();
    owner.begin_upgrade().unwrap();
    std::os::unix::fs::symlink(&other, &path).unwrap();
    assert!(owner.restore_after_upgrade(Some(42)).is_err());
    assert_eq!(fs::read(&other).unwrap(), b"42\n");
    assert!(path.is_symlink());
    fs::remove_file(&path).unwrap();
    // nginx -t creates an empty primary if it runs between exec and publication.
    barbican_control::check_pid(&path).unwrap();
    owner.restore_after_upgrade(None).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap().trim(),
        std::process::id().to_string()
    );
}
