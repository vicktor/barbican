use crate::{Change, Desired, Error, Journal, Status, history};
use std::{
    ffi::OsStr,
    fs, io,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    process::Command,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let mut entropy = [0u8; 16];
        aws_lc_rs::rand::fill(&mut entropy).map_err(|_| "test entropy unavailable")?;
        let temp = std::env::temp_dir().join(format!(
            "barbican-journal-{:032x}",
            u128::from_be_bytes(entropy)
        ));
        fs::DirBuilder::new().mode(0o700).create(&temp)?;
        let root = temp.join("root");
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        fs::write(root.join(raw_name()), b"\x00original\xff")?;
        fs::set_permissions(root.join(raw_name()), fs::Permissions::from_mode(0o640))?;
        symlink(OsStr::from_bytes(old_link()), root.join("current"))?;
        fs::write(root.join("remove"), b"original removal")?;
        Ok(Self(temp))
    }
    fn open(&self) -> Result<Journal, Error> {
        Journal::open(&self.0.join("state"), &self.0.join("root"))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn raw_name() -> &'static OsStr {
    if cfg!(target_os = "macos") {
        OsStr::new("config-mac")
    } else {
        OsStr::from_bytes(b"config-\xff")
    }
}
fn old_link() -> &'static [u8] {
    if cfg!(target_os = "macos") {
        b"old-mac"
    } else {
        b"old-\xfe"
    }
}
fn changes() -> Vec<Change> {
    vec![
        Change {
            path: raw_name().into(),
            desired: Desired::File {
                bytes: b"new bytes".to_vec().into(),
                mode: 0o600,
            },
        },
        Change {
            path: "current".into(),
            desired: Desired::Link("replacement".into()),
        },
        Change {
            path: "created".into(),
            desired: Desired::File {
                bytes: b"new file".to_vec().into(),
                mode: 0o644,
            },
        },
        Change {
            path: "remove".into(),
            desired: Desired::Absent,
        },
    ]
}
fn original(root: &Path) -> Result<(), Error> {
    if fs::read(root.join(raw_name()))? != b"\x00original\xff"
        || fs::metadata(root.join(raw_name()))?.mode() & 0o7777 != 0o640
        || fs::read_link(root.join("current"))?.as_os_str().as_bytes() != old_link()
        || root.join("created").exists()
        || fs::read(root.join("remove"))? != b"original removal"
    {
        return Err(Error::Invalid("prior configuration was not fully restored"));
    }
    Ok(())
}
#[test]
fn journal_commits_and_restores_exact_paths_and_metadata() -> Result<(), Box<dyn std::error::Error>>
{
    let f = Fixture::new()?;
    let root = f.0.join("root");
    let mut journal = f.open()?;
    assert!(f.open().is_err());
    let link = fs::symlink_metadata(root.join("current"))?;
    let record = journal
        .apply(&changes(), || {
            assert_eq!(fs::read(root.join(raw_name()))?, b"new bytes");
            assert_eq!(fs::metadata(root.join(raw_name()))?.mode() & 0o777, 0o600);
            assert_eq!(
                fs::read_link(root.join("current"))?,
                Path::new("replacement")
            );
            assert!(!root.join("remove").exists());
            Ok(())
        })?
        .ok_or("missing committed transaction")?;
    assert_eq!(record.status.label(), "committed");
    assert!(
        journal
            .apply(&changes(), || Err(Error::Invalid(
                "unchanged plan should skip verification"
            )))?
            .is_none()
    );
    fs::write(root.join("created"), b"edited independently")?;
    assert!(journal.rollback(&record.id, || Ok(())).is_err());
    assert_eq!(fs::read(root.join(raw_name()))?, b"new bytes");
    fs::write(root.join("created"), b"new file")?;
    let restored = journal.rollback(&record.id, || original(&root))?;
    assert_eq!(restored.status.label(), "rolled_back");
    let restored_link = fs::symlink_metadata(root.join("current"))?;
    assert_eq!(
        (
            restored_link.mode(),
            restored_link.uid(),
            restored_link.gid()
        ),
        (link.mode(), link.uid(), link.gid())
    );
    assert_eq!(history(&f.0.join("state"))?.len(), 1);
    Ok(())
}

#[test]
fn validation_failure_rechecks_original_version() -> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let mut journal = f.open()?;
    let mut calls = 0;
    let err = journal
        .apply(&changes(), || {
            calls += 1;
            if calls == 1 {
                Err(Error::Invalid("rejected staged generation"))
            } else {
                original(&f.0.join("root"))
            }
        })
        .err()
        .ok_or("expected validation failure")?;
    assert!(err.to_string().contains("rejected staged generation"));
    assert_eq!(calls, 2);
    assert_eq!(
        history(&f.0.join("state"))?[0].status.label(),
        "rolled_back"
    );
    Ok(())
}

#[test]
#[ignore = "launched as a child by recovery_after_process_exit"]
fn exit_before_commit() {
    let base = PathBuf::from(std::env::var_os("BARBICAN_JOURNAL_CHILD").unwrap());
    let mut journal = Journal::open(&base.join("state"), &base.join("root")).unwrap();
    if let Ok(id) = std::env::var("BARBICAN_JOURNAL_ROLLBACK") {
        journal.rollback(&id, || std::process::exit(79)).unwrap();
        panic!("rollback did not reach verification");
    }
    if std::env::var_os("BARBICAN_JOURNAL_PERMISSIONS").is_some() {
        let path = base.join("www").canonicalize().unwrap();
        let change = crate::PermissionChange::restrict("app.test", &path, 0o022)
            .unwrap()
            .unwrap();
        journal
            .apply_permissions(
                &Journal::new_id().unwrap(),
                &changes(),
                &[],
                &[change],
                || std::process::exit(79),
            )
            .unwrap();
        panic!("permission transaction did not reach verification");
    }
    journal
        .apply(&changes(), || std::process::exit(79))
        .unwrap();
    panic!("transaction did not reach verification");
}

#[test]
fn recovery_after_process_exit() -> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let child = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", "journal_tests::exit_before_commit"])
        .env("BARBICAN_JOURNAL_CHILD", &f.0)
        .output()?;
    assert_eq!(child.status.code(), Some(79));
    let state = f.0.join("state");
    let root = f.0.join("root");
    let records = history(&state)?;
    assert_eq!(records.len(), 1);
    assert!(records[0].status == Status::Prepared);
    let mut journal = f.open()?;
    assert!(journal.apply(&changes(), || Ok(())).is_err());
    // Simulate an interrupted reverse pass: one target has already been restored.
    fs::remove_file(root.join("created"))?;
    let dir = state.join("history").join(&records[0].id);
    let path = dir.join("0.before");
    let bytes = fs::read(&path)?;
    fs::write(&path, b"damaged")?;
    assert!(journal.rollback(&records[0].id, || Ok(())).is_err());
    assert_eq!(fs::read(root.join(raw_name()))?, b"new bytes");
    fs::write(path, bytes)?;
    journal.rollback(&records[0].id, || original(&root))?;
    Ok(())
}

#[test]
fn unsafe_targets_leave_no_transaction() -> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let root = f.0.join("root");
    let mut journal = f.open()?;
    symlink(f.0.join("state"), root.join("escape"))?;
    fs::hard_link(root.join(raw_name()), root.join("hard"))?;
    for path in ["../outside", "escape/target", "hard"] {
        assert!(
            journal
                .apply(
                    &[Change {
                        path: path.into(),
                        desired: Desired::Absent
                    }],
                    || Ok(())
                )
                .is_err()
        );
    }
    assert!(history(&f.0.join("state"))?.is_empty());
    assert_eq!(fs::read(root.join(raw_name()))?, b"\x00original\xff");
    if let Err(e) = fs::symlink_metadata(root.join("escape/target")) {
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }
    Ok(())
}

fn committed(root: &Path) -> Result<(), Error> {
    if fs::read(root.join(raw_name()))? != b"new bytes"
        || fs::metadata(root.join(raw_name()))?.mode() & 0o777 != 0o600
        || fs::read_link(root.join("current"))? != Path::new("replacement")
        || fs::read(root.join("created"))? != b"new file"
        || root.join("remove").exists()
    {
        return Err(Error::Invalid(
            "committed configuration was not fully restored",
        ));
    }
    Ok(())
}

#[test]
fn rejected_rollback_rechecks_commit_and_can_be_retried() -> Result<(), Box<dyn std::error::Error>>
{
    let f = Fixture::new()?;
    let root = f.0.join("root");
    let state = f.0.join("state");
    let mut journal = f.open()?;
    let id = journal
        .apply(&changes(), || committed(&root))?
        .ok_or("missing commit")?
        .id;
    let path = state.join("history").join(&id).join("0.after");
    let saved = fs::read(&path)?;
    fs::write(&path, b"broken")?;
    assert!(journal.rollback(&id, || panic!("unsafe rollback")).is_err());
    committed(&root)?;
    assert!(history(&state)?[0].status == Status::Committed);
    fs::write(path, saved)?;
    let mut checks = 0;
    let err = journal
        .rollback(&id, || {
            checks += 1;
            if checks == 1 {
                original(&root)?;
                return Err(Error::Invalid("old generation failed health check"));
            }
            committed(&root)
        })
        .err()
        .ok_or("expected failed health check")?;
    assert!(
        err.to_string()
            .contains("old generation failed health check")
    );
    assert_eq!(checks, 2);
    assert!(history(&state)?[0].status == Status::Committed);
    assert!(journal.rollback(&id, || original(&root))?.status == Status::RolledBack);
    Ok(())
}

#[test]
fn interrupted_rollback_recovers_committed_generation() -> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let root = f.0.join("root");
    let state = f.0.join("state");
    let id = f
        .open()?
        .apply(&changes(), || committed(&root))?
        .ok_or("missing commit")?
        .id;
    let child = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", "journal_tests::exit_before_commit"])
        .env("BARBICAN_JOURNAL_CHILD", &f.0)
        .env("BARBICAN_JOURNAL_ROLLBACK", &id)
        .output()?;
    assert_eq!(child.status.code(), Some(79));
    assert!(history(&state)?[0].status == Status::Reverting);
    original(&root)?;
    let mut journal = f.open()?;
    assert!(journal.apply(&changes(), || Ok(())).is_err());
    assert!(
        journal
            .rollback(&id, || Err(Error::Invalid("unhealthy")))
            .is_err()
    );
    assert!(history(&state)?[0].status == Status::Reverting);
    assert!(journal.rollback(&id, || committed(&root))?.status == Status::Committed);
    Ok(())
}

fn site_file(path: &str, data: &[u8]) -> Change {
    Change {
        path: path.into(),
        desired: Desired::File {
            bytes: data.to_vec().into(),
            mode: 0o600,
        },
    }
}

#[test]
#[ignore = "launched by staged_creation_recovers_after_exit"]
fn exit_during_staged_creation() -> Result<(), Box<dyn std::error::Error>> {
    let path = PathBuf::from(std::env::var_os("BARBICAN_JOURNAL_CHILD").ok_or("missing fixture")?);
    let mut journal = Journal::open(&path.join("state"), &path.join("root"))?;
    journal.create_staged(
        &[site_file("site", b"http")],
        || {
            if std::env::var_os("BARBICAN_TEST_PROVISIONAL").is_some() {
                std::process::exit(78)
            }
            Ok(vec![
                site_file("certificate", b"certificate"),
                site_file("site", b"https"),
            ])
        },
        || std::process::exit(79),
    )?;
    Err("child failed to enter staged transaction".into())
}

#[test]
fn staged_creation_recovers_after_exit() -> Result<(), Box<dyn std::error::Error>> {
    for provisional in [true, false] {
        let f = Fixture::new()?;
        let root = f.0.join("root");
        let mut child = Command::new(std::env::current_exe()?);
        child
            .args([
                "--ignored",
                "--exact",
                "journal_tests::exit_during_staged_creation",
            ])
            .env("BARBICAN_JOURNAL_CHILD", &f.0);
        if provisional {
            child.env("BARBICAN_TEST_PROVISIONAL", "1");
        }
        assert_eq!(
            child.status()?.code(),
            Some(if provisional { 78 } else { 79 })
        );
        let records = history(&f.0.join("state"))?;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].version, 2);
        let mut journal = f.open()?;
        journal.inspect_rollback(&records[0].id, |_, _, _| Ok(()))?;
        if !provisional {
            // A crash between individual atomic installs can leave either image present.
            fs::write(root.join("site"), b"http")?;
        }
        journal.rollback(&records[0].id, || Ok(()))?;
        assert!(!root.join("site").exists() && !root.join("certificate").exists());
    }
    Ok(())
}

#[test]
fn permissions_recover_after_process_exit_and_recheck_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let content = f.0.join("www");
    fs::create_dir(&content)?;
    fs::set_permissions(&content, fs::Permissions::from_mode(0o775))?;
    let child = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", "journal_tests::exit_before_commit"])
        .env("BARBICAN_JOURNAL_CHILD", &f.0)
        .env("BARBICAN_JOURNAL_PERMISSIONS", "1")
        .output()?;
    assert_eq!(child.status.code(), Some(79));
    let state = f.0.join("state");
    let records = history(&state)?;
    assert_eq!(records.len(), 1);
    let r = &records[0];
    assert!(r.status == Status::Prepared && r.version == 3);
    assert_eq!(fs::metadata(&content)?.mode() & 0o777, 0o755);
    let saved = f.0.join("saved");
    fs::rename(&content, &saved)?;
    fs::create_dir(&content)?;
    fs::set_permissions(&content, fs::Permissions::from_mode(0o755))?;
    let mut journal = f.open()?;
    assert!(journal.rollback(&r.id, || Ok(())).is_err());
    committed(&f.0.join("root"))?;
    assert_eq!(fs::metadata(&content)?.mode() & 0o777, 0o755);
    fs::remove_dir(&content)?;
    fs::rename(&saved, &content)?;
    journal.rollback(&r.id, || original(&f.0.join("root")))?;
    assert_eq!(fs::metadata(&content)?.mode() & 0o777, 0o775);
    assert!(history(&state)?[0].status == Status::RolledBack);
    Ok(())
}

#[test]
fn managed_key_refuses_links_and_replacements() -> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let key = f.0.canonicalize()?.join("test.key");
    fs::write(&key, b"fixture")?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644))?;
    let uid = fs::metadata(&key)?.uid();
    let changes = [
        crate::PermissionChange::managed_key("site.test", &key, uid)?.ok_or("missing change")?,
    ];
    let other = key.with_extension("other");
    fs::hard_link(&key, &other)?;
    assert!(crate::permissions::pin(&changes, Some(false)).is_err());
    fs::remove_file(&other)?;
    symlink(&key, &other)?;
    assert!(crate::PermissionChange::managed_key("site.test", &other, uid).is_err());
    fs::remove_file(&other)?;
    fs::rename(&key, &other)?;
    fs::write(&key, b"replacement")?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644))?;
    assert!(crate::permissions::pin(&changes, None).is_err());
    assert_eq!(fs::metadata(&key)?.mode() & 0o7777, 0o644);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root in an isolated Linux test environment"]
fn recover_managed_key_owner() -> Result<(), Box<dyn std::error::Error>> {
    use rustix::{fs::fchown, process::Uid};
    assert!(rustix::process::geteuid().is_root());
    let f = Fixture::new()?;
    let key = f.0.canonicalize()?.join("fixture.key");
    fs::write(&key, b"fixture")?;
    let fd = fs::File::open(&key)?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640))?;
    let changes = [
        crate::PermissionChange::managed_key("site.test", &key, 1001)?.ok_or("missing change")?,
    ];
    for pin in crate::permissions::pin(&changes, Some(false))? {
        pin.install(true)?;
    }
    assert_eq!(
        (fd.metadata()?.uid(), fd.metadata()?.mode() & 0o7777),
        (1001, 0o600)
    );
    // Simulate exit after restoring the old owner, before restoring its previous mode.
    fchown(&fd, Some(Uid::ROOT), None)?;
    assert!(crate::permissions::pin(&changes, Some(true)).is_err());
    for pin in crate::permissions::pin(&changes, None)? {
        pin.install(false)?;
    }
    assert_eq!(
        (fd.metadata()?.uid(), fd.metadata()?.mode() & 0o7777),
        (0, 0o640)
    );
    assert_eq!(fs::read(key)?, b"fixture");
    Ok(())
}
