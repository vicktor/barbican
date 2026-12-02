//! Private account files, synchronized relative to held directory descriptors.
use crate::Error;
use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, flock, mkdirat, open, openat, renameat, unlinkat,
};
use std::{
    fs::{DirBuilder, File},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};
use zeroize::Zeroizing;

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::CLOEXEC
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

fn directory(parent: &File, name: &str) -> Result<File, Error> {
    match mkdirat(parent, name, Mode::RWXU) {
        Ok(()) => parent.sync_all()?,
        Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    let dir = File::from(openat(parent, name, DIRECTORY, Mode::empty())?);
    check(&dir, true)?;
    Ok(dir)
}

pub(super) fn check(file: &File, dir: bool) -> Result<(), Error> {
    let meta = file.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o777 != if dir { 0o700 } else { 0o600 }
        || (!dir && (!meta.is_file() || meta.nlink() != 1))
    {
        return Err(Error::Invalid(
            "unsafe ACME state ownership, permissions or file type",
        ));
    }
    Ok(())
}

fn state_root(state: &Path) -> Result<File, Error> {
    let root = File::from(open(state, DIRECTORY, Mode::empty())?);
    let meta = root.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(Error::Invalid("unsafe administration state directory"));
    }
    Ok(root)
}

fn create_state(state: &Path) -> Result<File, Error> {
    match DirBuilder::new().mode(0o700).create(state) {
        Ok(()) => File::open(
            state
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    state_root(state)
}

/// Open the private provider cache. Writers serialize fetch and publication.
pub(super) fn provider_cache(state: &Path, update: bool) -> Result<File, Error> {
    if update {
        let root = create_state(state)?;
        let slot = directory(&root, "cloudflare")?;
        flock(&slot, FlockOperation::NonBlockingLockExclusive)?;
        Ok(slot)
    } else {
        let root = state_root(state)?;
        let slot = File::from(openat(&root, "cloudflare", DIRECTORY, Mode::empty())?);
        check(&slot, true)?;
        Ok(slot)
    }
}

/// Read an atomically published cache entry without creating or locking a directory.
pub(super) fn existing_schedule(
    state: &Path,
    ca: &str,
    profile: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let entry = || {
        let mut dir = state_root(state)?;
        for label in ["acme", &crate::renewal::fingerprint(ca.as_bytes()), profile] {
            dir = File::from(openat(&dir, label, DIRECTORY, Mode::empty())?);
            check(&dir, true)?;
        }
        read(&dir, "schedule.json")
    };
    match entry() {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        other => other,
    }
}

pub(super) fn acquire(state: &Path, ca: &str, profile: &str) -> Result<File, Error> {
    if profile.is_empty()
        || profile.len() > 64
        || !profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(Error::Invalid("invalid ACME account name"));
    }
    let root = create_state(state)?;
    let acme = directory(&root, "acme")?;
    let label = crate::renewal::fingerprint(ca.as_bytes());
    let namespace = directory(&acme, &label)?;
    let slot = directory(&namespace, profile)?;
    flock(&slot, FlockOperation::NonBlockingLockExclusive)?;
    Ok(slot)
}

pub(super) fn read(dir: &File, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let mut file = match openat(dir, name, FILE | OFlags::RDONLY, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        result => File::from(result?),
    };
    check(&file, false)?;
    let size = usize::try_from(file.metadata()?.len())
        .ok()
        .filter(|n| *n <= 16 * 1024)
        .ok_or(Error::Invalid("oversized ACME state file"))?;
    let mut data = Zeroizing::new(vec![0; size]);
    file.read_exact(&mut data)?;
    if file.read(&mut [0])? != 0 {
        return Err(Error::Invalid("ACME state changed during read"));
    }
    Ok(Some(data))
}

pub(super) fn publish(dir: &File, name: &str, bytes: &[u8]) -> Result<(), Error> {
    // All writers hold the account-directory lock. A crash may leave this unpublished file.
    match unlinkat(dir, ".pending", AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    let mut staged = File::from(openat(
        dir,
        ".pending",
        FILE | OFlags::WRONLY | OFlags::EXCL | OFlags::CREATE,
        Mode::RUSR | Mode::WUSR,
    )?);
    staged.write_all(bytes)?;
    staged.sync_all()?;
    renameat(dir, ".pending", dir, name)?;
    dir.sync_all()?;
    Ok(())
}
