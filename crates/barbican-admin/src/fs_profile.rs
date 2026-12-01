//! Private v1 declarations of the directories a PHP-FPM pool may write.
use crate::{DIRECTORY, Error, PermissionChange, image, permissions, private, sites};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, open, openat, statat};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::File,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
    process::Command,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u32,
    pool_user: String,
    writable: Vec<PathBuf>,
}

struct Account {
    uid: u32,
    groups: BTreeSet<u32>,
}

fn ids(flag: &str, name: &str) -> Result<Vec<u32>, Error> {
    let output = Command::new("/usr/bin/id").args([flag, name]).output()?;
    if !output.status.success() {
        return Err(Error::Invalid("unknown PHP-FPM pool account"));
    }
    std::str::from_utf8(&output.stdout)
        .map_err(|_| Error::Invalid("invalid system account response"))?
        .split_ascii_whitespace()
        .map(|v| {
            v.parse()
                .map_err(|_| Error::Invalid("invalid numeric system identity"))
        })
        .collect()
}

impl Account {
    fn resolve(name: &str) -> Result<Self, Error> {
        if name.is_empty()
            || name.len() > 64
            || name.starts_with('-')
            || !name.bytes().any(|b| b.is_ascii_alphabetic() || b == b'_')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            return Err(Error::Invalid("expected a local PHP-FPM pool account name"));
        }
        let uid = ids("-u", name)?;
        let [uid] = uid.as_slice() else {
            return Err(Error::Invalid("ambiguous pool UID"));
        };
        if *uid == 0 {
            return Err(Error::Invalid("PHP-FPM pool must run unprivileged"));
        }
        let groups: BTreeSet<_> = ids("-G", name)?.into_iter().collect();
        if groups.is_empty() {
            return Err(Error::Invalid("missing PHP-FPM pool groups"));
        }
        Ok(Self { uid: *uid, groups })
    }

    fn bits(&self, uid: u32, gid: u32, mode: impl Into<u32>) -> u32 {
        let shift = if self.uid == uid {
            6
        } else if self.groups.contains(&gid) {
            3
        } else {
            0
        };
        (mode.into() >> shift) & 7
    }
}

fn optional_dir(parent: &File, name: &str) -> Result<Option<File>, Error> {
    match openat(parent, name, DIRECTORY, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => Ok(None),
        result => {
            let file = File::from(result?);
            private(&file, true)?;
            Ok(Some(file))
        }
    }
}

fn load(state: &Path, site: &str) -> Result<Option<Profile>, Error> {
    let state = match open(state, DIRECTORY, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        result => File::from(result?),
    };
    let Some(dir) = optional_dir(&state, "fs-profiles")? else {
        return Ok(None);
    };
    private(&state, true)?;
    let name = format!("{}.json", sites::name(site)?);
    let file = match openat(
        dir,
        name.as_str(),
        image::FILE | OFlags::RDONLY,
        Mode::empty(),
    ) {
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        result => File::from(result?),
    };
    private(&file, false)?;
    if file.metadata()?.mode() & 0o7777 != 0o600 {
        return Err(Error::Invalid("fs profile requires mode 0600"));
    }
    let profile: Profile = serde_json::from_slice(&image::bounded(&file, 32 * 1024)?)
        .map_err(|_| Error::Invalid("invalid private fs profile v1"))?;
    if profile.version != 1 || profile.writable.len() > 128 {
        return Err(Error::Invalid(
            "expected fs profile v1 and at most 128 writable subtrees",
        ));
    }
    Ok(Some(profile))
}

#[cfg(target_os = "linux")]
fn mount(fd: &File) -> Result<u64, Error> {
    use rustix::fs::{StatxFlags, statx};
    let st = statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?;
    if st.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(Error::Invalid("pool permissions require mount identity"));
    }
    Ok(st.stx_mnt_id)
}

#[cfg(not(target_os = "linux"))]
fn mount(fd: &File) -> Result<u64, Error> {
    Ok(fd.metadata()?.dev())
}

struct Walk<'a> {
    site: &'a str,
    pool: Account,
    writable: BTreeSet<PathBuf>,
    seen: BTreeSet<(u64, u64)>,
    visited_entries: usize,
    changes: Vec<PermissionChange>,
}

impl Walk<'_> {
    fn visit(&mut self, path: &Path, fd: &File, mount_id: u64, depth: usize) -> Result<(), Error> {
        let meta = fd.metadata()?;
        if depth > 64
            || self.seen.len() >= 8192
            || mount(fd)? != mount_id
            || !self.seen.insert((meta.dev(), meta.ino()))
        {
            return Err(Error::Invalid(
                "fs profile tree crosses a mount, repeats a directory, or exceeds its walk limit",
            ));
        }
        if self.writable.remove(path) {
            if meta.mode() & 0o002 != 0
                || self.pool.bits(meta.uid(), meta.gid(), meta.mode()) & 3 != 3
            {
                return Err(Error::Io(std::io::Error::other(format!(
                    "declared directory requires pool write/search access and no other-write bit: {}",
                    path.display()
                ))));
            }
            return Ok(());
        }
        if self.pool.uid == meta.uid() {
            return Err(Error::Io(std::io::Error::other(format!(
                "pool owns an undeclared directory and can change its mode: {}",
                path.display()
            ))));
        }
        if self.pool.bits(meta.uid(), meta.gid(), meta.mode()) & 1 == 0
            && self.writable.iter().any(|p| p.starts_with(path))
        {
            return Err(Error::Invalid(
                "pool cannot traverse a parent of a writable directory",
            ));
        }
        self.changes.extend(PermissionChange::restrict_directory(
            self.site, path, fd, 0o022,
        )?);
        if self.changes.len() >= 128 {
            return Err(Error::Invalid(
                "directory changes exceed the transaction limit",
            ));
        }
        let mut children = BTreeSet::<OsString>::new();
        for entry in Dir::read_from(fd)? {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            self.visited_entries += 1;
            if self.visited_entries > 65536 {
                return Err(Error::Invalid("fs profile walk exceeds 65536 entries"));
            }
            let st = statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => {
                    children.insert(OsStr::from_bytes(name.to_bytes()).to_owned());
                }
                FileType::RegularFile => {
                    let mode = rustix::fs::Mode::from_raw_mode(st.st_mode).bits();
                    if self.pool.uid == st.st_uid
                        || self.pool.bits(st.st_uid, st.st_gid, mode) & 2 != 0
                    {
                        return Err(Error::Io(std::io::Error::other(format!(
                            "pool can modify a regular file outside a writable subtree: {}",
                            path.join(OsStr::from_bytes(name.to_bytes())).display()
                        ))));
                    }
                }
                _ => {
                    return Err(Error::Invalid(
                        "fs profile encountered a link or special file outside a declared writable subtree",
                    ));
                }
            }
        }
        for name in children {
            let child = File::from(openat(fd, &name, DIRECTORY, Mode::empty())?);
            self.visit(&path.join(name), &child, mount_id, depth + 1)?;
        }
        Ok(())
    }
}

/// Plan reversible directory changes using an operator-provisioned private profile.
///
/// # Errors
/// Refuses unknown or malformed profiles, ambiguous roots, links, non-directory
/// exceptions, incorrect pool access and walks outside configured document roots.
pub fn plan(
    state: &Path,
    site: &str,
    roots: &BTreeSet<PathBuf>,
    php: bool,
) -> Result<Option<Vec<PermissionChange>>, Error> {
    let Some(profile) = load(state, site)? else {
        return Ok(None);
    };
    if !php || roots.is_empty() {
        return Err(Error::Invalid(
            "fs pool profile requires a configured PHP-FPM handler and document root",
        ));
    }
    let mut writable = BTreeSet::new();
    for path in profile.writable {
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
            || roots.contains(&path)
            || !roots.iter().any(|root| path.starts_with(root))
            || !writable.insert(path)
        {
            return Err(Error::Invalid(
                "writable paths must be unique absolute subdirectories of this site's document roots",
            ));
        }
    }
    let mut walk = Walk {
        site,
        pool: Account::resolve(&profile.pool_user)?,
        writable,
        seen: BTreeSet::new(),
        visited_entries: 0,
        changes: Vec::new(),
    };
    for root in roots {
        if roots
            .iter()
            .any(|parent| parent != root && root.starts_with(parent))
        {
            continue;
        }
        let fd = permissions::content_directory(root)?;
        walk.visit(root, &fd, mount(&fd)?, 0)?;
    }
    if !walk.writable.is_empty() {
        return Err(Error::Invalid(
            "writable directory is missing or nested inside another declared subtree",
        ));
    }
    Ok(Some(walk.changes))
}
