//! Permission changes on an existing directory, pinned by its filesystem identity.
use crate::{DIRECTORY, Error};
use rustix::fs::{Mode, open, openat};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{File, Permissions},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Component, Path},
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    device: u64,
    inode: u64,
    created: std::time::SystemTime,
    uid: u32,
    gid: u32,
    mode: u32,
}

impl Metadata {
    fn read(fd: &File) -> Result<Self, Error> {
        let m = fd.metadata()?;
        if !m.is_dir() {
            return Err(Error::Invalid("permission target is not a directory"));
        }
        Ok(Self {
            device: m.dev(),
            inode: m.ino(),
            created: m.created().map_err(|_| {
                Error::Invalid(
                    "filesystem must expose directory creation time to distinguish reused inodes",
                )
            })?,
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode() & 0o7777,
        })
    }
}

/// A journaled permission change to an explicitly selected content directory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionChange {
    site: String,
    path: Vec<u8>,
    before: Metadata,
    after: Metadata,
}

fn open_directory(path: &Path) -> Result<File, Error> {
    if !path.is_absolute() || path.parent().is_none() || path.as_os_str().len() > 4096 {
        return Err(Error::Invalid(
            "expected an absolute, non-root content directory",
        ));
    }
    let mut fd = File::from(open("/", DIRECTORY, Mode::empty())?);
    for part in path.components().skip(1) {
        let Component::Normal(name) = part else {
            return Err(Error::Invalid("invalid content directory component"));
        };
        fd = File::from(openat(&fd, name, DIRECTORY, Mode::empty())?);
    }
    Ok(fd)
}

impl PermissionChange {
    /// Plan removal of selected write bits without changing directory contents or ownership.
    ///
    /// # Errors
    /// Refuses links, traversal, missing or non-directory targets and invalid masks.
    pub fn restrict(site: &str, path: &Path, write_bits: u32) -> Result<Option<Self>, Error> {
        if write_bits & !0o222 != 0 {
            return Err(Error::Invalid("expected only write permission bits"));
        }
        let site = crate::sites::name(site)?;
        let fd = open_directory(path)?;
        let before = Metadata::read(&fd)?;
        let mut after = before.clone();
        after.mode &= !write_bits;
        Ok((before != after).then(|| Self {
            site,
            path: path.as_os_str().as_bytes().to_vec(),
            before,
            after,
        }))
    }

    /// Site that authorized this directory operation.
    #[must_use]
    pub fn site(&self) -> &str {
        &self.site
    }

    /// Absolute directory path as Unix filename bytes.
    #[must_use]
    pub fn path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.path))
    }

    /// Original and proposed permission modes.
    #[must_use]
    pub fn modes(&self) -> (u32, u32) {
        (self.before.mode, self.after.mode)
    }

    /// Plan restoration of the recorded original mode on the identical object.
    #[must_use]
    pub fn reversed(&self) -> Self {
        Self {
            site: self.site.clone(),
            path: self.path.clone(),
            before: self.after.clone(),
            after: self.before.clone(),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        let mut expected = self.before.clone();
        expected.mode = self.after.mode;
        if expected != self.after
            || self.before.mode.max(self.after.mode) > 0o7777
            || self.before == self.after
            || (self.before.mode ^ self.after.mode) & !0o222 != 0
            || crate::sites::name(&self.site)? != self.site
        {
            return Err(Error::Invalid("invalid directory permission record"));
        }
        Ok(())
    }
}

pub(super) struct Pinned<'a> {
    fd: File,
    change: &'a PermissionChange,
    observed: Metadata,
}

pub(super) fn pin(
    changes: &[PermissionChange],
    expected_after: Option<bool>,
) -> Result<Vec<Pinned<'_>>, Error> {
    let mut identities = BTreeSet::new();
    let mut pins = Vec::new();
    for change in changes {
        change.validate()?;
        let fd = open_directory(change.path())?;
        let observed = Metadata::read(&fd)?;
        if !identities.insert((observed.device, observed.inode))
            || !(expected_after != Some(true) && observed == change.before
                || expected_after != Some(false) && observed == change.after)
        {
            return Err(Error::Invalid(
                "directory identity, ownership or mode differs from the transaction",
            ));
        }
        pins.push(Pinned {
            fd,
            change,
            observed,
        });
    }
    Ok(pins)
}

impl Pinned<'_> {
    pub(super) fn install(self, forward: bool) -> Result<(), Error> {
        let desired = if forward {
            &self.change.after
        } else {
            &self.change.before
        };
        if Metadata::read(&self.fd)? != self.observed
            || Metadata::read(&open_directory(self.change.path())?)? != self.observed
        {
            return Err(Error::Invalid("permission target changed before update"));
        }
        if &self.observed != desired {
            self.fd
                .set_permissions(Permissions::from_mode(desired.mode))?;
            self.fd.sync_all()?;
        }
        if Metadata::read(&open_directory(self.change.path())?)? != *desired {
            return Err(Error::Invalid("permission target changed during update"));
        }
        Ok(())
    }
}
