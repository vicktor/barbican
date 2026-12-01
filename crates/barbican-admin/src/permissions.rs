//! Permission changes on an existing object, pinned by its filesystem identity.
use crate::{DIRECTORY, Error};
use rustix::{
    fs::{Mode, OFlags, fchown, open, openat},
    process::Uid,
};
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    #[default]
    Directory,
    ManagedAcmeKey {
        service_uid: u32,
    },
}

impl Kind {
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde skip_serializing_if takes a reference"
    )]
    fn directory(&self) -> bool {
        *self == Self::Directory
    }
}
impl Metadata {
    fn read(fd: &File, kind: Kind) -> Result<Self, Error> {
        let m = fd.metadata()?;
        if match kind {
            Kind::Directory => !m.is_dir(),
            Kind::ManagedAcmeKey { .. } => !m.is_file() || m.nlink() != 1,
        } {
            return Err(Error::Invalid(
                "unexpected permission target type or link count",
            ));
        }
        Ok(Self {
            device: m.dev(),
            inode: m.ino(),
            created: m.created().map_err(|_| {
                Error::Invalid("filesystem must expose creation time to distinguish reused inodes")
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
    #[serde(default, skip_serializing_if = "Kind::directory")]
    kind: Kind,
    site: String,
    path: Vec<u8>,
    before: Metadata,
    after: Metadata,
}

fn open_target(path: &Path, kind: Kind) -> Result<File, Error> {
    if !path.is_absolute() || path.parent().is_none() || path.as_os_str().len() > 4096 {
        return Err(Error::Invalid(
            "expected an absolute, non-root permission target",
        ));
    }
    let mut fd = File::from(open("/", DIRECTORY, Mode::empty())?);
    let mut parts = path.components().skip(1).peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(Error::Invalid("invalid content directory component"));
        };
        let flags = if parts.peek().is_none() && !kind.directory() {
            crate::image::FILE | OFlags::RDONLY
        } else {
            DIRECTORY
        };
        fd = File::from(openat(&fd, name, flags, Mode::empty())?);
    }
    Ok(fd)
}

pub(super) fn content_directory(path: &Path) -> Result<File, Error> {
    open_target(path, Kind::Directory)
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
        let fd = open_target(path, Kind::Directory)?;
        Self::restrict_directory(&site, path, &fd, write_bits)
    }

    pub(super) fn restrict_directory(
        site: &str,
        path: &Path,
        fd: &File,
        write_bits: u32,
    ) -> Result<Option<Self>, Error> {
        let before = Metadata::read(fd, Kind::Directory)?;
        let mut after = before.clone();
        after.mode &= !write_bits;
        Ok((before != after).then(|| Self {
            kind: Kind::Directory,
            site: site.to_owned(),
            path: path.as_os_str().as_bytes().to_vec(),
            before,
            after,
        }))
    }

    /// Plan mode 0600 and service ownership for a verified native ACME key.
    /// The caller must establish custody from the native renewal profile.
    ///
    /// # Errors
    /// Refuses links, special files, privileged mode bits or uninspectable metadata.
    pub fn managed_key(site: &str, path: &Path, service_uid: u32) -> Result<Option<Self>, Error> {
        let kind = Kind::ManagedAcmeKey { service_uid };
        let site = crate::sites::name(site)?;
        let fd = open_target(path, kind)?;
        let before = Metadata::read(&fd, kind)?;
        if before.mode > 0o777 || service_uid == u32::MAX {
            return Err(Error::Invalid("invalid managed key mode or service owner"));
        }
        let mut after = before.clone();
        after.uid = service_uid;
        after.mode = 0o600;
        Ok((before != after).then(|| Self {
            kind,
            site,
            path: path.as_os_str().as_bytes().to_vec(),
            before,
            after,
        }))
    }

    /// Expected authenticated daemon UID for native-key operations.
    #[must_use]
    pub fn service_uid(&self) -> Option<u32> {
        match self.kind {
            Kind::Directory => None,
            Kind::ManagedAcmeKey { service_uid } => Some(service_uid),
        }
    }

    /// Original and proposed owner IDs.
    #[must_use]
    pub fn owners(&self) -> (u32, u32) {
        (self.before.uid, self.after.uid)
    }

    /// Site that authorized this permission change.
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
            kind: self.kind,
            site: self.site.clone(),
            path: self.path.clone(),
            before: self.after.clone(),
            after: self.before.clone(),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        let mut expected = self.before.clone();
        expected.mode = self.after.mode;
        let allowed = match self.kind {
            Kind::Directory => (self.before.mode ^ self.after.mode) & !0o222 == 0,
            Kind::ManagedAcmeKey { service_uid } => {
                expected.uid = self.after.uid;
                service_uid != u32::MAX
                    && self.before.mode.max(self.after.mode) <= 0o777
                    && [&self.before, &self.after]
                        .iter()
                        .any(|m| m.mode == 0o600 && m.uid == service_uid)
            }
        };
        if !allowed
            || expected != self.after
            || self.before.mode.max(self.after.mode) > 0o7777
            || self.before == self.after
            || crate::sites::name(&self.site)? != self.site
        {
            return Err(Error::Invalid("invalid permission record"));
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
        let fd = open_target(change.path(), change.kind)?;
        let observed = Metadata::read(&fd, change.kind)?;
        // An ownership change first makes the key private. A crash may leave this exact intermediate image.
        let mut intermediate = change.before.clone();
        intermediate.mode = 0o600;
        let mut reverse = change.after.clone();
        reverse.mode = 0o600;
        let in_transition = expected_after.is_none()
            && !change.kind.directory()
            && change.before.uid != change.after.uid
            && (observed == intermediate || observed == reverse);
        if !identities.insert((observed.device, observed.inode))
            || !(expected_after != Some(true) && observed == change.before
                || expected_after != Some(false) && observed == change.after
                || in_transition)
        {
            return Err(Error::Invalid(
                "permission target identity, ownership or mode differs from the transaction",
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
        if Metadata::read(&self.fd, self.change.kind)? != self.observed
            || Metadata::read(
                &open_target(self.change.path(), self.change.kind)?,
                self.change.kind,
            )? != self.observed
        {
            return Err(Error::Invalid("permission target changed before update"));
        }
        if &self.observed != desired {
            if self.observed.uid != desired.uid {
                self.fd.set_permissions(Permissions::from_mode(0o600))?;
                fchown(&self.fd, Some(Uid::from_raw(desired.uid)), None)?;
            }
            self.fd
                .set_permissions(Permissions::from_mode(desired.mode))?;
            self.fd.sync_all()?;
        }
        if Metadata::read(
            &open_target(self.change.path(), self.change.kind)?,
            self.change.kind,
        )? != *desired
        {
            return Err(Error::Invalid("permission target changed during update"));
        }
        Ok(())
    }
}
