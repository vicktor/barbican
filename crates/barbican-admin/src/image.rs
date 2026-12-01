//! Inspect and replace one entry relative to an open, trusted parent directory.
use crate::{DIRECTORY, Error};
use rustix::{
    fs::{
        AtFlags, FileType, Mode, OFlags, chmodat, chownat, fchmod, fchown, openat, readlinkat,
        renameat, statat, symlinkat, unlinkat,
    },
    io::Errno,
    process::{Gid, Uid},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{Read, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    },
    path::{Component, Path},
};
use zeroize::Zeroizing;

pub(super) const MAX_FILE: usize = 4 * 1024 * 1024;
const NOFOLLOW: AtFlags = AtFlags::SYMLINK_NOFOLLOW;
pub(super) const FILE: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum Stamp {
    Absent,
    File {
        uid: u32,
        gid: u32,
        mode: u32,
        sha256: [u8; 32],
    },
    Link {
        uid: u32,
        gid: u32,
        mode: u32,
        target: Vec<u8>,
    },
}

impl Stamp {
    pub(super) fn validate(&self) -> Result<(), Error> {
        let (uid, gid) = self.owners();
        if uid == u32::MAX || gid == u32::MAX {
            return Err(Error::Invalid("invalid snapshot owner"));
        }
        match self {
            Self::Link { target, mode, .. }
                if target.is_empty()
                    || target.len() > 4096
                    || target.contains(&0)
                    || *mode > 0o7777 =>
            {
                Err(Error::Invalid("invalid link snapshot"))
            }
            Self::File { mode, .. } if *mode > 0o7777 => {
                Err(Error::Invalid("invalid file snapshot"))
            }
            _ => Ok(()),
        }
    }

    pub(super) fn owners(&self) -> (u32, u32) {
        match self {
            Self::Absent => (
                rustix::process::geteuid().as_raw(),
                rustix::process::getegid().as_raw(),
            ),
            Self::File { uid, gid, .. } | Self::Link { uid, gid, .. } => (*uid, *gid),
        }
    }
}

pub(super) fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut hash = [0; 32];
    hash.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref());
    hash
}

pub(super) fn bounded(file: &File, max: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let meta = file.metadata()?;
    let size = usize::try_from(meta.len())
        .ok()
        .filter(|n| *n <= max && meta.is_file())
        .ok_or(Error::Invalid("invalid or oversized transaction file"))?;
    let mut data = Zeroizing::new(vec![0; size]);
    let mut input = file;
    input.read_exact(&mut data)?;
    if input.read(&mut [0])? != 0 {
        return Err(Error::Invalid("transaction file changed during read"));
    }
    Ok(data)
}

pub(super) fn trusted(dir: &File) -> Result<(), Error> {
    let m = dir.metadata()?;
    if !m.is_dir()
        || (m.uid() != 0 && m.uid() != rustix::process::geteuid().as_raw())
        || m.mode() & 0o022 != 0
    {
        return Err(Error::Invalid(
            "managed path needs a trusted, non-writable parent directory",
        ));
    }
    Ok(())
}

pub(super) struct Target {
    dir: File,
    name: OsString,
}

impl Target {
    pub(super) fn open(root: &File, relative: &Path, state: (u64, u64)) -> Result<Self, Error> {
        let bytes = relative.as_os_str().as_bytes();
        if bytes.is_empty()
            || bytes.len() > 4096
            || bytes.split(|&b| b == b'/').any(|p| {
                p.is_empty()
                    || p == b"."
                    || p == b".."
                    || p.starts_with(b".barbican-tx-")
                    || p.contains(&0)
            })
        {
            return Err(Error::Invalid(
                "expected a relative managed path without traversal",
            ));
        }
        let name = relative
            .file_name()
            .ok_or(Error::Invalid("missing managed file name"))?
            .to_owned();
        let mut dir = root.try_clone()?;
        if let Some(parent) = relative.parent() {
            for part in parent.components() {
                let Component::Normal(segment) = part else {
                    return Err(Error::Invalid("invalid managed path"));
                };
                dir = File::from(openat(&dir, segment, DIRECTORY, Mode::empty())?);
                trusted(&dir)?;
                let m = dir.metadata()?;
                if (m.dev(), m.ino()) == state {
                    return Err(Error::Invalid(
                        "cannot edit administration state as a managed path",
                    ));
                }
            }
        }
        Ok(Self { dir, name })
    }

    pub(super) fn capture(&self) -> Result<(Stamp, Zeroizing<Vec<u8>>), Error> {
        let stat = match statat(&self.dir, &self.name, NOFOLLOW) {
            Err(Errno::NOENT) => return Ok((Stamp::Absent, Zeroizing::default())),
            result => result?,
        };
        // st_mode is 16-bit on Darwin and 32-bit on Linux.
        #[allow(
            clippy::useless_conversion,
            reason = "Unix mode_t width varies by platform"
        )]
        let mode = u32::from(stat.st_mode) & 0o7777;
        let (uid, gid) = (stat.st_uid, stat.st_gid);
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink if stat.st_nlink == 1 => {
                let link = readlinkat(&self.dir, &self.name, Vec::new())?;
                Ok((
                    Stamp::Link {
                        uid,
                        gid,
                        mode,
                        target: link.into_bytes(),
                    },
                    Zeroizing::default(),
                ))
            }
            FileType::RegularFile if stat.st_nlink == 1 => {
                let file = File::from(openat(
                    &self.dir,
                    &self.name,
                    FILE | OFlags::RDONLY,
                    Mode::empty(),
                )?);
                let before = file.metadata()?;
                if before.ino() != stat.st_ino || before.nlink() != 1 {
                    return Err(Error::Invalid("managed entry changed before snapshot"));
                }
                let data = bounded(&file, MAX_FILE)?;
                let after = file.metadata()?;
                if before.ctime() != after.ctime()
                    || before.ctime_nsec() != after.ctime_nsec()
                    || before.len() != after.len()
                {
                    return Err(Error::Invalid("managed entry changed during snapshot"));
                }
                Ok((
                    Stamp::File {
                        uid: before.uid(),
                        gid: before.gid(),
                        mode: before.mode() & 0o7777,
                        sha256: digest(&data),
                    },
                    data,
                ))
            }
            _ => Err(Error::Invalid(
                "managed entries must be absent, single-link files or symbolic links",
            )),
        }
    }

    pub(super) fn clear_stage(&self, stage: &str) -> Result<(), Error> {
        match unlinkat(&self.dir, stage, AtFlags::empty()) {
            Ok(()) => self.dir.sync_all().map_err(Error::from),
            Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub(super) fn stage_free(&self, stage: &str) -> Result<(), Error> {
        match statat(&self.dir, stage, NOFOLLOW) {
            Err(Errno::NOENT) => Ok(()),
            Ok(_) => Err(Error::Invalid("transaction temporary path already exists")),
            Err(e) => Err(e.into()),
        }
    }

    pub(super) fn replace(&self, stamp: &Stamp, bytes: &[u8], stage: &str) -> Result<(), Error> {
        match stamp {
            Stamp::Absent => match unlinkat(&self.dir, &self.name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            },
            Stamp::File {
                uid,
                gid,
                mode,
                sha256,
            } => {
                if digest(bytes) != *sha256 {
                    return Err(Error::Invalid("snapshot digest mismatch"));
                }
                let mut next = File::from(openat(
                    &self.dir,
                    stage,
                    FILE | OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
                    Mode::RUSR | Mode::WUSR,
                )?);
                next.write_all(bytes)?;
                let meta = next.metadata()?;
                if meta.uid() != *uid || meta.gid() != *gid {
                    fchown(&next, Some(Uid::from_raw(*uid)), Some(Gid::from_raw(*gid)))?;
                }
                fchmod(&next, to_mode(*mode)?)?;
                next.sync_all()?;
                renameat(&self.dir, stage, &self.dir, &self.name)?;
            }
            Stamp::Link {
                uid,
                gid,
                mode,
                target,
            } => {
                let target = OsString::from_vec(target.clone());
                symlinkat(OsStr::new(&target), &self.dir, stage)?;
                let stat = statat(&self.dir, stage, NOFOLLOW)?;
                if stat.st_uid != *uid || stat.st_gid != *gid {
                    chownat(
                        &self.dir,
                        stage,
                        Some(Uid::from_raw(*uid)),
                        Some(Gid::from_raw(*gid)),
                        NOFOLLOW,
                    )?;
                }
                let wanted = to_mode(*mode)?;
                if Mode::from_raw_mode(stat.st_mode) & Mode::from_bits_truncate(0o7777) != wanted {
                    chmodat(&self.dir, stage, wanted, NOFOLLOW)?;
                }
                renameat(&self.dir, stage, &self.dir, &self.name)?;
            }
        }
        self.dir.sync_all()?;
        Ok(())
    }
}

fn to_mode(raw: u32) -> Result<Mode, Error> {
    let raw = u16::try_from(raw)
        .ok()
        .filter(|n| n & !0o7777 == 0)
        .ok_or(Error::Invalid("invalid snapshot mode"))?;
    #[allow(
        clippy::useless_conversion,
        reason = "Unix mode_t width varies by platform"
    )]
    let mode = Mode::from_bits_truncate(raw.into());
    Ok(mode)
}
