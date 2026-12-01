use super::{Profile, Result};
use rustix::fs::{Mode, OFlags, open};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(super) const FOLDER: &str = "managed-certificates";

pub(super) struct Stored {
    pub profile: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}
impl Stored {
    pub(super) fn for_name(prefix: &Path, name: &str) -> Result<Self> {
        let label = name
            .strip_prefix("*.")
            .map_or_else(|| name.to_owned(), |s| format!("_wildcard.{s}"));
        if label.len() > 230
            || label.is_empty()
            || label.starts_with('.')
            || !label.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
            })
        {
            return Err("invalid certificate profile name".into());
        }
        let dir = prefix.join(FOLDER);
        Ok(Self {
            profile: dir.join(format!("{label}.json")),
            cert: dir.join(format!("{label}.fullchain.pem")),
            key: dir.join(format!("{label}.key.pem")),
        })
    }
    pub(super) fn key_contents(&self) -> Result<Option<(Zeroizing<Vec<u8>>, u32)>> {
        read_contents(&self.key, true, rustix::process::geteuid().as_raw(), true)
    }

    pub(super) fn load(&self) -> Result<Option<Profile>> {
        self.load_for_owner(rustix::process::geteuid().as_raw())
    }

    pub(super) fn load_for_owner(&self, owner: u32) -> Result<Option<Profile>> {
        let Some((bytes, _)) = read_contents(&self.profile, true, owner, false)? else {
            return Ok(None);
        };
        let p: Profile =
            serde_json::from_slice(&bytes).map_err(|_| "invalid certificate renewal profile")?;
        p.validate()?;
        if Self::for_name(
            self.profile
                .parent()
                .and_then(Path::parent)
                .ok_or("missing configuration prefix")?,
            &p.names[0],
        )?
        .profile
            != self.profile
        {
            return Err("renewal profile name differs from its filename".into());
        }
        Ok(Some(p))
    }
}
pub(super) fn directory(prefix: &Path, create: bool) -> Result<bool> {
    let dir = prefix.join(FOLDER);
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => File::open(prefix)?.sync_all()?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    let m = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if !m.is_dir() || m.mode() & 0o777 != 0o700 || m.uid() != rustix::process::geteuid().as_raw() {
        return Err("managed certificate directory must be owned and mode 0700".into());
    }
    Ok(true)
}
pub(super) fn contents(path: &Path, private: bool) -> Result<Option<(Zeroizing<Vec<u8>>, u32)>> {
    read_contents(path, private, rustix::process::geteuid().as_raw(), false)
}

fn read_contents(
    path: &Path,
    private: bool,
    owner: u32,
    managed_key: bool,
) -> Result<Option<(Zeroizing<Vec<u8>>, u32)>> {
    let f = match open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let m = f.metadata()?;
    if managed_key && (m.uid() != owner || m.mode() & 0o7777 != 0o600) {
        return Err("managed key requires service ownership and mode 0600; inspect secure --only fs --dry-run before renewal".into());
    }
    if !m.is_file()
        || m.nlink() != 1
        || m.len() > 4 * 1024 * 1024
        || (m.uid() != 0 && m.uid() != owner)
        || m.mode() & 0o022 != 0
        || (private && m.mode() & 0o077 != 0)
    {
        return Err("unsafe file type, size, owner or permissions in deployment".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    f.take(m.len() + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != m.len() {
        return Err("deployment source changed during read".into());
    }
    Ok(Some((bytes, m.mode() & 0o777)))
}
