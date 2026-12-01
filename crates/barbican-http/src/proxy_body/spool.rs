//! Create private, immediately unlinked origin files beneath a pinned directory.
use crate::{Site, access::Logs};
use barbican_config::{LogLevel, ProxyPass, ProxyTempPath};
use hyper::body::Bytes;
use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, open, openat, unlinkat};
use std::{
    fs::{DirBuilder, File},
    io,
    os::unix::fs::{DirBuilderExt, FileExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::watch;

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
static SEQUENCE: AtomicU64 = AtomicU64::new(1);

pub(crate) fn directory(path: &Path) -> io::Result<File> {
    match open(path, DIR, Mode::empty()) {
        Ok(fd) => return trusted(fd.into()),
        Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    trusted(open(path, DIR, Mode::empty())?.into())
}

fn trusted(dir: File) -> io::Result<File> {
    if dir.metadata()?.permissions().mode() & 0o022 == 0 {
        Ok(dir)
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "proxy temporary directory is writable by other users",
        ))
    }
}

fn create(root: &File, path: &ProxyTempPath) -> io::Result<(File, PathBuf)> {
    for _ in 0..128 {
        let id = SEQUENCE.fetch_add(1, Ordering::Relaxed) % 10_000_000_000;
        let name = format!("{id:010}");
        let mut dir = root.try_clone()?;
        let mut location = path.directory.clone();
        let mut end = name.len();
        for level in &path.levels {
            let start = end
                .checked_sub(*level)
                .ok_or_else(|| io::Error::other("invalid temporary directory level"))?;
            let component = &name[start..end];
            match mkdirat(&dir, component, Mode::RWXU) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            dir = trusted(openat(&dir, component, DIR, Mode::empty())?.into())?;
            location.push(component);
            end = start;
        }
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        match openat(&dir, name.as_str(), flags, Mode::RUSR | Mode::WUSR) {
            Ok(fd) => {
                unlinkat(&dir, name.as_str(), AtFlags::empty())?;
                return Ok((fd.into(), location.join(name)));
            }
            Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "proxy temporary filenames occupied",
    ))
}

pub(crate) struct Spool {
    pub(super) blocked: watch::Receiver<bool>,
    path: Arc<ProxyTempPath>,
    root: Arc<File>,
    limit: usize,
    written: usize,
    file: Option<Arc<File>>,
    logs: Arc<Logs>,
    scope: usize,
}

impl Spool {
    pub(crate) fn for_request(
        site: &Site,
        scope: usize,
        pass: &ProxyPass,
        blocked: Option<&watch::Receiver<bool>>,
    ) -> io::Result<Option<Self>> {
        if pass.max_temp_file_size == 0 {
            return Ok(None);
        }
        Ok(Some(Self {
            blocked: blocked
                .ok_or_else(|| io::Error::other("missing downstream write state"))?
                .clone(),
            root: site
                .routes
                .temp_dirs
                .get(&pass.temp_path.directory)
                .ok_or_else(|| io::Error::other("missing proxy temporary directory"))?
                .clone(),
            path: pass.temp_path.clone(),
            limit: pass.max_temp_file_size,
            written: 0,
            file: None,
            logs: site.logs.clone(),
            scope,
        }))
    }

    pub(super) fn remaining(&self) -> usize {
        self.limit - self.written
    }

    pub(super) async fn append(
        &mut self,
        data: Bytes,
    ) -> io::Result<(Arc<File>, std::ops::Range<usize>)> {
        let start = self.written;
        let end = start
            .checked_add(data.len())
            .filter(|n| *n <= self.limit)
            .ok_or_else(|| io::Error::other("proxy temporary file limit exceeded"))?;
        let file = if let Some(file) = &self.file {
            Arc::clone(file)
        } else {
            let root = self.root.clone();
            let path = self.path.clone();
            let logs = self.logs.clone();
            let scope = self.scope;
            let file = tokio::task::spawn_blocking(move || {
                let (file, location) = create(&root, &path)?;
                logs.proxy_event(
                    scope,
                    LogLevel::Warn,
                    &format!(
                        "an upstream response is buffered to a temporary file {}",
                        location.display()
                    ),
                );
                Ok::<_, io::Error>(Arc::new(file))
            })
            .await??;
            self.file = Some(file.clone());
            file
        };
        let file = tokio::task::spawn_blocking(move || {
            file.write_all_at(&data, start as u64)?;
            Ok::<_, io::Error>(file)
        })
        .await??;
        self.written = end;
        Ok((file, start..end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn temporary_response_has_a_private_unlinked_inode() -> io::Result<()> {
        let path = ProxyTempPath {
            directory: std::env::temp_dir()
                .join(format!("barbican-spool-test-{}", std::process::id())),
            levels: vec![1, 2],
        };
        DirBuilder::new().mode(0o700).create(&path.directory)?;
        let root = directory(&path.directory)?;
        let (file, filename) = create(&root, &path)?;
        file.write_all_at(b"tail", 4096)?;
        let meta = file.metadata()?;
        assert_eq!(
            (meta.nlink(), meta.len(), meta.mode() & 0o777),
            (0, 4100, 0o600)
        );
        assert!(!filename.try_exists()?);
        let mut tail = [0; 4];
        file.read_exact_at(&mut tail, 4096)?;
        assert_eq!(&tail, b"tail");
        drop(file);
        std::fs::remove_dir_all(path.directory)
    }
}
