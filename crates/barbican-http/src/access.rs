//! Append completed exchanges to the destinations selected by the final location.

use barbican_config::StaticConfig;
use rustix::fs::{Mode, OFlags, open};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, IoSlice, Write},
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::SystemTime,
};
use tokio::io::AsyncWrite;

pub(super) struct AccessLogs {
    pid_path: PathBuf,
    files: HashMap<PathBuf, Mutex<File>>,
    scopes: Vec<Arc<Vec<PathBuf>>>,
    pub(super) default: usize,
}

impl AccessLogs {
    pub(super) fn open(config: &StaticConfig) -> io::Result<Self> {
        let mut files = HashMap::new();
        for path in config.log_paths() {
            let file = open_log(path, &config.pid_path)?;
            files.insert(path.to_owned(), Mutex::new(file));
        }
        let scopes = config
            .files()
            .iter()
            .map(|f| Arc::clone(&f.access_logs))
            .collect();
        Ok(Self {
            pid_path: config.pid_path.clone(),
            files,
            scopes,
            default: config.default_files(),
        })
    }

    pub(super) fn reopen(&self) {
        for (path, slot) in &self.files {
            match open_log(path, &self.pid_path) {
                Ok(new) => {
                    *slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = new;
                }
                Err(error) => {
                    tracing::error!(path = %path.display(), %error, "reopening access log; retaining previous file");
                }
            }
        }
    }

    pub(super) fn file_count(&self) -> usize {
        self.files.len()
    }

    pub(super) async fn record(
        self: &Arc<Self>,
        scope: usize,
        peer: IpAddr,
        head: &[u8],
        status: u16,
        bytes: usize,
    ) {
        if self.scopes[scope].is_empty() {
            return;
        }
        let line = match barbican_log::combined(peer, SystemTime::now(), head, status, bytes) {
            Ok(line) => line,
            Err(error) => {
                tracing::error!(%error, "formatting access log");
                return;
            }
        };
        let logs = Arc::clone(self);
        // Wait for this append before accepting the next request on the socket.
        // At most one job per admitted connection can be outstanding.
        let result = tokio::task::spawn_blocking(move || {
            for path in logs.scopes[scope].iter() {
                let mut file = logs.files[path]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Err(error) = file.write_all(&line) {
                    tracing::error!(path = %path.display(), %error, "writing access log");
                }
            }
        })
        .await;
        if let Err(error) = result {
            tracing::error!(%error, "access log worker failed");
        }
    }
}

fn open_log(path: &Path, pid_path: &Path) -> io::Result<File> {
    let fd = open(
        path,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::APPEND
            | OFlags::CLOEXEC
            | OFlags::NONBLOCK
            | OFlags::NOFOLLOW,
        Mode::from_bits_truncate(0o644),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("opening access log {}: {e}", path.display()),
        )
    })?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    match pid_path.metadata() {
        Ok(pid) if pid.dev() == meta.dev() && pid.ino() == meta.ino() => {
            return Err(io::Error::other(
                "pid and access_log refer to the same file",
            ));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    if !meta.is_file() {
        return Err(io::Error::other(format!(
            "access log {} must be a regular file",
            path.display()
        )));
    }
    Ok(file)
}

#[derive(Default)]
pub(super) struct Sent {
    pub(super) status: u16,
    pub(super) body: usize,
    header_len: usize,
    tail: u32,
    in_body: bool,
}

impl Sent {
    fn observe(&mut self, data: &[u8]) {
        if self.in_body {
            self.body += data.len();
            return;
        }
        for (i, &byte) in data.iter().enumerate() {
            if (9..12).contains(&self.header_len) && byte.is_ascii_digit() {
                self.status = self.status * 10 + u16::from(byte - b'0');
            }
            self.header_len += 1;
            self.tail = (self.tail << 8) | u32::from(byte);
            if self.tail == u32::from_be_bytes(*b"\r\n\r\n") {
                self.in_body = true;
                self.body += data.len() - i - 1;
                return;
            }
        }
    }
}

/// Observe successful writes only, preserving Hyper's vectored-write path.
pub(super) struct Meter<'a, W> {
    pub(super) inner: &'a mut W,
    pub(super) sent: Option<&'a mut Sent>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Meter<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result
            && let Some(sent) = &mut self.sent
        {
            sent.observe(&buf[..n]);
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(mut n)) = result
            && let Some(sent) = &mut self.sent
        {
            for buf in bufs {
                if n == 0 {
                    break;
                }
                let len = n.min(buf.len());
                sent.observe(&buf[..len]);
                n -= len;
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_partial_body_only_after_the_complete_wire_header() {
        let mut sent = Sent::default();
        for chunk in [
            b"HTTP/1.1 2".as_slice(),
            b"06 Partial Content\r\nContent-Length: 150\r",
            b"\n\r",
            b"\nabc",
            b"d",
        ] {
            sent.observe(chunk);
        }
        assert_eq!((sent.status, sent.body), (206, 4));
    }
}
