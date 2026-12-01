//! Append completed exchanges to the destinations selected by the final location.

use barbican_config::{ErrorLog, LogLevel, StaticConfig};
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

pub(super) struct Logs {
    main: Arc<Vec<ErrorLog>>,
    errors: Vec<Arc<Vec<ErrorLog>>>,
    pub(super) has_access: bool,
    pub(super) needs_scope: bool,
    pid_path: PathBuf,
    files: HashMap<PathBuf, Mutex<File>>,
    scopes: Vec<Arc<Vec<PathBuf>>>,
}

impl Logs {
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
            needs_scope: config.files().iter().any(|f| {
                !f.access_logs.is_empty()
                    || f.error_logs.iter().any(|log| log.level == LogLevel::Info)
            }),
            main: Arc::clone(&config.daemon_logs),
            errors: config
                .files()
                .iter()
                .map(|f| Arc::clone(&f.error_logs))
                .collect(),
            has_access: config.files().iter().any(|f| !f.access_logs.is_empty()),
            pid_path: config.pid_path.clone(),
            files,
            scopes,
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
                    self.daemon(
                        LogLevel::Alert,
                        &format!(
                            "reopening log {}; retaining previous file: {error}",
                            path.display()
                        ),
                    );
                }
            }
        }
    }

    pub(super) fn daemon(&self, level: LogLevel, detail: &str) {
        self.diagnostic(&self.main, level, detail, None);
    }

    pub(super) fn proxy_event(&self, scope: usize, level: LogLevel, detail: &str) {
        self.diagnostic(&self.errors[scope], level, detail, None);
    }

    fn diagnostic(
        &self,
        targets: &[ErrorLog],
        level: LogLevel,
        detail: &str,
        request: Option<(IpAddr, &[u8], &[u8])>,
    ) {
        if !targets.iter().any(|t| t.level >= level) {
            return;
        }
        let line = match barbican_log::diagnostic(level.name(), detail, request) {
            Ok(line) => line,
            Err(error) => {
                tracing::error!(%error, "formatting error log");
                return;
            }
        };
        for target in targets.iter().filter(|t| t.level >= level) {
            let result = if let Some(path) = &target.path {
                self.files[path]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .write_all(&line)
            } else {
                io::stderr().lock().write_all(&line)
            };
            if let Err(error) = result {
                tracing::error!(%error, "writing error log");
            }
        }
    }

    pub(super) async fn connection_info(
        self: &Arc<Self>,
        scope: usize,
        peer: IpAddr,
        message: &'static str,
    ) {
        if self.errors[scope]
            .iter()
            .any(|target| target.level == LogLevel::Info)
        {
            let logs = Arc::clone(self);
            if let Err(error) = tokio::task::spawn_blocking(move || {
                logs.diagnostic(
                    &logs.errors[scope],
                    LogLevel::Info,
                    &format!("client {peer} {message}"),
                    None,
                );
            })
            .await
            {
                tracing::error!(%error, "connection diagnostic worker failed");
            }
        }
    }

    pub(super) async fn request_errors(
        self: &Arc<Self>,
        issues: super::diagnostics::Issues,
        peer: IpAddr,
        head: &[u8],
    ) {
        let request = head
            .split(|&b| b == b'\r')
            .next()
            .unwrap_or_default()
            .to_vec();
        let logs = Arc::clone(self);
        if let Err(error) = tokio::task::spawn_blocking(move || {
            for event in issues.0 {
                logs.diagnostic(
                    &logs.errors[event.scope],
                    event.level,
                    &event.detail,
                    Some((peer, &event.uri, &request)),
                );
            }
        })
        .await
        {
            tracing::error!(%error, "error log worker failed");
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
            format!("opening log {}: {e}", path.display()),
        )
    })?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    for reserved in [pid_path, &pid_path.with_added_extension("oldbin")] {
        match reserved.metadata() {
            Ok(pid) if pid.dev() == meta.dev() && pid.ino() == meta.ino() => {
                return Err(io::Error::other(
                    "pid and log destination refer to the same file",
                ));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    if !meta.is_file() {
        return Err(io::Error::other(format!(
            "log {} must be a regular file",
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
                if (100..200).contains(&self.status) && self.status != 101 {
                    *self = Self::default();
                    continue;
                }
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
    pub(super) sent: &'a mut Sent,
    pub(super) logging: bool,
    pub(super) blocked: Option<&'a tokio::sync::watch::Sender<bool>>,
    pub(super) incomplete: &'a std::sync::OnceLock<usize>,
}

impl<W> Meter<'_, W> {
    fn write_pressure(&self, blocked: bool) {
        if let Some(tx) = self.blocked {
            let changed = *tx.borrow() != blocked;
            if changed {
                tx.send_replace(blocked);
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Meter<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.inner).poll_write(cx, buf);
        self.write_pressure(result.is_pending());
        if let Poll::Ready(Ok(n)) = result
            && (self.logging || self.incomplete.get().is_some())
        {
            self.sent.observe(&buf[..n]);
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
        self.write_pressure(result.is_pending());
        if let Poll::Ready(Ok(mut n)) = result
            && (self.logging || self.incomplete.get().is_some())
        {
            for buf in bufs {
                if n == 0 {
                    break;
                }
                let len = n.min(buf.len());
                self.sent.observe(&buf[..len]);
                n -= len;
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut *self.inner).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(())))
            && self.sent.in_body
            && self
                .incomplete
                .get()
                .is_some_and(|len| self.sent.body >= *len)
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "origin body timed out",
            )));
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn informational_response_precedes_final_status_and_body() {
        let mut sent = Sent::default();
        sent.observe(b"HTTP/1.1 100 Continue\r\n\r");
        sent.observe(b"\nHTTP/1.1 201 Created\r\nContent-Length: 4\r\n\r\ndata");
        assert_eq!((sent.status, sent.body), (201, 4));
    }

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
