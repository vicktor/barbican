//! Linux service-manager notifications and single-listener socket activation.
use std::io;

pub(super) struct Manager {
    notify: Option<std::os::unix::net::UnixDatagram>,
    pub(super) activated: bool,
}

impl Manager {
    pub(super) fn detect() -> io::Result<Self> {
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        let notify = std::env::var_os("NOTIFY_SOCKET")
            .map(|path| -> io::Result<_> {
                let socket = UnixDatagram::unbound()?;
                #[cfg(target_os = "linux")]
                let address = {
                    use std::os::{linux::net::SocketAddrExt, unix::ffi::OsStrExt};
                    if let Some(name) = path.as_bytes().strip_prefix(b"@") {
                        SocketAddr::from_abstract_name(name)?
                    } else {
                        SocketAddr::from_pathname(path)?
                    }
                };
                #[cfg(not(target_os = "linux"))]
                let address = SocketAddr::from_pathname(path)?;
                socket.connect_addr(&address)?;
                socket.set_write_timeout(Some(std::time::Duration::from_secs(1)))?;
                Ok(socket)
            })
            .transpose()?;
        Ok(Self {
            notify,
            activated: std::env::var_os("BARBICAN_LISTEN_STDIN").as_deref()
                == Some(std::ffi::OsStr::new("1")),
        })
    }

    pub(super) fn notify(&self, message: &str) -> io::Result<()> {
        if let Some(socket) = &self.notify {
            socket.send(message.as_bytes())?;
        }
        Ok(())
    }

    /// Keep the original main process until takeover is requested. PID 1 closes the
    /// barrier descriptor after processing earlier messages on the same socket.
    pub(super) async fn replace_main(&self, pid: rustix::process::Pid) -> io::Result<()> {
        use std::{os::unix::net::UnixStream, time::Duration};
        use tokio::io::AsyncReadExt;
        let Some(notify) = &self.notify else {
            return Ok(());
        };
        let (reader, ack) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        let mut reader = tokio::net::UnixStream::from_std(reader)?;
        self.notify(&format!(
            "MAINPID={}\nREADY=1\nSTATUS=Serving upgraded configuration",
            pid.as_raw_pid()
        ))?;
        barbican_control::sockets::send_descriptor(notify, b"BARRIER=1", &ack)?;
        drop(ack);
        if tokio::time::timeout(Duration::from_secs(3), reader.read(&mut [0])).await?? != 0 {
            return Err(io::Error::other("invalid service-manager barrier response"));
        }
        Ok(())
    }

    pub(super) fn reloading(&self) -> io::Result<()> {
        if self.notify.is_some() {
            use rustix::time::{ClockId, clock_gettime};
            let now = clock_gettime(ClockId::Monotonic);
            let micros = i128::from(now.tv_sec) * 1_000_000 + i128::from(now.tv_nsec) / 1000;
            return self.notify(&format!("RELOADING=1\nMONOTONIC_USEC={micros}"));
        }
        Ok(())
    }
}

/// Duplicate and inspect the socket supplied on standard input by the socket unit.
///
/// # Errors
/// Returns an error if standard input is not a listening TCP socket.
pub fn inherited_listener() -> io::Result<std::net::TcpListener> {
    use std::os::fd::AsFd;
    let file = std::io::stdin().as_fd().try_clone_to_owned()?;
    #[cfg(target_os = "linux")]
    if !rustix::net::sockopt::socket_acceptconn(&file)? {
        return Err(io::Error::other(
            "expected a listening socket on standard input",
        ));
    }
    let socket = std::net::TcpListener::from(file);
    socket.local_addr()?;
    Ok(socket)
}
