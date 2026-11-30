//! Linux service-manager notifications and single-listener socket activation.
use std::{io, net::SocketAddr};
use tokio::net::TcpListener;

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

    pub(super) async fn listener(&self, address: SocketAddr) -> io::Result<TcpListener> {
        if self.activated {
            use std::os::fd::AsFd;
            let file = std::io::stdin().as_fd().try_clone_to_owned()?;
            #[cfg(target_os = "linux")]
            if !rustix::net::sockopt::socket_acceptconn(&file)? {
                return Err(io::Error::other(
                    "expected a listening socket on standard input",
                ));
            }
            let listener = std::net::TcpListener::from(file);
            if listener.local_addr()? != address {
                return Err(io::Error::other(
                    "activated listener differs from configured listen address",
                ));
            }
            listener.set_nonblocking(true)?;
            return TcpListener::from_std(listener);
        }
        TcpListener::bind(address).await
    }

    pub(super) fn notify(&self, message: &str) -> io::Result<()> {
        if let Some(socket) = &self.notify {
            socket.send(message.as_bytes())?;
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
