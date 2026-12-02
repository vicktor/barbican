//! Foreground process replacement. The parent keeps accepting until explicitly drained.
use super::listeners::{Bound, Prebound};
use barbican_control::{PidFile, sockets};
use nix::spawn::{PosixSpawnAttr, PosixSpawnFileActions, posix_spawn};
use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};
use std::{
    env,
    ffi::{CString, OsStr, OsString},
    io,
    net::SocketAddr,
    os::{
        fd::{AsFd, AsRawFd},
        unix::{ffi::OsStrExt, net::UnixDatagram},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{io::Interest, task::JoinSet};

const HANDOFF: &str = "BARBICAN_UPGRADE_PID_PATH";
const TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Binary {
    executable: PathBuf,
    args: Vec<CString>,
    dropped_credentials: bool,
}

impl Binary {
    pub(super) fn current(dropped_credentials: bool) -> io::Result<Self> {
        Ok(Self {
            executable: env::current_exe()?,
            dropped_credentials,
            args: env::args_os()
                .map(|arg| Ok(CString::new(arg.as_bytes())?))
                .collect::<io::Result<_>>()?,
        })
    }

    fn spawn(&self, input: &UnixDatagram, primary: &Path) -> io::Result<Pid> {
        let mut actions = PosixSpawnFileActions::init()?;
        actions.add_dup2(input.as_raw_fd(), 0)?;
        let mut vars = Vec::new();
        let dropped = OsStr::new(barbican_control::DROPPED_CREDENTIALS);
        for (mut key, value) in env::vars_os()
            .filter(|(key, _)| key != OsStr::new(HANDOFF) && key != dropped)
            .chain(
                self.dropped_credentials
                    .then(|| (dropped.to_owned(), OsString::from("1"))),
            )
            .chain(std::iter::once((
                OsString::from(HANDOFF),
                primary.as_os_str().to_owned(),
            )))
        {
            key.push("=");
            key.push(value);
            vars.push(CString::new(key.as_bytes())?);
        }
        let pid = posix_spawn(
            &self.executable,
            &actions,
            &PosixSpawnAttr::init()?,
            &self.args,
            &vars,
        )?;
        Pid::from_raw(pid.as_raw()).ok_or_else(|| io::Error::other("invalid successor PID"))
    }
}

pub(super) struct Incoming {
    pub(super) channel: UnixDatagram,
    pub(super) activated: Option<SocketAddr>,
}

/// Receive sockets before creating Tokio threads. Ignore retired addresses and bind new ones normally.
pub(super) fn receive(
    config: &barbican_config::StaticConfig,
    prebound: &mut Prebound,
) -> io::Result<Option<Incoming>> {
    let Some(primary) = env::var_os(HANDOFF) else {
        return Ok(None);
    };
    if Path::new(&primary) != config.pid_path {
        return Err(io::Error::other(
            "keep the PID path unchanged during binary replacement",
        ));
    }
    let input = UnixDatagram::from(io::stdin().as_fd().try_clone_to_owned()?);
    rustix::stdio::dup2_stdin(std::fs::File::open("/dev/null")?)?;
    input.set_read_timeout(Some(TIMEOUT))?;
    let configured: std::collections::HashMap<_, _> = config
        .listeners()
        .iter()
        .map(|l| (l.listen, l.listen_backlog))
        .chain(
            config
                .streams
                .iter()
                .filter(|s| s.transport == barbican_config::StreamTransport::Tcp)
                .map(|s| (s.listen, None)),
        )
        .collect();
    let mut activated = None;
    while let Some(inherited) = sockets::receive_listener(&input)? {
        let addr = inherited.socket.local_addr()?;
        if inherited.activated && activated.replace(addr).is_some() {
            return Err(io::Error::other(
                "multiple activated listeners in binary handoff",
            ));
        }
        let Some(expected) = configured.get(&addr) else {
            continue;
        };
        if *expected != inherited.backlog {
            return Err(io::Error::other(
                "reload changed listen backlogs before replacing the binary",
            ));
        }
        if prebound.insert(addr, inherited.socket).is_some() {
            return Err(io::Error::other("duplicate listener in binary handoff"));
        }
    }
    Ok(Some(Incoming {
        channel: input,
        activated,
    }))
}

pub(super) struct Successor {
    pid: Option<Pid>,
    ready: bool,
}

impl Successor {
    pub(super) fn start(
        binary: &Binary,
        listeners: &[Bound],
        activated: Option<SocketAddr>,
        record: &mut PidFile,
        path: &Path,
        transfers: &mut JoinSet<io::Result<()>>,
    ) -> io::Result<Self> {
        let (parent, child) = UnixDatagram::pair()?;
        parent.set_nonblocking(true)?;
        let readiness = tokio::net::UnixDatagram::from_std(parent.try_clone()?)?;
        record.begin_upgrade()?;
        let pid = match binary.spawn(&child, path) {
            Ok(pid) => pid,
            Err(error) => {
                record.restore_after_upgrade(None)?;
                return Err(error);
            }
        };
        let sockets: Vec<_> = listeners
            .iter()
            .map(|bound| {
                (
                    Arc::clone(&bound.socket),
                    bound.target.backlog(),
                    Some(bound.target.address()) == activated,
                )
            })
            .collect();
        transfers.spawn(async move {
            tokio::time::timeout(TIMEOUT, async {
                for (socket, backlog, activated) in sockets {
                    readiness
                        .async_io(Interest::WRITABLE, || {
                            sockets::send_listener(&parent, socket.as_ref(), backlog, activated)
                        })
                        .await?;
                }
                readiness
                    .async_io(Interest::WRITABLE, || sockets::finish_listeners(&parent))
                    .await?;
                readiness
                    .async_io(Interest::READABLE, || sockets::wait_ready(&parent))
                    .await
            })
            .await?
        });
        Ok(Self {
            pid: Some(pid),
            ready: false,
        })
    }

    pub(super) fn acknowledged(
        &mut self,
        result: Result<io::Result<()>, tokio::task::JoinError>,
        logs: &super::access::Logs,
    ) {
        use barbican_config::LogLevel;
        match result.map_err(io::Error::other).and_then(|v| v) {
            Ok(()) => {
                self.ready = true;
                logs.daemon(LogLevel::Notice, "successor ready");
            }
            Err(error) => {
                self.abort();
                logs.daemon(LogLevel::Error, &format!("binary handoff failed: {error}"));
            }
        }
    }

    pub(super) fn ready_pid(&self) -> Option<Pid> {
        self.pid.filter(|_| self.ready)
    }

    pub(super) fn stopped(&mut self, record: &mut PidFile) -> io::Result<bool> {
        let Some(pid) = self.pid else {
            return Ok(false);
        };
        if waitpid(Some(pid), WaitOptions::NOHANG)?.is_none() {
            return Ok(false);
        }
        self.pid = None;
        record.restore_after_upgrade(Some(pid.as_raw_pid().cast_unsigned()))?;
        Ok(true)
    }

    pub(super) fn cancel_pending(&mut self, record: &mut PidFile) -> io::Result<()> {
        if !self.ready
            && let Some(pid) = self.pid
        {
            self.abort();
            rustix::io::retry_on_intr(|| waitpid(Some(pid), WaitOptions::empty()))?;
            self.pid = None;
            record.restore_after_upgrade(Some(pid.as_raw_pid().cast_unsigned()))?;
        }
        Ok(())
    }

    pub(super) fn abort(&self) {
        if let Some(pid) = self.pid {
            let _ = kill_process(pid, Signal::KILL);
        }
    }
}

impl Drop for Successor {
    fn drop(&mut self) {
        if !self.ready
            && let Some(pid) = self.pid
        {
            self.abort();
            while matches!(
                waitpid(Some(pid), WaitOptions::empty()),
                Err(rustix::io::Errno::INTR)
            ) {}
        }
    }
}
