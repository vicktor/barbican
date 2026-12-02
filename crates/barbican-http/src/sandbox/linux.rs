use super::{Access, Policy, fs, io};
use landlock::{
    ABI, Access as _, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use nix::libc;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
use std::collections::BTreeMap;

impl Policy {
    fn has_unix_upstreams(&self) -> bool {
        self.paths
            .values()
            .any(|(access, _, _)| *access == Access::UnixSocket)
    }

    pub(super) fn enforce(&self) -> io::Result<()> {
        if fs::read_dir("/proc/self/task")?
            .collect::<io::Result<Vec<_>>>()?
            .len()
            != 1
        {
            return Err(io::Error::other(
                "install barbican_sandbox before creating threads",
            ));
        }
        self.restrict_thread()
    }

    fn restrict_thread(&self) -> io::Result<()> {
        let filter = syscalls(self)?;
        // A notified process with outbound connect can also reconnect the manager datagram.
        // Confine pathname and abstract destinations even when all backends are TCP.
        let unix = self.has_unix_upstreams() || (self.notified && !self.upstreams.is_empty());
        let abi = if unix {
            9
        } else if self.upstreams.is_empty() {
            3
        } else {
            4
        };
        let required =
            |e| io::Error::other(format!("barbican_sandbox requires Landlock ABI {abi}: {e}"));
        let mut builder = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V3))
            .map_err(required)?;
        if unix {
            builder = builder
                .handle_access(AccessFs::ResolveUnix)
                .map_err(required)?
                .scope(Scope::AbstractUnixSocket)
                .map_err(required)?;
        }
        // connect(2) also accepts TCP sockets. With only Unix upstreams the port grant set stays empty.
        if unix || !self.upstreams.is_empty() {
            builder = builder
                .handle_access(AccessNet::ConnectTcp)
                .map_err(required)?;
        }
        let mut rules = builder.create().map_err(required)?;
        for port in self
            .upstreams
            .iter()
            .map(std::net::SocketAddr::port)
            .collect::<std::collections::BTreeSet<_>>()
        {
            rules = rules
                .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                .map_err(required)?;
        }
        for (path, (access, dev, ino)) in &self.paths {
            let mut rights = match access {
                Access::UnixSocket => AccessFs::ResolveUnix.into(),
                Access::ReadFile => AccessFs::ReadFile.into(),
                Access::Control => AccessFs::ReadDir.into(),
                Access::ReadTree => AccessFs::ReadFile | AccessFs::ReadDir,
                Access::Log => AccessFs::WriteFile | AccessFs::MakeReg,
                Access::Spool | Access::ShardedSpool => {
                    let mut grants = AccessFs::ReadDir
                        | AccessFs::ReadFile
                        | AccessFs::WriteFile
                        | AccessFs::MakeReg
                        | AccessFs::RemoveFile;
                    if *access == Access::ShardedSpool {
                        grants |= AccessFs::MakeDir;
                    }
                    grants
                }
                Access::Pid => {
                    AccessFs::WriteFile
                        | AccessFs::ReadFile
                        | AccessFs::MakeReg
                        | AccessFs::RemoveFile
                        | AccessFs::Truncate
                }
            };
            if self.control_dir.as_ref() == Some(path) {
                rights |= AccessFs::ReadDir | AccessFs::MakeSym | AccessFs::RemoveFile;
            }
            let fd = PathFd::new(path).map_err(io::Error::other)?;
            let stat = rustix::fs::fstat(&fd)?;
            if (stat.st_dev, stat.st_ino) != (*dev, *ino) {
                return Err(io::Error::other("sandbox path changed before installation"));
            }
            rules = rules
                .add_rule(PathBeneath::new(fd, rights))
                .map_err(required)?;
        }
        let status = rules.restrict_self().map_err(required)?;
        if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
            return Err(io::Error::other("Landlock policy was not fully enforced"));
        }
        seccompiler::apply_filter(&filter)
            .map_err(|e| io::Error::other(format!("installing seccomp: {e}")))
    }
}

// Default-deny on the native ABI. Tokio needs threads, epoll, signals and TCP listeners.
// Filesystem access through openat is further constrained by the Landlock domain.
const BASE_CALLS: &[i64] = &[
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_close,
    libc::SYS_openat,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_lseek,
    libc::SYS_pread64,
    libc::SYS_ftruncate,
    libc::SYS_flock,
    libc::SYS_fcntl,
    libc::SYS_unlinkat,
    libc::SYS_readlinkat,
    libc::SYS_getdents64,
    libc::SYS_getcwd,
    libc::SYS_dup,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept4,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_shutdown,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_eventfd2,
    libc::SYS_pipe2,
    libc::SYS_ppoll,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_brk,
    libc::SYS_set_tid_address,
    libc::SYS_set_robust_list,
    libc::SYS_rseq,
    libc::SYS_futex,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_getcpu,
    libc::SYS_restart_syscall,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_clock_gettime,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    libc::SYS_gettimeofday,
    libc::SYS_getrandom,
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_prlimit64,
    libc::SYS_exit,
    libc::SYS_exit_group,
];

fn syscalls(policy: &Policy) -> io::Result<BpfProgram> {
    let mut rules: BTreeMap<_, _> = BASE_CALLS
        .iter()
        .copied()
        .map(|n| (n, Vec::new()))
        .collect();
    #[cfg(target_arch = "x86_64")]
    rules.extend(
        [
            libc::SYS_open,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_readlink,
            libc::SYS_unlink,
            libc::SYS_poll,
            libc::SYS_epoll_wait,
            libc::SYS_arch_prctl,
            libc::SYS_getrlimit,
        ]
        .into_iter()
        .map(|n| (n, Vec::new())),
    );
    if policy.has_unix_upstreams() || !policy.upstreams.is_empty() {
        rules.insert(libc::SYS_connect, Vec::new());
    }
    if policy.control_dir.is_some() {
        rules.insert(libc::SYS_symlinkat, Vec::new());
        rules.insert(libc::SYS_renameat, Vec::new());
    }
    for (access, _, _) in policy.paths.values() {
        if *access >= Access::Spool {
            rules.insert(libc::SYS_pwrite64, Vec::new());
        }
        if *access == Access::ShardedSpool {
            rules.insert(libc::SYS_mkdirat, Vec::new());
        }
    }
    restrict_arguments(&mut rules, policy)?;
    // ENOSYS also lets libc fall back from clone3 to clone for pthread_create.
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(io::Error::other)?;
    SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::ENOSYS.cast_unsigned()),
        SeccompAction::Allow,
        arch,
    )
    .map_err(io::Error::other)?
    .try_into()
    .map_err(io::Error::other)
}

fn restrict_arguments(
    rules: &mut BTreeMap<i64, Vec<seccompiler::SeccompRule>>,
    policy: &Policy,
) -> io::Result<()> {
    use seccompiler::{
        SeccompCmpArgLen::{Dword, Qword},
        SeccompCmpOp::{Eq, MaskedEq},
        SeccompCondition, SeccompRule,
    };
    let condition =
        |index, op, value| SeccompCondition::new(index, Dword, op, value).map_err(io::Error::other);
    let rule = |conds| SeccompRule::new(conds).map_err(io::Error::other);
    let thread = u64::from(libc::CLONE_THREAD.cast_unsigned());
    rules.insert(
        libc::SYS_clone,
        vec![rule(vec![condition(0, MaskedEq(thread), thread)?])?],
    );
    // The PID lifecycle checks whether a stale PID still exists with signal zero.
    rules.insert(libc::SYS_kill, vec![rule(vec![condition(1, Eq, 0)?])?]);
    // Frontend and upstream writes use connected streams.
    let send_flags =
        u64::from((libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT | libc::MSG_MORE).cast_unsigned());
    rules.insert(
        libc::SYS_sendto,
        vec![rule(vec![
            condition(3, MaskedEq(!send_flags), 0)?,
            SeccompCondition::new(4, Qword, Eq, 0).map_err(io::Error::other)?,
        ])?],
    );
    // sendmsg can supply an alternate datagram destination through msg_name.
    // Notified static services use connected writes; upstream services use ABI 9.
    if !policy.notified || policy.has_unix_upstreams() || !policy.upstreams.is_empty() {
        rules.insert(
            libc::SYS_sendmsg,
            vec![rule(vec![condition(2, MaskedEq(!send_flags), 0)?])?],
        );
    }
    let stream = |family: i32, protocol: i32| {
        rule(vec![
            condition(0, Eq, u64::from(family.cast_unsigned()))?,
            condition(
                1,
                MaskedEq(0xf),
                u64::from(libc::SOCK_STREAM.cast_unsigned()),
            )?,
            condition(2, Eq, u64::from(protocol.cast_unsigned()))?,
        ])
    };
    let mut sockets = Vec::new();
    for family in [
        policy.ipv4.then_some(libc::AF_INET),
        policy.ipv6.then_some(libc::AF_INET6),
    ]
    .into_iter()
    .flatten()
    {
        for protocol in [0, libc::IPPROTO_TCP] {
            sockets.push(stream(family, protocol)?);
        }
    }
    if policy.has_unix_upstreams() {
        sockets.push(stream(libc::AF_UNIX, 0)?);
    }
    // Tokio's Unix signal driver uses a connected local stream pair.
    rules.insert(libc::SYS_socketpair, vec![stream(libc::AF_UNIX, 0)?]);
    if !sockets.is_empty() {
        rules.insert(libc::SYS_socket, sockets);
    }
    rules.insert(
        libc::SYS_ioctl,
        vec![
            rule(vec![condition(1, Eq, libc::FIONBIO)?])?,
            rule(vec![condition(1, Eq, libc::FIONREAD)?])?,
        ],
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn filter_allows_accept_and_denies_an_outbound_connection() -> io::Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let _client = TcpStream::connect(address)?;
        let filter = syscalls(&Policy {
            ipv4: true,
            ..Policy::default()
        })?;
        std::thread::spawn(move || {
            seccompiler::apply_filter(&filter).map_err(io::Error::other)?;
            listener.accept()?;
            std::os::unix::net::UnixStream::pair()?;
            assert_eq!(
                std::os::unix::net::UnixDatagram::pair()
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOSYS)
            );
            let denied_family = TcpListener::bind(("::1", 0)).unwrap_err();
            assert_eq!(denied_family.raw_os_error(), Some(libc::ENOSYS));
            let denied = TcpStream::connect(address).unwrap_err();
            assert_eq!(denied.raw_os_error(), Some(libc::ENOSYS));
            Ok(())
        })
        .join()
        .map_err(|_| io::Error::other("seccomp test thread panicked"))?
    }
    #[test]
    #[ignore = "requires native Linux with Landlock TCP port rules; exercised by Linux CI"]
    fn php_pool_port_is_enforced_by_the_kernel() -> io::Result<()> {
        let pool = TcpListener::bind(("127.0.0.1", 0))?;
        let other = TcpListener::bind(("127.0.0.1", 0))?;
        let allowed = pool.local_addr()?;
        let unlisted = other.local_addr()?;
        TcpStream::connect(unlisted)?;
        let policy = Policy {
            ipv4: true,
            upstreams: [allowed].into(),
            ..Policy::default()
        };
        std::thread::spawn(move || {
            policy.restrict_thread()?;
            TcpStream::connect(allowed)?;
            let denied = TcpStream::connect(unlisted).unwrap_err();
            assert_eq!(denied.raw_os_error(), Some(libc::EACCES));
            Ok(())
        })
        .join()
        .map_err(|_| io::Error::other("PHP port check thread panicked"))?
    }
    #[test]
    #[ignore = "requires Landlock ABI 9; exercised by the kernel guest"]
    fn notified_tcp_service_keeps_its_connected_manager() -> io::Result<()> {
        use std::os::unix::net::UnixDatagram;
        let dir = crate::support::TempDir::new();
        let manager = UnixDatagram::bind(dir.path().join("notify"))?;
        let other_path = dir.path().join("other");
        let _other = UnixDatagram::bind(&other_path)?;
        let notify = UnixDatagram::unbound()?;
        notify.connect(dir.path().join("notify"))?;
        let upstream = TcpListener::bind(("127.0.0.1", 0))?;
        let address = upstream.local_addr()?;
        let policy = Policy {
            notified: true,
            ipv4: true,
            upstreams: [address].into(),
            ..Policy::default()
        };
        std::thread::spawn(move || -> io::Result<()> {
            policy.restrict_thread()?;
            TcpStream::connect(address)?;
            assert_eq!(
                notify.connect(other_path).unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            notify.send(b"READY=1")?;
            Ok(())
        })
        .join()
        .map_err(|_| io::Error::other("manager socket check thread panicked"))??;
        manager.set_nonblocking(true)?;
        let mut message = [0; 8];
        let count = manager.recv(&mut message)?;
        assert_eq!(&message[..count], b"READY=1");
        Ok(())
    }

    #[test]
    #[ignore = "requires Landlock ABI 9; exercised by the Unix PHP-FPM CI gate"]
    fn unix_pool_grant_follows_the_socket_inode() -> io::Result<()> {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixListener, UnixStream},
        };
        let dir = crate::support::TempDir::new();
        let path = dir.path().join("pool.sock");
        let other_path = dir.path().join("other.sock");
        let _pool = UnixListener::bind(&path)?;
        let _other = UnixListener::bind(&other_path)?;
        let abstract_addr =
            SocketAddr::from_abstract_name(dir.path().as_os_str().as_encoded_bytes())?;
        let _abstract = UnixListener::bind_addr(&abstract_addr)?;
        let tcp = TcpListener::bind(("127.0.0.1", 0))?;
        let address = tcp.local_addr()?;
        UnixStream::connect(&other_path)?;
        UnixStream::connect_addr(&abstract_addr)?;
        TcpStream::connect(address)?;
        let mut policy = Policy {
            ipv4: true,
            ..Policy::default()
        };
        policy.add(dir.path(), Access::ReadTree)?;
        policy.add(&path, Access::UnixSocket)?;
        let (ready, replace) = std::sync::mpsc::channel();
        let (replaced, resume) = std::sync::mpsc::channel();
        let worker_path = path.clone();
        let worker = std::thread::spawn(move || -> io::Result<()> {
            policy.restrict_thread()?;
            UnixStream::connect(&worker_path)?;
            assert_eq!(
                UnixStream::connect(other_path).unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            assert_eq!(
                UnixStream::connect_addr(&abstract_addr)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EPERM)
            );
            assert_eq!(
                TcpStream::connect(address).unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            ready.send(()).map_err(io::Error::other)?;
            resume.recv().map_err(io::Error::other)?;
            assert_eq!(
                UnixStream::connect(worker_path).unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            Ok(())
        });
        replace.recv().map_err(io::Error::other)?;
        fs::remove_file(&path)?;
        let _replacement = UnixListener::bind(&path)?;
        replaced.send(()).map_err(io::Error::other)?;
        worker
            .join()
            .map_err(|_| io::Error::other("Unix pool check thread panicked"))?
    }
}
