use super::{Access, Policy, fs, io};
use landlock::{
    ABI, Access as _, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};
use nix::libc;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
use std::collections::BTreeMap;

impl Policy {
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
        let abi = if self.upstreams.is_empty() { 3 } else { 4 };
        let required =
            |e| io::Error::other(format!("barbican_sandbox requires Landlock ABI {abi}: {e}"));
        let mut builder = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V3))
            .map_err(required)?;
        if !self.upstreams.is_empty() {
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
            let rights = match access {
                Access::ReadFile => AccessFs::ReadFile.into(),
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
    if !policy.upstreams.is_empty() {
        rules.insert(libc::SYS_connect, Vec::new());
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
    // Frontend and pool writes use connected streams.
    let send_flags =
        u64::from((libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT | libc::MSG_MORE).cast_unsigned());
    rules.insert(
        libc::SYS_sendto,
        vec![rule(vec![
            condition(3, MaskedEq(!send_flags), 0)?,
            SeccompCondition::new(4, Qword, Eq, 0).map_err(io::Error::other)?,
        ])?],
    );
    rules.insert(
        libc::SYS_sendmsg,
        vec![rule(vec![condition(2, MaskedEq(!send_flags), 0)?])?],
    );
    let mut sockets = Vec::new();
    for family in [
        policy.ipv4.then_some(libc::AF_INET),
        policy.ipv6.then_some(libc::AF_INET6),
    ]
    .into_iter()
    .flatten()
    {
        for protocol in [0, libc::IPPROTO_TCP] {
            sockets.push(rule(vec![
                condition(0, Eq, u64::from(family.cast_unsigned()))?,
                condition(
                    1,
                    MaskedEq(0xf),
                    u64::from(libc::SOCK_STREAM.cast_unsigned()),
                )?,
                condition(2, Eq, u64::from(protocol.cast_unsigned()))?,
            ])?);
        }
    }
    // Tokio's Unix signal driver uses a connected local stream pair.
    rules.insert(
        libc::SYS_socketpair,
        vec![rule(vec![
            condition(0, Eq, u64::from(libc::AF_UNIX.cast_unsigned()))?,
            condition(
                1,
                MaskedEq(0xf),
                u64::from(libc::SOCK_STREAM.cast_unsigned()),
            )?,
            condition(2, Eq, 0)?,
        ])?],
    );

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
}
