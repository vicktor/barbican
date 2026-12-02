//! Process confinement is installed before creating runtime threads.
use barbican_config::{Endpoint, FastcgiEndpoint, ProxyPass, StaticConfig};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Access {
    UnixSocket,
    ReadFile,
    ReadTree,
    Control,
    Log,
    Pid,
    Spool,
    ShardedSpool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Policy {
    upstreams: BTreeSet<std::net::SocketAddr>,
    control_dir: Option<PathBuf>,
    notified: bool,
    ipv4: bool,
    ipv6: bool,
    // Identify the kernel object as well as the name across HUP.
    paths: BTreeMap<PathBuf, (Access, u64, u64)>,
}

impl Policy {
    pub(super) fn derive(config: &StaticConfig) -> io::Result<Option<Self>> {
        let Some(dir) = &config.sandbox_dir else {
            return Ok(None);
        };
        if config.acme.enabled {
            return Err(io::Error::other(
                "use external certificate renewal with barbican_sandbox",
            ));
        }
        if std::env::var_os("BARBICAN_UPGRADE_PID_PATH").is_some() {
            return Err(io::Error::other(
                "use a supervised restart with barbican_sandbox",
            ));
        }
        let mut policy = Self {
            notified: std::env::var_os("NOTIFY_SOCKET").is_some(),
            ipv4: config
                .listeners()
                .iter()
                .any(|listener| listener.listen.is_ipv4()),
            ipv6: config
                .listeners()
                .iter()
                .any(|listener| listener.listen.is_ipv6()),
            ..Self::default()
        };
        policy.add(dir, Access::ReadTree)?;
        if let Some(path) = std::env::var_os(barbican_control::rpc::SOCKET_ENV) {
            let path = Path::new(&path);
            let dir = barbican_control::rpc::control_directory(path)?.canonicalize()?;
            policy.add(&dir, Access::Control)?;
            policy.control_dir = Some(dir);
            if path == Path::new(barbican_control::rpc::DEFAULT_PATH) {
                // Local account records authenticate supplementary control-group members.
                for file in ["/etc/passwd", "/etc/group"] {
                    policy.add(Path::new(file), Access::ReadFile)?;
                }
            }
        }
        if let Some(zone) = log_time_zone()? {
            policy.add(&zone, Access::ReadFile)?;
        }
        for files in config.files() {
            policy.file_policy(files)?;
        }
        for id in config.listeners().iter().flat_map(|l| &l.tls) {
            let stapling = &id.policy.stapling;
            if stapling.enabled && stapling.file.is_none() {
                return Err(io::Error::other(
                    "supply ssl_stapling_file or disable network OCSP in the static sandbox",
                ));
            }
            for path in [
                Some(&id.certificate),
                Some(&id.key),
                id.policy.client_auth.client_ca.as_ref(),
                id.policy.client_auth.trusted_ca.as_ref(),
                stapling.file.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                policy.add(path, Access::ReadFile)?;
            }
        }
        for (path, access) in config
            .log_paths()
            .map(|p| (p, Access::Log))
            .chain(std::iter::once((config.pid_path.as_path(), Access::Pid)))
        {
            let parent = path
                .parent()
                .ok_or_else(|| io::Error::other("use a dedicated PID and log directory"))?;
            policy.add(parent, access)?;
        }
        // A read-tree rule already covers atomic replacement of files beneath it.
        let trees: Vec<_> = policy
            .paths
            .iter()
            .filter(|(_, (a, _, _))| *a == Access::ReadTree)
            .map(|(p, _)| p.clone())
            .collect();
        policy.paths.retain(|path, (access, _, _)| {
            *access != Access::ReadFile || !trees.iter().any(|dir| path.starts_with(dir))
        });
        Ok(Some(policy))
    }

    fn file_policy(&mut self, f: &barbican_config::StaticFiles) -> io::Result<()> {
        if let Some(root) = &f.root {
            self.add(root, Access::ReadTree)?;
        }
        if let Some(pass) = &f.fastcgi {
            match &pass.endpoint {
                FastcgiEndpoint::Tcp(address) => self.endpoint(*address),
                FastcgiEndpoint::Unix(path) => self.add(path, Access::UnixSocket)?,
            }
        }
        if let Some(gateway) = &f.gateway {
            match &gateway.address {
                FastcgiEndpoint::Tcp(address) => self.endpoint(*address),
                FastcgiEndpoint::Unix(_) => {
                    return Err(io::Error::other(
                        "use a loopback TCP uwsgi or SCGI endpoint with barbican_sandbox",
                    ));
                }
            }
        }
        if let Some(proxy) = &f.proxy_pass {
            self.proxy(proxy)?;
        }
        if let Some(auth) = &f.basic_auth {
            self.add(&auth.file, Access::ReadFile)?;
        }
        Ok(())
    }

    fn endpoint(&mut self, address: std::net::SocketAddr) {
        self.ipv4 |= address.is_ipv4();
        self.ipv6 |= address.is_ipv6();
        self.upstreams.insert(address);
    }

    fn proxy(&mut self, pass: &ProxyPass) -> io::Result<()> {
        match &pass.endpoint {
            Endpoint::Socket(address) => self.endpoint(*address),
            Endpoint::Group(group) => {
                for peer in group.peers.iter().filter(|p| !p.down) {
                    self.endpoint(peer.address);
                }
            }
            Endpoint::Unix(path) => self.add(path, Access::UnixSocket)?,
        }
        if pass.max_temp_file_size != 0 {
            let access = if pass.temp_path.levels.is_empty() {
                Access::Spool
            } else {
                Access::ShardedSpool
            };
            self.add(&pass.temp_path.directory, access)?;
        }
        Ok(())
    }

    fn add(&mut self, path: &Path, access: Access) -> io::Result<()> {
        let path = path.canonicalize().map_err(|e| {
            io::Error::new(e.kind(), format!("sandbox path {}: {e}", path.display()))
        })?;
        let meta = fs::metadata(&path)?;
        let valid_type = match access {
            Access::UnixSocket => meta.file_type().is_socket(),
            Access::ReadFile => meta.is_file(),
            _ => meta.is_dir(),
        };
        if path.parent().is_none() || !valid_type {
            return Err(io::Error::other(format!(
                "invalid sandbox path {}",
                path.display()
            )));
        }
        let writable = access >= Access::Control;
        if writable && meta.mode() & 0o022 != 0 {
            return Err(io::Error::other(
                "use dedicated PID and log directories without group or public write permission",
            ));
        }
        if self.paths.iter().any(|(p, (a, _, _))| {
            (((*a >= Access::Control) != writable)
                || ((*a >= Access::Spool) != (access >= Access::Spool)))
                && (path.starts_with(p) || p.starts_with(&path))
        }) {
            return Err(io::Error::other(
                "separate sandbox spool directories, PID/log directories and read-only resources",
            ));
        }
        self.paths
            .entry(path)
            .and_modify(|(a, _, _)| *a = (*a).max(access))
            .or_insert((access, meta.dev(), meta.ino()));
        Ok(())
    }

    pub(super) fn install(policy: Option<&Self>) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            policy.map_or(Ok(()), Self::enforce)
        }
        #[cfg(not(target_os = "linux"))]
        if policy.is_some() {
            Err(io::Error::other("barbican_sandbox requires Linux"))
        } else {
            Ok(())
        }
    }
}

// libc reads this TZif file when formatting local access and error log timestamps.
fn log_time_zone() -> io::Result<Option<PathBuf>> {
    let Some(zone) = std::env::var_os("TZ") else {
        let local = PathBuf::from("/etc/localtime");
        return Ok(local.try_exists()?.then_some(local));
    };
    let zone = zone
        .to_str()
        .ok_or_else(|| io::Error::other("use a named time zone for sandboxed logging"))?;
    if matches!(zone, "" | "UTC0" | "GMT0") {
        return Ok(None);
    }
    let zone = Path::new(zone.strip_prefix(':').unwrap_or(zone));
    if zone == Path::new("/etc/localtime") {
        return Ok(Some(zone.to_owned()));
    }
    let base = std::env::var_os("TZDIR")
        .map_or_else(|| PathBuf::from("/usr/share/zoneinfo"), PathBuf::from)
        .canonicalize()?;
    let file = base.join(zone).canonicalize().map_err(|_| {
        io::Error::other("use an installed IANA time zone or UTC0 in TZ for sandboxed logging")
    })?;
    if !file.starts_with(&base) {
        return Err(io::Error::other(
            "use a time zone under TZDIR for sandboxed logging",
        ));
    }
    Ok(Some(file))
}

/// Install the requested confinement in the short-lived configuration-test process.
///
/// # Errors
/// Returns an error when the complete policy cannot be enforced.
pub fn check_sandbox(config: &StaticConfig) -> io::Result<()> {
    Policy::install(Policy::derive(config)?.as_ref())
}

#[cfg(target_os = "linux")]
mod linux;
