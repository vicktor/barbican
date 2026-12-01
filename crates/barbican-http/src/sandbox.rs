//! Process confinement is installed before creating runtime threads.
use barbican_config::StaticConfig;
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Access {
    ReadFile,
    ReadTree,
    Log,
    Pid,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Policy {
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
        if config.acme.enabled
            || config
                .files()
                .iter()
                .any(|f| f.fastcgi.is_some() || f.proxy_pass.is_some() || f.gateway.is_some())
        {
            return Err(io::Error::other(
                "barbican_sandbox currently supports static sites; use external renewal and run application gateways separately",
            ));
        }
        if [
            barbican_control::rpc::SOCKET_ENV,
            "NOTIFY_SOCKET",
            "BARBICAN_UPGRADE_PID_PATH",
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some())
        {
            return Err(io::Error::other(
                "use signal control and a foreground supervisor with barbican_sandbox",
            ));
        }
        let mut policy = Self {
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
        // libc uses the system time zone when formatting local log timestamps.
        let localtime = Path::new("/etc/localtime");
        if localtime.try_exists()? {
            policy.add(localtime, Access::ReadFile)?;
        }
        for f in config.files() {
            if let Some(root) = &f.root {
                policy.add(root, Access::ReadTree)?;
            }
            if let Some(auth) = &f.basic_auth {
                policy.add(&auth.file, Access::ReadFile)?;
            }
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

    fn add(&mut self, path: &Path, access: Access) -> io::Result<()> {
        let path = path.canonicalize().map_err(|e| {
            io::Error::new(e.kind(), format!("sandbox path {}: {e}", path.display()))
        })?;
        let meta = fs::metadata(&path)?;
        if path.parent().is_none()
            || (access == Access::ReadFile && !meta.is_file())
            || (access != Access::ReadFile && !meta.is_dir())
        {
            return Err(io::Error::other(format!(
                "invalid sandbox path {}",
                path.display()
            )));
        }
        let writable = access >= Access::Log;
        if writable && meta.mode() & 0o022 != 0 {
            return Err(io::Error::other(
                "use dedicated PID and log directories without group or public write permission",
            ));
        }
        if self.paths.iter().any(|(p, (a, _, _))| {
            (*a >= Access::Log) != writable && (path.starts_with(p) || p.starts_with(&path))
        }) {
            return Err(io::Error::other(
                "separate writable sandbox directories from configuration, content and credentials",
            ));
        }
        self.paths
            .entry(path)
            .and_modify(|(a, _, _)| *a = (*a).max(access))
            .or_insert((access, meta.dev(), meta.ino()));
        Ok(())
    }

    pub(super) fn install(config: &StaticConfig) -> io::Result<Option<Self>> {
        let policy = Self::derive(config)?;
        #[cfg(target_os = "linux")]
        if let Some(p) = &policy {
            p.enforce()?;
        }
        #[cfg(not(target_os = "linux"))]
        if policy.is_some() {
            return Err(io::Error::other("barbican_sandbox requires Linux"));
        }
        Ok(policy)
    }
}

/// Install the requested confinement in the short-lived configuration-test process.
///
/// # Errors
/// Returns an error when the complete policy cannot be enforced.
pub fn check_sandbox(config: &StaticConfig) -> io::Result<()> {
    Policy::install(config).map(drop)
}

#[cfg(target_os = "linux")]
mod linux;
