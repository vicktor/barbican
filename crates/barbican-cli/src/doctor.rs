//! Read-only operational diagnostics for the selected local installation.
use crate::{managed, options::Options};
use barbican_config::StaticConfig;
use serde_json::json;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    net::TcpStream,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) struct Request {
    state: PathBuf,
    socket: PathBuf,
    json: bool,
}
impl Request {
    pub fn parse(
        mut args: impl Iterator<Item = OsString>,
        opts: &mut Options,
    ) -> Result<Self, String> {
        let (state, socket) = managed::administration_paths();
        let mut req = Self {
            state,
            socket,
            json: false,
        };
        while let Some(flag) = args.next() {
            let mut path = || {
                args.next()
                    .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"-"))
                    .map(PathBuf::from)
                    .ok_or("expected a path")
            };
            match flag.to_str() {
                Some("-c") => opts.config = path()?,
                Some("-p") => opts.prefix = path()?,
                Some("--socket") => req.socket = path()?,
                Some("--state-dir") => req.state = path()?,
                Some("--json") => req.json = true,
                _ => return Err("unsupported doctor option".into()),
            }
        }
        Ok(req)
    }
}

struct Check {
    name: &'static str,
    level: &'static str,
    detail: String,
}
impl Check {
    fn new(name: &'static str, level: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            level,
            detail: detail.into(),
        }
    }
}

fn protected_file(path: &Path, keys: bool) -> Check {
    let check = if keys {
        "key_permissions"
    } else {
        "config_permissions"
    };
    let acceptable = fs::metadata(path).is_ok_and(|m| {
        m.is_file()
            && m.mode() & (if keys { 0o077 } else { 0o022 }) == 0
            && (keys || m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw())
    });
    Check::new(
        check,
        if acceptable { "ok" } else { "error" },
        path.display().to_string(),
    )
}

fn content_directories(config: &StaticConfig, checks: &mut Vec<Check>) {
    // Match the serving path's handling of trailing separators on alias directories.
    let roots: BTreeSet<PathBuf> = config
        .files()
        .iter()
        .filter_map(|f| f.root.as_deref())
        .map(|path| path.components().collect())
        .collect();
    for root in roots {
        let (level, detail) = match fs::symlink_metadata(&root) {
            Ok(m) if !m.is_dir() => (
                "error",
                "expected a directory at the configured path".to_owned(),
            ),
            Ok(m) => {
                let mode = m.mode() & 0o7777;
                if mode & 0o002 != 0 {
                    (
                        "error",
                        format!("mode {mode:04o} allows writes by other users"),
                    )
                } else if mode & 0o020 != 0 {
                    (
                        "warning",
                        format!("mode {mode:04o} allows group writes; review the deployment group"),
                    )
                } else {
                    (
                        "ok",
                        format!("mode {mode:04o} has group and other write bits clear"),
                    )
                }
            }
            Err(error) => ("error", error.to_string()),
        };
        checks.push(Check::new(
            "content_directory_mode",
            level,
            format!("{}: {detail}", root.display()),
        ));
    }
}

fn certificates(
    config: &StaticConfig,
    prefix: &Path,
    checks: &mut Vec<Check>,
) -> Result<bool, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let now = i64::try_from(now).map_err(|e| e.to_string())?;
    let chains =
        barbican_tls::inventory::inventory(config, None, now).map_err(|e| e.to_string())?;
    let mut managed = false;
    for cert in &chains {
        let profile = managed::inventory_policy(prefix, &cert.path).map_err(|e| e.to_string())?;
        managed |= profile.is_some();
        let leaf = cert.chain.first().ok_or("empty certificate chain")?;
        let (level, reason) = if profile.is_some_and(|p| p.revoked) {
            ("error", "revoked")
        } else if now < leaf.not_before || now >= leaf.not_after {
            ("error", "outside validity period")
        } else if now >= cert.expiry_renewal_threshold {
            ("warning", "within renewal window")
        } else {
            ("ok", "valid")
        };
        checks.push(Check::new(
            "certificate",
            level,
            format!(
                "{}: {reason}, {} days remaining",
                cert.path.display(),
                cert.remaining_days
            ),
        ));
    }
    if chains.is_empty() {
        checks.push(Check::new(
            "certificate",
            "info",
            "no configured TLS chains",
        ));
    }
    Ok(managed)
}

fn scheduler(daemon: Option<bool>, managed: bool) -> Check {
    if daemon == Some(true) {
        return Check::new("renewal_scheduler", "ok", "active daemon owns renewal");
    }
    if !managed {
        return Check::new("renewal_scheduler", "info", "no managed certificates");
    }
    if !cfg!(target_os = "linux") || !Path::new("/run/systemd/system").is_dir() {
        return Check::new(
            "renewal_scheduler",
            "warning",
            "daemon renewal inactive or unavailable; systemd unavailable",
        );
    }
    let timer = std::process::Command::new("/usr/bin/systemctl")
        .args([
            "show",
            "--property=ActiveState",
            "--value",
            "barbican-renew.timer",
        ])
        .env("SYSTEMD_BUS_TIMEOUT", "3s")
        .output();
    if timer.is_ok_and(|v| v.status.success() && v.stdout.trim_ascii() == b"active") {
        Check::new("renewal_scheduler", "ok", "barbican-renew.timer active")
    } else {
        Check::new(
            "renewal_scheduler",
            "warning",
            "could not confirm an active barbican-renew.timer",
        )
    }
}

fn local_service(config: &StaticConfig, req: &Request, checks: &mut Vec<Check>) -> Option<bool> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let reply = rt.map_err(|e| e.to_string()).and_then(|rt| {
        managed::verify::daemon(&rt, &req.socket, config).map_err(|e| e.to_string())
    });
    let automatic = match reply {
        Ok(peer) => {
            checks.push(Check::new(
                "control",
                "ok",
                format!("pid {}, generation {}", peer.pid, peer.generation),
            ));
            Some(peer.auto_renew)
        }
        Err(e) => {
            checks.push(Check::new("control", "error", e));
            None
        }
    };
    for listener in config.listeners() {
        let live = TcpStream::connect_timeout(&listener.listen, Duration::from_secs(2)).is_ok();
        checks.push(Check::new(
            "listener",
            if live { "ok" } else { "error" },
            listener.listen.to_string(),
        ));
    }
    automatic
}

fn configuration(opts: &Options, req: &Request, checks: &mut Vec<Check>) -> Result<(), String> {
    let doc = crate::load_config(opts)?;
    let config = barbican_config::compile_static(&doc.directives, &opts.prefix)
        .map_err(|e| e.to_string())?;
    checks.push(Check::new(
        "configuration",
        "ok",
        format!("{} configuration sources", doc.sources.len()),
    ));
    for source in &doc.sources {
        if source.path.is_file() {
            checks.push(protected_file(&source.path, false));
        }
    }
    content_directories(&config, checks);
    let identities: BTreeSet<_> = config
        .listeners()
        .iter()
        .flat_map(|l| l.tls.iter().map(|id| (&id.certificate, &id.key)))
        .collect();
    for (cert, key) in identities {
        let check = match managed::key_custodian(&opts.prefix, cert, key) {
            Ok(Some(uid)) => {
                let good = fs::symlink_metadata(key).is_ok_and(|m| {
                    m.is_file() && m.nlink() == 1 && m.mode() & 0o7777 == 0o600 && m.uid() == uid
                });
                Check::new(
                    "key_permissions",
                    if good { "ok" } else { "error" },
                    format!("{} requires service UID {uid} and mode 0600", key.display()),
                )
            }
            Ok(None) => protected_file(key, true),
            Err(e) => Check::new("key_permissions", "error", e.to_string()),
        };
        checks.push(check);
    }
    if let Err(error) = barbican_http::check_tls(&config) {
        checks.push(Check::new("tls", "error", error.to_string()));
    }
    let automatic = local_service(&config, req, checks);
    match certificates(&config, &opts.prefix, checks) {
        Ok(managed) => checks.push(scheduler(automatic, managed)),
        Err(error) => checks.push(Check::new("certificate", "error", error)),
    }
    Ok(())
}

pub(super) fn run(opts: &Options, req: &Request) -> Result<(), String> {
    let mut checks = vec![Check::new("version", "info", env!("CARGO_PKG_VERSION"))];
    if let Err(e) = configuration(opts, req, &mut checks) {
        checks.push(Check::new("configuration", "error", e));
    }
    match fs::symlink_metadata(&req.state) {
        Ok(m) => {
            let safe = m.is_dir()
                && m.mode() & 0o777 == 0o700
                && (m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw());
            checks.push(Check::new(
                "state_permissions",
                if safe { "ok" } else { "error" },
                req.state.display().to_string(),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => checks.push(Check::new("state_permissions", "error", e.to_string())),
    }
    let history = match barbican_admin::history(&req.state) {
        Ok(records) => {
            if let Some(pending) = records.iter().find(|r| {
                matches!(
                    r.status,
                    barbican_admin::Status::Prepared | barbican_admin::Status::Reverting
                )
            }) {
                Check::new(
                    "history",
                    "error",
                    format!("recover transaction {}", pending.id),
                )
            } else {
                Check::new(
                    "history",
                    "ok",
                    format!("{} records, no pending transaction", records.len()),
                )
            }
        }
        Err(e) => Check::new("history", "error", e.to_string()),
    };
    checks.push(history);
    let ok = checks.iter().all(|c| c.level != "error");
    if req.json {
        let rows: Vec<_> = checks
            .iter()
            .map(|c| json!({"check":c.name,"status":c.level,"detail":c.detail}))
            .collect();
        println!("{}", json!({"healthy":ok,"checks":rows}));
    } else {
        for c in checks {
            println!("{}  {}  {}", c.level, c.name, c.detail);
        }
    }
    if !ok {
        return Err("doctor found errors".into());
    }
    Ok(())
}
