//! Inspect and restore local certificate transactions without disclosing snapshots.
use super::{Profile, Result, Stored, store::FOLDER, verify};
use crate::options::Options;
use barbican_admin::{Error, Journal, Status};
use barbican_control::rpc;
use serde_json::json;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
};

pub(crate) struct Request {
    id: String,
    state: PathBuf,
    socket: PathBuf,
    dry: bool,
    json: bool,
}

impl Request {
    pub(crate) fn parse(
        mut args: impl Iterator<Item = OsString>,
        opts: &mut Options,
    ) -> std::result::Result<Self, String> {
        let id = args
            .next()
            .and_then(|v| v.into_string().ok())
            .filter(|s| !s.starts_with('-') && !s.is_empty())
            .ok_or("rollback requires a transaction ID")?;
        let defaults = super::Command::new(super::Op::Renew);
        let mut req = Self {
            id,
            state: defaults.state,
            socket: defaults.socket,
            dry: false,
            json: false,
        };
        while let Some(flag) = args.next() {
            let mut value = || {
                args.next()
                    .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"-"))
                    .map(PathBuf::from)
                    .ok_or("expected a path for rollback option")
            };
            match flag.to_str() {
                Some("-c") => opts.config = value()?,
                Some("-p") => opts.prefix = value()?,
                Some("--socket") => req.socket = value()?,
                Some("--state-dir") => req.state = value()?,
                Some("--dry-run") => req.dry = true,
                Some("--json") => req.json = true,
                _ => return Err("unsupported rollback option".into()),
            }
        }
        Ok(req)
    }
}

fn invalid(error: impl std::fmt::Display) -> Error {
    Error::Io(std::io::Error::other(error.to_string()))
}

fn profile_for(prefix: &Path, path: &Path, before: &[u8], after: &[u8]) -> Result<Option<Profile>> {
    if path.parent() != Some(Path::new(FOLDER)) {
        return Ok(None);
    }
    let file = path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("invalid managed filename")?;
    let (label, suffix) = [".json", ".fullchain.pem", ".key.pem"]
        .iter()
        .find_map(|suffix| file.strip_suffix(suffix).map(|name| (name, *suffix)))
        .ok_or("unknown file in managed certificate transaction")?;
    let files = Stored::for_name(prefix, label)?;
    let profile = if suffix == ".json" {
        let bytes = if after.is_empty() { before } else { after };
        serde_json::from_slice::<Profile>(bytes).map_err(|_| "invalid profile snapshot")?
    } else if let Some(profile) = files.load()? {
        profile
    } else {
        // An interrupted installation can have its chain on disk before the profile.
        // Its journal also contains the profile entry.
        return Ok(None);
    };
    profile.validate()?;
    if Stored::for_name(prefix, &profile.names[0])?.profile != files.profile {
        return Err("profile snapshot does not match the managed filename".into());
    }
    if profile.revoked || files.load()?.is_some_and(|p| p.revoked) {
        return Err("CA revocation is irreversible; a revoked certificate cannot be restored by file rollback".into());
    }
    Ok(Some(profile))
}

fn check_site(
    opts: &Options,
    rt: &tokio::runtime::Runtime,
    config: &barbican_config::StaticConfig,
    name: &str,
    snapshot: &crate::sites::Endpoint,
) -> Result<()> {
    let path = Path::new("sites-available").join(format!("{name}.conf"));
    if opts.prefix.join(&path).try_exists()? {
        let (bytes, _) = barbican_admin::sites::configuration(&opts.prefix, name)?;
        crate::sites::Endpoint::snapshot(&path, &bytes)?.check(rt, config, opts)
    } else {
        snapshot.check(rt, config, opts)
    }
}

fn rollback_peer(
    opts: &Options,
    req: &Request,
    rt: &tokio::runtime::Runtime,
    status: Status,
) -> Result<(rpc::Reply, u32)> {
    if status == Status::Committed {
        return verify::daemon_with_uid(rt, &req.socket, &crate::load_static(opts)?);
    }
    // A prepared install may lack a parseable configuration. Verify the restored PID on reload.
    let (reply, uid) = rt.block_on(rpc::status_with_uid(&req.socket))?;
    if reply.outcome != rpc::Outcome::Success {
        return Err("daemon status check failed".into());
    }
    Ok((reply, uid))
}

pub(crate) fn run(opts: &Options, req: &Request) -> Result<()> {
    let mut journal = Journal::open_existing(&req.state, &opts.prefix)?;
    let mut profiles = BTreeMap::new();
    let mut paths = Vec::new();
    let mut sites = BTreeMap::new();
    let mut links = Vec::new();
    let record = journal.inspect_rollback(&req.id, |path, before, after| {
        if let Some(profile) = profile_for(&opts.prefix, path, before, after).map_err(invalid)? {
            profiles.insert(profile.names[0].clone(), profile);
        }
        if path.parent() == Some(Path::new("sites-enabled")) {
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| invalid("invalid site name"))?;
            links.push(barbican_admin::sites::name(name)?);
        }
        let source = if after.is_empty() { before } else { after };
        if path.parent() == Some(Path::new("sites-available"))
            && barbican_admin::sites::managed_section(source)?.is_some()
        {
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| invalid("invalid site name"))?;
            sites.insert(
                name.to_owned(),
                crate::sites::Endpoint::snapshot(path, source).map_err(invalid)?,
            );
        }
        paths.push(path.to_string_lossy().into_owned());
        Ok(())
    })?;
    for name in links {
        if let std::collections::btree_map::Entry::Vacant(slot) = sites.entry(name) {
            let path = Path::new("sites-available").join(format!("{}.conf", slot.key()));
            let (bytes, _) = barbican_admin::sites::configuration(&opts.prefix, slot.key())?;
            slot.insert(crate::sites::Endpoint::snapshot(&path, &bytes)?);
        }
    }
    let intent = if record.version == 3 && record.status != Status::RolledBack {
        journal.permission_intent(&req.id)?
    } else {
        Vec::new()
    };
    for change in &intent {
        super::check_permission_custody(&opts.prefix, change, None)?;
    }
    let status = if record.status == Status::RolledBack {
        "unchanged"
    } else if req.dry {
        if record.status == Status::Reverting {
            "would_recover_commit"
        } else {
            "would_restore"
        }
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (peer, uid) = rollback_peer(opts, req, &rt, record.status)?;
        for change in &intent {
            super::check_permission_custody(&opts.prefix, change, Some(uid))?;
        }
        let affected: Vec<_> = profiles.into_values().collect();
        if affected.is_empty() && sites.is_empty() {
            return Err("no managed certificate endpoint for the rollback health check".into());
        }
        journal
            .rollback(&req.id, || {
                if sites.is_empty() {
                    return verify::generation(&rt, opts, &req.socket, &peer.instance, &affected)
                        .map_err(invalid);
                }
                crate::sites::protected_config(opts, &req.state, None).map_err(invalid)?;
                let config =
                    verify::reload(&rt, opts, &req.socket, &peer.instance).map_err(invalid)?;
                for profile in &affected {
                    if sites.contains_key(&profile.names[0])
                        && !Stored::for_name(&opts.prefix, &profile.names[0])
                            .map_err(invalid)?
                            .profile
                            .try_exists()?
                    {
                        continue; // This transaction removed the site and its certificate together.
                    }
                    verify::probe(&rt, &config, &opts.prefix, profile).map_err(invalid)?;
                }
                for (name, snapshot) in &sites {
                    check_site(opts, &rt, &config, name, snapshot).map_err(invalid)?;
                }
                Ok(())
            })?
            .status
            .label()
    };
    output(req, status, &paths)
}

fn output(req: &Request, status: &str, paths: &[String]) -> Result<()> {
    if req.json {
        println!(
            "{}",
            serde_json::to_string(
                &json!({"id":req.id,"action":status,"dry_run":req.dry,"paths":paths})
            )?
        );
    } else {
        println!("{}  {status}", req.id);
        for path in paths {
            println!("  {path}");
        }
    }
    Ok(())
}
