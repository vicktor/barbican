//! Native ACME certificate operations and journaled local deployment.
mod args;
pub(crate) mod rollback;
pub(super) mod schedule;
mod site;
pub(crate) use site::new_site_certificate;
mod store;
pub(crate) mod verify;
use crate::options::Options;
pub(crate) use args::Command;
use args::Op;
use barbican_acme::{Certificate, certbot, profile::Profile};
use barbican_admin::{Change, Desired, ExpectedFile, Journal};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use store::{FOLDER, Stored};
use tokio::runtime::Runtime;
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub(crate) fn administration_paths() -> (PathBuf, PathBuf) {
    let defaults = Command::new(Op::Issue);
    (defaults.state, defaults.socket)
}

/// Preflight a site-owned HTTP-01 profile before the first configuration change.
pub(crate) fn site_profile(prefix: &Path, cmd: &Command, existing: bool) -> Result<()> {
    let profile = cmd.profile();
    profile.validate()?;
    store::directory(prefix, false)?;
    let files = Stored::for_name(prefix, &profile.names[0])?;
    let installed = files.load()?;
    if existing {
        let mut expected = profile;
        expected.native = true;
        if installed.as_ref() != Some(&expected)
            || files.key_contents()?.is_none()
            || store::contents(&files.cert, false)?.is_none()
        {
            return Err(
                "site certificate or renewal profile differs from the requested installation"
                    .into(),
            );
        }
    } else if installed.is_some()
        || files.key_contents()?.is_some()
        || store::contents(&files.cert, false)?.is_some()
    {
        return Err("new site requires unused managed certificate paths".into());
    }
    Ok(())
}

pub(crate) fn issue_for_site(rt: &Runtime, opts: &Options, cmd: &Command) -> Result<Vec<Change>> {
    site_profile(&opts.prefix, cmd, false)?;
    let files = Stored::for_name(&opts.prefix, &cmd.names[0])?;
    let mut deployment = Deployment {
        profile: cmd.profile(),
        files,
        cert: None,
        edit: None,
        event: "unchanged",
        previous: Prior::new(),
        next: None,
    };
    prepare(rt, cmd, &mut deployment, None)?;
    let doc = crate::load_config(opts)?;
    let (changes, _) = changes(&opts.prefix, &doc, std::slice::from_mut(&mut deployment))?;
    store::directory(&opts.prefix, true)?;
    Ok(changes)
}

struct Deployment {
    profile: Profile,
    files: Stored,
    cert: Option<Certificate>,
    edit: Option<site::Edit>,
    event: &'static str,
    previous: Prior,
    next: Option<i64>,
}

pub(crate) fn protect_root(root: &Path, paths: &[&Path]) -> Result<()> {
    let root = root.canonicalize()?;
    for path in paths {
        let canonical = if path.try_exists()? {
            path.canonicalize()?
        } else {
            path.parent()
                .ok_or("missing private directory parent")?
                .canonicalize()?
                .join(path.file_name().ok_or("missing private directory name")?)
        };
        if canonical.starts_with(&root) || root.starts_with(&canonical) {
            return Err("keep private administration state, configuration and certificates outside every document root and alias".into());
        }
    }
    Ok(())
}

pub(crate) fn outside_content(
    config: &barbican_config::StaticConfig,
    paths: &[&Path],
) -> Result<()> {
    for root in config
        .files()
        .iter()
        .filter_map(|files| files.root.as_deref())
    {
        protect_root(root, paths)?;
    }
    Ok(())
}

pub(super) fn run(opts: &Options, cmd: &Command) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let report = execute(&rt, opts, cmd)?;
    output(cmd, report)
}

fn execute(rt: &Runtime, opts: &Options, cmd: &Command) -> Result<Vec<Value>> {
    if cmd.all && cmd.op == Op::Renew {
        let mut report = Vec::new();
        let mut errors = Vec::new();
        for p in profiles(&opts.prefix, cmd)? {
            let mut one = cmd.clone();
            one.names = vec![p.names[0].clone()];
            one.all = false;
            match execute_one(rt, opts, &one) {
                Ok(rows) => report.extend(rows),
                Err(e) => errors.push(format!("{}: {e}", p.names[0])),
            }
        }
        if !errors.is_empty() {
            return Err(errors.join(", ").into());
        }
        return Ok(report);
    }
    execute_one(rt, opts, cmd)
}

fn lock_journal(state: &Path, prefix: &Path) -> Result<Journal> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match Journal::open(state, prefix) {
            Err(barbican_admin::Error::Io(error))
                if error.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            result => return Ok(result?),
        }
    }
}

fn owns_schedule(trigger: args::Trigger, live: &barbican_control::rpc::Reply) -> bool {
    match trigger {
        args::Trigger::Manual => true,
        args::Trigger::Timer => !live.auto_renew,
        args::Trigger::Daemon => live.auto_renew && live.pid == std::process::id(),
    }
}

/// Resolve the renewal policy only for a certificate in the managed store.
pub(crate) fn inventory_policy(prefix: &Path, certificate: &Path) -> Result<Option<Profile>> {
    if certificate.parent() != Some(prefix.join(FOLDER).as_path()) {
        return Ok(None);
    }
    let Some(label) = certificate
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_suffix(".fullchain.pem"))
    else {
        return Ok(None);
    };
    store::directory(prefix, false)?;
    Stored::for_name(prefix, label)?.load()
}

/// Identify an exact native chain/key pair and the account that owns its private store.
pub(crate) fn key_custodian(prefix: &Path, certificate: &Path, key: &Path) -> Result<Option<u32>> {
    use std::os::unix::fs::MetadataExt;
    let folder = prefix.join(FOLDER);
    if certificate.parent() != Some(&folder) {
        return Ok(None);
    }
    let Some(label) = certificate
        .file_name()
        .and_then(|v| v.to_str())
        .and_then(|v| v.strip_suffix(".fullchain.pem"))
    else {
        return Ok(None);
    };
    let files = Stored::for_name(prefix, label)?;
    if files.key != key || files.cert != certificate {
        return Ok(None);
    }
    let m = fs::symlink_metadata(&folder)?;
    if !m.is_dir() || m.mode() & 0o7777 != 0o700 {
        return Err("native certificate custody requires a private store directory".into());
    }
    Ok(files.load_for_owner(m.uid())?.map(|_| m.uid()))
}

pub(crate) fn check_permission_custody(
    prefix: &Path,
    change: &barbican_admin::PermissionChange,
    daemon_uid: Option<u32>,
) -> Result<()> {
    let Some(expected) = change.service_uid() else {
        return Ok(());
    };
    let label = change
        .path()
        .file_name()
        .and_then(|v| v.to_str())
        .and_then(|v| v.strip_suffix(".key.pem"))
        .ok_or("invalid managed key path in permission history")?;
    let files = Stored::for_name(prefix, label)?;
    if daemon_uid.is_some_and(|uid| uid != expected)
        || key_custodian(prefix, &files.cert, change.path())? != Some(expected)
    {
        return Err("managed key custody differs from the permission transaction".into());
    }
    Ok(())
}

pub(crate) fn require_service_account(uid: u32) -> Result<()> {
    if rustix::process::geteuid().as_raw() != uid {
        return Err("run certificate deployment as the daemon's service account".into());
    }
    Ok(())
}

fn prior_files(files: &Stored) -> Result<Prior> {
    let mut previous = Prior::new();
    for (path, private) in [(&files.cert, false), (&files.profile, true)] {
        previous.insert(path.to_owned(), store::contents(path, private)?);
    }
    previous.insert(files.key.clone(), files.key_contents()?);
    Ok(previous)
}

fn execute_one(rt: &Runtime, opts: &Options, cmd: &Command) -> Result<Vec<Value>> {
    let doc = crate::load_config(opts)?;
    let config = barbican_config::compile_static(&doc.directives, &opts.prefix)?;
    let prefix = &opts.prefix;
    outside_content(&config, &[&prefix.join(FOLDER), &cmd.state])?;
    store::directory(prefix, false)?;
    let offline = if !cmd.dry
        && cmd.op == Op::Issue
        && matches!(fs::symlink_metadata(&cmd.socket), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        if rustix::process::geteuid().is_root() {
            return Err("run offline certificate issuance as the service account".into());
        }
        Some(barbican_control::lock_inactive(&config.pid_path)?)
    } else {
        None
    };
    let instance = if cmd.dry || offline.is_some() {
        None
    } else {
        let (live, uid) = verify::daemon_with_uid(rt, &cmd.socket, &config)?;
        require_service_account(uid)?;
        if !owns_schedule(cmd.trigger, &live) {
            return Ok(vec![
                json!({"action":"other_scheduler","name":cmd.names.first()}),
            ]);
        }
        Some(live.instance)
    };
    let mut journal = if cmd.dry {
        None
    } else {
        Some(lock_journal(&cmd.state, prefix)?)
    };
    if let Some(j) = &journal {
        j.ensure_ready()?;
        if cmd.trigger != args::Trigger::Manual
            && !owns_schedule(cmd.trigger, &verify::daemon(rt, &cmd.socket, &config)?)
        {
            return Ok(vec![
                json!({"action":"other_scheduler","name":cmd.names.first()}),
            ]);
        }
    }
    let mut work = plan_deployments(rt, opts, cmd, &doc, &config, offline.is_some())?;
    let (changes, old) = changes(prefix, &doc, &mut work)?;
    let mut report:Vec<Value>=work.iter().map(|w|json!({"name":w.profile.names[0],"action":w.event,"config_diff":w.edit.as_ref().map(|e|&e.diff),"next_check":w.next})).collect();
    if let Some(journal) = &mut journal
        && !changes.is_empty()
    {
        store::directory(prefix, true)?;
        let expected: Vec<_> = old
            .iter()
            .map(|(p, old)| ExpectedFile {
                path: p,
                file: old.as_ref().map(|(b, m)| (b.as_slice(), *m)),
            })
            .collect();
        let affected: Vec<_> = work
            .iter()
            .filter(|w| w.event != "unchanged")
            .map(|w| w.profile.clone())
            .collect();
        let record = journal.apply_checked(&changes, &expected, || {
            let result = if let Some(instance) = &instance {
                verify::generation(rt, opts, &cmd.socket, instance, &affected)
            } else if offline.is_some() {
                verify::validate(opts).and_then(|()| {
                    affected
                        .iter()
                        .try_for_each(|profile| verify::offline(opts, profile))
                })
            } else {
                Err("missing deployment verifier".into())
            };
            result.map_err(|e| barbican_admin::Error::Io(std::io::Error::other(e.to_string())))
        })?;
        drop(offline);
        if let Some(record) = record {
            deploy_hooks(&work, &record.id)?;
            for row in &mut report {
                row["transaction"] = json!(record.id);
            }
        }
    }
    Ok(report)
}

fn plan_deployments(
    rt: &Runtime,
    opts: &Options,
    cmd: &Command,
    doc: &barbican_config::LoadedConfig,
    config: &barbican_config::StaticConfig,
    offline: bool,
) -> Result<Vec<Deployment>> {
    let prefix = &opts.prefix;
    let mut work = Vec::new();
    let mut pending = BTreeSet::new();
    let inputs = inputs(prefix, cmd)?;
    for (mut profile, cert) in inputs {
        if matches!(cmd.op, Op::Issue | Op::Import) && profile.email.is_none() {
            profile.email.clone_from(&config.acme.email);
        }
        profile.validate()?;
        if !pending.insert(profile.names[0].clone()) {
            return Err("multiple lineages claim one primary name".into());
        }
        let files = Stored::for_name(prefix, &profile.names[0])?;
        let edit = site::plan(prefix, doc, &profile, &files)?;
        let existing = files.load()?;
        let previous = prior_files(&files)?;
        if existing.is_some() && edit.is_some() {
            return Err(
                "managed TLS block was removed; inspect the configuration before renewing".into(),
            );
        }
        let mut item = Deployment {
            profile,
            files,
            cert,
            edit,
            event: "unchanged",
            previous,
            next: None,
        };
        if !cmd.dry && existing.is_none() {
            if offline {
                verify::validate(opts)?;
                verify::offline(opts, &item.profile)?;
            } else {
                verify::probe(rt, config, prefix, &item.profile)?;
            }
        }
        prepare(rt, cmd, &mut item, existing.as_ref())?;
        work.push(item);
    }
    Ok(work)
}

fn deploy_hooks(work: &[Deployment], id: &str) -> Result<()> {
    for w in work {
        if matches!(w.event, "issued" | "renewed" | "imported")
            && let Some(hook) = &w.profile.deploy_hook
            && !std::process::Command::new(hook)
                .env("RENEWED_DOMAINS", w.profile.names.join(" "))
                .env("BARBICAN_CERTIFICATE", &w.files.cert)
                .status()?
                .success()
        {
            return Err(
                format!("certificate transaction {id} committed; deploy hook failed").into(),
            );
        }
    }
    Ok(())
}

fn output(cmd: &Command, report: Vec<Value>) -> Result<()> {
    if cmd.json {
        println!(
            "{}",
            serde_json::to_string(&json!({"dry_run":cmd.dry,"certificates":report}))?
        );
    } else if report.is_empty() {
        println!("No managed certificates.");
    } else {
        for row in report {
            println!(
                "{}  {}",
                row["name"].as_str().unwrap_or_default(),
                row["action"].as_str().unwrap_or_default()
            );
            if cmd.dry
                && let Some(diff) = row["config_diff"].as_str()
            {
                println!("{diff}");
            }
        }
    }
    Ok(())
}

fn inputs(prefix: &Path, cmd: &Command) -> Result<Vec<(Profile, Option<Certificate>)>> {
    Ok(match cmd.op {
        Op::Import => {
            let mut list = Vec::new();
            for entry in certbot::read_lineages(
                cmd.source
                    .as_deref()
                    .ok_or("missing Certbot installation")?,
                Some(&cmd.challenge),
            )? {
                let mut p = entry.profile;
                if cmd.import_ca.as_ref().is_some_and(|ca| ca != &p.directory) {
                    return Err("Certbot lineage uses a different CA from --ca; import a single issuer at a time".into());
                }
                p.eab.clone_from(&cmd.eab);
                p.trust.clone_from(&cmd.trust);
                p.deploy_hook.clone_from(&cmd.hook);
                if let Some(port) = cmd.https_port {
                    p.https_port = port;
                }
                if let Some(health) = &cmd.health {
                    p.health_path.clone_from(health);
                }
                list.push((p, Some(entry.certificate)));
            }
            if list.is_empty() {
                return Err("no Certbot renewal lineages found".into());
            }
            list
        }
        Op::Issue => vec![(cmd.profile(), None)],
        Op::Renew | Op::Revoke => profiles(prefix, cmd)?
            .into_iter()
            .map(|p| (p, None))
            .collect(),
    })
}

fn profiles(prefix: &Path, cmd: &Command) -> Result<Vec<Profile>> {
    if !cmd.all {
        let files = Stored::for_name(prefix, &cmd.names[0])?;
        return Ok(vec![
            files.load()?.ok_or("unknown managed certificate name")?,
        ]);
    }
    if !store::directory(prefix, false)? {
        return Ok(Vec::new());
    }
    let mut list = Vec::new();
    for entry in fs::read_dir(prefix.join(FOLDER))? {
        let p = entry?.path();
        if p.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let name = p
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid profile filename")?;
        let f = Stored::for_name(prefix, name)?;
        list.push(f.load()?.ok_or("missing profile")?);
        if list.len() > 1024 {
            return Err("too many managed certificates".into());
        }
    }
    list.sort_by(|a, b| a.names[0].cmp(&b.names[0]));
    Ok(list)
}

fn prepare(
    rt: &Runtime,
    cmd: &Command,
    w: &mut Deployment,
    existing: Option<&Profile>,
) -> Result<()> {
    if existing.is_none()
        && (w.files.key_contents()?.is_some() || store::contents(&w.files.cert, false)?.is_some())
    {
        return Err("unmanaged certificate files already exist at the destination".into());
    }
    if let Some(old) = existing {
        let mut intended = w.profile.clone();
        intended.native = old.native;
        if matches!(cmd.op, Op::Import | Op::Issue) {
            if &intended != old {
                return Err("existing renewal profile differs from requested settings".into());
            }
            if old.revoked {
                return Err("existing profile is revoked".into());
            }
            let chain =
                store::contents(&w.files.cert, false)?.ok_or("missing managed certificate")?;
            if !old.native
                && let Some(source) = &w.cert
                && source.chain.as_bytes() != chain.0.as_slice()
            {
                return Err("import source changed since the previous import".into());
            }
            w.files.key_contents()?.ok_or("missing managed key")?;
            w.cert = None;
            return Ok(());
        }
    }
    if cmd.op == Op::Import {
        w.event = "imported";
        return Ok(());
    }
    if w.profile.revoked {
        return Ok(());
    }
    w.event = match cmd.op {
        Op::Issue => "issued",
        Op::Renew => "renewed",
        Op::Revoke => "revoked",
        Op::Import => unreachable!(),
    };
    if cmd.dry {
        w.event = match cmd.op {
            Op::Issue => "would_issue",
            Op::Renew if cmd.force => "would_renew",
            Op::Renew => "would_check_renewal",
            Op::Revoke => "would_revoke",
            Op::Import => unreachable!(),
        };
        return Ok(());
    }
    let old = if existing.is_some() {
        Some(
            store::contents(&w.files.cert, false)?
                .ok_or("missing managed certificate")?
                .0,
        )
    } else {
        None
    };
    let chain = old.as_ref().map(|b| std::str::from_utf8(b)).transpose()?;
    if cmd.op == Op::Renew && !cmd.force {
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        let (due, next) = rt.block_on(barbican_acme::next_check(
            &cmd.state,
            &w.profile,
            chain.ok_or("missing managed leaf")?,
            now,
        ))?;
        if !due {
            w.next = Some(next);
            w.event = "unchanged";
            return Ok(());
        }
    }
    let account = rt.block_on(w.profile.account(&cmd.state))?;
    if let Some(email) = &w.profile.email
        && cmd.op == Op::Issue
    {
        rt.block_on(account.update_contacts(&[&format!("mailto:{email}")]))
            .map_err(|_| "ACME contact update failed")?;
    }
    if cmd.op == Op::Revoke {
        rt.block_on(barbican_acme::revoke(
            &account,
            chain.ok_or("missing managed leaf")?,
            cmd.reason.clone(),
        ))?;
        w.profile.revoked = true;
        return Ok(());
    }
    w.cert = Some(rt.block_on(w.profile.obtain(&account, &cmd.socket, chain))?);
    w.profile.native = true;
    Ok(())
}

type Prior = BTreeMap<PathBuf, Option<(Zeroizing<Vec<u8>>, u32)>>;
fn changes(
    prefix: &Path,
    doc: &barbican_config::LoadedConfig,
    work: &mut [Deployment],
) -> Result<(Vec<Change>, Prior)> {
    let mut pending = Vec::new();
    let mut prior = Prior::new();
    let mut edits: BTreeMap<&Path, Vec<&site::Edit>> = BTreeMap::new();
    let mut add = |path: &Path, bytes: Zeroizing<Vec<u8>>, mode: u32, before| {
        let rel = path.strip_prefix(prefix)?.to_owned();
        if prior.insert(rel.clone(), before).is_some() {
            return Err("duplicate managed path".into());
        }
        pending.push(Change {
            path: rel,
            desired: Desired::File { bytes, mode },
        });
        Ok(()) as Result<()>
    };
    for w in work {
        if w.event == "unchanged" {
            continue;
        }
        if let Some(e) = &w.edit {
            edits.entry(&e.file).or_default().push(e);
        }
        if let Some(cert) = &w.cert {
            add(
                &w.files.cert,
                cert.chain.as_bytes().to_vec().into(),
                0o644,
                w.previous.remove(&w.files.cert).flatten(),
            )?;
            add(
                &w.files.key,
                cert.key.as_bytes().to_vec().into(),
                0o600,
                w.previous.remove(&w.files.key).flatten(),
            )?;
        }
        add(
            &w.files.profile,
            serde_json::to_vec_pretty(&w.profile)?.into(),
            0o600,
            w.previous.remove(&w.files.profile).flatten(),
        )?;
    }
    for (file, mut patches) in edits {
        let (bytes, mode) =
            store::contents(file, false)?.ok_or("missing editable server configuration")?;
        for patch in &patches {
            if site::edit_path(prefix, &patch.source)? != file
                || !doc.sources.iter().any(|s| {
                    s.path.as_path() == patch.source && s.bytes.as_ref() == bytes.as_slice()
                })
            {
                return Err("server configuration changed during planning".into());
            }
        }
        let mut after = bytes.clone();
        patches.sort_by_key(|e| std::cmp::Reverse(e.offset));
        if patches.windows(2).any(|p| p[0].offset == p[1].offset) {
            return Err("multiple profiles select one server block".into());
        }
        for e in patches {
            after.splice(e.offset..e.offset, e.text.bytes());
        }
        add(file, after, mode, Some((bytes, mode)))?;
    }
    Ok((pending, prior))
}
