//! Edit a private working copy and commit it only if the original still matches.
use super::{
    ChangeSite, Endpoint, Options, Path, Result,
    change::Operation,
    secure::{Measure, fs::Transaction},
    sites, verify,
};
use barbican_admin::{Change, Desired, ExpectedFile, Journal};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::PathBuf,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

const LIMIT: u64 = 4 * 1024 * 1024;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn working_copy(original: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let editor = std::env::var_os("EDITOR")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "vi".into());
    let mut nonce = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let dir =
        std::env::temp_dir().join(format!("barbican-edit-{:032x}", u128::from_be_bytes(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let scratch = Scratch(dir);
    let path = scratch.0.join("site.conf");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?
        .write_all(original)?;
    let result = Command::new(editor)
        .arg(&path)
        .stdout(Stdio::from(std::io::stderr()))
        .status()?;
    if !result.success() {
        return Err("editor exited unsuccessfully".into());
    }
    let file = File::from(rustix::fs::open(
        &path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )?);
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.len() > LIMIT
    {
        return Err("expected an owned, bounded regular editor output file".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err("edited site exceeds size limit".into());
    }
    Ok(bytes)
}

fn preview(path: &Path, before: &[u8], after: &[u8], preceding: usize) -> Result<String> {
    use std::fmt::Write as _;
    let old: Vec<_> = std::str::from_utf8(before)?
        .split_terminator('\n')
        .collect();
    let new: Vec<_> = std::str::from_utf8(after)?.split_terminator('\n').collect();
    let start = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let end = old[start..]
        .iter()
        .rev()
        .zip(new[start..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let removed = &old[start..old.len() - end];
    let added = &new[start..new.len() - end];
    let line = preceding + start;
    let mut diff = format!(
        "--- {0}\n+++ {0}\n@@ -{1},{2} +{3},{4} @@\n",
        path.display(),
        line + usize::from(!removed.is_empty()),
        removed.len(),
        line + usize::from(!added.is_empty()),
        added.len()
    );
    for line in removed {
        writeln!(diff, "-{line}")?;
    }
    for line in added {
        writeln!(diff, "+{line}")?;
    }
    Ok(diff)
}

pub(super) fn candidate_document(
    opts: &Options,
    path: &Path,
    candidate: &[u8],
    link: &Path,
) -> Result<barbican_config::LoadedConfig> {
    let mut doc = crate::load_config(opts)?;
    let nodes = barbican_config::expand_fragment(path, candidate, &opts.prefix.join(&opts.config))?;
    let children = doc
        .directives
        .iter_mut()
        .find(|d| d.name.value == b"http")
        .and_then(|d| d.children.as_mut())
        .ok_or("missing http block")?;
    if let Some(idx) = children.iter().position(|d| d.span.file.as_path() == link) {
        children.retain(|d| d.span.file.as_path() != link);
        children.splice(idx..idx, nodes.directives);
    } else {
        children.extend(nodes.directives);
    }
    doc.sources.extend(nodes.sources);
    Ok(doc)
}

fn validate_candidate(
    opts: &Options,
    path: &Path,
    candidate: &[u8],
    link: &Path,
    state: &Path,
) -> Result<()> {
    Endpoint::snapshot(path, candidate)?;
    let doc = candidate_document(opts, path, candidate, link)?;
    let config = super::protect_document(&doc, opts, state, None)?;
    barbican_http::check_tls(&config)?;
    Ok(())
}

struct Plan {
    name: String,
    path: PathBuf,
    before: Zeroizing<Vec<u8>>,
    mode: u32,
    after: Zeroizing<Vec<u8>>,
    diff: String,
}

fn plan(
    opts: &Options,
    req: &ChangeSite,
    name: &str,
    path: &Path,
    txn: &mut Transaction<'_>,
) -> Result<Option<Plan>> {
    let (before, mode) = sites::configuration(&opts.prefix, name)?;
    let range = sites::managed_section(&before)?.ok_or("expected a managed site file")?;
    let secure = req.operation != super::change::Operation::Edit;
    let first = txn.permissions.len();
    let new = if secure {
        Endpoint::snapshot(path, &before)?;
        let original = &before[range.clone()];
        match req.operation {
            Operation::Secure => {
                let mut bytes = Zeroizing::new(original.to_vec());
                for &measure in &req.measures {
                    bytes = if measure == Measure::Fs {
                        txn.plan(req, opts, path, &bytes, name)?
                    } else {
                        super::secure::apply(
                            opts,
                            path,
                            &bytes,
                            &req.settings,
                            name,
                            measure,
                            false,
                        )?
                    };
                }
                bytes
            }
            Operation::Undo(Measure::Fs) => txn.plan(req, opts, path, original, name)?,
            Operation::UndoAll => {
                let clean = txn.plan(req, opts, path, original, name)?;
                super::secure::undo_all(path, &clean)?
            }
            Operation::Undo(measure) => {
                super::secure::apply(opts, path, original, &req.settings, name, measure, true)?
            }
            _ => return Err("expected a managed security operation".into()),
        }
    } else {
        working_copy(&before[range.clone()])?
    };
    if new[..] == before[range.clone()] {
        return Ok(None);
    }
    if !new.ends_with(b"\n") {
        return Err("edited block must end with a newline".into());
    }
    let mut candidate = Zeroizing::new(before.to_vec());
    candidate.splice(range.clone(), new.iter().copied());
    sites::managed_section(&candidate)?.ok_or("missing managed site markers")?;
    let link = opts
        .prefix
        .join("sites-enabled")
        .join(format!("{name}.conf"));
    if req.measures.contains(&Measure::Tls)
        || matches!(
            req.operation,
            Operation::Undo(Measure::Tls) | Operation::UndoAll
        )
    {
        let old = candidate_document(opts, path, &before, &link)?.compile(&opts.prefix)?;
        let new = candidate_document(opts, path, &candidate, &link)?.compile(&opts.prefix)?;
        super::secure::tls::check_neighbors(&old, &new)?;
    }
    validate_candidate(opts, path, &candidate, &link, &req.state)?;
    let preceding = before[..range.start]
        .split_inclusive(|&b| b == b'\n')
        .count();
    let mut diff = preview(path, &before[range], &new, preceding)?;
    for permission in &txn.permissions[first..] {
        use std::fmt::Write as _;
        let (old_uid, new_uid) = permission.owners();
        if old_uid != new_uid {
            writeln!(
                diff,
                "uid {old_uid} -> {new_uid}  {}",
                permission.path().display()
            )?;
        }
        let (before, after) = permission.modes();
        writeln!(
            diff,
            "mode {before:04o} -> {after:04o}  {}",
            permission.path().display()
        )?;
    }
    Ok(Some(Plan {
        name: name.to_owned(),
        path: path.to_owned(),
        before,
        mode,
        after: candidate,
        diff,
    }))
}

pub(super) fn run(opts: &Options, req: &ChangeSite) -> Result<()> {
    let selected = (req.name != "--all").then_some(req.name.as_str());
    // A batch must see the same site inventory throughout planning and activation.
    let batch_journal = if selected.is_none() && !req.dry {
        let journal = Journal::open(&req.state, &opts.prefix)?;
        journal.ensure_ready()?;
        Some(journal)
    } else {
        None
    };
    let mut txn = Transaction::new(req, batch_journal.as_ref())?;
    let inventory = sites::inventory(&opts.prefix, selected)?;
    let secure = req.operation != super::change::Operation::Edit;
    let mut plans = Vec::new();
    let mut bytes = 0;
    for site in inventory {
        if selected.is_none() && !site.managed {
            continue;
        }
        let path = Path::new("sites-available").join(format!("{}.conf", site.name));
        if let Some(item) = plan(opts, req, &site.name, &path, &mut txn)? {
            bytes += item.before.len() + item.after.len();
            if plans.len() + txn.permissions.len() >= 128 || bytes > 32 * 1024 * 1024 {
                return Err("site changes exceed the single transaction limit".into());
            }
            plans.push(item);
        }
    }
    if plans.is_empty() {
        return req.output("unchanged", None, "");
    }
    let action = if secure {
        req.action()?
    } else if req.dry {
        "would_edit"
    } else {
        "edited"
    };
    let diff: String = plans.iter().map(|plan| plan.diff.as_str()).collect();
    if req.dry {
        return req.output(action, None, &diff);
    }
    let Transaction {
        id, permissions, ..
    } = txn;
    let mut journal = match batch_journal {
        Some(journal) => journal,
        None => Journal::open(&req.state, &opts.prefix)?,
    };
    journal.ensure_ready()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let config = super::protected_config(opts, &req.state, None)?;
    let (peer, uid) = verify::daemon_with_uid(&rt, &req.socket, &config)?;
    for change in &permissions {
        crate::managed::check_permission_custody(&opts.prefix, change, Some(uid))?;
    }
    let changes: Vec<_> = plans
        .iter_mut()
        .map(|p| Change {
            path: p.path.clone(),
            desired: Desired::File {
                bytes: std::mem::take(&mut p.after),
                mode: p.mode,
            },
        })
        .collect();
    let expected: Vec<_> = plans
        .iter()
        .map(|p| ExpectedFile {
            path: &p.path,
            file: Some((&p.before, p.mode)),
        })
        .collect();
    let verify = || {
        (|| -> Result<()> {
            let mut endpoints = Vec::with_capacity(plans.len());
            for p in &plans {
                sites::inventory(&opts.prefix, Some(&p.name))?;
                let (bytes, _) = sites::configuration(&opts.prefix, &p.name)?;
                let link = opts
                    .prefix
                    .join("sites-enabled")
                    .join(format!("{}.conf", p.name));
                validate_candidate(opts, &p.path, &bytes, &link, &req.state)?;
                endpoints.push(Endpoint::snapshot(&p.path, &bytes)?);
            }
            let cfg = verify::reload(&rt, opts, &req.socket, &peer.instance)?;
            for endpoint in endpoints {
                endpoint.check(&rt, &cfg, opts)?;
            }
            Ok(())
        })()
        .map_err(|e| barbican_admin::Error::Io(std::io::Error::other(e.to_string())))
    };
    let record = if permissions.is_empty() {
        journal.apply_checked(&changes, &expected, verify)?
    } else {
        journal.apply_permissions(&id, &changes, &expected, &permissions, verify)?
    };
    req.output(action, record.as_ref().map(|r| r.id.as_str()), &diff)
}
