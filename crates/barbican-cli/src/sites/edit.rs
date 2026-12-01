//! Edit a private working copy and commit it only if the original still matches.
use super::{ChangeSite, Endpoint, Options, Path, Result, sites, verify};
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

pub(super) fn run(opts: &Options, req: &ChangeSite, path: &Path) -> Result<()> {
    let name = &req.name;
    let state = &req.state;
    let socket = &req.socket;
    sites::inventory(&opts.prefix, Some(name))?;
    let (before, mode) = sites::configuration(&opts.prefix, name)?;
    let range = sites::managed_section(&before)?.ok_or("expected a managed site file")?;
    let secure = req.operation != super::change::Operation::Edit;
    let new = if secure {
        Endpoint::snapshot(path, &before)?;
        super::secure::headers(
            opts,
            path,
            name,
            &before[range.clone()],
            req.operation == super::change::Operation::UndoHeaders,
        )?
    } else {
        working_copy(&before[range.clone()])?
    };
    if new[..] == before[range.clone()] {
        return req.output("unchanged", None, "");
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
    validate_candidate(opts, path, &candidate, &link, state)?;
    let preceding = before[..range.start]
        .split_inclusive(|&b| b == b'\n')
        .count();
    let diff = preview(path, &before[range], &new, preceding)?;
    if req.dry {
        return req.output(
            if secure { req.action()? } else { "would_edit" },
            None,
            &diff,
        );
    }
    let mut journal = Journal::open(state, &opts.prefix)?;
    journal.ensure_ready()?;
    sites::inventory(&opts.prefix, Some(name))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let config = super::protected_config(opts, state, None)?;
    let peer = verify::daemon(&rt, socket, &config)?;
    let record = journal.apply_checked(
        &[Change {
            path: path.to_owned(),
            desired: Desired::File {
                bytes: candidate,
                mode,
            },
        }],
        &[ExpectedFile {
            path,
            file: Some((&before, mode)),
        }],
        || {
            (|| -> Result<()> {
                let (bytes, _) = sites::configuration(&opts.prefix, name)?;
                validate_candidate(opts, path, &bytes, &link, state)?;
                let cfg = verify::reload(&rt, opts, socket, &peer.instance)?;
                Endpoint::snapshot(path, &bytes)?.check(&rt, &cfg, opts)
            })()
            .map_err(|e| barbican_admin::Error::Io(std::io::Error::other(e.to_string())))
        },
    )?;
    req.output(
        if secure { req.action()? } else { "edited" },
        record.as_ref().map(|r| r.id.as_str()),
        &diff,
    )
}
