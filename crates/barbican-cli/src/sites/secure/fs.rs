//! Plan directory mode changes and associate them with their private journal entry.
use super::{Measure, block_ranges};
use crate::{
    options::Options,
    sites::{ChangeSite, Result, change::Operation},
};
use barbican_admin::{Journal, PermissionChange};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(in crate::sites) struct Transaction<'a> {
    pub id: String,
    journal: Option<&'a Journal>,
    pub permissions: Vec<PermissionChange>,
}

impl<'a> Transaction<'a> {
    pub(in crate::sites) fn new(req: &ChangeSite, journal: Option<&'a Journal>) -> Result<Self> {
        let id = if req.dry {
            "tx-00000000000000000000000000000000".to_owned()
        } else if matches!(
            req.operation,
            Operation::Secure(Measure::Fs) | Operation::Undo(Measure::Fs) | Operation::UndoAll
        ) {
            Journal::new_id()?
        } else {
            String::new()
        };
        Ok(Self {
            id,
            journal,
            permissions: Vec::new(),
        })
    }

    pub(in crate::sites) fn plan(
        &mut self,
        req: &ChangeSite,
        opts: &Options,
        path: &Path,
        original: &[u8],
        name: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let applying = req.operation == Operation::Secure(Measure::Fs);
        let mut marker = None;
        let ranges = block_ranges(path, original, "fs", |content| {
            let id = std::str::from_utf8(content)?
                .strip_prefix("# permission history ")
                .and_then(|v| v.strip_suffix('\n'))
                .ok_or("altered filesystem history reference")?;
            if !id
                .strip_prefix("tx-")
                .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                || marker.replace(id.to_owned()).is_some()
            {
                return Err("invalid or duplicate filesystem marker".into());
            }
            Ok(())
        })?;
        let mut bytes = Zeroizing::new(original.to_vec());
        if let Some(id) = marker {
            let owned;
            let journal = if let Some(j) = self.journal {
                j
            } else {
                owned = Journal::open_existing(&req.state, &opts.prefix)?;
                &owned
            };
            let changes = journal.site_permissions(&id, name)?;
            let (selected, others) = site_roots(req, opts, path, original, name)?;
            if applying && !directory_changes(name, selected)?.is_empty() {
                return Err("site has new directory permissions to manage; undo fs then reapply to review the complete set".into());
            }
            if !applying {
                check_neighbors(opts, name, others, &changes)?;
                self.permissions
                    .extend(changes.iter().map(PermissionChange::reversed));
                for range in ranges.into_iter().rev() {
                    bytes.drain(range);
                }
            }
        } else if applying {
            let (selected, others) = site_roots(req, opts, path, original, name)?;
            let changes = directory_changes(name, selected)?;
            if !changes.is_empty() {
                check_neighbors(opts, name, others, &changes)?;
                self.permissions.extend(changes);
                // Place the comment outside all server blocks, within the managed site section.
                bytes.extend(format!("\n# barbican:begin secure fs v1\n# permission history {}\n# barbican:end secure fs\n", self.id).bytes());
            }
        }
        Ok(bytes)
    }
}

fn site_roots(
    req: &ChangeSite,
    opts: &Options,
    path: &Path,
    original: &[u8],
    name: &str,
) -> Result<(BTreeSet<PathBuf>, BTreeSet<PathBuf>)> {
    let link = opts
        .prefix
        .join("sites-enabled")
        .join(format!("{name}.conf"));
    let doc = crate::sites::edit::candidate_document(opts, path, original, &link)?;
    let config = crate::sites::protect_document(&doc, opts, &req.state, None)?;
    let mut selected = BTreeSet::new();
    let mut others = BTreeSet::new();
    config.visit_content_roots(|source, root| {
        let roots = if source == path {
            &mut selected
        } else {
            &mut others
        };
        roots.insert(root.components().collect::<PathBuf>());
    });
    Ok((selected, others))
}

fn directory_changes(name: &str, selected: BTreeSet<PathBuf>) -> Result<Vec<PermissionChange>> {
    let mut changes = Vec::new();
    for root in selected {
        if let Some(change) = PermissionChange::restrict(name, &root, 0o022)? {
            changes.push(change);
        }
    }
    Ok(changes)
}

fn check_neighbors(
    opts: &Options,
    name: &str,
    mut others: BTreeSet<PathBuf>,
    changes: &[PermissionChange],
) -> Result<()> {
    for site in barbican_admin::sites::inventory(&opts.prefix, None)? {
        if site.enabled || !site.managed || site.name == name {
            continue;
        }
        let filename = format!("{}.conf", site.name);
        let source = Path::new("sites-available").join(&filename);
        let link = opts.prefix.join("sites-enabled").join(&filename);
        let (bytes, _) = barbican_admin::sites::configuration(&opts.prefix, &site.name)?;
        let doc = crate::sites::edit::candidate_document(opts, &source, &bytes, &link)?;
        let cfg = barbican_config::compile_static(&doc.directives, &opts.prefix)?;
        cfg.visit_content_roots(|file, root| {
            if file == source {
                others.insert(root.to_owned());
            }
        });
    }
    let others = others
        .into_iter()
        .map(|p| p.canonicalize())
        .collect::<std::io::Result<Vec<_>>>()?;
    for change in changes {
        let own = change.path().canonicalize()?;
        if others
            .iter()
            .any(|other| own.starts_with(other) || other.starts_with(&own))
        {
            return Err(format!(
                "content directory is shared with another virtual server: {}",
                own.display()
            )
            .into());
        }
    }
    Ok(())
}
