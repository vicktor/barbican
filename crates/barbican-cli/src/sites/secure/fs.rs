//! Plan permission changes and associate them with their private journal entry.
use super::{Measure, block_ranges};
use crate::{
    options::Options,
    sites::{ChangeSite, Result, change::Operation},
};
use barbican_admin::{Journal, PermissionChange};
use std::{
    collections::{BTreeMap, BTreeSet},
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
            let objects = site_objects(req, opts, path, original, name)?;
            for change in &changes {
                if let Some(uid) = change.service_uid()
                    && objects.keys.get(change.path()) != Some(&uid)
                {
                    return Err("site no longer manages this ACME key".into());
                }
            }
            if applying && !objects.changes(&req.state, name)?.is_empty() {
                return Err("site has new permissions to manage; undo fs then reapply to review the complete set".into());
            }
            if !applying {
                check_neighbors(opts, name, objects.neighbors, &changes)?;
                self.permissions
                    .extend(changes.iter().map(PermissionChange::reversed));
                for range in ranges.into_iter().rev() {
                    bytes.drain(range);
                }
            }
        } else if applying {
            let objects = site_objects(req, opts, path, original, name)?;
            let changes = objects.changes(&req.state, name)?;
            if !changes.is_empty() {
                check_neighbors(opts, name, objects.neighbors, &changes)?;
                self.permissions.extend(changes);
                // Place the comment outside all server blocks, within the managed site section.
                bytes.extend(format!("\n# barbican:begin secure fs v1\n# permission history {}\n# barbican:end secure fs\n", self.id).bytes());
            }
        }
        Ok(bytes)
    }
}

#[derive(Default)]
struct SiteObjects {
    roots: BTreeSet<PathBuf>,
    document_roots: BTreeSet<PathBuf>,
    php: bool,
    keys: BTreeMap<PathBuf, u32>,
    neighbors: BTreeSet<PathBuf>,
}

fn site_objects(
    req: &ChangeSite,
    opts: &Options,
    path: &Path,
    original: &[u8],
    name: &str,
) -> Result<SiteObjects> {
    let link = opts
        .prefix
        .join("sites-enabled")
        .join(format!("{name}.conf"));
    let doc = crate::sites::edit::candidate_document(opts, path, original, &link)?;
    let config = crate::sites::protect_document(&doc, opts, &req.state, None)?;
    let mut objects = SiteObjects::default();
    config.visit_file_policies(|source, policy| {
        if source == path {
            objects.php |= policy.fastcgi.is_some();
        }
        let Some(root) = &policy.root else {
            return;
        };
        let root: PathBuf = root.components().collect();
        if source == path {
            if policy.alias.is_none() {
                objects.document_roots.insert(root.clone());
            }
            objects.roots.insert(root);
        } else {
            objects.neighbors.insert(root);
        }
    });
    let mut pairs = BTreeSet::new();
    config.visit_tls_identities(|source, id| {
        if source == path {
            pairs.insert((id.certificate.clone(), id.key.clone()));
        } else {
            objects.neighbors.insert(id.key.clone());
        }
    });
    for (cert, key) in pairs {
        if let Some(uid) = crate::managed::key_custodian(&opts.prefix, &cert, &key)? {
            objects.keys.insert(key, uid);
        } else {
            objects.neighbors.insert(key);
        }
    }
    Ok(objects)
}

impl SiteObjects {
    fn changes(&self, state: &Path, name: &str) -> Result<Vec<PermissionChange>> {
        let profile =
            barbican_admin::fs_profile::plan(state, name, &self.document_roots, self.php)?;
        let profiled = profile.is_some();
        let mut changes = profile.unwrap_or_default();
        for root in &self.roots {
            if profiled
                && self
                    .document_roots
                    .iter()
                    .any(|base| root.starts_with(base))
            {
                continue;
            }
            changes.extend(PermissionChange::restrict(name, root, 0o022)?);
        }
        for (key, &owner) in &self.keys {
            changes.extend(PermissionChange::managed_key(name, key, owner)?);
        }
        Ok(changes)
    }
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
        cfg.visit_tls_identities(|file, id| {
            if file == source {
                others.insert(id.key.clone());
            }
        });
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
                "permission target overlaps another configured root or TLS identity: {}",
                own.display()
            )
            .into());
        }
    }
    Ok(())
}
