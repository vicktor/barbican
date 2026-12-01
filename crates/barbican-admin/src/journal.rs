//! Serialize configuration transactions and recover prepared changes from exact snapshots.
use crate::{
    DIRECTORY, Error, MAX_MANIFEST, Record, Status,
    image::{self, FILE, MAX_FILE, Stamp, Target},
    private,
};
use rustix::{
    fs::{
        AtFlags, FlockOperation, Mode, OFlags, RenameFlags, flock, mkdirat, open, openat, renameat,
        renameat_with, unlinkat,
    },
    io::Errno,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{DirBuilder, File},
    io::{self, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt},
    },
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// Desired state of a single managed path.
pub enum Desired {
    /// Regular file with exact contents and Unix permissions.
    File {
        /// Bytes to install, wiped after planning.
        bytes: Zeroizing<Vec<u8>>,
        /// Unix permissions.
        mode: u32,
    },
    /// A symbolic link, including relative or non-UTF-8 targets.
    Link(PathBuf),
    /// Remove an existing file or link if present.
    Absent,
}

/// A change relative to the explicit configuration root.
pub struct Change {
    /// An entry below the root; parent components must be real directories.
    pub path: PathBuf,
    /// Proposed file state.
    pub desired: Desired,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    path: Vec<u8>,
    before: Stamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provisional: Option<Stamp>,
    after: Stamp,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    #[serde(flatten)]
    record: Record,
    root_device: u64,
    root_inode: u64,
    entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    permissions: Vec<crate::PermissionChange>,
}

impl Entry {
    fn after_snapshot(&self) -> &'static str {
        if self.provisional.is_some() {
            "final"
        } else {
            "after"
        }
    }
}

/// File state observed when a caller prepared its change.
pub struct ExpectedFile<'a> {
    /// Managed path relative to the journal root.
    pub path: &'a Path,
    /// Expected contents and mode, or absence for a new file.
    pub file: Option<(&'a [u8], u32)>,
}

/// Check a create-only plan without opening a journal or changing the filesystem.
/// An identical installation is idempotent. Partial or different installations
/// require an explicit edit or enable operation.
///
/// # Errors
/// Returns an error for an unsafe path, a conflict, or an incomplete layout.
pub fn creation_pending(prefix: &Path, changes: &[Change]) -> Result<bool, Error> {
    let root = File::from(open(prefix, DIRECTORY, Mode::empty())?);
    image::trusted(&root)?;
    let meta = root.metadata()?;
    let mut missing = 0;
    for change in changes {
        let target = Target::open(&root, &change.path, (meta.dev(), meta.ino()))?;
        let (before, _) = target.capture()?;
        if before == Stamp::Absent {
            missing += 1;
        } else if before != desired(&change.desired, &before)? {
            return Err(Error::Invalid(
                "managed destination already exists with different contents or permissions",
            ));
        }
    }
    if missing != 0 && missing != changes.len() {
        return Err(Error::Invalid(
            "site configuration and enable link do not form a complete installation",
        ));
    }
    Ok(missing != 0)
}

/// An exclusive handle on a private journal and the selected configuration root.
pub struct Journal {
    state: File,
    history: File,
    root: File,
    identity: (u64, u64),
    state_identity: (u64, u64),
}

fn new_file(dir: &File, name: &str, data: &[u8]) -> Result<(), Error> {
    let mut file = File::from(openat(
        dir,
        name,
        FILE | OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
        Mode::RUSR | Mode::WUSR,
    )?);
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

fn read_file(dir: &File, name: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let fd = File::from(openat(dir, name, FILE | OFlags::RDONLY, Mode::empty())?);
    private(&fd, false)?;
    image::bounded(&fd, max)
}

fn snapshot(
    dir: &File,
    index: usize,
    side: &str,
    stamp: &Stamp,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let Stamp::File { sha256, .. } = stamp else {
        return Ok(Zeroizing::default());
    };
    let bytes = read_file(dir, &format!("{index}.{side}"), MAX_FILE)?;
    if image::digest(&bytes) != *sha256 {
        return Err(Error::Invalid("snapshot digest mismatch"));
    }
    Ok(bytes)
}

fn private_dir(dir: &File, name: &str) -> Result<File, Error> {
    let fd = File::from(openat(dir, name, DIRECTORY, Mode::empty())?);
    private(&fd, true)?;
    Ok(fd)
}

fn identity(fd: &File) -> Result<(u64, u64), Error> {
    let m = fd.metadata()?;
    Ok((m.dev(), m.ino()))
}

fn save_manifest(dir: &File, manifest: &Manifest) -> Result<(), Error> {
    match manifest.record.status {
        Status::Committed => {
            crate::permissions::pin(&manifest.permissions, Some(true))?;
        }
        Status::RolledBack => {
            crate::permissions::pin(&manifest.permissions, Some(false))?;
        }
        Status::Prepared | Status::Reverting => {}
    }
    let data = serde_json::to_vec(manifest)
        .map_err(|_| Error::Invalid("cannot encode transaction manifest"))?;
    if data.len() as u64 > MAX_MANIFEST {
        return Err(Error::Invalid("transaction manifest exceeded 1 MiB"));
    }
    match unlinkat(dir, "manifest.pending", AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    new_file(dir, "manifest.pending", &data)?;
    renameat(dir, "manifest.pending", dir, "manifest.json")?;
    dir.sync_all()?;
    Ok(())
}

fn desired(change: &Desired, before: &Stamp) -> Result<Stamp, Error> {
    let (uid, gid) = before.owners();
    Ok(match change {
        Desired::Absent => Stamp::Absent,
        Desired::File { bytes, mode } if bytes.len() <= MAX_FILE && mode & !0o777 == 0 => {
            Stamp::File {
                uid,
                gid,
                mode: *mode,
                sha256: image::digest(bytes),
            }
        }
        Desired::Link(path)
            if !path.as_os_str().is_empty()
                && path.as_os_str().len() <= 4096
                && !path.as_os_str().as_bytes().contains(&0) =>
        {
            Stamp::Link {
                uid,
                gid,
                mode: 0o777,
                target: path.as_os_str().as_bytes().to_vec(),
            }
        }
        _ => {
            return Err(Error::Invalid(
                "invalid desired file mode, length or link target",
            ));
        }
    })
}

fn reject_state_ancestor(root: &File, state: (u64, u64)) -> Result<(), Error> {
    let mut at = root.try_clone()?;
    loop {
        let here = identity(&at)?;
        if here == state {
            return Err(Error::Invalid(
                "cannot edit an administration state subtree",
            ));
        }
        let parent = File::from(openat(&at, "..", DIRECTORY, Mode::empty())?);
        if identity(&parent)? == here {
            return Ok(());
        }
        at = parent;
    }
}

fn discard_staging(state: &File) -> Result<(), Error> {
    const NAME: &str = ".barbican-journal-preparing";
    let dir = match openat(state, NAME, DIRECTORY, Mode::empty()) {
        Err(Errno::NOENT) => return Ok(()),
        fd => File::from(fd?),
    };
    private(&dir, true)?;
    let mut children = Vec::new();
    for file in rustix::fs::Dir::read_from(&dir)? {
        let file = file?;
        let name = file.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let text = name
            .to_str()
            .map_err(|_| Error::Invalid("unexpected journal staging entry"))?;
        let snapshot = text.split_once('.').is_some_and(|(index, side)| {
            index.parse::<u8>().is_ok_and(|n| n < 128) && matches!(side, "before" | "after")
        });
        if children.len() >= 258
            || !(snapshot || matches!(text, "manifest.pending" | "manifest.json"))
        {
            return Err(Error::Invalid("unexpected journal staging entry"));
        }
        let fd = File::from(openat(&dir, name, FILE | OFlags::RDONLY, Mode::empty())?);
        private(&fd, false)?;
        children.push(name.to_owned());
    }
    for child in children {
        unlinkat(&dir, child, AtFlags::empty())?;
    }
    unlinkat(state, NAME, AtFlags::REMOVEDIR)?;
    state.sync_all()?;
    Ok(())
}

impl Journal {
    /// Open or create the store and acquire its exclusive writer lock.
    ///
    /// # Errors
    /// Fails for unsafe paths, another active writer or inaccessible storage.
    pub fn open(state: &Path, root: &Path) -> Result<Self, Error> {
        match DirBuilder::new().mode(0o700).create(state) {
            Ok(()) => File::open(
                state
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let directory = File::from(open(state, DIRECTORY, Mode::empty())?);
        let store = Self::existing_from(directory, root, true)?;
        discard_staging(&store.state)?;
        Ok(store)
    }

    /// Lock an existing journal without creating directories or removing staging files.
    ///
    /// # Errors
    /// Fails for missing or untrusted storage and active writers.
    pub fn open_existing(state: &Path, root: &Path) -> Result<Self, Error> {
        Self::existing_from(
            File::from(open(state, DIRECTORY, Mode::empty())?),
            root,
            false,
        )
    }

    fn existing_from(state: File, root: &Path, create_history: bool) -> Result<Self, Error> {
        let root = File::from(open(root, DIRECTORY, Mode::empty())?);
        image::trusted(&root)?;
        image::trusted(&state)?;
        let state_identity = identity(&state)?;
        let root_identity = identity(&root)?;
        if state_identity == root_identity {
            return Err(Error::Invalid(
                "configuration root and state directory must differ",
            ));
        }
        reject_state_ancestor(&root, state_identity)?;
        if create_history {
            match mkdirat(&state, "history", Mode::RWXU) {
                Ok(()) => state.sync_all()?,
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let history = private_dir(&state, "history")?;
        flock(&history, FlockOperation::NonBlockingLockExclusive)?;
        crate::list_dir(&history)?;
        Ok(Self {
            state,
            history,
            root,
            identity: root_identity,
            state_identity,
        })
    }

    fn target(&self, path: &[u8]) -> Result<Target, Error> {
        Target::open(
            &self.root,
            Path::new(OsStr::from_bytes(path)),
            self.state_identity,
        )
    }

    /// Confirm under the writer lock that a new transaction can start.
    ///
    /// # Errors
    /// Fails for a full journal or an interrupted operation that needs recovery.
    pub fn ensure_ready(&self) -> Result<(), Error> {
        let previous = crate::list_dir(&self.history)?;
        if previous.len() >= crate::MAX_RECORDS || previous.iter().any(|r| r.status.pending()) {
            return Err(Error::Invalid(
                "recover pending transactions or rotate a full journal before applying changes",
            ));
        }
        Ok(())
    }

    /// Save a durable intent, install the changes and verify the resulting generation.
    /// The callback also verifies the restored configuration when recovery is needed.
    /// Returns no record for an unchanged plan.
    ///
    /// # Errors
    /// Returns an error on conflicting edits, an incomplete earlier transaction, or failed verification.
    pub fn apply(
        &mut self,
        changes: &[Change],
        verify: impl FnMut() -> Result<(), Error>,
    ) -> Result<Option<Record>, Error> {
        self.apply_checked(changes, &[], verify)
    }

    /// Apply changes only if the expected source files still match the plan.
    ///
    /// # Errors
    /// Fails before staging when a planned file was edited or replaced.
    pub fn apply_checked(
        &mut self,
        changes: &[Change],
        expected: &[ExpectedFile<'_>],
        verify: impl FnMut() -> Result<(), Error>,
    ) -> Result<Option<Record>, Error> {
        self.apply_with_links(changes, expected, &[], verify)
    }

    /// Check existing file contents and exact symlink destinations before staging.
    ///
    /// # Errors
    /// Fails for conflicting file edits, replaced links or an unsuccessful transaction.
    pub fn apply_with_links(
        &mut self,
        changes: &[Change],
        expected: &[ExpectedFile<'_>],
        links: &[(&Path, &Path)],
        mut verify: impl FnMut() -> Result<(), Error>,
    ) -> Result<Option<Record>, Error> {
        let prepared = self.prepare_transaction(changes, expected, links, 1, &[], None)?;
        self.commit_prepared(prepared, &mut verify)
    }

    /// Reserve an opaque identifier for a transaction referenced by a site marker.
    ///
    /// # Errors
    /// Returns an error if system entropy is unavailable.
    pub fn new_id() -> Result<String, Error> {
        let mut random = [0u8; 16];
        aws_lc_rs::rand::fill(&mut random)
            .map_err(|_| Error::Invalid("transaction entropy unavailable"))?;
        Ok(format!("tx-{:032x}", u128::from_be_bytes(random)))
    }

    /// Commit site files and directory metadata together under the approved v3 format.
    ///
    /// # Errors
    /// Refuses changed objects, non-private history, conflicts or an unsuccessful health check.
    pub fn apply_permissions(
        &mut self,
        id: &str,
        changes: &[Change],
        expected: &[ExpectedFile<'_>],
        permissions: &[crate::PermissionChange],
        mut verify: impl FnMut() -> Result<(), Error>,
    ) -> Result<Option<Record>, Error> {
        if permissions.is_empty()
            || id.len() != 35
            || !id
                .strip_prefix("tx-")
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Error::Invalid(
                "expected permission changes and a generated transaction identifier",
            ));
        }
        let prepared =
            self.prepare_transaction(changes, expected, &[], 3, permissions, Some(id))?;
        self.commit_prepared(prepared, &mut verify)
    }

    fn commit_prepared(
        &self,
        prepared: Option<(File, Manifest)>,
        verify: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<Option<Record>, Error> {
        let Some((dir, mut manifest)) = prepared else {
            return Ok(None);
        };
        if let Err(failure) = self.install(&dir, &manifest, true).and_then(|()| verify()) {
            if let Err(recovery) = self.restore(&dir, &mut manifest, verify) {
                return Err(Error::SiteTransaction {
                    id: manifest.record.id,
                    state: "recovery required",
                    source: Box::new(recovery),
                });
            }
            return Err(failure);
        }
        manifest.record.status = Status::Committed;
        save_manifest(&dir, &manifest).map_err(|error| Error::SiteTransaction {
            id: manifest.record.id.clone(),
            state: "check durable history",
            source: Box::new(error),
        })?;
        Ok(Some(manifest.record))
    }

    /// Return the permission targets recorded for rollback custody checks.
    ///
    /// # Errors
    /// Rejects invalid transaction IDs, manifests or configuration roots.
    pub fn permission_intent(&self, id: &str) -> Result<Vec<crate::PermissionChange>, Error> {
        Ok(self.load_transaction(id)?.1.permissions)
    }

    /// Read the committed permission intent for one previously managed site.
    ///
    /// # Errors
    /// Rejects incompatible, incomplete or unrelated transactions.
    pub fn site_permissions(
        &self,
        id: &str,
        site: &str,
    ) -> Result<Vec<crate::PermissionChange>, Error> {
        let (_, manifest) = self.load_transaction(id)?;
        let selected: Vec<_> = manifest
            .permissions
            .into_iter()
            .filter(|p| p.site() == site)
            .collect();
        if manifest.record.status != Status::Committed || selected.is_empty() {
            return Err(Error::Invalid(
                "no committed permission record for this site",
            ));
        }
        crate::permissions::pin(&selected, Some(true))?;
        Ok(selected)
    }

    fn prepare_transaction(
        &self,
        changes: &[Change],
        expected: &[ExpectedFile<'_>],
        links: &[(&Path, &Path)],
        version: u32,
        permissions: &[crate::PermissionChange],
        transaction_id: Option<&str>,
    ) -> Result<Option<(File, Manifest)>, Error> {
        crate::permissions::pin(permissions, Some(false))?;
        if changes.len() + permissions.len() > 128 {
            return Err(Error::Invalid("too many paths in one transaction"));
        }
        self.ensure_ready()?;
        let id = transaction_id.map_or_else(Self::new_id, |id| Ok(id.to_owned()))?;
        let mut manifest = Manifest {
            record: Record {
                version,
                id: id.clone(),
                status: Status::Prepared,
            },
            root_device: self.identity.0,
            root_inode: self.identity.1,
            entries: Vec::new(),
            permissions: permissions.to_vec(),
        };
        let mut paths = BTreeSet::new();
        let mut snapshots = Vec::new();
        let mut size = 0;
        for change in changes {
            let path = change.path.as_os_str().as_bytes();
            if !paths.insert(path) {
                return Err(Error::Invalid("duplicate path in transaction"));
            }
            let target = self.target(path)?;
            let (before, data) = target.capture()?;
            if let Some(check) = expected.iter().find(|e| e.path == change.path)
                && !match (&before, check.file) {
                    (Stamp::Absent, None) => true,
                    (Stamp::File { mode, .. }, Some((old, perms))) => {
                        *mode == perms && data.as_slice() == old
                    }
                    _ => false,
                }
            {
                return Err(Error::Invalid("managed file changed since planning"));
            }
            if let Some((_, dest)) = links.iter().find(|(path, _)| *path == change.path)
                && !matches!(&before, Stamp::Link {target,..} if target.as_slice()==dest.as_os_str().as_bytes())
            {
                return Err(Error::Invalid("site enable link changed since planning"));
            }
            let after = desired(&change.desired, &before)?;
            if before == after {
                continue;
            }
            let next = if let Desired::File { bytes, .. } = &change.desired {
                bytes.as_slice()
            } else {
                &[]
            };
            size += data.len() + next.len();
            if size > 32 * 1024 * 1024 {
                return Err(Error::Invalid("transaction snapshots exceed 32 MiB"));
            }
            target.stage_free(&format!(".barbican-{id}-{}", snapshots.len()))?;
            snapshots.push((data, next));
            manifest.entries.push(Entry {
                path: path.to_vec(),
                provisional: None,
                before,
                after,
            });
        }
        if manifest.entries.is_empty() && permissions.is_empty() {
            return Ok(None);
        }
        // This directory is invisible to history readers until all snapshots and intent are durable.
        let pending = ".barbican-journal-preparing";
        discard_staging(&self.state)?;
        mkdirat(&self.state, pending, Mode::RWXU)?;
        let dir = private_dir(&self.state, pending)?;
        for (i, (old, new)) in snapshots.iter().enumerate() {
            let e = &manifest.entries[i];
            if matches!(e.before, Stamp::File { .. }) {
                new_file(&dir, &format!("{i}.before"), old)?;
            }
            if matches!(e.after, Stamp::File { .. }) {
                new_file(&dir, &format!("{i}.after"), new)?;
            }
        }
        save_manifest(&dir, &manifest)?;
        renameat_with(
            &self.state,
            pending,
            &self.history,
            id.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        self.history.sync_all()?;
        self.state.sync_all()?;
        Ok(Some((dir, manifest)))
    }

    /// Create a site in two durable stages under a single exclusive writer lock.
    /// The issuer runs after the provisional files are installed and supplies the final
    /// configuration and certificate files. Verification runs after commit preparation
    /// and again after restoration when an error requires compensation.
    ///
    /// # Errors
    /// Refuses existing files, external changes, failed issuance or failed verification.
    pub fn create_staged(
        &mut self,
        initial: &[Change],
        issue: impl FnOnce() -> Result<Vec<Change>, Error>,
        mut verify: impl FnMut() -> Result<(), Error>,
    ) -> Result<Record, Error> {
        let expected = initial
            .iter()
            .map(|c| ExpectedFile {
                path: &c.path,
                file: None,
            })
            .collect::<Vec<_>>();
        let (dir, mut manifest) = self
            .prepare_transaction(initial, &expected, &[], 2, &[], None)?
            .ok_or(Error::Invalid("empty provisional creation"))?;
        let result = (|| {
            self.install(&dir, &manifest, true)?;
            let changes = issue()?;
            self.finalize_plan(&dir, &mut manifest, &changes)?;
            self.install(&dir, &manifest, true)?;
            verify()
        })();
        if let Err(failure) = result {
            // Recover from the last durable manifest, including a failure to publish its successor.
            let recovery = self
                .load_transaction(&manifest.record.id)
                .and_then(|(dir, mut durable)| self.restore(&dir, &mut durable, &mut verify));
            let (state, cause) = match recovery {
                Ok(()) => ("rolled back", failure),
                Err(error) => ("recovery required", error),
            };
            return Err(Error::SiteTransaction {
                id: manifest.record.id,
                state,
                source: Box::new(cause),
            });
        }
        manifest.record.status = Status::Committed;
        save_manifest(&dir, &manifest)?;
        Ok(manifest.record)
    }

    fn finalize_plan(
        &self,
        dir: &File,
        manifest: &mut Manifest,
        changes: &[Change],
    ) -> Result<(), Error> {
        let mut paths = BTreeSet::new();
        let mut size = 0;
        for (i, e) in manifest.entries.iter().enumerate() {
            if self.target(&e.path)?.capture()?.0 != e.after {
                return Err(Error::Invalid("provisional site changed during issuance"));
            }
            size += snapshot(dir, i, "after", &e.after)?.len();
        }
        for change in changes {
            let path = change.path.as_os_str().as_bytes();
            if !paths.insert(path) {
                return Err(Error::Invalid("duplicate final path"));
            }
            let target = self.target(path)?;
            let (current, _) = target.capture()?;
            let after = desired(&change.desired, &current)?;
            let index = manifest.entries.iter().position(|e| e.path == path);
            let (i, suffix) = if let Some(i) = index {
                let e = &mut manifest.entries[i];
                if current != e.after {
                    return Err(Error::Invalid("provisional entry changed"));
                }
                if after == current {
                    continue;
                }
                e.provisional = Some(std::mem::replace(&mut e.after, after));
                (i, "final")
            } else {
                if current != Stamp::Absent || manifest.entries.len() >= 128 {
                    return Err(Error::Invalid(
                        "final destination exists or transaction is full",
                    ));
                }
                let i = manifest.entries.len();
                target.stage_free(&format!(".barbican-{}-{i}", manifest.record.id))?;
                manifest.entries.push(Entry {
                    path: path.to_vec(),
                    before: current,
                    provisional: None,
                    after,
                });
                (i, "after")
            };
            if let Desired::File { bytes, .. } = &change.desired {
                size += bytes.len();
                if size > 32 * 1024 * 1024 {
                    return Err(Error::Invalid("transaction snapshots exceed 32 MiB"));
                }
                new_file(dir, &format!("{i}.{suffix}"), bytes)?;
            }
        }
        save_manifest(dir, manifest)
    }

    fn install(&self, dir: &File, manifest: &Manifest, forward: bool) -> Result<(), Error> {
        let permissions = crate::permissions::pin(&manifest.permissions, None)?;
        let mut plan = Vec::with_capacity(manifest.entries.len());
        let mut size = 0;
        let mut paths = BTreeSet::new();
        for (i, e) in manifest.entries.iter().enumerate() {
            e.before.validate()?;
            e.after.validate()?;
            if !paths.insert(&e.path) {
                return Err(Error::Invalid(
                    "duplicate managed path in stored transaction",
                ));
            }
            let target = self.target(&e.path)?;
            let current = target.capture()?.0;
            if current != e.before
                && current != e.after
                && !(manifest.record.status == Status::Prepared
                    && e.provisional.as_ref() == Some(&current))
            {
                return Err(Error::Invalid(
                    "managed entry differs from both recorded states",
                ));
            }
            let (wanted, suffix) = if forward {
                (&e.after, e.after_snapshot())
            } else {
                (&e.before, "before")
            };
            let bytes = snapshot(dir, i, suffix, wanted)?;
            size += bytes.len();
            if size > 32 * 1024 * 1024 {
                return Err(Error::Invalid("transaction snapshots exceed 32 MiB"));
            }
            plan.push((
                target,
                current,
                wanted,
                bytes,
                format!(".barbican-{}-{i}", manifest.record.id),
                if matches!(e.after, Stamp::Link { .. }) {
                    2_u8
                } else {
                    u8::from(e.provisional.is_some())
                },
            ));
        }
        if manifest.record.version == 2 {
            // Keep the configuration bootable after each rename. Activate the site only
            // once its certificate exists; unlink it first when restoring the old tree.
            plan.sort_by_key(|(_, _, _, _, _, order)| if forward { *order } else { 2 - order });
        }
        for permission in permissions {
            permission.install(forward)?;
        }
        for (target, current, wanted, bytes, stage, _) in plan {
            if target.capture()?.0 != current {
                return Err(Error::Invalid("managed entry changed before replacement"));
            }
            target.clear_stage(&stage)?;
            if &current != wanted {
                target.replace(wanted, &bytes, &stage)?;
            }
        }
        Ok(())
    }

    fn restore(
        &self,
        dir: &File,
        manifest: &mut Manifest,
        verify: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.install(dir, manifest, false)?;
        verify()?;
        manifest.record.status = Status::RolledBack;
        save_manifest(dir, manifest)
    }

    fn load_transaction(&self, id: &str) -> Result<(File, Manifest), Error> {
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Error::Invalid("invalid transaction identifier"));
        }
        let dir = private_dir(&self.history, id)?;
        let data = read_file(&dir, "manifest.json", 1024 * 1024)?;
        let manifest: Manifest = serde_json::from_slice(&data)
            .map_err(|_| Error::Invalid("invalid recovery manifest"))?;
        if !matches!(manifest.record.version, 1..=3)
            || (manifest.record.version == 3) == manifest.permissions.is_empty()
            || (manifest.record.version != 2
                && manifest.entries.iter().any(|e| e.provisional.is_some()))
            || manifest.record.id != id
            || self.identity != (manifest.root_device, manifest.root_inode)
            || manifest.entries.is_empty() && manifest.permissions.is_empty()
            || manifest.entries.len() + manifest.permissions.len() > 128
        {
            return Err(Error::Invalid(
                "incompatible transaction or configuration root",
            ));
        }
        Ok((dir, manifest))
    }

    /// Validate snapshots and current files without mutating state. The callback
    /// receives private snapshot bytes for inspection. Never write these to output.
    ///
    /// # Errors
    /// Refuses incompatible state, corrupt snapshots and independent changes.
    pub fn inspect_rollback(
        &self,
        id: &str,
        mut inspect: impl FnMut(&Path, &[u8], &[u8]) -> Result<(), Error>,
    ) -> Result<Record, Error> {
        let (dir, manifest) = self.load_transaction(id)?;
        let status = manifest.record.status;
        if status == Status::RolledBack {
            return Ok(manifest.record);
        }
        if status == Status::Committed
            && crate::list_dir(&self.history)?
                .iter()
                .any(|r| r.status.pending())
        {
            return Err(Error::Invalid("recover the pending transaction first"));
        }
        crate::permissions::pin(
            &manifest.permissions,
            (status == Status::Committed).then_some(true),
        )?;
        for permission in &manifest.permissions {
            inspect(permission.path(), &[], &[])?;
        }
        let mut size = 0;
        let mut paths = BTreeSet::new();
        for (i, entry) in manifest.entries.iter().enumerate() {
            entry.before.validate()?;
            entry.after.validate()?;
            if !paths.insert(&entry.path) {
                return Err(Error::Invalid("duplicate path in rollback"));
            }
            let current = self.target(&entry.path)?.capture()?.0;
            if current != entry.after
                && (status == Status::Committed
                    || (current != entry.before
                        && !(status == Status::Prepared
                            && entry.provisional.as_ref() == Some(&current))))
            {
                return Err(Error::Invalid("managed entry changed after transaction"));
            }
            let before = snapshot(&dir, i, "before", &entry.before)?;
            let after = snapshot(&dir, i, entry.after_snapshot(), &entry.after)?;
            size += before.len() + after.len();
            if size > 32 * 1024 * 1024 {
                return Err(Error::Invalid("transaction snapshots exceed 32 MiB"));
            }
            inspect(Path::new(OsStr::from_bytes(&entry.path)), &before, &after)?;
        }
        Ok(manifest.record)
    }

    /// Restore a committed transaction, or recover the last verified state after interruption.
    /// An interrupted apply recovers its original files. An interrupted explicit rollback
    /// recovers its committed files; a caller can then request the rollback again.
    ///
    /// # Errors
    /// Refuses unknown versions, another root, corrupt snapshots and external edits.
    pub fn rollback(
        &mut self,
        id: &str,
        mut verify: impl FnMut() -> Result<(), Error>,
    ) -> Result<Record, Error> {
        let (dir, mut manifest) = self.load_transaction(id)?;
        if manifest.record.status == Status::RolledBack {
            return Ok(manifest.record);
        }
        if manifest.record.status == Status::Prepared {
            self.restore(&dir, &mut manifest, &mut verify)?;
            return Ok(manifest.record);
        }
        let mut failure = None;
        if manifest.record.status == Status::Committed {
            crate::permissions::pin(&manifest.permissions, Some(true))?;
            let mut size = 0;
            for (i, e) in manifest.entries.iter().enumerate() {
                if self.target(&e.path)?.capture()?.0 != e.after {
                    return Err(Error::Invalid("managed entry changed after commit"));
                }
                // Refuse the rollback before any changes if compensation cannot recover the commit.
                size += snapshot(&dir, i, e.after_snapshot(), &e.after)?.len();
                if size > 32 * 1024 * 1024 {
                    return Err(Error::Invalid("transaction snapshots exceed 32 MiB"));
                }
            }
            if crate::list_dir(&self.history)?
                .iter()
                .any(|r| r.status.pending())
            {
                return Err(Error::Invalid("recover the pending transaction first"));
            }
            manifest.record.status = Status::Reverting;
            save_manifest(&dir, &manifest)?;
            match self.install(&dir, &manifest, false).and_then(|()| verify()) {
                Ok(()) => {
                    manifest.record.status = Status::RolledBack;
                    save_manifest(&dir, &manifest)?;
                    return Ok(manifest.record);
                }
                Err(error) => failure = Some(error),
            }
        }
        self.install(&dir, &manifest, true)?;
        verify()?;
        manifest.record.status = Status::Committed;
        save_manifest(&dir, &manifest)?;
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(manifest.record)
    }
}
