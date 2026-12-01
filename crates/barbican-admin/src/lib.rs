//! Versioned configuration transaction history.
#![forbid(unsafe_code)]

pub mod fs_profile;
mod image;
mod journal;
mod permissions;
pub use permissions::PermissionChange;
pub mod sites;
mod sites_inventory;
pub use journal::{Change, Desired, ExpectedFile, Journal, creation_pending};

use rustix::fs::{Dir, Mode, OFlags, open, openat};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
};

const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_RECORDS: usize = 16_384;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Administrative state could not be inspected safely.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Staged creation failed after publishing its recoverable transaction ID.
    #[error("site transaction {id} ({state}): {source}")]
    SiteTransaction {
        /// Durable transaction identifier.
        id: String,
        /// Last recorded recovery outcome.
        state: &'static str,
        /// Underlying administration error.
        source: Box<Error>,
    },
    /// Operating system error without file contents.
    #[error("administration state: {0}")]
    Io(#[from] io::Error),
    /// Malformed or unknown state; contents are deliberately excluded from diagnostics.
    #[error("{0}")]
    Invalid(&'static str),
}

impl From<rustix::io::Errno> for Error {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Io(error.into())
    }
}

/// Public fields from a v1 transaction manifest. Snapshots can contain secrets.
#[derive(Serialize, Deserialize, Clone)]
pub struct Record {
    /// On-disk format version.
    pub version: u32,
    /// Unique directory name of the transaction.
    pub id: String,
    /// Last durable step.
    pub status: Status,
}

/// Durable state of a configuration transaction.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Original files and intent are durable; changes may be in progress.
    Prepared,
    /// The new configuration passed validation, reload and a health check.
    Committed,
    /// An explicit rollback is in progress. Recovery returns to the last verified commit.
    Reverting,
    /// The previous configuration was restored and checked.
    RolledBack,
}

impl Status {
    fn pending(self) -> bool {
        matches!(self, Self::Prepared | Self::Reverting)
    }

    /// Stable human-readable status label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Reverting => "reverting",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }
}

fn private(file: &File, directory: bool) -> Result<(), Error> {
    let meta = file.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file() || meta.nlink() != 1
        }
    {
        return Err(Error::Invalid("expected private, owned history entries"));
    }
    Ok(())
}

fn read_record(history: &File, name: &std::ffi::CStr) -> Result<Record, Error> {
    let id = name.to_bytes();
    if id.is_empty()
        || id.len() > 128
        || !id
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::Invalid("invalid transaction directory name"));
    }
    let entry = File::from(openat(history, name, DIRECTORY, Mode::empty())?);
    private(&entry, true)?;
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let manifest = File::from(openat(&entry, "manifest.json", flags, Mode::empty())?);
    private(&manifest, false)?;
    let mut bytes = Vec::new();
    manifest.take(MAX_MANIFEST + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err(Error::Invalid("transaction manifest exceeded 1 MiB"));
    }
    let record: Record = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Invalid("invalid transaction manifest"))?;
    if !matches!(record.version, 1..=3) {
        return Err(Error::Invalid("unsupported transaction manifest version"));
    }
    if record.id.as_bytes() != id {
        return Err(Error::Invalid(
            "transaction identifier differs from its directory",
        ));
    }
    Ok(record)
}

/// List public transaction metadata in identifier order. A fresh installation has an empty history.
///
/// # Errors
/// Returns an error on unreadable, unsafe, oversized or incompatible state.
pub fn history(state: &Path) -> Result<Vec<Record>, Error> {
    let state = match open(state, DIRECTORY, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => return Ok(Vec::new()),
        other => File::from(other?),
    };
    let history = match openat(&state, "history", DIRECTORY, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => return Ok(Vec::new()),
        other => File::from(other?),
    };
    list_dir(&history)
}

fn list_dir(history: &File) -> Result<Vec<Record>, Error> {
    private(history, true)?;
    let mut records = Vec::new();
    for entry in Dir::read_from(history)? {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        if records.len() >= MAX_RECORDS {
            return Err(Error::Invalid("history exceeds 16384 records"));
        }
        records.push(read_record(history, name)?);
    }
    records.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    Ok(records)
}

/// Write only public manifest fields.
///
/// # Errors
/// Returns an I/O error when the destination cannot be written.
pub fn write_history(records: &[Record], out: &mut impl io::Write, json: bool) -> io::Result<()> {
    if json {
        serde_json::to_writer(&mut *out, records).map_err(io::Error::other)?;
        writeln!(out)
    } else if records.is_empty() {
        writeln!(out, "No configuration transactions.")
    } else {
        for record in records {
            writeln!(out, "{} {}", record.id, record.status.label())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod journal_tests;
