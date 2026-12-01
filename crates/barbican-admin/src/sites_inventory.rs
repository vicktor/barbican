//! Inspect ordinary site files and their enable links through pinned directories.
use crate::{DIRECTORY, Error, image, sites};
use rustix::fs::{AtFlags, Dir, FileType, Mode, open, openat, readlinkat, statat};
use std::{collections::BTreeSet, fs::File, os::unix::fs::MetadataExt, path::Path};

/// Public status of a virtual host in the sites-available layout.
#[derive(serde::Serialize)]
pub struct Site {
    /// Canonical site filename without its extension.
    pub name: String,
    /// The standard relative enable link exists.
    pub enabled: bool,
    /// The site file has a versioned Barbican site block.
    pub managed: bool,
}

fn directory(parent: &File, name: &str) -> Result<Option<File>, Error> {
    match openat(parent, name, DIRECTORY, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => Ok(None),
        other => {
            let dir = File::from(other?);
            image::trusted(&dir)?;
            Ok(Some(dir))
        }
    }
}

fn filenames(dir: &File, out: &mut BTreeSet<String>) -> Result<(), Error> {
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let Some(stem) = entry.file_name().to_bytes().strip_suffix(b".conf") else {
            continue;
        };
        let name =
            std::str::from_utf8(stem).map_err(|_| Error::Invalid("invalid site filename"))?;
        if sites::name(name)? != name {
            return Err(Error::Invalid("use canonical lowercase site filenames"));
        }
        out.insert(name.to_owned());
        if out.len() > crate::MAX_RECORDS {
            return Err(Error::Invalid("site inventory exceeds its limit"));
        }
    }
    Ok(())
}

pub(crate) fn enabled(dir: Option<&File>, filename: &str) -> Result<bool, Error> {
    let Some(dir) = dir else { return Ok(false) };
    let stat = match statat(dir, filename, AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        result => result?,
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::Symlink
        || readlinkat(dir, filename, Vec::new())?.to_bytes()
            != format!("../sites-available/{filename}").as_bytes()
    {
        return Err(Error::Invalid(
            "expected a same-name relative site enable link",
        ));
    }
    Ok(true)
}

/// List configured site files, or inspect a single canonical name.
/// Inspection does not require the control socket or journal.
///
/// # Errors
/// Returns an error for inconsistent links, unsafe files, or excessive input.
pub fn inventory(prefix: &Path, selected: Option<&str>) -> Result<Vec<Site>, Error> {
    let root = File::from(open(prefix, DIRECTORY, Mode::empty())?);
    image::trusted(&root)?;
    let available = directory(&root, "sites-available")?;
    let links = directory(&root, "sites-enabled")?;
    let mut names = BTreeSet::new();
    if let Some(selected) = selected {
        names.insert(sites::name(selected)?);
    } else {
        for dir in [available.as_ref(), links.as_ref()].into_iter().flatten() {
            filenames(dir, &mut names)?;
        }
    }
    let mut rows = Vec::new();
    let mut budget = 64 * 1024 * 1024;
    for name in names {
        let filename = format!("{name}.conf");
        let dir = available
            .as_ref()
            .ok_or(Error::Invalid("missing site configuration directory"))?;
        let file = File::from(openat(
            dir,
            filename.as_str(),
            image::FILE | rustix::fs::OFlags::RDONLY,
            Mode::empty(),
        )?);
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(Error::Invalid("expected an ordinary single-link site file"));
        }
        let bytes = image::bounded(&file, image::MAX_FILE.min(budget))?;
        budget -= bytes.len();
        rows.push(Site {
            name,
            enabled: enabled(links.as_ref(), &filename)?,
            managed: sites::managed_section(&bytes)?.is_some(),
        });
    }
    Ok(rows)
}

/// Read the protected ordinary configuration file for a site operation.
///
/// # Errors
/// Returns an error for untrusted directories, links, special files, or oversize content.
pub fn configuration(
    prefix: &Path,
    site: &str,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, u32), Error> {
    let root = File::from(open(prefix, DIRECTORY, Mode::empty())?);
    image::trusted(&root)?;
    let relative = Path::new("sites-available").join(format!("{}.conf", sites::name(site)?));
    let meta = root.metadata()?;
    let (stamp, bytes) =
        image::Target::open(&root, &relative, (meta.dev(), meta.ino()))?.capture()?;
    match stamp {
        image::Stamp::File { uid, mode, .. }
            if (uid == 0 || uid == rustix::process::geteuid().as_raw()) && mode & 0o022 == 0 =>
        {
            Ok((bytes, mode))
        }
        _ => Err(Error::Invalid(
            "expected a protected ordinary site configuration",
        )),
    }
}
