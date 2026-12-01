//! Bounded regular-file reads below an administrator-configured document root.
#![forbid(unsafe_code)]

use rustix::{
    fs::{AtFlags, CWD, FileType, Mode, OFlags, openat, statat},
    io::Errno,
};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    ops::Range,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

/// Maximum request or expanded static path length in bytes.
pub const MAX_PATH_BYTES: usize = 8192;
const MAX_COMPONENTS: usize = 128;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const OPEN_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

/// A pinned directory handle shared by requests for one site.
#[derive(Debug)]
pub struct DocumentRoot {
    directory: File,
}

/// The contents of a regular file and its extension for MIME lookup.
#[derive(Debug)]
pub struct StaticFile {
    /// Response body, limited to one MiB in this buffered implementation.
    pub bytes: Vec<u8>,
    /// ASCII-lowercased extension of the resolved filename, including an index.
    pub extension: Option<String>,
}

/// A verified regular file pinned to the descriptor used for its metadata.
#[derive(Debug)]
pub struct OpenedFile {
    file: File,
    length: usize,
    /// Modification time in whole Unix seconds.
    pub modified_seconds: i64,
    /// Lowercase extension of the resolved file.
    pub extension: Option<String>,
}

impl OpenedFile {
    /// Length observed on open, within the static serving limit.
    #[must_use]
    pub const fn content_length(&self) -> usize {
        self.length
    }

    /// Read the complete representation using the length observed on open.
    ///
    /// The descriptor's other reads are positional, so its cursor starts at zero.
    ///
    /// # Errors
    /// Returns an I/O error if the read fails or the file shrinks.
    pub fn into_bytes(self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(self.length);
        self.file.take(self.length as u64).read_to_end(&mut bytes)?;
        if bytes.len() != self.length {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        Ok(bytes)
    }

    /// Append exactly the selected bytes from the same descriptor.
    ///
    /// # Errors
    /// Returns an error for an invalid interval, a short read or an I/O failure.
    pub fn append_range(&self, range: Range<usize>, output: &mut Vec<u8>) -> io::Result<()> {
        if range.start > range.end || range.end > self.length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid static file interval",
            ));
        }
        let start = output.len();
        let end = start
            .checked_add(range.len())
            .ok_or_else(|| io::Error::other("body size overflow"))?;
        output.resize(end, 0);
        if let Err(error) = self
            .file
            .read_exact_at(&mut output[start..], range.start as u64)
        {
            output.truncate(start);
            return Err(error);
        }
        Ok(())
    }
}

/// A path validation or document read failure.
#[derive(Debug, thiserror::Error)]
pub enum StaticError {
    /// The request path is malformed or exceeds the reader's path limits.
    #[error("invalid request path")]
    InvalidPath,
    /// Traversal, filesystem permissions or the requested file type prohibit reading.
    #[error("access forbidden")]
    Forbidden,
    /// A directory was requested without its trailing slash.
    #[error("directory requires a trailing slash")]
    Directory,
    /// The named resource could not be found below the document root.
    #[error("file not found")]
    NotFound,
    /// The regular file exceeds the response size limit.
    #[error("file exceeds the static response size limit")]
    TooLarge,
    /// The configured directory index is not a single filename.
    #[error("invalid configured index filename")]
    InvalidIndex,
    /// An unexpected input/output failure interrupted the read.
    #[error("static file I/O failed")]
    Io(#[source] io::Error),
}

impl StaticError {
    /// HTTP status for a failed read.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Directory => 301,
            Self::InvalidPath => 400,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::TooLarge => 413,
            Self::InvalidIndex | Self::Io(_) => 500,
        }
    }
}

impl DocumentRoot {
    /// Open the configured directory before accepting requests.
    ///
    /// Its administrator-chosen parent path is resolved at startup. The final
    /// component must be a directory and may not be a symbolic link.
    ///
    /// # Errors
    /// Returns the operating system error if the directory cannot be opened.
    pub fn open(path: &Path) -> io::Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty document root",
            ));
        }
        // Drop trailing separators so the kernel checks NOFOLLOW on the named root.
        let path: PathBuf = path.components().collect();
        let descriptor = openat(CWD, &path, OPEN_FLAGS | OFlags::DIRECTORY, Mode::empty())?;
        Ok(Self {
            directory: descriptor.into(),
        })
    }

    /// Resolve an HTTP URI path, including a directory index for trailing slashes.
    ///
    /// The caller passes the encoded URI path without its query string. Each
    /// component is decoded once and opened relative to its parent descriptor.
    ///
    /// # Errors
    /// Returns a typed error for invalid paths, forbidden objects, missing files,
    /// oversized responses and I/O errors.
    pub fn read(&self, uri_path: &str, index: &str) -> Result<StaticFile, StaticError> {
        let opened = self.open_file(uri_path, index)?;
        let mut bytes = Vec::with_capacity(opened.length + 1);
        opened
            .file
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(StaticError::Io)?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(StaticError::TooLarge);
        }
        Ok(StaticFile {
            bytes,
            extension: opened.extension,
        })
    }

    /// Open a bounded file for metadata inspection or positional reads.
    ///
    /// # Errors
    /// Returns the same lookup and size errors as [`Self::read`].
    pub fn open_file(&self, uri_path: &str, index: &str) -> Result<OpenedFile, StaticError> {
        self.open_path(&RequestPath::parse(uri_path)?, index)
    }

    fn walk(&self, ancestors: &[Vec<u8>]) -> Result<Option<File>, StaticError> {
        let mut opened_directory: Option<File> = None;
        for component in ancestors {
            let parent = opened_directory.as_ref().unwrap_or(&self.directory);
            let descriptor = openat(
                parent,
                OsStr::from_bytes(component),
                OPEN_FLAGS | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .map_err(lookup_error)?;
            opened_directory = Some(descriptor.into());
        }
        Ok(opened_directory)
    }

    /// Identify a regular file even if the service lacks permission to read its contents.
    ///
    /// # Errors
    /// Returns the lookup error if metadata cannot be read safely.
    pub fn is_regular_file(&self, path: &RequestPath) -> Result<bool, StaticError> {
        let Some((name, ancestors)) = path.components.split_last() else {
            return Ok(false);
        };
        let directory = self.walk(ancestors)?;
        let parent = directory.as_ref().unwrap_or(&self.directory);
        let info = statat(parent, OsStr::from_bytes(name), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(lookup_error)?;
        Ok(FileType::from_raw_mode(info.st_mode) == FileType::RegularFile)
    }

    /// Select the first existing regular file or directory from an ordered index list.
    ///
    /// # Errors
    /// Reports an invalid index, an inaccessible directory or an unsafe file type.
    /// An existing directory without any matching index reports forbidden.
    pub fn select_index<'a>(
        &self,
        path: &RequestPath,
        names: &'a [String],
    ) -> Result<&'a str, StaticError> {
        let directory = self.walk(&path.components)?;
        let parent = directory.as_ref().unwrap_or(&self.directory);
        for name in names {
            let info = match statat(
                parent,
                OsStr::from_bytes(index_name(name)?),
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(info) => info,
                Err(Errno::NOENT) => continue,
                Err(error) => return Err(lookup_error(error)),
            };
            return match FileType::from_raw_mode(info.st_mode) {
                FileType::RegularFile | FileType::Directory => Ok(name),
                _ => Err(StaticError::Forbidden),
            };
        }
        Err(StaticError::Forbidden)
    }

    /// Check a directory candidate without looking for its index.
    ///
    /// # Errors
    /// Returns the lookup error if a component is missing or cannot be opened safely.
    pub fn check_directory(&self, path: &RequestPath) -> Result<(), StaticError> {
        self.walk(&path.components).map(drop)
    }

    /// Open a file using the same decoded components used for location selection.
    ///
    /// # Errors
    /// Returns the same lookup and size errors as [`Self::open_file`].
    pub fn open_path(&self, path: &RequestPath, index: &str) -> Result<OpenedFile, StaticError> {
        let directory_request = path.directory;
        let (name, ancestors) = if directory_request {
            (index_name(index)?, path.components.as_slice())
        } else {
            let (name, ancestors) = path.components.split_last().ok_or(StaticError::Directory)?;
            (name.as_slice(), ancestors)
        };
        let directory = self.walk(ancestors)?;
        let parent = directory.as_ref().unwrap_or(&self.directory);
        let name = OsStr::from_bytes(name);
        // Avoid opening known devices, sockets and FIFOs. Recheck the *open*
        // handle below in case a directory entry changes between these calls.
        let stat = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| {
            if directory_request && errno == Errno::NOENT {
                StaticError::Forbidden
            } else {
                lookup_error(errno)
            }
        })?;
        let kind = FileType::from_raw_mode(stat.st_mode);
        if kind == FileType::Directory && !directory_request {
            return Err(StaticError::Directory);
        }
        if kind != FileType::RegularFile {
            return Err(StaticError::Forbidden);
        }
        let file: File = openat(parent, name, OPEN_FLAGS, Mode::empty())
            .map_err(lookup_error)?
            .into();
        let metadata = file.metadata().map_err(StaticError::Io)?;
        if !metadata.is_file() {
            return Err(StaticError::Forbidden);
        }
        if metadata.len() > MAX_FILE_BYTES {
            return Err(StaticError::TooLarge);
        }
        let extension = Path::new(name)
            .extension()
            .and_then(OsStr::to_str)
            .map(str::to_ascii_lowercase);
        Ok(OpenedFile {
            file,
            length: usize::try_from(metadata.len()).map_err(|_| StaticError::TooLarge)?,
            extension,
            modified_seconds: metadata.mtime(),
        })
    }
}

fn lookup_error(errno: Errno) -> StaticError {
    match errno {
        Errno::NOENT | Errno::NOTDIR => StaticError::NotFound,
        Errno::ACCESS | Errno::PERM | Errno::LOOP | Errno::NODEV | Errno::NXIO => {
            StaticError::Forbidden
        }
        Errno::NAMETOOLONG => StaticError::InvalidPath,
        other => StaticError::Io(other.into()),
    }
}

fn index_name(index: &str) -> Result<&[u8], StaticError> {
    let name = index.as_bytes();
    if name.is_empty() || matches!(name, b"." | b"..") || name.iter().copied().any(invalid_byte) {
        return Err(StaticError::InvalidIndex);
    }
    Ok(name)
}

fn invalid_byte(byte: u8) -> bool {
    byte.is_ascii_control() || matches!(byte, b'/' | b'\\')
}

fn hex(byte: u8) -> Result<u8, StaticError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(StaticError::InvalidPath),
    }
}

/// Validated, once-decoded URI shared by the router and descriptor lookup.
pub struct RequestPath {
    components: Vec<Vec<u8>>,
    directory: bool,
}

impl RequestPath {
    /// Whether a trailing slash or dot requires an index lookup.
    #[must_use]
    pub const fn directory(&self) -> bool {
        self.directory
    }

    /// Select the index after a successful directory probe.
    pub fn require_directory(&mut self) {
        self.directory = true;
    }

    /// Keep slashless public requests in file lookup even when an alias ends in a slash.
    pub fn require_file(&mut self) {
        self.directory = false;
    }

    /// Reconstruct the normalized path for nginx location matching.
    #[must_use]
    pub fn normalized(&self) -> Vec<u8> {
        let mut path = vec![b'/'];
        path.extend(self.components.join(&b'/'));
        if self.directory && !self.components.is_empty() {
            path.push(b'/');
        }
        path
    }

    /// Rebuild a relative lookup after a location replaced part of the decoded URI.
    /// Percent signs in this path are already literal filename bytes.
    ///
    /// # Errors
    /// Returns an error if the mapped path exceeds the normal bounds or escapes the root.
    pub fn from_mapped(bytes: &[u8]) -> Result<Self, StaticError> {
        if bytes.len() > MAX_PATH_BYTES {
            return Err(StaticError::InvalidPath);
        }
        let mut components = Vec::new();
        for part in bytes.split(|&byte| byte == b'/') {
            if part.is_empty() || part == b"." {
                continue;
            }
            if part == b".." {
                return Err(StaticError::Forbidden);
            }
            if components.len() >= MAX_COMPONENTS || part.iter().copied().any(invalid_byte) {
                return Err(StaticError::InvalidPath);
            }
            components.push(part.to_vec());
        }
        Ok(Self {
            components,
            directory: bytes.is_empty() || bytes.ends_with(b"/") || bytes.ends_with(b"/."),
        })
    }

    /// The public URI filename determines the media type even if an alias renames it.
    #[must_use]
    pub fn extension(&self) -> Option<String> {
        let name = OsStr::from_bytes(self.components.last()?);
        Path::new(name)
            .extension()?
            .to_str()
            .map(str::to_ascii_lowercase)
    }

    /// Select a previously validated local index as the internal redirect target.
    ///
    /// # Errors
    /// Returns an error for an invalid index or a non-directory request.
    pub fn with_index(mut self, index: &str) -> Result<Self, StaticError> {
        self.append_index(index)?;
        Ok(self)
    }

    /// Append the validated directory index during an internal redirect.
    ///
    /// # Errors
    /// Returns an error for an invalid index or a non-directory request.
    pub fn append_index(&mut self, index: &str) -> Result<(), StaticError> {
        if !self.directory {
            return Err(StaticError::InvalidIndex);
        }
        self.components.push(index_name(index)?.to_vec());
        self.directory = false;
        Ok(())
    }

    /// Decode components once and enforce the static reader's path policy.
    ///
    /// # Errors
    /// Returns a path or access error for invalid encodings, components or traversal.
    pub fn parse(uri_path: &str) -> Result<Self, StaticError> {
        Self::parse_components(uri_path, false)
    }

    /// Normalize parent components for upstream routing. Callers must verify
    /// that the selected content handler is a proxy before using this path.
    ///
    /// # Errors
    /// Returns an error for an invalid path or an attempt to walk above root.
    pub fn parse_proxy(uri_path: &str) -> Result<Self, StaticError> {
        Self::parse_components(uri_path, true)
    }

    fn parse_components(uri_path: &str, proxy: bool) -> Result<Self, StaticError> {
        if uri_path.len() > MAX_PATH_BYTES
            || !uri_path.starts_with('/')
            || uri_path.contains(['?', '#'])
        {
            return Err(StaticError::InvalidPath);
        }
        let mut components = Vec::new();
        let mut directory = true;
        for raw in uri_path.as_bytes().split(|&b| b == b'/') {
            if raw.is_empty() {
                directory = true;
                continue;
            }
            let mut name = Vec::with_capacity(raw.len());
            let mut encoded = raw.iter().copied();
            while let Some(byte) = encoded.next() {
                let decoded = if byte == b'%' {
                    let high = hex(encoded.next().ok_or(StaticError::InvalidPath)?)?;
                    let low = hex(encoded.next().ok_or(StaticError::InvalidPath)?)?;
                    (high << 4) | low
                } else {
                    byte
                };
                if invalid_byte(decoded) {
                    return Err(StaticError::InvalidPath);
                }
                name.push(decoded);
            }
            directory = name == b".";
            if directory {
                continue;
            }
            if name == b".." {
                if proxy && components.pop().is_some() {
                    directory = true;
                    continue;
                }
                return Err(StaticError::Forbidden);
            }
            if components.len() >= MAX_COMPONENTS {
                return Err(StaticError::InvalidPath);
            }
            components.push(name);
        }
        Ok(Self {
            components,
            directory,
        })
    }
}
