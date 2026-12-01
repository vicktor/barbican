//! nginx proxy temporary directory and hashed filename layout.
use crate::{ConfigError, Directive, static_config::error};
use std::{
    collections::HashMap,
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

/// Directory and optional suffix lengths used to place origin temporary files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyTempPath {
    /// Directory resolved against the configuration prefix.
    pub directory: PathBuf,
    /// Length of each successive numeric subdirectory.
    pub levels: Vec<usize>,
}

impl ProxyTempPath {
    pub(crate) fn default_in(prefix: &Path) -> Self {
        Self {
            directory: prefix.join("proxy_temp"),
            levels: Vec::new(),
        }
    }

    pub(crate) fn parse(
        node: &Directive,
        prefix: &Path,
        paths: &mut HashMap<PathBuf, Vec<usize>>,
    ) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "specify a literal temporary directory and up to three positive levels totaling at most ten digits",
            )
        };
        let (path, levels) = node.arguments.split_first().ok_or_else(invalid)?;
        if path.value.is_empty()
            || path.value.contains(&0)
            || path.value.contains(&b'$')
            || levels.len() > 3
            || node.children.is_some()
        {
            return Err(invalid());
        }
        let levels: Vec<_> = levels
            .iter()
            .map(|n| {
                crate::upstream::count(&n.value)
                    .filter(|n| (1..=10).contains(n))
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(invalid)
            })
            .collect::<Result<_, _>>()?;
        if levels.iter().sum::<usize>() > 10 {
            return Err(invalid());
        }
        let directory = prefix.join(OsStr::from_bytes(&path.value));
        if paths
            .get(&directory)
            .is_some_and(|existing| existing != &levels)
        {
            return Err(error(
                node,
                "use the same levels for every declaration of a temporary directory",
            ));
        }
        paths.insert(directory.clone(), levels.clone());
        Ok(Self { directory, levels })
    }
}

pub(crate) fn file_limit(
    node: &Directive,
    raw: &[u8],
) -> Result<(usize, crate::Span), ConfigError> {
    let size = crate::proxy_pass::parse_size(raw)
        .filter(|v| isize::try_from(*v).is_ok())
        .ok_or_else(|| {
            error(
                node,
                "specify a nonnegative byte size with optional K or M suffix",
            )
        })?;
    Ok((size, node.name.span.clone()))
}
