use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{ConfigError, Directive, Limits, Source, Span, ast::initial_span, parse_with_limits};

/// An expanded tree and the unmodified source files in first-encounter order.
#[derive(Clone, Debug)]
pub struct LoadedConfig {
    /// Effective directives; includes are replaced in place by their contents.
    pub directives: Vec<Directive>,
    /// Unique filenames for nginx-style -T output and future precise edits.
    pub sources: Vec<Source>,
}

/// Load a configuration and recursively expand includes.
///
/// Relative main paths are resolved under `prefix`; nginx resolves includes from
/// the directory of that main file, including when an include lives elsewhere.
/// The loader does not open logs, keys, upstreams or listening sockets.
///
/// # Errors
/// Returns located syntax, I/O, include-cycle or resource-limit errors.
pub fn load(path: &Path, prefix: &Path, limits: Limits) -> Result<LoadedConfig, ConfigError> {
    let main = if path.is_absolute() {
        path.to_path_buf()
    } else {
        prefix.join(path)
    };
    let base = main.parent().unwrap_or(prefix).to_path_buf();
    let site = initial_span(Arc::new(main.clone()));
    let mut loader = Loader {
        base,
        limits,
        active: Vec::new(),
        seen: HashSet::new(),
        sources: Vec::new(),
        bytes: 0,
        reads: 0,
        directives: 0,
    };
    let directives = loader.file(&main, &site, 0)?;
    Ok(LoadedConfig {
        directives,
        sources: loader.sources,
    })
}

struct Loader {
    base: PathBuf,
    limits: Limits,
    active: Vec<PathBuf>,
    seen: HashSet<PathBuf>,
    sources: Vec<Source>,
    bytes: usize,
    reads: usize,
    directives: usize,
}

impl Loader {
    fn file(
        &mut self,
        path: &Path,
        site: &Span,
        depth: usize,
    ) -> Result<Vec<Directive>, ConfigError> {
        if self.active.len() >= self.limits.include_depth.min(32) || self.reads >= self.limits.files
        {
            return Err(ConfigError::new(
                "include depth or file-count limit exceeded",
                site.clone(),
            ));
        }
        let canonical = path
            .canonicalize()
            .map_err(|e| file_error(path, &e, site))?;
        if self.active.contains(&canonical) {
            return Err(ConfigError::new(
                format!("include cycle through {}", path.display()),
                site.clone(),
            ));
        }
        let metadata = path.metadata().map_err(|e| file_error(path, &e, site))?;
        if !metadata.is_file() {
            return Err(ConfigError::new(
                "configuration input must be a regular file",
                site.clone(),
            ));
        }
        let budget = self
            .limits
            .file_bytes
            .min(self.limits.total_bytes.saturating_sub(self.bytes));
        if metadata.len() > u64::try_from(budget).unwrap_or(u64::MAX) {
            return Err(ConfigError::new(
                "configuration byte budget exceeded",
                site.clone(),
            ));
        }
        let mut bytes = Vec::new();
        File::open(path)
            .map_err(|e| file_error(path, &e, site))?
            .take(u64::try_from(budget).unwrap_or(u64::MAX).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| file_error(path, &e, site))?;
        if bytes.len() > budget {
            return Err(ConfigError::new(
                "configuration byte budget exceeded",
                site.clone(),
            ));
        }
        self.bytes += bytes.len();
        self.reads += 1;
        let document = parse_with_limits(path, &bytes, self.limits)?;
        if self.seen.insert(path.to_path_buf()) {
            self.sources.push(document.source);
        }
        self.active.push(canonical);
        let result = self.expand(document.directives, depth);
        self.active.pop();
        result
    }

    fn expand(
        &mut self,
        nodes: Vec<Directive>,
        depth: usize,
    ) -> Result<Vec<Directive>, ConfigError> {
        let mut expanded = Vec::new();
        for mut node in nodes {
            if node.name.value == b"include" {
                if node.children.is_some() || node.arguments.len() != 1 {
                    return Err(ConfigError::new(
                        "include requires one filename and a semicolon",
                        node.span,
                    ));
                }
                let argument = &node.arguments[0];
                let name = include_path(&argument.value, &argument.span)?;
                let path = if name.is_absolute() {
                    name
                } else {
                    self.base.join(name)
                };
                for file in include_matches(&path, &argument.span, self.limits.files)? {
                    expanded.extend(self.file(&file, &node.span, depth)?);
                }
            } else {
                if self.directives >= self.limits.directives {
                    return Err(ConfigError::new(
                        "expanded directive count limit exceeded",
                        node.span,
                    ));
                }
                self.directives += 1;
                if let Some(children) = node.children.take() {
                    if depth >= self.limits.nesting.min(128) {
                        return Err(ConfigError::new(
                            "expanded configuration nesting limit exceeded",
                            node.span,
                        ));
                    }
                    node.children = Some(self.expand(children, depth + 1)?);
                }
                expanded.push(node);
            }
        }
        Ok(expanded)
    }
}

fn file_error(path: &Path, error: &std::io::Error, site: &Span) -> ConfigError {
    ConfigError::new(
        format!("cannot read configuration {}: {error}", path.display()),
        site.clone(),
    )
}

fn include_path(bytes: &[u8], span: &Span) -> Result<PathBuf, ConfigError> {
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(ConfigError::new(
            "include path must be nonempty and contain no NUL",
            span.clone(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(std::ffi::OsString::from_vec(bytes.to_vec()).into())
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).map(PathBuf::from).map_err(|_| {
            ConfigError::new("include path requires UTF-8 on this platform", span.clone())
        })
    }
}

fn include_matches(path: &Path, span: &Span, max: usize) -> Result<Vec<PathBuf>, ConfigError> {
    if !path
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(|b| matches!(b, b'*' | b'?' | b'['))
    {
        return Ok(vec![path.to_path_buf()]);
    }
    let pattern = path.to_str().ok_or_else(|| {
        ConfigError::new(
            "non-UTF-8 glob paths are not supported; use literal includes",
            span.clone(),
        )
    })?;
    // libc glob treats repeated stars as one wildcard, not recursive traversal.
    let mut collapsed = String::with_capacity(pattern.len());
    let mut star = false;
    for ch in pattern.chars() {
        if ch != '*' || !star {
            collapsed.push(ch);
        }
        star = ch == '*';
    }
    let options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: true,
    };
    let matches = glob::glob_with(&collapsed, options)
        .map_err(|_| ConfigError::new("invalid include glob pattern", span.clone()))?;
    let mut paths = Vec::new();
    for entry in matches {
        if paths.len() >= max {
            return Err(ConfigError::new(
                "include match-count limit exceeded",
                span.clone(),
            ));
        }
        paths
            .push(entry.map_err(|e| {
                ConfigError::new(format!("include glob failed: {e}"), span.clone())
            })?);
    }
    paths.sort();
    Ok(paths)
}
