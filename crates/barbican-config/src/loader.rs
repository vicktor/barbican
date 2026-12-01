mod glob;

use glob::include_matches;
use std::{
    collections::HashSet,
    ffi::OsString,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    ConfigError, Directive, Limits, Source, Span, ast::initial_span, parser::parse_directives,
};

/// An expanded tree and the unmodified source files in first-encounter order.
#[derive(Clone, Debug)]
pub struct LoadedConfig {
    config_dir: PathBuf,
    /// Effective directives; includes are replaced in place by their contents.
    pub directives: Vec<Directive>,
    /// Unique filenames for nginx-style -T output and future precise edits.
    pub sources: Vec<Source>,
}

impl LoadedConfig {
    /// Compile the expanded tree with its main configuration directory.
    ///
    /// # Errors
    /// Returns a located error for an invalid serving configuration.
    pub fn compile(&self, prefix: &Path) -> Result<crate::StaticConfig, ConfigError> {
        let config = crate::static_config::compile_with_directory(
            &self.directives,
            prefix,
            &self.config_dir,
        )?;
        self.check_sandbox_sources(&config)?;
        Ok(config)
    }

    /// Check the expanded tree using the same path resolution as serving.
    ///
    /// # Errors
    /// Invalid compatibility settings or worker options return located errors.
    pub fn validate_for_test(
        &self,
        prefix: &Path,
    ) -> Result<crate::compatibility::Validation, ConfigError> {
        let result = crate::compatibility::validate_with_directory(
            &self.directives,
            prefix,
            &self.config_dir,
        )?;
        if let Some(config) = &result.static_config {
            self.check_sandbox_sources(config)?;
        }
        Ok(result)
    }

    fn check_sandbox_sources(&self, config: &crate::StaticConfig) -> Result<(), ConfigError> {
        let Some(dir) = &config.sandbox_dir else {
            return Ok(());
        };
        let dir = dir.canonicalize();
        for source in &self.sources {
            if !dir.as_ref().is_ok_and(|base| {
                source
                    .path
                    .canonicalize()
                    .is_ok_and(|p| p.starts_with(base))
            }) {
                return Err(ConfigError::new(
                    "place sandboxed includes under the main configuration directory",
                    initial_span(source.path.clone()),
                ));
            }
        }
        Ok(())
    }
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
    load_with_globals(path, prefix, &[], limits)
}

/// Expand command-line directives before reading the main configuration.
///
/// Files included by `-g` resolve from the main file's directory. Both inputs
/// share one resource budget and one list of source files for `-T`. Only the
/// command-line text itself prohibits block directives.
///
/// # Errors
/// Returns located syntax, I/O, include-cycle or resource-limit errors.
pub fn load_with_globals(
    path: &Path,
    prefix: &Path,
    globals: &[u8],
    limits: Limits,
) -> Result<LoadedConfig, ConfigError> {
    let main = if path.is_absolute() {
        path.to_path_buf()
    } else {
        prefix.join(path)
    };
    let base = main.parent().unwrap_or(prefix).to_path_buf();
    let site = initial_span(Arc::new(main.clone()));
    let mut loader = Loader::new(base, limits, globals.len());
    let mut directives = if globals.is_empty() {
        Vec::new()
    } else {
        let command_line = Path::new("<command line>");
        if globals.len() > limits.total_bytes {
            return Err(ConfigError::new(
                "configuration byte budget exceeded",
                initial_span(Arc::new(command_line.to_path_buf())),
            ));
        }
        parse_directives(command_line, globals, limits, true, |header, depth| {
            loader.expand_header(header, depth)
        })?
    };
    directives.extend(loader.file(&main, &site, 0)?);
    Ok(LoadedConfig {
        directives,
        sources: loader.sources,
        config_dir: loader.base,
    })
}

/// Expand an in-memory site fragment using the main configuration's include directory.
/// The returned sources list contains the files read by include directives.
///
/// # Errors
/// Returns located syntax, include or resource-limit errors.
pub fn expand_fragment(
    path: &Path,
    bytes: &[u8],
    main: &Path,
) -> Result<LoadedConfig, ConfigError> {
    let limits = Limits::default();
    let base = main.parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut loader = Loader::new(base, limits, bytes.len());
    let directives = parse_directives(path, bytes, limits, false, |header, depth| {
        loader.expand_header(header, depth + 1)
    })?;
    Ok(LoadedConfig {
        directives,
        sources: loader.sources,
        config_dir: loader.base,
    })
}

struct Loader {
    base: PathBuf,
    limits: Limits,
    active: Vec<PathBuf>,
    seen: HashSet<OsString>,
    sources: Vec<Source>,
    bytes: usize,
    reads: usize,
    remaining_glob_entries: usize,
    directives: usize,
}

impl Loader {
    fn new(base: PathBuf, limits: Limits, bytes: usize) -> Self {
        Self {
            base,
            limits,
            active: Vec::new(),
            seen: HashSet::new(),
            sources: Vec::new(),
            bytes,
            reads: 0,
            remaining_glob_entries: limits.glob_entries,
            directives: 0,
        }
    }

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
        if self.seen.insert(path.as_os_str().to_owned()) {
            self.sources.push(Source {
                path: Arc::new(path.to_path_buf()),
                bytes: Arc::from(bytes.as_slice()),
            });
        }
        self.active.push(canonical);
        let result = parse_directives(path, &bytes, self.limits, false, |header, local_depth| {
            self.expand_header(header, depth + local_depth)
        });
        self.active.pop();
        result
    }

    fn expand_header(
        &mut self,
        header: &Directive,
        depth: usize,
    ) -> Result<Option<Vec<Directive>>, ConfigError> {
        if header.name.value != b"include" {
            if self.directives >= self.limits.directives {
                return Err(ConfigError::new(
                    "expanded directive count limit exceeded",
                    header.header_terminator.clone(),
                ));
            }
            if header.children.is_some() && depth >= self.limits.nesting.min(128) {
                return Err(ConfigError::new(
                    "expanded configuration nesting limit exceeded",
                    header.header_terminator.clone(),
                ));
            }
            self.directives += 1;
            return Ok(None);
        }
        let site = &header.header_terminator;
        if header.children.is_some() {
            return Err(ConfigError::new(
                "directive \"include\" is not terminated by \";\"",
                site.clone(),
            ));
        }
        let [argument] = header.arguments.as_slice() else {
            return Err(ConfigError::new(
                "invalid number of arguments in \"include\" directive",
                site.clone(),
            ));
        };
        let name = include_path(&argument.value, &argument.span)?;
        let path = self.base.join(name);
        let mut expanded = Vec::new();
        for file in include_matches(
            &path,
            &argument.span,
            self.limits.files,
            &mut self.remaining_glob_entries,
        )? {
            expanded.extend(self.file(&file, site, depth)?);
        }
        Ok(Some(expanded))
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
