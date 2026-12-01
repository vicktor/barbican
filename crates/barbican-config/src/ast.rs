use std::{fmt, path::PathBuf, sync::Arc};

/// A byte offset with one-based line and byte column.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Position {
    /// Zero-based byte offset in the original source.
    pub offset: usize,
    /// One-based line (LF increments the line).
    pub line: usize,
    /// One-based byte column, not a Unicode display column.
    pub column: usize,
}

/// A half-open range of original source bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Span {
    /// Source filename, shared by nodes belonging to the same source.
    pub file: Arc<PathBuf>,
    /// Inclusive start.
    pub start: Position,
    /// Exclusive end.
    pub end: Position,
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.file.display(),
            self.start.line,
            self.start.column
        )
    }
}

/// A source-aware configuration failure. Argument values are not included.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{message} in {span}")]
pub struct ConfigError {
    /// Human-readable explanation, without configuration secrets.
    pub message: String,
    /// Location responsible for the failure.
    pub span: Span,
}

impl ConfigError {
    pub(crate) fn at_row(self, row: &Directive) -> Self {
        Self {
            span: row.name.span.clone(),
            ..self
        }
    }

    pub(crate) fn new(message: impl Into<String>, span: Span) -> Self {
        Self {
            message: message.into(),
            span,
        }
    }
}

/// Original bytes, including whitespace, comments and managed-block markers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Source {
    /// Name used to load the file (not its canonicalized symlink target).
    pub path: Arc<PathBuf>,
    /// Unmodified input. nginx configuration does not require UTF-8.
    pub bytes: Arc<[u8]>,
}

/// An nginx-decoded word and the range including its original quoting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Argument {
    /// Decoded bytes; variables and unknown escapes remain literal.
    pub value: Vec<u8>,
    /// Range in the original file.
    pub span: Span,
}

/// A simple directive or a directive with a nested block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Directive {
    /// Directive name, or a data-row key inside map/geo/types.
    pub name: Argument,
    /// Arguments in their original order.
    pub arguments: Vec<Argument>,
    /// None for a semicolon directive; Some (possibly empty) for a block.
    pub children: Option<Vec<Self>>,
    /// Semicolon or opening brace ending the header, used by nginx diagnostics.
    pub header_terminator: Span,
    /// Whole directive, including its terminator or closing brace.
    pub span: Span,
}

/// A syntax tree for one source, before filesystem includes are expanded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Document {
    /// Original source, retained independently of the semantic tree.
    pub source: Source,
    /// Top-level directives.
    pub directives: Vec<Directive>,
}

/// Availability limits. These intentionally bound exceptionally large configs.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum bytes per input file.
    pub file_bytes: usize,
    /// Maximum bytes across all include reads, counting repeated reads.
    pub total_bytes: usize,
    /// Configuration buffer size for scanning a word or comment between refills.
    pub token_bytes: usize,
    /// Maximum lexical tokens per file.
    pub tokens: usize,
    /// Maximum block nesting; always capped at 128 to protect the Rust stack.
    pub nesting: usize,
    /// Maximum active include depth; always capped at 32.
    pub include_depth: usize,
    /// Maximum directory entries examined by glob expansion across the whole load.
    pub glob_entries: usize,
    /// Maximum file reads, including repeated includes.
    pub files: usize,
    /// Maximum expanded directives across all files, counting repeated includes.
    pub directives: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            file_bytes: 4 * 1024 * 1024,
            total_bytes: 16 * 1024 * 1024,
            token_bytes: 4096,
            tokens: 100_000,
            nesting: 128,
            include_depth: 32,
            files: 1024,
            glob_entries: 100_000,
            directives: 100_000,
        }
    }
}

pub(crate) fn initial_span(file: Arc<PathBuf>) -> Span {
    let pos = Position {
        offset: 0,
        line: 1,
        column: 1,
    };
    Span {
        file,
        start: pos,
        end: pos,
    }
}
