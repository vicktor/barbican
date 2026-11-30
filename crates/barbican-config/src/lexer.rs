use std::{path::Path, sync::Arc};

use crate::{ConfigError, Limits, Position, Span};

/// A token in nginx's byte-oriented configuration language.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Token {
    /// Decoded word or structural punctuation.
    pub kind: TokenKind,
    /// Original token bytes, including quotes and escapes.
    pub span: Span,
}

/// Structural punctuation is recognized only outside words and quotes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TokenKind {
    /// nginx-decoded bytes, without variable expansion.
    Word(Vec<u8>),
    /// A terminating semicolon.
    Semicolon,
    /// Opening brace.
    Open,
    /// Closing brace at a word boundary.
    Close,
}

/// Tokenize a configuration with default resource limits.
///
/// # Errors
/// Returns a located lexical error or a resource-limit error.
pub fn lex(path: &Path, bytes: &[u8]) -> Result<Vec<Token>, ConfigError> {
    let mut lexer = Lexer::new(path, bytes, Limits::default(), false)?;
    let mut tokens = Vec::new();
    while let Some(token) = lexer.next_token()? {
        tokens.push(token);
    }
    Ok(tokens)
}

pub(crate) struct Lexer<'a> {
    bytes: &'a [u8],
    file: Arc<std::path::PathBuf>,
    pos: Position,
    // nginx retains the current parameter when refilling its configuration buffer.
    retained: Position,
    buffer_end: usize,
    open_quote: Option<u8>,
    after_quote: bool,
    word_space: bool,
    token_count: usize,
    command_line: bool,
    limits: Limits,
}

fn whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(
        path: &Path,
        bytes: &'a [u8],
        limits: Limits,
        command_line: bool,
    ) -> Result<Self, ConfigError> {
        let pos = Position {
            offset: 0,
            line: 1,
            column: 1,
        };
        let lexer = Self {
            bytes,
            file: Arc::new(path.to_path_buf()),
            pos,
            retained: pos,
            buffer_end: limits.token_bytes,
            open_quote: None,
            after_quote: false,
            word_space: false,
            token_count: 0,
            command_line,
            limits,
        };
        if bytes.len() > limits.file_bytes {
            return Err(lexer.error("configuration file byte limit exceeded"));
        }
        Ok(lexer)
    }

    fn peek(&mut self) -> Result<Option<u8>, ConfigError> {
        let Some(&byte) = self.bytes.get(self.pos.offset) else {
            return Ok(None);
        };
        if self.pos.offset == self.buffer_end {
            let next_end = self.retained.offset.saturating_add(self.limits.token_bytes);
            if next_end == self.buffer_end {
                let message = self.open_quote.map_or_else(
                    || "too long parameter".to_owned(),
                    |q| {
                        format!(
                            "too long parameter, probably missing terminating \"{}\" character",
                            char::from(q)
                        )
                    },
                );
                return Err(ConfigError::new(message, self.span(self.retained)));
            }
            self.buffer_end = next_end;
        }
        Ok(Some(byte))
    }

    pub(crate) fn unfinished_word(&self) -> ConfigError {
        self.error(if self.command_line {
            "unexpected end of parameter, expecting \";\""
        } else {
            "unexpected end of file, expecting \";\" or \"}\""
        })
    }

    pub(crate) fn position_span(&self) -> Span {
        self.span(self.pos)
    }

    fn advance(&mut self, byte: u8) {
        self.pos.offset += 1;
        if byte == b'\n' {
            self.pos.line += 1;
            self.pos.column = 1;
        } else {
            self.pos.column += 1;
        }
    }

    fn span(&self, start: Position) -> Span {
        Span {
            file: Arc::clone(&self.file),
            start,
            end: self.pos,
        }
    }

    fn error(&self, message: impl Into<String>) -> ConfigError {
        ConfigError::new(message, self.span(self.pos))
    }

    pub(crate) fn next_token(&mut self) -> Result<Option<Token>, ConfigError> {
        if self.after_quote {
            if let Some(byte) = self.peek()?
                && !whitespace(byte)
                && !matches!(byte, b';' | b'{' | b')')
            {
                let symbol = if byte.is_ascii_graphic() {
                    char::from(byte).to_string()
                } else {
                    byte.escape_ascii().to_string()
                };
                return Err(self.error(format!("unexpected \"{symbol}\"")));
            }
            self.word_space = true;
            self.after_quote = false;
        }
        if self.word_space {
            if let Some(byte) = self.peek()?
                && whitespace(byte)
            {
                // The delimiter completes the previous word before the next word starts.
                self.advance(byte);
            }
            self.word_space = false;
        }
        loop {
            match self.peek()? {
                Some(byte) if whitespace(byte) => {
                    self.retained = self.pos;
                    self.advance(byte);
                }
                Some(b'#') => {
                    self.retained = self.pos;
                    while let Some(byte) = self.peek()? {
                        if byte == b'\n' {
                            self.retained = self.pos;
                            self.advance(byte);
                            break;
                        }
                        self.advance(byte);
                    }
                }
                _ => break,
            }
        }
        let Some(byte) = self.peek()? else {
            return Ok(None);
        };
        let start = self.pos;
        self.retained = start;
        let kind = match byte {
            b';' => {
                self.advance(byte);
                self.retained = self.pos;
                TokenKind::Semicolon
            }
            b'{' => {
                self.advance(byte);
                self.retained = self.pos;
                TokenKind::Open
            }
            b'}' => {
                self.advance(byte);
                self.retained = self.pos;
                TokenKind::Close
            }
            _ => TokenKind::Word(self.word()?),
        };
        if self.token_count >= self.limits.tokens {
            return Err(ConfigError::new(
                "configuration token limit exceeded",
                self.span(start),
            ));
        }
        self.token_count += 1;
        Ok(Some(Token {
            kind,
            span: self.span(start),
        }))
    }

    fn word(&mut self) -> Result<Vec<u8>, ConfigError> {
        let quote = self.peek()?.filter(|b| matches!(b, b'\'' | b'"'));
        if let Some(byte) = quote {
            self.advance(byte);
            self.retained = self.pos;
        }
        self.open_quote = quote;
        let mut value = Vec::new();
        let mut variable = false;
        loop {
            let Some(byte) = self.peek()? else {
                if quote.is_some() {
                    return Err(self.unfinished_word());
                }
                break;
            };
            if quote == Some(byte) {
                self.advance(byte);
                self.open_quote = None;
                self.after_quote = true;
                break;
            }
            if quote.is_none() && (whitespace(byte) || byte == b';' || (byte == b'{' && !variable))
            {
                self.word_space = whitespace(byte);
                break;
            }
            self.advance(byte);
            if byte == b'\\' {
                self.escape(&mut value)?;
                variable = false;
            } else {
                value.push(byte);
                variable = byte == b'$' || (byte == b'{' && variable);
            }
        }
        Ok(value)
    }

    fn escape(&mut self, value: &mut Vec<u8>) -> Result<(), ConfigError> {
        let Some(byte) = self.peek()? else {
            return Err(self.unfinished_word());
        };
        self.advance(byte);
        match byte {
            b't' => value.push(b'\t'),
            b'r' => value.push(b'\r'),
            b'n' => value.push(b'\n'),
            b'\\' | b'\'' | b'"' => value.push(byte),
            _ => {
                value.push(b'\\');
                value.push(byte);
            }
        }
        Ok(())
    }
}
