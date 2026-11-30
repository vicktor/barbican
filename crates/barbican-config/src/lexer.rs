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
    tokenize(path, bytes, Limits::default()).map(|(tokens, _)| tokens)
}

pub(crate) fn tokenize(
    path: &Path,
    bytes: &[u8],
    limits: Limits,
) -> Result<(Vec<Token>, Span), ConfigError> {
    let mut lexer = Lexer {
        bytes,
        file: Arc::new(path.to_path_buf()),
        pos: Position {
            offset: 0,
            line: 1,
            column: 1,
        },
        after_quote: false,
        limits,
    };
    if bytes.len() > limits.file_bytes {
        return Err(lexer.error("configuration file byte limit exceeded"));
    }
    let mut tokens = Vec::new();
    while let Some(token) = lexer.next()? {
        if tokens.len() >= limits.tokens {
            return Err(ConfigError::new(
                "configuration token limit exceeded",
                token.span,
            ));
        }
        tokens.push(token);
    }
    Ok((tokens, lexer.span(lexer.pos)))
}

struct Lexer<'a> {
    bytes: &'a [u8],
    file: Arc<std::path::PathBuf>,
    pos: Position,
    after_quote: bool,
    limits: Limits,
}

fn whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

impl Lexer<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos.offset).copied()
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

    fn next(&mut self) -> Result<Option<Token>, ConfigError> {
        if self.after_quote {
            if let Some(byte) = self.peek()
                && !whitespace(byte)
                && !matches!(byte, b';' | b'{' | b')')
            {
                return Err(self.error(format!("unexpected \"{}\"", byte.escape_ascii())));
            }
            self.after_quote = false;
        }
        loop {
            match self.peek() {
                Some(byte) if whitespace(byte) => self.advance(byte),
                Some(b'#') => {
                    while let Some(byte) = self.peek() {
                        self.advance(byte);
                        if byte == b'\n' {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        let Some(byte) = self.peek() else {
            return Ok(None);
        };
        let start = self.pos;
        let kind = match byte {
            b';' => {
                self.advance(byte);
                TokenKind::Semicolon
            }
            b'{' => {
                self.advance(byte);
                TokenKind::Open
            }
            b'}' => {
                self.advance(byte);
                TokenKind::Close
            }
            _ => TokenKind::Word(self.word()?),
        };
        Ok(Some(Token {
            kind,
            span: self.span(start),
        }))
    }

    fn word(&mut self) -> Result<Vec<u8>, ConfigError> {
        let start = self.pos;
        let quote = self.peek().filter(|b| matches!(b, b'\'' | b'"'));
        if let Some(byte) = quote {
            self.advance(byte);
        }
        let mut value = Vec::new();
        let mut variable = false;
        loop {
            if self.pos.offset - start.offset > self.limits.token_bytes {
                return Err(ConfigError::new(
                    "configuration token byte limit exceeded",
                    self.span(start),
                ));
            }
            let Some(byte) = self.peek() else {
                if quote.is_some() {
                    return Err(self.error("unexpected end of file, expecting \";\" or \"}\""));
                }
                break;
            };
            if quote == Some(byte) {
                self.advance(byte);
                self.after_quote = true;
                break;
            }
            if quote.is_none() && (whitespace(byte) || byte == b';' || (byte == b'{' && !variable))
            {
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
        if self.pos.offset - start.offset > self.limits.token_bytes {
            return Err(ConfigError::new(
                "configuration token byte limit exceeded",
                self.span(start),
            ));
        }
        Ok(value)
    }

    fn escape(&mut self, value: &mut Vec<u8>) -> Result<(), ConfigError> {
        let Some(byte) = self.peek() else {
            return Err(self.error("unexpected end of file, expecting \";\" or \"}\""));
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
