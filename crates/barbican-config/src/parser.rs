use std::{path::Path, sync::Arc};

use crate::{Argument, ConfigError, Directive, Document, Limits, Source, Span, Token, TokenKind};

/// Parse nginx syntax without interpreting directives or reading includes.
///
/// # Errors
/// Returns source-located syntax errors and resource-limit violations.
pub fn parse(path: &Path, bytes: &[u8]) -> Result<Document, ConfigError> {
    parse_with_limits(path, bytes, Limits::default())
}

/// Parse with explicit availability limits; nesting remains capped at 128.
///
/// # Errors
/// Returns source-located syntax errors and resource-limit violations.
pub fn parse_with_limits(
    path: &Path,
    bytes: &[u8],
    limits: Limits,
) -> Result<Document, ConfigError> {
    let (tokens, eof) = crate::lexer::tokenize(path, bytes, limits)?;
    let mut parser = Parser {
        tokens: tokens.into_iter().peekable(),
        eof,
        max_depth: limits.nesting.min(128),
    };
    let (directives, _) = parser.block(0)?;
    Ok(Document {
        source: Source {
            path: Arc::new(path.to_path_buf()),
            bytes: Arc::from(bytes),
        },
        directives,
    })
}

struct Parser {
    tokens: std::iter::Peekable<std::vec::IntoIter<Token>>,
    eof: Span,
    max_depth: usize,
}

impl Parser {
    fn block(&mut self, depth: usize) -> Result<(Vec<Directive>, Span), ConfigError> {
        let mut directives = Vec::new();
        loop {
            match self.tokens.peek() {
                None if depth == 0 => return Ok((directives, self.eof.clone())),
                None => {
                    return Err(ConfigError::new(
                        "unexpected end of file, expecting \"}\"",
                        self.eof.clone(),
                    ));
                }
                Some(Token {
                    kind: TokenKind::Close,
                    ..
                }) if depth > 0 => {
                    if let Some(token) = self.tokens.next() {
                        return Ok((directives, token.span));
                    }
                }
                _ => directives.push(self.directive(depth)?),
            }
        }
    }

    fn directive(&mut self, depth: usize) -> Result<Directive, ConfigError> {
        let Some(first) = self.tokens.next() else {
            return Err(ConfigError::new("expected directive", self.eof.clone()));
        };
        let TokenKind::Word(value) = first.kind else {
            return Err(unexpected(&first));
        };
        let name = Argument {
            value,
            span: first.span.clone(),
        };
        let mut arguments = Vec::new();
        loop {
            let Some(token) = self.tokens.next() else {
                return Err(ConfigError::new(
                    "unexpected end of file, expecting \";\" or \"}\"",
                    self.eof.clone(),
                ));
            };
            match token.kind {
                TokenKind::Word(value) => arguments.push(Argument {
                    value,
                    span: token.span,
                }),
                TokenKind::Close => return Err(unexpected(&token)),
                TokenKind::Semicolon | TokenKind::Open => {
                    let (children, end) = if token.kind == TokenKind::Open {
                        if depth >= self.max_depth {
                            return Err(ConfigError::new(
                                "configuration nesting limit exceeded",
                                token.span,
                            ));
                        }
                        let (children, end) = self.block(depth + 1)?;
                        (Some(children), end.end)
                    } else {
                        (None, token.span.end)
                    };
                    let span = Span { end, ..first.span };
                    return Ok(Directive {
                        name,
                        arguments,
                        children,
                        span,
                    });
                }
            }
        }
    }
}

fn unexpected(token: &Token) -> ConfigError {
    let symbol = match token.kind {
        TokenKind::Semicolon => ";",
        TokenKind::Open => "{",
        TokenKind::Close => "}",
        TokenKind::Word(_) => "word",
    };
    ConfigError::new(format!("unexpected \"{symbol}\""), token.span.clone())
}
