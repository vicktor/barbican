use std::{path::Path, sync::Arc};

use crate::{
    Argument, ConfigError, Directive, Document, Limits, Source, Span, Token, TokenKind,
    lexer::Lexer,
};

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
    let directives = parse_directives(path, bytes, limits, false, |_, _| Ok(None))?;
    Ok(Document {
        source: Source {
            path: Arc::new(path.to_path_buf()),
            bytes: Arc::from(bytes),
        },
        directives,
    })
}

/// Call the loader at each header before inspecting subsequent syntax. A simple
/// include can supply replacement directives; other headers return `None`.
pub(crate) fn parse_directives(
    path: &Path,
    bytes: &[u8],
    limits: Limits,
    command_line: bool,
    mut on_header: impl FnMut(&Directive, usize) -> Result<Option<Vec<Directive>>, ConfigError>,
) -> Result<Vec<Directive>, ConfigError> {
    let mut lexer = Lexer::new(path, bytes, limits, command_line)?;
    let mut current = Vec::new();
    let mut blocks: Vec<(Directive, Vec<Directive>)> = Vec::new();
    while let Some(token) = lexer.next_token()? {
        if token.kind == TokenKind::Close {
            let Some((mut block, parent)) = blocks.pop() else {
                return Err(unexpected(&token));
            };
            block.span.end = token.span.end;
            block.children = Some(std::mem::replace(&mut current, parent));
            current.push(block);
            continue;
        }

        let node = read_header(&mut lexer, token)?;
        if command_line && node.children.is_some() {
            return Err(ConfigError::new(
                "block directives are not supported in -g option",
                node.header_terminator,
            ));
        }
        let expansion = on_header(&node, blocks.len())?;
        if node.children.is_some() {
            if blocks.len() >= limits.nesting.min(128) {
                return Err(ConfigError::new(
                    "configuration nesting limit exceeded",
                    node.header_terminator,
                ));
            }
            blocks.push((node, std::mem::take(&mut current)));
        } else if let Some(expanded) = expansion {
            current.extend(expanded);
        } else {
            current.push(node);
        }
    }
    if blocks.is_empty() {
        Ok(current)
    } else {
        Err(ConfigError::new(
            "unexpected end of file, expecting \"}\"",
            lexer.position_span(),
        ))
    }
}

fn read_header(lexer: &mut Lexer<'_>, first: Token) -> Result<Directive, ConfigError> {
    let TokenKind::Word(value) = first.kind else {
        return Err(unexpected(&first));
    };
    let name = Argument {
        value,
        span: first.span.clone(),
    };
    let mut arguments = Vec::new();
    loop {
        let Some(token) = lexer.next_token()? else {
            return Err(lexer.unfinished_word());
        };
        match token.kind {
            TokenKind::Word(value) => arguments.push(Argument {
                value,
                span: token.span,
            }),
            TokenKind::Close => return Err(unexpected(&token)),
            TokenKind::Semicolon | TokenKind::Open => {
                return Ok(Directive {
                    name,
                    arguments,
                    children: (token.kind == TokenKind::Open).then(Vec::new),
                    span: Span {
                        end: token.span.end,
                        ..first.span
                    },
                    header_terminator: token.span,
                });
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
