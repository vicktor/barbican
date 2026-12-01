//! Plan changes inside per-measure ownership markers.
pub(super) mod redirect;
use super::{Options, Path, Result};
use barbican_config::{Directive, LoadedConfig};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Measure {
    Headers,
    Hide,
    Methods,
    Redirect,
}

impl Measure {
    fn name(self) -> &'static str {
        match self {
            Self::Headers => "headers",
            Self::Methods => "methods",
            Self::Redirect => "redirect",
            Self::Hide => "hide",
        }
    }
}

pub(super) fn methods(input: &str) -> std::result::Result<String, String> {
    if input.len() > 2048 {
        return Err("method list exceeds 2048 bytes".into());
    }
    let mut list = std::collections::BTreeSet::new();
    for method in input.split(',') {
        if !method
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_uppercase)
            || !method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        {
            return Err("use comma-separated uppercase method names such as GET,HEAD,POST".into());
        }
        list.insert(method);
    }
    if !list.contains("HEAD") {
        return Err("include HEAD for managed site health checks".into());
    }
    Ok(list.into_iter().collect::<Vec<_>>().join("|"))
}

fn method_guard(methods: &str) -> String {
    format!("    if ($request_method !~ ^(?:{methods})$) {{ return 403; }}\n")
}

const TOKENS_OFF: &str = "    server_tokens off;\n";
// Preserve the root discovery directory while protecting hidden descendants and backup files.
const HIDE_GUARD: &str = concat!(
    r"    if ($uri ~ (?:^/(?!\.well-known(?:/|$))\.|/[^/]+/\.|(?:~|\.(?i:bak|sql))(?:/|$))) { return 404; }",
    "\n"
);
const HIDE_BEGIN: &[u8] = b"\n# barbican:begin secure hide v1\n";
const HIDE_END: &[u8] = b"# barbican:end secure hide\n";

const HEADER_BEGIN: &[u8] = b"# barbican:begin secure headers v1\n";
const HEADER_END: &[u8] = b"# barbican:end secure headers\n";
const HEADERS: &[(&str, &str)] = &[
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    (
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()",
    ),
    (
        "Content-Security-Policy-Report-Only",
        "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'",
    ),
];

fn validate_block(path: &Path, content: &[u8], measure: Measure) -> Result<()> {
    match measure {
        Measure::Headers => {
            let block = barbican_config::parse(path, content)?;
            if block
                .directives
                .iter()
                .any(|d| d.name.value != b"add_header" || d.children.is_some())
            {
                return Err("managed header block contains unrelated configuration".into());
            }
        }
        Measure::Redirect => redirect::validate(content)?,
        Measure::Hide => {
            if content
                .strip_prefix(TOKENS_OFF.as_bytes())
                .unwrap_or(content)
                != HIDE_GUARD.as_bytes()
            {
                return Err("altered managed hide guard".into());
            }
        }
        Measure::Methods => {
            let list = std::str::from_utf8(content)?
                .strip_prefix("    if ($request_method !~ ^(?:")
                .and_then(|v| v.strip_suffix(")$) { return 403; }\n"))
                .ok_or("altered managed method guard")?;
            if method_guard(&methods(&list.replace('|', ","))?).as_bytes() != content {
                return Err("altered managed method guard".into());
            }
        }
    }
    Ok(())
}

fn without_blocks(path: &Path, original: &[u8], measure: Measure) -> Result<Zeroizing<Vec<u8>>> {
    let begin = format!("# barbican:begin secure {}", measure.name());
    let end = format!("# barbican:end secure {}", measure.name());
    let begin_line = format!("{begin} v1\n");
    let end_line = format!("{end}\n");
    let tokens = barbican_config::lex(path, original)?;
    let mut result = Zeroizing::new(Vec::new());
    let mut start = None;
    let mut last = 0;
    let mut offset = 0;
    for line in original.split_inclusive(|&b| b == b'\n') {
        let trimmed = line.trim_ascii_start();
        let marker = trimmed.starts_with(begin.as_bytes()) || trimmed.starts_with(end.as_bytes());
        if marker {
            let at = tokens.partition_point(|t| t.span.end.offset <= offset);
            if tokens.get(at).is_none_or(|t| t.span.start.offset > offset) {
                if line != begin_line.as_bytes() && line != end_line.as_bytes() {
                    return Err("unsupported or altered managed security marker".into());
                }
                if line == begin_line.as_bytes() {
                    if start.is_some() || offset <= last || original[offset - 1] != b'\n' {
                        return Err("invalid or nested managed security boundary".into());
                    }
                    result.extend_from_slice(&original[last..offset - 1]);
                    start = Some(offset + line.len());
                } else {
                    let from = start
                        .take()
                        .ok_or("unexpected managed security terminator")?;
                    let content = &original[from..offset];
                    validate_block(path, content, measure)?;
                    last = offset + line.len();
                }
            }
        }
        offset += line.len();
    }
    if start.is_some() {
        return Err("unterminated managed security block".into());
    }
    result.extend_from_slice(&original[last..]);
    Ok(result)
}

fn fields(children: &[Directive]) -> Vec<&Directive> {
    children
        .iter()
        .filter(|n| n.name.value == b"add_header")
        .collect()
}

fn plan_scope(
    doc: &LoadedConfig,
    path: &Path,
    node: &Directive,
    inherited: &[&Directive],
    server: bool,
    edits: &mut Vec<(usize, Vec<u8>)>,
) -> Result<()> {
    let children = node.children.as_deref().ok_or("missing HTTP scope")?;
    let local = fields(children);
    if server || !local.is_empty() {
        let active = if local.is_empty() { inherited } else { &local };
        let missing: Vec<_> = HEADERS
            .iter()
            .filter(|(name, _)| {
                !active.iter().any(|d| {
                    d.arguments
                        .first()
                        .is_some_and(|n| n.value.eq_ignore_ascii_case(name.as_bytes()))
                })
            })
            .collect();
        if !missing.is_empty() {
            if node.span.file.as_path() != path {
                return Err(format!(
                    "manage the header policy in the included scope at {}",
                    node.span
                )
                .into());
            }
            let mut chunk = vec![b'\n'];
            chunk.extend(HEADER_BEGIN);
            // Introducing the first header at this level replaces inheritance in nginx.
            // Retain every existing inherited field, including duplicates and always.
            if local.is_empty() {
                for d in inherited {
                    let source = doc
                        .sources
                        .iter()
                        .find(|s| s.path == d.span.file)
                        .ok_or("missing source for inherited header")?;
                    chunk.extend_from_slice(
                        source
                            .bytes
                            .get(d.span.start.offset..d.span.end.offset)
                            .ok_or("invalid header source span")?,
                    );
                    chunk.push(b'\n');
                }
            }
            for (name, value) in missing {
                chunk.extend(format!("    add_header {name} \"{value}\" always;\n").bytes());
            }
            chunk.extend(HEADER_END);
            edits.push((
                node.span
                    .end
                    .offset
                    .checked_sub(1)
                    .ok_or("invalid block end")?,
                chunk,
            ));
        }
    }
    for child in children.iter().filter(|n| n.name.value == b"location") {
        plan_scope(doc, path, child, &[], false, edits)?;
    }
    Ok(())
}

fn server_guard(
    server: &Directive,
    bytes: &[u8],
    measure: Measure,
    allowed: Option<&str>,
) -> Result<(usize, Vec<u8>)> {
    let mut at = server.header_terminator.end.offset;
    if at == 0 || bytes.get(at - 1) != Some(&b'{') {
        return Err("unexpected server block start".into());
    }
    at += redirect::leading_bytes(&bytes[at..])?;
    let guard = match measure {
        Measure::Hide => {
            let tokens = if server
                .children
                .iter()
                .flatten()
                .any(|d| d.name.value == b"server_tokens")
            {
                ""
            } else {
                TOKENS_OFF
            };
            format!("{tokens}{HIDE_GUARD}")
        }
        Measure::Methods => {
            // Keep the hide response identical for every method, in either application order.
            if let Some(after) = bytes[at..].strip_prefix(HIDE_BEGIN) {
                let content = after.strip_prefix(TOKENS_OFF.as_bytes()).unwrap_or(after);
                if !content
                    .strip_prefix(HIDE_GUARD.as_bytes())
                    .is_some_and(|tail| tail.starts_with(HIDE_END))
                {
                    return Err("altered managed hide guard".into());
                }
                at += HIDE_BEGIN.len()
                    + (after.len() - content.len())
                    + HIDE_GUARD.len()
                    + HIDE_END.len();
            }
            method_guard(allowed.ok_or("missing method list")?)
        }
        Measure::Headers | Measure::Redirect => return Err("expected a site guard".into()),
    };
    let name = measure.name();
    Ok((
        at,
        format!("\n# barbican:begin secure {name} v1\n{guard}# barbican:end secure {name}\n")
            .into_bytes(),
    ))
}

pub(super) fn apply(
    opts: &Options,
    path: &Path,
    name: &str,
    original: &[u8],
    operation: super::change::Operation,
    allowed: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    let measure = match operation {
        super::change::Operation::Undo(measure) => return without_blocks(path, original, measure),
        super::change::Operation::Secure(measure) => measure,
        _ => return Err("expected a security measure".into()),
    };
    let mut bytes = without_blocks(path, original, measure)?;
    let link = opts
        .prefix
        .join("sites-enabled")
        .join(format!("{name}.conf"));
    let doc = super::edit::candidate_document(opts, path, &bytes, &link)?;
    let http = doc
        .directives
        .iter()
        .find(|d| d.name.value == b"http")
        .and_then(|d| d.children.as_deref())
        .ok_or("missing http scope")?;
    let servers: Vec<_> = http
        .iter()
        .filter(|d| d.name.value == b"server" && d.span.file.as_path() == path)
        .collect();
    if servers.is_empty() {
        return Err("managed site has no application server".into());
    }
    if measure == Measure::Redirect {
        redirect::insert(&servers, &mut bytes, name)?;
        return Ok(bytes);
    }
    let inherited = fields(http);
    let mut edits = Vec::new();
    for server in &servers {
        if servers.len() == 1
            || server
                .children
                .iter()
                .flatten()
                .any(|d| d.name.value == b"listen" && d.arguments.iter().any(|w| w.value == b"ssl"))
        {
            match measure {
                Measure::Headers => plan_scope(&doc, path, server, &inherited, true, &mut edits)?,
                Measure::Redirect => return Err("unexpected redirect in application scope".into()),
                Measure::Methods | Measure::Hide => {
                    edits.push(server_guard(server, &bytes, measure, allowed)?);
                }
            }
        }
    }
    edits.sort_unstable_by_key(|(at, _)| std::cmp::Reverse(*at));
    for (at, chunk) in edits {
        if measure == Measure::Headers && bytes.get(at) != Some(&b'}') {
            return Err("unexpected site block terminator".into());
        }
        bytes.splice(at..at, chunk);
    }
    Ok(bytes)
}
