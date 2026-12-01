//! Apply browser security headers inside operator-approved feature markers.
use super::{Options, Path, Result};
use barbican_config::{Directive, LoadedConfig};
use zeroize::Zeroizing;

const BEGIN: &[u8] = b"# barbican:begin secure headers v1\n";
const END: &[u8] = b"# barbican:end secure headers\n";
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

fn without_blocks(path: &Path, original: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let tokens = barbican_config::lex(path, original)?;
    let mut result = Zeroizing::new(Vec::new());
    let mut start = None;
    let mut last = 0;
    let mut offset = 0;
    for line in original.split_inclusive(|&b| b == b'\n') {
        let trimmed = line.trim_ascii_start();
        let marker = trimmed.starts_with(b"# barbican:begin secure headers")
            || trimmed.starts_with(b"# barbican:end secure headers");
        if marker {
            let at = tokens.partition_point(|t| t.span.end.offset <= offset);
            if tokens.get(at).is_none_or(|t| t.span.start.offset > offset) {
                if line != BEGIN && line != END {
                    return Err("unsupported or altered managed header marker".into());
                }
                if line == BEGIN {
                    if start.is_some() || offset <= last || original[offset - 1] != b'\n' {
                        return Err("invalid or nested managed header boundary".into());
                    }
                    result.extend_from_slice(&original[last..offset - 1]);
                    start = Some(offset + line.len());
                } else {
                    let from = start.take().ok_or("unexpected managed header terminator")?;
                    let block = barbican_config::parse(path, &original[from..offset])?;
                    if block
                        .directives
                        .iter()
                        .any(|d| d.name.value != b"add_header" || d.children.is_some())
                    {
                        return Err("managed header block contains unrelated configuration".into());
                    }
                    last = offset + line.len();
                }
            }
        }
        offset += line.len();
    }
    if start.is_some() {
        return Err("unterminated managed header block".into());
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
            chunk.extend(BEGIN);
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
            chunk.extend(END);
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

pub(super) fn headers(
    opts: &Options,
    path: &Path,
    name: &str,
    original: &[u8],
    undo: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = without_blocks(path, original)?;
    if undo {
        return Ok(bytes);
    }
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
            plan_scope(&doc, path, server, &inherited, true, &mut edits)?;
        }
    }
    edits.sort_unstable_by_key(|(at, _)| std::cmp::Reverse(*at));
    for (at, chunk) in edits {
        if bytes.get(at) != Some(&b'}') {
            return Err("unexpected site block terminator".into());
        }
        bytes.splice(at..at, chunk);
    }
    Ok(bytes)
}
