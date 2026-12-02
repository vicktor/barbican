//! Plan changes inside per-measure ownership markers.
pub(super) mod browser;
pub(super) mod fs;
pub(super) mod headers;
mod limits;
mod php;
mod realip;
pub(super) mod redirect;
pub(super) mod tls;
use super::{Options, Path, Result};
use barbican_config::{Directive, LoadedConfig};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Measure {
    RealIp,
    Limits,
    Tls,
    Headers,
    Hsts,
    Fs,
    Php,
    Hide,
    Methods,
    Redirect,
}

/// Measures a named policy can apply without guessing application methods or filesystem ownership.
pub(super) const PROFILE: &[Measure] = &[
    Measure::Limits,
    Measure::Tls,
    Measure::Redirect,
    Measure::Hide,
    Measure::Php,
    Measure::Headers,
    Measure::Hsts,
];

#[derive(Default)]
pub(super) struct Settings {
    pub(super) cloudflare: Vec<String>,
    pub(super) browser: browser::Options,
    pub(super) client_ca: Option<std::path::PathBuf>,
    pub(super) tls_profile: Option<tls::Profile>,
    pub(super) methods: Option<String>,
    pub(super) hsts_stage: Option<headers::Stage>,
    pub(super) preload: bool,
}

impl Measure {
    pub(super) fn parse(value: Option<&str>) -> std::result::Result<Self, String> {
        [
            Self::RealIp,
            Self::Limits,
            Self::Tls,
            Self::Headers,
            Self::Hsts,
            Self::Hide,
            Self::Methods,
            Self::Fs,
            Self::Php,
            Self::Redirect,
        ]
        .into_iter()
        .find(|measure| Some(measure.name()) == value)
        .ok_or_else(|| {
            "select realip, limits, tls, fs, headers, hsts, methods, hide, php or redirect".into()
        })
    }

    pub(super) fn list(value: Option<&str>) -> std::result::Result<Vec<Self>, String> {
        let mut measures = Vec::new();
        for word in value
            .ok_or("expected a list of security measures")?
            .split(',')
        {
            let measure = Self::parse(Some(word))?;
            if measures.contains(&measure) {
                return Err(format!("duplicate security measure {word}"));
            }
            measures.push(measure);
        }
        Ok(measures)
    }

    fn name(self) -> &'static str {
        match self {
            Self::RealIp => "realip",
            Self::Limits => "limits",
            Self::Tls => "tls",
            Self::Headers => "headers",
            Self::Fs => "fs",
            Self::Php => "php",
            Self::Hsts => "hsts",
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

fn validate_block(path: &Path, content: &[u8], measure: Measure) -> Result<()> {
    match measure {
        Measure::Fs | Measure::Headers | Measure::Hsts => {
            return Err("expected a standalone guard".into());
        }
        Measure::Tls => tls::validate(content)?,
        Measure::Limits => limits::validate(path, content)?,
        Measure::RealIp => realip::validate(content)?,
        Measure::Php => php::validate(path, content)?,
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

fn strip_blocks(
    path: &Path,
    original: &[u8],
    feature: &str,
    mut inspect: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(original.to_vec());
    for range in block_ranges(path, original, feature, |v| inspect(v))?
        .into_iter()
        .rev()
    {
        bytes.drain(range);
    }
    Ok(bytes)
}

fn block_ranges(
    path: &Path,
    original: &[u8],
    feature: &str,
    mut inspect: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Vec<std::ops::Range<usize>>> {
    let begin = format!("# barbican:begin secure {feature}");
    let end = format!("# barbican:end secure {feature}");
    let begin_line = format!("{begin} v1\n");
    let end_line = format!("{end}\n");
    let tokens = barbican_config::lex(path, original)?;
    let mut result = Vec::new();
    let mut start = None;
    let mut last = 0;
    let mut offset = 0;
    for line in original.split_inclusive(|&b| b == b'\n') {
        let trimmed = line.trim_ascii_start();
        let marker = trimmed.starts_with(begin.as_bytes()) || trimmed.starts_with(end.as_bytes());
        if marker
            || start.is_some()
                && (trimmed.starts_with(b"# barbican:begin secure ")
                    || trimmed.starts_with(b"# barbican:end secure "))
        {
            let at = tokens.partition_point(|t| t.span.end.offset <= offset);
            if tokens.get(at).is_none_or(|t| t.span.start.offset > offset) {
                if line != begin_line.as_bytes() && line != end_line.as_bytes() {
                    return Err("unsupported or altered managed security marker".into());
                }
                if line == begin_line.as_bytes() {
                    if start.is_some() || offset <= last || original[offset - 1] != b'\n' {
                        return Err("invalid or nested managed security boundary".into());
                    }
                    start = Some((offset - 1, offset + line.len()));
                } else {
                    let (begin, from) = start
                        .take()
                        .ok_or("unexpected managed security terminator")?;
                    let content = &original[from..offset];
                    inspect(content)?;
                    last = offset + line.len();
                    result.push(begin..last);
                }
            }
        }
        offset += line.len();
    }
    if start.is_some() {
        return Err("unterminated managed security block".into());
    }
    Ok(result)
}

pub(super) fn undo_all(path: &Path, original: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut ranges: Vec<_> = headers::ranges(path, original)?
        .into_iter()
        .flatten()
        .collect();
    for measure in [
        Measure::RealIp,
        Measure::Limits,
        Measure::Tls,
        Measure::Redirect,
        Measure::Methods,
        Measure::Hide,
        Measure::Php,
    ] {
        ranges.extend(block_ranges(path, original, measure.name(), |v| {
            validate_block(path, v, measure)
        })?);
    }
    ranges.sort_unstable_by_key(|r| r.start);
    let mut bytes = Zeroizing::new(Vec::with_capacity(original.len()));
    let mut last = 0;
    for range in ranges {
        bytes.extend_from_slice(
            original
                .get(last..range.start)
                .ok_or("overlapping managed security blocks")?,
        );
        last = range.end;
    }
    bytes.extend_from_slice(&original[last..]);

    // An older binary cannot promise complete removal of a newer measure.
    let tokens = barbican_config::lex(path, &bytes)?;
    let mut offset = 0;
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let trimmed = line.trim_ascii_start();
        if trimmed.starts_with(b"# barbican:begin secure ")
            || trimmed.starts_with(b"# barbican:end secure ")
        {
            let at = offset + line.len() - trimmed.len();
            let index = tokens.partition_point(|t| t.span.end.offset <= at);
            if tokens.get(index).is_none_or(|t| t.span.start.offset > at) {
                return Err(
                    "unrecognized security measure; use the version that created it".into(),
                );
            }
        }
        offset += line.len();
    }
    Ok(bytes)
}

fn directive_bytes<'a>(doc: &'a LoadedConfig, node: &Directive) -> Result<&'a [u8]> {
    doc.sources
        .iter()
        .find(|source| source.path == node.span.file)
        .and_then(|source| {
            source
                .bytes
                .get(node.span.start.offset..node.span.end.offset)
        })
        .ok_or_else(|| format!("missing configuration source at {}", node.span).into())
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
        Measure::Fs
        | Measure::Headers
        | Measure::Hsts
        | Measure::Redirect
        | Measure::RealIp
        | Measure::Limits
        | Measure::Tls
        | Measure::Php => {
            return Err("expected a site guard".into());
        }
    };
    let name = measure.name();
    Ok((
        at,
        format!("\n# barbican:begin secure {name} v1\n{guard}# barbican:end secure {name}\n")
            .into_bytes(),
    ))
}

fn application_servers<'a>(
    doc: &'a LoadedConfig,
    path: &Path,
) -> Result<(&'a [Directive], Vec<&'a Directive>)> {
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
    Ok((http, servers))
}

pub(super) fn apply(
    opts: &Options,
    path: &Path,
    original: &[u8],
    req: &Settings,
    name: &str,
    measure: Measure,
    undo: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    if undo && matches!(measure, Measure::Headers | Measure::Hsts) {
        return headers::undo(path, original, measure);
    }
    let mut previous_ca = None;
    let (mut bytes, policy) = if matches!(measure, Measure::Headers | Measure::Hsts) {
        let (bytes, policy) = headers::prepare(path, original, measure, req)?;
        (bytes, Some(policy))
    } else {
        let clean = strip_blocks(path, original, measure.name(), |v| {
            if measure == Measure::Tls {
                tls::read(v, &mut previous_ca)
            } else {
                validate_block(path, v, measure)
            }
        })?;
        if undo {
            return Ok(clean);
        }
        (clean, None)
    };
    let link = opts
        .prefix
        .join("sites-enabled")
        .join(format!("{name}.conf"));
    let doc = super::edit::candidate_document(opts, path, &bytes, &link)?;
    let (http, servers) = application_servers(&doc, path)?;
    if measure == Measure::Limits {
        limits::plan(path, name, http, &servers, &mut bytes)?;
        return Ok(bytes);
    }
    if measure == Measure::Redirect {
        redirect::insert(&servers, &mut bytes, name)?;
        return Ok(bytes);
    }
    if measure == Measure::Tls {
        let config =
            super::edit::candidate_document(opts, path, original, &link)?.compile(&opts.prefix)?;
        let ca = req.client_ca.as_deref().or(previous_ca.as_deref());
        if let Some(ca) = ca {
            tls::check_client_trust(&doc.compile(&opts.prefix)?, name, ca)?;
        }
        tls::plan(
            &config,
            &servers,
            &mut bytes,
            req.tls_profile.unwrap_or(if ca.is_some() {
                tls::Profile::Strict
            } else {
                tls::Profile::Intermediate
            }),
            ca,
        )?;
        return Ok(bytes);
    }
    let inherited = headers::fields(http);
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
                Measure::Headers | Measure::Hsts => {
                    let policy = policy.as_ref().ok_or("missing header policy")?;
                    policy.plan(&doc, path, server, &inherited, &mut edits)?;
                }
                Measure::RealIp => edits.push(realip::plan(http, server, &req.cloudflare)?),
                Measure::Fs => return Err("expected a filesystem permission plan".into()),
                Measure::Php => php::plan(&doc, path, &bytes, http, server, &mut edits)?,
                Measure::Limits | Measure::Tls | Measure::Redirect => {
                    return Err("unexpected server policy in application scope".into());
                }
                Measure::Methods | Measure::Hide => {
                    edits.push(server_guard(
                        server,
                        &bytes,
                        measure,
                        req.methods.as_deref(),
                    )?);
                }
            }
        }
    }
    if measure == Measure::Hsts && edits.is_empty() {
        return Err("HSTS requires a dedicated HTTPS application".into());
    }
    edits.sort_unstable_by_key(|(at, _)| std::cmp::Reverse(*at));
    for (at, chunk) in edits {
        if policy.is_some() && bytes.get(at) != Some(&b'}') {
            return Err("unexpected site block terminator".into());
        }
        bytes.splice(at..at, chunk);
    }
    Ok(bytes)
}
