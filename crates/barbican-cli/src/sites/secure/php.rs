//! Protect generated PHP handlers while preserving effective `FastCGI` field filters.
use super::{Directive, LoadedConfig, Path, Result};

const UPLOADS: &str = "    if ($uri ~* /uploads/.*\\.php(?:/|$)) { return 403; }\n";
const HIDE: &str = "    fastcgi_hide_header X-Powered-By;\n";

fn block(content: &[u8]) -> Vec<u8> {
    [
        b"\n# barbican:begin secure php v1\n".as_slice(),
        content,
        b"# barbican:end secure php\n",
    ]
    .concat()
}

pub(super) fn validate(path: &Path, content: &[u8]) -> Result<()> {
    if content == UPLOADS.as_bytes() {
        return Ok(());
    }
    let tree = barbican_config::parse(path, content)?;
    if !content.ends_with(HIDE.as_bytes())
        || !tree.directives.iter().all(|d| {
            d.name.value == b"fastcgi_hide_header" && d.children.is_none() && d.arguments.len() == 1
        })
    {
        return Err("altered managed PHP guard or FastCGI header list".into());
    }
    Ok(())
}

fn filters<'a>(children: &'a [Directive], inherited: &[&'a Directive]) -> Vec<&'a Directive> {
    let own: Vec<_> = children
        .iter()
        .filter(|d| d.name.value == b"fastcgi_hide_header")
        .collect();
    if own.is_empty() {
        inherited.to_vec()
    } else {
        own
    }
}

fn locations(
    doc: &LoadedConfig,
    path: &Path,
    node: &Directive,
    inherited: &[&Directive],
    edits: &mut Vec<(usize, Vec<u8>)>,
) -> Result<bool> {
    let children = node
        .children
        .as_deref()
        .ok_or("missing PHP location scope")?;
    let fields = filters(children, inherited);
    let mut found = false;
    for child in children.iter().filter(|d| d.name.value == b"location") {
        found |= locations(doc, path, child, &fields, edits)?;
    }
    if !children.iter().any(|d| d.name.value == b"fastcgi_pass") {
        return Ok(found);
    }
    if children.iter().any(|d| d.name.value == b"location") {
        return Err(format!(
            "use separate PHP handler locations before applying the PHP measure at {}",
            node.span
        )
        .into());
    }
    if !children.iter().any(|d| d.name.value == b"try_files" && matches!(d.arguments.as_slice(),
        [file, code] if matches!(file.value.as_slice(), b"$uri" | b"$fastcgi_script_name") && code.value == b"=404")) {
        return Err(format!("add try_files $fastcgi_script_name =404 or try_files $uri =404 to the PHP handler at {}", node.span).into());
    }
    if fields.iter().any(|d| {
        d.arguments
            .first()
            .is_some_and(|a| a.value.eq_ignore_ascii_case(b"x-powered-by"))
    }) {
        return Ok(true);
    }
    if node.span.file.as_path() != path {
        return Err(format!(
            "manage the PHP field filter in the included handler at {}",
            node.span
        )
        .into());
    }
    let mut lines = Vec::new();
    if !children
        .iter()
        .any(|d| d.name.value == b"fastcgi_hide_header")
    {
        // A first local declaration replaces the inherited list in nginx.
        for field in fields {
            lines.extend_from_slice(super::directive_bytes(doc, field)?);
            lines.push(b'\n');
        }
    }
    lines.extend_from_slice(HIDE.as_bytes());
    let at = node
        .span
        .end
        .offset
        .checked_sub(1)
        .ok_or("invalid PHP location end")?;
    edits.push((at, block(&lines)));
    Ok(true)
}

pub(super) fn plan(
    doc: &LoadedConfig,
    path: &Path,
    bytes: &[u8],
    http: &[Directive],
    server: &Directive,
    edits: &mut Vec<(usize, Vec<u8>)>,
) -> Result<()> {
    if locations(doc, path, server, &filters(http, &[]), edits)? {
        let start = server.header_terminator.end.offset;
        let mut at = start + super::redirect::leading_bytes(&bytes[start..])?;
        // Keep prior hide/method decisions ahead of the PHP guard in either installation order.
        for feature in ["hide", "methods"] {
            let ranges = super::block_ranges(path, bytes, feature, |_| Ok(()))?;
            if let Some(r) = ranges.iter().find(|r| r.start == at) {
                at = r.end;
            }
        }
        edits.push((at, block(UPLOADS.as_bytes())));
    }
    Ok(())
}
