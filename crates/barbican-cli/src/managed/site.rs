use super::{Result, Stored};
use barbican_acme::profile::Profile;
use barbican_config::{Directive, LoadedConfig};
use std::{
    collections::BTreeSet,
    fmt::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub(super) struct Edit {
    pub source: PathBuf,
    pub file: PathBuf,
    pub offset: usize,
    pub text: String,
    pub diff: String,
}

fn quote(path: &Path) -> Result<String> {
    let s = path.to_str().ok_or("certificate path must be UTF-8")?;
    if !path.is_absolute()
        || s.bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'$' | b'\\' | b'"'))
    {
        return Err("use a literal absolute certificate path".into());
    }
    Ok(format!("\"{s}\""))
}

fn servers(doc: &LoadedConfig) -> impl Iterator<Item = &Directive> {
    doc.directives
        .iter()
        .filter(|n| n.name.value == b"http")
        .flat_map(|h| h.children.iter().flatten())
        .filter(|n| n.name.value == b"server")
}

fn block(children: &[Directive], profile: &Profile, files: &Stored) -> Result<String> {
    let mut addresses = BTreeSet::new();
    for d in children.iter().filter(|d| d.name.value == b"listen") {
        let addr = d
            .arguments
            .first()
            .and_then(|a| std::str::from_utf8(&a.value).ok())
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .ok_or("use explicit numeric HTTP listeners for certificate deployment")?;
        if !addr.ip().is_loopback() {
            return Err("expected loopback listener".into());
        }
        if !d.arguments.iter().any(|a| a.value == b"ssl") {
            addresses.insert(SocketAddr::new(addr.ip(), profile.https_port));
        }
    }
    if addresses.is_empty() {
        return Err("certificate installation requires a plaintext listener".into());
    }
    certificate_block(addresses, files)
}

pub(crate) fn new_site_certificate(prefix: &Path, name: &str, tls: SocketAddr) -> Result<String> {
    certificate_block([tls], &Stored::for_name(prefix, name)?)
}

fn certificate_block(
    addresses: impl IntoIterator<Item = SocketAddr>,
    files: &Stored,
) -> Result<String> {
    let mut text = String::from("\n    # barbican:begin certificate v1\n");
    for addr in addresses {
        writeln!(text, "    listen {addr} ssl;")?;
    }
    write!(
        text,
        "    ssl_certificate {};\n    ssl_certificate_key {};\n    # barbican:end certificate\n",
        quote(&files.cert)?,
        quote(&files.key)?
    )?;
    Ok(text)
}

// A Debian enable link selects a file, but the transaction must retain the
// link itself and journal the ordinary file below the trusted prefix.
pub(super) fn edit_path(prefix: &Path, source: &Path) -> Result<PathBuf> {
    let relative = source.strip_prefix(prefix)?;
    if relative
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err("site source must lie inside the selected prefix".into());
    }
    let mut parent = prefix.to_path_buf();
    for component in relative.parent().into_iter().flat_map(Path::components) {
        parent.push(component);
        if !std::fs::symlink_metadata(&parent)?.is_dir() {
            return Err("unexpected symlink in configuration directory".into());
        }
    }
    if !std::fs::symlink_metadata(source)?.is_symlink() {
        return Ok(source.to_owned());
    }
    let name = relative.file_name().ok_or("missing site filename")?;
    let available = Path::new("sites-available").join(name);
    if relative.parent() != Some(Path::new("sites-enabled"))
        || std::fs::read_link(source)? != Path::new("..").join(&available)
        || !std::fs::symlink_metadata(prefix.join("sites-available"))?.is_dir()
    {
        return Err("expected a same-name ../sites-available/ enable link".into());
    }
    Ok(prefix.join(available))
}

fn select_site<'a>(
    doc: &'a LoadedConfig,
    primary: &str,
) -> Result<(Option<&'a Directive>, &'a Directive)> {
    let mut candidates = servers(doc).filter(|s| {
        s.children
            .iter()
            .flatten()
            .filter(|n| n.name.value == b"server_name")
            .flat_map(|n| &n.arguments)
            .any(|a| a.value.eq_ignore_ascii_case(primary.as_bytes()))
    });
    let site = candidates
        .next()
        .ok_or("add an explicit server_name for the certificate's first DNS name")?;
    if let Some(second) = candidates.next() {
        if candidates.next().is_some() {
            return Err("certificate deployment needs an unambiguous server_name".into());
        }
        let source = doc
            .sources
            .iter()
            .find(|s| s.path == site.span.file)
            .ok_or("missing site source")?;
        let (http, tls) = crate::sites::redirect_pair(site, second, &source.bytes)?;
        return Ok((Some(http), tls));
    }
    Ok((None, site))
}

pub(super) fn plan(
    prefix: &Path,
    doc: &LoadedConfig,
    profile: &Profile,
    files: &Stored,
) -> Result<Option<Edit>> {
    let (redirect, site) = select_site(doc, &profile.names[0])?;
    let children = site.children.as_ref().ok_or("missing site block")?;
    let source = doc
        .sources
        .iter()
        .find(|s| s.path == site.span.file)
        .ok_or("missing site source")?;
    let offset = site.header_terminator.end.offset;
    let body = source
        .bytes
        .get(offset..site.span.end.offset)
        .ok_or("invalid site offsets")?;
    let text = block(
        redirect
            .unwrap_or(site)
            .children
            .as_deref()
            .ok_or("missing HTTP site")?,
        profile,
        files,
    )?;
    let identity: Vec<_> = children
        .iter()
        .filter(|n| {
            matches!(
                n.name.value.as_slice(),
                b"ssl_certificate" | b"ssl_certificate_key"
            )
        })
        .collect();
    // A site policy can precede the certificate block. Require the exact managed
    // bytes around the two real, direct certificate directives in this source.
    if identity.len() == 2
        && body.windows(text.len()).enumerate().any(|(at, candidate)| {
            let start = offset + at;
            candidate == text.as_bytes()
                && identity.iter().all(|d| {
                    d.span.file == site.span.file
                        && d.span.start.offset >= start
                        && d.span.end.offset <= start + text.len()
                })
        })
    {
        return Ok(None);
    }
    if redirect.is_some()
        || !identity.is_empty()
        || body
            .windows(b"# barbican:begin certificate".len())
            .any(|w| w == b"# barbican:begin certificate")
    {
        return Err("site already has a certificate block; use its existing managed profile or choose one plaintext site".into());
    }
    // Inserting immediately after the opening brace preserves all original bytes, including inline directives.
    let line = site.header_terminator.end.line;
    let start = source.bytes[..offset]
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |i| i + 1);
    let tail = &source.bytes[offset..];
    let end = tail.iter().position(|b| *b == b'\n').unwrap_or(tail.len());
    // Avoid echoing existing directives, which can carry credentials, in previews.
    let diff = if tail[..end].iter().all(u8::is_ascii_whitespace) && start < offset {
        let added = text.trim_start_matches('\n');
        format!(
            "@@ -{line},0 +{},{} @@\n{}",
            line + 1,
            added.lines().count(),
            added.lines().fold(String::new(), |mut output, line| {
                output.push('+');
                output.push_str(line);
                output.push('\n');
                output
            })
        )
    } else {
        format!(
            "Insert after {}:{}\n{}",
            line, site.header_terminator.end.column, text
        )
    };
    let file = edit_path(prefix, &site.span.file)?;
    let (observed, _) =
        super::store::contents(&file, false)?.ok_or("missing editable server configuration")?;
    if observed.as_slice() != source.bytes.as_ref() {
        return Err("server configuration changed during planning".into());
    }
    Ok(Some(Edit {
        source: site.span.file.as_ref().clone(),
        file,
        offset,
        text,
        diff,
    }))
}
