//! Keep the HTTPS destination fixed across methods, aliases and untrusted Host values.
use super::{Directive, Result};
use barbican_admin::sites;
use std::net::SocketAddr;

const BEGIN: &str = "\n# barbican:begin secure redirect v1\n";
const END: &str = "# barbican:end secure redirect\n";
const BEFORE: &str = "    if ($scheme = http) { return 301 https://";
const AFTER: &str = "$request_uri; }\n";

pub(super) fn validate(content: &[u8]) -> Result<()> {
    let authority = std::str::from_utf8(content)?
        .strip_prefix(BEFORE)
        .and_then(|s| s.strip_suffix(AFTER))
        .ok_or("altered managed HTTPS redirect")?;
    let name = match authority.split_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok_and(|p| p > 0) => host,
        None => authority,
        _ => return Err("invalid managed redirect port".into()),
    };
    if sites::name(name)? != name {
        return Err("invalid managed redirect hostname".into());
    }
    Ok(())
}

pub(super) fn leading_bytes(bytes: &[u8]) -> Result<usize> {
    let Some(rest) = bytes.strip_prefix(BEGIN.as_bytes()) else {
        return Ok(0);
    };
    let end = rest
        .iter()
        .position(|&b| b == b'\n')
        .ok_or("incomplete managed redirect")?
        + 1;
    validate(&rest[..end])?;
    if !rest[end..].starts_with(END.as_bytes()) {
        return Err("incomplete managed redirect".into());
    }
    Ok(BEGIN.len() + end + END.len())
}

pub(in crate::sites) fn matches(node: &Directive, url: &[u8]) -> bool {
    node.name.value == b"if"
        && node.arguments.iter().map(|a| a.value.as_slice()).eq([
            b"($scheme".as_slice(),
            b"=",
            b"http)",
        ])
        && matches!(node.children.as_deref(), Some([ret]) if ret.name.value == b"return"
            && ret.children.is_none() && matches!(ret.arguments.as_slice(), [code, dest] if code.value == b"301" && dest.value == url))
}

pub(super) fn insert(servers: &[&Directive], bytes: &mut Vec<u8>, name: &str) -> Result<()> {
    let mut tls = std::collections::BTreeSet::new();
    let mut plain = None;
    for &server in servers {
        for node in server
            .children
            .iter()
            .flatten()
            .filter(|d| d.name.value == b"listen")
        {
            if node.arguments.iter().any(|a| a.value == b"ssl") {
                let addr = node.arguments.first().ok_or("missing TLS address")?;
                let socket: SocketAddr = std::str::from_utf8(&addr.value)?.parse()?;
                tls.insert(socket.port());
            } else if plain
                .replace(server)
                .is_some_and(|p: &Directive| p.span != server.span)
            {
                return Err("expected one HTTP server for the selected site".into());
            }
        }
    }
    let port = tls
        .first()
        .filter(|_| tls.len() == 1)
        .ok_or("configure one HTTPS port for this site before enabling redirect")?;
    let authority = if *port == 443 {
        name.to_owned()
    } else {
        format!("{name}:{port}")
    };
    let server = plain.ok_or("redirect requires an HTTP listener")?;
    let url = format!("https://{authority}$request_uri");
    if servers.len() == 2 && server.children.iter().flatten().any(|d| d.name.value == b"return"
        && matches!(d.arguments.as_slice(), [code, dest] if code.value == b"301" && dest.value == url.as_bytes())) {
        return Ok(());
    }
    let at = server.header_terminator.end.offset;
    if at == 0 || bytes.get(at - 1) != Some(&b'{') {
        return Err("unexpected server block start".into());
    }
    bytes.splice(
        at..at,
        format!("{BEGIN}{BEFORE}{authority}{AFTER}{END}").bytes(),
    );
    Ok(())
}
