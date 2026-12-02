//! Generate a per-application trust list from the privately cached public CDN ranges.
use super::{Directive, Result};
use std::fmt::Write as _;

const HEADER: &str = "    real_ip_header CF-Connecting-IP;\n";
const PREFIX: &str = "    set_real_ip_from ";

pub(super) fn validate(bytes: &[u8]) -> Result<()> {
    let rules = std::str::from_utf8(bytes)?
        .strip_prefix(HEADER)
        .ok_or("altered managed real IP header")?;
    if rules.is_empty() || !rules.ends_with('\n') {
        return Err("empty or incomplete managed trust list".into());
    }
    for line in rules.lines() {
        let value = line
            .strip_prefix(PREFIX)
            .and_then(|v| v.strip_suffix(';'))
            .ok_or("altered managed trust list")?;
        let (addr, width) = value.split_once('/').ok_or("expected numeric CIDR")?;
        let ip: std::net::IpAddr = addr.parse()?;
        let bits: u8 = width.parse()?;
        if bits == 0 || bits > if ip.is_ipv4() { 32 } else { 128 } {
            return Err("invalid CIDR prefix".into());
        }
    }
    Ok(())
}

fn real_ip(node: &Directive) -> bool {
    matches!(
        node.name.value.as_slice(),
        b"set_real_ip_from" | b"real_ip_header" | b"real_ip_recursive"
    )
}

fn conflict(node: &Directive) -> bool {
    real_ip(node) || node.children.iter().flatten().any(conflict)
}

pub(super) fn plan(
    http: &[Directive],
    server: &Directive,
    ranges: &[String],
) -> Result<(usize, Vec<u8>)> {
    if http.iter().any(real_ip) || conflict(server) {
        return Err(
            "review existing real IP directives before assigning Cloudflare trust to the site"
                .into(),
        );
    }
    let mut block = format!("\n# barbican:begin secure realip v1\n{HEADER}");
    for cidr in ranges {
        writeln!(block, "{PREFIX}{cidr};")?;
    }
    block.push_str("# barbican:end secure realip\n");
    Ok((server.span.end.offset - 1, block.into_bytes()))
}
