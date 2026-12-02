//! Install site-specific admission zones and retain existing inherited policies.
use super::{Directive, Path, Result};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Zone {
    Requests,
    Connections,
    Login,
}

impl Zone {
    const ALL: [Self; 3] = [Self::Requests, Self::Connections, Self::Login];

    fn statements(self, domain: &str) -> (String, String) {
        match self {
            Self::Requests => (
                format!(
                    "limit_req_zone $binary_remote_addr zone=bc_req_{domain}:256k rate=100r/s;"
                ),
                format!("limit_req zone=bc_req_{domain} burst=50 nodelay;"),
            ),
            Self::Connections => (
                format!("limit_conn_zone $binary_remote_addr zone=bc_conn_{domain}:256k;"),
                format!("limit_conn bc_conn_{domain} 32;"),
            ),
            Self::Login => (
                format!(
                    "limit_req_zone $binary_remote_addr zone=bc_login_{domain}:256k rate=5r/m;"
                ),
                format!("limit_req zone=bc_login_{domain} burst=2 nodelay;"),
            ),
        }
    }
}

pub(super) fn validate(path: &Path, content: &[u8]) -> Result<()> {
    let domain = path
        .file_stem()
        .and_then(|v| v.to_str())
        .ok_or("missing site name")?;
    let mut allowed: BTreeSet<_> = Zone::ALL
        .into_iter()
        .flat_map(|z| {
            let (declaration, rule) = z.statements(domain);
            [declaration, format!("    {rule}")]
        })
        .collect();
    allowed.insert("    client_body_timeout 10s;".to_owned());
    allowed.insert("    client_max_body_size 1m;".to_owned());
    let text = std::str::from_utf8(content)?;
    if text.is_empty() || !text.ends_with('\n') || text.lines().any(|line| !allowed.contains(line))
    {
        return Err("unrecognized directive in managed limits block".into());
    }
    Ok(())
}

fn block(lines: &str) -> Vec<u8> {
    format!("\n# barbican:begin secure limits v1\n{lines}# barbican:end secure limits\n")
        .into_bytes()
}

fn contains(nodes: &[Directive], key: &[u8]) -> bool {
    nodes.iter().any(|d| d.name.value == key)
}

fn login_locations(
    path: &Path,
    parent: &Directive,
    name: &str,
    used: &mut BTreeSet<Zone>,
    edits: &mut Vec<(usize, Vec<u8>)>,
) -> Result<()> {
    let children = parent
        .children
        .as_deref()
        .ok_or("expected a location scope")?;
    if contains(children, b"limit_req") {
        return Ok(());
    }
    for loc in children.iter().filter(|d| d.name.value == b"location") {
        let args = loc.arguments.as_slice();
        let uri = match args {
            [uri] => Some(&uri.value),
            [op, uri] if matches!(op.value.as_slice(), b"=" | b"^~") => Some(&uri.value),
            _ => None,
        };
        if uri.is_some_and(|v| matches!(v.as_slice(), b"/login" | b"/wp-login.php")) {
            if !loc
                .children
                .as_deref()
                .is_some_and(|v| contains(v, b"limit_req"))
            {
                if loc.span.file.as_path() != path {
                    return Err(format!(
                        "configure the login limit in the included file at {}",
                        loc.span
                    )
                    .into());
                }
                let (_, rule) = Zone::Login.statements(name);
                edits.push((
                    loc.header_terminator.end.offset,
                    block(&format!("    {rule}\n")),
                ));
                used.insert(Zone::Login);
            }
        } else {
            login_locations(path, loc, name, used, edits)?;
        }
    }
    Ok(())
}

pub(super) fn plan(
    path: &Path,
    name: &str,
    http: &[Directive],
    servers: &[&Directive],
    bytes: &mut Vec<u8>,
) -> Result<()> {
    use std::fmt::Write as _;
    let mut used = BTreeSet::new();
    let mut edits = Vec::new();
    let first = servers
        .first()
        .ok_or("expected a site server")?
        .span
        .start
        .offset;
    for &server in servers {
        let children = server
            .children
            .as_deref()
            .ok_or("expected a server block")?;
        if servers.len() > 1
            && !children
                .iter()
                .any(|d| d.name.value == b"listen" && d.arguments.iter().any(|a| a.value == b"ssl"))
        {
            continue;
        }
        let mut rules = String::new();
        if !contains(http, b"client_max_body_size") && !contains(children, b"client_max_body_size")
        {
            rules.push_str("    client_max_body_size 1m;\n");
        }
        if !contains(http, b"client_body_timeout") && !contains(children, b"client_body_timeout") {
            rules.push_str("    client_body_timeout 10s;\n");
        }
        for (zone, key) in [
            (Zone::Requests, b"limit_req".as_slice()),
            (Zone::Connections, b"limit_conn"),
        ] {
            if !contains(http, key) && !contains(children, key) {
                let (_, directive) = zone.statements(name);
                writeln!(rules, "    {directive}")?;
                used.insert(zone);
            }
        }
        if !rules.is_empty() {
            edits.push((server.span.end.offset - 1, block(&rules)));
        }
        if !contains(http, b"limit_req") {
            login_locations(path, server, name, &mut used, &mut edits)?;
        }
    }
    if !used.is_empty() {
        let mut zones = String::new();
        for zone in used {
            writeln!(zones, "{}", zone.statements(name).0)?;
        }
        edits.push((first, block(&zones)));
    }
    edits.sort_unstable_by_key(|(at, _)| std::cmp::Reverse(*at));
    for (at, data) in edits {
        bytes.splice(at..at, data);
    }
    Ok(())
}
