//! Render reversible nginx TLS settings for the selected site's listeners.
use super::{Directive, Result};
use barbican_config::{StaticConfig, TlsVersions};
use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::sites) enum Profile {
    Intermediate,
    Modern,
    Strict,
}

impl Profile {
    pub(in crate::sites) fn parse(text: Option<&str>) -> std::result::Result<Self, String> {
        match text {
            Some("intermediate") => Ok(Self::Intermediate),
            Some("modern") => Ok(Self::Modern),
            Some("strict") => Ok(Self::Strict),
            _ => Err("choose --profile intermediate, modern or strict".into()),
        }
    }

    fn protocols(self) -> (&'static str, TlsVersions) {
        match self {
            Self::Intermediate => ("TLSv1.2 TLSv1.3", TlsVersions::Both),
            Self::Modern | Self::Strict => ("TLSv1.3", TlsVersions::V13),
        }
    }
}

const SETTINGS: &[(&str, &str)] = &[
    ("ssl_prefer_server_ciphers", "off"),
    (
        "ssl_ciphers",
        concat!(
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:",
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:",
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
        ),
    ),
    ("ssl_session_cache", "shared:barbican_secure:10m"),
    ("ssl_session_timeout", "1d"),
    ("ssl_session_tickets", "off"),
];

pub(super) fn validate(bytes: &[u8]) -> Result<()> {
    read(bytes, &mut None)
}

pub(super) fn read(bytes: &[u8], ca: &mut Option<std::path::PathBuf>) -> Result<()> {
    let text = std::str::from_utf8(bytes)?;
    if text.is_empty() || !text.ends_with('\n') {
        return Err("invalid managed TLS block".into());
    }
    let mut keys = std::collections::BTreeSet::new();
    for line in text.lines() {
        let (key, value) = line
            .strip_prefix("    ")
            .and_then(|s| s.strip_suffix(';'))
            .and_then(|s| s.split_once(' '))
            .ok_or("altered managed TLS directive")?;
        let client = match key {
            "ssl_verify_client" => value == "optional",
            "ssl_client_certificate" => {
                let path = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .ok_or("altered client CA path")?;
                let path = std::path::Path::new(path);
                barbican_admin::sites::literal_path(path)?;
                if ca.as_deref().is_some_and(|old| old != path) {
                    return Err("inconsistent client CA paths in managed TLS blocks".into());
                }
                *ca = Some(path.to_owned());
                true
            }
            _ => false,
        };
        if !(keys.insert(key)
            && (client
                || SETTINGS.contains(&(key, value))
                || key == "ssl_protocols" && matches!(value, "TLSv1.3" | "TLSv1.2 TLSv1.3")))
        {
            return Err("altered managed TLS directive".into());
        }
    }
    if keys.contains("ssl_client_certificate") != keys.contains("ssl_verify_client") {
        return Err("incomplete managed client authentication directives".into());
    }
    Ok(())
}

pub(super) fn check_client_trust(
    config: &StaticConfig,
    name: &str,
    ca: &std::path::Path,
) -> Result<()> {
    let mut conflict = false;
    config.visit_servers(Some(name), |_, _, identity, _, _| {
        if let Some(id) = identity {
            let auth = &id.policy.client_auth;
            conflict |= auth.mode != barbican_config::ClientVerification::Off
                || auth.client_ca.is_some()
                || auth.trusted_ca.as_deref().is_some_and(|path| path != ca);
        }
    });
    if conflict {
        return Err(
            "review existing client authentication and CA trust before managing optional mTLS"
                .into(),
        );
    }
    Ok(())
}

pub(in crate::sites) fn check_neighbors(old: &StaticConfig, new: &StaticConfig) -> Result<()> {
    for shared in old
        .listeners()
        .iter()
        .filter(|l| !l.tls.is_empty() && l.multiple_servers())
    {
        if new
            .listeners()
            .iter()
            .any(|l| l.listen == shared.listen && l.tls_versions != shared.tls_versions)
        {
            return Err(format!(
                "shared TLS listener {} would change other sites' protocol versions",
                shared.listen
            )
            .into());
        }
    }
    Ok(())
}

pub(super) fn plan(
    config: &StaticConfig,
    servers: &[&Directive],
    bytes: &mut Vec<u8>,
    profile: Profile,
    client_ca: Option<&std::path::Path>,
) -> Result<()> {
    if client_ca.is_some() && profile != Profile::Strict {
        return Err(
            "undo the managed strict TLS policy before changing the client authentication profile"
                .into(),
        );
    }
    let (protocols, versions) = profile.protocols();
    let mut found = false;
    let mut edits = Vec::new();
    for server in servers {
        let children = server.children.as_deref().ok_or("expected server block")?;
        let mut tls = false;
        for listen in children
            .iter()
            .filter(|d| d.name.value == b"listen" && d.arguments.iter().any(|a| a.value == b"ssl"))
        {
            tls = true;
            let address = std::str::from_utf8(&listen.arguments[0].value)?.parse()?;
            let listener = config
                .listeners()
                .iter()
                .find(|l| l.listen == address)
                .ok_or("could not resolve TLS listener")?;
            if listener.multiple_servers() && listener.tls_versions != versions {
                return Err(format!("TLS versions are shared on {address}; update the socket default for all sites together").into());
            }
        }
        if !tls {
            continue;
        }
        found = true;
        let mut body = String::new();
        for (key, value) in
            std::iter::once(("ssl_protocols", protocols)).chain(SETTINGS.iter().copied())
        {
            if let Some(node) = children.iter().find(|d| d.name.value == key.as_bytes()) {
                if !node
                    .arguments
                    .iter()
                    .map(|a| a.value.as_slice())
                    .eq(value.split_whitespace().map(str::as_bytes))
                {
                    return Err(format!(
                        "review the existing {key} at {} before applying this TLS profile",
                        node.span
                    )
                    .into());
                }
            } else {
                writeln!(body, "    {key} {value};")?;
            }
        }
        if let Some(path) = client_ca {
            let path = barbican_admin::sites::literal_path(path)?;
            writeln!(body, "    ssl_client_certificate \"{path}\";")?;
            writeln!(body, "    ssl_verify_client optional;")?;
        }
        if !body.is_empty() {
            edits.push((
                server
                    .span
                    .end
                    .offset
                    .checked_sub(1)
                    .ok_or("missing TLS server terminator")?,
                format!("\n# barbican:begin secure tls v1\n{body}# barbican:end secure tls\n"),
            ));
        }
    }
    if !found {
        return Err("configure an HTTPS listener before applying the TLS profile".into());
    }
    edits.sort_unstable_by_key(|(at, _)| std::cmp::Reverse(*at));
    for (at, edit) in edits {
        if bytes.get(at) != Some(&b'}') {
            return Err("unexpected TLS server terminator".into());
        }
        bytes.splice(at..at, edit.bytes());
    }
    Ok(())
}
