//! Read-only checks of effective local virtual-host policy.
use crate::options::Options;
use barbican_config::{Endpoint, StaticFiles, TlsVersions};
use serde_json::{Value, json};
use std::os::unix::fs::MetadataExt;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{collections::BTreeMap, ffi::OsString, path::Path};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            _ => Err("expected low, medium or high".into()),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

pub(crate) struct Request {
    domain: Option<String>,
    json: bool,
    min: Severity,
    fail: Option<Severity>,
}

impl Request {
    pub fn parse(
        mut args: impl Iterator<Item = OsString>,
        opts: &mut Options,
    ) -> Result<Self, String> {
        let mut req = Self {
            domain: None,
            json: false,
            min: Severity::Low,
            fail: None,
        };
        let mut selected = false;
        while let Some(arg) = args.next() {
            let mut value = || {
                args.next()
                    .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"-"))
                    .ok_or("expected an option value")
            };
            match arg.to_str().ok_or("expected a UTF-8 argument")? {
                "-c" => opts.config=value()?.into(), "-p" => opts.prefix=value()?.into(),
                "--json" => req.json=true,
                "--min-severity" => req.min=Severity::parse(value()?.to_str().unwrap_or_default())?,
                "--fail-on" => req.fail=Some(Severity::parse(value()?.to_str().unwrap_or_default())?),
                "--all" if !selected => selected=true,
                name if !selected && !name.starts_with('-') => {
                    req.domain=Some(barbican_admin::sites::name(name).map_err(|e|e.to_string())?); selected=true;
                }
                _ => return Err("use audit [DOMAIN|--all] [--json] [--min-severity LEVEL] [--fail-on LEVEL] [-p PREFIX] [-c FILE]".into()),
            }
        }
        Ok(req)
    }
}

struct Rule {
    id: &'static str,
    level: Severity,
    description: &'static str,
    remedy: &'static str,
}

const HTTPS: Rule = Rule {
    id: "https",
    level: Severity::High,
    description: "At least one listener for this hostname must serve TLS.",
    remedy: "Configure a certificate and HTTPS listener for this site.",
};
const TLS13: Rule = Rule {
    id: "tls13",
    level: Severity::Medium,
    description: "Every TLS listener for the site must offer TLS 1.3.",
    remedy: "tls",
};
const HSTS: Rule = Rule {
    id: "hsts",
    level: Severity::Medium,
    description: "Each HTTPS scope must emit one HSTS field with a positive max-age, including on errors.",
    remedy: "hsts",
};
const NOSNIFF: Rule = Rule {
    id: "nosniff",
    level: Severity::Low,
    description: "Each HTTPS scope must emit a single X-Content-Type-Options: nosniff field, including on errors.",
    remedy: "headers",
};
const LOGIN: Rule = Rule {
    id: "login_rate",
    level: Severity::Medium,
    description: "The application scope selected for /login or /wp-login.php must have a per-client request limit.",
    remedy: "limits",
};
const UPSTREAM: Rule = Rule {
    id: "upstream_http",
    level: Severity::High,
    description: "Plain HTTP proxy peers must be Unix sockets or loopback addresses.",
    remedy: "Use a loopback HTTP endpoint or a local Unix socket in proxy_pass.",
};

const CERT: Rule = Rule {
    id: "certificate_validity",
    level: Severity::High,
    description: "The public chain must be readable and each supplied certificate must be within its validity period.",
    remedy: "Install a current PEM certificate chain for this listener.",
};
const CERT_NAME: Rule = Rule {
    id: "certificate_name",
    level: Severity::High,
    description: "The selected leaf certificate must cover the literal hostname.",
    remedy: "Install the certificate issued for this hostname on its TLS listener.",
};
const KEY_MODE: Rule = Rule {
    id: "key_permissions",
    level: Severity::High,
    description: "The TLS key must be a regular file with no other-user access or group write or execute bits.",
    remedy: "Review the configured key owner, group and file mode with its custodian.",
};
const CONFIG_MODE: Rule = Rule {
    id: "site_config_permissions",
    level: Severity::High,
    description: "The virtual server source must be a regular file without group or other write bits.",
    remedy: "Remove group and other write access on the listed site configuration file.",
};

#[derive(Default)]
struct Site {
    checks: BTreeMap<&'static str, (&'static Rule, bool)>,
    tls: bool,
    sources: std::collections::BTreeSet<std::path::PathBuf>,
}
impl Site {
    fn certificate(&mut self, id: &barbican_config::TlsIdentity, name: &str, now: i64) {
        let literal = barbican_admin::sites::name(name).ok();
        let chain = barbican_tls::inventory::inspect(&id.certificate, literal.as_deref(), now);
        self.check(
            &CERT,
            chain.as_ref().is_ok_and(|(c, _)| {
                c.chain
                    .iter()
                    .all(|crt| crt.not_before <= now && now < crt.not_after)
            }),
        );
        if literal.is_some() {
            self.check(&CERT_NAME, chain.is_ok_and(|(_, matched)| matched));
        }
        self.check(&KEY_MODE, protected_file(&id.key, 0o037));
    }
    fn check(&mut self, rule: &'static Rule, passed: bool) {
        self.checks.entry(rule.id).or_insert((rule, true)).1 &= passed;
    }
}

fn protected_file(path: &Path, denied: u32) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.mode() & denied == 0)
}

fn one_header(files: &StaticFiles, name: &str, test: impl FnOnce(&str) -> bool) -> bool {
    let Some(headers) = &files.response_headers else {
        return false;
    };
    let mut matching = headers
        .iter()
        .filter(|h| h.name.as_str() == name && !h.value.is_empty());
    matching
        .next()
        .is_some_and(|h| h.always && h.value.to_str().is_ok_and(test))
        && matching.next().is_none()
}

fn positive_hsts(value: &str) -> bool {
    let mut age = None;
    let mut seen = std::collections::BTreeSet::new();
    for field in value.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (key, val) = field
            .split_once('=')
            .map_or((field, None), |(k, v)| (k.trim(), Some(v.trim())));
        if !seen.insert(key.to_ascii_lowercase()) {
            return false;
        }
        if key.eq_ignore_ascii_case("max-age") {
            let Some(val) = val else {
                return false;
            };
            let val = val
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(val);
            age = Some(
                !val.is_empty()
                    && val.bytes().all(|c| c.is_ascii_digit())
                    && val.bytes().any(|c| c != b'0'),
            );
        } else if key.eq_ignore_ascii_case("includeSubDomains") && val.is_some() {
            return false;
        }
    }
    age == Some(true)
}

fn loopback(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V6(v) => {
            v.is_loopback() || v.to_ipv4_mapped().is_some_and(|v| v.is_loopback())
        }
        std::net::IpAddr::V4(v) => v.is_loopback(),
    }
}

fn local_peer(endpoint: &Endpoint) -> bool {
    match endpoint {
        Endpoint::Unix(_) => true,
        Endpoint::Socket(addr) => loopback(addr.ip()),
        Endpoint::Group(group) => group
            .peers
            .iter()
            .filter(|p| !p.down)
            .all(|p| loopback(p.address.ip())),
    }
}

fn report(domain: &str, site: &Site, req: &Request) -> (Value, bool) {
    let mut failed = false;
    let mut findings = Vec::new();
    let passed = site.checks.values().filter(|(_, ok)| *ok).count();
    let total = site.checks.len();
    let score = 100 * passed / total;
    if !req.json {
        println!("{domain}: {passed}/{total} applicable local checks passed ({score}%)");
    }
    for (rule, passes) in site.checks.values() {
        if *passes {
            continue;
        }
        failed |= req.fail.is_some_and(|threshold| rule.level >= threshold);
        if rule.level < req.min {
            continue;
        }
        let remediation = match rule.id {
            "tls13" | "hsts" | "nosniff" | "login_rate"
                if barbican_admin::sites::name(domain).is_ok() =>
            {
                format!("barbican secure {domain} --only {} --dry-run", rule.remedy)
            }
            "tls13" | "hsts" | "nosniff" | "login_rate" => format!(
                "Review the {} policy in the listed source files.",
                rule.remedy
            ),
            _ => rule.remedy.to_owned(),
        };
        if !req.json {
            println!(
                "  {} [{}] {} {}",
                rule.id,
                rule.level.name(),
                rule.description,
                remediation
            );
        }
        findings.push(json!({"rule":rule.id,"severity":rule.level.name(),"description":rule.description,"remediation":remediation}));
    }
    (
        json!({"site":domain,"sources":site.sources,"passed":passed,"evaluated":site.checks.len(),"rules":site.checks.keys().collect::<Vec<_>>(),
        "score":score,"findings":findings}),
        failed,
    )
}

pub(crate) fn run(opts: &Options, req: &Request) -> Result<(), String> {
    let config = crate::load_static(opts)?;
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs(),
    )
    .map_err(|e| e.to_string())?;
    let mut sites: BTreeMap<String, Site> = BTreeMap::new();
    config.visit_servers(
        req.domain.as_deref(),
        |listener, server, identity, source: &Path, policies| {
            let name = String::from_utf8_lossy(&server.primary_name);
            let domain = req.domain.as_deref().unwrap_or(&name);
            let label = if domain.is_empty() {
                format!("(unnamed on {})", listener.listen)
            } else {
                domain.to_ascii_lowercase()
            };
            let site = sites.entry(label).or_default();
            site.sources.insert(source.into());
            site.check(&CONFIG_MODE, protected_file(source, 0o022));
            if let Some(id) = identity {
                site.certificate(id, domain, now);
                site.tls = true;
                site.check(&TLS13, listener.tls_versions != TlsVersions::V12);
                for files in policies {
                    site.check(
                        &HSTS,
                        one_header(files, "strict-transport-security", positive_hsts),
                    );
                    site.check(
                        &NOSNIFF,
                        one_header(files, "x-content-type-options", |v| {
                            v.eq_ignore_ascii_case("nosniff")
                        }),
                    );
                }
            }
            for uri in [b"/login".as_slice(), b"/wp-login.php"] {
                match server.select(uri).map(|scope| &config.files()[scope]) {
                    Ok(policy)
                        if policy.proxy_pass.is_some()
                            || policy.fastcgi.is_some()
                            || policy.gateway.is_some() =>
                    {
                        site.check(&LOGIN, policy.limit_req.is_some());
                    }
                    Err(_) => site.check(&LOGIN, false),
                    _ => {}
                }
            }
            for proxy in policies.iter().filter_map(|f| f.proxy_pass.as_ref()) {
                site.check(&UPSTREAM, local_peer(&proxy.endpoint));
            }
        },
    );
    if sites.is_empty() {
        return Err("no active virtual server matches the requested site".into());
    }
    let mut failed = false;
    let mut rows = Vec::new();
    for (name, mut site) in sites {
        site.check(&HTTPS, site.tls);
        let (row, fail) = report(&name, &site, req);
        failed |= fail;
        rows.push(row);
    }
    if req.json {
        println!("{}", json!({"scope":"local configuration","sites":rows}));
    }
    if failed {
        Err("audit findings reached the failure threshold".into())
    } else {
        Ok(())
    }
}
