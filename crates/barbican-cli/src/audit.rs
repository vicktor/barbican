//! Read-only checks of effective local virtual-host policy.
mod browser;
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
    external: Option<String>,
    resolve: Option<std::net::IpAddr>,
    ca: Option<std::path::PathBuf>,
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
            external: None,
            resolve: None,
            ca: None,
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
                "-c" => opts.config = value()?.into(),
                "-p" => opts.prefix = value()?.into(),
                "--json" => req.json = true,
                "--min-severity" => {
                    req.min = Severity::parse(value()?.to_str().unwrap_or_default())?;
                }
                "--fail-on" => {
                    req.fail = Some(Severity::parse(value()?.to_str().unwrap_or_default())?);
                }
                "--external" if !selected => {
                    req.external = Some(value()?.into_string().map_err(|_| "invalid HTTPS URL")?);
                    selected = true;
                }
                "--resolve" if req.resolve.is_none() => {
                    req.resolve = Some(
                        value()?
                            .to_str()
                            .and_then(|v| v.parse().ok())
                            .ok_or("expected loopback IP address")?,
                    );
                }
                "--ca-bundle" if req.ca.is_none() => req.ca = Some(value()?.into()),
                "--all" if !selected => selected = true,
                name if !selected && !name.starts_with('-') => {
                    req.domain =
                        Some(barbican_admin::sites::name(name).map_err(|e| e.to_string())?);
                    selected = true;
                }
                _ => return Err("unsupported audit option or multiple site selectors".into()),
            }
        }
        if req.external.is_none() && (req.ca.is_some() || req.resolve.is_some()) {
            return Err("--ca-bundle and --resolve require --external".into());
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
const CIPHERS: Rule = Rule {
    id: "tls_ciphers",
    level: Severity::High,
    description: "TLS suites must meet the managed AEAD baseline.",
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
const PRIVATE_PATHS: Rule = Rule {
    id: "private_path_guards",
    level: Severity::Medium,
    description: "Synthetic unauthenticated GETs for dotfiles and backup names must be rejected before content handling.",
    remedy: "hide",
};
const TELEMETRY: Rule = Rule {
    id: "telemetry_access",
    level: Severity::Medium,
    description: "For the audit client, metrics and status paths must be denied or absent. Application responses cannot be confirmed offline.",
    remedy: "Restrict /metrics, /stub_status and /nginx_status in this virtual host and validate with barbican -t.",
};
const REDIRECT: Rule = Rule {
    id: "https_redirect",
    level: Severity::Medium,
    description: "The HTTP listener must redirect the test URI to a configured HTTPS port for this site and preserve its path and query.",
    remedy: "redirect",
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
const CHAIN: Rule = Rule {
    id: "certificate_issuer_links",
    level: Severity::High,
    description: "Each supplied issuer must be a distinct signing CA for the preceding certificate.",
    remedy: "Install the leaf followed by its issuing intermediates, in order.",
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
    suites: BTreeMap<std::net::SocketAddr, Vec<Value>>,
    tls_ports: std::collections::BTreeSet<u16>,
    redirect_ports: std::collections::BTreeSet<Option<u16>>,
    sources: std::collections::BTreeSet<std::path::PathBuf>,
}
impl Site {
    fn routing(
        &mut self,
        config: &barbican_config::StaticConfig,
        server: &barbican_config::StaticServer,
        domain: &str,
        port: u16,
        tls: bool,
    ) {
        use barbican_http::policy_check::{Decision, evaluate};
        const SAMPLE: &str = "/barbican-audit/path?check=1";
        if tls {
            self.tls_ports.insert(port);
        } else {
            let redirect = evaluate(config, server, domain, SAMPLE, false)
                .ok()
                .and_then(|d| {
                    let Decision::Response(301 | 308, Some(location)) = d else {
                        return None;
                    };
                    let authority = location
                        .to_str()
                        .ok()?
                        .strip_prefix("https://")?
                        .strip_suffix(SAMPLE)?;
                    let (name, port) = match authority.rsplit_once(':') {
                        Some((name, port)) => (name, port.parse::<u16>().ok()?),
                        None => (authority, 443),
                    };
                    (name.eq_ignore_ascii_case(domain)
                        || name.as_bytes().eq_ignore_ascii_case(&server.primary_name))
                    .then_some(port)
                });
            self.redirect_ports.insert(redirect);
            if redirect.is_some() {
                return;
            }
        }
        let denied = [
            "/.env",
            "/.git/config",
            "/.htaccess",
            "/test.sql",
            "/test.bak",
            "/file~",
        ]
        .iter()
        .all(|path| {
            matches!(
                evaluate(config, server, domain, path, tls),
                Ok(Decision::Response(401 | 403 | 404 | 444, _))
            )
        });
        self.check(&PRIVATE_PATHS, denied);
        self.check(
            &TELEMETRY,
            barbican_http::policy_check::telemetry_guarded(config, server, domain, tls),
        );
    }
    fn browser_headers(&mut self, policies: &[StaticFiles]) {
        for files in policies {
            browser::check(self, |name| configured_field(files, name));
            self.check(
                &HSTS,
                configured_field(files, "strict-transport-security").is_some_and(positive_hsts),
            );
            self.check(
                &NOSNIFF,
                configured_field(files, "x-content-type-options")
                    .is_some_and(|v| v.eq_ignore_ascii_case("nosniff")),
            );
        }
    }
    fn ciphers(
        &mut self,
        listener: &barbican_config::StaticListener,
        id: &barbican_config::TlsIdentity,
    ) {
        let suites = barbican_tls::configured_suites(&id.policy, listener.tls_versions);
        self.check(
            &CIPHERS,
            !suites.is_empty() && suites.iter().all(|s| s.approved),
        );
        self.suites.insert(
            listener.listen,
            suites
                .iter()
                .map(|s| json!({"version":s.version,"cipher":s.name}))
                .collect(),
        );
    }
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
        if let Ok((info, _)) = &chain
            && let Some(valid) = info.issuer_links_valid
        {
            self.check(&CHAIN, valid);
        }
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

fn configured_field<'a>(files: &'a StaticFiles, name: &str) -> Option<&'a str> {
    let mut matching = files
        .response_headers
        .as_ref()?
        .iter()
        .filter(|h| h.name.as_str() == name && !h.value.is_empty());
    let field = matching.next()?;
    if field.always && matching.next().is_none() {
        field.value.to_str().ok()
    } else {
        None
    }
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
        println!("{domain}: {passed}/{total} applicable checks passed ({score}%)");
    }
    for (rule, passes) in site.checks.values() {
        if *passes {
            continue;
        }
        failed |= req.fail.is_some_and(|threshold| rule.level >= threshold);
        if rule.level < req.min {
            continue;
        }
        let remediation = match rule.remedy {
            measure @ ("tls" | "hsts" | "headers" | "limits" | "hide" | "redirect") => {
                if barbican_admin::sites::name(domain).is_ok() {
                    format!("barbican secure {domain} --only {measure} --dry-run")
                } else {
                    format!("Review the {measure} policy for this endpoint.")
                }
            }
            text => text.to_owned(),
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
    let mut row = json!({"site":domain,"sources":site.sources,"passed":passed,"evaluated":site.checks.len(),"rules":site.checks.keys().collect::<Vec<_>>(),
        "score":score,"findings":findings});
    if !site.suites.is_empty() {
        row["configured_suites"] = json!(site.suites);
        if !req.json {
            for (addr, suites) in &site.suites {
                for suite in suites {
                    println!(
                        "  {addr} {} {}",
                        suite["version"].as_str().unwrap_or_default(),
                        suite["cipher"].as_str().unwrap_or_default()
                    );
                }
            }
        }
    }
    (row, failed)
}

const LIVE_HTTPS: Rule = Rule {
    id: "verified_https",
    level: Severity::High,
    description: "At least one TLS handshake and root HEAD request must succeed with hostname and chain verification.",
    remedy: "Check the endpoint certificate, trust chain, listener and HTTP configuration.",
};
const LIVE_TLS13: Rule = Rule {
    id: "verified_tls13",
    level: Severity::Medium,
    description: "The endpoint must complete TLS 1.3 and answer a root HEAD request.",
    remedy: "Check TLS 1.3 support on the observed TLS terminator.",
};
const LIVE_HSTS: Rule = Rule {
    id: "root_hsts",
    level: Severity::Medium,
    description: "The observed root response must carry one HSTS field with a positive max-age.",
    remedy: "Review HSTS on the observed HTTPS endpoint.",
};
const LIVE_TOKENS: Rule = Rule {
    id: "server_version",
    level: Severity::Low,
    description: "The HTTPS root response must omit explicit product/version tokens in the Server field.",
    remedy: "Review server_tokens and the Server field at the observed TLS terminator.",
};
const LIVE_NOSNIFF: Rule = Rule {
    id: "root_nosniff",
    level: Severity::Low,
    description: "The observed root response must carry one X-Content-Type-Options: nosniff field.",
    remedy: "Review the response headers on the observed HTTPS endpoint.",
};

fn external(url: &str, req: &Request) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let result = rt
        .block_on(barbican_tls::observation::observe(
            url,
            req.resolve,
            req.ca.as_deref(),
        ))
        .map_err(|e| e.to_string())?;
    let mut versions = Vec::new();
    let mut site = Site::default();
    let connected = result.tls12.is_ok() || result.tls13.is_ok();
    site.check(&LIVE_HTTPS, connected);
    site.check(&LIVE_TLS13, result.tls13.is_ok());
    for (name, result) in [("TLSv1.2", result.tls12), ("TLSv1.3", result.tls13)] {
        match result {
            Ok(observed) => {
                let field = |key: &str| {
                    let mut values = observed.headers.get_all(key).iter();
                    let value = values.next()?.to_str().ok()?;
                    values.next().is_none().then_some(value)
                };
                site.check(
                    &LIVE_TOKENS,
                    observed
                        .headers
                        .get_all("server")
                        .iter()
                        .all(|v| v.to_str().is_ok_and(|text| !text.contains('/'))),
                );
                site.check(&CIPHERS, observed.approved);
                browser::check(&mut site, field);
                site.check(
                    &LIVE_HSTS,
                    field("strict-transport-security").is_some_and(positive_hsts),
                );
                site.check(
                    &LIVE_NOSNIFF,
                    field("x-content-type-options")
                        .is_some_and(|v| v.eq_ignore_ascii_case("nosniff")),
                );
                if !req.json {
                    println!(
                        "{name} {} {} HTTP {}",
                        observed.peer, observed.cipher, observed.status
                    );
                }
                versions.push(json!({"version":name,"verified":true,"peer":observed.peer,"cipher":observed.cipher,"status":observed.status}));
            }
            Err(error) => {
                if !req.json {
                    println!("{name}: {error}");
                }
                versions.push(json!({"version":name,"verified":false,"error":error.to_string()}));
            }
        }
    }
    let (row, failed) = report(url, &site, req);
    if req.json {
        println!(
            "{}",
            json!({"scope":"live HTTPS root response","endpoint":url,"versions":versions,"observation":row})
        );
    }
    if !connected {
        return Err("no verified HTTPS root response".into());
    }
    if failed {
        return Err("audit findings reached the failure threshold".into());
    }
    Ok(())
}

pub(crate) fn run(opts: &Options, req: &Request) -> Result<(), String> {
    if let Some(url) = &req.external {
        return external(url, req);
    }
    let config = crate::load_static(opts)?;
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs(),
    )
    .map_err(|e| e.to_string())?;
    let mut tunnels = false;
    let mut sites: BTreeMap<String, Site> = BTreeMap::new();
    config.visit_servers(
        req.domain.as_deref(),
        |listener, server, identity, source: &Path, policies| {
            tunnels |= !listener.connect_allow.is_empty();
            let name = String::from_utf8_lossy(&server.primary_name);
            let domain = req.domain.as_deref().unwrap_or(&name);
            let label = if domain.is_empty() {
                format!("(unnamed on {})", listener.listen)
            } else {
                domain.to_ascii_lowercase()
            };
            let site = sites.entry(label).or_default();
            site.sources.insert(source.into());
            site.routing(
                &config,
                server,
                domain,
                listener.listen.port(),
                identity.is_some(),
            );
            site.check(&CONFIG_MODE, protected_file(source, 0o022));
            if let Some(id) = identity {
                site.certificate(id, domain, now);
                site.ciphers(listener, id);
                site.tls = true;
                site.check(&TLS13, listener.tls_versions != TlsVersions::V12);
                site.browser_headers(policies);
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
        if site.tls && !site.redirect_ports.is_empty() {
            site.check(
                &REDIRECT,
                site.redirect_ports
                    .iter()
                    .all(|p| p.is_some_and(|p| site.tls_ports.contains(&p))),
            );
        }
        let (row, fail) = report(&name, &site, req);
        failed |= fail;
        rows.push(row);
    }
    if req.json {
        println!(
            "{}",
            json!({"scope":"local configuration","sites":rows,"native_http":{"directory_listings":false,"connect_tunneling":tunnels,"server_version_in_builtin_responses":false}})
        );
    } else {
        println!(
            "Directory listings are disabled. Authenticated CONNECT enabled: {tunnels}. Built-in Server fields omit the version."
        );
    }
    if failed {
        Err("audit findings reached the failure threshold".into())
    } else {
        Ok(())
    }
}
