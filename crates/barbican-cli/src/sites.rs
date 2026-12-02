//! Install a portable site and verify its live application through the control generation.
use crate::{managed::verify, options::Options};
use barbican_admin::{Change, Desired, ExpectedFile, Journal, sites};
use barbican_config::{Argument, Directive};
use serde_json::json;
use std::{
    ffi::OsString,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tokio::runtime::Runtime;

mod change;
mod edit;
mod https;
mod secure;
pub(super) use change::ChangeSite;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) struct New {
    app: sites::Kind,
    names: Vec<String>,
    root: PathBuf,
    pool: Option<String>,
    upstream: Option<String>,
    listen: SocketAddr,
    https_port: Option<u16>,
    security: Option<secure::tls::Profile>,
    ca_options: Vec<OsString>,
    socket: PathBuf,
    state: PathBuf,
    dry: bool,
    json: bool,
}

pub(super) fn parse(
    mut args: impl Iterator<Item = OsString>,
    opts: &mut Options,
) -> std::result::Result<crate::options::Action, String> {
    use crate::options::Action;
    let op = args.next().ok_or("expected site new, list or show")?;
    let name = match op.to_str() {
        Some("new") => return Ok(Action::NewSite(Box::new(New::parse(args, opts)?))),
        Some(op @ ("enable" | "disable" | "remove" | "edit")) => {
            return Ok(Action::SiteChange(ChangeSite::parse(op, args, opts)?));
        }
        Some("list") => None,
        Some("show") => Some(
            args.next()
                .and_then(|v| v.into_string().ok())
                .ok_or("expected site name")?,
        ),
        _ => return Err("expected site new, list or show".into()),
    };
    let mut json = false;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--json") => json = true,
            Some("-p") => opts.prefix = args.next().ok_or("expected prefix")?.into(),
            Some("-c") => {
                opts.config = args.next().ok_or("expected configuration filename")?.into();
            }
            _ => return Err("use site list or site show DOMAIN with [-p PREFIX] [--json]".into()),
        }
    }
    Ok(Action::SiteInventory { name, json })
}

fn parse_kind(value: Option<&str>) -> std::result::Result<sites::Kind, String> {
    Ok(match value {
        Some("static") => sites::Kind::Static,
        Some("wordpress") => sites::Kind::Wordpress,
        Some("php") => sites::Kind::Php,
        Some("laravel") => sites::Kind::Laravel,
        Some("proxy") => sites::Kind::Proxy,
        Some("python") => sites::Kind::Python,
        Some("redirect") => sites::Kind::Redirect,
        _ => {
            return Err(
                "supported site types: static, php, wordpress, laravel, python, proxy, redirect"
                    .into(),
            );
        }
    })
}

impl New {
    fn validate_backend(&self) -> std::result::Result<(), String> {
        let valid = match self.app {
            sites::Kind::Static => self.upstream.is_none() && self.pool.is_none(),
            sites::Kind::Php | sites::Kind::Laravel | sites::Kind::Wordpress => {
                self.upstream.is_none()
            }
            sites::Kind::Proxy | sites::Kind::Python | sites::Kind::Redirect => {
                self.pool.is_none() && self.upstream.is_some()
            }
        };
        if !valid {
            return Err("select backend options for the requested application type".into());
        }
        Ok(())
    }

    fn configure_https(&mut self, automatic: bool) -> std::result::Result<(), String> {
        if automatic {
            if *self.https_port.get_or_insert(443) == self.listen.port() {
                return Err("HTTP and HTTPS require distinct ports".into());
            }
        } else if self.https_port.is_some() || !self.ca_options.is_empty() {
            return Err("certificate options require automatic HTTPS".into());
        }
        Ok(())
    }

    fn finish(
        &mut self,
        typed: bool,
        automatic: bool,
        yes: bool,
    ) -> std::result::Result<(), String> {
        if !typed {
            return Err(
                "use site new DOMAIN --type static|php|wordpress|laravel|python|proxy|redirect [--https auto|off] [--dry-run] [--root PATH] [--php-fpm ENDPOINT | --upstream ORIGIN]".into(),
            );
        }
        if self.security.is_some() && (!automatic || (!self.dry && !yes)) {
            return Err("site new --secure requires automatic HTTPS; preview with --dry-run or acknowledge the security profile with --yes".into());
        }
        if yes && self.security.is_none() {
            return Err("--yes requires --secure on site new".into());
        }
        self.configure_https(automatic)?;
        self.validate_backend()?;
        if matches!(self.app, sites::Kind::Laravel) {
            self.root.push("public");
        }
        Ok(())
    }

    pub(super) fn parse(
        mut args: impl Iterator<Item = OsString>,
        opts: &mut Options,
    ) -> std::result::Result<Self, String> {
        let domain = args
            .next()
            .and_then(|v| v.into_string().ok())
            .ok_or("expected a site name")?;
        let mut names = vec![sites::name(&domain).map_err(|e| e.to_string())?];
        let (state, socket) = crate::managed::administration_paths();
        let mut current = Self {
            names: Vec::new(),
            app: sites::Kind::Php,
            root: Path::new("/var/www").join(&names[0]),
            pool: None,
            upstream: None,
            listen: SocketAddr::from(([127, 0, 0, 1], 80)),
            https_port: None,
            security: None,
            ca_options: Vec::new(),
            socket,
            state,
            dry: false,
            json: false,
        };
        let mut typed = false;
        let mut automatic = true;
        let mut yes = false;
        while let Some(flag) = args.next() {
            let mut value = || {
                args.next()
                    .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"-"))
                    .ok_or("expected a site option value")
            };
            match flag.to_str() {
                Some("--type") => {
                    current.app = parse_kind(value()?.to_str())?;
                    typed = true;
                }
                Some("--secure") if current.security.is_none() => {
                    current.security = Some(secure::tls::Profile::parse(value()?.to_str())?);
                }
                Some("--yes") => yes = true,
                Some("--https") => {
                    automatic = match value()?.to_str() {
                        Some("auto") => true,
                        Some("off") => false,
                        _ => return Err("use --https auto or off".into()),
                    };
                }
                Some("--ca" | "--ca-bundle" | "--email") => {
                    current.ca_options.push(flag);
                    current.ca_options.push(value()?);
                }
                Some("--staging") => current.ca_options.push(flag),
                Some("--https-port") => {
                    current.https_port = Some(
                        value()?
                            .to_str()
                            .and_then(|s| s.parse::<u16>().ok())
                            .filter(|&p| p != 0)
                            .ok_or("expected a nonzero HTTPS port")?,
                    );
                }
                Some("--aliases") => {
                    let aliases = value()?.into_string().map_err(|_| "invalid site aliases")?;
                    for alias in aliases.split(',') {
                        names.push(sites::name(alias).map_err(|e| e.to_string())?);
                    }
                }
                Some("--root") => current.root = value()?.into(),
                Some("--php-fpm") => {
                    current.pool = Some(
                        value()?
                            .into_string()
                            .map_err(|_| "invalid pool endpoint")?,
                    );
                }
                Some("--upstream") => {
                    current.upstream =
                        Some(value()?.into_string().map_err(|_| "invalid upstream")?);
                }
                Some("--listen") => {
                    current.listen = value()?
                        .to_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or("expected a numeric listen address and port")?;
                }
                Some("--socket") => current.socket = value()?.into(),
                Some("--state-dir") => current.state = value()?.into(),
                Some("-p") => opts.prefix = value()?.into(),
                Some("-c") => opts.config = value()?.into(),
                Some("--dry-run") => current.dry = true,
                Some("--json") => current.json = true,
                _ => return Err("unsupported site new option".into()),
            }
        }
        current.finish(typed, automatic, yes)?;
        current.names = names;
        Ok(current)
    }
}

fn present(path: &Path) -> std::io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub(crate) struct Endpoint {
    addr: SocketAddr,
    tls: Vec<SocketAddr>,
    names: Vec<String>,
}

/// Recognize a dedicated HTTP redirect and its TLS application in the same site file.
pub(crate) fn redirect_pair<'a>(
    a: &'a Directive,
    b: &'a Directive,
    source: &[u8],
) -> Result<(&'a Directive, &'a Directive)> {
    fn arguments<'a>(children: &'a [Directive], key: &[u8]) -> Option<&'a [Argument]> {
        let mut matches = children.iter().filter(|d| d.name.value == key);
        let first = matches.next()?;
        matches.next().is_none().then_some(&first.arguments)
    }

    let section =
        sites::managed_section(source)?.ok_or("split listeners require a managed site")?;
    if a.span.file != b.span.file
        || ![a, b].iter().all(|d| {
            d.name.value == b"server"
                && section.contains(&d.span.start.offset)
                && d.span.end.offset <= section.end
        })
    {
        return Err("both servers must be inside the same managed site".into());
    }

    for (http, tls) in [(a, b), (b, a)] {
        let (Some(plain), Some(app)) = (&http.children, &tls.children) else {
            continue;
        };
        let (Some([listen]), Some([status, url]), Some(names), Some(tls_names)) = (
            arguments(plain, b"listen"),
            arguments(plain, b"return"),
            arguments(plain, b"server_name"),
            arguments(app, b"server_name"),
        ) else {
            continue;
        };
        let (Some(primary), Some([addr, ssl])) = (names.first(), arguments(app, b"listen")) else {
            continue;
        };
        let canonical_guard = plain.len() == 4
            && plain
                .first()
                .is_some_and(|d| secure::redirect::matches(d, &url.value));
        if (plain.len() != 3 && !canonical_guard)
            || ssl.value != b"ssl"
            || !matches!(status.value.as_slice(), b"301" | b"308")
            || !names
                .iter()
                .map(|n| &n.value)
                .eq(tls_names.iter().map(|n| &n.value))
        {
            continue;
        }
        let http_addr: SocketAddr = std::str::from_utf8(&listen.value)?.parse()?;
        let tls_addr: SocketAddr = std::str::from_utf8(&addr.value)?.parse()?;
        if http_addr.ip() != tls_addr.ip() || http_addr == tls_addr {
            continue;
        }
        let host = sites::name(std::str::from_utf8(&primary.value)?)?;
        let port = if tls_addr.port() == 443 {
            String::new()
        } else {
            format!(":{}", tls_addr.port())
        };
        if url.value == format!("https://{host}{port}$request_uri").as_bytes() {
            return Ok((http, tls));
        }
    }
    Err("expected one HTTP redirect to the canonical site and one matching TLS application".into())
}

impl Endpoint {
    pub(crate) fn snapshot(path: &Path, bytes: &[u8]) -> Result<Self> {
        let doc = barbican_config::parse(path, bytes)?;
        let mut blocks = doc.directives.iter().filter(|d| {
            !matches!(
                d.name.value.as_slice(),
                b"limit_req_zone" | b"limit_conn_zone"
            )
        });
        let server = blocks.next().ok_or("missing site server")?;
        let (plain, application) = if let Some(second) = blocks.next() {
            if blocks.next().is_some() {
                return Err("expected one managed site".into());
            }
            redirect_pair(server, second, bytes)?
        } else {
            (server, server)
        };
        let children = plain
            .children
            .as_ref()
            .filter(|_| plain.name.value == b"server")
            .ok_or("missing generated server")?;
        let values = |key| {
            children
                .iter()
                .find(|d| d.name.value == key)
                .map(|d| d.arguments.as_slice())
                .ok_or("missing site setting")
        };
        let Some(addr) = children
            .iter()
            .filter(|d| d.name.value == b"listen")
            .find_map(|d| match d.arguments.as_slice() {
                [addr] => Some(addr),
                _ => None,
            })
        else {
            return Err("invalid site listen address".into());
        };
        let addr = std::str::from_utf8(&addr.value)?.parse()?;
        let names = values(b"server_name".as_slice())?
            .iter()
            .map(|n| Ok(sites::name(std::str::from_utf8(&n.value)?)?))
            .collect::<Result<Vec<_>>>()?;
        if names.first().map(String::as_str) != path.file_stem().and_then(|s| s.to_str()) {
            return Err("site snapshot hostname differs from filename".into());
        }
        let tls = application
            .children
            .iter()
            .flatten()
            .filter(|d| d.name.value == b"listen" && d.arguments.iter().any(|w| w.value == b"ssl"))
            .map(|d| Ok(std::str::from_utf8(&d.arguments[0].value)?.parse()?))
            .collect::<Result<_>>()?;
        Ok(Self { addr, tls, names })
    }

    pub(crate) fn check(
        &self,
        rt: &Runtime,
        config: &barbican_config::StaticConfig,
        opts: &Options,
    ) -> Result<()> {
        let primary = &self.names[0];
        let link = opts
            .prefix
            .join("sites-enabled")
            .join(format!("{primary}.conf"));
        let enabled = present(&link)?;
        let listener = config.listeners().iter().find(|l| l.listen == self.addr);
        if enabled
            && !crate::load_config(opts)?
                .sources
                .iter()
                .any(|source| source.path.as_path() == link)
        {
            return Err("generated site is missing from the active includes".into());
        }
        for name in &self.names {
            let selected = listener
                .and_then(|l| l.named_server(name))
                .is_some_and(|s| s.primary_name.eq_ignore_ascii_case(primary.as_bytes()));
            if selected != enabled {
                return Err("site activation differs from the selected virtual host".into());
            }
            if enabled {
                rt.block_on(barbican_tls::probe::health(self.addr, name, "/", None))?;
            } else if listener.is_some() {
                // A fallback vhost may legitimately decline this Host after removal.
                rt.block_on(barbican_tls::probe::status(self.addr, name, "/", None))?;
            }
        }
        for address in &self.tls {
            let listener = config.listeners().iter().find(|l| l.listen == *address);
            for name in &self.names {
                let selected = listener
                    .and_then(|l| l.named_server(name))
                    .is_some_and(|s| s.primary_name.eq_ignore_ascii_case(primary.as_bytes()));
                if selected != enabled {
                    return Err("TLS site activation differs from the selected virtual host".into());
                }
                if enabled {
                    let listener = listener.ok_or("missing TLS listener")?;
                    let idx = listener.server_index(Some(name))?;
                    let id = listener.tls.get(idx).ok_or("missing TLS site identity")?;
                    rt.block_on(barbican_tls::probe::health(
                        *address,
                        name,
                        "/",
                        Some(&id.certificate),
                    ))?;
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn protected_config(
    opts: &Options,
    state: &Path,
    root: Option<&Path>,
) -> Result<barbican_config::StaticConfig> {
    let doc = crate::load_config(opts)?;
    protect_document(&doc, opts, state, root)
}

fn protect_document(
    doc: &barbican_config::LoadedConfig,
    opts: &Options,
    state: &Path,
    root: Option<&Path>,
) -> Result<barbican_config::StaticConfig> {
    let config = doc.compile(&opts.prefix)?;
    let private =
        ["sites-available", "sites-enabled", "managed-certificates"].map(|p| opts.prefix.join(p));
    let mut paths: Vec<_> = private.iter().map(PathBuf::as_path).collect();
    paths.push(state);
    paths.extend(doc.sources.iter().map(|s| s.path.as_path()));
    paths.extend(
        config
            .listeners()
            .iter()
            .flat_map(|l| l.tls.iter().map(|id| id.key.as_path())),
    );
    crate::managed::outside_content(&config, &paths)?;
    if let Some(root) = root {
        crate::managed::protect_root(root, &paths)?;
        if !root.is_dir() {
            return Err("document root is not an accessible directory".into());
        }
    }
    Ok(config)
}

impl New {
    fn virtual_host(&self, prefix: &Path) -> Result<String> {
        let destination = self
            .upstream
            .as_deref()
            .or(self.pool.as_deref())
            .unwrap_or("/run/php/php8.4-fpm.sock");
        let text = sites::render(self.app, &self.names, &self.root, self.listen, destination)?;
        let Some(port) = self.https_port else {
            return Ok(text);
        };
        let primary = &self.names[0];
        let tls = SocketAddr::new(self.listen.ip(), port);
        let certificate = crate::managed::new_site_certificate(prefix, primary, tls)?;
        // All embedded application templates share this header. Preserve outer directives
        // such as WordPress's rate-limit zone and the entire application body.
        let header = format!("server {{\n    listen {};\n", self.listen);
        let (outer, app) = text
            .split_once(&header)
            .ok_or("missing embedded site listener")?;
        let authority = if port == 443 {
            primary.clone()
        } else {
            format!("{primary}:{port}")
        };
        let names = self.names.join(" ");
        Ok(format!(
            "{outer}{header}    server_name {names};\n    return 308 https://{authority}$request_uri;\n}}\nserver {{{certificate}    http2 on;\n{app}"
        ))
    }
}

fn secure_template(
    opts: &Options,
    req: &New,
    available: &Path,
    original: String,
) -> Result<String> {
    let Some(profile) = req.security else {
        return Ok(original);
    };
    let section =
        sites::managed_section(original.as_bytes())?.ok_or("missing generated site markers")?;
    let path = opts.prefix.join(available);
    let name = &req.names[0];
    let mut bytes = zeroize::Zeroizing::new(original.as_bytes()[section.clone()].to_vec());
    let mut settings = secure::Settings {
        tls_profile: Some(profile),
        ..Default::default()
    };
    for &measure in secure::PROFILE {
        bytes = secure::apply(opts, &path, &bytes, &settings, name, measure, false)?;
    }
    if req.app == sites::Kind::Static {
        settings.methods = Some(secure::methods("GET,HEAD")?);
        bytes = secure::apply(
            opts,
            &path,
            &bytes,
            &settings,
            name,
            secure::Measure::Methods,
            false,
        )?;
    }
    let mut text = original;
    text.replace_range(section, std::str::from_utf8(&bytes)?);
    Ok(text)
}

fn site_changes(available: &Path, enabled: &Path, target: &Path, text: &str) -> [Change; 2] {
    [
        Change {
            path: available.into(),
            desired: Desired::File {
                bytes: text.as_bytes().to_vec().into(),
                mode: 0o644,
            },
        },
        Change {
            path: enabled.into(),
            desired: Desired::Link(target.into()),
        },
    ]
}

pub(super) fn create(opts: &Options, req: &New) -> Result<()> {
    let name = &req.names[0];
    let filename = format!("{name}.conf");
    let available = Path::new("sites-available").join(&filename);
    let enabled = Path::new("sites-enabled").join(&filename);
    let text = secure_template(opts, req, &available, req.virtual_host(&opts.prefix)?)?;
    let endpoint = Endpoint::snapshot(&available, text.as_bytes())?;
    let target = Path::new("..").join(&available);
    let changes = site_changes(&available, &enabled, &target, &text);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let config = protected_config(
        opts,
        &req.state,
        (req.app != sites::Kind::Redirect).then_some(req.root.as_path()),
    )?;
    let mut journal = if req.dry {
        None
    } else {
        Some(Journal::open(&req.state, &opts.prefix)?)
    };
    if let Some(j) = &journal {
        j.ensure_ready()?;
    }
    let pending = barbican_admin::creation_pending(&opts.prefix, &changes)?;
    if pending
        && config
            .listeners()
            .iter()
            .filter(|l| l.listen == req.listen || endpoint.tls.contains(&l.listen))
            .any(|l| req.names.iter().any(|name| l.named_server(name).is_some()))
    {
        return Err("site name already matches a configured host on the requested listener".into());
    }
    let certificate = if req.https_port.is_some() {
        let doc = edit::candidate_document(
            opts,
            &opts.prefix.join(&available),
            text.as_bytes(),
            &opts.prefix.join(&enabled),
        )?;
        doc.compile(&opts.prefix)?;
        let cmd = https::issue_command(req, &config)?;
        crate::managed::site_profile(&opts.prefix, &cmd, !pending)?;
        Some(cmd)
    } else {
        None
    };
    let mut id = None;
    let status = if !pending {
        if !req.dry {
            verify::daemon(&rt, &req.socket, &config)?;
            endpoint.check(&rt, &config, opts)?;
        }
        "unchanged"
    } else if let Some(journal) = journal.as_mut() {
        let (peer, uid) = verify::daemon_with_uid(&rt, &req.socket, &config)?;
        if certificate.is_some() {
            crate::managed::require_service_account(uid)?;
        }
        let context = https::Activation {
            rt: &rt,
            opts,
            req,
            instance: &peer.instance,
        };
        let mut verify = || context.reload_and_check(&endpoint).map_err(https::error);
        let record = if let Some(cmd) = &certificate {
            https::preflight(&rt, req, &config, cmd)?;
            let initial = site_changes(&available, &enabled, &target, &https::provisional(req));
            Some(journal.create_staged(
                &initial,
                || context.issue(cmd, &available, &text).map_err(https::error),
                &mut verify,
            )?)
        } else {
            let expected = changes.each_ref().map(|c| ExpectedFile {
                path: &c.path,
                file: None,
            });
            journal.apply_checked(&changes, &expected, verify)?
        };
        id = record.map(|r| r.id);
        "created"
    } else if req.https_port.is_some() {
        "would_configure_https"
    } else {
        "would_create"
    };
    let diff = if pending {
        creation_diff(&available, &enabled, &target, &text)
    } else {
        String::new()
    };
    creation_output(req, status, id.as_deref(), &diff);
    Ok(())
}

fn creation_output(req: &New, status: &str, id: Option<&str>, diff: &str) {
    let name = &req.names[0];
    if req.json {
        println!(
            "{}",
            json!({"action":status,"site":name,"id":id,"dry_run":req.dry,"diff":diff})
        );
    } else {
        println!("{status} {name}");
        if req.dry {
            print!("{diff}");
        }
        if let Some(id) = id {
            println!("transaction {id}");
        }
    }
}

fn creation_diff(available: &Path, enabled: &Path, target: &Path, text: &str) -> String {
    format!(
        "--- /dev/null\n+++ {}\n@@ -0,0 +1,{} @@\n{}--- /dev/null\n+++ {} (symlink)\n@@ -0,0 +1 @@\n+{}\n",
        available.display(),
        text.lines().count(),
        format_args!("+{}\n", text.trim_end_matches('\n').replace('\n', "\n+")),
        enabled.display(),
        target.display()
    )
}

pub(super) fn inventory(prefix: &Path, name: Option<&str>, json: bool) -> Result<()> {
    let rows = sites::inventory(prefix, name)?;
    if json {
        if name.is_some() {
            println!(
                "{}",
                serde_json::to_string(rows.first().ok_or("site not found")?)?
            );
        } else {
            println!("{}", serde_json::to_string(&rows)?);
        }
    } else {
        for site in rows {
            println!(
                "{}  {}  {}",
                site.name,
                if site.enabled { "enabled" } else { "disabled" },
                if site.managed { "managed" } else { "unmanaged" }
            );
        }
    }
    Ok(())
}
