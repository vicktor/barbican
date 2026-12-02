//! Change site activation without replacing operator-owned config or link targets.
use super::secure::Measure;
use super::{Endpoint, Options, OsString, Path, PathBuf, Result, json, sites, verify};
use barbican_admin::{Change, Desired, ExpectedFile, Journal};
use std::fmt::Write;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    Secure,
    Undo(Measure),
    UndoAll,
    Enable,
    Disable,
    Remove,
    Edit,
}

pub(crate) struct ChangeSite {
    pub(super) name: String,
    pub(super) operation: Operation,
    pub(super) measures: Vec<Measure>,
    pub(super) settings: super::secure::Settings,
    pub(super) state: PathBuf,
    pub(super) socket: PathBuf,
    pub(super) dry: bool,
    json: bool,
}

impl ChangeSite {
    pub(crate) fn parse(
        op: &str,
        mut args: impl Iterator<Item = OsString>,
        opts: &mut Options,
    ) -> std::result::Result<Self, String> {
        let name = args
            .next()
            .and_then(|v| v.into_string().ok())
            .ok_or("expected site name")?;
        let mut req = Self::new(op, name)?;
        let mut args = args.peekable();
        let mut feature = false;
        let mut yes = false;
        while let Some(flag) = args.next() {
            if op == "secure"
                && flag == "--undo"
                && !feature
                && args
                    .peek()
                    .is_none_or(|v| v.as_encoded_bytes().starts_with(b"-"))
            {
                feature = true;
                req.operation = Operation::UndoAll;
                continue;
            }
            let mut value = || {
                args.next()
                    .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"-"))
                    .ok_or("expected a path")
            };
            match flag.to_str() {
                Some("--only" | "--undo") if op == "secure" && !feature => {
                    let list = value()?;
                    feature = true;
                    if flag == "--undo" {
                        req.operation = Operation::Undo(Measure::parse(list.to_str())?);
                    } else {
                        req.measures = Measure::list(list.to_str())?;
                    }
                }
                Some("--profile") if op == "secure" && req.settings.tls_profile.is_none() => {
                    req.settings.tls_profile =
                        Some(super::secure::tls::Profile::parse(value()?.to_str())?);
                }
                Some("--allow-methods") if op == "secure" && req.settings.methods.is_none() => {
                    let raw = value()?;
                    req.settings.methods = Some(super::secure::methods(
                        raw.to_str().ok_or("expected HTTP methods")?,
                    )?);
                }
                Some("--hsts-stage") if op == "secure" && req.settings.hsts_stage.is_none() => {
                    req.settings.hsts_stage =
                        Some(super::secure::headers::Stage::parse(value()?.to_str())?);
                }
                Some("--csp-enforce") if op == "secure" => req.settings.browser.enforce = true,
                Some("--csp-report-path")
                    if op == "secure" && req.settings.browser.report.is_none() =>
                {
                    req.settings.browser.report = Some(super::secure::browser::report_path(
                        value()?.to_str().ok_or("expected reporting path")?,
                    )?);
                }
                Some("--cross-origin") if op == "secure" => {
                    if value()?.to_str() != Some("same-origin") {
                        return Err("select --cross-origin same-origin".into());
                    }
                    req.settings.browser.isolate = true;
                }
                Some("--hsts-preload") if op == "secure" => req.settings.preload = true,
                Some("--client-ca" | "--staple-file") if op == "secure" => {
                    let slot = if flag == "--client-ca" {
                        &mut req.settings.tls_files.client_ca
                    } else {
                        &mut req.settings.tls_files.staple
                    };
                    if slot.is_some() {
                        return Err("duplicate TLS file option".into());
                    }
                    let path = PathBuf::from(value()?);
                    sites::literal_path(&path).map_err(|e| e.to_string())?;
                    *slot = Some(path);
                }
                Some("--yes") if op == "secure" => yes = true,
                Some("-p") => opts.prefix = value()?.into(),
                Some("-c") => opts.config = value()?.into(),
                Some("--socket") => req.socket = value()?.into(),
                Some("--state-dir") => req.state = value()?.into(),
                Some("--dry-run") => req.dry = true,
                Some("--json") => req.json = true,
                _ => return Err("unsupported site operation flag".into()),
            }
        }
        req.finish(op, feature, yes)
    }

    fn new(op: &str, name: String) -> std::result::Result<Self, String> {
        let (state, socket) = crate::managed::administration_paths();
        let operation = match op {
            "secure" => Operation::Secure,
            "edit" => Operation::Edit,
            "enable" => Operation::Enable,
            "disable" => Operation::Disable,
            "remove" => Operation::Remove,
            _ => return Err("unknown site operation".into()),
        };
        Ok(Self {
            name: if op == "secure" && name == "--all" {
                name
            } else {
                sites::name(&name).map_err(|e| e.to_string())?
            },
            operation,
            measures: Vec::new(),
            settings: super::secure::Settings::default(),
            state,
            socket,
            dry: false,
            json: false,
        })
    }

    fn finish(
        mut self,
        op: &str,
        mut feature: bool,
        yes: bool,
    ) -> std::result::Result<Self, String> {
        if op == "secure" && !feature && self.settings.tls_profile.is_some() {
            self.measures = super::secure::PROFILE.to_vec();
            if self.settings.methods.is_some() {
                self.measures.push(Measure::Methods);
            }
            feature = true;
        }
        if op == "secure" && (!feature || (!self.dry && !yes)) {
            return Err("select --only MEASURE or --undo [MEASURE]; preview with --dry-run or acknowledge the policy change with --yes".into());
        }
        self.check_measure_options()?;
        if self.measures.contains(&Measure::RealIp) {
            self.settings.cloudflare = barbican_acme::cloudflare::ranges::cached(&self.state)
                .map_err(|e| {
                    format!("Cloudflare cache: {e}; run secure --update-cloudflare-ips first")
                })?;
        }
        Ok(self)
    }

    fn check_measure_options(&self) -> std::result::Result<(), String> {
        if self.settings.tls_files.staple.is_some() && !self.measures.contains(&Measure::Tls) {
            return Err("select the TLS measure to install an OCSP staple".into());
        }
        if self.settings.tls_files.client_ca.is_some()
            && (self.settings.tls_profile != Some(super::secure::tls::Profile::Strict)
                || !self.measures.contains(&Measure::Tls))
        {
            return Err("select the strict TLS profile when choosing a client CA".into());
        }
        if self.settings.tls_profile.is_some() && !self.measures.contains(&Measure::Tls) {
            return Err("select --only tls to set the TLS profile".into());
        }
        if self.measures.contains(&Measure::Methods) != self.settings.methods.is_some() {
            return Err("use --allow-methods with --only methods".into());
        }
        if (self.settings.hsts_stage.is_some() || self.settings.preload)
            && !self.measures.contains(&Measure::Hsts)
        {
            return Err("select --only hsts to set the stage or preload flag".into());
        }
        if self.settings.browser != super::secure::browser::Options::default()
            && !self.measures.contains(&Measure::Headers)
        {
            return Err(
                "select --only headers or a named profile for browser policy options".into(),
            );
        }
        if self.settings.browser.enforce || self.settings.browser.isolate {
            eprintln!(
                "barbican: enforcing browser policies can block application resources or cross-origin embeds; review the preview before applying"
            );
        }
        if self.settings.preload {
            eprintln!(
                "barbican: preload requests long-lived HTTPS across all subdomains; removal from browser lists can take months"
            );
        }
        Ok(())
    }

    pub(super) fn output(&self, status: &str, id: Option<&str>, diff: &str) -> Result<()> {
        if self.json {
            println!(
                "{}",
                serde_json::to_string(
                    &json!({"site":self.name,"action":status,"id":id,"dry_run":self.dry,"diff":diff})
                )?
            );
        } else {
            println!("{status} {}", self.name);
            if self.dry {
                print!("{diff}");
            }
            if let Some(id) = id {
                println!("transaction {id}");
            }
        }
        Ok(())
    }

    pub(super) fn action(&self) -> Result<&'static str> {
        Ok(match (self.operation, self.dry) {
            (Operation::Secure, true) => "would_secure",
            (Operation::Secure, false) => "secured",
            (Operation::Undo(_) | Operation::UndoAll, true) => "would_undo",
            (Operation::Undo(_) | Operation::UndoAll, false) => "undone",
            (Operation::Edit, _) => return Err("unexpected edit operation".into()),
            (Operation::Enable, true) => "would_enable",
            (Operation::Enable, false) => "enabled",
            (Operation::Disable, true) => "would_disable",
            (Operation::Disable, false) => "disabled",
            (Operation::Remove, true) => "would_remove",
            (Operation::Remove, false) => "removed",
        })
    }

    pub(crate) fn apply(&self, opts: &Options) -> Result<()> {
        let filename = format!("{}.conf", self.name);
        let available = Path::new("sites-available").join(&filename);
        let link = Path::new("sites-enabled").join(&filename);
        if matches!(
            self.operation,
            Operation::Edit | Operation::Secure | Operation::Undo(_) | Operation::UndoAll
        ) {
            return super::edit::run(opts, self);
        }
        if self.operation == Operation::Remove
            && !super::present(&opts.prefix.join(&available))?
            && !super::present(&opts.prefix.join(&link))?
        {
            return self.output("unchanged", None, "");
        }
        let mut journal = if self.dry {
            None
        } else {
            Some(Journal::open(&self.state, &opts.prefix)?)
        };
        if let Some(j) = &journal {
            j.ensure_ready()?;
        }
        let info = sites::inventory(&opts.prefix, Some(&self.name))?
            .pop()
            .ok_or("missing site")?;
        if !info.managed {
            return Err("site operation requires a managed site file".into());
        }
        let (bytes, mode) = sites::configuration(&opts.prefix, &self.name)?;
        let endpoint = Endpoint::snapshot(&available, &bytes)?;
        let enabled = self.operation == Operation::Enable;
        let remove = self.operation == Operation::Remove;
        let target = Path::new("..").join(&available);
        if info.enabled == enabled && !remove {
            return self.output("unchanged", None, "");
        }
        let mut changes = Vec::new();
        let mut expected = Vec::new();
        let mut links = Vec::new();
        let mut diff = String::new();
        if enabled != info.enabled {
            if enabled {
                changes.push(Change {
                    path: link.clone(),
                    desired: Desired::Link(target.clone()),
                });
                expected.push(ExpectedFile {
                    path: &link,
                    file: None,
                });
                writeln!(
                    diff,
                    "--- /dev/null\n+++ {} (symlink)\n@@ -0,0 +1 @@\n+{}",
                    link.display(),
                    target.display()
                )?;
            } else {
                changes.push(Change {
                    path: link.clone(),
                    desired: Desired::Absent,
                });
                links.push((link.as_path(), target.as_path()));
                writeln!(
                    diff,
                    "--- {} (symlink)\n+++ /dev/null\n@@ -1 +0,0 @@\n-{}",
                    link.display(),
                    target.display()
                )?;
            }
        }
        if remove {
            removal_diff(&bytes, &available, &mut diff)?;
            changes.push(Change {
                path: available.clone(),
                desired: Desired::Absent,
            });
            expected.push(ExpectedFile {
                path: &available,
                file: Some((&bytes, mode)),
            });
        }
        let action = self.action()?;
        let Some(journal) = journal.as_mut() else {
            return self.output(action, None, &diff);
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let config = crate::load_static(opts)?;
        let peer = verify::daemon(&rt, &self.socket, &config)?;
        let record = journal.apply_with_links(&changes, &expected, &links, || {
            super::protected_config(opts, &self.state, None)
                .and_then(|_| verify::reload(&rt, opts, &self.socket, &peer.instance))
                .and_then(|cfg| endpoint.check(&rt, &cfg, opts))
                .map_err(|e| barbican_admin::Error::Io(std::io::Error::other(e.to_string())))
        })?;
        self.output(action, record.as_ref().map(|r| r.id.as_str()), &diff)
    }
}

fn removal_diff(bytes: &[u8], available: &Path, diff: &mut String) -> Result<()> {
    let text = std::str::from_utf8(bytes)?;
    if !text.starts_with("# barbican:begin site v1\n")
        || !text.ends_with("# barbican:end site\n")
        || text.matches("# barbican:end site").count() != 1
        || text.matches("# barbican:begin site").count() != 1
    {
        return Err("site contains unmanaged bytes; preserve them before removal".into());
    }
    writeln!(
        diff,
        "--- {}\n+++ /dev/null\n@@ -1,{} +0,0 @@",
        available.display(),
        text.lines().count()
    )?;
    for line in text.lines() {
        writeln!(diff, "-{line}")?;
    }
    Ok(())
}
