use barbican_acme::{
    KeyType,
    profile::{Challenge, Profile},
};
use std::{ffi::OsString, path::PathBuf};
const STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Op {
    Issue,
    Renew,
    Revoke,
    Import,
}
#[derive(Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent user-selected CLI switches"
)]
pub(crate) struct Command {
    pub op: Op,
    pub(super) trigger: Trigger,
    pub names: Vec<String>,
    pub state: PathBuf,
    pub socket: PathBuf,
    pub source: Option<PathBuf>,
    pub dry: bool,
    pub json: bool,
    pub force: bool,
    pub all: bool,
    pub reason: Option<barbican_acme::RevocationReason>,
    pub directory: String,
    pub staging: bool,
    pub import_ca: Option<String>,
    pub trust: Option<PathBuf>,
    pub challenge: Challenge,
    pub key: KeyType,
    pub email: Option<String>,
    pub eab: Option<barbican_acme::eab::Binding>,
    pub hook: Option<PathBuf>,
    pub https_port: Option<u16>,
    pub health: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Trigger {
    Manual,
    Timer,
    Daemon,
}
impl Command {
    pub(super) fn new(op: Op) -> Self {
        Self {
            op,
            trigger: Trigger::Manual,
            names: Vec::new(),
            state: std::env::var_os("BARBICAN_STATE_DIR")
                .map_or_else(|| PathBuf::from("/var/lib/barbican"), PathBuf::from),
            socket: std::env::var_os(barbican_control::rpc::SOCKET_ENV).map_or_else(
                || PathBuf::from(barbican_control::rpc::DEFAULT_PATH),
                PathBuf::from,
            ),
            source: None,
            dry: false,
            json: false,
            force: false,
            all: false,
            reason: None,
            directory: PRODUCTION.into(),
            staging: false,
            import_ca: None,
            trust: None,
            challenge: Challenge::Http,
            key: KeyType::P256,
            email: None,
            eab: None,
            hook: None,
            https_port: None,
            health: None,
        }
    }
    pub(crate) fn parse(
        op: &str,
        args: impl Iterator<Item = OsString>,
        config: &mut PathBuf,
        prefix: &mut PathBuf,
    ) -> Result<Self, String> {
        let op = operation(op)?;
        let mut c = Self::new(op);
        let (mut kid, mut key_file) = (None, None);
        let mut args = args.peekable();
        let mut challenge = String::from("http");
        let (mut zone, mut zone_id, mut creds, mut provider) = (None, None, None, None);
        while let Some(word) = args.next() {
            let flag = word.to_str().ok_or("command argument must be UTF-8")?;
            if !flag.starts_with('-') {
                c.names.push(flag.to_ascii_lowercase());
                continue;
            }
            if flag == "--from-certbot" && c.op == Op::Import {
                if c.source.is_some() {
                    return Err("duplicate --from-certbot".into());
                }
                c.source = Some(
                    args.next_if(|p| !p.as_encoded_bytes().starts_with(b"-"))
                        .map_or_else(|| "/etc/letsencrypt".into(), Into::into),
                );
                continue;
            }
            let mut value = || {
                args.next()
                    .and_then(|v| v.into_string().ok())
                    .filter(|v| !v.starts_with('-') && !v.is_empty())
                    .ok_or_else(|| format!("{flag} requires a value"))
            };
            match flag {
                "-c" => *config = value()?.into(),
                "-p" => *prefix = value()?.into(),
                "--state-dir" => c.state = value()?.into(),
                "--socket" => c.socket = value()?.into(),
                "--json" => c.json = true,
                "--dry-run" => c.dry = true,
                "--scheduled" if c.op == Op::Renew => c.trigger = Trigger::Timer,
                "--all" if c.op == Op::Renew => c.all = true,
                "--force" if c.op == Op::Renew => c.force = true,
                "--reason" if c.op == Op::Revoke => c.reason = Some(reason(&value()?)?),
                "--ca" if c.op == Op::Import => c.import_ca = Some(value()?),
                "--ca" if c.op == Op::Issue => {
                    c.directory = match value()?.as_str() {
                        "letsencrypt" => PRODUCTION.into(),
                        "zerossl" => "https://acme.zerossl.com/v2/DV90".into(),
                        url => url.into(),
                    }
                }
                "--staging" if c.op == Op::Issue => c.staging = true,
                "--ca-bundle" if matches!(c.op, Op::Issue | Op::Import) => {
                    c.trust = Some(value()?.into());
                }
                "--challenge" if c.op == Op::Issue => challenge = value()?,
                "--dns-zone" if matches!(c.op, Op::Issue | Op::Import) => zone = Some(value()?),
                "--dns-zone-id" if matches!(c.op, Op::Issue | Op::Import) => {
                    zone_id = Some(value()?);
                }
                "--dns-credentials" if matches!(c.op, Op::Issue | Op::Import) => {
                    creds = Some(value()?.into());
                }
                "--dns-provider" if matches!(c.op, Op::Issue | Op::Import) => {
                    provider = Some(value()?);
                }
                "--key" if c.op == Op::Issue => {
                    c.key = match value()?.as_str() {
                        "ecdsa-p256" => KeyType::P256,
                        "rsa2048" => KeyType::Rsa2048,
                        "rsa3072" => KeyType::Rsa3072,
                        _ => return Err("use ecdsa-p256, rsa2048 or rsa3072".into()),
                    }
                }
                "--eab-kid" if matches!(c.op, Op::Issue | Op::Import) => kid = Some(value()?),
                "--eab-key-file" if matches!(c.op, Op::Issue | Op::Import) => {
                    key_file = Some(value()?.into());
                }
                "--email" if c.op == Op::Issue => c.email = Some(value()?),
                "--deploy-hook" if matches!(c.op, Op::Issue | Op::Import) => {
                    c.hook = Some(value()?.into());
                }
                "--https-port" if matches!(c.op, Op::Issue | Op::Import) => {
                    c.https_port = Some(value()?.parse().map_err(|_| "invalid HTTPS port")?);
                }
                "--health-path" if matches!(c.op, Op::Issue | Op::Import) => {
                    c.health = Some(value()?);
                }
                _ => {
                    return Err(format!(
                        "unknown option for this certificate command: {flag}"
                    ));
                }
            }
        }
        c.bind_credentials(kid, key_file)?;
        c.provider(&challenge, zone, zone_id, creds, provider.as_deref())?;
        c.validate_selection()?;
        Ok(c)
    }
    fn bind_credentials(
        &mut self,
        kid: Option<String>,
        key_file: Option<PathBuf>,
    ) -> Result<(), String> {
        self.eab = match (kid, key_file) {
            (None, None) => None,
            (Some(kid), Some(key_file)) => Some(barbican_acme::eab::Binding { kid, key_file }),
            _ => return Err("provide both --eab-kid and --eab-key-file".into()),
        };
        if self.op == Op::Import && self.eab.is_some() && self.import_ca.is_none() {
            return Err(
                "bind imported EAB credentials to the exact issuer with --ca DIRECTORY".into(),
            );
        }
        Ok(())
    }
    fn validate_selection(&self) -> Result<(), String> {
        let valid = match self.op {
            Op::Import => self.source.is_some() && self.names.is_empty(),
            Op::Revoke => self.names.len() == 1,
            Op::Renew => {
                (self.all && self.names.is_empty()) || (!self.all && self.names.len() == 1)
            }
            Op::Issue => !self.names.is_empty(),
        };
        if !valid || (self.trigger == Trigger::Timer && (!self.all || self.force)) {
            return Err("provide issue NAME..., renew NAME or --all, revoke NAME, or import --from-certbot [DIRECTORY]".into());
        }
        Ok(())
    }
    fn provider(
        &mut self,
        challenge: &str,
        zone: Option<String>,
        zone_id: Option<String>,
        creds: Option<PathBuf>,
        provider: Option<&str>,
    ) -> Result<(), String> {
        if self.staging {
            if self.directory != PRODUCTION {
                return Err(
                    "--staging selects Let's Encrypt staging; use --ca for a private directory"
                        .into(),
                );
            }
            self.directory = STAGING.into();
        }
        if challenge == "dns" || (self.op == Op::Import && provider.is_some()) {
            if provider != Some("cloudflare") {
                return Err("DNS-01 requires --dns-provider cloudflare".into());
            }
            self.challenge = Challenge::Cloudflare {
                zone: zone.ok_or("missing --dns-zone")?,
                zone_id: zone_id.ok_or("missing --dns-zone-id")?,
                credentials: creds.ok_or("missing --dns-credentials")?,
            };
        } else if creds.is_some() || zone.is_some() || zone_id.is_some() || provider.is_some() {
            return Err("provide a complete DNS-01 challenge configuration".into());
        } else {
            self.challenge = match challenge {
                "http" => Challenge::Http,
                "tls-alpn" => Challenge::TlsAlpn,
                _ => return Err("use --challenge http, tls-alpn or dns".into()),
            };
        }
        Ok(())
    }
    pub(super) fn profile(&self) -> Profile {
        Profile {
            version: 1,
            directory: self.directory.clone(),
            trust: self.trust.clone(),
            names: self.names.clone(),
            key: self.key,
            challenge: self.challenge.clone(),
            native: true,
            revoked: false,
            deploy_hook: self.hook.clone(),
            email: self.email.clone(),
            eab: self.eab.clone(),
            health_path: self.health.clone().unwrap_or_else(|| "/".into()),
            https_port: self.https_port.unwrap_or(443),
        }
    }
}
fn reason(word: &str) -> Result<barbican_acme::RevocationReason, String> {
    use barbican_acme::RevocationReason as R;
    match word {
        "unspecified" | "0" => Ok(R::Unspecified),
        "keycompromise" | "key-compromise" | "1" => Ok(R::KeyCompromise),
        "affiliationchanged" | "affiliation-changed" | "3" => Ok(R::AffiliationChanged),
        "superseded" | "4" => Ok(R::Superseded),
        "cessationofoperation" | "cessation-of-operation" | "5" => Ok(R::CessationOfOperation),
        _ => Err("unsupported subscriber revocation reason".into()),
    }
}

fn operation(op: &str) -> Result<Op, String> {
    Ok(match op {
        "issue" => Op::Issue,
        "renew" => Op::Renew,
        "revoke" => Op::Revoke,
        "import" => Op::Import,
        _ => return Err("unknown certificate command".into()),
    })
}
