use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
};

pub enum Action {
    Run,
    OfflineProbe(String, String),
    Test {
        dump: bool,
    },
    Version {
        verbose: bool,
    },
    Help,
    Signal(String),
    History {
        state: PathBuf,
        json: bool,
    },
    Certificates {
        state: PathBuf,
        name: Option<String>,
        json: bool,
    },
    Control {
        operation: barbican_control::rpc::Operation,
        socket: PathBuf,
        json: bool,
    },
    Managed(Box<crate::managed::Command>),
    Rollback(crate::managed::rollback::Request),
    NewSite(Box<crate::sites::New>),
    SiteInventory {
        name: Option<String>,
        json: bool,
    },
    SiteChange(crate::sites::ChangeSite),
    Doctor(crate::doctor::Request),
    Audit(crate::audit::Request),
    CloudflareRanges {
        state: PathBuf,
        dry: bool,
        json: bool,
    },
    Migrate {
        json: bool,
    },
    Admin(String),
}

pub struct Options {
    pub action: Action,
    pub config: PathBuf,
    pub prefix: PathBuf,
    pub globals: Option<Vec<u8>>,
    pub quiet: bool,
}

impl Options {
    fn history(mut args: impl Iterator<Item = OsString>) -> Result<Action, String> {
        let (mut state, _) = crate::managed::administration_paths();
        let mut json = false;
        while let Some(flag) = args.next() {
            if flag == "--json" {
                json = true;
            } else if flag == "--state-dir" {
                state = args
                    .next()
                    .ok_or("--state-dir requires a directory")?
                    .into();
            } else {
                return Err("use history [--json] [--state-dir DIRECTORY]".into());
            }
        }
        Ok(Action::History { state, json })
    }
    fn secure(&mut self, args: impl Iterator<Item = OsString>) -> Result<Action, String> {
        let mut args = args.peekable();
        if args.next_if(|v| v == "--update-cloudflare-ips").is_some() {
            return crate::cloudflare::parse(args);
        }
        Ok(Action::SiteChange(crate::sites::ChangeSite::parse(
            "secure", args, self,
        )?))
    }

    fn initial() -> Self {
        Self {
            action: Action::Run,
            config: "barbican.conf".into(),
            prefix: "/etc/barbican".into(),
            globals: None,
            quiet: false,
        }
    }
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self, String> {
        let mut options = Self::initial();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if arg == "history" {
                options.action = Self::history(args)?;
                break;
            }
            if arg == "control" {
                options.action = control(args)?;
                return Ok(options);
            }
            if arg == "rollback" {
                options.action = Action::Rollback(crate::managed::rollback::Request::parse(
                    args,
                    &mut options,
                )?);
                break;
            }
            if arg == "control" {
                options.action = control(args)?;
                return Ok(options);
            }
            if arg == "cert" {
                options.certificates(args)?;
                break;
            }
            if arg == "site" {
                options.action = crate::sites::parse(args, &mut options)?;
                break;
            }
            if arg == "secure" {
                options.action = options.secure(args)?;
                break;
            }
            if arg == "audit" {
                options.action = Action::Audit(crate::audit::Request::parse(args, &mut options)?);
                break;
            }
            if arg == "doctor" {
                options.action = Action::Doctor(crate::doctor::Request::parse(args, &mut options)?);
                break;
            }
            if arg == "migrate" {
                options.action = crate::migrate::parse(args, &mut options)?;
                break;
            }
            if let Some(flag @ ("wizard" | "tunnel")) = arg.to_str() {
                options.action = Action::Admin(flag.into());
                return Ok(options);
            }
            if arg == "--probe-offline" {
                options.action = offline_probe(args)?;
                break;
            }
            if arg == "--help" {
                options.action = Action::Help;
                continue;
            }
            let flag = arg.as_encoded_bytes();
            if !flag.starts_with(b"-") || flag.len() < 2 {
                return Err(format!("invalid option: {}", arg.to_string_lossy()));
            }
            for (offset, ch) in flag[1..].iter().copied().map(char::from).enumerate() {
                match ch {
                    't' => {
                        options.action = Action::Test {
                            dump: matches!(options.action, Action::Test { dump: true }),
                        }
                    }
                    'T' => options.action = Action::Test { dump: true },
                    'q' => options.quiet = true,
                    'v' | 'V' => options.action = Action::Version { verbose: ch == 'V' },
                    'h' | '?' => options.action = Action::Help,
                    'c' | 'p' | 'g' | 's' => {
                        let start = offset + 2;
                        let value = if start == flag.len() {
                            args.next()
                                .ok_or_else(|| format!("option -{ch} requires an argument"))?
                        } else {
                            attached_value(&arg, start)
                                .ok_or("pass this option value as a separate argument")?
                                .to_owned()
                        };
                        options.value(ch, value)?;
                        break;
                    }
                    _ => return Err(format!("invalid option: -{ch}")),
                }
            }
        }
        if options.prefix.is_relative() {
            options.prefix = std::env::current_dir()
                .map_err(|e| e.to_string())?
                .join(&options.prefix);
        }
        Ok(options)
    }

    fn certificates(&mut self, mut args: impl Iterator<Item = OsString>) -> Result<(), String> {
        let subcommand = args.next().ok_or("expected a certificate command")?;
        let name = match subcommand.to_str() {
            Some("list") => None,
            Some("show") => Some(
                args.next()
                    .and_then(|v| v.into_string().ok())
                    .filter(|s| !s.starts_with('-'))
                    .ok_or("cert show requires a DNS name")?,
            ),
            Some(op @ ("issue" | "renew" | "revoke" | "import")) => {
                let cmd =
                    crate::managed::Command::parse(op, args, &mut self.config, &mut self.prefix)?;
                self.action = Action::Managed(Box::new(cmd));
                return Ok(());
            }
            _ => return Err("expected cert issue, renew, revoke, import, list or show".into()),
        };
        let mut state = std::env::var_os("BARBICAN_STATE_DIR")
            .map_or_else(|| PathBuf::from("/var/lib/barbican"), PathBuf::from);
        let mut json = false;
        while let Some(flag) = args.next() {
            match flag.to_str() {
                Some("--json") => json = true,
                Some("--state-dir") => {
                    state = args.next().ok_or("expected state directory")?.into();
                }
                Some("-p" | "-c") => {
                    let value = args.next().ok_or("expected configuration path")?;
                    self.value(if flag == "-p" { 'p' } else { 'c' }, value)?;
                }
                _ => {
                    return Err(
                        "use cert list or cert show NAME with [-p PREFIX] [-c FILE] [--json]"
                            .into(),
                    );
                }
            }
        }
        self.action = Action::Certificates { name, json, state };
        Ok(())
    }

    fn value(&mut self, flag: char, value: OsString) -> Result<(), String> {
        match flag {
            'c' => self.config = value.into(),
            'p' => self.prefix = value.into(),
            'g' => self.globals = Some(value.into_encoded_bytes()),
            's' => {
                let signal = value.to_str().ok_or("signal name must be UTF-8")?;
                if !matches!(signal, "reload" | "stop" | "quit" | "reopen") {
                    return Err(format!("invalid signal: {signal}"));
                }
                if !matches!(self.action, Action::Test { .. }) {
                    self.action = Action::Signal(signal.into());
                }
            }
            _ => return Err("unsupported option value".into()),
        }
        Ok(())
    }
}

// Only ASCII option letters precede the value. Unix paths can contain any
// non-NUL byte, including when attached to a cluster such as `-qTcFILE`.
fn attached_value(arg: &OsStr, start: usize) -> Option<&OsStr> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        arg.as_bytes().get(start..).map(OsStr::from_bytes)
    }
    #[cfg(not(unix))]
    {
        arg.to_str().and_then(|s| s.get(start..)).map(OsStr::new)
    }
}

fn control(mut args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    use barbican_control::rpc::{DEFAULT_PATH, Operation, SOCKET_ENV};
    let operation = match args.next().as_deref().and_then(OsStr::to_str) {
        Some("status") => Operation::Status,
        Some("reload") => Operation::Reload,
        _ => return Err("use control status|reload [--socket PATH] [--json]".into()),
    };
    let mut socket =
        std::env::var_os(SOCKET_ENV).map_or_else(|| PathBuf::from(DEFAULT_PATH), PathBuf::from);
    let mut json = false;
    while let Some(flag) = args.next() {
        if flag == "--json" {
            json = true;
        } else if flag == "--socket" {
            socket = args.next().ok_or("--socket requires a path")?.into();
        } else {
            return Err("use control status|reload [--socket PATH] [--json]".into());
        }
    }
    Ok(Action::Control {
        operation,
        socket,
        json,
    })
}

fn offline_probe(mut args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let mut value = || {
        args.next()
            .and_then(|s| s.into_string().ok())
            .ok_or("expected DNS name and health path")
    };
    let probe = Action::OfflineProbe(value()?, value()?);
    if args.next().is_some() {
        return Err("unexpected probe argument".into());
    }
    Ok(probe)
}
