use std::{ffi::OsString, path::PathBuf};

pub enum Action {
    Run,
    Test { dump: bool },
    Version { verbose: bool },
    Help,
    Signal(String),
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
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self, String> {
        let mut options = Self {
            action: Action::Run,
            config: "barbican.conf".into(),
            prefix: "/etc/barbican".into(),
            globals: None,
            quiet: false,
        };
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let flag = arg
                .to_str()
                .ok_or("option names must be UTF-8 (pass paths as a separate argument)")?;
            if matches!(
                flag,
                "site"
                    | "cert"
                    | "secure"
                    | "audit"
                    | "doctor"
                    | "history"
                    | "rollback"
                    | "wizard"
                    | "migrate"
                    | "tunnel"
            ) {
                options.action = Action::Admin(flag.into());
                return Ok(options);
            }
            if flag == "--help" {
                options.action = Action::Help;
                continue;
            }
            if !flag.starts_with('-') || flag.len() < 2 {
                return Err(format!("invalid option: {flag}"));
            }
            for (offset, ch) in flag[1..].char_indices() {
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
                        let tail = &flag[offset + 2..];
                        let value = if tail.is_empty() {
                            args.next()
                                .ok_or_else(|| format!("option -{ch} requires an argument"))?
                        } else {
                            OsString::from(tail)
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
                self.action = Action::Signal(signal.into());
            }
            _ => return Err("unsupported option value".into()),
        }
        Ok(())
    }
}
