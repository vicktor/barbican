//! nginx-style configuration CLI. Serving and administration are not implemented.
#![forbid(unsafe_code)]

mod options;

use barbican_config::{
    Limits,
    compatibility::{self, Severity},
};
use options::{Action, Options};
use std::{
    io::{self, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("barbican: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let options = Options::parse(std::env::args_os().skip(1))?;
    match options.action {
        Action::Version { verbose } => {
            eprintln!("barbican version: barbican/{}", env!("CARGO_PKG_VERSION"));
            if verbose {
                eprintln!(
                    "configuration parser; runtime=unavailable; TLS=not built; OpenSSL=not linked"
                );
            }
            Ok(())
        }
        Action::Help => {
            println!(
                "barbican [-t|-T] [-q] [-p prefix] [-c file] [-g directives]\n         [-v|-V|-h]\n\n-t checks syntax, includes and supported directive policy.\n-T also dumps original source files.\nUnsupported semantics fail unless barbican_compat lenient is explicit.\nServer runtime, signals and administration commands are not implemented."
            );
            Ok(())
        }
        Action::Test { dump } => test_config(&options, dump),
        Action::Run => {
            Err("server runtime is not implemented; use -t to check configuration".into())
        }
        Action::Signal(ref signal) => Err(format!(
            "signal operation {signal} is not implemented; no signal was sent"
        )),
        Action::Admin(ref command) => Err(format!(
            "administration command {command} is not implemented (see the roadmap); no changes were made"
        )),
    }
}

fn test_config(options: &Options, dump: bool) -> Result<(), String> {
    let path = if options.config.is_absolute() {
        options.config.clone()
    } else {
        options.prefix.join(&options.config)
    };
    let result = check_and_dump(options, dump);
    if let Err(message) = result {
        eprintln!("barbican: [emerg] {message}");
        return Err(format!("configuration file {} test failed", path.display()));
    }
    if !options.quiet {
        eprintln!(
            "barbican: the configuration file {} syntax is ok",
            path.display()
        );
        eprintln!(
            "barbican: configuration file {} test is successful",
            path.display()
        );
    }
    Ok(())
}

fn check_and_dump(options: &Options, dump: bool) -> Result<(), String> {
    let config = barbican_config::load_with_globals(
        &options.config,
        &options.prefix,
        options.globals.as_deref().unwrap_or_default(),
        Limits::default(),
    )
    .map_err(|e| e.to_string())?;
    let diagnostics = compatibility::validate(&config.directives).map_err(|e| e.to_string())?;
    let mut failed = false;
    for diagnostic in diagnostics {
        let level = match diagnostic.severity {
            Severity::Notice => "notice",
            Severity::Warning => "warn",
            Severity::Error => {
                failed = true;
                "emerg"
            }
        };
        eprintln!(
            "barbican: [{level}] {} in {}",
            diagnostic.message, diagnostic.span
        );
    }
    if failed {
        return Err("unsupported directive semantics; use nginx until the required features are implemented".into());
    }
    eprintln!(
        "barbican: [notice] syntax/loading check only; serving and full semantic validation are unavailable"
    );
    if dump {
        let mut stdout = io::stdout().lock();
        for source in &config.sources {
            stdout
                .write_all(b"# configuration file ")
                .map_err(|e| e.to_string())?;
            stdout
                .write_all(source.path.as_os_str().as_encoded_bytes())
                .map_err(|e| e.to_string())?;
            stdout.write_all(b":\n").map_err(|e| e.to_string())?;
            stdout.write_all(&source.bytes).map_err(|e| e.to_string())?;
            writeln!(stdout).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
