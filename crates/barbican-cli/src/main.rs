//! nginx-style configuration CLI and foreground static HTTP server.
#![forbid(unsafe_code)]

mod audit;
mod certificates;
mod cloudflare;
mod credentials;
mod doctor;
mod managed;
mod migrate;
mod options;
mod sites;

use barbican_config::{Limits, compatibility::Severity};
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

fn version(verbose: bool) {
    eprintln!("barbican version: barbican/{}", env!("CARGO_PKG_VERSION"));
    if verbose {
        eprintln!("runtime=tokio/hyper; HTTP/1 loopback listener; TLS=rustls/aws-lc-rs");
    }
}

fn run() -> Result<(), String> {
    let options = Options::parse(std::env::args_os().skip(1))?;
    match options.action {
        Action::Version { verbose } => {
            version(verbose);
            Ok(())
        }
        Action::Help => {
            println!(
                "barbican [-t|-T] [-q] [-p prefix] [-c file] [-g directives]\n         [-s stop|quit|reload|reopen] [-v|-V|-h]\n\nbarbican site edit|enable|disable|remove DOMAIN [--dry-run] [--json]\nbarbican site list | show DOMAIN [-p PREFIX] [--json]\nbarbican secure DOMAIN|--all --only tls|realip|limits|fs|headers|hsts|hide|methods|php|redirect | --undo [tls|realip|limits|fs|headers|hsts|hide|methods|php|redirect] [--profile intermediate|modern|strict] [--client-ca PEM] [--staple-file DER] [--allow-methods LIST] [--hsts-stage trial|week|month|year] [--hsts-preload] [--csp-report-path PATH] [--csp-enforce] [--cross-origin same-origin] [--dry-run | --yes] [--json]\nbarbican site new DOMAIN --type static|php|wordpress|laravel|python|proxy|redirect [--https auto|off] [--secure intermediate|modern|strict --yes] [--root PATH] [--php-fpm ENDPOINT | --upstream ORIGIN] [--dry-run] [--json]\nbarbican rollback ID [--dry-run] [--json] [--state-dir DIRECTORY] [-p PREFIX] [-c FILE]\nbarbican migrate --from DIRECTORY [--json] [--dry-run]\nbarbican secure --update-cloudflare-ips [--dry-run] [--json] [--state-dir DIRECTORY]\nbarbican audit [DOMAIN|--all] [--min-severity low|medium|high] [--fail-on high] [--json] [-p PREFIX] [-c FILE]\nbarbican audit --external https://DOMAIN[:PORT] [--resolve LOOPBACK_IP] [--ca-bundle PEM] [--json]\nbarbican doctor [--json] [-p PREFIX] [-c FILE] [--socket PATH] [--state-dir DIRECTORY]\nbarbican history [--json] [--state-dir DIRECTORY]\nbarbican cert list | cert show NAME [-p prefix] [-c file] [--json]\nbarbican cert issue NAME... | renew NAME|--all | revoke NAME | import --from-certbot [DIR]\n         [--dry-run] [--json] [-p PREFIX] [-c FILE]\nbarbican control status|reload [--socket PATH] [--json]\n\nRun in the foreground to serve a supported static site on loopback.\n-t checks syntax, includes and supported directive policy.\n-T also dumps original source files.\nExplicit lenient checks report unimplemented semantics as warnings."
            );
            Ok(())
        }
        Action::Test { dump } => test_config(&options, dump),
        Action::OfflineProbe(ref name, ref path) => {
            managed::verify::offline_child(&options, name, path).map_err(|e| e.to_string())
        }
        Action::Run => run_daemon(options),
        Action::Signal(ref signal) => {
            use barbican_control::Command;
            let command = match signal.as_str() {
                "stop" => Command::Stop,
                "quit" => Command::Quit,
                "reload" => Command::Reload,
                "reopen" => Command::Reopen,
                _ => {
                    return Err(format!(
                        "signal operation {signal} is not implemented; no signal was sent"
                    ));
                }
            };
            let config = load_static(&options)?;
            credentials::prepare(&config, false).map_err(|e| e.to_string())?;
            barbican_control::send(&config.pid_path, command)
                .map_err(|e| format!("{signal} via {}: {e}", config.pid_path.display()))
        }
        Action::Certificates {
            ref name,
            json,
            ref state,
        } => certificates::print(
            &load_static(&options)?,
            &options.prefix,
            state,
            name.as_deref(),
            json,
        ),
        Action::Control {
            operation,
            ref socket,
            json,
        } => control(socket, operation, json),
        Action::Managed(ref cmd) => managed::run(&options, cmd).map_err(|e| e.to_string()),
        Action::Rollback(ref req) => {
            managed::rollback::run(&options, req).map_err(|e| e.to_string())
        }
        Action::History { ref state, json } => {
            let records = barbican_admin::history(state).map_err(|e| e.to_string())?;
            barbican_admin::write_history(&records, &mut io::stdout().lock(), json)
                .map_err(|e| e.to_string())
        }
        Action::SiteInventory { ref name, json } => {
            sites::inventory(&options.prefix, name.as_deref(), json).map_err(|e| e.to_string())
        }
        Action::SiteChange(ref req) => req.apply(&options).map_err(|e| e.to_string()),
        Action::NewSite(ref req) => sites::create(&options, req).map_err(|e| e.to_string()),
        Action::Migrate { json } => migrate::run(&options, json),
        Action::CloudflareRanges {
            ref state,
            dry,
            json,
        } => cloudflare::refresh(state, dry, json),
        Action::Audit(ref req) => audit::run(&options, req),
        Action::Doctor(ref req) => doctor::run(&options, req),
        Action::Admin(ref command) => Err(format!(
            "administration command {command} is not implemented (see the roadmap); no changes were made"
        )),
    }
}

fn run_daemon(options: Options) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    credentials::protect_daemon().map_err(|e| e.to_string())?;
    let config = load_static(&options)?;
    let startup = credentials::prepare(&config, true).map_err(|e| e.to_string())?;
    let initial_user = config.user.clone();
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_target(false)
        .try_init()
        .map_err(|e| e.to_string())?;
    let policy = config
        .sandbox_dir
        .is_none()
        .then(|| managed::schedule::start(&options))
        .transpose()
        .map_err(|e| e.to_string())?;
    let load = move || {
        let next = load_static(&options).map_err(io::Error::other)?;
        if startup.dropped && next.user != initial_user {
            return Err(io::Error::other(
                "changing the service account requires a restart",
            ));
        }
        Ok(next)
    };
    if let Some(policy) = policy {
        barbican_http::serve_cli_with_policy(
            config,
            startup.listeners,
            startup.dropped,
            policy,
            load,
        )
    } else {
        barbican_http::serve_cli(config, startup.listeners, startup.dropped, load)
    }
    .map_err(|e| e.to_string())
}

fn load_static(options: &Options) -> Result<barbican_config::StaticConfig, String> {
    let loaded = load_config(options)?;
    loaded.compile(&options.prefix).map_err(|e| e.to_string())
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

fn load_config(options: &Options) -> Result<barbican_config::LoadedConfig, String> {
    barbican_config::load_with_globals(
        &options.config,
        &options.prefix,
        options.globals.as_deref().unwrap_or_default(),
        Limits::default(),
    )
    .map_err(|e| e.to_string())
}

fn check_and_dump(options: &Options, dump: bool) -> Result<(), String> {
    let config = load_config(options)?;
    let validation = config
        .validate_for_test(&options.prefix)
        .map_err(|e| e.to_string())?;
    let mut failed = false;
    for diagnostic in validation.diagnostics {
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
    if let Some(compiled) = &validation.static_config {
        credentials::prepare(compiled, false).map_err(|e| e.to_string())?;
        barbican_http::check_sandbox(compiled).map_err(|e| e.to_string())?;
        barbican_control::check_pid(&compiled.pid_path)
            .map_err(|e| format!("PID file {}: {e}", compiled.pid_path.display()))?;
        barbican_http::check_tls(compiled).map_err(|e| e.to_string())?;
        barbican_http::check_access_logs(compiled).map_err(|e| e.to_string())?;
    } else {
        eprintln!("barbican: [notice] syntax/loading check only");
    }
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

fn control(
    socket: &std::path::Path,
    operation: barbican_control::rpc::Operation,
    json: bool,
) -> Result<(), String> {
    let reply = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(barbican_control::rpc::call(
            socket,
            u64::from(std::process::id()),
            operation,
        ))
        .map_err(|e| e.to_string())?;
    let out = &mut io::stdout().lock();
    if json {
        serde_json::to_writer(&mut *out, &reply).map_err(|e| e.to_string())?;
        writeln!(out).map_err(|e| e.to_string())?;
    } else {
        writeln!(
            out,
            "PID {}, generation {} ({:?})",
            reply.pid, reply.generation, reply.outcome
        )
        .map_err(|e| e.to_string())?;
    }
    if reply.outcome != barbican_control::rpc::Outcome::Success {
        return Err("daemon did not apply the requested operation".into());
    }
    Ok(())
}
