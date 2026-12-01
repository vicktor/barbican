use super::{Profile, Result, Stored};
use crate::options::Options;
use barbican_control::rpc::{self, Operation, Outcome};
use std::{
    fs,
    path::Path,
    process::{Command as Process, Stdio},
};
use tokio::runtime::Runtime;

pub(crate) fn daemon(
    rt: &Runtime,
    socket: &Path,
    config: &barbican_config::StaticConfig,
) -> Result<rpc::Reply> {
    daemon_with_uid(rt, socket, config).map(|(reply, _)| reply)
}

pub(crate) fn daemon_with_uid(
    rt: &Runtime,
    socket: &Path,
    config: &barbican_config::StaticConfig,
) -> Result<(rpc::Reply, u32)> {
    let (reply, uid) = rt.block_on(rpc::status_with_uid(socket))?;
    let pid = fs::read_to_string(&config.pid_path)?
        .trim()
        .parse::<u32>()?;
    if reply.outcome != Outcome::Success || reply.pid != pid {
        return Err("control socket does not belong to the configured daemon".into());
    }
    Ok((reply, uid))
}

fn process(opts: &Options) -> Result<Process> {
    let mut check = Process::new(std::env::current_exe()?);
    check
        .arg("-p")
        .arg(&opts.prefix)
        .arg("-c")
        .arg(&opts.config);
    if let Some(globals) = &opts.globals {
        use std::os::unix::ffi::OsStrExt;
        check.arg("-g").arg(std::ffi::OsStr::from_bytes(globals));
    }
    check.stdin(Stdio::null()).stdout(Stdio::null());
    Ok(check)
}

pub(super) fn validate(opts: &Options) -> Result<()> {
    if !process(opts)?.args(["-t", "-q"]).status()?.success() {
        return Err("configuration validation failed".into());
    }
    Ok(())
}

pub(super) fn offline(opts: &Options, profile: &Profile) -> Result<()> {
    if !process(opts)?
        .env_remove("BARBICAN_LISTEN_STDIN")
        .arg("--probe-offline")
        .arg(&profile.names[0])
        .arg(&profile.health_path)
        .status()?
        .success()
    {
        return Err("temporary serving generation failed the offline health check".into());
    }
    Ok(())
}

pub(crate) fn offline_child(opts: &Options, name: &str, path: &str) -> Result<()> {
    let config = crate::load_static(opts)?;
    let startup = crate::credentials::prepare(&config, true)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let snapshot = config.clone();
    let check = async {
        check_endpoint(&snapshot, &opts.prefix, name, path)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))
    };
    rt.block_on(barbican_http::verify_offline(
        config,
        startup.listeners,
        check,
    ))?;
    Ok(())
}

pub(super) fn generation(
    rt: &Runtime,
    opts: &Options,
    socket: &Path,
    instance: &str,
    profiles: &[Profile],
) -> Result<()> {
    let config = reload(rt, opts, socket, instance)?;
    for profile in profiles {
        probe(rt, &config, &opts.prefix, profile)?;
    }
    Ok(())
}

pub(crate) fn reload(
    rt: &Runtime,
    opts: &Options,
    socket: &Path,
    instance: &str,
) -> Result<barbican_config::StaticConfig> {
    validate(opts)?;
    let config = crate::load_static(opts)?;
    let before = daemon(rt, socket, &config)?;
    if before.instance != instance {
        return Err("daemon changed during configuration transaction".into());
    }
    let reply = rt.block_on(rpc::call(socket, 2, Operation::Reload))?;
    if reply.instance != instance
        || reply.outcome != Outcome::Success
        || reply.generation <= before.generation
    {
        return Err("daemon rejected configuration deployment".into());
    }
    Ok(config)
}

pub(super) fn probe(
    rt: &Runtime,
    config: &barbican_config::StaticConfig,
    prefix: &Path,
    profile: &Profile,
) -> Result<()> {
    rt.block_on(check_endpoint(
        config,
        prefix,
        &profile.names[0],
        &profile.health_path,
    ))
}

async fn check_endpoint(
    config: &barbican_config::StaticConfig,
    prefix: &Path,
    primary: &str,
    path: &str,
) -> Result<()> {
    let files = Stored::for_name(prefix, primary)?;
    let name = primary
        .strip_prefix("*.")
        .map_or_else(|| primary.to_owned(), |s| format!("barbican-health.{s}"));
    let installed = files.profile.try_exists()?;
    let mut checked = 0;
    for listen in config.listeners() {
        if listen.named_server(&name).is_none() {
            continue;
        }
        if installed {
            let idx = listen.server_index(Some(&name))?;
            if let Some(identity) = listen
                .tls
                .get(idx)
                .filter(|id| id.certificate == files.cert && id.key == files.key)
            {
                barbican_tls::probe::health(
                    listen.listen,
                    &name,
                    path,
                    Some(&identity.certificate),
                )
                .await?;
                checked += 1;
            }
        } else if listen.tls.is_empty() {
            barbican_tls::probe::health(listen.listen, &name, path, None).await?;
            checked += 1;
        }
    }
    if checked == 0 {
        return Err("no matching serving endpoint passed the deployment health check".into());
    }
    Ok(())
}
