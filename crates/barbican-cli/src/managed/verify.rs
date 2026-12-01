use super::{Command, Profile, Result, Stored};
use crate::options::Options;
use barbican_control::rpc::{self, Operation, Outcome};
use std::{
    fs,
    path::Path,
    process::{Command as Process, Stdio},
};
use tokio::runtime::Runtime;

pub(super) fn daemon(
    rt: &Runtime,
    socket: &Path,
    config: &barbican_config::StaticConfig,
) -> Result<rpc::Reply> {
    let reply = rt.block_on(rpc::call(socket, 1, Operation::Status))?;
    let pid = fs::read_to_string(&config.pid_path)?
        .trim()
        .parse::<u32>()?;
    if reply.outcome != Outcome::Success || reply.pid != pid {
        return Err("control socket does not belong to the configured daemon".into());
    }
    Ok(reply)
}

pub(super) fn generation(
    rt: &Runtime,
    opts: &Options,
    cmd: &Command,
    instance: &str,
    profiles: &[Profile],
) -> Result<()> {
    let mut check = Process::new(std::env::current_exe()?);
    check
        .args(["-t", "-q", "-p"])
        .arg(&opts.prefix)
        .arg("-c")
        .arg(&opts.config);
    if let Some(globals) = &opts.globals {
        use std::os::unix::ffi::OsStrExt;
        check.arg("-g").arg(std::ffi::OsStr::from_bytes(globals));
    }
    if !check
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()?
        .success()
    {
        return Err("configuration validation failed".into());
    }
    let config = crate::load_static(opts)?;
    let before = daemon(rt, &cmd.socket, &config)?;
    if before.instance != instance {
        return Err("daemon changed during certificate transaction".into());
    }
    let reply = rt.block_on(rpc::call(&cmd.socket, 2, Operation::Reload))?;
    if reply.instance != instance
        || reply.outcome != Outcome::Success
        || reply.generation <= before.generation
    {
        return Err("daemon rejected certificate deployment".into());
    }
    for profile in profiles {
        probe(rt, &config, &opts.prefix, profile)?;
    }
    Ok(())
}

pub(super) fn probe(
    rt: &Runtime,
    config: &barbican_config::StaticConfig,
    prefix: &Path,
    profile: &Profile,
) -> Result<()> {
    let files = Stored::for_name(prefix, &profile.names[0])?;
    let name = profile.names[0].strip_prefix("*.").map_or_else(
        || profile.names[0].clone(),
        |s| format!("barbican-health.{s}"),
    );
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
                rt.block_on(barbican_tls::probe::health(
                    listen.listen,
                    &name,
                    &profile.health_path,
                    Some(&identity.certificate),
                ))?;
                checked += 1;
            }
        } else if listen.tls.is_empty() {
            rt.block_on(barbican_tls::probe::health(
                listen.listen,
                &name,
                &profile.health_path,
                None,
            ))?;
            checked += 1;
        }
    }
    if checked == 0 {
        return Err("no matching serving endpoint passed the deployment health check".into());
    }
    Ok(())
}
