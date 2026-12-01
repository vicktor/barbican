//! Coordinate ACME preflight and the provisional HTTP site.
use super::{New, Result};
use crate::managed::Command;
use std::{
    ffi::OsString,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    time::Duration,
};
use tokio::runtime::Runtime;

pub(super) fn error(e: impl std::fmt::Display) -> barbican_admin::Error {
    barbican_admin::Error::Io(std::io::Error::other(e.to_string()))
}

pub(super) fn issue_command(req: &New, config: &barbican_config::StaticConfig) -> Result<Command> {
    let args = req
        .names
        .iter()
        .map(OsString::from)
        .chain(req.ca_options.iter().cloned());
    let mut cmd = Command::parse("issue", args, &mut PathBuf::new(), &mut PathBuf::new())?;
    cmd.state.clone_from(&req.state);
    cmd.socket.clone_from(&req.socket);
    cmd.https_port = req.https_port;
    if cmd.email.is_none() {
        cmd.email.clone_from(&config.acme.email);
    }
    Ok(cmd)
}

pub(super) fn provisional(req: &New) -> String {
    format!(
        "# barbican:begin site v1\nserver {{\n    listen {};\n    server_name {};\n    return 200;\n}}\n# barbican:end site\n",
        req.listen,
        req.names.join(" ")
    )
}

pub(super) fn preflight(
    rt: &Runtime,
    req: &New,
    config: &barbican_config::StaticConfig,
    cmd: &Command,
) -> Result<()> {
    let tls = SocketAddr::new(req.listen.ip(), req.https_port.ok_or("missing HTTPS port")?);
    for (addr, ssl) in [(req.listen, false), (tls, true)] {
        if let Some(existing) = config.listeners().iter().find(|l| l.listen == addr) {
            if existing.tls.is_empty() == ssl {
                return Err(format!("listener {addr} serves another protocol").into());
            }
        } else {
            drop(TcpListener::bind(addr)?);
        }
    }
    for name in &req.names {
        let addresses = rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((name.as_str(), 80)),
            )
            .await
        });
        match addresses {
            Ok(Ok(mut addrs)) => {
                if !addrs.any(|addr| UdpSocket::bind(SocketAddr::new(addr.ip(), 0)).is_ok()) {
                    eprintln!(
                        "barbican: {name} resolves off-machine; the public proxy must forward HTTP-01 to this listener"
                    );
                }
            }
            _ if cmd.trust.is_some() => eprintln!(
                "barbican: {name} has no local DNS answer; the private CA must resolve the challenge name"
            ),
            _ => return Err(format!("cannot resolve {name} for HTTP-01").into()),
        }
    }
    Ok(())
}

pub(super) struct Activation<'a> {
    pub rt: &'a Runtime,
    pub opts: &'a super::Options,
    pub req: &'a New,
    pub instance: &'a str,
}

impl Activation<'_> {
    pub fn reload_and_check(&self, endpoint: &super::Endpoint) -> Result<()> {
        super::protected_config(self.opts, &self.req.state, None)?;
        let cfg = super::verify::reload(self.rt, self.opts, &self.req.socket, self.instance)?;
        endpoint.check(self.rt, &cfg, self.opts)
    }

    pub fn issue(
        &self,
        cmd: &Command,
        available: &std::path::Path,
        text: &str,
    ) -> Result<Vec<super::Change>> {
        let interim = super::Endpoint::snapshot(
            available,
            &std::fs::read(self.opts.prefix.join(available))?,
        )?;
        self.reload_and_check(&interim)?;
        let mut files = crate::managed::issue_for_site(self.rt, self.opts, cmd)?;
        files.push(super::Change {
            path: available.into(),
            desired: super::Desired::File {
                bytes: text.as_bytes().to_vec().into(),
                mode: 0o644,
            },
        });
        Ok(files)
    }
}
