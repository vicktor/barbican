//! Prepare a root-owned listener, then permanently drop credentials before starting Tokio.
use barbican_config::StaticConfig;
use std::{io, net::TcpListener};

pub(crate) struct Startup {
    pub listeners: Vec<TcpListener>,
    pub dropped: bool,
}

#[cfg(target_os = "linux")]
pub(crate) fn protect_daemon() -> io::Result<()> {
    use nix::{sys::prctl, unistd::geteuid};
    prctl::set_dumpable(false)?;
    if std::env::var_os(barbican_control::DROPPED_CREDENTIALS).is_some()
        && (geteuid().is_root() || !prctl::get_no_new_privs()?)
    {
        return Err(io::Error::other(
            "expected an unprivileged successor with no_new_privs",
        ));
    }
    prctl::set_no_new_privs()?;
    Ok(())
}

pub(crate) fn prepare(config: &StaticConfig, serving: bool) -> io::Result<Startup> {
    #[cfg(target_os = "linux")]
    {
        use nix::unistd::{getresgid, getresuid};
        let user = getresuid()?;
        let group = getresgid()?;
        if user.real != user.effective
            || user.real != user.saved
            || group.real != group.effective
            || group.real != group.saved
        {
            return Err(io::Error::other(
                "set-user-ID and set-group-ID execution are unsupported",
            ));
        }
        if serving && std::env::var_os(barbican_control::DROPPED_CREDENTIALS).is_some() {
            let (user, group) = config.user.as_ref().ok_or_else(|| {
                io::Error::other("keep the configured service account during binary replacement")
            })?;
            linux::verify(&linux::resolve(user, group)?)?;
            return Ok(Startup {
                listeners: Vec::new(),
                dropped: true,
            });
        }
        if user.effective.is_root() {
            if let Some((user, group)) = &config.user {
                let identity = linux::resolve(user, group)?;
                let activated = std::env::var_os("BARBICAN_LISTEN_STDIN").as_deref()
                    == Some(std::ffi::OsStr::new("1"));
                let mut listeners = Vec::new();
                if serving {
                    let inherited = activated
                        .then(barbican_http::inherited_listener)
                        .transpose()?
                        .map(|s| s.local_addr())
                        .transpose()?;
                    for address in config.listeners().iter().map(|l| l.listen).chain(
                        config
                            .streams
                            .iter()
                            .filter(|s| s.transport == barbican_config::StreamTransport::Tcp)
                            .map(|s| s.listen),
                    ) {
                        if Some(address) != inherited {
                            listeners.push(TcpListener::bind(address)?);
                        }
                    }
                }
                linux::drop_to(&identity)?;
                return Ok(Startup {
                    listeners,
                    dropped: true,
                });
            }
            if serving {
                return Err(io::Error::other(
                    "start unprivileged or configure an explicit non-root user",
                ));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = serving;
    if config.user.is_some() {
        use std::io::Write;
        writeln!(
            io::stderr().lock(),
            "barbican: [warn] the user directive is ignored without Linux root startup"
        )?;
    }
    Ok(Startup {
        listeners: Vec::new(),
        dropped: false,
    })
}

#[cfg(target_os = "linux")]
mod linux {
    use nix::{
        sys::prctl,
        unistd::{self, Gid, Group, Uid, User},
    };
    use std::{ffi::CString, io};

    pub(super) struct Identity {
        name: CString,
        uid: Uid,
        gid: Gid,
    }

    pub(super) fn resolve(name: &str, group: &str) -> io::Result<Identity> {
        let user = User::from_name(name)?
            .ok_or_else(|| io::Error::other("unknown configured service user"))?;
        let group = Group::from_name(group)?
            .ok_or_else(|| io::Error::other("unknown configured service group"))?;
        if user.uid.is_root() || group.gid.as_raw() == 0 {
            return Err(io::Error::other("choose a non-root service user and group"));
        }
        Ok(Identity {
            name: CString::new(name)?,
            uid: user.uid,
            gid: group.gid,
        })
    }

    pub(super) fn drop_to(identity: &Identity) -> io::Result<()> {
        let Identity { name, uid, gid } = identity;
        prctl::set_no_new_privs()?;
        prctl::set_keepcaps(false)?;
        unistd::initgroups(name, *gid)?;
        unistd::setresgid(*gid, *gid, *gid)?;
        unistd::setresuid(*uid, *uid, *uid)?;
        prctl::set_dumpable(false)?;
        verify(identity)
    }

    pub(super) fn verify(identity: &Identity) -> io::Result<()> {
        let Identity { uid, gid, .. } = identity;
        if unistd::getgroups()?.iter().any(|id| id.as_raw() == 0) {
            return Err(io::Error::other("service user belongs to the root group"));
        }
        if !prctl::get_no_new_privs()? || prctl::get_dumpable()? {
            return Err(io::Error::other("incomplete service process protections"));
        }
        let users = unistd::getresuid()?;
        let groups = unistd::getresgid()?;
        if [users.real, users.effective, users.saved] != [*uid; 3]
            || [groups.real, groups.effective, groups.saved] != [*gid; 3]
        {
            return Err(io::Error::other(
                "process credentials do not match the configured service account",
            ));
        }
        // Also refuse environments configured to retain capabilities across a UID change.
        let status = std::fs::read_to_string("/proc/thread-self/status")?;
        for field in ["CapPrm:", "CapEff:", "CapInh:", "CapAmb:"] {
            let value = status
                .lines()
                .find_map(|s| s.strip_prefix(field))
                .map(str::trim);
            if value.and_then(|s| u64::from_str_radix(s, 16).ok()) != Some(0) {
                return Err(io::Error::other(
                    "service retained capabilities after dropping privileges",
                ));
            }
        }
        Ok(())
    }
}
