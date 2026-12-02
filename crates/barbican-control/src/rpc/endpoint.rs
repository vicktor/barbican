use super::{Call, DEFAULT_PATH, handle};
use nix::unistd::{Gid, Group, Uid, User};
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::mpsc,
    task::JoinSet,
};

fn invalid(msg: &'static str) -> io::Error {
    io::Error::other(msg)
}

fn parent(path: &Path) -> io::Result<&Path> {
    if !path.is_absolute() {
        return Err(invalid("control path must be absolute"));
    }
    let dir = path
        .parent()
        .filter(|_| path.file_name().is_some())
        .ok_or_else(|| invalid("missing control socket name"))?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.mode() & 0o022 != 0 {
        return Err(invalid("control directory must be protected"));
    }
    Ok(dir)
}

fn group(path: &Path) -> io::Result<Option<Gid>> {
    if path != Path::new(DEFAULT_PATH) {
        return Ok(None);
    }
    Ok(Some(
        Group::from_name("barbican")?
            .ok_or_else(|| invalid("missing barbican control group"))?
            .gid,
    ))
}

fn peer_allowed(stream: &UnixStream, gid: Option<Gid>) -> io::Result<bool> {
    let peer = stream.peer_cred()?;
    if peer.uid() == 0 || peer.uid() == Uid::effective().as_raw() {
        return Ok(true);
    }
    let Some(group) = gid else {
        return Ok(false);
    };
    if peer.gid() == group.as_raw() {
        return Ok(true);
    }
    let Some(user) = User::from_uid(Uid::from_raw(peer.uid()))? else {
        return Ok(false);
    };
    Ok(Group::from_gid(group)?
        .is_some_and(|group| group.mem.iter().any(|member| member == &user.name)))
}

fn instance(name: &Path) -> io::Result<(&str, u32)> {
    let label = name
        .to_str()
        .and_then(|s| s.strip_prefix(".bc-"))
        .ok_or_else(|| invalid("invalid published control endpoint"))?;
    let (pid, nonce) = label
        .split_once('-')
        .ok_or_else(|| invalid("invalid control instance"))?;
    if !pid.bytes().all(|b| b.is_ascii_digit())
        || nonce.len() != 16
        || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid("invalid control instance"));
    }
    let pid = pid
        .parse::<u32>()
        .ok()
        .filter(|p| *p > 0 && i32::try_from(*p).is_ok())
        .ok_or_else(|| invalid("invalid control PID"))?;
    Ok((label, pid))
}

/// Validate the runtime directory using the daemon's effective credentials.
///
/// # Errors
/// Returns an error for relative names or an unprotected or foreign directory.
pub fn control_directory(path: &Path) -> io::Result<&Path> {
    let dir = parent(path)?;
    if fs::metadata(dir)?.uid() != Uid::effective().as_raw() {
        return Err(invalid("daemon must own its control directory"));
    }
    Ok(dir)
}

struct SocketName {
    path: PathBuf,
    target: PathBuf,
    instance: String,
    inode: u64,
}

/// Private listener prepared before workers inherit daemon confinement.
pub struct BoundEndpoint {
    listener: std::os::unix::net::UnixListener,
    group: Option<Gid>,
    name: SocketName,
}

/// Published RPC endpoint with bounded connection admission.
pub struct Endpoint {
    name: SocketName,
    task: tokio::task::JoinHandle<io::Result<()>>,
    commands: mpsc::Receiver<Call>,
}

impl BoundEndpoint {
    /// Bind an unpublished, access-controlled listener without starting threads.
    ///
    /// # Errors
    /// Fails if the path, directory, ownership or group configuration is unsafe.
    pub fn bind(path: PathBuf) -> io::Result<Self> {
        let directory = control_directory(&path)?;
        let group = group(&path)?;
        let mut nonce = [0u8; 8];
        fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let instance = format!("{}-{:016x}", std::process::id(), u64::from_ne_bytes(nonce));
        let target = PathBuf::from(format!(".bc-{instance}"));
        let socket = directory.join(&target);
        let listener = std::os::unix::net::UnixListener::bind(&socket)?;
        let setup = || -> io::Result<_> {
            if let Some(gid) = group {
                std::os::unix::fs::chown(&socket, None, Some(gid.as_raw()))?;
            }
            fs::set_permissions(
                &socket,
                fs::Permissions::from_mode(if group.is_some() { 0o660 } else { 0o600 }),
            )?;
            Ok(fs::symlink_metadata(&socket)?.ino())
        };
        let inode = match setup() {
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_file(&socket);
                return Err(e);
            }
        };
        let name = SocketName {
            path,
            target,
            instance,
            inode,
        };
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            group,
            name,
        })
    }

    /// Register the prepared listener with the current runtime.
    ///
    /// # Errors
    /// Returns an error if the runtime cannot register the listener.
    pub fn start(self) -> io::Result<Endpoint> {
        let Self {
            listener,
            group,
            name,
        } = self;
        let listener = UnixListener::from_std(listener)?;
        let (send, commands) = mpsc::channel(16);
        let task = tokio::spawn(async move {
            let mut active = JoinSet::new();
            let admission = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
            loop {
                tokio::select! {
                    Some(_)=active.join_next(),if !active.is_empty()=>{}
                    item=listener.accept(),if active.len()<116=>{
                        let stream=item?.0;
                        if let Ok(permit) = admission.clone().try_acquire_owned()
                            && peer_allowed(&stream,group).unwrap_or(false){
                            let send=send.clone();
                            active.spawn(async move{let _=handle(stream,send,permit).await;});
                        }
                    }
                }
            }
        });
        Ok(Endpoint {
            name,
            task,
            commands,
        })
    }
}

impl Endpoint {
    /// Bind and register a control listener on the current runtime.
    ///
    /// # Errors
    /// Returns any bind or runtime registration error.
    pub fn bind(path: PathBuf) -> io::Result<Self> {
        BoundEndpoint::bind(path)?.start()
    }

    /// Atomically make this process primary. A verified predecessor may be replaced during upgrade.
    ///
    /// # Errors
    /// Refuses to replace an unknown file or another live control server.
    pub fn publish(&self, predecessor: Option<u32>) -> io::Result<()> {
        use rustix::{
            fs::{FlockOperation, flock, renameat, symlinkat},
            process::{Pid, test_kill_process},
        };
        let dir = parent(&self.name.path)?;
        let lock = fs::File::open(dir)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
        let stale = match fs::read_link(&self.name.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(symlinkat(&self.name.target, &lock, &self.name.path)?);
            }
            Ok(current) if current == self.name.target => return Ok(()),
            Ok(current) => {
                let (_, pid) = instance(&current)?;
                if fs::symlink_metadata(&self.name.path)?.uid() != Uid::effective().as_raw() {
                    return Err(invalid("control endpoint belongs to another owner"));
                }
                let process = i32::try_from(pid)
                    .ok()
                    .and_then(Pid::from_raw)
                    .ok_or_else(|| invalid("invalid control PID"))?;
                let gone = test_kill_process(process) == Err(rustix::io::Errno::SRCH);
                if predecessor != Some(pid) && !gone {
                    return Err(invalid("another daemon owns the control endpoint"));
                }
                gone.then_some(dir.join(current))
            }
            Err(e) => return Err(e),
        };
        let tmp = dir.join(format!(".bc-publish-{}", self.name.instance));
        symlinkat(&self.name.target, &lock, &tmp)?;
        if let Err(e) = renameat(&lock, &tmp, &lock, &self.name.path) {
            let _ = fs::remove_file(tmp);
            return Err(e.into());
        }
        if let Some(stale) = stale
            && fs::symlink_metadata(&stale)
                .is_ok_and(|m| m.file_type().is_socket() && m.uid() == Uid::effective().as_raw())
        {
            fs::remove_file(stale)?;
        }
        Ok(())
    }

    /// Stable identifier for this process lifetime.
    #[must_use]
    pub fn instance(&self) -> &str {
        &self.name.instance
    }

    /// Receive the next management operation.
    pub async fn receive(&mut self) -> Option<Call> {
        self.commands.recv().await
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Drop for SocketName {
    fn drop(&mut self) {
        let Some(dir) = self.path.parent() else {
            return;
        };
        let Ok(lock) = fs::File::open(dir) else {
            return;
        };
        if rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
            return;
        }
        if fs::read_link(&self.path).is_ok_and(|target| target == self.target) {
            let _ = fs::remove_file(&self.path);
        }
        let socket = dir.join(&self.target);
        if fs::symlink_metadata(&socket)
            .is_ok_and(|m| m.ino() == self.inode && m.file_type().is_socket())
        {
            let _ = fs::remove_file(socket);
        }
    }
}

pub(super) async fn connect(path: &Path) -> io::Result<(String, Option<u32>, u32, UnixStream)> {
    let dir = parent(path)?;
    let owner = fs::metadata(dir)?.uid();
    if path == Path::new(DEFAULT_PATH) {
        let user =
            User::from_name("barbican")?.ok_or_else(|| invalid("missing barbican service user"))?;
        if owner != user.uid.as_raw() && owner != 0 {
            return Err(invalid("untrusted packaged control owner"));
        }
    } else if owner != Uid::effective().as_raw() {
        return Err(invalid("untrusted custom control owner"));
    }
    let target = fs::read_link(path)?;
    let (label, pid) = instance(&target)?;
    let socket = dir.join(&target);
    let meta = fs::symlink_metadata(&socket)?;
    let group = group(path)?;
    if !meta.file_type().is_socket()
        || meta.uid() != owner
        || meta.mode() & 0o777 != if group.is_some() { 0o660 } else { 0o600 }
        || group.is_some_and(|g| g.as_raw() != meta.gid())
    {
        return Err(invalid("unexpected administration socket permissions"));
    }
    let stream = UnixStream::connect(&socket).await?;
    let peer = stream.peer_cred()?;
    if peer.uid() != owner
        || peer.pid().is_some_and(|p| u32::try_from(p) != Ok(pid))
        || fs::read_link(path)? != target
    {
        return Err(invalid("control endpoint identity changed"));
    }
    Ok((label.to_owned(), Some(pid), peer.uid(), stream))
}
