//! Unix PID file ownership and signal delivery for the foreground server.
#![forbid(unsafe_code)]

pub mod rpc;
pub mod sockets;

/// Internal exec marker requiring the successor to verify its inherited Linux credentials.
pub const DROPPED_CREDENTIALS: &str = "BARBICAN_UPGRADE_DROPPED_CREDENTIALS";

use rustix::{
    fs::{CWD, Mode, OFlags, RenameFlags, open, renameat_with},
    process::{Pid, Signal, geteuid, test_kill_process},
};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

fn open_pid(path: &Path, flags: OFlags) -> io::Result<File> {
    let fd = open(
        path,
        flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o644),
    )?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != geteuid().as_raw()
        || meta.mode() & 0o022 != 0
    {
        return Err(io::Error::other(
            "expected an owned regular PID file with a single link and no group/other write permission",
        ));
    }
    Ok(file)
}

fn read_pid(mut file: &File) -> io::Result<Option<Pid>> {
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(16).read_to_end(&mut bytes)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let digits = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let digits = digits.strip_suffix(b"\r").unwrap_or(digits);
    let pid = std::str::from_utf8(digits)
        .ok()
        .filter(|s| s.len() <= 10 && s.bytes().all(|n| n.is_ascii_digit()))
        .and_then(|s| s.parse::<i32>().ok())
        .and_then(Pid::from_raw);
    pid.map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid PID file contents"))
}

/// Check the PID destination without truncating or publishing a PID.
///
/// # Errors
/// Returns an error when the path cannot be opened safely for writing.
pub fn check_pid(path: &Path) -> io::Result<()> {
    open_pid(path, OFlags::RDWR | OFlags::CREATE).map(drop)
}

/// Exclude a daemon startup while installing a first certificate offline.
/// The held file stays unpublished and contains no administrative process ID.
///
/// # Errors
/// Refuses a live PID, another holder, an unsafe path or a replaced inode.
pub fn lock_inactive(path: &Path) -> io::Result<File> {
    let file = open_pid(path, OFlags::RDWR | OFlags::CREATE)?;
    file.try_lock().map_err(io::Error::from)?;
    if !is_named_file(&file, path)?
        || read_pid(&file)?
            .is_some_and(|pid| test_kill_process(pid) != Err(rustix::io::Errno::SRCH))
    {
        return Err(io::Error::other(
            "configured PID file refers to a live or changing daemon",
        ));
    }
    Ok(file)
}

/// An instance's PID stays locked from publication through normal process shutdown.
pub struct PidFile {
    path: PathBuf,
    primary: Option<PathBuf>,
    file: File,
}

impl PidFile {
    /// Publish this process after its listener and signal handlers are ready.
    ///
    /// # Errors
    /// Refuses a conflicting owner, unsafe path, invalid contents or failed write.
    pub fn publish(path: PathBuf) -> io::Result<Self> {
        let file = open_pid(&path, OFlags::RDWR | OFlags::CREATE)?;
        // A descriptor lock survives unrelated opens and closes of this inode.
        file.try_lock().map_err(io::Error::from)?;
        if !is_named_file(&file, &path)? {
            return Err(io::Error::other("PID file changed during startup"));
        }
        if let Some(old) = read_pid(&file)?
            && test_kill_process(old) != Err(rustix::io::Errno::SRCH)
        {
            return Err(io::Error::other("PID file refers to a live process"));
        }
        let mut owner = Self {
            path,
            primary: None,
            file,
        };
        owner.file.set_len(0)?;
        owner.file.rewind()?;
        writeln!(owner.file, "{}", std::process::id())?;
        Ok(owner)
    }

    /// Move the locked PID inode to nginx's `.oldbin` path before starting a successor.
    ///
    /// # Errors
    /// Fails if another handoff is active or either path belongs to another owner.
    pub fn begin_upgrade(&mut self) -> io::Result<()> {
        if self.primary.is_some() {
            return Err(io::Error::other("binary upgrade already in progress"));
        }
        let backup = self.path.with_added_extension("oldbin");
        self.move_locked(&backup)?;
        self.primary = Some(std::mem::replace(&mut self.path, backup));
        Ok(())
    }

    /// Restore the original PID after a failed spawn or the exit of the successor.
    /// Pass the PID of a reaped child to reclaim its unlocked PID record after a crash.
    ///
    /// # Errors
    /// Leaves the old generation's lock intact if the destination belongs to another owner.
    pub fn restore_after_upgrade(&mut self, exited: Option<u32>) -> io::Result<()> {
        let primary = self
            .primary
            .as_ref()
            .ok_or_else(|| io::Error::other("no binary upgrade in progress"))?;
        match self.move_locked(primary) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let residue = open_pid(primary, OFlags::RDWR)?;
                residue.try_lock().map_err(io::Error::from)?;
                if let Some(pid) = read_pid(&residue)?
                    && Some(pid.as_raw_pid().cast_unsigned()) != exited
                {
                    return Err(io::Error::other(
                        "PID file does not belong to exited successor",
                    ));
                }
                if !is_named_file(&residue, primary)? {
                    return Err(io::Error::other("successor PID file was replaced"));
                }
                fs::remove_file(primary)?;
                self.move_locked(primary)?;
            }
            result => result?,
        }
        self.path.clone_from(primary);
        self.primary = None;
        Ok(())
    }

    fn move_locked(&self, destination: &Path) -> io::Result<()> {
        if !is_named_file(&self.file, &self.path)? {
            return Err(io::Error::other("active PID file was replaced"));
        }
        Ok(renameat_with(
            CWD,
            &self.path,
            CWD,
            destination,
            RenameFlags::NOREPLACE,
        )?)
    }
}

fn is_named_file(file: &File, path: &Path) -> io::Result<bool> {
    let held = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    Ok(held.dev() == named.dev() && held.ino() == named.ino())
}

impl Drop for PidFile {
    fn drop(&mut self) {
        if matches!(is_named_file(&self.file, &self.path), Ok(true)) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Supported commands for the foreground server.
#[derive(Clone, Copy)]
pub enum Command {
    /// Immediately stop active connections (SIGTERM).
    Stop,
    /// Finish active requests and close the listener (SIGQUIT).
    Quit,
    /// Load a new configuration (SIGHUP).
    Reload,
    /// Reopen access logs (SIGUSR1).
    Reopen,
}

/// Deliver a command asynchronously to the running owner of this PID file.
///
/// # Errors
/// Returns an error for a missing, invalid or stale PID or failed signal delivery.
pub fn send(path: &Path, command: Command) -> io::Result<()> {
    let file = open_pid(path, OFlags::RDONLY)?;
    let pid = read_pid(&file)?.ok_or_else(|| io::Error::other("empty PID file"))?;
    #[cfg(target_os = "linux")]
    let target = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())?;
    match file.try_lock_shared() {
        Err(std::fs::TryLockError::WouldBlock) => {}
        Err(std::fs::TryLockError::Error(error)) => return Err(error),
        Ok(()) => return Err(io::Error::other("PID file has no active exclusive lock")),
    }
    if !is_named_file(&file, path)? || read_pid(&file)? != Some(pid) {
        return Err(io::Error::other("PID file changed before signal delivery"));
    }
    let signal = match command {
        Command::Stop => Signal::TERM,
        Command::Quit => Signal::QUIT,
        Command::Reload => Signal::HUP,
        Command::Reopen => Signal::USR1,
    };
    #[cfg(target_os = "linux")]
    rustix::process::pidfd_send_signal(target, signal)?;
    #[cfg(not(target_os = "linux"))]
    rustix::process::kill_process(pid, signal)?;
    Ok(())
}
