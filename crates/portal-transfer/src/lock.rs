//! An exclusive lock on the transfer queue file.
//!
//! Two `portal` processes can write `transfers.json` at the same time: a running
//! transfer saves its progress, and `portal transfers drop` removes a job. Each
//! write takes a short exclusive lock on a lock file next to the queue, so two
//! writes never mix. The lock is held for one write only, not for a whole
//! transfer, so a drop is never blocked by a copy that runs for hours.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long a write waits for the lock before it gives up.
pub const WAIT: Duration = Duration::from_secs(5);

/// How long a waiting write sleeps before it tries again.
const RETRY: Duration = Duration::from_millis(20);

/// Why a lock could not be taken.
#[derive(Debug)]
pub enum Error {
    /// Another process holds the lock. The text names it, or is empty.
    Held(String),
    Io(std::io::Error),
}

/// The lock file that goes with a queue file: `transfers.json.lock`.
pub fn path_for(queue: &Path) -> PathBuf {
    let mut name = queue.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    queue.with_file_name(name)
}

/// The process id in the lock file, for a message. Empty when it is not there.
fn holder(path: &Path) -> String {
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    match text.trim().parse::<u32>() {
        Ok(pid) => format!(" (pid {pid})"),
        Err(_) => String::new(),
    }
}

/// An exclusive lock. It goes away when it is dropped, or when the process ends,
/// even after a crash.
#[derive(Debug)]
pub struct Lock {
    file: File,
}

impl Lock {
    /// Take the lock, and wait up to `wait` for another process to let go.
    ///
    /// Returns `Error::Held` when the lock is still held when the wait is over.
    pub fn acquire(queue: &Path, wait: Duration) -> Result<Self, Error> {
        let path = path_for(queue);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(Error::Io)?;
        let deadline = Instant::now() + wait;
        loop {
            match try_lock(&file) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(Error::Held(holder(&path)));
                    }
                    std::thread::sleep(RETRY);
                }
                Err(e) => return Err(Error::Io(e)),
            }
        }
        // Say who holds it, so a process that waits can name us.
        let _ = file.set_len(0);
        let mut file = file;
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();
        Ok(Self { file })
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = unlock(&self.file);
    }
}

#[cfg(unix)]
fn try_lock(file: &File) -> std::io::Result<()> {
    match rustix::fs::flock(file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(()),
        // EWOULDBLOCK and EAGAIN are the same number on most systems: compare,
        // do not match, so both builds see one arm.
        Err(e) if e == rustix::io::Errno::WOULDBLOCK || e == rustix::io::Errno::AGAIN => Err(
            std::io::Error::new(std::io::ErrorKind::WouldBlock, "the lock is held"),
        ),
        Err(e) => Err(std::io::Error::from(e)),
    }
}

#[cfg(unix)]
fn unlock(file: &File) -> std::io::Result<()> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::Unlock).map_err(std::io::Error::from)
}

/// Windows and other systems have no `flock` here yet, so the lock does nothing.
/// The queue still reads and writes; only two processes at once are not guarded.
#[cfg(not(unix))]
fn try_lock(_file: &File) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn unlock(_file: &File) -> std::io::Result<()> {
    Ok(())
}
