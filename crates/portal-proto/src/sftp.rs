//! SFTP: list a remote directory and move files, with resume.

use crate::ssh::{Result, SshError};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

/// Chunk size for uploads and downloads. 64 KiB keeps progress saves frequent.
const CHUNK: usize = 64 * 1024;

/// One entry in a remote directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Modification time in Unix seconds, when the server sends one.
    pub modified: Option<u64>,
}

/// An open SFTP subsystem on one SSH connection.
pub struct Sftp {
    session: SftpSession,
    home: String,
}

impl Sftp {
    pub(crate) async fn new<S>(stream: S) -> Result<Self>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let session = SftpSession::new(stream)
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        let home = session
            .canonicalize(".")
            .await
            .map_err(|e| SshError::Sftp(format!("cannot find the login directory: {e}")))?;
        Ok(Self { session, home })
    }

    /// The login directory, as the server spells it.
    pub fn home(&self) -> &str {
        &self.home
    }

    /// Turn a user path into an absolute one. `~` and a relative path start in
    /// the login directory.
    pub fn resolve(&self, path: &str) -> String {
        resolve_path(&self.home, path)
    }

    /// List one directory. Directories come first, then names A to Z.
    pub async fn list(&self, path: &str) -> Result<Vec<FileEntry>> {
        let dir = self.resolve(path);
        let entries = self
            .session
            .read_dir(&dir)
            .await
            .map_err(|e| SshError::Sftp(format!("{dir}: {e}")))?;
        let mut out = Vec::new();
        for entry in entries {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let attrs = entry.metadata();
            out.push(FileEntry {
                name,
                is_dir: attrs.is_dir(),
                size: attrs.size.unwrap_or(0),
                modified: attrs.mtime.map(u64::from),
            });
        }
        out.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(out)
    }

    /// Size in bytes and modification time in Unix seconds of one remote file,
    /// or `None` when the path does not exist.
    pub async fn stat(&self, path: &str) -> Result<Option<(u64, Option<u64>)>> {
        let path = self.resolve(path);
        match self.session.metadata(&path).await {
            Ok(attrs) => Ok(Some((attrs.size.unwrap_or(0), attrs.mtime.map(u64::from)))),
            Err(_) => Ok(None),
        }
    }

    /// Download `remote` into `local`, starting at byte `start`.
    ///
    /// With `start > 0` the local file is appended to, so a stopped download
    /// continues where it stopped. With `start == 0` the local file is replaced.
    /// `progress` gets the number of bytes done so far; when it returns `false`
    /// the copy stops with `SshError::Cancelled`.
    pub async fn download(
        &self,
        remote: &str,
        local: &Path,
        start: u64,
        mut progress: impl FnMut(u64) -> bool,
    ) -> Result<u64> {
        let remote = self.resolve(remote);
        let mut src = self
            .session
            .open(&remote)
            .await
            .map_err(|e| SshError::Sftp(format!("{remote}: {e}")))?;
        if start > 0 {
            src.seek(std::io::SeekFrom::Start(start)).await?;
        }
        let mut out = tokio::fs::OpenOptions::new()
            .create(true)
            .append(start > 0)
            .truncate(start == 0)
            .write(true)
            .open(local)
            .await?;

        let mut buf = vec![0u8; CHUNK];
        let mut done = start;
        loop {
            let n = src.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).await?;
            done += n as u64;
            if !progress(done) {
                out.flush().await?;
                out.sync_all().await?;
                return Err(SshError::Cancelled);
            }
        }
        out.flush().await?;
        out.sync_all().await?;
        Ok(done)
    }

    /// Upload `local` to `remote`, starting at byte `start`.
    ///
    /// With `start == 0` the remote file is replaced, so a shorter local file
    /// leaves no old tail. With `start > 0` the remote file is overwritten from
    /// that byte, so a stopped upload continues where it stopped. `progress`
    /// gets the number of bytes done so far; when it returns `false` the copy
    /// stops with `SshError::Cancelled`.
    pub async fn upload(
        &self,
        local: &Path,
        remote: &str,
        start: u64,
        mut progress: impl FnMut(u64) -> bool,
    ) -> Result<u64> {
        let remote = self.resolve(remote);
        let mut src = tokio::fs::File::open(local).await?;
        // A fresh upload truncates; a resumed one must keep the bytes before `start`.
        let flags = if start == 0 {
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE
        } else {
            OpenFlags::WRITE | OpenFlags::CREATE
        };
        let mut dst = self
            .session
            .open_with_flags(&remote, flags)
            .await
            .map_err(|e| SshError::Sftp(format!("{remote}: {e}")))?;
        if start > 0 {
            src.seek(std::io::SeekFrom::Start(start)).await?;
            dst.seek(std::io::SeekFrom::Start(start)).await?;
        }
        let mut buf = vec![0u8; CHUNK];
        let mut done = start;
        loop {
            let n = src.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await?;
            done += n as u64;
            if !progress(done) {
                dst.flush().await?;
                dst.shutdown().await?;
                return Err(SshError::Cancelled);
            }
        }
        dst.flush().await?;
        dst.shutdown().await?;
        Ok(done)
    }

    pub async fn close(self) -> Result<()> {
        self.session
            .close()
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))
    }
}

/// Join a user path with the login directory.
fn resolve_path(home: &str, path: &str) -> String {
    let path = path.trim();
    if path.is_empty() || path == "~" {
        return home.to_string();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return join(home, rest);
    }
    if path.starts_with('/') {
        return path.to_string();
    }
    join(home, path)
}

/// `join("/", "a")` is `/a`, not `//a`.
fn join(base: &str, rest: &str) -> String {
    format!("{}/{rest}", base.trim_end_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::resolve_path;

    #[test]
    fn paths_are_resolved_from_the_login_directory() {
        let home = "/home/gobo";
        assert_eq!(resolve_path(home, ""), "/home/gobo");
        assert_eq!(resolve_path(home, "~"), "/home/gobo");
        assert_eq!(resolve_path(home, "~/tmp"), "/home/gobo/tmp");
        assert_eq!(resolve_path(home, " notes.txt "), "/home/gobo/notes.txt");
        assert_eq!(resolve_path(home, "/etc/hosts"), "/etc/hosts");
    }

    #[test]
    fn a_root_home_does_not_double_the_slash() {
        assert_eq!(resolve_path("/", "notes.txt"), "/notes.txt");
    }
}
