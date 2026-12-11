//! SSH client built on `russh`.

use portal_model::{Auth, Host, KnownHost};
use russh::client::{self, Handle};
use russh::keys::PublicKeyOrCertificate;
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKey};
use russh::{ChannelMsg, Disconnect};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error(
        "HOST KEY CHANGED for {host}:{port}! Expected {expected}, server sent {got}. \
         This can mean someone is intercepting the connection. Connection refused. \
         If the server was really reinstalled, remove the old key with `portal known-hosts rm`."
    )]
    HostKeyChanged {
        host: String,
        port: u16,
        expected: String,
        got: String,
    },
    #[error("host key for {0} was not trusted; connection cancelled")]
    HostKeyRejected(String),
    #[error("authentication failed for {user}@{host} (tried: {tried})")]
    AuthFailed {
        user: String,
        host: String,
        tried: String,
    },
    #[error("no username set for this host")]
    NoUser,
    #[error("could not read key file {path}: {msg}")]
    KeyFile { path: String, msg: String },
    #[error("SSH error: {0}")]
    Ssh(#[from] russh::Error),
    #[error("SSH key error: {0}")]
    Keys(#[from] russh::keys::Error),
    #[error("SFTP error: {0}")]
    Sftp(String),
    #[error("transfer stopped by the user")]
    Cancelled,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, SshError>;

/// What the server presented, for showing to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerKey {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    /// `SHA256:...`
    pub fingerprint: String,
}

impl ServerKey {
    fn from_key(host: &str, port: u16, key: &PublicKey) -> Self {
        Self {
            host: host.to_string(),
            port,
            key_type: key.algorithm().to_string(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        }
    }
}

/// The user's answer to "do you trust this new host key?".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustDecision {
    /// Connect and remember the key.
    TrustAndSave,
    /// Connect this time only.
    TrustOnce,
    Reject,
}

/// Result of comparing a server key with the saved known hosts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyCheck {
    Known,
    Unknown,
    /// Saved fingerprint for the same host, port and key type differs.
    Changed {
        expected: String,
    },
}

/// Strict known-hosts check. Matching is on host + port + key type, like OpenSSH.
pub fn check_known(known: &[KnownHost], key: &ServerKey) -> KeyCheck {
    let mut same_host = known
        .iter()
        .filter(|k| k.host.eq_ignore_ascii_case(&key.host) && k.port == key.port);
    if same_host
        .clone()
        .any(|k| k.key_type == key.key_type && k.fingerprint == key.fingerprint)
    {
        return KeyCheck::Known;
    }
    match same_host.find(|k| k.key_type == key.key_type) {
        Some(k) => KeyCheck::Changed {
            expected: k.fingerprint.clone(),
        },
        None => KeyCheck::Unknown,
    }
}

pub type TrustPrompt = Box<dyn FnMut(&ServerKey) -> TrustDecision + Send>;
pub type PasswordPrompt = Box<dyn FnMut(&str) -> Option<Zeroizing<String>> + Send>;

/// Everything `connect` needs besides the host.
pub struct ConnectOptions {
    pub known_hosts: Vec<KnownHost>,
    pub trust_prompt: TrustPrompt,
    pub password_prompt: PasswordPrompt,
    /// Private key file to try (until keys live in secure storage).
    pub identity_file: Option<std::path::PathBuf>,
    pub connect_timeout: Duration,
}

/// Shared between the handler (which runs inside russh) and `connect`.
#[derive(Default)]
struct KeyOutcome {
    seen: Option<ServerKey>,
    changed: Option<String>,
    rejected: bool,
    save: bool,
}

struct Handler {
    host: String,
    port: u16,
    known: Vec<KnownHost>,
    prompt: TrustPrompt,
    outcome: Arc<Mutex<KeyOutcome>>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let key = ServerKey::from_key(&self.host, self.port, &server.public_key());
        let mut out = self.outcome.lock().expect("lock poisoned");
        out.seen = Some(key.clone());
        Ok(match check_known(&self.known, &key) {
            KeyCheck::Known => true,
            KeyCheck::Changed { expected } => {
                out.changed = Some(expected);
                false
            }
            KeyCheck::Unknown => match (self.prompt)(&key) {
                TrustDecision::TrustAndSave => {
                    out.save = true;
                    true
                }
                TrustDecision::TrustOnce => true,
                TrustDecision::Reject => {
                    out.rejected = true;
                    false
                }
            },
        })
    }
}

/// A logged-in SSH connection.
pub struct SshSession {
    handle: Handle<Handler>,
    /// Set when the user chose "trust and save"; the caller stores it.
    pub new_known_host: Option<ServerKey>,
}

/// Connect, verify the host key, and log in.
pub async fn connect(host: &Host, mut opts: ConnectOptions) -> Result<SshSession> {
    let user = host.username.clone().ok_or(SshError::NoUser)?;
    let outcome = Arc::new(Mutex::new(KeyOutcome::default()));
    let handler = Handler {
        host: host.address.clone(),
        port: host.port,
        known: std::mem::take(&mut opts.known_hosts),
        prompt: std::mem::replace(&mut opts.trust_prompt, Box::new(|_| TrustDecision::Reject)),
        outcome: outcome.clone(),
    };
    let config = Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let addr = (host.address.as_str(), host.port);
    let connected =
        tokio::time::timeout(opts.connect_timeout, client::connect(config, addr, handler))
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("timed out connecting to {}:{}", host.address, host.port),
                )
            })?;

    let mut handle = match connected {
        Ok(h) => h,
        Err(e) => {
            let out = outcome.lock().expect("lock poisoned");
            if let (Some(expected), Some(seen)) = (&out.changed, &out.seen) {
                return Err(SshError::HostKeyChanged {
                    host: seen.host.clone(),
                    port: seen.port,
                    expected: expected.clone(),
                    got: seen.fingerprint.clone(),
                });
            }
            if out.rejected {
                return Err(SshError::HostKeyRejected(host.address.clone()));
            }
            return Err(e.into());
        }
    };

    let mut tried = Vec::new();
    let ok = authenticate(&mut handle, host, &user, &mut opts, &mut tried).await?;
    if !ok {
        return Err(SshError::AuthFailed {
            user,
            host: host.address.clone(),
            tried: if tried.is_empty() {
                "nothing".into()
            } else {
                tried.join(", ")
            },
        });
    }
    let out = outcome.lock().expect("lock poisoned");
    Ok(SshSession {
        handle,
        new_known_host: if out.save { out.seen.clone() } else { None },
    })
}

async fn authenticate(
    handle: &mut Handle<Handler>,
    host: &Host,
    user: &str,
    opts: &mut ConnectOptions,
    tried: &mut Vec<&'static str>,
) -> Result<bool> {
    // 1. Explicit key file.
    if let Some(path) = opts.identity_file.clone() {
        tried.push("key file");
        if auth_key_file(handle, user, &path, opts).await? {
            return Ok(true);
        }
    }
    // 2. Agent, for Agent and Key methods.
    if matches!(host.auth, Auth::Agent | Auth::Key { .. })
        && let Ok(mut agent) = AgentClient::connect_env().await
    {
        tried.push("agent");
        if auth_agent(handle, user, &mut agent).await? {
            return Ok(true);
        }
    }
    // 3. Password: always for Password hosts, and as a last resort otherwise (like OpenSSH).
    tried.push("password");
    for _ in 0..3 {
        let Some(pw) = (opts.password_prompt)(&format!("{user}@{}'s password: ", host.address))
        else {
            break;
        };
        if handle
            .authenticate_password(user, pw.as_str())
            .await?
            .success()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn auth_agent<S>(
    handle: &mut Handle<Handler>,
    user: &str,
    agent: &mut AgentClient<S>,
) -> Result<bool>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ids = agent.request_identities().await?;
    let hash = handle.best_supported_rsa_hash().await?.flatten();
    for id in ids {
        let key = match id {
            AgentIdentity::PublicKey { key, .. } => key,
            _ => continue, // certificates: later
        };
        match handle
            .authenticate_publickey_with(user, key, hash, agent)
            .await
        {
            Ok(r) if r.success() => return Ok(true),
            _ => continue,
        }
    }
    Ok(false)
}

async fn auth_key_file(
    handle: &mut Handle<Handler>,
    user: &str,
    path: &Path,
    opts: &mut ConnectOptions,
) -> Result<bool> {
    let key = match russh::keys::load_secret_key(path, None) {
        Ok(k) => k,
        Err(russh::keys::Error::KeyIsEncrypted) => {
            let prompt = format!("Passphrase for {}: ", path.display());
            let Some(pass) = (opts.password_prompt)(&prompt) else {
                return Ok(false);
            };
            russh::keys::load_secret_key(path, Some(pass.as_str())).map_err(|e| {
                SshError::KeyFile {
                    path: path.display().to_string(),
                    msg: e.to_string(),
                }
            })?
        }
        Err(e) => {
            return Err(SshError::KeyFile {
                path: path.display().to_string(),
                msg: e.to_string(),
            });
        }
    };
    let hash = handle.best_supported_rsa_hash().await?.flatten();
    Ok(handle
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
        .await?
        .success())
}

/// Terminal size in character cells.
#[derive(Clone, Copy, Debug)]
pub struct TermSize {
    pub cols: u32,
    pub rows: u32,
}

/// Events from the user side of an interactive shell.
pub enum ShellInput {
    Data(Vec<u8>),
    Resize(TermSize),
    Eof,
}

impl SshSession {
    /// Open a PTY + shell and pump bytes until the remote side exits.
    /// `output` receives everything the server prints. Returns the exit status if sent.
    pub async fn run_shell(
        &self,
        term: &str,
        size: TermSize,
        mut input: tokio::sync::mpsc::Receiver<ShellInput>,
        mut output: impl FnMut(&[u8]) + Send,
    ) -> Result<Option<u32>> {
        let mut ch = self.handle.channel_open_session().await?;
        ch.request_pty(false, term, size.cols, size.rows, 0, 0, &[])
            .await?;
        ch.request_shell(false).await?;
        let mut exit = None;
        let mut input_open = true;
        loop {
            tokio::select! {
                ev = input.recv(), if input_open => match ev {
                    Some(ShellInput::Data(d)) => ch.data(&d[..]).await?,
                    Some(ShellInput::Resize(s)) => ch.window_change(s.cols, s.rows, 0, 0).await?,
                    Some(ShellInput::Eof) | None => {
                        input_open = false;
                        ch.eof().await?;
                    }
                },
                msg = ch.wait() => match msg {
                    Some(ChannelMsg::Data { data }) => output(&data),
                    Some(ChannelMsg::ExtendedData { data, .. }) => output(&data),
                    Some(ChannelMsg::ExitStatus { exit_status }) => exit = Some(exit_status),
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                    Some(_) => {}
                },
            }
        }
        Ok(exit)
    }

    /// Open the `sftp` subsystem on a new channel of this connection.
    pub async fn open_sftp(&self) -> Result<crate::sftp::Sftp> {
        let channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        crate::sftp::Sftp::new(channel.into_stream()).await
    }

    pub async fn close(self) -> Result<()> {
        self.handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kh(fp: &str, kt: &str) -> KnownHost {
        KnownHost {
            host: "Pi.lan".into(),
            port: 22,
            key_type: kt.into(),
            fingerprint: fp.into(),
            first_seen_millis: 0,
        }
    }

    fn sk(fp: &str, kt: &str, port: u16) -> ServerKey {
        ServerKey {
            host: "pi.lan".into(),
            port,
            key_type: kt.into(),
            fingerprint: fp.into(),
        }
    }

    #[test]
    fn known_key_matches_case_insensitive_host() {
        let known = [kh("SHA256:a", "ssh-ed25519")];
        assert_eq!(
            check_known(&known, &sk("SHA256:a", "ssh-ed25519", 22)),
            KeyCheck::Known
        );
    }

    #[test]
    fn different_fingerprint_same_type_is_changed() {
        let known = [kh("SHA256:a", "ssh-ed25519")];
        assert_eq!(
            check_known(&known, &sk("SHA256:b", "ssh-ed25519", 22)),
            KeyCheck::Changed {
                expected: "SHA256:a".into()
            }
        );
    }

    #[test]
    fn other_port_or_key_type_is_unknown() {
        let known = [kh("SHA256:a", "ssh-ed25519")];
        assert_eq!(
            check_known(&known, &sk("SHA256:a", "ssh-ed25519", 2222)),
            KeyCheck::Unknown
        );
        assert_eq!(
            check_known(&known, &sk("SHA256:z", "rsa-sha2-512", 22)),
            KeyCheck::Unknown
        );
    }
}
