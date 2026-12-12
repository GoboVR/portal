//! `portal ssh`: interactive terminal in the user's own terminal window.

use crate::errln;
use anyhow::{Context, Result};
use crossterm::terminal;
use portal_config::Store;
use portal_config::secret::{KeyringStore, SecretStore};
use portal_model::{Auth, Host, KnownHost, SecretRef};
use portal_proto::ssh::{
    self, ConnectOptions, PasswordPrompt, ServerKey, ShellInput, TermSize, TrustDecision,
};
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

fn ask_trust(key: &ServerKey) -> TrustDecision {
    // A prompt that cannot be written is a prompt that cannot be answered, so
    // the write errors are dropped here and the read below decides.
    let _ = crate::out::err_line(format_args!(
        "The server {}:{} is not known yet.\n  {} key fingerprint: {}\n\
         Check this fingerprint with the server's owner (or on the server: \
         ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub).",
        key.host, key.port, key.key_type, key.fingerprint
    ));
    let _ = crate::out::err_text(format_args!(
        "Trust it? [y = yes and remember / o = once / N = no]: "
    ));
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return TrustDecision::Reject;
    }
    match line.trim().to_lowercase().as_str() {
        "y" | "yes" => TrustDecision::TrustAndSave,
        "o" | "once" => TrustDecision::TrustOnce,
        _ => TrustDecision::Reject,
    }
}

fn ask_password(prompt: &str) -> Option<Zeroizing<String>> {
    rpassword::prompt_password(prompt)
        .ok()
        .filter(|p| !p.is_empty())
        .map(Zeroizing::new)
}

fn ask_yes_no(prompt: &str) -> bool {
    let _ = crate::out::err_text(format_args!("{prompt}"));
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

/// Passwords tried during one login: the saved one once, then typed ones.
#[derive(Default)]
struct PasswordUse {
    saved: Option<Zeroizing<String>>,
    /// True when the saved password was handed to the SSH layer.
    saved_used: bool,
    /// The last password the user typed, kept so it can be offered for saving.
    typed: Option<Zeroizing<String>>,
}

impl PasswordUse {
    /// Hand out the saved password, once.
    fn take_saved(&mut self) -> Option<Zeroizing<String>> {
        let pw = self.saved.take();
        if pw.is_some() {
            self.saved_used = true;
        }
        pw
    }
}

/// Build the SSH password prompt: try the saved password silently, then ask.
fn password_prompt(saved: Option<Zeroizing<String>>) -> (PasswordPrompt, Arc<Mutex<PasswordUse>>) {
    let state = Arc::new(Mutex::new(PasswordUse {
        saved,
        ..PasswordUse::default()
    }));
    let for_prompt = state.clone();
    let prompt: PasswordPrompt = Box::new(move |text: &str| {
        if let Some(pw) = for_prompt.lock().expect("lock poisoned").take_saved() {
            return Some(pw);
        }
        let pw = ask_password(text)?;
        for_prompt.lock().expect("lock poisoned").typed = Some(pw.clone());
        Some(pw)
    });
    (prompt, state)
}

/// After a successful login, offer to save a typed password (or fix a rejected one).
fn offer_to_save(
    store: &Store,
    rec: &mut portal_model::Record<Host>,
    host: &Host,
    saved_used: bool,
    typed: Option<Zeroizing<String>>,
) -> Result<()> {
    let Some(password) = typed else {
        return Ok(());
    };
    let previous = match &host.auth {
        Auth::Password { secret } => *secret,
        _ => return Ok(()),
    };
    let question = if saved_used {
        "The saved password was rejected. Save the new one? [y/N]: "
    } else {
        "Save this password for next time? [y/N]: "
    };
    if !ask_yes_no(question) {
        return Ok(());
    }
    let secret = previous.unwrap_or_else(SecretRef::new);
    let mut body = host.clone();
    if let Err(e) = KeyringStore::new().set(secret, &password) {
        // The login already worked; do not fail the session for a save problem.
        errln!("Could not save the password: {e}");
        return Ok(());
    }
    body.auth = Auth::Password {
        secret: Some(secret),
    };
    store.update(rec, body)?;
    errln!("Saved the password for {}.", host.name);
    Ok(())
}

fn term_size() -> TermSize {
    let (cols, rows) = terminal::size().unwrap_or((80, 24));
    TermSize {
        cols: cols.into(),
        rows: rows.into(),
    }
}

/// Puts the terminal back to normal even if we return early or panic.
struct RawGuard;
impl Drop for RawGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

/// Log in to a saved host. This does the host-key check, uses a saved password
/// when there is one, asks when needed, and saves a new host key or password.
pub(crate) async fn connect(
    store: &Store,
    rec: &mut portal_model::Record<Host>,
    identity: Option<PathBuf>,
) -> Result<ssh::SshSession> {
    let host = rec.body.clone().expect("live record");
    let known: Vec<KnownHost> = store
        .list::<KnownHost>()?
        .into_iter()
        .filter_map(|r| r.body)
        .collect();

    // A saved password stays on this device. If the secret store is not
    // available, say so and just ask, instead of failing the login.
    let saved = match &host.auth {
        Auth::Password {
            secret: Some(secret),
        } => match KeyringStore::new().get(*secret) {
            Ok(pw) => pw,
            Err(e) => {
                errln!("Could not read the saved password: {e}");
                None
            }
        },
        _ => None,
    };
    let (password_prompt, password_use) = password_prompt(saved);

    let session = ssh::connect(
        &host,
        ConnectOptions {
            known_hosts: known,
            trust_prompt: Box::new(ask_trust),
            password_prompt,
            identity_file: identity,
            connect_timeout: Duration::from_secs(15),
        },
    )
    .await?;

    let (saved_used, typed) = {
        let mut st = password_use.lock().expect("lock poisoned");
        (st.saved_used, st.typed.take())
    };
    offer_to_save(store, rec, &host, saved_used, typed)?;

    if let Some(k) = &session.new_known_host {
        store
            .create(KnownHost {
                host: k.host.clone(),
                port: k.port,
                key_type: k.key_type.clone(),
                fingerprint: k.fingerprint.clone(),
                first_seen_millis: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
            })
            .context("saving host key")?;
        errln!("Saved the key for {}:{}.", k.host, k.port);
    }
    Ok(session)
}

pub async fn run(store: &Store, query: &str, identity: Option<PathBuf>) -> Result<i32> {
    let mut rec = crate::find::<Host>(store, query, |h| &h.name)?;
    let host = rec.body.clone().expect("live record");
    if !matches!(host.protocol.0.as_str(), "ssh" | "sftp") {
        anyhow::bail!("{} is an {} host, not SSH", host.name, host.protocol);
    }
    let session = connect(store, &mut rec, identity).await?;

    let (tx, rx) = mpsc::channel::<ShellInput>(64);

    // stdin is read on a plain thread: blocking reads can't be cancelled, and the
    // process exits when the shell ends anyway.
    let tx_in = tx.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut stdin = std::io::stdin().lock();
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = tx_in.blocking_send(ShellInput::Eof);
                    break;
                }
                Ok(n) => {
                    if tx_in
                        .blocking_send(ShellInput::Data(buf[..n].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    #[cfg(unix)]
    {
        let tx_rs = tx.clone();
        let mut winch =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
        tokio::spawn(async move {
            while winch.recv().await.is_some() {
                if tx_rs.send(ShellInput::Resize(term_size())).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);

    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
    terminal::enable_raw_mode().context("switching terminal to raw mode")?;
    let guard = RawGuard;
    let mut out = std::io::stdout();
    let status = session
        .run_shell(&term, term_size(), rx, move |data| {
            let _ = out.write_all(data);
            let _ = out.flush();
        })
        .await;
    drop(guard);
    let _ = session.close().await;
    Ok(status?.map(|s| s as i32).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_password_is_handed_out_once() {
        let mut st = PasswordUse {
            saved: Some(Zeroizing::new("saved".into())),
            ..PasswordUse::default()
        };
        assert_eq!(
            st.take_saved().as_deref().map(String::as_str),
            Some("saved")
        );
        assert!(st.saved_used);
        assert!(st.take_saved().is_none());
        assert!(st.saved_used);
    }

    #[test]
    fn no_saved_password_leaves_the_flag_clear() {
        let mut st = PasswordUse::default();
        assert!(st.take_saved().is_none());
        assert!(!st.saved_used);
    }
}
