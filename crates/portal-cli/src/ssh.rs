//! `portal ssh`: interactive terminal in the user's own terminal window.

use anyhow::{Context, Result};
use crossterm::terminal;
use portal_config::Store;
use portal_model::{Host, KnownHost};
use portal_proto::ssh::{self, ConnectOptions, ServerKey, ShellInput, TermSize, TrustDecision};
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

fn ask_trust(key: &ServerKey) -> TrustDecision {
    eprintln!(
        "The server {}:{} is not known yet.\n  {} key fingerprint: {}\n\
         Check this fingerprint with the server's owner (or on the server: \
         ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub).",
        key.host, key.port, key.key_type, key.fingerprint
    );
    eprint!("Trust it? [y = yes and remember / o = once / N = no]: ");
    let _ = std::io::stderr().flush();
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

pub async fn run(store: &Store, query: &str, identity: Option<PathBuf>) -> Result<i32> {
    let rec = crate::find::<Host>(store, query, |h| &h.name)?;
    let host = rec.body.expect("live record");
    if !matches!(host.protocol.0.as_str(), "ssh" | "sftp") {
        anyhow::bail!("{} is an {} host, not SSH", host.name, host.protocol);
    }
    let known: Vec<KnownHost> = store
        .list::<KnownHost>()?
        .into_iter()
        .filter_map(|r| r.body)
        .collect();

    let session = ssh::connect(
        &host,
        ConnectOptions {
            known_hosts: known,
            trust_prompt: Box::new(ask_trust),
            password_prompt: Box::new(ask_password),
            identity_file: identity,
            connect_timeout: Duration::from_secs(15),
        },
    )
    .await?;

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
        eprintln!("Saved the key for {}:{}.", k.host, k.port);
    }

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
