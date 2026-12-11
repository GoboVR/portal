//! `portal` command-line client. Uses the same store as the GUI.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use portal_config::Store;
use portal_config::secret::{KeyringStore, SecretStore};
use portal_model::{
    Auth, Host, KnownHost, Protocol, Record, RecordBody, SecretRef, Snippet, SnippetVar,
};

mod ssh;
use std::collections::BTreeMap;

#[derive(Parser)]
#[command(name = "portal", version, about = "SSH / SFTP / FTP client")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Manage saved hosts
    #[command(subcommand, alias = "h")]
    Hosts(HostCmd),
    /// Manage saved command snippets
    #[command(subcommand, alias = "s")]
    Snippets(SnippetCmd),
    /// Open an SSH terminal to a saved host (by name or short id)
    Ssh {
        host: String,
        /// Private key file to try first
        #[arg(short = 'i', long)]
        identity: Option<std::path::PathBuf>,
    },
    /// Manage trusted server keys
    #[command(subcommand, name = "known-hosts")]
    KnownHosts(KnownCmd),
    /// Show where Portal keeps its data
    Where,
}

#[derive(Subcommand)]
enum KnownCmd {
    #[command(alias = "ls")]
    List,
    /// Forget trusted keys for a host (name/address, optional :port)
    #[command(alias = "rm")]
    Remove { host: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum AuthArg {
    Password,
    Agent,
}

#[derive(Subcommand)]
enum HostCmd {
    /// Add a host
    Add {
        name: String,
        /// Address, optionally user@address
        address: String,
        #[arg(short, long)]
        port: Option<u16>,
        #[arg(long, default_value = "ssh")]
        protocol: String,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(long, value_enum, default_value = "agent")]
        auth: AuthArg,
        /// Ask for the password now and save it in the system secret store
        #[arg(long)]
        save_password: bool,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(short, long = "tag")]
        tags: Vec<String>,
    },
    /// List hosts
    #[command(alias = "ls")]
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show one host (by name or short id)
    Show {
        host: String,
        /// Print the full stored record
        #[arg(long)]
        json: bool,
    },
    /// Remove a host (by name or short id)
    #[command(alias = "rm")]
    Remove { host: String },
    /// Ask for a new password and save it for this host
    SetPassword { host: String },
    /// Delete the saved password for this host (keep asking at each login)
    ForgetPassword { host: String },
}

#[derive(Subcommand)]
enum SnippetCmd {
    /// Add a snippet; use {{name}} in the body for variables
    Add {
        name: String,
        body: String,
        /// Default value for a variable: name=value
        #[arg(long = "var")]
        vars: Vec<String>,
        #[arg(short, long = "tag")]
        tags: Vec<String>,
    },
    #[command(alias = "ls")]
    List {
        #[arg(long)]
        json: bool,
    },
    Show {
        snippet: String,
    },
    #[command(alias = "rm")]
    Remove {
        snippet: String,
    },
    /// Print the snippet with variables filled in
    Render {
        snippet: String,
        /// name=value
        #[arg(long = "set")]
        set: Vec<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let store = Store::open_default().context("opening Portal data")?;
    match cli.cmd {
        Cmd::Where => println!("{}", store.root().display()),
        Cmd::Hosts(c) => hosts(&store, c)?,
        Cmd::Snippets(c) => snippets(&store, c)?,
        Cmd::Ssh { host, identity } => {
            let code =
                tokio::runtime::Runtime::new()?.block_on(ssh::run(&store, &host, identity))?;
            std::process::exit(code);
        }
        Cmd::KnownHosts(c) => known_hosts(&store, c)?,
    }
    Ok(())
}

fn parse_kv(s: &str) -> Result<(String, String)> {
    let (k, v) = s
        .split_once('=')
        .ok_or_else(|| anyhow!("expected name=value, got `{s}`"))?;
    Ok((k.trim().to_string(), v.to_string()))
}

/// Short id for display: the last 8 hex digits. (v7 ids start with a timestamp, so their prefixes collide.)
fn short(id: &uuid::Uuid) -> String {
    let s = id.simple().to_string();
    s[s.len() - 8..].to_string()
}

/// Find a live record by exact name, full id, or short id (last 8 hex digits). Errors if ambiguous.
pub(crate) fn find<T: RecordBody>(
    store: &Store,
    query: &str,
    name_of: impl Fn(&T) -> &str,
) -> Result<Record<T>> {
    let all = store.list::<T>()?;
    let by_name: Vec<_> = all
        .iter()
        .filter(|r| r.body.as_ref().is_some_and(|b| name_of(b) == query))
        .collect();
    let matches = if !by_name.is_empty() {
        by_name
    } else if query.len() >= 4 {
        let q = query.to_lowercase().replace('-', "");
        all.iter()
            .filter(|r| {
                let id = r.id.simple().to_string();
                id == q || id.ends_with(&q)
            })
            .collect()
    } else {
        vec![]
    };
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => bail!("nothing called `{query}`"),
        _ => bail!("`{query}` matches more than one entry; use the id"),
    }
}

fn known_hosts(store: &Store, cmd: KnownCmd) -> Result<()> {
    match cmd {
        KnownCmd::List => {
            for r in store.list::<KnownHost>()? {
                let k = r.body.as_ref().expect("live record");
                println!("{}:{}  {}  {}", k.host, k.port, k.key_type, k.fingerprint);
            }
        }
        KnownCmd::Remove { host } => {
            let (name, port) = match host.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), Some(p.parse::<u16>().context("bad port")?)),
                None => (host.clone(), None),
            };
            // Accept a saved host's name as well as an address.
            let address = find::<Host>(store, &name, |h| &h.name)
                .ok()
                .and_then(|r| r.body.map(|h| h.address))
                .unwrap_or(name);
            let mut n = 0;
            for r in store.list::<KnownHost>()? {
                let k = r.body.as_ref().expect("live record");
                if k.host.eq_ignore_ascii_case(&address) && port.is_none_or(|p| p == k.port) {
                    store.delete::<KnownHost>(r.id)?;
                    n += 1;
                }
            }
            println!("removed {n} key(s) for {address}");
        }
    }
    Ok(())
}

fn hosts(store: &Store, cmd: HostCmd) -> Result<()> {
    match cmd {
        HostCmd::Add {
            name,
            address,
            port,
            protocol,
            user,
            auth,
            save_password,
            folder,
            tags,
        } => {
            if store
                .list::<Host>()?
                .iter()
                .any(|r| r.body.as_ref().is_some_and(|h| h.name == name))
            {
                bail!("a host called `{name}` already exists");
            }
            let (user, address) = match address.split_once('@') {
                Some((u, a)) if user.is_none() => (Some(u.to_string()), a.to_string()),
                _ => (user, address),
            };
            let protocol = Protocol(protocol.to_lowercase());
            let port = match port.or(protocol.default_port()) {
                Some(p) => p,
                None => bail!("unknown protocol `{protocol}`; give --port"),
            };
            // Save the password first: if the secret store fails, no host is created.
            let secret = if save_password {
                if !matches!(auth, AuthArg::Password) {
                    bail!("--save-password needs --auth password");
                }
                let password = rpassword::prompt_password(format!("Password for {name}: "))
                    .context("reading the password")?;
                if password.is_empty() {
                    bail!("no password entered");
                }
                let secret = SecretRef::new();
                KeyringStore::new()
                    .set(secret, &password)
                    .context("saving the password in the system secret store")?;
                println!("Saved the password for {name} in the system secret store.");
                Some(secret)
            } else {
                None
            };
            let auth = match auth {
                AuthArg::Password => Auth::Password { secret },
                AuthArg::Agent => Auth::Agent,
            };
            let rec = store.create(Host {
                name,
                address,
                port,
                protocol,
                username: user,
                auth,
                folder,
                tags,
                jump: vec![],
                tunnels: vec![],
                extra: BTreeMap::new(),
            })?;
            println!("added {}", rec.id);
        }
        HostCmd::List { json } => {
            let list = store.list::<Host>()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            if list.is_empty() {
                println!("no hosts yet: portal hosts add NAME [user@]ADDRESS");
            }
            for r in list {
                let h = r.body.as_ref().expect("live record");
                let user = h
                    .username
                    .as_deref()
                    .map(|u| format!("{u}@"))
                    .unwrap_or_default();
                println!(
                    "{}  {:<20} {:<6} {user}{}:{}",
                    short(&r.id),
                    h.name,
                    h.protocol,
                    h.address,
                    h.port
                );
            }
        }
        HostCmd::Show { host, json } => {
            let r = find::<Host>(store, &host, |h| &h.name)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
                return Ok(());
            }
            let h = r.body.as_ref().expect("live record");
            let user = h
                .username
                .as_deref()
                .map(|u| format!("{u}@"))
                .unwrap_or_default();
            let auth = match &h.auth {
                Auth::Agent => "agent".to_string(),
                Auth::Password { secret: None } => "password (asked each time)".to_string(),
                Auth::Password { secret: Some(_) } => "password (saved)".to_string(),
                Auth::Key { key } => format!("key {} ({})", key.label, key.fingerprint),
            };
            println!("{}  ({})", h.name, short(&r.id));
            println!(
                "  {:<9}{} {user}{}:{}",
                "address", h.protocol, h.address, h.port
            );
            println!("  {:<9}{auth}", "auth");
            if !h.folder.is_empty() {
                println!("  {:<9}{}", "folder", h.folder);
            }
            if !h.tags.is_empty() {
                println!("  {:<9}{}", "tags", h.tags.join(", "));
            }
        }
        HostCmd::Remove { host } => {
            let r = find::<Host>(store, &host, |h| &h.name)?;
            store.delete::<Host>(r.id)?;
            println!("removed {}", r.id);
        }
        HostCmd::SetPassword { host } => set_password(store, &host)?,
        HostCmd::ForgetPassword { host } => forget_password(store, &host)?,
    }
    Ok(())
}

/// Ask for a password and save it, replacing any saved one.
fn set_password(store: &Store, host: &str) -> Result<()> {
    let mut rec = find::<Host>(store, host, |h| &h.name)?;
    let mut body = rec.body.clone().expect("live record");
    let password = rpassword::prompt_password(format!("Password for {}: ", body.name))
        .context("reading the password")?;
    if password.is_empty() {
        bail!("no password entered");
    }
    let secrets = KeyringStore::new();
    let previous = match &body.auth {
        Auth::Password { secret } => *secret,
        other => {
            let was = match other {
                Auth::Agent => "the SSH agent".to_string(),
                Auth::Key { key } => format!("the key {}", key.label),
                Auth::Password { .. } => unreachable!(),
            };
            println!("{} used {was}; it now uses a saved password.", body.name);
            None
        }
    };
    let secret = previous.unwrap_or_default();
    secrets
        .set(secret, &password)
        .context("saving the password in the system secret store")?;
    body.auth = Auth::Password {
        secret: Some(secret),
    };
    store.update(&mut rec, body)?;
    println!("Saved the password for {host}.");
    Ok(())
}

fn forget_password(store: &Store, host: &str) -> Result<()> {
    let mut rec = find::<Host>(store, host, |h| &h.name)?;
    let mut body = rec.body.clone().expect("live record");
    let secret = match body.auth {
        Auth::Password { secret } => secret,
        _ => bail!("{host} does not use a password"),
    };
    let Some(secret) = secret else {
        println!("No saved password for {host}.");
        return Ok(());
    };
    KeyringStore::new()
        .delete(secret)
        .context("deleting the saved password")?;
    body.auth = Auth::Password { secret: None };
    store.update(&mut rec, body)?;
    println!("Forgot the saved password for {host}.");
    Ok(())
}

fn snippets(store: &Store, cmd: SnippetCmd) -> Result<()> {
    match cmd {
        SnippetCmd::Add {
            name,
            body,
            vars,
            tags,
        } => {
            let mut snippet = Snippet {
                name,
                body,
                variables: vec![],
                tags,
            };
            let defaults: BTreeMap<_, _> =
                vars.iter().map(|v| parse_kv(v)).collect::<Result<_>>()?;
            snippet.variables = snippet
                .used_vars()
                .into_iter()
                .map(|name| SnippetVar {
                    default: defaults.get(&name).cloned(),
                    name,
                    prompt: None,
                })
                .collect();
            let rec = store.create(snippet)?;
            println!("added {}", rec.id);
        }
        SnippetCmd::List { json } => {
            let list = store.list::<Snippet>()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            for r in list {
                let s = r.body.as_ref().expect("live record");
                println!("{}  {:<20} {}", short(&r.id), s.name, s.body);
            }
        }
        SnippetCmd::Show { snippet } => {
            let r = find::<Snippet>(store, &snippet, |s| &s.name)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
        }
        SnippetCmd::Remove { snippet } => {
            let r = find::<Snippet>(store, &snippet, |s| &s.name)?;
            store.delete::<Snippet>(r.id)?;
            println!("removed {}", r.id);
        }
        SnippetCmd::Render { snippet, set } => {
            let r = find::<Snippet>(store, &snippet, |s| &s.name)?;
            let values = set.iter().map(|v| parse_kv(v)).collect::<Result<_>>()?;
            println!("{}", r.body.expect("live record").render(&values)?);
        }
    }
    Ok(())
}
