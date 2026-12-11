//! Plain data types shared by every Portal crate. No I/O lives here.
//!
//! Every synced item is a [`Record`]; the body type decides its [`Kind`].
//! Secrets never appear in these types: they are referenced by id ([`SecretRef`], [`KeyRef`]).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Identifies one installation of Portal (one device). Random, created once per device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub Uuid);

impl DeviceId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for DeviceId {
    fn default() -> Self {
        Self::new()
    }
}

/// Hybrid logical clock: wall time in ms, plus a counter that breaks ties and
/// keeps time moving forward even if the wall clock goes backwards.
/// Ordering is (millis, counter, device), so two devices never tie.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hlc {
    pub millis: u64,
    pub counter: u32,
    pub device: DeviceId,
}

impl Hlc {
    pub fn now(device: DeviceId) -> Self {
        Self {
            millis: wall_millis(),
            counter: 0,
            device,
        }
    }

    /// The next timestamp for a local edit, always greater than `self`.
    pub fn tick(&self, device: DeviceId) -> Self {
        let wall = wall_millis();
        if wall > self.millis {
            Self {
                millis: wall,
                counter: 0,
                device,
            }
        } else {
            Self {
                millis: self.millis,
                counter: self.counter + 1,
                device,
            }
        }
    }
}

fn wall_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Host,
    Snippet,
    KnownHost,
    Tunnel,
    Setting,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::Host,
        Kind::Snippet,
        Kind::KnownHost,
        Kind::Tunnel,
        Kind::Setting,
    ];

    pub fn dir_name(self) -> &'static str {
        match self {
            Kind::Host => "hosts",
            Kind::Snippet => "snippets",
            Kind::KnownHost => "known_hosts",
            Kind::Tunnel => "tunnels",
            Kind::Setting => "settings",
        }
    }
}

/// A body that can be stored in a [`Record`].
pub trait RecordBody: Serialize + for<'de> Deserialize<'de> + Clone {
    const KIND: Kind;
}

/// One synced item. Deleted items keep their record as a tombstone (`body == None`)
/// so the deletion can sync to other devices.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(bound = "T: RecordBody")]
pub struct Record<T: RecordBody> {
    /// Format version of the record envelope.
    pub v: u32,
    pub id: Uuid,
    pub kind: Kind,
    /// Counts local edits; increases on every change.
    pub rev: u64,
    pub updated: Hlc,
    pub body: Option<T>,
}

pub const RECORD_VERSION: u32 = 1;

impl<T: RecordBody> Record<T> {
    pub fn new(body: T, device: DeviceId) -> Self {
        Self {
            v: RECORD_VERSION,
            id: Uuid::now_v7(),
            kind: T::KIND,
            rev: 1,
            updated: Hlc::now(device),
            body: Some(body),
        }
    }

    pub fn is_deleted(&self) -> bool {
        self.body.is_none()
    }

    /// Replace the body (an edit) and advance rev and clock.
    pub fn update(&mut self, body: T, device: DeviceId) {
        self.body = Some(body);
        self.bump(device);
    }

    /// Turn the record into a tombstone.
    pub fn delete(&mut self, device: DeviceId) {
        self.body = None;
        self.bump(device);
    }

    fn bump(&mut self, device: DeviceId) {
        self.rev += 1;
        self.updated = self.updated.tick(device);
    }
}

/// Points at a secret (password, passphrase) kept in the local secret store. Never synced as a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretRef(pub Uuid);

impl SecretRef {
    /// A new reference for a secret that is about to be saved.
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for SecretRef {
    fn default() -> Self {
        Self::new()
    }
}

/// Points at a private key kept only on this device. The public part is safe to sync.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRef {
    pub id: Uuid,
    pub label: String,
    /// `SHA256:...` fingerprint of the public key.
    pub fingerprint: String,
    /// OpenSSH one-line public key.
    pub public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Auth {
    /// Ask every time, or use a saved password if `secret` is set.
    Password {
        secret: Option<SecretRef>,
    },
    Key {
        key: KeyRef,
    },
    Agent,
}

/// Protocol key into the plugin registry (`ssh`, `sftp`, `ftp`, `ftps`, later `scp`, `telnet`, ...).
/// A string, not an enum, so new plugins don't change the stored format.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Protocol(pub String);

impl Protocol {
    pub fn default_port(&self) -> Option<u16> {
        match self.0.as_str() {
            "ssh" | "sftp" | "scp" => Some(22),
            "ftp" | "ftps" => Some(21),
            "telnet" => Some(23),
            _ => None,
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub protocol: Protocol,
    pub username: Option<String>,
    pub auth: Auth,
    /// Folder path like `home/servers`; empty for top level.
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Jump hosts, in order, by record id (used from Phase 6).
    #[serde(default)]
    pub jump: Vec<Uuid>,
    /// Tunnels attached to this host, by record id (used from Phase 6).
    #[serde(default)]
    pub tunnels: Vec<Uuid>,
    /// Extra fields for protocol plugins, so they need no schema change.
    #[serde(default)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl RecordBody for Host {
    const KIND: Kind = Kind::Host;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetVar {
    pub name: String,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub name: String,
    /// Command text; `{{var}}` marks a variable.
    pub body: String,
    #[serde(default)]
    pub variables: Vec<SnippetVar>,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl RecordBody for Snippet {
    const KIND: Kind = Kind::Snippet;
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RenderError {
    #[error("no value for variable `{0}`")]
    Missing(String),
    #[error("unclosed `{{{{` in snippet")]
    Unclosed,
}

impl Snippet {
    /// Variable names used in the body, in order of first use.
    pub fn used_vars(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = self.body.as_str();
        while let Some(start) = rest.find("{{") {
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else { break };
            let name = after[..end].trim().to_string();
            if !out.contains(&name) {
                out.push(name);
            }
            rest = &after[end + 2..];
        }
        out
    }

    /// Fill in `{{var}}` from `values`, falling back to each variable's default.
    pub fn render(&self, values: &BTreeMap<String, String>) -> Result<String, RenderError> {
        let mut out = String::with_capacity(self.body.len());
        let mut rest = self.body.as_str();
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after.find("}}").ok_or(RenderError::Unclosed)?;
            let name = after[..end].trim();
            let value = values
                .get(name)
                .cloned()
                .or_else(|| {
                    self.variables
                        .iter()
                        .find(|v| v.name == name)
                        .and_then(|v| v.default.clone())
                })
                .ok_or_else(|| RenderError::Missing(name.to_string()))?;
            out.push_str(&value);
            rest = &after[end + 2..];
        }
        out.push_str(rest);
        Ok(out)
    }
}

/// A trusted server key (known_hosts entry).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHost {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    /// `SHA256:...`
    pub fingerprint: String,
    pub first_seen_millis: u64,
}

impl RecordBody for KnownHost {
    const KIND: Kind = Kind::KnownHost;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Tunnel {
    /// `-L`: local port forwards to remote host:port.
    Local {
        bind: String,
        local_port: u16,
        remote_host: String,
        remote_port: u16,
    },
    /// `-R`: remote port forwards back to local host:port.
    Remote {
        remote_port: u16,
        local_host: String,
        local_port: u16,
    },
    /// `-D`: SOCKS proxy.
    Dynamic { bind: String, local_port: u16 },
}

impl RecordBody for Tunnel {
    const KIND: Kind = Kind::Tunnel;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    pub key: String,
    pub value: serde_json::Value,
}

impl RecordBody for Setting {
    const KIND: Kind = Kind::Setting;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snippet(body: &str) -> Snippet {
        Snippet {
            name: "t".into(),
            body: body.into(),
            variables: vec![SnippetVar {
                name: "dir".into(),
                default: Some("/var/log".into()),
                prompt: None,
            }],
            tags: vec![],
        }
    }

    #[test]
    fn render_uses_values_then_defaults() {
        let s = snippet("ls {{ dir }} | grep {{pat}}");
        let mut v = BTreeMap::new();
        v.insert("pat".into(), "err".into());
        assert_eq!(s.render(&v).unwrap(), "ls /var/log | grep err");
        assert_eq!(s.used_vars(), vec!["dir", "pat"]);
    }

    #[test]
    fn render_reports_missing_and_unclosed() {
        let s = snippet("echo {{x}}");
        assert_eq!(
            s.render(&BTreeMap::new()),
            Err(RenderError::Missing("x".into()))
        );
        assert_eq!(
            snippet("echo {{x").render(&BTreeMap::new()),
            Err(RenderError::Unclosed)
        );
    }

    #[test]
    fn hlc_always_moves_forward() {
        let d = DeviceId::new();
        let future = Hlc {
            millis: u64::MAX / 2,
            counter: 3,
            device: d,
        };
        let next = future.tick(d);
        assert!(next > future);
        assert_eq!(next.counter, 4);
    }

    #[test]
    fn record_edit_and_tombstone() {
        let d = DeviceId::new();
        let mut r = Record::new(snippet("x"), d);
        let first = r.updated;
        r.update(snippet("y"), d);
        assert_eq!(r.rev, 2);
        assert!(r.updated > first);
        r.delete(d);
        assert!(r.is_deleted());
        assert_eq!(r.rev, 3);
        let json = serde_json::to_string(&r).unwrap();
        let back: Record<Snippet> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn host_json_is_stable() {
        let h = Host {
            name: "pi".into(),
            address: "10.0.0.5".into(),
            port: 22,
            protocol: Protocol("ssh".into()),
            username: Some("pi".into()),
            auth: Auth::Agent,
            folder: String::new(),
            tags: vec![],
            jump: vec![],
            tunnels: vec![],
            extra: BTreeMap::new(),
        };
        let v = serde_json::to_value(&h).unwrap();
        assert_eq!(v["protocol"], "ssh");
        assert_eq!(v["auth"]["method"], "agent");
    }
}
