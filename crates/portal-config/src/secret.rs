//! Local-only secrets (saved passwords) in the OS secret store.
//!
//! Secrets never go into a record or a synced file. A record holds only a
//! [`SecretRef`], and the value lives in the Secret Service (Linux), Credential
//! Manager (Windows) or Keychain (macOS) through the `keyring` crate.
//!
//! Android stores secrets on the Flutter side (Keystore), so `keyring` finds no
//! store there; the CLI only runs on desktop.

use portal_model::SecretRef;
use std::collections::BTreeMap;
use thiserror::Error;
use zeroize::Zeroizing;

/// Keyring service name. All Portal entries share it.
pub const KEYRING_SERVICE: &str = "io.github.GoboVR.Portal";

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("the system secret store is not available: {0}")]
    Unavailable(String),
    #[error("could not read the saved secret: {0}")]
    Read(String),
    #[error("could not save the secret: {0}")]
    Write(String),
    #[error("could not delete the saved secret: {0}")]
    Delete(String),
}

pub type Result<T> = std::result::Result<T, SecretError>;

/// Where local secrets live. Kept small so tests and the GUI can use their own
/// implementation.
pub trait SecretStore: Send + Sync {
    /// The saved secret, or `None` if there is none.
    fn get(&self, secret: SecretRef) -> Result<Option<Zeroizing<String>>>;
    /// Save (or replace) a secret.
    fn set(&self, secret: SecretRef, value: &str) -> Result<()>;
    /// Delete a secret. A missing secret is not an error.
    fn delete(&self, secret: SecretRef) -> Result<()>;
}

/// The OS secret store.
#[derive(Clone, Debug)]
pub struct KeyringStore {
    service: String,
}

impl Default for KeyringStore {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyringStore {
    pub fn new() -> Self {
        Self {
            service: KEYRING_SERVICE.to_string(),
        }
    }

    /// For tests and for a separate profile; normally use [`KeyringStore::new`].
    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, secret: SecretRef) -> Result<keyring::Entry> {
        keyring::Entry::new(&self.service, &account_name(secret)).map_err(|e| {
            if matches!(e, keyring::Error::NoDefaultStore) {
                SecretError::Unavailable(e.to_string())
            } else {
                SecretError::Read(e.to_string())
            }
        })
    }
}

impl SecretStore for KeyringStore {
    fn get(&self, secret: SecretRef) -> Result<Option<Zeroizing<String>>> {
        match self.entry(secret)?.get_password() {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(SecretError::Read(e.to_string())),
        }
    }

    fn set(&self, secret: SecretRef, value: &str) -> Result<()> {
        self.entry(secret)?
            .set_password(value)
            .map_err(|e| SecretError::Write(e.to_string()))
    }

    fn delete(&self, secret: SecretRef) -> Result<()> {
        match self.entry(secret)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(SecretError::Delete(e.to_string())),
        }
    }
}

/// The keyring account name for a secret: the plain record id, so the store
/// shows one entry per saved password.
pub fn account_name(secret: SecretRef) -> String {
    secret.0.to_string()
}

/// In-memory store for tests. Not for real secrets.
#[derive(Debug, Default)]
pub struct MemorySecretStore {
    values: std::sync::Mutex<BTreeMap<uuid::Uuid, String>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, secret: SecretRef) -> Result<Option<Zeroizing<String>>> {
        let map = self.values.lock().expect("lock poisoned");
        Ok(map.get(&secret.0).cloned().map(Zeroizing::new))
    }

    fn set(&self, secret: SecretRef, value: &str) -> Result<()> {
        let mut map = self.values.lock().expect("lock poisoned");
        map.insert(secret.0, value.to_string());
        Ok(())
    }

    fn delete(&self, secret: SecretRef) -> Result<()> {
        let mut map = self.values.lock().expect("lock poisoned");
        map.remove(&secret.0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r() -> SecretRef {
        SecretRef::new()
    }

    #[test]
    fn memory_store_roundtrip() {
        let store = MemorySecretStore::new();
        let k = r();
        assert!(store.get(k).unwrap().is_none());

        store.set(k, "hunter2").unwrap();
        assert_eq!(store.get(k).unwrap().unwrap().as_str(), "hunter2");

        store.set(k, "hunter3").unwrap();
        assert_eq!(store.get(k).unwrap().unwrap().as_str(), "hunter3");

        store.delete(k).unwrap();
        assert!(store.get(k).unwrap().is_none());
        // Deleting a missing secret is fine.
        store.delete(k).unwrap();
    }

    #[test]
    fn secrets_are_per_ref() {
        let store = MemorySecretStore::new();
        let a = r();
        let b = r();
        store.set(a, "a").unwrap();
        assert!(store.get(b).unwrap().is_none());
    }

    #[test]
    fn account_names_are_the_record_ids() {
        let k = r();
        assert_eq!(account_name(k), k.0.to_string());
        assert_eq!(KEYRING_SERVICE, "io.github.GoboVR.Portal");
    }
}
