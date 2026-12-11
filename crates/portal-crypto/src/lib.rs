//! Vault crypto for Portal: one master password, one random vault key, and
//! XChaCha20-Poly1305 for every record.
//!
//! Key hierarchy (see `ARCHITECTURE.md` §4 and `docs/vault-format.md`):
//!
//! ```text
//! master password --Argon2id(salt, cost)--> KEK
//! KEK --XChaCha20-Poly1305--> wrapped random 256-bit vault key (DEK)
//! DEK --HMAC-SHA256("record")--> record key   (encrypts record bodies)
//! DEK --HMAC-SHA256("blind")-->  blind key    (hides record ids from the backend)
//! ```
//!
//! Secrets are wiped when they go out of scope ([`zeroize`]), and no secret
//! type prints its contents.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Format version of `vault.json` and of a sealed record.
pub const VAULT_VERSION: u32 = 1;

/// Magic bytes at the start of every sealed record.
pub const RECORD_MAGIC: [u8; 4] = *b"PVR1";

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const KEY_LEN: usize = 32;

const KDF_ARGON2ID: &str = "argon2id";
const DEK_AAD: &[u8] = b"PORTAL-VAULT v1 dek";
const BLIND_LABEL: &[u8] = b"portal blind-id v1";
const RECORD_LABEL: &[u8] = b"portal record v1";

#[derive(Debug, Error)]
pub enum Error {
    #[error("the master password is empty")]
    EmptyPassword,
    #[error("the master password is wrong, or the vault header was changed")]
    WrongPassword,
    #[error("unsupported vault version {0} (this build understands version {VAULT_VERSION})")]
    UnsupportedVersion(u32),
    #[error("unsupported key derivation function `{0}`")]
    UnsupportedKdf(String),
    #[error("the vault header is damaged: {0}")]
    Header(String),
    #[error("could not derive a key: {0}")]
    Kdf(String),
    #[error("could not get random bytes: {0}")]
    Random(String),
    #[error("this is not a Portal record (bad magic bytes)")]
    BadMagic,
    #[error("this record is too short to be a Portal record")]
    ShortRecord,
    #[error("the record could not be decrypted: wrong key, or the data was changed")]
    RecordAuth,
    #[error("could not read or write JSON: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Argon2id cost. The values are stored in `vault.json`, so they can be raised
/// later without breaking old vaults.
///
/// One vault is opened on phones and on desktops, so the default must fit the
/// smallest device. A per-device cost would make a vault that a phone can open
/// and a desktop cannot, or the other way round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfCost {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes over the memory.
    pub time: u32,
    /// Parallel lanes.
    pub parallelism: u32,
}

impl Default for KdfCost {
    fn default() -> Self {
        Self {
            // 19 MiB, 2 passes, 1 lane: the OWASP Argon2id baseline for devices
            // with little memory. See ARCHITECTURE.md §4 and docs/phase-1.md.
            memory_kib: 19 * 1024,
            time: 2,
            parallelism: 1,
        }
    }
}

impl KdfCost {
    /// Cheap parameters for tests only. Never use these for a real vault.
    pub fn insecure_test_params() -> Self {
        Self {
            memory_kib: 1024,
            time: 1,
            parallelism: 1,
        }
    }

    fn params(&self) -> Result<Params> {
        Params::new(self.memory_kib, self.time, self.parallelism, Some(KEY_LEN))
            .map_err(|e| Error::Kdf(e.to_string()))
    }

    fn derive_kek(&self, password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let params = self.params()?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let pwd = Zeroizing::new(password.as_bytes().to_vec());
        let mut kek = Zeroizing::new([0u8; KEY_LEN]);
        argon
            .hash_password_into(&pwd, salt, kek.as_mut())
            .map_err(|e| Error::Kdf(e.to_string()))?;
        Ok(kek)
    }
}

/// The public part of a vault: everything the sync backend may see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u32,
    pub kdf: KdfHeader,
    pub wrapped_dek: WrappedDek,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfHeader {
    pub alg: String,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    /// Hex-encoded salt.
    pub salt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedDek {
    /// Hex-encoded 24-byte XChaCha20 nonce.
    pub nonce: String,
    /// Hex-encoded ciphertext (32-byte key + 16-byte tag).
    pub ct: String,
}

impl VaultFile {
    /// Create a new vault with a fresh random vault key.
    pub fn create(password: &str) -> Result<(Self, VaultKey)> {
        Self::create_with(KdfCost::default(), password)
    }

    /// Like [`VaultFile::create`], with an explicit KDF cost (tests, or a vault
    /// made on purpose with a higher cost).
    pub fn create_with(cost: KdfCost, password: &str) -> Result<(Self, VaultKey)> {
        check_password(password)?;
        let dek = random_array::<KEY_LEN>()?;
        let file = wrap_dek(&Zeroizing::new(dek), cost, password)?;
        Ok((file, VaultKey::from_dek(dek)))
    }

    /// Unwrap the vault key. The error does not say whether the password or the
    /// header is at fault: both look the same to an attacker.
    pub fn unlock(&self, password: &str) -> Result<VaultKey> {
        check_password(password)?;
        let dek = self.unwrap_dek(password)?;
        Ok(VaultKey::from_dek(dek))
    }

    /// Change the master password. The vault key stays the same, so records do
    /// not need re-encryption.
    pub fn change_password(&self, old: &str, new: &str) -> Result<(Self, VaultKey)> {
        check_password(new)?;
        let dek = Zeroizing::new(self.unwrap_dek(old)?);
        let file = wrap_dek(&dek, self.cost(), new)?;
        Ok((file, VaultKey::from_dek(*dek)))
    }

    /// The KDF cost recorded in the header.
    pub fn cost(&self) -> KdfCost {
        KdfCost {
            memory_kib: self.kdf.m,
            time: self.kdf.t,
            parallelism: self.kdf.p,
        }
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(text: &str) -> Result<Self> {
        Ok(serde_json::from_str(text)?)
    }

    fn unwrap_dek(&self, password: &str) -> Result<[u8; KEY_LEN]> {
        if self.version != VAULT_VERSION {
            return Err(Error::UnsupportedVersion(self.version));
        }
        if self.kdf.alg != KDF_ARGON2ID {
            return Err(Error::UnsupportedKdf(self.kdf.alg.clone()));
        }
        let salt = hex_decode(&self.kdf.salt).map_err(|_| Error::Header("bad salt".into()))?;
        if salt.len() != SALT_LEN {
            return Err(Error::Header("salt is not 16 bytes".into()));
        }
        let nonce =
            hex_decode(&self.wrapped_dek.nonce).map_err(|_| Error::Header("bad nonce".into()))?;
        if nonce.len() != NONCE_LEN {
            return Err(Error::Header("nonce is not 24 bytes".into()));
        }
        let ct = hex_decode(&self.wrapped_dek.ct)
            .map_err(|_| Error::Header("bad wrapped key".into()))?;
        if ct.len() != KEY_LEN + 16 {
            return Err(Error::Header("wrapped key has the wrong length".into()));
        }

        let kek = self.cost().derive_kek(password, &salt)?;
        let cipher = cipher_for(&kek[..])?;
        let plain = cipher
            .decrypt(
                &nonce_for(&nonce)?,
                Payload {
                    msg: &ct,
                    aad: DEK_AAD,
                },
            )
            .map_err(|_| Error::WrongPassword)?;
        let dek: [u8; KEY_LEN] = plain
            .as_slice()
            .try_into()
            .map_err(|_| Error::WrongPassword)?;
        Ok(dek)
    }
}

fn wrap_dek(dek: &Zeroizing<[u8; KEY_LEN]>, cost: KdfCost, password: &str) -> Result<VaultFile> {
    check_password(password)?;
    let salt = random_array::<SALT_LEN>()?;
    let nonce = random_array::<NONCE_LEN>()?;
    let kek = cost.derive_kek(password, &salt)?;
    let cipher = cipher_for(&kek[..])?;
    let ct = cipher
        .encrypt(
            &nonce_for(&nonce)?,
            Payload {
                msg: &dek[..],
                aad: DEK_AAD,
            },
        )
        .map_err(|_| Error::Random("could not wrap the vault key".into()))?;
    Ok(VaultFile {
        version: VAULT_VERSION,
        kdf: KdfHeader {
            alg: KDF_ARGON2ID.to_string(),
            m: cost.memory_kib,
            t: cost.time,
            p: cost.parallelism,
            salt: hex_encode(&salt),
        },
        wrapped_dek: WrappedDek {
            nonce: hex_encode(&nonce),
            ct: hex_encode(&ct),
        },
    })
}

/// An unlocked vault key. It never prints or serializes its bytes, and it is
/// wiped when dropped.
pub struct VaultKey {
    #[allow(dead_code)]
    dek: Zeroizing<[u8; KEY_LEN]>,
    blind: Zeroizing<[u8; KEY_LEN]>,
    record: Zeroizing<[u8; KEY_LEN]>,
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(<redacted>)")
    }
}

impl VaultKey {
    fn from_dek(dek: [u8; KEY_LEN]) -> Self {
        let blind = subkey(&dek, BLIND_LABEL);
        let record = subkey(&dek, RECORD_LABEL);
        Self {
            dek: Zeroizing::new(dek),
            blind: Zeroizing::new(blind),
            record: Zeroizing::new(record),
        }
    }

    /// The name a record gets on the backend: `HMAC-SHA256(blind key, record id)`,
    /// hex encoded. It is stable for one vault and reveals nothing about the id.
    pub fn blind_id(&self, id: Uuid) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.blind[..])
            .expect("HMAC-SHA256 takes a key of any length");
        mac.update(id.as_bytes());
        hex_encode(&mac.finalize().into_bytes())
    }

    /// Encrypt one record body. The output is
    /// `PVR1 | 24-byte nonce | ciphertext`, and it is bound to the record id, so
    /// a backend cannot move it to another record.
    pub fn seal(&self, id: Uuid, plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = cipher_for(&self.record[..])?;
        let nonce = random_array::<NONCE_LEN>()?;
        let aad = record_aad(&self.blind_id(id));
        let ct = cipher
            .encrypt(
                &nonce_for(&nonce)?,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::RecordAuth)?;
        let mut out = Vec::with_capacity(RECORD_MAGIC.len() + NONCE_LEN + ct.len());
        out.extend_from_slice(&RECORD_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Encrypt a serializable record body as JSON.
    pub fn seal_json<T: Serialize>(&self, id: Uuid, value: &T) -> Result<Vec<u8>> {
        self.seal(id, &serde_json::to_vec(value)?)
    }

    /// Decrypt one record body.
    pub fn open(&self, id: Uuid, blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < RECORD_MAGIC.len() + NONCE_LEN + 16 {
            return Err(Error::ShortRecord);
        }
        if blob[..RECORD_MAGIC.len()] != RECORD_MAGIC {
            return Err(Error::BadMagic);
        }
        let nonce = &blob[RECORD_MAGIC.len()..RECORD_MAGIC.len() + NONCE_LEN];
        let ct = &blob[RECORD_MAGIC.len() + NONCE_LEN..];
        let cipher = cipher_for(&self.record[..])?;
        let aad = record_aad(&self.blind_id(id));
        cipher
            .decrypt(&nonce_for(nonce)?, Payload { msg: ct, aad: &aad })
            .map_err(|_| Error::RecordAuth)
    }

    /// Decrypt a record body as JSON.
    pub fn open_json<T: DeserializeOwned>(&self, id: Uuid, blob: &[u8]) -> Result<T> {
        Ok(serde_json::from_slice(&self.open(id, blob)?)?)
    }
}

fn cipher_for(key: &[u8]) -> Result<XChaCha20Poly1305> {
    let key = Key::try_from(key).map_err(|_| Error::Header("key is not 32 bytes".into()))?;
    Ok(XChaCha20Poly1305::new(&key))
}

fn nonce_for(bytes: &[u8]) -> Result<XNonce> {
    XNonce::try_from(bytes).map_err(|_| Error::Header("nonce is not 24 bytes".into()))
}

fn record_aad(blind_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(RECORD_MAGIC.len() + 1 + blind_id.len());
    aad.extend_from_slice(&RECORD_MAGIC);
    aad.push(VAULT_VERSION as u8);
    aad.extend_from_slice(blind_id.as_bytes());
    aad
}

fn subkey(dek: &[u8; KEY_LEN], label: &[u8]) -> [u8; KEY_LEN] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(dek).expect("HMAC-SHA256 takes a key of any length");
    mac.update(label);
    let out = mac.finalize().into_bytes();
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&out);
    key
}

fn check_password(password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    Ok(())
}

fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| Error::Random(e.to_string()))?;
    Ok(buf)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(text: &str) -> std::result::Result<Vec<u8>, ()> {
    if !text.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let hi = hex_digit(pair[0]).ok_or(())?;
        let lo = hex_digit(pair[1]).ok_or(())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cost() -> KdfCost {
        KdfCost::insecure_test_params()
    }

    fn new_vault(password: &str) -> (VaultFile, VaultKey) {
        VaultFile::create_with(cost(), password).expect("create vault")
    }

    #[test]
    fn create_unlock_roundtrip() {
        let (file, key) = new_vault("correct horse battery staple");
        let again = file.unlock("correct horse battery staple").expect("unlock");
        let id = Uuid::now_v7();
        let sealed = key.seal(id, b"hello").unwrap();
        assert_eq!(again.open(id, &sealed).unwrap(), b"hello");
    }

    #[test]
    fn wrong_password_is_rejected() {
        let (file, _) = new_vault("right");
        assert!(matches!(file.unlock("wrong"), Err(Error::WrongPassword)));
        assert!(matches!(file.unlock(""), Err(Error::EmptyPassword)));
    }

    #[test]
    fn json_roundtrip_keeps_the_header() {
        let (file, key) = new_vault("pw");
        let text = file.to_json_pretty().unwrap();
        let back = VaultFile::from_json(&text).unwrap();
        assert_eq!(back, file);
        assert_eq!(back.version, 1);
        assert_eq!(back.kdf.alg, "argon2id");
        assert_eq!(back.kdf.salt.len(), SALT_LEN * 2);
        assert_eq!(back.wrapped_dek.nonce.len(), NONCE_LEN * 2);
        assert_eq!(back.wrapped_dek.ct.len(), (KEY_LEN + 16) * 2);
        let id = Uuid::now_v7();
        let sealed = key.seal(id, b"x").unwrap();
        back.unlock("pw").unwrap().open(id, &sealed).unwrap();
    }

    #[test]
    fn changing_the_password_keeps_records_readable() {
        let (old_file, old_key) = new_vault("old-password");
        let id = Uuid::now_v7();
        let sealed = old_key.seal_json(id, &"launch").unwrap();

        let (new_file, new_key) = old_file
            .change_password("old-password", "new-password")
            .unwrap();
        assert!(matches!(
            new_file.unlock("old-password"),
            Err(Error::WrongPassword)
        ));
        let reopened = new_file.unlock("new-password").unwrap();
        let body: String = reopened.open_json(id, &sealed).unwrap();
        assert_eq!(body, "launch");
        // The vault key did not change, so the record name on the backend did not change either.
        assert_eq!(old_key.blind_id(id), new_key.blind_id(id));
    }

    #[test]
    fn blind_ids_are_stable_hidden_and_unique() {
        let (_, key) = new_vault("pw");
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        let ba = key.blind_id(a);
        assert_eq!(ba, key.blind_id(a));
        assert_ne!(ba, key.blind_id(b));
        assert_eq!(ba.len(), 64);
        assert!(ba.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!ba.contains(&a.simple().to_string()[..8]));
    }

    #[test]
    fn records_are_bound_to_their_id() {
        let (_, key) = new_vault("pw");
        let id = Uuid::now_v7();
        let other = Uuid::now_v7();
        let sealed = key.seal(id, b"secret").unwrap();
        assert!(matches!(key.open(other, &sealed), Err(Error::RecordAuth)));
    }

    #[test]
    fn tampering_is_detected() {
        let (_, key) = new_vault("pw");
        let id = Uuid::now_v7();
        let sealed = key.seal(id, b"secret").unwrap();

        let mut flipped = sealed.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert!(matches!(key.open(id, &flipped), Err(Error::RecordAuth)));

        let mut magic = sealed.clone();
        magic[0] = b'X';
        assert!(matches!(key.open(id, &magic), Err(Error::BadMagic)));

        assert!(matches!(
            key.open(id, &sealed[..8]),
            Err(Error::ShortRecord)
        ));
    }

    #[test]
    fn header_edits_fail_cleanly() {
        let (mut file, _) = new_vault("pw");
        file.version = 99;
        assert!(matches!(
            file.unlock("pw"),
            Err(Error::UnsupportedVersion(99))
        ));

        let (mut file, _) = new_vault("pw");
        file.kdf.alg = "scrypt".into();
        assert!(matches!(file.unlock("pw"), Err(Error::UnsupportedKdf(_))));

        let (mut file, _) = new_vault("pw");
        file.kdf.salt = "zz".into();
        assert!(matches!(file.unlock("pw"), Err(Error::Header(_))));

        let (mut file, _) = new_vault("pw");
        file.wrapped_dek.ct.push_str("00");
        assert!(matches!(file.unlock("pw"), Err(Error::Header(_))));

        // A same-length edit is caught by the AEAD tag, not by a length check.
        let (mut file, _) = new_vault("pw");
        let first = if file.wrapped_dek.ct.starts_with('0') {
            '1'
        } else {
            '0'
        };
        file.wrapped_dek.ct.replace_range(..1, &first.to_string());
        assert!(matches!(file.unlock("pw"), Err(Error::WrongPassword)));
    }

    /// Not part of the normal test run. Prints how long one create and one
    /// unlock take with the real default cost on this machine:
    /// `cargo test -p portal-crypto --release -- --ignored --nocapture default_cost_timing`
    #[test]
    #[ignore]
    fn default_cost_timing() {
        let start = std::time::Instant::now();
        let (file, _) = VaultFile::create("password").expect("create vault");
        let created = start.elapsed();
        let start = std::time::Instant::now();
        file.unlock("password").expect("unlock");
        println!(
            "default cost (m=19 MiB, t=2, p=1): create {created:?}, unlock {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn hex_helpers_roundtrip() {
        let bytes = [0u8, 1, 15, 16, 254, 255];
        let text = hex_encode(&bytes);
        assert_eq!(text, "00010f10feff");
        assert_eq!(hex_decode(&text).unwrap(), bytes);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }
}
