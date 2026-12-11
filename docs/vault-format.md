# Vault format `PORTAL-VAULT` v1

Status: implemented in `portal-crypto` (Phase 1, step 3). The sync backends that
use it come in Phase 4.

A vault is two things:

1. `vault.json`, a small **plaintext** header that holds the password KDF
   parameters and the encrypted vault key.
2. One **sealed file per record**, named by the record's blind id.

The sync backend sees only `vault.json` and the sealed files. It never sees a
record id, a record kind, or any plaintext.

## 1. Key hierarchy

```text
master password
   |  Argon2id, parameters from vault.json
   v
KEK (256-bit key-encryption key)
   |  XChaCha20-Poly1305, opens wrapped_dek
   v
DEK (random 256-bit vault key, created once)
   |-- HMAC-SHA256(DEK, "portal record v1")  --> record key
   `-- HMAC-SHA256(DEK, "portal blind-id v1") --> blind key
```

- The DEK is random, so two vaults with the same master password have different
  record keys.
- Changing the master password re-wraps the DEK. Records are not touched.
- `portal-crypto` keeps the DEK, record key and blind key in `zeroize::Zeroizing`
  buffers and wipes them on drop.
- The DEK is not cached in the OS secret store yet. That comes with sync
  (Phase 4), together with the unlock prompt.

## 2. `vault.json`

```json
{
  "version": 1,
  "kdf": {
    "alg": "argon2id",
    "m": 19456,
    "t": 2,
    "p": 1,
    "salt": "00112233445566778899aabbccddeeff"
  },
  "wrapped_dek": {
    "nonce": "000102030405060708090a0b0c0d0e0f1011121314151617",
    "ct": "...."
  }
}
```

| Field | Meaning |
|---|---|
| `version` | Format version. `portal-crypto` refuses anything except `1`. |
| `kdf.alg` | Always `argon2id` in v1. Any other value is refused. |
| `kdf.m` | Argon2 memory in KiB. Default `19456` (19 MiB). |
| `kdf.t` | Argon2 passes. Default `2`. |
| `kdf.p` | Argon2 lanes. Default `1`. |
| `kdf.salt` | Hex, 16 random bytes, new for every wrap. |
| `wrapped_dek.nonce` | Hex, 24 random bytes for XChaCha20-Poly1305. |
| `wrapped_dek.ct` | Hex, 32-byte DEK + 16-byte tag = 48 bytes. |

The AAD for the wrapped key is the fixed string `PORTAL-VAULT v1 dek`. It binds
the ciphertext to this format, so a header from another format cannot be reused.

Parameters live in the header, so a later release can raise the cost
(`m`, `t`, `p`) and still open old vaults.

The default is 19 MiB and 2 passes, the OWASP Argon2id baseline for devices with
little memory. A vault can be opened on a phone and on a desktop, so the default
must fit the weakest device. A higher cost on a phone would be slow or would
fail, and a cost chosen per device would make vaults that not every device can
open. A new vault can set a higher cost later; old vaults keep their own.

## 3. Sealed records

File name: `<blind-id>` (64 lowercase hex characters). Content:

```text
"PVR1" | 24-byte random nonce | XChaCha20-Poly1305(ciphertext + 16-byte tag)
```

- Key: the record key.
- AAD: `"PVR1" | 0x01 | blind-id-as-ascii`
  (`0x01` is the format version).
- Nonce: fresh random bytes for every write. 24-byte random nonces are safe for
  this data volume; no counter is kept.

Because the AAD contains the file's own blind id, a backend cannot rename or
swap two sealed files: the file would not decrypt.

Plaintext is the record body as JSON (the `Record<T>` envelope or only its
`body`, chosen by the sync layer in Phase 4).

## 4. Blind ids

```text
blind_id = hex( HMAC-SHA256(blind key, record id bytes) )
```

- Stable for one vault and one record id.
- Independent of the record kind and content.
- The backend cannot tell which two files belong to the same record over time
  if the record is rewritten under the same name (it can see that the file
  changed and when).
- A tombstone keeps its blind id, so deletion syncs like any other change.

## 5. Failure behaviour

| Situation | Result |
|---|---|
| Wrong master password | `Error::WrongPassword` |
| Header edited (salt, nonce, ciphertext) | `Error::WrongPassword` (same message on purpose) |
| Unsupported `version` | `Error::UnsupportedVersion(v)` |
| Unknown `kdf.alg` | `Error::UnsupportedKdf(name)` |
| Sealed record with wrong magic | `Error::BadMagic` |
| Sealed record too short | `Error::ShortRecord` |
| Sealed record changed, or moved to another id | `Error::RecordAuth` |

A wrong password and a damaged header are deliberately indistinguishable, so the
error gives no oracle to an attacker. The cost of opening one vault is one
Argon2id run; a changed header is detected only after that run.

## 6. What the backend learns

- The number of records and their sizes (sizes grow with the plaintext size).
- When a record file is created, changed or deleted.
- That a group of files belongs to the same vault (`vault.json`).

It does not learn record ids, kinds, host names, addresses, users, tags,
snippets or passwords. Passwords and private keys are never part of a record.
See `SECURITY.md`.

## 7. Limitations

- **Rollback** of the whole vault to an older valid state is not detected by
  this format alone. The per-record `rev` and the local sync base snapshot catch
  some cases; the rest is documented as accepted in `SECURITY.md`.
- **Replay** of one sealed record under its own name (an older version of the
  same record) is not detected by the AEAD. Merge rules use `rev` and the HLC to
  pick the newest record, but a backend can hide a newer one. Phase 4 adds a
  per-vault manifest with the latest revision per blind id.
- **No key export** yet. Export/import of private keys is manual and comes with
  a warning, as `SECURITY.md` says.
