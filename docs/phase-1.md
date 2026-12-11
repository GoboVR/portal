# Phase 1 notes

## Step 1: data model and local store (done)

`portal-model` (records, HLC, hosts, snippets, known hosts, tunnels) and
`portal-config` (one JSON file per record, atomic writes, advisory lock, private
data dir). CLI: `portal hosts ...`, `portal snippets ...`, `portal known-hosts ...`.

## Step 2: SSH terminal (done)

`portal-proto` SSH client on `russh`: strict host-key checking (an unknown key
asks, a changed key is a hard failure), agent auth, key file, password, window
resize, raw terminal mode. `portal ssh HOST`.

## Step 3: vault crypto, secret store, saved passwords (this step)

### `portal-crypto`

New crate, the format in `docs/vault-format.md`:

- Argon2id (64 MiB, 3 passes, 1 lane by default) derives a KEK from the master
  password.
- The KEK unwraps a random 256-bit vault key (DEK) with XChaCha20-Poly1305.
- Two subkeys come from the DEK with HMAC-SHA256: a record key and a blind key.
- Records are sealed as `PVR1 | nonce | ciphertext`, with the record's blind id
  as AAD, so a backend cannot swap files.
- Blind ids are `HMAC-SHA256(blind key, record id)`, hex.
- Changing the password re-wraps the DEK; records stay readable.
- All key material is in `Zeroizing` buffers. `VaultKey` does not implement
  `Serialize` or `Clone`, and its `Debug` prints `<redacted>`.
- Errors never say whether the password or the header was wrong.

Tests cover: create/unlock, wrong password, JSON header shape, password change,
blind-id stability, record/id binding, tampering, short records, bad magic,
unsupported version/KDF, hex helpers.

### `portal-config::secret`

`SecretStore` trait with `get`, `set`, `delete`, plus:

- `KeyringStore`: the OS secret store (Secret Service on Linux, Credential
  Manager on Windows, Keychain on macOS) through `keyring` 4.2 (`v1` API).
  Service name `io.github.GoboVR.Portal`, account name = the secret's record id.
- `MemorySecretStore`: tests only.
- `SecretRef::new()` in `portal-model` for a fresh reference.

A missing keyring entry is `Ok(None)`, not an error. A missing store (for example
on Android, where the GUI uses Keystore) is a clear `SecretError::Unavailable`.

### CLI: saved passwords (request in `docs/requests.md`)

- `portal hosts add NAME ADDR --auth password --save-password` asks for the
  password and saves it before creating the host, so a secret-store failure
  leaves no half-made host.
- `portal hosts set-password HOST` asks for a new password, saves it, and
  switches the host to password auth if it used an agent or a key.
- `portal hosts forget-password HOST` deletes the saved secret and keeps asking
  at each login.
- `portal ssh HOST` tries the saved password silently. If the server rejects it,
  it asks (up to three tries, as before), and then offers to update the saved
  password. After a login with a typed password on a host with no saved one, it
  asks `Save this password for next time? [y/N]`.
- If the secret store cannot be read, the CLI prints a warning and asks as usual
  instead of failing.

The GUI has no host editor yet, so the "Remember password" checkbox from the
request waits for the Flutter app (Phase 2).

## Decisions and deviations

1. **`secrecy` is not used.** `zeroize::Zeroizing` already wipes values and hides
   them from `Debug`. One less dependency; the behaviour in `ARCHITECTURE.md`
   §1 still holds.
2. **`keyring` 4.2 `v1` feature** is used, not `keyring-core` plus a store crate.
   The `v1` API picks the right store per platform in one line. Android has no
   store in `keyring`, which matches the plan (Keystore on the Flutter side).
3. **Hex, not base64** for header fields and blind ids. Hex is easier to read in
   `vault.json`, and it adds no dependency.
4. **The vault is not wired into the CLI yet.** It is a library with tests. The
   first user is sync (`portal-sync`, Phase 4), which needs the vault file and
   the DEK cache; wiring it earlier would create a local vault that sync then
   has to migrate.
5. **`Store::update(record, body)`** was added so the CLI can save an edited host
   with the right `rev` and clock.

## Open questions for the user

1. **Argon2 cost on phones.** 64 MiB and 3 passes is a desktop default. Android
   may need a lower cost (or a one-time device benchmark). Nothing is decided.
2. **`portal ssh` and saved passwords.** Today the CLI asks before saving. A
   `--save-password` flag on `portal ssh` (save without asking) would be quieter
   but easier to misuse. Tell me which you want.
3. **Vault unlock UX.** Where should the master password be asked for the first
   time, and for how long should the DEK live in the secret store? (Phase 4.)

## What was not verified

- No real SSH login was made from this build. The SSH code is unchanged from
  step 2 apart from how the password is supplied.
- No real Secret Service ran in the build container, so `KeyringStore` is
  compile-checked and its error paths are unit-tested, but a real keyring
  roundtrip was not run. To try it on a desktop session:
  `portal hosts add test 127.0.0.1 --auth password --save-password`, then
  `secret-tool search service io.github.GoboVR.Portal`, then
  `portal hosts forget-password test`.
- Android is not built (no Flutter or Android SDK in this environment).
