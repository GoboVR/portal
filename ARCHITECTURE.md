# Portal architecture (Phase 0 design, v0.1)

Portal is an SSH/SFTP/FTP(S) client (Flutter GUI and Rust CLI), with end-to-end encrypted sync and a
Linux server setup helper. Everything that matters lives in a Rust core that the GUI and CLI share.

## 1. Library choices (checked against crates.io / pub.dev on 2026-12-07)

| Need | Choice | Version | License | Notes |
|---|---|---|---|---|
| SSH client | `russh` | 0.66.1 | Apache-2.0 | Pure Rust, async (tokio), actively released (last 2026-12-05). Supports agent, port forwarding, and jump hosts through `direct-tcpip` channels. |
| SFTP | `russh-sftp` | 4.0.0 | Apache-2.0 | Built on russh channels. |
| FTP/FTPS | `suppaftp` | 13.1.0 | MIT OR Apache-2.0 | Async plus rustls feature for FTPS. |
| KDF | `argon2` (RustCrypto) | 0.6.0 | MIT OR Apache-2.0 | Argon2id. |
| AEAD | `chacha20poly1305` (RustCrypto) | 0.11.0 | MIT OR Apache-2.0 | XChaCha20-Poly1305. NCC Group audited it in 2020. |
| Secret hygiene | `zeroize` 1.9.2, `secrecy` 0.10.3 | | MIT OR Apache-2.0 | |
| Secure storage | `keyring` | 4.2.0 | MIT OR Apache-2.0 | Secret Service on Linux and Credential Manager on Windows. Android uses Keystore on the Flutter side. |
| Git sync | `gix` (preferred) / `git2` (fallback) | 0.91 / 0.21 | MIT OR Apache-2.0 | gix is pure Rust and cross-compiles to Android easily. Push support in gix is still limited, so the fallback is git2 (libgit2 is GPLv2 *with linking exception*, which is fine for an MIT app). Decide in Phase 4 with a spike. |
| WebDAV sync | `reqwest_dav` | 0.4.0 | MIT OR Apache-2.0 | Phase 4b. |
| CLI | `clap` 4.6 | | MIT OR Apache-2.0 | |
| Config format | `toml` 1.2 + `serde` | | MIT OR Apache-2.0 | |
| IDs | `uuid` 1.29 (v7, time-ordered) | | MIT OR Apache-2.0 | |
| Rust to Flutter | `flutter_rust_bridge` | 2.13.0 | MIT | |
| Terminal widget | `xterm` (xterm.dart) | 4.0.0 | MIT | **Risk:** last release was 2024-02. Phase 2 starts with a spike. If it breaks on current Flutter, fork it or move to an alternative. |
| Android background | `flutter_foreground_task` | 11.0.3 | MIT | Or a small Kotlin foreground service. |
| Android secrets | `flutter_secure_storage` | 11.2.0 | BSD-3 | Keystore-backed. |

**License result:** every dependency is MIT/Apache/BSD, so the project can be MIT. Apache-2.0-only crates (russh)
are compatible with an MIT app: we keep their NOTICE/license texts in the release bundles (`cargo about` in Phase 2).
`deny.toml` enforces the allow list in CI.

## 2. Repository layout

```
Cargo.toml                 workspace
crates/
  portal-model/            plain data types: Host, Snippet, Tunnel, JumpChain, KnownHost, Settings, Record<T>
  portal-config/           on-disk store, paths per platform (directories crate), schema migrations
  portal-crypto/           vault format: Argon2id + XChaCha20-Poly1305, zeroize
  portal-sync/             SyncBackend trait, merge engine, Git / Folder / WebDAV backends
  portal-proto/            Protocol plugin trait; ssh (russh), sftp (russh-sftp), ftp (suppaftp)
  portal-transfer/         persistent transfer queue (pause/resume/retry, progress events)
  portal-server-setup/     distro detection, plan/diff/apply/rollback for sshd, vsftpd, firewall
  portal-ffi/              flutter_rust_bridge API surface (the only crate allowed `unsafe`)
  portal-cli/              `portal` binary
  portal-server/           `portal-server` privileged helper binary (Linux and Windows)
app/                       Flutter app (Linux, Android; Windows in Phase 6)
packaging/                 flatpak manifest, debian/, PKGBUILD (Phase 2/5)
install.sh                 Phase 2
```

Platform-specific code sits behind small traits (`Paths`, `SecretStore`, `Privilege`), so the core makes no
Linux-only assumptions and Windows is mostly a matter of adding implementations.

## 3. Data model

Every synced item is a `Record<T>`:

```rust
struct Record<T> {
    id: Uuid,              // v7
    kind: Kind,            // Host | Snippet | Setting | KnownHost | Tunnel
    rev: u64,              // per-record counter
    updated_at: Hlc,       // hybrid logical clock (wall time + counter + device id), so clock drift can't reorder edits
    device: DeviceId,
    deleted: bool,         // tombstone
    body: Option<T>,       // None when deleted
}
```

- **Host**: name, address, port, protocol (`ssh|sftp|ftp|ftps|...` as a string key into the plugin registry),
  username, auth (`Password{secret_ref} | Key{key_ref} | Agent`), folder path, tags, `jump: Vec<HostId>`,
  `tunnels: Vec<TunnelId>`, plus a free-form `extra` map so plugins can add fields without breaking the schema.
- **KeyRef**: `{ id, label, fingerprint, public_key }`. Private keys are never in a Record. They live in the local
  secret store, indexed by `key_ref.id`. On a new device, a host whose key is missing triggers "import key for this host".
- **Snippet**: name, body, `variables: Vec<{name, default, prompt}>` (`{{var}}` syntax), tags.
- **KnownHost**: host:port, key type, fingerprint (SHA256), first_seen. Strict checking: an unknown key asks the user,
  and a changed key is a hard failure with a clear message.
- **Local-only**: secrets, private keys, transfer queue, UI state, sync credentials.

On disk (`~/.config/portal/` on Linux, `%APPDATA%\Portal` on Windows, app data on Android): `records/` as one
JSON file per record, written atomically with fsync and rename. That keeps diffs readable and merges per record.
GUI and CLI share this store and use a lock file for concurrent writers.

## 4. Sync and crypto design

**Key hierarchy.** master password → Argon2id (m=19 MiB, t=2, p=1, 16-byte salt; parameters stored in the header,
so they can be raised later) → KEK → unwraps a random 256-bit **vault key** (DEK). Changing the password only
re-wraps the DEK. The cost is the OWASP baseline for devices with little memory, because one vault is opened on
phones and desktops alike. The password is asked when the vault is first created (the first key or host), and the
DEK is cached in the OS secret store so you don't have to type the password every time.

**Format `PORTAL-VAULT v1`** (documented in docs/vault-format.md in Phase 4):
- `vault.json` (plaintext): `{version:1, kdf:{alg:"argon2id",m,t,p,salt}, wrapped_dek:{nonce,ct}}`
- `records/<blind-id>.bin`: `magic "PVR1" | 24-byte random nonce | XChaCha20-Poly1305(ct)`, with
  AAD = `version || blind-id`. That binds each ciphertext to its own file name, so files can't be swapped.
- `blind-id = HMAC-SHA256(DEK-derived subkey, record id)`, so the backend never sees record IDs or kinds. The
  backend sees only the number and sizes of records and when they change. That leak is accepted and documented.
- No home-made crypto: only RustCrypto primitives used in standard constructions.

**Backends** (`trait SyncBackend { list, get, put, delete, lock? }`):
1. Folder (any synced dir, such as Google Drive, Syncthing or Nextcloud). Conflict copies that cloud clients create get
   detected and merged.
2. Git (private repo; one commit per sync; pull, merge, push).
3. WebDAV, then optionally a tiny self-hosted server.

**Merge.** Per record: decrypt both sides and take the higher `(rev, hlc)`. A tombstone wins over an older edit. If
both sides changed since the last common sync (each device keeps a local base snapshot), field-level 3-way merge, and
if the same field changed on both sides, that's a *real conflict*: keep both, flag the record, and ask the user in the
GUI/CLI (`portal sync conflicts`). Tombstones are garbage-collected after 90 days.

## 5. Protocol plugin abstraction

```rust
trait ProtocolPlugin { fn id(&self) -> &str; fn capabilities(&self) -> Caps; /* Terminal | Files | Forwarding */
  async fn connect(&self, host: &Host, ctx: &ConnectCtx) -> Result<Box<dyn Session>>; }
```
Sessions expose optional `Terminal` and `FileSystem` traits. The transfer queue and the file browser work with any
`FileSystem` (SFTP, FTP, later SCP or WebDAV).

Realistic later protocols: **native**: SCP (over russh exec), Telnet (simple), WebDAV (reqwest_dav).
**Wrap external tools**: Mosh (needs `mosh-client`; its SSP protocol isn't worth reimplementing), RDP/VNC
(launch FreeRDP / a VNC viewer on desktop; Android would need native libraries, so that's a stretch).

## 6. Transfer queue

A queue persisted in local SQLite-free JSON (or `redb` if needed), with jobs that resume by byte offset (SFTP and
FTP REST both support it). Progress is a stream of events to GUI/CLI. On Android the Rust queue runs inside a
foreground service (`dataSync` type). For a future iOS port, the queue is just plain async Rust that can stop at any
time and pick up again from a saved checkpoint, so iOS's short background windows work.

## 7. Server setup (`portal-server`)

- Separate binary, Linux only, installed from the .deb (or `/usr/local/bin` on Arch). Every change is
  **plan → show diff → confirm → apply → verify → keep rollback point**. Backups go to `/var/lib/portal-server/backups/<ts>/`.
- Runs unprivileged for detect/plan. `apply` re-execs through `pkexec` (with a polkit policy shipped in the .deb,
  `auth_admin` each time) or `sudo` on the terminal. The GUI is never root.
- sshd changes go into a drop-in `/etc/ssh/sshd_config.d/50-portal.conf`, validated with `sshd -t` before reload.
  Reload is used, not restart, so existing sessions survive. Lock-out guard: the current SSH port and user stay
  allowed until a new connection on the new settings is confirmed (timed auto-rollback, like `netplan try`).
- Firewall: detect ufw / firewalld / nft. Only add rules; never default-deny something that's in use.
- **Flatpak bridge:** the GUI calls `flatpak-spawn --host portal-server --json ...`. That needs
  `--talk-name=org.freedesktop.Flatpak`, which in practice lets the app run *any* host command as the user (root still
  needs a pkexec password). That's a real sandbox hole, so it's opt-in, explained, and `--no-host-access` skips it.
  Alternatives considered: a D-Bus system service with polkit (cleanest, but more code and needs a system install
  anyway), or "copy this command into a terminal" (no sandbox hole, worse UX). Plan: opt-in flatpak-spawn now, with
  copy-command as the fallback when host access is off.

### Windows helper (Phase 6)
`portal-server.exe` has the same commands and the same plan, diff, confirm, apply and rollback flow. `portal-server-setup`
picks an `OsBackend` (Linux distros, Windows) behind one trait, so the CLI and GUI stay the same.
- **OpenSSH Server:** install the built-in optional feature (`Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0`),
  set the `sshd` service to automatic and start it. Config is `%ProgramData%\ssh\sshd_config`. Validate it with `sshd -t` and back it up first.
  Key-only auth knows about `administrators_authorized_keys` (admins' keys go there, with strict ACLs). The default shell
  (registry `HKLM\SOFTWARE\OpenSSH\DefaultShell`) is optional, and is backed up and restored.
- **SFTP-only user:** `Match User` with `ForceCommand internal-sftp` and `ChrootDirectory`.
- **FTP:** IIS FTP is heavy, so it's marked "later/maybe". Recommend SFTP instead.
- **Firewall:** Windows Defender Firewall rules through `New-NetFirewallRule`, in rule group "Portal" so rollback removes
  exactly our rules. Defaults to the Private profile, never Public.
- **Elevation:** UAC (`runas`). The GUI is never elevated. Only `portal-server.exe apply` is, with one prompt. The plan file
  is checked by hash, so the elevated process applies exactly what you saw.
- **Lock-out guard:** same timed auto-rollback as on Linux.
- **Packaging/testing:** ships in the Windows installer/zip (`install.ps1 -NoServerHelper` skips it). Tested in a Windows VM
  if one can run, otherwise on the ROG, with your OK before each change.

## 8. Packaging and install

- Flatpak `io.github.GoboVR.Portal` (GNOME/freedesktop runtime; Flutter bundle built outside, then packaged),
  shipped as a `.flatpak` bundle on Releases. Flathub submission later.
- `.deb` for `portal-server` (+ optional `portal` CLI). Arch: prebuilt static-ish binary into `/usr/local/bin` from
  install.sh, plus a PKGBUILD in `packaging/arch` for AUR later.
- `install.sh`: as specified, plus checksum verification of *every* file before any `sudo` use, and minisign signature
  verification of `SHA256SUMS` (key pinned in the script). Tested in `archlinux`, `ubuntu:24.04`, and `debian:13` containers.
- Android: APK/AAB through Gradle. Delivery by `adb` over the network, or download from Releases.

## 9. Risks

1. **xterm.dart is stale** (last release 2024). Spike it in Phase 2; fork if needed.
2. **russh before 1.0**: API churn between minor versions. Pin it and wrap it behind `portal-proto`.
3. **gix push maturity**: may need git2 (C dependency, harder Android cross-compile).
4. **Flatpak host access** weakens the sandbox (see §7).
5. **Builds on this server**: 7.6 GiB RAM with ~2 GiB free next to Home Assistant/Immich. Flutter, Android and Flatpak builds
   are heavy (see open question in Phase 0 notes).
6. **Android background limits**: foreground services need a visible notification and the `dataSync` type, which has
   time limits on Android 15+. The queue must checkpoint and handle being stopped.
7. **iOS**: needs macOS CI runners and an Apple developer account to install builds properly. Background transfers
   are very limited (only short background tasks, or URLSession background transfers, which don't cover SFTP).
