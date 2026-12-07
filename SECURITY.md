# Security and threat model (draft, Phase 0)

**Protects against:** a sync backend that has been compromised or is curious (Git host, cloud drive, WebDAV server). It
sees only ciphertext, plus record count, sizes, and timing. It also covers tampering with or swapping synced files
(AEAD with file-bound AAD), active MITM on SSH (strict host-key checking, and a changed key is a hard failure), and
secrets leaking into logs (secret types never print themselves and are zeroized).

**Does not protect against:** malware running as your user on an unlocked device; a weak master password (Argon2id
slows guessing but can't stop it); a compromised server you connect to; rollback of the whole vault to an older valid
state by the backend (partly caught by per-device rev tracking, which is documented as a limitation).

**Private keys never sync.** They live in the OS secret store. Export/import is manual and comes with a warning.

**Privileged helper:** `portal-server` only escalates for `apply`/`rollback`, through pkexec/sudo, validates configs
(`sshd -t`) before reload, backs up before every change, and guards against locking you out.

Report vulnerabilities through a private GitHub security advisory on GoboVR/portal.
