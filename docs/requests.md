# Feature requests (from the user)

## Optional saved password per host (2026-12-07)

**Status:** CLI and core done in Phase 1, step 3 (`portal hosts add --save-password`,
`portal hosts set-password`, `portal hosts forget-password`, and the save prompt after a login).
The GUI checkbox comes with the Flutter host editor in Phase 2.

Let the user optionally save a host's password so they don't have to retype it at every connect.

- Optional: by default Portal still asks each time.
- The password goes in the OS secret store (Secret Service/keyring on Linux, Credential Manager on Windows,
  Keystore on Android), never in the record files. The host record stores only a `SecretRef`
  (`Auth::Password { secret: Some(..) }`, already in the data model).
- Saved passwords stay on the device and are not synced, the same as private keys. On another device, Portal asks once and offers to save.
- CLI: `portal hosts add ... --save-password`, `portal hosts set-password HOST`, `portal hosts forget-password HOST`;
  after a successful login with a typed password, ask "Save this password? [y/N]".
- GUI: a "Remember password" checkbox in the host editor and in the login prompt.
- If the saved password is rejected, fall back to asking, and offer to update the saved one.
- Built with the `keyring` crate (4.2.0, MIT/Apache). See `docs/phase-1.md`.
