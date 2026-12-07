//! Network protocols. Phase 1 step 2: SSH connect, host-key checking, auth, interactive shell channel.
//!
//! The UI (CLI or GUI) supplies two callbacks: one decides whether to trust an unknown host key,
//! the other provides a password when needed. Nothing here prints or reads the terminal.

pub mod ssh;
