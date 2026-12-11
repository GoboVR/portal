//! Network protocols. SSH connect, host-key checking, auth, interactive shell
//! (`ssh`), and SFTP browse and file transfer (`sftp`).
//!
//! The UI (CLI or GUI) supplies two callbacks: one decides whether to trust an unknown host key,
//! the other provides a password when needed. Nothing here prints or reads the terminal.

pub mod sftp;
pub mod ssh;
