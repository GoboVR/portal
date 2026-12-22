# Portal

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20Android%20%7C%20Windows-informational)
![Rust and Flutter](https://img.shields.io/badge/Rust%20%2B%20Flutter-orange?logo=rust)
![AI-assisted](https://img.shields.io/badge/AI--assisted-Claude%20Code-D97757?logo=claude&logoColor=white)
![Last commit](https://img.shields.io/github/last-commit/GoboVR/portal)

> [!WARNING]
> **AI-assisted.** This project was written with an AI coding assistant and only lightly reviewed by a human.
> Portal handles SSH credentials, and its server-setup helper changes system configuration (sshd, FTP, firewall)
> as root. Read the code and test it in a VM or sandbox before using it on a machine you care about.

Cross-platform SSH / SFTP / FTP(S) client with end-to-end encrypted sync of hosts and snippets, a shared GUI (Flutter)
and CLI (Rust), and a helper that sets up an SSH/SFTP/FTP server on Linux and Windows.

**Status:** core and CLI. The data model, the local store, the SSH terminal, the vault crypto, saved passwords,
and SFTP browse, download and upload with a resumable queue work. The GUI, sync and the server helper are not
built yet. See [ARCHITECTURE.md](ARCHITECTURE.md), [docs/phase-1.md](docs/phase-1.md),
[docs/file-transfer.md](docs/file-transfer.md), [docs/vault-format.md](docs/vault-format.md) and
[SECURITY.md](SECURITY.md).

## Build (dev)

```sh
cargo test --workspace
cargo run -p portal-cli
```
