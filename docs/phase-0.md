# Phase 0 notes (2026-12-07)

Done: library research (ARCHITECTURE.md §1), architecture, Cargo workspace skeleton (10 crates, builds, fmt/clippy/test clean),
MIT LICENSE, CI (fmt, clippy, test, cargo-deny; Flutter job turns on once app/ exists), README, SECURITY.md draft.

## Server audit (jarvis)
Present: rustc/cargo 1.100.1, docker 29.10, git, gh, OpenJDK 25, flatpak 1.16.6, dpkg-deb.
Missing: Flutter SDK, Android SDK/NDK + JDK 17 (Gradle/AGP wants 17 or 21, not 25), flatpak-builder,
cargo-deny / cargo-audit, clang/cmake/ninja/libgtk-3-dev (Flutter Linux), podman (not needed, docker is fine).
Resources: 7.6 GiB RAM, ~2 GiB available; 74 GB free disk.
Decision (2026-12-07): heavy builds (Flutter, Android, Flatpak) run on the laptop over SSH when it is on; only light cargo checks run on jarvis.
Decision (2026-12-07): portal-server also supports Windows (OpenSSH Server, firewall, UAC), built in Phase 6. See ARCHITECTURE.md §7.
