#!/usr/bin/env bash
# Manual SSH end-to-end check against a test OpenSSH server.
# Usage: e2e-ssh.sh USER@HOST PORT   (password comes on stdin, input timing is driven by the caller)
set -u
P="$(dirname "$0")/../target/release/portal"
export PORTAL_HOME="$HOME/portal-e2e"
case "${MODE:-setup}" in
  setup)
    rm -rf "$PORTAL_HOME"
    "$P" hosts add t "$1" -p "$2" --auth password
    "$P" hosts show t ;;
  connect)
    script -qec "$P ssh t" /dev/null; echo "exit=$?"
    "$P" known-hosts ls ;;
  cleanup) rm -rf "$PORTAL_HOME" ;;
esac
