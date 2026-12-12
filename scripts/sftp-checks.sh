#!/usr/bin/env bash
# SFTP file-transfer checks against a throwaway OpenSSH server.
#
# Usage: scripts/sftp-checks.sh [PATH-TO-portal]
#
# Starts sshd on 127.0.0.1:2222 with a fresh host key and client key, then runs
# the checks a real server showed were worth having: ls, get, put, a stopped
# copy and its resume, a refused resume, transfers drop, the queue lock, and a
# drop during a copy. CI runs this in the "sftp" job on every push.
#
# Locally, set SFTP_CHECK_DIR to a folder on disk (never /tmp on the server):
#   SFTP_CHECK_DIR=$HOME/tmp scripts/sftp-checks.sh target/release/portal
set -euo pipefail

PORTAL=${1:-target/release/portal}
PORTAL=$(cd "$(dirname "$PORTAL")" && pwd)/$(basename "$PORTAL")
# The server must never put scratch files in /tmp, so there is no /tmp fallback:
# CI sets RUNNER_TEMP, and a local run sets SFTP_CHECK_DIR.
if [ -n "${SFTP_CHECK_DIR:-}" ]; then
  BASE=$SFTP_CHECK_DIR
elif [ -n "${RUNNER_TEMP:-}" ]; then
  BASE=$RUNNER_TEMP
else
  echo "set SFTP_CHECK_DIR to a folder on disk (this script does not use /tmp)" >&2
  exit 2
fi
mkdir -p "$BASE"

PORT=2222
WORK=$(mktemp -d "$BASE/portal-sftp-XXXXXX")
KEY="$WORK/client_key"
BIG="$WORK/big.bin"
export PORTAL_HOME="$WORK/home"
mkdir -p "$PORTAL_HOME"

OUT=""
CODE=0
SSHD_PID=""

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Run a command and keep its output and exit code, for the checks below.
run_with_code() {
  set +e
  OUT=$("$@" 2>&1)
  CODE=$?
  set -e
}

cleanup() {
  if [ -n "$SSHD_PID" ]; then
    kill "$SSHD_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

file_size() {
  wc -c <"$1" | tr -d ' '
}

find_sftp_server() {
  for p in \
    /usr/lib/openssh/sftp-server \
    /usr/libexec/openssh/sftp-server \
    /usr/lib/ssh/sftp-server \
    /usr/local/libexec/sftp-server; do
    if [ -x "$p" ]; then
      echo "$p"
      return 0
    fi
  done
  return 1
}

start_sshd() {
  local sftp server
  sftp=$(find_sftp_server) || fail "no OpenSSH sftp-server binary found"
  server=$(command -v sshd || echo /usr/sbin/sshd)
  [ -x "$server" ] || fail "no sshd binary found"
  if [ ! -d /run/sshd ]; then
    echo "note: /run/sshd is missing; sshd may refuse to start" >&2
  fi

  ssh-keygen -q -t ed25519 -N '' -f "$WORK/host_key"
  ssh-keygen -q -t ed25519 -N '' -f "$KEY"
  cp "$KEY.pub" "$WORK/authorized_keys"

  cat >"$WORK/sshd_config" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $WORK/host_key
AuthorizedKeysFile $WORK/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
PidFile $WORK/sshd.pid
Subsystem sftp $sftp
EOF

  "$server" -f "$WORK/sshd_config" -E "$WORK/sshd.log" ||
    fail "sshd did not start: $(cat "$WORK/sshd.log" 2>/dev/null)"
  SSHD_PID=$(cat "$WORK/sshd.pid")
  for _ in $(seq 1 100); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  fail "sshd did not listen on 127.0.0.1:$PORT: $(cat "$WORK/sshd.log" 2>/dev/null)"
}

# Start a download and Ctrl+C it part of the way, so the job is failed at a
# byte above 0. The file size is read from the server copy on disk, because the
# two are the same file here.
stop_copy() {
  local remote=$1 local=$2 log=$3 pid size have
  rm -f "$local"
  "$PORTAL" get t "$remote" "$local" -i "$KEY" >"$log" 2>&1 &
  pid=$!
  size=$(file_size "$remote")
  for _ in $(seq 1 3000); do
    if [ -f "$local" ]; then
      have=$(file_size "$local")
      if [ "$have" -gt 0 ] && [ "$have" -lt "$size" ]; then
        kill -INT "$pid"
        wait "$pid" || true
        return 0
      fi
    fi
    sleep 0.01
  done
  kill -INT "$pid" 2>/dev/null || true
  wait "$pid" || true
  return 1
}

job_id() { # job_id STATE
  "$PORTAL" transfers | awk -v want="$1" '$3 == want { print $1; exit }'
}

# Drop the connection under a running copy: kill the sshd session process that
# serves it, and its sftp-server child. The listener sshd stays up, so the next
# command can connect again.
drop_connection() {
  local child grandchild children
  children=$(pgrep -P "$SSHD_PID" 2>/dev/null || true)
  [ -n "$children" ] || fail "no sshd session to drop (pgrep found no child of $SSHD_PID)"
  for child in $children; do
    for grandchild in $(pgrep -P "$child" 2>/dev/null || true); do
      kill -9 "$grandchild" 2>/dev/null || true
    done
    kill -9 "$child" 2>/dev/null || true
  done
}

echo "== start sshd"
start_sshd
echo "ok   sshd listens on 127.0.0.1:$PORT"

head -c 65536 /dev/urandom >"$WORK/small.bin"
if command -v fallocate >/dev/null; then
  fallocate -l 1G "$BIG"
else
  head -c 1073741824 /dev/zero >"$BIG"
fi

echo "== host record and host key"
run_with_code "$PORTAL" hosts add t "$(id -un)@127.0.0.1" -p "$PORT" --auth agent
[ "$CODE" -eq 0 ] || fail "hosts add exited $CODE: $OUT"
printf 'y\n' | "$PORTAL" ls t "$WORK" -i "$KEY" >"$WORK/ls.log" 2>&1 ||
  fail "ls with a new host key exited $?: $(cat "$WORK/ls.log")"
grep -q "small.bin" "$WORK/ls.log" || fail "ls did not list small.bin: $(cat "$WORK/ls.log")"
echo "ok   ls lists the server folder"

echo "== get and put"
run_with_code "$PORTAL" get t "$WORK/small.bin" "$WORK/dl.bin" -i "$KEY"
[ "$CODE" -eq 0 ] || fail "get exited $CODE: $OUT"
cmp -s "$WORK/small.bin" "$WORK/dl.bin" || fail "the downloaded file differs"
run_with_code "$PORTAL" put t "$WORK/small.bin" "$WORK/up.bin" -i "$KEY"
[ "$CODE" -eq 0 ] || fail "put exited $CODE: $OUT"
cmp -s "$WORK/small.bin" "$WORK/up.bin" || fail "the uploaded file differs"
"$PORTAL" transfers clear >/dev/null || fail "transfers clear failed"
echo "ok   get and put move the same bytes"

echo "== a stopped copy resumes"
stop_copy "$BIG" "$WORK/part1.bin" "$WORK/get1.log" || fail "the copy finished before it could be stopped"
run_with_code "$PORTAL" transfers
grep -q " failed " <<<"$OUT" || fail "the stopped job is not failed: $OUT"
grep -q " 0 B /" <<<"$OUT" && fail "the stopped job has 0 bytes: $OUT"
run_with_code "$PORTAL" resume -i "$KEY"
[ "$CODE" -eq 0 ] || fail "resume exited $CODE: $OUT"
cmp -s "$BIG" "$WORK/part1.bin" || fail "the resumed download differs"
"$PORTAL" transfers clear >/dev/null || fail "transfers clear failed"
echo "ok   resume finishes the copy"

echo "== a resume of a changed local part is refused"
stop_copy "$BIG" "$WORK/part2.bin" "$WORK/get2.log" || fail "the copy finished before it could be stopped"
printf 'extra' >>"$WORK/part2.bin"
id=$(job_id failed)
[ -n "$id" ] || fail "no failed job in the queue: $("$PORTAL" transfers)"
run_with_code "$PORTAL" resume -i "$KEY"
[ "$CODE" -eq 1 ] || fail "a refused resume should exit 1, got $CODE: $OUT"
grep -q "so the rest would go in the wrong place" <<<"$OUT" ||
  fail "the refusal does not say what is wrong: $OUT"
"$PORTAL" transfers drop "$id" >/dev/null || fail "drop exited $?"
echo "ok   a changed local file is not resumed"

echo "== a resume of a changed source is refused"
stop_copy "$BIG" "$WORK/part3.bin" "$WORK/get3.log" || fail "the copy finished before it could be stopped"
printf 'extra' >>"$BIG" # the server copy is this file
id=$(job_id failed)
[ -n "$id" ] || fail "no failed job in the queue: $("$PORTAL" transfers)"
run_with_code "$PORTAL" resume -i "$KEY"
[ "$CODE" -eq 1 ] || fail "a refused resume should exit 1, got $CODE: $OUT"
grep -q "changed since the transfer stopped" <<<"$OUT" ||
  fail "the refusal does not say what changed: $OUT"
grep -q "transfers drop" <<<"$OUT" || fail "the refusal does not say how to remove the job: $OUT"
echo "ok   a changed source is not resumed"

echo "== transfers drop"
run_with_code "$PORTAL" transfers drop "$id"
[ "$CODE" -eq 0 ] || fail "drop exited $CODE: $OUT"
"$PORTAL" transfers | grep -q "no transfers yet" || fail "the queue is not empty after a drop"
run_with_code "$PORTAL" resume -i "$KEY"
grep -q "nothing to resume" <<<"$OUT" || fail "resume tried a dropped job: $OUT"
rm -f "$WORK/part3.bin"
echo "ok   drop removes the job and resume skips it"

echo "== the queue lock"
# The holder keeps the lock until the release file appears, so the check below
# always finds it held (and never waits on a fixed sleep).
release="$WORK/release-lock"
python3 - "$PORTAL_HOME/transfers.json.lock" "$release" >"$WORK/holder.log" 2>&1 <<'PY' &
import fcntl, os, sys, time
f = open(sys.argv[1], "a+")
fcntl.flock(f, fcntl.LOCK_EX)
f.seek(0)
f.truncate()
f.write(f"{os.getpid()}\n")
f.flush()
print(os.getpid(), flush=True)
deadline = time.time() + 60
while time.time() < deadline and not os.path.exists(sys.argv[2]):
    time.sleep(0.05)
PY
holder=$!
for _ in $(seq 1 200); do
  [ -s "$WORK/holder.log" ] && break
  sleep 0.02
done
holder_pid=$(head -1 "$WORK/holder.log" 2>/dev/null)
[ -n "$holder_pid" ] || fail "the lock holder did not start: $(cat "$WORK/holder.log" 2>/dev/null)"
run_with_code "$PORTAL" get t "$WORK/small.bin" "$WORK/locked.bin" -i "$KEY"
[ "$CODE" -eq 1 ] || fail "a write while the lock is held should exit 1, got $CODE: $OUT"
grep -q "in use by another .portal. process (pid $holder_pid)" <<<"$OUT" ||
  fail "the message does not name the holder pid $holder_pid: $OUT"
"$PORTAL" transfers | grep -q "no transfers yet" || fail "a refused write added a job"
echo "ok   a held lock waits, then says who holds it"
touch "$release"
wait "$holder" || true
run_with_code "$PORTAL" get t "$WORK/small.bin" "$WORK/unlocked.bin" -i "$KEY"
[ "$CODE" -eq 0 ] || fail "the same write failed after the lock was let go: $OUT"
echo "ok   the lock is free again when its holder ends"
"$PORTAL" transfers clear >/dev/null || fail "transfers clear failed"

echo "== drop during a copy"
rm -f "$WORK/drop.bin"
"$PORTAL" get t "$BIG" "$WORK/drop.bin" -i "$KEY" >"$WORK/get4.log" 2>&1 &
pid=$!
id=""
for _ in $(seq 1 200); do
  id=$(job_id running)
  [ -n "$id" ] && break
  sleep 0.02
done
[ -n "$id" ] || fail "no running job appeared for the copy"
run_with_code "$PORTAL" transfers drop "$id"
[ "$CODE" -eq 0 ] || fail "drop during a copy exited $CODE: $OUT"
set +e
wait "$pid"
code=$?
set -e
[ "$code" -eq 1 ] || fail "the copy should stop with exit 1 after the drop, got $code"
grep -q "removed by another .portal. process" "$WORK/get4.log" ||
  fail "the copy did not say its job was removed: $(cat "$WORK/get4.log")"
"$PORTAL" transfers | grep -q "no transfers yet" || fail "the job came back after the drop"
echo "ok   a dropped job stops its copy"

echo "== a connection that drops in the middle"
rm -f "$WORK/cut.bin"
"$PORTAL" get t "$BIG" "$WORK/cut.bin" -i "$KEY" >"$WORK/get5.log" 2>&1 &
pid=$!
size=$(file_size "$BIG")
for _ in $(seq 1 3000); do
  if [ -f "$WORK/cut.bin" ]; then
    have=$(file_size "$WORK/cut.bin")
    if [ "$have" -gt 0 ] && [ "$have" -lt "$size" ]; then
      break
    fi
  fi
  sleep 0.01
done
drop_connection
set +e
wait "$pid"
code=$?
set -e
[ "$code" -eq 1 ] || fail "a dropped connection should exit 1, got $code: $(cat "$WORK/get5.log")"
grep -q "transfer failed" "$WORK/get5.log" ||
  fail "the copy did not report a connection error: $(cat "$WORK/get5.log")"
run_with_code "$PORTAL" transfers
grep -q " failed " <<<"$OUT" || fail "the job is not failed after a dropped connection: $OUT"
grep -q " 0 B /" <<<"$OUT" && fail "the job has 0 bytes after a dropped connection: $OUT"
echo "ok   a dropped connection leaves a failed job with its bytes"

run_with_code "$PORTAL" resume -i "$KEY"
[ "$CODE" -eq 0 ] || fail "resume after a dropped connection exited $CODE: $OUT"
cmp -s "$BIG" "$WORK/cut.bin" || fail "the resumed download after a dropped connection differs"
"$PORTAL" transfers clear >/dev/null || fail "transfers clear failed"
echo "ok   resume finishes the copy after a dropped connection"

echo "all SFTP checks passed"
