# Files and transfers

`portal` can list a remote directory and move single files over SFTP. A stopped
transfer stays in a queue and continues from the byte where it stopped.

## Commands

| Command | What it does |
|---|---|
| `portal ls HOST [PATH]` | List a directory. The default is the login directory. |
| `portal get HOST REMOTE [LOCAL]` | Download one file. The default local name is the remote file name. |
| `portal put HOST LOCAL [REMOTE]` | Upload one file. The default remote path is the same name in the login directory. |
| `portal transfers` | Show the queue. |
| `portal transfers clear` | Remove the jobs that are done. Failed jobs stay. |
| `portal transfers drop ID` | Remove one job, for example one that a resume refused. |
| `portal resume` | Continue every queued job that is not done. |

Every command takes `-i KEY` to try a private key file first. Hosts are found by
name or by short id, like the other commands.

A remote path may be absolute (`/etc/hosts`), start with `~` or `~/`, or be
relative. A relative path and `~` start in the login directory, as the server
reports it.

## How resume works

- Each job stores `done`, the number of bytes moved so far. That is the resume point.
- Progress is written to the queue every 4 MiB (`SAVE_EVERY`), so a crash loses at most 4 MiB of progress.
- **Download:** a new job replaces the local file. A job with `done > 0` appends to it.
- **Upload:** a new job (`done == 0`) truncates the remote file, so a shorter file
  leaves no old tail. A job with `done > 0` opens the remote file without
  truncation and starts at `done`.
- A job that ends before `size` bytes is `failed` with the byte count, so `resume` can try again.
- The transfer stops with an error when the server closes the file early.
- **Ctrl+C** stops the copy at the next 64 KiB chunk. The job keeps the bytes it
  moved, is saved as `failed`, and `portal resume` continues from that byte.
- **A resume is refused when a file changed.** The job records the size and the
  modification time (Unix seconds) of the file it copies from when it is made.
  Before a resume, `portal` compares them with the file on disk or on the server.
  A download also checks that the local file still has exactly `done` bytes.
  If anything differs, the job is not resumed: the error says what changed, how
  to start the transfer again, and how to remove the job. The job stays `failed`
  in the queue, so `portal resume` tries it again at every run until you remove
  it. `portal transfers drop ID` removes it; `portal transfers` shows the ids.

## The queue file

`transfers.json`, in the Portal data directory (`portal where`). It is written
with a temp file and a rename, like the records, so a crash never leaves half a
file.

A job stores the host's record id, not its name, so renaming a host does not
break a queued job. The name is kept only for display.

`portal transfers clear` removes the jobs that are done. A failed job stays, so
`portal resume` can try it again. A running job is never removed.

`portal transfers drop ID` removes one job, whatever its state. Use it for a job
that a resume refused and that you do not want to start again. The id is the
short id in the first column of `portal transfers`, or the full id. A drop prints
what it removed, so you can see you picked the right job.

## Two processes at once

Two `portal` processes can write `transfers.json`: a copy saves its progress, and
`portal transfers drop` removes a job. A lock file next to the queue,
`transfers.json.lock`, keeps their writes apart.

- Every write takes the lock, reads the file again, and puts only its own jobs
  into it. The lock is held for the few milliseconds a write needs, not for a
  whole transfer, so a drop still works while a copy runs.
- A job the other process removed stays removed. The copy stops at its next
  progress save (every 4 MiB) and says that the job was removed.
- A job the other process added is kept, and a job this process did not change
  keeps the copy in the file.
- **When the lock is held**, the write waits up to 5 seconds. The write goes
  ahead as soon as the other process lets go. If the lock is still held after
  5 seconds, the command stops with exit 1 and a message that names the other
  process id, for example:

  ```
  the transfer queue is in use by another `portal` process (pid 4711); nothing was changed - try again
  ```

  Nothing is changed in that case. Run the command again.
- The lock is an operating-system lock, so it goes away when its process ends,
  even after a crash. A leftover `transfers.json.lock` file is normal and does
  not block anything.
- A progress save that cannot get the lock in time does not stop the copy. The
  queue then has the older byte count, so a resume copies a few more MiB.

## Limits, on purpose

- One file per command. No recursive folder copy.
- One connection per job. `portal resume` reconnects for each job.
- No pause key, no speed limit, no bandwidth control.
- A file that changes without its size or modification time changing (same
  size, inside the same second) is not detected. A job saved before this check
  exists has no stored modification time, so only the size is compared.
- SFTP only. FTP and FTPS come later, behind the same command names. A host
  saved with another protocol fails at once with a message that says so; it
  never tries SFTP on the FTP port.
- A command that fails before the transfer starts (a bad local path, a wrong
  password, a missing remote file) prints the error and adds no job. A job is
  made only when the transfer itself starts.

## Tested against a real server (2026-12-11)

Everything below ran against a real OpenSSH 10.0p2 SFTP server (Debian 13,
`sshd` on `127.0.0.1:2222`, test folder `/home/jarvis/tmp/portal-test`), with a
release build of `portal`. Passed:

- `ls /`, `ls ~` and `ls ~/tmp/portal-test`: dirs first, then A to Z, with sizes
- `get` and `put` of a 300 MiB file: `sha256sum` equal on both sides
- a fresh `put` of 1000 bytes over a 300 MiB remote file leaves exactly 1000 bytes
- Ctrl+C in the middle of a `put` and of a `get`, twice each at different
  points: the job is `failed` with `done > 0`, and `resume` ends with the same
  `sha256sum` as the local file
- `transfers clear` removes the done jobs and prints the count; a failed job stays
- `transfers drop SHORT-ID` removes a refused job, and the next `resume` does not
  try it again; a wrong id prints one message and exits 1
- failure paths: wrong password, missing remote file, a folder as the `put`
  source, and a remote folder without write permission each print one clear
  message, exit 1, and do not panic
- a resume after a changed file is refused, and the files stay as they were:
  the remote file grew, only the remote modification time changed, the local
  part of a download was deleted, and the local file of an upload was appended
  to. Each prints what changed, exits 1, and writes no bytes. A resume with no
  change ends with the same `sha256sum` on both sides
- `ls`, `get` and `put` on a host saved with `--protocol ftp` fail in about
  10 ms with a message about SFTP only

Unit tests cover path resolving (`~`, relative, absolute, root home), queue save
and load, job states, pending filter, clear finished, a broken queue file, size
formatting and local file names.

A connection that drops in the middle of a file is covered by the CI check below:
the job stops `failed` with the bytes it has, and `resume` finishes the copy.

## Tested against a real server (2026-12-12): the queue lock

Run against the same OpenSSH SFTP server on `127.0.0.1:2222`, with a release
build of `portal` and a 1 GiB file. Passed:

- `transfers drop SHORT-ID` during a running download: the job is removed, the
  copy stops at its next save with exit 1 and a message that says the job was
  removed (295.4 MiB moved when dropped, stopped at 299.5 MiB), and the queue
  is empty after it
- a second process holds the lock: `transfers drop` waits 5018 ms, exits 1 with
  the message that names the holder pid, and the job is unchanged; the same drop
  removes the job once the lock is let go
- the lock is held for 7 s during a 1 GiB download: the copy goes on and ends
  with the same `sha256sum` on both sides, and the job is `done`
- `get` while the lock is held from the start: exit 1 with the same message and
  no job in the queue, so a transfer that cannot record itself does not start
- the sshd session process is killed in the middle of a 1 GiB download: the copy
  exits 1, the job is `failed` with more than 0 bytes, and `resume` finishes the
  copy with the same `sha256sum` on both sides

All of these run on every push in the CI job `sftp`, through
`scripts/sftp-checks.sh`.
