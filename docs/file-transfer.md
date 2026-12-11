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

## The queue file

`transfers.json`, in the Portal data directory (`portal where`). It is written
with a temp file and a rename, like the records, so a crash never leaves half a
file.

A job stores the host's record id, not its name, so renaming a host does not
break a queued job. The name is kept only for display.

`portal transfers clear` removes the jobs that are done. A failed job stays, so
`portal resume` can try it again. A running job is never removed.

## Limits, on purpose

- One file per command. No recursive folder copy.
- One connection per job. `portal resume` reconnects for each job.
- No pause key, no speed limit, no bandwidth control.
- No check that the remote file changed since the job started. A remote file
  that changed size will make the resumed bytes wrong. This is documented, not
  detected.
- SFTP only. FTP and FTPS come later, behind the same command names.

## What was not tested

No SSH or SFTP server was reachable from the cloud session where this was
written, so **no transfer ran against a real server**. What is covered by tests:

- path resolving (`~`, relative, absolute, root home)
- queue save and load, job states, pending filter, clear finished, a broken queue file
- size formatting and local file names

Not covered: the SFTP calls themselves, resume against a real server, a
dropped connection in the middle of a file, and a fresh upload that replaces a
longer remote file.
