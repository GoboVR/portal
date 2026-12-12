//! `portal ls`, `get`, `put`, `transfers`: SFTP files and the transfer queue.

use crate::{errln, outln};
use anyhow::{Context, Result, anyhow, bail};
use portal_config::Store;
use portal_model::{Host, Record};
use portal_proto::sftp::Sftp;
use portal_transfer::{Direction, FileState, Job, Queue, SAVE_EVERY, State};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::UNIX_EPOCH;
use uuid::Uuid;

/// The queue file lives next to the records, so it is private to the user.
fn queue(store: &Store) -> Result<Queue> {
    Queue::open(store.root().join("transfers.json")).context("opening the transfer queue")
}

/// Files move over SFTP only. An FTP or FTPS host must fail at once with a
/// message that says what to do, not try SSH on the FTP port.
fn require_sftp(rec: &Record<Host>) -> Result<()> {
    let host = rec.body.as_ref().expect("live record");
    match host.protocol.0.as_str() {
        "sftp" | "ssh" => Ok(()),
        other => bail!(
            "`{}` uses the {} protocol, but Portal moves files over SFTP only.\n\
             Add an SFTP host for the same server: portal hosts add NAME ADDRESS --protocol sftp",
            host.name,
            other.to_uppercase()
        ),
    }
}

/// List a remote directory.
pub async fn ls(
    store: &Store,
    host: &str,
    path: Option<&str>,
    identity: Option<PathBuf>,
) -> Result<i32> {
    let mut rec = crate::find::<Host>(store, host, |h| &h.name)?;
    require_sftp(&rec)?;
    let session = crate::ssh::connect(store, &mut rec, identity).await?;
    let sftp = session.open_sftp().await.context("opening SFTP")?;
    let dir = match path {
        Some(p) => p.to_string(),
        None => sftp.home().to_string(),
    };
    let entries = sftp.list(&dir).await?;
    outln!("{dir}");
    if entries.is_empty() {
        outln!("  (empty)");
    }
    for entry in entries {
        if entry.is_dir {
            outln!("  {:<40}       dir", format!("{}/", entry.name));
        } else {
            outln!("  {:<40} {:>9}", entry.name, human(entry.size));
        }
    }
    sftp.close().await.ok();
    session.close().await.ok();
    Ok(0)
}

/// Download one file. A stopped download stays in the queue.
pub async fn get(
    store: &Store,
    host: &str,
    remote: &str,
    local: Option<&str>,
    identity: Option<PathBuf>,
) -> Result<i32> {
    let mut rec = crate::find::<Host>(store, host, |h| &h.name)?;
    require_sftp(&rec)?;
    let host_id = rec.id;
    let host_name = rec
        .body
        .as_ref()
        .map(|h| h.name.clone())
        .unwrap_or_default();
    let session = crate::ssh::connect(store, &mut rec, identity).await?;
    let sftp = session.open_sftp().await.context("opening SFTP")?;

    let remote = sftp.resolve(remote);
    let (size, mtime) = sftp
        .stat(&remote)
        .await?
        .ok_or_else(|| anyhow!("no file called {remote} on the server"))?;
    let local = match local {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(file_name(Path::new(&remote))),
    };
    let mut queue = queue(store)?;
    let mut job = Job::new(
        host_id,
        host_name,
        Direction::Download,
        local.clone(),
        remote.clone(),
        size,
    );
    job.source_mtime = mtime;
    let id = queue.add(job)?;
    outln!(
        "downloading {remote} -> {} ({})",
        local.display(),
        human(size)
    );
    let code = run_job(&mut queue, &sftp, id).await?;
    sftp.close().await.ok();
    session.close().await.ok();
    Ok(code)
}

/// Upload one file. A stopped upload stays in the queue.
pub async fn put(
    store: &Store,
    host: &str,
    local: &str,
    remote: Option<&str>,
    identity: Option<PathBuf>,
) -> Result<i32> {
    let local = PathBuf::from(local);
    let meta =
        std::fs::metadata(&local).with_context(|| format!("{}: not readable", local.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", local.display());
    }
    let mut rec = crate::find::<Host>(store, host, |h| &h.name)?;
    require_sftp(&rec)?;
    let host_id = rec.id;
    let host_name = rec
        .body
        .as_ref()
        .map(|h| h.name.clone())
        .unwrap_or_default();
    let session = crate::ssh::connect(store, &mut rec, identity).await?;
    let sftp = session.open_sftp().await.context("opening SFTP")?;

    let remote = match remote {
        Some(p) => sftp.resolve(p),
        None => sftp.resolve(file_name(&local)),
    };
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let mut queue = queue(store)?;
    let mut job = Job::new(
        host_id,
        host_name,
        Direction::Upload,
        local.clone(),
        remote.clone(),
        size,
    );
    job.source_mtime = mtime;
    let id = queue.add(job)?;
    outln!(
        "uploading {} -> {remote} ({})",
        local.display(),
        human(size)
    );
    let code = run_job(&mut queue, &sftp, id).await?;
    sftp.close().await.ok();
    session.close().await.ok();
    Ok(code)
}

/// Show the queue.
pub fn list(store: &Store) -> Result<i32> {
    let queue = queue(store)?;
    if queue.is_empty() {
        outln!("no transfers yet");
        return Ok(0);
    }
    for job in queue.jobs() {
        outln!(
            "{}  {:<4} {:<8} {:>9} / {:<9} {:<12} {}",
            crate::short(&job.id),
            job.direction.short(),
            job.state.as_str(),
            human(job.done),
            human(job.size),
            job.host,
            job.remote
        );
        outln!("      local: {}", job.local.display());
        if let Some(e) = &job.error {
            outln!("      {e}");
        }
    }
    Ok(0)
}

/// Remove the finished jobs from the queue. Failed ones stay, so `resume` can
/// still try them.
pub fn clear(store: &Store) -> Result<i32> {
    let mut queue = queue(store)?;
    match queue.clear_finished()? {
        0 => outln!("no finished transfers to clear"),
        n => outln!("cleared {n} finished transfer(s)"),
    }
    Ok(0)
}

/// Remove one job from the queue. This is the way out when a resume is
/// refused: the job stays `failed` and would be tried at every resume.
pub fn drop_job(store: &Store, query: &str) -> Result<i32> {
    let mut queue = queue(store)?;
    let job = find_job(&queue, query)?;
    queue.remove(job.id)?;
    outln!(
        "dropped {} {} {} ({} of {} moved)",
        job.direction.as_str(),
        job.host,
        job.remote,
        human(job.done),
        human(job.size)
    );
    Ok(0)
}

/// Find one job by full id or short id. A short id is the last 8 hex digits.
fn find_job(queue: &Queue, query: &str) -> Result<Job> {
    let found: Vec<&Job> = queue
        .jobs()
        .iter()
        .filter(|j| crate::short(&j.id) == query || j.id.to_string() == query)
        .collect();
    match found.as_slice() {
        [] => bail!("no queued job matches `{query}`; `portal transfers` shows the jobs"),
        [job] => Ok((*job).clone()),
        more => {
            let ids: Vec<String> = more.iter().map(|j| crate::short(&j.id)).collect();
            bail!(
                "`{query}` matches more than one job ({}) - use the full id",
                ids.join(", ")
            )
        }
    }
}

/// Continue every job that is not done, one host connection at a time.
pub async fn resume(store: &Store, identity: Option<PathBuf>) -> Result<i32> {
    let mut queue = queue(store)?;
    let pending = queue.pending();
    if pending.is_empty() {
        outln!("nothing to resume");
        return Ok(0);
    }
    let mut failed = 0;
    for id in pending {
        let Some(job) = queue.get(id).cloned() else {
            continue;
        };
        let mut rec = match store.get::<Host>(job.host_id) {
            Ok(rec) => rec,
            Err(e) => {
                errln!("{}: {e}", job.host);
                failed += 1;
                continue;
            }
        };
        if let Err(e) = require_sftp(&rec) {
            errln!("{e}");
            failed += 1;
            continue;
        }
        let session = match crate::ssh::connect(store, &mut rec, identity.clone()).await {
            Ok(s) => s,
            Err(e) => {
                errln!("{}: {e}", job.host);
                failed += 1;
                continue;
            }
        };
        let sftp = match session.open_sftp().await {
            Ok(s) => s,
            Err(e) => {
                errln!("{}: {e}", job.host);
                failed += 1;
                continue;
            }
        };
        if let Err(e) = check_can_resume(&sftp, &job).await {
            errln!("{}: {e}", job.host);
            errln!(
                "the job stays in the queue; remove it with `portal transfers drop {}`",
                crate::short(&id)
            );
            queue.set_state(id, State::Failed, Some(e.to_string()));
            let _ = queue.save();
            failed += 1;
            sftp.close().await.ok();
            session.close().await.ok();
            continue;
        }
        outln!(
            "resuming {} {} at {}",
            job.direction.as_str(),
            job.remote,
            human(job.done)
        );
        if run_job(&mut queue, &sftp, id).await? != 0 {
            failed += 1;
        }
        sftp.close().await.ok();
        session.close().await.ok();
    }
    Ok(if failed == 0 { 0 } else { 1 })
}

/// Refuse to continue a stopped job when the file it copies is not the one the
/// job started with. A resume writes from `done` on, so a changed file would
/// join new bytes onto old ones and leave a broken copy.
async fn check_can_resume(sftp: &Sftp, job: &Job) -> Result<()> {
    if job.done == 0 {
        return Ok(());
    }
    match job.direction {
        Direction::Upload => match FileState::of(&job.local)? {
            Some(now) => job.check_source(now)?,
            None => bail!(
                "{} is gone, so the upload cannot go on.\n\
                 Start it again with `portal put {} {}`.",
                job.local.display(),
                job.host,
                job.local.display()
            ),
        },
        Direction::Download => {
            let Some((len, mtime)) = sftp.stat(&job.remote).await? else {
                bail!(
                    "no file called {} on the server, so the download cannot go on.\n\
                     Start it again with `portal get {} {}`.",
                    job.remote,
                    job.host,
                    job.remote
                );
            };
            job.check_source(FileState { len, mtime })?;
            job.check_download_target(FileState::of(Path::new(&job.local))?.map(|s| s.len))?;
        }
    }
    Ok(())
}

/// Run one job and copy its state into the queue as it goes. Ctrl+C stops the
/// copy, keeps the bytes moved, and leaves the job `failed` so `resume` can
/// continue it.
async fn run_job(queue: &mut Queue, sftp: &Sftp, id: Uuid) -> Result<i32> {
    let mut job = queue.get(id).cloned().expect("job is in the queue");
    let mut printed = job.done;
    let cancel = Arc::new(AtomicBool::new(false));
    let waiter = {
        let flag = Arc::clone(&cancel);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                flag.store(true, Ordering::Relaxed);
            }
        })
    };
    // Set when another process removed the job, for example `transfers drop`:
    // the copy then stops, because there is no job left to save.
    let mut removed = false;
    let stop = Arc::clone(&cancel);
    let outcome = {
        let mut save_job = |j: &Job| {
            queue.apply(j);
            // A busy queue only costs saved progress, never the copy itself.
            let _ = queue.save();
            if queue.get(j.id).is_none() {
                removed = true;
                stop.store(true, Ordering::Relaxed);
            }
            if j.done.saturating_sub(printed) >= SAVE_EVERY {
                printed = j.done;
                // Progress is a nicety: a closed stderr must not stop the copy.
                let _ =
                    crate::out::err_text(format_args!("\r  {} / {}", human(j.done), human(j.size)));
            }
        };
        portal_transfer::run_cancellable(sftp, &mut job, &mut save_job, &cancel).await
    };
    waiter.abort();
    if removed {
        errln!(
            "\rthe job was removed by another `portal` process; the copy stopped at {} of {}",
            human(job.done),
            human(job.size)
        );
        return Ok(1);
    }
    match outcome {
        Ok(_) => {
            let _ = queue.save();
            errln!("\rdone: {} bytes for {}", job.done, job.remote);
            Ok(0)
        }
        Err(e) => {
            let _ = queue.save();
            if cancel.load(Ordering::Relaxed) {
                errln!(
                    "\rstopped at {} of {} bytes",
                    human(job.done),
                    human(job.size)
                );
            } else {
                errln!("\r{e}");
            }
            errln!("the job stays in the queue; continue it with `portal resume`");
            Ok(1)
        }
    }
}

fn file_name(path: &Path) -> &str {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download")
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_short_and_readable() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1023), "1023 B");
        assert_eq!(human(1024), "1.0 KiB");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(5 * 1024 * 1024), "5.0 MiB");
    }

    fn job_for(local: &str, remote: &str) -> Job {
        Job::new(
            Uuid::now_v7(),
            "pi",
            Direction::Download,
            local,
            remote,
            1024,
        )
    }

    #[test]
    fn a_job_is_found_by_short_or_full_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut queue = Queue::open(dir.path().join("transfers.json")).unwrap();
        let a = queue.add(job_for("/home/gobo/a.txt", "~/a.txt")).unwrap();
        let b = queue.add(job_for("/home/gobo/b.txt", "~/b.txt")).unwrap();

        assert_eq!(find_job(&queue, &crate::short(&a)).unwrap().id, a);
        assert_eq!(find_job(&queue, &a.to_string()).unwrap().id, a);
        assert_eq!(find_job(&queue, &b.to_string()).unwrap().id, b);
        let e = find_job(&queue, "nope").unwrap_err().to_string();
        assert!(e.contains("no queued job matches"), "{e}");

        // Drop the job the way the command does, and it is gone from both.
        let job = find_job(&queue, &crate::short(&a)).unwrap();
        assert!(queue.remove(job.id).unwrap());
        assert!(find_job(&queue, &crate::short(&a)).is_err());
        assert_eq!(queue.jobs().len(), 1);
    }

    #[test]
    fn remote_names_become_local_names() {
        assert_eq!(file_name(Path::new("/var/log/syslog")), "syslog");
        assert_eq!(file_name(Path::new("notes.txt")), "notes.txt");
        assert_eq!(file_name(Path::new("/")), "download");
    }
}
