//! Resumable transfer queue.
//!
//! The queue is one JSON file in the Portal data directory. Every job remembers
//! how many bytes it moved, so a stopped transfer continues where it stopped
//! and a crash loses at most the last few megabytes.

use portal_proto::sftp::Sftp;
use portal_proto::ssh::SshError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Save progress after this many bytes. A crash loses at most this much.
pub const SAVE_EVERY: u64 = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("could not read or write the transfer queue: {0}")]
    Json(#[from] serde_json::Error),
    #[error("transfer failed: {0}")]
    Ssh(#[from] SshError),
    #[error("{0}")]
    ResumeRefused(String),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Download,
    Upload,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Download => "download",
            Direction::Upload => "upload",
        }
    }

    /// `down` or `up`, for one-line output.
    pub fn short(self) -> &'static str {
        match self {
            Direction::Download => "down",
            Direction::Upload => "up",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Pending,
    Running,
    Done,
    Failed,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Running => "running",
            State::Done => "done",
            State::Failed => "failed",
        }
    }
}

/// One file to move. `host_id` is the record id of the host, so a rename does
/// not break a queued job.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Job {
    pub id: Uuid,
    pub host_id: Uuid,
    /// Host name at the time the job was made, for display only.
    pub host: String,
    pub direction: Direction,
    pub local: PathBuf,
    pub remote: String,
    pub size: u64,
    /// Modification time of the source file when the job was made, in Unix
    /// seconds. Used to refuse a resume when the file changed.
    #[serde(default)]
    pub source_mtime: Option<u64>,
    /// Bytes moved so far. This is the resume point.
    pub done: u64,
    pub state: State,
    pub error: Option<String>,
    pub updated_at: u64,
}

impl Job {
    pub fn new(
        host_id: Uuid,
        host: impl Into<String>,
        direction: Direction,
        local: impl Into<PathBuf>,
        remote: impl Into<String>,
        size: u64,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            host_id,
            host: host.into(),
            direction,
            local: local.into(),
            remote: remote.into(),
            size,
            source_mtime: None,
            done: 0,
            state: State::Pending,
            error: None,
            updated_at: now_millis(),
        }
    }

    /// True while the job still needs work.
    pub fn is_pending(&self) -> bool {
        matches!(self.state, State::Pending | State::Running | State::Failed)
    }

    /// The source file's state when the job was made.
    pub fn source_state(&self) -> FileState {
        FileState {
            len: self.size,
            mtime: self.source_mtime,
        }
    }

    /// The file the job copies from, for messages.
    pub fn source_name(&self) -> String {
        match self.direction {
            Direction::Download => self.remote.clone(),
            Direction::Upload => self.local.display().to_string(),
        }
    }

    /// How to start this transfer again, for messages.
    fn restart(&self) -> String {
        match self.direction {
            Direction::Download => format!("portal get {} {}", self.host, self.remote),
            Direction::Upload => format!("portal put {} {}", self.host, self.local.display()),
        }
    }

    /// Refuse a resume when the source file is not the one the job started with.
    ///
    /// A resume writes from `done` on, so the bytes before it must be the ones
    /// the job saw. A job that starts at 0 replaces the file and is not checked.
    pub fn check_source(&self, now: FileState) -> Result<()> {
        if self.done == 0 {
            return Ok(());
        }
        let was = self.source_state();
        let mut changes = Vec::new();
        if was.len != now.len {
            changes.push(format!("size {} then, {} now", was.len, now.len));
        }
        if let (Some(was), Some(now)) = (was.mtime, now.mtime)
            && was != now
        {
            changes.push(format!("modified time {was} then, {now} now"));
        }
        if changes.is_empty() {
            return Ok(());
        }
        Err(Error::ResumeRefused(format!(
            "{} changed since the transfer stopped ({}), so the rest would be wrong.\n\
             The job is not resumed. Start it again with `{}`.",
            self.source_name(),
            changes.join(", "),
            self.restart()
        )))
    }

    /// Refuse a download resume when the local file is not the bytes the job
    /// has already moved.
    pub fn check_download_target(&self, len: Option<u64>) -> Result<()> {
        if self.done == 0 {
            return Ok(());
        }
        if len == Some(self.done) {
            return Ok(());
        }
        let what = match len {
            Some(n) => format!("has {n} bytes, but the job stopped at {}", self.done),
            None => format!("is gone, but the job stopped at {} bytes", self.done),
        };
        Err(Error::ResumeRefused(format!(
            "{} {what}, so the rest would go in the wrong place.\n\
             The job is not resumed. Start it again with `{}`.",
            self.local.display(),
            self.restart()
        )))
    }
}

/// Size and modification time of the file a job copies from, or writes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileState {
    pub len: u64,
    /// Modification time in Unix seconds, when it is known.
    pub mtime: Option<u64>,
}

impl FileState {
    /// Read a local file's state. `Ok(None)` when the file is not there.
    pub fn of(path: &Path) -> std::io::Result<Option<Self>> {
        match std::fs::metadata(path) {
            Ok(meta) => Ok(Some(Self {
                len: meta.len(),
                mtime: meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// The queue file.
#[derive(Debug)]
pub struct Queue {
    path: PathBuf,
    jobs: Vec<Job>,
}

impl Queue {
    /// Open the queue at `path`. A missing file is an empty queue.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let jobs = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self { path, jobs })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn jobs(&self) -> &[Job] {
        &self.jobs
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    pub fn add(&mut self, job: Job) -> Result<Uuid> {
        let id = job.id;
        self.jobs.push(job);
        self.save()?;
        Ok(id)
    }

    pub fn get(&self, id: Uuid) -> Option<&Job> {
        self.jobs.iter().find(|j| j.id == id)
    }

    pub fn get_mut(&mut self, id: Uuid) -> Option<&mut Job> {
        self.jobs.iter_mut().find(|j| j.id == id)
    }

    /// Ids of jobs that still need work, oldest first.
    pub fn pending(&self) -> Vec<Uuid> {
        self.jobs
            .iter()
            .filter(|j| j.is_pending())
            .map(|j| j.id)
            .collect()
    }

    pub fn set_progress(&mut self, id: Uuid, done: u64) {
        if let Some(job) = self.get_mut(id) {
            job.done = done;
            job.updated_at = now_millis();
        }
    }

    /// Remove the jobs that are done, and save. Failed jobs stay, so
    /// `resume` can still try them. Returns how many jobs were removed.
    pub fn clear_finished(&mut self) -> Result<usize> {
        let before = self.jobs.len();
        self.jobs.retain(|j| j.state != State::Done);
        let removed = before - self.jobs.len();
        if removed > 0 {
            self.save()?;
        }
        Ok(removed)
    }

    /// Remove one job, and save. `Ok(false)` when the queue has no such job.
    pub fn remove(&mut self, id: Uuid) -> Result<bool> {
        let before = self.jobs.len();
        self.jobs.retain(|j| j.id != id);
        let removed = before != self.jobs.len();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn set_state(&mut self, id: Uuid, state: State, error: Option<String>) {
        if let Some(job) = self.get_mut(id) {
            job.state = state;
            job.error = error;
            job.updated_at = now_millis();
        }
    }

    /// Write the queue. A crash never leaves half a file.
    pub fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self
            .path
            .with_extension(format!("tmp-{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(&self.jobs)?;
        let res = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res?;
        Ok(())
    }
}

/// Move one job, and save progress while it runs.
///
/// The job is left `Failed` with a message when the move stops early, so the
/// caller can show it and `resume` can try again from `done`.
pub async fn run(sftp: &Sftp, job: &mut Job, save: &mut dyn FnMut(&Job)) -> Result<u64> {
    run_cancellable(sftp, job, save, &AtomicBool::new(false)).await
}

/// `run`, and stop cleanly when `cancel` becomes true (Ctrl+C). The job keeps
/// the bytes it moved, ends `Failed`, and `resume` continues from there.
pub async fn run_cancellable(
    sftp: &Sftp,
    job: &mut Job,
    save: &mut dyn FnMut(&Job),
    cancel: &AtomicBool,
) -> Result<u64> {
    job.state = State::Running;
    job.error = None;
    save(job);

    let direction = job.direction;
    let remote = job.remote.clone();
    let local = job.local.clone();
    let start = job.done.min(job.size);
    let mut last_save = start;

    let result = {
        let job = &mut *job;
        let mut progress = |done: u64| {
            // Keep `done` current even between saves: a stop saves the exact byte.
            job.done = done;
            if done.saturating_sub(last_save) >= SAVE_EVERY {
                last_save = done;
                job.updated_at = now_millis();
                save(job);
            }
            !cancel.load(Ordering::Relaxed)
        };
        match direction {
            Direction::Download => sftp.download(&remote, &local, start, &mut progress).await,
            Direction::Upload => sftp.upload(&local, &remote, start, &mut progress).await,
        }
    };

    match result {
        Ok(done) => {
            job.done = done;
            job.updated_at = now_millis();
            if done == job.size {
                job.state = State::Done;
                job.error = None;
            } else {
                job.state = State::Failed;
                job.error = Some(format!("stopped after {done} of {} bytes", job.size));
            }
            save(job);
            Ok(done)
        }
        Err(e) => {
            job.state = State::Failed;
            job.error = Some(e.to_string());
            job.updated_at = now_millis();
            save(job);
            Err(e.into())
        }
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job() -> Job {
        Job::new(
            Uuid::now_v7(),
            "pi",
            Direction::Download,
            "/home/gobo/notes.txt",
            "~/notes.txt",
            1024,
        )
    }

    #[test]
    fn a_new_job_starts_pending_at_zero() {
        let j = job();
        assert_eq!(j.state, State::Pending);
        assert_eq!(j.done, 0);
        assert!(j.is_pending());
        assert_eq!(j.direction, Direction::Download);
        assert_eq!(Direction::Upload.short(), "up");
    }

    #[test]
    fn the_queue_survives_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transfers.json");
        {
            let mut q = Queue::open(&path).unwrap();
            assert!(q.is_empty());
            let j = job();
            let id = q.add(j).unwrap();
            q.set_progress(id, 400);
            q.save().unwrap();
        }
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.jobs().len(), 1);
        let j = &q.jobs()[0];
        assert_eq!(j.done, 400);
        assert_eq!(q.pending(), vec![j.id]);
    }

    #[test]
    fn finished_jobs_are_not_pending() {
        let dir = tempfile::tempdir().unwrap();
        let mut q = Queue::open(dir.path().join("transfers.json")).unwrap();
        let id = q.add(job()).unwrap();
        q.set_state(id, State::Done, None);
        assert!(q.pending().is_empty());
        assert_eq!(q.get(id).unwrap().state, State::Done);

        let id2 = q.add(job()).unwrap();
        q.set_state(id2, State::Failed, Some("boom".into()));
        assert_eq!(q.pending(), vec![id2]);
        assert_eq!(q.get(id2).unwrap().error.as_deref(), Some("boom"));
    }

    #[test]
    fn clear_removes_only_the_finished_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transfers.json");
        let mut q = Queue::open(&path).unwrap();
        let done = q.add(job()).unwrap();
        let failed = q.add(job()).unwrap();
        let pending = q.add(job()).unwrap();
        q.set_state(done, State::Done, None);
        q.set_state(failed, State::Failed, Some("boom".into()));

        assert_eq!(q.clear_finished().unwrap(), 1);
        assert!(q.get(done).is_none());
        assert!(q.get(failed).is_some());
        assert!(q.get(pending).is_some());
        // Nothing left to clear, and the file still loads.
        assert_eq!(q.clear_finished().unwrap(), 0);
        assert_eq!(Queue::open(&path).unwrap().jobs().len(), 2);
    }

    #[test]
    fn remove_drops_one_job_and_saves() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transfers.json");
        let mut q = Queue::open(&path).unwrap();
        let keep = q.add(job()).unwrap();
        let drop = q.add(job()).unwrap();

        assert!(q.remove(drop).unwrap());
        assert!(q.get(drop).is_none());
        assert!(q.get(keep).is_some());
        // The file on disk has the same one job.
        let reopened = Queue::open(&path).unwrap();
        assert_eq!(reopened.jobs().len(), 1);
        assert_eq!(reopened.jobs()[0].id, keep);
        // A second remove finds nothing and writes nothing.
        assert!(!q.remove(drop).unwrap());
    }

    #[test]
    fn a_broken_queue_file_is_an_error_not_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transfers.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(Queue::open(&path).is_err());
    }

    fn stopped(done: u64) -> Job {
        let mut j = job();
        j.done = done;
        j.source_mtime = Some(1_700_000_000);
        j.state = State::Failed;
        j
    }

    #[test]
    fn an_unchanged_source_is_resumed() {
        let j = stopped(400);
        assert!(
            j.check_source(FileState {
                len: 1024,
                mtime: Some(1_700_000_000),
            })
            .is_ok()
        );
    }

    #[test]
    fn a_source_that_changed_size_is_not_resumed() {
        let j = stopped(400);
        let e = j
            .check_source(FileState {
                len: 2048,
                mtime: Some(1_700_000_000),
            })
            .unwrap_err()
            .to_string();
        assert!(e.contains("changed since the transfer stopped"), "{e}");
        assert!(e.contains("size 1024 then, 2048 now"), "{e}");
        assert!(e.contains("portal get pi ~/notes.txt"), "{e}");
    }

    #[test]
    fn a_source_with_the_same_size_but_a_new_time_is_not_resumed() {
        let j = stopped(400);
        assert!(
            j.check_source(FileState {
                len: 1024,
                mtime: Some(1_700_000_001),
            })
            .is_err()
        );
    }

    #[test]
    fn an_unknown_time_compares_the_size_only() {
        let mut j = stopped(400);
        j.source_mtime = None;
        assert!(
            j.check_source(FileState {
                len: 1024,
                mtime: None
            })
            .is_ok()
        );
        assert!(
            j.check_source(FileState {
                len: 1024,
                mtime: Some(5)
            })
            .is_ok()
        );
        // Two known times must match.
        let j = stopped(400);
        assert!(
            j.check_source(FileState {
                len: 1024,
                mtime: Some(5)
            })
            .is_err()
        );
    }

    #[test]
    fn a_fresh_job_is_not_checked() {
        // A job at 0 replaces the file, so a changed file is no problem.
        let j = job();
        assert_eq!(j.done, 0);
        assert!(
            j.check_source(FileState {
                len: 9,
                mtime: Some(1)
            })
            .is_ok()
        );
        assert!(j.check_download_target(None).is_ok());
    }

    #[test]
    fn a_download_with_a_short_local_file_is_not_resumed() {
        let j = stopped(400);
        assert!(j.check_download_target(Some(400)).is_ok());
        let e = j.check_download_target(Some(300)).unwrap_err().to_string();
        assert!(
            e.contains("has 300 bytes, but the job stopped at 400"),
            "{e}"
        );
        let e = j.check_download_target(None).unwrap_err().to_string();
        assert!(e.contains("is gone"), "{e}");
    }

    #[test]
    fn an_upload_names_its_local_file_as_the_source() {
        let mut j = job();
        j.direction = Direction::Upload;
        assert_eq!(j.source_name(), "/home/gobo/notes.txt");
        j.done = 400;
        let e = j
            .check_source(FileState {
                len: 2048,
                mtime: None,
            })
            .unwrap_err()
            .to_string();
        assert!(e.contains("portal put pi /home/gobo/notes.txt"), "{e}");
    }

    #[test]
    fn a_queue_file_from_before_the_check_still_loads() {
        let mut value = serde_json::to_value(job()).unwrap();
        value.as_object_mut().unwrap().remove("source_mtime");
        let j: Job = serde_json::from_value(value).unwrap();
        assert_eq!(j.source_mtime, None);
    }
}
