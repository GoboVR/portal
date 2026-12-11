//! On-disk store shared by the GUI and CLI.
//!
//! Layout under the data directory:
//! ```text
//! device.json            this device's id (local only, never synced)
//! records/<kind>/<id>.json   one file per record, tombstones included
//! .lock                  advisory lock held while writing
//! ```
//! Writes are atomic: write a temp file, fsync, rename, so a crash never leaves half a file.

pub mod secret;

pub use secret::{KeyringStore, SecretError, SecretStore};

use portal_model::{DeviceId, Kind, Record, RecordBody};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("I/O error at {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("bad data in {path}: {source}")]
    Parse {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("no {kind:?} record with id {id}")]
    NotFound { kind: Kind, id: Uuid },
    #[error("could not find a config directory for this user")]
    NoHome,
}

type Result<T> = std::result::Result<T, StoreError>;

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[derive(Serialize, Deserialize)]
struct DeviceFile {
    device: DeviceId,
}

pub struct Store {
    root: PathBuf,
    device: DeviceId,
}

impl Store {
    /// Default per-platform location: `~/.local/share/portal` on Linux,
    /// `%APPDATA%\Portal\data` on Windows. `PORTAL_HOME` overrides it (tests, portable mode).
    pub fn default_dir() -> Result<PathBuf> {
        if let Some(p) = std::env::var_os("PORTAL_HOME") {
            return Ok(PathBuf::from(p));
        }
        directories::ProjectDirs::from("io.github", "GoboVR", "Portal")
            .map(|d| d.data_dir().to_path_buf())
            .ok_or(StoreError::NoHome)
    }

    pub fn open_default() -> Result<Self> {
        Self::open(Self::default_dir()?)
    }

    /// Open (and create if needed) a store at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        for kind in Kind::ALL {
            let dir = root.join("records").join(kind.dir_name());
            fs::create_dir_all(&dir).map_err(io_err(&dir))?;
        }
        restrict_dir(&root)?;
        let dev_path = root.join("device.json");
        let device = match fs::read(&dev_path) {
            Ok(bytes) => {
                serde_json::from_slice::<DeviceFile>(&bytes)
                    .map_err(|source| StoreError::Parse {
                        path: dev_path.clone(),
                        source,
                    })?
                    .device
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let device = DeviceId::new();
                write_atomic(&dev_path, &to_json(&DeviceFile { device }))?;
                device
            }
            Err(e) => return Err(io_err(&dev_path)(e)),
        };
        Ok(Self { root, device })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }

    fn path_for(&self, kind: Kind, id: Uuid) -> PathBuf {
        self.root
            .join("records")
            .join(kind.dir_name())
            .join(format!("{id}.json"))
    }

    /// Save a record (new or changed).
    pub fn put<T: RecordBody>(&self, rec: &Record<T>) -> Result<()> {
        let _lock = self.lock()?;
        write_atomic(&self.path_for(T::KIND, rec.id), &to_json(rec))
    }

    pub fn get<T: RecordBody>(&self, id: Uuid) -> Result<Record<T>> {
        let path = self.path_for(T::KIND, id);
        let bytes = fs::read(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                StoreError::NotFound { kind: T::KIND, id }
            } else {
                io_err(&path)(e)
            }
        })?;
        serde_json::from_slice(&bytes).map_err(|source| StoreError::Parse { path, source })
    }

    /// All records of one kind, tombstones included, sorted by id (creation order for v7 ids).
    pub fn list_all<T: RecordBody>(&self) -> Result<Vec<Record<T>>> {
        let dir = self.root.join("records").join(T::KIND.dir_name());
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir).map_err(io_err(&dir))? {
            let path = entry.map_err(io_err(&dir))?.path();
            if path.extension().is_some_and(|e| e == "json") {
                let bytes = fs::read(&path).map_err(io_err(&path))?;
                out.push(
                    serde_json::from_slice(&bytes)
                        .map_err(|source| StoreError::Parse { path, source })?,
                );
            }
        }
        out.sort_by_key(|r: &Record<T>| r.id);
        Ok(out)
    }

    /// Live (not deleted) records of one kind.
    pub fn list<T: RecordBody>(&self) -> Result<Vec<Record<T>>> {
        Ok(self
            .list_all()?
            .into_iter()
            .filter(|r: &Record<T>| !r.is_deleted())
            .collect())
    }

    /// Create a record from a body and save it.
    pub fn create<T: RecordBody>(&self, body: T) -> Result<Record<T>> {
        let rec = Record::new(body, self.device);
        self.put(&rec)?;
        Ok(rec)
    }

    /// Replace a record body (an edit) and save it.
    pub fn update<T: RecordBody>(&self, rec: &mut Record<T>, body: T) -> Result<()> {
        rec.update(body, self.device);
        self.put(rec)
    }

    /// Mark a record deleted (keeps a tombstone for sync).
    pub fn delete<T: RecordBody>(&self, id: Uuid) -> Result<()> {
        let mut rec = self.get::<T>(id)?;
        if rec.is_deleted() {
            return Err(StoreError::NotFound { kind: T::KIND, id });
        }
        rec.delete(self.device);
        self.put(&rec)
    }

    fn lock(&self) -> Result<File> {
        let path = self.root.join(".lock");
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(io_err(&path))?;
        f.lock().map_err(io_err(&path))?;
        Ok(f) // unlocked when dropped
    }
}

fn to_json<T: Serialize>(v: &T) -> Vec<u8> {
    let mut s = serde_json::to_vec_pretty(v).expect("model types always serialize");
    s.push(b'\n');
    s
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let res = (|| {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res.map_err(io_err(path))
}

/// Keep the data dir private to the user (it holds host names and addresses).
#[cfg(unix)]
fn restrict_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_err(dir))
}

#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) -> Result<()> {
    // %APPDATA% is already per-user on Windows.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use portal_model::Snippet;

    fn snip(name: &str) -> Snippet {
        Snippet {
            name: name.into(),
            body: "uptime".into(),
            variables: vec![],
            tags: vec![],
        }
    }

    #[test]
    fn create_list_delete_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let a = store.create(snip("a")).unwrap();
        let b = store.create(snip("b")).unwrap();
        assert_eq!(store.list::<Snippet>().unwrap().len(), 2);

        store.delete::<Snippet>(a.id).unwrap();
        let live = store.list::<Snippet>().unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].id, b.id);
        // tombstone kept for sync
        assert_eq!(store.list_all::<Snippet>().unwrap().len(), 2);
        assert!(store.delete::<Snippet>(a.id).is_err());
    }

    #[test]
    fn device_id_is_stable_across_opens() {
        let dir = tempfile::tempdir().unwrap();
        let d1 = Store::open(dir.path()).unwrap().device();
        let d2 = Store::open(dir.path()).unwrap().device();
        assert_eq!(d1, d2);
    }

    #[test]
    fn missing_record_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        assert!(matches!(
            store.get::<Snippet>(Uuid::now_v7()),
            Err(StoreError::NotFound { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn data_dir_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        Store::open(dir.path()).unwrap();
        let mode = fs::metadata(dir.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}
