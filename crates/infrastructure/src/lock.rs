// @author kongweiguang

//! OS-level per-machine lifecycle locks.
//!
//! A database row cannot tell a second client whether the first client is alive;
//! a lease alone therefore cannot stop a concurrent `recover()` from treating an
//! in-progress `Starting` session as abandoned. This adapter uses an OS advisory
//! file lock per machine:
//!
//! * the lock is held for the whole start/stop/pause/resume/observe operation and
//!   for as long as this service owns a running session;
//! * a second process gets `None` (busy) instead of stealing the session;
//! * the OS releases the lock automatically when the owning process exits,
//!   including a crash, so `recover()` can proceed only after the owner is gone.

use crate::{
    atomic::is_link_like,
    paths::{DataRoot, io_error},
};
use fs2::FileExt;
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::Path,
};
use taovm_application::{MachineOperationLock, OperationGuard, StoreError, StoreErrorCode};
use taovm_domain::MachineId;

/// File-lock implementation rooted at the TaoVM data directory.
#[derive(Debug, Clone)]
pub struct FileOperationLock {
    data: DataRoot,
}

impl FileOperationLock {
    /// Bind the lock adapter to an already validated data root.
    pub fn new(data: DataRoot) -> Self {
        Self { data }
    }

    /// Open a lock adapter on a data root, creating the layout if necessary.
    pub fn open(root: impl Into<std::path::PathBuf>) -> Result<Self, StoreError> {
        Ok(Self::new(DataRoot::open(root)?))
    }

    /// Read-only data root, used to construct a service next to its store.
    pub fn data_root(&self) -> &DataRoot {
        &self.data
    }

    /// Resolve the lock path through the data-root guard, never by ad-hoc joins.
    fn lock_path(&self, id: MachineId) -> Result<std::path::PathBuf, StoreError> {
        self.data.lock_file(id)
    }
}

impl MachineOperationLock for FileOperationLock {
    /// Try once, never wait. A live owner is reported as `None`; the caller must
    /// not interpret that as a crashed session.
    fn try_acquire(&self, id: MachineId) -> Result<Option<Box<dyn OperationGuard>>, StoreError> {
        let path = self.lock_path(id)?;
        reject_link(&path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| io_error("打开虚拟机操作锁", &path, error))?;
        match file.try_lock_exclusive() {
            Ok(()) => Ok(Some(Box::new(FileOperationGuard { file }))),
            Err(error) if is_busy(&error) => Ok(None),
            Err(error) => Err(io_error("获取虚拟机操作锁", &path, error)),
        }
    }
}

/// Reject a lock path that is a link or a non-file. Lock files are not user data
/// and are never deleted by this module.
fn reject_link(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if is_link_like(&metadata) {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    format!("`{}` 是链接或重解析点，拒绝作为操作锁", path.display()),
                ));
            }
            if !metadata.is_file() {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    format!("`{}` 已存在但不是普通文件", path.display()),
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("检查操作锁", path, error)),
    }
}

/// Windows returns `ERROR_LOCK_VIOLATION` for a held LockFileEx; Unix returns
/// `EWOULDBLOCK`. Treat both as "another owner is alive", not as an I/O failure.
fn is_busy(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
        || error.raw_os_error() == Some(33)
        || error.raw_os_error() == Some(11)
}

/// Holds the OS lock for the lifetime of the session/operation. `unlock` is
/// best-effort before the handle closes; closing the file also releases the lock.
struct FileOperationGuard {
    file: File,
}

impl OperationGuard for FileOperationGuard {}

impl Drop for FileOperationGuard {
    /// Unlock explicitly before the handle closes; closing also releases the lock,
    /// but unlocking first keeps the intent obvious and avoids relying on drop order.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct TempRoot(std::path::PathBuf);

    impl TempRoot {
        /// Unique temporary root; only this directory is removed on drop.
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("taovm-lock-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempRoot {
        /// Test cleanup only; never called by product code.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Two handles on the same lock file must conflict; dropping the first must
    /// release it without deleting the file (unlink races would be unsafe).
    #[test]
    fn lock_is_exclusive_and_reusable_after_drop() {
        let temp = TempRoot::new();
        let first = FileOperationLock::open(&temp.0).unwrap();
        let second = FileOperationLock::open(&temp.0).unwrap();
        let id = MachineId::new_v4();
        let guard = first.try_acquire(id).unwrap().expect("first lock");
        assert!(second.try_acquire(id).unwrap().is_none());
        drop(guard);
        assert!(second.try_acquire(id).unwrap().is_some());
        assert!(first.lock_path(id).unwrap().is_file());
    }

    /// Different machines must not block each other.
    #[test]
    fn locks_are_per_machine() {
        let temp = TempRoot::new();
        let lock = FileOperationLock::open(&temp.0).unwrap();
        let first = lock.try_acquire(MachineId::new_v4()).unwrap();
        let second = lock.try_acquire(MachineId::new_v4()).unwrap();
        assert!(first.is_some() && second.is_some());
    }
}
