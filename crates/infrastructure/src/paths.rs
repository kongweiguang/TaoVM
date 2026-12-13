// @author kongweiguang

//! Data-root layout and directory guards.
//!
//! One data root owns `state.db`, `machines/<uuid>/` and `runtimes/`. A machine
//! directory is only adopted when it carries a TaoVM marker matching the UUID;
//! anything else is foreign data and is never written into, renamed or deleted.
//! Link/reparse points are rejected before any write so a machine directory
//! cannot redirect output outside the data root.

use crate::atomic::{is_link_like, write_atomic};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};
use taovm_application::{StoreError, StoreErrorCode};
use taovm_domain::MachineId;

/// Marker written into machine directories created by TaoVM.
pub const MACHINE_MARKER: &str = ".taovm-machine";
pub const MACHINE_FILE: &str = "machine.json";
pub const RUNTIME_LOCK_FILE: &str = "runtime.lock";
pub const PROJECTION_FORMAT_VERSION: u32 = 1;

/// Marker content. `format_version` allows a future layout change without
/// mistaking an old directory for a foreign one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MachineMarker {
    format_version: u32,
    machine_id: String,
}

/// Resolved data-root paths. Construction creates only the directories this
/// component owns and refuses a link where a real directory is required.
#[derive(Debug, Clone)]
pub struct DataRoot {
    root: PathBuf,
    machines: PathBuf,
    runtimes: PathBuf,
    locks: PathBuf,
}

impl DataRoot {
    /// Open (and if necessary create) the data root.
    ///
    /// Unrelated files that already exist under the root are left alone. If
    /// `machines` or `runtimes` exists as a file/link, construction fails instead
    /// of writing through it.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        if root.as_os_str().is_empty() {
            return Err(StoreError::new(StoreErrorCode::UnsafePath, "数据目录为空"));
        }
        // The data root bounds every write. Check for a link before creating
        // anything: following a dangling link could create directories outside the
        // chosen path before we notice the redirect.
        match fs::symlink_metadata(&root) {
            Ok(metadata) => ensure_real_dir_metadata(&root, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&root)
                    .map_err(|error| io_error("创建数据目录", &root, error))?;
                let metadata = fs::symlink_metadata(&root)
                    .map_err(|error| io_error("读取数据目录", &root, error))?;
                ensure_real_dir_metadata(&root, &metadata)?;
            }
            Err(error) => return Err(io_error("读取数据目录", &root, error)),
        }
        let machines = root.join("machines");
        let runtimes = root.join("runtimes");
        let locks = root.join("locks");
        create_real_dir(&machines)?;
        create_real_dir(&runtimes)?;
        create_real_dir(&locks)?;
        Ok(Self {
            root,
            machines,
            runtimes,
            locks,
        })
    }

    /// 数据根只读访问，写入必须经过受控路径方法。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 机器目录只读访问，具体机器路径还要经过 UUID 校验。
    pub fn machines_dir(&self) -> &Path {
        &self.machines
    }

    /// 运行时目录只读访问，安装路径另有相对路径校验。
    pub fn runtimes_dir(&self) -> &Path {
        &self.runtimes
    }

    /// OS 会话/操作锁目录；锁文件只创建不删除，避免 unlink 竞争。
    pub fn locks_dir(&self) -> &Path {
        &self.locks
    }

    /// Per-machine OS lock path. Lock files are tiny, are never deleted (unlink
    /// races could hand a different process the same inode), and live outside the
    /// machine directory so they exist even before projections are repaired.
    pub fn lock_file(&self, id: MachineId) -> Result<PathBuf, StoreError> {
        let path = self.locks.join(format!("{}.lock", id.canonical()));
        if path.parent() != Some(self.locks.as_path()) {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                format!("锁文件 `{}` 不在数据根内", path.display()),
            ));
        }
        Ok(path)
    }

    /// 状态库路径固定，避免各层自行拼接。
    pub fn state_db_path(&self) -> PathBuf {
        self.root.join("state.db")
    }

    /// Canonical machine directory. The id type already excludes path syntax;
    /// the parent check is a second guard against a joined path escaping.
    pub fn machine_dir(&self, id: MachineId) -> Result<PathBuf, StoreError> {
        let path = self.machines.join(id.canonical());
        if path.parent() != Some(self.machines.as_path()) {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                format!("虚拟机目录 `{}` 不在数据根内", path.display()),
            ));
        }
        Ok(path)
    }

    /// Create the machine directory and marker if absent, or verify an existing
    /// one. A directory without a matching marker is never adopted.
    pub fn ensure_machine_dir(&self, id: MachineId) -> Result<PathBuf, StoreError> {
        let path = self.machine_dir(id)?;
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                ensure_real_dir_metadata(&path, &metadata)?;
                self.verify_marker(id, &path)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        // Another process created it between the check and the
                        // call; it must still carry our marker.
                    }
                    Err(error) => return Err(io_error("创建虚拟机目录", &path, error)),
                }
                self.write_marker(id, &path)?;
            }
            Err(error) => return Err(io_error("读取虚拟机目录", &path, error)),
        }
        self.verify_marker(id, &path)?;
        Ok(path)
    }

    /// Verify without creating. Used by projection recovery so a missing or
    /// foreign directory is reported rather than silently populated.
    pub fn verify_machine_dir(&self, id: MachineId) -> Result<PathBuf, StoreError> {
        let path = self.machine_dir(id)?;
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| io_error("读取虚拟机目录", &path, error))?;
        ensure_real_dir_metadata(&path, &metadata)?;
        self.verify_marker(id, &path)?;
        Ok(path)
    }

    /// 标记路径由机器目录推导，防止散落写入。
    pub fn marker_path(&self, id: MachineId) -> Result<PathBuf, StoreError> {
        Ok(self.machine_dir(id)?.join(MACHINE_MARKER))
    }

    /// 目录归属必须匹配 UUID；陌生目录不接管、不覆盖。
    fn verify_marker(&self, id: MachineId, directory: &Path) -> Result<(), StoreError> {
        let marker_path = directory.join(MACHINE_MARKER);
        let bytes = read_owned_file(&marker_path)?;
        let bytes = bytes.ok_or_else(|| {
            StoreError::new(
                StoreErrorCode::ForeignData,
                format!(
                    "目录 `{}` 已存在但没有 TaoVM 标记，拒绝写入",
                    directory.display()
                ),
            )
            .with_hint("选择一个新数据目录；TaoVM 不会接管或删除已有目录")
        })?;
        let marker: MachineMarker = serde_json::from_slice(&bytes).map_err(|error| {
            StoreError::new(
                StoreErrorCode::ForeignData,
                format!("目录标记 `{}` 无法解析：{error}", marker_path.display()),
            )
        })?;
        if marker.format_version != PROJECTION_FORMAT_VERSION {
            return Err(StoreError::new(
                StoreErrorCode::IncompatibleFormat,
                format!("目录标记版本 {} 不受支持", marker.format_version),
            ));
        }
        if marker.machine_id != id.canonical() {
            return Err(StoreError::new(
                StoreErrorCode::ForeignData,
                format!(
                    "目录 `{}` 属于另一台虚拟机（{}）",
                    directory.display(),
                    marker.machine_id
                ),
            ));
        }
        Ok(())
    }

    /// 标记用 create_new 写入，已有文件不会被覆盖。
    fn write_marker(&self, id: MachineId, directory: &Path) -> Result<(), StoreError> {
        let marker = MachineMarker {
            format_version: PROJECTION_FORMAT_VERSION,
            machine_id: id.canonical(),
        };
        let bytes = serde_json::to_vec(&marker)
            .map_err(|error| StoreError::new(StoreErrorCode::Internal, error.to_string()))?;
        let path = directory.join(MACHINE_MARKER);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => StoreError::new(
                    StoreErrorCode::ForeignData,
                    format!("目录 `{}` 的标记已被其他程序创建", directory.display()),
                ),
                _ => io_error("写入目录标记", &path, error),
            })?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| io_error("写入目录标记", &path, error))?;
        Ok(())
    }
}

/// Create a directory that must not be a link. Existing directories are verified
/// in place; missing ones are created.
fn create_real_dir(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure_real_dir_metadata(path, &metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|error| io_error("创建数据目录", path, error))?;
            let metadata = fs::symlink_metadata(path)
                .map_err(|error| io_error("读取数据目录", path, error))?;
            ensure_real_dir_metadata(path, &metadata)
        }
        Err(error) => Err(io_error("读取数据目录", path, error)),
    }
}

/// A guarded directory must be a real directory, not a link or reparse point.
fn ensure_real_dir_metadata(path: &Path, metadata: &fs::Metadata) -> Result<(), StoreError> {
    if is_link_like(metadata) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            format!("`{}` 是链接或重解析点，拒绝写入", path.display()),
        )
        .with_hint("数据目录不能通过链接指向其他位置"));
    }
    if !metadata.is_dir() {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            format!("`{}` 已存在但不是目录", path.display()),
        ));
    }
    Ok(())
}

/// Read a file that must be a regular file if it exists. Shared by markers and
/// projections so both reject links identically.
pub fn read_owned_file(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    crate::atomic::read_regular_file(path).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidInput {
            StoreError::new(StoreErrorCode::UnsafePath, error.to_string())
        } else {
            io_error("读取文件", path, error)
        }
    })
}

/// 投影写入共享同一原子实现，失败带路径报告。
pub fn write_projection(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    // Never replace a link or a directory with a regular file. Atomic rename
    // would replace the link itself rather than its target, but that would hide
    // tampering; recovery is expected to report such a path instead.
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if is_link_like(&metadata) {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    format!("`{}` 是链接或重解析点，拒绝覆盖", path.display()),
                ));
            }
            if !metadata.is_file() {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    format!("`{}` 已存在但不是普通文件", path.display()),
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error("检查目标文件", path, error)),
    }
    write_atomic(path, bytes).map_err(|error| io_error("写入文件", path, error))
}

/// Convert an I/O error into a structured store error. The rendered message keeps
/// the path because storage faults are diagnosed from logs.
pub fn io_error(action: &str, path: &Path, error: io::Error) -> StoreError {
    StoreError::new(
        StoreErrorCode::Io,
        format!("{action} `{}` 失败：{error}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Unique temp root per test; only this path is removed on drop.
    struct TempRoot(PathBuf);

    impl TempRoot {
        /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("taovm-paths-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempRoot {
        /// 只清理本实例创建的临时资源，不触碰用户数据或其他目录。
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Root construction creates only its own directories and leaves unrelated
    /// files untouched.
    #[test]
    fn root_creation_is_narrow() {
        let temp = TempRoot::new();
        fs::write(temp.0.join("notes.txt"), b"user data").unwrap();
        let root = DataRoot::open(&temp.0).unwrap();
        assert!(root.machines_dir().is_dir());
        assert!(root.runtimes_dir().is_dir());
        assert_eq!(fs::read(temp.0.join("notes.txt")).unwrap(), b"user data");
    }

    /// Reopening an existing machine directory is idempotent.
    #[test]
    fn machine_directory_round_trips() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let id = MachineId::new_v4();
        let path = root.ensure_machine_dir(id).unwrap();
        assert!(path.join(MACHINE_MARKER).is_file());
        assert_eq!(root.ensure_machine_dir(id).unwrap(), path);
        assert_eq!(root.verify_machine_dir(id).unwrap(), path);
    }

    /// A directory that predates TaoVM must not be adopted, even if it is empty.
    #[test]
    fn foreign_directory_is_rejected() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let id = MachineId::new_v4();
        let path = root.machine_dir(id).unwrap();
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("keep.txt"), b"do not delete").unwrap();
        let error = root.ensure_machine_dir(id).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::ForeignData);
        assert_eq!(fs::read(path.join("keep.txt")).unwrap(), b"do not delete");
        assert!(!path.join(MACHINE_MARKER).exists());
    }

    /// A marker for another UUID means the directory belongs to a different
    /// machine; sharing it would corrupt both.
    #[test]
    fn marker_identity_mismatch_is_rejected() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let id = MachineId::new_v4();
        let other = MachineId::new_v4();
        let path = root.machine_dir(id).unwrap();
        fs::create_dir_all(&path).unwrap();
        let marker = MachineMarker {
            format_version: PROJECTION_FORMAT_VERSION,
            machine_id: other.canonical(),
        };
        fs::write(
            path.join(MACHINE_MARKER),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        let error = root.verify_machine_dir(id).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::ForeignData);
    }

    /// `state.db` and projections resolve below the chosen root.
    #[test]
    fn paths_stay_below_the_root() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let id = MachineId::new_v4();
        assert!(root.state_db_path().starts_with(root.root()));
        let machine = root.machine_dir(id).unwrap();
        assert_eq!(machine.parent(), Some(root.machines_dir()));
        assert!(machine.starts_with(root.root()));
        assert!(root.lock_file(id).unwrap().starts_with(root.root()));
    }

    /// Windows junctions are reparse points; they must be rejected just like
    /// symlinks even though `FileType::is_symlink` does not report them.
    #[cfg(windows)]
    #[test]
    fn junction_root_is_rejected() {
        let temp = TempRoot::new();
        let target = temp.0.join("root-target");
        fs::create_dir_all(&target).unwrap();
        let link = temp.0.join("root-link");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .expect("mklink must be runnable on Windows");
        assert!(status.success(), "junction creation failed");
        let error = DataRoot::open(&link).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::UnsafePath);
        assert!(target.is_dir());
    }

    /// A Unix symlink for the data root is rejected for the same reason.
    #[cfg(unix)]
    #[test]
    fn symlinked_root_is_rejected() {
        let temp = TempRoot::new();
        let target = temp.0.join("root-target");
        fs::create_dir_all(&target).unwrap();
        let link = temp.0.join("root-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = DataRoot::open(&link).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::UnsafePath);
    }

    /// A dangling data-root symlink must be rejected without creating its target.
    #[cfg(unix)]
    #[test]
    fn dangling_root_symlink_claims_no_directory() {
        let temp = TempRoot::new();
        let link = temp.0.join("root-link");
        let target = temp.0.join("not-created");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = DataRoot::open(&link).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::UnsafePath);
        assert!(!target.exists());
    }

    /// Windows junctions are reparse points; they must be rejected just like
    /// symlinks even though `FileType::is_symlink` does not report them.
    #[cfg(windows)]
    #[test]
    fn junction_machine_directory_is_rejected() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let target = temp.0.join("elsewhere");
        fs::create_dir_all(&target).unwrap();
        let id = MachineId::new_v4();
        let link = root.machine_dir(id).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .expect("mklink must be runnable on Windows");
        assert!(status.success(), "junction creation failed");
        let error = root.ensure_machine_dir(id).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::UnsafePath);
        // The link itself is removed, never the target contents.
        assert!(target.is_dir());
    }

    /// A projection symlink must not be replaced by a regular file; the link is a
    /// storage-integrity signal, not a redirect to follow.
    #[cfg(unix)]
    #[test]
    fn projection_symlink_is_not_replaced() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let id = MachineId::new_v4();
        let directory = root.ensure_machine_dir(id).unwrap();
        let target = temp.0.join("elsewhere.json");
        fs::write(&target, b"do not touch").unwrap();
        let projection = directory.join(crate::paths::MACHINE_FILE);
        std::os::unix::fs::symlink(&target, &projection).unwrap();
        let error = write_projection(&projection, b"new").unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::UnsafePath);
        assert_eq!(fs::read(&target).unwrap(), b"do not touch");
        assert!(
            fs::symlink_metadata(&projection)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
