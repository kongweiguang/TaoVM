// @author kongweiguang
//! 句柄相对的安全目录与文件操作。
//!
//! 为什么不让调用方只用 `PathBuf`：检查路径时的目录身份不能保证提交时仍是同一
//! 个对象。本模块把“已打开并核对过身份的目录”封装成 [`SecureDir`]：
//! - Windows 打开从卷根到目标目录的每一级句柄并以不共享删除的方式锁住目录，
//!   同时拒绝重解析点；操作期间目录不能被改名/替换，文件路径落点固定在锁住的
//!   目录对象里；
//! - Unix 用目录 fd + `openat`/`linkat`/`renameat`/`unlinkat` 做相对单段操作，
//!   符号链接由 `O_NOFOLLOW`/`O_DIRECTORY` 拒绝；
//! - 临时文件与目标都只通过父目录句柄/已锁父目录的相对名称访问；默认不覆盖提交
//!   使用原子硬链接或排他创建回退，显式替换才使用 rename/备份交换。
//!
//! 具体平台 FFI 只在 `win_file_identity.rs`（架构门禁批准的单文件例外）中。

use std::fs::File;
use std::io;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

use uuid::Uuid;

use crate::path::PathIdentity;
#[cfg(windows)]
use crate::path::is_link_or_reparse;

/// 安全目录操作错误；不携带路径文本。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureFsError {
    /// 目标不存在。
    NotFound,
    /// 目标不是普通文件。
    NotAFile,
    /// 路径分量不是目录。
    NotADirectory,
    /// 遇到符号链接、目录联接或 Windows 重解析点。
    LinkRejected,
    /// 目标已存在且调用方未允许覆盖。
    AlreadyExists,
    /// 身份在操作期间变化。
    IdentityChanged,
    /// 路径形状被拒绝。
    PathRejected {
        /// 静态短原因。
        reason: &'static str,
    },
    /// 其他 I/O 失败；只保留种类。
    Io {
        /// 错误种类。
        kind: std::io::ErrorKind,
    },
}

/// 目录项类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureEntryKind {
    /// 普通文件。
    File,
    /// 目录。
    Directory,
    /// 符号链接或重解析点；只报告不跟随。
    Link,
    /// 其他类型。
    Other,
}

/// 一层目录条目；名称为原始 `OsString`，由调用方决定 UTF-8/保留名策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureEntry {
    /// 单段名称。
    pub name: std::ffi::OsString,
    /// 条目类型。
    pub kind: SecureEntryKind,
    /// 普通文件大小；其他类型为 0。
    pub size: u64,
}

/// 已打开并锁定/绑定身份的真实目录。
pub struct SecureDir {
    #[cfg(windows)]
    path: PathBuf,
    #[cfg(windows)]
    guards: Vec<File>,
    #[cfg(unix)]
    file: File,
}

impl std::fmt::Debug for SecureDir {
    /// 不打印本地路径。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecureDir(«redacted»)")
    }
}

impl SecureDir {
    /// 打开一个真实目录并锁住其所有祖先目录（Windows）/取得目录 fd（Unix）。
    pub fn open(path: &Path) -> Result<Self, SecureFsError> {
        #[cfg(windows)]
        {
            if !path.is_absolute() {
                return Err(SecureFsError::PathRejected {
                    reason: "directory path must be absolute",
                });
            }
            let mut ancestors: Vec<&Path> = path
                .ancestors()
                .filter(|prefix| {
                    !prefix.as_os_str().is_empty()
                        && (prefix.has_root() || prefix.parent().is_some())
                })
                .collect();
            ancestors.reverse();
            let mut guards = Vec::with_capacity(ancestors.len());
            for prefix in ancestors {
                guards.push(crate::win_file_identity::open_dir_locked(prefix).map_err(map_dir_io)?);
            }
            Ok(Self {
                path: path.to_path_buf(),
                guards,
            })
        }
        #[cfg(unix)]
        {
            let file = crate::win_file_identity::unix_open_dir(path).map_err(map_dir_io)?;
            Ok(Self { file })
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = path;
            Err(SecureFsError::PathRejected {
                reason: "directory handles are unavailable on this platform",
            })
        }
    }

    /// 读取当前目录对象的稳定身份（卷/inode/创建时间 + 非重解析）。
    pub fn identity(&self) -> Result<PathIdentity, SecureFsError> {
        #[cfg(windows)]
        let file = self.guards.last().ok_or(SecureFsError::Io {
            kind: std::io::ErrorKind::Other,
        })?;
        #[cfg(unix)]
        let file = &self.file;
        PathIdentity::of_file(file).map_err(map_transfer)
    }

    /// 复核当前目录对象的身份与预期一致。
    pub fn verify_identity(&self, expected: PathIdentity) -> Result<(), SecureFsError> {
        if self.identity()? == expected {
            Ok(())
        } else {
            Err(SecureFsError::IdentityChanged)
        }
    }

    /// 相对当前目录句柄打开子目录（单段名称，不跟随链接）。
    pub fn open_subdir(&self, name: &str) -> Result<Self, SecureFsError> {
        validate_name(name)?;
        #[cfg(windows)]
        {
            let child = self.path.join(name);
            let mut guards = Vec::with_capacity(self.guards.len() + 1);
            for guard in &self.guards {
                guards.push(guard.try_clone().map_err(map_io)?);
            }
            guards.push(crate::win_file_identity::open_dir_locked(&child).map_err(map_dir_io)?);
            Ok(Self {
                path: child,
                guards,
            })
        }
        #[cfg(unix)]
        {
            let file =
                crate::win_file_identity::unix_open_dir_at(&self.file, name).map_err(map_dir_io)?;
            Ok(Self { file })
        }
    }

    /// 打开普通只读文件并返回句柄与身份；不跟随链接、不返回目录。
    pub fn open_file_read(&self, name: &str) -> Result<(File, PathIdentity), SecureFsError> {
        validate_name(name)?;
        #[cfg(windows)]
        let file = crate::win_file_identity::open_read_no_follow(&self.path.join(name))
            .map_err(map_file_io)?;
        #[cfg(unix)]
        let file =
            crate::win_file_identity::unix_open_read_at(&self.file, name).map_err(map_file_io)?;
        let identity = PathIdentity::of_file(&file).map_err(map_transfer)?;
        Ok((file, identity))
    }

    /// 排他创建普通文件（`O_EXCL`/`create_new`），不跟随链接。
    pub fn create_file_new(&self, name: &str) -> Result<(File, PathIdentity), SecureFsError> {
        validate_name(name)?;
        #[cfg(windows)]
        let file = crate::win_file_identity::create_new_no_follow(&self.path.join(name))
            .map_err(map_file_io)?;
        #[cfg(unix)]
        let file =
            crate::win_file_identity::unix_create_new_at(&self.file, name).map_err(map_file_io)?;
        let identity = PathIdentity::of_file(&file).map_err(map_transfer)?;
        Ok((file, identity))
    }

    /// 打开既有普通文件用于追加（上传临时文件专用），不跟随链接。
    pub fn open_file_append(&self, name: &str) -> Result<(File, PathIdentity), SecureFsError> {
        validate_name(name)?;
        #[cfg(windows)]
        let file = crate::win_file_identity::open_append_no_follow(&self.path.join(name))
            .map_err(map_file_io)?;
        #[cfg(unix)]
        let file =
            crate::win_file_identity::unix_open_append_at(&self.file, name).map_err(map_file_io)?;
        let identity = PathIdentity::of_file(&file).map_err(map_transfer)?;
        Ok((file, identity))
    }

    /// 重新打开指定条目并核对身份，拒绝链接。
    pub fn verify_file(&self, name: &str, expected: PathIdentity) -> Result<(), SecureFsError> {
        let (file, identity) = self.open_file_read(name)?;
        drop(file);
        if identity != expected {
            return Err(SecureFsError::IdentityChanged);
        }
        Ok(())
    }

    /// 为既有文件创建同目录保留备份，返回备份单段名称。
    ///
    /// 覆盖提交/移动替换前创建：提交后若发现父目录已被移出授权根，可用
    /// [`Self::restore_backup`] 恢复旧内容，避免回滚后丢失原目标。
    pub fn backup_entry(&self, name: &str) -> Result<String, SecureFsError> {
        validate_name(name)?;
        let backup = format!(".taovm-replace-{}.bak", Uuid::new_v4());
        #[cfg(windows)]
        {
            let source = self.path.join(name);
            let destination = self.path.join(&backup);
            match std::fs::hard_link(&source, &destination) {
                Ok(()) => Ok(backup),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    Err(SecureFsError::AlreadyExists)
                }
                Err(_) => {
                    let mut source_file = crate::win_file_identity::open_read_no_follow(&source)
                        .map_err(map_file_io)?;
                    let mut destination_file =
                        crate::win_file_identity::create_new_no_follow(&destination)
                            .map_err(map_file_io)?;
                    let copied = io::copy(&mut source_file, &mut destination_file)
                        .and_then(|_| destination_file.sync_all());
                    if let Err(error) = copied {
                        drop(source_file);
                        drop(destination_file);
                        let _ = std::fs::remove_file(&destination);
                        return Err(map_file_io(error));
                    }
                    Ok(backup)
                }
            }
        }
        #[cfg(unix)]
        {
            match crate::win_file_identity::unix_link_at(&self.file, name, &self.file, &backup) {
                Ok(()) => Ok(backup),
                Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                    Err(SecureFsError::AlreadyExists)
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS)
                    ) =>
                {
                    let mut source = crate::win_file_identity::unix_open_read_at(&self.file, name)
                        .map_err(map_file_io)?;
                    let mut destination =
                        crate::win_file_identity::unix_create_new_at(&self.file, &backup)
                            .map_err(map_file_io)?;
                    let mut buffer = [0u8; 16 * 1024];
                    let copied = loop {
                        use std::io::{Read as _, Write as _};
                        match source.read(&mut buffer) {
                            Ok(0) => break destination.sync_all(),
                            Ok(read) => {
                                if let Err(error) = destination.write_all(&buffer[..read]) {
                                    break Err(error);
                                }
                            }
                            Err(error) => break Err(error),
                        }
                    };
                    if let Err(error) = copied {
                        drop(source);
                        drop(destination);
                        let _ = crate::win_file_identity::unix_unlink_at(&self.file, &backup);
                        return Err(map_file_io(error));
                    }
                    Ok(backup)
                }
                Err(error) => Err(map_file_io(error)),
            }
        }
    }

    /// 用保留备份恢复目标（回滚路径）；成功后备份不再存在。
    pub fn restore_backup(
        &self,
        backup_name: &str,
        target_name: &str,
    ) -> Result<(), SecureFsError> {
        validate_name(backup_name)?;
        validate_name(target_name)?;
        #[cfg(windows)]
        {
            let backup = self.path.join(backup_name);
            let target = self.path.join(target_name);
            match std::fs::remove_file(&target) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(map_file_io(error)),
            }
            std::fs::rename(&backup, &target).map_err(map_file_io)
        }
        #[cfg(unix)]
        {
            match crate::win_file_identity::unix_unlink_at(&self.file, target_name) {
                Ok(()) => {}
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
                Err(error) => return Err(map_file_io(error)),
            }
            crate::win_file_identity::unix_rename_at(
                &self.file,
                backup_name,
                &self.file,
                target_name,
            )
            .map_err(map_file_io)
        }
    }

    /// 删除目录内一个单段名称；不跟随链接。
    pub fn remove_entry(&self, name: &str) -> Result<(), SecureFsError> {
        validate_name(name)?;
        #[cfg(windows)]
        {
            std::fs::remove_file(self.path.join(name)).map_err(map_file_io)?;
            Ok(())
        }
        #[cfg(unix)]
        {
            crate::win_file_identity::unix_unlink_at(&self.file, name).map_err(map_file_io)
        }
    }

    /// 读取目录一层条目，不跟随链接。
    pub fn list_entries(&self) -> Result<Vec<SecureEntry>, SecureFsError> {
        #[cfg(windows)]
        {
            let read = std::fs::read_dir(&self.path).map_err(map_dir_io)?;
            let mut entries = Vec::new();
            for entry in read {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(_) => continue,
                };
                let metadata = match std::fs::symlink_metadata(entry.path()) {
                    Ok(metadata) => metadata,
                    Err(_) => continue,
                };
                let kind = if is_link_or_reparse(&metadata) {
                    SecureEntryKind::Link
                } else if metadata.is_dir() {
                    SecureEntryKind::Directory
                } else if metadata.is_file() {
                    SecureEntryKind::File
                } else {
                    SecureEntryKind::Other
                };
                let size = if kind == SecureEntryKind::File {
                    metadata.len()
                } else {
                    0
                };
                entries.push(SecureEntry {
                    name: entry.file_name(),
                    kind,
                    size,
                });
            }
            Ok(entries)
        }
        #[cfg(unix)]
        {
            let raw =
                crate::win_file_identity::unix_list_entries(&self.file).map_err(map_dir_io)?;
            Ok(raw
                .into_iter()
                .map(|(name, kind, size)| SecureEntry {
                    name,
                    kind: match kind {
                        0 => SecureEntryKind::File,
                        1 => SecureEntryKind::Directory,
                        2 => SecureEntryKind::Link,
                        _ => SecureEntryKind::Other,
                    },
                    size,
                })
                .collect())
        }
    }

    /// 排他提交同目录临时文件到目标名称；目标存在时返回 `AlreadyExists`。
    ///
    /// 优先使用原子硬链接（天然不覆盖）；不支持硬链接的文件系统回退到
    /// `create_new` 复制，失败会删除刚创建的目标半成品。
    pub fn commit_exclusive(&self, temp: &str, target: &str) -> Result<(), SecureFsError> {
        validate_name(temp)?;
        validate_name(target)?;
        #[cfg(windows)]
        {
            let temp_path = self.path.join(temp);
            let target_path = self.path.join(target);
            match std::fs::hard_link(&temp_path, &target_path) {
                Ok(()) => {
                    std::fs::remove_file(&temp_path).map_err(map_file_io)?;
                    Ok(())
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    Err(SecureFsError::AlreadyExists)
                }
                Err(_) => exclusive_copy_windows(&temp_path, &target_path),
            }
        }
        #[cfg(unix)]
        {
            match crate::win_file_identity::unix_link_at(&self.file, temp, &self.file, target) {
                Ok(()) => {
                    crate::win_file_identity::unix_unlink_at(&self.file, temp).map_err(map_file_io)
                }
                Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                    Err(SecureFsError::AlreadyExists)
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS)
                    ) =>
                {
                    exclusive_copy_unix(&self.file, temp, target)
                }
                Err(error) => Err(map_file_io(error)),
            }
        }
    }

    /// 原子替换提交同目录临时文件（覆盖前核对既有目标身份）。
    pub fn commit_replace(
        &self,
        temp: &str,
        target: &str,
        expected_existing: Option<PathIdentity>,
    ) -> Result<(), SecureFsError> {
        validate_name(temp)?;
        validate_name(target)?;
        if let Some(expected) = expected_existing {
            self.verify_file(target, expected)?;
        }
        #[cfg(windows)]
        {
            let temp_path = self.path.join(temp);
            let target_path = self.path.join(target);
            if expected_existing.is_none() {
                std::fs::rename(&temp_path, &target_path).map_err(map_file_io)?;
                return Ok(());
            }
            let backup = self
                .path
                .join(format!(".taovm-replace-{}.bak", Uuid::new_v4()));
            std::fs::rename(&target_path, &backup).map_err(map_file_io)?;
            if let Err(error) = std::fs::rename(&temp_path, &target_path) {
                let _ = std::fs::rename(&backup, &target_path);
                return Err(map_file_io(error));
            }
            let _ = std::fs::remove_file(&backup);
            Ok(())
        }
        #[cfg(unix)]
        {
            crate::win_file_identity::unix_rename_at(&self.file, temp, &self.file, target)
                .map_err(map_file_io)
        }
    }

    /// 从另一个已锁定目录移动普通文件到当前目录单段名称。
    ///
    /// `overwrite=false` 使用原子硬链接或排他复制，绝不静默覆盖新出现的同名目标；
    /// `overwrite=true` 在先核对目标身份后使用原子 rename（Windows 备份交换）。
    #[allow(clippy::too_many_arguments)]
    pub fn move_from(
        &self,
        source_dir: &SecureDir,
        source_name: &str,
        target_name: &str,
        overwrite: bool,
        expected_source: PathIdentity,
        expected_target: Option<PathIdentity>,
    ) -> Result<(), SecureFsError> {
        validate_name(source_name)?;
        validate_name(target_name)?;
        source_dir.verify_file(source_name, expected_source)?;
        #[cfg(windows)]
        {
            let source_path = source_dir.path.join(source_name);
            let target_path = self.path.join(target_name);
            if !overwrite {
                match std::fs::hard_link(&source_path, &target_path) {
                    Ok(()) => {
                        if let Err(error) = std::fs::remove_file(&source_path) {
                            let _ = std::fs::remove_file(&target_path);
                            return Err(map_file_io(error));
                        }
                        return Ok(());
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        return Err(SecureFsError::AlreadyExists);
                    }
                    Err(_) => {
                        return move_copy_windows(
                            &source_path,
                            &target_path,
                            source_dir,
                            source_name,
                        );
                    }
                }
            }
            let target_exists = match self.open_file_read(target_name) {
                Ok((file, identity)) => {
                    drop(file);
                    if let Some(expected) = expected_target
                        && identity != expected
                    {
                        return Err(SecureFsError::IdentityChanged);
                    }
                    true
                }
                Err(SecureFsError::NotFound) => false,
                Err(other) => return Err(other),
            };
            if !target_exists {
                std::fs::rename(&source_path, &target_path).map_err(map_file_io)?;
                return Ok(());
            }
            let backup = self
                .path
                .join(format!(".taovm-replace-{}.bak", Uuid::new_v4()));
            std::fs::rename(&target_path, &backup).map_err(map_file_io)?;
            if let Err(error) = std::fs::rename(&source_path, &target_path) {
                let _ = std::fs::rename(&backup, &target_path);
                return Err(map_file_io(error));
            }
            let _ = std::fs::remove_file(&backup);
            Ok(())
        }
        #[cfg(unix)]
        {
            if !overwrite {
                match crate::win_file_identity::unix_link_at(
                    &source_dir.file,
                    source_name,
                    &self.file,
                    target_name,
                ) {
                    Ok(()) => {
                        if let Err(error) =
                            crate::win_file_identity::unix_unlink_at(&source_dir.file, source_name)
                        {
                            let _ =
                                crate::win_file_identity::unix_unlink_at(&self.file, target_name);
                            return Err(map_file_io(error));
                        }
                        return Ok(());
                    }
                    Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                        return Err(SecureFsError::AlreadyExists);
                    }
                    Err(error)
                        if matches!(
                            error.raw_os_error(),
                            Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS)
                        ) =>
                    {
                        return move_copy_unix(
                            &source_dir.file,
                            source_name,
                            &self.file,
                            target_name,
                        );
                    }
                    Err(error) => return Err(map_file_io(error)),
                }
            }
            if let Some(expected) = expected_target {
                self.verify_file(target_name, expected)?;
            }
            crate::win_file_identity::unix_rename_at(
                &source_dir.file,
                source_name,
                &self.file,
                target_name,
            )
            .map_err(map_file_io)
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (
                source_dir,
                source_name,
                target_name,
                overwrite,
                expected_source,
                expected_target,
            );
            Err(SecureFsError::PathRejected {
                reason: "directory handles are unavailable on this platform",
            })
        }
    }
}

/// 校验单段名称形状；路径类型层已做完整字符集校验，这里防内部调用夹带分隔符。
fn validate_name(name: &str) -> Result<(), SecureFsError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(SecureFsError::PathRejected {
            reason: "entry name must be a single safe component",
        });
    }
    Ok(())
}

/// Windows 排他复制回退：排他创建目标并复制临时文件，失败删除目标。
#[cfg(windows)]
fn exclusive_copy_windows(temp: &Path, target: &Path) -> Result<(), SecureFsError> {
    let mut source = crate::win_file_identity::open_read_no_follow(temp).map_err(map_file_io)?;
    let mut destination = match crate::win_file_identity::create_new_no_follow(target) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(SecureFsError::AlreadyExists);
        }
        Err(error) => return Err(map_file_io(error)),
    };
    let copied = io::copy(&mut source, &mut destination).and_then(|_| destination.sync_all());
    if let Err(error) = copied {
        drop(source);
        drop(destination);
        let _ = std::fs::remove_file(target);
        return Err(map_file_io(error));
    }
    // 源句柄共享模式不含删除；必须先关闭它，Windows 才能删除临时文件。
    drop(source);
    drop(destination);
    let _ = std::fs::remove_file(temp);
    Ok(())
}

/// Windows 无硬链接时的移动回退：排他复制到新目标后删除源；失败删除目标保留源。
#[cfg(windows)]
fn move_copy_windows(
    source_path: &Path,
    target_path: &Path,
    source_dir: &SecureDir,
    source_name: &str,
) -> Result<(), SecureFsError> {
    let mut source =
        crate::win_file_identity::open_read_no_follow(source_path).map_err(map_file_io)?;
    let mut destination = match crate::win_file_identity::create_new_no_follow(target_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(SecureFsError::AlreadyExists);
        }
        Err(error) => return Err(map_file_io(error)),
    };
    let copied = io::copy(&mut source, &mut destination).and_then(|_| destination.sync_all());
    if let Err(error) = copied {
        drop(source);
        drop(destination);
        let _ = std::fs::remove_file(target_path);
        return Err(map_file_io(error));
    }
    // 删除源之前关闭只读源句柄，否则 Windows 共享模式拒绝删除。
    drop(source);
    drop(destination);
    if let Err(error) = source_dir.remove_entry(source_name) {
        let _ = std::fs::remove_file(target_path);
        return Err(error);
    }
    Ok(())
}

/// Unix 排他复制回退：`create_new` 目标并复制，失败删除目标。
#[cfg(unix)]
fn exclusive_copy_unix(dir: &File, temp: &str, target: &str) -> Result<(), SecureFsError> {
    use std::io::Read as _;
    use std::io::Write as _;
    let mut source = crate::win_file_identity::unix_open_read_at(dir, temp).map_err(map_file_io)?;
    let mut destination = match crate::win_file_identity::unix_create_new_at(dir, target) {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
            return Err(SecureFsError::AlreadyExists);
        }
        Err(error) => return Err(map_file_io(error)),
    };
    let mut buffer = [0u8; 16 * 1024];
    let copied = loop {
        match source.read(&mut buffer) {
            Ok(0) => break destination.sync_all(),
            Ok(read) => {
                if let Err(error) = destination.write_all(&buffer[..read]) {
                    break Err(error);
                }
            }
            Err(error) => break Err(error),
        }
    };
    if let Err(error) = copied {
        drop(source);
        drop(destination);
        let _ = crate::win_file_identity::unix_unlink_at(dir, target);
        return Err(map_file_io(error));
    }
    drop(source);
    drop(destination);
    crate::win_file_identity::unix_unlink_at(dir, temp).map_err(map_file_io)?;
    Ok(())
}

/// Unix 无硬链接时的移动回退：排他复制到目标后删除源；失败删除目标保留源。
#[cfg(unix)]
fn move_copy_unix(
    source_dir: &File,
    source_name: &str,
    target_dir: &File,
    target_name: &str,
) -> Result<(), SecureFsError> {
    use std::io::Read as _;
    use std::io::Write as _;
    let mut source = crate::win_file_identity::unix_open_read_at(source_dir, source_name)
        .map_err(map_file_io)?;
    let mut destination =
        match crate::win_file_identity::unix_create_new_at(target_dir, target_name) {
            Ok(file) => file,
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                return Err(SecureFsError::AlreadyExists);
            }
            Err(error) => return Err(map_file_io(error)),
        };
    let mut buffer = [0u8; 16 * 1024];
    let copied = loop {
        match source.read(&mut buffer) {
            Ok(0) => break destination.sync_all(),
            Ok(read) => {
                if let Err(error) = destination.write_all(&buffer[..read]) {
                    break Err(error);
                }
            }
            Err(error) => break Err(error),
        }
    };
    if let Err(error) = copied {
        drop(source);
        drop(destination);
        let _ = crate::win_file_identity::unix_unlink_at(target_dir, target_name);
        return Err(map_file_io(error));
    }
    drop(source);
    drop(destination);
    if let Err(error) = crate::win_file_identity::unix_unlink_at(source_dir, source_name) {
        let _ = crate::win_file_identity::unix_unlink_at(target_dir, target_name);
        return Err(map_file_io(error));
    }
    Ok(())
}

/// I/O 错误归类；Unix 的 `ELOOP` 明确归类为链接拒绝。
fn map_io(error: io::Error) -> SecureFsError {
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return SecureFsError::LinkRejected;
    }
    match error.kind() {
        io::ErrorKind::NotFound => SecureFsError::NotFound,
        io::ErrorKind::AlreadyExists => SecureFsError::AlreadyExists,
        io::ErrorKind::InvalidData => SecureFsError::LinkRejected,
        io::ErrorKind::InvalidInput => SecureFsError::PathRejected {
            reason: "path is not a regular file or directory",
        },
        kind => SecureFsError::Io { kind },
    }
}

/// 目录打开错误归类：非目录/链接分开，避免把“是文件”误报成“不存在”。
fn map_dir_io(error: io::Error) -> SecureFsError {
    #[cfg(unix)]
    {
        match error.raw_os_error() {
            Some(libc::ELOOP) => return SecureFsError::LinkRejected,
            Some(libc::ENOTDIR) => return SecureFsError::NotADirectory,
            _ => {}
        }
    }
    match error.kind() {
        io::ErrorKind::InvalidInput => SecureFsError::NotADirectory,
        io::ErrorKind::InvalidData => SecureFsError::LinkRejected,
        _ => map_io(error),
    }
}

/// 文件打开/创建错误归类。
fn map_file_io(error: io::Error) -> SecureFsError {
    #[cfg(unix)]
    {
        match error.raw_os_error() {
            Some(libc::ELOOP) => return SecureFsError::LinkRejected,
            Some(libc::EISDIR) => return SecureFsError::NotAFile,
            _ => {}
        }
    }
    match error.kind() {
        io::ErrorKind::InvalidInput => SecureFsError::NotAFile,
        io::ErrorKind::InvalidData => SecureFsError::LinkRejected,
        _ => map_io(error),
    }
}

/// 身份读取错误归类。
fn map_transfer(error: crate::error::TransferError) -> SecureFsError {
    match error {
        crate::error::TransferError::PathRejected { reason }
            if reason.contains("link") || reason.contains("reparse") =>
        {
            SecureFsError::LinkRejected
        }
        crate::error::TransferError::Io { kind } => SecureFsError::Io { kind },
        crate::error::TransferError::AlreadyExists => SecureFsError::AlreadyExists,
        other => {
            let _ = other;
            SecureFsError::Io {
                kind: io::ErrorKind::InvalidData,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 覆盖提交使用的保留备份可恢复旧内容并在恢复后消失。
    #[test]
    fn backup_entry_and_restore_backup_restore_original() {
        let base = tempfile::Builder::new()
            .prefix("taovm-secure-fs-backup-")
            .tempdir()
            .unwrap();
        let root = base.path().canonicalize().unwrap();
        std::fs::write(root.join("target.txt"), b"old").unwrap();
        let dir = SecureDir::open(&root).unwrap();
        let backup = dir.backup_entry("target.txt").unwrap();
        assert!(backup.starts_with(".taovm-replace-"));
        let (_, identity) = dir.open_file_read("target.txt").unwrap();
        std::fs::write(root.join("replacement.tmp"), b"new").unwrap();
        // 真实提交是原子替换（新 inode），而非原地截断同一 inode。
        dir.commit_replace("replacement.tmp", "target.txt", Some(identity))
            .unwrap();
        dir.restore_backup(&backup, "target.txt").unwrap();
        assert_eq!(std::fs::read(root.join("target.txt")).unwrap(), b"old");
        assert!(!root.join(&backup).exists());
    }

    /// Windows 无硬链接回退在删除临时/源文件前必须释放源句柄，避免共享冲突残留。
    #[cfg(windows)]
    #[test]
    fn windows_copy_fallbacks_release_source_handle_before_cleanup() {
        let base = tempfile::Builder::new()
            .prefix("taovm-secure-fs-win-fallback-")
            .tempdir()
            .unwrap();
        let root = base.path().canonicalize().unwrap();
        let temp = root.join("temp.bin");
        let target = root.join("target.bin");
        std::fs::write(&temp, b"payload").unwrap();
        exclusive_copy_windows(&temp, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"payload");
        assert!(
            !temp.exists(),
            "temporary source must be removed after copy"
        );

        let source = root.join("source.bin");
        let moved = root.join("moved.bin");
        std::fs::write(&source, b"move-me").unwrap();
        let dir = SecureDir::open(&root).unwrap();
        move_copy_windows(&source, &moved, &dir, "source.bin").unwrap();
        assert_eq!(std::fs::read(&moved).unwrap(), b"move-me");
        assert!(
            !source.exists(),
            "source must be removed after move fallback"
        );
    }
}
