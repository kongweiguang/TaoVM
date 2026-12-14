// @author kongweiguang
//! 来宾显式授权的受控根与安全路径解析。
//!
//! 与宿主共享目录不同，这里的根由**来宾本地配置**给出；协议只携带根标识与
//! 相对路径，宿主永远看不到来宾绝对路径。每次访问都打开真实目录句柄并核对
//! 根身份；路径逐段经 `SecureDir` 的子目录句柄打开（Windows 锁住祖先目录、
//! Unix 使用 `openat` + `O_NOFOLLOW`），文件打开后核对句柄身份与硬链接数。
//! 未提交上传/替换使用的保留临时前缀在所有文件操作中拒绝，避免半成品被其他
//! 已配对客户端列举、读取或移走。

use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use taovm_transfer::{
    PathIdentity, RelativePath, SecureDir, SecureFsError, is_link_or_reparse,
    reject_hard_linked_file,
};

use crate::error::FileError;
#[cfg(test)]
use crate::error::codes;

/// 未提交上传临时文件前缀；所有协议路径都拒绝该前缀。
pub(crate) const TEMP_UPLOAD_PREFIX: &str = ".taovm-upload-";
/// 覆盖替换备份前缀；同样不向协议暴露。
pub(crate) const TEMP_REPLACE_PREFIX: &str = ".taovm-replace-";

/// 根授权级别。默认只读；写权限必须在来宾配置里显式选择。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRootAccess {
    /// 只允许列举与读取。
    #[default]
    ReadOnly,
    /// 允许列举、读取、写入/上传与移动。
    ReadWrite,
}

impl FileRootAccess {
    /// 是否允许读取/列举。
    pub fn allows_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }

    /// 是否允许写入、上传与移动。
    pub fn allows_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// 校验根标识形状。根标识是协议字段和错误/诊断里的短名称，不允许路径片段。
pub fn validate_root_id(id: &str) -> Result<(), FileError> {
    let valid = !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if !valid {
        return Err(FileError::InvalidRequest {
            reason: "root id must be 1..=32 ASCII letters, digits, '_' or '-'",
        });
    }
    Ok(())
}

/// 来宾已显式授权的目录根。
///
/// `canonical` 只在来宾本地使用，不进入协议与错误文本；每次打开都核对真实
/// 目录身份，同名目录替换成链接或另一个目录时后续访问拒绝。
#[derive(Clone, PartialEq, Eq)]
pub struct GuestFileRoot {
    id: String,
    canonical: PathBuf,
    identity: PathIdentity,
    access: FileRootAccess,
}

impl fmt::Debug for GuestFileRoot {
    /// 只展示根标识、权限与身份短标签，避免路径进入日志。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GuestFileRoot")
            .field("id", &self.id)
            .field("access", &self.access)
            .field("identity", &self.identity.label())
            .field("path", &"«redacted»")
            .finish()
    }
}

impl GuestFileRoot {
    /// 校验并登记一个来宾显式授权的目录。
    ///
    /// 先拒绝链接/重解析点再规范化，并绑定真实目录的卷/文件标识与创建时间；
    /// 根被替换成同名链接或另一个目录时，后续访问会因身份不符而拒绝。
    pub fn authorize(
        id: impl Into<String>,
        path: impl AsRef<Path>,
        access: FileRootAccess,
    ) -> Result<Self, FileError> {
        let id = id.into();
        validate_root_id(&id)?;
        let path = path.as_ref();
        let metadata = std::fs::symlink_metadata(path).map_err(io_error)?;
        if is_link_or_reparse(&metadata) {
            return Err(FileError::PathRejected {
                reason: "authorized root must not be a link or reparse point",
            });
        }
        if !metadata.is_dir() {
            return Err(FileError::NotADirectory);
        }
        let canonical = std::fs::canonicalize(path).map_err(io_error)?;
        let canonical_metadata = std::fs::symlink_metadata(&canonical).map_err(io_error)?;
        if is_link_or_reparse(&canonical_metadata) || !canonical_metadata.is_dir() {
            return Err(FileError::PathRejected {
                reason: "canonical root must be a real directory",
            });
        }
        let dir = SecureDir::open(&canonical).map_err(root_secure_error)?;
        let identity = dir.identity().map_err(root_secure_error)?;
        Ok(Self {
            id,
            canonical,
            identity,
            access,
        })
    }

    /// 根标识。
    pub fn id(&self) -> &str {
        &self.id
    }

    /// 授权级别。
    pub fn access(&self) -> FileRootAccess {
        self.access
    }

    /// 打开已授权根的新句柄并核对目录身份。
    ///
    /// 每次操作都重新打开并比对身份，而不是长期持有旧句柄：目录被删除、
    /// 替换成链接或换成另一个同名目录时立即拒绝。
    pub(crate) fn open_dir(&self) -> Result<SecureDir, FileError> {
        let dir = SecureDir::open(&self.canonical).map_err(root_secure_error)?;
        let identity = dir.identity().map_err(root_secure_error)?;
        if identity != self.identity {
            return Err(FileError::RootDenied {
                reason: "authorized root identity changed",
            });
        }
        Ok(dir)
    }

    /// 访问前后复核根仍是同一个真实目录。
    pub fn verify(&self) -> Result<(), FileError> {
        self.open_dir().map(|_| ())
    }
}

/// 来宾侧授权根集合；重复或非法标识在启动时就拒绝。
pub fn validate_root_set(roots: &[GuestFileRoot]) -> Result<(), FileError> {
    for (index, root) in roots.iter().enumerate() {
        validate_root_id(root.id())?;
        if roots[..index].iter().any(|other| other.id() == root.id()) {
            return Err(FileError::InvalidRequest {
                reason: "duplicate guest file root id",
            });
        }
    }
    Ok(())
}

/// 把 I/O 错误压缩为稳定码，不保留含路径的底层文本。
pub(crate) fn io_error(_error: std::io::Error) -> FileError {
    FileError::Io {
        reason: "filesystem operation failed",
    }
}

/// 把传输层路径错误的稳定原因映射为文件规则码。
fn path_error(error: taovm_transfer::TransferError) -> FileError {
    crate::error::path_error(error)
}

/// 将硬链接拒绝错误映射为独立原因码，便于调用方区分“链接”与“权限”。
pub(crate) fn hard_link_error(error: taovm_transfer::TransferError) -> FileError {
    match error {
        taovm_transfer::TransferError::PathRejected { reason }
            if reason.contains("hard-linked") =>
        {
            FileError::HardLinkRejected
        }
        other => path_error(other),
    }
}

/// 根打开失败的映射：所有失败都收敛为授权根不可用，不泄露本地路径。
fn root_secure_error(error: SecureFsError) -> FileError {
    match error {
        SecureFsError::NotFound => FileError::RootDenied {
            reason: "authorized root is missing",
        },
        SecureFsError::LinkRejected => FileError::RootDenied {
            reason: "authorized root became a link or reparse point",
        },
        SecureFsError::NotADirectory | SecureFsError::NotAFile => FileError::RootDenied {
            reason: "authorized root is not a directory",
        },
        SecureFsError::IdentityChanged => FileError::RootDenied {
            reason: "authorized root identity changed",
        },
        SecureFsError::PathRejected { .. } | SecureFsError::AlreadyExists => {
            FileError::RootDenied {
                reason: "authorized root is not usable",
            }
        }
        SecureFsError::Io { .. } => FileError::RootDenied {
            reason: "authorized root identity is unavailable",
        },
    }
}

/// 普通文件/目录句柄错误映射。
pub(crate) fn secure_error(error: SecureFsError) -> FileError {
    match error {
        SecureFsError::NotFound => FileError::NotFound,
        SecureFsError::NotAFile => FileError::NotAFile,
        SecureFsError::NotADirectory => FileError::NotADirectory,
        SecureFsError::LinkRejected => FileError::LinkRejected,
        SecureFsError::AlreadyExists => FileError::AlreadyExists,
        SecureFsError::IdentityChanged => FileError::IdentityChanged,
        SecureFsError::PathRejected { reason } => FileError::PathRejected { reason },
        SecureFsError::Io { .. } => FileError::Io {
            reason: "filesystem operation failed",
        },
    }
}

/// 判断单段名称是否属于未提交临时/备份保留前缀。
///
/// 大小写按 ASCII 归一化比较：macOS/Windows 常见大小写不敏感卷会把
/// `.TAOVM-UPLOAD-…` 解析到同一临时文件；Windows 的 8.3 短名别名
/// （如 `TAOVM-~1.TMP`）也保守拒绝，不能借别名绕过临时文件隔离。
pub(crate) fn is_reserved_component(component: &str) -> bool {
    let lowered = component.to_ascii_lowercase();
    lowered.starts_with(TEMP_UPLOAD_PREFIX)
        || lowered.starts_with(TEMP_REPLACE_PREFIX)
        || (lowered.starts_with("taovm") && lowered.contains('~'))
}

/// 校验协议相对路径不含保留临时前缀，并拆成父目录组件与最终名称。
///
/// 所有文件操作（列举/读取/写入/上传/移动/删除外部路径）共用这一道检查：
/// 临时文件只属于创建它的上传会话，其他调用方不能借普通文件操作绕开归属、
/// 摘要校验或 `finish` 提交。
pub(crate) fn split_file_relative(relative: &RelativePath) -> Result<(Vec<&str>, &str), FileError> {
    let components: Vec<&str> = relative.components().collect();
    if components
        .iter()
        .any(|component| is_reserved_component(component))
    {
        return Err(FileError::PathRejected {
            reason: "reserved temporary name is not accessible",
        });
    }
    let Some((last, parents)) = components.split_last() else {
        return Err(FileError::InvalidRequest {
            reason: "path must not be empty",
        });
    };
    Ok((parents.to_vec(), last))
}

/// 校验目录相对路径不含保留前缀，并返回组件列表。
pub(crate) fn directory_components(relative: &RelativePath) -> Result<Vec<&str>, FileError> {
    let components: Vec<&str> = relative.components().collect();
    if components
        .iter()
        .any(|component| is_reserved_component(component))
    {
        return Err(FileError::PathRejected {
            reason: "reserved temporary name is not accessible",
        });
    }
    Ok(components)
}

/// 在已授权根内逐段打开父目录并返回（父目录句柄、身份、最终单段名称）。
pub(crate) fn open_parent_dir(
    root: &GuestFileRoot,
    relative: &RelativePath,
) -> Result<(SecureDir, PathIdentity, String), FileError> {
    let (parents, last) = split_file_relative(relative)?;
    let mut dir = root.open_dir()?;
    for component in parents {
        dir = dir.open_subdir(component).map_err(secure_error)?;
    }
    let identity = dir.identity().map_err(secure_error)?;
    Ok((dir, identity, last.to_owned()))
}

/// 在已授权根内逐段打开一个真实目录；`None` 表示根本身。
pub(crate) fn open_directory(
    root: &GuestFileRoot,
    relative: Option<&RelativePath>,
) -> Result<(SecureDir, PathIdentity), FileError> {
    let mut dir = root.open_dir()?;
    if let Some(relative) = relative {
        for component in directory_components(relative)? {
            dir = dir.open_subdir(component).map_err(secure_error)?;
        }
    }
    let identity = dir.identity().map_err(secure_error)?;
    Ok((dir, identity))
}

/// 在父目录句柄内打开已存在普通文件，核对句柄身份与硬链接数。
pub(crate) fn open_checked_file_in(
    dir: &SecureDir,
    name: &str,
) -> Result<(File, PathIdentity), FileError> {
    let (file, identity) = dir.open_file_read(name).map_err(secure_error)?;
    reject_hard_linked_file(&file).map_err(hard_link_error)?;
    Ok((file, identity))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn temp_root() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("taovm-guest-files-root-")
            .tempdir()
            .unwrap()
    }

    /// 根必须是显式真实目录；非法标识与文件路径在授权阶段就拒绝。
    #[test]
    fn root_authorization_rejects_invalid_shape_and_links() {
        let base = temp_root();
        let dir = base.path().join("root");
        std::fs::create_dir(&dir).unwrap();
        assert!(GuestFileRoot::authorize("workspace", &dir, FileRootAccess::ReadOnly).is_ok());
        assert!(GuestFileRoot::authorize("bad/id", &dir, FileRootAccess::ReadOnly).is_err());
        assert!(GuestFileRoot::authorize("", &dir, FileRootAccess::ReadOnly).is_err());
        let file = base.path().join("plain.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(
            GuestFileRoot::authorize("file", &file, FileRootAccess::ReadOnly).is_err(),
            "file cannot be an authorized root"
        );
        let link = base.path().join("link");
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_dir(&dir, &link);
        #[cfg(not(windows))]
        let created = std::os::unix::fs::symlink(&dir, &link);
        if created.is_ok() {
            assert!(
                GuestFileRoot::authorize("link", &link, FileRootAccess::ReadOnly).is_err(),
                "link root must be rejected"
            );
        }
    }

    /// 授权根被替换成同名目录后身份校验失败；访问必须拒绝。
    #[test]
    fn root_replacement_is_detected() {
        let base = temp_root();
        let dir = base.path().join("root");
        std::fs::create_dir(&dir).unwrap();
        let root = GuestFileRoot::authorize("r", &dir, FileRootAccess::ReadOnly).unwrap();
        root.verify().unwrap();
        let moved = base.path().join("old");
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(root.verify().unwrap_err().code(), codes::ROOT_DENIED);
    }

    /// 路径越界与点段在类型层拒绝，绝对路径与反斜杠不能成为相对路径。
    #[test]
    fn traversal_shapes_are_rejected() {
        for value in ["../x", "a/../../x", "/etc/passwd", "..\\x", "a//b", "CON"] {
            assert!(RelativePath::parse(value).is_err(), "{value}");
        }
    }

    /// 保留临时前缀在所有公开路径中被拒绝，并覆盖大小写/8.3 别名形状。
    #[test]
    fn reserved_temp_prefix_is_rejected() {
        for value in [
            ".taovm-upload-x/y",
            "dir/.taovm-replace-x.bak",
            "dir/.TAOVM-UPLOAD-X.TMP",
            "dir/.TaOvM-RePlAcE-x.BAK",
            "dir/TAOVM-~1.TMP",
        ] {
            let relative = RelativePath::parse(value).unwrap();
            assert!(
                split_file_relative(&relative).is_err(),
                "reserved alias must be rejected: {value}"
            );
        }
        let relative = RelativePath::parse("dir/ok.txt").unwrap();
        assert!(split_file_relative(&relative).is_ok());
    }
}
