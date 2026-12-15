// @author kongweiguang
//! 相对路径解析与链接拒绝。
//!
//! 通道只传相对路径，绝对路径、盘符、UNC、`..` 与反斜杠一律在类型层拒绝。
//! 解析时从已批准的挂载根逐段 `symlink_metadata`，任何符号链接、目录联接或
//! Windows 重解析点都拒绝；最终目标必须是普通文件。
//!
//! 限制：检查与打开之间仍存在 TOCTOU 窗口。真正消除它需要 `openat` /
//! `O_NOFOLLOW` 或平台 no-reparse 句柄；本阶段用“提交前再次解析 + 排他创建”
//! 把覆盖风险降到可测范围，平台级加固列入后续集成。

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::TransferError;

/// 路径总字节上限；避免超长路径在某些文件系统上被截断。
const MAX_PATH_BYTES: usize = 4096;
/// 单个名称字节上限。
const MAX_COMPONENT_BYTES: usize = 255;

/// 经过校验的相对路径，使用 `/` 分隔。
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RelativePath(String);

impl RelativePath {
    /// 解析并规范化为 `/` 分隔。
    ///
    /// 反斜杠直接拒绝而不当作分隔符：同一份协议在不同宿主上不能有两种
    /// 路径解释，否则 Windows 与 macOS 的越界判断会不一致。
    pub fn parse(value: &str) -> Result<Self, TransferError> {
        if value.is_empty() {
            return Err(TransferError::PathRejected {
                reason: "path must not be empty",
            });
        }
        if value.len() > MAX_PATH_BYTES {
            return Err(TransferError::PathRejected {
                reason: "path is too long",
            });
        }
        if value.starts_with('/') || value.starts_with('\\') {
            return Err(TransferError::PathRejected {
                reason: "absolute paths are not allowed",
            });
        }
        if value.contains('\\') {
            return Err(TransferError::PathRejected {
                reason: "backslash separators are not allowed",
            });
        }
        let mut normalized = String::with_capacity(value.len());
        for (index, component) in value.split('/').enumerate() {
            validate_component(component)?;
            if index > 0 {
                normalized.push('/');
            }
            normalized.push_str(component);
        }
        Ok(Self(normalized))
    }

    /// 读取规范化后的字符串。
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 逐段迭代，调用方不需要再做字符串切分。
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }
}

impl TryFrom<String> for RelativePath {
    type Error = TransferError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<RelativePath> for String {
    fn from(value: RelativePath) -> Self {
        value.0
    }
}

impl std::fmt::Display for RelativePath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::fmt::Debug for RelativePath {
    /// 保持可读，但文档要求日志不得直接输出用户路径。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "RelativePath({})", self.0)
    }
}

/// 单段文件名。
///
/// 用于剪贴板附件展示名和传输名；只允许一个路径段，防止通过名称夹带目录。
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FileName(String);

impl FileName {
    /// 解析单个文件名并拒绝路径分隔符与平台保留名。
    pub fn parse(value: &str) -> Result<Self, TransferError> {
        validate_component(value)?;
        if value.contains('/') || value.contains('\\') {
            return Err(TransferError::PathRejected {
                reason: "file name must be a single component",
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// 读取名称。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for FileName {
    type Error = TransferError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<FileName> for String {
    fn from(value: FileName) -> Self {
        value.0
    }
}

impl std::fmt::Display for FileName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::fmt::Debug for FileName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "FileName({})", self.0)
    }
}

/// 校验单段名称。
///
/// 规则同时覆盖 Windows 与 macOS 的限制：禁止控制字符、`: * ? " < > |`、
/// 结尾点/空格和 Windows 设备名。这样同一份传输在两个方向都不会因为文件系统
/// 语义差异落到意外位置。
pub(crate) fn validate_component(component: &str) -> Result<(), TransferError> {
    if component.is_empty() {
        return Err(TransferError::PathRejected {
            reason: "empty path component",
        });
    }
    if component == "." || component == ".." {
        return Err(TransferError::PathRejected {
            reason: "dot components are not allowed",
        });
    }
    if component.len() > MAX_COMPONENT_BYTES {
        return Err(TransferError::PathRejected {
            reason: "path component is too long",
        });
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(TransferError::PathRejected {
            reason: "path component ends with a dot or space",
        });
    }
    for character in component.chars() {
        if character.is_control()
            || matches!(
                character,
                ':' | '*' | '?' | '"' | '<' | '>' | '|' | '/' | '\\'
            )
        {
            return Err(TransferError::PathRejected {
                reason: "path component contains a forbidden character",
            });
        }
    }
    if is_windows_reserved(component) {
        return Err(TransferError::PathRejected {
            reason: "path component is a reserved device name",
        });
    }
    Ok(())
}

/// 判断 Windows 保留设备名；带扩展名的形式也拒绝。
fn is_windows_reserved(name: &str) -> bool {
    let stem = match name.split_once('.') {
        Some((stem, _)) => stem,
        None => name,
    };
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// 解析模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolveMode {
    /// 目标必须已存在且是普通文件。
    Existing,
    /// 目标必须不存在；父级必须已存在且不是链接。
    Create,
}

/// 文件系统对象身份：卷/设备号 + 文件索引/inode。
///
/// 授权与访问都绑定这组值，而不是路径字符串。目录被重命名、替换成同名目录
/// 或换成链接时，身份会变化，旧授权因此失效；路径只作为本地定位信息，不进入
/// 通道。Windows 上卷序列号与文件索引来自打开前的元数据；调用方在真正使用
/// 句柄前还要复核一次。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathIdentity {
    /// 卷序列号（Windows）或设备号（Unix）。
    pub volume: u64,
    /// 文件索引（Windows）或 inode（Unix）。
    pub file: u64,
    /// 创建时间（Windows FILETIME/Unix 纳秒）；防止文件索引被立即复用。
    ///
    /// 旧记录没有该字段时按 0 读取；当前平台无法提供创建时间时也是 0，
    /// 此时仍以卷/索引为主，且不会把“未知”伪装成已知。
    #[serde(default)]
    pub created: u64,
}

impl PathIdentity {
    /// 打开路径本身并读取身份；不跟随符号链接/重解析点。
    ///
    /// 为什么 Windows 走句柄而不是 `symlink_metadata`：std 的稳定 API 不提供
    /// 卷序列号与文件索引，而路径比较无法识别“同名但已被替换的目录”。
    /// 平台没有稳定身份时返回拒绝，而不是退回路径比较。
    pub fn of_path(path: &Path) -> Result<Self, TransferError> {
        #[cfg(windows)]
        {
            let file = crate::win_file_identity::open_no_follow(path).map_err(TransferError::io)?;
            Self::of_file(&file)
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::symlink_metadata(path).map_err(TransferError::io)?;
            Self {
                volume: metadata.dev(),
                file: metadata.ino(),
                created: unix_created(&metadata),
            }
            .ensure_usable()
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = path;
            Err(TransferError::PathRejected {
                reason: "filesystem identity is unavailable",
            })
        }
    }

    /// 从已打开句柄读取身份；打开后的文件不会因路径替换而变成另一个对象。
    pub fn of_file(file: &std::fs::File) -> Result<Self, TransferError> {
        #[cfg(windows)]
        {
            let info =
                crate::win_file_identity::file_information(file).map_err(TransferError::io)?;
            if info.reparse {
                return Err(TransferError::PathRejected {
                    reason: "symbolic link or reparse point is not allowed",
                });
            }
            Self {
                volume: info.volume,
                file: info.file,
                created: info.created,
            }
            .ensure_usable()
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.metadata().map_err(TransferError::io)?;
            Self {
                volume: metadata.dev(),
                file: metadata.ino(),
                created: unix_created(&metadata),
            }
            .ensure_usable()
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = file;
            Err(TransferError::PathRejected {
                reason: "filesystem identity is unavailable",
            })
        }
    }

    /// 拒绝全零身份：部分网络盘/虚拟盘会返回 0/0，此时卷/索引比较会把
    /// 两个不同目录误认为同一个。平台不能提供稳定身份时必须 fail closed。
    fn ensure_usable(self) -> Result<Self, TransferError> {
        if self.volume == 0 && self.file == 0 {
            return Err(TransferError::PathRejected {
                reason: "filesystem identity is unavailable",
            });
        }
        Ok(self)
    }

    /// 供界面/诊断展示的短标签；不包含宿主路径。
    pub fn label(self) -> String {
        format!("{:x}:{:x}", self.volume, self.file)
    }
}

/// 解析结果。
#[derive(Debug)]
pub(crate) enum ResolvedPath {
    /// 已存在的普通文件及其核对时的身份。
    Existing(PathBuf, PathIdentity),
    /// 不存在、可以排他创建的目标。
    Missing(PathBuf),
}

/// 在挂载根内逐段解析相对路径。
///
/// 每一段都重新读取元数据，不依赖 `canonicalize`：后者会跟随链接，正是本模块
/// 要拒绝的行为。目标已存在时 `Create` 返回 [`TransferError::AlreadyExists`]，
/// 调用方因此不会误覆盖同名文件。
pub(crate) fn resolve_within(
    root: &Path,
    relative: &RelativePath,
    mode: ResolveMode,
) -> Result<ResolvedPath, TransferError> {
    // 挂载根可能在批准后被替换成链接/目录联接；每次解析都重新确认它仍是
    // 真实目录，否则“从根开始逐段检查”会直接跟随被替换的根。
    let root_metadata = std::fs::symlink_metadata(root).map_err(TransferError::io)?;
    if is_link_or_reparse(&root_metadata) || !root_metadata.is_dir() {
        return Err(TransferError::PathRejected {
            reason: "mount root is no longer a real directory",
        });
    }
    let components: Vec<&str> = relative.components().collect();
    let mut current = root.to_path_buf();
    for (index, component) in components.iter().enumerate() {
        let is_last = index + 1 == components.len();
        current.push(*component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if is_link_or_reparse(&metadata) {
                    return Err(TransferError::PathRejected {
                        reason: "symbolic link or reparse point is not allowed",
                    });
                }
                if !is_last && !metadata.is_dir() {
                    return Err(TransferError::PathRejected {
                        reason: "path component is not a directory",
                    });
                }
                if is_last {
                    if metadata.is_dir() {
                        return Err(TransferError::PathRejected {
                            reason: "target is a directory",
                        });
                    }
                    if mode == ResolveMode::Create {
                        return Err(TransferError::AlreadyExists);
                    }
                    if !metadata.is_file() {
                        return Err(TransferError::PathRejected {
                            reason: "target is not a regular file",
                        });
                    }
                    let identity = PathIdentity::of_path(&current)?;
                    return Ok(ResolvedPath::Existing(current, identity));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if is_last && mode == ResolveMode::Create {
                    return Ok(ResolvedPath::Missing(current));
                }
                return Err(TransferError::PathRejected {
                    reason: "path component is missing",
                });
            }
            Err(error) => return Err(TransferError::io(error)),
        }
    }
    // 类型层已拒绝空路径，这里只作为防御分支。
    Err(TransferError::PathRejected {
        reason: "path must not be empty",
    })
}

/// 在挂载根内解析一个目录，并返回其身份。
///
/// `None` 表示挂载根本身。逐段拒绝链接/重解析点，最后一段必须是真实目录；
/// 调用方在读取目录前后各核对一次根身份，避免目录被整体替换后继续列出
/// 另一个目录。
pub(crate) fn resolve_directory_within(
    root: &Path,
    relative: Option<&RelativePath>,
) -> Result<(PathBuf, PathIdentity), TransferError> {
    let root_metadata = std::fs::symlink_metadata(root).map_err(TransferError::io)?;
    if is_link_or_reparse(&root_metadata) || !root_metadata.is_dir() {
        return Err(TransferError::PathRejected {
            reason: "mount root is no longer a real directory",
        });
    }
    let mut current = root.to_path_buf();
    if let Some(relative) = relative {
        for component in relative.components() {
            current.push(component);
            let metadata = std::fs::symlink_metadata(&current).map_err(TransferError::io)?;
            if is_link_or_reparse(&metadata) {
                return Err(TransferError::PathRejected {
                    reason: "symbolic link or reparse point is not allowed",
                });
            }
            if !metadata.is_dir() {
                return Err(TransferError::PathRejected {
                    reason: "path component is not a directory",
                });
            }
        }
    }
    let metadata = std::fs::symlink_metadata(&current).map_err(TransferError::io)?;
    if is_link_or_reparse(&metadata) || !metadata.is_dir() {
        return Err(TransferError::PathRejected {
            reason: "target is not a real directory",
        });
    }
    let identity = PathIdentity::of_path(&current)?;
    Ok((current, identity))
}

/// 复核目录身份；列出/读取共享目录前后都调用。
pub(crate) fn verify_directory_identity(
    path: &Path,
    expected: PathIdentity,
) -> Result<(), TransferError> {
    let metadata = std::fs::symlink_metadata(path).map_err(TransferError::io)?;
    if is_link_or_reparse(&metadata) || !metadata.is_dir() {
        return Err(TransferError::PathRejected {
            reason: "shared directory is no longer a real directory",
        });
    }
    if PathIdentity::of_path(path)? != expected {
        return Err(TransferError::PathRejected {
            reason: "shared directory identity changed",
        });
    }
    Ok(())
}

/// 判断普通文件是否有多个硬链接。
///
/// 共享目录内出现硬链接时，路径检查无法证明目标文件没有同时出现在目录外；
/// 因此对文件访问采取保守拒绝。目录的连接数包含子目录，不能用于同样判断。
pub fn reject_hard_linked_file(file: &std::fs::File) -> Result<(), TransferError> {
    #[cfg(windows)]
    {
        let info = crate::win_file_identity::file_information(file).map_err(TransferError::io)?;
        if info.links > 1 {
            return Err(TransferError::PathRejected {
                reason: "hard-linked file is not allowed",
            });
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata().map_err(TransferError::io)?;
        if metadata.nlink() > 1 {
            return Err(TransferError::PathRejected {
                reason: "hard-linked file is not allowed",
            });
        }
    }
    Ok(())
}

/// Unix 创建时间（若平台支持）以纳秒表示；不支持时为 0。
#[cfg(unix)]
fn unix_created(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .created()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// 校验一个绝对目录路径的整条祖先链：任何一段都不能是符号链接、Windows
/// junction 或其它重解析点，每一段都必须是真实目录。
///
/// 为什么不能只检查末级：`/link_parent/download` 或 `C:\junction_parent\download`
/// 的末级是真实目录，但中间段会把挂载绑定到预期根之外的目录。这里从文件系统
/// 根开始逐段 `symlink_metadata`，在规范化之前就拒绝祖先链接。
/// 把绝对路径按组件重新拼成无尾部 `/`、无 `.` 的规范形态。
///
/// 为什么不能直接用原 path 的 `ancestors()`：POSIX 上 `symlink_metadata("/a/link/")`
/// 与 `"/a/link/."` 会跟随末级符号链接并返回目标元数据，导致末级/祖先检查
/// 看不到 link。组件重建会丢弃尾部分隔符与 `.`，并且显式拒绝 `..` 与相对路径。
fn lexical_absolute_components(path: &Path) -> Result<PathBuf, TransferError> {
    if !path.is_absolute() {
        return Err(TransferError::PathRejected {
            reason: "path must be absolute",
        });
    }
    let mut normalized = PathBuf::new();
    let mut has_root = false;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => {
                normalized.push(component.as_os_str());
                has_root = true;
            }
            Component::Normal(part) => normalized.push(part),
            Component::CurDir | Component::ParentDir => {
                return Err(TransferError::PathRejected {
                    reason: "dot components are not allowed in mount roots",
                });
            }
        }
    }
    if !has_root {
        return Err(TransferError::PathRejected {
            reason: "path must be absolute",
        });
    }
    Ok(normalized)
}

/// macOS 只允许穿过固定的系统根别名（`/var`、`/tmp`、`/etc` -> `private/*`）。
///
/// 其它平台一律返回 false；即使 macOS 也必须核对链接目标恰为对应
/// `private/...`，不能把任意用户符号链接当成系统别名放过。
#[cfg(target_os = "macos")]
fn is_allowed_system_alias(path: &Path) -> bool {
    let expected = match path.to_str() {
        Some("/var") => Path::new("private/var"),
        Some("/tmp") => Path::new("private/tmp"),
        Some("/etc") => Path::new("private/etc"),
        _ => return false,
    };
    std::fs::read_link(path).is_ok_and(|target| target == expected)
}

#[cfg(not(target_os = "macos"))]
fn is_allowed_system_alias(_path: &Path) -> bool {
    false
}

/// 校验一个绝对目录路径的整条祖先链：除 macOS 固定系统别名外，任何一段都不能是
/// 符号链接、Windows junction 或其它重解析点，每一段都必须是真实目录。
///
/// 组件先做词法规范化，避免尾部 `/` 或 `/.` 让 POSIX `symlink_metadata` 跟随
/// 末级链接；然后再从根到末级逐段检查。
pub fn validate_real_directory_chain(path: &Path) -> Result<(), TransferError> {
    let normalized = lexical_absolute_components(path)?;
    let mut ancestors: Vec<&Path> = normalized.ancestors().collect();
    ancestors.reverse();
    for component in ancestors {
        if component.parent().is_none() {
            // 文件系统根（Unix 的 `/`、Windows 的 `C:\` 或 UNC 根）本身没有
            // 可替换的父目录，跳过；其余每一段都必须存在且是非链接目录。
            continue;
        }
        let metadata = std::fs::symlink_metadata(component).map_err(TransferError::io)?;
        if is_link_or_reparse(&metadata) {
            if is_allowed_system_alias(component) {
                continue;
            }
            return Err(TransferError::PathRejected {
                reason: "path contains a symbolic link or reparse point",
            });
        }
        if !metadata.is_dir() {
            return Err(TransferError::PathRejected {
                reason: "path component is not a directory",
            });
        }
    }
    Ok(())
}

/// 校验并规范化一个用户批准的目录。
///
/// 先拒绝末级链接与整条祖先链中的链接/重解析点，再规范化，保证批准的对象
/// 就是最终目录；随后再次确认规范化结果是真实目录。挂载根不跟随重解析点，
/// 和子路径规则保持一致。
pub(crate) fn canonical_directory(path: &Path) -> Result<PathBuf, TransferError> {
    let metadata = std::fs::symlink_metadata(path).map_err(TransferError::io)?;
    if is_link_or_reparse(&metadata) {
        return Err(TransferError::PathRejected {
            reason: "mount root is a link or reparse point",
        });
    }
    if !metadata.is_dir() {
        return Err(TransferError::PathRejected {
            reason: "mount root is not a directory",
        });
    }
    validate_real_directory_chain(path)?;
    let canonical = std::fs::canonicalize(path).map_err(TransferError::io)?;
    let canonical_metadata = std::fs::symlink_metadata(&canonical).map_err(TransferError::io)?;
    if !canonical_metadata.is_dir() {
        return Err(TransferError::PathRejected {
            reason: "canonical mount root is not a directory",
        });
    }
    Ok(canonical)
}

/// 删除目录树，但绝不跟随链接/重解析点。
///
/// 清理路径来自会话暂存区；本地攻击者可能把其中的子目录替换成目录联接。
/// 这里逐项读取元数据，遇到链接直接跳过，只删除真实文件和目录，避免递归
/// 删除到用户目录。返回删除的普通文件数量；目录只作为清理容器删除。
pub(crate) fn remove_tree_safely(path: &Path, root: &Path) -> usize {
    if !path.starts_with(root) {
        return 0;
    }
    remove_tree_inner(path)
}

/// 递归删除的真实实现；链接与重解析点在入口处被跳过。
fn remove_tree_inner(path: &Path) -> usize {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if is_link_or_reparse(&metadata) {
        return 0;
    }
    if metadata.is_dir() {
        let mut removed: usize = 0;
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                removed = removed.saturating_add(remove_tree_inner(&entry.path()));
            }
        }
        // 目录只作为清理容器删除，不计入“移除的暂存文件”数量。
        let _ = std::fs::remove_dir(path);
        return removed;
    }
    if metadata.is_file() && std::fs::remove_file(path).is_ok() {
        return 1;
    }
    0
}

/// 判断元数据是否指向符号链接或 Windows 重解析点。
///
/// Windows 上目录联接的 `FileType::is_symlink` 不一定为真，因此还要检查
/// `FILE_ATTRIBUTE_REPARSE_POINT`；两者任一命中都拒绝。
pub fn is_link_or_reparse(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 越界、盘符、反斜杠和保留名都必须在类型层拒绝。
    #[test]
    fn malicious_paths_are_rejected() {
        for value in [
            "",
            "../secret",
            "a/../../secret",
            "/etc/passwd",
            "C:/Windows",
            "..\\secret",
            "a//b",
            "CON",
            "report.txt:stream",
            "trailing.",
            "trailing ",
        ] {
            assert!(
                RelativePath::parse(value).is_err(),
                "expected rejection for {value:?}"
            );
        }
        assert!(RelativePath::parse("收件/报告 2026.txt").is_ok());
    }

    /// 解析结果不应留下多余分隔符，中文与 emoji 名称必须原样保留。
    #[test]
    fn valid_names_roundtrip() {
        let path = RelativePath::parse("文档/说明 🚀.txt").unwrap();
        assert_eq!(path.as_str(), "文档/说明 🚀.txt");
        assert_eq!(path.components().count(), 2);
        assert_eq!(
            FileName::parse("表情 😀.txt").unwrap().as_str(),
            "表情 😀.txt"
        );
        assert!(FileName::parse("a/b").is_err());
    }

    /// 真实目录中逐段解析：已存在文件可读，缺失目标只在创建模式返回 Missing，
    /// 中途缺失与目标是目录都必须拒绝。
    #[test]
    fn resolve_within_real_directory() {
        let base = tempfile::Builder::new()
            .prefix("taovm-path-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        std::fs::create_dir(base.path().join("dir")).unwrap();
        std::fs::write(base.path().join("dir/file.txt"), b"hello").unwrap();
        let existing = RelativePath::parse("dir/file.txt").unwrap();
        assert!(matches!(
            resolve_within(base.path(), &existing, ResolveMode::Existing).unwrap(),
            ResolvedPath::Existing(_, _)
        ));
        let missing = RelativePath::parse("dir/new.txt").unwrap();
        assert!(matches!(
            resolve_within(base.path(), &missing, ResolveMode::Create).unwrap(),
            ResolvedPath::Missing(_)
        ));
        assert!(matches!(
            resolve_within(base.path(), &existing, ResolveMode::Create),
            Err(TransferError::AlreadyExists)
        ));
        let directory = RelativePath::parse("dir").unwrap();
        assert!(resolve_within(base.path(), &directory, ResolveMode::Existing).is_err());
    }

    /// 清理只删除真实文件与目录；链接夹具可用时不得跟随到外部目标。
    #[test]
    fn safe_cleanup_skips_links() {
        let base = tempfile::Builder::new()
            .prefix("taovm-clean-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let root = base.path().join("staging");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("file.txt"), b"x").unwrap();
        std::fs::create_dir(root.join("nested")).unwrap();
        std::fs::write(root.join("nested/child.txt"), b"y").unwrap();
        assert!(remove_tree_safely(&root, base.path()) > 0);
        assert!(!root.exists());
        // 根目录之外的路径一律不处理。
        let outside = base.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        assert_eq!(remove_tree_safely(&outside, &root), 0);
        assert!(outside.exists());

        let guarded = base.path().join("guarded");
        std::fs::create_dir(&guarded).unwrap();
        std::fs::write(guarded.join("keep.txt"), b"keep").unwrap();
        let target = base.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("secret.txt"), b"secret").unwrap();
        let link = guarded.join("link");
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_dir(&target, &link);
        #[cfg(not(windows))]
        let created = std::os::unix::fs::symlink(&target, &link);
        if created.is_ok() {
            assert!(remove_tree_safely(&guarded, &guarded) > 0);
            assert!(
                target.join("secret.txt").exists(),
                "cleanup must not follow links"
            );
        } else {
            eprintln!("symlink fixture unavailable; safe cleanup link assertion skipped");
        }
    }

    /// 链接夹具在无权限环境可能创建失败；失败时测试明确记录并跳过该断言，
    /// 不把“未创建”当成“已拒绝”。判定分支另由 Windows 属性检查覆盖。
    #[test]
    fn symlink_is_rejected_when_fixture_is_available() {
        let base = tempfile::Builder::new()
            .prefix("taovm-link-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        std::fs::create_dir(base.path().join("inside")).unwrap();
        std::fs::write(base.path().join("outside.txt"), b"outside").unwrap();
        let link = base.path().join("inside/link.txt");
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_file(base.path().join("outside.txt"), &link);
        #[cfg(not(windows))]
        let created = std::os::unix::fs::symlink(base.path().join("outside.txt"), &link);
        if created.is_err() {
            eprintln!("symlink fixture unavailable in this environment; OS-level check skipped");
            return;
        }
        let relative = RelativePath::parse("inside/link.txt").unwrap();
        assert!(matches!(
            resolve_within(base.path(), &relative, ResolveMode::Existing),
            Err(TransferError::PathRejected { .. })
        ));
    }
}
