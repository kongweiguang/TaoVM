// @author kongweiguang

//! 受管删除目标树的无跟随扫描、身份清单与句柄级清理。
//!
//! 为什么需要独立于文件传输的通用清理：
//! - 永久删除在数据库行删除后仍需清理隔离目录；任何链接/重解析点或树外硬链接
//!   都必须 fail closed，不能靠“删除前再查一次路径”抵御并发替换。
//! - Windows 上用 no-follow + 不共享 DELETE 的句柄钉住祖先、每个目录和条目，
//!   并在核验时生成根身份与完整条目清单（卷号/文件索引/创建时间/类型/大小）：
//!   后续删除（包括重开恢复）必须匹配同一根身份，且当前条目只能是原清单的
//!   已删除子集，换入真实普通目录、其它机器目录或新增文件都会阻断。
//! - Unix 没有受支持的句柄相对清理实现，永久删除显式拒绝，绝不回退到路径式
//!   递归删除；只读扫描仍用于预检展示/无损操作的门禁判断。

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
#[cfg(any(windows, test))]
use std::path::PathBuf;
use std::{collections::BTreeMap, fmt, fs, io, path::Path};

/// 树扫描/清理失败类别。调用方按类别阻断，不依赖错误文本。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeErrorKind {
    /// 根目录本身是链接/重解析点或不是目录。
    UnsafeRoot,
    /// 树内出现链接、junction 或其它重解析点。
    LinkOrReparse,
    /// 文件仍有指向树外的硬链接（或并发新增了硬链接）。
    HardLink,
    /// 当前条目、根身份或清单与核验时不一致（新增文件、换入目录等）。
    IdentityMismatch,
    /// 当前平台无法证明句柄级清理安全；永久删除必须显式拒绝。
    UnsupportedPlatform,
    /// 读取/删除失败或目录在清理后仍未消失。
    Io,
}

/// 带类别的树错误；调用方应优先按类别分支。
#[derive(Debug)]
pub struct TreeGuardError {
    kind: TreeErrorKind,
    message: String,
}

impl TreeGuardError {
    /// 构造统一错误；消息用于本地诊断。
    fn new(kind: TreeErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// 稳定类别；Manager 把它映射为阻断或存储错误。
    pub fn kind(&self) -> TreeErrorKind {
        self.kind
    }

    /// 面向本机诊断的说明。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// I/O 错误便捷构造。
    fn io(action: &str, path: &Path, error: io::Error) -> Self {
        Self::new(
            TreeErrorKind::Io,
            format!("{action}失败：{error}（{}）", path.display()),
        )
    }
}

impl fmt::Display for TreeGuardError {
    /// 错误统一显示类别与原因，便于测试与本地诊断。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for TreeGuardError {}

/// 只读扫描统计：条目数与普通文件逻辑字节数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeGuardStats {
    pub entry_count: usize,
    pub file_bytes: u64,
}

/// 文件对象稳定身份（卷/设备 + 文件索引/inode + 创建时间）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileIdentity {
    pub volume: u64,
    pub file: u64,
    pub created: u64,
}

/// 核验清单中的一个条目；相对路径统一用 `/` 分隔。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: String,
    pub identity: FileIdentity,
    pub directory: bool,
    pub size: u64,
}

/// 一次核验固定的根身份与完整条目清单。
///
/// 清单 ID/根身份用于确认与恢复时比对，防止扫描后把根或子目录替换成同卷
/// 真实目录、或塞入新文件；`marker_sha256` 绑定归属标记内容。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeManifest {
    pub root: FileIdentity,
    pub entries: Vec<ManifestEntry>,
    pub stats: TreeGuardStats,
    pub marker_sha256: Option<String>,
}

impl TreeManifest {
    /// 以相对路径索引条目，避免删除递归时反复线性查找。路径重复/为空视为
    /// 损坏清单，调用方应 fail closed；该索引只在 Windows 句柄级清理中使用，
    /// Unix 编译不生成无用代码。
    #[cfg(windows)]
    fn lookup(&self) -> Result<BTreeMap<&str, &ManifestEntry>, TreeGuardError> {
        let mut map = BTreeMap::new();
        for entry in &self.entries {
            if entry.path.is_empty() || map.insert(entry.path.as_str(), entry).is_some() {
                return Err(TreeGuardError::new(
                    TreeErrorKind::IdentityMismatch,
                    "核验清单包含空路径或重复路径",
                ));
            }
        }
        Ok(map)
    }
}

/// 树内文件身份映射：`(卷/设备, 文件索引/inode) -> (树内出现次数, 链接数)`。
type LinkCounts = BTreeMap<(u64, u64), (u64, u64)>;

/// 当前平台是否支持经过证明的句柄级目录树清理。只有 Windows 分支实现；
/// Unix 必须显式拒绝永久删除，不能使用路径式删除回退。
pub const fn supports_safe_tree_removal() -> bool {
    cfg!(windows)
}

/// Delete only the exact ordinary file represented by an already-open handle.
/// Opening a separate DELETE-capable handle pins the candidate while identity
/// is compared; marking that handle avoids re-resolving a replaceable pathname.
/// Other platforms fail closed until equivalent handle-based removal exists.
pub fn remove_matching_open_file(path: &Path, expected: &fs::File) -> io::Result<()> {
    #[cfg(windows)]
    {
        use crate::win_file_identity::{
            file_information, mark_handle_for_delete, open_pinned_file_for_delete,
        };
        let candidate = open_pinned_file_for_delete(path)?;
        let actual = file_information(&candidate)?;
        let original = file_information(expected)?;
        if actual.reparse
            || actual.directory
            || actual.links != 1
            || actual.volume != original.volume
            || actual.file != original.file
            || actual.created != original.created
            || actual.size != original.size
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file identity changed before removal",
            ));
        }
        mark_handle_for_delete(&candidate, &actual)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, expected);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "handle-based file removal is unavailable",
        ))
    }
}

/// 判断元数据是否指向链接/重解析点；Windows junction 不会总被 is_symlink 报告。
fn link_like(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 归属标记读取上限；标记只是短 JSON，超限表明现场异常。
const MAX_MARKER_BYTES: usize = 64 * 1024;

/// 计算小文件 SHA-256；只用于归属标记摘要。
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(windows)]
fn file_identity_from_info(
    info: &crate::win_file_identity::WindowsFileInformation,
) -> FileIdentity {
    FileIdentity {
        volume: info.volume,
        file: info.file,
        created: info.created,
    }
}

#[cfg(not(windows))]
fn file_identity_unix(metadata: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt as _;
    let created = metadata
        .created()
        .ok()
        .and_then(|time| {
            time.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|duration| duration.as_nanos().min(u128::from(u64::MAX)) as u64)
        })
        .unwrap_or(0);
    FileIdentity {
        volume: metadata.dev(),
        file: metadata.ino(),
        created,
    }
}

/// 只读扫描整棵树并返回核验清单，不修改任何条目。
pub fn scan_tree_manifest(
    root: &Path,
    marker_name: Option<&str>,
) -> Result<(TreeManifest, Option<Vec<u8>>), TreeGuardError> {
    #[cfg(windows)]
    {
        scan_windows_manifest(root, marker_name)
    }
    #[cfg(not(windows))]
    {
        scan_unix_manifest(root, marker_name)
    }
}

/// 只读扫描并验证整棵树，返回统计；供不保存清单的预检展示使用。
pub fn scan_tree_no_follow(root: &Path) -> Result<TreeGuardStats, TreeGuardError> {
    scan_tree_manifest(root, None).map(|(manifest, _)| manifest.stats)
}

/// 校验当前树与给定清单**完全一致**（不允许缺失、新增、身份/类型/大小变化）。
/// 用于删行前确认隔离目录仍是核验时的同一棵树。
pub fn verify_tree_matches_manifest(
    root: &Path,
    marker_name: Option<&str>,
    expected: &TreeManifest,
) -> Result<TreeGuardStats, TreeGuardError> {
    #[cfg(windows)]
    {
        verify_windows_manifest(root, marker_name, expected)
    }
    #[cfg(not(windows))]
    {
        let (manifest, _) = scan_unix_manifest(root, marker_name)?;
        if &manifest != expected {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "当前目录树与核验清单不一致",
            ));
        }
        Ok(manifest.stats)
    }
}

/// 清理整棵已证明归属的树；`preserve_marker` 指定的根级文件名会最后删除。
///
/// Windows 会先在内部核验并绑定清单再清理；Unix 显式返回
/// `UnsupportedPlatform`，没有任何路径式回退。
pub fn remove_tree_no_follow(
    root: &Path,
    preserve_marker: Option<&str>,
) -> Result<TreeGuardStats, TreeGuardError> {
    #[cfg(windows)]
    {
        let (manifest, _) = scan_windows_manifest(root, preserve_marker)?;
        remove_windows_with_manifest(root, preserve_marker, &manifest)
    }
    #[cfg(not(windows))]
    {
        let _ = (root, preserve_marker);
        Err(unsupported_platform_error())
    }
}

/// 按已持久化的核验清单清理隔离树（恢复与恢复续清使用）。
///
/// 只允许当前树是清单中尚未删除的子集：根身份必须一致，所有现存条目必须
/// 匹配清单中的路径/身份/类型/大小，新增文件或换入的真实目录都会阻断。
pub fn remove_tree_no_follow_verified(
    root: &Path,
    preserve_marker: Option<&str>,
    manifest: &TreeManifest,
) -> Result<TreeGuardStats, TreeGuardError> {
    #[cfg(windows)]
    {
        remove_windows_with_manifest(root, preserve_marker, manifest)
    }
    #[cfg(not(windows))]
    {
        let _ = (root, preserve_marker, manifest);
        Err(unsupported_platform_error())
    }
}

/// 在核验清单与钉住根句柄下把目录树原子移动到同卷新路径（移入隔离区、
/// 回滚恢复或遗留现场清理使用）。
///
/// 为什么要单独提供：先按路径核验、释放句柄、再调用 `fs::rename` 会在两步
/// 之间留下换入窗口。Windows 实现先用持有 DELETE 权限且不共享 DELETE 的
/// 根句柄钉住对象，在同一句柄上校验完整清单（根身份、全部条目身份/类型/大小、
/// 硬链接与标记摘要），再用同一个句柄执行 `FileRenameInfo`；目标父目录及全部
/// 祖先也被钉住，目标已存在时拒绝覆盖。Unix 无句柄相对移动实现，显式拒绝，
/// 不提供路径式改名回退。
pub fn move_tree_verified(
    source: &Path,
    destination: &Path,
    marker_name: Option<&str>,
    expected: &TreeManifest,
) -> Result<TreeGuardStats, TreeGuardError> {
    #[cfg(windows)]
    {
        move_windows_verified(source, destination, marker_name, expected)
    }
    #[cfg(not(windows))]
    {
        let _ = (source, destination, marker_name, expected);
        Err(TreeGuardError::new(
            TreeErrorKind::UnsupportedPlatform,
            "当前平台没有受支持的句柄相对移动实现，拒绝移动目录；不提供路径式回退",
        ))
    }
}

#[cfg(not(windows))]
fn unsupported_platform_error() -> TreeGuardError {
    TreeGuardError::new(
        TreeErrorKind::UnsupportedPlatform,
        "当前平台没有受支持的句柄相对清理实现，拒绝永久删除；不提供路径式回退",
    )
}

// ---- Windows: 句柄钉住 + 文件 ID/硬链接计数 + 清单绑定 ----

#[cfg(windows)]
fn pin_ancestors(root: &Path) -> Result<Vec<std::fs::File>, TreeGuardError> {
    use crate::win_file_identity::open_pinned_ancestor;
    let mut handles = Vec::new();
    let mut current = root.parent();
    // 钉住根以上所有已存在祖先，直到卷根之前：防止通过替换/改名任一上层
    // 路径把根路径解析到另一棵目录树。卷根本身不可按普通目录改名，跳过它。
    while let Some(parent) = current {
        if parent.parent().is_none() {
            break;
        }
        let handle = open_pinned_ancestor(parent)
            .map_err(|error| TreeGuardError::io("钉住受管目录祖先", parent, error))?;
        let info = crate::win_file_identity::file_information(&handle)
            .map_err(|error| TreeGuardError::io("读取受管目录祖先身份", parent, error))?;
        if info.reparse || !info.directory {
            return Err(TreeGuardError::new(
                TreeErrorKind::LinkOrReparse,
                format!("受管目录祖先路径包含链接/重解析点：{}", parent.display()),
            ));
        }
        handles.push(handle);
        current = parent.parent();
    }
    Ok(handles)
}

#[cfg(windows)]
fn scan_windows_manifest(
    root: &Path,
    marker_name: Option<&str>,
) -> Result<(TreeManifest, Option<Vec<u8>>), TreeGuardError> {
    use crate::win_file_identity::{file_information, open_pinned_inspect};
    let ancestors = pin_ancestors(root)?;
    let metadata = fs::symlink_metadata(root)
        .map_err(|error| TreeGuardError::io("检查受管根目录", root, error))?;
    if link_like(&metadata) || !metadata.is_dir() {
        return Err(TreeGuardError::new(
            TreeErrorKind::UnsafeRoot,
            "受管根目录是链接、重解析点或不是目录",
        ));
    }
    let root_handle = open_pinned_inspect(root)
        .map_err(|error| TreeGuardError::io("打开受管根目录句柄", root, error))?;
    let root_info = file_information(&root_handle)
        .map_err(|error| TreeGuardError::io("读取受管根目录身份", root, error))?;
    if root_info.reparse || !root_info.directory {
        return Err(TreeGuardError::new(
            TreeErrorKind::UnsafeRoot,
            "受管根目录句柄不是真实目录",
        ));
    }
    let root_identity = file_identity_from_info(&root_info);
    let mut stats = TreeGuardStats::default();
    let mut entries = Vec::new();
    let mut links: LinkCounts = BTreeMap::new();
    let mut marker_sha256 = None;
    let mut marker_bytes = None;
    scan_windows_dir(
        root,
        "",
        marker_name,
        &mut stats,
        &mut entries,
        &mut links,
        &mut marker_sha256,
        &mut marker_bytes,
        &root_handle,
    )?;
    drop(root_handle);
    drop(ancestors);
    for (seen, expected_links) in links.values() {
        if *expected_links > *seen {
            return Err(TreeGuardError::new(
                TreeErrorKind::HardLink,
                "受管目录包含指向树外的硬链接，无法证明不会影响其它文件",
            ));
        }
    }
    Ok((
        TreeManifest {
            root: root_identity,
            entries,
            stats,
            marker_sha256,
        },
        marker_bytes,
    ))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn scan_windows_dir(
    directory: &Path,
    relative: &str,
    marker_name: Option<&str>,
    stats: &mut TreeGuardStats,
    entries: &mut Vec<ManifestEntry>,
    links: &mut LinkCounts,
    marker_sha256: &mut Option<String>,
    marker_bytes: &mut Option<Vec<u8>>,
    _parent_guard: &std::fs::File,
) -> Result<(), TreeGuardError> {
    use crate::win_file_identity::{file_information, open_pinned_inspect, read_pinned_file_bytes};
    let mut children: Vec<_> = fs::read_dir(directory)
        .map_err(|error| TreeGuardError::io("读取受管目录", directory, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TreeGuardError::io("读取受管目录", directory, error))?;
    children.sort_by_key(|entry| entry.file_name());
    for entry in children {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "受管目录内存在无法规范化命名的条目",
            ));
        };
        let child_relative = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        let handle = open_pinned_inspect(&path)
            .map_err(|error| TreeGuardError::io("打开目录条目句柄", &path, error))?;
        let info = file_information(&handle)
            .map_err(|error| TreeGuardError::io("读取目录条目身份", &path, error))?;
        if info.reparse {
            return Err(TreeGuardError::new(
                TreeErrorKind::LinkOrReparse,
                format!("受管目录内存在链接或重解析点：{}", path.display()),
            ));
        }
        stats.entry_count = stats.entry_count.saturating_add(1);
        let identity = file_identity_from_info(&info);
        if info.directory {
            entries.push(ManifestEntry {
                path: child_relative.clone(),
                identity,
                directory: true,
                size: 0,
            });
            scan_windows_dir(
                &path,
                &child_relative,
                marker_name,
                stats,
                entries,
                links,
                marker_sha256,
                marker_bytes,
                &handle,
            )?;
        } else {
            stats.file_bytes = stats.file_bytes.saturating_add(info.size);
            entries.push(ManifestEntry {
                path: child_relative.clone(),
                identity,
                directory: false,
                size: info.size,
            });
            let slot = links
                .entry((info.volume, info.file))
                .or_insert((0, u64::from(info.links)));
            slot.0 = slot.0.saturating_add(1);
            if relative.is_empty() && marker_name == Some(name.as_str()) {
                let bytes = read_pinned_file_bytes(&path, MAX_MARKER_BYTES)
                    .map_err(|error| TreeGuardError::io("读取归属标记", &path, error))?;
                *marker_sha256 = Some(sha256_hex(&bytes));
                *marker_bytes = Some(bytes);
            }
            drop(handle);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn verify_windows_manifest(
    root: &Path,
    marker_name: Option<&str>,
    expected: &TreeManifest,
) -> Result<TreeGuardStats, TreeGuardError> {
    use crate::win_file_identity::open_pinned_inspect;
    let ancestors = pin_ancestors(root)?;
    let handle = open_pinned_inspect(root)
        .map_err(|error| TreeGuardError::io("打开待核验根目录", root, error))?;
    let stats = verify_windows_rooted(root, marker_name, expected, &handle)?;
    drop(handle);
    drop(ancestors);
    Ok(stats)
}

/// 在调用方已钉住的根句柄上做完整清单核验；根句柄持有 DELETE 权限时
/// 也不得重新按路径打开根，只能复用同一句柄核对身份后检查子项。
#[cfg(windows)]
fn verify_windows_rooted(
    root: &Path,
    marker_name: Option<&str>,
    expected: &TreeManifest,
    root_handle: &std::fs::File,
) -> Result<TreeGuardStats, TreeGuardError> {
    use crate::win_file_identity::file_information;
    let manifest_map = expected.lookup()?;
    let info = file_information(root_handle)
        .map_err(|error| TreeGuardError::io("读取待核验根目录身份", root, error))?;
    if info.reparse || !info.directory || file_identity_from_info(&info) != expected.root {
        return Err(TreeGuardError::new(
            TreeErrorKind::IdentityMismatch,
            "受管根目录身份与核验清单不一致",
        ));
    }
    let mut seen_paths = std::collections::BTreeSet::new();
    let mut stats = TreeGuardStats::default();
    let mut links: LinkCounts = BTreeMap::new();
    verify_windows_dir_contents(
        root,
        "",
        marker_name,
        expected,
        &manifest_map,
        &mut seen_paths,
        &mut stats,
        &mut links,
        root_handle,
    )?;
    if seen_paths.len() != expected.entries.len() {
        return Err(TreeGuardError::new(
            TreeErrorKind::IdentityMismatch,
            "受管目录条目与核验清单不一致（缺少或多出文件/目录）",
        ));
    }
    for (seen, expected_links) in links.values() {
        if *expected_links > *seen {
            return Err(TreeGuardError::new(
                TreeErrorKind::HardLink,
                "受管目录包含指向树外的硬链接，无法证明不会影响其它文件",
            ));
        }
    }
    if marker_name.is_some() && expected.marker_sha256.is_none() {
        return Err(TreeGuardError::new(
            TreeErrorKind::IdentityMismatch,
            "核验清单缺少归属标记摘要",
        ));
    }
    Ok(stats)
}

/// 在同一句柄上完成清单核验与拒绝覆盖的原子改名；任何核验失败都发生在
/// 改名之前，源树和目标路径保持原状。
#[cfg(windows)]
fn move_windows_verified(
    source: &Path,
    destination: &Path,
    marker_name: Option<&str>,
    expected: &TreeManifest,
) -> Result<TreeGuardStats, TreeGuardError> {
    use crate::win_file_identity::{
        file_information, open_pinned_dir_for_delete, rename_pinned_handle,
    };
    if source == destination {
        return Err(TreeGuardError::new(
            TreeErrorKind::IdentityMismatch,
            "源路径与目标路径相同，拒绝改名",
        ));
    }
    let Some(file_name) = destination.file_name() else {
        return Err(TreeGuardError::new(
            TreeErrorKind::UnsafeRoot,
            "移动目标缺少目录名",
        ));
    };
    let Some(parent) = destination.parent() else {
        return Err(TreeGuardError::new(
            TreeErrorKind::UnsafeRoot,
            "移动目标缺少父目录",
        ));
    };
    // 同时钉住源与目标两侧全部祖先；目标父目录若为链接/重解析点会在
    // pin_ancestors 内被拒绝，避免把已核验目录移入被替换的路径。
    let source_ancestors = pin_ancestors(source)?;
    let destination_ancestors = pin_ancestors(destination)?;
    let parent_metadata = fs::symlink_metadata(parent)
        .map_err(|error| TreeGuardError::io("检查移动目标父目录", parent, error))?;
    if link_like(&parent_metadata) || !parent_metadata.is_dir() {
        return Err(TreeGuardError::new(
            TreeErrorKind::LinkOrReparse,
            "移动目标父目录是链接、重解析点或不是目录",
        ));
    }
    let canonical_parent = fs::canonicalize(parent)
        .map_err(|error| TreeGuardError::io("解析移动目标父目录", parent, error))?;
    let final_destination = canonical_parent.join(file_name);
    match fs::symlink_metadata(&final_destination) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "移动目标已存在，拒绝覆盖",
            ));
        }
        Err(error) => {
            return Err(TreeGuardError::io(
                "检查移动目标",
                &final_destination,
                error,
            ));
        }
    }
    let root_handle = open_pinned_dir_for_delete(source)
        .map_err(|error| TreeGuardError::io("打开待移动目录句柄", source, error))?;
    let root_info = file_information(&root_handle)
        .map_err(|error| TreeGuardError::io("读取待移动目录身份", source, error))?;
    if root_info.reparse
        || !root_info.directory
        || file_identity_from_info(&root_info) != expected.root
    {
        return Err(TreeGuardError::new(
            TreeErrorKind::IdentityMismatch,
            "待移动根目录身份与核验清单不一致",
        ));
    }
    let stats = verify_windows_rooted(source, marker_name, expected, &root_handle)?;
    // 核验后在同一句柄上改名；目标仍由钉住的父目录约束，系统不覆盖已有目标。
    rename_pinned_handle(&root_handle, &root_info, &final_destination)
        .map_err(|error| TreeGuardError::io("按句柄改名已核验目录", source, error))?;
    drop(root_handle);
    drop(destination_ancestors);
    drop(source_ancestors);
    Ok(stats)
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn verify_windows_dir_contents(
    directory: &Path,
    relative: &str,
    marker_name: Option<&str>,
    expected: &TreeManifest,
    manifest_map: &BTreeMap<&str, &ManifestEntry>,
    seen_paths: &mut std::collections::BTreeSet<String>,
    stats: &mut TreeGuardStats,
    links: &mut LinkCounts,
    _parent_guard: &std::fs::File,
) -> Result<(), TreeGuardError> {
    use crate::win_file_identity::{file_information, open_pinned_inspect, read_pinned_file_bytes};
    let mut children: Vec<_> = fs::read_dir(directory)
        .map_err(|error| TreeGuardError::io("读取受管目录", directory, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TreeGuardError::io("读取受管目录", directory, error))?;
    children.sort_by_key(|entry| entry.file_name());
    for entry in children {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "受管目录内存在无法规范化命名的条目",
            ));
        };
        let child_relative = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        let Some(planned) = manifest_map.get(child_relative.as_str()) else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                format!("受管目录出现核验清单之外的新条目：{child_relative}"),
            ));
        };
        let handle = open_pinned_inspect(&path)
            .map_err(|error| TreeGuardError::io("打开目录条目句柄", &path, error))?;
        let info = file_information(&handle)
            .map_err(|error| TreeGuardError::io("读取目录条目身份", &path, error))?;
        if info.reparse {
            return Err(TreeGuardError::new(
                TreeErrorKind::LinkOrReparse,
                format!("受管目录内存在链接或重解析点：{}", path.display()),
            ));
        }
        if file_identity_from_info(&info) != planned.identity
            || info.directory != planned.directory
            || (!info.directory && info.size != planned.size)
        {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                format!("受管条目与核验清单身份/类型/大小不一致：{child_relative}"),
            ));
        }
        if !seen_paths.insert(child_relative.clone()) {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "核验清单包含重复路径",
            ));
        }
        stats.entry_count = stats.entry_count.saturating_add(1);
        if info.directory {
            verify_windows_dir_contents(
                &path,
                &child_relative,
                marker_name,
                expected,
                manifest_map,
                seen_paths,
                stats,
                links,
                &handle,
            )?;
        } else {
            stats.file_bytes = stats.file_bytes.saturating_add(info.size);
            let slot = links
                .entry((info.volume, info.file))
                .or_insert((0, u64::from(info.links)));
            slot.0 = slot.0.saturating_add(1);
            if relative.is_empty() && marker_name == Some(name.as_str()) {
                let bytes = read_pinned_file_bytes(&path, MAX_MARKER_BYTES)
                    .map_err(|error| TreeGuardError::io("读取归属标记", &path, error))?;
                if Some(sha256_hex(&bytes)) != expected.marker_sha256 {
                    return Err(TreeGuardError::new(
                        TreeErrorKind::IdentityMismatch,
                        "归属标记内容与核验清单不一致",
                    ));
                }
            }
            drop(handle);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn remove_windows_with_manifest(
    root: &Path,
    preserve_marker: Option<&str>,
    expected: &TreeManifest,
) -> Result<TreeGuardStats, TreeGuardError> {
    use crate::win_file_identity::{
        file_information, mark_handle_for_delete, open_pinned_dir_for_delete,
    };
    let ancestors = pin_ancestors(root)?;
    let manifest_map = expected.lookup()?;
    let root_handle = open_pinned_dir_for_delete(root)
        .map_err(|error| TreeGuardError::io("打开待删除受管根目录", root, error))?;
    let root_info = file_information(&root_handle)
        .map_err(|error| TreeGuardError::io("读取待删除根目录身份", root, error))?;
    if root_info.reparse
        || !root_info.directory
        || file_identity_from_info(&root_info) != expected.root
    {
        return Err(TreeGuardError::new(
            TreeErrorKind::IdentityMismatch,
            "待删除受管根目录身份与核验清单不一致",
        ));
    }
    // 删除前对当前树做清单子集核验，同时重新统计当前引用与硬链接数。
    let mut stats = TreeGuardStats::default();
    let mut links: LinkCounts = BTreeMap::new();
    let mut marker_present = false;
    scan_windows_for_removal(
        root,
        "",
        preserve_marker,
        expected,
        &manifest_map,
        &mut marker_present,
        &mut stats,
        &mut links,
        &root_handle,
    )?;
    for (seen, expected_links) in links.values() {
        if *expected_links > *seen {
            return Err(TreeGuardError::new(
                TreeErrorKind::HardLink,
                "受管目录包含指向树外的硬链接，无法证明不会影响其它文件",
            ));
        }
    }
    if preserve_marker.is_some() && expected.marker_sha256.is_some() && !marker_present {
        // 标记最后删除：若标记已不在，根必须已经为空（崩溃发生在根删除前）。
        if stats.entry_count != 0 {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "归属标记缺失但隔离目录仍有其它条目，拒绝继续清理",
            ));
        }
    }
    remove_windows_dir_with_manifest(
        root,
        &root_info,
        preserve_marker,
        expected,
        &manifest_map,
        &mut links,
        true,
    )?;
    mark_handle_for_delete(&root_handle, &root_info)
        .map_err(|error| TreeGuardError::io("标记删除受管根目录", root, error))?;
    drop(root_handle);
    drop(ancestors);
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(stats),
        Ok(_) => Err(TreeGuardError::new(
            TreeErrorKind::Io,
            "受管根目录关闭后仍存在（可能被其它句柄占用）",
        )),
        Err(error) => Err(TreeGuardError::io("复核受管根目录清理结果", root, error)),
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn scan_windows_for_removal(
    directory: &Path,
    relative: &str,
    preserve_marker: Option<&str>,
    expected: &TreeManifest,
    manifest_map: &BTreeMap<&str, &ManifestEntry>,
    marker_present: &mut bool,
    stats: &mut TreeGuardStats,
    links: &mut LinkCounts,
    _parent_guard: &std::fs::File,
) -> Result<(), TreeGuardError> {
    use crate::win_file_identity::{file_information, open_pinned_inspect, read_pinned_file_bytes};
    let mut children: Vec<_> = fs::read_dir(directory)
        .map_err(|error| TreeGuardError::io("读取待清理目录", directory, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TreeGuardError::io("读取待清理目录", directory, error))?;
    children.sort_by_key(|entry| entry.file_name());
    for entry in children {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "待清理目录内存在无法规范化命名的条目",
            ));
        };
        let child_relative = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        let Some(planned) = manifest_map.get(child_relative.as_str()) else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                format!("待清理目录出现核验清单之外的新条目：{child_relative}"),
            ));
        };
        let handle = open_pinned_inspect(&path)
            .map_err(|error| TreeGuardError::io("打开待清理条目句柄", &path, error))?;
        let info = file_information(&handle)
            .map_err(|error| TreeGuardError::io("读取待清理条目身份", &path, error))?;
        if info.reparse {
            return Err(TreeGuardError::new(
                TreeErrorKind::LinkOrReparse,
                format!("待清理条目是链接或重解析点：{}", path.display()),
            ));
        }
        if file_identity_from_info(&info) != planned.identity
            || info.directory != planned.directory
            || (!info.directory && info.size != planned.size)
        {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                format!("待清理条目与核验清单不一致：{child_relative}"),
            ));
        }
        stats.entry_count = stats.entry_count.saturating_add(1);
        if info.directory {
            scan_windows_for_removal(
                &path,
                &child_relative,
                preserve_marker,
                expected,
                manifest_map,
                marker_present,
                stats,
                links,
                &handle,
            )?;
        } else {
            stats.file_bytes = stats.file_bytes.saturating_add(info.size);
            let slot = links
                .entry((info.volume, info.file))
                .or_insert((0, u64::from(info.links)));
            slot.0 = slot.0.saturating_add(1);
            if relative.is_empty() && preserve_marker == Some(name.as_str()) {
                let bytes = read_pinned_file_bytes(&path, MAX_MARKER_BYTES)
                    .map_err(|error| TreeGuardError::io("读取归属标记", &path, error))?;
                if Some(sha256_hex(&bytes)) != expected.marker_sha256 {
                    return Err(TreeGuardError::new(
                        TreeErrorKind::IdentityMismatch,
                        "归属标记内容与核验清单不一致",
                    ));
                }
                *marker_present = true;
            }
            drop(handle);
        }
    }
    Ok(())
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn remove_windows_dir_with_manifest(
    directory: &Path,
    _directory_info: &crate::win_file_identity::WindowsFileInformation,
    preserve_marker: Option<&str>,
    expected: &TreeManifest,
    manifest_map: &BTreeMap<&str, &ManifestEntry>,
    links: &mut LinkCounts,
    top_level: bool,
) -> Result<(), TreeGuardError> {
    remove_windows_dir_inner(
        directory,
        "",
        preserve_marker,
        expected,
        manifest_map,
        links,
        top_level,
    )
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn remove_windows_dir_inner(
    directory: &Path,
    relative: &str,
    preserve_marker: Option<&str>,
    expected: &TreeManifest,
    manifest_map: &BTreeMap<&str, &ManifestEntry>,
    links: &mut LinkCounts,
    top_level: bool,
) -> Result<(), TreeGuardError> {
    use crate::win_file_identity::{
        file_information, mark_handle_for_delete, open_pinned_dir_for_delete,
        open_pinned_file_for_delete, read_pinned_file_bytes,
    };
    let mut children: Vec<_> = fs::read_dir(directory)
        .map_err(|error| TreeGuardError::io("读取待清理目录", directory, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TreeGuardError::io("读取待清理目录", directory, error))?;
    children.sort_by_key(|entry| entry.file_name());
    let mut marker_path: Option<PathBuf> = None;
    for entry in children {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "待清理条目的名称无法规范化",
            ));
        };
        let child_relative = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        let Some(planned) = manifest_map.get(child_relative.as_str()) else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                format!("待清理目录出现核验清单之外的新条目：{child_relative}"),
            ));
        };
        if top_level && preserve_marker == Some(name.as_str()) {
            marker_path = Some(path);
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| TreeGuardError::io("检查待清理条目", &path, error))?;
        if link_like(&metadata) {
            return Err(TreeGuardError::new(
                TreeErrorKind::LinkOrReparse,
                format!("待清理条目是链接或重解析点：{}", path.display()),
            ));
        }
        if metadata.is_dir() {
            let handle = open_pinned_dir_for_delete(&path)
                .map_err(|error| TreeGuardError::io("打开待清理目录", &path, error))?;
            let info = file_information(&handle)
                .map_err(|error| TreeGuardError::io("读取待清理目录身份", &path, error))?;
            if info.reparse || !info.directory || file_identity_from_info(&info) != planned.identity
            {
                return Err(TreeGuardError::new(
                    TreeErrorKind::IdentityMismatch,
                    format!("待清理目录与核验清单不一致：{child_relative}"),
                ));
            }
            remove_windows_dir_inner(
                &path,
                &child_relative,
                None,
                expected,
                manifest_map,
                links,
                false,
            )?;
            mark_handle_for_delete(&handle, &info)
                .map_err(|error| TreeGuardError::io("标记删除目录", &path, error))?;
            drop(handle);
        } else if metadata.is_file() {
            let handle = open_pinned_file_for_delete(&path)
                .map_err(|error| TreeGuardError::io("打开待清理文件", &path, error))?;
            let info = file_information(&handle)
                .map_err(|error| TreeGuardError::io("读取待清理文件身份", &path, error))?;
            if info.reparse
                || info.directory
                || file_identity_from_info(&info) != planned.identity
                || info.size != planned.size
            {
                return Err(TreeGuardError::new(
                    TreeErrorKind::IdentityMismatch,
                    format!("待清理文件与核验清单不一致：{child_relative}"),
                ));
            }
            verify_file_links(&info, links, &path)?;
            mark_handle_for_delete(&handle, &info)
                .map_err(|error| TreeGuardError::io("标记删除文件", &path, error))?;
            consume_tree_link(&info, links);
            drop(handle);
        } else {
            return Err(TreeGuardError::new(
                TreeErrorKind::LinkOrReparse,
                format!("待清理条目既不是普通文件也不是目录：{}", path.display()),
            ));
        }
    }
    if let Some(marker) = marker_path {
        let relative_marker = if relative.is_empty() {
            marker
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_owned()
        } else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "归属标记只允许位于受管根目录",
            ));
        };
        let Some(planned) = manifest_map.get(relative_marker.as_str()) else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "归属标记不在核验清单中",
            ));
        };
        let metadata = fs::symlink_metadata(&marker)
            .map_err(|error| TreeGuardError::io("检查归属标记", &marker, error))?;
        if link_like(&metadata) || !metadata.is_file() {
            return Err(TreeGuardError::new(
                TreeErrorKind::LinkOrReparse,
                "归属标记不是普通文件或已成为链接",
            ));
        }
        let handle = open_pinned_file_for_delete(&marker)
            .map_err(|error| TreeGuardError::io("打开归属标记", &marker, error))?;
        let info = file_information(&handle)
            .map_err(|error| TreeGuardError::io("读取归属标记身份", &marker, error))?;
        if info.reparse
            || info.directory
            || file_identity_from_info(&info) != planned.identity
            || info.size != planned.size
        {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "归属标记与核验清单不一致",
            ));
        }
        let bytes = read_pinned_file_bytes(&marker, MAX_MARKER_BYTES)
            .map_err(|error| TreeGuardError::io("读取归属标记", &marker, error))?;
        if Some(sha256_hex(&bytes)) != expected.marker_sha256 {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "归属标记内容与核验清单不一致",
            ));
        }
        verify_file_links(&info, links, &marker)?;
        mark_handle_for_delete(&handle, &info)
            .map_err(|error| TreeGuardError::io("标记删除归属标记", &marker, error))?;
        consume_tree_link(&info, links);
        drop(handle);
    }
    Ok(())
}

#[cfg(windows)]
fn verify_file_links(
    info: &crate::win_file_identity::WindowsFileInformation,
    links: &LinkCounts,
    path: &Path,
) -> Result<(), TreeGuardError> {
    let key = (info.volume, info.file);
    match links.get(&key) {
        Some((remaining, expected_links))
            if u64::from(info.links) > *expected_links || u64::from(info.links) > *remaining =>
        {
            Err(TreeGuardError::new(
                TreeErrorKind::HardLink,
                format!("文件在清理前新增了树外硬链接：{}", path.display()),
            ))
        }
        None if info.links > 1 => Err(TreeGuardError::new(
            TreeErrorKind::HardLink,
            format!("文件出现未在扫描中登记的硬链接：{}", path.display()),
        )),
        _ => Ok(()),
    }
}

#[cfg(windows)]
fn consume_tree_link(
    info: &crate::win_file_identity::WindowsFileInformation,
    links: &mut LinkCounts,
) {
    let key = (info.volume, info.file);
    if let Some((remaining, _expected)) = links.get_mut(&key) {
        *remaining = remaining.saturating_sub(1);
    }
}

// ---- Unix: 只读扫描可核对身份/链接；清理显式拒绝 ----

#[cfg(not(windows))]
fn scan_unix_manifest(
    root: &Path,
    marker_name: Option<&str>,
) -> Result<(TreeManifest, Option<Vec<u8>>), TreeGuardError> {
    let metadata = fs::symlink_metadata(root)
        .map_err(|error| TreeGuardError::io("检查受管根目录", root, error))?;
    if link_like(&metadata) || !metadata.is_dir() {
        return Err(TreeGuardError::new(
            TreeErrorKind::UnsafeRoot,
            "受管根目录是链接或不是目录",
        ));
    }
    let root_identity = file_identity_unix(&metadata);
    let mut stats = TreeGuardStats::default();
    let mut entries = Vec::new();
    let mut links: LinkCounts = BTreeMap::new();
    let mut marker_sha256 = None;
    let mut marker_bytes = None;
    scan_unix_dir(
        root,
        "",
        marker_name,
        &mut stats,
        &mut entries,
        &mut links,
        &mut marker_sha256,
        &mut marker_bytes,
    )?;
    for (seen, expected_links) in links.values() {
        if *expected_links > *seen {
            return Err(TreeGuardError::new(
                TreeErrorKind::HardLink,
                "受管目录包含指向树外的硬链接，无法证明不会影响其它文件",
            ));
        }
    }
    Ok((
        TreeManifest {
            root: root_identity,
            entries,
            stats,
            marker_sha256,
        },
        marker_bytes,
    ))
}

#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
fn scan_unix_dir(
    directory: &Path,
    relative: &str,
    marker_name: Option<&str>,
    stats: &mut TreeGuardStats,
    entries: &mut Vec<ManifestEntry>,
    links: &mut LinkCounts,
    marker_sha256: &mut Option<String>,
    marker_bytes: &mut Option<Vec<u8>>,
) -> Result<(), TreeGuardError> {
    let mut children: Vec<_> = fs::read_dir(directory)
        .map_err(|error| TreeGuardError::io("读取受管目录", directory, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TreeGuardError::io("读取受管目录", directory, error))?;
    children.sort_by_key(|entry| entry.file_name());
    for entry in children {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(TreeGuardError::new(
                TreeErrorKind::IdentityMismatch,
                "受管目录内存在无法规范化命名的条目",
            ));
        };
        let child_relative = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| TreeGuardError::io("检查受管条目", &path, error))?;
        if link_like(&metadata) {
            return Err(TreeGuardError::new(
                TreeErrorKind::LinkOrReparse,
                format!("受管目录内存在链接：{}", path.display()),
            ));
        }
        stats.entry_count = stats.entry_count.saturating_add(1);
        let identity = file_identity_unix(&metadata);
        if metadata.is_dir() {
            entries.push(ManifestEntry {
                path: child_relative.clone(),
                identity,
                directory: true,
                size: 0,
            });
            scan_unix_dir(
                &path,
                &child_relative,
                marker_name,
                stats,
                entries,
                links,
                marker_sha256,
                marker_bytes,
            )?;
        } else if metadata.is_file() {
            stats.file_bytes = stats.file_bytes.saturating_add(metadata.len());
            entries.push(ManifestEntry {
                path: child_relative.clone(),
                identity,
                directory: false,
                size: metadata.len(),
            });
            use std::os::unix::fs::MetadataExt as _;
            let slot = links
                .entry((metadata.dev(), metadata.ino()))
                .or_insert((0, metadata.nlink()));
            slot.0 = slot.0.saturating_add(1);
            if relative.is_empty() && marker_name == Some(name.as_str()) {
                let metadata = fs::symlink_metadata(&path)
                    .map_err(|error| TreeGuardError::io("检查归属标记", &path, error))?;
                if link_like(&metadata) || !metadata.is_file() {
                    return Err(TreeGuardError::new(
                        TreeErrorKind::LinkOrReparse,
                        "归属标记不是普通文件或已成为链接",
                    ));
                }
                let bytes = fs::read(&path)
                    .map_err(|error| TreeGuardError::io("读取归属标记", &path, error))?;
                if bytes.len() > MAX_MARKER_BYTES {
                    return Err(TreeGuardError::new(
                        TreeErrorKind::IdentityMismatch,
                        "归属标记超过允许大小上限",
                    ));
                }
                *marker_sha256 = Some(sha256_hex(&bytes));
                *marker_bytes = Some(bytes);
            }
        } else {
            return Err(TreeGuardError::new(
                TreeErrorKind::LinkOrReparse,
                format!("受管目录内有特殊文件：{}", path.display()),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// 每个测试只操作自己创建的临时根目录，并在 Drop 时仅清理该根目录。
    struct Temp(PathBuf);

    impl Temp {
        /// 在进程临时目录下建立唯一根；不使用用户真实数据目录。
        fn new(label: &str) -> Self {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("taovm-tree-{label}-{}-{seq}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        /// 只删除本次测试创建的临时根。
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// 只读文件与嵌套目录可被扫描并清理，保留标记最后删除。
    #[cfg(windows)]
    #[test]
    fn scan_and_remove_preserve_marker_last() {
        let temp = Temp::new("remove");
        let root = temp.0.join("root");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join(".taovm-machine"), b"marker").unwrap();
        let file = root.join("nested").join("readonly.bin");
        fs::write(&file, b"data").unwrap();
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).unwrap();
        let (manifest, _) = scan_tree_manifest(&root, Some(".taovm-machine")).unwrap();
        assert_eq!(manifest.stats.entry_count, 3);
        assert_eq!(manifest.stats.file_bytes, 10);
        let removed = remove_tree_no_follow(&root, Some(".taovm-machine")).unwrap();
        assert_eq!(removed, manifest.stats);
        assert!(!root.exists());
    }

    /// 树内成对硬链接（如受管安装盘身份标记）允许清理；外部目标不受影响。
    #[cfg(windows)]
    #[test]
    fn internal_hardlinks_are_removed_with_tree() {
        let temp = Temp::new("internal-hardlink");
        let root = temp.0.join("root");
        fs::create_dir_all(&root).unwrap();
        let first = root.join("disk.raw");
        let second = root.join("disk.raw.taovm-id");
        fs::write(&first, b"disk").unwrap();
        let mut permissions = fs::metadata(&first).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&first, permissions).unwrap();
        fs::hard_link(&first, &second).unwrap();
        let stats = scan_tree_no_follow(&root).unwrap();
        assert_eq!(stats.entry_count, 2);
        assert_eq!(stats.file_bytes, 8);
        remove_tree_no_follow(&root, None).unwrap();
        assert!(!root.exists());
    }

    /// 树外硬链接在扫描阶段阻断；外部目标内容和只读属性不被改动。
    #[test]
    fn external_hardlink_is_rejected_without_touching_target() {
        let temp = Temp::new("hardlink");
        let root = temp.0.join("root");
        let outside = temp.0.join("outside.bin");
        fs::create_dir_all(&root).unwrap();
        fs::write(&outside, b"target").unwrap();
        let mut permissions = fs::metadata(&outside).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&outside, permissions).unwrap();
        fs::hard_link(&outside, root.join("linked.bin")).unwrap();
        let error = scan_tree_no_follow(&root).unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::HardLink);
        if supports_safe_tree_removal() {
            let error = remove_tree_no_follow(&root, None).unwrap_err();
            assert_eq!(error.kind(), TreeErrorKind::HardLink);
        } else {
            let error = remove_tree_no_follow(&root, None).unwrap_err();
            assert_eq!(error.kind(), TreeErrorKind::UnsupportedPlatform);
        }
        assert_eq!(fs::read(&outside).unwrap(), b"target");
        assert!(fs::metadata(&outside).unwrap().permissions().readonly());
        assert!(root.exists());
    }

    /// 清理清单绑定根身份与条目清单：新增文件或换入同卷真实目录都阻断。
    #[cfg(windows)]
    #[test]
    fn manifest_binding_rejects_new_file_and_replaced_directory() {
        let temp = Temp::new("manifest");
        let root = temp.0.join("root");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("payload.bin"), b"payload").unwrap();
        fs::write(root.join("nested").join("inner.bin"), b"inner").unwrap();
        let (manifest, _) = scan_tree_manifest(&root, None).unwrap();
        verify_tree_matches_manifest(&root, None, &manifest).unwrap();

        // 新增普通文件：按清单清理必须阻断且不删除。
        let extra = root.join("new-file.bin");
        fs::write(&extra, b"new").unwrap();
        let error = remove_tree_no_follow_verified(&root, None, &manifest).unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::IdentityMismatch);
        assert!(extra.is_file());
        assert!(root.join("payload.bin").is_file());
        fs::remove_file(&extra).unwrap();

        // 把子目录替换成另一真实目录（即使其中文件也是普通文件）：阻断。
        let nested = root.join("nested");
        let backup = temp.0.join("old-nested");
        fs::rename(&nested, &backup).unwrap();
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("swapped.bin"), b"swapped").unwrap();
        let error = remove_tree_no_follow_verified(&root, None, &manifest).unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::IdentityMismatch);
        assert_eq!(fs::read(nested.join("swapped.bin")).unwrap(), b"swapped");
        assert!(root.join("payload.bin").is_file());
    }

    /// 根目录被整体替换为另一真实目录时，按持久清单清理必须阻断。
    #[cfg(windows)]
    #[test]
    fn manifest_binding_rejects_replaced_root() {
        let temp = Temp::new("root-swap");
        let root = temp.0.join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("original.bin"), b"original").unwrap();
        let (manifest, _) = scan_tree_manifest(&root, None).unwrap();
        let moved = temp.0.join("moved-root");
        fs::rename(&root, &moved).unwrap();
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("replacement.bin"), b"replacement").unwrap();
        let error = remove_tree_no_follow_verified(&root, None, &manifest).unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::IdentityMismatch);
        assert_eq!(
            fs::read(root.join("replacement.bin")).unwrap(),
            b"replacement"
        );
        assert!(moved.join("original.bin").is_file());
    }

    /// Unix 上永久删除必须显式拒绝，不能回退到路径式递归删除。
    #[cfg(not(windows))]
    #[test]
    fn unix_permanent_delete_removal_is_explicitly_refused() {
        let temp = Temp::new("unix-refuse");
        let root = temp.0.join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep.bin"), b"keep").unwrap();
        let error = remove_tree_no_follow(&root, None).unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::UnsupportedPlatform);
        assert!(root.join("keep.bin").is_file());
    }

    /// 句柄级移动在改名之前按清单核验：新增普通文件、换入根目录、换入子目录
    /// 或标记内容变化都阻断，源目录与目标位置不被提前移动或改写。
    #[cfg(windows)]
    #[test]
    fn verified_move_rejects_changed_tree_before_rename() {
        let temp = Temp::new("move-reject");
        let source = temp.0.join("source");
        let parent = temp.0.join("dest-parent");
        fs::create_dir_all(&parent).unwrap();
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join(".taovm-machine"), b"marker").unwrap();
        fs::write(source.join("payload.bin"), b"payload").unwrap();
        fs::write(source.join("nested").join("inner.bin"), b"inner").unwrap();
        let (manifest, _) = scan_tree_manifest(&source, Some(".taovm-machine")).unwrap();
        let destination = parent.join("moved");

        // 新增文件：拒绝移动，源与新增文件保持原位。
        let extra = source.join("new-file.bin");
        fs::write(&extra, b"new").unwrap();
        let error = move_tree_verified(&source, &destination, Some(".taovm-machine"), &manifest)
            .unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::IdentityMismatch);
        assert!(source.is_dir());
        assert!(extra.is_file());
        assert!(!destination.exists());
        fs::remove_file(&extra).unwrap();

        // 换入子目录：拒绝移动，新旧两个目录都保留。
        let nested = source.join("nested");
        let backup = temp.0.join("old-nested");
        fs::rename(&nested, &backup).unwrap();
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("swapped.bin"), b"swapped").unwrap();
        let error = move_tree_verified(&source, &destination, Some(".taovm-machine"), &manifest)
            .unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::IdentityMismatch);
        assert_eq!(fs::read(nested.join("swapped.bin")).unwrap(), b"swapped");
        assert_eq!(fs::read(backup.join("inner.bin")).unwrap(), b"inner");
        assert!(!destination.exists());

        // 恢复原嵌套目录后只改标记内容（保持同大小/同身份）：哈希不符也拒绝。
        fs::remove_dir_all(&nested).unwrap();
        fs::rename(&backup, &nested).unwrap();
        fs::write(source.join(".taovm-machine"), b"other!").unwrap();
        let error = move_tree_verified(&source, &destination, Some(".taovm-machine"), &manifest)
            .unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::IdentityMismatch);
        assert!(source.is_dir());
        assert!(!destination.exists());
    }

    /// 已核验目录可在同卷句柄级往返移动，且拒绝覆盖已存在目标。
    #[cfg(windows)]
    #[test]
    fn verified_move_round_trips_and_refuses_overwrite() {
        let temp = Temp::new("move-roundtrip");
        let source = temp.0.join("source");
        let parent = temp.0.join("dest-parent");
        fs::create_dir_all(&parent).unwrap();
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join(".taovm-machine"), b"marker").unwrap();
        fs::write(source.join("nested").join("payload.bin"), b"payload").unwrap();
        let (manifest, _) = scan_tree_manifest(&source, Some(".taovm-machine")).unwrap();
        let destination = parent.join("moved");
        move_tree_verified(&source, &destination, Some(".taovm-machine"), &manifest).unwrap();
        assert!(!source.exists());
        verify_tree_matches_manifest(&destination, Some(".taovm-machine"), &manifest).unwrap();

        // 目标已存在（即使空目录）也必须拒绝覆盖，源保持不动。
        let occupied = temp.0.join("occupied");
        fs::create_dir_all(&occupied).unwrap();
        fs::write(occupied.join("keep.bin"), b"keep").unwrap();
        let error = move_tree_verified(&destination, &occupied, Some(".taovm-machine"), &manifest)
            .unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::IdentityMismatch);
        assert!(destination.join("nested").join("payload.bin").is_file());
        assert_eq!(fs::read(occupied.join("keep.bin")).unwrap(), b"keep");

        // 反向回滚使用同一清单与句柄移动，身份不变。
        move_tree_verified(&destination, &source, Some(".taovm-machine"), &manifest).unwrap();
        assert!(!destination.exists());
        assert_eq!(
            fs::read(source.join("nested").join("payload.bin")).unwrap(),
            b"payload"
        );
    }

    /// 换入真实根目录后，移动前清单绑定必须拒绝，不能把替换目录改名走。
    #[cfg(windows)]
    #[test]
    fn verified_move_rejects_replaced_root() {
        let temp = Temp::new("move-root-swap");
        let source = temp.0.join("source");
        let parent = temp.0.join("dest-parent");
        fs::create_dir_all(&parent).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("original.bin"), b"original").unwrap();
        let (manifest, _) = scan_tree_manifest(&source, None).unwrap();
        let original = temp.0.join("original-moved");
        fs::rename(&source, &original).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("replacement.bin"), b"replacement").unwrap();
        let destination = parent.join("should-not-exist");
        let error = move_tree_verified(&source, &destination, None, &manifest).unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::IdentityMismatch);
        assert_eq!(
            fs::read(source.join("replacement.bin")).unwrap(),
            b"replacement"
        );
        assert_eq!(
            fs::read(original.join("original.bin")).unwrap(),
            b"original"
        );
        assert!(!destination.exists());
    }

    /// Unix 没有句柄相对移动实现：回滚/移入隔离区必须显式拒绝，不改名。
    #[cfg(not(windows))]
    #[test]
    fn unix_verified_move_is_explicitly_refused() {
        let temp = Temp::new("unix-move");
        let source = temp.0.join("source");
        let destination = temp.0.join("moved");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("keep.bin"), b"keep").unwrap();
        let (manifest, _) = scan_tree_manifest(&source, None).unwrap();
        let error = move_tree_verified(&source, &destination, None, &manifest).unwrap_err();
        assert_eq!(error.kind(), TreeErrorKind::UnsupportedPlatform);
        assert!(source.join("keep.bin").is_file());
        assert!(!destination.exists());
    }
}
