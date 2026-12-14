// @author kongweiguang

//! 受管虚拟机目录的归属证明与可恢复删除存储原语。
//!
//! 这里只处理“数据根内、带匹配 UUID 标记的真实目录”：不接收调用方给的任意
//! 路径，不跟随链接/重解析点，不触碰镜像、共享目录或其它机器。永久删除采用
//! 先写删除日志、再把机器目录原子改名到数据根内的隔离区、最后删除数据库行
//! 并清理目录的顺序；任何中断点都可以在重开管理器时根据日志恢复或继续清理。

use crate::{
    atomic::{is_link_like, write_atomic},
    paths::{DataRoot, MACHINE_MARKER, PROJECTION_FORMAT_VERSION, read_owned_file},
};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::collections::BTreeMap;
use std::{
    fs, io,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use taovm_application::{StoreError, StoreErrorCode};
use taovm_domain::MachineId;

/// 删除日志目录，与 `machines/`、`locks/` 同级；只在真正执行删除时创建。
pub const DELETION_JOURNAL_DIR: &str = "deletions";
/// 隔离区目录。位于 `machines/` 下，但不是 UUID 目录，不会被恢复流程当作机器。
pub const TRASH_DIR_NAME: &str = ".taovm-trash";
/// 删除日志格式版本；不兼容值拒绝读取，避免误删未知现场。
pub const DELETION_JOURNAL_VERSION: u32 = 1;

static TOMBSTONE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// 一次永久删除的持久日志。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletionJournal {
    pub format_version: u32,
    pub machine_id: String,
    pub expected_revision: u64,
    /// 隔离区内的单段目录名（不是相对/绝对路径）。
    pub tombstone: String,
    /// 核验时的根身份与完整条目清单（由应用层序列化的 JSON）；恢复和续清
    /// 必须用它绑定现场，旧日志缺少该字段时 fail closed，不猜测目录树。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_manifest: Option<String>,
}

impl DeletionJournal {
    /// 构造与当前机器修订绑定的日志；修订用于清理前后核对目标没有被复用。
    pub fn new(machine_id: MachineId, expected_revision: u64, tombstone: String) -> Self {
        Self {
            format_version: DELETION_JOURNAL_VERSION,
            machine_id: machine_id.canonical(),
            expected_revision,
            tombstone,
            cleanup_manifest: None,
        }
    }

    /// 绑定核验清单；清单由 Manager 扫描同一棵被钉住的树后序列化，
    /// 日志只透传不解析，避免基础设施层反向依赖传输层的身份模型。
    pub fn with_cleanup_manifest(mut self, manifest_json: String) -> Self {
        self.cleanup_manifest = Some(manifest_json);
        self
    }

    /// 严格校验日志形状，防止手工改写的日志把清理指向其它目录。
    pub fn validate(&self, expected: MachineId) -> Result<(), StoreError> {
        if self.format_version != DELETION_JOURNAL_VERSION {
            return Err(StoreError::new(
                StoreErrorCode::IncompatibleFormat,
                "删除日志版本不受支持",
            ));
        }
        if self.machine_id != expected.canonical() {
            return Err(StoreError::new(
                StoreErrorCode::ForeignData,
                "删除日志属于另一台虚拟机",
            ));
        }
        if self.expected_revision == 0 {
            return Err(StoreError::new(
                StoreErrorCode::Corrupt,
                "删除日志缺少有效修订号",
            ));
        }
        if !is_safe_component(&self.tombstone)
            || !self
                .tombstone
                .starts_with(&format!("{}-", expected.canonical()))
        {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                "删除日志的隔离目录名无效",
            ));
        }
        Ok(())
    }
}

/// 已核对归属的受管机器目录及其只读指纹。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedMachineTree {
    pub canonical_dir: PathBuf,
    pub entry_count: usize,
    pub file_bytes: u64,
    /// 由相对路径、类型、大小、修改时间与标记内容计算的变更检测指纹；不是
    /// 认证摘要，只用于确认预检与确认之间目录没有被替换。
    pub fingerprint: String,
}

#[derive(Debug, Deserialize)]
struct MarkerDocument {
    format_version: u32,
    machine_id: String,
}

/// 解析并核对机器目录标记字节。Manager 在句柄级扫描拿到标记字节后用
/// 同一函数校验，保证标记内容与根/清单来自同一棵被钉住的树。
pub fn verify_marker_bytes(bytes: &[u8], id: MachineId) -> Result<(), StoreError> {
    let marker: MarkerDocument = serde_json::from_slice(bytes).map_err(|_| {
        StoreError::new(StoreErrorCode::ForeignData, "受管机器目录标记无法解析")
            .with_hint("保留该目录并导出诊断；不要手工修改标记")
    })?;
    if marker.format_version != PROJECTION_FORMAT_VERSION {
        return Err(StoreError::new(
            StoreErrorCode::IncompatibleFormat,
            "受管机器目录标记版本不受支持",
        ));
    }
    if marker.machine_id != id.canonical() {
        return Err(StoreError::new(
            StoreErrorCode::ForeignData,
            "机器目录属于另一台虚拟机",
        ));
    }
    Ok(())
}

/// 解析并核对机器目录标记。任何缺失、链接、版本不符或 UUID 不符都拒绝，
/// 使“看起来在数据根内”的目录不能冒充受管机器。
fn verify_marker(directory: &Path, id: MachineId) -> Result<Vec<u8>, StoreError> {
    let marker_path = directory.join(MACHINE_MARKER);
    let bytes = read_owned_file(&marker_path)?.ok_or_else(|| {
        StoreError::new(StoreErrorCode::ForeignData, "受管机器目录缺少归属标记")
            .with_hint("保留该目录；TaoVM 不会接管或删除没有标记的目录")
    })?;
    verify_marker_bytes(&bytes, id)?;
    Ok(bytes)
}

/// 确认目录本身是真实目录而非链接/重解析点，并要求其规范路径正好位于
/// `数据根/machines/<uuid>`。Windows 比较忽略大小写，避免盘符/目录大小写
/// 差异造成误判，但仍要求每一级都是真实目录。
fn ensure_real_directory(path: &Path, label: &str) -> Result<(), StoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| io_error(label, path, error))?;
    if is_link_like(&metadata) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            format!("{label}是链接或重解析点，拒绝跟随"),
        )
        .with_hint("恢复到真实目录后再操作；TaoVM 不会沿别名访问外部位置"));
    }
    if !metadata.is_dir() {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            format!("{label}不是目录"),
        ));
    }
    Ok(())
}

/// 判断两个规范路径是否表示同一路径；Windows 上按不区分大小写比较。
fn same_path(left: &Path, right: &Path) -> bool {
    let left = left.to_string_lossy();
    let right = right.to_string_lossy();
    if cfg!(windows) {
        left.eq_ignore_ascii_case(&right)
    } else {
        left == right
    }
}

/// 不允许路径分隔符、`.`/`..`、盘符或保留别名，确保日志里的名字只能落在
/// 隔离区的一层子目录上。
fn is_safe_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains(':')
        && !name.contains('\0')
        && Path::new(name)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

/// 只读解析并证明一台受管机器的顶层目录归属，供“打开所在目录”和预检使用。
pub fn resolve_owned_machine_dir(
    data_root: &DataRoot,
    id: MachineId,
) -> Result<PathBuf, StoreError> {
    ensure_real_directory(data_root.root(), "数据根")?;
    ensure_real_directory(data_root.machines_dir(), "虚拟机目录")?;
    let directory = data_root.machine_dir(id)?;
    ensure_real_directory(&directory, "受管机器目录")?;
    verify_marker(&directory, id)?;

    let canonical_root = fs::canonicalize(data_root.root()).map_err(|error| {
        StoreError::new(
            StoreErrorCode::Io,
            format!("无法解析数据根规范路径：{error}"),
        )
    })?;
    let canonical_machines = fs::canonicalize(data_root.machines_dir()).map_err(|error| {
        StoreError::new(
            StoreErrorCode::Io,
            format!("无法解析虚拟机目录规范路径：{error}"),
        )
    })?;
    let canonical_dir = fs::canonicalize(&directory).map_err(|error| {
        StoreError::new(
            StoreErrorCode::Io,
            format!("无法解析受管机器目录规范路径：{error}"),
        )
    })?;
    let expected_machines = canonical_root.join("machines");
    if !same_path(&canonical_machines, &expected_machines) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            "虚拟机目录的规范位置不在数据根内",
        )
        .with_hint("数据根或 machines 目录可能被替换成链接/别名；保留现场并检查数据目录"));
    }
    let expected_dir = canonical_machines.join(id.canonical());
    if !same_path(&canonical_dir, &expected_dir) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            "受管机器目录经路径别名指向了其它位置",
        )
        .with_hint("检查数据根与 machines 目录的链接/重解析点；TaoVM 不会删除别名目标"));
    }
    Ok(canonical_dir)
}

/// 扫描整棵受管目录树并生成只读指纹。任何链接/重解析点、非普通文件/目录
/// 或指向树外的 Unix 硬链接都会在删除任何条目之前拒绝（fail closed）。
pub fn verify_owned_machine_tree(
    data_root: &DataRoot,
    id: MachineId,
) -> Result<OwnedMachineTree, StoreError> {
    let directory = resolve_owned_machine_dir(data_root, id)?;
    let marker_bytes = verify_marker(&directory, id)?;
    let mut state = TreeScan::new(marker_bytes);
    #[cfg(unix)]
    let mut links: BTreeMap<(u64, u64), (u64, u64)> = BTreeMap::new();
    scan_tree(
        &directory,
        &mut Vec::new(),
        &mut state,
        #[cfg(unix)]
        &mut links,
    )?;
    #[cfg(unix)]
    for (_identity, (seen, link_count)) in links {
        // 目录树内部成对的硬链接（例如 system.raw 与身份标记）会随整棵树一起
        // 消失，不影响外部目标；只有链接数大于树内出现次数才说明树外仍有别名。
        if link_count > seen {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                "受管目录包含指向树外的硬链接，无法证明不会影响其它文件",
            )
            .with_hint("检查目录中的硬链接来源；TaoVM 不会删除共享的硬链接目标"));
        }
    }
    Ok(OwnedMachineTree {
        canonical_dir: directory,
        entry_count: state.entries,
        file_bytes: state.bytes,
        fingerprint: format!("{:016x}", state.hash),
    })
}

struct TreeScan {
    entries: usize,
    bytes: u64,
    hash: u64,
}

impl TreeScan {
    /// FNV-1a 64 位指纹只用于同进程预检/确认之间的变化检测，不承担密码学
    /// 认证；随机预检令牌与目录标记/修订号才是授权绑定。
    fn new(marker_bytes: Vec<u8>) -> Self {
        let mut scan = Self {
            entries: 0,
            bytes: 0,
            hash: 0xcbf29ce484222325,
        };
        scan.feed(b"marker\0");
        scan.feed(&marker_bytes);
        scan
    }

    fn feed(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.hash ^= u64::from(*byte);
            self.hash = self.hash.wrapping_mul(0x100000001b3);
        }
    }
}

fn scan_tree(
    directory: &Path,
    relative: &mut Vec<String>,
    state: &mut TreeScan,
    #[cfg(unix)] links: &mut BTreeMap<(u64, u64), (u64, u64)>,
) -> Result<(), StoreError> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt as _;
    let mut entries: Vec<_> = fs::read_dir(directory)
        .map_err(|error| io_error("读取受管机器目录", directory, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| io_error("读取受管机器目录", directory, error))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| io_error("检查目录条目", &path, error))?;
        if is_link_like(&metadata) {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                "受管机器目录内有链接或重解析点，无法证明清理不会跟随到外部位置",
            )
            .with_hint("检查并移除链接/重解析点本身后再试；TaoVM 不会删除链接目标"));
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        relative.push(name);
        state.entries = state.entries.saturating_add(1);
        state.feed(if metadata.is_dir() { b"D\0" } else { b"F\0" });
        state.feed(relative.join("/").as_bytes());
        state.feed(&metadata.len().to_le_bytes());
        let modified = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        state.feed(&modified.to_le_bytes());
        if metadata.is_dir() {
            scan_tree(
                &path,
                relative,
                state,
                #[cfg(unix)]
                links,
            )?;
        } else if metadata.is_file() {
            state.bytes = state.bytes.saturating_add(metadata.len());
            #[cfg(unix)]
            {
                let key = (metadata.dev(), metadata.ino());
                let slot = links.entry(key).or_insert((0, metadata.nlink()));
                slot.0 = slot.0.saturating_add(1);
            }
            #[cfg(not(unix))]
            let _ = &metadata;
        } else {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                "受管机器目录内有既非普通文件也非目录的条目",
            ));
        }
        relative.pop();
    }
    Ok(())
}

/// 删除日志目录；只创建一级真实目录，拒绝链接/非目录。
fn ensure_deletions_dir(data_root: &DataRoot) -> Result<PathBuf, StoreError> {
    let directory = data_root.root().join(DELETION_JOURNAL_DIR);
    match fs::symlink_metadata(&directory) {
        Ok(metadata) => {
            if is_link_like(&metadata) || !metadata.is_dir() {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    "删除日志位置是链接或不是目录",
                )
                .with_hint("保留现场并检查数据目录；TaoVM 不会跟随或覆盖它"));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&directory)
                .map_err(|error| io_error("创建删除日志目录", &directory, error))?;
        }
        Err(error) => return Err(io_error("读取删除日志目录", &directory, error)),
    }
    Ok(directory)
}

/// 单台机器的删除日志路径；UUID 已由类型约束为规范值，父目录再做一次校验。
pub fn deletion_journal_path(data_root: &DataRoot, id: MachineId) -> Result<PathBuf, StoreError> {
    let directory = data_root.root().join(DELETION_JOURNAL_DIR);
    let path = directory.join(format!("{}.json", id.canonical()));
    if path.parent() != Some(directory.as_path()) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            "删除日志路径不在数据根内",
        ));
    }
    Ok(path)
}

/// 原子写入一份新的删除日志；已有日志绝不覆盖，避免覆盖另一条未完成流程。
pub fn write_deletion_journal(
    data_root: &DataRoot,
    journal: &DeletionJournal,
) -> Result<(), StoreError> {
    let id = MachineId::parse(&journal.machine_id)
        .map_err(|_| StoreError::new(StoreErrorCode::InvalidValue, "删除日志的机器标识无效"))?;
    journal.validate(id)?;
    ensure_deletions_dir(data_root)?;
    let path = deletion_journal_path(data_root, id)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            return Err(
                StoreError::new(StoreErrorCode::Conflict, "已存在未完成的删除日志")
                    .with_hint("重启工作台让恢复流程先处理该日志，或保留现场并导出诊断"),
            );
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error("检查删除日志", &path, error)),
    }
    let bytes = serde_json::to_vec_pretty(journal).map_err(|error| {
        StoreError::new(
            StoreErrorCode::Internal,
            format!("删除日志序列化失败：{error}"),
        )
    })?;
    write_atomic(&path, &bytes).map_err(|error| io_error("写入删除日志", &path, error))
}

/// 读取全部符合 `<uuid>.json` 命名的删除日志。无关文件不接管、不删除；
/// 匹配命名的日志损坏时 fail closed，绝不猜测目标。
pub fn read_deletion_journals(data_root: &DataRoot) -> Result<Vec<DeletionJournal>, StoreError> {
    let directory = data_root.root().join(DELETION_JOURNAL_DIR);
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error("读取删除日志目录", &directory, error)),
        Ok(metadata) if is_link_like(&metadata) || !metadata.is_dir() => {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                "删除日志位置是链接或不是目录",
            ));
        }
        Ok(_) => {}
    }
    let mut names: Vec<_> = fs::read_dir(&directory)
        .map_err(|error| io_error("读取删除日志目录", &directory, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| io_error("读取删除日志目录", &directory, error))?;
    names.sort_by_key(|entry| entry.file_name());
    let mut journals = Vec::new();
    for entry in names {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        let Ok(id) = MachineId::parse(stem) else {
            continue;
        };
        let path = entry.path();
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| io_error("检查删除日志", &path, error))?;
        if is_link_like(&metadata) || !metadata.is_file() {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                "删除日志不是普通文件或链接，拒绝读取",
            )
            .with_hint("保留现场并导出诊断；TaoVM 不会跟随日志链接"));
        }
        let bytes = read_owned_file(&path)?
            .ok_or_else(|| StoreError::new(StoreErrorCode::Corrupt, "删除日志在读取前消失"))?;
        let journal: DeletionJournal = serde_json::from_slice(&bytes).map_err(|_| {
            StoreError::new(StoreErrorCode::Corrupt, "删除日志无法解析")
                .with_hint("保留数据目录并导出诊断；不要手工编辑或删除日志")
        })?;
        journal.validate(id)?;
        journals.push(journal);
    }
    Ok(journals)
}

/// 清理完成或回滚完成后移除日志；不存在是幂等的，但链接/目录拒绝删除。
pub fn remove_deletion_journal(data_root: &DataRoot, id: MachineId) -> Result<(), StoreError> {
    let path = deletion_journal_path(data_root, id)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if is_link_like(&metadata) || !metadata.is_file() => {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                "删除日志不是普通文件，拒绝移除",
            ));
        }
        Ok(_) => {
            fs::remove_file(&path).map_err(|error| io_error("移除删除日志", &path, error))?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error("检查删除日志", &path, error)),
    }
    Ok(())
}

/// 隔离区根目录 `machines/.taovm-trash`，惰性创建并拒绝链接。
fn ensure_trash_dir(data_root: &DataRoot) -> Result<PathBuf, StoreError> {
    ensure_real_directory(data_root.machines_dir(), "虚拟机目录")?;
    let directory = data_root.machines_dir().join(TRASH_DIR_NAME);
    match fs::symlink_metadata(&directory) {
        Ok(metadata) => {
            if is_link_like(&metadata) || !metadata.is_dir() {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    "删除隔离区是链接或不是目录",
                )
                .with_hint("保留现场并检查数据目录；TaoVM 不会跟随或覆盖它"));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&directory)
                .map_err(|error| io_error("创建删除隔离区", &directory, error))?;
        }
        Err(error) => return Err(io_error("读取删除隔离区", &directory, error)),
    }
    Ok(directory)
}

/// 生成不可预测、不可复用的隔离目录名；只由 UUID、进程号、时间与计数组成。
pub fn generate_tombstone_name(id: MachineId) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let sequence = TOMBSTONE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!(
        "{}-{}-{nanos:x}-{sequence:x}",
        id.canonical(),
        std::process::id()
    )
}

/// 解析并验证日志指向的隔离目录路径，确保它只能是 `machines/.taovm-trash`
/// 的直接子目录且名字以该机器 UUID 开头。
pub fn tombstone_path(
    data_root: &DataRoot,
    id: MachineId,
    tombstone: &str,
) -> Result<PathBuf, StoreError> {
    if !is_safe_component(tombstone) || !tombstone.starts_with(&format!("{}-", id.canonical())) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            "隔离目录名不在允许范围内",
        ));
    }
    let directory = data_root.machines_dir().join(TRASH_DIR_NAME);
    let path = directory.join(tombstone);
    if path.parent() != Some(directory.as_path()) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            "隔离目录路径越出数据根",
        ));
    }
    Ok(path)
}

/// 准备一个空的隔离目标路径（只创建数据根内的真实隔离区并确认目标不存在）。
///
/// 为什么这里不再直接改名：路径式 `fs::rename` 会在核验后重新解析源路径，
/// 给换入真实目录留下窗口。真正的移动由 Manager 调用传输层
/// `machine_tree::move_tree_verified`，在钉住的根句柄上核对完整清单后
/// 用同一句柄改名；本函数只负责不触碰源目录的目标准备。
pub fn prepare_tombstone_destination(
    data_root: &DataRoot,
    id: MachineId,
    tombstone: &str,
) -> Result<PathBuf, StoreError> {
    ensure_trash_dir(data_root)?;
    let target = tombstone_path(data_root, id, tombstone)?;
    match fs::symlink_metadata(&target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(
                StoreError::new(StoreErrorCode::Conflict, "删除隔离目标已存在")
                    .with_hint("保留现场并导出诊断；不会覆盖已有隔离目录"),
            );
        }
        Err(error) => return Err(io_error("检查删除隔离目标", &target, error)),
    }
    Ok(target)
}

/// 准备回滚恢复的目标路径：只读确认 `machines/` 是真实目录且原机器位置
/// 不存在；实际改名同样必须由句柄级 `move_tree_verified` 完成，防止在
/// 核验后按路径改名时被替换现场。
pub fn prepare_restore_destination(
    data_root: &DataRoot,
    id: MachineId,
) -> Result<PathBuf, StoreError> {
    ensure_real_directory(data_root.machines_dir(), "虚拟机目录")?;
    let original = data_root.machine_dir(id)?;
    match fs::symlink_metadata(&original) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(StoreError::new(
                StoreErrorCode::Conflict,
                "原机器目录已存在，拒绝覆盖回滚",
            )
            .with_hint("保留现场并导出诊断；不要手工合并两个目录"));
        }
        Err(error) => return Err(io_error("检查原机器目录", &original, error)),
    }
    Ok(original)
}

/// 只读预检隔离目录是否仍是这台机器的真实目录。允许根目录为空（崩溃发生在
/// 标记已移除、根目录尚未删除的窗口）；有内容却没有匹配标记时拒绝。
///
/// 本函数只做归属核对，不执行递归删除：真正的清理由 Manager 调用
/// `taovm_transfer::machine_tree` 的句柄级实现，避免在基础设施层留下可被
/// junction 替换利用的路径式删除入口。
pub fn verify_tombstone_dir(
    data_root: &DataRoot,
    id: MachineId,
    tombstone: &str,
) -> Result<PathBuf, StoreError> {
    ensure_real_directory(data_root.machines_dir(), "虚拟机目录")?;
    let directory = tombstone_path(data_root, id, tombstone)?;
    ensure_real_directory(&directory, "删除隔离目录")?;
    let canonical_machines = fs::canonicalize(data_root.machines_dir()).map_err(|error| {
        StoreError::new(
            StoreErrorCode::Io,
            format!("无法解析虚拟机目录规范路径：{error}"),
        )
    })?;
    let canonical_dir = fs::canonicalize(&directory).map_err(|error| {
        StoreError::new(
            StoreErrorCode::Io,
            format!("无法解析删除隔离目录规范路径：{error}"),
        )
    })?;
    let expected_trash = canonical_machines.join(TRASH_DIR_NAME);
    if !same_path(
        canonical_dir.parent().unwrap_or(Path::new("")),
        &expected_trash,
    ) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            "删除隔离目录经路径别名离开了隔离区",
        ));
    }
    let marker_path = directory.join(MACHINE_MARKER);
    match fs::symlink_metadata(&marker_path) {
        Ok(_) => {
            verify_marker(&directory, id)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut entries = fs::read_dir(&directory)
                .map_err(|error| io_error("读取删除隔离目录", &directory, error))?;
            if entries.next().is_some() {
                return Err(StoreError::new(
                    StoreErrorCode::ForeignData,
                    "删除隔离目录有内容但缺少匹配标记，拒绝继续清理",
                )
                .with_hint("保留现场并导出诊断；TaoVM 不会删除无法证明归属的文件"));
            }
        }
        Err(error) => return Err(io_error("检查删除隔离目录标记", &marker_path, error)),
    }
    Ok(directory)
}

/// 把带上下文的 I/O 失败映射为存储错误；消息只在本机界面/日志使用。
fn io_error(action: &str, path: &Path, error: io::Error) -> StoreError {
    StoreError::new(
        StoreErrorCode::Io,
        format!("{action}失败：{error}（{}）", path.display()),
    )
}

/// 测试与 Manager 恢复共用的路径状态判断。
pub fn path_kind(path: &Path) -> Result<Option<bool>, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata.is_dir())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error("检查路径状态", path, error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 每个测试只使用自己的临时数据根；Drop 只删除该根目录。
    struct TempRoot(PathBuf);

    impl TempRoot {
        /// 创建唯一临时根，绝不使用真实用户数据目录。
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "taovm-removal-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempRoot {
        /// 仅清理本测试创建的临时根目录。
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// 归属证明要求真实目录与匹配标记；只读文件与嵌套目录可在隔离区安全清理。
    #[test]
    fn verified_tree_round_trips_through_tombstone_and_journal() {
        let temp = TempRoot::new("tree");
        let root = DataRoot::open(&temp.0).unwrap();
        let id = MachineId::new_v4();
        let dir = root.ensure_machine_dir(id).unwrap();
        fs::create_dir_all(dir.join("nested")).unwrap();
        let file = dir.join("nested").join("readonly.bin");
        fs::write(&file, b"synthetic").unwrap();
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).unwrap();

        let tree = verify_owned_machine_tree(&root, id).unwrap();
        assert!(tree.entry_count >= 3);
        assert!(tree.file_bytes >= 9);
        let tombstone = generate_tombstone_name(id);
        let journal = DeletionJournal::new(id, 3, tombstone.clone());
        write_deletion_journal(&root, &journal).unwrap();
        let journals = read_deletion_journals(&root).unwrap();
        assert_eq!(journals, vec![journal]);
        let moved = prepare_tombstone_destination(&root, id, &tombstone).unwrap();
        // 仅测试夹具用标准库模拟已完成句柄验证后的目录移动；生产移动/回滚
        // 只走 `move_tree_verified`，基础设施层不保留路径式改名入口。
        fs::rename(&dir, &moved).unwrap();
        assert!(!dir.exists());
        assert!(moved.is_dir());
        let verified = verify_tombstone_dir(&root, id, &tombstone).unwrap();
        assert_eq!(verified, moved);
        let restored = prepare_restore_destination(&root, id).unwrap();
        fs::rename(&moved, &restored).unwrap();
        assert_eq!(restored, dir);
        assert!(dir.join("nested").join("readonly.bin").is_file());
        remove_deletion_journal(&root, id).unwrap();
        assert!(read_deletion_journals(&root).unwrap().is_empty());
    }

    /// 标记属于另一台机器或日志改写隔离目录名都必须阻断，不删除任何文件。
    #[test]
    fn marker_mismatch_and_bad_journal_are_rejected() {
        let temp = TempRoot::new("guard");
        let root = DataRoot::open(&temp.0).unwrap();
        let id = MachineId::new_v4();
        let other = MachineId::new_v4();
        let dir = root.ensure_machine_dir(id).unwrap();
        fs::write(dir.join("keep.bin"), b"keep").unwrap();
        let bad_marker = serde_json::json!({
            "format_version": PROJECTION_FORMAT_VERSION,
            "machine_id": other.canonical(),
        });
        fs::write(
            dir.join(MACHINE_MARKER),
            serde_json::to_vec(&bad_marker).unwrap(),
        )
        .unwrap();
        let error = verify_owned_machine_tree(&root, id).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::ForeignData);
        assert_eq!(fs::read(dir.join("keep.bin")).unwrap(), b"keep");

        let journal = DeletionJournal::new(id, 2, "../escape".to_owned());
        let error = write_deletion_journal(&root, &journal).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::UnsafePath);
        assert!(!root.root().join(DELETION_JOURNAL_DIR).exists());
    }
}
