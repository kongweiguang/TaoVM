// @author kongweiguang
//! 挂载授权与批准台账。
//!
//! 新增挂载必须由用户显式确认，且批准一次性、不可复用。批准记录了规范化后的
//! 真实目录、目标来宾、读写模式与随机 nonce；数据面只接受同一台账签发、未被
//! 使用且字段一致的批准。这样即使调用方把批准对象传给另一台虚拟机或另一个
//! 服务实例，也会被拒绝。
//!
//! 默认只读：`MountRequest::new` 产生只读请求，读写必须由用户在处理批准时
//! 显式选择，避免“添加共享”顺手获得写权限。

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::digest::{Digest, DigestHasher};
use crate::error::TransferError;
use crate::limits::TransferLimits;
use crate::path::{FileName, PathIdentity, canonical_directory, is_link_or_reparse};

/// 最近待批准请求上限；防止调用方不断申请而不处理。
const MAX_PENDING_APPROVALS: usize = 32;
/// 已签发但尚未消费的批准上限；防止长期不消费导致台账增长。
const MAX_UNUSED_APPROVALS: usize = 64;

/// 挂载访问模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountAccess {
    /// 只读；可以作为发送源，但不能作为写入目标。
    #[default]
    ReadOnly,
    /// 读写；只有显式批准才可获得。
    ReadWrite,
}

impl MountAccess {
    /// 是否允许对端写入。
    pub fn allows_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// 挂载标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "Uuid", into = "Uuid")]
pub struct MountId(Uuid);

impl MountId {
    /// 由服务内部生成，外部只能通过添加挂载获得。
    pub(crate) fn generate() -> Self {
        Self(Uuid::new_v4())
    }

    /// 由持久化共享标识恢复；只允许同一 crate 内的共享台账调用。
    ///
    /// 稳定标识让已批准的共享在宿主重启后仍使用同一 UUID。外部仍只能通过
    /// 服务返回的挂载列表获得标识，不能自行构造。
    pub(crate) fn from_share(share: Uuid) -> Result<Self, TransferError> {
        Self::try_from(share)
    }

    /// 读取底层 UUID。
    pub fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl TryFrom<Uuid> for MountId {
    type Error = TransferError;

    fn try_from(value: Uuid) -> Result<Self, Self::Error> {
        if value.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "mount id must not be nil",
            });
        }
        Ok(Self(value))
    }
}

impl From<MountId> for Uuid {
    fn from(value: MountId) -> Self {
        value.0
    }
}

/// 用户可见的挂载请求。
#[derive(Clone, PartialEq, Eq)]
pub struct MountRequest {
    root: PathBuf,
    remote_machine: Uuid,
    access: MountAccess,
}

impl fmt::Debug for MountRequest {
    /// 不输出用户目录；界面可以自行展示原始路径。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MountRequest")
            .field("remote_machine", &self.remote_machine)
            .field("access", &self.access)
            .finish_non_exhaustive()
    }
}

impl MountRequest {
    /// 创建默认只读请求。
    pub fn new(root: impl Into<PathBuf>, remote_machine: Uuid) -> Self {
        Self {
            root: root.into(),
            remote_machine,
            access: MountAccess::ReadOnly,
        }
    }

    /// 显式改成读写；只应在用户界面确认“允许来宾写入”时调用。
    pub fn with_access(mut self, access: MountAccess) -> Self {
        self.access = access;
        self
    }

    /// 请求的宿主目录。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 目标来宾机器。
    pub fn remote_machine(&self) -> Uuid {
        self.remote_machine
    }

    /// 请求的访问模式。
    pub fn access(&self) -> MountAccess {
        self.access
    }
}

/// 待批准请求标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApprovalRequestId(Uuid);

impl ApprovalRequestId {
    /// 读取底层 UUID，供界面关联。
    pub fn as_uuid(self) -> Uuid {
        self.0
    }
}

/// 用户确认结果。
///
/// 这不是认证凭据，而是把“用户点过确认”这一事实显式带进调用链；台账仍然
/// 只接受自己签发的一次性批准。构造函数只应在真实用户手势的处理函数里调用。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserConfirmation {
    request_id: ApprovalRequestId,
    approved: bool,
}

impl UserConfirmation {
    /// 用户同意该请求。
    pub fn approve(request_id: ApprovalRequestId) -> Self {
        Self {
            request_id,
            approved: true,
        }
    }

    /// 用户拒绝该请求。
    pub fn decline(request_id: ApprovalRequestId) -> Self {
        Self {
            request_id,
            approved: false,
        }
    }
}

/// 一次性挂载批准。
///
/// 字段私有且不实现 `Clone`，只能由 [`ApprovalLedger`] 签发；消费时移除签发
/// 记录，复制或重放都不再生效。
pub struct UserApproval {
    record: ApprovalRecord,
}

impl UserApproval {
    /// 批准标识，仅用于界面关联与审计。
    pub fn id(&self) -> Uuid {
        self.record.id
    }
}

impl fmt::Debug for UserApproval {
    /// 不输出挂载路径或 nonce。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "UserApproval({})", self.record.id)
    }
}

/// 已签发批准记录。
///
/// 只保留消费时需要的字段；请求标识与 nonce 已参与摘要计算，不再重复保存。
struct ApprovalRecord {
    id: Uuid,
    canonical_root: PathBuf,
    remote_machine: Uuid,
    access: MountAccess,
    digest: Digest,
}

/// 待用户处理的请求。
struct PendingApproval {
    canonical_root: PathBuf,
    remote_machine: Uuid,
    access: MountAccess,
    nonce: Uuid,
}

/// 批准台账。
pub(crate) struct ApprovalLedger {
    reserved_root: PathBuf,
    pending: BTreeMap<Uuid, PendingApproval>,
    issued: BTreeMap<Uuid, ApprovalRecord>,
}

impl ApprovalLedger {
    /// 创建台账；`reserved_root` 是暂存区，任何挂载都不得与它重叠。
    pub(crate) fn new(reserved_root: PathBuf) -> Self {
        Self {
            reserved_root,
            pending: BTreeMap::new(),
            issued: BTreeMap::new(),
        }
    }

    /// 登记用户请求并返回待批准标识。
    pub(crate) fn request(
        &mut self,
        request: MountRequest,
    ) -> Result<ApprovalRequestId, TransferError> {
        if request.remote_machine.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "mount target machine must not be nil",
            });
        }
        if self.pending.len() >= MAX_PENDING_APPROVALS {
            return Err(TransferError::LimitExceeded {
                limit: "pending_approvals",
            });
        }
        let canonical_root = canonical_directory(&request.root)?;
        if canonical_root.parent().is_none() {
            return Err(TransferError::PathRejected {
                reason: "filesystem root cannot be shared",
            });
        }
        if paths_overlap(&canonical_root, &self.reserved_root) {
            return Err(TransferError::PathRejected {
                reason: "mount root overlaps the staging area",
            });
        }
        let id = Uuid::new_v4();
        self.pending.insert(
            id,
            PendingApproval {
                canonical_root,
                remote_machine: request.remote_machine,
                access: request.access,
                nonce: Uuid::new_v4(),
            },
        );
        Ok(ApprovalRequestId(id))
    }

    /// 由用户确认请求并签发一次性批准。
    ///
    /// 请求在确认后立即从待处理表移除，重复确认会失败；批准本身再由
    /// [`Self::consume`] 标记已使用。
    pub(crate) fn confirm(
        &mut self,
        request_id: ApprovalRequestId,
        confirmation: UserConfirmation,
    ) -> Result<UserApproval, TransferError> {
        if confirmation.request_id != request_id {
            return Err(TransferError::ApprovalInvalid {
                reason: "confirmation does not match request",
            });
        }
        if !confirmation.approved {
            return Err(TransferError::ApprovalInvalid {
                reason: "user declined the request",
            });
        }
        if self.issued.len() >= MAX_UNUSED_APPROVALS {
            return Err(TransferError::LimitExceeded {
                limit: "unused_approvals",
            });
        }
        let pending = self
            .pending
            .remove(&request_id.0)
            .ok_or(TransferError::ApprovalInvalid {
                reason: "approval request is no longer pending",
            })?;
        let id = Uuid::new_v4();
        let digest = approval_digest(request_id.0, &pending, &pending.canonical_root);
        let record = ApprovalRecord {
            id,
            canonical_root: pending.canonical_root,
            remote_machine: pending.remote_machine,
            access: pending.access,
            digest,
        };
        let issued = ApprovalRecord {
            id: record.id,
            canonical_root: record.canonical_root.clone(),
            remote_machine: record.remote_machine,
            access: record.access,
            digest: record.digest,
        };
        self.issued.insert(id, issued);
        Ok(UserApproval { record })
    }

    /// 读取批准字段，供添加挂载前做重复检查。
    pub(crate) fn describe(
        &self,
        approval: &UserApproval,
    ) -> Result<(PathBuf, Uuid, MountAccess), TransferError> {
        let record =
            self.issued
                .get(&approval.record.id)
                .ok_or(TransferError::ApprovalInvalid {
                    reason: "approval was not issued by this service",
                })?;
        if record.digest != approval.record.digest {
            return Err(TransferError::ApprovalInvalid {
                reason: "approval digest does not match",
            });
        }
        Ok((
            record.canonical_root.clone(),
            record.remote_machine,
            record.access,
        ))
    }

    /// 消费批准，返回绑定后的挂载参数。
    pub(crate) fn consume(
        &mut self,
        approval: UserApproval,
    ) -> Result<(PathBuf, Uuid, MountAccess), TransferError> {
        let record = approval.record;
        // 签发记录在消费时移除，因此同一批准值第二次消费必然找不到记录；
        // 这样不需要额外的“已使用”集合，台账也不会无限增长。
        let stored = self
            .issued
            .remove(&record.id)
            .ok_or(TransferError::ApprovalInvalid {
                reason: "approval was already used or was not issued by this service",
            })?;
        if stored.digest != record.digest {
            return Err(TransferError::ApprovalInvalid {
                reason: "approval digest does not match",
            });
        }
        Ok((stored.canonical_root, stored.remote_machine, stored.access))
    }
}

/// 已批准的挂载。
///
/// 根路径已规范化且不含链接；`remote_machine` 限定只有该来宾可以使用。
pub struct MountGrant {
    id: MountId,
    root: PathBuf,
    remote_machine: Uuid,
    access: MountAccess,
    /// 批准时记录的真实目录身份；每次读取都复核，替换目录后旧授权不再可用。
    identity: crate::path::PathIdentity,
    /// 用户授权的单调版本；撤销后版本前进，旧证据不能复活。
    auth_version: u64,
}

impl MountGrant {
    /// 挂载标识。
    pub fn id(&self) -> MountId {
        self.id
    }

    /// 规范化后的宿主目录；仅本地使用，不应写入通道。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 该挂载授权的目标来宾。
    pub fn remote_machine(&self) -> Uuid {
        self.remote_machine
    }

    /// 访问模式。
    pub fn access(&self) -> MountAccess {
        self.access
    }

    /// 批准时的目录身份。
    pub fn identity(&self) -> crate::path::PathIdentity {
        self.identity
    }

    /// 用户授权版本。
    pub fn auth_version(&self) -> u64 {
        self.auth_version
    }
}

impl fmt::Debug for MountGrant {
    /// 只显示标识与权限，不输出用户目录。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MountGrant")
            .field("id", &self.id)
            .field("access", &self.access)
            .finish_non_exhaustive()
    }
}

/// 挂载注册表。
#[derive(Default)]
pub(crate) struct MountRegistry {
    grants: BTreeMap<MountId, MountGrant>,
}

impl MountRegistry {
    /// 插入新挂载；同一真实目录对同一来宾只允许一次。
    pub(crate) fn insert(
        &mut self,
        root: PathBuf,
        remote_machine: Uuid,
        access: MountAccess,
    ) -> Result<MountId, TransferError> {
        if self.has_root_peer(&root, remote_machine) {
            return Err(TransferError::AlreadyExists);
        }
        let identity = crate::path::PathIdentity::of_path(&root)?;
        let id = MountId::generate();
        self.insert_with_id(id, root, remote_machine, access, identity, 1)?;
        Ok(id)
    }

    /// 用指定标识安装一个已持久化的共享；调用方已核对身份与版本。
    pub(crate) fn insert_with_id(
        &mut self,
        id: MountId,
        root: PathBuf,
        remote_machine: Uuid,
        access: MountAccess,
        identity: crate::path::PathIdentity,
        auth_version: u64,
    ) -> Result<(), TransferError> {
        if self.grants.contains_key(&id) || self.has_root_peer(&root, remote_machine) {
            return Err(TransferError::AlreadyExists);
        }
        if auth_version == 0 {
            return Err(TransferError::InvalidInput {
                reason: "share authorization version must be at least 1",
            });
        }
        self.grants.insert(
            id,
            MountGrant {
                id,
                root,
                remote_machine,
                access,
                identity,
                auth_version,
            },
        );
        Ok(())
    }

    /// 移除挂载；返回被移除的授权供撤销清理。
    pub(crate) fn remove(&mut self, id: MountId) -> Option<MountGrant> {
        self.grants.remove(&id)
    }

    /// 按标识读取。
    pub(crate) fn get(&self, id: MountId) -> Option<&MountGrant> {
        self.grants.get(&id)
    }

    /// 遍历所有挂载。
    pub(crate) fn values(&self) -> impl Iterator<Item = &MountGrant> {
        self.grants.values()
    }

    /// 是否已经存在同一目录与来宾的挂载。
    pub(crate) fn has_root_peer(&self, root: &Path, remote_machine: Uuid) -> bool {
        self.grants
            .values()
            .any(|grant| grant.remote_machine == remote_machine && same_path(&grant.root, root))
    }
}

/// 一次性拖放源授权标识。
///
/// 该标识只存在于宿主进程内：它把用户刚刚拖入的宿主文件绑定到一次传输，
/// 既不进入持久共享台账，也不会被序列化到任何来宾帧里。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DropFileId(Uuid);

impl DropFileId {
    /// 生成新的随机授权标识；只有服务内部能为一次拖放签发。
    pub(crate) fn generate() -> Self {
        Self(Uuid::new_v4())
    }

    /// 读取底层 UUID，供宿主内部任务表关联。
    pub fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Debug for DropFileId {
    /// 只显示随机标识，不携带任何宿主路径。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "DropFileId({})", self.0)
    }
}

/// 一次拖放源授权的公开描述；不包含宿主本地路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropFileGrant {
    id: DropFileId,
    machine: Uuid,
    name: FileName,
    byte_len: u64,
}

impl DropFileGrant {
    /// 宿主内部关联一次传输的授权标识。
    pub fn id(&self) -> DropFileId {
        self.id
    }

    /// 该授权只允许发送给这台来宾。
    pub fn machine(&self) -> Uuid {
        self.machine
    }

    /// 经过跨平台名称校验的展示/落点名称。
    pub fn name(&self) -> &FileName {
        &self.name
    }

    /// 授权时确认的普通文件字节数。
    pub fn byte_len(&self) -> u64 {
        self.byte_len
    }
}

/// 拖放源校验失败原因。
///
/// 单独建枚举而不是复用泛化 I/O 错误：界面必须能明确告诉用户“目录不支持”、
/// “符号链接/重解析点被拒绝”等具体原因，而不是统一显示读取失败。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropSourceError {
    /// 路径不是绝对路径。
    NotAbsolute,
    /// 首版不支持目录拖放。
    Directory,
    /// 符号链接或 Windows 重解析点/目录联接。
    LinkOrReparse,
    /// 普通文件之外的对象（设备、管道等）。
    NotRegularFile,
    /// 多硬链接文件可能把内容带出授权范围。
    HardLink,
    /// 名称不是合法 UTF-8 或不满足跨平台单段名称限制。
    InvalidName,
    /// 超过单文件字节上限。
    TooLarge { limit: u64 },
    /// 读取元数据/打开文件失败。
    Io { kind: std::io::ErrorKind },
    /// 授权后文件被替换或大小变化。
    FileChanged,
}

impl DropSourceError {
    /// 稳定原因码；界面与测试只依赖该码，不解析底层错误文本。
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAbsolute => "drop_not_absolute",
            Self::Directory => "drop_directory",
            Self::LinkOrReparse => "drop_link_or_reparse",
            Self::NotRegularFile => "drop_not_regular_file",
            Self::HardLink => "drop_hard_link",
            Self::InvalidName => "drop_invalid_name",
            Self::TooLarge { .. } => "drop_too_large",
            Self::Io { .. } => "drop_io_error",
            Self::FileChanged => "drop_file_changed",
        }
    }

    /// 稳定的英文原因，供日志/诊断使用；不包含宿主绝对路径。
    pub fn reason(&self) -> &'static str {
        match self {
            Self::NotAbsolute => "drop source path must be absolute",
            Self::Directory => "directories are not supported by drag-drop upload",
            Self::LinkOrReparse => "symbolic link or reparse point is not allowed",
            Self::NotRegularFile => "drop source is not a regular file",
            Self::HardLink => "hard-linked file is not allowed",
            Self::InvalidName => "drop source file name is not valid",
            Self::TooLarge { .. } => "drop source exceeds the file size limit",
            Self::Io { .. } => "drop source could not be read",
            Self::FileChanged => "drop source changed after authorization",
        }
    }
}

impl fmt::Display for DropSourceError {
    /// 输出稳定码与原因，不把路径或文件内容带进日志。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code(), self.reason())
    }
}

impl std::error::Error for DropSourceError {}

/// 已通过校验的一次性拖放源；路径只在宿主本地保存。
pub(crate) struct ValidatedDropSource {
    pub(crate) path: PathBuf,
    pub(crate) identity: PathIdentity,
    pub(crate) name: FileName,
    pub(crate) byte_len: u64,
}

impl fmt::Debug for ValidatedDropSource {
    /// 调试输出不包含宿主路径，只保留名称、大小与身份是否绑定。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedDropSource")
            .field("name", &self.name.as_str())
            .field("byte_len", &self.byte_len)
            .finish_non_exhaustive()
    }
}

/// 把系统错误收敛为不泄露路径的拖放源错误。
fn io_drop_error(error: std::io::Error) -> DropSourceError {
    DropSourceError::Io { kind: error.kind() }
}

/// 映射身份查询错误：链接/重解析点保留专门原因，其余按 I/O 处理。
fn identity_drop_error(error: TransferError) -> DropSourceError {
    match error {
        TransferError::PathRejected { reason }
            if reason.contains("symbolic link") || reason.contains("reparse") =>
        {
            DropSourceError::LinkOrReparse
        }
        TransferError::Io { kind } => DropSourceError::Io { kind },
        _ => DropSourceError::FileChanged,
    }
}

/// 打开宿主文件本身而不是链接目标。
///
/// Windows 通过 crate 内的窄句柄适配使用 `FILE_FLAG_OPEN_REPARSE_POINT`；
/// Unix 在打开前用 `symlink_metadata` 拒绝链接，打开后再比较句柄与路径身份，
/// 缩小检查与打开之间的替换窗口。
fn open_drop_file(path: &Path) -> Result<std::fs::File, DropSourceError> {
    #[cfg(windows)]
    {
        crate::win_file_identity::open_read_no_follow(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                DropSourceError::LinkOrReparse
            } else if error.kind() == std::io::ErrorKind::InvalidInput {
                DropSourceError::NotRegularFile
            } else {
                io_drop_error(error)
            }
        })
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(path).map_err(io_drop_error)
    }
}

/// 校验并打开一个只需要读取的拖放源。
///
/// 授权与真正发送前都调用这里：先看 `symlink_metadata`（不跟随链接）明确指出
/// 目录/链接/特殊文件，再打开文件并比较路径与句柄身份；任何不一致都说明文件在
/// 校验后被替换，拒绝继续发送。
pub(crate) fn open_validated_drop_source(
    path: &Path,
) -> Result<(std::fs::File, PathIdentity, u64), DropSourceError> {
    if !path.is_absolute() {
        return Err(DropSourceError::NotAbsolute);
    }
    let metadata = std::fs::symlink_metadata(path).map_err(io_drop_error)?;
    if is_link_or_reparse(&metadata) {
        return Err(DropSourceError::LinkOrReparse);
    }
    if metadata.is_dir() {
        return Err(DropSourceError::Directory);
    }
    if !metadata.is_file() {
        return Err(DropSourceError::NotRegularFile);
    }
    let file = open_drop_file(path)?;
    let opened_metadata = file.metadata().map_err(io_drop_error)?;
    if !opened_metadata.is_file() {
        return Err(DropSourceError::NotRegularFile);
    }
    let listed_identity = PathIdentity::of_path(path).map_err(identity_drop_error)?;
    let opened_identity = PathIdentity::of_file(&file).map_err(identity_drop_error)?;
    if listed_identity != opened_identity {
        let current = std::fs::symlink_metadata(path).map_err(io_drop_error)?;
        return Err(if is_link_or_reparse(&current) {
            DropSourceError::LinkOrReparse
        } else {
            DropSourceError::FileChanged
        });
    }
    crate::path::reject_hard_linked_file(&file).map_err(|error| match error {
        TransferError::PathRejected { reason } if reason.contains("hard-linked") => {
            DropSourceError::HardLink
        }
        other => identity_drop_error(other),
    })?;
    // 打开后再次确认路径仍指向同一真实文件，避免授权/发送读取到刚被换成链接的
    // 另一个对象；这里仍与既有挂载传输保持同等级的 TOCTOU 边界。
    let current = std::fs::symlink_metadata(path).map_err(io_drop_error)?;
    if is_link_or_reparse(&current) {
        return Err(DropSourceError::LinkOrReparse);
    }
    if PathIdentity::of_path(path).map_err(identity_drop_error)? != opened_identity {
        return Err(DropSourceError::FileChanged);
    }
    Ok((file, opened_identity, opened_metadata.len()))
}

/// 校验一个宿主拖放源并返回一次性授权描述。
///
/// 只接受绝对路径的普通文件；目录、符号链接/重解析点、特殊文件、多硬链接、
/// 非法跨平台名称与超限文件都在这里明确拒绝。桌面/Explorer 原生扩展不在本层。
pub(crate) fn validate_drop_source(
    path: &Path,
    remote_machine: Uuid,
    limits: &TransferLimits,
) -> Result<(ValidatedDropSource, DropFileGrant), DropSourceError> {
    if remote_machine.is_nil() {
        return Err(DropSourceError::InvalidName);
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(DropSourceError::InvalidName)
        .and_then(|name| FileName::parse(name).map_err(|_| DropSourceError::InvalidName))?;
    let (_file, identity, byte_len) = open_validated_drop_source(path)?;
    if byte_len > limits.max_file_bytes {
        return Err(DropSourceError::TooLarge {
            limit: limits.max_file_bytes,
        });
    }
    let id = DropFileId::generate();
    let grant = DropFileGrant {
        id,
        machine: remote_machine,
        name: name.clone(),
        byte_len,
    };
    let source = ValidatedDropSource {
        path: path.to_path_buf(),
        identity,
        name,
        byte_len,
    };
    Ok((source, grant))
}

/// 计算批准摘要。
///
/// 每个字段带长度前缀，避免路径与 UUID 拼接产生歧义；摘要只用于证明批准
/// 字段未被篡改，随机 nonce 保证同一请求多次确认也不可互换。
fn approval_digest(request_id: Uuid, pending: &PendingApproval, root: &Path) -> Digest {
    let mut hasher = DigestHasher::new();
    hasher.update(b"taovm-transfer-mount-approval-v1");
    let path_bytes = root.as_os_str().as_encoded_bytes();
    for field in [
        request_id.as_bytes().as_slice(),
        pending.nonce.as_bytes().as_slice(),
        pending.remote_machine.as_bytes().as_slice(),
        path_bytes,
        &[access_byte(pending.access)],
    ] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.finish()
}

/// 把访问模式编码为单字节，避免依赖枚举序号。
fn access_byte(access: MountAccess) -> u8 {
    match access {
        MountAccess::ReadOnly => 0,
        MountAccess::ReadWrite => 1,
    }
}

/// 判断两个真实路径是否重叠（相等或互为祖先）。
fn paths_overlap(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        let left = normalized_path(left);
        let right = normalized_path(right);
        is_under(&left, &right) || is_under(&right, &left)
    }
    #[cfg(not(windows))]
    {
        left.starts_with(right) || right.starts_with(left)
    }
}

/// 判断两个真实路径是否相同；Windows 下大小写不敏感。
fn same_path(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        normalized_path(left) == normalized_path(right)
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

/// Windows 路径规范化：去尾部分隔符并转小写，仅用于包含关系判断。
#[cfg(windows)]
fn normalized_path(path: &Path) -> String {
    path.to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_lowercase()
}

/// 判断 child 是否位于 parent 内（含相等）。
#[cfg(windows)]
fn is_under(parent: &str, child: &str) -> bool {
    child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('\\') || rest.starts_with('/'))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn service_root() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("taovm-mount-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap()
    }

    /// 批准只能使用一次；同一批准第二次消费必须失败。
    #[test]
    fn approval_is_single_use() {
        let base = service_root();
        let mount_root = base.path().join("share");
        std::fs::create_dir(&mount_root).unwrap();
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ApprovalLedger::new(std::fs::canonicalize(&staging).unwrap());
        let request = ledger
            .request(MountRequest::new(&mount_root, Uuid::from_u128(7)))
            .unwrap();
        let approval = ledger
            .confirm(request, UserConfirmation::approve(request))
            .unwrap();
        assert!(ledger.consume(approval).is_ok());
        // 第二次确认同一请求也不应再签发。
        assert!(matches!(
            ledger.confirm(request, UserConfirmation::approve(request)),
            Err(TransferError::ApprovalInvalid { .. })
        ));
    }

    /// 拒绝的请求不能签发批准；确认必须指向同一请求。
    #[test]
    fn declined_or_mismatched_confirmation_is_rejected() {
        let base = service_root();
        let mount_root = base.path().join("share");
        std::fs::create_dir(&mount_root).unwrap();
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ApprovalLedger::new(std::fs::canonicalize(&staging).unwrap());
        let request = ledger
            .request(MountRequest::new(&mount_root, Uuid::from_u128(7)))
            .unwrap();
        assert!(
            ledger
                .confirm(request, UserConfirmation::decline(request))
                .is_err()
        );
        let other = ledger
            .request(MountRequest::new(&mount_root, Uuid::from_u128(8)))
            .unwrap();
        assert!(
            ledger
                .confirm(other, UserConfirmation::approve(request))
                .is_err()
        );
    }

    /// 拖放源只接受绝对路径普通文件；目录、符号链接/重解析点、硬链接与
    /// 超限文件在授权阶段明确拒绝，不能混入后续传输流程。
    #[test]
    fn drop_source_validation_rejects_non_regular_and_unsafe_sources() {
        let base = service_root();
        let limits = TransferLimits::default();
        let machine = Uuid::from_u128(7);
        let file = base.path().join("正常 文件.txt");
        std::fs::write(&file, b"hello").unwrap();
        let (_source, grant) = validate_drop_source(&file, machine, &limits).unwrap();
        assert_eq!(grant.name().as_str(), "正常 文件.txt");
        assert_eq!(grant.byte_len(), 5);

        let relative = Path::new("relative.txt");
        assert_eq!(
            validate_drop_source(relative, machine, &limits).unwrap_err(),
            DropSourceError::NotAbsolute
        );
        let directory = base.path().join("目录");
        std::fs::create_dir(&directory).unwrap();
        assert_eq!(
            validate_drop_source(&directory, machine, &limits).unwrap_err(),
            DropSourceError::Directory
        );
        let link = base.path().join("链接.txt");
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_file(&file, &link).is_ok();
        #[cfg(not(windows))]
        let created = std::os::unix::fs::symlink(&file, &link).is_ok();
        if created {
            assert_eq!(
                validate_drop_source(&link, machine, &limits).unwrap_err(),
                DropSourceError::LinkOrReparse
            );
        }
        let hard = base.path().join("硬链接.txt");
        if std::fs::hard_link(&file, &hard).is_ok() {
            assert_eq!(
                validate_drop_source(&hard, machine, &limits).unwrap_err(),
                DropSourceError::HardLink
            );
        }
        let oversized = base.path().join("大文件.txt");
        std::fs::write(&oversized, b"hello").unwrap();
        let small = TransferLimits {
            max_file_bytes: 3,
            ..TransferLimits::default()
        };
        assert_eq!(
            validate_drop_source(&oversized, machine, &small).unwrap_err(),
            DropSourceError::TooLarge { limit: 3 }
        );
    }

    /// 祖先目录是符号链接/重解析点时，即使末级是真实目录也必须拒绝挂载。
    #[test]
    fn ancestor_link_chain_is_rejected_for_mounts() {
        let base = service_root();
        let real_parent = base.path().join("real-parent");
        std::fs::create_dir(&real_parent).unwrap();
        let real_child = real_parent.join("download");
        std::fs::create_dir(&real_child).unwrap();
        let link_parent = base.path().join("link-parent");
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_dir(&real_parent, &link_parent).is_ok();
        #[cfg(not(windows))]
        let created = std::os::unix::fs::symlink(&real_parent, &link_parent).is_ok();
        if !created {
            return;
        }
        let linked_child = link_parent.join("download");
        assert!(crate::path::validate_real_directory_chain(&linked_child).is_err());
        assert!(crate::path::canonical_directory(&linked_child).is_err());
        // POSIX 尾部 `/` 或 `/.` 不得让 symlink_metadata 跟随末级链接绕过检查。
        let trailing = PathBuf::from(format!("{}/", linked_child.display()));
        let dot = PathBuf::from(format!("{}/.", linked_child.display()));
        assert!(crate::path::validate_real_directory_chain(&trailing).is_err());
        assert!(crate::path::validate_real_directory_chain(&dot).is_err());
        let link_root_trailing = PathBuf::from(format!("{}/", link_parent.display()));
        assert!(crate::path::canonical_directory(&link_root_trailing).is_err());
        let link_root_dot = PathBuf::from(format!("{}/.", link_parent.display()));
        assert!(crate::path::canonical_directory(&link_root_dot).is_err());
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ApprovalLedger::new(std::fs::canonicalize(&staging).unwrap());
        assert!(
            ledger
                .request(MountRequest::new(&linked_child, Uuid::from_u128(7)))
                .is_err()
        );
    }

    /// macOS 只放行固定系统根别名（/var、/tmp、/etc -> private/*）；用户链接
    /// 仍由通用链检查拒绝，且尾部 `/` / `/.` 不改变判定。
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_system_aliases_are_allowed_but_user_links_are_not() {
        assert!(crate::path::validate_real_directory_chain(Path::new("/tmp")).is_ok());
        if Path::new("/var/tmp").is_dir() {
            assert!(crate::path::validate_real_directory_chain(Path::new("/var/tmp")).is_ok());
        }
        let base = service_root();
        let real = base.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = base.path().join("user-link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(crate::path::validate_real_directory_chain(&link).is_err());
        let trailing = PathBuf::from(format!("{}/", link.display()));
        assert!(crate::path::validate_real_directory_chain(&trailing).is_err());
    }

    /// 暂存区不能被挂载；父目录覆盖暂存区也必须拒绝。
    #[test]
    fn staging_overlap_is_rejected() {
        let base = service_root();
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ApprovalLedger::new(std::fs::canonicalize(&staging).unwrap());
        assert!(
            ledger
                .request(MountRequest::new(&staging, Uuid::from_u128(7)))
                .is_err()
        );
        assert!(
            ledger
                .request(MountRequest::new(base.path(), Uuid::from_u128(7)))
                .is_err()
        );
    }
}
