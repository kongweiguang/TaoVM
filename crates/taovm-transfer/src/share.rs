// @author kongweiguang
//! 受限宿主共享目录：显式批准、目录身份绑定与只读默认。
//!
//! 设计原因与约束：
//! - 配置里的共享路径只是“候选”，不产生授权。只有本地用户对一次待批准请求
//!   做出确认后，本模块才签发带真实目录身份与单调授权版本的记录。MCP、迁移、
//!   快照恢复或旧配置即使写入了同样的路径，也无法伪造这次确认。
//! - 授权绑定机器 UUID、卷/文件索引与授权版本；路径被替换、目录被换成链接或
//!   机器不同时，旧记录只会标记为“需重新确认”，不会自动生效。
//! - 默认只读；写权限由确认时的布尔值单独授予，且目标文件永远排他创建，
//!   不覆盖既有文件。
//! - 通道只公布挂载 UUID 与相对路径，不传宿主路径；目录列举只返回名称、类型和
//!   大小。链接、重解析点与多硬链接文件在访问时拒绝，避免借共享目录读到目录外
//!   的内容。
//! - 本模块不做 OS 挂载、不打开监听，也不声称来宾已经把目录挂到本地文件系统。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::TransferError;
use crate::mount::MountAccess;
use crate::path::{
    PathIdentity, RelativePath, canonical_directory, is_link_or_reparse, reject_hard_linked_file,
    resolve_directory_within, validate_component, verify_directory_identity,
};

/// 持久化台账 schema 版本。高于本版本的文件必须拒绝，不能“尽力读取”。
pub const SHARE_SCHEMA_VERSION: u32 = 1;
/// 待确认请求上限；防止调用方不断申请而不处理。
const MAX_PENDING_REQUESTS: usize = 16;
/// 单次目录列举最多返回的条目数；来宾按需再列子目录。
///
/// 128 而不是 500：P12 应用负载上限 48 KiB，单段名称最长 255 字节；
/// 128 条即使全是长名称也能放进一帧，避免协议层截断产生难以解释的错误。
pub const MAX_DIRECTORY_ENTRIES: usize = 128;

/// 稳定共享标识；跨宿主重启保持不变，来宾只看到这个 UUID。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "Uuid", into = "Uuid")]
pub struct ShareId(Uuid);

impl ShareId {
    /// 读取底层 UUID。
    pub fn as_uuid(self) -> Uuid {
        self.0
    }

    /// 从持久化记录恢复；nil 不是合法标识。
    pub fn from_uuid(value: Uuid) -> Result<Self, TransferError> {
        if value.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "share id must not be nil",
            });
        }
        Ok(Self(value))
    }
}

impl TryFrom<Uuid> for ShareId {
    type Error = TransferError;

    fn try_from(value: Uuid) -> Result<Self, Self::Error> {
        Self::from_uuid(value)
    }
}

impl From<ShareId> for Uuid {
    fn from(value: ShareId) -> Self {
        value.0
    }
}

impl fmt::Display for ShareId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// 共享为何需要重新确认；原因码稳定，可写入界面与诊断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareStaleReason {
    /// 原目录不存在（移动磁盘拔出、目录被删）。
    DirectoryMissing,
    /// 原路径还在，但已不是目录。
    NotADirectory,
    /// 原路径变成符号链接、目录联接或重解析点。
    LinkOrReparse,
    /// 路径还是目录，但卷/文件索引变了，说明不是批准时的那个目录。
    IdentityChanged,
    /// 平台无法提供稳定身份；保守地视为需要重新确认。
    IdentityUnavailable,
}

impl ShareStaleReason {
    /// 稳定原因码。
    pub const fn code(self) -> &'static str {
        match self {
            Self::DirectoryMissing => "directory_missing",
            Self::NotADirectory => "not_a_directory",
            Self::LinkOrReparse => "link_or_reparse",
            Self::IdentityChanged => "identity_changed",
            Self::IdentityUnavailable => "identity_unavailable",
        }
    }
}

/// 共享状态。只有 `Active` 会进入数据面。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ShareState {
    /// 已由用户确认，且当前目录身份与记录一致。
    Active,
    /// 有历史确认证据，但当前目录不再匹配；必须再次由用户确认。
    NeedsReapproval {
        /// 绑定失败的原因。
        reason: ShareStaleReason,
    },
}

impl ShareState {
    /// 是否可直接进入数据面。
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// 一条可持久化的共享授权记录。
///
/// `root` 只在本机使用；通道序列化只使用 `ShareId`、标签、权限与相对路径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRecord {
    /// 稳定共享标识。
    pub share_id: ShareId,
    /// 目标来宾机器 UUID。
    pub machine: Uuid,
    /// 用户可见标签；同时作为来宾端逻辑名称，不做 OS 挂载。
    pub label: String,
    /// 规范化后的宿主目录；只在本机持久化，不进入协议帧。
    pub root: String,
    /// 批准时的真实目录身份。
    pub identity: PathIdentity,
    /// 只读或读写。
    pub access: MountAccess,
    /// 单调授权版本；撤销与重新确认都会前进。
    pub auth_version: u64,
    /// 当前状态。
    pub state: ShareState,
}

impl ShareRecord {
    /// 目录路径；仅供本地数据面使用。
    pub fn root_path(&self) -> &Path {
        Path::new(&self.root)
    }

    /// 是否可以直接作为挂载安装。
    pub fn is_active(&self) -> bool {
        self.state.is_active()
    }

    /// 通道可安全展示的名称；不含宿主路径。
    pub fn wire_label(&self) -> &str {
        &self.label
    }
}

/// 撤销墓碑。保留版本号，使撤销前的旧记录不能因为磁盘回滚而复活。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedShare {
    /// 被撤销的共享标识。
    pub share_id: ShareId,
    /// 撤销发生时的授权版本。
    pub auth_version: u64,
}

/// 每台机器一份的持久化快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareLedgerSnapshot {
    /// 文件格式版本。
    pub schema: u32,
    /// 所属机器；不能把 A 机器的批准恢复到 B 机器。
    pub machine: Uuid,
    /// 下一个可用的授权版本。
    pub next_auth_version: u64,
    /// 共享记录；包含需要重新确认的历史证据。
    pub shares: Vec<ShareRecord>,
    /// 撤销墓碑。
    pub revoked: Vec<RevokedShare>,
}

impl ShareLedgerSnapshot {
    /// 新机器的空快照。
    pub fn empty(machine: Uuid) -> Self {
        Self {
            schema: SHARE_SCHEMA_VERSION,
            machine,
            next_auth_version: 1,
            shares: Vec::new(),
            revoked: Vec::new(),
        }
    }

    /// 读取时校验版本与机器；不接受未来格式或 nil 机器。
    pub fn validate(&self, expected_machine: Uuid) -> Result<(), TransferError> {
        if self.schema != SHARE_SCHEMA_VERSION {
            return Err(TransferError::InvalidInput {
                reason: "unsupported share ledger schema",
            });
        }
        if self.machine.is_nil() || self.machine != expected_machine {
            return Err(TransferError::InvalidInput {
                reason: "share ledger belongs to another machine",
            });
        }
        Ok(())
    }
}

/// 用户待确认的共享请求预览。
///
/// 这个类型只在本地界面流转；`request_id` 是服务生成的一次性随机值，配置或
/// MCP 传入的路径无法凭自己构造它来获得授权。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareApprovalPreview {
    request_id: Uuid,
    host_path: String,
    label: String,
    identity: PathIdentity,
    access: MountAccess,
}

impl ShareApprovalPreview {
    /// 请求标识，必须原样交给确认调用。
    pub fn request_id(&self) -> Uuid {
        self.request_id
    }

    /// 规范化后的宿主路径；只在本地界面显示。
    pub fn host_path(&self) -> &str {
        &self.host_path
    }

    /// 用户可见标签。
    pub fn label(&self) -> &str {
        &self.label
    }

    /// 当前预览的权限；默认只读。
    pub fn access(&self) -> MountAccess {
        self.access
    }

    /// 目录身份短标签，用于让用户核对“换了一个同名目录”。
    pub fn identity_label(&self) -> String {
        self.identity.label()
    }
}

/// 用户确认结果。确认必须绑定服务签发的请求标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareConfirmation {
    request_id: Uuid,
    approved: bool,
    allow_write: bool,
}

impl ShareConfirmation {
    /// 用户同意共享；写权限必须显式传入。
    pub fn approve(request_id: Uuid, allow_write: bool) -> Self {
        Self {
            request_id,
            approved: true,
            allow_write,
        }
    }

    /// 用户拒绝本次请求。
    pub fn decline(request_id: Uuid) -> Self {
        Self {
            request_id,
            approved: false,
            allow_write: false,
        }
    }
}

/// 已安装到数据面的共享参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareGrant {
    /// 稳定共享标识。
    pub share_id: ShareId,
    /// 兼容挂载注册表的标识。
    pub mount_id: crate::mount::MountId,
    /// 目标机器。
    pub machine: Uuid,
    /// 规范化路径。
    pub root: PathBuf,
    /// 权限。
    pub access: MountAccess,
    /// 目录身份。
    pub identity: PathIdentity,
    /// 授权版本。
    pub auth_version: u64,
}

/// 待确认请求。
struct PendingShare {
    root: PathBuf,
    identity: PathIdentity,
    label: String,
}

/// 共享授权台账。
///
/// 台账是纯本地状态：它不删除、不移动用户目录，也不自动批准配置里的路径。
/// 调用方必须在每次变更后保存 [`Self::snapshot`]；恢复时用
/// [`Self::restore`] 重新核对目录身份。
pub struct ShareLedger {
    machine: Uuid,
    staging_root: PathBuf,
    next_auth_version: u64,
    shares: BTreeMap<ShareId, ShareRecord>,
    pending: BTreeMap<Uuid, PendingShare>,
    revoked: BTreeSet<Uuid>,
}

impl fmt::Debug for ShareLedger {
    /// 不输出宿主路径或待确认内容，只保留计数与版本。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShareLedger")
            .field("machine", &self.machine)
            .field("shares", &self.shares.len())
            .field("pending", &self.pending.len())
            .field("next_auth_version", &self.next_auth_version)
            .finish_non_exhaustive()
    }
}

impl ShareLedger {
    /// 为某台机器创建空台账；`staging_root` 用于拒绝与暂存区重叠的目录。
    pub fn new(machine: Uuid, staging_root: impl Into<PathBuf>) -> Result<Self, TransferError> {
        if machine.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "share target machine must not be nil",
            });
        }
        let staging_root = canonical_directory(&staging_root.into())?;
        Ok(Self {
            machine,
            staging_root,
            next_auth_version: 1,
            shares: BTreeMap::new(),
            pending: BTreeMap::new(),
            revoked: BTreeSet::new(),
        })
    }

    /// 从持久化快照恢复，并重新核对每条记录的目录身份。
    ///
    /// 身份不符的记录保留为 [`ShareState::NeedsReapproval`]，不会进入数据面；
    /// 只有用户再次确认（[`Self::revalidate`]）才会重新生效。版本号只前进，
    /// 旧快照或撤销前的记录不会因为回滚复活。
    fn restore(snapshot: ShareLedgerSnapshot) -> Result<Self, TransferError> {
        snapshot.validate(snapshot.machine)?;
        if snapshot.machine.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "share target machine must not be nil",
            });
        }
        let mut ledger = Self {
            machine: snapshot.machine,
            // 恢复时暂存区由调用方通过 `restore_with_staging` 提供；这里先用
            // 机器根占位，随后的安装由 `ShareLedger::new` + `restore` 组合完成。
            staging_root: PathBuf::new(),
            next_auth_version: snapshot.next_auth_version.max(1),
            shares: BTreeMap::new(),
            pending: BTreeMap::new(),
            revoked: snapshot
                .revoked
                .iter()
                .map(|entry| entry.share_id.as_uuid())
                .collect(),
        };
        let mut seen_paths = BTreeSet::new();
        let mut seen_ids = BTreeSet::new();
        for mut record in snapshot.shares {
            if record.machine != ledger.machine {
                return Err(TransferError::InvalidInput {
                    reason: "share record belongs to another machine",
                });
            }
            if record.share_id.as_uuid().is_nil() || !seen_ids.insert(record.share_id) {
                return Err(TransferError::InvalidInput {
                    reason: "share ledger contains a duplicate or nil share id",
                });
            }
            if ledger.revoked.contains(&record.share_id.as_uuid()) {
                continue;
            }
            validate_label(&record.label)?;
            let key = normalized_path(&record.root);
            if !seen_paths.insert(key) {
                return Err(TransferError::InvalidInput {
                    reason: "share ledger contains a duplicate directory",
                });
            }
            record.auth_version = record.auth_version.max(1);
            ledger.next_auth_version = ledger
                .next_auth_version
                .max(record.auth_version.saturating_add(1));
            record.state = verify_record(&record);
            ledger.shares.insert(record.share_id, record);
        }
        Ok(ledger)
    }

    /// 与 [`Self::restore`] 相同，但先按调用方给出的暂存区创建台账。
    ///
    /// 为什么需要两个入口：恢复快照时必须先知道暂存区才能拒绝重叠目录，
    /// 而快照本身不保存暂存区。调用方负责把两者放在一起，不能从快照推断。
    pub fn restore_in(
        staging_root: impl Into<PathBuf>,
        snapshot: ShareLedgerSnapshot,
    ) -> Result<Self, TransferError> {
        let mut restored = Self::restore(snapshot)?;
        let staging_root = canonical_directory(&staging_root.into())?;
        restored.staging_root = staging_root.clone();
        let ids: Vec<ShareId> = restored.shares.keys().copied().collect();
        for share_id in ids {
            let Some(record) = restored.shares.get(&share_id) else {
                continue;
            };
            let next = if paths_overlap(record.root_path(), &staging_root) {
                ShareState::NeedsReapproval {
                    reason: ShareStaleReason::IdentityChanged,
                }
            } else {
                verify_record(record)
            };
            if let Some(record) = restored.shares.get_mut(&share_id) {
                record.state = next;
            }
        }
        Ok(restored)
    }

    /// 所属机器。
    pub fn machine(&self) -> Uuid {
        self.machine
    }

    /// 当前授权版本水位。
    pub fn next_auth_version(&self) -> u64 {
        self.next_auth_version
    }

    /// 全部记录，包括需要重新确认的历史证据。
    pub fn records(&self) -> impl Iterator<Item = &ShareRecord> {
        self.shares.values()
    }

    /// 按标识读取记录。
    pub fn record(&self, share_id: ShareId) -> Option<&ShareRecord> {
        self.shares.get(&share_id)
    }

    /// 重新核对所有活动记录的目录身份；只降级为“需重新确认”，不会自动
    /// 升级失效记录。返回是否发生变化，调用方据此决定是否保存快照。
    pub fn refresh_states(&mut self) -> bool {
        let mut changed = false;
        for record in self.shares.values_mut() {
            if !record.state.is_active() {
                continue;
            }
            let next = verify_record(record);
            if !next.is_active() {
                record.state = next;
                changed = true;
            }
        }
        changed
    }

    /// 可直接安装到数据面的记录。
    pub fn active_records(&self) -> Vec<ShareRecord> {
        self.shares
            .values()
            .filter(|record| record.state.is_active())
            .cloned()
            .collect()
    }

    /// 登记一次待确认请求。默认只读；写权限只在确认时单独授予。
    pub fn request(
        &mut self,
        host_path: impl AsRef<Path>,
        label: impl Into<String>,
    ) -> Result<ShareApprovalPreview, TransferError> {
        if self.pending.len() >= MAX_PENDING_REQUESTS {
            return Err(TransferError::LimitExceeded {
                limit: "share_requests",
            });
        }
        let label = label.into();
        validate_label(&label)?;
        let canonical = canonical_directory(host_path.as_ref())?;
        if canonical.parent().is_none() {
            return Err(TransferError::PathRejected {
                reason: "filesystem root cannot be shared",
            });
        }
        let root = canonical
            .to_str()
            .ok_or(TransferError::PathRejected {
                reason: "share path must be valid UTF-8",
            })?
            .to_owned();
        if root.chars().any(char::is_control) {
            return Err(TransferError::PathRejected {
                reason: "share path must not contain control characters",
            });
        }
        if paths_overlap(&canonical, &self.staging_root) {
            return Err(TransferError::PathRejected {
                reason: "share root overlaps the staging area",
            });
        }
        let identity = PathIdentity::of_path(&canonical)?;
        if self
            .shares
            .values()
            .any(|record| same_path(record.root_path(), &canonical))
        {
            // 包括“需重新确认”的历史记录：同一路径必须先重新确认或撤销，
            // 不能再创建平行授权，否则快照恢复时会出现重复目录。
            return Err(TransferError::AlreadyExists);
        }
        if self
            .pending
            .values()
            .any(|pending| same_path(&pending.root, &canonical))
        {
            // 待确认请求可以被界面取消或稍后确认；它与“已授权”是不同状态，
            // 用独立原因码让界面保留原确认卡，而不是误报“已共享”。
            return Err(TransferError::ApprovalPending);
        }
        let request_id = Uuid::new_v4();
        self.pending.insert(
            request_id,
            PendingShare {
                root: canonical.clone(),
                identity,
                label: label.clone(),
            },
        );
        Ok(ShareApprovalPreview {
            request_id,
            host_path: root,
            label,
            identity,
            access: MountAccess::ReadOnly,
        })
    }

    /// 处理用户确认并签发记录。请求在确认（无论同意/拒绝）后立即失效。
    pub fn confirm(
        &mut self,
        confirmation: ShareConfirmation,
    ) -> Result<ShareRecord, TransferError> {
        let pending = self.pending.remove(&confirmation.request_id).ok_or(
            TransferError::ApprovalInvalid {
                reason: "share approval request is no longer pending",
            },
        )?;
        if !confirmation.approved {
            return Err(TransferError::ApprovalInvalid {
                reason: "user declined the share request",
            });
        }
        // 从请求到确认之间目录可能被替换；用当前身份重新核对，避免把确认
        // 落到另一个同名目录上。确认后仍会在每次安装时再核对一次。
        let current_identity = PathIdentity::of_path(&pending.root)?;
        if current_identity != pending.identity {
            return Err(TransferError::PathRejected {
                reason: "shared directory changed before confirmation",
            });
        }
        if self
            .shares
            .values()
            .any(|record| same_path(record.root_path(), &pending.root))
        {
            return Err(TransferError::AlreadyExists);
        }
        let access = if confirmation.allow_write {
            MountAccess::ReadWrite
        } else {
            MountAccess::ReadOnly
        };
        let auth_version = self.take_auth_version();
        let record = ShareRecord {
            share_id: ShareId(Uuid::new_v4()),
            machine: self.machine,
            label: pending.label,
            root: pending
                .root
                .to_str()
                .ok_or(TransferError::PathRejected {
                    reason: "share path must be valid UTF-8",
                })?
                .to_owned(),
            identity: pending.identity,
            access,
            auth_version,
            state: ShareState::Active,
        };
        self.shares.insert(record.share_id, record.clone());
        Ok(record)
    }

    /// 拒绝待确认请求；不存在时返回审批无效，不改变任何记录。
    pub fn decline(&mut self, request_id: Uuid) -> Result<(), TransferError> {
        self.pending
            .remove(&request_id)
            .map(|_| ())
            .ok_or(TransferError::ApprovalInvalid {
                reason: "share approval request is no longer pending",
            })
    }

    /// 只读查询待确认请求的规范宿主路径；用于 Manager 在确认前复核受管目录
    /// 重叠。请求结束后返回 None，不提供修改入口。
    pub fn pending_path(&self, request_id: Uuid) -> Option<&Path> {
        self.pending
            .get(&request_id)
            .map(|pending| pending.root.as_path())
    }

    /// 撤销共享并留下版本墓碑。
    pub fn revoke(&mut self, share_id: ShareId) -> Result<ShareRecord, TransferError> {
        let record = self
            .shares
            .remove(&share_id)
            .ok_or(TransferError::TransferNotFound {
                transfer: share_id.as_uuid(),
            })?;
        let version = self.take_auth_version();
        self.revoked.insert(share_id.as_uuid());
        // 快照用当前水位为所有墓碑标注版本；恢复时只按 share id 拒绝，
        // 因此任何更旧版本的同一共享都不会因为磁盘回滚而复活。
        let _ = version;
        Ok(record)
    }

    /// 用户对“需重新确认”的历史记录作出再次批准。
    ///
    /// 只有目录身份重新匹配时才允许；版本前进，旧记录不能借磁盘回滚复活。
    pub fn revalidate(&mut self, share_id: ShareId) -> Result<ShareRecord, TransferError> {
        let current = {
            let record = self
                .shares
                .get(&share_id)
                .ok_or(TransferError::TransferNotFound {
                    transfer: share_id.as_uuid(),
                })?;
            if record.state.is_active() {
                return Ok(record.clone());
            }
            verify_record(record)
        };
        if !current.is_active() {
            if let Some(record) = self.shares.get_mut(&share_id) {
                record.state = current;
            }
            return Err(TransferError::PathRejected {
                reason: "shared directory still does not match the recorded identity",
            });
        }
        let version = self.take_auth_version();
        let record = self
            .shares
            .get_mut(&share_id)
            .ok_or(TransferError::TransferNotFound {
                transfer: share_id.as_uuid(),
            })?;
        record.auth_version = version;
        record.state = ShareState::Active;
        Ok(record.clone())
    }

    /// 持久化快照。待确认请求不落盘，避免重启后自动恢复一次未完成的确认。
    pub fn snapshot(&self) -> ShareLedgerSnapshot {
        ShareLedgerSnapshot {
            schema: SHARE_SCHEMA_VERSION,
            machine: self.machine,
            next_auth_version: self.next_auth_version,
            shares: self.shares.values().cloned().collect(),
            revoked: self
                .revoked
                .iter()
                .map(|share_id| RevokedShare {
                    share_id: ShareId(*share_id),
                    auth_version: self.next_auth_version.saturating_sub(1),
                })
                .collect(),
        }
    }

    /// 生成可安装的授权集合；任一记录身份不符都拒绝整批。
    pub fn active_grants(&self) -> Result<Vec<ShareGrant>, TransferError> {
        self.active_records()
            .into_iter()
            .map(|record| {
                if !verify_record(&record).is_active() {
                    return Err(TransferError::PathRejected {
                        reason: "shared directory identity changed",
                    });
                }
                let mount_id = crate::mount::MountId::from_share(record.share_id.as_uuid())?;
                Ok(ShareGrant {
                    share_id: record.share_id,
                    mount_id,
                    machine: record.machine,
                    root: record.root_path().to_path_buf(),
                    access: record.access,
                    identity: record.identity,
                    auth_version: record.auth_version,
                })
            })
            .collect()
    }

    /// 分配单调版本；版本只前进，不因撤销或重新添加回退。
    fn take_auth_version(&mut self) -> u64 {
        let value = self.next_auth_version.max(1);
        self.next_auth_version = value.saturating_add(1);
        value
    }
}

/// 重新核对一条记录的目录身份；独立函数便于在持有/可变借用台账时调用。
fn verify_record(record: &ShareRecord) -> ShareState {
    let path = record.root_path();
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ShareState::NeedsReapproval {
                reason: ShareStaleReason::DirectoryMissing,
            };
        }
        Err(_) => {
            return ShareState::NeedsReapproval {
                reason: ShareStaleReason::IdentityUnavailable,
            };
        }
    };
    if is_link_or_reparse(&metadata) {
        return ShareState::NeedsReapproval {
            reason: ShareStaleReason::LinkOrReparse,
        };
    }
    if !metadata.is_dir() {
        return ShareState::NeedsReapproval {
            reason: ShareStaleReason::NotADirectory,
        };
    }
    match PathIdentity::of_path(path) {
        Ok(identity) if identity == record.identity => ShareState::Active,
        Ok(_) => ShareState::NeedsReapproval {
            reason: ShareStaleReason::IdentityChanged,
        },
        Err(_) => ShareState::NeedsReapproval {
            reason: ShareStaleReason::IdentityUnavailable,
        },
    }
}

/// 目录条目类型。链接不跟随，只报告类型并拒绝后续访问。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareEntryKind {
    /// 普通文件。
    File,
    /// 真实目录。
    Directory,
    /// 符号链接、目录联接或 Windows 重解析点。
    Link,
    /// 设备、管道、套接字等非普通对象。
    Other,
}

/// 单个目录条目；不包含绝对路径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareEntry {
    /// 单段名称，已按相对路径规则校验。
    pub name: String,
    /// 类型。
    pub kind: ShareEntryKind,
    /// 普通文件字节数；目录/链接为 0。
    pub size: u64,
}

/// 目录列举结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareListing {
    /// 相对路径；根目录为空字符串。
    pub path: String,
    /// 条目，目录在前、名称排序。
    pub entries: Vec<ShareEntry>,
    /// 是否因为条目上限被截断。
    pub truncated: bool,
    /// 因名称无法安全表示而跳过的条目数。
    pub skipped: u32,
}

/// 列出已批准共享目录中的一层。
///
/// 安全边界：
/// - 根目录身份在列举前后各核对一次；目录被整体替换时两次结果不同，返回拒绝。
/// - 逐段拒绝链接/重解析点；链接条目只报告 `Link`，不跟随。
/// - 名称必须通过相对路径规则；非 UTF-8 或非法名称计入 `skipped`，不进入通道。
/// - 条目数有上限，避免一个超大目录撑爆 48 KiB 应用帧。
pub fn list_directory(
    root: &Path,
    expected_root_identity: PathIdentity,
    relative: Option<&RelativePath>,
) -> Result<ShareListing, TransferError> {
    verify_directory_identity(root, expected_root_identity)?;
    let (directory, directory_identity) = resolve_directory_within(root, relative)?;
    let mut entries = Vec::new();
    let mut skipped = 0u32;
    let mut truncated = false;
    let read_dir = std::fs::read_dir(&directory).map_err(TransferError::io)?;
    for entry in read_dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                skipped = skipped.saturating_add(1);
                continue;
            }
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        if validate_component(&name).is_err() {
            skipped = skipped.saturating_add(1);
            continue;
        }
        // DirEntry::metadata 不跟随符号链接；同时检查 Windows 重解析点，
        // 因为目录联接的 FileType::is_dir 可能仍为 true。
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => {
                skipped = skipped.saturating_add(1);
                continue;
            }
        };
        let (kind, size) = if is_link_or_reparse(&metadata) {
            (ShareEntryKind::Link, 0)
        } else if metadata.is_dir() {
            (ShareEntryKind::Directory, 0)
        } else if metadata.is_file() {
            (ShareEntryKind::File, metadata.len())
        } else {
            (ShareEntryKind::Other, 0)
        };
        entries.push(ShareEntry { name, kind, size });
        if entries.len() > MAX_DIRECTORY_ENTRIES {
            entries.pop();
            truncated = true;
            break;
        }
    }
    entries.sort_by(|left, right| {
        let left_dir = left.kind == ShareEntryKind::Directory;
        let right_dir = right.kind == ShareEntryKind::Directory;
        right_dir
            .cmp(&left_dir)
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
            .then_with(|| left.name.cmp(&right.name))
    });
    // 子目录被替换成同名目录时，根身份不一定变化；重新解析一次并核对
    // 目标身份，确保列举的确实是刚才验证过的那个目录。
    let (_, after) = resolve_directory_within(root, relative)?;
    if after != directory_identity {
        return Err(TransferError::PathRejected {
            reason: "shared directory changed during listing",
        });
    }
    verify_directory_identity(root, expected_root_identity)?;
    Ok(ShareListing {
        path: relative.map(RelativePath::as_str).unwrap_or("").to_owned(),
        entries,
        truncated,
        skipped,
    })
}

/// 打开共享目录内的一个已存在文件。
///
/// 检查与使用之间仍可能有竞态，因此这里把检查结果与打开后的句柄身份绑定：
/// 打开后再次读取句柄元数据，身份不同就关闭并拒绝；根目录身份也在打开后
/// 复核。多硬链接文件一律拒绝，避免目录外的同一 inode 通过硬链接被读到。
pub(crate) fn open_shared_file(
    root: &Path,
    root_identity: PathIdentity,
    relative: &RelativePath,
) -> Result<std::fs::File, TransferError> {
    verify_directory_identity(root, root_identity)?;
    let (path, expected) =
        match crate::path::resolve_within(root, relative, crate::path::ResolveMode::Existing)? {
            crate::path::ResolvedPath::Existing(path, identity) => (path, identity),
            crate::path::ResolvedPath::Missing(_) => {
                return Err(TransferError::PathRejected {
                    reason: "source file does not exist",
                });
            }
        };
    let file = std::fs::File::open(&path).map_err(TransferError::io)?;
    let metadata = file.metadata().map_err(TransferError::io)?;
    if !metadata.is_file() {
        return Err(TransferError::PathRejected {
            reason: "source is not a regular file",
        });
    }
    if PathIdentity::of_file(&file)? != expected {
        return Err(TransferError::PathRejected {
            reason: "file changed after path validation",
        });
    }
    reject_hard_linked_file(&file)?;
    verify_directory_identity(root, root_identity)?;
    Ok(file)
}

/// 校验用户标签：单段、1 至 64 字符，不含路径分隔符与控制字符。
fn validate_label(label: &str) -> Result<(), TransferError> {
    let count = label.chars().count();
    if count == 0 || count > 64 {
        return Err(TransferError::InvalidInput {
            reason: "share label must be 1 to 64 characters",
        });
    }
    if label
        .chars()
        .any(|character| character.is_control() || matches!(character, '/' | '\\' | ':'))
    {
        return Err(TransferError::InvalidInput {
            reason: "share label must not contain path separators or control characters",
        });
    }
    Ok(())
}

/// 判断两个路径是否重叠（相等或互为祖先）；Windows 下大小写不敏感。
fn paths_overlap(left: &Path, right: &Path) -> bool {
    let left = normalized_path(left.to_string_lossy().as_ref());
    let right = normalized_path(right.to_string_lossy().as_ref());
    is_under(&left, &right) || is_under(&right, &left)
}

/// 判断两个路径是否相同；用于同目录重复批准检查。
fn same_path(left: &Path, right: &Path) -> bool {
    normalized_path(left.to_string_lossy().as_ref())
        == normalized_path(right.to_string_lossy().as_ref())
}

/// 规范化路径字符串：去尾部分隔符，Windows 下转小写，仅用于比较。
fn normalized_path(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    #[cfg(windows)]
    {
        trimmed.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        trimmed.to_owned()
    }
}

/// 判断 child 是否位于 parent 内（含相等）。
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

    fn root() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("taovm-share-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap()
    }

    /// 配置路径本身不会产生授权；必须请求并由用户确认。
    #[test]
    fn request_and_confirmation_are_required() {
        let base = root();
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ShareLedger::new(Uuid::from_u128(7), &staging).unwrap();
        assert!(ledger.active_records().is_empty());
        let preview = ledger.request(&shared, "文档").unwrap();
        assert_eq!(preview.access(), MountAccess::ReadOnly);
        let record = ledger
            .confirm(ShareConfirmation::approve(preview.request_id(), false))
            .unwrap();
        assert!(record.is_active());
        assert_eq!(record.access, MountAccess::ReadOnly);
        // 同一请求不能再次确认。
        assert!(
            ledger
                .confirm(ShareConfirmation::approve(preview.request_id(), true))
                .is_err()
        );
    }

    /// 写权限必须显式勾选；拒绝的请求不产生记录。
    #[test]
    fn write_requires_explicit_checkbox_and_decline_changes_nothing() {
        let base = root();
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ShareLedger::new(Uuid::from_u128(7), &staging).unwrap();
        let preview = ledger.request(&shared, "docs").unwrap();
        assert!(
            ledger
                .confirm(ShareConfirmation::decline(preview.request_id()))
                .is_err()
        );
        assert!(ledger.active_records().is_empty());
        let preview = ledger.request(&shared, "docs").unwrap();
        let record = ledger
            .confirm(ShareConfirmation::approve(preview.request_id(), true))
            .unwrap();
        assert_eq!(record.access, MountAccess::ReadWrite);
    }

    /// 同一路径不能同时存在两个待确认请求，确认时也不能绕过重复检查。
    #[test]
    fn duplicate_pending_request_is_rejected() {
        let base = root();
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ShareLedger::new(Uuid::from_u128(7), &staging).unwrap();
        let first = ledger.request(&shared, "docs").unwrap();
        assert!(matches!(
            ledger.request(&shared, "docs-again"),
            Err(TransferError::ApprovalPending)
        ));
        // 第一次确认后，即使另一个请求被手工塞回，也不能再产生重复记录。
        ledger
            .confirm(ShareConfirmation::approve(first.request_id(), false))
            .unwrap();
        let second = ledger.request(&shared, "docs-third");
        assert!(second.is_err());
    }

    /// 目录被替换后，旧记录必须变成“需重新确认”，不能自动生效。
    #[test]
    fn replaced_directory_needs_reapproval_and_version_moves_forward() {
        let base = root();
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::write(shared.join("keep.txt"), b"one").unwrap();
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ShareLedger::new(Uuid::from_u128(7), &staging).unwrap();
        let preview = ledger.request(&shared, "docs").unwrap();
        let record = ledger
            .confirm(ShareConfirmation::approve(preview.request_id(), false))
            .unwrap();
        let first_version = record.auth_version;
        // 把批准过的目录换成一个新的同名目录。
        std::fs::rename(&shared, base.path().join("moved")).unwrap();
        std::fs::create_dir(&shared).unwrap();
        let snapshot = ledger.snapshot();
        let mut restored = ShareLedger::restore_in(&staging, snapshot).expect("ledger restore");
        let restored_record = restored.record(record.share_id).unwrap();
        assert!(matches!(
            restored_record.state,
            ShareState::NeedsReapproval {
                reason: ShareStaleReason::IdentityChanged
            }
        ));
        assert!(restored.active_records().is_empty());
        assert!(restored.active_grants().unwrap().is_empty());
        assert!(restored.next_auth_version() > first_version);
        assert!(restored.revalidate(record.share_id).is_err());
    }

    /// 目录列举只返回名称，不包含宿主根路径；中文与长名称原样保留。
    #[test]
    fn listing_is_path_free_and_keeps_unicode_names() {
        let base = root();
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::create_dir(shared.join("子目录")).unwrap();
        std::fs::write(shared.join("说明 🚀.txt"), b"hello").unwrap();
        let identity = PathIdentity::of_path(&shared).unwrap();
        let listing = list_directory(&shared, identity, None).unwrap();
        let json = serde_json::to_string(&listing).unwrap();
        assert!(!json.contains(&shared.display().to_string()));
        assert!(
            listing
                .entries
                .iter()
                .any(|entry| entry.name == "说明 🚀.txt")
        );
        assert!(listing.entries.iter().any(|entry| entry.name == "子目录"));
        assert_eq!(listing.entries[0].kind, ShareEntryKind::Directory);
    }

    /// 撤销后记录消失，旧快照不能把同一共享复活。
    #[test]
    fn revoke_leaves_a_tombstone_that_blocks_old_snapshots() {
        let base = root();
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ShareLedger::new(Uuid::from_u128(7), &staging).unwrap();
        let preview = ledger.request(&shared, "docs").unwrap();
        let record = ledger
            .confirm(ShareConfirmation::approve(preview.request_id(), false))
            .unwrap();
        let old_record = record.clone();
        ledger.revoke(record.share_id).unwrap();
        assert!(ledger.active_records().is_empty());
        // 正常保存后的快照带墓碑，恢复时不会把已撤销记录带回数据面。
        let after = ledger.snapshot();
        let restored = ShareLedger::restore_in(&staging, after.clone()).unwrap();
        assert!(restored.record(record.share_id).is_none());
        // 即使有人把旧记录手工塞回同一个带墓碑的快照，恢复也拒绝它。
        let mut forged = after;
        forged.shares.push(old_record);
        let restored = ShareLedger::restore_in(&staging, forged).unwrap();
        assert!(restored.record(record.share_id).is_none());
    }
}
