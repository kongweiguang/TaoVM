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
use crate::path::canonical_directory;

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
