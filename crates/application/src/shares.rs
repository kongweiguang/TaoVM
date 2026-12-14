// @author kongweiguang
//! 受限共享目录用例。
//!
//! 设计原因与约束：
//! - 机器配置里的 `SharedFolder` 只是“候选”，不产生访问权。只有用户对
//!   [`SharedFolderService::prepare`] 返回的一次性请求再次确认后，才写入
//!   [`ShareRecord`]。MCP、迁移、快照恢复或旧配置无法凭路径自行获得授权。
//! - 台账按机器加载/保存；目录真实身份与授权版本由 `taovm-transfer` 校验，
//!   身份不符的历史记录只显示为“需重新确认”，不会进入数据面。
//! - 用例层不读写文件系统、不打开监听、不做 OS 挂载；磁盘证据由端口实现。
//!   应用层只组合“确认 → 保存 → 返回可安装记录”，失败不产生部分授权。

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use taovm_domain::{Machine, MachineId, SharedFolder};
use taovm_transfer::{
    MountAccess, ShareApprovalPreview, ShareConfirmation, ShareId, ShareLedger,
    ShareLedgerSnapshot, ShareRecord, ShareStaleReason, ShareState, TransferError,
};

use crate::error::{ServiceError, ServiceErrorCode};
use crate::ports::{StoreError, StoreErrorCode};

/// 共享目录证据文件端口。
///
/// 返回 `Ok(None)` 表示该机器尚无台账；损坏、版本不符或路径不安全必须返回
/// 错误，不能静默重置成“没有共享”，否则用户会以为撤销已经完成。
pub trait ShareEvidenceStore: Send + Sync {
    /// 读取一台机器的快照。
    fn load(&self, machine: MachineId) -> Result<Option<ShareLedgerSnapshot>, StoreError>;
    /// 原子保存快照；失败时旧文件保持不变。
    fn save(&self, machine: MachineId, snapshot: &ShareLedgerSnapshot) -> Result<(), StoreError>;
}

/// 共享权限的界面值；与领域规则分离，避免视图直接依赖传输 crate。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedFolderAccess {
    /// 只读。
    ReadOnly,
    /// 读写；必须由用户显式勾选。
    ReadWrite,
}

impl From<MountAccess> for SharedFolderAccess {
    fn from(value: MountAccess) -> Self {
        match value {
            MountAccess::ReadOnly => Self::ReadOnly,
            MountAccess::ReadWrite => Self::ReadWrite,
        }
    }
}

impl SharedFolderAccess {
    /// 稳定展示文本。
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "只读",
            Self::ReadWrite => "读写",
        }
    }
}

/// 已确认共享的界面状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SharedFolderEntryState {
    /// 可直接使用。
    Active,
    /// 目录身份已变化，必须重新确认；不会进入数据面。
    NeedsReapproval {
        /// 稳定原因码。
        reason: String,
        /// 用户可读下一步。
        next_step: String,
    },
}

/// 一条已确认共享。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolderEntryView {
    /// 稳定标识。
    pub share_id: String,
    /// 用户标签/来宾端逻辑名称。
    pub label: String,
    /// 宿主目录展示路径；只在本地界面显示。
    pub host_path: String,
    /// 权限。
    pub access: SharedFolderAccess,
    /// 状态。
    pub state: SharedFolderEntryState,
    /// 目录身份短标签，便于核对同名目录是否被替换。
    pub identity: String,
}

/// 配置里存在、但尚未确认的候选目录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolderCandidateView {
    /// 配置标签。
    pub label: String,
    /// 配置中的宿主路径。
    pub host_path: String,
    /// 配置声明的权限；未确认前不生效。
    pub requested_access: SharedFolderAccess,
}

/// 台账读写诊断；页面必须展示，不能把“读/写失败”显示成空授权。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolderDiagnostic {
    /// 稳定错误码。
    pub code: String,
    /// 用户可读说明。
    pub message: String,
    /// 下一步提示。
    pub hint: Option<String>,
}

/// 共享目录页快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolderView {
    /// 机器 UUID。
    pub machine: String,
    /// 已确认共享。
    pub folders: Vec<SharedFolderEntryView>,
    /// 配置候选；只用于提示，不代表已授权。
    pub candidates: Vec<SharedFolderCandidateView>,
    /// 机器是否处于可连接状态。
    pub machine_running: bool,
    /// 是否启用了 TaoVM Tools；关闭时通道不会启动。
    pub guest_tools: bool,
    /// 下一步提示；页面必须展示，不能只给状态。
    pub next_step: String,
    /// 台账读取/刷新保存失败时的诊断；有值时页面必须显著展示。
    pub diagnostic: Option<SharedFolderDiagnostic>,
}

/// 用户确认前的预览。`request_id` 只能来自 [`SharedFolderService::prepare`]。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderApprovalView {
    /// 一次性请求标识；原样交给确认调用。
    pub request_id: String,
    /// 规范化后的宿主路径。
    pub host_path: String,
    /// 用户标签。
    pub label: String,
    /// 目录身份短标签。
    pub identity: String,
    /// 预览时固定为只读。
    pub access: SharedFolderAccess,
}

/// 共享授权变更结果；`active` 是应安装到运行中数据面的记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderChange {
    /// 当前可直接使用的记录。
    pub active: Vec<ShareRecord>,
    /// 本次变更涉及的新增/撤销标识，供界面提示。
    pub changed: Option<ShareId>,
}

/// 共享目录用例服务。
pub struct SharedFolderService {
    store: Arc<dyn ShareEvidenceStore>,
    staging_root: std::path::PathBuf,
    ledgers: Mutex<BTreeMap<MachineId, ShareLedger>>,
}

impl std::fmt::Debug for SharedFolderService {
    /// 不输出宿主路径、台账内容或待确认请求。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SharedFolderService")
            .field("staging_root_configured", &true)
            .finish_non_exhaustive()
    }
}

impl SharedFolderService {
    /// 用证据端口和共享暂存根创建服务。
    ///
    /// 暂存根必须已经存在；`ShareLedger` 会拒绝把暂存区自身或它的祖先作为
    /// 共享目录，避免来宾上传文件落进服务自己的临时区。
    pub fn new(
        store: Arc<dyn ShareEvidenceStore>,
        staging_root: impl Into<std::path::PathBuf>,
    ) -> Self {
        Self {
            store,
            staging_root: staging_root.into(),
            ledgers: Mutex::new(BTreeMap::new()),
        }
    }

    /// 读取共享目录页快照。
    pub fn view(&self, machine: &Machine) -> Result<SharedFolderView, ServiceError> {
        let mut ledgers = lock(&self.ledgers);
        let mut diagnostic = None;
        let loaded = self.ledger_locked(&mut ledgers, machine.id());
        let mut folders = Vec::new();
        let mut active_paths = Vec::new();
        if let Ok(ledger) = loaded {
            // 目录可能在页面打开后被移除/替换；读取时重新核对，避免缓存状态
            // 继续显示“可用”。刷新状态保存失败时仍展示内存中的失效状态和
            // 诊断，不因为写失败把整页清空，也不把失效记录当成可用。
            if ledger.refresh_states()
                && let Err(error) = self.save(machine.id(), ledger)
            {
                diagnostic = Some(diagnostic_for(&error));
            }
            folders = ledger
                .records()
                .map(|record| SharedFolderEntryView {
                    share_id: record.share_id.as_uuid().to_string(),
                    label: record.label.clone(),
                    host_path: display_path(&record.root),
                    access: record.access.into(),
                    state: match record.state {
                        ShareState::Active => SharedFolderEntryState::Active,
                        ShareState::NeedsReapproval { reason } => {
                            SharedFolderEntryState::NeedsReapproval {
                                reason: reason.code().to_owned(),
                                next_step: reapproval_step(reason),
                            }
                        }
                    },
                    identity: record.identity.label(),
                })
                .collect::<Vec<_>>();
            active_paths = ledger
                .records()
                .map(|record| normalize_path(&record.root))
                .collect::<Vec<_>>();
        } else if let Err(error) = loaded {
            // 台账不可读时不能伪装成“没有共享”；保留机器事实与候选，
            // 但 folders 为空且诊断明确，任何写入/启动仍会 fail closed。
            diagnostic = Some(diagnostic_for(&error));
        }
        let candidates = machine
            .spec()
            .shares
            .iter()
            .filter(|share| !active_paths.contains(&normalize_path(&share.host_path)))
            .map(candidate_view)
            .collect::<Vec<_>>();
        let running = matches!(
            machine.state(),
            taovm_domain::LifecycleState::Running | taovm_domain::LifecycleState::Paused
        );
        let next_step = if diagnostic.is_some() {
            "共享目录台账状态不可用或未能保存；当前不会放行任何未验证目录，修复存储后刷新。"
                .to_owned()
        } else {
            next_step(running, machine.spec().guest_tools, &folders)
        };
        Ok(SharedFolderView {
            machine: machine.id().to_string(),
            folders,
            candidates,
            machine_running: running,
            guest_tools: machine.spec().guest_tools,
            next_step,
            diagnostic,
        })
    }

    /// 登记一次待确认请求；不产生授权、不写文件。
    pub fn prepare(
        &self,
        machine: MachineId,
        host_path: &str,
        label: &str,
    ) -> Result<SharedFolderApprovalView, ServiceError> {
        let mut ledgers = lock(&self.ledgers);
        let ledger = self.ledger_locked(&mut ledgers, machine)?;
        let preview = ledger
            .request(host_path, label)
            .map_err(map_transfer_error)?;
        Ok(approval_view(preview))
    }

    /// 处理用户确认并持久化。返回当前活动记录，调用方据此更新运行中通道。
    ///
    /// `request_id` 必须来自同一台机器的 `prepare`；写权限由 `allow_write`
    /// 单独传入。确认与保存之间目录身份会被再次核对（在台账内部完成）。
    pub fn confirm(
        &self,
        machine: MachineId,
        request_id: &str,
        allow_write: bool,
    ) -> Result<SharedFolderChange, ServiceError> {
        let parsed = uuid::Uuid::parse_str(request_id).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                "共享目录确认标识无效",
            )
            .with_hint("重新选择目录并再次确认；不要复用旧界面的请求标识")
        })?;
        let mut ledgers = lock(&self.ledgers);
        let ledger = self.ledger_locked(&mut ledgers, machine)?;
        let record = ledger
            .confirm(ShareConfirmation::approve(parsed, allow_write))
            .map_err(map_transfer_error)?;
        let active = ledger.active_records();
        if let Err(error) = self.save(machine, ledger) {
            // 保存失败时丢弃内存状态，下一次读取从磁盘恢复；否则界面会显示
            // 一个并未落盘的授权，重启后又消失。
            ledgers.remove(&machine);
            return Err(error);
        }
        Ok(SharedFolderChange {
            active,
            changed: Some(record.share_id),
        })
    }

    /// 拒绝一次待确认请求；不改变持久化状态。
    pub fn decline(&self, machine: MachineId, request_id: &str) -> Result<(), ServiceError> {
        let parsed = uuid::Uuid::parse_str(request_id).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                "共享目录确认标识无效",
            )
        })?;
        let mut ledgers = lock(&self.ledgers);
        let ledger = self.ledger_locked(&mut ledgers, machine)?;
        ledger.decline(parsed).map_err(map_transfer_error)
    }

    /// 读取一次待确认请求当前记录的宿主路径，供 Manager 在确认前再次做
    /// 受管目录重叠校验；待确认请求不落盘，标识无效或已结束时返回稳定拒绝。
    pub fn pending_host_path(
        &self,
        machine: MachineId,
        request_id: &str,
    ) -> Result<String, ServiceError> {
        let parsed = uuid::Uuid::parse_str(request_id).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                "共享目录确认标识无效",
            )
        })?;
        let mut ledgers = lock(&self.ledgers);
        let ledger = self.ledger_locked(&mut ledgers, machine)?;
        let path = ledger.pending_path(parsed).ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                "共享目录确认请求已失效",
            )
            .with_hint("重新选择目录并再次确认；不要复用旧界面的请求标识")
        })?;
        Ok(display_path(path.to_string_lossy().as_ref()))
    }

    /// 只读返回某台机器共享台账中所有已登记记录（包含活动与需重新确认）
    /// 的宿主路径。永久删除保护必须看见其它机器台账，不能只依赖配置候选；
    /// 台账损坏/版本不符时返回错误，由调用方 fail closed。
    pub fn recorded_roots(&self, machine: MachineId) -> Result<Vec<String>, ServiceError> {
        let snapshot = self.store.load(machine).map_err(store_error)?;
        let Some(snapshot) = snapshot else {
            return Ok(Vec::new());
        };
        snapshot.validate(machine.as_uuid()).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                "共享目录台账版本或机器标识不匹配",
            )
            .with_hint("保留台账现场并导出诊断；不会在共享归属不明时删除机器")
        })?;
        Ok(snapshot
            .shares
            .into_iter()
            .map(|record| record.root)
            .collect())
    }

    /// 读取某条历史/活动共享记录的宿主路径，供重新确认前做受管目录重叠检查。
    pub fn recorded_root_for_share(
        &self,
        machine: MachineId,
        share_id: &str,
    ) -> Result<String, ServiceError> {
        let parsed = uuid::Uuid::parse_str(share_id).map_err(|_| {
            ServiceError::new(ServiceErrorCode::SharedFolderRejected, "共享目录标识无效")
        })?;
        let snapshot = self.store.load(machine).map_err(store_error)?;
        let Some(snapshot) = snapshot else {
            return Err(ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                "共享目录记录不存在，可能已被撤销",
            ));
        };
        snapshot.validate(machine.as_uuid()).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                "共享目录台账版本或机器标识不匹配",
            )
        })?;
        snapshot
            .shares
            .into_iter()
            .find(|record| record.share_id.as_uuid() == parsed)
            .map(|record| record.root)
            .ok_or_else(|| {
                ServiceError::new(
                    ServiceErrorCode::SharedFolderRejected,
                    "共享目录记录不存在，可能已被撤销",
                )
            })
    }

    /// 撤销共享并持久化；返回剩余活动记录，供运行中数据面立即同步。
    pub fn revoke(
        &self,
        machine: MachineId,
        share_id: &str,
    ) -> Result<SharedFolderChange, ServiceError> {
        let parsed = uuid::Uuid::parse_str(share_id).map_err(|_| {
            ServiceError::new(ServiceErrorCode::SharedFolderRejected, "共享目录标识无效")
        })?;
        let share_id = ShareId::from_uuid(parsed).map_err(map_transfer_error)?;
        let mut ledgers = lock(&self.ledgers);
        let ledger = self.ledger_locked(&mut ledgers, machine)?;
        ledger.revoke(share_id).map_err(map_transfer_error)?;
        let active = ledger.active_records();
        if let Err(error) = self.save(machine, ledger) {
            // 撤销未能落盘时不能留下“内存已撤销、磁盘仍授权”的分裂状态。
            ledgers.remove(&machine);
            return Err(error);
        }
        Ok(SharedFolderChange {
            active,
            changed: Some(share_id),
        })
    }

    /// 用户对身份已恢复的历史记录再次确认。
    pub fn revalidate(
        &self,
        machine: MachineId,
        share_id: &str,
    ) -> Result<SharedFolderChange, ServiceError> {
        let parsed = uuid::Uuid::parse_str(share_id).map_err(|_| {
            ServiceError::new(ServiceErrorCode::SharedFolderRejected, "共享目录标识无效")
        })?;
        let share_id = ShareId::from_uuid(parsed).map_err(map_transfer_error)?;
        let mut ledgers = lock(&self.ledgers);
        let ledger = self.ledger_locked(&mut ledgers, machine)?;
        ledger.revalidate(share_id).map_err(map_transfer_error)?;
        let active = ledger.active_records();
        if let Err(error) = self.save(machine, ledger) {
            ledgers.remove(&machine);
            return Err(error);
        }
        Ok(SharedFolderChange {
            active,
            changed: Some(share_id),
        })
    }

    /// 当前可直接安装到数据面的记录。
    pub fn active_records(&self, machine: MachineId) -> Result<Vec<ShareRecord>, ServiceError> {
        let mut ledgers = lock(&self.ledgers);
        let ledger = self.ledger_locked(&mut ledgers, machine)?;
        if ledger.refresh_states() {
            self.save(machine, ledger)?;
        }
        Ok(ledger.active_records())
    }

    /// 重新加载并核对台账；用于启动/恢复后刷新身份状态。
    pub fn refresh(&self, machine: MachineId) -> Result<(), ServiceError> {
        let mut ledgers = lock(&self.ledgers);
        ledgers.remove(&machine);
        let ledger = self.ledger_locked(&mut ledgers, machine)?;
        if let Err(error) = self.save(machine, ledger) {
            ledgers.remove(&machine);
            return Err(error);
        }
        Ok(())
    }

    /// 借用锁内的台账；缓存只保留已成功恢复的实例。
    fn ledger_locked<'a>(
        &self,
        ledgers: &'a mut BTreeMap<MachineId, ShareLedger>,
        machine: MachineId,
    ) -> Result<&'a mut ShareLedger, ServiceError> {
        if let Entry::Vacant(slot) = ledgers.entry(machine) {
            let snapshot = self.store.load(machine).map_err(store_error)?;
            let ledger = match snapshot {
                Some(snapshot) => ShareLedger::restore_in(&self.staging_root, snapshot)
                    .map_err(map_transfer_error)?,
                None => ShareLedger::new(machine.as_uuid(), &self.staging_root)
                    .map_err(map_transfer_error)?,
            };
            slot.insert(ledger);
        }
        ledgers.get_mut(&machine).ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                "共享目录台账未能加载",
            )
        })
    }

    /// 持久化一页台账；失败时内存状态保留，界面可重试。
    fn save(&self, machine: MachineId, ledger: &ShareLedger) -> Result<(), ServiceError> {
        self.store
            .save(machine, &ledger.snapshot())
            .map_err(store_error)
    }
}

/// 待确认预览 → 界面值。
fn approval_view(preview: ShareApprovalPreview) -> SharedFolderApprovalView {
    SharedFolderApprovalView {
        request_id: preview.request_id().to_string(),
        host_path: display_path(preview.host_path()),
        label: preview.label().to_owned(),
        identity: preview.identity_label(),
        access: preview.access().into(),
    }
}

/// 展示用路径：去掉 Windows 规范化的 `\\?\` 前缀，存储与访问仍用原值。
fn display_path(path: &str) -> String {
    #[cfg(windows)]
    {
        if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = path.strip_prefix(r"\\?\") {
            return rest.to_owned();
        }
    }
    path.to_owned()
}

/// 配置候选 → 界面值。
fn candidate_view(share: &SharedFolder) -> SharedFolderCandidateView {
    SharedFolderCandidateView {
        label: share.guest_name.clone(),
        host_path: share.host_path.clone(),
        requested_access: if share.read_only {
            SharedFolderAccess::ReadOnly
        } else {
            SharedFolderAccess::ReadWrite
        },
    }
}

/// 身份失效后的下一步文本；不把“需重新确认”说成“已共享”。
fn reapproval_step(reason: ShareStaleReason) -> String {
    match reason {
        ShareStaleReason::DirectoryMissing => {
            "原目录已不在；重新选择目录并由你确认后才能访问".to_owned()
        }
        ShareStaleReason::NotADirectory => {
            "原路径已不是目录；重新选择并确认，不会沿用旧授权".to_owned()
        }
        ShareStaleReason::LinkOrReparse => {
            "原路径变成链接或重解析点，已拒绝；请选择真实目录并重新确认".to_owned()
        }
        ShareStaleReason::IdentityChanged => {
            "目录已被替换；请核对路径后重新确认，旧授权不会自动生效".to_owned()
        }
        ShareStaleReason::IdentityUnavailable => {
            "当前无法读取目录身份；请确认磁盘可用后重试".to_owned()
        }
    }
}

/// 页面下一步提示：先说清“现在能做什么”，再说本阶段不做什么。
fn next_step(running: bool, guest_tools: bool, folders: &[SharedFolderEntryView]) -> String {
    if !guest_tools {
        return "这台虚拟机已关闭 TaoVM Tools；打开 Tools 并启动虚拟机后才能使用共享目录。"
            .to_owned();
    }
    let active = folders
        .iter()
        .filter(|entry| matches!(entry.state, SharedFolderEntryState::Active))
        .count();
    let stale = folders.len().saturating_sub(active);
    if active == 0 && stale == 0 {
        return "尚未授权宿主目录。来宾无法访问任何文件；添加目录后必须由你在本机确认。".to_owned();
    }
    if stale > 0 && active == 0 {
        return "已授权目录的当前身份不匹配。重新确认前不会开放文件访问。".to_owned();
    }
    if !running {
        return "启动虚拟机并在“互通”页连接后，来宾可在 TaoVM Tools 中列举与传输文件；本阶段不做 macOS 本地挂载。"
            .to_owned();
    }
    "来宾连接后可在 TaoVM Tools 中列举与传输文件；撤销会在当前通道立即生效。本阶段不做 macOS 本地挂载。"
        .to_owned()
}

/// 路径比较用的规范形式；先去掉 Windows 规范化的 \\?\ 前缀，再按平台
/// 大小写规则比较。否则台账里的 canonical 路径与配置里的用户路径永远不相等。
fn normalize_path(path: &str) -> String {
    let path = display_path(path);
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

/// 传输规则错误 → 应用错误。所有拒绝都不含宿主路径或目录内容。
fn map_transfer_error(error: TransferError) -> ServiceError {
    let message = match error {
        TransferError::AlreadyExists => "同一目录已经确认，或目标文件已存在；不会覆盖",
        TransferError::ApprovalInvalid { .. } => "确认请求已失效或不属于这台机器；请重新选择目录",
        TransferError::ApprovalPending => {
            "该目录正在等待确认；请先完成当前确认卡或取消它，再检查其他目录"
        }
        TransferError::PathRejected { .. } => {
            "目录被拒绝：路径是链接/重解析点、与暂存区重叠，或身份已变化"
        }
        TransferError::AccessDenied { .. } => "目录当前不可访问；请重新确认授权",
        TransferError::TransferNotFound { .. } => "共享目录记录不存在，可能已被撤销",
        TransferError::InvalidInput { .. } | TransferError::LimitExceeded { .. } => {
            "目录名称或数量不符合限制"
        }
        TransferError::Io { .. } => "读取或写入目录失败；未做任何自动重试",
        _ => "共享目录操作被拒绝",
    };
    let code = match error {
        TransferError::Io { .. } => ServiceErrorCode::Storage,
        TransferError::AlreadyExists => ServiceErrorCode::NameConflict,
        _ => ServiceErrorCode::SharedFolderRejected,
    };
    ServiceError::new(code, message).with_hint("在共享目录区域核对路径、身份与权限后重试")
}

/// 台账诊断：保留稳定码、说明与下一步，不包含宿主路径。
fn diagnostic_for(error: &ServiceError) -> SharedFolderDiagnostic {
    SharedFolderDiagnostic {
        code: error.wire_code().to_owned(),
        message: error.message().to_owned(),
        hint: error.hint().map(str::to_owned),
    }
}

/// 证据存储错误 → 应用错误；损坏与不可写分开报告。
fn store_error(error: StoreError) -> ServiceError {
    let code = match error.code() {
        StoreErrorCode::Corrupt | StoreErrorCode::IncompatibleFormat => {
            ServiceErrorCode::StorageCorrupt
        }
        StoreErrorCode::UnsafePath | StoreErrorCode::ForeignData => {
            ServiceErrorCode::SharedFolderRejected
        }
        _ => ServiceErrorCode::Storage,
    };
    ServiceError::new(code, "共享目录记录无法读取或保存")
        .with_hint("检查数据根可写性；损坏记录不会被静默清空或重建")
}

/// 台账锁；poisoning 只可能来自测试/外部 panic，恢复以避免死锁。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, HostPlatform, MachineId, MachineName, MachineSpec,
        Timestamp,
    };

    /// 内存证据存储：测试不写用户数据根。
    #[derive(Default)]
    struct MemoryStore {
        pages: Mutex<BTreeMap<MachineId, ShareLedgerSnapshot>>,
    }

    impl ShareEvidenceStore for MemoryStore {
        fn load(&self, machine: MachineId) -> Result<Option<ShareLedgerSnapshot>, StoreError> {
            Ok(lock(&self.pages).get(&machine).cloned())
        }

        fn save(
            &self,
            machine: MachineId,
            snapshot: &ShareLedgerSnapshot,
        ) -> Result<(), StoreError> {
            lock(&self.pages).insert(machine, snapshot.clone());
            Ok(())
        }
    }

    /// 用例测试只用进程内临时目录；不创建、替换或删除用户目录。
    fn temp_dir(label: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(label)
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap()
    }

    fn machine(shares: Vec<SharedFolder>) -> Machine {
        let spec = MachineSpec::new(
            MachineName::parse("共享测试").unwrap(),
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        )
        .with_memory_mib(MachineSpec::MACOS_MIN_MEMORY_MIB)
        .with_shares(shares);
        Machine::create(
            MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap()
    }

    fn service() -> (SharedFolderService, Arc<MemoryStore>, tempfile::TempDir) {
        let staging = temp_dir("taovm-app-share-");
        let store = Arc::new(MemoryStore::default());
        (
            SharedFolderService::new(store.clone(), staging.path()),
            store,
            staging,
        )
    }

    /// Windows canonical 路径与配置路径必须按同一形式比较。
    #[cfg(windows)]
    #[test]
    fn canonical_prefix_does_not_leak_into_candidate_filtering() {
        assert_eq!(
            normalize_path(r"\\?\C:\Projects\"),
            normalize_path(r"C:\Projects")
        );
        assert_eq!(
            normalize_path(r"\\?\UNC\server\share\"),
            normalize_path(r"\\server\share")
        );
    }

    /// 配置里的路径只显示为候选，确认前不能进入数据面。
    #[test]
    fn configured_paths_are_candidates_not_authorisations() {
        let (service, _store, _staging) = service();
        let shared = temp_dir("taovm-app-share-docs-");
        let machine = machine(vec![
            SharedFolder::new("docs", shared.path().to_string_lossy(), true).unwrap(),
        ]);
        let view = service.view(&machine).unwrap();
        assert!(view.folders.is_empty());
        assert_eq!(view.candidates.len(), 1);
        assert!(service.active_records(machine.id()).unwrap().is_empty());
        assert!(view.next_step.contains("尚未授权"));
    }

    /// 用户确认后才产生记录；写入权限必须显式传入。
    #[test]
    fn confirmation_creates_only_read_only_unless_write_is_checked() {
        let (service, _store, _staging) = service();
        let shared = temp_dir("taovm-app-share-ro-");
        let machine = machine(Vec::new());
        let preview = service
            .prepare(machine.id(), shared.path().to_str().unwrap(), "文档")
            .unwrap();
        let change = service
            .confirm(machine.id(), &preview.request_id, false)
            .unwrap();
        assert_eq!(change.active.len(), 1);
        assert_eq!(change.active[0].access, MountAccess::ReadOnly);
        // 同一请求不能再次确认。
        assert!(
            service
                .confirm(machine.id(), &preview.request_id, true)
                .is_err()
        );

        let writable = temp_dir("taovm-app-share-rw-");
        let preview = service
            .prepare(machine.id(), writable.path().to_str().unwrap(), "文档写")
            .unwrap();
        let change = service
            .confirm(machine.id(), &preview.request_id, true)
            .unwrap();
        assert_eq!(change.active.len(), 2);
        assert!(
            change
                .active
                .iter()
                .any(|record| record.access == MountAccess::ReadWrite)
        );
    }

    /// 撤销持久化并返回剩余活动集合；旧快照不会复活记录。
    #[test]
    fn revoke_persists_and_removes_from_active_set() {
        let (service, store, _staging) = service();
        let shared = temp_dir("taovm-app-share-revoke-");
        let machine = machine(Vec::new());
        let preview = service
            .prepare(machine.id(), shared.path().to_str().unwrap(), "文档")
            .unwrap();
        let change = service
            .confirm(machine.id(), &preview.request_id, false)
            .unwrap();
        let share_id = change.active[0].share_id.as_uuid().to_string();
        let change = service.revoke(machine.id(), &share_id).unwrap();
        assert!(change.active.is_empty());
        assert!(
            lock(&store.pages)
                .get(&machine.id())
                .unwrap()
                .revoked
                .iter()
                .any(|entry| entry.share_id.as_uuid().to_string() == share_id)
        );
    }

    /// 同路径重复检查返回可识别的“等待确认”，不会误报已授权。
    #[test]
    fn duplicate_prepare_reports_pending_not_already_shared() {
        let (service, _store, _staging) = service();
        let shared = temp_dir("taovm-app-share-pending-");
        let machine = machine(Vec::new());
        let preview = service
            .prepare(machine.id(), shared.path().to_str().unwrap(), "文档")
            .unwrap();
        let error = service
            .prepare(machine.id(), shared.path().to_str().unwrap(), "文档")
            .unwrap_err();
        assert!(error.message().contains("等待确认"));
        service.decline(machine.id(), &preview.request_id).unwrap();
    }

    /// 目录在页面打开后被移除时，下一次读取就降级为“需重新确认”。
    #[test]
    fn view_refreshes_identity_and_demotes_a_removed_directory() {
        let (service, _store, _staging) = service();
        let shared = temp_dir("taovm-app-share-removed-");
        let machine = machine(Vec::new());
        let preview = service
            .prepare(machine.id(), shared.path().to_str().unwrap(), "文档")
            .unwrap();
        service
            .confirm(machine.id(), &preview.request_id, false)
            .unwrap();
        // TempDir 析构只删除本测试创建的隔离目录；不触碰用户内容。
        drop(shared);
        let view = service.view(&machine).unwrap();
        assert_eq!(view.folders.len(), 1);
        assert!(matches!(
            view.folders[0].state,
            SharedFolderEntryState::NeedsReapproval { .. }
        ));
        assert!(service.active_records(machine.id()).unwrap().is_empty());
    }

    /// 身份不符的历史记录只显示“需重新确认”，不会进入活动集合。
    #[test]
    fn stale_record_is_persisted_but_not_advertised_as_active() {
        let staging = temp_dir("taovm-app-share-stale-");
        let store = Arc::new(MemoryStore::default());
        let machine = machine(Vec::new());
        let record = ShareRecord {
            share_id: ShareId::from_uuid(uuid::Uuid::new_v4()).unwrap(),
            machine: machine.id().as_uuid(),
            label: "旧目录".to_owned(),
            root: format!(
                "{}/missing-share-{}",
                env!("CARGO_MANIFEST_DIR"),
                uuid::Uuid::new_v4()
            ),
            identity: taovm_transfer::PathIdentity {
                volume: 1,
                file: 2,
                created: 3,
            },
            access: MountAccess::ReadOnly,
            auth_version: 1,
            state: ShareState::Active,
        };
        let snapshot = ShareLedgerSnapshot {
            schema: taovm_transfer::SHARE_SCHEMA_VERSION,
            machine: machine.id().as_uuid(),
            next_auth_version: 2,
            shares: vec![record],
            revoked: Vec::new(),
        };
        store.save(machine.id(), &snapshot).unwrap();
        let service = SharedFolderService::new(store, staging.path());
        let view = service.view(&machine).unwrap();
        assert_eq!(view.folders.len(), 1);
        assert!(matches!(
            view.folders[0].state,
            SharedFolderEntryState::NeedsReapproval { .. }
        ));
        assert!(service.active_records(machine.id()).unwrap().is_empty());
    }

    /// 证据存储失败不能被伪装成空台账。
    #[test]
    fn store_failure_is_reported_not_treated_as_empty() {
        struct FailingStore;
        impl ShareEvidenceStore for FailingStore {
            fn load(&self, _machine: MachineId) -> Result<Option<ShareLedgerSnapshot>, StoreError> {
                Err(StoreError::new(StoreErrorCode::Corrupt, "bad ledger"))
            }
            fn save(
                &self,
                _machine: MachineId,
                _snapshot: &ShareLedgerSnapshot,
            ) -> Result<(), StoreError> {
                Ok(())
            }
        }
        let staging = temp_dir("taovm-app-share-fail-");
        let service = SharedFolderService::new(Arc::new(FailingStore), staging.path());
        let machine = machine(Vec::new());
        let view = service.view(&machine).unwrap();
        assert!(view.folders.is_empty());
        let diagnostic = view.diagnostic.expect("storage diagnostic");
        assert_eq!(diagnostic.code, ServiceErrorCode::StorageCorrupt.as_str());
        assert!(diagnostic.message.contains("共享目录记录"));
        // 读取失败仍禁止任何授权。
        assert!(service.active_records(machine.id()).is_err());
    }

    /// 刷新状态保存失败时仍展示内存中的失效记录与诊断，不把整页清空，
    /// 但活动集合不能包含任何未落盘的记录。
    #[test]
    fn refresh_save_failure_keeps_diagnostic_and_fails_closed() {
        struct FailSaveStore {
            snapshot: ShareLedgerSnapshot,
        }
        impl ShareEvidenceStore for FailSaveStore {
            fn load(&self, _machine: MachineId) -> Result<Option<ShareLedgerSnapshot>, StoreError> {
                Ok(Some(self.snapshot.clone()))
            }
            fn save(
                &self,
                _machine: MachineId,
                _snapshot: &ShareLedgerSnapshot,
            ) -> Result<(), StoreError> {
                Err(StoreError::new(StoreErrorCode::Io, "read-only ledger"))
            }
        }
        let staging = temp_dir("taovm-app-share-save-fail-");
        let shared = temp_dir("taovm-app-share-save-fail-root-");
        let machine = machine(Vec::new());
        let mut ledger = ShareLedger::new(machine.id().as_uuid(), staging.path()).unwrap();
        let preview = ledger.request(shared.path(), "旧目录").unwrap();
        ledger
            .confirm(ShareConfirmation::approve(preview.request_id(), false))
            .unwrap();
        let store = Arc::new(FailSaveStore {
            snapshot: ledger.snapshot(),
        });
        let service = SharedFolderService::new(store, staging.path());
        let first = service.view(&machine).unwrap();
        assert_eq!(first.folders.len(), 1);
        assert!(first.diagnostic.is_none());
        // 首次读取缓存后目录消失；第二次读取降级并尝试保存，保存失败但页面
        // 仍要展示失效记录与诊断，活动集合保持为空。
        drop(shared);
        let view = service.view(&machine).unwrap();
        assert_eq!(view.folders.len(), 1);
        assert!(matches!(
            view.folders[0].state,
            SharedFolderEntryState::NeedsReapproval { .. }
        ));
        assert!(view.diagnostic.is_some());
        assert!(service.active_records(machine.id()).unwrap().is_empty());
    }
}
