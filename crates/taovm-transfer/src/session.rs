// @author kongweiguang
//! 会话编排与窄 API。
//!
//! [`TransferService`] 只接受 P12 认证通道给出的 [`SessionGrant`]，并把剪贴板
//! 与文件传输绑定到会话、机器 UUID 与运行代次。所有方法都在单线程 `&mut self`
//! 下运行；需要跨线程时由调用方加锁或封装成 actor，避免本 crate 自行引入
//! 并发语义。
//!
//! 生命周期：
//! - `open_session` 建立会话私有暂存区；
//! - 焦点变化或策略变更会取消剪贴板排队内容并清理附件暂存；
//! - `close_session` 删除剪贴板暂存，把合格共享文件移入有界恢复区并返回计数；
//! - `revoke_machine` / `shutdown` / `Drop` 清除会话与恢复暂存；
//! - 文件传输取消删除暂存，同会话/跨连接中断支持续传，提交后才可引用。

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use serde::Serialize;
use uuid::Uuid;

use crate::MAX_FRAME_BYTES;
use crate::clipboard::{
    AppliedClipboard, AppliedFile, AppliedImage, AttachmentKind, AttachmentRef, ClipboardContent,
    ClipboardOffer, ClipboardReceipt, ClipboardSink, ImageMime, RejectReason, SendOutcome,
    validate_text,
};
use crate::dedup::{DedupLedger, SeenContent};
use crate::digest::Digest;
use crate::error::TransferError;
use crate::focus::{FocusEpoch, FocusRouter};
use crate::identity::{
    CAPABILITY_CLIPBOARD_FILES, CAPABILITY_CLIPBOARD_IMAGE, CAPABILITY_CLIPBOARD_TEXT,
    CAPABILITY_FILE_TRANSFER, CAPABILITY_SHARED_FOLDERS, EndpointIdentity, Role, SessionGrant,
    SessionId,
};
use crate::limits::TransferLimits;
use crate::mount::{
    ApprovalLedger, ApprovalRequestId, DropFileGrant, DropFileId, DropSourceError, MountGrant,
    MountId, MountRegistry, MountRequest, UserApproval, UserConfirmation, ValidatedDropSource,
    open_validated_drop_source, validate_drop_source,
};
use crate::path::{
    FileName, RelativePath, ResolveMode, ResolvedPath, canonical_directory, is_link_or_reparse,
    remove_tree_safely, resolve_within, verify_directory_identity,
};
use crate::policy::{ClipboardKind, ClipboardPolicy};
use crate::recovery::{
    IncomingRecovery, OutgoingRecovery, Recoverable, RecoverableSummary, RecoveryIdentity,
    RecoveryStore,
};
use crate::share::{ShareId, ShareListing, ShareRecord, list_directory, open_shared_file};
use crate::transfer::{
    ChunkAck, CommitReceipt, Destination, FileAccept, FileChunk, FileOffer, IncomingLocation,
    IncomingRecoveryParts, IncomingTransfer, OutgoingTransfer, ReadyAttachment, ResumePoint,
    ResumeState, SendState, TransferCancelReport, hash_open_file, hash_open_file_cancellable,
    hash_staged_file,
};

/// 恢复目录所有权标记文件；只用于识别本服务创建的恢复目录。
const RECOVERY_OWNER_FILE: &str = ".taovm-owned";
/// 标记内容第一行；版本变化时旧标记不会被误认成当前格式。
const RECOVERY_OWNER_MAGIC: &str = "taovm-transfer-recovery-v1";
/// 标记文件最大字节数；异常大文件不进入内存。
const MAX_RECOVERY_MARKER_BYTES: u64 = 128;

/// 删除本服务在上一进程留下、且带所有权标记的恢复目录。
///
/// 这不是通用清理：只接受恢复目录下严格命名的 UUID 子目录、普通所有权标记
/// 和普通 part 文件；无标记、链接、其他文件一律保留。这样进程被硬杀后的
/// 半成品可以回收，同时不会把用户放进暂存根的内容当成自己的。
fn cleanup_owned_recovery(recovery_dir: &Path) -> Result<(), TransferError> {
    let entries = std::fs::read_dir(recovery_dir).map_err(TransferError::io)?;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let path = entry.path();
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if !metadata.is_dir() || crate::path::is_link_or_reparse(&metadata) {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(transfer_id) = Uuid::parse_str(&name) else {
            continue;
        };
        let marker_path = path.join(RECOVERY_OWNER_FILE);
        let marker_metadata = match std::fs::symlink_metadata(&marker_path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if !marker_metadata.is_file()
            || crate::path::is_link_or_reparse(&marker_metadata)
            || marker_metadata.len() > MAX_RECOVERY_MARKER_BYTES
        {
            continue;
        }
        let marker = match std::fs::read_to_string(&marker_path) {
            Ok(marker) => marker,
            Err(_) => continue,
        };
        if marker != format!("{RECOVERY_OWNER_MAGIC}\n{transfer_id}\n") {
            continue;
        }
        // 目录里只能有标记和 part；出现其它文件说明可能混入用户内容，保留。
        let mut allowed_only = true;
        for child in std::fs::read_dir(&path).map_err(TransferError::io)? {
            let Ok(child) = child else {
                allowed_only = false;
                break;
            };
            let name = child.file_name();
            let Some(name) = name.to_str() else {
                allowed_only = false;
                break;
            };
            if name != RECOVERY_OWNER_FILE && name != "part" {
                allowed_only = false;
                break;
            }
        }
        if !allowed_only {
            continue;
        }
        match std::fs::symlink_metadata(path.join("part")) {
            Ok(metadata) if metadata.is_file() && !crate::path::is_link_or_reparse(&metadata) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => continue,
        }
        let _ = remove_tree_safely(&path, recovery_dir);
    }
    Ok(())
}

/// 服务配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    /// 会话暂存根目录；必须已存在且不是链接。服务只会创建其下的 `sessions`
    /// 与 `recoverable` 子目录。
    pub staging_root: PathBuf,
    /// 资源上限。
    pub limits: TransferLimits,
}

/// 单会话选项。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionOptions {
    /// 剪贴板策略；默认双向文本。
    pub clipboard: ClipboardPolicy,
}

/// 清理计数。
///
/// 只返回数量，不返回路径或内容，方便写入诊断而不过度暴露用户数据。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupReport {
    /// 取消的待确认剪贴板内容数量。
    pub cancelled_clipboard_offers: usize,
    /// 中止的活跃传输数量。
    pub aborted_transfers: usize,
    /// 删除的暂存文件数量。
    pub removed_staging_files: usize,
    /// 保留下来、可供同机器/代次跨连接恢复的共享文件传输数量。
    pub retained_recoverable_transfers: usize,
}

impl CleanupReport {
    /// 合并另一份报告；用于焦点变化影响多个会话的场景。
    fn merge(&mut self, other: Self) {
        self.cancelled_clipboard_offers = self
            .cancelled_clipboard_offers
            .saturating_add(other.cancelled_clipboard_offers);
        self.aborted_transfers = self
            .aborted_transfers
            .saturating_add(other.aborted_transfers);
        self.removed_staging_files = self
            .removed_staging_files
            .saturating_add(other.removed_staging_files);
        self.retained_recoverable_transfers = self
            .retained_recoverable_transfers
            .saturating_add(other.retained_recoverable_transfers);
    }
}

/// 会话内部状态。
struct SessionState {
    grant: SessionGrant,
    capabilities: BTreeSet<String>,
    policy: ClipboardPolicy,
    focus_epoch: FocusEpoch,
    staging_dir: PathBuf,
    pending_offers: BTreeMap<Uuid, ClipboardOffer>,
    cancelled_content: VecDeque<Uuid>,
    cancelled_set: HashSet<Uuid>,
    dedup: DedupLedger,
    last_applied_digest: Option<Digest>,
    outgoing: BTreeMap<Uuid, OutgoingTransfer>,
    incoming: BTreeMap<Uuid, IncomingTransfer>,
    attachments: BTreeMap<Uuid, ReadyAttachment>,
}

impl SessionState {
    /// 构造会话；暂存目录已由 `open_session` 创建。
    fn new(
        grant: SessionGrant,
        options: SessionOptions,
        staging_dir: PathBuf,
        focus_epoch: FocusEpoch,
        dedup_capacity: usize,
    ) -> Self {
        let capabilities = grant.capabilities.iter().cloned().collect();
        Self {
            grant,
            capabilities,
            policy: options.clipboard,
            focus_epoch,
            staging_dir,
            pending_offers: BTreeMap::new(),
            cancelled_content: VecDeque::new(),
            cancelled_set: HashSet::new(),
            dedup: DedupLedger::new(dedup_capacity),
            last_applied_digest: None,
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            attachments: BTreeMap::new(),
        }
    }

    /// 当前剪贴板附件暂存用量：已提交、在途接收与在途发送源。
    ///
    /// 这三种状态都会占用磁盘或内存；只限制 `incoming` 数量会让已提交附件
    /// 脱离配额，长会话可被对端用新 transfer id 反复提交而写满磁盘。
    fn clipboard_staging_usage(session: &SessionState) -> (u64, usize) {
        let mut bytes = 0u64;
        let mut entries = 0usize;
        for attachment in session.attachments.values() {
            bytes = bytes.saturating_add(attachment.byte_len);
            entries = entries.saturating_add(1);
        }
        for transfer in session.incoming.values() {
            if matches!(transfer.offer.destination, Destination::Clipboard { .. }) {
                bytes = bytes.saturating_add(transfer.offer.byte_len);
                entries = entries.saturating_add(1);
            }
        }
        for transfer in session.outgoing.values() {
            if matches!(transfer.offer.destination, Destination::Clipboard { .. }) {
                bytes = bytes.saturating_add(transfer.offer.byte_len);
                entries = entries.saturating_add(1);
            }
        }
        (bytes, entries)
    }

    /// 在接受新附件前检查会话级累计配额。
    ///
    /// 检查发生在创建暂存目录/文件之前；超限直接返回 `limit_exceeded`，不会
    /// 留下半截目录或零字节文件。
    fn ensure_clipboard_staging_capacity(
        session: &SessionState,
        additional_bytes: u64,
        additional_entries: usize,
        limits: &TransferLimits,
    ) -> Result<(), TransferError> {
        let (bytes, entries) = Self::clipboard_staging_usage(session);
        if entries.saturating_add(additional_entries) > limits.max_clipboard_staging_entries {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_staging_entries",
            });
        }
        if bytes.saturating_add(additional_bytes) > limits.max_clipboard_staging_bytes {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_staging_bytes",
            });
        }
        Ok(())
    }

    /// 判断能力是否已协商。
    fn has_capability(&self, capability: &str) -> bool {
        self.capabilities.contains(capability)
    }

    /// 缺少能力时返回稳定错误。
    fn ensure_capability(&self, capability: &'static str) -> Result<(), TransferError> {
        if self.has_capability(capability) {
            Ok(())
        } else {
            Err(TransferError::UnsupportedCapability { capability })
        }
    }

    /// 记录已取消内容，供迟到回执识别；容量与去重账本一致。
    fn remember_cancelled(&mut self, content_id: Uuid, capacity: usize) {
        if !self.cancelled_set.insert(content_id) {
            return;
        }
        self.cancelled_content.push_back(content_id);
        if self.cancelled_content.len() > capacity
            && let Some(evicted) = self.cancelled_content.pop_front()
        {
            self.cancelled_set.remove(&evicted);
        }
    }

    /// 记录最近一次应用摘要，用于阻断“刚粘贴就原样发回去”的回环。
    ///
    /// 只保留最近一条而不是历史窗口：用户合法地 A→B→A 再次复制同一段内容
    /// 时，B 已经覆盖了“刚应用”状态，A 应被允许；历史摘要去重会把这种正常
    /// 操作误判为回环。
    fn remember_applied(&mut self, digest: Digest) {
        self.last_applied_digest = Some(digest);
    }

    /// 是否刚应用过同一摘要。
    fn echo_suppressed(&self, digest: &Digest) -> bool {
        self.last_applied_digest
            .is_some_and(|known| known.equals(digest))
    }
}

/// 剪贴板与文件传输数据面。
pub struct TransferService {
    staging_root: PathBuf,
    recovery_dir: PathBuf,
    limits: TransferLimits,
    focus: FocusRouter,
    mounts: MountRegistry,
    /// 由持久化共享台账安装的挂载；同步时只增删这一集合，不误删一次性
    /// 挂载批准添加的其它挂载。
    share_mounts: BTreeSet<MountId>,
    /// 用户拖放产生的一次性源文件授权；不进入挂载表、不持久化、不带宿主路径上线。
    drop_sources: BTreeMap<DropFileId, DropSourceRecord>,
    ledger: ApprovalLedger,
    sessions: BTreeMap<SessionId, SessionState>,
    recoverable: RecoveryStore,
}

/// 拖放发送预备结果；包含已打开的源句柄，可在释放外层状态锁后计算摘要。
///
/// 不暴露源路径；摘要失败或被取消时直接丢弃句柄，授权已在预备阶段消费，
/// 不会留下可再次发送的授权或半成品传输。
pub struct DropSendPreparation {
    session_id: SessionId,
    machine: Uuid,
    file: std::fs::File,
    name: FileName,
    byte_len: u64,
    origin: EndpointIdentity,
    target: EndpointIdentity,
    destination: Destination,
    chunk_bytes: usize,
}

impl DropSendPreparation {
    /// 在工作线程中流式计算 SHA-256，并逐块检查取消标记。
    ///
    /// 为什么需要独立方法：外层 `HostTransferState` 互斥锁不能跨整文件读取
    /// 持锁；该方法不接触任何共享状态，取消时返回错误由调用方按当前作业
    /// 状态决定丢弃还是失败。
    pub fn hash(&mut self, cancelled: impl Fn() -> bool) -> Result<Digest, TransferError> {
        let (hashed_len, digest) = hash_open_file_cancellable(&mut self.file, cancelled)?;
        if hashed_len != self.byte_len {
            return Err(TransferError::InvalidState {
                reason: "source file changed while hashing",
            });
        }
        Ok(digest)
    }
}

/// 宿主本地的拖放源记录；路径与真实身份都只留在宿主进程内。
struct DropSourceRecord {
    machine: Uuid,
    source: ValidatedDropSource,
}

impl TransferService {
    /// 创建服务。
    ///
    /// 暂存根必须由调用方创建，且不能是符号链接/重解析点；服务只创建
    /// `sessions` 子目录和会话私有目录，避免误把用户选择的目录当成临时区。
    pub fn new(config: ServiceConfig) -> Result<Self, TransferError> {
        config.limits.validate()?;
        let staging_root = canonical_directory(&config.staging_root)?;
        if staging_root.parent().is_none() {
            return Err(TransferError::PathRejected {
                reason: "staging root must not be a filesystem root",
            });
        }
        let sessions_dir = staging_root.join("sessions");
        std::fs::create_dir_all(&sessions_dir).map_err(TransferError::io)?;
        let metadata = std::fs::symlink_metadata(&sessions_dir).map_err(TransferError::io)?;
        if !metadata.is_dir() || crate::path::is_link_or_reparse(&metadata) {
            return Err(TransferError::StagingConflict {
                reason: "sessions path is not a real directory",
            });
        }
        let recovery_dir = staging_root.join("recoverable");
        std::fs::create_dir_all(&recovery_dir).map_err(TransferError::io)?;
        let recovery_metadata =
            std::fs::symlink_metadata(&recovery_dir).map_err(TransferError::io)?;
        if !recovery_metadata.is_dir() || crate::path::is_link_or_reparse(&recovery_metadata) {
            return Err(TransferError::StagingConflict {
                reason: "recoverable path is not a real directory",
            });
        }
        // 只清理带有服务写入的所有权标记的恢复目录；无标记的对象可能是用户
        // 内容或旧版本残留，绝不自动删除。
        cleanup_owned_recovery(&recovery_dir)?;
        Ok(Self {
            ledger: ApprovalLedger::new(staging_root.clone()),
            staging_root,
            recovery_dir,
            limits: config.limits,
            focus: FocusRouter::new(),
            mounts: MountRegistry::default(),
            share_mounts: BTreeSet::new(),
            drop_sources: BTreeMap::new(),
            sessions: BTreeMap::new(),
            recoverable: RecoveryStore::default(),
        })
    }

    /// 当前焦点机器。
    pub fn focused_machine(&self) -> Option<Uuid> {
        self.focus.focused()
    }

    /// 打开认证会话。
    ///
    /// 会话目录用 `create_dir` 排他创建；同标识的残留目录不会被复用或清理，
    /// 因为那可能属于另一个仍在运行的进程。
    pub fn open_session(
        &mut self,
        grant: SessionGrant,
        options: SessionOptions,
    ) -> Result<SessionId, TransferError> {
        grant.validate()?;
        let id = grant.session()?;
        if self.sessions.contains_key(&id) {
            return Err(TransferError::GrantRejected {
                reason: "session is already open",
            });
        }
        let staging_dir = self.staging_root.join("sessions").join(id.to_string());
        let prepared = (|| -> Result<(), TransferError> {
            std::fs::create_dir(&staging_dir).map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    TransferError::StagingConflict {
                        reason: "session staging directory already exists",
                    }
                } else {
                    TransferError::io(error)
                }
            })?;
            std::fs::create_dir(staging_dir.join("incoming")).map_err(TransferError::io)?;
            std::fs::create_dir(staging_dir.join("attachments")).map_err(TransferError::io)?;
            Ok(())
        })();
        if let Err(error) = prepared {
            let _ = remove_tree_safely(&staging_dir, &self.staging_root);
            return Err(error);
        }
        let focus_epoch = self.focus.epoch();
        let session = SessionState::new(
            grant,
            options,
            staging_dir,
            focus_epoch,
            self.limits.max_dedup_entries,
        );
        self.sessions.insert(id, session);
        Ok(id)
    }

    /// 关闭会话并清理暂存。
    ///
    /// 关闭同一对端的所有旧会话并保留可恢复共享文件。
    ///
    /// P12 新连接会取代旧连接，但旧 TCP 的关闭可能晚于新连接到达。新会话在
    /// `Resume`/`Cancel` 前若恢复区尚未生成，会误报 `transfer_not_found`。
    /// 因此新会话打开前同步退掉同一对端的旧 P13 会话，让恢复记录立即可见；
    /// 旧连接随后迟到的 `on_close` 只作用于已关闭的 SessionId。
    pub fn retire_peer_sessions(&mut self, peer: Uuid) -> Result<usize, TransferError> {
        if peer.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "peer machine uuid must not be nil",
            });
        }
        let stale: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.grant.peer.machine == peer)
            .map(|(session_id, _)| *session_id)
            .collect();
        for session_id in &stale {
            self.close_session(*session_id)?;
        }
        Ok(stale.len())
    }

    /// 共享挂载文件传输在满足配额与身份条件时保留到恢复区，供同一机器/代次
    /// 的新连接恢复；剪贴板附件、排队 offer 与其余传输一律清除。断线路径
    /// 返回计数而不是错误，确保清理尽量完成。
    pub fn close_session(&mut self, session_id: SessionId) -> Result<CleanupReport, TransferError> {
        self.finish_session(session_id, true)
    }

    /// 关闭会话；`preserve` 为 false 时用于撤销/强制退出，全部暂存删除。
    fn finish_session(
        &mut self,
        session_id: SessionId,
        preserve: bool,
    ) -> Result<CleanupReport, TransferError> {
        let mut session = self
            .sessions
            .remove(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let identity = RecoveryIdentity::from_grant(&session.grant);
        let mut report = CleanupReport {
            cancelled_clipboard_offers: session.pending_offers.len(),
            ..CleanupReport::default()
        };

        for (transfer_id, transfer) in std::mem::take(&mut session.incoming) {
            if preserve && transfer.is_recoverable() {
                let received = transfer.received();
                if self.recoverable.get(transfer_id).is_none()
                    && self.make_room_for_incoming(received, &mut report)
                {
                    match self.retain_incoming(transfer, transfer_id, identity) {
                        Ok(()) => continue,
                        Err(removed) => {
                            report.aborted_transfers = report.aborted_transfers.saturating_add(1);
                            report.removed_staging_files =
                                report.removed_staging_files.saturating_add(removed);
                            continue;
                        }
                    }
                }
            }
            report.aborted_transfers = report.aborted_transfers.saturating_add(1);
            report.removed_staging_files = report
                .removed_staging_files
                .saturating_add(transfer.discard());
        }

        for (transfer_id, transfer) in std::mem::take(&mut session.outgoing) {
            let active = matches!(transfer.state, SendState::Sending | SendState::Sent);
            if preserve
                && transfer.is_recoverable()
                && self.recoverable.get(transfer_id).is_none()
                && self.make_room_for_outgoing(&mut report)
            {
                if self.retain_outgoing(transfer, transfer_id, identity) {
                    continue;
                }
                if active {
                    report.aborted_transfers = report.aborted_transfers.saturating_add(1);
                }
                continue;
            }
            if active {
                report.aborted_transfers = report.aborted_transfers.saturating_add(1);
            }
        }

        for (_, attachment) in std::mem::take(&mut session.attachments) {
            if attachment.remove() {
                report.removed_staging_files = report.removed_staging_files.saturating_add(1);
            }
        }
        // 未进入映射的残留文件（例如异常中断后的半成品）随会话目录删除。
        report.removed_staging_files = report
            .removed_staging_files
            .saturating_add(count_files(&session.staging_dir));
        session.pending_offers.clear();
        if session.staging_dir.starts_with(&self.staging_root) {
            let _ = remove_tree_safely(&session.staging_dir, &self.staging_root);
        }
        if preserve {
            // 报告描述关闭后的可恢复事实，而不是“曾经保留过”的次数；
            // 配额淘汰会让旧记录消失，不能用累加值误导调用方。
            report.retained_recoverable_transfers = self.recoverable.len();
        }
        Ok(report)
    }

    /// 为一条接收恢复记录腾出配额；满额时淘汰最旧记录，而不是丢弃新记录。
    ///
    /// 返回 false 只表示单条记录本身超过总字节上限；此时调用方应清理该
    /// 暂存，不能让它永久占用恢复区。
    fn make_room_for_incoming(&mut self, bytes: u64, report: &mut CleanupReport) -> bool {
        while self.recoverable.len() >= self.limits.max_recoverable_transfers {
            if !self.evict_oldest_recovery(report) {
                break;
            }
        }
        while self.recoverable.incoming_bytes().saturating_add(bytes)
            > self.limits.max_recoverable_bytes
        {
            if !self.evict_oldest_recovery(report) {
                break;
            }
        }
        self.recoverable.incoming_bytes().saturating_add(bytes) <= self.limits.max_recoverable_bytes
    }

    /// 为一条发送恢复记录腾出配额；发送记录没有本地暂存。
    fn make_room_for_outgoing(&mut self, report: &mut CleanupReport) -> bool {
        while self.recoverable.len() >= self.limits.max_recoverable_transfers {
            if !self.evict_oldest_recovery(report) {
                break;
            }
        }
        true
    }

    /// 淘汰最旧的一条恢复记录及其暂存；只处理恢复区内的自有对象。
    fn evict_oldest_recovery(&mut self, report: &mut CleanupReport) -> bool {
        let Some(transfer_id) = self
            .recoverable
            .entries()
            .min_by_key(|(_, record)| record.retained_at())
            .map(|(transfer_id, _)| *transfer_id)
        else {
            return false;
        };
        self.discard_recoverable_entry(transfer_id, report);
        true
    }

    /// 把接收暂存移入恢复目录并登记。
    ///
    /// 失败时返回删除的文件数量；调用方按“未保留、已清理”计数。移动前关闭
    /// 文件句柄，避免 Windows 上无法重命名。
    fn retain_incoming(
        &mut self,
        transfer: IncomingTransfer,
        transfer_id: Uuid,
        identity: RecoveryIdentity,
    ) -> Result<(), usize> {
        let IncomingRecoveryParts {
            offer,
            staging_path,
            received,
            next_seq,
            partial_digest,
        } = transfer.into_recovery();
        // 配额按实际磁盘占用计算；若暂存被截断/扩展或被替换成链接，不能带着
        // 不一致的内容进入恢复区，直接清理。
        let metadata = match std::fs::symlink_metadata(&staging_path) {
            Ok(metadata) => metadata,
            Err(_) => return Err(0),
        };
        if is_link_or_reparse(&metadata) || !metadata.is_file() || metadata.len() != received {
            return Err(remove_file_count(&staging_path));
        }
        let mount_id = match &offer.destination {
            Destination::Mount { mount_id, .. } => *mount_id,
            Destination::Clipboard { .. } => return Err(remove_file_count(&staging_path)),
        };
        let directory = self.recovery_dir.join(transfer_id.to_string());
        if directory.exists() {
            let _ = remove_tree_safely(&directory, &self.recovery_dir);
        }
        if std::fs::create_dir(&directory).is_err() {
            return Err(remove_file_count(&staging_path));
        }
        // 标记目录属于本服务的一次恢复记录；下次启动只清理带此标记的孤儿。
        let marker = format!("{RECOVERY_OWNER_MAGIC}\n{transfer_id}\n");
        if std::fs::write(directory.join(RECOVERY_OWNER_FILE), marker).is_err() {
            let _ = remove_tree_safely(&directory, &self.recovery_dir);
            return Err(remove_file_count(&staging_path));
        }
        let recovered_path = directory.join("part");
        if std::fs::rename(&staging_path, &recovered_path).is_err() {
            let _ = remove_tree_safely(&directory, &self.recovery_dir);
            return Err(remove_file_count(&staging_path));
        }
        self.recoverable.insert(
            transfer_id,
            Recoverable::Incoming(IncomingRecovery {
                identity,
                offer,
                staging_path: recovered_path,
                received,
                next_seq,
                partial_digest,
                mount_id,
                retained_at: std::time::Instant::now(),
            }),
        );
        Ok(())
    }

    /// 登记发送恢复记录；源文件句柄随 `into_recovery` 关闭。
    fn retain_outgoing(
        &mut self,
        transfer: OutgoingTransfer,
        transfer_id: Uuid,
        identity: RecoveryIdentity,
    ) -> bool {
        if !matches!(transfer.offer.destination, Destination::Mount { .. }) {
            return false;
        }
        let Some((offer, source_mount, source_path, sent_bytes, sent_seq)) =
            transfer.into_recovery()
        else {
            return false;
        };
        self.recoverable.insert(
            transfer_id,
            Recoverable::Outgoing(OutgoingRecovery {
                identity,
                offer,
                source_mount,
                source_path,
                sent_bytes,
                sent_seq,
                mount_id: source_mount,
                retained_at: std::time::Instant::now(),
            }),
        );
        true
    }

    /// 设置焦点。
    ///
    /// 切换焦点会取消不再聚焦的宿主侧会话中所有剪贴板排队内容和附件暂存；
    /// 已开始的文件挂载传输不被焦点变化打断，避免用户切换窗口时丢失大文件。
    pub fn set_focus(&mut self, machine: Uuid) -> Result<CleanupReport, TransferError> {
        if machine.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "focus machine must not be nil",
            });
        }
        if !self.focus.focus(machine) {
            return Ok(CleanupReport::default());
        }
        Ok(self.preempt_unfocused(Some(machine)))
    }

    /// 清空焦点并取消全部宿主侧剪贴板排队内容。
    pub fn clear_focus(&mut self) -> CleanupReport {
        if !self.focus.clear() {
            return CleanupReport::default();
        }
        self.preempt_unfocused(None)
    }

    /// 让会话重新绑定当前焦点。
    ///
    /// 焦点切走再切回会产生新代次，旧会话不会自动恢复；调用方在用户真正
    /// 聚焦该来宾时必须显式调用本方法。会话来宾侧不需要焦点。
    pub fn bind_focus(&mut self, session_id: SessionId) -> Result<(), TransferError> {
        let Self {
            sessions, focus, ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if session.grant.role == Role::Host {
            if focus.focused() != Some(session.grant.peer.machine) {
                return Err(TransferError::FocusLost);
            }
            session.focus_epoch = focus.epoch();
        }
        Ok(())
    }

    /// 修改剪贴板策略。
    ///
    /// 任何策略变化都清空排队内容、附件与剪贴板附件传输：保留旧内容会让
    /// “关闭图片”之后仍可能写入图片，破坏用户刚做出的决定。
    pub fn set_clipboard_policy(
        &mut self,
        session_id: SessionId,
        policy: ClipboardPolicy,
    ) -> Result<CleanupReport, TransferError> {
        let capacity = self.limits.max_dedup_entries;
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if session.policy == policy {
            return Ok(CleanupReport::default());
        }
        session.policy = policy;
        let mut report = CleanupReport::default();
        clear_clipboard_state(session, None, capacity, &mut report);
        Ok(report)
    }

    /// 登记挂载请求，等待用户确认。
    pub fn request_mount(
        &mut self,
        request: MountRequest,
    ) -> Result<ApprovalRequestId, TransferError> {
        self.ledger.request(request)
    }

    /// 由显式用户手势确认请求并签发一次性批准。
    pub fn confirm_mount(
        &mut self,
        request_id: ApprovalRequestId,
        confirmation: UserConfirmation,
    ) -> Result<UserApproval, TransferError> {
        self.ledger.confirm(request_id, confirmation)
    }

    /// 消费批准并添加挂载。
    ///
    /// 先检查重复再消费，避免因为同名挂载失败而浪费一次性批准；检查与插入
    /// 在同一 `&mut self` 内完成，不存在并发窗口。
    pub fn add_mount(&mut self, approval: UserApproval) -> Result<MountId, TransferError> {
        let (root, remote_machine, _access) = self.ledger.describe(&approval)?;
        if self.mounts.has_root_peer(&root, remote_machine) {
            return Err(TransferError::AlreadyExists);
        }
        let (root, remote_machine, access) = self.ledger.consume(approval)?;
        self.mounts.insert(root, remote_machine, access)
    }

    /// 遍历已批准挂载。
    pub fn mounts(&self) -> impl Iterator<Item = &MountGrant> {
        self.mounts.values()
    }

    /// 按标识读取挂载。
    pub fn mount(&self, mount_id: MountId) -> Option<&MountGrant> {
        self.mounts.get(mount_id)
    }

    /// 安装一条已持久化并已完成用户确认的共享。
    ///
    /// 安装前重新核对目录身份，避免启动时用旧快照恢复一个已经换成另一份的
    /// 同名目录。挂载 UUID 由共享 UUID 固定，来宾重连后仍看到同一标识。
    pub fn install_share(&mut self, record: &ShareRecord) -> Result<MountId, TransferError> {
        if !record.is_active() {
            return Err(TransferError::AccessDenied {
                reason: "share is not active",
            });
        }
        if record.machine.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "share target machine must not be nil",
            });
        }
        if record.auth_version == 0 {
            return Err(TransferError::InvalidInput {
                reason: "share authorization version must be at least 1",
            });
        }
        let root = canonical_directory(record.root_path())?;
        verify_directory_identity(&root, record.identity)?;
        let mount_id = MountId::from_share(record.share_id.as_uuid())?;
        self.mounts.insert_with_id(
            mount_id,
            root,
            record.machine,
            record.access,
            record.identity,
            record.auth_version,
        )?;
        self.share_mounts.insert(mount_id);
        Ok(mount_id)
    }

    /// 让运行中的数据面与持久化授权集合保持一致。
    ///
    /// 先完整校验新集合，再执行增删；任何一条记录身份不符都不会造成部分
    /// 更新。删除会取消该共享上的在途传输与恢复记录，确保撤销立即生效。
    pub fn sync_shares(&mut self, records: &[ShareRecord]) -> Result<CleanupReport, TransferError> {
        let mut desired = BTreeSet::new();
        let mut seen_paths = BTreeSet::new();
        for record in records {
            if !record.is_active() {
                return Err(TransferError::AccessDenied {
                    reason: "share is not active",
                });
            }
            if record.machine.is_nil() {
                return Err(TransferError::InvalidInput {
                    reason: "share target machine must not be nil",
                });
            }
            let root = canonical_directory(record.root_path())?;
            verify_directory_identity(&root, record.identity)?;
            let key = root.to_string_lossy().to_lowercase();
            if !seen_paths.insert(key) {
                return Err(TransferError::InvalidInput {
                    reason: "duplicate share directory",
                });
            }
            let mount_id = MountId::from_share(record.share_id.as_uuid())?;
            if !desired.insert(mount_id) {
                return Err(TransferError::InvalidInput {
                    reason: "duplicate share id",
                });
            }
        }
        let stale: Vec<MountId> = self
            .share_mounts
            .iter()
            .copied()
            .filter(|mount_id| !desired.contains(mount_id))
            .collect();
        let mut report = CleanupReport::default();
        for mount_id in stale {
            report.merge(self.remove_mount(mount_id)?);
            self.share_mounts.remove(&mount_id);
        }
        for record in records {
            let mount_id = MountId::from_share(record.share_id.as_uuid())?;
            if let Some(grant) = self.mounts.get(mount_id) {
                if grant.access() == record.access
                    && grant.auth_version() == record.auth_version
                    && grant.identity() == record.identity
                {
                    continue;
                }
                // 同一共享 id 的权限或授权版本变化时重建挂载，避免数据面继续
                // 使用旧的只读/读写或旧版本；重建会取消该挂载上的在途传输。
                report.merge(self.remove_mount(mount_id)?);
                self.share_mounts.remove(&mount_id);
            }
            self.install_share(record)?;
        }
        Ok(report)
    }

    /// 撤销一条共享：移除授权、取消该挂载上的在途传输与恢复记录。
    pub fn revoke_share(&mut self, share_id: ShareId) -> Result<CleanupReport, TransferError> {
        let mount_id = MountId::from_share(share_id.as_uuid())?;
        if !self.share_mounts.remove(&mount_id) {
            return Err(TransferError::TransferNotFound {
                transfer: share_id.as_uuid(),
            });
        }
        self.remove_mount(mount_id)
    }

    /// 移除一个由本机用户显式安装的普通挂载（不是持久化共享）。
    ///
    /// 来宾 Tools 在重连或配置根变化时用它替换旧的 source/download 挂载，保证
    /// 同一会话只保留当前授权根并重新绑定目录身份；持久化共享必须走
    /// `revoke_share`，不能借这个入口绕过共享台账与撤销语义。
    pub fn remove_local_mount(
        &mut self,
        mount_id: MountId,
    ) -> Result<CleanupReport, TransferError> {
        if self.share_mounts.contains(&mount_id) {
            return Err(TransferError::AccessDenied {
                reason: "persistent share mounts must be revoked through the share ledger",
            });
        }
        self.remove_mount(mount_id)
    }

    /// 确认会话已协商共享目录能力；供取回等不经过 `list_share` 的入口复用。
    pub fn ensure_shared_folders(&self, session_id: SessionId) -> Result<(), TransferError> {
        let session = self
            .sessions
            .get(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        session.ensure_capability(CAPABILITY_SHARED_FOLDERS)
    }

    /// 列出会话对端可访问的共享目录一层。
    ///
    /// 只有两端协商 `shared_folders`、挂载属于该对端且目录身份仍与批准时一致
    /// 才返回；只读共享同样可以列举。
    pub fn list_share(
        &self,
        session_id: SessionId,
        mount_id: MountId,
        path: Option<&RelativePath>,
    ) -> Result<ShareListing, TransferError> {
        let session = self
            .sessions
            .get(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        session.ensure_capability(CAPABILITY_SHARED_FOLDERS)?;
        let mount = self
            .mounts
            .get(mount_id)
            .ok_or(TransferError::AccessDenied {
                reason: "share mount is not authorized",
            })?;
        if mount.remote_machine() != session.grant.peer.machine {
            return Err(TransferError::AccessDenied {
                reason: "share mount belongs to another peer",
            });
        }
        list_directory(mount.root(), mount.identity(), path)
    }

    /// 移除挂载并清理绑定它的在途传输/恢复记录。
    fn remove_mount(&mut self, mount_id: MountId) -> Result<CleanupReport, TransferError> {
        self.mounts.remove(mount_id);
        let mut report = CleanupReport::default();
        let mut cancellations: Vec<(SessionId, Uuid)> = Vec::new();
        for (session_id, session) in &self.sessions {
            for (transfer_id, transfer) in &session.outgoing {
                if transfer.source_mount() == Some(mount_id)
                    && matches!(transfer.state, SendState::Sending | SendState::Sent)
                {
                    cancellations.push((*session_id, *transfer_id));
                }
            }
            for (transfer_id, transfer) in &session.incoming {
                if matches!(
                    transfer.offer.destination,
                    Destination::Mount { mount_id: id, .. } if id == mount_id
                ) {
                    cancellations.push((*session_id, *transfer_id));
                }
            }
        }
        for (session_id, transfer_id) in cancellations {
            if let Ok(cancel) = self.cancel_file(session_id, transfer_id) {
                report.aborted_transfers = report.aborted_transfers.saturating_add(1);
                report.removed_staging_files = report
                    .removed_staging_files
                    .saturating_add(cancel.removed_staging);
            }
        }
        let recoverable_ids: Vec<Uuid> = self
            .recoverable
            .entries()
            .filter(|(_, record)| record.mount_id() == mount_id)
            .map(|(transfer_id, _)| *transfer_id)
            .collect();
        for transfer_id in recoverable_ids {
            self.discard_recoverable_entry(transfer_id, &mut report);
        }
        Ok(report)
    }

    /// 发送纯文本。
    pub fn send_text(
        &mut self,
        session_id: SessionId,
        text: String,
    ) -> Result<ClipboardOffer, TransferError> {
        self.send_text_inner(session_id, text, false)
    }

    /// 用户显式发送纯文本。
    ///
    /// 与自动剪贴板事件不同，用户明确点击“发送文本”时允许把刚收到的内容
    /// 再发回去（A→B→A）。只跳过“刚应用摘要”的回环窗口；能力、方向、焦点、
    /// 长度上限与 pending 数量仍然全部生效，且新 offer 仍有独立内容标识，
    /// 不会被对端的 content_id 去重误伤。
    pub fn send_text_explicit(
        &mut self,
        session_id: SessionId,
        text: String,
    ) -> Result<ClipboardOffer, TransferError> {
        self.send_text_inner(session_id, text, true)
    }

    /// 文本发送的共用校验；两条入口只差回环窗口策略。
    fn send_text_inner(
        &mut self,
        session_id: SessionId,
        text: String,
        allow_echo: bool,
    ) -> Result<ClipboardOffer, TransferError> {
        let limits = self.limits.clone();
        validate_text(&text, limits.max_clipboard_text_bytes)?;
        let content = ClipboardContent::Text { text };
        let Self {
            sessions,
            focus,
            limits,
            ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        build_clipboard_offer(
            session,
            focus,
            content,
            CAPABILITY_CLIPBOARD_TEXT,
            limits,
            allow_echo,
        )
    }

    /// 用已确认的图片附件发送剪贴板图片。
    pub fn send_image(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<ClipboardOffer, TransferError> {
        self.send_image_inner(session_id, transfer_id, false)
    }

    /// 用户显式发送图片：跳过数据面“刚应用摘要”窗口，其余准入不变。
    ///
    /// 显式动作仍由上层图片协调器完成权限/焦点/锁屏检查；数据面只负责
    /// 能力、方向、容量、去重与回环窗口，供自动轮询与用户动作共用。
    pub fn send_image_explicit(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<ClipboardOffer, TransferError> {
        self.send_image_inner(session_id, transfer_id, true)
    }

    /// 图片 offer 的共用构造；`allow_echo` 只供显式发送跳过回环窗口。
    fn send_image_inner(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
        allow_echo: bool,
    ) -> Result<ClipboardOffer, TransferError> {
        let Self {
            sessions,
            focus,
            limits,
            ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let transfer =
            session
                .outgoing
                .get(&transfer_id)
                .ok_or(TransferError::TransferNotFound {
                    transfer: transfer_id,
                })?;
        let attachment = attachment_ref(transfer, AttachmentKind::Image, limits)?;
        if attachment.byte_len > limits.max_clipboard_image_bytes {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_image_bytes",
            });
        }
        let content = ClipboardContent::Image {
            mime: ImageMime::Png,
            attachment,
        };
        let offer = build_clipboard_offer(
            session,
            focus,
            content,
            CAPABILITY_CLIPBOARD_IMAGE,
            limits,
            allow_echo,
        )?;
        // 附件已进入 pending offer，发送端不再保留该传输，避免长期累积。
        session.outgoing.remove(&transfer_id);
        Ok(offer)
    }

    /// 用已确认的文件附件发送剪贴板文件集合。
    pub fn send_files(
        &mut self,
        session_id: SessionId,
        transfer_ids: &[Uuid],
    ) -> Result<ClipboardOffer, TransferError> {
        let Self {
            sessions,
            focus,
            limits,
            ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if transfer_ids.is_empty() {
            return Err(TransferError::InvalidInput {
                reason: "file clipboard must contain at least one entry",
            });
        }
        if transfer_ids.len() > limits.max_clipboard_files {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_files",
            });
        }
        let mut seen = HashSet::new();
        let mut total = 0u64;
        let mut entries = Vec::with_capacity(transfer_ids.len());
        for transfer_id in transfer_ids {
            if !seen.insert(*transfer_id) {
                return Err(TransferError::InvalidInput {
                    reason: "duplicate attachment reference",
                });
            }
            let transfer =
                session
                    .outgoing
                    .get(transfer_id)
                    .ok_or(TransferError::TransferNotFound {
                        transfer: *transfer_id,
                    })?;
            let reference = attachment_ref(transfer, AttachmentKind::Files, limits)?;
            total = total
                .checked_add(reference.byte_len)
                .ok_or(TransferError::LimitExceeded {
                    limit: "clipboard_files_bytes",
                })?;
            if total > limits.max_clipboard_files_bytes {
                return Err(TransferError::LimitExceeded {
                    limit: "clipboard_files_bytes",
                });
            }
            entries.push(reference);
        }
        let content = ClipboardContent::Files { entries };
        let offer = build_clipboard_offer(
            session,
            focus,
            content,
            CAPABILITY_CLIPBOARD_FILES,
            limits,
            false,
        )?;
        for transfer_id in transfer_ids {
            session.outgoing.remove(transfer_id);
        }
        Ok(offer)
    }

    /// 接收剪贴板 offer 并写入本地落点。
    ///
    /// 策略、上限、去重与落点失败都通过回执返回，让发送端得到稳定原因；
    /// 只有会话/机器/代次这种“不能安全生成回执”的绑定错误才返回 `Err`。
    pub fn receive_clipboard(
        &mut self,
        session_id: SessionId,
        offer: ClipboardOffer,
        sink: &mut dyn ClipboardSink,
    ) -> Result<ClipboardReceipt, TransferError> {
        let Self {
            sessions,
            focus,
            limits,
            ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if offer.session_id != session.grant.session_id {
            return Err(TransferError::SessionMismatch);
        }
        ensure_inbound(&offer.origin, &offer.target, session)?;

        if session.grant.role == Role::Host
            && !focus.is_current(session.grant.peer.machine, session.focus_epoch)
        {
            return Ok(ClipboardReceipt::rejected(&offer, RejectReason::FocusLost));
        }
        if !session.policy.allows_receive(session.grant.role) {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::PolicyDenied,
            ));
        }
        let kind = offer.content.kind();
        if !session.policy.allows_kind(kind) {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::PolicyDenied,
            ));
        }
        let capability = capability_for_kind(kind);
        if !session.has_capability(capability) {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::UnsupportedCapability,
            ));
        }
        if let Err(error) = offer.validate_shape(limits) {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::from_error(&error),
            ));
        }

        let digest = offer.content_digest();
        if session.dedup.contains_content(offer.content_id) {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::DuplicateContent,
            ));
        }

        let applied = match &offer.content {
            ClipboardContent::Text { text } => AppliedClipboard::Text(text.clone()),
            ClipboardContent::Image { mime, attachment } => {
                let bytes =
                    match read_attachment(session, attachment, AttachmentKind::Image, limits) {
                        Ok(bytes) => bytes,
                        Err(reason) => return Ok(ClipboardReceipt::rejected(&offer, reason)),
                    };
                AppliedClipboard::Image(AppliedImage {
                    mime: *mime,
                    name: attachment.name.clone(),
                    bytes,
                })
            }
            ClipboardContent::Files { entries } => {
                let mut files = Vec::with_capacity(entries.len());
                for entry in entries {
                    let bytes = match read_attachment(session, entry, AttachmentKind::Files, limits)
                    {
                        Ok(bytes) => bytes,
                        Err(reason) => return Ok(ClipboardReceipt::rejected(&offer, reason)),
                    };
                    files.push(AppliedFile {
                        name: entry.name.clone(),
                        bytes,
                    });
                }
                AppliedClipboard::Files(files)
            }
        };

        if sink.apply(applied).is_err() {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::SinkUnavailable,
            ));
        }

        session.dedup.record(SeenContent {
            content_id: offer.content_id,
        });
        session.remember_applied(digest);
        consume_attachments(session, &offer.content);
        consume_attachments(session, &offer.content);
        Ok(ClipboardReceipt::applied(&offer, digest))
    }

    /// 处理对端回执。
    ///
    /// 只按 `content_id` 匹配；迟到的回执若对应已取消内容，返回
    /// [`SendOutcome::Discarded`]，不会把“对端已应用”误当成当前发送成功。
    pub fn handle_receipt(
        &mut self,
        session_id: SessionId,
        receipt: ClipboardReceipt,
    ) -> Result<SendOutcome, TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if receipt.session_id != session.grant.session_id {
            return Err(TransferError::SessionMismatch);
        }
        ensure_outbound_echo(&receipt.origin, &receipt.target, session)?;
        let Some(offer) = session.pending_offers.remove(&receipt.content_id) else {
            if session.cancelled_set.contains(&receipt.content_id) {
                return Ok(SendOutcome::Discarded {
                    content_id: receipt.content_id,
                    remote: receipt.status,
                });
            }
            return Err(TransferError::InvalidState {
                reason: "clipboard content is not pending",
            });
        };
        match receipt.status {
            crate::clipboard::ReceiptStatus::Applied => {
                let expected = offer.content_digest();
                match receipt.content_digest {
                    Some(digest) if digest == expected => Ok(SendOutcome::Confirmed {
                        content_id: receipt.content_id,
                        digest,
                    }),
                    _ => Err(TransferError::DigestMismatch),
                }
            }
            crate::clipboard::ReceiptStatus::Rejected { reason } => Ok(SendOutcome::Rejected {
                content_id: receipt.content_id,
                reason,
            }),
            crate::clipboard::ReceiptStatus::Preempted => Ok(SendOutcome::Preempted {
                content_id: receipt.content_id,
            }),
        }
    }

    /// 用户抢占：清空本会话全部剪贴板排队、附件与剪贴板附件传输。
    ///
    /// 界面在用户执行新的复制动作、切走焦点或主动“停止发送”时调用。它不影响
    /// 显式文件挂载传输；与断线清理共用同一套有界、跳过链接的暂存删除逻辑。
    pub fn preempt_clipboard(
        &mut self,
        session_id: SessionId,
    ) -> Result<CleanupReport, TransferError> {
        let capacity = self.limits.max_dedup_entries;
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let mut report = CleanupReport::default();
        clear_clipboard_state(session, None, capacity, &mut report);
        Ok(report)
    }

    /// 本地取消待确认的剪贴板内容。
    pub fn cancel_clipboard(
        &mut self,
        session_id: SessionId,
        content_id: Uuid,
    ) -> Result<SendOutcome, TransferError> {
        let capacity = self.limits.max_dedup_entries;
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if session.pending_offers.remove(&content_id).is_none() {
            return Err(TransferError::InvalidState {
                reason: "clipboard content is not pending",
            });
        }
        session.remember_cancelled(content_id, capacity);
        Ok(SendOutcome::Cancelled { content_id })
    }

    /// 从已批准挂载读取文件并创建发送任务。
    ///
    /// 目的地可以是远端挂载或剪贴板附件；前者要求接收端读写权限，后者要求
    /// 对应的剪贴板能力和本地策略。源文件在发送前完成一次完整摘要，接收端
    /// 提交前会再次核对。
    pub fn begin_send(
        &mut self,
        session_id: SessionId,
        source_mount_id: MountId,
        source_path: RelativePath,
        destination: Destination,
        name: FileName,
    ) -> Result<FileOffer, TransferError> {
        let Self {
            mounts,
            sessions,
            limits,
            focus,
            ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        session.ensure_capability(CAPABILITY_FILE_TRANSFER)?;
        let mount = mounts
            .get(source_mount_id)
            .ok_or(TransferError::AccessDenied {
                reason: "source mount is not authorized",
            })?;
        if mount.remote_machine() != session.grant.peer.machine {
            return Err(TransferError::AccessDenied {
                reason: "source mount belongs to another peer",
            });
        }
        // 打开时把解析得到的身份与打开后句柄身份绑定，并拒绝多硬链接文件；
        // 这样路径在校验与读取之间被替换时不会静默读到另一个 inode。
        let mut file = open_shared_file(mount.root(), mount.identity(), &source_path)?;
        let metadata = file.metadata().map_err(TransferError::io)?;
        if !metadata.is_file() {
            return Err(TransferError::PathRejected {
                reason: "source is not a regular file",
            });
        }
        let byte_len = metadata.len();
        if byte_len > limits.max_file_bytes {
            return Err(TransferError::LimitExceeded {
                limit: "file_bytes",
            });
        }
        match &destination {
            Destination::Mount { .. } => {}
            Destination::Clipboard { attachment } => {
                let kind = attachment.clipboard_kind();
                session.ensure_capability(capability_for_attachment(*attachment))?;
                if !session.policy.allows_send(session.grant.role)
                    || !session.policy.allows_kind(kind)
                {
                    return Err(TransferError::PolicyDenied {
                        reason: "clipboard policy is disabled for this attachment",
                    });
                }
                if session.grant.role == Role::Host
                    && !focus.is_current(session.grant.peer.machine, session.focus_epoch)
                {
                    return Err(TransferError::FocusLost);
                }
                let limit = match attachment {
                    AttachmentKind::Image => limits.max_clipboard_image_bytes,
                    AttachmentKind::Files => limits.max_clipboard_files_bytes,
                };
                if byte_len > limit {
                    return Err(TransferError::LimitExceeded {
                        limit: match attachment {
                            AttachmentKind::Image => "clipboard_image_bytes",
                            AttachmentKind::Files => "clipboard_files_bytes",
                        },
                    });
                }
                if *attachment == AttachmentKind::Image && byte_len == 0 {
                    return Err(TransferError::InvalidInput {
                        reason: "image attachment must not be empty",
                    });
                }
                SessionState::ensure_clipboard_staging_capacity(session, byte_len, 1, limits)?;
            }
        }
        let active = session
            .outgoing
            .values()
            .filter(|transfer| matches!(transfer.state, SendState::Sending | SendState::Sent))
            .count();
        if active >= limits.max_active_transfers {
            return Err(TransferError::LimitExceeded {
                limit: "active_transfers",
            });
        }
        let (hashed_len, digest) = hash_open_file(&mut file)?;
        if hashed_len != byte_len {
            return Err(TransferError::InvalidState {
                reason: "source file changed while hashing",
            });
        }
        let offer = FileOffer {
            session_id: session.grant.session_id,
            transfer_id: Uuid::new_v4(),
            origin: session.grant.local,
            target: session.grant.peer,
            destination,
            name,
            byte_len,
            digest,
            chunk_bytes: limits.chunk_bytes,
            recoverable: true,
        };
        offer.validate_shape(limits)?;
        session.outgoing.insert(
            offer.transfer_id,
            OutgoingTransfer::from_file(offer.clone(), file, source_mount_id, source_path),
        );
        Ok(offer)
    }

    /// 为用户拖放的文件签发一次性源授权。
    ///
    /// 授权只绑定目标来宾机器与宿主本地真实文件，不加入挂载表也不持久化；
    /// 目录、符号链接/重解析点、硬链接、非法名称与超限文件在这里直接拒绝。
    /// 该动作属于宿主本地用户投放，不经过 AI 控制面策略，也不要求共享目录。
    pub fn authorize_drop_file(
        &mut self,
        remote_machine: Uuid,
        path: &Path,
    ) -> Result<DropFileGrant, DropSourceError> {
        if self.drop_sources.len() >= 128 {
            return Err(DropSourceError::Io {
                kind: std::io::ErrorKind::Other,
            });
        }
        let (source, grant) = validate_drop_source(path, remote_machine, &self.limits)?;
        self.drop_sources.insert(
            grant.id(),
            DropSourceRecord {
                machine: remote_machine,
                source,
            },
        );
        Ok(grant)
    }

    /// 释放尚未进入传输的一次性拖放源授权；用户取消确认或窗口关闭时调用。
    ///
    /// 未知/已消费的标识按幂等处理，避免旧界面回调误伤后续任务。
    pub fn release_drop_file(&mut self, id: DropFileId) -> bool {
        self.drop_sources.remove(&id).is_some()
    }

    /// 释放某台来宾所有未消费的拖放源授权；断开/撤销时避免留下悬挂授权。
    pub fn release_drop_files_for_machine(&mut self, machine: Uuid) -> usize {
        let before = self.drop_sources.len();
        self.drop_sources
            .retain(|_, record| record.machine != machine);
        before.saturating_sub(self.drop_sources.len())
    }

    /// 由一次性拖放源创建发往来宾已批准挂载的传输。
    ///
    /// 一次授权只能消费一次；这里重新打开源文件并核对授权时记录的真实身份与
    /// 大小，拒绝授权后被替换成链接/其它文件的情况。目的地固定为来宾已公布
    /// 的挂载与源文件名，宿主路径不会出现在 offer 中，同名由接收端排他拒绝。
    ///
    /// 拆成 prepare/hash/commit 三步，是为了让调用方在持有状态锁时只做简短
    /// 校验，把可能遍历 4 GiB 的摘要计算放到锁外；取消标记可在每块读取前
    /// 中止哈希，避免“阻塞式假取消”。
    pub fn begin_drop_send(
        &mut self,
        session_id: SessionId,
        drop_id: DropFileId,
        destination_mount: MountId,
    ) -> Result<FileOffer, TransferError> {
        let mut preparation = self.prepare_drop_send(session_id, drop_id, destination_mount)?;
        let digest = preparation.hash(|| false)?;
        self.commit_drop_send(preparation, digest)
    }

    /// 拖放发送第一阶段：在短锁内消费一次授权、复核源文件身份/大小、会话
    /// 与活跃传输配额，并打开源文件句柄；不做整文件哈希。
    pub fn prepare_drop_send(
        &mut self,
        session_id: SessionId,
        drop_id: DropFileId,
        destination_mount: MountId,
    ) -> Result<DropSendPreparation, TransferError> {
        let record = self
            .drop_sources
            .remove(&drop_id)
            .ok_or(TransferError::AccessDenied {
                reason: "drop source authorization is not available",
            })?;
        let Self {
            sessions, limits, ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if session.grant.role != Role::Host {
            return Err(TransferError::AccessDenied {
                reason: "drop upload is only available from the host",
            });
        }
        if session.grant.peer.machine != record.machine {
            return Err(TransferError::AccessDenied {
                reason: "drop source belongs to another guest",
            });
        }
        session.ensure_capability(CAPABILITY_FILE_TRANSFER)?;
        // 授权后源文件若被替换成链接/目录或内容对象变化，按“来源已变化”
        // 稳定拒绝，不把底层路径细节带进通道。
        let (file, identity, byte_len) =
            open_validated_drop_source(&record.source.path).map_err(|_| {
                TransferError::InvalidState {
                    reason: "drop source changed after authorization",
                }
            })?;
        if identity != record.source.identity || byte_len != record.source.byte_len {
            return Err(TransferError::InvalidState {
                reason: "drop source changed after authorization",
            });
        }
        if byte_len > limits.max_file_bytes {
            return Err(TransferError::LimitExceeded {
                limit: "file_bytes",
            });
        }
        let active = session
            .outgoing
            .values()
            .filter(|transfer| matches!(transfer.state, SendState::Sending | SendState::Sent))
            .count();
        if active >= limits.max_active_transfers {
            return Err(TransferError::LimitExceeded {
                limit: "active_transfers",
            });
        }
        let destination_path = RelativePath::parse(record.source.name.as_str())?;
        Ok(DropSendPreparation {
            session_id,
            machine: record.machine,
            file,
            name: record.source.name,
            byte_len,
            origin: session.grant.local,
            target: session.grant.peer,
            destination: Destination::Mount {
                mount_id: destination_mount,
                path: destination_path,
            },
            chunk_bytes: limits.chunk_bytes,
        })
    }

    /// 拖放发送第二阶段：把已打开源句柄的摘要与元数据落地为 outgoing 传输；
    /// 此阶段只做内存校验和插入，不在此锁内读整文件。
    pub fn commit_drop_send(
        &mut self,
        preparation: DropSendPreparation,
        digest: Digest,
    ) -> Result<FileOffer, TransferError> {
        let DropSendPreparation {
            session_id,
            machine,
            file,
            name,
            byte_len,
            origin,
            target,
            destination,
            chunk_bytes,
        } = preparation;
        let Self {
            sessions, limits, ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if session.grant.role != Role::Host {
            return Err(TransferError::AccessDenied {
                reason: "drop upload is only available from the host",
            });
        }
        if session.grant.peer.machine != machine {
            return Err(TransferError::AccessDenied {
                reason: "drop source belongs to another guest",
            });
        }
        session.ensure_capability(CAPABILITY_FILE_TRANSFER)?;
        let active = session
            .outgoing
            .values()
            .filter(|transfer| matches!(transfer.state, SendState::Sending | SendState::Sent))
            .count();
        if active >= limits.max_active_transfers {
            return Err(TransferError::LimitExceeded {
                limit: "active_transfers",
            });
        }
        let offer = FileOffer {
            session_id: session.grant.session_id,
            transfer_id: Uuid::new_v4(),
            origin,
            target,
            destination,
            name,
            byte_len,
            digest,
            chunk_bytes,
            recoverable: false,
        };
        offer.validate_shape(limits)?;
        session.outgoing.insert(
            offer.transfer_id,
            OutgoingTransfer::from_drop(offer.clone(), file),
        );
        Ok(offer)
    }

    /// 某条会话是否已协商指定可选能力；拖放目标预检在传输前拒绝缺失能力。
    pub fn session_has_capability(&self, session_id: SessionId, capability: &str) -> bool {
        self.sessions
            .get(&session_id)
            .is_some_and(|session| session.has_capability(capability))
    }

    /// 读取一条发送传输的已发送/总字节数，供界面向导进度。
    pub fn send_progress(&self, session_id: SessionId, transfer_id: Uuid) -> Option<(u64, u64)> {
        let transfer = self.sessions.get(&session_id)?.outgoing.get(&transfer_id)?;
        Some(transfer.sent_progress())
    }

    /// 从内存字节创建剪贴板附件传输。
    ///
    /// 附件字节先进入有界内存源；图片默认上限 16 MiB，文件条目沿用文件上限。
    /// 发送完成后源被释放，不会在会话期间长期占用。
    pub fn begin_attachment_send(
        &mut self,
        session_id: SessionId,
        attachment: AttachmentKind,
        name: FileName,
        bytes: Vec<u8>,
    ) -> Result<FileOffer, TransferError> {
        let Self {
            sessions,
            limits,
            focus,
            ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        session.ensure_capability(CAPABILITY_FILE_TRANSFER)?;
        session.ensure_capability(capability_for_attachment(attachment))?;
        let kind = attachment.clipboard_kind();
        if !session.policy.allows_send(session.grant.role) || !session.policy.allows_kind(kind) {
            return Err(TransferError::PolicyDenied {
                reason: "clipboard policy is disabled for this attachment",
            });
        }
        if session.grant.role == Role::Host
            && !focus.is_current(session.grant.peer.machine, session.focus_epoch)
        {
            return Err(TransferError::FocusLost);
        }
        if kind == ClipboardKind::Files && limits.max_clipboard_files == 0 {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_files",
            });
        }
        let byte_len = bytes.len() as u64;
        let (limit, label) = match attachment {
            AttachmentKind::Image => (limits.max_clipboard_image_bytes, "clipboard_image_bytes"),
            AttachmentKind::Files => (limits.max_clipboard_files_bytes, "clipboard_files_bytes"),
        };
        if byte_len > limit {
            return Err(TransferError::LimitExceeded { limit: label });
        }
        if attachment == AttachmentKind::Image && bytes.is_empty() {
            return Err(TransferError::InvalidInput {
                reason: "image attachment must not be empty",
            });
        }
        SessionState::ensure_clipboard_staging_capacity(session, byte_len, 1, limits)?;
        let active = session
            .outgoing
            .values()
            .filter(|transfer| matches!(transfer.state, SendState::Sending | SendState::Sent))
            .count();
        if active >= limits.max_active_transfers {
            return Err(TransferError::LimitExceeded {
                limit: "active_transfers",
            });
        }
        let digest = Digest::of_bytes(&bytes);
        let offer = FileOffer {
            session_id: session.grant.session_id,
            transfer_id: Uuid::new_v4(),
            origin: session.grant.local,
            target: session.grant.peer,
            destination: Destination::Clipboard { attachment },
            name,
            byte_len,
            digest,
            chunk_bytes: limits.chunk_bytes,
            recoverable: true,
        };
        offer.validate_shape(limits)?;
        session.outgoing.insert(
            offer.transfer_id,
            OutgoingTransfer::from_memory(offer.clone(), bytes),
        );
        Ok(offer)
    }

    /// 读取发送端下一块；`None` 表示应结束发送。
    pub fn next_chunk(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<Option<FileChunk>, TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let transfer =
            session
                .outgoing
                .get_mut(&transfer_id)
                .ok_or(TransferError::TransferNotFound {
                    transfer: transfer_id,
                })?;
        transfer.next_chunk()
    }

    /// 标记分块已全部发送。
    pub fn finish_send(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<(), TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let transfer =
            session
                .outgoing
                .get_mut(&transfer_id)
                .ok_or(TransferError::TransferNotFound {
                    transfer: transfer_id,
                })?;
        transfer.mark_sent()
    }

    /// 按接收端续传点回退发送端。
    pub fn resume_send(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
        point: ResumePoint,
    ) -> Result<(), TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let transfer =
            session
                .outgoing
                .get_mut(&transfer_id)
                .ok_or(TransferError::TransferNotFound {
                    transfer: transfer_id,
                })?;
        transfer.resume_to(&point)
    }

    /// 核对接收端提交回执。
    pub fn confirm_commit(
        &mut self,
        session_id: SessionId,
        receipt: CommitReceipt,
    ) -> Result<(), TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let transfer = session.outgoing.get_mut(&receipt.transfer_id).ok_or(
            TransferError::TransferNotFound {
                transfer: receipt.transfer_id,
            },
        )?;
        transfer.confirm(&receipt)
    }

    /// 在创建任何接收暂存前校验文件 offer 的认证身份、能力、策略与焦点。
    ///
    /// 为什么要单独暴露给接入层：图片附件在真正接受前还要由图片协调器检查
    /// 锁屏/暂停/权限，若先 `accept_file` 就已落盘到暂存，再拒绝会留下敏感
    /// 附件并占用配额。调用方必须先校验身份再询问图片协调器，最后才接受。
    pub fn validate_file_offer(
        &self,
        session_id: SessionId,
        offer: &FileOffer,
    ) -> Result<(), TransferError> {
        let session = self
            .sessions
            .get(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        session.ensure_capability(CAPABILITY_FILE_TRANSFER)?;
        offer.validate_shape(&self.limits)?;
        if offer.session_id != session.grant.session_id {
            return Err(TransferError::SessionMismatch);
        }
        ensure_inbound(&offer.origin, &offer.target, session)?;
        if let Destination::Clipboard { attachment } = &offer.destination {
            let kind = attachment.clipboard_kind();
            session.ensure_capability(capability_for_attachment(*attachment))?;
            if !session.policy.allows_receive(session.grant.role)
                || !session.policy.allows_kind(kind)
            {
                return Err(TransferError::PolicyDenied {
                    reason: "clipboard policy is disabled for this attachment",
                });
            }
            if session.grant.role == Role::Host
                && !self
                    .focus
                    .is_current(session.grant.peer.machine, session.focus_epoch)
            {
                return Err(TransferError::FocusLost);
            }
            let limit = match attachment {
                AttachmentKind::Image => self.limits.max_clipboard_image_bytes,
                AttachmentKind::Files => self.limits.max_clipboard_files_bytes,
            };
            if offer.byte_len > limit {
                return Err(TransferError::LimitExceeded {
                    limit: match attachment {
                        AttachmentKind::Image => "clipboard_image_bytes",
                        AttachmentKind::Files => "clipboard_files_bytes",
                    },
                });
            }
            if *attachment == AttachmentKind::Image && offer.byte_len == 0 {
                return Err(TransferError::InvalidInput {
                    reason: "image attachment must not be empty",
                });
            }
        }
        Ok(())
    }

    /// 判断指定入站传输是否是剪贴板图片附件。
    ///
    /// 供协调器在分块/提交前按锁屏与权限重新准入，避免锁屏期间继续写入或
    /// 提交敏感图片；不存在或已结束的传输返回 `false`，由原状态机给出错误。
    pub fn incoming_is_clipboard_image(&self, session_id: SessionId, transfer_id: Uuid) -> bool {
        self.sessions
            .get(&session_id)
            .and_then(|session| session.incoming.get(&transfer_id))
            .is_some_and(|incoming| {
                matches!(
                    incoming.offer.destination,
                    Destination::Clipboard {
                        attachment: AttachmentKind::Image
                    }
                )
            })
    }

    /// 取消来宾/宿主正在接收的传输，或丢弃已提交但尚未被剪贴板引用的附件。
    ///
    /// 用于对端发起取消动作：若传输仍在 `incoming` 中则走正常 `cancel_file`
    /// 清理部分暂存；若已完成提交则从 `attachments` 移除并删除目录。
    /// 未知传输按幂等处理，避免迟到取消影响后续任务。
    pub fn cancel_received_transfer(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<bool, TransferError> {
        let incoming = self
            .sessions
            .get(&session_id)
            .ok_or(TransferError::SessionClosed)?
            .incoming
            .contains_key(&transfer_id);
        if incoming {
            self.cancel_file(session_id, transfer_id)?;
            return Ok(true);
        }
        self.discard_clipboard_attachment(session_id, transfer_id)
    }

    /// 丢弃已提交但未应用的剪贴板附件并删除其暂存。
    ///
    /// 只在协调器拒绝或落点失败时调用。返回是否存在并成功移除；未知传输
    /// 按幂等处理。删除限制在会话暂存区内，不触碰用户目录或链接目标。
    pub fn discard_clipboard_attachment(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<bool, TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let Some(ready) = session.attachments.remove(&transfer_id) else {
            return Ok(false);
        };
        let _ = ready.remove();
        Ok(true)
    }

    /// 接受对端文件 offer。
    ///
    /// 挂载目的地要求读写权限且目标不存在；剪贴板附件进入会话私有暂存。
    /// 接受阶段就检查同名冲突，避免传输完整文件后才失败。
    pub fn accept_file(
        &mut self,
        session_id: SessionId,
        offer: FileOffer,
    ) -> Result<FileAccept, TransferError> {
        self.validate_file_offer(session_id, &offer)?;
        let Self {
            mounts,
            sessions,
            limits,
            focus,
            recoverable,
            ..
        } = self;
        let session = sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        session.ensure_capability(CAPABILITY_FILE_TRANSFER)?;
        offer.validate_shape(limits)?;
        if offer.session_id != session.grant.session_id {
            return Err(TransferError::SessionMismatch);
        }
        ensure_inbound(&offer.origin, &offer.target, session)?;
        if session.incoming.len() >= limits.max_active_transfers {
            return Err(TransferError::LimitExceeded {
                limit: "active_transfers",
            });
        }
        if session.incoming.contains_key(&offer.transfer_id)
            || session.outgoing.contains_key(&offer.transfer_id)
            || session.attachments.contains_key(&offer.transfer_id)
            || recoverable.get(offer.transfer_id).is_some()
        {
            return Err(TransferError::InvalidState {
                reason: "transfer id is already in use",
            });
        }

        let (
            staging_path,
            commit_target,
            commit_root,
            commit_relative,
            commit_identity,
            attachment_dir,
        ) = match &offer.destination {
            Destination::Mount { mount_id, path } => {
                let mount = mounts.get(*mount_id).ok_or(TransferError::AccessDenied {
                    reason: "destination mount is not authorized",
                })?;
                if mount.remote_machine() != session.grant.peer.machine {
                    return Err(TransferError::AccessDenied {
                        reason: "destination mount belongs to another peer",
                    });
                }
                if !mount.access().allows_write() {
                    return Err(TransferError::AccessDenied {
                        reason: "destination mount is read-only",
                    });
                }
                if offer.byte_len > limits.max_file_bytes {
                    return Err(TransferError::LimitExceeded {
                        limit: "file_bytes",
                    });
                }
                verify_directory_identity(mount.root(), mount.identity())?;
                let target = match resolve_within(mount.root(), path, ResolveMode::Create)? {
                    ResolvedPath::Missing(target) => target,
                    ResolvedPath::Existing(_, _) => return Err(TransferError::AlreadyExists),
                };
                (
                    session
                        .staging_dir
                        .join("incoming")
                        .join(format!("{}.part", offer.transfer_id)),
                    Some(target),
                    Some(mount.root().to_path_buf()),
                    Some(path.clone()),
                    Some(mount.identity()),
                    None,
                )
            }
            Destination::Clipboard { attachment } => {
                let kind = attachment.clipboard_kind();
                session.ensure_capability(capability_for_attachment(*attachment))?;
                if !session.policy.allows_receive(session.grant.role)
                    || !session.policy.allows_kind(kind)
                {
                    return Err(TransferError::PolicyDenied {
                        reason: "clipboard policy is disabled for this attachment",
                    });
                }
                if session.grant.role == Role::Host
                    && !focus.is_current(session.grant.peer.machine, session.focus_epoch)
                {
                    return Err(TransferError::FocusLost);
                }
                let limit = match attachment {
                    AttachmentKind::Image => limits.max_clipboard_image_bytes,
                    AttachmentKind::Files => limits.max_clipboard_files_bytes,
                };
                if offer.byte_len > limit {
                    return Err(TransferError::LimitExceeded {
                        limit: match attachment {
                            AttachmentKind::Image => "clipboard_image_bytes",
                            AttachmentKind::Files => "clipboard_files_bytes",
                        },
                    });
                }
                if *attachment == AttachmentKind::Image && offer.byte_len == 0 {
                    return Err(TransferError::InvalidInput {
                        reason: "image attachment must not be empty",
                    });
                }
                SessionState::ensure_clipboard_staging_capacity(
                    session,
                    offer.byte_len,
                    1,
                    limits,
                )?;
                let directory = session
                    .staging_dir
                    .join("attachments")
                    .join(offer.transfer_id.to_string());
                std::fs::create_dir(&directory).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::AlreadyExists {
                        TransferError::StagingConflict {
                            reason: "attachment directory already exists",
                        }
                    } else {
                        TransferError::io(error)
                    }
                })?;
                (
                    directory.join(".part"),
                    None,
                    None,
                    None,
                    None,
                    Some(directory),
                )
            }
        };

        let file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging_path)
        {
            Ok(file) => file,
            Err(error) => {
                if let Some(directory) = &attachment_dir {
                    let _ = std::fs::remove_dir_all(directory);
                }
                return Err(if error.kind() == std::io::ErrorKind::AlreadyExists {
                    TransferError::StagingConflict {
                        reason: "transfer staging file already exists",
                    }
                } else {
                    TransferError::io(error)
                });
            }
        };
        let transfer = IncomingTransfer::new(
            offer.clone(),
            IncomingLocation {
                staging_path,
                session_root: session.staging_dir.clone(),
                commit_target,
                commit_root,
                commit_relative,
                commit_identity,
                attachment_dir,
            },
            file,
        );
        session.incoming.insert(offer.transfer_id, transfer);
        Ok(FileAccept {
            session_id: offer.session_id,
            transfer_id: offer.transfer_id,
            chunk_bytes: offer.chunk_bytes,
            start_seq: 0,
            received_bytes: 0,
        })
    }

    /// 接收一个文件分块。
    ///
    /// 任何乱序或长度错误都会中止并清理当前传输；重试需要新的 transfer id，
    /// 不能把已写入的错误偏移当成可靠续传点。
    pub fn receive_chunk(
        &mut self,
        session_id: SessionId,
        chunk: FileChunk,
    ) -> Result<ChunkAck, TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if chunk.session_id != session.grant.session_id {
            return Err(TransferError::SessionMismatch);
        }
        let transfer = session.incoming.get_mut(&chunk.transfer_id).ok_or(
            TransferError::TransferNotFound {
                transfer: chunk.transfer_id,
            },
        )?;
        let result = transfer.receive(chunk.seq, chunk.data.as_slice());
        if result.is_err() {
            transfer.fail();
        }
        if result.is_err() {
            // 失败传输已清理暂存，不再占用活跃传输配额。
            session.incoming.remove(&chunk.transfer_id);
        }
        result
    }

    /// 完成接收、核对摘要并排他提交。
    pub fn finish_file(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<CommitReceipt, TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let mut transfer =
            session
                .incoming
                .remove(&transfer_id)
                .ok_or(TransferError::TransferNotFound {
                    transfer: transfer_id,
                })?;
        let outcome = transfer.finish()?;
        if let Some(attachment) = outcome.attachment {
            session.attachments.insert(transfer_id, attachment);
        }
        Ok(outcome.receipt)
    }

    /// 中断接收并保留暂存，返回续传点。
    pub fn suspend_file(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<ResumePoint, TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let transfer =
            session
                .incoming
                .get_mut(&transfer_id)
                .ok_or(TransferError::TransferNotFound {
                    transfer: transfer_id,
                })?;
        transfer.suspend()
    }

    /// 恢复接收；返回的续传点必须与发送端回退点一致。
    pub fn resume_file(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<ResumePoint, TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        let transfer =
            session
                .incoming
                .get_mut(&transfer_id)
                .ok_or(TransferError::TransferNotFound {
                    transfer: transfer_id,
                })?;
        transfer.resume()
    }

    /// 取消发送或接收。
    ///
    /// 用户取消走这里：删除暂存且不提交；已确认或已提交的传输不能取消。
    /// 断线由 `close_session` 处理，合格共享文件会进入恢复区而不是这里。
    pub fn cancel_file(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<TransferCancelReport, TransferError> {
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if let Some(mut transfer) = session.outgoing.remove(&transfer_id) {
            return transfer.cancel();
        }
        if let Some(mut transfer) = session.incoming.remove(&transfer_id) {
            return transfer.cancel();
        }
        Err(TransferError::TransferNotFound {
            transfer: transfer_id,
        })
    }

    /// 指定会话里是否仍有一个活跃的发送/接收状态。
    ///
    /// 宿主队列在共享集合变化后需要判断“排队动作对应的传输是否仍存在”：
    /// 只看挂载是否还在不够，因为同一共享 id 的权限/版本变化会先取消在途
    /// 传输再重新安装挂载；此时任务必须丢弃，否则会发送已不存在的 transfer。
    pub fn transfer_is_active(&self, session_id: SessionId, transfer_id: Uuid) -> bool {
        let Some(session) = self.sessions.get(&session_id) else {
            return false;
        };
        if let Some(transfer) = session.outgoing.get(&transfer_id) {
            return matches!(transfer.state, SendState::Sending | SendState::Sent);
        }
        if let Some(transfer) = session.incoming.get(&transfer_id) {
            return matches!(
                transfer.state,
                crate::transfer::IncomingState::Receiving
                    | crate::transfer::IncomingState::Suspended
            );
        }
        false
    }

    /// 全部恢复记录数（跨已关闭会话），仅供宿主观测/验收；不含内容。
    pub fn recoverable_total(&self) -> usize {
        self.recoverable.len()
    }

    /// 列出当前会话身份可恢复的共享文件传输。
    ///
    /// 只按本端/对端机器 UUID、运行代次和角色过滤；真正的挂载权限、路径、
    /// 目标与摘要复核在 `resume_recoverable_*` 中完成。剪贴板附件永远不会出现
    /// 在列表中。
    pub fn recoverable_for_session(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<RecoverableSummary>, TransferError> {
        let session = self
            .sessions
            .get(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        Ok(self
            .recoverable
            .summaries_for(RecoveryIdentity::from_grant(&session.grant)))
    }

    /// 取消一条跨连接恢复记录并删除其暂存。
    pub fn cancel_recoverable(
        &mut self,
        transfer_id: Uuid,
    ) -> Result<TransferCancelReport, TransferError> {
        let Some(record) = self.recoverable.remove(&transfer_id) else {
            return Err(TransferError::TransferNotFound {
                transfer: transfer_id,
            });
        };
        let removed = match record {
            Recoverable::Incoming(record) => self.discard_recovery_directory(&record),
            Recoverable::Outgoing(_) => 0,
        };
        Ok(TransferCancelReport {
            cancelled: true,
            removed_staging: removed,
        })
    }

    /// 退出服务：关闭全部会话并删除恢复暂存。
    ///
    /// 与 `Drop` 共用清理路径；调用后服务不应继续使用。返回清理计数，便于
    /// 进程退出前写脱敏诊断。
    pub fn shutdown(&mut self) -> CleanupReport {
        self.drop_sources.clear();
        let session_ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        let mut report = CleanupReport::default();
        for session_id in session_ids {
            if let Ok(session_report) = self.finish_session(session_id, false) {
                report.merge(session_report);
            }
        }
        let recoverable_ids: Vec<Uuid> = self
            .recoverable
            .entries()
            .map(|(transfer_id, _)| *transfer_id)
            .collect();
        for transfer_id in recoverable_ids {
            self.discard_recoverable_entry(transfer_id, &mut report);
        }
        report
    }

    /// 撤销某台机器：关闭其会话、删除全部暂存与可恢复记录。
    ///
    /// P12 执行身份撤销后调用。这里不使用 `close_session` 的保留路径，避免
    /// 已撤销机器凭旧代次或旧授权继续恢复文件。
    pub fn revoke_machine(&mut self, machine: Uuid) -> Result<CleanupReport, TransferError> {
        if machine.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "machine uuid must not be nil",
            });
        }
        let session_ids: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.grant.peer.machine == machine)
            .map(|(session_id, _)| *session_id)
            .collect();
        let mut report = CleanupReport::default();
        for session_id in session_ids {
            report.merge(self.finish_session(session_id, false)?);
        }
        self.drop_sources
            .retain(|_, record| record.machine != machine);
        let recoverable_ids: Vec<Uuid> = self
            .recoverable
            .entries()
            .filter(|(_, record)| record.identity().peer.machine == machine)
            .map(|(transfer_id, _)| *transfer_id)
            .collect();
        for transfer_id in recoverable_ids {
            self.discard_recoverable_entry(transfer_id, &mut report);
        }
        Ok(report)
    }

    /// 恢复本端接收的共享文件。
    ///
    /// 新连接必须仍代表同一对外机器、同一代次与角色；随后重新检查挂载授权、
    /// 目标仍不存在、暂存尺寸/部分摘要与完整摘要预期。任一项不符都会删除恢复
    /// 暂存并返回稳定错误，不会提交到用户目录。
    pub fn resume_recoverable_receive(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
    ) -> Result<ResumePoint, TransferError> {
        let grant = match self.sessions.get(&session_id) {
            Some(session) => session.grant.clone(),
            None => return Err(TransferError::SessionClosed),
        };
        let record = match self.recoverable.remove(&transfer_id) {
            Some(Recoverable::Incoming(record)) => record,
            Some(other) => {
                self.recoverable.insert(transfer_id, other);
                return Err(TransferError::InvalidState {
                    reason: "recoverable transfer direction mismatch",
                });
            }
            None => {
                return Err(TransferError::TransferNotFound {
                    transfer: transfer_id,
                });
            }
        };
        let identity = RecoveryIdentity::from_grant(&grant);
        if record.identity != identity {
            self.discard_recovery_directory(&record);
            return Err(recovery_identity_error(record.identity, identity));
        }
        if let Err(error) = record.offer.validate_shape(&self.limits) {
            self.discard_recovery_directory(&record);
            return Err(error);
        }
        let Destination::Mount {
            mount_id,
            path: target_path,
        } = &record.offer.destination
        else {
            self.discard_recovery_directory(&record);
            return Err(TransferError::InvalidState {
                reason: "recoverable transfer is not a mount transfer",
            });
        };
        let mount = match self.mounts.get(*mount_id) {
            Some(mount)
                if mount.remote_machine() == grant.peer.machine
                    && mount.access().allows_write() =>
            {
                mount
            }
            _ => {
                self.discard_recovery_directory(&record);
                return Err(TransferError::AccessDenied {
                    reason: "mount authorization is no longer valid",
                });
            }
        };
        let target = match resolve_within(mount.root(), target_path, ResolveMode::Create) {
            Ok(ResolvedPath::Missing(target)) => target,
            Ok(ResolvedPath::Existing(_, _)) => {
                self.discard_recovery_directory(&record);
                return Err(TransferError::AlreadyExists);
            }
            Err(error) => {
                self.discard_recovery_directory(&record);
                return Err(error);
            }
        };
        let (staged_len, staged_digest, hasher) =
            match std::fs::symlink_metadata(&record.staging_path) {
                Ok(metadata)
                    if !is_link_or_reparse(&metadata)
                        && metadata.is_file()
                        && metadata.len() == record.received =>
                {
                    match hash_staged_file(&record.staging_path) {
                        Ok(value) => value,
                        Err(error) => {
                            self.discard_recovery_directory(&record);
                            return Err(error);
                        }
                    }
                }
                _ => {
                    self.discard_recovery_directory(&record);
                    return Err(TransferError::PathRejected {
                        reason: "recovery staging is not a regular file",
                    });
                }
            };
        let chunk = record.offer.chunk_bytes as u64;
        if chunk == 0
            || staged_len != record.received
            || staged_len > record.offer.byte_len
            || record.next_seq != record.received.div_ceil(chunk)
            || (record.received < record.offer.byte_len && !record.received.is_multiple_of(chunk))
        {
            self.discard_recovery_directory(&record);
            return Err(TransferError::InvalidState {
                reason: "recovery staging shape does not match",
            });
        }
        if !staged_digest.equals(&record.partial_digest) {
            self.discard_recovery_directory(&record);
            return Err(TransferError::DigestMismatch);
        }

        let session_staging = match self.sessions.get(&session_id) {
            Some(session) => {
                if session.incoming.contains_key(&transfer_id)
                    || session.outgoing.contains_key(&transfer_id)
                    || session.attachments.contains_key(&transfer_id)
                {
                    self.discard_recovery_directory(&record);
                    return Err(TransferError::InvalidState {
                        reason: "transfer id is already in use",
                    });
                }
                session.staging_dir.clone()
            }
            None => {
                self.discard_recovery_directory(&record);
                return Err(TransferError::SessionClosed);
            }
        };
        let target_path = target_path.clone();
        let resumed_path = session_staging
            .join("incoming")
            .join(format!("{transfer_id}.part"));
        if resumed_path.exists() {
            self.discard_recovery_directory(&record);
            return Err(TransferError::StagingConflict {
                reason: "resumed staging path already exists",
            });
        }
        if let Err(error) = std::fs::rename(&record.staging_path, &resumed_path) {
            self.discard_recovery_directory(&record);
            return Err(TransferError::io(error));
        }
        if let Some(directory) = record.staging_path.parent() {
            let _ = remove_tree_safely(directory, &self.recovery_dir);
        }
        let file = match OpenOptions::new().append(true).open(&resumed_path) {
            Ok(file) => file,
            Err(error) => {
                remove_file_count(&resumed_path);
                return Err(TransferError::io(error));
            }
        };
        let mut offer = record.offer;
        offer.session_id = grant.session_id;
        let transfer = IncomingTransfer::resumed(
            offer,
            IncomingLocation {
                staging_path: resumed_path,
                session_root: session_staging,
                commit_target: Some(target),
                commit_root: Some(mount.root().to_path_buf()),
                commit_relative: Some(target_path),
                commit_identity: Some(mount.identity()),
                attachment_dir: None,
            },
            file,
            ResumeState {
                hasher,
                received: record.received,
                next_seq: record.next_seq,
            },
        );
        let session = match self.sessions.get_mut(&session_id) {
            Some(session) => session,
            None => {
                return Err(TransferError::SessionClosed);
            }
        };
        session.incoming.insert(transfer_id, transfer);
        Ok(ResumePoint {
            session_id: grant.session_id,
            transfer_id,
            next_seq: record.next_seq,
            received_bytes: record.received,
        })
    }

    /// 恢复本端发送的共享文件。
    ///
    /// 重新核对源挂载授权、源文件尺寸与完整摘要；续传点必须来自同一 transfer
    /// 且不超过已发送范围。接收端负责目标权限与同名冲突。
    pub fn resume_recoverable_send(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
        point: ResumePoint,
    ) -> Result<(), TransferError> {
        self.resume_recoverable_send_inner(session_id, transfer_id, point)
            .map(|_| ())
    }

    /// 与上一个入口相同，但返回已恢复的 offer。
    ///
    /// 宿主→来宾取回方向恢复后需要把文件重新排入宿主动作队列；offer 必须来自
    /// 同一次恢复记录复核，不能由传输 UUID 反推或重新读一遍目录。
    pub fn resume_recoverable_send_offer(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
        point: ResumePoint,
    ) -> Result<FileOffer, TransferError> {
        self.resume_recoverable_send_inner(session_id, transfer_id, point)
    }

    /// 恢复发送的内部实现；返回的 offer 绑定本次恢复的源挂载与摘要。
    fn resume_recoverable_send_inner(
        &mut self,
        session_id: SessionId,
        transfer_id: Uuid,
        point: ResumePoint,
    ) -> Result<FileOffer, TransferError> {
        let grant = match self.sessions.get(&session_id) {
            Some(session) => session.grant.clone(),
            None => return Err(TransferError::SessionClosed),
        };
        let record = match self.recoverable.remove(&transfer_id) {
            Some(Recoverable::Outgoing(record)) => record,
            Some(other) => {
                self.recoverable.insert(transfer_id, other);
                return Err(TransferError::InvalidState {
                    reason: "recoverable transfer direction mismatch",
                });
            }
            None => {
                return Err(TransferError::TransferNotFound {
                    transfer: transfer_id,
                });
            }
        };
        let identity = RecoveryIdentity::from_grant(&grant);
        if record.identity != identity {
            return Err(recovery_identity_error(record.identity, identity));
        }
        if point.transfer_id != transfer_id || point.session_id != grant.session_id {
            return Err(TransferError::SessionMismatch);
        }
        if point.received_bytes > record.sent_bytes {
            return Err(TransferError::InvalidState {
                reason: "resume point is ahead of sent bytes",
            });
        }
        if !matches!(record.offer.destination, Destination::Mount { .. }) {
            return Err(TransferError::InvalidState {
                reason: "recoverable transfer is not a mount transfer",
            });
        }
        let mount = match self.mounts.get(record.source_mount) {
            Some(mount) if mount.remote_machine() == grant.peer.machine => mount,
            _ => {
                return Err(TransferError::AccessDenied {
                    reason: "source mount authorization is no longer valid",
                });
            }
        };
        let mut file = open_shared_file(mount.root(), mount.identity(), &record.source_path)?;
        let metadata = file.metadata().map_err(TransferError::io)?;
        if !metadata.is_file() || metadata.len() != record.offer.byte_len {
            return Err(TransferError::InvalidState {
                reason: "source file size changed",
            });
        }
        let (hashed_len, digest) = hash_open_file(&mut file)?;
        if hashed_len != record.offer.byte_len || digest != record.offer.digest {
            return Err(TransferError::DigestMismatch);
        }
        let mut offer = record.offer;
        offer.session_id = grant.session_id;
        let mut transfer = OutgoingTransfer::resume(
            offer,
            file,
            record.source_mount,
            record.source_path,
            record.sent_bytes,
            record.sent_seq,
        );
        transfer.resume_to(&point)?;
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(TransferError::SessionClosed)?;
        if session.incoming.contains_key(&transfer_id)
            || session.outgoing.contains_key(&transfer_id)
            || session.attachments.contains_key(&transfer_id)
        {
            return Err(TransferError::InvalidState {
                reason: "transfer id is already in use",
            });
        }
        let offer = transfer.offer.clone();
        session.outgoing.insert(transfer_id, transfer);
        Ok(offer)
    }

    /// 删除一条恢复记录的暂存目录，返回删除的文件数量。
    fn discard_recovery_directory(&self, record: &IncomingRecovery) -> usize {
        let Some(directory) = record.staging_path.parent() else {
            return 0;
        };
        let removed = count_files(directory);
        let _ = remove_tree_safely(directory, &self.recovery_dir);
        removed
    }

    /// 删除恢复记录并计入报告，供撤销使用。
    fn discard_recoverable_entry(&mut self, transfer_id: Uuid, report: &mut CleanupReport) {
        let Some(record) = self.recoverable.remove(&transfer_id) else {
            return;
        };
        if let Recoverable::Incoming(record) = record {
            report.removed_staging_files = report
                .removed_staging_files
                .saturating_add(self.discard_recovery_directory(&record));
        }
        report.aborted_transfers = report.aborted_transfers.saturating_add(1);
    }

    fn preempt_unfocused(&mut self, keep: Option<Uuid>) -> CleanupReport {
        let capacity = self.limits.max_dedup_entries;
        let mut report = CleanupReport::default();
        for session in self.sessions.values_mut() {
            if session.grant.role != Role::Host {
                continue;
            }
            if keep == Some(session.grant.peer.machine) {
                continue;
            }
            let mut session_report = CleanupReport::default();
            clear_clipboard_state(session, None, capacity, &mut session_report);
            report.merge(session_report);
        }
        report
    }
}

impl Drop for TransferService {
    /// 进程退出时删除本服务创建的会话与恢复暂存。
    ///
    /// 只处理 `staging_root` 下的会话/恢复目录，链接与重解析点跳过；不触碰
    /// 用户目录，也不保留跨会话的系统剪贴板数据（本 crate 不持有此类数据）。
    fn drop(&mut self) {
        let _ = self.shutdown();
        let _ = std::fs::remove_dir(self.staging_root.join("sessions"));
        let _ = std::fs::remove_dir(&self.recovery_dir);
    }
}

/// 恢复身份不匹配时区分机器/角色与代次，便于通道给出明确原因。
fn recovery_identity_error(record: RecoveryIdentity, current: RecoveryIdentity) -> TransferError {
    if record.local.machine != current.local.machine
        || record.peer.machine != current.peer.machine
        || record.role != current.role
    {
        TransferError::MachineMismatch
    } else {
        TransferError::GenerationMismatch
    }
}

/// 删除文件并返回 0/1，用于保留失败时的清理计数。
fn remove_file_count(path: &Path) -> usize {
    usize::from(std::fs::remove_file(path).is_ok())
}

/// 发送端把能力、方向、焦点、回环与帧大小检查集中在一处。
///
/// `allow_echo` 只供用户的显式文本动作使用：它跳过“刚应用摘要”检查，但仍
/// 执行其他全部校验；自动路径必须保持 false，否则会打开回环。
fn build_clipboard_offer(
    session: &mut SessionState,
    focus: &FocusRouter,
    content: ClipboardContent,
    capability: &'static str,
    limits: &TransferLimits,
    allow_echo: bool,
) -> Result<ClipboardOffer, TransferError> {
    session.ensure_capability(capability)?;
    if !session.policy.allows_send(session.grant.role) {
        return Err(TransferError::PolicyDenied {
            reason: "clipboard direction is disabled",
        });
    }
    if !session.policy.allows_kind(content.kind()) {
        return Err(TransferError::PolicyDenied {
            reason: "clipboard kind is disabled",
        });
    }
    if session.grant.role == Role::Host
        && !focus.is_current(session.grant.peer.machine, session.focus_epoch)
    {
        return Err(TransferError::FocusLost);
    }
    let digest = content.content_digest();
    if !allow_echo && session.echo_suppressed(&digest) {
        return Err(TransferError::DuplicateContent);
    }
    if session.pending_offers.len() >= limits.max_pending_clipboard_offers {
        return Err(TransferError::LimitExceeded {
            limit: "pending_clipboard_offers",
        });
    }
    let offer = ClipboardOffer {
        session_id: session.grant.session_id,
        content_id: Uuid::new_v4(),
        origin: session.grant.local,
        target: session.grant.peer,
        content,
    };
    offer.validate_shape(limits)?;
    ensure_frame_fits(&offer)?;
    // 新的本地剪贴板动作已经通过全部校验；结束上一轮“刚应用”回环窗口。
    session.last_applied_digest = None;
    session
        .pending_offers
        .insert(offer.content_id, offer.clone());
    Ok(offer)
}

/// 从已确认发送任务构造附件引用。
fn attachment_ref(
    transfer: &OutgoingTransfer,
    expected: AttachmentKind,
    limits: &TransferLimits,
) -> Result<AttachmentRef, TransferError> {
    if transfer.state != SendState::Confirmed {
        return Err(TransferError::InvalidState {
            reason: "attachment transfer is not confirmed",
        });
    }
    let Destination::Clipboard { attachment } = &transfer.offer.destination else {
        return Err(TransferError::InvalidState {
            reason: "transfer is not a clipboard attachment",
        });
    };
    if *attachment != expected {
        return Err(TransferError::InvalidState {
            reason: "attachment kind does not match",
        });
    }
    if expected == AttachmentKind::Image
        && transfer.offer.byte_len > limits.max_clipboard_image_bytes
    {
        return Err(TransferError::LimitExceeded {
            limit: "clipboard_image_bytes",
        });
    }
    Ok(AttachmentRef {
        transfer_id: transfer.offer.transfer_id,
        name: transfer.offer.name.clone(),
        byte_len: transfer.offer.byte_len,
        digest: transfer.offer.digest,
    })
}

/// 读取并复核已提交附件。
///
/// 暂存目录由本服务私有，读取后再次校验长度和摘要，防止落盘后被替换。
fn read_attachment(
    session: &SessionState,
    reference: &AttachmentRef,
    expected: AttachmentKind,
    limits: &TransferLimits,
) -> Result<Vec<u8>, RejectReason> {
    if reference.byte_len > limits.max_file_bytes {
        return Err(RejectReason::LimitExceeded);
    }
    let Some(ready) = session.attachments.get(&reference.transfer_id) else {
        return Err(RejectReason::AttachmentMissing);
    };
    if ready.kind != expected
        || ready.name != reference.name
        || ready.byte_len != reference.byte_len
        || !ready.digest.equals(&reference.digest)
    {
        return Err(RejectReason::AttachmentMissing);
    }
    if !ready.path.starts_with(&session.staging_dir) {
        return Err(RejectReason::AttachmentUnavailable);
    }
    let metadata = match std::fs::symlink_metadata(&ready.path) {
        Ok(metadata) => metadata,
        Err(_) => return Err(RejectReason::AttachmentUnavailable),
    };
    if is_link_or_reparse(&metadata) || !metadata.is_file() {
        return Err(RejectReason::AttachmentUnavailable);
    }
    match std::fs::read(&ready.path) {
        Ok(bytes) => {
            if bytes.len() as u64 != reference.byte_len
                || !Digest::of_bytes(&bytes).equals(&reference.digest)
            {
                return Err(RejectReason::InvalidContent);
            }
            Ok(bytes)
        }
        Err(_) => Err(RejectReason::AttachmentUnavailable),
    }
}

/// 已应用附件后删除暂存。
fn consume_attachments(session: &mut SessionState, content: &ClipboardContent) {
    let ids: Vec<Uuid> = match content {
        ClipboardContent::Text { .. } => Vec::new(),
        ClipboardContent::Image { attachment, .. } => vec![attachment.transfer_id],
        ClipboardContent::Files { entries } => {
            entries.iter().map(|entry| entry.transfer_id).collect()
        }
    };
    for id in ids {
        if let Some(ready) = session.attachments.remove(&id) {
            ready.remove();
        }
    }
}

/// 取消并清理会话内剪贴板相关状态。
///
/// `kinds` 为 `None` 表示全部类型；当前策略变化与焦点抢占都选择“全清”，
/// 避免按类型保留产生隐式回流路径。
fn clear_clipboard_state(
    session: &mut SessionState,
    kinds: Option<&[ClipboardKind]>,
    capacity: usize,
    report: &mut CleanupReport,
) {
    let should_clear = |kind: ClipboardKind| match kinds {
        Some(list) => list.contains(&kind),
        None => true,
    };

    let pending: Vec<Uuid> = session
        .pending_offers
        .iter()
        .filter(|(_, offer)| should_clear(offer.content.kind()))
        .map(|(id, _)| *id)
        .collect();
    for content_id in pending {
        session.pending_offers.remove(&content_id);
        session.remember_cancelled(content_id, capacity);
        report.cancelled_clipboard_offers = report.cancelled_clipboard_offers.saturating_add(1);
    }

    let attachments: Vec<Uuid> = session
        .attachments
        .iter()
        .filter(|(_, attachment)| should_clear(attachment.kind.clipboard_kind()))
        .map(|(id, _)| *id)
        .collect();
    for transfer_id in attachments {
        if let Some(attachment) = session.attachments.remove(&transfer_id)
            && attachment.remove()
        {
            report.removed_staging_files = report.removed_staging_files.saturating_add(1);
        }
    }

    let outgoing: Vec<Uuid> = session
        .outgoing
        .iter()
        .filter(|(_, transfer)| match &transfer.offer.destination {
            Destination::Clipboard { attachment } => should_clear(attachment.clipboard_kind()),
            Destination::Mount { .. } => false,
        })
        .map(|(id, _)| *id)
        .collect();
    for transfer_id in outgoing {
        if let Some(mut transfer) = session.outgoing.remove(&transfer_id)
            && let Ok(result) = transfer.cancel()
        {
            report.aborted_transfers = report.aborted_transfers.saturating_add(1);
            report.removed_staging_files = report
                .removed_staging_files
                .saturating_add(result.removed_staging);
        }
    }

    let incoming: Vec<Uuid> = session
        .incoming
        .iter()
        .filter(|(_, transfer)| match &transfer.offer.destination {
            Destination::Clipboard { attachment } => should_clear(attachment.clipboard_kind()),
            Destination::Mount { .. } => false,
        })
        .map(|(id, _)| *id)
        .collect();
    for transfer_id in incoming {
        if let Some(mut transfer) = session.incoming.remove(&transfer_id)
            && let Ok(result) = transfer.cancel()
        {
            report.aborted_transfers = report.aborted_transfers.saturating_add(1);
            report.removed_staging_files = report
                .removed_staging_files
                .saturating_add(result.removed_staging);
        }
    }
}

/// 校验入站帧的来源与目标。
fn ensure_inbound(
    origin: &EndpointIdentity,
    target: &EndpointIdentity,
    session: &SessionState,
) -> Result<(), TransferError> {
    if origin.machine != session.grant.peer.machine || target.machine != session.grant.local.machine
    {
        return Err(TransferError::MachineMismatch);
    }
    if origin.generation != session.grant.peer.generation
        || target.generation != session.grant.local.generation
    {
        return Err(TransferError::GenerationMismatch);
    }
    Ok(())
}

/// 校验回执/确认帧回显的本端与对端身份。
fn ensure_outbound_echo(
    origin: &EndpointIdentity,
    target: &EndpointIdentity,
    session: &SessionState,
) -> Result<(), TransferError> {
    if origin.machine != session.grant.local.machine || target.machine != session.grant.peer.machine
    {
        return Err(TransferError::MachineMismatch);
    }
    if origin.generation != session.grant.local.generation
        || target.generation != session.grant.peer.generation
    {
        return Err(TransferError::GenerationMismatch);
    }
    Ok(())
}

/// 能力名映射。
fn capability_for_kind(kind: ClipboardKind) -> &'static str {
    match kind {
        ClipboardKind::Text => CAPABILITY_CLIPBOARD_TEXT,
        ClipboardKind::Image => CAPABILITY_CLIPBOARD_IMAGE,
        ClipboardKind::Files => CAPABILITY_CLIPBOARD_FILES,
    }
}

/// 附件类型到能力名。
fn capability_for_attachment(attachment: AttachmentKind) -> &'static str {
    capability_for_kind(attachment.clipboard_kind())
}

/// 检查编码后的帧能否放进通道单帧。
///
/// P12 传输层单帧 64 KiB；这里留 4 KiB 余量并提前拒绝，避免等到写套接字
/// 才发现超限。文本 offer 与回执都走这个检查。
fn ensure_frame_fits<T: Serialize>(value: &T) -> Result<(), TransferError> {
    let encoded = serde_json::to_vec(value).map_err(|_| TransferError::Encode {
        reason: "json serialization failed",
    })?;
    if encoded.len() > MAX_FRAME_BYTES {
        return Err(TransferError::FrameTooLarge {
            encoded: encoded.len(),
            limit: MAX_FRAME_BYTES,
        });
    }
    Ok(())
}

/// 统计目录下普通文件数量，仅用于清理报告。
fn count_files(path: &Path) -> usize {
    let mut count: usize = 0;
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if is_link_or_reparse(&metadata) {
            continue;
        }
        if metadata.is_dir() {
            count = count.saturating_add(count_files(&entry.path()));
        } else if metadata.is_file() {
            count = count.saturating_add(1);
        }
    }
    count
}
