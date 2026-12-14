// @author kongweiguang
//! P12 认证通道上的剪贴板与文件传输集成层。
//!
//! 本 crate 只做接线：把 [`taovm_transfer`] 的数据面 DTO 编成 JSON 请求/响应，
//! 经 P12 已认证、已协商能力的 TLS 会话发送；不自行认证、不读真实剪贴板、
//! 不执行命令。会话的机器 UUID、角色、宿主代次、会话标识与能力全部来自
//! P12 的 [`SessionDataContext`] / [`GuestSession`]，数据面不得接受对端
//! 自报的替代值。
//!
//! 数据面请求按单次请求-响应交换；文件分块、提交、取消与跨连接续传由
//! [`taovm_transfer::TransferService`] 的状态机负责。

#![forbid(unsafe_code)]

mod textsync;

pub use taovm_transfer::SinkError;
pub use textsync::{
    ClipboardReadiness, InMemoryTextClipboard, QueuedText, SessionLockProbe, SessionLockState,
    SharedTextClipboard, SuppressionReason, TextClipboardIo, TextSync, TextSyncBinding,
    TextSyncBlocker, TextSyncError, TextSyncStatus, shared_text_clipboard,
};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use guest_protocol::application::{DataHandler, SessionDataContext};
use guest_protocol::error::{ProtocolError, ProtocolResult};
use guest_protocol::guest::GuestSession;
use guest_protocol::identity::PeerIdentity;
use serde::{Deserialize, Serialize};
use taovm_transfer::{
    AttachmentKind, ChunkAck, CleanupReport, ClipboardKind, ClipboardOffer, ClipboardPolicy,
    ClipboardReceipt, ClipboardSink, CommitReceipt, Destination, FileAccept, FileChunk, FileName,
    FileOffer, Generation, MemoryClipboard, MountId, RecoverableSummary, RelativePath, ResumePoint,
    Role, SendOutcome, ServiceConfig, SessionGrant, SessionId, SessionOptions, ShareListing,
    ShareRecord, TransferError, TransferLimits, TransferService,
};
use thiserror::Error;
use uuid::Uuid;

/// 数据面集成错误。
#[derive(Debug, Error)]
pub enum IntegrationError {
    /// P12 通道错误。
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    /// P13 数据面错误。
    #[error("transfer error: {0}")]
    Transfer(#[from] TransferError),
    /// JSON 编解码错误。
    #[error("wire encoding error: {0}")]
    Json(#[from] serde_json::Error),
    /// 对端返回固定原因码。
    #[error("peer transfer error: {0}")]
    Remote(String),
    /// 文本同步准入/接收错误。
    #[error("text sync error: {0}")]
    TextSync(#[from] TextSyncError),
}

impl IntegrationError {
    /// 稳定原因码；宿主/工具用它映射到用户可见阻断，不暴露内部错误链。
    pub fn code(&self) -> &'static str {
        match self {
            Self::Protocol(error) => error.code(),
            Self::Transfer(error) => error.code(),
            Self::Json(_) => "encode_error",
            Self::Remote(_) => "remote_error",
            Self::TextSync(error) => error.code(),
        }
    }
}

/// 来宾发起的单次数据面请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestRequest {
    /// 剪贴板 offer。
    Clipboard {
        /// P13 内容描述。
        offer: ClipboardOffer,
    },
    /// 文件 offer。
    FileOffer {
        /// P13 文件描述。
        offer: FileOffer,
    },
    /// 文件分块。
    FileChunk {
        /// P13 分块。
        chunk: FileChunk,
    },
    /// 文件发送完成，请求提交。
    FileFinish {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 请求跨连接续传点。
    Resume {
        /// 传输标识。
        transfer_id: Uuid,
        /// 来宾接收方的续传点；宿主→来宾方向必填。
        ///
        /// 来宾→宿主方向由宿主自己持有接收进度，因此为无 (None)。
        #[serde(default)]
        point: Option<ResumePoint>,
    },
    /// 取消传输。
    Cancel {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 列出宿主已批准共享目录的一层；只传相对路径。
    ShareList {
        /// 宿主公布的挂载 UUID。
        mount_id: Uuid,
        /// 相对路径；`None` 表示共享根。
        path: Option<RelativePath>,
    },
    /// 请求宿主把共享目录中的文件发送到来宾已批准的挂载。
    ShareFetch {
        /// 宿主共享挂载 UUID。
        mount_id: Uuid,
        /// 共享内相对文件路径。
        path: RelativePath,
        /// 来宾目标挂载 UUID；必须已在 `Mounts` 确认中公布。
        guest_mount: Uuid,
    },
    /// 取回宿主发起的动作，并携带对上一动作的确认。
    Poll {
        /// 对上一宿主动作的确认；没有则为空。
        ack: Option<GuestAck>,
    },
}

/// 来宾对宿主发起动作的确认。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestAck {
    /// 宿主发起的剪贴板已处理。
    ClipboardReceipt {
        /// P13 回执。
        receipt: ClipboardReceipt,
    },
    /// 接受宿主发起的文件。
    FileAccept {
        /// P13 接受信息。
        accept: FileAccept,
    },
    /// 宿主文件分块确认。
    ChunkAck {
        /// P13 确认。
        ack: ChunkAck,
    },
    /// 宿主文件提交回执。
    Commit {
        /// P13 提交回执。
        receipt: CommitReceipt,
    },
    /// 取消宿主发起的传输。
    Cancel {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 来宾已批准的挂载标识，用于宿主→来宾文件目的地。
    Mounts {
        /// 来宾挂载 UUID（不含路径）。
        mounts: Vec<Uuid>,
    },
}

/// 宿主主动发给来宾的动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostAction {
    /// 剪贴板内容。
    ClipboardOffer {
        /// P13 内容。
        offer: ClipboardOffer,
    },
    /// 文件 offer。
    FileOffer {
        /// P13 文件描述。
        offer: FileOffer,
    },
    /// 文件分块。
    FileChunk {
        /// P13 分块。
        chunk: FileChunk,
    },
    /// 文件发送完成，等待来宾提交。
    FileFinish {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 当前无动作。
    Idle,
    /// 宿主已批准的挂载标识（仅标识，不含路径）。
    Mounts {
        /// 宿主挂载 UUID，来宾可用于文件目标。
        mounts: Vec<Uuid>,
    },
}

/// 宿主响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostReply {
    /// 剪贴板处理回执。
    ClipboardReceipt {
        /// P13 回执。
        receipt: ClipboardReceipt,
    },
    /// 文件接收接受。
    FileAccept {
        /// P13 接受信息。
        accept: FileAccept,
    },
    /// 分块确认。
    ChunkAck {
        /// P13 确认。
        ack: ChunkAck,
    },
    /// 提交回执。
    Commit {
        /// P13 提交回执。
        receipt: CommitReceipt,
    },
    /// 续传点。
    ResumePoint {
        /// P13 续传点。
        point: ResumePoint,
    },
    /// 宿主→来宾取回已恢复并重新排入宿主动作队列。
    ResumeQueued {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 取消结果。
    Cancelled {
        /// 是否确实取消。
        cancelled: bool,
        /// 删除的暂存文件数。
        removed_staging: usize,
    },
    /// 共享目录列举结果；只含名称、类型与大小，不含宿主路径。
    ShareListing {
        /// 目录内容。
        listing: ShareListing,
    },
    /// 宿主已把取回请求排入文件传输队列；来宾通过 Poll 接收 offer/分块。
    ShareQueued {
        /// 新传输标识。
        transfer_id: Uuid,
    },
    /// 数据面拒绝。
    Error {
        /// 稳定原因码。
        code: String,
    },
    /// 宿主主动发起的动作。
    Action {
        /// 动作内容。
        action: HostAction,
    },
}

/// 宿主数据面分发错误：区分 P13 状态机与文本协调器，统一映射为稳定码。
#[derive(Debug, Error)]
enum DataDispatchError {
    /// P13 数据面错误。
    #[error(transparent)]
    Transfer(#[from] TransferError),
    /// 文本同步准入/接收错误。
    #[error(transparent)]
    Text(#[from] TextSyncError),
}

impl DataDispatchError {
    /// 线上回执使用的稳定原因码；不包含正文或路径。
    fn code(&self) -> &'static str {
        match self {
            Self::Transfer(error) => error.code(),
            Self::Text(error) => error.code(),
        }
    }
}

/// 宿主持久数据面状态（跨多个 P12 数据连接复用恢复区）。
pub struct HostTransferState {
    service: TransferService,
    clipboard: MemoryClipboard,
    /// 当前仍打开的数据面会话；每条 P12 连接拥有一个独立 P13 会话。
    sessions: BTreeSet<SessionId>,
    /// 宿主主动发起、按到达顺序等待来宾轮询取走的动作队列。
    host_tasks: BTreeMap<SessionId, VecDeque<HostTask>>,
    /// 各数据会话对应的来宾机器，用于新连接同步退掉同一对端的旧会话。
    session_peers: BTreeMap<SessionId, Uuid>,
    /// 来宾已批准的挂载标识，宿主据此构造文件目的地。
    guest_mounts: BTreeMap<SessionId, Vec<Uuid>>,
    /// 已向各会话发送过挂载标识，避免重复。
    mounts_sent: BTreeSet<SessionId>,
    /// 新数据会话的剪贴板策略；默认仅文本。
    clipboard_policy: ClipboardPolicy,
    /// 可选的文本同步协调器；未配置时保持 P12/P13 原有的 MemoryClipboard 路径。
    text_sync: Option<TextSync>,
    /// 宿主当前是否聚焦这台机器的文本通道。
    ///
    /// 为什么记在这里而不是只看 `TextSync`：焦点事件常常早于 P13 会话（用户先
    /// 选中/启动机器，来宾随后才连上）。那时 `TextSync` 已有聚焦标记，但数据面
    /// 的 `FocusRouter` 还没有可设置的 peer；只在 `open` 时把这个意图落到数据面，
    /// 才能让“聚焦在先”和“连接在先”都真正可发送。
    text_focused: bool,
}

/// 宿主主动发起的单个任务状态。
#[derive(Clone)]
enum HostTask {
    /// 发送一条剪贴板内容。
    Text { offer: ClipboardOffer, sent: bool },
    /// 发送文件/图片附件；图片或文件提交后再发对应剪贴板引用。
    File {
        transfer_id: Uuid,
        offer: FileOffer,
        sent_offer: bool,
        sent_finish: bool,
        clipboard_after: Option<AttachmentKind>,
        /// 源挂载（仅宿主发起的文件）；共享集合变化时丢弃这类排队动作，
        /// 避免在撤销后仍向对端发送一个已被取消的 offer。
        share_source: Option<MountId>,
    },
}

impl HostTransferState {
    /// 用已配置的 P13 服务创建状态。
    pub fn new(service: TransferService) -> Self {
        Self {
            service,
            clipboard: MemoryClipboard::default(),
            sessions: BTreeSet::new(),
            host_tasks: BTreeMap::new(),
            session_peers: BTreeMap::new(),
            guest_mounts: BTreeMap::new(),
            mounts_sent: BTreeSet::new(),
            clipboard_policy: ClipboardPolicy::default(),
            text_sync: None,
            text_focused: false,
        }
    }

    /// 启用系统文本同步协调器。
    ///
    /// 只有宿主显式提供窄适配器时才调用；未启用时数据面继续使用进程内
    /// `MemoryClipboard`，不会把任何内容写进真实系统剪贴板。
    pub fn with_text_sync(mut self, text_sync: TextSync) -> Self {
        self.text_sync = Some(text_sync);
        self
    }

    /// 显式启用图片/文件剪贴板时由宿主配置调用；未调用则保持仅文本。
    pub fn with_clipboard_policy(mut self, policy: ClipboardPolicy) -> Self {
        self.clipboard_policy = policy;
        self
    }

    /// 读取服务，供测试或宿主界面设置挂载/焦点。
    pub fn service_mut(&mut self) -> &mut TransferService {
        &mut self.service
    }

    /// 让运行中的数据面与已持久化、已确认的共享集合保持一致。
    ///
    /// 新集合全部校验通过后才增删；删除会取消该共享上的在途传输与恢复记录。
    /// 同时清掉“已发送挂载列表”标记，下一次 Poll 会重新公布挂载 UUID，来宾
    /// 无需重连即可看到撤销/新增。
    pub fn install_share_records(
        &mut self,
        records: &[ShareRecord],
    ) -> Result<CleanupReport, TransferError> {
        let report = self.service.sync_shares(records)?;
        // 共享集合变化会取消失效挂载上的传输；排队动作只在“源挂载已失效”
        // 或“对应 transfer 已不在活跃状态”时丢弃，并显式取消仍活跃的传输，
        // 避免误删其他共享仍在进行的取回，也避免泄漏活跃传输配额。
        let HostTransferState {
            service,
            host_tasks,
            ..
        } = self;
        for (session, queue) in host_tasks.iter_mut() {
            let mut dropped = Vec::new();
            queue.retain(|task| {
                let HostTask::File {
                    transfer_id,
                    share_source: Some(mount),
                    ..
                } = task
                else {
                    return true;
                };
                if service.mount(*mount).is_none()
                    || !service.transfer_is_active(*session, *transfer_id)
                {
                    dropped.push(*transfer_id);
                    return false;
                }
                true
            });
            for transfer_id in dropped {
                let _ = service.cancel_file(*session, transfer_id);
            }
        }
        host_tasks.retain(|_, queue| !queue.is_empty());
        self.mounts_sent.clear();
        Ok(report)
    }

    /// 进程内剪贴板落点，供验收读取。
    pub fn clipboard(&self) -> &MemoryClipboard {
        &self.clipboard
    }

    /// 当前仍打开的数据面会话，按标识排序。
    pub fn sessions(&self) -> impl Iterator<Item = SessionId> + '_ {
        self.sessions.iter().copied()
    }

    /// 最近打开的数据面会话；仅用于测试/诊断查询，不用于关闭。
    pub fn latest_session(&self) -> Option<SessionId> {
        self.sessions.iter().next_back().copied()
    }

    /// 文本同步当前绑定的 P13 会话。
    ///
    /// 只返回最新认证会话；宿主服务用它向当前来宾发送文本，避免把动作发到
    /// 已经关闭或已被接管的数据连接。
    pub fn active_text_session(&self) -> Option<SessionId> {
        self.text_sync
            .as_ref()
            .and_then(TextSync::binding)
            .and_then(|binding| SessionId::new(binding.session_id()).ok())
    }

    /// 读取文本同步状态；未启用时返回 `None`，由宿主适配器映射成不可用。
    ///
    /// 就绪必须同时包含“数据面焦点确实指向当前绑定的对端”：`TextSync` 只管
    /// 自己的聚焦标记，无法知道 `TransferService` 的焦点代次。如果两者不一致
    /// （例如会话重建后还没重新报告焦点），状态必须报 `unfocused`，不能继续
    /// 显示就绪——否则界面会给出一个必然以 `focus_lost` 失败的“发送文本”。
    pub fn text_status(&mut self) -> Option<TextSyncStatus> {
        let Self {
            service, text_sync, ..
        } = self;
        let mut status = text_sync.as_mut()?.status(service);
        if status.ready
            && let Some(binding) = text_sync.as_ref().and_then(TextSync::binding)
            && binding.role() == Role::Host
            && service.focused_machine() != Some(binding.peer().machine)
        {
            status.ready = false;
            status.blocker = Some(TextSyncBlocker::Unfocused);
        }
        Some(status)
    }

    /// 宿主显式发送文本；只有当前绑定的文本会话可以接收。
    ///
    /// 与自动事件不同，显式发送允许把刚收到并粘贴过的内容再发回去，但仍要
    /// 通过能力、方向、焦点、锁屏、权限与长度上限检查。
    pub fn queue_host_text_checked(
        &mut self,
        text: String,
        explicit: bool,
    ) -> Result<QueuedText, TextSyncError> {
        let session = self
            .active_text_session()
            .ok_or(TextSyncError::NotReady(TextSyncBlocker::NotBound))?;
        let Self {
            service,
            text_sync,
            host_tasks,
            ..
        } = self;
        let sync = text_sync
            .as_mut()
            .ok_or(TextSyncError::NotReady(TextSyncBlocker::NotBound))?;
        let offer = sync.queue_text(service, text, explicit)?;
        host_tasks
            .entry(session)
            .or_default()
            .push_back(HostTask::Text {
                offer: offer.clone(),
                sent: false,
            });
        Ok(QueuedText { offer, explicit })
    }

    /// 报告宿主窗口焦点并同步数据面焦点代次。
    ///
    /// 失去焦点会取消全部待确认文本并停止接收；重新聚焦不会自动重发，用户
    /// 需要重新复制或显式发送。返回因本次失焦取消的数量。
    pub fn set_text_focus(&mut self, focused: bool) -> Result<usize, IntegrationError> {
        // 先记录意图：焦点事件常常早于 P13 会话，那时无 peer 可设；`open` 会在
        // 会话建立时把同一个意图落到数据面焦点，使两种顺序等价。
        self.text_focused = focused;
        let peer = self
            .text_sync
            .as_ref()
            .and_then(TextSync::binding)
            .map(|binding| binding.peer().machine);
        let session = self.active_text_session();
        let cancelled = {
            let Self {
                service, text_sync, ..
            } = self;
            text_sync
                .as_mut()
                .map(|sync| sync.set_focus(service, focused))
                .transpose()?
                .unwrap_or(0)
        };
        if focused {
            if let Some(peer) = peer {
                self.service.set_focus(peer)?;
                if let Some(session) = session {
                    // 焦点切换会推进代次；会话必须显式重新绑定，不能靠“同一台
                    // 机器”自动恢复。
                    let _ = self.service.bind_focus(session);
                }
            }
        } else {
            self.service.clear_focus();
            // 只有失焦才清空宿主文本队列；重新聚焦时清空会丢掉用户仍在
            // 等待投递的内容。
            self.drop_text_tasks();
        }
        Ok(cancelled)
    }

    /// 报告系统锁屏状态；锁屏立即取消滞留文本。
    pub fn set_text_locked(&mut self, locked: bool) -> Result<usize, IntegrationError> {
        let cancelled = {
            let Self {
                service, text_sync, ..
            } = self;
            text_sync
                .as_mut()
                .map(|sync| sync.set_locked(service, locked))
                .transpose()?
                .unwrap_or(0)
        };
        if locked {
            // 兼容未启用协调器的旧队列：直接取消任务与数据面 pending，
            // 不能只把队列项丢掉而留下可被对端回执“复活”的 offer。
            let extra = self.cancel_text_pending();
            return Ok(cancelled.saturating_add(extra));
        }
        Ok(cancelled)
    }

    /// 报告暂停/恢复；暂停取消滞留文本，恢复不自动重发。
    pub fn set_text_suspended(&mut self, suspended: bool) -> Result<usize, IntegrationError> {
        let cancelled = {
            let Self {
                service, text_sync, ..
            } = self;
            text_sync
                .as_mut()
                .map(|sync| sync.set_suspended(service, suspended))
                .transpose()?
                .unwrap_or(0)
        };
        if suspended {
            let _ = self.cancel_text_pending();
        }
        Ok(cancelled)
    }

    /// 读取系统剪贴板，把真正变化自动排入宿主文本队列。
    ///
    /// 只对已绑定/聚焦/未暂停的文本协调器读取；没有变化、历史基线或回环
    /// 抑制时返回 `None`，不会生成 offer。
    pub fn poll_local_text(&mut self) -> Result<Option<QueuedText>, TextSyncError> {
        let session = self
            .active_text_session()
            .ok_or(TextSyncError::NotReady(TextSyncBlocker::NotBound))?;
        let Self {
            service,
            text_sync,
            host_tasks,
            ..
        } = self;
        let sync = text_sync
            .as_mut()
            .ok_or(TextSyncError::NotReady(TextSyncBlocker::NotBound))?;
        let Some(offer) = sync.poll_local(service)? else {
            return Ok(None);
        };
        let queued = QueuedText {
            offer: offer.clone(),
            explicit: false,
        };
        host_tasks
            .entry(session)
            .or_default()
            .push_back(HostTask::Text { offer, sent: false });
        Ok(Some(queued))
    }

    /// 取消全部待确认文本；返回实际取消数量。
    ///
    /// 宿主任务队列与数据面 pending 是两处状态：本方法先移除队列里的文本
    /// 动作，再让协调器取消数据面记录。已关闭/已取消的记录按幂等处理。
    pub fn cancel_text_pending(&mut self) -> usize {
        let queued = self.drop_text_tasks_pairs();
        let Self {
            service, text_sync, ..
        } = self;
        let mut cancelled = text_sync
            .as_mut()
            .and_then(|sync| sync.cancel_all(service).ok())
            .unwrap_or(0);
        for (session, content_id) in queued {
            if let Ok(session) = SessionId::new(session)
                && service.cancel_clipboard(session, content_id).is_ok()
            {
                cancelled = cancelled.saturating_add(1);
            }
        }
        cancelled
    }

    /// 清空队列中的文本任务，但不调用数据面；调用方负责取消 pending。
    fn drop_text_tasks(&mut self) -> usize {
        self.drop_text_tasks_pairs().len()
    }

    /// 移除并返回队列中的文本任务 `(session, content_id)`。
    fn drop_text_tasks_pairs(&mut self) -> Vec<(Uuid, Uuid)> {
        let mut removed = Vec::new();
        for (session, queue) in &mut self.host_tasks {
            let mut keep = VecDeque::new();
            while let Some(task) = queue.pop_front() {
                match task {
                    HostTask::Text { offer, .. } => {
                        removed.push((session.as_uuid(), offer.content_id));
                    }
                    other => keep.push_back(other),
                }
            }
            *queue = keep;
        }
        self.host_tasks.retain(|_, queue| !queue.is_empty());
        removed
    }

    /// 指定会话可恢复的共享文件数量。
    pub fn recoverable_count_for(&self, session: SessionId) -> usize {
        self.service
            .recoverable_for_session(session)
            .map(|summaries| summaries.len())
            .unwrap_or(0)
    }

    /// 全部恢复记录数量，包含已关闭会话保留的跨连接恢复；供验收观察。
    pub fn recoverable_count(&self) -> usize {
        self.service.recoverable_total()
    }

    /// 撤销某台机器：关闭会话并清除恢复暂存。
    pub fn revoke_guest(&mut self, machine: Uuid) -> Result<(), TransferError> {
        self.service.revoke_machine(machine)?;
        self.sessions.clear();
        self.host_tasks.clear();
        self.session_peers.clear();
        self.guest_mounts.clear();
        self.mounts_sent.clear();
        if let Some(sync) = self.text_sync.as_mut() {
            sync.unbind();
        }
        Ok(())
    }

    /// 打开新的 P13 会话；不关闭其它仍活跃的会话。
    ///
    /// P12 的新连接会取代旧连接，但旧 TCP 的 `on_close` 可能晚于新会话到达。
    /// 因此这里按会话分别登记，关闭必须携带自己的 session，不能使用“当前会话”
    /// 指针，否则旧连接的清理会误关新会话并留下旧暂存。
    fn open(&mut self, context: &SessionDataContext) -> Result<SessionId, IntegrationError> {
        // 新 P12 连接取代同一来宾的旧连接；旧 TCP 的 on_close 可能晚到。
        // 先同步关闭旧 P13 会话，让随后的 Resume/Cancel 能立即看到恢复区。
        let peer_machine = context.peer.machine_uuid;
        let stale: Vec<SessionId> = self
            .session_peers
            .iter()
            .filter(|(_, peer)| **peer == peer_machine)
            .map(|(session_id, _)| *session_id)
            .collect();
        for session_id in stale {
            self.close(session_id);
        }
        let grant = SessionGrant {
            session_id: context.session_id,
            local: context_identity(context.local_machine_uuid, context.host_generation)?,
            peer: context_identity(context.peer.machine_uuid, context.host_generation)?,
            role: Role::Host,
            protocol_major: taovm_transfer::SUPPORTED_PROTOCOL_MAJOR,
            capabilities: context.capabilities.clone(),
        };
        let session = self
            .service
            .open_session(grant.clone(), SessionOptions::default())?;
        if let Err(error) = self
            .service
            .set_clipboard_policy(session, self.clipboard_policy.clone())
        {
            let _ = self.service.close_session(session);
            return Err(error.into());
        }
        // 文本同步只接受本次认证会话事实。来宾可能没有请求 `clipboard_text`
        // （例如只用文件能力）：此时文本协调器保持未绑定，但**不能**关闭
        // 整条数据会话，否则会误伤文件传输。只有真正的配置/状态错误才关闭。
        if let Some(sync) = self.text_sync.as_mut() {
            match sync.bind(&grant) {
                Ok(()) => {}
                Err(TextSyncError::NotReady(TextSyncBlocker::CapabilityMissing)) => {
                    sync.unbind();
                }
                Err(error) => {
                    let _ = self.service.close_session(session);
                    return Err(error.into());
                }
            }
        }
        // 焦点可能早于会话设置：把 `set_text_focus` 记录的意图落到数据面焦点。
        // 为什么必须在 `open` 里做：UI 的焦点事件常在来宾连上之前发出，那时没有
        // peer 可设置；只靠随后的“再次聚焦”不会发生（同一目标被视为已投递）。
        // 不聚焦时显式清掉旧焦点，避免上一代残留让新会话看起来被聚焦。
        if self.text_focused {
            let focus_result = self
                .service
                .set_focus(peer_machine)
                .and_then(|_| self.service.bind_focus(session));
            if let Err(error) = focus_result {
                // 会话已经建立但无法被数据面聚焦：关掉它，让上层看到失败，
                // 而不是留下一个“状态就绪、每次发送都 focus_lost”的半成品。
                let _ = self.service.close_session(session);
                return Err(error.into());
            }
        } else {
            // 没有通过适配器报告聚焦时保持数据面现状：嵌入方/验收可能已经自行
            // 设置了焦点，只有能对上本对端时才补绑本会话的代次。
            let _ = self.service.bind_focus(session);
        }
        self.sessions.insert(session);
        self.session_peers.insert(session, peer_machine);
        Ok(session)
    }

    /// 关闭指定 P13 会话；只影响该连接自己的暂存。
    fn close(&mut self, session: SessionId) {
        self.sessions.remove(&session);
        self.host_tasks.remove(&session);
        self.session_peers.remove(&session);
        self.guest_mounts.remove(&session);
        self.mounts_sent.remove(&session);
        let _ = self.service.close_session(session);
        // 只解绑属于这条会话的文本协调器；新连接可能已经绑定了新会话，
        // 旧连接的迟到关闭不能把新绑定清掉。
        if self
            .text_sync
            .as_ref()
            .and_then(TextSync::binding)
            .is_some_and(|binding| binding.session_id() == session.as_uuid())
            && let Some(sync) = self.text_sync.as_mut()
        {
            sync.unbind();
        }
    }

    /// 宿主发起文本；返回内容标识供迟到 ack 回归核对。
    pub fn queue_host_text(
        &mut self,
        session: SessionId,
        text: String,
    ) -> Result<Uuid, TransferError> {
        let offer = self.service.send_text(session, text)?;
        let content_id = offer.content_id;
        self.push_host_task(session, HostTask::Text { offer, sent: false });
        Ok(content_id)
    }

    /// 追加宿主动作，不覆盖已排队内容；由 Poll 按 FIFO 依次交付。
    fn push_host_task(&mut self, session: SessionId, task: HostTask) {
        self.host_tasks.entry(session).or_default().push_back(task);
    }

    /// 移除某会话中指定传输的宿主文件任务；用于请求式 Cancel。
    ///
    /// 只按 transfer id 匹配，不按队列位置：取消的可能不是队首，保留的文本
    /// 或其它文件动作必须继续按原顺序交付。
    fn remove_host_file_task(&mut self, session: SessionId, transfer_id: Uuid) {
        let Some(queue) = self.host_tasks.get_mut(&session) else {
            return;
        };
        queue.retain(|task| {
            !matches!(
                task,
                HostTask::File { transfer_id: id, .. } if *id == transfer_id
            )
        });
        if queue.is_empty() {
            self.host_tasks.remove(&session);
        }
    }

    /// 宿主发起文件；源挂载需在当前宿主服务内授权。
    pub fn queue_host_file(
        &mut self,
        session: SessionId,
        source_mount: MountId,
        source_path: RelativePath,
        destination: Destination,
        name: FileName,
    ) -> Result<(), TransferError> {
        let clipboard_after = match &destination {
            Destination::Clipboard { attachment } => Some(*attachment),
            Destination::Mount { .. } => None,
        };
        let offer =
            self.service
                .begin_send(session, source_mount, source_path, destination, name)?;
        let transfer_id = offer.transfer_id;
        self.push_host_task(
            session,
            HostTask::File {
                transfer_id,
                offer,
                sent_offer: false,
                sent_finish: false,
                clipboard_after,
                share_source: Some(source_mount),
            },
        );
        Ok(())
    }

    /// 宿主发起到来宾已批准挂载；来宾挂载标识来自 `guest_mounts` 的握手发现。
    pub fn queue_host_file_to_guest(
        &mut self,
        session: SessionId,
        guest_mount: Uuid,
        source_mount: MountId,
        source_path: RelativePath,
        name: FileName,
    ) -> Result<(), TransferError> {
        if !self
            .guest_mounts
            .get(&session)
            .is_some_and(|mounts| mounts.contains(&guest_mount))
        {
            return Err(TransferError::AccessDenied {
                reason: "guest mount was not advertised for this session",
            });
        }
        let destination_path = RelativePath::parse(name.as_str())?;
        let destination = Destination::Mount {
            mount_id: MountId::try_from(guest_mount)?,
            path: destination_path,
        };
        self.queue_host_file(session, source_mount, source_path, destination, name)
    }

    /// 来宾通过 `Mounts` 确认上报的挂载标识；只含 UUID，不含路径。
    pub fn guest_mounts(&self, session: SessionId) -> &[Uuid] {
        self.guest_mounts
            .get(&session)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// 宿主发起图片剪贴板；先传附件，再发引用。
    pub fn queue_host_image(
        &mut self,
        session: SessionId,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<(), TransferError> {
        let name = FileName::parse(name)?;
        let offer =
            self.service
                .begin_attachment_send(session, AttachmentKind::Image, name, bytes)?;
        let transfer_id = offer.transfer_id;
        self.push_host_task(
            session,
            HostTask::File {
                transfer_id,
                offer,
                sent_offer: false,
                sent_finish: false,
                clipboard_after: Some(AttachmentKind::Image),
                share_source: None,
            },
        );
        Ok(())
    }

    /// 处理来宾对上一宿主动作的确认，并产出下一动作。
    fn host_poll(
        &mut self,
        session: SessionId,
        ack: Option<GuestAck>,
    ) -> Result<HostAction, TransferError> {
        if let Some(ack) = ack {
            self.apply_host_ack(session, ack)?;
        }
        // 队列为空时先下发宿主挂载标识；来宾用 Mounts 确认回报自己的挂载。
        let queue_empty = self
            .host_tasks
            .get(&session)
            .is_none_or(|queue| queue.is_empty());
        if !self.mounts_sent.contains(&session) && queue_empty {
            let mounts = self
                .service
                .mounts()
                .filter(|mount| {
                    self.session_peers
                        .get(&session)
                        .is_some_and(|peer| mount.remote_machine() == *peer)
                })
                .map(|mount| mount.id().as_uuid())
                .collect::<Vec<_>>();
            self.mounts_sent.insert(session);
            return Ok(HostAction::Mounts { mounts });
        }
        let Some(task) = self
            .host_tasks
            .get(&session)
            .and_then(|queue| queue.front())
            .cloned()
        else {
            return Ok(HostAction::Idle);
        };
        match task {
            HostTask::Text { offer, sent } => {
                if sent {
                    return Ok(HostAction::Idle);
                }
                if let Some(HostTask::Text { sent, .. }) = self
                    .host_tasks
                    .get_mut(&session)
                    .and_then(|queue| queue.front_mut())
                {
                    *sent = true;
                }
                Ok(HostAction::ClipboardOffer { offer })
            }
            HostTask::File {
                transfer_id,
                offer,
                sent_offer,
                sent_finish,
                clipboard_after: _,
                ..
            } => {
                if !sent_offer {
                    if let Some(HostTask::File { sent_offer, .. }) = self
                        .host_tasks
                        .get_mut(&session)
                        .and_then(|queue| queue.front_mut())
                    {
                        *sent_offer = true;
                    }
                    return Ok(HostAction::FileOffer { offer });
                }
                if sent_finish {
                    return Ok(HostAction::Idle);
                }
                if let Some(chunk) = self.service.next_chunk(session, transfer_id)? {
                    return Ok(HostAction::FileChunk { chunk });
                }
                self.service.finish_send(session, transfer_id)?;
                if let Some(HostTask::File { sent_finish, .. }) = self
                    .host_tasks
                    .get_mut(&session)
                    .and_then(|queue| queue.front_mut())
                {
                    *sent_finish = true;
                }
                Ok(HostAction::FileFinish { transfer_id })
            }
        }
    }

    /// 处理来宾确认；按内容/传输标识匹配，迟到确认不得删除其它排队内容。
    fn apply_host_ack(&mut self, session: SessionId, ack: GuestAck) -> Result<(), TransferError> {
        match ack {
            GuestAck::ClipboardReceipt { receipt } => {
                if receipt.session_id != session.as_uuid() {
                    return Err(TransferError::SessionMismatch);
                }
                let position = self.host_tasks.get(&session).and_then(|queue| {
                    queue.iter().position(|task| {
                        matches!(task, HostTask::Text { offer, sent: true } if offer.content_id == receipt.content_id)
                    })
                });
                // 已完成后迟到的回执直接忽略，不能误删队首的新内容。
                let Some(position) = position else {
                    return Ok(());
                };
                let outcome = self.service.handle_receipt(session, receipt)?;
                // 协调器的 `pending` 是界面“待确认”的唯一来源：不回执它就会
                // 每条成功文本累加一次，并让取消路径去取消早已完成的 id。
                if let Some(sync) = self.text_sync.as_mut() {
                    sync.on_receipt(&outcome);
                }
                let now_empty = {
                    let queue = self.host_tasks.get_mut(&session).ok_or(
                        TransferError::TransferNotFound {
                            transfer: Uuid::nil(),
                        },
                    )?;
                    queue.remove(position);
                    queue.is_empty()
                };
                if now_empty {
                    self.host_tasks.remove(&session);
                }
            }
            GuestAck::FileAccept { accept } => {
                if accept.session_id != session.as_uuid() {
                    return Err(TransferError::SessionMismatch);
                }
                let current = self.host_tasks.get(&session).and_then(|queue| {
                    queue.front().and_then(|task| match task {
                        HostTask::File { transfer_id, .. } => Some(*transfer_id),
                        HostTask::Text { .. } => None,
                    })
                });
                if current != Some(accept.transfer_id) {
                    // 迟到/未知接受不推进队列，也不删除其它文件任务。
                    return Ok(());
                }
            }
            GuestAck::ChunkAck { ack } => {
                if ack.session_id != session.as_uuid() {
                    return Err(TransferError::SessionMismatch);
                }
                // 分块确认不推进宿主任务；迟到确认不能删除后续文件任务。
            }
            GuestAck::Commit { receipt } => {
                if receipt.session_id != session.as_uuid() {
                    return Err(TransferError::SessionMismatch);
                }
                let task = self.host_tasks.get(&session).and_then(|queue| {
                    queue.front().and_then(|task| match task {
                        HostTask::File {
                            transfer_id,
                            clipboard_after,
                            ..
                        } if *transfer_id == receipt.transfer_id => Some(*clipboard_after),
                        _ => None,
                    })
                });
                // 已提交后的迟到确认忽略。
                let Some(clipboard_after) = task else {
                    return Ok(());
                };
                self.service.confirm_commit(session, receipt.clone())?;
                let offer = match clipboard_after {
                    Some(AttachmentKind::Image) => {
                        Some(self.service.send_image(session, receipt.transfer_id)?)
                    }
                    Some(AttachmentKind::Files) => {
                        Some(self.service.send_files(session, &[receipt.transfer_id])?)
                    }
                    None => None,
                };
                let now_empty = {
                    let queue = self.host_tasks.get_mut(&session).ok_or(
                        TransferError::TransferNotFound {
                            transfer: receipt.transfer_id,
                        },
                    )?;
                    queue.pop_front();
                    if let Some(offer) = offer {
                        queue.push_front(HostTask::Text { offer, sent: false });
                    }
                    queue.is_empty()
                };
                if now_empty {
                    self.host_tasks.remove(&session);
                }
            }
            GuestAck::Cancel { transfer_id } => {
                let position = self.host_tasks.get(&session).and_then(|queue| {
                    queue.iter().position(|task| {
                        matches!(task, HostTask::File { transfer_id: id, .. } if *id == transfer_id)
                    })
                });
                // 已完成或未知的迟到取消忽略，不影响其它排队动作。
                let Some(position) = position else {
                    return Ok(());
                };
                let is_recoverable = self
                    .service
                    .recoverable_for_session(session)?
                    .iter()
                    .any(|summary| summary.transfer_id == transfer_id);
                match self.service.cancel_file(session, transfer_id) {
                    Ok(_) => {}
                    Err(TransferError::TransferNotFound { .. }) if is_recoverable => {
                        self.service.cancel_recoverable(transfer_id)?;
                    }
                    Err(error) => return Err(error),
                }
                let now_empty = {
                    let queue = self.host_tasks.get_mut(&session).ok_or(
                        TransferError::TransferNotFound {
                            transfer: transfer_id,
                        },
                    )?;
                    queue.remove(position);
                    queue.is_empty()
                };
                if now_empty {
                    self.host_tasks.remove(&session);
                }
            }
            GuestAck::Mounts { mounts } => {
                self.guest_mounts.insert(session, mounts);
            }
        }
        Ok(())
    }

    /// 分发一个请求；P13 错误转成固定原因码回执。
    fn dispatch(
        &mut self,
        session: SessionId,
        request: GuestRequest,
    ) -> Result<HostReply, DataDispatchError> {
        match request {
            GuestRequest::Clipboard { offer } => {
                // 文本走协调器，先核对绑定/焦点/锁屏/权限再触碰落点；图片和
                // 文件仍走原有数据面路径。
                let receipt = if offer.content.kind() == ClipboardKind::Text {
                    if let Some(sync) = self.text_sync.as_mut() {
                        sync.receive(&mut self.service, session, offer)?
                    } else {
                        self.service
                            .receive_clipboard(session, offer, &mut self.clipboard)?
                    }
                } else {
                    self.service
                        .receive_clipboard(session, offer, &mut self.clipboard)?
                };
                Ok(HostReply::ClipboardReceipt { receipt })
            }
            GuestRequest::FileOffer { offer } => {
                let accept = self.service.accept_file(session, offer)?;
                Ok(HostReply::FileAccept { accept })
            }
            GuestRequest::FileChunk { chunk } => {
                let ack = self.service.receive_chunk(session, chunk)?;
                Ok(HostReply::ChunkAck { ack })
            }
            GuestRequest::FileFinish { transfer_id } => {
                let receipt = self.service.finish_file(session, transfer_id)?;
                Ok(HostReply::Commit { receipt })
            }
            GuestRequest::Resume { transfer_id, point } => {
                let summaries = self.service.recoverable_for_session(session)?;
                let summary = summaries
                    .iter()
                    .find(|summary| summary.transfer_id == transfer_id)
                    .ok_or(TransferError::TransferNotFound {
                        transfer: transfer_id,
                    })?;
                match summary.direction {
                    taovm_transfer::RecoveryDirection::Receive => {
                        let point = self
                            .service
                            .resume_recoverable_receive(session, transfer_id)?;
                        Ok(HostReply::ResumePoint { point })
                    }
                    taovm_transfer::RecoveryDirection::Send => {
                        let point = point.ok_or(TransferError::InvalidInput {
                            reason: "host-to-guest resume requires the guest receive point",
                        })?;
                        let offer = self.service.resume_recoverable_send_offer(
                            session,
                            transfer_id,
                            point,
                        )?;
                        self.push_host_task(
                            session,
                            HostTask::File {
                                transfer_id,
                                offer,
                                sent_offer: true,
                                sent_finish: false,
                                clipboard_after: None,
                                share_source: Some(summary.mount_id),
                            },
                        );
                        Ok(HostReply::ResumeQueued { transfer_id })
                    }
                }
            }
            GuestRequest::Cancel { transfer_id } => {
                let is_recoverable = self
                    .service
                    .recoverable_for_session(session)?
                    .iter()
                    .any(|summary| summary.transfer_id == transfer_id);
                let report = match self.service.cancel_file(session, transfer_id) {
                    Ok(report) => report,
                    Err(TransferError::TransferNotFound { .. }) if is_recoverable => {
                        self.service.cancel_recoverable(transfer_id)?
                    }
                    Err(error) => return Err(error.into()),
                };
                // 与 GuestAck::Cancel 对齐：取消后队列里不能再留下同一个
                // transfer 的 File 任务，否则后续 Poll 会因 TransferNotFound
                // 让整条会话的宿主动作永久失败。
                self.remove_host_file_task(session, transfer_id);
                Ok(HostReply::Cancelled {
                    cancelled: report.cancelled,
                    removed_staging: report.removed_staging,
                })
            }
            GuestRequest::ShareList { mount_id, path } => {
                let mount_id = MountId::try_from(mount_id)?;
                let listing = self.service.list_share(session, mount_id, path.as_ref())?;
                Ok(HostReply::ShareListing { listing })
            }
            GuestRequest::ShareFetch {
                mount_id,
                path,
                guest_mount,
            } => {
                self.service.ensure_shared_folders(session)?;
                let mount_id = MountId::try_from(mount_id)?;
                if !self
                    .guest_mounts
                    .get(&session)
                    .is_some_and(|mounts| mounts.contains(&guest_mount))
                {
                    return Err(TransferError::AccessDenied {
                        reason: "guest destination mount was not advertised",
                    }
                    .into());
                }
                let name = path
                    .components()
                    .last()
                    .ok_or(TransferError::PathRejected {
                        reason: "share path has no file name",
                    })
                    .and_then(FileName::parse)?;
                let destination = Destination::Mount {
                    mount_id: MountId::try_from(guest_mount)?,
                    path: RelativePath::parse(name.as_str())?,
                };
                let offer = self
                    .service
                    .begin_send(session, mount_id, path, destination, name)?;
                let transfer_id = offer.transfer_id;
                self.push_host_task(
                    session,
                    HostTask::File {
                        transfer_id,
                        offer,
                        sent_offer: false,
                        sent_finish: false,
                        clipboard_after: None,
                        share_source: Some(mount_id),
                    },
                );
                Ok(HostReply::ShareQueued { transfer_id })
            }
            GuestRequest::Poll { ack } => {
                let action = self.host_poll(session, ack)?;
                Ok(HostReply::Action { action })
            }
        }
    }
}

/// 宿主数据面处理器；每条 P12 数据连接一个实例，共享恢复状态。
pub struct HostDataHandler {
    state: Arc<Mutex<HostTransferState>>,
    session: Option<SessionId>,
}

impl HostDataHandler {
    /// 用共享数据面状态创建处理器。
    pub fn new(state: Arc<Mutex<HostTransferState>>) -> Self {
        Self {
            state,
            session: None,
        }
    }

    /// 锁定共享状态；poisoning 只可能来自测试/外部 panic，恢复以避免死锁。
    fn lock(&self) -> MutexGuard<'_, HostTransferState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl DataHandler for HostDataHandler {
    /// 认证完成后打开对应 P13 会话。
    fn on_open(&mut self, context: &SessionDataContext) -> ProtocolResult<()> {
        let session = {
            let mut state = self.lock();
            state
                .open(context)
                .map_err(|_| ProtocolError::ProtocolViolation {
                    reason: "transfer session open failed",
                })?
        };
        self.session = Some(session);
        Ok(())
    }

    /// 分发请求并返回响应；数据面错误以固定码返回，不关闭整条 TLS。
    fn on_data(
        &mut self,
        payload: &serde_json::Value,
    ) -> ProtocolResult<Option<serde_json::Value>> {
        let request: GuestRequest = match serde_json::from_value(payload.clone()) {
            Ok(request) => request,
            Err(_) => {
                return serde_json::to_value(HostReply::Error {
                    code: "bad_request".to_owned(),
                })
                .map(Some)
                .map_err(|_| ProtocolError::FrameInvalid {
                    reason: "transfer reply serialization failed",
                });
            }
        };
        let mut state = self.lock();
        let Some(session) = self.session else {
            return serde_json::to_value(HostReply::Error {
                code: "session_mismatch".to_owned(),
            })
            .map(Some)
            .map_err(|_| ProtocolError::FrameInvalid {
                reason: "transfer reply serialization failed",
            });
        };
        let reply = match state.dispatch(session, request) {
            Ok(reply) => reply,
            Err(error) => HostReply::Error {
                code: error.code().to_owned(),
            },
        };
        serde_json::to_value(reply)
            .map(Some)
            .map_err(|_| ProtocolError::FrameInvalid {
                reason: "transfer reply serialization failed",
            })
    }

    /// 会话结束，关闭 P13 会话并保留可恢复共享文件。
    fn on_close(&mut self) {
        if let Some(session) = self.session.take() {
            self.lock().close(session);
        }
    }
}

/// 来宾侧数据面会话：持有一条 P12 数据连接和一个 P13 会话。
pub struct GuestTransferSession {
    p12: GuestSession,
    session: SessionId,
    host_machine: Uuid,
    guest_machine: Uuid,
    host_generation: u64,
    capabilities: Vec<String>,
    host_mounts: Vec<Uuid>,
    /// 本会话已完成并提交的文件回执，按 transfer id 保存。
    ///
    /// 为什么需要：取回请求只是“已受理”，工具/调用方必须在收完所有动作后
    /// 用回执核对目标文件的大小与摘要；只看 Poll 结束会把丢失的传输误报成功。
    completed_files: BTreeMap<Uuid, CommitReceipt>,
    /// 有界接收切片结尾还没发出的宿主动作确认。
    ///
    /// P13 用一个独立的 Poll 请求携带上一个动作的 ack；切片返回后不能丢
    /// 掉这个确认，否则宿主的任务队列会卡住或无法推进提交清理。下一次
    /// 有界或完整接收会先把它送出。
    pending_host_ack: Option<GuestAck>,
}

impl GuestTransferSession {
    /// 用已认证的 P12 会话打开 P13 会话。
    pub fn open(
        p12: GuestSession,
        service: &mut TransferService,
    ) -> Result<Self, IntegrationError> {
        let session_id = p12.session_id();
        let host_machine = p12.peer().machine_uuid;
        let guest_machine = p12.local_machine_uuid();
        let host_generation = p12.host_generation();
        let capabilities = p12.capabilities().to_vec();
        // 新 P12 连接取代旧连接；先同步关闭旧 P13 会话以生成恢复区。
        service.retire_peer_sessions(host_machine)?;
        let grant = SessionGrant {
            session_id,
            local: context_identity(guest_machine, host_generation)?,
            peer: context_identity(host_machine, host_generation)?,
            role: Role::Guest,
            protocol_major: taovm_transfer::SUPPORTED_PROTOCOL_MAJOR,
            capabilities: capabilities.clone(),
        };
        let session = service.open_session(grant, SessionOptions::default())?;
        Ok(Self {
            p12,
            session,
            host_machine,
            guest_machine,
            host_generation,
            capabilities,
            host_mounts: Vec::new(),
            completed_files: BTreeMap::new(),
            pending_host_ack: None,
        })
    }

    /// P12 会话标识。
    pub fn session_id(&self) -> Uuid {
        self.p12.session_id()
    }

    /// P13 会话标识。
    pub fn transfer_session(&self) -> SessionId {
        self.session
    }

    /// 宿主机 UUID。
    pub fn host_machine(&self) -> Uuid {
        self.host_machine
    }

    /// 来宾机器 UUID。
    pub fn guest_machine(&self) -> Uuid {
        self.guest_machine
    }

    /// 宿主运行代次（P12 权威值）。
    pub fn host_generation(&self) -> u64 {
        self.host_generation
    }

    /// 协商能力。
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// 重建本会话的 P13 认证事实。
    ///
    /// 只使用 P12 已认证的机器 UUID、宿主代次与能力；文本协调器不接受调用方
    /// 自报的身份，因此必须由会话本身给出这份事实。
    pub fn grant(&self) -> Result<SessionGrant, IntegrationError> {
        Ok(SessionGrant {
            session_id: self.session_id(),
            local: context_identity(self.guest_machine, self.host_generation)?,
            peer: context_identity(self.host_machine, self.host_generation)?,
            role: Role::Guest,
            protocol_major: taovm_transfer::SUPPORTED_PROTOCOL_MAJOR,
            capabilities: self.capabilities.clone(),
        })
    }

    /// 宿主通过第一个 Poll 公布的挂载标识（不含路径）。
    pub fn host_mounts(&self) -> &[Uuid] {
        &self.host_mounts
    }

    /// 本会话已完成并提交的文件回执。
    pub fn completed_file(&self, transfer_id: Uuid) -> Option<&CommitReceipt> {
        self.completed_files.get(&transfer_id)
    }

    /// 借出 P12 会话，用于帧上限/撤销等回归。
    pub fn p12_mut(&mut self) -> &mut GuestSession {
        &mut self.p12
    }

    fn request(&mut self, request: GuestRequest) -> Result<HostReply, IntegrationError> {
        let value = serde_json::to_value(request)?;
        let reply = self.p12.request_data(&value)?;
        let reply: HostReply = serde_json::from_value(reply)?;
        match reply {
            HostReply::Error { code } => Err(IntegrationError::Remote(code)),
            other => Ok(other),
        }
    }

    /// 列出宿主已批准的共享目录一层。
    ///
    /// 只使用宿主在 `Mounts` 动作里公布的 UUID 与相对路径；宿主路径永远不
    /// 进入线上帧。能力未协商时宿主返回 `unsupported_capability`，这里原样
    /// 上抛，不把空列表当成“目录为空”。
    pub fn list_share(
        &mut self,
        mount_id: Uuid,
        path: Option<&str>,
    ) -> Result<ShareListing, IntegrationError> {
        let path = match path {
            Some(value) => Some(RelativePath::parse(value)?),
            None => None,
        };
        match self.request(GuestRequest::ShareList { mount_id, path })? {
            HostReply::ShareListing { listing } => Ok(listing),
            _ => Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        }
    }

    /// 请求宿主把共享文件发送到来宾挂载。
    ///
    /// 返回传输标识后，调用方仍需用 [`Self::receive_host_actions`] 处理
    /// offer、分块与提交；受理请求不等于文件已经到达。
    pub fn fetch_share(
        &mut self,
        mount_id: Uuid,
        path: &str,
        guest_mount: Uuid,
    ) -> Result<Uuid, IntegrationError> {
        let path = RelativePath::parse(path)?;
        match self.request(GuestRequest::ShareFetch {
            mount_id,
            path,
            guest_mount,
        })? {
            HostReply::ShareQueued { transfer_id } => Ok(transfer_id),
            _ => Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        }
    }

    /// 发送纯文本并等待确认回执。
    pub fn send_text(
        &mut self,
        service: &mut TransferService,
        text: String,
    ) -> Result<SendOutcome, IntegrationError> {
        let offer = service.send_text(self.session, text)?;
        let reply = self.request(GuestRequest::Clipboard { offer })?;
        let receipt = match reply {
            HostReply::ClipboardReceipt { receipt } => receipt,
            _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        };
        Ok(service.handle_receipt(self.session, receipt)?)
    }

    /// 经文本协调器发送纯文本。
    ///
    /// 与直接 `send_text` 的区别：先做权限/焦点/锁屏/重复抑制准入，再构造
    /// offer；显式发送允许把刚收到并粘贴过的内容发回去。远端拒绝或连接错误
    /// 时清理本地 pending，避免留下永远等不到回执的文本。
    pub fn send_text_synced(
        &mut self,
        service: &mut TransferService,
        sync: &mut TextSync,
        text: String,
        explicit: bool,
    ) -> Result<SendOutcome, IntegrationError> {
        let offer = sync.queue_text(service, text, explicit)?;
        self.send_offer_synced(service, sync, offer)
    }

    /// 发送一个已通过协调器准入的文本 offer。
    ///
    /// 远端拒绝或连接错误时清理本地 pending；回执必须绑定本会话，最后由
    /// 协调器移除跟踪。自动轮询与显式发送共用这条路径。
    pub fn send_offer_synced(
        &mut self,
        service: &mut TransferService,
        sync: &mut TextSync,
        offer: ClipboardOffer,
    ) -> Result<SendOutcome, IntegrationError> {
        let content_id = offer.content_id;
        let reply = match self.request(GuestRequest::Clipboard { offer }) {
            Ok(reply) => reply,
            Err(error) => {
                // 对端拒绝时本地 pending 已不可能完成；取消它并保留原始错误，
                // 不能把“已发送但未确认”当成成功。
                let _ = sync.cancel(service, content_id);
                return Err(error);
            }
        };
        let receipt = match reply {
            HostReply::ClipboardReceipt { receipt } => receipt,
            _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        };
        let outcome = service.handle_receipt(self.session, receipt)?;
        sync.on_receipt(&outcome);
        Ok(outcome)
    }

    /// 轮询本地系统剪贴板；只有内容变化才发送，返回本次结果。
    pub fn poll_local_text(
        &mut self,
        service: &mut TransferService,
        sync: &mut TextSync,
    ) -> Result<Option<SendOutcome>, IntegrationError> {
        let Some(offer) = sync.poll_local(service)? else {
            return Ok(None);
        };
        Ok(Some(self.send_offer_synced(service, sync, offer)?))
    }

    /// 发送图片剪贴板：先传附件，再发引用 offer，最后核对回执。
    pub fn send_image(
        &mut self,
        service: &mut TransferService,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<SendOutcome, IntegrationError> {
        let offer = self.begin_image(service, name, bytes)?;
        let transfer_id = offer.transfer_id;
        self.transfer_out(service, offer)?;
        self.complete_image(service, transfer_id)
    }

    /// 开始一次图片附件发送，返回 offer；分块由调用方按有界切片推进。
    ///
    /// 图片附件也走 P13 文件分块，大图不能在一次调用里独占会话上的控制
    /// 轮询，因此把“开始/分块/提交”拆开，供 Tools 在切片之间推进 apps。
    pub fn begin_image(
        &mut self,
        service: &mut TransferService,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<FileOffer, IntegrationError> {
        let name = FileName::parse(name)?;
        Ok(service.begin_attachment_send(self.session, AttachmentKind::Image, name, bytes)?)
    }

    /// 附件分块与提交完成后发送图片剪贴板引用并等待回执。
    pub fn complete_image(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<SendOutcome, IntegrationError> {
        let clipboard = service.send_image(self.session, transfer_id)?;
        let reply = self.request(GuestRequest::Clipboard { offer: clipboard })?;
        let receipt = match reply {
            HostReply::ClipboardReceipt { receipt } => receipt,
            _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        };
        Ok(service.handle_receipt(self.session, receipt)?)
    }

    /// 接收宿主主动发起的动作直到 Idle；返回处理的动作数。
    ///
    /// 每个动作在下一个 Poll 中携带确认，宿主据此推进文件分块/提交或剪贴板
    /// 回执；这使宿主→来宾方向复用同一请求-响应通道，不需要额外双向帧通道。
    pub fn receive_host_actions(
        &mut self,
        service: &mut TransferService,
        sink: &mut dyn ClipboardSink,
    ) -> Result<usize, IntegrationError> {
        self.receive_host_actions_limited(service, sink, usize::MAX)
    }

    /// 有界接收宿主动作：最多处理 `max_actions` 个就返回。
    ///
    /// 为什么需要有界切片：宿主→来宾的 FileChunk 可以连续排满动作队列，
    /// 如果一次调用一直 drain 到 Idle，同一条 TLS 连接上的应用控制/输入释放
    /// 与撤销检查就只能等整个大文件结束。已经处理但尚未发出的确认保存在
    /// `pending_host_ack`，下一次有界或完整接收的首个 Poll 会先送出，不改变
    /// P13 的确认语义与任务顺序。
    pub fn receive_host_actions_limited(
        &mut self,
        service: &mut TransferService,
        sink: &mut dyn ClipboardSink,
        max_actions: usize,
    ) -> Result<usize, IntegrationError> {
        if max_actions == 0 {
            return Ok(0);
        }
        let mut ack = self.pending_host_ack.take();
        let mut handled = 0usize;
        while handled < max_actions {
            let reply = self.request(GuestRequest::Poll { ack: ack.take() })?;
            let action = match reply {
                HostReply::Action { action } => action,
                _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
            };
            match action {
                HostAction::Idle => return Ok(handled),
                HostAction::ClipboardOffer { offer } => {
                    let receipt = service.receive_clipboard(self.session, offer, sink)?;
                    ack = Some(GuestAck::ClipboardReceipt { receipt });
                }
                HostAction::FileOffer { offer } => {
                    let accept = service.accept_file(self.session, offer)?;
                    ack = Some(GuestAck::FileAccept { accept });
                }
                HostAction::FileChunk { chunk } => {
                    let ack_value = service.receive_chunk(self.session, chunk)?;
                    ack = Some(GuestAck::ChunkAck { ack: ack_value });
                }
                HostAction::FileFinish { transfer_id } => {
                    let receipt = service.finish_file(self.session, transfer_id)?;
                    self.completed_files.insert(transfer_id, receipt.clone());
                    ack = Some(GuestAck::Commit { receipt });
                }
                HostAction::Mounts { mounts } => {
                    self.host_mounts = mounts;
                    // 回报来宾已批准挂载，仅 UUID；宿主据此构造文件目的地。
                    let guest_mounts = service
                        .mounts()
                        .filter(|mount| mount.remote_machine() == self.host_machine)
                        .map(|mount| mount.id().as_uuid())
                        .collect::<Vec<_>>();
                    ack = Some(GuestAck::Mounts {
                        mounts: guest_mounts,
                    });
                }
            }
            handled = handled.saturating_add(1);
        }
        self.pending_host_ack = ack;
        Ok(handled)
    }

    /// 经文本协调器接收宿主主动文本与文件动作。
    ///
    /// 文本 offer 先由协调器核对绑定/锁屏/权限/焦点与方向，并写入窄适配器；
    /// 被本地策略拒绝时仍返回拒绝回执，让宿主清掉对应排队动作。文件动作保持
    /// 原有状态机，不经过文本适配器。
    pub fn receive_host_actions_synced(
        &mut self,
        service: &mut TransferService,
        sync: &mut TextSync,
    ) -> Result<usize, IntegrationError> {
        self.receive_host_actions_synced_limited(service, sync, usize::MAX)
    }

    /// 经文本协调器的有界宿主动作接收；确认跨切片保存在会话内。
    pub fn receive_host_actions_synced_limited(
        &mut self,
        service: &mut TransferService,
        sync: &mut TextSync,
        max_actions: usize,
    ) -> Result<usize, IntegrationError> {
        if max_actions == 0 {
            return Ok(0);
        }
        let mut ack = self.pending_host_ack.take();
        let mut handled = 0usize;
        while handled < max_actions {
            let reply = self.request(GuestRequest::Poll { ack: ack.take() })?;
            let action = match reply {
                HostReply::Action { action } => action,
                _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
            };
            match action {
                HostAction::Idle => return Ok(handled),
                HostAction::ClipboardOffer { offer } => {
                    let receipt = sync.receive(service, self.session, offer)?;
                    ack = Some(GuestAck::ClipboardReceipt { receipt });
                }
                HostAction::FileOffer { offer } => {
                    let accept = service.accept_file(self.session, offer)?;
                    ack = Some(GuestAck::FileAccept { accept });
                }
                HostAction::FileChunk { chunk } => {
                    let ack_value = service.receive_chunk(self.session, chunk)?;
                    ack = Some(GuestAck::ChunkAck { ack: ack_value });
                }
                HostAction::FileFinish { transfer_id } => {
                    let receipt = service.finish_file(self.session, transfer_id)?;
                    self.completed_files.insert(transfer_id, receipt.clone());
                    ack = Some(GuestAck::Commit { receipt });
                }
                HostAction::Mounts { mounts } => {
                    self.host_mounts = mounts;
                    let guest_mounts = service
                        .mounts()
                        .filter(|mount| mount.remote_machine() == self.host_machine)
                        .map(|mount| mount.id().as_uuid())
                        .collect::<Vec<_>>();
                    ack = Some(GuestAck::Mounts {
                        mounts: guest_mounts,
                    });
                }
            }
            handled = handled.saturating_add(1);
        }
        self.pending_host_ack = ack;
        Ok(handled)
    }

    /// 从授权源挂载创建文件发送任务，但不进入传输循环。
    pub fn begin_file(
        &mut self,
        service: &mut TransferService,
        source_mount: MountId,
        source_path: RelativePath,
        destination: Destination,
        name: FileName,
    ) -> Result<FileOffer, IntegrationError> {
        Ok(service.begin_send(self.session, source_mount, source_path, destination, name)?)
    }

    /// 发送文件 offer 并等待宿主接受。
    pub fn offer_file(&mut self, offer: FileOffer) -> Result<FileAccept, IntegrationError> {
        let transfer_id = offer.transfer_id;
        let reply = self.request(GuestRequest::FileOffer { offer })?;
        match reply {
            HostReply::FileAccept { accept } => {
                if accept.transfer_id != transfer_id || accept.start_seq != 0 {
                    return Err(IntegrationError::Remote("bad_accept".to_owned()));
                }
                Ok(accept)
            }
            _ => Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        }
    }

    /// 发送最多 `limit` 个分块；`None` 表示发完。
    ///
    /// 用于断线续传验收：只发送部分块后关闭会话，剩下由恢复流程继续。
    pub fn send_chunks(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
        limit: Option<usize>,
    ) -> Result<usize, IntegrationError> {
        let mut sent = 0usize;
        loop {
            if limit.is_some_and(|limit| sent >= limit) {
                break;
            }
            let Some(chunk) = service.next_chunk(self.session, transfer_id)? else {
                break;
            };
            let expected_seq = chunk.seq;
            let reply = self.request(GuestRequest::FileChunk { chunk })?;
            let ack = match reply {
                HostReply::ChunkAck { ack } => ack,
                _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
            };
            if ack.transfer_id != transfer_id || ack.seq != expected_seq {
                return Err(IntegrationError::Remote("bad_ack".to_owned()));
            }
            sent = sent.saturating_add(1);
        }
        Ok(sent)
    }

    /// 标记分块发送完成并等待宿主提交回执。
    pub fn finish_file(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<CommitReceipt, IntegrationError> {
        service.finish_send(self.session, transfer_id)?;
        let reply = self.request(GuestRequest::FileFinish { transfer_id })?;
        let receipt = match reply {
            HostReply::Commit { receipt } => receipt,
            _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        };
        service.confirm_commit(self.session, receipt.clone())?;
        Ok(receipt)
    }

    /// 从授权源挂载发送文件到宿主目标挂载。
    pub fn send_file(
        &mut self,
        service: &mut TransferService,
        source_mount: MountId,
        source_path: RelativePath,
        destination: Destination,
        name: FileName,
    ) -> Result<CommitReceipt, IntegrationError> {
        let offer = self.begin_file(service, source_mount, source_path, destination, name)?;
        self.transfer_out(service, offer)
    }

    /// 继续一条已恢复的发送；调用方先用 [`Self::recoverable`] 找到传输。
    pub fn resume_file(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<CommitReceipt, IntegrationError> {
        self.prepare_resume_file(service, transfer_id)?;
        self.transfer_out_by_id(service, transfer_id)
    }

    /// 发送恢复请求并重建本地发送状态；分块/提交由调用方按有界切片推进。
    ///
    /// 大文件续传和全新发送一样不能在单次调用里占住整条连接，否则同连接的
    /// 应用控制、输入释放与撤销检查会延迟到续传结束。
    pub fn prepare_resume_file(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<(), IntegrationError> {
        let reply = self.request(GuestRequest::Resume {
            transfer_id,
            point: None,
        })?;
        let point = match reply {
            HostReply::ResumePoint { point } => point,
            _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        };
        service.resume_recoverable_send(self.session, transfer_id, point)?;
        Ok(())
    }

    /// 恢复宿主→来宾取回方向：先恢复本端接收状态，再把接收续传点交给宿主，
    /// 继续 Poll 直到提交，并用回执确认目标文件。
    pub fn resume_fetch(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<CommitReceipt, IntegrationError> {
        self.prepare_resume_fetch(service, transfer_id)?;
        let mut sink = MemoryClipboard::default();
        self.receive_host_actions(service, &mut sink)?;
        self.completed_file(transfer_id)
            .cloned()
            .ok_or_else(|| IntegrationError::Remote("resume_not_committed".to_owned()))
    }

    /// 校验恢复方向并把接收续传点交给宿主；真正接收由调用方有界推进。
    pub fn prepare_resume_fetch(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<(), IntegrationError> {
        let summary = service
            .recoverable_for_session(self.session)?
            .into_iter()
            .find(|summary| summary.transfer_id == transfer_id)
            .ok_or(TransferError::TransferNotFound {
                transfer: transfer_id,
            })?;
        if summary.direction != taovm_transfer::RecoveryDirection::Receive {
            return Err(TransferError::InvalidState {
                reason: "resume_fetch requires a guest receive recovery",
            }
            .into());
        }
        let point = service.resume_recoverable_receive(self.session, transfer_id)?;
        let reply = match self.request(GuestRequest::Resume {
            transfer_id,
            point: Some(point),
        }) {
            Ok(reply) => reply,
            Err(error) => {
                // 宿主拒绝恢复时，本端刚重建的接收暂存不能留在活跃表里，
                // 否则会占用配额并让下一次恢复看到错误的“已恢复”状态。
                let _ = service.cancel_file(self.session, transfer_id);
                return Err(error);
            }
        };
        match reply {
            HostReply::ResumeQueued { transfer_id: id } if id == transfer_id => Ok(()),
            _ => {
                let _ = service.cancel_file(self.session, transfer_id);
                Err(IntegrationError::Remote("unexpected_reply".to_owned()))
            }
        }
    }

    /// 列出本端可恢复的共享文件传输。
    pub fn recoverable(
        &self,
        service: &TransferService,
    ) -> Result<Vec<RecoverableSummary>, TransferError> {
        service.recoverable_for_session(self.session)
    }

    /// 取消传输，并通知宿主取消对应接收。
    pub fn cancel_file(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<(), IntegrationError> {
        let recoverable = self
            .recoverable(service)?
            .iter()
            .any(|summary| summary.transfer_id == transfer_id);
        let active = match service.cancel_file(self.session, transfer_id) {
            Ok(_) => true,
            Err(TransferError::TransferNotFound { .. }) => false,
            Err(error) => return Err(error.into()),
        };
        if !active && !recoverable {
            return Err(TransferError::TransferNotFound {
                transfer: transfer_id,
            }
            .into());
        }
        let reply = self.request(GuestRequest::Cancel { transfer_id })?;
        match reply {
            HostReply::Cancelled { .. } => {
                if recoverable && !active {
                    service.cancel_recoverable(transfer_id)?;
                }
                Ok(())
            }
            _ => Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        }
    }

    /// 关闭 P12 会话并关闭 P13 会话（保留可恢复共享文件）。
    pub fn close(mut self, service: &mut TransferService) -> Result<(), IntegrationError> {
        self.p12.close()?;
        let _ = service.close_session(self.session);
        Ok(())
    }

    /// 发送 offer、所有分块、完成并确认提交。
    fn transfer_out(
        &mut self,
        service: &mut TransferService,
        offer: FileOffer,
    ) -> Result<CommitReceipt, IntegrationError> {
        let transfer_id = offer.transfer_id;
        self.offer_file(offer)?;
        self.send_chunks(service, transfer_id, None)?;
        self.finish_file(service, transfer_id)
    }

    /// 从当前/恢复的发送状态继续发送。
    fn transfer_out_by_id(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<CommitReceipt, IntegrationError> {
        self.send_chunks(service, transfer_id, None)?;
        self.finish_file(service, transfer_id)
    }
}

/// 由 P12 认证事实构造 P13 端点身份。
fn context_identity(
    machine: Uuid,
    host_generation: u64,
) -> Result<taovm_transfer::EndpointIdentity, IntegrationError> {
    Ok(taovm_transfer::EndpointIdentity {
        machine,
        generation: Generation::new(host_generation)?,
    })
}

/// 创建宿主数据面所需的 P13 服务配置；暂存根由调用方提供。
pub fn service_config(staging_root: std::path::PathBuf, limits: TransferLimits) -> ServiceConfig {
    ServiceConfig {
        staging_root,
        limits,
    }
}

/// 便捷构造一条不包含可选能力的默认 P13 服务。
pub fn default_service(staging_root: std::path::PathBuf) -> Result<TransferService, TransferError> {
    TransferService::new(service_config(staging_root, TransferLimits::default()))
}

/// 让宿主侧只接受 P12 已协商的传输能力：P13 能力列表直接来自 P12 会话。
pub fn peer_identity(context: &SessionDataContext) -> PeerIdentity {
    context.peer.clone()
}
