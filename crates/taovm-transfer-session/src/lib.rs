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

mod imagesync;
mod textsync;

pub use imagesync::{ImageSync, ImageSyncBinding, ImageSyncError, ImageSyncStatus};
pub use taovm_transfer::{
    DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES, Digest, MAX_PNG_DIMENSION, MAX_PNG_PIXELS, PNG_SIGNATURE,
    PngError, PngInfo, SinkError, digest_rgba_image, validate_png,
};
pub use textsync::{
    ClipboardReadiness, InMemoryTextClipboard, QueuedText, SessionLockProbe, SessionLockState,
    SharedTextClipboard, SuppressionReason, TextClipboardIo, TextSync, TextSyncBinding,
    TextSyncBlocker, TextSyncError, TextSyncStatus, shared_text_clipboard,
};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use guest_protocol::application::{DataHandler, SessionDataContext};
use guest_protocol::error::{ProtocolError, ProtocolResult};
use guest_protocol::guest::GuestSession;
use guest_protocol::identity::PeerIdentity;
use serde::{Deserialize, Serialize};
use taovm_transfer::{
    AttachmentKind, ChunkAck, CleanupReport, ClipboardContent, ClipboardKind, ClipboardOffer,
    ClipboardPolicy, ClipboardReceipt, ClipboardSink, CommitReceipt, Destination, DropFileId,
    DropSendPreparation, FileAccept, FileChunk, FileName, FileOffer, Generation, MemoryClipboard,
    MountId, RecoverableSummary, RejectReason, RelativePath, ResumePoint, Role, SendOutcome,
    ServiceConfig, SessionGrant, SessionId, SessionOptions, ShareListing, ShareRecord,
    TransferError, TransferLimits, TransferService,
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
    /// 是否属于时序/环境类可重试错误（锁定、焦点、忙、权限抖动等）。
    pub fn is_transient(&self) -> bool {
        match self {
            Self::TextSync(error) => error.is_transient(),
            _ => false,
        }
    }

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
        /// 其中明确允许写入的挂载 UUID（例如来宾配置的 download_root）。
        ///
        /// 旧来宾不带该字段时按空集处理：宿主只能把拖放文件写入来宾
        /// 明确公布的可写下载挂载，不能用“有挂载”推断可写。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        writable: Vec<Uuid>,
        /// 来宾明确指定的当前下载目标；存在时宿主只能写这一个挂载，
        /// 不得按 UUID 顺序在多个可写挂载间自行挑选。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        download: Option<Uuid>,
    },
    /// 来宾拒绝某个宿主发起的文件 offer（例如同名、只读、无目标根）。
    ///
    /// 与服务端错误不同，这是一条确认帧：仅拒绝当前传输并让宿主展示稳定
    /// 原因，不能因此关闭整条多路复用数据会话。
    FileRejected {
        /// 被拒绝的传输标识。
        transfer_id: Uuid,
        /// 稳定原因码。
        code: String,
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
    /// 宿主因锁屏/失焦/暂停/策略关闭/显式取消而中止此前发起的图片附件传输。
    ///
    /// 为什么需要宿主→来宾的取消动作：宿主取消只会删自己的 outgoing 传输，
    /// 来宾若已接受 offer 并写入部分分块，单靠后续 Poll 返回 Idle 会留下孤儿
    /// 附件与暂存直到断线。来宾收到后必须取消该入站传输或丢弃已提交附件。
    Cancel {
        /// 需要取消的传输标识。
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

/// 来宾已公布的下载目录展示名；来宾绝对路径从不进入通道。
pub const DROP_DIRECTORY_LABEL: &str = "下载目录";

/// 拖放预检通过的一个普通文件描述。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct HostDropFile {
    /// 单段文件名称。
    pub name: String,
    /// 普通文件字节数。
    pub byte_len: u64,
}

/// 预检阶段明确拒绝的一个拖入项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct HostDropRejected {
    /// 展示名（不包含宿主路径）。
    pub name: String,
    /// 稳定拒绝原因码。
    pub code: String,
}

/// 拖放预检结果；job 只在宿主进程内存在，确认前不创建任何传输。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct HostDropPreview {
    /// 宿主生成的作业标识，用于确认/取消/进度查询。
    pub job_id: Uuid,
    /// 目标来宾机器。
    pub machine: Uuid,
    /// 可发送的普通文件。
    pub files: Vec<HostDropFile>,
    /// 被明确拒绝的项及原因码。
    pub rejected: Vec<HostDropRejected>,
}

/// 一次拖放上传作业的阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostDropPhase {
    /// 已预检，等待用户确认。
    Queued,
    /// 正在确认目标与分块发送。
    Running,
    /// 所有文件已提交。
    Completed,
    /// 用户取消或焦点/断开清理。
    Cancelled,
    /// 至少一个文件被拒或源文件失效。
    Failed,
}

/// 拖放上传进度；不包含宿主路径、正文或摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct HostDropProgress {
    /// 作业标识。
    pub job_id: Uuid,
    /// 目标来宾机器。
    pub machine: Uuid,
    /// 当前阶段。
    pub phase: HostDropPhase,
    /// 文件总数。
    pub total_files: usize,
    /// 已提交文件数。
    pub completed_files: usize,
    /// 当前/下一个文件名。
    pub current_file: Option<String>,
    /// 当前文件已发送字节数。
    pub current_bytes_sent: u64,
    /// 当前文件总字节数。
    pub current_bytes_total: u64,
    /// 失败文件名（若有）。
    pub failed_file: Option<String>,
    /// 稳定失败原因码（若有）。
    pub error: Option<String>,
    /// 是否由取消/焦点切换/断开清理中止。
    pub cancelled: bool,
}

/// 宿主机拖放作业上限；终态在界面关闭/淘汰或会话关闭时释放，避免长生命周期
/// 进程按每次拖放累积文件名与失败码。
const MAX_HOST_DROP_JOBS: usize = 16;
/// 未确认预览的有效期；窗口在预检响应前消失时由服务端兜底释放一次性授权。
const MAX_QUEUED_DROP_AGE: Duration = Duration::from_secs(120);
/// 来宾会话只为共享取回核对保留有限个已提交回执，防止拖放次数无界增长。
const MAX_GUEST_COMPLETED_FILES: usize = 32;

/// 提交回执返回前的取消请求：不能把可能已提交的文件显示成“已取消并清理”。
struct PendingDropCancel {
    phase: HostDropPhase,
    error: Option<String>,
    cancelled: bool,
}

/// 拖放作业中的单个已授权文件（只在宿主内存）。
#[derive(Clone)]
struct HostDropGrant {
    id: DropFileId,
    name: FileName,
    byte_len: u64,
}

/// 拖放作业状态机；只在宿主进程内跟随一次 P13 会话。
struct HostDropJob {
    session: SessionId,
    machine: Uuid,
    target_mount: Uuid,
    files: Vec<HostDropGrant>,
    next_index: usize,
    active: Option<(usize, Uuid)>,
    /// 正在锁外计算摘要的文件下标；此时 active 尚未产生，防止再次进入准备。
    preparing: Option<usize>,
    /// 锁外摘要时逐块检查的取消标记；取消/失败/换代立即置位，不等待锁。
    cancel: Arc<AtomicBool>,
    phase: HostDropPhase,
    completed_files: usize,
    failed_file: Option<String>,
    error: Option<String>,
    cancelled: bool,
    /// 创建时刻；用于过期未确认预检清理与终态条目有界淘汰。
    created_at: Instant,
    /// 在 FileFinish 已发出后收到的取消请求，等来宾提交回执再决定真实结果。
    pending_cancel: Option<PendingDropCancel>,
}

/// 一次宿主轮询的结果：普通动作，或需要在释放状态锁后计算摘要的拖放预备。
enum HostPollStep {
    Action(HostAction),
    PrepareDrop(DropPreparationWork),
}

/// 已从会话/作业中预留的一次拖放哈希工作。
///
/// 它携带作业与下标快照，完成时在锁内核对作业仍是同一个 Running 预备
/// 且未取消；否则直接丢弃句柄，绝不在取消后的新作业上插入传输。
struct DropPreparationWork {
    job_id: Uuid,
    next_index: usize,
    cancel: Arc<AtomicBool>,
    preparation: DropSendPreparation,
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
    /// 宿主主动取消、尚未通知来宾的图片附件传输标识（按会话 FIFO）。
    ///
    /// 为什么必须保留到下一次 Poll：协议只有宿主动作队列，取消可能发生在来宾
    /// 已接受 FileOffer/写入分块之后；把取消加入队列并在 host_poll 优先下发，
    /// 来宾才能清理入站传输或已提交附件。
    pending_cancels: BTreeMap<SessionId, VecDeque<Uuid>>,
    /// 来宾已批准的挂载标识，宿主据此构造文件目的地。
    guest_mounts: BTreeMap<SessionId, Vec<Uuid>>,
    /// 来宾公布的可写挂载子集；拖放目标只允许从中选择。
    guest_writable_mounts: BTreeMap<SessionId, Vec<Uuid>>,
    /// 来宾明确指定的当前下载挂载 UUID；过期/移除时清除。
    guest_download_mount: BTreeMap<SessionId, Uuid>,
    /// 待确认或已确认的拖放作业，按 job_id 索引并保留终态供界面读取。
    drop_jobs: BTreeMap<Uuid, HostDropJob>,
    /// 每条会话当前正在执行的拖放作业，保证一次只顺序发送一组文件。
    active_drop_sessions: BTreeMap<SessionId, Uuid>,
    /// 已向各会话发送过挂载标识，避免重复。
    mounts_sent: BTreeSet<SessionId>,
    /// 新数据会话的剪贴板策略；默认仅文本。
    clipboard_policy: ClipboardPolicy,
    /// 可选的文本同步协调器；未配置时保持 P12/P13 原有的 MemoryClipboard 路径。
    text_sync: Option<TextSync>,
    /// 可选的图片同步协调器；只有策略显式允许图片且适配器就绪时才创建。
    image_sync: Option<ImageSync>,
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
        /// 是否由图片协调器准入（提交后需通知协调器并允许显式回环）。
        synced_image: bool,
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
            guest_writable_mounts: BTreeMap::new(),
            guest_download_mount: BTreeMap::new(),
            drop_jobs: BTreeMap::new(),
            active_drop_sessions: BTreeMap::new(),
            pending_cancels: BTreeMap::new(),
            mounts_sent: BTreeSet::new(),
            clipboard_policy: ClipboardPolicy::default(),
            text_sync: None,
            image_sync: None,
            text_focused: false,
        }
    }

    /// 启用图片同步协调器。
    ///
    /// 仅当策略允许图片且图片适配器就绪时由宿主装配层调用；未启用时图片
    /// 不会进入协调器路径，也不会声明 `clipboard_image` 能力。
    pub fn with_image_sync(mut self, image_sync: ImageSync) -> Self {
        self.image_sync = Some(image_sync);
        self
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

    /// 当前是否有可用于接收/发送的图片协调器。
    pub fn has_image_sync(&self) -> bool {
        self.image_sync.is_some()
    }

    /// 运行中更新剪贴板方向与图片开关；立即取消旧策略下的排队与待确认内容。
    ///
    /// 为什么不能只等下次重连：关闭图片或关闭方向是撤销授权，必须立刻让
    /// 已认证的数据面拒绝收发并清掉滞留任务。若当前会话没有图片协调器
    /// （例如启动时图片关闭导致未协商能力），运行中也不在旧会话里假装开启：
    /// 数据面继续保持 `allow_images=false`，下次重建通道时按新配置协商能力。
    pub fn update_clipboard_policy(
        &mut self,
        policy: ClipboardPolicy,
    ) -> Result<usize, IntegrationError> {
        let data_policy = ClipboardPolicy {
            direction: policy.direction,
            allow_text: policy.allow_text,
            allow_images: policy.allow_images && self.image_sync.is_some(),
            allow_files: policy.allow_files,
        };
        self.clipboard_policy = data_policy.clone();
        // 策略变化使旧队列与旧摘要全部失效：先取消两个协调器和宿主队列，
        // 再写入每个活跃会话的数据面策略。
        self.cancel_text_pending();
        self.cancel_image_pending();
        let mut cancelled = 0usize;
        let sessions: Vec<SessionId> = self.sessions.iter().copied().collect();
        for session in sessions {
            if let Ok(report) = self
                .service
                .set_clipboard_policy(session, data_policy.clone())
            {
                cancelled = cancelled.saturating_add(report.cancelled_clipboard_offers);
            }
        }
        let Self {
            service,
            text_sync,
            image_sync,
            ..
        } = self;
        if let Some(sync) = text_sync.as_mut() {
            cancelled = cancelled.saturating_add(sync.set_policy(service, data_policy.clone())?);
        }
        if let Some(sync) = image_sync.as_mut() {
            cancelled = cancelled.saturating_add(sync.set_policy(service, data_policy)?);
        }
        Ok(cancelled)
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

    /// 图片同步当前绑定的 P13 会话；与文本绑定彼此独立。
    pub fn active_image_session(&self) -> Option<SessionId> {
        self.image_sync
            .as_ref()
            .and_then(ImageSync::binding)
            .and_then(|binding| SessionId::new(binding.session_id()).ok())
    }

    /// 纯只读文本同步状态：不触发 refresh/取消/基线读取，也不探测平台剪贴板。
    ///
    /// 未探测平台就绪时保持 `ready=false`（`read_only_snapshot`），只用于只读
    /// 诊断与发现快照；正常界面刷新仍走 `text_status`。焦点不匹配时覆盖原因为
    /// `unfocused`，与普通状态保持同一优先级。
    pub fn text_status_read_only(&self) -> Option<TextSyncStatus> {
        let sync = self.text_sync.as_ref()?;
        let mut status = sync.status_read_only();
        if let Some(binding) = sync.binding()
            && binding.role() == Role::Host
            && self.service.focused_machine() != Some(binding.peer().machine)
        {
            status.ready = false;
            status.blocker = Some(TextSyncBlocker::Unfocused);
        }
        Some(status)
    }

    /// 纯只读图片同步状态：不刷新权限/锁屏、不取消 pending、不触碰平台剪贴板。
    pub fn image_status_read_only(&self) -> Option<ImageSyncStatus> {
        let sync = self.image_sync.as_ref()?;
        let mut status = sync.status_read_only();
        if let Some(binding) = sync.binding()
            && binding.role() == Role::Host
            && self.service.focused_machine() != Some(binding.peer().machine)
        {
            status.ready = false;
            status.blocker = Some(TextSyncBlocker::Unfocused);
        }
        Some(status)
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

    /// 读取图片同步状态；未启用时返回 `None`，由宿主适配器映射成不可用。
    ///
    /// 与文本一样，就绪还要求数据面焦点确实指向当前绑定的对端；焦点先于
    /// 会话等交错顺序由 `open` 落盘，状态不能显示一个必然 `focus_lost` 的假就绪。
    pub fn image_status(&mut self) -> Option<ImageSyncStatus> {
        let Self {
            service,
            image_sync,
            ..
        } = self;
        let mut status = image_sync.as_mut()?.status(service);
        if status.ready
            && let Some(binding) = image_sync.as_ref().and_then(ImageSync::binding)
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
                service,
                text_sync,
                image_sync,
                ..
            } = self;
            let text = text_sync
                .as_mut()
                .map(|sync| sync.set_focus(service, focused))
                .transpose()?
                .unwrap_or(0);
            let image = image_sync
                .as_mut()
                .map(|sync| sync.set_focus(service, focused))
                .transpose()?
                .unwrap_or(0);
            text.saturating_add(image)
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
            // 只有失焦才清空宿主剪贴板队列；重新聚焦时清空会丢掉用户仍在
            // 等待投递的内容。图片附件任务同样随失焦取消。
            self.drop_text_tasks();
            self.drop_image_tasks();
            // 拖放上传绑定当前焦点窗口：切焦点/失焦后不继续向原目标写文件，
            // 并通过待发取消让来宾清掉已经写入的半成品。
            self.cancel_active_drops("focus_lost", true, HostDropPhase::Cancelled);
        }
        Ok(cancelled)
    }

    /// 报告系统锁屏状态；锁屏立即取消滞留文本与图片。
    pub fn set_text_locked(&mut self, locked: bool) -> Result<usize, IntegrationError> {
        let cancelled = {
            let Self {
                service,
                text_sync,
                image_sync,
                ..
            } = self;
            let text = text_sync
                .as_mut()
                .map(|sync| sync.set_locked(service, locked))
                .transpose()?
                .unwrap_or(0);
            let image = image_sync
                .as_mut()
                .map(|sync| sync.set_locked(service, locked))
                .transpose()?
                .unwrap_or(0);
            text.saturating_add(image)
        };
        if locked {
            // 兼容未启用协调器的旧队列：直接取消任务与数据面 pending，
            // 不能只把队列项丢掉而留下可被对端回执“复活”的 offer。
            let extra = self
                .cancel_text_pending()
                .saturating_add(self.cancel_image_pending());
            return Ok(cancelled.saturating_add(extra));
        }
        Ok(cancelled)
    }

    /// 报告暂停/恢复；暂停取消滞留文本与图片，恢复不自动重发。
    pub fn set_text_suspended(&mut self, suspended: bool) -> Result<usize, IntegrationError> {
        let cancelled = {
            let Self {
                service,
                text_sync,
                image_sync,
                ..
            } = self;
            let text = text_sync
                .as_mut()
                .map(|sync| sync.set_suspended(service, suspended))
                .transpose()?;
            let image = image_sync
                .as_mut()
                .map(|sync| sync.set_suspended(service, suspended))
                .transpose()?;
            text.unwrap_or(0).saturating_add(image.unwrap_or(0))
        };
        if suspended {
            let _ = self.cancel_text_pending();
            let _ = self.cancel_image_pending();
            self.cancel_active_drops("suspended", true, HostDropPhase::Cancelled);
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

    /// 读取系统剪贴板图片并排入宿主图片附件任务。
    ///
    /// 只有已绑定/聚焦/未暂停/图片策略开启且适配器就绪的协调器才读取系统
    /// 剪贴板；基线、重复与回环由协调器处理，不产生任何历史回放。
    pub fn poll_local_image(&mut self) -> Result<Option<FileOffer>, TextSyncError> {
        let session = self
            .active_image_session()
            .ok_or(TextSyncError::NotReady(TextSyncBlocker::NotBound))?;
        let Self {
            service,
            image_sync,
            host_tasks,
            ..
        } = self;
        let sync = image_sync
            .as_mut()
            .ok_or(TextSyncError::NotReady(TextSyncBlocker::NotBound))?;
        let Some(offer) = sync.poll_local(service)? else {
            return Ok(None);
        };
        let transfer_id = offer.transfer_id;
        host_tasks
            .entry(session)
            .or_default()
            .push_back(HostTask::File {
                transfer_id,
                offer: offer.clone(),
                sent_offer: false,
                sent_finish: false,
                clipboard_after: Some(AttachmentKind::Image),
                share_source: None,
                synced_image: true,
            });
        Ok(Some(offer))
    }

    /// 宿主显式发送图片；校验 PNG、策略、焦点、权限与去限流后进入附件传输。
    ///
    /// 返回附件传输标识；真正应用到对端后由下一次 Poll 的提交/回执推进。
    pub fn queue_host_image_checked(
        &mut self,
        name: &str,
        bytes: Vec<u8>,
        explicit: bool,
    ) -> Result<FileOffer, TextSyncError> {
        let session = self
            .active_image_session()
            .ok_or(TextSyncError::NotReady(TextSyncBlocker::NotBound))?;
        let Self {
            service,
            image_sync,
            host_tasks,
            ..
        } = self;
        let sync = image_sync
            .as_mut()
            .ok_or(TextSyncError::NotReady(TextSyncBlocker::NotBound))?;
        let offer = sync.queue_image(service, bytes, name, explicit)?;
        let transfer_id = offer.transfer_id;
        host_tasks
            .entry(session)
            .or_default()
            .push_back(HostTask::File {
                transfer_id,
                offer: offer.clone(),
                sent_offer: false,
                sent_finish: false,
                clipboard_after: Some(AttachmentKind::Image),
                share_source: None,
                synced_image: true,
            });
        Ok(offer)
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

    /// 取消全部待确认图片（包含排队中的附件传输）；返回实际取消数量。
    pub fn cancel_image_pending(&mut self) -> usize {
        let queued = self.drop_image_tasks_pairs();
        let Self {
            service,
            image_sync,
            ..
        } = self;
        let mut cancelled = image_sync
            .as_mut()
            .and_then(|sync| sync.cancel_all(service).ok())
            .unwrap_or(0);
        for (session, transfer_id) in queued {
            if let Ok(session) = SessionId::new(session)
                && service.cancel_file(session, transfer_id).is_ok()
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

    /// 清空队列中的图片附件任务，但不调用数据面；调用方负责取消 pending。
    fn drop_image_tasks(&mut self) -> usize {
        self.drop_image_tasks_pairs().len()
    }

    /// 记录一条需要在下一次 Poll 优先下发给来宾的取消（去重，避免重复入队）。
    fn record_pending_cancel(&mut self, session: SessionId, transfer_id: Uuid) {
        let queue = self.pending_cancels.entry(session).or_default();
        if !queue.contains(&transfer_id) {
            queue.push_back(transfer_id);
        }
    }

    /// 移除并返回队列中的图片附件任务 `(session, transfer_id)`。
    ///
    /// 对已经发出过 FileOffer 的任务登记跨端取消：来宾可能已接受并写入分块，
    /// 仅丢弃宿主队列会让对端暂存成为孤儿。
    fn drop_image_tasks_pairs(&mut self) -> Vec<(Uuid, Uuid)> {
        let mut removed = Vec::new();
        let mut cancelled = Vec::new();
        for (session, queue) in &mut self.host_tasks {
            let mut keep = VecDeque::new();
            while let Some(task) = queue.pop_front() {
                match task {
                    HostTask::File {
                        transfer_id,
                        sent_offer,
                        clipboard_after: Some(AttachmentKind::Image),
                        ..
                    } => {
                        removed.push((session.as_uuid(), transfer_id));
                        if sent_offer {
                            cancelled.push((*session, transfer_id));
                        }
                    }
                    other => keep.push_back(other),
                }
            }
            *queue = keep;
        }
        self.host_tasks.retain(|_, queue| !queue.is_empty());
        for (session, transfer_id) in cancelled {
            self.record_pending_cancel(session, transfer_id);
        }
        removed
    }

    /// 移除并返回队列中的文本任务 `(session, content_id)`。
    ///
    /// 图片剪贴板引用在提交后也保存在 Text 任务中；若其尚未送达或已送达但
    /// 对端尚未回执，同样登记对应附件 transfer_id 的跨端取消，来宾收到后丢弃
    /// 已提交附件。
    fn drop_text_tasks_pairs(&mut self) -> Vec<(Uuid, Uuid)> {
        let mut removed = Vec::new();
        let mut cancelled = Vec::new();
        for (session, queue) in &mut self.host_tasks {
            let mut keep = VecDeque::new();
            while let Some(task) = queue.pop_front() {
                match task {
                    HostTask::Text { offer, .. } => {
                        if let ClipboardContent::Image { attachment, .. } = &offer.content {
                            cancelled.push((*session, attachment.transfer_id));
                        }
                        removed.push((session.as_uuid(), offer.content_id));
                    }
                    other => keep.push_back(other),
                }
            }
            *queue = keep;
        }
        self.host_tasks.retain(|_, queue| !queue.is_empty());
        for (session, transfer_id) in cancelled {
            self.record_pending_cancel(session, transfer_id);
        }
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
        self.guest_writable_mounts.clear();
        self.guest_download_mount.clear();
        self.active_drop_sessions.clear();
        for job in std::mem::take(&mut self.drop_jobs).into_values() {
            job.cancel.store(true, Ordering::Release);
        }
        self.pending_cancels.clear();
        self.mounts_sent.clear();
        self.service.release_drop_files_for_machine(machine);
        if let Some(sync) = self.text_sync.as_mut() {
            sync.unbind();
        }
        if let Some(sync) = self.image_sync.as_mut() {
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
        // 图片协调器与文本独立：来宾未协商 `clipboard_image` 时只解绑图片，
        // 不能因此关闭仍承载文本/文件的整条数据会话。
        if let Some(sync) = self.image_sync.as_mut() {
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
        self.session_peers.remove(&session);
        self.guest_mounts.remove(&session);
        self.guest_writable_mounts.remove(&session);
        self.guest_download_mount.remove(&session);
        self.pending_cancels.remove(&session);
        self.mounts_sent.remove(&session);
        let session_jobs: Vec<Uuid> = self
            .drop_jobs
            .iter()
            .filter(|(_, job)| job.session == session)
            .map(|(id, _)| *id)
            .collect();
        // 终态作业只保留无授权的有界摘要，直至 UI 通过 dismiss 确认消费或
        // 上限淘汰；close 不得抢先删除 UI 尚未观测的成功/失败前缀结果。
        // 仅对进行中作业判定是否保留或清理。
        #[derive(Clone)]
        struct ClosedDropOutcome {
            failed_file: Option<String>,
            error: &'static str,
            cancelled: bool,
        }
        let retained: Vec<(Uuid, ClosedDropOutcome)> = session_jobs
            .iter()
            .filter_map(|job_id| {
                let job = self.drop_jobs.get(job_id)?;
                if matches!(
                    job.phase,
                    HostDropPhase::Completed | HostDropPhase::Cancelled | HostDropPhase::Failed
                ) {
                    return None;
                }
                let active_finish = job.active.and_then(|(index, transfer_id)| {
                    self.host_file_finish_sent(session, transfer_id)
                        .then_some((index, transfer_id))
                });
                if let Some((index, _)) = active_finish {
                    let name = job
                        .files
                        .get(index)
                        .map(|file| file.name.as_str().to_owned());
                    return Some((
                        *job_id,
                        ClosedDropOutcome {
                            failed_file: name,
                            error: "outcome_unknown",
                            cancelled: false,
                        },
                    ));
                }
                // 多文件作业已经提交了前缀：即使后续文件正在传输/处于切换
                // 间隙或尚未收到 FileFinish，也必须保留 completed_files，
                // 不能把整个作业删除导致用户不知道前面文件已落盘。
                if job.completed_files > 0 {
                    let name = job
                        .active
                        .and_then(|(index, _)| job.files.get(index))
                        .or_else(|| job.files.get(job.next_index))
                        .map(|file| file.name.as_str().to_owned());
                    return Some((
                        *job_id,
                        ClosedDropOutcome {
                            failed_file: name,
                            error: "session_closed_partial",
                            cancelled: true,
                        },
                    ));
                }
                None
            })
            .collect();
        self.active_drop_sessions.remove(&session);
        for job_id in session_jobs {
            self.release_drop_remaining_grants(job_id);
            let terminal = self.drop_jobs.get(&job_id).is_some_and(|job| {
                matches!(
                    job.phase,
                    HostDropPhase::Completed | HostDropPhase::Cancelled | HostDropPhase::Failed
                )
            });
            if terminal {
                // 保持终态摘要不变，等待 UI 读取并经 guest_drop_dismiss 消费。
                continue;
            }
            if let Some((_, outcome)) = retained.iter().find(|(id, _)| *id == job_id) {
                if let Some(job) = self.drop_jobs.get_mut(&job_id) {
                    job.active = None;
                    job.preparing = None;
                    job.cancel.store(true, Ordering::Release);
                    job.pending_cancel = None;
                    job.phase = HostDropPhase::Failed;
                    job.cancelled = outcome.cancelled;
                    job.error = Some(outcome.error.to_owned());
                    job.failed_file = outcome.failed_file.clone();
                }
            } else {
                if let Some(job) = self.drop_jobs.get(&job_id) {
                    job.cancel.store(true, Ordering::Release);
                }
                self.drop_jobs.remove(&job_id);
            }
        }
        self.prune_drop_jobs(Instant::now());
        self.host_tasks.remove(&session);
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
        if self
            .image_sync
            .as_ref()
            .and_then(ImageSync::binding)
            .is_some_and(|binding| binding.session_id() == session.as_uuid())
            && let Some(sync) = self.image_sync.as_mut()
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
                synced_image: false,
            },
        );
        Ok(())
    }

    /// 宿主发起到来宾已批准挂载；来宾挂载标识来自 `guest_mounts` 的握手发现。
    ///
    /// 目标必须是来宾同时公布为可写的挂载；只读挂载在创建传输前就拒绝，
    /// 避免进入接受阶段才失败或误把共享源目录当下载目录。
    pub fn queue_host_file_to_guest(
        &mut self,
        session: SessionId,
        guest_mount: Uuid,
        source_mount: MountId,
        source_path: RelativePath,
        name: FileName,
    ) -> Result<(), TransferError> {
        self.ensure_guest_writable_mount(session, guest_mount)?;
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

    /// 来宾公布的可写挂载标识；拖放目标只能从中选择。
    pub fn guest_writable_mounts(&self, session: SessionId) -> &[Uuid] {
        self.guest_writable_mounts
            .get(&session)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// 确认来宾挂载已公布、明确可写，且没有偏离来宾指定的当前下载目标。
    fn ensure_guest_writable_mount(
        &self,
        session: SessionId,
        guest_mount: Uuid,
    ) -> Result<(), TransferError> {
        let advertised = self
            .guest_mounts
            .get(&session)
            .is_some_and(|mounts| mounts.contains(&guest_mount));
        let writable = self
            .guest_writable_mounts
            .get(&session)
            .is_some_and(|mounts| mounts.contains(&guest_mount));
        if !(advertised && writable) {
            return Err(TransferError::AccessDenied {
                reason: if advertised {
                    "guest download mount is read-only"
                } else {
                    "guest has no published writable download mount"
                },
            });
        }
        if let Some(expected) = self.guest_download_mount.get(&session).copied()
            && expected != guest_mount
        {
            return Err(TransferError::AccessDenied {
                reason: "guest download mount changed",
            });
        }
        Ok(())
    }

    /// 选出当前会话唯一的来宾下载目标；存在来宾显式指定的 download 时只认它。
    ///
    /// 旧来宾没有 download 字段时仅当可写候选恰好一个才接受，多个候选一律拒绝，
    /// 绝不按 UUID 排序猜一个目标。
    fn select_guest_download_mount(&self, session: SessionId) -> Result<Uuid, TransferError> {
        let all = self
            .guest_mounts
            .get(&session)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let writable = self
            .guest_writable_mounts
            .get(&session)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if let Some(explicit) = self.guest_download_mount.get(&session).copied() {
            if all.contains(&explicit) && writable.contains(&explicit) {
                return Ok(explicit);
            }
            return Err(TransferError::AccessDenied {
                reason: "guest download mount is no longer available",
            });
        }
        let candidates: Vec<Uuid> = writable
            .iter()
            .filter(|id| all.contains(id))
            .copied()
            .collect();
        match candidates.as_slice() {
            [id] => Ok(*id),
            [] => Err(TransferError::AccessDenied {
                reason: if all.is_empty() {
                    "guest has no published writable download mount"
                } else {
                    "guest download mount is read-only"
                },
            }),
            _ => Err(TransferError::AccessDenied {
                reason: "guest download mount is ambiguous",
            }),
        }
    }

    /// 释放过期未确认预览并淘汰最旧的终态作业，保证作业表有硬上限。
    fn prune_drop_jobs(&mut self, now: Instant) {
        let expired: Vec<Uuid> = self
            .drop_jobs
            .iter()
            .filter(|(_, job)| {
                job.phase == HostDropPhase::Queued
                    && now.saturating_duration_since(job.created_at) >= MAX_QUEUED_DROP_AGE
            })
            .map(|(id, _)| *id)
            .collect();
        for job_id in expired {
            self.release_drop_remaining_grants(job_id);
            if let Some(job) = self.drop_jobs.get(&job_id) {
                job.cancel.store(true, Ordering::Release);
            }
            self.drop_jobs.remove(&job_id);
        }
        while self.drop_jobs.len() >= MAX_HOST_DROP_JOBS {
            let victim = self
                .drop_jobs
                .iter()
                .filter(|(_, job)| {
                    matches!(
                        job.phase,
                        HostDropPhase::Completed | HostDropPhase::Cancelled | HostDropPhase::Failed
                    ) && job.active.is_none()
                })
                .min_by_key(|(_, job)| job.created_at)
                .map(|(id, _)| *id);
            let Some(victim) = victim else {
                break;
            };
            self.release_drop_remaining_grants(victim);
            self.drop_jobs.remove(&victim);
        }
    }

    /// 当前作业是否已发出 FileFinish（最后分块已结束，等待来宾提交回执）。
    fn host_file_finish_sent(&self, session: SessionId, transfer_id: Uuid) -> bool {
        self.host_tasks.get(&session).is_some_and(|queue| {
            queue.iter().any(|task| {
                matches!(
                    task,
                    HostTask::File {
                        transfer_id: id,
                        sent_finish: true,
                        ..
                    } if *id == transfer_id
                )
            })
        })
    }

    /// 为一次用户拖放做预检：确认目标来宾会话/能力/可写下载挂载，再逐个
    /// 校验宿主普通文件并签发一次性源授权。
    ///
    /// 预检不创建传输、不写目标；目录/链接/其它对象只记录明确拒绝原因，
    /// 不影响同批普通文件。宿主绝对路径只留在 TransferService 与作业表内部，
    /// 进入线上帧的只有文件名、大小与来宾挂载 UUID。
    pub fn prepare_host_drop(
        &mut self,
        job_id: Uuid,
        machine: Uuid,
        paths: &[PathBuf],
    ) -> Result<HostDropPreview, TransferError> {
        if job_id.is_nil() || machine.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "drop job and machine must not be nil",
            });
        }
        let now = Instant::now();
        self.prune_drop_jobs(now);
        if self.drop_jobs.len() >= MAX_HOST_DROP_JOBS {
            return Err(TransferError::LimitExceeded { limit: "drop_jobs" });
        }
        if self.drop_jobs.contains_key(&job_id) {
            return Err(TransferError::InvalidInput {
                reason: "drop job id is already in use",
            });
        }
        let session = self
            .sessions
            .iter()
            .rev()
            .find(|session| self.session_peers.get(session) == Some(&machine))
            .copied()
            .ok_or(TransferError::AccessDenied {
                reason: "guest drop channel is not connected",
            })?;
        if !self
            .service
            .session_has_capability(session, "file_transfer")
        {
            return Err(TransferError::UnsupportedCapability {
                capability: "file_transfer",
            });
        }
        let target_mount = self.select_guest_download_mount(session)?;
        // 同一会话只保留一个待确认预览：新投放取代旧预览并立即释放旧授权，
        // 避免多窗口/失效界面累积 Queued 作业。
        let stale_queued: Vec<Uuid> = self
            .drop_jobs
            .iter()
            .filter(|(_, job)| job.session == session && job.phase == HostDropPhase::Queued)
            .map(|(id, _)| *id)
            .collect();
        for stale_id in stale_queued {
            self.release_drop_remaining_grants(stale_id);
            self.drop_jobs.remove(&stale_id);
        }
        let mut files = Vec::new();
        let mut rejected = Vec::new();
        for path in paths {
            let display_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
                .unwrap_or_else(|| "<invalid>".to_owned());
            match self.service.authorize_drop_file(machine, path) {
                Ok(grant) => {
                    files.push(HostDropGrant {
                        id: grant.id(),
                        name: grant.name().clone(),
                        byte_len: grant.byte_len(),
                    });
                }
                Err(error) => rejected.push(HostDropRejected {
                    name: display_name,
                    code: error.code().to_owned(),
                }),
            }
        }
        let preview = HostDropPreview {
            job_id,
            machine,
            files: files
                .iter()
                .map(|file| HostDropFile {
                    name: file.name.as_str().to_owned(),
                    byte_len: file.byte_len,
                })
                .collect(),
            rejected,
        };
        if !files.is_empty() {
            self.drop_jobs.insert(
                job_id,
                HostDropJob {
                    session,
                    machine,
                    target_mount,
                    files,
                    next_index: 0,
                    active: None,
                    preparing: None,
                    cancel: Arc::new(AtomicBool::new(false)),
                    phase: HostDropPhase::Queued,
                    completed_files: 0,
                    failed_file: None,
                    error: None,
                    cancelled: false,
                    created_at: now,
                    pending_cancel: None,
                },
            );
        }
        Ok(preview)
    }

    /// 用户确认后把预检作业标记为运行；真正第一个 offer 在下一次来宾 Poll 时发出。
    ///
    /// 事务性再检查：会话仍打开、能力仍存在、目标挂载仍可写且没有其它拖放作业
    /// 占用该会话，任何一项失败都不启动，也不把文件写到别的机器或旧会话。
    pub fn confirm_host_drop(&mut self, job_id: Uuid) -> Result<HostDropProgress, TransferError> {
        self.prune_drop_jobs(Instant::now());
        let (session, machine, target_mount, phase) = self
            .drop_jobs
            .get(&job_id)
            .map(|job| (job.session, job.machine, job.target_mount, job.phase))
            .ok_or(TransferError::TransferNotFound { transfer: job_id })?;
        if phase != HostDropPhase::Queued {
            return self
                .host_drop_progress(job_id)
                .ok_or(TransferError::TransferNotFound { transfer: job_id });
        }
        let validation = (|| -> Result<(), TransferError> {
            if !self.sessions.contains(&session)
                || self.session_peers.get(&session) != Some(&machine)
            {
                return Err(TransferError::SessionClosed);
            }
            if !self
                .service
                .session_has_capability(session, "file_transfer")
            {
                return Err(TransferError::UnsupportedCapability {
                    capability: "file_transfer",
                });
            }
            self.ensure_guest_writable_mount(session, target_mount)?;
            if self.active_drop_sessions.contains_key(&session) {
                return Err(TransferError::InvalidState {
                    reason: "another drop upload is already running",
                });
            }
            Ok(())
        })();
        if let Err(error) = validation {
            // 确认被拒时立即释放 Queued 作业与一次性源授权：调用方无需再猜
            // job 生命周期，重复失败也不会耗尽授权配额。
            self.release_drop_remaining_grants(job_id);
            self.drop_jobs.remove(&job_id);
            return Err(error);
        }
        if let Some(job) = self.drop_jobs.get_mut(&job_id) {
            job.phase = HostDropPhase::Running;
        }
        self.active_drop_sessions.insert(session, job_id);
        self.host_drop_progress(job_id)
            .ok_or(TransferError::TransferNotFound { transfer: job_id })
    }

    /// 读取拖放作业进度；终态保留到界面关闭，断开/撤销也会落为可见失败。
    pub fn host_drop_progress(&self, job_id: Uuid) -> Option<HostDropProgress> {
        let job = self.drop_jobs.get(&job_id)?;
        let (active_index, sent, total) = match job.active {
            Some((index, transfer_id)) => {
                let (sent, total) = self
                    .service
                    .send_progress(job.session, transfer_id)
                    .unwrap_or((0, 0));
                (Some(index), sent, total)
            }
            None => (None, 0, 0),
        };
        let current_file = active_index
            .or(job.preparing)
            .or_else(|| (job.phase == HostDropPhase::Running).then_some(job.next_index))
            .and_then(|index| job.files.get(index))
            .map(|file| file.name.as_str().to_owned());
        let current_bytes_total = active_index
            .or(job.preparing)
            .and_then(|index| job.files.get(index))
            .map(|file| file.byte_len)
            .unwrap_or(total);
        Some(HostDropProgress {
            job_id,
            machine: job.machine,
            phase: job.phase,
            total_files: job.files.len(),
            completed_files: job.completed_files,
            current_file,
            current_bytes_sent: sent,
            current_bytes_total,
            failed_file: job.failed_file.clone(),
            error: job.error.clone(),
            cancelled: job.cancelled,
        })
    }

    /// 释放作业中尚未消费的源授权。
    fn release_drop_remaining_grants(&mut self, job_id: Uuid) {
        let ids: Vec<DropFileId> = self
            .drop_jobs
            .get(&job_id)
            .map(|job| {
                job.files
                    .iter()
                    .skip(job.next_index)
                    .map(|file| file.id)
                    .collect()
            })
            .unwrap_or_default();
        for id in ids {
            self.service.release_drop_file(id);
        }
    }

    /// 内部取消/失败收敛：删除当前传输、排队来宾取消并释放剩余源授权。
    ///
    /// 已发出的 offer/分块由 HostAction::Cancel 通知来宾清理入站暂存；未发出的
    /// 文件不会生成任何目标文件。若 FileFinish 已经发出，来宾可能已提交文件，
    /// 此时取消只能记为“提交后收尾”，不能删任务并宣称已清理。
    fn stop_host_drop(
        &mut self,
        job_id: Uuid,
        phase: HostDropPhase,
        error: Option<&str>,
        cancelled: bool,
    ) -> Option<HostDropProgress> {
        let (session, active_opt, terminal) = {
            let job = self.drop_jobs.get(&job_id)?;
            let terminal = matches!(
                job.phase,
                HostDropPhase::Completed | HostDropPhase::Cancelled | HostDropPhase::Failed
            );
            (job.session, job.active, terminal)
        };
        if terminal {
            return self.host_drop_progress(job_id);
        }
        if cancelled
            && active_opt
                .map(|(_, transfer_id)| self.host_file_finish_sent(session, transfer_id))
                .unwrap_or(false)
        {
            // 最终提交已发给来宾：保留任务等待 Commit，Commit 到达后再决定真实
            // 结果；先把取消意图记在作业上并释放尚未发送的后续文件授权。
            if let Some(job) = self.drop_jobs.get_mut(&job_id) {
                job.pending_cancel = Some(PendingDropCancel {
                    phase,
                    error: error.map(str::to_owned),
                    cancelled,
                });
            }
            self.release_drop_remaining_grants(job_id);
            return self.host_drop_progress(job_id);
        }
        let active_transfer = {
            let job = self.drop_jobs.get_mut(&job_id)?;
            let active = job.active.take();
            job.preparing = None;
            job.cancel.store(true, Ordering::Release);
            job.phase = phase;
            job.error = error.map(str::to_owned);
            job.cancelled = cancelled;
            job.pending_cancel = None;
            active.map(|(_, transfer_id)| transfer_id)
        };
        if let Some(transfer_id) = active_transfer {
            if let Some(queue) = self.host_tasks.get_mut(&session) {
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
            let _ = self.service.cancel_file(session, transfer_id);
            if self.sessions.contains(&session) {
                self.record_pending_cancel(session, transfer_id);
            }
        }
        self.release_drop_remaining_grants(job_id);
        if self.active_drop_sessions.get(&session) == Some(&job_id) {
            self.active_drop_sessions.remove(&session);
        }
        self.host_drop_progress(job_id)
    }

    /// 处理一次已提交的拖放传输：推进到下一文件或完成整个作业。
    ///
    /// 只在传输确属当前活动拖放作业时生效；其它文件/图片任务提交不影响拖放状态。
    fn finish_drop_transfer(
        &mut self,
        session: SessionId,
        transfer_id: Uuid,
        failure: Option<&str>,
    ) {
        let Some(job_id) = self.active_drop_sessions.get(&session).copied() else {
            return;
        };
        let matches_active = self
            .drop_jobs
            .get(&job_id)
            .is_some_and(|job| job.active.is_some_and(|(_, active)| active == transfer_id));
        if !matches_active {
            return;
        }
        if failure.is_some() {
            if let Some(job) = self.drop_jobs.get_mut(&job_id) {
                job.active = None;
            }
            let _ = self.stop_host_drop(job_id, HostDropPhase::Failed, failure, false);
            return;
        }
        let done = {
            let Some(job) = self.drop_jobs.get_mut(&job_id) else {
                return;
            };
            job.active = None;
            job.completed_files = job.completed_files.saturating_add(1);
            let pending = job.pending_cancel.take();
            if let Some(pending) = pending {
                // 已经提交的文件计入完成数；若所有文件都已提交，这次取消来得
                // 太晚，按真实完成态报告，不能显示成“已取消并清理”。
                if job.completed_files >= job.files.len() {
                    job.phase = HostDropPhase::Completed;
                    job.error = None;
                    job.cancelled = false;
                } else {
                    job.phase = pending.phase;
                    job.error = pending.error;
                    job.cancelled = pending.cancelled;
                }
                true
            } else if job.next_index >= job.files.len() {
                job.phase = HostDropPhase::Completed;
                true
            } else {
                false
            }
        };
        if done {
            self.release_drop_remaining_grants(job_id);
            if self.active_drop_sessions.get(&session) == Some(&job_id) {
                self.active_drop_sessions.remove(&session);
            }
        }
    }

    /// 用户取消拖放作业；等待确认或传输中都可取消，幂等返回终态进度。
    pub fn cancel_host_drop(&mut self, job_id: Uuid) -> Option<HostDropProgress> {
        self.stop_host_drop(job_id, HostDropPhase::Cancelled, None, true)
    }

    /// 关闭面板/丢弃未确认预览时释放作业条目；未确认作业释放全部一次性
    /// 源授权后移除，运行中作业仍必须先取消，避免隐藏仍在发送的传输。
    pub fn dismiss_host_drop(&mut self, job_id: Uuid) -> Result<(), TransferError> {
        let phase = self
            .drop_jobs
            .get(&job_id)
            .map(|job| job.phase)
            .ok_or(TransferError::TransferNotFound { transfer: job_id })?;
        if phase == HostDropPhase::Running {
            return Err(TransferError::InvalidState {
                reason: "drop upload is still active",
            });
        }
        if phase == HostDropPhase::Queued {
            self.release_drop_remaining_grants(job_id);
        }
        if let Some(job) = self.drop_jobs.get(&job_id) {
            job.cancel.store(true, Ordering::Release);
        }
        self.drop_jobs.remove(&job_id);
        Ok(())
    }

    /// 失去焦点/暂停/断开时取消全部未完成的拖放，避免用户切到别的虚拟机后
    /// 仍在后台写入原目标或残留来宾暂存。
    fn cancel_active_drops(&mut self, reason: &str, cancelled: bool, phase: HostDropPhase) {
        // 只取消已经确认并在发送的作业；未确认的预览不占用传输，保留给用户
        // 返回窗口后继续确认或取消（真正切换机器由界面显式释放预览）。
        let jobs: Vec<Uuid> = self
            .drop_jobs
            .iter()
            .filter(|(_, job)| job.phase == HostDropPhase::Running)
            .map(|(id, _)| *id)
            .collect();
        for job_id in jobs {
            let _ = self.stop_host_drop(job_id, phase, Some(reason), cancelled);
        }
    }

    /// 在队列空闲时为当前会话推进拖放作业的下一文件。
    fn next_drop_action(
        &mut self,
        session: SessionId,
    ) -> Result<Option<HostPollStep>, TransferError> {
        let Some(job_id) = self.active_drop_sessions.get(&session).copied() else {
            return Ok(None);
        };
        let (target_mount, phase, active, preparing, next_index, file, cancel) = {
            let job = self
                .drop_jobs
                .get(&job_id)
                .ok_or(TransferError::TransferNotFound { transfer: job_id })?;
            (
                job.target_mount,
                job.phase,
                job.active,
                job.preparing,
                job.next_index,
                job.files.get(job.next_index).cloned(),
                job.cancel.clone(),
            )
        };
        if phase != HostDropPhase::Running || active.is_some() || preparing.is_some() {
            return Ok(None);
        }
        let Some(file) = file else {
            if let Some(job) = self.drop_jobs.get_mut(&job_id) {
                job.phase = HostDropPhase::Completed;
                job.preparing = None;
            }
            if self.active_drop_sessions.get(&session) == Some(&job_id) {
                self.active_drop_sessions.remove(&session);
            }
            return Ok(None);
        };
        let destination_mount = MountId::try_from(target_mount)?;
        if let Some(job) = self.drop_jobs.get_mut(&job_id) {
            job.next_index = next_index.saturating_add(1);
            job.preparing = Some(next_index);
        }
        match self
            .service
            .prepare_drop_send(session, file.id, destination_mount)
        {
            Ok(preparation) => Ok(Some(HostPollStep::PrepareDrop(DropPreparationWork {
                job_id,
                next_index,
                cancel,
                preparation,
            }))),
            Err(error) => {
                let code = error.code().to_owned();
                if let Some(job) = self.drop_jobs.get_mut(&job_id) {
                    job.failed_file = Some(file.name.as_str().to_owned());
                    job.error = Some(code.clone());
                    job.phase = HostDropPhase::Failed;
                    job.cancelled = false;
                    job.active = None;
                    job.preparing = None;
                    job.cancel.store(true, Ordering::Release);
                }
                self.release_drop_remaining_grants(job_id);
                if self.active_drop_sessions.get(&session) == Some(&job_id) {
                    self.active_drop_sessions.remove(&session);
                }
                Ok(None)
            }
        }
    }

    /// 锁外摘要完成后的提交：仅当作业仍是同一个 Running 预备且未取消时，
    /// 才把摘要写入传输并返回 FileOffer；取消/换代后丢弃句柄、不产生流。
    fn finish_drop_send_prepared(
        &mut self,
        session: SessionId,
        work: DropPreparationWork,
        hashed: Result<Digest, TransferError>,
    ) -> HostAction {
        let still_current = self.sessions.contains(&session)
            && self.active_drop_sessions.get(&session) == Some(&work.job_id)
            && self.drop_jobs.get(&work.job_id).is_some_and(|job| {
                job.session == session
                    && job.phase == HostDropPhase::Running
                    && job.active.is_none()
                    && job.preparing == Some(work.next_index)
                    && !work.cancel.load(Ordering::Acquire)
            });
        if !still_current {
            return HostAction::Idle;
        }
        let digest = match hashed {
            Ok(digest) => digest,
            Err(error) => {
                let code = error.code().to_owned();
                let failed_name = self
                    .drop_jobs
                    .get(&work.job_id)
                    .and_then(|job| job.files.get(work.next_index))
                    .map(|file| file.name.as_str().to_owned());
                if let Some(job) = self.drop_jobs.get_mut(&work.job_id) {
                    job.failed_file = failed_name;
                    job.error = Some(code);
                    job.phase = HostDropPhase::Failed;
                    job.cancelled = false;
                    job.active = None;
                    job.preparing = None;
                    job.cancel.store(true, Ordering::Release);
                }
                self.release_drop_remaining_grants(work.job_id);
                if self.active_drop_sessions.get(&session) == Some(&work.job_id) {
                    self.active_drop_sessions.remove(&session);
                }
                return HostAction::Idle;
            }
        };
        match self.service.commit_drop_send(work.preparation, digest) {
            Ok(offer) => {
                let transfer_id = offer.transfer_id;
                if let Some(job) = self.drop_jobs.get_mut(&work.job_id) {
                    job.preparing = None;
                    job.active = Some((work.next_index, transfer_id));
                }
                self.push_host_task(
                    session,
                    HostTask::File {
                        transfer_id,
                        offer: offer.clone(),
                        sent_offer: true,
                        sent_finish: false,
                        clipboard_after: None,
                        share_source: None,
                        synced_image: false,
                    },
                );
                HostAction::FileOffer { offer }
            }
            Err(error) => {
                let code = error.code().to_owned();
                let failed_name = self
                    .drop_jobs
                    .get(&work.job_id)
                    .and_then(|job| job.files.get(work.next_index))
                    .map(|file| file.name.as_str().to_owned());
                if let Some(job) = self.drop_jobs.get_mut(&work.job_id) {
                    job.failed_file = failed_name;
                    job.error = Some(code);
                    job.phase = HostDropPhase::Failed;
                    job.cancelled = false;
                    job.active = None;
                    job.preparing = None;
                    job.cancel.store(true, Ordering::Release);
                }
                self.release_drop_remaining_grants(work.job_id);
                if self.active_drop_sessions.get(&session) == Some(&work.job_id) {
                    self.active_drop_sessions.remove(&session);
                }
                HostAction::Idle
            }
        }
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
                synced_image: false,
            },
        );
        Ok(())
    }

    /// 处理来宾对上一宿主动作的确认，并产出下一动作。
    /// 拖放新文件的整文件摘要不在本锁内执行：这里只返回预备工作，由数据
    /// 处理器释放锁后哈希、再回到锁内提交。
    fn host_poll(
        &mut self,
        session: SessionId,
        ack: Option<GuestAck>,
    ) -> Result<HostPollStep, TransferError> {
        if let Some(ack) = ack {
            self.apply_host_ack(session, ack)?;
        }
        // 先下发宿主主动取消：可能来宾已接受文件并写入了暂存，必须尽快通知
        // 清理，不能排在新的内容或挂载动作之后。
        let cancelled = self
            .pending_cancels
            .get_mut(&session)
            .and_then(|queue| queue.pop_front());
        if let Some(transfer_id) = cancelled {
            if self
                .pending_cancels
                .get(&session)
                .is_some_and(|queue| queue.is_empty())
            {
                self.pending_cancels.remove(&session);
            }
            return Ok(HostPollStep::Action(HostAction::Cancel { transfer_id }));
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
            return Ok(HostPollStep::Action(HostAction::Mounts { mounts }));
        }
        let Some(task) = self
            .host_tasks
            .get(&session)
            .and_then(|queue| queue.front())
            .cloned()
        else {
            if let Some(step) = self.next_drop_action(session)? {
                return Ok(step);
            }
            return Ok(HostPollStep::Action(HostAction::Idle));
        };
        match task {
            HostTask::Text { offer, sent } => {
                if sent {
                    return Ok(HostPollStep::Action(HostAction::Idle));
                }
                if let Some(HostTask::Text { sent, .. }) = self
                    .host_tasks
                    .get_mut(&session)
                    .and_then(|queue| queue.front_mut())
                {
                    *sent = true;
                }
                Ok(HostPollStep::Action(HostAction::ClipboardOffer { offer }))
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
                    return Ok(HostPollStep::Action(HostAction::FileOffer { offer }));
                }
                if sent_finish {
                    return Ok(HostPollStep::Action(HostAction::Idle));
                }
                if let Some(chunk) = self.service.next_chunk(session, transfer_id)? {
                    return Ok(HostPollStep::Action(HostAction::FileChunk { chunk }));
                }
                self.service.finish_send(session, transfer_id)?;
                if let Some(HostTask::File { sent_finish, .. }) = self
                    .host_tasks
                    .get_mut(&session)
                    .and_then(|queue| queue.front_mut())
                {
                    *sent_finish = true;
                }
                Ok(HostPollStep::Action(HostAction::FileFinish { transfer_id }))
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
                if let Some(sync) = self.image_sync.as_mut() {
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
                            synced_image,
                            ..
                        } if *transfer_id == receipt.transfer_id => {
                            Some((*clipboard_after, *synced_image))
                        }
                        _ => None,
                    })
                });
                // 已提交后的迟到确认忽略。
                let Some((clipboard_after, synced_image)) = task else {
                    return Ok(());
                };
                self.service.confirm_commit(session, receipt.clone())?;
                let offer = match clipboard_after {
                    Some(AttachmentKind::Image) => Some(if synced_image {
                        self.service
                            .send_image_explicit(session, receipt.transfer_id)?
                    } else {
                        self.service.send_image(session, receipt.transfer_id)?
                    }),
                    Some(AttachmentKind::Files) => {
                        Some(self.service.send_files(session, &[receipt.transfer_id])?)
                    }
                    None => None,
                };
                if synced_image
                    && let Some(offer) = offer.as_ref()
                    && let Some(sync) = self.image_sync.as_mut()
                {
                    sync.on_offer_created(offer);
                }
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
                // 若这是拖放作业当前文件，推进计数并在全部完成后收尾。
                self.finish_drop_transfer(session, receipt.transfer_id, None);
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
                if let Some(sync) = self.image_sync.as_mut() {
                    sync.on_transfer_cancelled(transfer_id);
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
                let failed_id = self
                    .active_drop_sessions
                    .get(&session)
                    .copied()
                    .filter(|job_id| {
                        self.drop_jobs
                            .get(job_id)
                            .is_some_and(|job| job.active.is_some_and(|(_, id)| id == transfer_id))
                    });
                if let Some(job_id) = failed_id {
                    let _ = self.stop_host_drop(
                        job_id,
                        HostDropPhase::Cancelled,
                        Some("cancelled"),
                        true,
                    );
                }
            }
            GuestAck::FileRejected { transfer_id, code } => {
                let position = self.host_tasks.get(&session).and_then(|queue| {
                    queue.iter().position(|task| {
                        matches!(task, HostTask::File { transfer_id: id, .. } if *id == transfer_id)
                    })
                });
                let Some(position) = position else {
                    // 迟到拒绝不推进队列，也不影响后续动作。
                    return Ok(());
                };
                let drop_job = self
                    .active_drop_sessions
                    .get(&session)
                    .copied()
                    .filter(|job_id| {
                        self.drop_jobs
                            .get(job_id)
                            .is_some_and(|job| job.active.is_some_and(|(_, id)| id == transfer_id))
                    });
                if let Some(queue) = self.host_tasks.get_mut(&session) {
                    queue.remove(position);
                    if queue.is_empty() {
                        self.host_tasks.remove(&session);
                    }
                }
                let _ = self.service.cancel_file(session, transfer_id);
                if let Some(sync) = self.image_sync.as_mut() {
                    sync.on_transfer_cancelled(transfer_id);
                }
                if let Some(job_id) = drop_job {
                    if let Some(job) = self.drop_jobs.get_mut(&job_id) {
                        let failed_name = job
                            .active
                            .and_then(|(index, _)| job.files.get(index))
                            .map(|file| file.name.as_str().to_owned());
                        let failed_name = failed_name.or_else(|| {
                            job.files
                                .get(job.next_index.saturating_sub(1))
                                .map(|file| file.name.as_str().to_owned())
                        });
                        job.failed_file = failed_name;
                        job.active = None;
                    }
                    let _ = self.stop_host_drop(job_id, HostDropPhase::Failed, Some(&code), false);
                }
            }
            GuestAck::Mounts {
                mounts,
                writable,
                download,
            } => {
                let writable: Vec<Uuid> = writable
                    .into_iter()
                    .filter(|id| mounts.contains(id))
                    .collect();
                if let Some(download) = download
                    && mounts.contains(&download)
                    && writable.contains(&download)
                {
                    self.guest_download_mount.insert(session, download);
                } else {
                    self.guest_download_mount.remove(&session);
                }
                self.guest_mounts.insert(session, mounts);
                self.guest_writable_mounts.insert(session, writable);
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
                // 文本/图片走各自协调器，先核对绑定/焦点/锁屏/权限再触碰落点；
                // 没有对应协调器的旧路径仍使用进程内 MemoryClipboard。
                let kind = offer.content.kind();
                let receipt = match kind {
                    ClipboardKind::Text => {
                        if let Some(sync) = self.text_sync.as_mut() {
                            sync.receive(&mut self.service, session, offer)?
                        } else {
                            self.service
                                .receive_clipboard(session, offer, &mut self.clipboard)?
                        }
                    }
                    ClipboardKind::Image => {
                        if let Some(sync) = self.image_sync.as_mut() {
                            sync.receive(&mut self.service, session, offer)?
                        } else {
                            self.service
                                .receive_clipboard(session, offer, &mut self.clipboard)?
                        }
                    }
                    ClipboardKind::Files => {
                        self.service
                            .receive_clipboard(session, offer, &mut self.clipboard)?
                    }
                };
                Ok(HostReply::ClipboardReceipt { receipt })
            }
            GuestRequest::FileOffer { offer } => {
                self.service.validate_file_offer(session, &offer)?;
                let is_image = matches!(
                    offer.destination,
                    Destination::Clipboard {
                        attachment: AttachmentKind::Image
                    }
                );
                if is_image {
                    let denied = {
                        let Self {
                            service,
                            image_sync,
                            ..
                        } = self;
                        image_sync
                            .as_mut()
                            .and_then(|sync| sync.precheck_attachment(service, session).err())
                    };
                    if let Some(error) = denied {
                        return Err(DataDispatchError::Text(error));
                    }
                }
                let accept = self.service.accept_file(session, offer)?;
                Ok(HostReply::FileAccept { accept })
            }
            GuestRequest::FileChunk { chunk } => {
                let is_image = self
                    .service
                    .incoming_is_clipboard_image(session, chunk.transfer_id);
                if is_image {
                    let denied = {
                        let Self {
                            service,
                            image_sync,
                            ..
                        } = self;
                        image_sync
                            .as_mut()
                            .and_then(|sync| sync.precheck_attachment(service, session).err())
                    };
                    if let Some(error) = denied {
                        let _ = self.service.cancel_file(session, chunk.transfer_id);
                        return Err(DataDispatchError::Text(error));
                    }
                }
                let ack = self.service.receive_chunk(session, chunk)?;
                Ok(HostReply::ChunkAck { ack })
            }
            GuestRequest::FileFinish { transfer_id } => {
                if self
                    .service
                    .incoming_is_clipboard_image(session, transfer_id)
                {
                    let denied = {
                        let Self {
                            service,
                            image_sync,
                            ..
                        } = self;
                        image_sync
                            .as_mut()
                            .and_then(|sync| sync.precheck_attachment(service, session).err())
                    };
                    if let Some(error) = denied {
                        let _ = self.service.cancel_file(session, transfer_id);
                        return Err(DataDispatchError::Text(error));
                    }
                }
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
                                synced_image: false,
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
                if let Some(sync) = self.image_sync.as_mut() {
                    sync.on_transfer_cancelled(transfer_id);
                }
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
                        synced_image: false,
                    },
                );
                Ok(HostReply::ShareQueued { transfer_id })
            }
            GuestRequest::Poll { ack } => match self.host_poll(session, ack)? {
                HostPollStep::Action(action) => Ok(HostReply::Action { action }),
                HostPollStep::PrepareDrop(_) => Err(TransferError::InvalidState {
                    reason: "拖放摘要必须由宿主数据处理器在锁外执行",
                }
                .into()),
            },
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
        let reply = {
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
            match request {
                GuestRequest::Poll { ack } => match state.host_poll(session, ack) {
                    Ok(HostPollStep::Action(action)) => HostReply::Action { action },
                    Ok(HostPollStep::PrepareDrop(mut work)) => {
                        // 整文件哈希在锁外进行，取消/换代/新作业都不会等待它；
                        // 若期间作业被取消，提交前会按原 job/下标/取消标记拒绝。
                        drop(state);
                        let cancel = work.cancel.clone();
                        let hashed = work.preparation.hash(|| cancel.load(Ordering::Acquire));
                        let mut state = self.lock();
                        HostReply::Action {
                            action: state.finish_drop_send_prepared(session, work, hashed),
                        }
                    }
                    Err(error) => HostReply::Error {
                        code: error.code().to_owned(),
                    },
                },
                request => match state.dispatch(session, request) {
                    Ok(reply) => reply,
                    Err(error) => HostReply::Error {
                        code: error.code().to_owned(),
                    },
                },
            }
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
    /// 本会话持续上报的当前下载目标；由工具显式设置当前 download_root。
    download_mount: Option<Uuid>,
    /// 本会话已完成并提交的文件回执，按 transfer id 保存（有界最近记录）。
    ///
    /// 为什么需要：取回请求只是“已受理”，工具/调用方必须在收完所有动作后
    /// 用回执核对目标文件的大小与摘要；只看 Poll 结束会把丢失的传输误报成功。
    completed_files: BTreeMap<Uuid, CommitReceipt>,
    /// 已完成回执的插入顺序，超限时淘汰最旧，避免拖放次数长期累积。
    completed_order: VecDeque<Uuid>,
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
            download_mount: None,
            completed_files: BTreeMap::new(),
            completed_order: VecDeque::new(),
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

    /// 设置当前下载目标；只在仍属于本机只读/读写挂载且可写时上线。
    pub fn set_download_mount(&mut self, mount: Option<MountId>) {
        self.download_mount = mount.map(MountId::as_uuid);
    }

    /// 记录一条已完成回执，按上限淘汰最旧条目，防止长会话无界增长。
    fn remember_completed(&mut self, transfer_id: Uuid, receipt: CommitReceipt) {
        if self.completed_files.insert(transfer_id, receipt).is_none() {
            self.completed_order.push_back(transfer_id);
        }
        while self.completed_order.len() > MAX_GUEST_COMPLETED_FILES {
            if let Some(oldest) = self.completed_order.pop_front() {
                self.completed_files.remove(&oldest);
            }
        }
    }

    /// 移除一条已完成回执并同步顺序表；用于取消/迟到清理。
    fn forget_completed(&mut self, transfer_id: Uuid) {
        self.completed_files.remove(&transfer_id);
        self.completed_order.retain(|id| *id != transfer_id);
    }

    /// 处理宿主取消动作：已提交到挂载的文件无法回滚，不能删除回执或宣称
    /// 已清理；只有仍在入站/剪贴板暂存的传输才走取消清理。
    fn handle_host_cancel(&mut self, service: &mut TransferService, transfer_id: Uuid) {
        let committed_mount = self
            .completed_files
            .get(&transfer_id)
            .is_some_and(|receipt| matches!(receipt.destination, Destination::Mount { .. }));
        if committed_mount {
            return;
        }
        let _ = service.cancel_received_transfer(self.session, transfer_id);
        self.forget_completed(transfer_id);
    }

    /// 构造挂载回执：只上报 UUID、可写子集与明确的当前下载目标。
    fn mount_ack(&self, service: &TransferService) -> GuestAck {
        let mut mounts = Vec::new();
        let mut writable = Vec::new();
        for mount in service
            .mounts()
            .filter(|mount| mount.remote_machine() == self.host_machine)
        {
            mounts.push(mount.id().as_uuid());
            if mount.access().allows_write() {
                writable.push(mount.id().as_uuid());
            }
        }
        let download = self
            .download_mount
            .filter(|id| mounts.contains(id) && writable.contains(id));
        GuestAck::Mounts {
            mounts,
            writable,
            download,
        }
    }

    /// 本会话已完成并提交的文件回执。
    pub fn completed_file(&self, transfer_id: Uuid) -> Option<&CommitReceipt> {
        self.completed_files.get(&transfer_id)
    }

    /// 当前保留的已完成回执条数；上限固定，供诊断与有界性回归核对。
    pub fn completed_file_count(&self) -> usize {
        self.completed_files.len()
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

    /// 经图片协调器发送一张已校验的图片。
    ///
    /// 显式发送跳过回环/重复窗口；其余能力、方向、焦点、锁屏、权限、尺寸与
    /// PNG 格式限制全部由协调器与数据面复核。远端拒绝或连接错误时取消本地
    /// 未完成的附件/剪贴板记录，不留下永远等待的回执。
    pub fn send_image_synced(
        &mut self,
        service: &mut TransferService,
        sync: &mut ImageSync,
        name: &str,
        bytes: Vec<u8>,
        explicit: bool,
    ) -> Result<SendOutcome, IntegrationError> {
        let offer = sync.queue_image(service, bytes, name, explicit)?;
        self.send_admitted_image(service, sync, offer, explicit)
    }

    /// 轮询本地系统剪贴板图片；只有真正变化且通过有界 PNG 校验才发送。
    ///
    /// 该无泵版本保留给独立数据面/短验收使用；共享 Tools 会话应改用
    /// [`Self::poll_local_image_interleaved`] 以在分块片间推进应用/命令/文件。
    pub fn poll_local_image(
        &mut self,
        service: &mut TransferService,
        sync: &mut ImageSync,
    ) -> Result<Option<SendOutcome>, IntegrationError> {
        let Some(offer) = sync.poll_local(service)? else {
            return Ok(None);
        };
        match self.send_admitted_image(service, sync, offer, false) {
            Ok(outcome) => Ok(Some(outcome)),
            Err(error) => {
                self.record_local_image_failure(sync, &error);
                Err(error)
            }
        }
    }

    /// 自动轮询本地图片并按有界分片发送，每个分片前后调用 `pump`。
    ///
    /// 为什么需要这个入口：自动图片上传不能在一个调用里发送全部分块，
    /// 否则共享 Tools 会话上的 P17 输入释放/停止采集与 P16 命令/文件轮询
    /// 会被大图拖到传输结束；`pump` 由调用方注入共享控制面推进函数，
    /// 传输失败时本方法统一回收本地附件、协调器 pending 并保留负基线。
    pub fn poll_local_image_interleaved<F, E>(
        &mut self,
        service: &mut TransferService,
        sync: &mut ImageSync,
        slice_chunks: usize,
        mut pump: F,
    ) -> Result<Option<SendOutcome>, E>
    where
        F: FnMut(&mut Self) -> Result<(), E>,
        E: From<IntegrationError>,
    {
        let Some(offer) = sync.poll_local(service).map_err(IntegrationError::from)? else {
            return Ok(None);
        };
        match self.send_admitted_image_interleaved(
            service,
            sync,
            offer,
            false,
            slice_chunks,
            &mut pump,
            true,
        ) {
            Ok(outcome) => Ok(Some(outcome)),
            Err(error) => Err(error),
        }
    }

    /// 经图片协调器显式发送图片，并按有界分片在片间调用 `pump`。
    ///
    /// 与自动轮询共用同一分块/失败回收路径；显式发送不修改本地剪贴板
    /// 基线，因此失败时不调用 `on_local_send_failed`。
    #[allow(clippy::too_many_arguments)]
    pub fn send_image_synced_interleaved<F, E>(
        &mut self,
        service: &mut TransferService,
        sync: &mut ImageSync,
        name: &str,
        bytes: Vec<u8>,
        explicit: bool,
        slice_chunks: usize,
        mut pump: F,
    ) -> Result<SendOutcome, E>
    where
        F: FnMut(&mut Self) -> Result<(), E>,
        E: From<IntegrationError>,
    {
        let offer = sync
            .queue_image(service, bytes, name, explicit)
            .map_err(IntegrationError::from)?;
        self.send_admitted_image_interleaved(
            service,
            sync,
            offer,
            explicit,
            slice_chunks,
            &mut pump,
            false,
        )
    }

    /// 已准入图片的有界发送状态机：片间 pump、失败时清理附件与 pending。
    ///
    /// `record_local_failure` 只用于自动本地轮询；锁屏/失焦/权限拒绝保留
    /// 当前摘要基线（不重试历史），忙/适配器瞬时失败退避限流后重试。
    #[allow(clippy::too_many_arguments)]
    fn send_admitted_image_interleaved<F, E>(
        &mut self,
        service: &mut TransferService,
        sync: &mut ImageSync,
        file_offer: FileOffer,
        explicit: bool,
        slice_chunks: usize,
        pump: &mut F,
        record_local_failure: bool,
    ) -> Result<SendOutcome, E>
    where
        F: FnMut(&mut Self) -> Result<(), E>,
        E: From<IntegrationError>,
    {
        let transfer_id = file_offer.transfer_id;
        let slice = slice_chunks.max(1);
        if let Err(error) = pump(self) {
            self.abort_image_synced(service, sync, transfer_id);
            return Err(error);
        }
        if let Err(error) = self.offer_file(file_offer) {
            self.abort_image_synced(service, sync, transfer_id);
            let mapped = image_transfer_error(error);
            if record_local_failure {
                self.record_local_image_failure(sync, &mapped);
            }
            return Err(mapped.into());
        }
        loop {
            if let Err(error) = pump(self) {
                self.abort_image_synced(service, sync, transfer_id);
                return Err(error);
            }
            match self.send_chunks(service, transfer_id, Some(slice)) {
                Ok(sent) => {
                    if sent < slice {
                        break;
                    }
                }
                Err(error) => {
                    self.abort_image_synced(service, sync, transfer_id);
                    let mapped = image_transfer_error(error);
                    if record_local_failure {
                        self.record_local_image_failure(sync, &mapped);
                    }
                    return Err(mapped.into());
                }
            }
        }
        if let Err(error) = pump(self) {
            self.abort_image_synced(service, sync, transfer_id);
            return Err(error);
        }
        if let Err(error) = self.finish_file(service, transfer_id) {
            self.abort_image_synced(service, sync, transfer_id);
            let mapped = image_transfer_error(error);
            if record_local_failure {
                self.record_local_image_failure(sync, &mapped);
            }
            return Err(mapped.into());
        }
        match self.complete_image_synced(service, sync, transfer_id, explicit) {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                if record_local_failure {
                    self.record_local_image_failure(sync, &error);
                }
                Err(error.into())
            }
        }
    }

    /// 自动图片发送失败后的基线策略：锁屏/失焦/权限等作为历史保留，忙/
    /// 适配器竞态才重置基线并受限退避重试，避免恢复后补发与每 tick 空转。
    fn record_local_image_failure(&mut self, sync: &mut ImageSync, error: &IntegrationError) {
        if integration_error_is_transient(error) && !integration_error_preserves_baseline(error) {
            sync.on_local_send_failed();
        } else {
            sync.note_local_rejection(error.code());
        }
    }

    /// 开始一张经协调器准入的图片附件发送，返回可切片推进的 FileOffer。
    ///
    /// 共享 Tools 会话不能在发送整张图片期间阻塞应用/命令/文件控制面，
    /// 因此把准入与分块拆开，由调用方按有界切片推进并调用
    /// [`Self::complete_image_synced`]；协调器的 pending/摘要状态仍只在
    /// 本会话方法内推进，调用方不能绕过准入或直接构造附件。
    pub fn begin_image_synced(
        &mut self,
        service: &mut TransferService,
        sync: &mut ImageSync,
        name: &str,
        bytes: Vec<u8>,
        explicit: bool,
    ) -> Result<FileOffer, IntegrationError> {
        Ok(sync.queue_image(service, bytes, name, explicit)?)
    }

    /// 取消一次已准入但未完成提交的图片发送并清理协调器跟踪。
    ///
    /// 幂等：网络/策略失败后宿主可能已删除入站传输，本地取消只回收自己的
    /// 暂存与 pending，不把清理错误覆盖原始失败原因。
    pub fn abort_image_synced(
        &mut self,
        service: &mut TransferService,
        sync: &mut ImageSync,
        transfer_id: Uuid,
    ) {
        let _ = service.cancel_file(self.session, transfer_id);
        sync.on_transfer_cancelled(transfer_id);
    }

    /// 完成已提交图片附件的剪贴板引用、回执核对与协调器状态更新。
    ///
    /// 与 [`Self::send_admitted_image`] 共用同一错误映射：引用/回执失败
    /// 会取消本地 pending 并映射为可区分的同步错误；只有成功回执才把
    /// pending 归零，不能把“已发但未确认”当成功。
    pub fn complete_image_synced(
        &mut self,
        service: &mut TransferService,
        sync: &mut ImageSync,
        transfer_id: Uuid,
        explicit: bool,
    ) -> Result<SendOutcome, IntegrationError> {
        let clipboard = match if explicit {
            service.send_image_explicit(self.session, transfer_id)
        } else {
            service.send_image(self.session, transfer_id)
        } {
            Ok(offer) => offer,
            Err(error) => {
                sync.on_transfer_cancelled(transfer_id);
                return Err(image_transfer_error(error.into()));
            }
        };
        let content_id = clipboard.content_id;
        sync.on_offer_created(&clipboard);
        let reply = match self.request(GuestRequest::Clipboard { offer: clipboard }) {
            Ok(reply) => reply,
            Err(error) => {
                let _ = sync.cancel(service, content_id);
                return Err(image_transfer_error(error));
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

    /// 完成已准入图片的附件传输、剪贴板引用与回执核对。
    ///
    /// 任一步失败都取消本地暂存与协调器跟踪；只有收到成功回执才把 pending
    /// 归零，不能把“已发给对端但未确认”当成功。
    fn send_admitted_image(
        &mut self,
        service: &mut TransferService,
        sync: &mut ImageSync,
        file_offer: FileOffer,
        explicit: bool,
    ) -> Result<SendOutcome, IntegrationError> {
        let transfer_id = file_offer.transfer_id;
        if let Err(error) = self.transfer_out(service, file_offer) {
            let _ = service.cancel_file(self.session, transfer_id);
            sync.on_transfer_cancelled(transfer_id);
            return Err(image_transfer_error(error));
        }
        self.complete_image_synced(service, sync, transfer_id, explicit)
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
                HostAction::Cancel { transfer_id } => {
                    self.handle_host_cancel(service, transfer_id);
                }
                HostAction::FileOffer { offer } => {
                    let transfer_id = offer.transfer_id;
                    match service
                        .validate_file_offer(self.session, &offer)
                        .and_then(|_| service.accept_file(self.session, offer))
                    {
                        Ok(accept) => ack = Some(GuestAck::FileAccept { accept }),
                        Err(error) => {
                            // 同名/只读/权限等拒绝只针对当前 offer 回执，不能让
                            // 整条多路复用会话把其它文本/文件动作一起关掉。
                            ack = Some(GuestAck::FileRejected {
                                transfer_id,
                                code: error.code().to_owned(),
                            });
                        }
                    }
                }
                HostAction::FileChunk { chunk } => {
                    let ack_value = service.receive_chunk(self.session, chunk)?;
                    ack = Some(GuestAck::ChunkAck { ack: ack_value });
                }
                HostAction::FileFinish { transfer_id } => {
                    let receipt = service.finish_file(self.session, transfer_id)?;
                    self.remember_completed(transfer_id, receipt.clone());
                    ack = Some(GuestAck::Commit { receipt });
                }
                HostAction::Mounts { mounts } => {
                    self.host_mounts = mounts;
                    ack = Some(self.mount_ack(service));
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
    /// 经文本/可选图片协调器接收宿主主动动作直到 Idle；返回处理的动作数。
    ///
    /// 文本与图片各自核对绑定/策略/锁屏/权限后才写入各自适配器；没有图片
    /// 协调器时图片仍交给文本协调器得到明确的拒绝回执，不能静默丢弃。
    pub fn receive_host_actions_synced(
        &mut self,
        service: &mut TransferService,
        sync: &mut TextSync,
    ) -> Result<usize, IntegrationError> {
        self.receive_host_actions_synced_with_image(service, sync, None)
    }

    /// 经文本协调器的有界宿主动作接收；确认跨切片保存在会话内。
    pub fn receive_host_actions_synced_limited(
        &mut self,
        service: &mut TransferService,
        sync: &mut TextSync,
        max_actions: usize,
    ) -> Result<usize, IntegrationError> {
        self.receive_host_actions_synced_limited_with_image(service, sync, None, max_actions)
    }

    /// 同时接收宿主主动文本与图片（可选图片协调器）。
    ///
    /// 无界版本用于独立会话/验收；有界切片版本供共享 Tools 会话在片间推进
    /// 应用/命令/文件控制面，避免大文件或图片分块长期占住同一条 TLS 连接。
    pub fn receive_host_actions_synced_with_image(
        &mut self,
        service: &mut TransferService,
        sync: &mut TextSync,
        image_sync: Option<&mut ImageSync>,
    ) -> Result<usize, IntegrationError> {
        self.receive_host_actions_synced_limited_with_image(service, sync, image_sync, usize::MAX)
    }

    /// 同时接收文本与图片的有界宿主动作切片；确认与已处理动作跨片保存。
    ///
    /// `pending_host_ack` 在进入时取出并在下一次 Poll 发送，循环正常结束或
    /// Idle 时留在会话内；`max_actions == 0` 不改变任何确认状态。
    pub fn receive_host_actions_synced_limited_with_image(
        &mut self,
        service: &mut TransferService,
        sync: &mut TextSync,
        mut image_sync: Option<&mut ImageSync>,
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
                    let receipt = match offer.content.kind() {
                        ClipboardKind::Image => match image_sync.as_deref_mut() {
                            Some(image_sync) => image_sync.receive(service, self.session, offer)?,
                            None => sync.receive(service, self.session, offer)?,
                        },
                        _ => sync.receive(service, self.session, offer)?,
                    };
                    ack = Some(GuestAck::ClipboardReceipt { receipt });
                }
                HostAction::Cancel { transfer_id } => {
                    self.handle_host_cancel(service, transfer_id);
                }
                HostAction::FileOffer { offer } => {
                    let transfer_id = offer.transfer_id;
                    let is_image = matches!(
                        offer.destination,
                        Destination::Clipboard {
                            attachment: AttachmentKind::Image
                        }
                    );
                    if let Err(error) = service.validate_file_offer(self.session, &offer) {
                        ack = Some(GuestAck::FileRejected {
                            transfer_id,
                            code: error.code().to_owned(),
                        });
                    } else {
                        let denied = if is_image {
                            match image_sync.as_deref_mut() {
                                Some(sync) => sync.precheck_attachment(service, self.session).err(),
                                None => None,
                            }
                        } else {
                            None
                        };
                        if denied.is_some() {
                            // 图片协调器锁屏/权限/策略拒绝时不接受附件，不落盘；
                            // 用 Cancel 确认让宿主回收该传输，不留下暂存配额。
                            ack = Some(GuestAck::Cancel { transfer_id });
                        } else {
                            match service.accept_file(self.session, offer) {
                                Ok(accept) => ack = Some(GuestAck::FileAccept { accept }),
                                Err(error) => {
                                    ack = Some(GuestAck::FileRejected {
                                        transfer_id,
                                        code: error.code().to_owned(),
                                    });
                                }
                            }
                        }
                    }
                }
                HostAction::FileChunk { chunk } => {
                    let is_image =
                        service.incoming_is_clipboard_image(self.session, chunk.transfer_id);
                    let denied = if is_image {
                        match image_sync.as_deref_mut() {
                            Some(sync) => sync.precheck_attachment(service, self.session).err(),
                            None => None,
                        }
                    } else {
                        None
                    };
                    if denied.is_some() {
                        let transfer_id = chunk.transfer_id;
                        let _ = service.cancel_file(self.session, transfer_id);
                        ack = Some(GuestAck::Cancel { transfer_id });
                    } else {
                        let ack_value = service.receive_chunk(self.session, chunk)?;
                        ack = Some(GuestAck::ChunkAck { ack: ack_value });
                    }
                }
                HostAction::FileFinish { transfer_id } => {
                    let is_image = service.incoming_is_clipboard_image(self.session, transfer_id);
                    let denied = if is_image {
                        match image_sync.as_deref_mut() {
                            Some(sync) => sync.precheck_attachment(service, self.session).err(),
                            None => None,
                        }
                    } else {
                        None
                    };
                    if denied.is_some() {
                        let _ = service.cancel_file(self.session, transfer_id);
                        ack = Some(GuestAck::Cancel { transfer_id });
                    } else {
                        let receipt = service.finish_file(self.session, transfer_id)?;
                        self.remember_completed(transfer_id, receipt.clone());
                        ack = Some(GuestAck::Commit { receipt });
                    }
                }
                HostAction::Mounts { mounts } => {
                    self.host_mounts = mounts;
                    ack = Some(self.mount_ack(service));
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

/// 把宿主在附件阶段返回的稳定拒绝码映射回图片同步错误。
///
/// 宿主在 FileOffer/FileChunk 阶段就会拒绝失焦/策略关闭的图片附件或清理被
/// 取消的入站传输；如果原样作为 `Remote(String)` 上抛，调用方只能得到模糊的
/// `remote_error`，后台代理还会把一次可恢复的失焦或策略关闭当成致命错误。
/// 映射时严格区分：锁屏/失焦/暂停/权限/占用属于可重试瞬时错误（恢复基线）；
/// `policy_denied`/`images_disabled`/`direction_disabled`/`unsupported_capability`、
/// `transfer_not_found`/`cancelled` 属于持久策略或对端取消，必须保留当前摘要
/// 基线，避免每 tick 重试或在重新开启后补发关闭期间的历史图片。未知码保持原样。
/// 生命周期/权限拒绝应作为历史基线保留，不应在恢复后重试同一张图片。
///
/// 为什么与 `is_transient` 分开：忙/网络竞态可重试，但锁屏/失焦/暂停/
/// 权限缺失期间复制的内容在恢复后补发会泄漏历史；自动轮询必须以负基线
/// 丢弃，直到剪贴板出现新的复制事件。
fn integration_error_preserves_baseline(error: &IntegrationError) -> bool {
    matches!(
        error,
        IntegrationError::TextSync(TextSyncError::NotReady(
            TextSyncBlocker::Locked
                | TextSyncBlocker::Unfocused
                | TextSyncBlocker::Suspended
                | TextSyncBlocker::PermissionRequired
                | TextSyncBlocker::AdapterUnavailable
        )) | IntegrationError::Transfer(TransferError::FocusLost)
    )
}

/// 共享会话切片发送图片时使用同一套宿主拒绝码映射。
///
/// 为什么公开包装而不是让 Tools 自行匹配字符串：瞬时（失焦/锁屏/占用）与
/// 持久（策略关闭/方向关闭/对端取消）必须由数据面集中分类，切片发送路径
/// 若复制一份判断就会在重试与“重开不补发历史”上产生分歧。
///
/// 公开入口只转换错误，不创建传输、不改变协调器基线；调用方仍须先清理
/// 本地附件与 pending，再把转换后的错误交回同步轮询。
pub fn map_image_transfer_error(error: IntegrationError) -> IntegrationError {
    image_transfer_error(error)
}

fn image_transfer_error(error: IntegrationError) -> IntegrationError {
    match error {
        IntegrationError::Remote(code) => match code.as_str() {
            // 锁屏/暂停/焦点/权限/占用若会在之后恢复：恢复基线让下一 tick
            // 在状态恢复后可重试；策略关闭/方向关闭/对端取消则不是瞬时问题，
            // 必须保留基线，避免每 tick 重试并在重新开启后补发历史图片。
            "focus_lost" | "unfocused" => {
                IntegrationError::TextSync(TextSyncError::NotReady(TextSyncBlocker::Unfocused))
            }
            "locked" => {
                IntegrationError::TextSync(TextSyncError::NotReady(TextSyncBlocker::Locked))
            }
            "suspended" => {
                IntegrationError::TextSync(TextSyncError::NotReady(TextSyncBlocker::Suspended))
            }
            "permission_required" => IntegrationError::TextSync(TextSyncError::NotReady(
                TextSyncBlocker::PermissionRequired,
            )),
            "busy" => IntegrationError::TextSync(TextSyncError::NotReady(TextSyncBlocker::Busy)),
            "adapter_unavailable" => IntegrationError::TextSync(TextSyncError::NotReady(
                TextSyncBlocker::AdapterUnavailable,
            )),
            "policy_denied" => IntegrationError::TextSync(TextSyncError::Rejected {
                reason: RejectReason::PolicyDenied,
            }),
            "images_disabled" => {
                IntegrationError::TextSync(TextSyncError::NotReady(TextSyncBlocker::ImagesDisabled))
            }
            "direction_disabled" => IntegrationError::TextSync(TextSyncError::DirectionDisabled),
            "transfer_not_found" | "cancelled" => {
                IntegrationError::TextSync(TextSyncError::Cancelled)
            }
            "limit_exceeded" => IntegrationError::TextSync(TextSyncError::LimitExceeded {
                limit: "clipboard_image_bytes",
            }),
            "unsupported_capability" => IntegrationError::TextSync(TextSyncError::Rejected {
                reason: RejectReason::UnsupportedCapability,
            }),
            _ => IntegrationError::Remote(code),
        },
        IntegrationError::Transfer(TransferError::FocusLost) => {
            IntegrationError::TextSync(TextSyncError::NotReady(TextSyncBlocker::Unfocused))
        }
        IntegrationError::Transfer(TransferError::PolicyDenied { .. }) => {
            IntegrationError::TextSync(TextSyncError::Rejected {
                reason: RejectReason::PolicyDenied,
            })
        }
        IntegrationError::Transfer(TransferError::DuplicateContent) => {
            IntegrationError::TextSync(TextSyncError::Rejected {
                reason: RejectReason::DuplicateContent,
            })
        }
        IntegrationError::Transfer(TransferError::LimitExceeded { .. }) => {
            IntegrationError::TextSync(TextSyncError::LimitExceeded {
                limit: "clipboard_image_bytes",
            })
        }
        IntegrationError::Transfer(TransferError::Cancelled) => {
            IntegrationError::TextSync(TextSyncError::Cancelled)
        }
        other => other,
    }
}

/// 判断已映射的图片错误是否属于时序可重试错误。
fn integration_error_is_transient(error: &IntegrationError) -> bool {
    matches!(error, IntegrationError::TextSync(error) if error.is_transient())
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

#[cfg(test)]
mod tests {
    use super::*;

    /// 持久策略关闭/方向关闭/对端取消必须映射为非瞬时错误，避免代理退出或
    /// 每个 tick 重试并在重新开启后补发历史图片；锁屏/失焦仍保留瞬时重试语义。
    #[test]
    fn image_transfer_errors_classify_policy_and_cancel_as_non_transient() {
        for (remote, expected, transient) in [
            ("policy_denied", "policy_denied", false),
            ("images_disabled", "images_disabled", false),
            ("direction_disabled", "direction_disabled", false),
            ("transfer_not_found", "cancelled", false),
            ("cancelled", "cancelled", false),
            ("unsupported_capability", "unsupported_capability", false),
            ("focus_lost", "unfocused", true),
            ("unfocused", "unfocused", true),
            ("locked", "locked", true),
        ] {
            let mapped = image_transfer_error(IntegrationError::Remote(remote.to_owned()));
            assert_eq!(mapped.code(), expected, "remote code {remote}");
            assert_eq!(mapped.is_transient(), transient, "remote code {remote}");
        }
    }

    /// 拖放摘要必须在状态锁外计算：哈希线程停在块读取前时，取消仍能立即
    /// 获取状态锁、同步撤销授权并中止哈希，且取消后的作业不会再插入传输。
    #[test]
    fn drop_hash_runs_outside_state_lock_and_cancel_aborts_without_waiting() {
        use std::sync::atomic::AtomicUsize;
        use taovm_transfer::{
            EndpointIdentity, Generation, ServiceConfig, SessionGrant, TransferLimits,
        };
        use tempfile::TempDir;

        let staging = TempDir::new().unwrap();
        let source_dir = TempDir::new().unwrap();
        let source = source_dir.path().join("payload.bin");
        std::fs::write(&source, vec![7u8; 128 * 1024]).unwrap();
        let host_machine = Uuid::new_v4();
        let target = Uuid::new_v4();
        let service = TransferService::new(ServiceConfig {
            staging_root: staging.path().to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap();
        let mut state = HostTransferState::new(service);
        let grant = SessionGrant {
            session_id: Uuid::new_v4(),
            local: EndpointIdentity {
                machine: host_machine,
                generation: Generation::new(1).unwrap(),
            },
            peer: EndpointIdentity {
                machine: target,
                generation: Generation::new(1).unwrap(),
            },
            role: Role::Host,
            protocol_major: taovm_transfer::SUPPORTED_PROTOCOL_MAJOR,
            capabilities: vec![taovm_transfer::CAPABILITY_FILE_TRANSFER.to_owned()],
        };
        let session = state
            .service
            .open_session(grant, SessionOptions::default())
            .unwrap();
        state.sessions.insert(session);
        state.session_peers.insert(session, target);
        let mount = Uuid::new_v4();
        state.guest_mounts.insert(session, vec![mount]);
        state.guest_writable_mounts.insert(session, vec![mount]);
        state.guest_download_mount.insert(session, mount);
        state.mounts_sent.insert(session);
        let job_id = Uuid::new_v4();
        state
            .prepare_host_drop(job_id, target, std::slice::from_ref(&source))
            .unwrap();
        state.confirm_host_drop(job_id).unwrap();

        let HostPollStep::PrepareDrop(mut work) = state.next_drop_action(session).unwrap().unwrap()
        else {
            panic!("应返回可在状态锁外计算摘要的拖放预备");
        };
        let cancel = work.cancel.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let calls = Arc::new(AtomicUsize::new(0));
        let hash_thread = std::thread::spawn(move || {
            let result = work.preparation.hash(|| {
                if calls.fetch_add(1, Ordering::AcqRel) == 1 {
                    entered_tx.send(()).unwrap();
                    let _ = release_rx.recv_timeout(Duration::from_secs(2));
                }
                cancel.load(Ordering::Acquire)
            });
            (work, result)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("哈希应已读取首块并停在第二块前");
        // 若摘要仍在 HostTransferState 锁内，这里的同步取消会被整文件哈希阻塞。
        let progress = state.cancel_host_drop(job_id).expect("取消必须立即可用");
        assert_eq!(progress.phase, HostDropPhase::Cancelled);
        assert!(progress.cancelled);
        release_tx.send(()).unwrap();
        let (work, result) = hash_thread.join().unwrap();
        assert!(result.is_err(), "取消标记必须中止后续块读取");
        let action = state.finish_drop_send_prepared(session, work, result);
        assert!(matches!(action, HostAction::Idle));
        assert_eq!(
            state.host_drop_progress(job_id).unwrap().phase,
            HostDropPhase::Cancelled
        );
        assert!(!state.active_drop_sessions.contains_key(&session));
        assert!(
            state
                .host_tasks
                .get(&session)
                .is_none_or(|queue| queue.is_empty()),
            "取消后的预备工作不得插入任何传输动作"
        );
        let grant_id = state.drop_jobs.get(&job_id).unwrap().files[0].id;
        let reused =
            state
                .service
                .begin_drop_send(session, grant_id, MountId::try_from(mount).unwrap());
        assert!(
            matches!(reused, Err(TransferError::AccessDenied { .. })),
            "取消后原一次性授权不得再次启动传输"
        );
    }
}
