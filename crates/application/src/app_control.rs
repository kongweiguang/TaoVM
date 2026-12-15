// @author kongweiguang

//! P19d/P19e：应用启动/复用在 MCP、CLI、工作台与宿主快捷方式之间的共用契约。
//!
//! 为什么需要这个模块：P17b/P18 的打开计划由 [`crate::apps::AppsService`] 决定，
//! 但“宿主窗口已经出现”是 GPUI 主线程的事实，不能由后台适配器或控制通道推断。
//! 控制通道里的 `app_launch`/`app_attach`/`window_focus` 因此必须先产生一条有界、
//! 可过期、可去重的**宿主窗口请求**，由工作台在主线程消费后回报结果；控制通道只能
//! 按回报区分“已受理 / 已展示 / 已聚焦”。没有回报时一律停在“已受理”，绝不把
//! “已请求”写成“已展示”。
//!
//! P19e 修订（独立审查发现的两个缺陷）：
//!
//! 1. **权威窗口身份在交接时获取，不读视图缓存。** 请求在入队时携带打开计划刚
//!    绑定的窗口身份（bundle、标题、角色、尺寸），管理器在“正式交接”
//!    （[`AppWindowRequest`] 被工作台取走）时再次用**当前服务快照**核对会话代次
//!    与窗口记录，并用快照里的身份覆盖请求里的身份。视图因此不需要面板缓存，
//!    也不会因为缓存里没有新窗口而永久无法呈现。
//! 2. **共享请求按等待者计数。** 同一窗口的请求会被去重成同一条记录；某个调用方
//!    取消只移除自己的等待，仍有其他等待者时请求保留。只有最后一位等待者取消、
//!    或用户接管/全部撤销时，才撤回/停止尚未执行的请求。
//!
//! 边界：
//!
//! * 请求只携带机器、代次、窗口身份和请求者标签，不含宿主路径、可执行文件、参数或
//!   命令；工作台无法把一条请求变成任意启动。
//! * 受信请求可以为**未选中**的虚拟机建独立窗口；这不改变工作台的机器选择，也不
//!   主动切换焦点——只有显式 `window_focus` 才把窗口置前。
//! * 请求有生存期。工作台没在时限内处理（例如只有无界面 host 在运行）时记录过期，
//!   不会在很久之后突然弹窗；取走后未回报的记录同样有截止时间，不会永久停在
//!   “排队中”。
//! * 结果只来自工作台的回报；控制通道不得自行构造 `Presented`/`Focused`。

use crate::apps::{
    AppsOpenResult, AppsOpenStep, AppsSnapshot, AppsWindowInfo, AppsWindowKey, BundleId, OpenMode,
    Size, StreamId, WindowRole,
};
use crate::cancel::CancelToken;
use crate::error::{ServiceError, ServiceErrorCode};
use taovm_domain::MachineId;

/// 同时等待工作台处理的宿主窗口请求上限。
///
/// 与快捷方式交接的队列同理：正常只会有一两条请求（同一应用重复点击会被去重），
/// 有上限把“同用户进程反复请求”从内存无界增长变成一条可拒绝的稳定错误。
pub const MAX_HOST_WINDOW_REQUESTS: usize = 8;

/// 保留的请求记录条数。`window_list` 只能看到最近的展示/聚焦结果，历史记录
/// 不承担审计职责（审计看控制台与日志）。
pub const MAX_HOST_WINDOW_RECORDS: usize = 32;

/// 一条请求在工作台出现前的最长等待时间。
///
/// 工作台由管理器的唤醒事件驱动，正常会在几十毫秒内取走；2.5 秒足够覆盖一次
/// 窗口创建与唤醒延迟。超过它仍没有回报时，调用方得到“已受理”，而不是被一条
/// 可能永远不来的结果拖住。
pub const DEFAULT_HOST_WAIT_MILLIS: u64 = 2_500;

/// 调用方能指定的等待上限。再长也换不来更多事实，只会占住控制连接。
pub const MAX_HOST_WAIT_MILLIS: u64 = 10_000;

/// 请求在队列里的生存期。
///
/// 为什么不是无限期：只有无界面管理器在运行时，请求永远不会被消费。30 秒后记为
/// 过期，用户切回工作台不会再看到一条几分钟前的“打开应用”突然生效。
pub const HOST_WINDOW_TTL_MILLIS: u64 = 30_000;

/// 工作台取走请求后必须回报结果的期限。
///
/// 取走是“开始执行”，不是“已经执行”。如果窗口关闭、实体被回收或回报路径卡住，
/// 记录必须在有限时间内结算为过期，否则 `window_list` 会显示一个永远排队、
/// `expires_in_ms=0` 的假状态。
pub const HOST_WINDOW_REPORT_TTL_MILLIS: u64 = 30_000;

/// 工作台列表/状态暂时读不到时的有限重试次数。
///
/// 为什么不是无限重试：交接时读不到机器列表或快照通常是一次短暂的仓储/锁冲突。
/// 有限次重试能把“偶发失败”救回来；若一直读不到，就必须明确结束（`failed`），
/// 而不是把请求永久留在队列里等一个不会到来的唤醒。
pub const MAX_HOST_WINDOW_RETRIES: u8 = 3;

/// 每次有限重试前的等待（毫秒）。
///
/// 三次等待合计 1.45 秒，既能让一次默认 2.5 秒的 `app_launch` 等到明确结论，
/// 又不会把控制连接长时间占着；超过三次后请求结算为失败。
pub const HOST_WINDOW_RETRY_DELAYS_MILLIS: [u64; 3] = [150, 400, 900];

/// 一次工作台拉取的结果。
///
/// `retry_in_millis` 只在“还有请求因暂时读不到状态而留在队列里”时出现。它是一次
/// 有上限的补偿：工作台按该延迟只安排一次重拉，不建立周期定时器；重试用尽后管理器
/// 会把请求结算为失败，不会永久滞留。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostWindowPull {
    pub requests: Vec<AppWindowRequest>,
    pub retry_in_millis: Option<u64>,
}

impl HostWindowPull {
    /// 没有可交付请求，也没有待重试请求。
    pub const fn empty() -> Self {
        Self {
            requests: Vec::new(),
            retry_in_millis: None,
        }
    }
}

/// 工作台需要执行的动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppWindowRequestKind {
    /// 确保宿主窗口存在，但**不主动抢焦点**：已存在就保持原状，不存在就创建；
    /// 只有显式的 `Focus` 请求才把窗口置前。
    Ensure,
    /// 显式聚焦：只置前已经存在的宿主窗口；不存在时不创建，避免 `window_focus`
    /// 变成启动或隐式建窗。
    Focus,
}

impl AppWindowRequestKind {
    /// 稳定文本，控制应答与日志共用。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ensure => "ensure",
            Self::Focus => "focus",
        }
    }
}

/// 一次打开/命中在交接时必须携带的权威窗口身份。
///
/// 为什么把身份放进请求而不是让视图查缓存：控制请求产生的新窗口键在任何面板
/// 缓存里都还不存在，视图若以缓存为准就会永久拒绝呈现。身份来自
/// `AppsService::snapshot`（绑定后的会话记录），管理器在交接时再用同一来源核对
/// 并把最新值覆盖进请求，因此视图用的是管理器在交接点确认过的事实。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppWindowIdentity {
    pub key: AppsWindowKey,
    /// 该宿主代理窗口绑定的来宾 stream 实例；同一会话内同键重开后旧窗口的
    /// 延迟关闭必须凭它识别新实例，不能误关新代理。
    pub stream_id: StreamId,
    /// 来宾窗口拥有者进程号；与 key/bundle 共同防止旧宿主窗口被贴到复用窗口号上。
    pub owner_pid: u32,
    pub bundle_id: BundleId,
    pub display_name: Option<String>,
    pub role: WindowRole,
    /// 会话记录里的有效尺寸；首帧前可能为空，由代理窗口稍后再同步。
    pub size: Option<Size>,
}

impl AppWindowIdentity {
    /// 从一条已绑定的窗口记录构造身份。调用方必须在打开/附着成功后读取快照，
    /// 这样键与 bundle 才属于同一个会话记录。
    pub fn from_window_info(info: &AppsWindowInfo) -> Self {
        Self {
            key: info.key,
            stream_id: info.stream_id,
            owner_pid: info.owner_pid,
            bundle_id: info.bundle_id.clone(),
            display_name: info.display_name.clone(),
            role: info.role,
            size: info.size,
        }
    }
}

/// 控制通道能给出的成功状态。
///
/// `Accepted` 表示请求已被受理但宿主窗口未得到工作台确认；它不是“已展示”的同义词。
/// 快速启动（只在来宾桌面激活）也使用 `Accepted`，此时本来就没有宿主窗口，
/// 调用方应从 `step` 与 `presentation` 区分“不需要展示”与“等待展示”。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppControlStatus {
    Accepted,
    Presented,
    Focused,
}

impl AppControlStatus {
    /// 稳定文本；MCP 工具结果与 CLI 都直接使用。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Presented => "presented",
            Self::Focused => "focused",
        }
    }

    /// 用户可读的标签。失败不在这里：失败走结构化错误，不能伪装成一种状态。
    ///
    /// `Accepted` 不附加“工作台尚未确认”一类解释：一是快速启动本来就不需要宿主窗口，
    /// 二是同一句解释会让“不需展示”看起来像“展示失败”。具体事实由 `step` 与
    /// `presentation` 分开表达。
    ///
    /// `Presented` 只说明宿主窗口存在（可能在后台）；`Focused` 只由显式
    /// `window_focus` 产生。`app_launch`/`app_attach` 不会报告 `Focused`。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Accepted => "已受理",
            Self::Presented => "已展示",
            Self::Focused => "已聚焦",
        }
    }
}

/// 打开计划的可稳定输出的名字。它来自 [`AppsOpenStep`]，但控制应答需要字符串，
/// 调用方也要能按“是否复用了已有窗口”分支。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppOpenStepKind {
    FocusProxy,
    AttachExisting,
    LaunchInGuest,
    ActivateInGuest,
}

impl AppOpenStepKind {
    /// 从一次真实打开结果推导，不额外保存计划状态。
    pub fn from_result(result: &AppsOpenResult) -> Self {
        match &result.step {
            AppsOpenStep::Focus { .. } => Self::FocusProxy,
            AppsOpenStep::Attach { launched: true, .. } => Self::LaunchInGuest,
            AppsOpenStep::Attach {
                launched: false, ..
            } => Self::AttachExisting,
            AppsOpenStep::Activated { .. } => Self::ActivateInGuest,
        }
    }

    /// 稳定文本；改名等同破坏调用方的分支逻辑。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FocusProxy => "focus_open_proxy",
            Self::AttachExisting => "attach_existing",
            Self::LaunchInGuest => "launch_in_guest",
            Self::ActivateInGuest => "activate_in_guest",
        }
    }

    /// 是否复用了已有实例。`launch_in_guest` 是唯一真正启动新进程的分支，用于
    /// 回归断言“重复激活不会再次启动”。
    pub const fn reuses_existing(self) -> bool {
        !matches!(self, Self::LaunchInGuest)
    }
}

/// 一条等待工作台处理的宿主窗口请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppWindowRequest {
    pub id: u64,
    pub machine: MachineId,
    /// 请求时的引擎启动代次；`None` 表示机器当时已关机（只可能来自夹具）。
    pub machine_generation: Option<u64>,
    /// 请求时的助手会话代次。工作台与交接复核都据此拒绝旧会话的窗口。
    pub session_generation: u64,
    pub kind: AppWindowRequestKind,
    /// 入队时的权威身份；交接时由管理器用当前快照覆盖为最新值。
    pub identity: AppWindowIdentity,
    /// 发起请求的已配对客户端名称。只用于界面提示“谁请求打开了这个窗口”，
    /// 不参与授权判断。
    pub requested_by: String,
    /// 发起请求的已配对客户端标识。仅用于“撤销单个客户端时只停它自己的未执行
    /// 请求”；共享请求只要还有其他客户端在等就不能被它撤掉。
    pub client_id: String,
    /// 墙钟毫秒。到期后工作台不得再消费它。
    pub expires_at_millis: u64,
}

impl AppWindowRequest {
    /// 目标窗口键。键只属于这个请求的身份，不再单独存一份。
    pub const fn key(&self) -> AppsWindowKey {
        self.identity.key
    }

    /// 是否已过期。使用墙钟是因为该值也要出现在控制应答里；跨系统时钟调整的
    /// 误差只会让请求早/晚几十毫秒消失，不会造成越权。
    pub const fn is_expired(&self, now_millis: u64) -> bool {
        now_millis >= self.expires_at_millis
    }

    /// 距离过期的剩余毫秒。
    pub const fn remaining_millis(&self, now_millis: u64) -> u64 {
        self.expires_at_millis.saturating_sub(now_millis)
    }
}

/// 工作台对一条请求的回报。`Failed` 只说明宿主窗口没能出现或聚焦，不代表来宾
/// 应用没有启动——这两种事实必须由控制应答分开表达。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppWindowOutcome {
    Presented,
    Focused,
    Failed { reason: String },
}

impl AppWindowOutcome {
    /// 构造一条有界失败原因（工作台文本可能来自平台错误）。
    pub fn failed(reason: impl Into<String>) -> Self {
        let mut reason = reason.into();
        reason = reason
            .chars()
            .map(|character| {
                if character.is_control() {
                    ' '
                } else {
                    character
                }
            })
            .take(200)
            .collect();
        Self::Failed { reason }
    }

    /// 记录状态。
    pub const fn status(&self) -> AppWindowRecordStatus {
        match self {
            Self::Presented => AppWindowRecordStatus::Presented,
            Self::Focused => AppWindowRecordStatus::Focused,
            Self::Failed { .. } => AppWindowRecordStatus::Failed,
        }
    }
}

/// 一条请求记录的状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppWindowRecordStatus {
    /// 仍排在管理器队列里，可被工作台取走。
    Queued,
    /// 已被工作台取走、尚未回报。它有独立的回报期限，超时会结算为过期。
    Dispatching,
    Presented,
    Focused,
    Failed,
    Expired,
    /// 调用方撤销、或用户接管/全部撤销时停止。
    Cancelled,
}

impl AppWindowRecordStatus {
    /// 稳定文本；`window_list` 的 `presentation.status` 直接使用。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Dispatching => "dispatching",
            Self::Presented => "presented",
            Self::Focused => "focused",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    /// 是否已经结束。`Queued` 与 `Dispatching` 是仅有的两个还会变化的非终态。
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Queued | Self::Dispatching)
    }
}

/// 一条请求的记录，供 `window_list` 与界面显示。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppWindowRecord {
    pub id: u64,
    pub machine: MachineId,
    pub machine_generation: Option<u64>,
    pub session_generation: u64,
    pub key: AppsWindowKey,
    pub kind: AppWindowRequestKind,
    pub status: AppWindowRecordStatus,
    pub requested_by: String,
    /// 发起请求的客户端标识，只用于按客户端停止；控制应答不输出它。
    pub client_id: String,
    pub expires_at_millis: u64,
    /// 失败原因或“未处理”的说明；成功时通常为空。
    pub detail: Option<String>,
}

impl AppWindowRecord {
    /// 控制应答里的展示视图。
    pub fn view(&self, now_millis: u64) -> AppWindowRequestView {
        AppWindowRequestView {
            id: self.id,
            kind: self.kind,
            status: self.status,
            requested_by: self.requested_by.clone(),
            expires_in_millis: self.expires_at_millis.saturating_sub(now_millis),
            detail: self.detail.clone(),
        }
    }
}

/// 请求的只读视图，随控制应答返回。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppWindowRequestView {
    pub id: u64,
    pub kind: AppWindowRequestKind,
    pub status: AppWindowRecordStatus,
    pub requested_by: String,
    pub expires_in_millis: u64,
    pub detail: Option<String>,
}

impl AppWindowRequestView {
    /// 该请求是否已经得到工作台确认。
    pub const fn is_confirmed(&self) -> bool {
        matches!(
            self.status,
            AppWindowRecordStatus::Presented | AppWindowRecordStatus::Focused
        )
    }
}

/// 工作台对真实宿主窗口状态的一次观察回报。
///
/// 与 [`AppWindowRequest`] 不同：本地磁贴、快捷方式确认与适配器新发现的对话框
/// 没有控制请求号，仍必须在 GPUI 主线程确认宿主窗口真的存在或失败后才记录。
/// `machine_generation`/`session_generation` 是观察发生时的会话戳；管理器必须用
/// 当前会话核对，拒绝迟到的旧会话回报，避免把上一代窗口的“已展示”贴到新会话
/// 复用的窗口键上。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostWindowObservation {
    pub machine: MachineId,
    pub machine_generation: Option<u64>,
    pub session_generation: u64,
    pub key: AppsWindowKey,
    pub outcome: AppWindowOutcome,
    /// 若这次真实建窗/置前来自某条宿主窗口请求，则携带请求号。
    ///
    /// 为什么要带：工作台读完请求状态到真正调用 GPUI 建窗之间可能发生接管或
    /// 撤销；不带请求号的旧观察只能在窗口仍属于当前会话时记录，无法判断它是否
    /// 来自已取消的请求。带请求号后，管理器能对已终态（尤其 cancelled/expired）
    /// 的请求拒绝这次观察，工作台据此销毁刚建出的窗口，终态不会被覆盖。
    pub request_id: Option<u64>,
    /// 只用于展示记录里的来源说明，不参与权限判断。
    pub requested_by: String,
}

impl HostWindowObservation {
    /// 构造一次有界来源标签的观察回报。标签只用于解释“谁展示了这个窗口”，
    /// 因此复用与请求相同的单行裁剪，避免平台错误或长文本撑破记录。
    pub fn new(
        machine: MachineId,
        machine_generation: Option<u64>,
        session_generation: u64,
        key: AppsWindowKey,
        outcome: AppWindowOutcome,
        requested_by: &str,
    ) -> Self {
        Self {
            machine,
            machine_generation,
            session_generation,
            key,
            outcome,
            request_id: None,
            requested_by: bounded_requested_by(requested_by),
        }
    }

    /// 绑定到触发这次窗口创建/激活的请求号；仅用于管理器校验请求终态。
    pub const fn with_request_id(mut self, request_id: u64) -> Self {
        self.request_id = Some(request_id);
        self
    }
}

/// 一次应用控制操作的结果。
///
/// `status` 只描述宿主窗口；`launched` 与 `step` 描述来宾侧发生了什么。控制通道
/// 把两者分开输出，避免“窗口没出现”被读成“应用没启动”。
#[derive(Debug, Clone, PartialEq)]
pub struct AppControlOutcome {
    pub status: AppControlStatus,
    pub step: AppOpenStepKind,
    /// 适配器是否真的报告了启动（`OpenOutcome::Launched`）。
    pub launched: bool,
    pub deduplicated: bool,
    pub notice: Option<String>,
    pub window: Option<AppsWindowKey>,
    pub request: Option<AppWindowRequestView>,
    pub snapshot: AppsSnapshot,
}

impl AppControlOutcome {
    /// 由一次打开结果 + 宿主窗口回报构造。`request` 为 `None` 表示这次操作本来
    /// 不需要宿主窗口（快速启动只在来宾桌面里激活）。
    pub fn from_open(
        open: AppsOpenResult,
        status: AppControlStatus,
        request: Option<AppWindowRequestView>,
    ) -> Self {
        let step = AppOpenStepKind::from_result(&open);
        let window = match &open.step {
            AppsOpenStep::Focus { key } | AppsOpenStep::Attach { key, .. } => Some(*key),
            AppsOpenStep::Activated { .. } => None,
        };
        Self {
            status,
            step,
            launched: matches!(open.step, AppsOpenStep::Attach { launched: true, .. }),
            deduplicated: open.deduplicated,
            notice: open.notice.clone(),
            window,
            request,
            snapshot: open.snapshot,
        }
    }

    /// 该结果是否只表示“已受理”。调用方应结合 `request` 判断是“等待展示”还是
    /// “本来就不需要宿主窗口（快速启动）”。
    pub const fn is_pending(&self) -> bool {
        matches!(self.status, AppControlStatus::Accepted)
    }
}

/// 一次“启动或复用应用”请求的全部事实。
///
/// 为什么用结构体而不是六个位置参数：`generation`、`expect_generation` 与
/// `wait_millis` 相邻且都是数字，位置参数很容易把三者写反；结构体让调用点
/// （MCP、CLI、测试）逐字段命名，也把取消令牌与请求放在一起，避免“等了很久
/// 才发现没把令牌传进来”。
#[derive(Clone, Copy)]
pub struct AppOpenCommand<'a> {
    pub machine: MachineId,
    /// 管理器现读的启动代次；`None` 表示机器已关机（仅隔离夹具可离线会话）。
    pub generation: Option<u64>,
    pub bundle: &'a str,
    pub mode: OpenMode,
    /// 调用方声明的代次；`Some` 时必须与 `generation` 一致。
    pub expect_generation: Option<u64>,
    pub wait_millis: u64,
    /// 已配对客户端名称，仅用于界面提示“谁请求打开了窗口”。
    pub requested_by: &'a str,
    /// 已配对客户端标识，仅用于撤销单个客户端时精确停止它自己的请求。
    pub client_id: &'a str,
    pub cancel: &'a CancelToken,
}

impl AppOpenCommand<'_> {
    /// 代次守卫与取消前置检查。两者都必须在触达适配器前完成。
    pub fn check(&self) -> Result<(), ServiceError> {
        check_expected_generation(self.expect_generation, self.generation)?;
        self.cancel.check()
    }
}

/// 一次“附着已运行应用窗口”请求。没有打开方式：附着总是独立窗口。
#[derive(Clone, Copy)]
pub struct AppAttachCommand<'a> {
    pub machine: MachineId,
    pub generation: Option<u64>,
    pub bundle: &'a str,
    pub expect_generation: Option<u64>,
    pub wait_millis: u64,
    pub requested_by: &'a str,
    pub client_id: &'a str,
    pub cancel: &'a CancelToken,
}

impl AppAttachCommand<'_> {
    /// 同 [`AppOpenCommand::check`]。
    pub fn check(&self) -> Result<(), ServiceError> {
        check_expected_generation(self.expect_generation, self.generation)?;
        self.cancel.check()
    }
}

/// 一次“聚焦已有代理窗口”请求。窗口键来自 `window_list`。
#[derive(Clone, Copy)]
pub struct AppWindowFocusCommand<'a> {
    pub machine: MachineId,
    pub generation: Option<u64>,
    pub key: AppsWindowKey,
    pub expect_generation: Option<u64>,
    pub wait_millis: u64,
    pub requested_by: &'a str,
    pub client_id: &'a str,
    pub cancel: &'a CancelToken,
}

impl AppWindowFocusCommand<'_> {
    /// 同 [`AppOpenCommand::check`]。
    pub fn check(&self) -> Result<(), ServiceError> {
        check_expected_generation(self.expect_generation, self.generation)?;
        self.cancel.check()
    }
}

/// 调用方声明的启动代次必须与当前一致。
///
/// 为什么在应用层而不是每个入口各写一遍：MCP、CLI 与工作台共用这条规则，
/// 旧代次的请求一旦被当成当前会话，就会把窗口路由进重启后的来宾。
pub fn check_expected_generation(
    expected: Option<u64>,
    current: Option<u64>,
) -> Result<(), ServiceError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    match current {
        Some(current) if current == expected => Ok(()),
        Some(current) => Err(ServiceError::new(
            ServiceErrorCode::StaleGeneration,
            format!("启动代次已变为 {current}（调用方声明 {expected}）"),
        )
        .with_hint("重新读取 app_list 或 window_list，用新的代次重试")
        .retryable(true)),
        None => Err(ServiceError::new(
            ServiceErrorCode::StaleGeneration,
            "虚拟机当前没有运行会话，调用方声明的启动代次已失效",
        )
        .with_hint("先启动虚拟机；关机后重开会产生新的启动代次")
        .retryable(true)),
    }
}

/// 把调用方给出的等待毫秒收敛到文档上限。`None` 使用默认值。
pub const fn clamp_wait_millis(requested: Option<u64>) -> u64 {
    match requested {
        Some(value) if value > MAX_HOST_WAIT_MILLIS => MAX_HOST_WAIT_MILLIS,
        Some(value) => value,
        None => DEFAULT_HOST_WAIT_MILLIS,
    }
}

/// 请求者标签只用于界面提示，必须是一行有界文本。
pub fn bounded_requested_by(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(96)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "已配对客户端".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// 把一个已失效的窗口键转换成结构化拒绝，避免调用方去猜 `window_list`。
pub fn stale_window(key: AppsWindowKey) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::NotFound,
        format!("窗口 {key} 不在当前应用会话中"),
    )
    .with_hint("用 window_list 读取当前窗口键；机器重启或重连后旧键会失效")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 过期边界是闭区间：恰好到期即不可再消费。
    #[test]
    fn expiry_is_inclusive_and_remaining_saturates() {
        let request = AppWindowRequest {
            id: 1,
            machine: MachineId::new_v4(),
            machine_generation: Some(3),
            session_generation: 1,
            kind: AppWindowRequestKind::Ensure,
            identity: AppWindowIdentity {
                key: 9,
                stream_id: StreamId::new(3).unwrap(),
                owner_pid: 4000,
                bundle_id: BundleId::parse("com.apple.Safari").unwrap(),
                display_name: Some("Safari".to_owned()),
                role: WindowRole::Main,
                size: None,
            },
            requested_by: "codex".to_owned(),
            client_id: "client-a".to_owned(),
            expires_at_millis: 1_000,
        };
        assert!(!request.is_expired(999));
        assert!(request.is_expired(1_000));
        assert_eq!(request.remaining_millis(1_200), 0);
        assert_eq!(request.remaining_millis(400), 600);
        assert_eq!(request.key(), 9);
    }

    /// 等待上限不能被单个调用方放大，默认值必须落在上限之内。
    #[test]
    fn wait_is_clamped() {
        assert_eq!(clamp_wait_millis(None), DEFAULT_HOST_WAIT_MILLIS);
        assert_eq!(clamp_wait_millis(Some(1)), 1);
        assert_eq!(clamp_wait_millis(Some(u64::MAX)), MAX_HOST_WAIT_MILLIS);
        // 编译期就能证明的关系，用 const 断言而不是运行期断言。
        const { assert!(DEFAULT_HOST_WAIT_MILLIS <= MAX_HOST_WAIT_MILLIS) };
    }

    /// 代次不匹配（含“已关机”）必须拒绝，且可安全重试。
    #[test]
    fn generation_mismatch_is_refused() {
        assert!(check_expected_generation(None, None).is_ok());
        assert!(check_expected_generation(None, Some(4)).is_ok());
        assert!(check_expected_generation(Some(4), Some(4)).is_ok());
        let stale = check_expected_generation(Some(3), Some(4)).unwrap_err();
        assert_eq!(stale.code(), ServiceErrorCode::StaleGeneration);
        assert!(stale.is_retryable());
        let stopped = check_expected_generation(Some(3), None).unwrap_err();
        assert_eq!(stopped.code(), ServiceErrorCode::StaleGeneration);
    }

    /// 请求者标签必须有界、单行，空值不能变成空白提示。
    #[test]
    fn requester_label_is_bounded() {
        assert_eq!(bounded_requested_by("  "), "已配对客户端");
        assert_eq!(bounded_requested_by("co\nde\x0cx"), "co de x");
        assert_eq!(bounded_requested_by(&"名".repeat(200)).chars().count(), 96);
    }

    /// 本地窗口观察也带同样的有界来源标签；旧会话的拒绝由管理器按会话戳判定，
    /// 结构本身只表达事实，不携带可执行路径或命令。
    #[test]
    fn window_observation_bounds_requester_text() {
        let observation = HostWindowObservation::new(
            MachineId::new_v4(),
            Some(2),
            3,
            9,
            AppWindowOutcome::Presented,
            " 工作台\n",
        );
        assert_eq!(observation.requested_by, "工作台");
        assert_eq!(observation.session_generation, 3);
        assert_eq!(observation.key, 9);
        assert_eq!(observation.outcome, AppWindowOutcome::Presented);
        assert_eq!(observation.request_id, None);
        assert_eq!(observation.with_request_id(77).request_id, Some(77));
    }

    /// 失败原因去控制字符并截断，避免一行平台错误撑破界面。
    #[test]
    fn failure_reason_is_one_bounded_line() {
        let outcome = AppWindowOutcome::failed(format!("a\nb\t{}", "x".repeat(400)));
        match outcome {
            AppWindowOutcome::Failed { reason } => {
                assert!(!reason.contains('\n'));
                assert_eq!(reason.chars().count(), 200);
                assert!(reason.starts_with("a b "));
            }
            other => panic!("expected failure, got {other:?}"),
        }
    }

    /// 打开计划的名字与“是否复用”必须自洽：只有真正启动的分支不复用。
    #[test]
    fn plan_names_match_reuse_rule() {
        assert!(AppOpenStepKind::FocusProxy.reuses_existing());
        assert!(AppOpenStepKind::AttachExisting.reuses_existing());
        assert!(AppOpenStepKind::ActivateInGuest.reuses_existing());
        assert!(!AppOpenStepKind::LaunchInGuest.reuses_existing());
    }

    /// 只有排队与取走两个状态会继续变化；终态不能被晚到的回报改写。
    #[test]
    fn record_status_finality_is_explicit() {
        assert!(!AppWindowRecordStatus::Queued.is_final());
        assert!(!AppWindowRecordStatus::Dispatching.is_final());
        for status in [
            AppWindowRecordStatus::Presented,
            AppWindowRecordStatus::Focused,
            AppWindowRecordStatus::Failed,
            AppWindowRecordStatus::Expired,
            AppWindowRecordStatus::Cancelled,
        ] {
            assert!(status.is_final(), "{status:?}");
        }
    }
}
