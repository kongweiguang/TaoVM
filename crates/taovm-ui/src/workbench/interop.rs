// @author kongweiguang

//! 互通页的视图状态与动作（P12c）。
//!
//! 这一层只做三件事：把应用快照放进取景器、把用户点击转成真实用例调用、
//! 把协议码/关闭原因翻成稳定中文。它不判断"能不能配对"——那由应用层根据
//! 真实运行会话与运行秘密决定；界面不提供绕过入口。
//!
//! 安全约束：
//! - 一次性配对码只保存在这个视图状态里，页面离开或窗口取消即丢弃；不写文件、
//!   不进日志、不复制到系统剪贴板。
//! - 撤销与停止通道都需要显式确认；确认面板内联在本页，不弹独立窗口。
//! - 任何失败都保留 wire code 与 hint，不折叠成"操作失败"。

use ::gpui::{AppContext as _, Context, Window};
use std::time::{Duration, Instant};
use taovm_application::{
    GuestBlockerCode, GuestChannelStatus, GuestInteropSnapshot, GuestPairingCode,
    GuestPairingWindow, GuestRefreshRequest, GuestRevokeOutcome,
};
use taovm_domain::{LifecycleState, Machine, MachineId, Timestamp};

use super::overview::now;
use super::{BusyKind, MachineFingerprint, ToastKind, Workbench};
use crate::error::UiError;

/// 需要用户确认的破坏性动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum InteropConfirm {
    /// 撤销某个来宾指纹。
    Revoke {
        /// 完整指纹（64 位十六进制）。
        fingerprint: String,
        /// 展示用的短指纹。
        short: String,
    },
    /// 停止通道（关闭监听与会话，不删除身份）。
    StopChannel,
    /// 重置本机通道身份与全部配对记录。
    ResetIdentity,
    /// 重置本机固定回环端口（不删除身份与配对）。
    ResetPort,
}

/// 互通页的取景器状态。
#[derive(Default)]
pub(super) struct InteropPanel {
    machine: Option<MachineId>,
    snapshot: Option<GuestInteropSnapshot>,
    /// 此快照与读取时的列表记录有差异，保留到该记录追上后端。
    snapshot_waiting_on_list: Option<MachineFingerprint>,
    code: Option<GuestPairingCode>,
    /// 配对码所属的运行代次。焦点刷新丢弃快照时仍须保留这份绑定。
    code_run_generation: Option<u64>,
    /// 当前配对码的到期时刻；界面用它判断是否已过期，而不是永远显示
    /// 申请时的倒计时。
    code_expires_at: Option<Timestamp>,
    loading: bool,
    /// A focus/clipboard revalidation requested while the last snapshot stays
    /// visible. This is deliberately separate from authorization invalidation.
    refresh_requested: bool,
    /// The expired request for which the one-shot revalidation was already
    /// started. An unchanged expired snapshot must not cause a render/fetch loop.
    expired_refresh: Option<(String, Timestamp)>,
    generation: u64,
    error: Option<UiError>,
    confirm: Option<InteropConfirm>,
    /// 进入本页后是否还允许自动尝试一次监听恢复；失败后交给用户显式重试。
    auto_reconnect: bool,
    /// 本页是否已经安排过一次延迟重读（用于捕捉页面打开后才到的续接请求）。
    delayed_refresh: bool,
    /// 连续待批轮询的起始时间；从第一次观察到待批请求算起，跨快照重读
    /// 与请求替换保持，直到待批消失或切换机器。
    pending_poll_started: Option<Instant>,
    /// 待批轮询的代数：切换机器或待批消失时递增，使旧定时循环退出。
    pending_poll_epoch: u64,
    /// 是否已有待批轮询循环在运行，避免每次重读都叠加一个新循环。
    pending_ticker_running: bool,
    /// 接入信息卡中的低频技术字段（完整指纹、宿主通道 UUID 等）是否展开。
    /// 只影响当前页渲染，不持久化；切换机器时收起，避免把诊断字段当常态。
    access_details_open: bool,
    /// 已勾选“知晓本次续接包含命令执行能力与风险”的请求标识。
    /// 只对当前请求有效；请求替换或消失时清除，避免把旧确认复用到新请求。
    exec_risk_ack: Option<String>,
}

impl InteropPanel {
    /// 切换选中机器时丢弃上一台的结果；配对码绝不能跨机器保留。
    pub(super) fn select_machine(&mut self, id: MachineId) {
        if self.machine == Some(id) {
            return;
        }
        self.machine = Some(id);
        self.invalidate_stale();
        self.error = None;
        self.confirm = None;
        self.loading = false;
        // 每次进入/切换机器允许**一次**自动恢复监听与一次延迟重读；
        // 避免端口冲突时每帧都发起失败动作。
        self.auto_reconnect = true;
        self.delayed_refresh = false;
        // 切换机器重置待批轮询预算并使旧循环失效。
        self.pending_poll_started = None;
        self.pending_poll_epoch = self.pending_poll_epoch.wrapping_add(1);
        self.pending_ticker_running = false;
        self.access_details_open = false;
        self.exec_risk_ack = None;
        // 代数递增，使上一台机器仍在飞行中的响应作废；只重置状态而不递增
        // 会把旧机器的事实写进新机器的页面。
        self.generation = self.generation.wrapping_add(1);
    }

    /// 开始一次读取/动作并返回代数。
    fn begin(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.loading = true;
        self.error = None;
        self.generation
    }

    /// 代数仍然匹配时才接受结果，避免旧选择的结果覆盖当前页。
    fn accepts(&self, generation: u64) -> bool {
        self.generation == generation
    }

    /// 当前续接请求是否已满足命令能力风险确认。
    ///
    /// 未协商 `guest_exec` 的请求不需要额外勾选；已协商时必须精确匹配当前请求
    /// 标识，防止旧请求的勾选被用于新请求（即使界面按钮被绕过，批准入口也会拒绝）。
    pub(super) fn refresh_exec_acknowledged(&self, request: &GuestRefreshRequest) -> bool {
        !refresh_exec_disclosure(request).negotiated
            || self.exec_risk_ack.as_deref() == Some(request.request_id.as_str())
    }

    /// 按请求代数接收结果，并用快照复核配对码的运行绑定、授权和窗口状态。
    fn apply(
        &mut self,
        generation: u64,
        result: Result<GuestInteropSnapshot, UiError>,
        code: Option<GuestPairingCode>,
    ) -> bool {
        if !self.accepts(generation) {
            return false;
        }
        self.loading = false;
        match result {
            Ok(snapshot) => {
                let window_open = snapshot.channel.pairing.is_some();
                let authorized = snapshot.can_begin_pairing;
                let run_generation = snapshot.channel.run_generation;
                let code_run_changed = self
                    .code_run_generation
                    .is_some_and(|bound_run| Some(bound_run) != run_generation);
                if code_run_changed || !authorized || !window_open {
                    self.clear_code();
                }
                self.snapshot = Some(snapshot);
                self.snapshot_waiting_on_list = None;
                // 命令能力确认只绑定当前待批请求：请求消失/替换时清除；同一请求
                // 周期重读保持已勾选状态，否则界面每 2 秒轮询会把用户勾选抹掉。
                let current_pending = self
                    .snapshot
                    .as_ref()
                    .and_then(|current| current.channel.pending_refresh.as_ref())
                    .map(|request| (request.request_id.clone(), request.expires_at));
                let current_pending_id = current_pending
                    .as_ref()
                    .map(|(request_id, _)| request_id.clone());
                if self.exec_risk_ack.as_deref() != current_pending_id.as_deref() {
                    self.exec_risk_ack = None;
                }
                if self.expired_refresh.is_some()
                    && self.expired_refresh.as_ref() != current_pending.as_ref()
                {
                    self.expired_refresh = None;
                }
                // 待批轮询预算：开始看到待批时起算；待批一旦消失就清理并
                // 让旧循环退出（新请求重新起算）。同一待批期间无论重读多少次
                // 快照都不重置起点，保证连续轮询有 15 分钟硬上界。
                let has_pending = self
                    .snapshot
                    .as_ref()
                    .is_some_and(|current| current.channel.pending_refresh.is_some());
                if has_pending {
                    if self.pending_poll_started.is_none() {
                        self.pending_poll_started = Some(Instant::now());
                    }
                } else if self.pending_poll_started.take().is_some() {
                    self.pending_poll_epoch = self.pending_poll_epoch.wrapping_add(1);
                }
                // 新码随本次快照绑定。普通刷新保留原到期时刻。
                if authorized
                    && window_open
                    && let Some(code) = code
                {
                    self.code_expires_at =
                        Some(now().saturating_add_millis(code.expires_in_ms as i64));
                    self.code_run_generation = run_generation;
                    self.code = Some(code);
                }
                true
            }
            Err(error) => {
                // Do not turn a failed background revalidation into a render
                // loop. A newer explicit/focus action can request another read.
                self.refresh_requested = false;
                self.error = Some(error);
                false
            }
        }
    }

    /// 接收权威快照。列表记录在读取期间保持不变时，差异应交给列表同步处理。
    fn apply_snapshot_read(
        &mut self,
        generation: u64,
        result: Result<GuestInteropSnapshot, UiError>,
        cache_at_request: Option<MachineFingerprint>,
        machine: Option<&Machine>,
    ) -> bool {
        if !self.apply(generation, result, None) {
            return false;
        }
        let Some((machine, snapshot)) = machine.zip(self.snapshot.as_ref()) else {
            return false;
        };
        let fingerprint = MachineFingerprint::from(machine);
        if cache_at_request != Some(fingerprint) || snapshot.machine_id != machine.id() {
            return false;
        }
        let run_generation = current_generation(machine);
        let differs = snapshot_is_stale(
            snapshot,
            machine.state(),
            machine.spec().guest_tools,
            run_generation,
        ) || (snapshot.observation_confirmed
            && snapshot.channel.run_generation.is_some()
            && run_generation.is_none());
        if differs {
            self.snapshot_waiting_on_list = Some(fingerprint);
        }
        differs
    }

    /// 丢弃一次性配对码时同时清除代次绑定和到期时刻。
    fn clear_code(&mut self) {
        self.code = None;
        self.code_run_generation = None;
        self.code_expires_at = None;
    }

    /// 列表记录推进后重新校验生命周期、Tools 和代次。快照已经核对过的
    /// 旧列表记录只等列表同步；请求到期由下面的单次重验证路径处理，
    /// 不能在这里反复触发破坏性失效。
    pub(super) fn needs_refresh(&self, machine: &Machine) -> bool {
        let Some(snapshot) = self.snapshot.as_ref() else {
            return false;
        };
        let waiting_on_list =
            self.snapshot_waiting_on_list == Some(MachineFingerprint::from(machine));
        if !waiting_on_list
            && snapshot_is_stale(
                snapshot,
                machine.state(),
                machine.spec().guest_tools,
                current_generation(machine),
            )
        {
            return true;
        }
        false
    }

    /// Mark one expired pending request for stale-while-revalidate. The request
    /// identity and deadline are remembered so an unchanged expired response is
    /// settled instead of being fetched again on every rendered frame.
    fn mark_expired_refresh(&mut self) -> bool {
        let Some(key) = self
            .snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.channel.pending_refresh.as_ref())
            .filter(|request| request.expires_at <= now())
            .map(|request| (request.request_id.clone(), request.expires_at))
        else {
            return false;
        };
        if self.expired_refresh.as_ref() == Some(&key) {
            return false;
        }
        self.expired_refresh = Some(key);
        self.mark_snapshot_stale();
        true
    }

    /// 面板是否达到待批自动轮询的 15 分钟硬上界。
    fn pending_poll_exhausted(&self) -> bool {
        pending_poll_exhausted(self.pending_poll_started, Instant::now())
    }

    /// Authorization/lifecycle invalidation is intentionally destructive:
    /// credentials and pairing codes must not remain visible while a new
    /// authority is being established. Late responses are generation-fenced.
    pub(super) fn invalidate_stale(&mut self) {
        self.snapshot = None;
        self.snapshot_waiting_on_list = None;
        self.refresh_requested = false;
        self.expired_refresh = None;
        self.clear_code();
        // A confirmation or risk acknowledgement belongs to the old authority
        // too. Do not leave a destructive button or an approval acknowledgement
        // armed while a new lifecycle/run is being established.
        self.confirm = None;
        self.exec_risk_ack = None;
        self.pending_poll_started = None;
        self.pending_poll_epoch = self.pending_poll_epoch.wrapping_add(1);
        self.pending_ticker_running = false;
        self.access_details_open = false;
        self.loading = false;
        self.error = None;
        self.generation = self.generation.wrapping_add(1);
    }

    /// 失去授权后立即丢弃配对码和旧授权状态。
    ///
    /// 虚拟机停止或 Tools 被关闭时，配对窗口已经不可能完成：继续显示倒计时
    /// 等于宣称一个仍然有效的授权。这里不等适配器超时，也不要求用户刷新。
    /// 刚读到的、与当前停止状态一致的快照只是展示事实，必须保留，否则每一帧
    /// 都会清空它并重新发起读取。返回是否真的失效了旧状态，供调用方决定是否重绘。
    pub(super) fn drop_code_without_authority(&mut self, machine: &Machine) -> bool {
        if pairing_authorized(machine.state(), machine.spec().guest_tools) {
            // 已确认的凭据消失会由刷新后的快照（can_begin_pairing=false）
            // 处理；这里只看不需要远端事实的两个开关。
            return false;
        }
        let has_live_credentials = self.code.is_some()
            || self.confirm.is_some()
            || self.exec_risk_ack.is_some()
            || self.pending_poll_started.is_some();
        let has_stale_snapshot = self.snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.lifecycle != machine.state()
                || snapshot.channel.listening
                || snapshot.can_begin_pairing
        });
        let should_invalidate = has_live_credentials || has_stale_snapshot;
        if should_invalidate {
            self.invalidate_stale();
        }
        should_invalidate
    }

    /// Temporary focus refresh uses stale-while-revalidate: retain the last
    /// display snapshot and its run-bound code while the replacement is read.
    /// This is not an authorization revocation and must not blank the page.
    pub(super) fn mark_snapshot_stale(&mut self) {
        self.snapshot_waiting_on_list = None;
        self.refresh_requested = true;
    }

    /// Begin an explicit stale-while-revalidate refresh without discarding the
    /// last Ready snapshot. Authorization changes must use invalidate_stale.
    pub(super) fn begin_refresh(&mut self) {
        self.mark_snapshot_stale();
    }

    /// Whether a temporary revalidation is waiting to be started.
    pub(super) fn refresh_requested(&self) -> bool {
        self.refresh_requested
    }

    /// 当前配对码状态：未生成 / 仍有效（剩余秒数）/ 已过期。
    fn code_state(&self) -> PairingCodeState<'_> {
        let Some(code) = self.code.as_ref() else {
            return PairingCodeState::None;
        };
        let Some(expires_at) = self.code_expires_at else {
            return PairingCodeState::Expired;
        };
        let remaining = expires_at.millis() - now().millis();
        if remaining <= 0 {
            PairingCodeState::Expired
        } else {
            PairingCodeState::Active {
                code,
                seconds_left: (remaining as u64).div_ceil(1000),
            }
        }
    }
}

/// 快照是否已经不对应当前机器。
///
/// - 生命周期不同：停止/重启后旧 listening/session 不成立；
/// - Tools 开关不同：适配器不感知配置，只能由阻断项反推（应用层在关闭时
///   必定给出 `guest_tools_disabled`）；
/// - 运行代次不同：只有快照真的绑定过一次运行（`run_generation` 有值）且当前
///   会话已确认（代次有值）时才比较。任一侧缺值都说明“无法判定绑定变了”
///   （通道未启动、会话未确认），此时不刷新，也不会造成反复请求。
fn snapshot_is_stale(
    snapshot: &GuestInteropSnapshot,
    lifecycle: LifecycleState,
    guest_tools: bool,
    current_generation: Option<u64>,
) -> bool {
    if snapshot.lifecycle != lifecycle {
        return true;
    }
    let snapshot_tools_disabled = snapshot
        .blockers
        .iter()
        .any(|blocker| blocker.code == GuestBlockerCode::GuestToolsDisabled);
    if snapshot_tools_disabled == guest_tools {
        return true;
    }
    snapshot
        .channel
        .run_generation
        .zip(current_generation)
        .is_some_and(|(recorded, current)| recorded != current)
}

/// 当前机器经引擎确认的运行代次；未运行或会话未确认时为 `None`。
///
/// 未确认的会话不能作为配对依据，它的代次也不应触发刷新报错。
fn current_generation(machine: &Machine) -> Option<u64> {
    if !matches!(
        machine.state(),
        LifecycleState::Running | LifecycleState::Paused
    ) {
        return None;
    }
    machine
        .session()
        .filter(|session| session.is_verified())
        .map(|session| session.generation())
}

/// 配对码是否还有效：虚拟机仍在运行/暂停，且 Tools 未被配置关闭。
///
/// 单独成函数是为了让“失去授权”这条规则能被直接测试，而不需要构造一台
/// 完整可运行的虚拟机（后者依赖引擎事实，与这条开关无关）。
fn pairing_authorized(lifecycle: LifecycleState, guest_tools: bool) -> bool {
    guest_tools && matches!(lifecycle, LifecycleState::Running | LifecycleState::Paused)
}

/// 配对码的展示状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PairingCodeState<'a> {
    /// 还没有生成。
    None,
    /// 仍然有效，附带剩余秒数。
    Active {
        /// 配对码。
        code: &'a GuestPairingCode,
        /// 渲染时计算的剩余秒数。
        seconds_left: u64,
    },
    /// 已过期；不应再显示配对码本体。
    Expired,
}

/// 通道状态标题：只用真实状态，不把"未启动"说成"等待连接"。
pub(super) fn channel_state_label(channel: &GuestChannelStatus) -> &'static str {
    if let Some(_error) = &channel.listener_error {
        return "监听失败";
    }
    if channel.listening {
        if channel
            .session
            .as_ref()
            .is_some_and(|session| session.is_open())
        {
            return "已连接";
        }
        return "等待来宾连接";
    }
    "未启动"
}

/// 非运行状态下的一句话提示：先启动/安装，或先等待状态稳定。
///
/// 为什么按生命周期分开：`Starting`/`Stopping`/`Unknown` 不是“已关机”，
/// 一律让用户去启动会给出错误动作；只有停机、崩溃与未知才需要确认后启动。
pub(super) fn not_running_hint(lifecycle: LifecycleState) -> &'static str {
    match lifecycle {
        LifecycleState::Starting
        | LifecycleState::Pausing
        | LifecycleState::Resuming
        | LifecycleState::Stopping => "等待虚拟机进入稳定的运行状态后再配对。",
        LifecycleState::Unknown => "先在概览页确认虚拟机状态；确认运行后再配对。",
        _ => "先启动虚拟机；首次使用还需要在来宾中安装并配对 TaoVM Tools。",
    }
}

/// 运行中但还没有连接时的说明；与“能力未接入/未验证”区分。
pub(super) fn not_connected_hint() -> &'static str {
    "尚未连接。完成配对后，这里显示当前连接与协商能力。"
}

/// 可通过“重置通道端口”恢复的稳定错误码。
///
/// 只认端口相关原因：监听权限失败、其它进程占用、端口记录损坏或与已配置
/// 转发冲突。它们代表真实通道故障，界面据此才显出手抄端点与端口恢复入口，
/// 不把普通网络/授权错误误当成端口异常。
pub(super) fn recoverable_port_error_code(code: &str) -> bool {
    matches!(
        code,
        "listener_port_in_use"
            | "listener_port_corrupt"
            | "listener_port_conflicts_with_forward"
            | "listener_bind_failed"
    )
}

/// 是否显示“维护”动作（重置端口 / 重置身份）。
///
/// 保留离线恢复入口：只要确实有持久状态（端口、宿主身份、配对记录）或可恢复
/// 端口异常就显示；从未配置过的关机机器不摆无用按钮。
pub(super) fn show_maintenance_actions(
    snapshot: &GuestInteropSnapshot,
    port_anomaly: bool,
) -> bool {
    let channel = &snapshot.channel;
    !channel.listening
        && (port_anomaly
            || channel.listener_error.is_some()
            || channel.listener_port.is_some()
            || channel.host_uuid.is_some()
            || !channel.paired_guests.is_empty())
}

/// 文本同步 blocker → 中文说明；未知码原样显示，不猜测。
pub(super) fn text_blocker_label(code: &str) -> String {
    match code {
        "not_running" => "虚拟机未运行".to_owned(),
        "not_bound" => "配对并连接后可用".to_owned(),
        "capability_missing" => "双方没有协商文本剪贴板能力".to_owned(),
        "permission_required" => "系统剪贴板权限或图形会话未就绪".to_owned(),
        "busy" => "系统剪贴板正被其他程序占用；稍后重试".to_owned(),
        "adapter_unavailable" => "当前平台没有可用的文本剪贴板适配器".to_owned(),
        "locked" => "系统已锁屏，或无法确认会话状态".to_owned(),
        "unfocused" => "主窗口未聚焦（锁屏也会触发）".to_owned(),
        "suspended" => "虚拟机已暂停".to_owned(),
        "direction_disabled" => "剪贴板方向已关闭".to_owned(),
        "images_disabled" => "图片剪贴板未开启（在机器配置中开启）".to_owned(),
        other => other.to_owned(),
    }
}

/// 方向码 → 中文说明。
pub(super) fn text_direction_label(code: &str) -> String {
    match code {
        "off" => "关闭".to_owned(),
        "host_to_guest" => "仅宿主到来宾".to_owned(),
        "guest_to_host" => "仅来宾到宿主".to_owned(),
        "both" => "双向".to_owned(),
        other => other.to_owned(),
    }
}

/// 自动同步的“内容级拒绝”→ 中文说明；未知码原样显示。
///
/// 这里的码只描述“这份内容为什么没发出去”，不是通道未就绪：通道仍可正常
/// 同步其它文本，复制新内容后会自动重试。文案不包含正文、大小原文或路径。
pub(super) fn text_error_label(code: &str) -> String {
    match code {
        "limit_exceeded" => "超过大小上限，未发送".to_owned(),
        "invalid_content" => "图片不是受支持的有界 PNG，未发送".to_owned(),
        "duplicate_content" => "与最近一次同步的内容重复，已抑制".to_owned(),
        "unsupported_capability" => "双方未协商对应剪贴板能力，未发送".to_owned(),
        "policy_denied" => "本地策略拒绝了这份内容".to_owned(),
        "clipboard_busy" => "系统剪贴板正被其他程序占用；稍后重试".to_owned(),
        "permission_required" | "clipboard_permission_required" => {
            "系统剪贴板权限或图形会话未就绪".to_owned()
        }
        "adapter_unavailable" | "clipboard_image_unavailable" => {
            "当前平台没有可用的图片剪贴板适配器".to_owned()
        }
        other => other.to_owned(),
    }
}

/// 协议能力名 → 中文标签。未知名称原样返回，不做猜测性归类。
///
/// 已知能力名不得直接显示给用户（例如 `guest_exec` 只是协议代号）；
/// 未知能力仍保留原名，避免把不认识的协商项误归类成已授权能力。
pub(super) fn capability_label(name: &str) -> String {
    match name {
        "pairing" => "配对".to_owned(),
        "connection_state" => "连接状态".to_owned(),
        "heartbeat" => "心跳".to_owned(),
        "revocation" => "撤销".to_owned(),
        "clipboard_text" => "文本剪贴板".to_owned(),
        "clipboard_image" => "图片剪贴板".to_owned(),
        "clipboard_files" => "文件剪贴板（未接入）".to_owned(),
        "file_transfer" => "文件传输".to_owned(),
        "shared_folders" => "共享目录".to_owned(),
        "guest_exec" => "来宾命令与终端".to_owned(),
        "guest_files" => "来宾文件".to_owned(),
        "apps" => "常用应用".to_owned(),
        other => other.to_owned(),
    }
}

/// 拖放面板的标题行：始终同时标明目标机器与目标目录展示名。
///
/// 为什么不拼接任何路径：宿主/来宾绝对路径都不进入界面文案，用户只需确认
/// 文件将发送到哪台虚拟机的哪一个语义目录；目录详情由应用层校验。
pub(super) fn drop_target_line(machine_name: &str, directory_label: &str) -> String {
    format!("拖放到「{machine_name}」· 来宾{directory_label}")
}

/// 被拒绝的拖入项说明：保留单段文件名与稳定中文原因，不回显宿主路径。
pub(super) fn drop_rejected_line(name: &str, message: &str) -> String {
    format!("已拒绝 {name}：{message}")
}

/// 连接关闭原因码 → 中文说明。
pub(super) fn close_reason_label(code: &str) -> String {
    match code {
        "client_closed" => "来宾正常关闭".to_owned(),
        "host_closed" => "宿主关闭".to_owned(),
        "heartbeat_timeout" => "心跳超时".to_owned(),
        "revoked" => "身份已撤销".to_owned(),
        "protocol_error" => "协议错误".to_owned(),
        "server_shutdown" => "宿主退出".to_owned(),
        "superseded" => "被同一机器的新会话取代".to_owned(),
        other => other.to_owned(),
    }
}

/// 指纹缩写：前 12 位 + 省略号，避免长文本挤掉操作。
pub(super) fn short_fingerprint(fingerprint: &str) -> String {
    if fingerprint.len() <= 12 {
        return fingerprint.to_owned();
    }
    format!("{}…", &fingerprint[..12])
}

/// 配对窗口剩余时间文本（秒数向上取整，避免显示 0 秒却仍可配对）。
pub(super) fn pairing_countdown(window: &GuestPairingWindow) -> String {
    let seconds = window.expires_in_ms.div_ceil(1000);
    format!("剩余 {seconds} 秒 · 还可失败 {} 次", window.attempts_left)
}

/// 待批请求自动轮询的硬上界（秒）：从首次显示待批请求起最多 15 分钟。
///
/// 超时后停止自动重读/重绘，页面保留手动“刷新”入口并提示已暂停；
/// 这避免一个长期挂起的请求让页面永久每两秒读一次后台状态。
pub(super) const PENDING_POLL_MAX_SECONDS: u64 = 15 * 60;
/// 与之对应的 1 秒 tick 次数上界。
pub(super) const PENDING_POLL_MAX_TICKS: u32 = 900;

/// 给定轮询起点与当前单调时间，待批自动轮询是否已到硬上界。
///
/// 抽成纯函数便于用合成时间验证 15 分钟上界，而不是在测试里真等 15 分钟。
pub(super) fn pending_poll_exhausted(started: Option<Instant>, now: Instant) -> bool {
    started.is_some_and(|start| {
        now.saturating_duration_since(start) >= Duration::from_secs(PENDING_POLL_MAX_SECONDS)
    })
}

/// 续接批准前必须展示的命令能力披露。
///
/// 为什么由纯函数生成：界面不能从宿主配置或旧配对记录猜测本次连接是否携带命令
/// 能力，只能使用宿主握手记录在 [`GuestRefreshRequest::capabilities`] 的事实。
/// 已协商时必须给出 `guest_exec` 的明确风险说明与“含命令执行”的按钮文案；未协商
/// 时必须明确写出批准不会开启命令执行，避免把普通续接误读成仍有命令权限。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RefreshExecDisclosure {
    pub negotiated: bool,
    pub capabilities_line: String,
    pub exec_summary: String,
    pub exec_detail: String,
    pub approval_label: &'static str,
}

/// 把一次续接握手的能力交集翻译成批准卡片上的命令能力与风险说明。
///
/// 约束：只读 `request.capabilities`（来自宿主已认证握手），不根据本机是否配置
/// 了执行面或旧配对记录推断；空能力列表按“未协商”显示，宁可保守也不误导授权。
pub(super) fn refresh_exec_disclosure(request: &GuestRefreshRequest) -> RefreshExecDisclosure {
    let negotiated = request.capabilities.iter().any(|name| name == "guest_exec");
    let capabilities_line = if request.capabilities.is_empty() {
        "无（未协商任何可选能力）".to_owned()
    } else {
        request
            .capabilities
            .iter()
            .map(|name| capability_label(name))
            .collect::<Vec<_>>()
            .join("、")
    };
    if negotiated {
        RefreshExecDisclosure {
            negotiated: true,
            capabilities_line,
            exec_summary: "已协商来宾命令与终端能力".to_owned(),
            exec_detail: "风险提示：本次续接包含命令执行能力。批准后，该来宾可在当前运行代次内按宿主允许列表提交结构化命令、创建终端并写入输入（来宾普通账户权限，不经 shell、不提权），仍可能读取或修改来宾账户可访问的数据并产生高影响操作。如本次不需要命令能力，请拒绝后在来宾 Tools 配置中关闭命令执行再重新发起。".to_owned(),
            approval_label: "允许接入（含命令执行）",
        }
    } else {
        RefreshExecDisclosure {
            negotiated: false,
            capabilities_line,
            exec_summary: "未协商来宾命令与终端能力".to_owned(),
            exec_detail: "本次续接没有协商命令能力：批准不会开启命令执行或终端，即使宿主配置了允许列表，当前连接也不能提交或执行命令。".to_owned(),
            approval_label: "允许接入（不含命令执行）",
        }
    }
}

/// 待批/已批准续接请求的剩余秒数（向上取整）；已过期返回 0。
///
/// 单独成函数是为了能用合成时间验证倒计时，而不是把快照里的常量
/// 永远显示在界面上。
pub(super) fn refresh_countdown(request: &GuestRefreshRequest, now: Timestamp) -> u64 {
    let millis = request
        .expires_at
        .millis()
        .saturating_sub(now.millis())
        .max(0) as u64;
    millis.div_ceil(1000)
}

/// 撤销结果的提示：只有真正移除记录时才提示成功。
///
/// 对已撤销指纹重复点击是 no-op，界面不能给出“已撤销”的成功反馈，
/// 否则用户会以为刚刚生效了一次新的撤销。
fn revoke_message(outcome: GuestRevokeOutcome) -> (&'static str, ToastKind) {
    match outcome {
        GuestRevokeOutcome::Revoked => ("已撤销该来宾身份", ToastKind::Success),
        GuestRevokeOutcome::AlreadyRevoked => ("该指纹此前已撤销，未做更改", ToastKind::Info),
    }
}

impl Workbench {
    /// 进入互通页时读取一次快照。只读，不启动通道。
    ///
    /// 三件事必须在渲染路径上完成，否则页面会停在过去的事实：
    /// 1. 切换机器时丢弃上一台的结果（`select_machine`）；
    /// 2. 生命周期、运行代次或 Tools 开关变化后重新读取快照（旧 listening/
    ///    session 与旧配对码一并作废）；
    /// 3. 失去授权时立即丢弃配对码，不等适配器超时。
    pub(super) fn ensure_interop_status(&mut self, machine: &Machine, cx: &mut Context<Self>) {
        self.interop.select_machine(machine.id());
        if self.interop.drop_code_without_authority(machine) {
            cx.notify();
        }
        if self.interop.needs_refresh(machine) {
            // A real lifecycle/tools/generation mismatch invalidates authority;
            // this path is intentionally different from focus revalidation.
            self.interop.invalidate_stale();
            if !self.interop.loading {
                self.request_interop_snapshot(machine.id(), cx);
            }
            return;
        }
        if self.interop.mark_expired_refresh() {
            cx.notify();
        }
        if self.interop.refresh_requested() && !self.interop.loading {
            // Keep rendering the existing snapshot while this request runs.
            self.request_interop_snapshot(machine.id(), cx);
            return;
        }
        if self.interop.snapshot.is_none() && !self.interop.loading && self.interop.error.is_none()
        {
            self.request_interop_snapshot(machine.id(), cx);
            return;
        }
        // 主机侧已确认运行但页面拿到时尚未监听：自动尝试一次恢复，让用户
        // 看到真实错误（例如端口冲突）而不是一个“未启动”的空页。
        if let Some(snapshot) = &self.interop.snapshot
            && self.interop.auto_reconnect
            && self.busy.is_none()
            && !self.interop.loading
            && matches!(
                snapshot.lifecycle,
                LifecycleState::Running | LifecycleState::Paused
            )
            && !snapshot.channel.listening
        {
            self.interop.auto_reconnect = false;
            self.interop_reconnect(cx);
        }
    }

    /// Read-only snapshot refresh for surfaces such as the overview Apps gate.
    /// It shares the same invalidation and single-flight rules as the Interop
    /// tab but never auto-reconnects a channel as a side effect of rendering.
    pub(super) fn ensure_interop_readonly(&mut self, machine: &Machine, cx: &mut Context<Self>) {
        self.interop.select_machine(machine.id());
        if self.interop.drop_code_without_authority(machine) {
            cx.notify();
        }
        if self.interop.needs_refresh(machine) {
            self.interop.invalidate_stale();
        }
        if self.interop.mark_expired_refresh() {
            cx.notify();
        }
        if (self.interop.refresh_requested() || self.interop.snapshot.is_none())
            && !self.interop.loading
            && self.interop.error.is_none()
        {
            self.request_interop_snapshot(machine.id(), cx);
        }
    }

    /// 页面是否已经达到待批自动轮询的 15 分钟上界。
    pub(super) fn interop_pending_poll_exhausted(&self) -> bool {
        self.interop.pending_poll_exhausted()
    }

    /// 显式刷新（用户点击或失败后重试）。
    pub(super) fn refresh_interop(&mut self, cx: &mut Context<Self>) {
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.interop.begin_refresh();
        self.interop.error = None;
        self.request_interop_snapshot(machine.id(), cx);
        cx.notify();
    }

    /// 读取互通事实并记录读取时的机器缓存。差异由下一次控制轮询同步列表。
    fn request_interop_snapshot(&mut self, id: MachineId, cx: &mut Context<Self>) {
        // Starting the request consumes the temporary refresh request. If a
        // newer focus event arrives during flight it sets the flag again.
        self.interop.refresh_requested = false;
        let generation = self.interop.begin();
        let cache_at_request = self
            .machines
            .iter()
            .find(|machine| machine.id() == id)
            .map(MachineFingerprint::from);
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_interop(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                let machine = this.machines.iter().find(|machine| machine.id() == id);
                if this.interop.apply_snapshot_read(
                    generation,
                    result.map_err(UiError::from),
                    cache_at_request,
                    machine,
                ) && this.selected == Some(id)
                {
                    this.machine_sync_requested = true;
                }
                this.schedule_delayed_refresh(id, cx);
                this.schedule_pending_ticker_if_needed(id, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 页面打开/读取后安排一次 2 秒延迟重读。
    ///
    /// 续接请求可能刚好在页面打开之后到达；只靠首次快照会让用户等到下一次
    /// 手动刷新才看到。只安排一次，且仍在同一台机器上才生效。
    fn schedule_delayed_refresh(&mut self, id: MachineId, cx: &mut Context<Self>) {
        if self.interop.delayed_refresh {
            return;
        }
        self.interop.delayed_refresh = true;
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let _ = this.update(cx, |this, cx| {
                if this.interop.machine == Some(id) && !this.interop.loading {
                    this.request_interop_snapshot(id, cx);
                }
            });
        })
        .detach();
    }

    /// 待批请求存在时每秒重绘、每两秒重读一次；代数变化/请求消失/超过
    /// 15 分钟硬上界即停，且同一时间只允许一个循环运行。
    ///
    /// 为什么不用一次性定时器：批准有效期与待批有效期不同，用户可能随时
    /// 点击、拒绝或让请求过期；只能持续看到真实状态，倒计时才不会停在
    /// 申请时的常量上。旧实现每次重读都会递增 generation 并重新安排一个
    /// 新的 900 次循环，实际没有上界；现在用独立的 pending_poll_epoch 与
    /// 面板持有的起始时间，使重读不重置总预算。
    fn schedule_pending_ticker_if_needed(&mut self, id: MachineId, cx: &mut Context<Self>) {
        let pending = self
            .interop
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.channel.pending_refresh.is_some());
        if !pending || self.interop.pending_ticker_running || self.interop.pending_poll_exhausted()
        {
            return;
        }
        let Some(started) = self.interop.pending_poll_started else {
            return;
        };
        let epoch = self.interop.pending_poll_epoch;
        self.interop.pending_ticker_running = true;
        cx.spawn(async move |this, cx| {
            for tick in 0..PENDING_POLL_MAX_TICKS {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let alive = this.update(cx, |this, cx| {
                    if this.interop.pending_poll_epoch != epoch {
                        return false;
                    }
                    if pending_poll_exhausted(Some(started), Instant::now()) {
                        return false;
                    }
                    let Some(snapshot) = this.interop.snapshot.as_ref() else {
                        return false;
                    };
                    if snapshot.channel.pending_refresh.is_none() {
                        return false;
                    }
                    cx.notify();
                    // 每两秒重读一次：看到批准/拒绝/过期后的真实状态。
                    // 重读不会重新开始预算：pending_poll_started 与 epoch 保留。
                    if tick % 2 == 1 {
                        this.interop.error = None;
                        this.request_interop_snapshot(id, cx);
                    }
                    true
                });
                if !matches!(alive, Ok(true)) {
                    break;
                }
            }
            // 仅当仍属于同一轮询周期时清掉运行标记；切换机器/待批消失
            // 已重置标记，旧循环不能影响新周期。
            let _ = this.update(cx, |this, _| {
                if this.interop.pending_poll_epoch == epoch {
                    this.interop.pending_ticker_running = false;
                }
            });
        })
        .detach();
    }

    /// 用户主动开启配对窗口。收到有效配对码后提示，并按其到期时刻重绘。
    pub(super) fn interop_begin_pairing(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.busy = Some(BusyKind::Mutation);
        let generation = self.interop.begin();
        self.interop.clear_code();
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_begin_pairing(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(started) => {
                        let wait_ms = started.code.expires_in_ms;
                        let accepted = this.interop.apply(
                            generation,
                            Ok(started.snapshot),
                            Some(started.code),
                        );
                        if accepted {
                            // 通道可能刚建立，重新声明焦点以绑定本次运行。
                            this.reset_text_focus(cx);
                        }
                        if accepted && this.interop.code.is_some() {
                            this.show_toast("配对窗口已开启", ToastKind::Info, cx);
                            // 到期时重绘一次，让页面显示过期状态。
                            let wait = Duration::from_millis(wait_ms.saturating_add(250));
                            cx.spawn(async move |this, cx| {
                                cx.background_executor().timer(wait).await;
                                let _ = this.update(cx, |_this, cx| cx.notify());
                            })
                            .detach();
                        }
                    }
                    Err(error) => {
                        this.interop.loading = false;
                        this.interop.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 取消配对窗口；成功后丢弃界面上的配对码。
    pub(super) fn interop_cancel_pairing(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.busy = Some(BusyKind::Mutation);
        let generation = self.interop.begin();
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_cancel_pairing(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                this.interop.clear_code();
                if this
                    .interop
                    .apply(generation, result.map_err(UiError::from), None)
                {
                    this.show_toast("配对窗口已关闭", ToastKind::Info, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 断线重连：恢复回环监听，沿用当前运行绑定。
    pub(super) fn interop_reconnect(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.busy = Some(BusyKind::Mutation);
        let generation = self.interop.begin();
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_reconnect(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                if this
                    .interop
                    .apply(generation, result.map_err(UiError::from), None)
                {
                    this.reset_text_focus(cx);
                    this.show_toast("来宾通道已恢复监听", ToastKind::Info, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 撤销来宾：只有经过确认面板才会调用。
    pub(super) fn interop_revoke(&mut self, fingerprint: String, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.busy = Some(BusyKind::Mutation);
        self.interop.confirm = None;
        // Revocation is an authorization boundary, not a focus refresh: old
        // credentials and pairing codes disappear before the backend call.
        self.interop.invalidate_stale();
        let generation = self.interop.begin();
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_revoke(id, &fingerprint) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(revoked) => {
                        // 只有真正移除了记录才提示成功；已撤销是 no-op。
                        if this.interop.apply(generation, Ok(revoked.snapshot), None) {
                            let (message, kind) = revoke_message(revoked.outcome);
                            this.show_toast(message, kind, cx);
                        }
                    }
                    Err(error) => {
                        this.interop.loading = false;
                        this.interop.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 停止通道：保留持久身份，下次运行可继续使用。
    pub(super) fn interop_stop(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.busy = Some(BusyKind::Mutation);
        self.interop.confirm = None;
        let generation = self.interop.begin();
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_stop(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                this.interop.clear_code();
                if this
                    .interop
                    .apply(generation, result.map_err(UiError::from), None)
                {
                    this.show_toast("来宾通道已停止", ToastKind::Info, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 请求确认撤销；撤销不可撤销，必须二次确认。
    pub(super) fn interop_ask_revoke(&mut self, fingerprint: String, cx: &mut Context<Self>) {
        self.interop.confirm = Some(InteropConfirm::Revoke {
            short: short_fingerprint(&fingerprint),
            fingerprint,
        });
        cx.notify();
    }

    /// 请求确认停止通道。
    pub(super) fn interop_ask_stop(&mut self, cx: &mut Context<Self>) {
        self.interop.confirm = Some(InteropConfirm::StopChannel);
        cx.notify();
    }

    /// 请求确认重置本机通道身份（全部来宾需要重新配对）。
    pub(super) fn interop_ask_reset(&mut self, cx: &mut Context<Self>) {
        self.interop.confirm = Some(InteropConfirm::ResetIdentity);
        cx.notify();
    }

    /// 重置本机通道身份：删除宿主身份与配对记录；销毁性操作，需确认。
    pub(super) fn interop_reset_identity(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.busy = Some(BusyKind::Mutation);
        self.interop.confirm = None;
        self.interop.invalidate_stale();
        let generation = self.interop.begin();
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_reset_identity(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                if this
                    .interop
                    .apply(generation, result.map_err(UiError::from), None)
                {
                    this.show_toast("本机通道身份已重置；请重新配对来宾", ToastKind::Info, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 请求确认重置固定回环端口。
    ///
    /// 与重置身份不同，它不删除配对记录；但来宾配置里的端点会变，所以
    /// 必须二次确认。
    pub(super) fn interop_ask_reset_port(&mut self, cx: &mut Context<Self>) {
        self.interop.confirm = Some(InteropConfirm::ResetPort);
        cx.notify();
    }

    /// 重置固定回环端口：下次启动重新选取，不删除身份与配对。
    pub(super) fn interop_reset_channel_port(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.busy = Some(BusyKind::Mutation);
        self.interop.confirm = None;
        let generation = self.interop.begin();
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_reset_channel_port(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                if this
                    .interop
                    .apply(generation, result.map_err(UiError::from), None)
                {
                    this.show_toast(
                        "通道端口已重置；请更新来宾配置里的端点",
                        ToastKind::Info,
                        cx,
                    );
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 读取当前待批续接是否已确认命令能力风险（供渲染禁用批准按钮）。
    pub(super) fn interop_refresh_exec_acknowledged(&self, request: &GuestRefreshRequest) -> bool {
        self.interop.refresh_exec_acknowledged(request)
    }

    /// 切换续接批准卡上的命令能力风险确认。
    ///
    /// 只改 UI 确认状态，不批准任何请求；请求替换/消失时由面板快照逻辑清除。
    pub(super) fn interop_toggle_refresh_exec_ack(
        &mut self,
        request_id: String,
        cx: &mut Context<Self>,
    ) {
        if self.interop.exec_risk_ack.as_deref() == Some(request_id.as_str()) {
            self.interop.exec_risk_ack = None;
        } else {
            self.interop.exec_risk_ack = Some(request_id);
        }
        cx.notify();
    }

    /// 允许一台已配对设备接入当前运行（用户显式点击，不是自动代批）。
    pub(super) fn interop_approve_refresh(&mut self, request_id: String, cx: &mut Context<Self>) {
        self.interop_decide_refresh(request_id, true, cx);
    }

    /// 拒绝一台已配对设备的接入请求。
    pub(super) fn interop_reject_refresh(&mut self, request_id: String, cx: &mut Context<Self>) {
        self.interop_decide_refresh(request_id, false, cx);
    }

    /// 清除当前未批准的请求，让设备按自己的退避重新发起。
    ///
    /// 它不批准、不拒绝，也不删除配对；已批准的请求不能被清除。
    pub(super) fn interop_restart_refresh(&mut self, request_id: String, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.busy = Some(BusyKind::Mutation);
        let generation = self.interop.begin();
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_restart_refresh(id, &request_id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                if this
                    .interop
                    .apply(generation, result.map_err(UiError::from), None)
                {
                    this.show_toast(
                        "已清除当前请求；设备会在退避后重新发起",
                        ToastKind::Info,
                        cx,
                    );
                }
                this.schedule_pending_ticker_if_needed(id, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 批准/拒绝共用一条动作路径：都只接受页面当前展示的请求标识。
    fn interop_decide_refresh(
        &mut self,
        request_id: String,
        approve: bool,
        cx: &mut Context<Self>,
    ) {
        if approve {
            let blocked = self
                .interop
                .snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.channel.pending_refresh.as_ref())
                .map(|request| {
                    request.request_id != request_id
                        || (refresh_exec_disclosure(request).negotiated
                            && !self.interop.refresh_exec_acknowledged(request))
                });
            match blocked {
                None => return,
                Some(true) => {
                    self.show_toast(
                        "请先勾选确认已知晓本次续接包含命令执行能力及风险",
                        ToastKind::Info,
                        cx,
                    );
                    return;
                }
                Some(false) => {}
            }
        }
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.busy = Some(BusyKind::Mutation);
        let generation = self.interop.begin();
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    if approve {
                        backend.guest_approve_refresh(id, &request_id)
                    } else {
                        backend.guest_reject_refresh(id, &request_id)
                    }
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                if this
                    .interop
                    .apply(generation, result.map_err(UiError::from), None)
                {
                    this.show_toast(
                        if approve {
                            "已允许这台设备接入本次运行；凭据只在本代次有效"
                        } else {
                            "已拒绝本次接入请求；设备需要重新发起"
                        },
                        ToastKind::Info,
                        cx,
                    );
                }
                this.schedule_pending_ticker_if_needed(id, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 显式发送前的唯一文本检查：只排除空串，绝不 trim 或改写正文。
    ///
    /// 脚本、heredoc 和缩进对首尾空白敏感，界面不能替用户“清理”内容。
    pub(super) fn sendable_text(value: &str) -> Option<&str> {
        if value.is_empty() { None } else { Some(value) }
    }

    /// 显式发送一段文本；内容只从内存输入框读取，成功后立即清空。
    ///
    /// 不自动追加回车；是否执行由用户在来宾中决定。未就绪时后端会拒绝，
    /// 界面只显示稳定错误码，不修改系统剪贴板。
    pub(super) fn interop_send_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        let text = Self::sendable_text(&self.text_input.read(cx).value()).map(str::to_owned);
        let Some(text) = text else {
            self.show_toast("请输入要发送的文本", ToastKind::Info, cx);
            return;
        };
        // 先清空输入框，避免正文长期留在界面状态；失败时用户可重新输入。
        self.text_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.busy = Some(BusyKind::Mutation);
        let backend = self.backend.clone();
        let id = machine.id();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_send_text(id, text) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(()) => this.show_toast("文本已交给来宾通道", ToastKind::Info, cx),
                    Err(error) => this.interop.error = Some(error.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 放弃确认。
    pub(super) fn interop_dismiss_confirm(&mut self, cx: &mut Context<Self>) {
        self.interop.confirm = None;
        cx.notify();
    }

    /// 确认当前待确认动作。
    pub(super) fn interop_confirm_action(&mut self, cx: &mut Context<Self>) {
        match self.interop.confirm.clone() {
            Some(InteropConfirm::Revoke { fingerprint, .. }) => {
                self.interop_revoke(fingerprint, cx)
            }
            Some(InteropConfirm::StopChannel) => self.interop_stop(cx),
            Some(InteropConfirm::ResetIdentity) => self.interop_reset_identity(cx),
            Some(InteropConfirm::ResetPort) => self.interop_reset_channel_port(cx),
            None => {}
        }
    }

    /// 供渲染读取的快照。
    pub(super) fn interop_snapshot(&self) -> Option<&GuestInteropSnapshot> {
        self.interop.snapshot.as_ref()
    }

    /// 供渲染读取的一次性配对码状态：未生成 / 仍有效 / 已过期。
    pub(super) fn interop_code_state(&self) -> PairingCodeState<'_> {
        self.interop.code_state()
    }

    /// 接入信息卡中的完整核对字段是否展开。
    pub(super) fn interop_access_details_open(&self) -> bool {
        self.interop.access_details_open
    }

    /// 展开/收起完整接入信息（完整宿主指纹、宿主通道 UUID 等低频字段）。
    ///
    /// 只改当前页的展示状态，不触发任何授权或后端动作；切换机器时收起。
    pub(super) fn interop_toggle_access_details(&mut self, cx: &mut Context<Self>) {
        self.interop.access_details_open = !self.interop.access_details_open;
        cx.notify();
    }

    /// 供渲染读取的错误。
    pub(super) fn interop_error(&self) -> Option<&UiError> {
        self.interop.error.as_ref()
    }

    /// 供渲染读取的确认请求。
    pub(super) fn interop_confirm(&self) -> Option<&InteropConfirm> {
        self.interop.confirm.as_ref()
    }

    /// 是否正在读取/执行互通动作。
    pub(super) fn interop_loading(&self) -> bool {
        self.interop.loading
    }

    /// 最近一次连接的时间文本：仍在进行返回建立时间，否则返回结束时间。
    pub(super) fn interop_connection_time(
        &self,
        opened: Timestamp,
        closed: Option<Timestamp>,
    ) -> String {
        let stamp = closed.unwrap_or(opened);
        crate::model::relative_time(stamp, now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::{GuestConnection, GuestPairedIdentity, GuestPairingWindow};

    /// 通道状态标题必须区分"未启动 / 监听中 / 已连接 / 失败"。
    #[test]
    fn channel_state_labels_are_explicit() {
        let mut status = GuestChannelStatus::default();
        assert_eq!(channel_state_label(&status), "未启动");
        status.listening = true;
        status.address = Some("127.0.0.1:50000".to_owned());
        assert_eq!(channel_state_label(&status), "等待来宾连接");
        status.session = Some(GuestConnection {
            session_id: "s".to_owned(),
            peer_machine_uuid: "m".to_owned(),
            peer_fingerprint: "ab".repeat(32),
            protocol: "3.0".to_owned(),
            capabilities: vec!["pairing".to_owned()],
            host_generation: 1,
            opened_at: Timestamp::from_millis(1),
            closed_at: None,
            close_reason: None,
            heartbeats: 0,
        });
        assert_eq!(channel_state_label(&status), "已连接");
        status.listener_error = Some("监听失败：PermissionDenied".to_owned());
        assert_eq!(channel_state_label(&status), "监听失败");
    }

    /// 未知能力名与未知关闭原因必须原样显示，不做猜测性翻译。
    #[test]
    fn unknown_protocol_names_are_shown_verbatim() {
        assert_eq!(capability_label("pairing"), "配对");
        assert_eq!(capability_label("clipboard_text"), "文本剪贴板");
        assert_eq!(capability_label("clipboard_image"), "图片剪贴板");
        assert_eq!(capability_label("guest_exec"), "来宾命令与终端");
        assert_eq!(capability_label("shared_folders"), "共享目录");
        assert_eq!(capability_label("future_capability"), "future_capability");
        assert_eq!(close_reason_label("superseded"), "被同一机器的新会话取代");
        assert_eq!(close_reason_label("future_reason"), "future_reason");
    }

    /// 显式发送只拒绝空串，首尾空白与 heredoc 必须逐字节保留。
    #[test]
    fn explicit_text_is_not_trimmed() {
        let text = "\n  cat <<'EOF'\n    原样正文  \nEOF\n";
        assert_eq!(Workbench::sendable_text(text), Some(text));
        assert_eq!(Workbench::sendable_text("   "), Some("   "));
        assert_eq!(Workbench::sendable_text(""), None);
    }

    /// 文本状态/方向必须用真实原因说明；未知码原样显示。
    #[test]
    fn text_status_labels_are_explicit() {
        assert_eq!(text_blocker_label("not_running"), "虚拟机未运行");
        assert_eq!(text_blocker_label("not_bound"), "配对并连接后可用");
        assert!(text_blocker_label("permission_required").contains("权限"));
        assert!(text_blocker_label("busy").contains("占用"));
        assert!(text_blocker_label("unfocused").contains("未聚焦"));
        assert_eq!(text_blocker_label("future_blocker"), "future_blocker");
        assert!(text_error_label("limit_exceeded").contains("上限"));
        assert!(text_error_label("invalid_content").contains("PNG"));
        assert!(text_error_label("clipboard_busy").contains("占用"));
        assert!(!text_error_label("clipboard_busy").contains('_'));
        assert_eq!(text_direction_label("both"), "双向");
        assert_eq!(text_direction_label("off"), "关闭");
        assert_eq!(text_direction_label("future_direction"), "future_direction");
    }

    /// 关机提示只给“启动/安装”，未连接提示不得暗示能力未接入。
    #[test]
    fn stopped_and_disconnected_hints_are_actionable() {
        let stopped = not_running_hint(LifecycleState::Stopped);
        assert!(stopped.contains("启动"));
        assert!(stopped.contains("安装"));
        assert!(!stopped.contains("no_run_session"));
        assert!(!stopped.contains("not_running"));
        assert!(not_running_hint(LifecycleState::Starting).contains("等待"));
        assert!(not_running_hint(LifecycleState::Unknown).contains("确认"));
        let disconnected = not_connected_hint();
        assert!(disconnected.contains("尚未连接"));
        assert!(!disconnected.contains("未接入"));
        assert!(!disconnected.contains("未验证"));
    }

    /// 自动同步的内容级拒绝必须有可读、可执行的中文说明；未知码原样显示。
    #[test]
    fn text_error_labels_are_explicit() {
        assert!(text_error_label("limit_exceeded").contains("上限"));
        assert!(text_error_label("duplicate_content").contains("重复"));
        assert!(text_error_label("unsupported_capability").contains("能力"));
        assert_eq!(text_error_label("future_error"), "future_error");
    }

    /// 指纹缩写不能截断成空串，也不能把完整指纹当作缩写返回。
    #[test]
    fn fingerprint_shortening_is_stable() {
        assert_eq!(short_fingerprint("abcd"), "abcd");
        let long = "ab".repeat(32);
        let short = short_fingerprint(&long);
        assert!(short.ends_with('…'));
        assert_eq!(short.chars().count(), 13);
    }

    /// 倒计时向上取整，避免显示 0 秒却仍能配对。
    #[test]
    fn pairing_countdown_rounds_up() {
        let window = GuestPairingWindow {
            expires_in_ms: 1,
            attempts_left: 2,
        };
        assert!(pairing_countdown(&window).contains("剩余 1 秒"));
        let window = GuestPairingWindow {
            expires_in_ms: 179_500,
            attempts_left: 5,
        };
        assert!(pairing_countdown(&window).contains("剩余 180 秒"));
    }

    /// 续接请求倒计时用绝对到期时间计算，且过期返回 0。
    #[test]
    fn refresh_countdown_uses_the_absolute_deadline() {
        let request = GuestRefreshRequest {
            request_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            guest_machine_uuid: "22222222-2222-4222-8222-222222222222".to_owned(),
            guest_fingerprint: "ab".repeat(32),
            host_generation: 3,
            requested_at: Timestamp::from_millis(1_000),
            expires_at: Timestamp::from_millis(61_000),
            approved: false,
            confirmed: true,
            capabilities: vec!["pairing".to_owned(), "heartbeat".to_owned()],
            confirmation_code: "123456".to_owned(),
        };
        // 同一份快照在不同时间渲染时倒计时必须变化。
        assert_eq!(
            refresh_countdown(&request, Timestamp::from_millis(1_000)),
            60
        );
        assert_eq!(
            refresh_countdown(&request, Timestamp::from_millis(30_500)),
            31
        );
        assert_eq!(
            refresh_countdown(&request, Timestamp::from_millis(61_000)),
            0
        );
        assert_eq!(
            refresh_countdown(&request, Timestamp::from_millis(90_000)),
            0
        );
    }

    /// 续接批准卡的命令能力披露必须来自本次协商事实：包含 `guest_exec` 时
    /// 明确写出能力与风险并改变按钮文案；未包含时明确说不会开启命令执行，
    /// 空能力列表（旧快照）按未协商保守展示，绝不误导用户。
    #[test]
    fn refresh_approval_discloses_negotiated_command_capability_and_risk() {
        let mut request = GuestRefreshRequest {
            request_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            guest_machine_uuid: "22222222-2222-4222-8222-222222222222".to_owned(),
            guest_fingerprint: "ab".repeat(32),
            host_generation: 3,
            requested_at: Timestamp::from_millis(1_000),
            expires_at: Timestamp::from_millis(61_000),
            approved: false,
            confirmed: true,
            capabilities: vec![
                "pairing".to_owned(),
                "heartbeat".to_owned(),
                "guest_exec".to_owned(),
            ],
            confirmation_code: "123456".to_owned(),
        };
        let with_exec = refresh_exec_disclosure(&request);
        assert!(with_exec.negotiated);
        assert!(with_exec.exec_summary.contains("来宾命令与终端"));
        assert!(!with_exec.exec_summary.contains("guest_exec"));
        assert!(with_exec.exec_detail.contains("风险"));
        assert!(with_exec.exec_detail.contains("允许列表"));
        assert_eq!(with_exec.approval_label, "允许接入（含命令执行）");
        assert!(with_exec.capabilities_line.contains("来宾命令与终端"));
        assert!(!with_exec.capabilities_line.contains("guest_exec"));

        request.capabilities = vec!["pairing".to_owned(), "heartbeat".to_owned()];
        let without_exec = refresh_exec_disclosure(&request);
        assert!(!without_exec.negotiated);
        assert!(without_exec.exec_summary.contains("未协商"));
        assert!(without_exec.exec_detail.contains("不会开启"));
        assert!(!without_exec.exec_detail.contains("guest_exec"));
        assert_eq!(without_exec.approval_label, "允许接入（不含命令执行）");
        assert!(!without_exec.capabilities_line.contains("guest_exec"));

        // 缺省/空能力列表不能因为“宿主配置了”而推断有命令能力。
        request.capabilities.clear();
        let legacy = refresh_exec_disclosure(&request);
        assert!(!legacy.negotiated);
        assert!(legacy.exec_summary.contains("未协商"));
        assert!(legacy.capabilities_line.contains("未协商"));
    }

    /// 含 `guest_exec` 的续接必须勾选风险确认后才能批准，且确认只绑定当前
    /// 请求标识；同一请求重读不清除，请求替换/消失时清除；未协商命令能力时
    /// 不需要额外确认。
    #[test]
    fn refresh_command_ack_is_bound_to_the_current_request() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        let request = GuestRefreshRequest {
            request_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            guest_machine_uuid: "22222222-2222-4222-8222-222222222222".to_owned(),
            guest_fingerprint: "ab".repeat(32),
            host_generation: 3,
            requested_at: Timestamp::from_millis(1_000),
            expires_at: Timestamp::from_millis(61_000),
            approved: false,
            confirmed: true,
            capabilities: vec!["pairing".to_owned(), "guest_exec".to_owned()],
            confirmation_code: "123456".to_owned(),
        };
        assert!(!panel.refresh_exec_acknowledged(&request));
        panel.exec_risk_ack = Some(request.request_id.clone());
        assert!(panel.refresh_exec_acknowledged(&request));

        let mut other = request.clone();
        other.request_id = "33333333-3333-4333-8333-333333333333".to_owned();
        assert!(!panel.refresh_exec_acknowledged(&other));
        let mut without_exec = request.clone();
        without_exec.capabilities = vec!["pairing".to_owned()];
        assert!(panel.refresh_exec_acknowledged(&without_exec));

        let mut snap = snapshot_for(id);
        snap.channel.pending_refresh = Some(request.clone());
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snap.clone()), None));
        // 同一请求的周期重读必须保留用户已勾选的确认。
        assert_eq!(
            panel.exec_risk_ack.as_deref(),
            Some(request.request_id.as_str())
        );
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snap), None));
        assert_eq!(
            panel.exec_risk_ack.as_deref(),
            Some(request.request_id.as_str())
        );
        // 请求消失（批准/拒绝/过期/重新请求）后旧确认立即清除。
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snapshot_for(id)), None));
        assert!(panel.exec_risk_ack.is_none());
    }

    /// An unchanged expired request gets one SWR attempt, not a render-loop
    /// of destructive invalidations or background reads.
    #[test]
    fn expired_pending_refresh_is_single_shot_and_preserves_snapshot() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        let mut snapshot = snapshot_for(id);
        snapshot.channel.pending_refresh = Some(GuestRefreshRequest {
            request_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            guest_machine_uuid: "22222222-2222-4222-8222-222222222222".to_owned(),
            guest_fingerprint: "ab".repeat(32),
            host_generation: 3,
            requested_at: Timestamp::from_millis(1),
            expires_at: Timestamp::from_millis(0),
            approved: false,
            confirmed: true,
            capabilities: vec!["pairing".to_owned()],
            confirmation_code: "123456".to_owned(),
        });
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snapshot.clone()), None));
        assert!(panel.mark_expired_refresh());
        assert!(panel.snapshot.is_some());
        assert!(panel.refresh_requested());
        assert!(!panel.mark_expired_refresh());

        // Simulate the request starting and returning the same expired fact.
        panel.refresh_requested = false;
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snapshot), None));
        assert!(!panel.mark_expired_refresh());
        assert!(panel.snapshot.is_some());
    }

    /// 待批自动轮询预算有 15 分钟硬上界，且不因重复读快照而重置。
    ///
    /// 回归点：旧实现每次快照重读都递增 generation 并重新安排新的 900 次
    /// 循环，页面只要还显示待批请求就能无上界地每 2 秒读一次。
    #[test]
    fn pending_poll_budget_is_hard_bounded_and_not_reset_by_rereads() {
        let start = Instant::now();
        let max = Duration::from_secs(PENDING_POLL_MAX_SECONDS);
        assert_eq!(PENDING_POLL_MAX_SECONDS, 15 * 60);
        assert_eq!(PENDING_POLL_MAX_TICKS as u64, PENDING_POLL_MAX_SECONDS);
        assert!(!pending_poll_exhausted(None, start + max * 3));
        assert!(!pending_poll_exhausted(Some(start), start));
        assert!(!pending_poll_exhausted(
            Some(start),
            start + max - Duration::from_millis(1)
        ));
        assert!(pending_poll_exhausted(Some(start), start + max));
        assert!(pending_poll_exhausted(
            Some(start),
            start + max + Duration::from_secs(1)
        ));

        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        let mut snap = snapshot_for(id);
        snap.channel.pending_refresh = Some(GuestRefreshRequest {
            request_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            guest_machine_uuid: "22222222-2222-4222-8222-222222222222".to_owned(),
            guest_fingerprint: "ab".repeat(32),
            host_generation: 3,
            requested_at: Timestamp::from_millis(1_000),
            expires_at: Timestamp::from_millis(61_000),
            approved: false,
            confirmed: true,
            capabilities: vec!["pairing".to_owned(), "heartbeat".to_owned()],
            confirmation_code: "123456".to_owned(),
        });
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snap.clone()), None));
        let started = panel
            .pending_poll_started
            .expect("first pending snapshot must start the budget");
        // 快照重读前后不重置起点：同一待批期间总预算不变。
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snap), None));
        assert_eq!(panel.pending_poll_started, Some(started));
        // 待批消失后预算清空，旧轮询周期退出（epoch 变化）。
        let epoch = panel.pending_poll_epoch;
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snapshot_for(id)), None));
        assert!(panel.pending_poll_started.is_none());
        assert_ne!(panel.pending_poll_epoch, epoch);
        // 切换机器同样重置预算并使旧循环失效。
        let other = MachineId::new_v4();
        panel.select_machine(other);
        assert!(panel.pending_poll_started.is_none());
        assert!(!panel.pending_ticker_running);
    }

    /// 切换机器必须丢弃上一台的快照与配对码，且旧代数结果被忽略。
    #[test]
    fn selection_change_discards_previous_facts() {
        let mut panel = InteropPanel::default();
        let first = MachineId::new_v4();
        panel.select_machine(first);
        let generation = panel.begin();
        panel.code = Some(GuestPairingCode {
            hex: "ab".repeat(32),
            grouped: "abab".to_owned(),
            expires_in_ms: 1_000,
            attempts_left: 5,
        });
        let second = MachineId::new_v4();
        panel.select_machine(second);
        assert!(panel.code.is_none());
        assert!(!panel.loading);
        // 第一台机器的迟到响应不能写进第二台机器。
        assert!(!panel.apply(generation, Ok(snapshot_for(second)), None));
        assert!(panel.snapshot.is_none());
    }

    /// 配对码必须真的过期并停止显示；窗口关闭后刷新不能继续显示旧码。
    #[test]
    fn pairing_code_expires_and_is_cleared_when_window_closes() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        panel.code = Some(GuestPairingCode {
            hex: "ab".repeat(32),
            grouped: "abab".to_owned(),
            expires_in_ms: 5_000,
            attempts_left: 3,
        });
        panel.code_expires_at = Some(now().saturating_add_millis(5_000));
        match panel.code_state() {
            PairingCodeState::Active { seconds_left, .. } => assert!(seconds_left >= 1),
            other => panic!("expected an active code, got {other:?}"),
        }
        panel.code_expires_at = Some(now().saturating_add_millis(-1));
        assert_eq!(panel.code_state(), PairingCodeState::Expired);

        // 重新读取到的快照已经没有配对窗口：旧码必须一起丢弃。
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snapshot_for(id)), None));
        assert!(panel.code.is_none());
        assert!(panel.code_expires_at.is_none());
    }

    /// 新生成的配对码必须重新计算到期时刻，而不是沿用旧值。
    #[test]
    fn new_code_recomputes_expiry() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        panel.code_expires_at = Some(Timestamp::from_millis(1));
        let generation = panel.begin();
        let code = GuestPairingCode {
            hex: "cd".repeat(32),
            grouped: "cdcd".to_owned(),
            expires_in_ms: 30_000,
            attempts_left: 5,
        };
        assert!(panel.apply(generation, Ok(pairing_snapshot_for(id, 2)), Some(code)));
        let remaining = panel.code_expires_at.unwrap().millis() - now().millis();
        assert!(remaining > 29_000, "expiry was not recomputed: {remaining}");
    }

    /// 刷新到新一代运行时，即使新窗口仍开着，也不能保留上一代的配对码。
    ///
    /// 回归点：旧实现只看“窗口是否开着”，g1 的码会在 g2 的窗口下继续显示。
    #[test]
    fn refresh_to_a_new_generation_drops_the_previous_code() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);

        let mut first = snapshot_for(id);
        first.channel.run_generation = Some(1);
        first.channel.pairing = Some(GuestPairingWindow {
            expires_in_ms: 60_000,
            attempts_left: 5,
        });
        let generation = panel.begin();
        let first_code = GuestPairingCode {
            hex: "ab".repeat(32),
            grouped: "abab".to_owned(),
            expires_in_ms: 60_000,
            attempts_left: 5,
        };
        assert!(panel.apply(generation, Ok(first), Some(first_code)));
        assert!(panel.code.is_some());

        // 同一代次再刷新、窗口仍开且没返回新码：保留已显示的码。
        let mut same_run = snapshot_for(id);
        same_run.channel.run_generation = Some(1);
        same_run.channel.pairing = Some(GuestPairingWindow {
            expires_in_ms: 60_000,
            attempts_left: 5,
        });
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(same_run), None));
        assert!(
            panel.code.is_some(),
            "same-run refresh keeps the shown code"
        );

        // g2 的窗口也开着，但这次刷新没有返回码：g1 的旧码必须失效。
        let mut second = snapshot_for(id);
        second.channel.run_generation = Some(2);
        second.channel.pairing = Some(GuestPairingWindow {
            expires_in_ms: 60_000,
            attempts_left: 5,
        });
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(second), None));
        assert!(
            panel.code.is_none(),
            "a code from g1 must not survive into g2"
        );
        assert!(panel.code_expires_at.is_none());
        assert_eq!(panel.code_state(), PairingCodeState::None);
    }

    /// 焦点刷新保留旧快照期间，配对码仍须绑定原运行代次和原到期时刻。
    #[test]
    fn focus_refresh_keeps_pairing_code_only_for_its_run() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        let snapshot = pairing_snapshot_for(id, 2);
        let code = GuestPairingCode {
            hex: "ab".repeat(32),
            grouped: "abab".to_owned(),
            expires_in_ms: 60_000,
            attempts_left: 5,
        };
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snapshot.clone()), Some(code.clone())));
        assert_eq!(panel.code_run_generation, Some(2));
        let original_expiry = panel.code_expires_at;

        panel.mark_snapshot_stale();
        assert!(
            panel.snapshot.is_some(),
            "focus revalidation keeps the last display snapshot visible"
        );
        assert!(panel.refresh_requested());
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snapshot), None));
        assert!(matches!(
            panel.code_state(),
            PairingCodeState::Active { code: active, .. } if *active == code
        ));
        assert_eq!(panel.code_expires_at, original_expiry);

        panel.mark_snapshot_stale();
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(pairing_snapshot_for(id, 3)), None));
        assert_eq!(panel.code_state(), PairingCodeState::None);
        assert!(panel.code_run_generation.is_none());
        assert!(panel.code_expires_at.is_none());
    }

    /// Authorization invalidation is deliberately different from focus SWR:
    /// both the display credentials and the run-bound pairing code are dropped.
    #[test]
    fn authorization_invalidation_clears_snapshot_and_code() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        let generation = panel.begin();
        assert!(panel.apply(
            generation,
            Ok(pairing_snapshot_for(id, 2)),
            Some(GuestPairingCode {
                hex: "ab".repeat(32),
                grouped: "abab".to_owned(),
                expires_in_ms: 60_000,
                attempts_left: 3,
            }),
        ));
        panel.confirm = Some(InteropConfirm::StopChannel);
        panel.exec_risk_ack = Some("old-request".to_owned());
        panel.pending_poll_started = Some(Instant::now());
        panel.pending_ticker_running = true;
        panel.access_details_open = true;
        let old_poll_epoch = panel.pending_poll_epoch;
        panel.invalidate_stale();
        assert!(panel.snapshot.is_none());
        assert!(panel.code.is_none());
        assert!(!panel.refresh_requested());
        assert!(panel.confirm.is_none());
        assert!(panel.exec_risk_ack.is_none());
        assert!(panel.pending_poll_started.is_none());
        assert!(!panel.pending_ticker_running);
        assert!(!panel.access_details_open);
        assert_ne!(panel.pending_poll_epoch, old_poll_epoch);
    }

    /// 动作回包时配对窗口若已关闭，不显示这次返回的码。
    #[test]
    fn fresh_pairing_code_requires_an_open_window() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        let mut snapshot = pairing_snapshot_for(id, 2);
        snapshot.channel.pairing = None;
        let generation = panel.begin();
        assert!(panel.apply(
            generation,
            Ok(snapshot),
            Some(GuestPairingCode {
                hex: "cd".repeat(32),
                grouped: "cdcd".to_owned(),
                expires_in_ms: 60_000,
                attempts_left: 5,
            }),
        ));
        assert_eq!(panel.code_state(), PairingCodeState::None);
        assert!(panel.code_expires_at.is_none());
    }

    /// 换代之后新返回的有效码仍然显示（不是一律清空）。
    #[test]
    fn new_code_after_a_generation_change_is_still_displayed() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);

        let mut first = snapshot_for(id);
        first.channel.run_generation = Some(1);
        first.channel.pairing = Some(GuestPairingWindow {
            expires_in_ms: 60_000,
            attempts_left: 5,
        });
        let generation = panel.begin();
        let stale_code = GuestPairingCode {
            hex: "ab".repeat(32),
            grouped: "abab".to_owned(),
            expires_in_ms: 60_000,
            attempts_left: 5,
        };
        assert!(panel.apply(generation, Ok(first), Some(stale_code)));

        let mut second = snapshot_for(id);
        second.channel.run_generation = Some(2);
        second.channel.pairing = Some(GuestPairingWindow {
            expires_in_ms: 30_000,
            attempts_left: 5,
        });
        let hex = "cd".repeat(32);
        let new_code = GuestPairingCode {
            hex: hex.clone(),
            grouped: "cdcd".to_owned(),
            expires_in_ms: 30_000,
            attempts_left: 5,
        };
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(second), Some(new_code)));
        assert!(
            panel.code.as_ref().is_some_and(|code| code.hex == hex),
            "the freshly returned code for g2 must be displayed"
        );
        let remaining = panel.code_expires_at.unwrap().millis() - now().millis();
        assert!(remaining > 29_000, "expiry was not recomputed: {remaining}");
    }

    /// 模拟已绑定运行且已开启首次配对窗口的快照。
    fn pairing_snapshot_for(id: MachineId, run_generation: u64) -> GuestInteropSnapshot {
        let mut snapshot = snapshot_for(id);
        snapshot.channel.run_generation = Some(run_generation);
        snapshot.channel.pairing = Some(GuestPairingWindow {
            expires_in_ms: 60_000,
            attempts_left: 5,
        });
        snapshot
    }

    /// 构造一个最小快照，供代数测试。
    fn snapshot_for(id: MachineId) -> GuestInteropSnapshot {
        GuestInteropSnapshot {
            machine_id: id,
            machine_name: "测试".to_owned(),
            lifecycle: taovm_domain::LifecycleState::Running,
            observation_confirmed: true,
            channel: GuestChannelStatus::default(),
            text: taovm_application::GuestTextStatus::default(),
            image: taovm_application::GuestImageStatus::default(),
            blockers: Vec::new(),
            bootstrap: taovm_application::GuestBootstrap {
                family: taovm_domain::GuestFamily::Linux,
                steps: Vec::new(),
            },
            notes: Vec::new(),
            can_begin_pairing: true,
        }
    }

    /// Maintenance is available only for real persisted state or an explicit
    /// recoverable listener failure; a bare stopped machine gets no empty card.
    #[test]
    fn maintenance_actions_follow_real_state_and_port_recovery() {
        let id = MachineId::new_v4();
        let mut stopped = snapshot_for(id);
        stopped.lifecycle = taovm_domain::LifecycleState::Stopped;
        stopped.can_begin_pairing = false;
        assert!(!show_maintenance_actions(&stopped, false));
        assert!(show_maintenance_actions(&stopped, true));

        stopped.channel.listener_port = Some(54321);
        assert!(show_maintenance_actions(&stopped, false));

        let mut running = snapshot_for(id);
        assert!(!show_maintenance_actions(&running, false));
        running.channel.listening = true;
        running.channel.host_uuid = Some("11111111-1111-4111-8111-111111111111".to_owned());
        assert!(!show_maintenance_actions(&running, false));
        running.channel.listening = false;
        assert!(show_maintenance_actions(&running, false));
    }

    /// Only listener/port failures expose the port recovery action. Ordinary
    /// authorization and I/O errors must not be relabelled as port anomalies.
    #[test]
    fn recoverable_port_errors_are_limited_to_listener_failures() {
        for code in [
            "listener_port_in_use",
            "listener_port_corrupt",
            "listener_port_conflicts_with_forward",
            "listener_bind_failed",
        ] {
            assert!(recoverable_port_error_code(code), "{code}");
        }
        for code in ["channel_busy", "identity_revoked", "io_error", ""] {
            assert!(!recoverable_port_error_code(code), "{code}");
        }
    }

    /// Technical disclosure state is local to this page and resets on a
    /// machine switch; it never changes pairing or connection authority.
    #[test]
    fn access_details_are_ephemeral() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        assert!(!panel.access_details_open);
        panel.access_details_open = true;
        panel.select_machine(MachineId::new_v4());
        assert!(!panel.access_details_open);
    }

    /// 已配对记录里的指纹与配对时间只是展示数据，不应被改写。
    #[test]
    fn paired_identity_view_keeps_original_fields() {
        let identity = GuestPairedIdentity {
            machine_uuid: "m".to_owned(),
            fingerprint: "cd".repeat(32),
            pairing_id: "p".to_owned(),
            paired_at: Timestamp::from_millis(5),
            protocol: "3.0".to_owned(),
            capabilities: vec!["pairing".to_owned()],
        };
        assert_eq!(short_fingerprint(&identity.fingerprint), "cdcdcdcdcdcd…");
    }

    /// 只有真正移除的撤销才提示成功；已撤销是 no-op。
    #[test]
    fn revoke_message_distinguishes_real_and_no_op_results() {
        let (message, kind) = revoke_message(GuestRevokeOutcome::Revoked);
        assert!(message.contains("已撤销"));
        assert!(matches!(kind, ToastKind::Success));

        let (message, kind) = revoke_message(GuestRevokeOutcome::AlreadyRevoked);
        assert!(message.contains("未做更改"));
        assert!(matches!(kind, ToastKind::Info));
    }

    /// “仍可配对”必须同时满足运行状态与 Tools 开关。
    #[test]
    fn pairing_authorization_requires_running_and_enabled_tools() {
        use taovm_domain::LifecycleState;
        assert!(pairing_authorized(LifecycleState::Running, true));
        assert!(pairing_authorized(LifecycleState::Paused, true));
        assert!(!pairing_authorized(LifecycleState::Stopped, true));
        assert!(!pairing_authorized(LifecycleState::Running, false));
    }

    /// 互通读取结果可能领先于列表。连续渲染保留快照，列表推进后恢复核对。
    #[test]
    fn authoritative_interop_read_survives_an_unchanged_stale_cache() {
        let mut cached = stopped_machine();
        let id = cached.id();
        let mut panel = InteropPanel::default();
        panel.select_machine(id);
        let old_stamp = Some(MachineFingerprint::from(&cached));
        let mut running = snapshot_for(id);
        running.channel.run_generation = Some(2);
        let generation = panel.begin();
        assert!(panel.apply_snapshot_read(
            generation,
            Ok(running.clone()),
            old_stamp,
            Some(&cached)
        ));
        for _ in 0..3 {
            assert!(!panel.needs_refresh(&cached));
            assert_eq!(
                panel.snapshot.as_ref().map(|s| s.lifecycle),
                Some(LifecycleState::Running)
            );
        }

        // 同一台机器的列表记录变了，旧标记不能屏蔽后续刷新。
        cached
            .apply_changes(
                vec![taovm_domain::ConfigChange::description("新的列表修订")],
                Timestamp::from_millis(2),
            )
            .unwrap();
        assert!(panel.needs_refresh(&cached));

        // 读取跨越列表更新时，回包也不能用原记录抑制新记录的复核。
        let generation = panel.begin();
        assert!(!panel.apply_snapshot_read(generation, Ok(running), old_stamp, Some(&cached)));
        assert!(panel.needs_refresh(&cached));
    }

    /// A freshly read stopped snapshot is display state, not a live credential.
    /// Repeated render-time authority checks must retain it so the ensure path
    /// neither blanks the calm stopped UI nor starts another fetch every frame.
    #[test]
    fn stopped_snapshot_survives_authority_checks_without_refetch() {
        let machine = stopped_machine();
        let mut panel = InteropPanel::default();
        panel.select_machine(machine.id());
        let mut stopped = snapshot_for(machine.id());
        stopped.lifecycle = LifecycleState::Stopped;
        stopped.can_begin_pairing = false;
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(stopped), None));
        let settled_generation = panel.generation;

        for _ in 0..3 {
            assert!(!panel.drop_code_without_authority(&machine));
            assert!(!panel.needs_refresh(&machine));
            assert!(!panel.refresh_requested());
            assert!(panel.snapshot.is_some());
            assert!(!panel.loading);
            assert_eq!(panel.generation, settled_generation);
        }
    }

    /// Keeping a calm stopped snapshot must not weaken revocation: a stale
    /// running/authorized snapshot or a real pairing code is still destroyed.
    #[test]
    fn stopped_machine_still_invalidates_live_or_stale_authority() {
        let machine = stopped_machine();
        let mut stale = InteropPanel::default();
        stale.select_machine(machine.id());
        let generation = stale.begin();
        assert!(stale.apply(generation, Ok(snapshot_for(machine.id())), None));
        assert!(stale.drop_code_without_authority(&machine));
        assert!(stale.snapshot.is_none());

        let mut credentialed = InteropPanel::default();
        credentialed.select_machine(machine.id());
        let mut stopped = snapshot_for(machine.id());
        stopped.lifecycle = LifecycleState::Stopped;
        stopped.can_begin_pairing = false;
        let generation = credentialed.begin();
        assert!(credentialed.apply(generation, Ok(stopped), None));
        credentialed.code = Some(GuestPairingCode {
            hex: "ab".repeat(32),
            grouped: "abab".to_owned(),
            expires_in_ms: 60_000,
            attempts_left: 3,
        });
        assert!(credentialed.drop_code_without_authority(&machine));
        assert!(credentialed.snapshot.is_none());
        assert!(credentialed.code.is_none());
    }

    /// 虚拟机生命周期变了，旧快照必须被标记为需要重新读取。
    ///
    /// 回归点：旧实现只在快照为空时读取一次，停止虚拟机后仍显示“已连接”。
    #[test]
    fn lifecycle_change_marks_the_snapshot_stale() {
        let machine = stopped_machine();
        let mut panel = InteropPanel::default();
        panel.select_machine(machine.id());
        let generation = panel.begin();
        // 停止前读到的快照说“运行中”。
        assert!(panel.apply(generation, Ok(snapshot_for(machine.id())), None));
        assert!(panel.needs_refresh(&machine));
        // 重新读取完成前不展示旧事实（否则会短暂渲染“已连接”）。
        panel.invalidate_stale();
        assert!(panel.snapshot.is_none());

        // 重新读到停止状态的快照后不再重复刷新。
        let generation = panel.begin();
        let mut stopped = snapshot_for(machine.id());
        stopped.lifecycle = taovm_domain::LifecycleState::Stopped;
        stopped.channel.listening = false;
        assert!(panel.apply(generation, Ok(stopped), None));
        assert!(!panel.needs_refresh(&machine));
    }

    /// `stop → start` 后生命周期仍是 Running，但运行代次已换：旧快照与旧码作废。
    ///
    /// 回归点：只比 lifecycle 时，重启后的页面会继续显示上一轮的会话与配对码。
    #[test]
    fn run_binding_change_after_restart_invalidates_snapshot_and_code() {
        use taovm_domain::LifecycleState;
        let id = MachineId::new_v4();
        let mut panel = InteropPanel::default();
        panel.select_machine(id);
        panel.code = Some(GuestPairingCode {
            hex: "12".repeat(32),
            grouped: "1212".to_owned(),
            expires_in_ms: 60_000,
            attempts_left: 5,
        });
        panel.code_expires_at = Some(now().saturating_add_millis(60_000));
        let mut snapshot = snapshot_for(id);
        snapshot.channel.run_generation = Some(1);
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(snapshot), None));

        // 同一生命周期、同一 Tools 开关，仅代次不同（第一轮运行 → 第二轮）。
        let recorded = panel.snapshot.as_ref().expect("snapshot applied");
        assert!(!snapshot_is_stale(
            recorded,
            LifecycleState::Running,
            true,
            Some(1)
        ));
        assert!(snapshot_is_stale(
            recorded,
            LifecycleState::Running,
            true,
            Some(2)
        ));

        panel.invalidate_stale();
        assert!(panel.snapshot.is_none());
        assert!(
            panel.code.is_none(),
            "the old pairing code must die with the old run"
        );
        assert!(panel.code_expires_at.is_none());
    }

    /// 配置里的 Tools 开关变化也要触发刷新（按钮不能继续可点）。
    ///
    /// 回归点：适配器不感知 `spec.guest_tools`，旧实现只在 lifecycle 变化时刷新。
    #[test]
    fn tools_switch_change_marks_the_snapshot_stale() {
        use taovm_application::GuestBlocker;
        use taovm_domain::LifecycleState;
        let id = MachineId::new_v4();
        let enabled = snapshot_for(id);
        assert!(!snapshot_is_stale(
            &enabled,
            LifecycleState::Running,
            true,
            None
        ));
        // 配置刚关闭，快照却说可用：必须刷新。
        assert!(snapshot_is_stale(
            &enabled,
            LifecycleState::Running,
            false,
            None
        ));

        let mut disabled = snapshot_for(id);
        disabled.blockers.push(GuestBlocker::new(
            GuestBlockerCode::GuestToolsDisabled,
            "这台虚拟机的配置关闭了 TaoVM Tools",
            "启用 Tools 后再配对",
        ));
        disabled.can_begin_pairing = false;
        assert!(!snapshot_is_stale(
            &disabled,
            LifecycleState::Running,
            false,
            None
        ));
        // 配置刚打开，旧快照的“已关闭”阻断也要作废。
        assert!(snapshot_is_stale(
            &disabled,
            LifecycleState::Running,
            true,
            None
        ));
    }

    /// 通道从未绑定过运行时，快照没有代次，不能因此反复刷新。
    #[test]
    fn missing_bound_generation_does_not_loop_the_refresh() {
        use taovm_domain::LifecycleState;
        let snapshot = snapshot_for(MachineId::new_v4());
        assert!(snapshot.channel.run_generation.is_none());
        assert!(!snapshot_is_stale(
            &snapshot,
            LifecycleState::Running,
            true,
            Some(9)
        ));
    }

    /// 没有授权（例如运行秘密被收回）时，刷新得到的快照必须清掉旧配对码。
    #[test]
    fn refresh_without_authority_discards_a_stale_code() {
        let mut panel = InteropPanel::default();
        let id = MachineId::new_v4();
        panel.select_machine(id);
        panel.code = Some(GuestPairingCode {
            hex: "ef".repeat(32),
            grouped: "efef".to_owned(),
            expires_in_ms: 60_000,
            attempts_left: 5,
        });
        panel.code_expires_at = Some(now().saturating_add_millis(60_000));

        let mut unauthorized = snapshot_for(id);
        unauthorized.can_begin_pairing = false;
        // 适配器可能还挂着配对窗口（例如 Tools 刚被关闭），这也不能让旧码复活。
        unauthorized.channel.pairing = Some(GuestPairingWindow {
            expires_in_ms: 30_000,
            attempts_left: 3,
        });
        let generation = panel.begin();
        assert!(panel.apply(generation, Ok(unauthorized), None));
        assert!(panel.code.is_none());
        assert!(panel.code_expires_at.is_none());
        assert_eq!(panel.code_state(), PairingCodeState::None);

        // 即使后端把码和“不可配对”的怏照一起退回来，也不展示这个码。
        let mut unauthorized = snapshot_for(id);
        unauthorized.can_begin_pairing = false;
        panel.code = Some(GuestPairingCode {
            hex: "34".repeat(32),
            grouped: "3434".to_owned(),
            expires_in_ms: 60_000,
            attempts_left: 5,
        });
        panel.code_expires_at = Some(now().saturating_add_millis(60_000));
        let generation = panel.begin();
        assert!(panel.apply(
            generation,
            Ok(unauthorized),
            Some(GuestPairingCode {
                hex: "56".repeat(32),
                grouped: "5656".to_owned(),
                expires_in_ms: 60_000,
                attempts_left: 5,
            })
        ));
        assert!(
            panel.code.is_none(),
            "an unauthorized snapshot must not display a fresh code"
        );
    }

    /// 最简机器记录：只用于生命周期与配置开关断言。
    fn stopped_machine() -> Machine {
        use taovm_domain::{
            GuestArch, GuestFamily, GuestProfile, HostPlatform, MachineName, MachineSpec,
        };
        Machine::create(
            MachineId::new_v4(),
            MachineSpec::new(
                MachineName::parse("互通测试").unwrap(),
                GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64),
            ),
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap()
    }
}
