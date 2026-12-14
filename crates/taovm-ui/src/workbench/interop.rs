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
use std::time::Duration;
use taovm_application::{
    GuestBlockerCode, GuestChannelStatus, GuestInteropSnapshot, GuestPairingCode,
    GuestPairingWindow, GuestRevokeOutcome,
};
use taovm_domain::{LifecycleState, Machine, MachineId, Timestamp};

use super::overview::now;
use super::{BusyKind, ToastKind, Workbench};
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
}

/// 互通页的取景器状态。
#[derive(Default)]
pub(super) struct InteropPanel {
    machine: Option<MachineId>,
    snapshot: Option<GuestInteropSnapshot>,
    code: Option<GuestPairingCode>,
    /// 当前配对码的到期时刻；界面用它判断是否已过期，而不是永远显示
    /// 申请时的倒计时。
    code_expires_at: Option<Timestamp>,
    loading: bool,
    generation: u64,
    error: Option<UiError>,
    confirm: Option<InteropConfirm>,
}

impl InteropPanel {
    /// 切换选中机器时丢弃上一台的结果；配对码绝不能跨机器保留。
    pub(super) fn select_machine(&mut self, id: MachineId) {
        if self.machine == Some(id) {
            return;
        }
        self.machine = Some(id);
        self.snapshot = None;
        self.code = None;
        self.code_expires_at = None;
        self.error = None;
        self.confirm = None;
        self.loading = false;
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

    /// 应用一次动作结果。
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
                // 旧配对码只属于它申请时的那一代运行。刷新时如果通道已经换成
                // 新一代（g1 → g2），即使新一代的窗口也开着，也不能继续显示旧码：
                // 它绑定的是旧运行秘密。这里比较的是两个快照的运行代次；本次调用
                // 新返回的 `Some(code)` 会在下面重新填入，因此“新码可显示”不受影响。
                let previous_generation = self
                    .snapshot
                    .as_ref()
                    .and_then(|previous| previous.channel.run_generation);
                if previous_generation != snapshot.channel.run_generation {
                    self.clear_code();
                }
                // 快照说“现在不能开始配对”时，任何仍在显示的旧配对码立即失效。
                // 这覆盖运行秘密被收回、Tools 被关闭、监听失败等：即使适配器还
                // 挂着窗口，界面也不能把一个不可用的码当成仍然有效的授权。
                if !authorized {
                    self.clear_code();
                }
                self.snapshot = Some(snapshot);
                match code {
                    // 后端同时返回了码与“不可配对”时，不可配对优先：绝不展示
                    // 一个应用层已经判定用不了的授权。
                    Some(code) if authorized => {
                        self.code_expires_at =
                            Some(now().saturating_add_millis(code.expires_in_ms as i64));
                        self.code = Some(code);
                    }
                    Some(_) => {}
                    // 刷新后窗口已经不在了，旧配对码必须一起丢弃：继续显示它
                    // 等于宣称一个已经失效的授权。
                    None if !window_open => {
                        self.code = None;
                        self.code_expires_at = None;
                    }
                    None => {}
                }
                true
            }
            Err(error) => {
                self.error = Some(error);
                false
            }
        }
    }

    /// 丢弃配对码（取消窗口、停止通道、切换机器时使用）。
    fn clear_code(&mut self) {
        self.code = None;
        self.code_expires_at = None;
    }

    /// 面板里的事实是否已经不对应当前机器，需要重新读取。
    ///
    /// 三条规则分别覆盖：生命周期变化（停止/重启）、Tools 开关切换，以及
    /// `stop → start` 后生命周期同为 Running 但运行代次已经换掉。只看
    /// lifecycle 会漏掉后两种，旧会话与旧配对码就会继续显示。
    /// 这里只判断、不发起请求，避免渲染路径产生副作用。
    pub(super) fn needs_refresh(&self, machine: &Machine) -> bool {
        let Some(snapshot) = self.snapshot.as_ref() else {
            return false;
        };
        snapshot_is_stale(
            snapshot,
            machine.state(),
            machine.spec().guest_tools,
            current_generation(machine),
        )
    }

    /// 事实已不对应当前机器：丢弃快照与配对码，等待重新读取。
    ///
    /// 代次变化（`stop → start`）或 Tools 开关切换后，旧配对码不可能再完成
    /// 配对；只清快照会让旧码继续以“仍有效”的倒计时显示。页面回到
    /// “正在读取”状态，配对码必须与它所属的运行绑定一起失效。
    pub(super) fn invalidate_stale(&mut self) {
        self.snapshot = None;
        self.clear_code();
    }

    /// 失去授权后立即丢弃配对码。
    ///
    /// 虚拟机停止或 Tools 被关闭时，配对窗口已经不可能完成：继续显示倒计时
    /// 等于宣称一个仍然有效的授权。这里不等适配器超时，也不要求用户刷新。
    /// 返回是否真的清掉了配对码，供调用方决定是否重绘。
    pub(super) fn drop_code_without_authority(&mut self, machine: &Machine) -> bool {
        if self.code.is_none() {
            return false;
        }
        if pairing_authorized(machine.state(), machine.spec().guest_tools) {
            // 已确认的凭据消失会由刷新后的快照（can_begin_pairing=false）
            // 处理；这里只看不需要远端事实的两个开关。
            return false;
        }
        self.clear_code();
        true
    }

    /// 焦点/窗口状态改变后丢弃旧快照，但保留配对码；下一次渲染会重新读取
    /// 真实的 text 状态。不能清配对码，否则切换焦点会误报授权失效。
    pub(super) fn mark_snapshot_stale(&mut self) {
        self.snapshot = None;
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
        "limit_exceeded" => "超过 24 KiB 文本上限，未发送".to_owned(),
        "duplicate_content" => "与最近一次同步的内容重复，已抑制".to_owned(),
        "unsupported_capability" => "双方未协商文本剪贴板能力，未发送".to_owned(),
        "policy_denied" => "本地策略拒绝了这份内容".to_owned(),
        other => other.to_owned(),
    }
}

/// 协议能力名 → 中文标签。未知名称原样返回，不做猜测性归类。
pub(super) fn capability_label(name: &str) -> String {
    match name {
        "pairing" => "配对".to_owned(),
        "connection_state" => "连接状态".to_owned(),
        "heartbeat" => "心跳".to_owned(),
        "revocation" => "撤销".to_owned(),
        "clipboard_text" => "文本剪贴板".to_owned(),
        "clipboard_image" => "图片剪贴板（未接入）".to_owned(),
        "clipboard_files" => "文件剪贴板（未接入）".to_owned(),
        "file_transfer" => "文件传输（未接入）".to_owned(),
        other => other.to_owned(),
    }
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
            self.interop.invalidate_stale();
            // `loading` 也做闸门：渲染路径每帧都会调用这里，没有闸门就会在
            // 适配器返回前反复发起请求（每次都是一个后台任务）。
            if !self.interop.loading {
                self.request_interop_snapshot(machine.id(), cx);
            }
            return;
        }
        if self.interop.snapshot.is_none() && !self.interop.loading && self.interop.error.is_none()
        {
            self.request_interop_snapshot(machine.id(), cx);
        }
    }

    /// 显式刷新（用户点击或失败后重试）。
    pub(super) fn refresh_interop(&mut self, cx: &mut Context<Self>) {
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.interop.error = None;
        self.request_interop_snapshot(machine.id(), cx);
        cx.notify();
    }

    /// 读取快照；结果按代数丢弃过期响应。
    fn request_interop_snapshot(&mut self, id: MachineId, cx: &mut Context<Self>) {
        let generation = self.interop.begin();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.guest_interop(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.interop
                    .apply(generation, result.map_err(UiError::from), None);
                cx.notify();
            });
        })
        .detach();
    }

    /// 用户主动开始首次配对：唯一的配对码来源。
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
                            this.show_toast("配对窗口已开启", ToastKind::Info, cx);
                            // 通道可能刚刚建立；重新声明当前窗口焦点，让文本
                            // 协调器绑定到这次运行。
                            this.reset_text_focus(cx);
                            // 到期时重绘一次，页面会把“剩余 N 秒”切成“已过期”，
                            // 而不是把申请时的倒计时一直停在那里。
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
        let generation = self.interop.begin();
        self.interop.clear_code();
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
        assert!(panel.apply(generation, Ok(snapshot_for(id)), Some(code)));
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

    /// 构造一个最小快照，供代数测试。
    fn snapshot_for(id: MachineId) -> GuestInteropSnapshot {
        GuestInteropSnapshot {
            machine_id: id,
            machine_name: "测试".to_owned(),
            lifecycle: taovm_domain::LifecycleState::Running,
            observation_confirmed: true,
            channel: GuestChannelStatus::default(),
            text: taovm_application::GuestTextStatus::default(),
            blockers: Vec::new(),
            bootstrap: taovm_application::GuestBootstrap {
                family: taovm_domain::GuestFamily::Linux,
                steps: Vec::new(),
            },
            notes: Vec::new(),
            can_begin_pairing: true,
        }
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
