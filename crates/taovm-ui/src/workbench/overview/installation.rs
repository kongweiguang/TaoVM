// @author kongweiguang

//! Machine overview card for runtime binding and restore readiness.
//!
//! The normal view stays compact: one next step, the bound runtime, the
//! diskless result and the restore actions. Hashes, backend notes and check
//! lists are available behind one "详情" toggle. The card never claims an
//! install; it only reports what the backend actually observed.

use super::super::installation::{InstallationPanel, InstallationTask, RestoreSubmit, TaskStatus};
use super::Workbench;
use crate::components;
use crate::error::UiError;
use crate::settings::HostProbeInputs;
use ::gpui::{
    AnyElement, Context, Hsla, IntoElement, ParentElement as _, SharedString, Styled as _, div, px,
};
use gpui_kit::assets::IconName;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use taovm_application::install::{
    RestoreInstallPhase, RestoreInstallProgress, RestoreInstallResult, RestoreRetryOffer,
};
use taovm_application::restore::{
    RestoreCheckStatus, RestoreMode, RestorePreflightResult, RestorePreparationState,
};
use taovm_application::runtime::MachineRuntimeStatus;
use taovm_domain::{LifecycleState, Machine};

/// Friendly runtime name for the compact view. Full identity and digest are in
/// the diagnostics section.
fn friendly_runtime_name(label: &str) -> String {
    if label.contains("stambha-arm64-preview.3") {
        "Stambha preview.3".to_owned()
    } else {
        label.split(" (").next().unwrap_or(label).to_owned()
    }
}

/// One short status label for the diskless action.
fn diskless_status_label(panel: &InstallationPanel) -> &'static str {
    match panel
        .current_diskless()
        .map(|task| task.status)
        .unwrap_or(TaskStatus::Idle)
    {
        TaskStatus::Idle => "未检查",
        TaskStatus::Running
            if panel
                .current_diskless()
                .is_some_and(|task| task.cancel_requested) =>
        {
            "正在取消"
        }
        TaskStatus::Running => "检查中",
        TaskStatus::Ready
            if panel
                .current_diskless()
                .and_then(|task| task.value.as_ref())
                .is_some_and(|result| result.ok) =>
        {
            "通过"
        }
        TaskStatus::Ready => "未通过",
        TaskStatus::Failed => "失败",
        TaskStatus::Cancelled => "已取消",
    }
}

/// Use the latest successful recovery read to choose the prompt. The installed
/// status row is sufficient once the machine reaches Ready.
fn next_step(panel: &InstallationPanel, status: &MachineRuntimeStatus) -> Option<&'static str> {
    if !status.bound {
        return Some("下一步：选择并绑定运行环境。");
    }
    if !status.ready {
        return Some("下一步：处理运行环境问题。");
    }
    let status = panel
        .current_status()
        .filter(|task| task.status == TaskStatus::Ready)
        .and_then(|task| task.value.as_ref())?;
    if status.recovery_exists {
        if status.stage.as_deref() == Some("ready") {
            return None;
        }
        return Some(match status.preparation_state {
            RestorePreparationState::Current if status.active => {
                "后台安装任务正在运行；查看下方进度或请求取消。"
            }
            RestorePreparationState::Current if status.retry.is_some() => {
                "恢复需要显式重试确认；查看下方风险说明。"
            }
            RestorePreparationState::Current if status.start_allowed() => {
                "下一步：在下方逐项确认介质条款后继续。"
            }
            RestorePreparationState::Current => "查看下方恢复状态；先处理进程对账或未满足项。",
            RestorePreparationState::Changed => {
                "恢复目录已准备，但机器记录已变更；查看下方变更说明。"
            }
            RestorePreparationState::Blocked => {
                "已有恢复准备与当前机器不一致；执行保持禁止，先处理变更。"
            }
        });
    }
    if panel
        .current_prepare()
        .map(|task| task.status)
        .unwrap_or(TaskStatus::Idle)
        == TaskStatus::Running
    {
        return Some("正在准备恢复目录…");
    }
    if panel
        .current_prepare()
        .and_then(|task| task.value.as_ref())
        .is_some()
    {
        return Some("恢复准备完成；系统尚未安装。");
    }
    if panel
        .current_preflight()
        .map(|task| task.status)
        .unwrap_or(TaskStatus::Idle)
        == TaskStatus::Running
    {
        return Some("正在恢复预检…");
    }
    if panel.current_mode().is_none() {
        return Some("下一步：选择恢复模式并预检。");
    }
    let Some(preflight) = panel
        .current_preflight()
        .and_then(|task| task.value.as_ref())
    else {
        return Some("下一步：进行恢复预检。");
    };
    if !preflight.prepare_allowed {
        return Some("下一步：处理预检未满足项。");
    }
    Some("下一步：准备恢复目录。")
}

/// How a completed macOS installation participates in the Overview layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadyInstallationPresentation {
    /// One calm stopped-system card replaces both installation and desktop cards.
    Summary,
    /// The existing restore/runtime card remains available on explicit request.
    Details,
    /// A running session needs only its desktop strip and resource metrics.
    Hidden,
}

/// Select one Ready presentation for both the installation renderer and its parent.
/// Only a completed, current `ready` read qualifies; active tasks, runtime errors,
/// reconciliation warnings and changed preparation state keep the full card so the
/// compact layout can never hide a blocker or stale success.
pub(super) fn ready_installation_presentation(
    panel: &InstallationPanel,
    lifecycle: LifecycleState,
) -> Option<ReadyInstallationPresentation> {
    let task = panel
        .current_status()
        .filter(|task| task.status == TaskStatus::Ready)?;
    let status = task.value.as_ref()?;
    if !status.recovery_exists || status.stage.as_deref() != Some("ready") || status.active {
        return None;
    }
    let needs_attention = panel.runtime_loading
        || panel.runtime_error.is_some()
        || panel
            .runtime_status
            .as_ref()
            .is_some_and(|runtime| !runtime.ready)
        || status.preparation_state != RestorePreparationState::Current
        || status.retry.is_some()
        || status.pending_launch.is_some()
        || status.reconciliation.blocks_launch()
        || !status.changes.is_empty();
    if needs_attention {
        return None;
    }
    if lifecycle == LifecycleState::Stopped {
        Some(if panel.show_details {
            ReadyInstallationPresentation::Details
        } else {
            ReadyInstallationPresentation::Summary
        })
    } else if lifecycle.is_active() {
        Some(ReadyInstallationPresentation::Hidden)
    } else {
        // Crashed and other non-active states still need their full explanation;
        // only an explicitly Stopped machine gets the calm Ready summary.
        None
    }
}

/// Compact view of the launch gate. Grouping the facts keeps the display helper
/// testable without constructing a full preflight result; technical rows stay in
/// the details section.
#[derive(Debug, Clone, Copy)]
struct LaunchGateView {
    media_plan_ready: bool,
    historical_digest_matches: bool,
    actual_digest_verified: bool,
    memory: Option<RestoreCheckStatus>,
    api: Option<RestoreCheckStatus>,
    partition: Option<RestoreCheckStatus>,
    space: Option<RestoreCheckStatus>,
    launch_met: bool,
}

impl LaunchGateView {
    /// Extract the compact facts from one preflight result.
    fn from_result(result: &RestorePreflightResult) -> Self {
        let status = |id: &str| {
            result
                .checks
                .iter()
                .find(|check| check.id == id)
                .map(|check| check.status)
        };
        Self {
            media_plan_ready: result.media_plan_ready,
            historical_digest_matches: result.historical_digest_matches,
            actual_digest_verified: result.actual_digest_verified,
            memory: status("PF-022"),
            api: status("PF-023"),
            partition: status("PF-025"),
            space: status("PF-050"),
            launch_met: result.launch_prerequisites_met,
        }
    }

    /// Only conditions that are actually unmet, so a passing host does not read
    /// as if every requirement failed.
    fn unmet(self) -> Vec<&'static str> {
        if self.launch_met {
            return Vec::new();
        }
        let mut reasons = Vec::new();
        if !self.media_plan_ready {
            reasons.push("介质或运行时未就绪");
        }
        if !self.historical_digest_matches {
            reasons.push("历史绑定与镜像库不一致");
        }
        if !self.actual_digest_verified {
            reasons.push("实际摘要未核对（准备时重算）");
        }
        if self.memory != Some(RestoreCheckStatus::Pass) {
            reasons.push("宿主内存/提交余量未通过");
        }
        if self.api != Some(RestoreCheckStatus::Pass) {
            reasons.push("WHPX API 未确认");
        }
        if self.partition != Some(RestoreCheckStatus::Pass) {
            reasons.push("临时 WHPX 分区自检未通过");
        }
        if self.space == Some(RestoreCheckStatus::Fail) {
            reasons.push("磁盘空间不足");
        }
        if reasons.is_empty() {
            reasons.push("启动前置未满足");
        }
        reasons
    }
}

/// Extract the compact launch blockers from one preflight result.
fn launch_unmet_labels(result: &RestorePreflightResult) -> Vec<&'static str> {
    LaunchGateView::from_result(result).unmet()
}

/// Reasons the media-execution gate is closed, in a stable display order.
///
/// "Not authorized" is only one of several independent gates: without an actual
/// digest, a reviewed source, a ready media plan or a matching runtime, the user
/// must not be told that granting authorization alone would allow execution.
fn media_blocker_labels(
    media_plan_ready: bool,
    runtime_matches_binding: bool,
    historical_digest_matches: bool,
    actual_digest_verified: bool,
    source_trusted: bool,
    media_execution_authorized: bool,
) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if !media_plan_ready {
        reasons.push("介质计划未就绪");
    }
    if !runtime_matches_binding {
        reasons.push("运行时与绑定不一致");
    }
    if !historical_digest_matches {
        reasons.push("历史绑定与镜像库不一致");
    }
    if !actual_digest_verified {
        reasons.push("未做实际摘要核对");
    }
    if !source_trusted {
        reasons.push("来源未锁定到内置 Apple 参考记录");
    }
    if !media_execution_authorized {
        reasons.push("未获用户执行授权");
    }
    reasons
}

/// Reasons for one preflight result; used by the details row.
fn media_execution_blockers(result: &RestorePreflightResult) -> Vec<&'static str> {
    media_blocker_labels(
        result.media_plan_ready,
        result.runtime_matches_binding,
        result.historical_digest_matches,
        result.actual_digest_verified,
        result.source_trusted,
        result.media_execution_authorized,
    )
}

/// Short hash display, used only when diagnostics are expanded.
fn short_hash(hash: &str) -> String {
    if hash.len() > 16 {
        format!("{}…{}", &hash[..8], &hash[hash.len() - 8..])
    } else {
        hash.to_owned()
    }
}

/// One label/value row for the compact status and diagnostics.
fn info_row(
    cx: &Context<Workbench>,
    label: &'static str,
    value: impl Into<SharedString>,
) -> AnyElement {
    h_flex()
        .w_full()
        .items_start()
        .justify_between()
        .gap_3()
        .py_1()
        .child(
            div()
                .text_size(px(components::TEXT_CONTROL))
                .text_color(cx.theme().muted_foreground)
                .child(label),
        )
        .child(
            div()
                .max_w(px(430.))
                .text_size(px(components::TEXT_CONTROL))
                .line_height(px(17.))
                .text_color(cx.theme().foreground)
                .child(value.into()),
        )
        .into_any_element()
}

/// Inline error with human-readable recovery guidance; internal wire codes
/// stay in the diagnostic model instead of the primary banner.
fn inline_error(cx: &Context<Workbench>, error: &UiError) -> AnyElement {
    v_flex()
        .w_full()
        .gap_1()
        .p_3()
        .rounded(px(8.))
        .bg(cx.theme().danger.alpha(0.08))
        .border_1()
        .border_color(cx.theme().danger.alpha(0.35))
        .child(
            div()
                .text_size(px(components::TEXT_CONTROL))
                .font_semibold()
                .text_color(cx.theme().danger)
                .child(error.message.clone()),
        )
        .when_some(error.hint.clone(), |this, hint| {
            this.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().muted_foreground)
                    .child(hint),
            )
        })
        .into_any_element()
}

/// Short bytes label for progress; never used for thresholds.
fn progress_bytes(processed: u64, total: Option<u64>) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    match total {
        Some(total) if total > 0 => format!(
            "{:.1} / {:.1} GiB",
            processed as f64 / GIB,
            total as f64 / GIB
        ),
        _ => format!("{:.1} GiB", processed as f64 / GIB),
    }
}

/// Whether the retry button may run: all three shared confirmations, the exact
/// attempt confirmation, and no running task are required. Extracted so tests
/// can assert the same gate the view uses instead of only checking labels.
fn retry_action_ready(consent_ready: bool, retry_confirmed: bool, running: bool) -> bool {
    consent_ready && retry_confirmed && !running
}

/// Why a destructive retry button is disabled. The text names every unmet
/// confirmation (three shared items plus the exact attempt) so a click is never
/// silently ignored.
fn retry_block_reason(
    missing: &[&str],
    retry_confirmed: bool,
    running: bool,
    next_attempt: u32,
) -> String {
    if running {
        return "后台安装任务正在运行；结束后再重新确认重试。".to_owned();
    }
    let mut reasons = Vec::new();
    if !missing.is_empty() {
        reasons.push(format!("还需逐项确认：{}", missing.join("、")));
    }
    if !retry_confirmed {
        reasons.push(format!("还需勾选第 {next_attempt} 次尝试的风险确认"));
    }
    if reasons.is_empty() {
        format!("三项授权与第 {next_attempt} 次尝试均已确认；点击后开始本次重试。")
    } else {
        format!("不能重试：{}", reasons.join("；"))
    }
}

/// One progress line. Serial percent and byte progress are separate facts; the
/// line never invents a percentage when only one of them is known. Known TCG
/// steps show a concise Chinese activity label, while unknown future steps fall
/// back to the phase label plus the raw identifier for diagnostics.
pub(super) fn progress_line(progress: &RestoreInstallProgress) -> String {
    let phase_label = progress.phase.label();
    let detail = progress.detail.trim();
    let step_label = progress.step_label();
    let activity = if !detail.is_empty() && detail != phase_label && Some(detail) != step_label {
        detail
    } else if let Some(label) = step_label {
        label
    } else {
        detail
    };
    let mut parts = vec![phase_label.to_owned()];
    if !activity.is_empty() && activity != phase_label {
        parts.push(activity.to_owned());
    }
    if let Some(percent) = progress.percent {
        parts.push(format!("{percent}%"));
    } else if let (Some(processed), Some(total)) = (progress.processed_bytes, progress.total_bytes)
    {
        parts.push(progress_bytes(processed, Some(total)));
    } else if let Some(processed) = progress.processed_bytes {
        parts.push(progress_bytes(processed, None));
    }
    // 未知步骤没有中文映射时才追加原始标识；失败/等待等已有人工说明时不再
    // 拼接原始串口文本，避免界面和记录被技术字段淹没。
    if step_label.is_none()
        && (detail.is_empty() || detail == phase_label)
        && let Some(step) = progress
            .step
            .as_deref()
            .map(str::trim)
            .filter(|step| !step.is_empty())
    {
        parts.push(step.to_owned());
    }
    parts.join(" · ")
}

/// 将监督层稳定停止原因映射为简洁中文，避免结果行直接露出内部英文枚举值，
/// 让失败/取消后的退出状态与重试入口可读。
fn stop_reason_label(reason: Option<&str>) -> String {
    match reason.map(str::trim) {
        Some("process_exited") => "进程已退出".to_owned(),
        Some("user_cancelled") => "用户请求停止".to_owned(),
        Some("timer_expired") => "等待超时".to_owned(),
        Some("serial_unreadable") => "串口日志不可读".to_owned(),
        Some("qmp_handshake_failed") => "QMP 握手失败".to_owned(),
        Some("qmp_lost") => "QMP 连接丢失".to_owned(),
        Some("qmp_lost_after_exit") => "进程退出后 QMP 连接丢失".to_owned(),
        Some("terminated_by_handle") => "已按进程句柄终止".to_owned(),
        Some("qmp_stopped") => "已通过 QMP 停止".to_owned(),
        Some(other) if !other.is_empty() => other.to_owned(),
        _ => "无停止原因".to_owned(),
    }
}

/// Severity color for a restore check. Text labels are always shown beside it.
fn check_color(cx: &Context<Workbench>, status: RestoreCheckStatus) -> Hsla {
    match status {
        RestoreCheckStatus::Pass => cx.theme().success,
        RestoreCheckStatus::Warn => cx.theme().warning,
        RestoreCheckStatus::Fail => cx.theme().danger,
        RestoreCheckStatus::Unverified => cx.theme().muted_foreground,
    }
}

impl Workbench {
    /// Linux/Windows overview card. These families support image recognition,
    /// checksum verification and machine binding, but their install execution is
    /// not connected. The card deliberately does not read P09 recovery status,
    /// bind or show Stambha, EFI, Apple authorization or macOS capabilities.
    fn render_family_installation(&self, machine: &Machine, cx: &mut Context<Self>) -> AnyElement {
        let family = machine.spec().guest.family;
        let active = machine.state().is_active();
        let busy = self.busy.is_some();
        let image_line = match machine.spec().image.as_ref() {
            Some(binding) => format!(
                "安装镜像：{} · {} ({})",
                binding.display_name, binding.product_version, binding.product_build
            ),
            None => "安装镜像：尚未选择".to_owned(),
        };
        components::card(cx)
            .child(
                v_flex()
                    .w_full()
                    .min_w_0()
                    .p_4()
                    .gap_3()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .font_semibold()
                                            .child("安装"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(components::TEXT_CONTROL))
                                            .text_color(cx.theme().warning)
                                            .child("尚未接入"),
                                    ),
                            )
                            .child(
                                Button::new("family-image-edit")
                                    .secondary()
                                    .small()
                                    .label("更换镜像…")
                                    .disabled(active || busy)
                                    .when(active, |this| {
                                        this.tooltip("运行中不能更换安装镜像；先正常关机")
                                    })
                                    .when(busy, |this| {
                                        this.tooltip("另一个操作正在进行，完成后再更换")
                                    })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.open_image_rebind(cx)
                                    })),
                            ),
                    )
                    .child(components::hairline(cx))
                    .child(
                        div()
                            .text_size(px(12.))
                            .line_height(px(18.))
                            .text_color(cx.theme().foreground)
                            .child(format!(
                                "当前版本对 {} 只支持镜像识别、校验与建机绑定；安装执行尚未接入。",
                                family.label()
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(image_line),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "不会调用 macOS 恢复、Stambha、EFI 或 Apple 授权流程；这里不展示可绑定的运行环境。",
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "可从右侧“虚拟机信息”更换或移除绑定；已绑定的镜像仍会在镜像库显示使用关系。",
                            ),
                    ),
            )
            .into_any_element()
    }

    /// Render the single calm card for a stopped Ready macOS system. Historical
    /// restore and runtime evidence stays behind the quiet details toggle instead
    /// of being repeated beside an empty desktop card.
    fn render_ready_installation_summary(&self, cx: &mut Context<Self>) -> AnyElement {
        components::card(cx)
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .px_4()
                    .py_3()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .items_start()
                            .gap_2()
                            .child(components::status_dot(cx.theme().success))
                            .child(
                                v_flex()
                                    .min_w_0()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .font_semibold()
                                            .text_color(cx.theme().foreground)
                                            .child("系统已就绪"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .line_height(px(18.))
                                            .text_color(cx.theme().muted_foreground)
                                            .child("点击右上角「启动」后即可打开桌面"),
                                    ),
                            ),
                    )
                    .child(
                        Button::new("installation-details")
                            .ghost()
                            .compact()
                            .label("安装详情")
                            .tooltip("查看历史恢复与运行环境详情")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.installation.show_details = true;
                                cx.notify();
                            })),
                    ),
            )
            .into_any_element()
    }

    /// Render the "安装与恢复" card. Normal view is deliberately short; one
    /// details toggle reveals hashes and backend diagnostics.
    /// 按来宾路径呈现安装状态，并把同机桌面入口传入恢复卡片。
    pub(super) fn render_installation(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        // Linux x86_64 有自己的安装漏斗（Ubuntu），Windows 只有只读预检与显式
        // 授权门禁；两者都不复用 P09 的恢复状态、介质或 Apple 授权文案。
        if machine.spec().guest.family == taovm_domain::GuestFamily::Windows {
            return self.render_windows_installation(machine, cx);
        }
        match super::super::installation_chain_for(machine.spec().guest.family) {
            Some(super::super::InstallChain::Ubuntu) => {
                return self.render_ubuntu_installation(machine, cx);
            }
            Some(super::super::InstallChain::Macos) => {}
            None => return self.render_family_installation(machine, cx),
        }
        let panel = &self.installation;
        let ready_presentation = ready_installation_presentation(panel, machine.state());
        let post_install = panel
            .current_view()
            .is_some_and(|view| view.shows_restored_system());
        let title = if matches!(
            ready_presentation,
            Some(ReadyInstallationPresentation::Details)
        ) {
            "安装详情"
        } else if post_install {
            "系统启动与设置"
        } else {
            "安装与恢复"
        };
        let mut body = v_flex()
            .w_full()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_size(px(12.)).font_semibold().child(title)),
                    )
                    .child(
                        Button::new("installation-details")
                            .ghost()
                            .compact()
                            .label(if panel.show_details {
                                "收起详情"
                            } else {
                                "详情"
                            })
                            .tooltip("展开哈希、检查项和底层诊断；默认保持紧凑")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.installation.show_details = !this.installation.show_details;
                                cx.notify();
                            })),
                    ),
            )
            .child(components::hairline(cx));

        if panel.runtime_loading && panel.runtime_status.is_none() {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().muted_foreground)
                    .child("正在核对运行环境…"),
            );
        }
        if let Some(error) = panel.runtime_error.as_ref() {
            body = body.child(inline_error(cx, error));
            if panel.runtime_status.is_none() {
                body = body.child(
                    Button::new("runtime-status-retry")
                        .secondary()
                        .small()
                        .label("重新核对运行环境")
                        .on_click(
                            cx.listener(|this, _, _window, cx| this.retry_runtime_status(cx)),
                        ),
                );
            }
        }
        let Some(status) = panel.runtime_status.as_ref() else {
            if !panel.runtime_loading {
                body = body.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().muted_foreground)
                        .child("尚未读取运行环境。"),
                );
            }
            if let Some(restore) = self.render_restore_status(machine, false, cx) {
                body = body.child(restore);
            }
            return components::card(cx)
                .child(v_flex().w_full().min_w_0().p_4().gap_3().child(body))
                .into_any_element();
        };
        // Do not claim a calm Ready state before the runtime read has settled.
        // The full card above owns loading, errors and missing runtime evidence.
        if matches!(
            ready_presentation,
            Some(ReadyInstallationPresentation::Hidden)
        ) {
            return div().into_any_element();
        }
        if matches!(
            ready_presentation,
            Some(ReadyInstallationPresentation::Summary)
        ) {
            return self.render_ready_installation_summary(cx);
        }

        if !post_install || !status.ready || panel.show_details {
            if !post_install && let Some(step) = next_step(panel, status) {
                body = body.child(
                    div()
                        .w_full()
                        .text_size(px(12.))
                        .line_height(px(18.))
                        .text_color(cx.theme().foreground)
                        .child(step),
                );
            }
            body = body.child(self.render_runtime_binding(machine, status, cx));
        }
        // One recovery status card only: persisted preparation, media receipt and
        // process reconciliation are read from one value, never rendered twice.
        if let Some(restore) = self.render_restore_status(machine, status.bound && status.ready, cx)
        {
            body = body.child(restore);
        }
        if status.bound
            && status.ready
            && panel.current_status().is_some_and(|task| {
                task.status == TaskStatus::Ready
                    && task
                        .value
                        .as_ref()
                        .is_some_and(|status| !status.recovery_exists)
            })
        {
            body = body.child(self.render_restore_actions(cx));
        }
        if panel.show_details {
            body = body.child(self.render_installation_details(status, cx));
        }
        components::card(cx)
            .child(v_flex().w_full().min_w_0().p_4().gap_3().child(body))
            .into_any_element()
    }

    /// Compact runtime status. Diagnostics (hash/source notes) are not shown
    /// here; they live behind the details toggle.
    fn render_runtime_binding(
        &self,
        machine: &Machine,
        status: &MachineRuntimeStatus,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let panel = &self.installation;
        let mut body = v_flex().w_full().gap_2();
        if let Some(label) = status.runtime_label.as_ref() {
            body = body
                .child(info_row(cx, "运行环境", friendly_runtime_name(label)))
                .child(info_row(cx, "引导固件", status.firmware_label.clone()))
                .child(info_row(
                    cx,
                    "状态",
                    if status.ready {
                        "已就绪"
                    } else {
                        "需要处理"
                    },
                ));
            if status.ready {
                body = body.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().success)
                        .child("版本与固件已锁定。"),
                );
            } else {
                for blocker in status.blockers.iter().take(2) {
                    body = body.child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().danger)
                            .child(blocker.clone()),
                    );
                }
                if status.blockers.len() > 2 {
                    body = body.child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "另有 {} 项问题，展开详情查看。",
                                status.blockers.len() - 2
                            )),
                    );
                }
            }
        } else {
            body = body.child(
                div()
                    .text_size(px(12.))
                    .text_color(cx.theme().muted_foreground)
                    .child("尚未绑定运行环境。"),
            );
        }

        if let Some(error) = panel.registered_error.as_ref() {
            body = body.child(inline_error(cx, error)).child(
                Button::new("runtime-list-retry")
                    .secondary()
                    .small()
                    .label("重新读取已登记运行环境")
                    .on_click(
                        cx.listener(|this, _, _window, cx| this.retry_registered_runtimes(cx)),
                    ),
            );
        }
        if !status.bound {
            let registered = panel.registered.clone().unwrap_or_default();
            if panel.registered_loading {
                body = body.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().muted_foreground)
                        .child("正在读取已登记运行环境…"),
                );
            } else if registered.is_empty() {
                body = body.child(components::notice_panel(
                    cx,
                    "还没有可绑定的运行环境",
                    "到设置 → 运行环境导入受信任的 Stambha preview.3，再回到这里绑定。",
                ));
            } else {
                body = body
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().muted_foreground)
                            .child("选择已登记版本："),
                    )
                    .child(h_flex().w_full().flex_wrap().gap_2().children(
                        registered.into_iter().map(|registration| {
                            let id = registration.runtime_id;
                            let machine = machine.clone();
                            Button::new(format!("bind-runtime-{}", registration.runtime_id))
                                .secondary()
                                .small()
                                .label(format!(
                                    "绑定 {}",
                                    friendly_runtime_name(&registration.version)
                                ))
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.bind_runtime(&machine, id, cx)
                                }))
                        }),
                    ));
                let firmware_path = cx
                    .global::<HostProbeInputs>()
                    .0
                    .firmware_paths
                    .first()
                    .cloned()
                    .filter(|value| !value.trim().is_empty());
                body = body.child(
                    Button::new("bind-use-user-firmware")
                        .ghost()
                        .compact()
                        .selected(panel.use_user_firmware)
                        .label(if panel.use_user_firmware {
                            "使用本机 AMD 固件（只读）：是"
                        } else {
                            "使用本机 AMD 固件（只读）：否"
                        })
                        .disabled(firmware_path.is_none())
                        .tooltip(if firmware_path.is_some() {
                            "只读复用已知样本；绑定前会重新核对，实际执行仍需单独批准"
                        } else {
                            "先在设置 → 运行环境填写固件文件"
                        })
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.installation.use_user_firmware =
                                !this.installation.use_user_firmware;
                            cx.notify();
                        })),
                );
            }
        }

        body.into_any_element()
    }

    /// Existing recovery preparation card.
    ///
    /// It is rendered from the read-only status, not from an in-session
    /// A prepared recovery still needs a ready runtime before the start controls
    /// make sense; showing them earlier would be a fake entry that always fails.
    fn runtime_not_ready(cx: &Context<Self>) -> AnyElement {
        div()
            .w_full()
            .text_size(px(components::TEXT_CONTROL))
            .line_height(px(17.))
            .text_color(cx.theme().warning)
            .child("运行环境尚未就绪；先在上方处理绑定与校验，再回到本卡片继续。")
            .into_any_element()
    }

    /// Single recovery status card.
    ///
    /// It is rendered from one backend value (persisted preparation + media
    /// receipt + process reconciliation), so reopening the workbench cannot show
    /// two different "current" stages. It never writes or deletes recovery files.
    /// Authorization controls are only rendered when the backend says the current
    /// state may launch; a blocked/orphan/unknown process gets an explanation,
    /// not a fake retry button. The desktop action follows the same gate as the header.
    fn render_restore_status(
        &self,
        machine: &Machine,
        runtime_ready: bool,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let panel = &self.installation;
        let mut body = v_flex().w_full().gap_2();
        let mut visible = false;
        if panel
            .current_status()
            .map(|task| task.status)
            .unwrap_or(TaskStatus::Idle)
            == TaskStatus::Running
            && panel
                .current_status()
                .and_then(|task| task.value.as_ref())
                .is_none()
        {
            visible = true;
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().muted_foreground)
                    .child("正在读取恢复状态与进程对账…"),
            );
        }
        if let Some(error) = panel.current_status().and_then(|task| task.error.as_ref()) {
            visible = true;
            body = body.child(inline_error(cx, error)).child(
                Button::new("restore-status-retry")
                    .secondary()
                    .small()
                    .label("重新读取恢复状态")
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.retry_restore_status(cx);
                    })),
            );
        }
        let Some(status) = panel.current_status().and_then(|task| task.value.as_ref()) else {
            return visible.then(|| body.into_any_element());
        };
        if !status.recovery_exists {
            return visible.then(|| body.into_any_element());
        }
        let blocked = status.preparation_state == RestorePreparationState::Blocked
            || status.reconciliation.blocks_launch();
        let failed = matches!(status.stage.as_deref(), Some("failed" | "blocked"));
        let running = panel
            .current_view()
            .is_some_and(|view| view.install_running());
        let post_install = panel
            .current_view()
            .is_some_and(|view| view.shows_restored_system());
        let current_progress = panel
            .current_view()
            .and_then(|view| view.progress_snapshot());
        let installation_label = if post_install
            && status.post_install_phase.is_none()
            && status.stage.as_deref() != Some("ready")
        {
            "系统已恢复".to_owned()
        } else {
            status.installation_label.clone()
        };
        let stage_text = if running {
            current_progress.as_ref().map_or_else(
                || status.stage_label.clone(),
                |p| p.phase.label().to_owned(),
            )
        } else {
            status.stage_label.clone()
        };
        let tone = if blocked || failed {
            cx.theme().danger
        } else if status.preparation_state == RestorePreparationState::Changed
            || status.retry.is_some()
            || status.active
        {
            cx.theme().warning
        } else {
            cx.theme().success
        };
        body = body
            .child(components::hairline(cx))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_semibold()
                            .text_color(tone)
                            .child(if post_install { "启动状态" } else { "恢复状态" }),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .when(!post_install || panel.show_details, |this| this.child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(status.mode_label()),
                            ))
                            .child(
                                Button::new("restore-status-refresh")
                                    .ghost()
                                    .compact()
                                    .label("刷新")
                                    .tooltip("重新读取持久化状态并做一次只读进程对账")
                                    .disabled(running)
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.retry_restore_status(cx);
                                    })),
                            ),
                    ),
            )
            .child(info_row(cx, "阶段", stage_text))
            .when(!running || status.active, |this| this.child(info_row(cx, "下一步", status.next_action.clone())))
            .child(info_row(cx, "系统状态", installation_label))
            .when(!post_install || panel.show_details, |this| this
            .child(info_row(cx, "安装介质", status.media_label.clone()))
            .child(info_row(
                cx,
                "镜像摘要",
                if status.digest_verified {
                    "准备时已流式重算并匹配绑定"
                } else {
                    "准备记录未包含摘要核对"
                },
            )))
            .when(!post_install || panel.show_details || status.reconciliation.blocks_launch(), |this| this.child(info_row(
                cx,
                "进程对账",
                format!(
                    "{} · {}",
                    status.reconciliation.label(),
                    status.reconciliation_detail
                ),
            )))
            .when(!status.changes.is_empty(), |this| {
                this.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .text_color(tone)
                        .child("与准备时不一致："),
                )
                .children(status.changes.iter().map(|change| {
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().foreground)
                        .child(format!("· {change}"))
                }))
            })
            .when(blocked, |this| {
                this.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(16.))
                        .text_color(cx.theme().danger)
                        .child(
                            "此状态不允许新的启动；不要删除或覆盖恢复目录。先处理进程对账或机器变更。",
                        ),
                )
            });

        if let Some(pending) = status.pending_launch.as_ref() {
            let machine_id = status.machine_id;
            let confirmed = panel.current_abandon_confirmed();
            let abandoning = panel
                .current_view()
                .is_some_and(|view| view.abandon.status == TaskStatus::Running);
            body = body
                .child(components::hairline(cx))
                .child(
                    v_flex()
                        .w_full()
                        .gap_2()
                        .p_2()
                        .rounded(px(6.))
                        .bg(cx.theme().danger.alpha(0.06))
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .font_semibold()
                                .text_color(cx.theme().danger)
                                .child("启动许可无法证明；不会自动重新开盘"),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .line_height(px(16.))
                                .text_color(cx.theme().muted_foreground)
                                .child(pending.reason.clone()),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .line_height(px(16.))
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    "安全操作：先在任务管理器确认没有该运行时的 QEMU，再勾选并放弃本次启动许可。该操作只按现有串口证据写回退出，不删除 recovery/介质，也不会启动新进程；若发现候选 QEMU 会被拒绝。",
                                ),
                        )
                        .child(
                            Checkbox::new("restore-abandon-confirm")
                                .checked(confirmed)
                                .label("我已确认系统中没有该运行时的 QEMU")
                                .on_change(cx.listener(move |this, checked: &bool, _window, cx| {
                                    cx.stop_propagation();
                                    if this.installation.selected != Some(machine_id) {
                                        return;
                                    }
                                    if let Some(view) = this.installation.current_view_mut() {
                                        view.abandon_confirmed = *checked;
                                    }
                                    cx.notify();
                                })),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(if pending.can_abandon {
                                            "此入口不会按 PID 终止任何进程。"
                                        } else {
                                            "当前状态不能放弃；先重新对账或等待进程退出。"
                                        }),
                                )
                                .child(
                                    Button::new("restore-abandon-start")
                                        .secondary()
                                        .small()
                                        .label("放弃未确认启动")
                                        .disabled(
                                            !pending.can_abandon || !confirmed || abandoning,
                                        )
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            let Some(machine) = this.selected_machine() else {
                                                return;
                                            };
                                            this.abandon_restore_launch(&machine, cx);
                                        })),
                                ),
                        ),
                );
            if let Some(error) = panel
                .current_view()
                .and_then(|view| view.abandon.error.as_ref())
            {
                body = body.child(inline_error(cx, error));
            }
        }

        if running {
            let progress = current_progress.as_ref();
            let desktop = self.desktop_entry(machine);
            let machine_id = machine.id();
            let detail = match progress {
                Some(progress) => progress_line(progress),
                None => "后台任务正在运行；等待阶段回报".to_owned(),
            };
            body = body
                .child(components::hairline(cx))
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            v_flex().min_w_0().flex_1().gap_0p5().child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .line_height(px(17.))
                                    .text_color(cx.theme().foreground)
                                    .child(detail),
                            ),
                        )
                        .child(
                            Button::new("restore-open-desktop")
                                .secondary()
                                .small()
                                .icon(IconName::Monitor)
                                .label("打开桌面")
                                .disabled(desktop.is_err())
                                .tooltip(desktop.map_or_else(|reason| reason, |entry| entry.hint()))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.open_desktop_id(machine_id, window, cx);
                                })),
                        )
                        .child(
                            Button::new("restore-install-cancel")
                                .ghost()
                                .small()
                                .label(if post_install {
                                    "停止任务"
                                } else {
                                    "取消安装"
                                })
                                .disabled(
                                    panel
                                        .current_install()
                                        .is_some_and(|task| task.cancel_requested),
                                )
                                .tooltip("恢复阶段会先记录停止请求，再按句柄停止 QEMU 并写回状态")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.cancel_installation_task(InstallationTask::Install, cx)
                                })),
                        ),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(
                            if panel
                                .current_install()
                                .is_some_and(|task| task.cancel_requested)
                            {
                                "正在取消；状态写回完成前任务仍显示为运行中。"
                            } else {
                                "停止后会保留系统盘与当前进度。"
                            },
                        ),
                );
        } else if let Some(submit) = RestoreSubmit::from_status(status)
            && panel
                .current_status()
                .is_some_and(|task| task.status == TaskStatus::Ready)
        {
            body = body.child(if !runtime_ready {
                Self::runtime_not_ready(cx)
            } else if submit.phase.is_post_install() {
                Self::render_post_install_action(submit, cx)
            } else if let Some(offer) = submit.retry {
                self.render_retry_controls(submit, offer, cx)
            } else {
                self.render_install_authorization(submit, cx)
            });
        }

        if let Some(error) = panel.current_install().and_then(|task| task.error.as_ref()) {
            body = body.child(inline_error(cx, error));
        }
        if let Some(result) = panel.current_install().and_then(|task| task.value.as_ref()) {
            body = body.child(self.render_install_result(result, cx));
        }
        Some(body.into_any_element())
    }

    /// Shared three-item consent block used by initial install and every retry.
    /// It always reads the current per-machine draft and never auto-checks a box;
    /// the caller decides which action becomes available after all three are set.
    fn render_consent_controls(
        &self,
        machine_id: taovm_domain::MachineId,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let panel = &self.installation;
        let consent = panel.current_consent();
        let items = [
            (
                "install-consent-terms",
                "我已自行确认 Apple 授权与条款",
                consent.apple_terms,
            ),
            (
                "install-consent-network",
                "允许本次联网使用 Apple 签名服务",
                consent.network_signing,
            ),
            (
                "install-consent-source",
                "我确认所选 IPSW 与运行环境来源可信",
                consent.trusted_source,
            ),
        ];
        let mut body = v_flex().w_full().gap_2();
        for (id, label, selected) in items {
            body = body.child(Checkbox::new(id).checked(selected).label(label).on_change(
                cx.listener(move |this, checked: &bool, _window, cx| {
                    cx.stop_propagation();
                    if this.installation.selected != Some(machine_id) {
                        return;
                    }
                    let Some(view) = this.installation.current_view_mut() else {
                        return;
                    };
                    let draft = &mut view.consent;
                    match id {
                        "install-consent-terms" => draft.apple_terms = *checked,
                        "install-consent-network" => draft.network_signing = *checked,
                        _ => draft.trusted_source = *checked,
                    }
                    cx.notify();
                }),
            ));
        }
        body.into_any_element()
    }

    /// Three explicit confirmations plus one start button. The confirmation is
    /// cleared by the view when the request starts; it is not a saved setting.
    fn render_install_authorization(
        &self,
        submit: RestoreSubmit,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let panel = &self.installation;
        let consent = panel.current_consent();
        let missing = consent.missing();
        let ready = consent.all();
        let mut body = v_flex()
            .w_full()
            .gap_2()
            .p_2()
            .rounded(px(6.))
            .bg(cx.theme().warning.alpha(0.06))
            .child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .font_semibold()
                    .text_color(cx.theme().warning)
                    .child("本次安装需要你逐项确认（仅对这台机器、本次运行有效）"),
            )
            .child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(16.))
                    .text_color(cx.theme().muted_foreground)
                    .child(
                        "将使用已绑定的现有 IPSW 和单独的新系统盘；不会覆盖原盘、已有恢复目录或旧客户端数据。Apple 条款与授权需你自行确认，制作/恢复可能联网使用 Apple 签名服务。提交后三项确认立即清空；重试时必须重新逐项确认。",
                    ),
            )
            .child(self.render_consent_controls(submit.machine_id, cx));
        body = body.child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(16.))
                        .text_color(if ready {
                            cx.theme().muted_foreground
                        } else {
                            cx.theme().warning
                        })
                        .child(if ready {
                            "三项已确认；点击后由后台执行介质制作与恢复监督。".to_owned()
                        } else {
                            format!(
                                "确认不全，不能开始安装；还需逐项确认：{}",
                                missing.join("、")
                            )
                        }),
                )
                .child(
                    Button::new("restore-install-start")
                        .primary()
                        .small()
                        .label("开始安装")
                        .disabled(!ready)
                        .tooltip(if ready {
                            "先重新核对实际摘要、官方来源、受信运行时、WHPX 临时分区与空间"
                        } else {
                            "三项授权确认不全；需要用户逐项勾选后才可开始"
                        })
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.start_restore_install(submit, cx);
                        })),
                ),
        );
        body.into_any_element()
    }

    /// Destructive retry reuses the same three-item consent UI and additionally
    /// requires an explicit confirmation for this exact offer (preparation
    /// revision, phase and next attempt). It never auto-runs or inherits the
    /// previous confirmation; incomplete input disables the button with a reason.
    fn render_retry_controls(
        &self,
        submit: RestoreSubmit,
        offer: RestoreRetryOffer,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let panel = &self.installation;
        let label = offer.confirm_label();
        let consent = panel.current_consent();
        let missing = consent.missing();
        let consent_ready = consent.all();
        let retry_confirmed = panel.current_retry_confirmed(offer);
        let running = panel
            .current_install()
            .map(|task| task.status)
            .unwrap_or(TaskStatus::Idle)
            == TaskStatus::Running;
        let ready = retry_action_ready(consent_ready, retry_confirmed, running);
        let mut body = v_flex()
            .w_full()
            .gap_2()
            .p_2()
            .rounded(px(6.))
            .bg(cx.theme().danger.alpha(0.06))
            .child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .font_semibold()
                    .text_color(cx.theme().danger)
                    .child("恢复未完成；本次重试需要重新逐项确认"),
            )
            .child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(16.))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!(
                        "{} 第 {} 次尝试失败或未确认；重试可能再次擦写系统盘。上次提交后三项确认已清空，本次必须重新勾选，并另行确认本尝试号。",
                        offer.phase.label(),
                        offer.next_attempt.saturating_sub(1)
                    )),
            )
            .child(self.render_consent_controls(submit.machine_id, cx));
        if panel
            .current_install()
            .map(|task| task.status)
            .unwrap_or(TaskStatus::Idle)
            == TaskStatus::Failed
        {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child("先处理上方错误并重新读取状态；确认按钮只绑定当前尝试号。"),
            );
        }
        body = body
            .child(
                Checkbox::new("restore-retry-confirm")
                    .checked(retry_confirmed)
                    .label(format!(
                        "我确认第 {} 次恢复可能再次擦写系统盘",
                        offer.next_attempt
                    ))
                    .on_change(cx.listener(move |this, checked: &bool, _window, cx| {
                        cx.stop_propagation();
                        if this.installation.selected != Some(submit.machine_id) {
                            return;
                        }
                        if let Some(view) = this.installation.current_view_mut() {
                            view.check_retry(offer, *checked);
                        }
                        cx.notify();
                    })),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(16.))
                            .text_color(if ready {
                                cx.theme().muted_foreground
                            } else {
                                cx.theme().warning
                            })
                            .child(retry_block_reason(
                                &missing,
                                retry_confirmed,
                                running,
                                offer.next_attempt,
                            )),
                    )
                    .child(
                        Button::new("restore-retry-start")
                            .primary()
                            .small()
                            .label(label)
                            .disabled(!ready)
                            .tooltip("必须重新确认三项授权并确认当前尝试号后才可重试")
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.start_restore_install(submit, cx);
                            })),
                    ),
            );
        body.into_any_element()
    }

    /// 单独的显式启动按钮确认安装后动作，使用原盘并绑定当前尝试。
    fn render_post_install_action(submit: RestoreSubmit, cx: &mut Context<Self>) -> AnyElement {
        let continued = if submit.phase == RestoreInstallPhase::FirstBoot {
            "继续首次启动"
        } else {
            "继续设置"
        };
        let label = match submit.retry {
            Some(offer) if submit.interrupted => {
                format!("{continued} · 第 {} 次", offer.next_attempt)
            }
            Some(offer) => offer.confirm_label(),
            None => continued.to_owned(),
        };
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().muted_foreground)
                    .child("使用已恢复的系统盘继续当前阶段。"),
            )
            .child(
                Button::new("restore-post-install-start")
                    .primary()
                    .small()
                    .label(label)
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.start_restore_install(submit, cx)
                    })),
            )
            .into_any_element()
    }

    /// The result summary is an event line, not a second state card: the stage
    /// is only rendered once above from the persisted status.
    fn render_install_result(
        &self,
        result: &RestoreInstallResult,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let mut body = v_flex().w_full().gap_1();
        if result.cancelled {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().warning)
                    .child("已请求停止；执行层已写回状态。已准备 recovery 与介质不会被删除。"),
            );
        }
        if let Some(fault) = result.fault.as_ref() {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .line_height(px(16.))
                    .text_color(cx.theme().danger)
                    .child(format!("安装/恢复失败：{fault}")),
            );
        }
        if result.retry_required {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().warning)
                    .child("状态机要求显式重试；查看上方重试确认。"),
            );
        }
        if !result.phases.is_empty() {
            let summary = result
                .phases
                .iter()
                .map(|phase| {
                    format!(
                        "{}第 {} 次：退出码 {}，串口 {} 字节，{}；{}",
                        phase.phase.label(),
                        phase.attempt,
                        phase
                            .exit_code
                            .map_or_else(|| "未知".to_owned(), |code| code.to_string()),
                        phase.serial_bytes,
                        if phase.cleaned_up {
                            "已按句柄清理"
                        } else {
                            "未确认清理"
                        },
                        stop_reason_label(phase.stop_reason.as_deref())
                    )
                })
                .collect::<Vec<_>>()
                .join("；");
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(16.))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!("阶段证据：{summary}")),
            );
        }
        body.into_any_element()
    }
    fn render_restore_actions(&self, cx: &mut Context<Self>) -> AnyElement {
        let panel = &self.installation;
        let diskless_state = panel
            .current_diskless()
            .map(|task| task.status)
            .unwrap_or(TaskStatus::Idle);
        let diskless_cancel_requested = panel
            .current_diskless()
            .is_some_and(|task| task.cancel_requested);
        let diskless_error = panel
            .current_diskless()
            .and_then(|task| task.error.as_ref());
        let diskless_value = panel
            .current_diskless()
            .and_then(|task| task.value.as_ref());
        let diskless_label = diskless_status_label(panel);
        let diskless_action = if diskless_state == TaskStatus::Idle {
            "无盘检查"
        } else {
            "重新检查"
        };

        let mut section = v_flex()
            .w_full()
            .gap_2()
            .child(components::hairline(cx))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_semibold()
                                    .child("无盘检查"),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("状态：{diskless_label}")),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("diskless-check")
                                    .secondary()
                                    .small()
                                    .label(diskless_action)
                                    .disabled(diskless_state == TaskStatus::Running)
                                    .tooltip(
                                        "确认后端控制通道可用；无盘、无固件、无网络、无显示，不会启动系统",
                                    )
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        let Some(machine) = this.selected_machine() else {
                                            return;
                                        };
                                        this.start_diskless_check(&machine, cx);
                                    })),
                            )
                            .when(diskless_state == TaskStatus::Running, |this| {
                                this.child(
                                    Button::new("diskless-cancel")
                                        .ghost()
                                        .small()
                                        .label("取消")
                                        .disabled(diskless_cancel_requested)
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.cancel_installation_task(
                                                InstallationTask::Diskless,
                                                cx,
                                            )
                                        })),
                                )
                            }),
                    ),
            );

        if let Some(error) = diskless_error {
            section = section.child(inline_error(cx, error));
        }
        if diskless_state == TaskStatus::Running && diskless_value.is_some() {
            section = section.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().muted_foreground)
                    .child("正在重新检查…"),
            );
        } else if let Some(result) = diskless_value {
            let line = if result.ok {
                format!(
                    "{} 次状态查询 · {} ms",
                    result.status_queries, result.elapsed_ms
                )
            } else {
                "展开详情查看诊断。".to_owned()
            };
            section = section.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(if result.ok {
                        cx.theme().success
                    } else {
                        cx.theme().warning
                    })
                    .child(line),
            );
        } else if diskless_state == TaskStatus::Cancelled {
            section = section.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().muted_foreground)
                    .child("已取消，可重新检查。"),
            );
        }

        let preflight_running = panel
            .current_preflight()
            .map(|task| task.status)
            .unwrap_or(TaskStatus::Idle)
            == TaskStatus::Running;
        let prepare_running = panel
            .current_prepare()
            .map(|task| task.status)
            .unwrap_or(TaskStatus::Idle)
            == TaskStatus::Running;
        let prepared_exists = panel
            .current_status()
            .and_then(|task| task.value.as_ref())
            .is_some_and(|status| status.recovery_exists)
            // A successful prepare in this session already created recovery, even
            // if the follow-up status read has not returned yet.
            || panel.current_prepare().and_then(|task| task.value.as_ref()).is_some();
        let prepare_allowed = panel
            .current_preflight()
            .and_then(|task| task.value.as_ref())
            .is_some_and(|value| value.prepare_allowed)
            && !prepared_exists;
        let preflight_tip = if panel.current_mode().is_none() {
            "先选择开发恢复或标准恢复"
        } else if preflight_running {
            "预检正在进行"
        } else {
            "检查镜像与磁盘，创建并立即释放临时 WHPX 空分区。不会启动系统"
        };
        let prepare_tip = if panel.current_mode().is_none() {
            "先选择恢复模式并完成预检"
        } else if prepared_exists {
            "已有恢复准备；不能重复准备或覆盖"
        } else if preflight_running {
            "等待恢复预检完成"
        } else if panel
            .current_preflight()
            .and_then(|task| task.value.as_ref())
            .is_none()
        {
            "先完成恢复预检"
        } else if !prepare_allowed {
            "预检未通过或存在未验证项"
        } else if prepare_running {
            "准备正在进行"
        } else {
            "预检通过后创建恢复目录；摘要重算可取消，发布阶段不可取消；不会制作介质或安装系统"
        };

        let mut restore = v_flex()
            .w_full()
            .gap_2()
            .child(components::hairline(cx))
            .child(
            h_flex().w_full().min_w_0().items_center().gap_3().child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_0p5()
                    .child(div().text_size(px(12.)).font_semibold().child("恢复预检"))
                    .child(
                        div()
                            .w_full()
                            .text_size(px(components::TEXT_CONTROL))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "检查镜像与磁盘，创建并立即释放临时 WHPX 空分区。不会启动系统。",
                            ),
                    ),
            ),
        );

        // The single recovery status is rendered above; this section only keeps
        // the preflight/prepare actions for machines without a recovery yet.

        restore = restore.child(
            h_flex()
                .w_full()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(
                    Button::new("restore-mode-development")
                        .small()
                        .selected(panel.current_mode() == Some(RestoreMode::Development))
                        .label(RestoreMode::Development.label())
                        .on_click(cx.listener(|this, _, _window, cx| {
                            if let Some(view) = this.installation.current_view_mut() {
                                view.mode = Some(RestoreMode::Development);
                                view.preflight = Default::default();
                                view.prepare = Default::default();
                                view.prepare_progress = None;
                            }
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("restore-mode-standard")
                        .small()
                        .selected(panel.current_mode() == Some(RestoreMode::Standard))
                        .label(RestoreMode::Standard.label())
                        .on_click(cx.listener(|this, _, _window, cx| {
                            if let Some(view) = this.installation.current_view_mut() {
                                view.mode = Some(RestoreMode::Standard);
                                view.preflight = Default::default();
                                view.prepare = Default::default();
                                view.prepare_progress = None;
                            }
                            cx.notify();
                        })),
                ),
        );

        if let Some(mode) = panel.current_mode() {
            restore = restore.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!("已选择 {}。", mode.label())),
            );
        } else {
            restore = restore.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().warning)
                    .child("请先选择恢复模式；TaoVM 不会默认替你选择。"),
            );
        }

        restore = restore.child(
            h_flex()
                .w_full()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(
                    Button::new("restore-preflight")
                        .secondary()
                        .small()
                        .label("恢复预检")
                        .disabled(
                            panel.current_mode().is_none() || preflight_running || prepare_running,
                        )
                        .tooltip(preflight_tip)
                        .on_click(cx.listener(|this, _, _window, cx| {
                            let Some(machine) = this.selected_machine() else {
                                return;
                            };
                            this.start_restore_preflight(&machine, cx);
                        })),
                )
                .child(
                    Button::new("restore-prepare")
                        .secondary()
                        .small()
                        .label("准备恢复目录")
                        .disabled(
                            panel.current_mode().is_none()
                                || preflight_running
                                || !prepare_allowed
                                || prepare_running,
                        )
                        .tooltip(prepare_tip)
                        .on_click(cx.listener(|this, _, _window, cx| {
                            let Some(machine) = this.selected_machine() else {
                                return;
                            };
                            this.start_prepare_restore(&machine, cx);
                        })),
                )
                .when(preflight_running, |this| {
                    this.child(
                        Button::new("restore-preflight-cancel")
                            .ghost()
                            .small()
                            .label("取消预检")
                            .disabled(
                                panel
                                    .current_preflight()
                                    .is_some_and(|task| task.cancel_requested),
                            )
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.cancel_installation_task(InstallationTask::Preflight, cx)
                            })),
                    )
                }),
        );

        if let Some(error) = panel
            .current_preflight()
            .and_then(|task| task.error.as_ref())
            .as_ref()
        {
            restore = restore.child(inline_error(cx, error));
        }
        if prepare_running {
            let progress = panel
                .current_prepare_progress()
                .map(|snapshot| snapshot.snapshot());
            let publishing = progress
                .as_ref()
                .is_some_and(|(phase, _, _)| !phase.cancellable());
            let detail = match progress {
                Some((phase, _processed, _total)) if publishing => {
                    format!("{}（此阶段不可取消）", phase.label())
                }
                Some((phase, processed, total)) => {
                    format!("{} · {}", phase.label(), progress_bytes(processed, total))
                }
                None => "正在准备恢复目录".to_owned(),
            };
            restore = restore.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                if panel
                                    .current_prepare()
                                    .is_some_and(|task| task.cancel_requested)
                                {
                                    "正在取消准备；不改动已有文件".to_owned()
                                } else {
                                    detail
                                },
                            ),
                    )
                    .child(
                        Button::new("restore-prepare-cancel")
                            .ghost()
                            .small()
                            .label("取消准备")
                            .disabled(
                                panel
                                    .current_prepare()
                                    .is_some_and(|task| task.cancel_requested)
                                    || publishing,
                            )
                            .tooltip(if publishing {
                                "发布阶段不可取消；恢复目录发布后取消不再适用"
                            } else {
                                "在当前读取结束前停止；不会删除已发布目录"
                            })
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.cancel_installation_task(InstallationTask::Prepare, cx)
                            })),
                    ),
            );
        }

        if let Some(result) = panel
            .current_preflight()
            .and_then(|task| task.value.as_ref())
            .as_ref()
            && !prepared_exists
        {
            let passed = result.prepare_allowed;
            let summary = match (passed, result.overall) {
                (true, RestoreCheckStatus::Pass) => "预检通过 · 准备目录允许 · 实际介质制作关闭",
                (true, RestoreCheckStatus::Warn) => {
                    "预检完成（有提醒） · 准备目录允许 · 实际介质制作关闭"
                }
                (true, RestoreCheckStatus::Unverified) => {
                    "预检完成（有未验证项） · 准备目录允许 · 实际介质制作关闭"
                }
                _ => "预检未通过 · 展开详情查看阻断项",
            };
            restore = restore.child(
                div()
                    .w_full()
                    .text_size(px(12.))
                    .line_height(px(18.))
                    .font_semibold()
                    .text_color(if passed && result.overall == RestoreCheckStatus::Pass {
                        cx.theme().success
                    } else {
                        cx.theme().warning
                    })
                    .child(summary),
            );
            if prepare_allowed && !result.launch_prerequisites_met {
                let unmet = launch_unmet_labels(result);
                restore = restore.child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().warning)
                        .child(format!("启动未满足：{}", unmet.join(" · "))),
                );
            }
        }
        if let Some(result) = panel
            .current_prepare()
            .and_then(|task| task.value.as_ref())
            .as_ref()
        {
            if !panel
                .current_status()
                .and_then(|task| task.value.as_ref())
                .is_some_and(|status| status.recovery_exists)
            {
                restore = restore.child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().success)
                        .child("恢复目录已准备；系统尚未安装。"),
                );
            }
            if result.cancellation_ignored {
                restore = restore.child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().warning)
                        .child(
                            "取消请求到达时 recovery 已发布；发布阶段不可取消，未删除任何文件。",
                        ),
                );
            }
        }
        section.child(restore).into_any_element()
    }

    /// Full technical diagnostics, collapsed by default. This is the only place
    /// that shows hashes, backend notes and every check.
    fn render_installation_details(
        &self,
        status: &MachineRuntimeStatus,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let panel = &self.installation;
        let mut body = v_flex()
            .w_full()
            .gap_2()
            .child(components::hairline(cx))
            .child(div().text_size(px(12.)).font_semibold().child("技术详情"))
            .child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child("哈希、检查项与后端说明；默认折叠。"),
            );
        if let Some(label) = status.runtime_label.as_ref() {
            body = body
                .child(info_row(cx, "完整运行环境", label.clone()))
                .child(info_row(cx, "引导固件", status.firmware_label.clone()));
        }
        if let Some(manifest) = status.manifest_sha256.as_ref() {
            body = body.child(info_row(cx, "清单摘要", short_hash(manifest)));
        }
        for note in &status.notes {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child(note.clone()),
            );
        }
        for blocker in &status.blockers {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().danger)
                    .child(blocker.clone()),
            );
        }
        if status.bound {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child("已有绑定不会被自动替换；更换绑定需显式操作。"),
            );
        }
        if let Some(result) = panel
            .current_diskless()
            .and_then(|task| task.value.as_ref())
            .as_ref()
        {
            body = body
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .child("无盘检查"),
                )
                .child(info_row(cx, "结果", result.outcome.clone()))
                .child(info_row(
                    cx,
                    "引擎哈希",
                    result
                        .engine_sha256
                        .as_deref()
                        .map(short_hash)
                        .unwrap_or_else(|| "未取得".to_owned()),
                ))
                .child(info_row(
                    cx,
                    "批准引擎",
                    result
                        .expected_engine_sha256
                        .as_deref()
                        .map(short_hash)
                        .unwrap_or_else(|| "未取得".to_owned()),
                ))
                .child(info_row(
                    cx,
                    "已校验文件",
                    result
                        .verified_files
                        .map(|count| count.to_string())
                        .unwrap_or_else(|| "未取得".to_owned()),
                ))
                .child(info_row(cx, "状态查询", result.status_queries.to_string()))
                .child(info_row(cx, "耗时", format!("{} ms", result.elapsed_ms)))
                .child(info_row(
                    cx,
                    "清理",
                    if result.cleaned_up {
                        "已按句柄清理"
                    } else {
                        "未确认"
                    },
                ));
            for note in &result.notes {
                body = body.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(note.clone()),
                );
            }
        }
        if let Some(result) = panel
            .current_preflight()
            .and_then(|task| task.value.as_ref())
            .as_ref()
        {
            body = body
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .child("恢复预检"),
                )
                .child(info_row(
                    cx,
                    "只读准备",
                    if result.prepare_allowed {
                        "允许"
                    } else {
                        "阻止"
                    },
                ))
                .child(info_row(
                    cx,
                    "介质计划",
                    if result.media_plan_ready {
                        "就绪"
                    } else {
                        "未就绪"
                    },
                ))
                .child(info_row(
                    cx,
                    "实际介质制作",
                    if result.media_execution_allowed {
                        "允许".to_owned()
                    } else {
                        let reasons = media_execution_blockers(result);
                        if reasons.is_empty() {
                            "关闭".to_owned()
                        } else {
                            format!("关闭（未满足：{}）", reasons.join("、"))
                        }
                    },
                ))
                .child(info_row(
                    cx,
                    "历史摘要",
                    if result.historical_digest_matches {
                        "与机器记录绑定一致"
                    } else {
                        "与机器记录绑定不一致"
                    },
                ))
                .child(info_row(
                    cx,
                    "实际摘要",
                    if result.actual_digest_verified {
                        "已流式重算"
                    } else {
                        "未重算；准备时必须重新读取"
                    },
                ))
                .child(info_row(
                    cx,
                    "来源可信",
                    if result.source_trusted {
                        "镜像库实时证据：内置 Apple 参考记录一致"
                    } else {
                        "未确认（不等于文件不可用）"
                    },
                ))
                .child(info_row(
                    cx,
                    "历史绑定信任",
                    result.binding_trust.label().to_owned(),
                ))
                .child(info_row(
                    cx,
                    "镜像库实时信任",
                    result.live_trust.label().to_owned(),
                ))
                .child(info_row(
                    cx,
                    "参考来源",
                    result
                        .source_reference_url
                        .clone()
                        .unwrap_or_else(|| "未命中内置 Apple 参考记录".to_owned()),
                ))
                .child(info_row(
                    cx,
                    "真实执行授权",
                    if result.media_execution_authorized {
                        "已授权"
                    } else {
                        "未授权；不得制作或启动"
                    },
                ))
                .child(info_row(
                    cx,
                    "启动前置条件",
                    if result.launch_prerequisites_met {
                        "满足"
                    } else {
                        "未满足/未验证"
                    },
                ));
            for check in &result.checks {
                body = body.child(
                    v_flex()
                        .w_full()
                        .gap_0p5()
                        .child(
                            h_flex()
                                .w_full()
                                .min_w_0()
                                .items_start()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .font_semibold()
                                        .text_color(check_color(cx, check.status))
                                        .child(check.status.label()),
                                )
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(check.id.clone()),
                                )
                                .child(
                                    div()
                                        .min_w_0()
                                        .flex_1()
                                        .text_size(px(components::TEXT_CONTROL))
                                        .line_height(px(16.))
                                        .text_color(cx.theme().foreground)
                                        .child(check.summary.clone()),
                                ),
                        )
                        .when_some(check.remediation.clone(), |this, hint| {
                            this.child(
                                div()
                                    .w_full()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .line_height(px(16.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(hint),
                            )
                        }),
                );
            }
            for note in &result.notes {
                body = body.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(note.clone()),
                );
            }
            for blocking in &result.blocking {
                body = body.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().warning)
                        .child(blocking.clone()),
                );
            }
        }
        if let Some(status) = panel.current_status().and_then(|task| task.value.as_ref())
            && status.recovery_exists
        {
            body = body
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .child("恢复证据"),
                )
                .child(info_row(
                    cx,
                    "进程对账",
                    format!(
                        "{} · {}",
                        status.reconciliation.label(),
                        status.reconciliation_detail
                    ),
                ))
                .child(info_row(cx, "安装介质", status.media_label.clone()))
                .when_some(status.media_receipt_sha256.clone(), |this, digest| {
                    this.child(info_row(cx, "介质回执", short_hash(&digest)))
                })
                .when(!status.changes.is_empty(), |this| {
                    this.child(info_row(cx, "变更", status.changes.join("；")))
                })
                .child(info_row(
                    cx,
                    "镜像摘要",
                    if status.digest_verified {
                        "准备时已流式重算并匹配绑定"
                    } else {
                        "准备记录未包含摘要核对"
                    },
                ))
                .when_some(status.image_sha256.clone(), |this, digest| {
                    this.child(info_row(cx, "实际摘要", short_hash(&digest)))
                });
            for note in &status.notes {
                body = body.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(note.clone()),
                );
            }
        }
        if let Some(result) = panel
            .current_prepare()
            .and_then(|task| task.value.as_ref())
            .as_ref()
            && result.cancellation_ignored
        {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .line_height(px(17.))
                    .text_color(cx.theme().warning)
                    .child(
                        "上次准备取消请求到达时 recovery 已发布；发布阶段不可取消，未删除任何文件。",
                    ),
            );
        }
        body.into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a settled Ready read without inventing runtime or reconciliation
    /// warnings; each presentation test can then add one explicit exception.
    fn ready_installation_panel() -> InstallationPanel {
        let id = taovm_domain::MachineId::new_v4();
        let mut status = taovm_application::RestoreInstallStatus::absent(id);
        status.recovery_exists = true;
        status.stage = Some("ready".to_owned());
        status.stage_label = "已就绪".to_owned();
        status.installation_label = "已安装就绪".to_owned();
        let mut panel = InstallationPanel {
            selected: Some(id),
            ..Default::default()
        };
        let view = panel.ensure_view(id);
        view.status.status = TaskStatus::Ready;
        view.status.value = Some(status);
        panel
    }

    /// Ready stopped and running sessions share one layout decision: one calm
    /// card or on-demand details when stopped, and no redundant install card when
    /// running. Stale reads and warnings retain the full safety-visible card.
    #[test]
    fn ready_presentation_collapses_only_calm_states() {
        let mut panel = ready_installation_panel();
        assert_eq!(
            ready_installation_presentation(&panel, LifecycleState::Stopped),
            Some(ReadyInstallationPresentation::Summary)
        );
        assert_eq!(
            ready_installation_presentation(&panel, LifecycleState::Running),
            Some(ReadyInstallationPresentation::Hidden)
        );
        assert_eq!(
            ready_installation_presentation(&panel, LifecycleState::Crashed),
            None
        );

        panel.show_details = true;
        assert_eq!(
            ready_installation_presentation(&panel, LifecycleState::Stopped),
            Some(ReadyInstallationPresentation::Details)
        );
        assert_eq!(
            ready_installation_presentation(&panel, LifecycleState::Running),
            Some(ReadyInstallationPresentation::Hidden)
        );

        panel.show_details = false;
        let id = panel.selected.expect("selected test machine");
        panel.ensure_view(id).status.status = TaskStatus::Running;
        assert_eq!(
            ready_installation_presentation(&panel, LifecycleState::Stopped),
            None
        );
        panel.ensure_view(id).status.status = TaskStatus::Ready;
        panel
            .ensure_view(id)
            .status
            .value
            .as_mut()
            .expect("ready status")
            .changes
            .push("机器配置已变化".to_owned());
        assert_eq!(
            ready_installation_presentation(&panel, LifecycleState::Stopped),
            None
        );
    }

    /// The compact header must not expose the internal build hash.
    #[test]
    fn friendly_runtime_name_hides_build_hash() {
        assert_eq!(
            friendly_runtime_name("Stambha stambha-arm64-preview.3 (c3f40085662c)"),
            "Stambha preview.3"
        );
        assert_eq!(
            friendly_runtime_name("Other engine (build)"),
            "Other engine"
        );
    }

    /// The default state is an explicit "not checked", never a success.
    #[test]
    fn diskless_default_is_not_checked() {
        let panel = InstallationPanel::default();
        assert_eq!(diskless_status_label(&panel), "未检查");
        assert!(panel.current_mode().is_none());
        assert!(!panel.show_details);
        assert_eq!(
            panel
                .current_status()
                .map(|task| task.status)
                .unwrap_or(TaskStatus::Idle),
            TaskStatus::Idle
        );
        assert!(
            panel
                .current_status()
                .and_then(|task| task.value.as_ref())
                .is_none()
        );
        assert!(!panel.current_consent().all());
    }

    /// The media execution row must name every missing gate; "not authorized"
    /// alone would wrongly imply that authorization is the only remaining step.
    #[test]
    fn media_gate_lists_each_unmet_gate_not_just_authorization() {
        let reasons = media_blocker_labels(true, true, true, false, false, false);
        assert!(reasons.contains(&"未做实际摘要核对"));
        assert!(reasons.contains(&"来源未锁定到内置 Apple 参考记录"));
        assert!(reasons.contains(&"未获用户执行授权"));
        assert!(!reasons.contains(&"介质计划未就绪"));

        let all_closed = media_blocker_labels(false, false, false, false, false, false);
        assert_eq!(all_closed.len(), 6);
        assert!(media_blocker_labels(true, true, true, true, true, true).is_empty());
    }

    /// With no recovery directory, a ready runtime leads to preflight as soon
    /// as a mode is selected. The optional diskless diagnostic stays separate.
    #[test]
    fn next_step_does_not_require_the_diskless_check() {
        let status = MachineRuntimeStatus {
            bound: true,
            runtime_id: None,
            runtime_label: Some("Stambha preview.3".to_owned()),
            manifest_sha256: None,
            install_rel: None,
            runtime_present: true,
            manifest_matches: true,
            engine_hash_matches: true,
            firmware_matches: true,
            firmware_label: "官方预览包 EFI".to_owned(),
            ready: true,
            blockers: Vec::new(),
            notes: Vec::new(),
        };
        let mut selected = InstallationPanel::default();
        let id = taovm_domain::MachineId::new_v4();
        selected.selected = Some(id);
        let view = selected.ensure_view(id);
        view.status.status = TaskStatus::Ready;
        view.status.value = Some(taovm_application::RestoreInstallStatus::absent(id));
        view.mode = Some(RestoreMode::Standard);
        assert_eq!(
            next_step(&selected, &status),
            Some("下一步：进行恢复预检。")
        );
        selected.ensure_view(id).mode = None;
        assert_eq!(
            next_step(&selected, &status),
            Some("下一步：选择恢复模式并预检。")
        );
    }

    /// 串口百分比与字节进度不能互相伪装；缺百分比时显示字节，缺字节时显示百分比。
    #[test]
    fn progress_line_never_invents_a_percentage() {
        let serial = RestoreInstallProgress::new(
            taovm_application::RestoreInstallPhase::Restore,
            "正在恢复系统",
        )
        .with_serial(42, Some("writing".to_owned()));
        let line = progress_line(&serial);
        assert!(line.contains("42%"));
        assert!(line.contains("writing"));

        let bytes = RestoreInstallProgress::new(
            taovm_application::RestoreInstallPhase::VerifyingIpsw,
            "正在核对",
        )
        .with_bytes(2 * 1024 * 1024 * 1024, Some(4 * 1024 * 1024 * 1024));
        let line = progress_line(&bytes);
        assert!(line.contains("2.0 / 4.0 GiB"));
        assert!(!line.contains('%'));
    }

    /// 未知进度下必须显示实际步骤的中文说明且绝不出现假 0%；未知步骤安全
    /// 回退到阶段文字并保留原始标识，不因后续新步骤出现而失效。
    #[test]
    fn progress_line_humanizes_known_tcg_steps_without_inventing_percent() {
        for (step, expected) in [
            ("prepare_for_system_image", "系统镜像"),
            ("init_gigalocker", "加密卷"),
            ("init_permanent_update_volume", "更新卷"),
            ("format_media", "格式化"),
            ("fdr_recover", "FDR"),
        ] {
            let progress = RestoreInstallProgress::new(
                taovm_application::RestoreInstallPhase::Restore,
                "正在恢复系统",
            )
            .with_serial(-1, Some(step.to_owned()));
            let line = progress_line(&progress);
            assert!(
                !line.contains('%'),
                "unknown percent must not show %: {line}"
            );
            assert!(line.contains(expected), "{step} => {line}");
            assert!(
                !line.contains(step),
                "known step should be humanized: {line}"
            );
        }
        let unknown = RestoreInstallProgress::new(
            taovm_application::RestoreInstallPhase::Restore,
            "正在恢复系统",
        )
        .with_serial(-1, Some("future_step".to_owned()));
        let line = progress_line(&unknown);
        assert!(line.contains("正在恢复系统"));
        assert!(line.contains("future_step"));
        assert!(!line.contains('%'));
    }

    /// 退出原因必须以中文说明，不能把内部 stop_reason 枚举直接展示给用户。
    #[test]
    fn install_result_stop_reasons_are_human_readable() {
        assert_eq!(stop_reason_label(Some("process_exited")), "进程已退出");
        assert_eq!(stop_reason_label(Some("user_cancelled")), "用户请求停止");
        assert_eq!(stop_reason_label(Some("timer_expired")), "等待超时");
        assert_eq!(stop_reason_label(None), "无停止原因");
    }

    /// 只有确认缺少恢复目录时才提示选模式。Ready 使用状态行，有重试提议时提示确认。
    #[test]
    fn next_step_only_prompts_for_applicable_recovery_action() {
        let status = MachineRuntimeStatus {
            bound: true,
            runtime_id: None,
            runtime_label: Some("Stambha preview.3".to_owned()),
            manifest_sha256: None,
            install_rel: None,
            runtime_present: true,
            manifest_matches: true,
            engine_hash_matches: true,
            firmware_matches: true,
            firmware_label: "官方预览包 EFI".to_owned(),
            ready: true,
            blockers: Vec::new(),
            notes: Vec::new(),
        };
        let mut install_status =
            taovm_application::RestoreInstallStatus::absent(taovm_domain::MachineId::new_v4());
        let mut panel = InstallationPanel::default();
        let id = install_status.machine_id;
        panel.selected = Some(id);
        panel.ensure_view(id).status.status = TaskStatus::Running;
        assert_eq!(next_step(&panel, &status), None);
        panel.ensure_view(id).status.status = TaskStatus::Ready;
        panel.ensure_view(id).status.value = Some(install_status.clone());
        assert_eq!(
            next_step(&panel, &status),
            Some("下一步：选择恢复模式并预检。")
        );
        panel.ensure_view(id).status.status = TaskStatus::Failed;
        assert_eq!(next_step(&panel, &status), None);

        install_status.recovery_exists = true;
        install_status.stage = Some("ready".to_owned());
        panel.ensure_view(id).status.status = TaskStatus::Ready;
        panel.ensure_view(id).status.value = Some(install_status.clone());
        assert_eq!(next_step(&panel, &status), None);

        install_status.stage = Some("restoring".to_owned());
        install_status.retry = Some(RestoreRetryOffer {
            phase: taovm_application::RestoreInstallPhase::Restore,
            next_attempt: 2,
            preparation_revision: 3,
        });
        panel.ensure_view(id).status.value = Some(install_status);
        assert!(next_step(&panel, &status).unwrap().contains("重试"));
    }

    /// 重试必须同时满足共享三项授权与具体尝试号确认；按钮禁用原因明示缺项。
    #[test]
    fn retry_requires_shared_consent_and_attempt_confirmation() {
        assert!(!retry_action_ready(false, false, false));
        assert!(!retry_action_ready(true, false, false));
        assert!(!retry_action_ready(true, true, true));
        assert!(retry_action_ready(true, true, false));

        let missing = retry_block_reason(&["Apple 授权与条款"], false, false, 3);
        assert!(missing.contains("Apple 授权与条款"));
        assert!(missing.contains("第 3 次"));
        assert!(missing.contains("不能重试"));

        let ready = retry_block_reason(&[], true, false, 3);
        assert!(ready.contains("均已确认"));
        assert!(!ready.contains("不能重试"));

        let running = retry_block_reason(&[], true, true, 3);
        assert!(running.contains("正在运行"));
    }

    /// The compact launch line lists only the conditions that are actually
    /// unmet, instead of reading like every requirement failed.
    #[test]
    fn launch_blockers_list_only_unmet_conditions() {
        assert!(
            LaunchGateView {
                media_plan_ready: true,
                historical_digest_matches: true,
                actual_digest_verified: true,
                memory: Some(RestoreCheckStatus::Pass),
                api: Some(RestoreCheckStatus::Pass),
                partition: Some(RestoreCheckStatus::Pass),
                space: Some(RestoreCheckStatus::Pass),
                launch_met: true,
            }
            .unmet()
            .is_empty()
        );
        assert_eq!(
            LaunchGateView {
                media_plan_ready: true,
                historical_digest_matches: true,
                actual_digest_verified: false,
                memory: Some(RestoreCheckStatus::Pass),
                api: Some(RestoreCheckStatus::Pass),
                partition: Some(RestoreCheckStatus::Pass),
                space: Some(RestoreCheckStatus::Pass),
                launch_met: false,
            }
            .unmet(),
            vec!["实际摘要未核对（准备时重算）"]
        );
        assert_eq!(
            LaunchGateView {
                media_plan_ready: true,
                historical_digest_matches: true,
                actual_digest_verified: true,
                memory: Some(RestoreCheckStatus::Pass),
                api: Some(RestoreCheckStatus::Pass),
                partition: Some(RestoreCheckStatus::Warn),
                space: Some(RestoreCheckStatus::Pass),
                launch_met: false,
            }
            .unmet(),
            vec!["临时 WHPX 分区自检未通过"]
        );
        let mixed = LaunchGateView {
            media_plan_ready: false,
            historical_digest_matches: true,
            actual_digest_verified: true,
            memory: Some(RestoreCheckStatus::Unverified),
            api: Some(RestoreCheckStatus::Pass),
            partition: Some(RestoreCheckStatus::Pass),
            space: Some(RestoreCheckStatus::Fail),
            launch_met: false,
        }
        .unmet();
        assert!(mixed.contains(&"介质或运行时未就绪"));
        assert!(mixed.contains(&"宿主内存/提交余量未通过"));
        assert!(mixed.contains(&"磁盘空间不足"));
    }
}
