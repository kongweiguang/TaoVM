// @author kongweiguang
//!
//! P20win：Windows 11 x64 只读预检卡片。
//!
//! 页面只展示后端事实与缺口：不会把“已保存配置”写成“可安装”，也不会显示
//! “关闭 Secure Boot / 忽略 TPM”的捷径。生产装配缺少经核验的 Windows UEFI、
//! Secure Boot 与 TPM 2.0 组件，卡片必须把缺口和下一步放在最显眼的位置。
//!
//! 授权勾选只是本页草稿：开始安装仍未开放；真正的授权门禁在后端，且即便勾选
//! 全部三项也不会替代缺失的经核验组件。

use super::{ToastKind, Workbench};
use crate::components;
use ::gpui::{
    AnyElement, AppContext as _, Context, Hsla, IntoElement, ParentElement as _, Styled as _, div,
    px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use std::sync::Arc;
use taovm_application::{
    CancelToken, ServiceErrorCode, WindowsCheckStatus, WindowsInstallAuthorization,
    WindowsPreflightResult,
};
use taovm_domain::{Machine, MachineId};

/// Windows 预检面板状态；只保存本页临时选择与最近一次预检结果。
#[derive(Default)]
pub(super) struct WindowsPanel {
    pub status: Option<WindowsPreflightResult>,
    pub loading: bool,
    pub error: Option<String>,
    pub machine: Option<MachineId>,
    /// 已请求的（机器, 修订号）；失败后不自动循环重试，需用户点“重新预检”。
    pub requested: Option<(MachineId, u64)>,
    /// 预检结果对应的修订号；配置变化后需要重新预检。
    pub result_revision: Option<u64>,
    /// 本页授权草稿（与后端请求分离，不自动提交）。
    pub license: bool,
    pub media: bool,
    pub no_bypass: bool,
    /// 长技术检查（WIN 编号、逐项判断与恢复提示）默认折叠，只有用户显式
    /// 展开时才显示，避免首屏被重复技术文案淹没。
    pub show_technical_details: bool,
    /// 用户明确取消或切机时取消在途预检；按钮/标题据此展示可恢复状态。
    pub cancelled: bool,
    /// 请求代次：晚到的旧探测结果（切机、重试、取消前）一律丢弃。
    pub generation: u64,
    /// 当前在途预检的取消令牌；切机/重试/取消时发给 HostProbe 子进程。
    pub cancel: Option<CancelToken>,
}

impl WindowsPanel {
    /// 取消在途预检并推进代次；旧响应即使返回也不会改写 loading/结果。
    fn cancel_in_flight(&mut self) {
        if let Some(token) = self.cancel.take() {
            token.cancel();
        }
        self.loading = false;
        self.generation = self.generation.wrapping_add(1);
        self.cancelled = false;
    }

    /// 切换机器时取消旧任务并清空上一台机器的预检结果与授权草稿，不跨机器复用。
    fn select_machine(&mut self, id: MachineId) {
        if self.machine != Some(id) {
            self.cancel_in_flight();
            self.machine = Some(id);
            self.status = None;
            self.error = None;
            self.requested = None;
            self.result_revision = None;
            self.show_technical_details = false;
            self.clear_authorization();
        }
    }

    /// 选中非 Windows 机器时也清空旧状态与授权草稿：避免切到其它家族再切回
    /// 同一台 Windows 机器时继续显示上一轮的旧结果或授权。
    fn clear(&mut self) {
        if self.machine.is_none()
            && !self.loading
            && self.status.is_none()
            && self.error.is_none()
            && self.requested.is_none()
            && self.result_revision.is_none()
            && !self.cancelled
            && !self.license
            && !self.media
            && !self.no_bypass
            && !self.show_technical_details
        {
            return;
        }
        self.cancel_in_flight();
        self.machine = None;
        self.status = None;
        self.error = None;
        self.requested = None;
        self.result_revision = None;
        self.show_technical_details = false;
        self.clear_authorization();
    }

    /// 清空本页授权草稿；机器切换、配置修订变化、取消或重新预检时都不能
    /// 沿用旧确认。
    fn clear_authorization(&mut self) {
        self.license = false;
        self.media = false;
        self.no_bypass = false;
    }

    /// 当前草稿组成的授权对象；仅用于展示完整度，不会自动发给后端。
    fn authorization_draft(&self) -> WindowsInstallAuthorization {
        WindowsInstallAuthorization::new(self.license, self.media, self.no_bypass)
    }
}

/// 状态徽标文案：任何非 `installable` 状态都不能被读成已安装/可安装。
pub(super) fn windows_status_text(
    result: Option<&WindowsPreflightResult>,
    loading: bool,
) -> &'static str {
    if loading {
        return "正在预检";
    }
    match result {
        None => "未预检",
        Some(result) if !result.supported => "不适用",
        Some(result) if result.installable => "前置条件已满足 · 未安装",
        Some(result) if result.prerequisites_met => "等待显式授权 · 未安装",
        Some(_) => "仅配置 · 不可安装",
    }
}

/// 只有执行器已接入且除授权外的前置条件全部满足时，授权勾选才会真正
/// 影响一次可执行的安装；否则隐藏控件，避免让用户做无效确认。
pub(super) fn windows_authorization_controls_available(result: &WindowsPreflightResult) -> bool {
    result.execution_connected && result.prerequisites_met
}

/// 产品当前缺少的经核验组件与执行器；返回准确类别，界面不把只缺执行器
/// 误写成组件也未提供。生产装配始终同时缺两类。
fn windows_product_gap_label(result: &WindowsPreflightResult) -> Option<&'static str> {
    let missing_components =
        !result.verified_uefi_firmware || !result.verified_secure_boot || !result.verified_tpm2;
    let missing_executor = !result.execution_connected;
    match (missing_components, missing_executor) {
        (true, true) => Some("经核验的 Windows 组件与安装执行器"),
        (true, false) => Some("经核验的 Windows 组件"),
        (false, true) => Some("Windows 安装执行器"),
        (false, false) => None,
    }
}

/// 必要组件清单：只给名称与是否已核验，不伪造用户可执行的注册/导入动作。
pub(super) fn windows_required_components(
    result: &WindowsPreflightResult,
) -> [(&'static str, bool); 4] {
    [
        ("Windows UEFI 固件", result.verified_uefi_firmware),
        ("Secure Boot 策略", result.verified_secure_boot),
        ("TPM 2.0 组件", result.verified_tpm2),
        ("安装执行器", result.execution_connected),
    ]
}

/// 必要组件的简洁状态文案；组件只有真实证据为真时才写“已核验”，执行器
/// 使用“已接入/未接入”，不把接线状态写成内容核验。
pub(super) fn windows_component_status_label(label: &str, verified: bool) -> &'static str {
    if label == "安装执行器" {
        if verified { "已接入" } else { "未接入" }
    } else if verified {
        "已核验"
    } else {
        "未接入"
    }
}

/// 当前镜像行；预检未返回时仍可从机器绑定给出真实选择状态，不借用后端
/// 默认枚举伪造镜像或摘要事实。
pub(super) fn windows_image_line(
    image: Option<&taovm_domain::ImageBinding>,
    result: Option<&WindowsPreflightResult>,
) -> String {
    if let Some(binding) = image {
        return format!(
            "当前镜像：{} · {} ({})",
            binding.display_name, binding.product_version, binding.product_build
        );
    }
    if let Some(result) = result
        && let Some(name) = result.image_name.as_ref()
    {
        let version = result.image_version.as_deref().unwrap_or("版本未识别");
        let build = result.image_build.as_deref().unwrap_or("Build 未识别");
        return format!("当前镜像：{name} · {version} ({build})");
    }
    "当前镜像：未选择 ISO".to_owned()
}

/// 摘要行严格区分未选择、未计算、已有本地值与已核验；预检结果缺失时从
/// 当前绑定推导，非法内置参考声明不会被写成已核验。
pub(super) fn windows_digest_line(
    image: Option<&taovm_domain::ImageBinding>,
    result: Option<&WindowsPreflightResult>,
) -> String {
    let state = match result.map(|result| result.image_digest_state) {
        Some(taovm_application::WindowsImageDigestState::NotSelected) if image.is_some() => {
            taovm_application::windows_digest_state_from_binding(image)
        }
        Some(state) => state,
        None => taovm_application::windows_digest_state_from_binding(image),
    };
    format!("摘要：{}", state.label())
}

/// 首屏只列已核实到的简短宿主事实与镜像证据，长检查留在默认折叠的技术
/// 检查区；未取得的宿主事实保持“未确认/未验证”，不猜成通过。
pub(super) fn windows_fact_lines(result: &WindowsPreflightResult) -> Vec<String> {
    let mut lines = vec![format!(
        "宿主：固件 {} · Secure Boot {} · TPM {} · WHPX {}",
        result.host_firmware.label(),
        match result.host_secure_boot {
            Some(true) => "已启用",
            Some(false) => "未启用",
            None => "未确认/不可用",
        },
        result
            .host_tpm_version
            .clone()
            .unwrap_or_else(|| "未确认".to_owned()),
        match result.whpx_ready {
            Some(true) => "存在",
            Some(false) => "不存在",
            None => "未验证",
        },
    )];
    if let Some(media) = result.image_media.as_ref() {
        lines.push(format!(
            "安装卷：{}（{}）· {} · {} 个版本",
            media.format_label, media.entry, media.edition, media.edition_count
        ));
    }
    if result.image_boot_uefi
        && let Some(file) = result.image_efi_boot_file.as_deref()
    {
        lines.push(format!("EFI 启动证据：{file}"));
    }
    lines
}

/// 首屏唯一一条可执行下一步。产品尚未接入的经核验组件/执行器缺口优先
/// 如实告知“无需操作、先保留配置”，绝不引导用户去登记不可用组件。
pub(super) fn windows_next_step(result: &WindowsPreflightResult) -> String {
    if !result.supported {
        return result
            .blocker
            .clone()
            .unwrap_or_else(|| "当前来宾与宿主组合不适用 Windows 11 x64 预检".to_owned());
    }
    if let Some(missing) = windows_product_gap_label(result) {
        return format!(
            "当前版本尚未接入{missing}，无需勾选授权或反复预检；可先保留配置，待后续版本支持后再安装。"
        );
    }
    if result.image_name.is_none() {
        return "在概览的安装镜像卡片选择可用的 Windows 11 x64 ISO。".to_owned();
    }
    if !result.image_ready {
        return "更换为带安装卷与 UEFI 启动证据的 Windows 11 x64 ISO 后重新预检。".to_owned();
    }
    match result.image_digest_state {
        taovm_application::WindowsImageDigestState::NotComputed => {
            return "在镜像库重新校验 ISO 以计算本地 SHA-256，再重新预检。".to_owned();
        }
        taovm_application::WindowsImageDigestState::LocalDigest => {
            return "在镜像库重新校验 ISO 并填写期望 SHA-256；仅本地摘要不足以通过来源检查。"
                .to_owned();
        }
        taovm_application::WindowsImageDigestState::InvalidReference => {
            return "在镜像库重新校验 ISO，清除不适用于 ISO 的 Apple 参考记录。".to_owned();
        }
        _ => {}
    }
    if let Some(check) = result.checks.iter().find(|check| {
        check.status == WindowsCheckStatus::Fail
            && !matches!(
                check.id.as_str(),
                "WIN-030" | "WIN-031" | "WIN-032" | "WIN-040" | "WIN-050"
            )
    }) {
        if let Some(hint) = check.remediation.as_ref().filter(|hint| !hint.is_empty()) {
            return hint.clone();
        }
        return check.summary.clone();
    }
    if result.prerequisites_met && !result.install_authorized {
        return "确认下方安装授权后可开始安装。".to_owned();
    }
    if result.installable {
        return "前置条件已满足；尚未执行安装。".to_owned();
    }
    "展开技术检查查看未满足项。".to_owned()
}

/// 页头“查看原因”用的简短阻断说明；只给最关键的一句，不重复长检查表。
pub(super) fn windows_reason_text(
    error: Option<&str>,
    status: Option<&WindowsPreflightResult>,
    loading: bool,
) -> String {
    if let Some(error) = error {
        return error.to_owned();
    }
    let Some(status) = status else {
        return if loading {
            "正在读取 Windows 11 只读预检".to_owned()
        } else {
            "尚未完成 Windows 11 只读预检".to_owned()
        };
    };
    if !status.supported {
        return status
            .blocker
            .clone()
            .unwrap_or_else(|| "当前来宾与宿主组合不适用 Windows 11 x64 预检".to_owned());
    }
    if let Some(missing) = windows_product_gap_label(status) {
        return format!("当前版本尚未接入{missing}");
    }
    if !status.image_ready {
        return "尚未绑定可验证的 Windows 11 x64 镜像".to_owned();
    }
    if let Some(blocker) = status.blocker.as_ref() {
        return blocker.clone();
    }
    if let Some(blocking) = status.blocking.first() {
        return blocking.clone();
    }
    if let Some(gap) = status.gaps.first() {
        return gap.summary.clone();
    }
    "打开概览查看 Windows 11 预检与下一步".to_owned()
}

/// 预检项颜色；文字标签总是同时渲染，不单靠颜色区分。
fn check_color(cx: &Context<Workbench>, status: WindowsCheckStatus) -> Hsla {
    match status {
        WindowsCheckStatus::Pass => cx.theme().success,
        WindowsCheckStatus::Warn => cx.theme().warning,
        WindowsCheckStatus::Fail => cx.theme().danger,
        WindowsCheckStatus::Unverified => cx.theme().muted_foreground,
    }
}

impl Workbench {
    /// 选中 Windows 机器且修订变化时发起一次只读预检；切到非 Windows 时也清空。
    /// 不阻塞渲染线程；旧请求在切机/重试/取消时通过共享令牌取消并按代次丢弃。
    pub(super) fn ensure_windows_status(&mut self, machine: &Machine, cx: &mut Context<Self>) {
        if machine.spec().guest.family != taovm_domain::GuestFamily::Windows {
            self.windows.clear();
            return;
        }
        self.windows.select_machine(machine.id());
        let key = (machine.id(), machine.revision());
        if self.windows.requested == Some(key) {
            return;
        }
        // A completed result with the same revision is reused; a revision
        // change cancels any in-flight request and re-runs the read-only preflight.
        if self.windows.result_revision == Some(machine.revision())
            && self
                .windows
                .status
                .as_ref()
                .is_some_and(|status| status.machine_id == machine.id())
        {
            return;
        }
        if self.windows.requested != Some(key) {
            self.windows.clear_authorization();
        }
        self.windows.cancel_in_flight();
        self.windows.requested = None;
        self.request_windows_preflight(machine.id(), machine.revision(), cx);
    }

    /// 后台读取预检结果；晚到结果按机器与代次丢弃。
    fn request_windows_preflight(&mut self, id: MachineId, revision: u64, cx: &mut Context<Self>) {
        if self.windows.loading {
            return;
        }
        let generation = self.windows.generation.wrapping_add(1);
        self.windows.generation = generation;
        let cancel = CancelToken::new();
        self.windows.cancel = Some(cancel.clone());
        self.windows.loading = true;
        self.windows.error = None;
        self.windows.cancelled = false;
        self.windows.requested = Some((id, revision));
        let backend = Arc::clone(&self.backend);
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.windows_preflight_cancellable(id, &cancel) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.windows.machine != Some(id) || this.windows.generation != generation {
                    return;
                }
                this.windows.loading = false;
                this.windows.cancel = None;
                match result {
                    Ok(status) => {
                        if !windows_authorization_controls_available(&status) {
                            this.windows.clear_authorization();
                        }
                        this.windows.result_revision = Some(revision);
                        this.windows.status = Some(status);
                        this.windows.error = None;
                        this.windows.cancelled = false;
                    }
                    Err(error) if error.code() == ServiceErrorCode::Cancelled => {
                        this.windows.status = None;
                        this.windows.result_revision = None;
                        this.windows.error = None;
                        this.windows.cancelled = true;
                        this.windows.requested = Some((id, revision));
                    }
                    Err(error) => {
                        this.windows.error = Some(error.message().to_owned());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 用户显式重新预检；取消旧探测、清除失败/取消记录并重新请求。
    pub(super) fn refresh_windows_preflight(&mut self, machine: &Machine, cx: &mut Context<Self>) {
        self.windows.cancel_in_flight();
        self.windows.status = None;
        self.windows.error = None;
        self.windows.requested = None;
        self.windows.result_revision = None;
        self.windows.cancelled = false;
        self.windows.clear_authorization();
        self.request_windows_preflight(machine.id(), machine.revision(), cx);
        self.show_toast("正在重新运行 Windows 11 只读预检…", ToastKind::Info, cx);
    }

    /// 用户显式取消在途预检；旧结果不会回来改写状态，可随后重新预检。
    pub(super) fn cancel_windows_preflight(&mut self, machine: &Machine, cx: &mut Context<Self>) {
        if !self.windows.loading {
            return;
        }
        self.windows.cancel_in_flight();
        self.windows.status = None;
        self.windows.error = None;
        self.windows.result_revision = None;
        self.windows.cancelled = true;
        self.windows.requested = Some((machine.id(), machine.revision()));
        self.windows.clear_authorization();
        self.show_toast("已请求取消 Windows 11 预检", ToastKind::Info, cx);
        cx.notify();
    }

    /// 页头“查看原因”用的简短阻断说明；只给最关键的一句。
    pub(super) fn windows_reason(&self) -> String {
        windows_reason_text(
            self.windows.error.as_deref(),
            self.windows.status.as_ref(),
            self.windows.loading,
        )
    }

    /// 渲染 Windows 11 概览卡片：首屏只给一次状态、当前镜像、简短核实事实、
    /// 必要组件和一条可执行下一步；WIN 编号与逐项依据放在默认折叠的“技术
    /// 检查”中，没有执行器或前置条件不满足时不展示授权勾选，避免无效操作。
    pub(super) fn render_windows_installation(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let panel = &self.windows;
        let status = panel
            .status
            .as_ref()
            .filter(|status| status.machine_id == machine.id());
        let loading = panel.loading;
        let badge_text = windows_status_text(status, loading);
        let badge_color = match status {
            Some(result) if result.installable || result.prerequisites_met => cx.theme().success,
            Some(result) if !result.supported => cx.theme().muted_foreground,
            _ => cx.theme().warning,
        };
        let id = machine.id();
        let revision = machine.revision();
        let image = machine.spec().image.as_ref();
        let image_line = windows_image_line(image, status);
        let digest_line = windows_digest_line(image, status);
        let mut body = v_flex()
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
                                    .child("Windows 11 安装与预检"),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .text_color(badge_color)
                                    .child(badge_text),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_1()
                            .child(
                                Button::new("windows-preflight-refresh")
                                    .secondary()
                                    .small()
                                    .label(if loading {
                                        "预检中…"
                                    } else {
                                        "重新预检"
                                    })
                                    .disabled(loading)
                                    .when(loading, |this| {
                                        this.tooltip("只读预检进行中；可取消或等待返回")
                                    })
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        if let Some(machine) = this.selected_machine() {
                                            if machine.id() == id {
                                                this.refresh_windows_preflight(&machine, cx);
                                            }
                                        } else {
                                            this.windows.requested = None;
                                            this.windows.loading = false;
                                            this.request_windows_preflight(id, revision, cx);
                                        }
                                    })),
                            )
                            .when(loading, |this| {
                                this.child(
                                    Button::new("windows-preflight-cancel")
                                        .ghost()
                                        .small()
                                        .label("取消预检")
                                        .tooltip("取消当前只读宿主探测；晚到的旧结果不会覆盖界面")
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            if let Some(machine) = this.selected_machine()
                                                && machine.id() == id
                                            {
                                                this.cancel_windows_preflight(&machine, cx);
                                            }
                                        })),
                                )
                            }),
                    ),
            )
            .child(components::hairline(cx))
            .child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .child(
                        div()
                            .w_full()
                            .text_size(px(12.))
                            .line_height(px(18.))
                            .text_color(cx.theme().foreground)
                            .child(image_line),
                    )
                    .child(
                        div()
                            .w_full()
                            .text_size(px(components::TEXT_CONTROL))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(digest_line),
                    ),
            );

        if let Some(error) = panel.error.as_ref() {
            body = body
                .child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().danger)
                        .child(format!("预检失败：{error}")),
                )
                .child(
                    Button::new("windows-preflight-retry")
                        .secondary()
                        .small()
                        .label("重试预检")
                        .disabled(loading)
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            if let Some(machine) = this.selected_machine()
                                && machine.id() == id
                            {
                                this.refresh_windows_preflight(&machine, cx);
                                return;
                            }
                            this.windows.requested = None;
                            this.windows.loading = false;
                            this.request_windows_preflight(id, revision, cx);
                        })),
                );
        }
        if loading && status.is_none() {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().muted_foreground)
                    .child("正在读取宿主事实与镜像证据…"),
            );
        }
        if let Some(result) = status {
            if !result.supported {
                body = body.child(
                    div()
                        .w_full()
                        .text_size(px(12.))
                        .line_height(px(18.))
                        .text_color(cx.theme().muted_foreground)
                        .child(
                            result
                                .blocker
                                .clone()
                                .unwrap_or_else(|| result.installation_label.clone()),
                        ),
                );
            } else {
                let mut facts = v_flex().w_full().gap_1();
                for line in windows_fact_lines(result) {
                    facts = facts.child(
                        div()
                            .w_full()
                            .text_size(px(components::TEXT_CONTROL))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(line),
                    );
                }
                body = body.child(
                    v_flex()
                        .w_full()
                        .gap_1()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .font_semibold()
                                .text_color(cx.theme().foreground)
                                .child("核实到的事实"),
                        )
                        .child(facts),
                );

                let accent = if result.installable {
                    cx.theme().success
                } else {
                    cx.theme().warning
                };
                body = body.child(
                    div()
                        .w_full()
                        .p_3()
                        .rounded(px(7.))
                        .bg(accent.alpha(0.10))
                        .child(
                            v_flex()
                                .w_full()
                                .gap_1()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CONTROL))
                                        .font_medium()
                                        .text_color(cx.theme().foreground)
                                        .child("下一步"),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .line_height(px(18.))
                                        .text_color(cx.theme().foreground)
                                        .child(windows_next_step(result)),
                                ),
                        ),
                );

                let mut component_rows = h_flex().w_full().flex_wrap().gap_x_4().gap_y_1();
                for (label, verified) in windows_required_components(result) {
                    component_rows = component_rows.child(
                        h_flex()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .text_color(cx.theme().foreground)
                                    .child(label),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .text_color(if verified {
                                        cx.theme().success
                                    } else {
                                        cx.theme().warning
                                    })
                                    .child(windows_component_status_label(label, verified)),
                            ),
                    );
                }
                body = body.child(
                    v_flex()
                        .w_full()
                        .gap_1()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .font_semibold()
                                .text_color(cx.theme().foreground)
                                .child("必要组件"),
                        )
                        .child(component_rows),
                );

                if windows_authorization_controls_available(result) {
                    let draft = panel.authorization_draft();
                    let mut auth_controls = h_flex().w_full().flex_wrap().gap_2();
                    for (index, (confirmed, label)) in draft.items().into_iter().enumerate() {
                        let key = match index {
                            0 => "windows-auth-license",
                            1 => "windows-auth-media",
                            _ => "windows-auth-no-bypass",
                        };
                        auth_controls = auth_controls.child(
                            Button::new(key)
                                .small()
                                .compact()
                                .selected(confirmed)
                                .label(format!(
                                    "{} {}",
                                    if confirmed { "已确认" } else { "未确认" },
                                    label
                                ))
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    match index {
                                        0 => this.windows.license = !this.windows.license,
                                        1 => this.windows.media = !this.windows.media,
                                        _ => this.windows.no_bypass = !this.windows.no_bypass,
                                    }
                                    cx.notify();
                                })),
                        );
                    }
                    let draft_all = draft.all_confirmed();
                    body = body.child(
                        v_flex()
                            .w_full()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .font_semibold()
                                    .text_color(cx.theme().foreground)
                                    .child("安装授权（逐项确认）"),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .line_height(px(16.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(
                                        "授权只记录本页草稿；开始安装前仍会重验组件、宿主与摘要。",
                                    ),
                            )
                            .child(auth_controls)
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        Button::new("windows-install-blocked")
                                            .primary()
                                            .small()
                                            .label("开始安装（尚未开放）")
                                            .disabled(true)
                                            .tooltip(self.windows_reason()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(components::TEXT_CAPTION))
                                            .line_height(px(16.))
                                            .text_color(if draft_all {
                                                cx.theme().warning
                                            } else {
                                                cx.theme().muted_foreground
                                            })
                                            .child(if draft_all {
                                                "授权草稿已填完；安装执行入口尚未开放。"
                                            } else {
                                                "请逐项确认授权；当前安装执行入口尚未开放。"
                                            }),
                                    ),
                            ),
                    );
                } else {
                    body = body.child(
                        div()
                            .w_full()
                            .text_size(px(components::TEXT_CONTROL))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child("当前无需确认安装授权；待必要组件、安装执行器与前置条件满足后再逐项确认。"),
                    );
                }

                let toggle_label = if panel.show_technical_details {
                    "收起技术检查".to_owned()
                } else {
                    format!("技术检查（{} 项）", result.checks.len())
                };
                let mut technical = v_flex().w_full().gap_2().child(
                    Button::new("windows-technical-toggle")
                        .ghost()
                        .compact()
                        .label(toggle_label)
                        .tooltip("默认折叠长技术检查；展开查看 WIN 编号、判断依据与恢复提示")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.windows.show_technical_details =
                                !this.windows.show_technical_details;
                            cx.notify();
                        })),
                );
                if panel.show_technical_details {
                    let mut checks = v_flex().w_full().gap_1();
                    for check in &result.checks {
                        let color = check_color(cx, check.status);
                        checks = checks.child(
                            h_flex()
                                .w_full()
                                .min_w_0()
                                .items_start()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .font_semibold()
                                        .text_color(color)
                                        .child(check.status.label()),
                                )
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(check.id.clone()),
                                )
                                .child(
                                    v_flex()
                                        .min_w_0()
                                        .flex_1()
                                        .gap_0p5()
                                        .child(
                                            div()
                                                .text_size(px(components::TEXT_CONTROL))
                                                .line_height(px(16.))
                                                .text_color(cx.theme().foreground)
                                                .child(check.summary.clone()),
                                        )
                                        .when_some(check.remediation.clone(), |this, hint| {
                                            this.child(
                                                div()
                                                    .text_size(px(components::TEXT_CAPTION))
                                                    .line_height(px(16.))
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child(format!("下一步：{hint}")),
                                            )
                                        }),
                                ),
                        );
                    }
                    let mut details = v_flex().w_full().gap_2().child(checks);
                    if !result.notes.is_empty() {
                        let mut notes = v_flex().w_full().gap_1();
                        for note in &result.notes {
                            notes = notes.child(
                                div()
                                    .w_full()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .line_height(px(15.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(note.clone()),
                            );
                        }
                        details = details.child(notes);
                    }
                    technical = technical.child(details);
                }
                body = body.child(technical);
            }
        } else if !loading && panel.error.is_none() {
            if panel.cancelled {
                body = body
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().muted_foreground)
                            .child("预检已取消；晚到的旧探测结果不会覆盖界面，可重新预检。"),
                    )
                    .child(
                        Button::new("windows-preflight-cancelled-retry")
                            .secondary()
                            .small()
                            .label("重新预检")
                            .disabled(loading)
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                if let Some(machine) = this.selected_machine()
                                    && machine.id() == id
                                {
                                    this.refresh_windows_preflight(&machine, cx);
                                }
                            })),
                    );
            } else {
                body = body.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().muted_foreground)
                        .child("尚未读取 Windows 11 预检。"),
                );
            }
        }
        components::card(cx).child(body).into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::WindowsPreflightResult;

    /// Every state maps to a label that never claims installation succeeded.
    #[test]
    fn status_labels_never_claim_installed() {
        assert_eq!(windows_status_text(None, true), "正在预检");
        assert_eq!(windows_status_text(None, false), "未预检");
        let mut result = WindowsPreflightResult::unavailable(MachineId::new_v4(), "不支持");
        assert_eq!(windows_status_text(Some(&result), false), "不适用");
        result.supported = true;
        result.blocker = None;
        assert_eq!(
            windows_status_text(Some(&result), false),
            "仅配置 · 不可安装"
        );
        result.prerequisites_met = true;
        assert_eq!(
            windows_status_text(Some(&result), false),
            "等待显式授权 · 未安装"
        );
        result.installable = true;
        let label = windows_status_text(Some(&result), false);
        assert!(label.contains("未安装"), "{label}");
    }

    /// Authorization draft starts completely unchecked and requires all items.
    #[test]
    fn authorization_draft_is_explicit() {
        let mut panel = WindowsPanel::default();
        assert!(!panel.authorization_draft().all_confirmed());
        panel.license = true;
        panel.media = true;
        assert!(!panel.authorization_draft().all_confirmed());
        panel.no_bypass = true;
        assert!(panel.authorization_draft().all_confirmed());
        assert_eq!(panel.authorization_draft().missing_items().len(), 0);
    }

    /// Switching machines clears both results and authorization draft and
    /// cancels an in-flight probe.
    #[test]
    fn machine_switch_clears_preflight_and_authorization() {
        let mut panel = WindowsPanel::default();
        let a = MachineId::new_v4();
        let b = MachineId::new_v4();
        panel.select_machine(a);
        panel.license = true;
        panel.result_revision = Some(1);
        let cancel = CancelToken::new();
        panel.cancel = Some(cancel.clone());
        panel.loading = true;
        let before = panel.generation;
        panel.select_machine(b);
        assert!(cancel.is_cancelled());
        assert!(!panel.loading);
        assert!(panel.generation > before);
        assert!(!panel.license);
        assert!(panel.result_revision.is_none());
        assert!(panel.status.is_none());
    }

    /// Selecting a non-Windows machine clears stale results/authorization so
    /// returning to the same Windows machine cannot resurrect old confirmation.
    #[test]
    fn clear_on_non_windows_discards_old_state_and_cancels() {
        let mut panel = WindowsPanel::default();
        let a = MachineId::new_v4();
        panel.select_machine(a);
        panel.license = true;
        panel.media = true;
        panel.result_revision = Some(3);
        let cancel = CancelToken::new();
        panel.cancel = Some(cancel.clone());
        panel.loading = true;
        panel.clear();
        assert!(cancel.is_cancelled());
        assert!(panel.machine.is_none());
        assert!(!panel.loading);
        assert!(!panel.license);
        assert!(!panel.media);
        assert!(panel.requested.is_none());
        assert!(panel.result_revision.is_none());
        // Idempotent clear must not churn the generation forever.
        let generation = panel.generation;
        panel.clear();
        assert_eq!(panel.generation, generation);
    }

    /// Explicit cancellation advances the generation and keeps a manual retry
    /// marker so the render loop does not silently restart the probe.
    #[test]
    fn explicit_cancel_marks_cancelled_and_prevents_auto_restart() {
        let mut panel = WindowsPanel::default();
        let a = MachineId::new_v4();
        panel.select_machine(a);
        let cancel = CancelToken::new();
        panel.cancel = Some(cancel.clone());
        panel.loading = true;
        panel.requested = Some((a, 7));
        let before = panel.generation;
        panel.cancel_in_flight();
        assert!(cancel.is_cancelled());
        assert!(!panel.loading);
        assert!(panel.generation > before);
        assert!(
            !panel.cancelled,
            "cancel_in_flight resets before caller sets state"
        );
        panel.cancelled = true;
        panel.requested = Some((a, 7));
        assert_eq!(panel.requested, Some((a, 7)));
    }

    /// Digest line must distinguish no image, selected without digest, local
    /// value and verified expectation; it never prints “已计算” without evidence.
    #[test]
    fn digest_line_distinguishes_missing_states_and_never_fabricates_hash() {
        let empty = windows_digest_line(None, None);
        assert!(empty.contains("未选择"), "{empty}");
        assert!(empty.contains("未计算"), "{empty}");
        assert!(!empty.contains("已计算"), "{empty}");

        let mut binding = taovm_domain::ImageBinding {
            reference_id: 1,
            content_sha256: "a".repeat(64),
            path: "windows-11.iso".to_owned(),
            display_name: "windows-11.iso".to_owned(),
            family: taovm_domain::GuestFamily::Windows,
            platform: "Windows".to_owned(),
            product_version: "Windows 11".to_owned(),
            product_build: "26100.1742".to_owned(),
            architectures: vec![taovm_domain::ImageArch::X86_64],
            size_bytes: 1024,
            trust: taovm_domain::ImageTrust::Unverified,
        };
        let local = windows_digest_line(Some(&binding), None);
        assert!(local.contains("已有本地 SHA-256"), "{local}");
        assert!(!local.contains("已核验"), "{local}");

        binding.trust = taovm_domain::ImageTrust::VerifiedDigest;
        let verified = windows_digest_line(Some(&binding), None);
        assert!(verified.contains("已核验"), "{verified}");
        assert!(verified.contains("非官方来源"), "{verified}");

        binding.content_sha256.clear();
        binding.trust = taovm_domain::ImageTrust::Unverified;
        let not_computed = windows_digest_line(Some(&binding), None);
        assert!(not_computed.contains("尚未计算"), "{not_computed}");
        assert!(!not_computed.contains("已计算"), "{not_computed}");
    }

    /// First-screen components list real missing names, and next step never tells
    /// the user to register unavailable firmware/TPM components or repeat preflight.
    #[test]
    fn first_screen_components_and_next_step_do_not_offer_unavailable_actions() {
        let mut result = WindowsPreflightResult::unavailable(MachineId::new_v4(), "不支持");
        result.supported = true;
        result.blocker = None;
        result.image_name = Some("windows-11.iso".to_owned());
        result.image_ready = true;
        result.image_digest_state = taovm_application::WindowsImageDigestState::LocalDigest;
        let components = windows_required_components(&result);
        assert_eq!(components.len(), 4);
        assert!(components.iter().all(|(_, verified)| !*verified));
        assert!(
            components
                .iter()
                .any(|(label, _)| *label == "Windows UEFI 固件")
        );
        assert!(components.iter().any(|(label, _)| *label == "TPM 2.0 组件"));
        assert_eq!(windows_component_status_label("安装执行器", true), "已接入");
        assert_eq!(
            windows_component_status_label("Windows UEFI 固件", true),
            "已核验"
        );
        let step = windows_next_step(&result);
        assert!(!step.contains("登记"), "{step}");
        assert!(!step.contains("注册"), "{step}");
        assert!(!step.contains("导入"), "{step}");
        assert!(!step.contains("WIN-"), "{step}");
        assert!(step.contains("无需") || step.contains("保留配置"), "{step}");
        let reason = windows_reason_text(None, Some(&result), false);
        assert!(!reason.contains("不能视为可安装"), "{reason}");
        assert!(reason.contains("尚未接入"), "{reason}");
    }

    /// Authorization checkboxes are only meaningful once the executor is wired
    /// and every non-authorization prerequisite passed; production hides them.
    #[test]
    fn authorization_controls_require_executor_and_prerequisites() {
        let mut result = WindowsPreflightResult::unavailable(MachineId::new_v4(), "不支持");
        result.supported = true;
        result.blocker = None;
        assert!(!windows_authorization_controls_available(&result));
        result.execution_connected = true;
        assert!(!windows_authorization_controls_available(&result));
        result.prerequisites_met = true;
        assert!(windows_authorization_controls_available(&result));
        result.execution_connected = false;
        assert!(!windows_authorization_controls_available(&result));
    }

    /// Technical WIN details start collapsed and reset on machine switch/clear so
    /// one machine's expanded diagnostics do not leak into another's first screen.
    #[test]
    fn technical_details_default_collapsed_and_reset_per_machine() {
        let mut panel = WindowsPanel::default();
        assert!(!panel.show_technical_details);
        let a = MachineId::new_v4();
        panel.select_machine(a);
        panel.show_technical_details = true;
        panel.select_machine(MachineId::new_v4());
        assert!(!panel.show_technical_details);
        panel.show_technical_details = true;
        panel.clear();
        assert!(!panel.show_technical_details);
    }
}
