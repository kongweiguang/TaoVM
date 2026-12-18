// @author kongweiguang

//! 连接页（P14c）：SSH 连接区域与回环转发报告的视图状态与动作。
//!
//! 这一层只做三件事：把应用快照放进取景器、把用户点击转成真实用例调用、把
//! 状态码翻成稳定中文。它不判断"能不能连接"——地址来源是否确认、指纹是否匹配、
//! 服务是否应答都由应用层与引擎报告决定；界面不提供绕过入口。
//!
//! 安全约束：
//! - 指纹、命令与 Kerminal 链接都只展示/复制；只有用户点击「使用 Kerminal 打开」
//!   才把后端重新校验生成的公开链接交给平台端口，界面不执行命令、不自动粘贴、
//!   不自动打开，也不自己拼接地址、用户名或 URL。
//! - 复制内容来自已校验的视图字段；界面不自己拼接地址或用户名。
//! - 「保存并检测」只连接用户为这台来宾填写的单个端点；取消即停止，结果不落盘。
//! - 转发报告只能来自 `port_forward_report`；界面不会把“配置了端口”显示成“已建立”。

use ::gpui::{
    AnyElement, App, AppContext as _, ClipboardItem, Context, Entity, InteractiveElement as _,
    IntoElement, ParentElement as _, StatefulInteractiveElement as _, Styled as _, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    tooltip::Tooltip,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use taovm_application::{
    ConnectionDraft, PortForwardReportView, PortForwardStateView, SshAddressSource,
    SshChecklistItem, SshChecklistState, SshConfirmation, SshConnectionView, SshServicePersistence,
};
use taovm_domain::{Machine, MachineId, Timestamp};

use super::{ToastKind, Workbench};
use crate::components;
use crate::error::UiError;
use crate::model::{KeyedLoadState, LoadState};

/// 正在等待结果的动作。它只影响按钮文案与禁用，不改变任何事实。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnectionPending {
    Load,
    Save,
    Probe,
    Confirm,
    OpenKerminal,
}

impl ConnectionPending {
    /// 按钮上的进度文案；未知状态不显示成“已完成”。
    const fn label(self) -> &'static str {
        match self {
            Self::Load => "正在读取…",
            Self::Save => "正在保存…",
            Self::Probe => "正在检测…",
            Self::Confirm => "正在记录确认…",
            Self::OpenKerminal => "正在交给系统…",
        }
    }
}

/// 系统受理打开请求后的提示：只陈述链接已交接，不把请求受理说成 Kerminal
/// 已打开、SSH 已连接或登录成功。
const KERMINAL_HANDOFF_TOAST: &str =
    "已将 Kerminal 公开链接交给系统默认处理程序；是否已打开或连接成功需在 Kerminal 中确认";

/// Kerminal 打开失败时保留的错误提示，强调仍可用标准 SSH 命令手动回退。
const KERMINAL_OPEN_FAILURE_HINT: &str = "确认 Kerminal 已安装、已注册 kerminal:// 协议并在设置中启用外部启动后重试；也可以复制连接页的标准 SSH 命令手动连接";

/// 表单草稿。输入框是子实体，聚焦不会重建整页。
pub(super) struct ConnectionForm {
    enabled: bool,
    source: SshAddressSource,
    host: Entity<InputState>,
    port: Entity<InputState>,
    username: Entity<InputState>,
    identity_file: Entity<InputState>,
    host_key: Entity<InputState>,
    /// 用户已对照来宾输出核对本次粘贴/保持的指纹。
    host_key_confirmed: bool,
    /// 用户明确同意替换已记录的不同指纹；必须与上一条同时成立。
    replace_host_key: bool,
    persistence: SshServicePersistence,
}

impl ConnectionForm {
    /// 用视图里的已校验值初始化表单。
    ///
    /// 为什么指纹输入框留空：已固定的指纹不回填，避免用户误以为“提交空值等于
    /// 更换指纹”，也让“保持不变”成为默认行为。
    fn from_view(
        view: &SshConnectionView,
        window: &mut Window,
        cx: &mut Context<Workbench>,
    ) -> Self {
        let address = view.address.as_ref();
        let host = address
            .map(|address| address.host.clone())
            .unwrap_or_default();
        let port = address
            .map(|address| address.port.to_string())
            .unwrap_or_default();
        Self {
            enabled: view.enabled,
            source: address
                .map(|address| address.source)
                .unwrap_or(SshAddressSource::NatLoopbackForward),
            host: text_input(window, cx, "来宾地址（IPv4）", &host),
            port: text_input(window, cx, "端口", &port),
            username: text_input(window, cx, "来宾用户", &view.username),
            identity_file: text_input(
                window,
                cx,
                "私钥绝对路径（可选）",
                view.identity_file.as_deref().unwrap_or_default(),
            ),
            host_key: text_input(window, cx, "粘贴 SHA256 指纹（留空保持不变）", ""),
            host_key_confirmed: false,
            replace_host_key: false,
            persistence: view.persistence,
        }
    }

    /// 生成提交给应用层的草稿。指纹文本原样提交，校验只在应用层发生一次。
    fn draft(&self, cx: &App) -> ConnectionDraft {
        ConnectionDraft {
            enabled: self.enabled,
            source: self.source,
            host: self.host.read(cx).value().to_string(),
            port: self.port.read(cx).value().to_string(),
            username: self.username.read(cx).value().to_string(),
            identity_file: self.identity_file.read(cx).value().to_string(),
            host_key: self.host_key.read(cx).value().to_string(),
            host_key_confirmed: self.host_key_confirmed,
            replace_host_key: self.replace_host_key,
            persistence: self.persistence,
        }
    }
}

/// One consistent SSH/read-forwarding response. Keeping both values behind the
/// same keyed load prevents a new view from being paired with an old report.
#[derive(Debug, Clone)]
struct ConnectionLoad {
    view: SshConnectionView,
    report: PortForwardReportView,
}

/// 连接页的取景器状态。
#[derive(Default)]
pub(super) struct ConnectionPanel {
    machine: Option<MachineId>,
    view: Option<SshConnectionView>,
    report: Option<PortForwardReportView>,
    form: Option<ConnectionForm>,
    /// Single-flight request state keyed by the machine lifecycle/revision.
    /// Failed is settled: only an explicit retry or a new key may fetch again.
    load: KeyedLoadState<String, ConnectionLoad>,
    pending: Option<ConnectionPending>,
    /// 保存成功后需要清空指纹输入；清空必须在渲染路径（有 Window）里做。
    clear_fingerprint_input: bool,
    /// SSH form and diagnostics are opt-in so the unified tab stays scannable.
    settings_open: bool,
    generation: u64,
    error: Option<UiError>,
}

impl ConnectionPanel {
    /// 切换选中机器时丢弃上一台的全部事实；连接配置绝不能跨机器显示。
    pub(super) fn select_machine(&mut self, id: MachineId) {
        if self.machine == Some(id) {
            return;
        }
        self.machine = Some(id);
        self.reset();
        self.generation = self.generation.wrapping_add(1);
    }

    /// 清空视图与表单，但保留机器标识。
    fn reset(&mut self) {
        self.view = None;
        self.report = None;
        self.form = None;
        self.load.reset();
        self.error = None;
        self.pending = None;
        self.settings_open = false;
    }

    /// 开始一次异步调用并返回代数；旧接收方的结果会被丢弃。
    fn begin(&mut self, pending: ConnectionPending) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.pending = Some(pending);
        self.error = None;
        self.generation
    }

    /// 代数仍匹配时才接受结果。
    fn accepts(&self, generation: u64) -> bool {
        self.generation == generation
    }

    /// Keep the display cache and the keyed request state in sync after an
    /// explicit SSH mutation. A failed initial load remains retryable, while a
    /// successful mutation can promote a cached report into a Ready snapshot.
    fn set_view(&mut self, view: SshConnectionView) {
        self.view = Some(view.clone());
        if let LoadState::Ready(load) = &mut self.load.state {
            load.view = view.clone();
            return;
        }
        if let (Some(key), Some(report)) = (self.load.key.clone(), self.report.clone()) {
            self.load.finish_ok(key, ConnectionLoad { view, report });
        }
    }

    /// 机器事实指纹：任何一项变化都意味着旧视图不再是“本次运行”的事实。
    fn key_for(machine: &Machine) -> String {
        let generation = machine
            .session()
            .filter(|session| session.is_verified())
            .map_or(0, |session| session.generation());
        format!(
            "{:?}|{}|{}|{}",
            machine.state(),
            generation,
            machine.revision(),
            machine.spec().port_forwards.len(),
        )
    }
}

/// 创建一个小型单行输入。
fn text_input(
    window: &mut Window,
    cx: &mut Context<Workbench>,
    placeholder: &'static str,
    value: &str,
) -> Entity<InputState> {
    let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
    if !value.is_empty() {
        input.update(cx, |state, cx| state.set_value(value, window, cx));
    }
    input
}

impl Workbench {
    /// 进入统一互通页的 SSH/Kerminal 区时读取一次视图与转发报告。
    /// 只读，不检测、不连接；请求闸门防止每帧重复取证。
    pub(super) fn ensure_connection_status(
        &mut self,
        machine: &Machine,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.connection.select_machine(machine.id());
        if self.connection.clear_fingerprint_input
            && let Some(form) = self.connection.form.as_mut()
        {
            form.host_key
                .update(cx, |state, cx| state.set_value("", window, cx));
            form.host_key_confirmed = false;
            form.replace_host_key = false;
            self.connection.clear_fingerprint_input = false;
        }
        let key = ConnectionPanel::key_for(machine);
        if self.connection.form.is_none()
            && let Some(view) = self.connection.view.as_ref()
        {
            self.connection.form = Some(ConnectionForm::from_view(view, window, cx));
        }
        // KeyedLoadState is the only automatic-fetch gate. In particular, a
        // Failed value is settled and cannot cause a request on every frame.
        if self.connection.load.should_fetch(&key) && self.connection.pending.is_none() {
            self.request_connection(machine.id(), key, cx);
        }
    }

    /// 读取连接视图与转发报告；两者一起刷新，避免页面显示“已就绪”但转发已失效。
    fn request_connection(&mut self, id: MachineId, key: String, cx: &mut Context<Self>) {
        let generation = self.connection.begin(ConnectionPending::Load);
        // Explicit refreshes retain the last Ready display while revalidating;
        // initial loads and retries use the ordinary Loading transition.
        if self.connection.load.key.as_deref() == Some(key.as_str())
            && matches!(self.connection.load.state, LoadState::Ready(_))
        {
            self.connection.load.begin_refresh(key.clone());
        } else {
            self.connection.load.begin_fetch(key.clone());
        }
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    let view = backend.ssh_connection(id);
                    let report = backend.port_forward_report(id);
                    (view, report)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.connection.accepts(generation) {
                    return;
                }
                this.connection.pending = None;
                match result {
                    (Ok(view), Ok(report)) => {
                        let load = ConnectionLoad { view, report };
                        this.connection.view = Some(load.view.clone());
                        this.connection.report = Some(load.report.clone());
                        this.connection.load.finish_ok(key, load);
                        this.connection.error = None;
                        // 表单在下一次渲染时用 `&mut Window` 构建（InputState 需要窗口），
                        // 这里不尝试无窗口创建。
                    }
                    (Err(error), _) | (_, Err(error)) => {
                        let error = UiError::from(error);
                        this.connection.load.finish_err(key, error.clone());
                        this.connection.error = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 用户点击刷新/失败重试：重新读取，不发起检测。
    pub(super) fn refresh_connection(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.connection.machine else {
            return;
        };
        if self.connection.pending.is_some() {
            return;
        }
        let key = self
            .selected_machine()
            .map(|machine| ConnectionPanel::key_for(&machine))
            .or_else(|| self.connection.load.key.clone());
        let Some(key) = key else {
            return;
        };
        self.request_connection(id, key, cx);
        cx.notify();
    }

    /// 保存（可选检测一次）。检测在工作线程执行，取消令牌由本页持有。
    pub(super) fn save_connection(&mut self, probe: bool, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.connection.pending.is_some() {
            return;
        }
        let Some(id) = self.connection.machine else {
            return;
        };
        let Some(form) = self.connection.form.as_ref() else {
            return;
        };
        let draft = form.draft(cx);
        let pending = if probe {
            ConnectionPending::Probe
        } else {
            ConnectionPending::Save
        };
        let generation = self.connection.begin(pending);
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    if probe {
                        backend.probe_ssh_connection(
                            id,
                            draft,
                            &taovm_application::CancelToken::new(),
                        )
                    } else {
                        backend.save_ssh_connection(id, draft)
                    }
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.connection.accepts(generation) {
                    return;
                }
                this.connection.pending = None;
                match result {
                    Ok(view) => {
                        this.connection.error = None;
                        this.connection.set_view(view);
                        // 指纹输入与两个确认在下一次渲染时清空：InputState::set_value
                        // 需要 Window，而异步结果里没有。
                        this.connection.clear_fingerprint_input = true;
                        this.show_toast(
                            if probe {
                                "连接设置已保存，检测结果见本页"
                            } else {
                                "连接设置已保存"
                            },
                            ToastKind::Info,
                            cx,
                        );
                    }
                    Err(error) => this.connection.error = Some(UiError::from(error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 记录一次用户确认；不改变任何自动化事实。
    pub(super) fn confirm_connection(
        &mut self,
        confirmation: SshConfirmation,
        cx: &mut Context<Self>,
    ) {
        if self.connection.pending.is_some() {
            return;
        }
        let Some(id) = self.connection.machine else {
            return;
        };
        let Some(form) = self.connection.form.as_ref() else {
            return;
        };
        let draft = form.draft(cx);
        let generation = self.connection.begin(ConnectionPending::Confirm);
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(
                    async move { backend.confirm_ssh_connection(id, draft, confirmation) },
                )
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.connection.accepts(generation) {
                    return;
                }
                this.connection.pending = None;
                match result {
                    Ok(view) => {
                        this.connection.set_view(view);
                        this.connection.error = None;
                        this.show_toast(confirmation.success_message(), ToastKind::Info, cx);
                    }
                    Err(error) => this.connection.error = Some(UiError::from(error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 用户显式点击「使用 Kerminal 打开」：只调用后端用例，由应用层从已保存记录
    /// 重新生成并严格校验公开链接，再交给桌面平台适配器。界面不传递 URL 文本，
    /// 成功仅表示系统受理了打开请求；失败保留标准 SSH 命令复制回退，不自动启动
    /// 终端或执行命令，也不修改当前会话验证事实。
    pub(super) fn open_kerminal_connection(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.connection.pending.is_some() {
            return;
        }
        let Some(id) = self.connection.machine else {
            return;
        };
        let has_link = self
            .connection
            .view
            .as_ref()
            .is_some_and(|view| view.kerminal_link.is_some());
        if !has_link {
            return;
        }
        let generation = self.connection.begin(ConnectionPending::OpenKerminal);
        let backend = self.backend.clone();
        let links = self.kerminal_links.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(
                    async move { backend.open_kerminal_connection(id, links.as_ref()) },
                )
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.connection.accepts(generation) {
                    return;
                }
                this.connection.pending = None;
                match result {
                    Ok(()) => {
                        this.connection.error = None;
                        this.show_toast(KERMINAL_HANDOFF_TOAST, ToastKind::Info, cx);
                    }
                    Err(error) => {
                        let mut shown = UiError::from(error);
                        if shown.hint.is_none() {
                            shown.hint = Some(KERMINAL_OPEN_FAILURE_HINT.into());
                        }
                        this.connection.error = Some(shown);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 编辑动作：所有字段改动只影响草稿，直到用户点击保存。
    fn edit_connection(
        &mut self,
        cx: &mut Context<Self>,
        change: impl FnOnce(&mut ConnectionForm),
    ) {
        if let Some(form) = self.connection.form.as_mut() {
            change(form);
            cx.notify();
        }
    }
}

/// 一条“键/值”行。
fn field_block(cx: &App, label: &str, hint: Option<&str>, control: AnyElement) -> AnyElement {
    v_flex()
        .w_full()
        .gap_1()
        .child(
            div()
                .text_size(px(components::TEXT_CONTROL))
                .font_medium()
                .child(label.to_owned()),
        )
        .when_some(hint.map(str::to_owned), |this, hint| {
            this.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child(hint),
            )
        })
        .child(control)
        .into_any_element()
}

/// 只读代码行 + 复制按钮。复制内容来自视图，不由界面拼接；`copy_label` 是
/// 无障碍与工具提示的明确动作名称（例如“复制标准 SSH 命令”），避免只显示
/// 图标时无法判断回退入口。
fn code_line(cx: &App, label: &str, copy_label: &str, value: &str) -> AnyElement {
    let copy_value = value.to_owned();
    h_flex()
        .w_full()
        .items_center()
        .gap_2()
        .p_2()
        .rounded(px(7.))
        .bg(cx.theme().muted)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_size(px(components::TEXT_CONTROL))
                .font_family(cx.theme().mono_font_family.clone())
                .child(value.to_owned()),
        )
        .child(
            components::icon_button(
                format!("connection-copy-{label}"),
                IconName::Copy,
                copy_label,
                value.to_owned(),
            )
            .on_click(move |_, _, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(copy_value.clone()));
            }),
        )
        .into_any_element()
}

/// 连接入口的固定说明行；不拼接用户输入或秘密，保持与表单内容无关。
fn entry_note(cx: &App, text: &str) -> AnyElement {
    div()
        .text_size(px(components::TEXT_CAPTION))
        .line_height(px(17.))
        .text_color(cx.theme().muted_foreground)
        .child(text.to_owned())
        .into_any_element()
}

/// 错误详情必须保留稳定码与可执行提示（例如 Kerminal 失败后的复制命令回退），
/// 同时不改变原错误分类或重试属性。
fn connection_error_detail(error: &UiError) -> String {
    match error.hint.as_deref() {
        Some(hint) if !hint.is_empty() => format!("{}（{}）；{}", error.message, error.code, hint),
        _ => format!("{}（{}）", error.message, error.code),
    }
}

/// Primary error copy stays human-readable; the stable wire code is available
/// only in the diagnostic tooltip through `connection_error_detail`.
fn connection_error_message(error: &UiError) -> String {
    match error.hint.as_deref() {
        Some(hint) if !hint.is_empty() => format!("{}；{}", error.message, hint),
        _ => error.message.to_string(),
    }
}

/// 清单状态的颜色与文本。
fn checklist_color(cx: &App, state: SshChecklistState) -> ::gpui::Hsla {
    match state {
        SshChecklistState::Done => cx.theme().success,
        SshChecklistState::Pending => cx.theme().muted_foreground,
        SshChecklistState::Warning => cx.theme().warning,
    }
}

/// 清单行：状态色点 + 标签 + 原因。
fn checklist_row(cx: &App, item: &SshChecklistItem) -> AnyElement {
    h_flex()
        .w_full()
        .items_start()
        .gap_2()
        .child(
            div()
                .flex_shrink_0()
                .w(px(7.))
                .h(px(7.))
                .mt(px(5.))
                .rounded(px(9999.))
                .bg(checklist_color(cx, item.state)),
        )
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap_0p5()
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_medium()
                                .child(item.label.clone()),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(checklist_color(cx, item.state))
                                .child(item.state.label()),
                        ),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(item.detail.clone()),
                ),
        )
        .into_any_element()
}

/// 转发报告块：状态、来源、规则、可证明事实与缺失条件。
///
/// 为什么把 facts/missing 原样列出：失去控制通道时报告只能“观察到监听”，
/// 用户需要知道哪些结论成立、哪些无法证明（例如监听归属未查询），而不是一个
/// 灰字“待确认”。界面不自己推断这些条件。
fn forward_block(cx: &App, report: &PortForwardReportView) -> AnyElement {
    let (color, background) = match report.state {
        PortForwardStateView::Confirmed => (cx.theme().success, cx.theme().success.alpha(0.12)),
        PortForwardStateView::Observed => (cx.theme().ring, cx.theme().ring.alpha(0.12)),
        PortForwardStateView::Unconfirmed => (cx.theme().warning, cx.theme().warning.alpha(0.14)),
        PortForwardStateView::Invalidated => (cx.theme().danger, cx.theme().danger.alpha(0.10)),
        PortForwardStateView::NotRequested => (cx.theme().muted_foreground, cx.theme().muted),
    };
    let mut block = v_flex()
        .w_full()
        .gap_2()
        .p_3()
        .rounded(px(9.))
        .border_1()
        .border_color(cx.theme().border)
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_semibold()
                                .child("NAT 回环转发"),
                        )
                        .child(
                            div()
                                .px_2()
                                .py_0p5()
                                .rounded(px(9999.))
                                .bg(background)
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(color)
                                .child(report.state.label()),
                        ),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!(
                            "{} · {} · {}",
                            if report.generation == 0 {
                                report
                                    .source
                                    .clone()
                                    .unwrap_or_else(|| "无运行代次".to_owned())
                            } else {
                                format!("代次 {}", report.generation)
                            },
                            report
                                .pid
                                .map_or_else(|| "无进程".to_owned(), |pid| format!("pid {pid}")),
                            relative_time(report.checked_at)
                        )),
                ),
        )
        .child(
            div()
                .text_size(px(components::TEXT_CONTROL))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(report.detail.clone()),
        )
        .when_some(report.source.clone(), |this, source| {
            this.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!("启动证据：{source}")),
            )
        });
    for rule in &report.rules {
        block = block.child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .px_2()
                .py_1()
                .rounded(px(6.))
                .bg(cx.theme().muted)
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_family(cx.theme().mono_font_family.clone())
                        .child(format!(
                            "127.0.0.1:{} → 来宾 {}",
                            rule.host_port, rule.guest_port
                        )),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!(
                            "端口{} · QEMU {}",
                            if rule.listener_present {
                                "已占用"
                            } else {
                                "未占用"
                            },
                            if rule.qemu_reported {
                                "已报告"
                            } else {
                                "未报告"
                            },
                        )),
                ),
        );
    }
    if !report.facts.is_empty() {
        let mut facts = v_flex().w_full().gap_0p5();
        for fact in &report.facts {
            facts = facts.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(16.))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!("· {fact}")),
            );
        }
        block = block.child(facts);
    }
    if !report.missing.is_empty() {
        let mut missing = v_flex()
            .w_full()
            .gap_0p5()
            .p_2()
            .rounded(px(6.))
            .bg(cx.theme().warning.alpha(0.10));
        for item in &report.missing {
            missing = missing.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(16.))
                    .text_color(cx.theme().warning)
                    .child(format!("缺失：{item}")),
            );
        }
        block = block.child(missing);
    }
    block
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .text_color(cx.theme().muted_foreground)
                .child("已观察到监听 ≠ 已确认；两者都不等于 SSH 可登录。服务应答与登录验证在下面单独确认。"),
        )
        .into_any_element()
}

/// 相对时间；只用于展示取证时刻。
pub(super) fn relative_time(at: Timestamp) -> String {
    let now = super::overview::now();
    let delta = now.millis().saturating_sub(at.millis());
    if delta < 0 {
        return "时间未知".to_owned();
    }
    let seconds = delta / 1000;
    if seconds < 60 {
        format!("{seconds} 秒前")
    } else if seconds < 3600 {
        format!("{} 分钟前", seconds / 60)
    } else {
        format!("{} 小时前", seconds / 3600)
    }
}

impl Workbench {
    /// 渲染连接页。所有事实来自应用快照；任何未确认状态都显示原因。
    pub(super) fn render_connection(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let error = self.connection.error.clone();
        let failed = matches!(&self.connection.load.state, LoadState::Failed(_));
        let Some(form) = self.connection.form.as_ref() else {
            let mut page = v_flex().w_full().gap_3().p_4();
            if let Some(error) = error {
                page = page
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().danger)
                            .child(connection_error_message(&error)),
                    )
                    .child(
                        Button::new("connection-load-retry")
                            .secondary()
                            .small()
                            .label("重试")
                            .on_click(
                                cx.listener(|this, _, _window, cx| this.refresh_connection(cx)),
                            ),
                    );
            } else {
                page = page.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().muted_foreground)
                        .child("正在准备连接区域…"),
                );
            }
            return page.into_any_element();
        };
        let view = self.connection.view.clone();
        let report = self.connection.report.clone();
        let pending = self.connection.pending;
        let busy = self.busy.is_some() || pending.is_some();
        let status = view.as_ref().map(|view| view.status.clone());

        let settings_open = self.connection.settings_open;
        let mut page = v_flex().w_full().gap_3();
        let refresh = Button::new("connection-refresh")
            .secondary()
            .small()
            .label(if failed { "重试" } else { "刷新" })
            .disabled(busy)
            .on_click(cx.listener(|this, _, _window, cx| this.refresh_connection(cx)));
        let settings_toggle = Button::new("connection-settings-toggle")
            .ghost()
            .small()
            .label(if settings_open {
                "收起 SSH 设置"
            } else {
                "SSH 设置"
            })
            .on_click(cx.listener(|this, _, _, cx| {
                this.connection.settings_open = !this.connection.settings_open;
                cx.notify();
            }));
        let mut actions = h_flex().gap_2().child(refresh).child(settings_toggle);
        if settings_open {
            actions = actions
                .child(
                    Button::new("connection-save")
                        .secondary()
                        .small()
                        .label(if pending == Some(ConnectionPending::Save) {
                            ConnectionPending::Save.label()
                        } else {
                            "保存"
                        })
                        .disabled(busy)
                        .on_click(
                            cx.listener(|this, _, _window, cx| this.save_connection(false, cx)),
                        ),
                )
                .child(
                    Button::new("connection-save-probe")
                        .primary()
                        .small()
                        .label(if pending == Some(ConnectionPending::Probe) {
                            ConnectionPending::Probe.label()
                        } else {
                            "保存并检测"
                        })
                        .disabled(busy)
                        .on_click(
                            cx.listener(|this, _, _window, cx| this.save_connection(true, cx)),
                        ),
                );
        }
        page = page.child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .child(h_flex().min_w_0().items_center().gap_2().when_some(
                    status.clone(),
                    |this, status| {
                        this.child(
                            div()
                                .px_2()
                                .py_0p5()
                                .rounded_full()
                                .bg(if status.ready {
                                    cx.theme().success.alpha(0.12)
                                } else {
                                    cx.theme().muted
                                })
                                .text_color(if status.ready {
                                    cx.theme().success
                                } else {
                                    cx.theme().muted_foreground
                                })
                                .text_size(px(components::TEXT_CAPTION))
                                .child(status.label.clone()),
                        )
                    },
                ))
                .child(actions),
        );

        if let Some(status) = status.as_ref() {
            page = page.child(components::notice_panel(
                cx,
                status.label.clone(),
                status
                    .next_step
                    .clone()
                    .unwrap_or_else(|| status.detail.clone()),
            ));
        }
        if let Some(problem) = view.as_ref().and_then(|view| view.address_problem.clone()) {
            page = page.child(components::notice_panel(
                cx,
                "地址来源与当前网络不相容",
                problem,
            ));
        }
        if let Some(error) = error {
            let diagnostic = connection_error_detail(&error);
            page = page.child(
                components::notice_panel(cx, "上一次操作未完成", connection_error_message(&error))
                    .child(
                        div()
                            .id("connection-error-diagnostic")
                            .px_3()
                            .pb_2()
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("诊断详情"),
                            )
                            .tooltip(move |window, cx| {
                                Tooltip::new(diagnostic.clone()).build(window, cx)
                            }),
                    ),
            );
        }

        // 表单：开关、来源、地址、用户、私钥、指纹、持久性。
        let mut form_block = v_flex()
            .w_full()
            .gap_3()
            .p_3()
            .rounded(px(10.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().group_box);
        let enabled = form.enabled;
        form_block = form_block.child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    v_flex()
                        .min_w(px(220.))
                        .gap_0p5()
                        .child(div().text_size(px(12.)).font_semibold().child("远程登录"))
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .text_color(cx.theme().muted_foreground)
                                .child("默认关闭；关闭时不检测端口、不访问网络。"),
                        ),
                )
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            Button::new("connection-enabled-on")
                                .small()
                                .compact()
                                .selected(enabled)
                                .label("开启")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.edit_connection(cx, |form| form.enabled = true)
                                })),
                        )
                        .child(
                            Button::new("connection-enabled-off")
                                .small()
                                .compact()
                                .selected(!enabled)
                                .label("关闭")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.edit_connection(cx, |form| form.enabled = false)
                                })),
                        ),
                ),
        );
        let source = form.source;
        let mut source_row = h_flex().gap_1();
        for choice in SshAddressSource::ALL {
            source_row = source_row.child(
                Button::new(format!("connection-source-{}", choice.label()))
                    .small()
                    .compact()
                    .selected(source == choice)
                    .label(choice.label())
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.edit_connection(cx, |form| form.source = choice)
                    })),
            );
        }
        form_block = form_block.child(field_block(
            cx,
            "连接方式",
            Some("NAT 回环转发只能由引擎报告确认；来宾局域网地址需要你确认归属。"),
            source_row.into_any_element(),
        ));
        if matches!(source, SshAddressSource::GuestAddress) {
            form_block = form_block.child(field_block(
                cx,
                "来宾地址",
                Some("只接受 IPv4 字面量；回环与未指定地址会被拒绝。"),
                Input::new(&form.host).small().w_full().into_any_element(),
            ));
        } else {
            form_block = form_block.child(field_block(
                cx,
                "宿主回环端口",
                Some("填写 NAT 转发里为 SSH 预留的宿主端口；TaoVM 不默认 22 可用。"),
                Input::new(&form.port)
                    .small()
                    .w(px(140.))
                    .into_any_element(),
            ));
        }
        if matches!(source, SshAddressSource::GuestAddress) {
            form_block = form_block.child(field_block(
                cx,
                "端口",
                None,
                Input::new(&form.port)
                    .small()
                    .w(px(140.))
                    .into_any_element(),
            ));
        }
        form_block = form_block.child(field_block(
            cx,
            "来宾用户",
            Some("只能包含字母、数字、点、下划线与连字符；不能以「-」开头。"),
            Input::new(&form.username)
                .small()
                .w(px(220.))
                .into_any_element(),
        ));
        form_block = form_block.child(field_block(
            cx,
            "私钥",
            Some("只保存路径，不读取密钥内容，也不接触系统密钥库。"),
            Input::new(&form.identity_file)
                .small()
                .w_full()
                .into_any_element(),
        ));

        let pinned = view
            .as_ref()
            .and_then(|view| view.host_key.as_ref())
            .map(|key| key.fingerprint.clone());
        if let Some(pinned) = pinned {
            form_block = form_block.child(field_block(
                cx,
                "已固定指纹",
                Some("固定只代表你记录过该值；本次连接是否匹配要单独确认。"),
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .font_family(cx.theme().mono_font_family.clone())
                    .child(pinned)
                    .into_any_element(),
            ));
        }
        form_block = form_block.child(field_block(
            cx,
            "主机指纹",
            Some("在来宾执行 ssh-keygen -lf 后把 SHA256: 开头的一段抄回来。"),
            Input::new(&form.host_key)
                .small()
                .w_full()
                .into_any_element(),
        ));
        let confirmed = form.host_key_confirmed;
        let replace = form.replace_host_key;
        form_block = form_block.child(
            h_flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(
                    Button::new("connection-fingerprint-confirmed")
                        .small()
                        .compact()
                        .selected(confirmed)
                        .label("已对照来宾输出")
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.edit_connection(cx, |form| {
                                form.host_key_confirmed = !form.host_key_confirmed
                            })
                        })),
                )
                .child(
                    Button::new("connection-fingerprint-replace")
                        .small()
                        .compact()
                        .selected(replace)
                        .label("同意替换已记录指纹")
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.edit_connection(cx, |form| {
                                form.replace_host_key = !form.replace_host_key
                            })
                        })),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child("首次固定指纹需要「已对照」；替换必须再单独勾选「同意替换」。"),
                ),
        );
        let persistence = form.persistence;
        let mut persistence_row = h_flex().gap_1();
        for choice in SshServicePersistence::ALL {
            persistence_row = persistence_row.child(
                Button::new(format!("connection-persistence-{}", choice.label()))
                    .small()
                    .compact()
                    .selected(persistence == choice)
                    .label(choice.label())
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.edit_connection(cx, |form| form.persistence = choice)
                    })),
            );
        }
        form_block = form_block.child(field_block(
            cx,
            "服务持久性",
            Some("由你在来宾侧声明；TaoVM 无法从宿主确认该设置。"),
            persistence_row.into_any_element(),
        ));
        if settings_open {
            page = page.child(form_block);
        }

        // 转发报告与校验清单属于技术详情，默认收起。
        if settings_open && let Some(report) = report {
            page = page.child(forward_block(cx, &report));
        }

        // 命令与 Kerminal 链接：只在功能开启且地址/用户合法时出现。
        let command = view.as_ref().and_then(|view| view.command.clone());
        let link = view.as_ref().and_then(|view| view.kerminal_link.clone());
        let identity_configured = view
            .as_ref()
            .is_some_and(|view| view.identity_file.is_some());
        if let Some(command) = command {
            let copy_command = command.clone();
            let mut entry = v_flex()
                .w_full()
                .gap_2()
                .p_3()
                .rounded(cx.theme().radius)
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().group_box)
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .child("连接入口"),
                )
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap_2()
                        .child(div().flex_1().min_w_0().child(code_line(
                            cx,
                            "command",
                            "复制标准 SSH 命令",
                            &command,
                        )))
                        .child(
                            Button::new("connection-copy-command")
                                .secondary()
                                .small()
                                .label("复制命令")
                                .on_click(move |_, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        copy_command.clone(),
                                    ));
                                }),
                        ),
                );
            if let Some(link) = link {
                if settings_open {
                    entry = entry.child(code_line(cx, "kerminal", "复制 Kerminal 链接", &link));
                }
                entry = entry.child(
                    h_flex().gap_2().child(
                        Button::new("connection-open-kerminal")
                            .primary()
                            .small()
                            .label(if pending == Some(ConnectionPending::OpenKerminal) {
                                ConnectionPending::OpenKerminal.label()
                            } else {
                                "使用 Kerminal 打开"
                            })
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.open_kerminal_connection(cx)
                            })),
                    ),
                );
            }
            entry = entry.child(entry_note(
                cx,
                "复制命令可手动连接；Kerminal 打开只表示系统受理，不代表已打开或已登录。",
            ));
            if settings_open {
                entry = entry.child(entry_note(
                    cx,
                    "Kerminal 链接不含私钥路径、密码或保存连接参数；失败时可复制标准 SSH 命令回退。",
                ));
                if identity_configured {
                    entry = entry.child(entry_note(
                        cx,
                        "已配置私钥不会随 Kerminal 链接发送；请在 Kerminal 中手动选择密钥。",
                    ));
                }
            }
            page = page.child(entry);
        }

        // 清单与步骤。
        if settings_open && let Some(view) = view.as_ref() {
            let mut checklist = v_flex()
                .w_full()
                .gap_2()
                .p_3()
                .rounded(px(9.))
                .border_1()
                .border_color(cx.theme().border)
                .child(div().text_size(px(12.)).font_semibold().child("校验清单"));
            for item in &view.checklist {
                checklist = checklist.child(checklist_row(cx, item));
            }
            page = page.child(checklist);

            if let Some(probe) = view.last_probe.as_ref() {
                page = page.child(components::notice_panel(
                    cx,
                    if probe.ssh_answered {
                        "SSH 服务已应答"
                    } else {
                        "本次检测未得到 SSH 应答"
                    },
                    format!(
                        "{}（{} ms，{}）",
                        probe.detail,
                        probe.elapsed_ms,
                        relative_time(probe.at)
                    ),
                ));
            }

            let mut actions = h_flex().flex_wrap().gap_2();
            actions = actions.child(
                Button::new("connection-confirm-fingerprint")
                    .secondary()
                    .small()
                    .label("确认指纹匹配")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.confirm_connection(SshConfirmation::FingerprintMatch, cx)
                    })),
            );
            actions = actions.child(
                Button::new("connection-confirm-login")
                    .secondary()
                    .small()
                    .label("记录登录成功")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.confirm_connection(SshConfirmation::Login, cx)
                    })),
            );
            if view.login_confirmed_at.is_some() {
                actions = actions.child(
                    Button::new("connection-clear-login")
                        .ghost()
                        .small()
                        .label("清除登录确认")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.confirm_connection(SshConfirmation::ClearLogin, cx)
                        })),
                );
            }
            // 来宾地址的归属只能由用户确认：地址存在、来源是来宾地址、且尚未确认时
            // 才提供入口；NAT 不提供（只能由引擎报告确认），已确认后也不再显示。
            let needs_address_confirmation =
                view.address.as_ref().is_some_and(|address| {
                    matches!(address.source, SshAddressSource::GuestAddress)
                }) && !view.address_verified;
            if needs_address_confirmation {
                actions = actions.child(
                    Button::new("connection-confirm-address")
                        .secondary()
                        .small()
                        .label("确认地址属于这台来宾")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.confirm_connection(SshConfirmation::Address, cx)
                        })),
                );
            }
            page = page.child(actions);

            let mut guide = v_flex()
                .w_full()
                .gap_2()
                .p_3()
                .rounded(px(9.))
                .border_1()
                .border_color(cx.theme().border)
                .child(
                    div()
                        .text_size(px(12.))
                        .font_semibold()
                        .child("在来宾内开启与核对"),
                );
            for step in &view.guide {
                let mut row = v_flex()
                    .w_full()
                    .gap_1()
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_medium()
                                    .child(step.title.clone()),
                            )
                            .when_some(
                                step.persistence.map(|p| p.label().to_owned()),
                                |this, label| {
                                    this.child(
                                        div()
                                            .text_size(px(components::TEXT_CAPTION))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(label),
                                    )
                                },
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().muted_foreground)
                            .child(step.detail.clone()),
                    );
                if let Some(command) = step.command.as_deref() {
                    row = row.child(code_line(cx, "guide", "复制引导命令", command));
                }
                guide = guide.child(row);
            }
            page = page.child(guide);

            let mut notes = v_flex().w_full().gap_1();
            for note in &view.notes {
                notes = notes.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("· {note}")),
                );
            }
            page = page.child(notes);
        }

        // 机器信息：让用户确认本页对应哪台机器、哪一代运行。
        page.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .text_color(cx.theme().muted_foreground)
                .child(format!(
                    "{} · {} · 运行代次 {}",
                    machine.name().as_str(),
                    machine.spec().guest,
                    machine
                        .session()
                        .filter(|session| session.is_verified())
                        .map_or_else(
                            || "未验证".to_owned(),
                            |session| session.generation().to_string()
                        )
                )),
        )
        .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::{SshChecklistId, SshStatus, SshStatusView};

    /// 只有“已确认”的状态才是受控确认；`Observed` 仅表示报告里有可展示的事实。
    #[test]
    fn forward_state_confirm_rows_are_explicit() {
        assert!(PortForwardStateView::Confirmed.is_confirmed());
        assert!(PortForwardStateView::Observed.is_usable());
        assert!(!PortForwardStateView::Observed.is_confirmed());
        for state in [
            PortForwardStateView::NotRequested,
            PortForwardStateView::Unconfirmed,
            PortForwardStateView::Invalidated,
        ] {
            assert!(!state.is_confirmed(), "{state:?}");
            assert!(!state.is_usable(), "{state:?}");
        }
    }

    /// 相对时间只用于展示；未来时间不能被显示成“0 秒前”。
    #[test]
    fn relative_time_is_bounded() {
        let future = Timestamp::from_millis(super::super::overview::now().millis() + 60_000);
        assert_eq!(relative_time(future), "时间未知");
        let past = Timestamp::from_millis(super::super::overview::now().millis() - 120_000);
        assert_eq!(relative_time(past), "2 分钟前");
    }

    /// 清单状态必须原样显示；界面不重新推断“完成”。
    #[test]
    fn checklist_state_labels_are_stable() {
        assert_eq!(SshChecklistState::Done.label(), "已完成");
        assert_eq!(SshChecklistState::Pending.label(), "待处理");
        assert_eq!(SshChecklistState::Warning.label(), "需处理");
        assert_eq!(SshChecklistId::Login, SshChecklistId::Login);
    }

    /// 状态视图的 `ready` 只来自应用层；界面不自行推导。
    #[test]
    fn status_view_ready_flag_is_carried_through() {
        let view = SshStatusView {
            code: SshStatus::Ready,
            label: SshStatus::Ready.label().to_owned(),
            detail: "ok".to_owned(),
            next_step: None,
            ready: true,
        };
        assert!(view.ready);
        assert!(SshStatus::Ready.is_ready());
        assert!(!SshStatus::NotChecked.is_ready());
    }

    /// Kerminal 打开只显示交接进度与诚实提示，不把系统受理说成已打开或已连接。
    #[test]
    fn kerminal_open_copy_keeps_handoff_honest() {
        assert_eq!(ConnectionPending::OpenKerminal.label(), "正在交给系统…");
        assert!(KERMINAL_HANDOFF_TOAST.contains("系统默认处理程序"));
        assert!(KERMINAL_HANDOFF_TOAST.contains("是否已打开或连接成功需在 Kerminal 中确认"));
        assert!(!KERMINAL_HANDOFF_TOAST.contains("已连接"));
        assert!(KERMINAL_OPEN_FAILURE_HINT.contains("复制"));
    }

    /// 连接页错误详情保留错误码与可执行的复制命令回退提示。
    #[test]
    fn connection_error_detail_preserves_hint() {
        let with_hint = UiError::new(
            "TAOVM_APP_KERMINAL_OPEN_FAILED",
            "系统未受理",
            Some("复制标准 SSH 命令"),
        );
        let text = connection_error_detail(&with_hint);
        assert!(text.contains("TAOVM_APP_KERMINAL_OPEN_FAILED"));
        assert!(text.contains("系统未受理"));
        assert!(text.contains("复制标准 SSH 命令"));
        let no_hint = UiError::new("TAOVM_APP_INTERNAL", "失败", Option::<String>::None);
        assert_eq!(
            connection_error_detail(&no_hint),
            "失败（TAOVM_APP_INTERNAL）"
        );
    }

    #[test]
    fn failed_connection_load_is_settled_until_explicit_retry() {
        let mut panel = ConnectionPanel::default();
        let key = "Stopped|0|1|0".to_owned();
        panel.load.begin_fetch(key.clone());
        assert!(!panel.load.should_fetch(&key), "loading is single-flight");
        panel.load.finish_err(
            key.clone(),
            UiError::new("TAOVM_APP_INTERNAL", "读取失败", Option::<String>::None),
        );
        assert!(matches!(&panel.load.state, LoadState::Failed(_)));
        assert!(
            !panel.load.should_fetch(&key),
            "a settled failure must not refetch on every render"
        );
        assert!(panel.load.should_fetch(&"Running|1|1|0".to_owned()));
        panel.load.mark_stale();
        assert!(
            panel.load.should_fetch(&key),
            "only explicit retry/revalidation reopens the same key"
        );
    }
}
