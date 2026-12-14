// @author kongweiguang
//!
//! P20c：Ubuntu 安装与只读试用的界面。
//!
//! 页面只列用户当前的**动作与状态**，不展示内部阶段代号、恢复状态机词汇或其它
//! 系统的术语。约定：
//!
//! - 没有右栏时不写“右侧”；所有指引都用“在这里”或控件名称；
//! - 不说“已安装”：安装在来宾安装器里完成，产品无法证明；这里只说“上次运行”
//!   与“你可以从系统盘启动”；
//! - 每个按钮都对应一个真实应用用例；不可用时写明原因，不放灰而无因的控件；
//! - 试用与安装必须由用户明确选择，安装还要确认“新建独立系统盘”。

use super::{DetailTab, ToastKind, Workbench};
use crate::components;
use ::gpui::{
    AnyElement, AppContext as _, Context, IntoElement, ParentElement as _, Styled as _, Window,
    div, px, rgb,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use std::sync::Arc;
use taovm_application::{UbuntuInstallStatus, UbuntuMode, UbuntuStartRequest};
use taovm_domain::{Machine, MachineId};

/// 安装容量的默认值与步进。20 GB 足够 Ubuntu Server 的最小安装加常用工具；
/// 步进 4 GB 让键盘/鼠标都能快速调整，且不会一次跳过推荐区间。
const DEFAULT_DISK_GIB: u32 = 20;
const DISK_STEP_GIB: u32 = 4;

/// 面板状态：只保存界面需要的临时值。事实都来自后端 `UbuntuInstallStatus`。
pub(super) struct UbuntuPanel {
    pub status: Option<UbuntuInstallStatus>,
    pub loading: bool,
    /// 用户尚未提交的安装容量；按下“安装到新系统盘”时才发送。
    pub disk_gib: u32,
    /// 正在等待某个动作返回；用于禁用按钮而不是伪造进度。
    pub pending: Option<UbuntuMode>,
    /// 最近一次动作的错误文本；只保留一条，避免堆叠。
    pub error: Option<String>,
    /// 上一次刷新的机器 id；切换机器时清空陈旧状态。
    pub machine: Option<MachineId>,
}

impl Default for UbuntuPanel {
    fn default() -> Self {
        Self {
            status: None,
            loading: false,
            disk_gib: DEFAULT_DISK_GIB,
            pending: None,
            error: None,
            machine: None,
        }
    }
}

impl UbuntuPanel {
    /// 切换机器时丢弃上一条机器的状态，避免把 A 的“可以开始”显示到 B 上。
    fn select_machine(&mut self, id: MachineId) {
        if self.machine != Some(id) {
            self.machine = Some(id);
            self.status = None;
            self.loading = false;
            self.pending = None;
            self.error = None;
        }
    }
}

impl Workbench {
    /// 机器可能属于 Ubuntu 路径时刷新状态。只在没有读取/加载中时发起一次。
    pub(super) fn ensure_ubuntu_status(&mut self, machine: &Machine, cx: &mut Context<Self>) {
        if machine.spec().guest.family != taovm_domain::GuestFamily::Linux {
            return;
        }
        self.ubuntu.select_machine(machine.id());
        if self.ubuntu.loading || self.ubuntu.status.is_some() {
            return;
        }
        self.request_ubuntu_status(machine.id(), cx);
    }

    /// 后台读取状态；结果回到前台后才写字段。
    fn request_ubuntu_status(&mut self, id: MachineId, cx: &mut Context<Self>) {
        if self.ubuntu.loading {
            return;
        }
        self.ubuntu.loading = true;
        let backend = Arc::clone(&self.backend);
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.ubuntu_install_status(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.ubuntu.machine != Some(id) {
                    return;
                }
                this.ubuntu.loading = false;
                match result {
                    Ok(status) => {
                        this.ubuntu.status = Some(status);
                        this.ubuntu.error = None;
                    }
                    Err(error) => {
                        this.ubuntu.error = Some(error.message().to_owned());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 启动一次会话。容量只在安装时生效；请求仍然带着用户看到的值。
    fn start_ubuntu(
        &mut self,
        id: MachineId,
        revision: u64,
        mode: UbuntuMode,
        cx: &mut Context<Self>,
    ) {
        if self.ubuntu.pending.is_some() {
            return;
        }
        self.ubuntu.pending = Some(mode);
        self.ubuntu.error = None;
        // 短操作提示：用户点下后立即知道动作已开始，而不是只看到一个转圈。
        self.show_toast(
            match mode {
                UbuntuMode::Trial => "正在启动只读试用…",
                UbuntuMode::Install => "正在准备系统盘并启动安装器…",
                UbuntuMode::Continue => "正在从系统盘启动…",
            },
            ToastKind::Info,
            cx,
        );
        let request = UbuntuStartRequest {
            machine_id: id,
            mode,
            expected_revision: revision,
            disk_gib: self.ubuntu.disk_gib,
        };
        let backend = Arc::clone(&self.backend);
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.start_ubuntu_session(request) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.ubuntu.pending = None;
                match result {
                    Ok(status) => {
                        this.ubuntu.status = Some(status);
                        this.show_toast(
                            match mode {
                                UbuntuMode::Trial => "只读试用已启动；可在控制台查看",
                                UbuntuMode::Install => "安装器已启动；安装完成由你确认",
                                UbuntuMode::Continue => "已从系统盘启动",
                            },
                            ToastKind::Success,
                            cx,
                        );
                    }
                    Err(error) => {
                        this.ubuntu.error = Some(error.message().to_owned());
                    }
                }
                // 启动成功后立即刷新一次，让“停止/暂停”按真实会话编号出现。
                this.refresh_ubuntu_after_action(id, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 会话动作，统一在后台执行并按结果刷新状态。
    fn ubuntu_session_action(
        &mut self,
        id: MachineId,
        session: u64,
        action: UbuntuSessionAction,
        cx: &mut Context<Self>,
    ) {
        self.ubuntu.error = None;
        // 关机/暂停/继续都给一条短提示，避免用户点了以后不知道是否生效。
        self.show_toast(
            match action {
                UbuntuSessionAction::Stop => "正在停止 Ubuntu…",
                UbuntuSessionAction::Pause => "正在暂停 Ubuntu…",
                UbuntuSessionAction::Resume => "正在继续 Ubuntu…",
                UbuntuSessionAction::Abandon => "正在写回结束记录…",
            },
            ToastKind::Info,
            cx,
        );
        let backend = Arc::clone(&self.backend);
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    match action {
                        UbuntuSessionAction::Stop => backend.stop_ubuntu_session(id, session),
                        UbuntuSessionAction::Pause => backend.pause_ubuntu_session(id, session),
                        UbuntuSessionAction::Resume => backend.resume_ubuntu_session(id, session),
                        UbuntuSessionAction::Abandon => {
                            backend.abandon_ubuntu_session(id, session, true)
                        }
                    }
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                match result {
                    Ok(status) => {
                        this.ubuntu.status = Some(status);
                        let (text, kind) = match action {
                            UbuntuSessionAction::Stop => ("Ubuntu 已停止", ToastKind::Success),
                            UbuntuSessionAction::Pause => ("Ubuntu 已暂停", ToastKind::Info),
                            UbuntuSessionAction::Resume => ("Ubuntu 已继续", ToastKind::Info),
                            UbuntuSessionAction::Abandon => {
                                ("已按你的确认标记为结束", ToastKind::Info)
                            }
                        };
                        this.show_toast(text, kind, cx);
                    }
                    Err(error) => this.ubuntu.error = Some(error.message().to_owned()),
                }
                this.refresh_ubuntu_after_action(id, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 动作完成后强制重读状态（不依赖缓存）。
    fn refresh_ubuntu_after_action(&mut self, id: MachineId, cx: &mut Context<Self>) {
        self.ubuntu.status = None;
        self.ubuntu.loading = false;
        if self.ubuntu.machine == Some(id) {
            self.request_ubuntu_status(id, cx);
        }
    }

    /// 会话指示（只用于界面叠加，不改领域状态）。
    ///
    /// Ubuntu 的安装/试用不属于 `MachineService` 的启停用例，因此领域生命周期仍然
    /// 是“已关机”；如果侧栏照抄它，用户在机器正在运行时看到“已关机”就是误导。
    /// 这里只返回当前面板对应机器的会话状态；其它机器的会话不在此展示（卡片会
    /// 在选中时给出真实状态）。
    pub(super) fn ubuntu_session_indicator(
        &self,
        id: MachineId,
    ) -> Option<super::UbuntuSessionIndicator> {
        let status = self
            .ubuntu
            .status
            .as_ref()
            .filter(|status| status.machine_id == id)?;
        let view = status.session.as_ref()?;
        Some(super::UbuntuSessionIndicator {
            running: view.running || view.paused,
            paused: view.paused,
        })
    }

    /// 页头/安装卡/桌面预览共用的 Ubuntu 入口状态。
    ///
    /// 只对“当前面板对应的机器”返回；状态不属于这台机器时按“读取中”处理，
    /// 避免把 A 机器的状态贴到 B 机器上。
    pub(super) fn ubuntu_entry(&self, id: MachineId) -> UbuntuEntry {
        let status = self
            .ubuntu
            .status
            .as_ref()
            .filter(|status| status.machine_id == id);
        UbuntuEntry::from_status(status)
    }

    /// 当前 Ubuntu 入口被阻断时的可展示原因（短句，不带哈希）。
    pub(super) fn ubuntu_reason(&self) -> String {
        let Some(status) = self.ubuntu.status.as_ref() else {
            return "正在读取 Ubuntu 状态".to_owned();
        };
        if let Some(reason) = status.abandon_blocker.as_ref() {
            return reason.clone();
        }
        if let Some(reason) = status.blocker.as_ref() {
            return reason.clone();
        }
        if let Some(reason) = status.install_blocker.as_ref() {
            return reason.clone();
        }
        if let Some(error) = self.ubuntu.error.as_ref() {
            return error.clone();
        }
        "当前不能开始只读试用或安装；刷新状态后重试".to_owned()
    }

    /// 右键/更多菜单用的 Ubuntu 状态；没有读到这台机器的状态时返回 None。
    pub(super) fn ubuntu_menu_state(&self, id: MachineId) -> Option<UbuntuMenuState> {
        let status = self
            .ubuntu
            .status
            .as_ref()
            .filter(|status| status.machine_id == id && status.supported)?;
        let session = status.session.as_ref();
        Some(UbuntuMenuState {
            entry: Some(UbuntuEntry::from_status(Some(status))),
            active: session.is_some(),
            paused: session.is_some_and(|view| view.paused),
            console_ready: session.is_some_and(|view| view.console_session > 0),
            can_trial: status.can_trial,
            can_install: status.can_install,
            can_continue: status.can_continue,
            needs_attention: status.needs_reconciliation,
            session: session.map(|view| view.session),
        })
    }

    /// 选中并打开概览的 Ubuntu 卡片。安装只能从这里显式确认，不在快捷入口直接开始。
    pub(super) fn guide_to_ubuntu_card(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.select_machine(id, window, cx) {
            return;
        }
        self.set_tab(DetailTab::Overview, window, cx);
        self.show_toast(
            "在「安装 Ubuntu」卡片选择只读试用、安装或从系统盘启动",
            ToastKind::Info,
            cx,
        );
    }

    /// 右键入口的显式试用/从盘启动：先选中机器，再用当前修订号发起。
    pub(super) fn select_and_start_ubuntu(
        &mut self,
        id: MachineId,
        mode: UbuntuMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.select_machine(id, window, cx) {
            return;
        }
        let Some(revision) = self.selected_machine().map(|machine| machine.revision()) else {
            return;
        };
        self.start_ubuntu(id, revision, mode, cx);
    }

    /// 右键入口停止本次 Ubuntu 会话；代次来自菜单读取到的会话编号。
    pub(super) fn select_and_stop_ubuntu(
        &mut self,
        id: MachineId,
        session: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.select_machine(id, window, cx) {
            return;
        }
        self.ubuntu_session_action(id, session, UbuntuSessionAction::Stop, cx);
    }

    /// 刷新指定机器的 Ubuntu 状态（右键“刷新状态”）。
    pub(super) fn refresh_ubuntu_for(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.select_machine(id, window, cx) {
            return;
        }
        self.ubuntu.status = None;
        self.ubuntu.loading = false;
        self.request_ubuntu_status(id, cx);
    }

    /// 页头“停止”：只对本次会话的编号发命令，并给短提示。
    pub(super) fn stop_ubuntu_from_header(
        &mut self,
        id: MachineId,
        session: u64,
        cx: &mut Context<Self>,
    ) {
        if session == 0 {
            return;
        }
        self.ubuntu_session_action(id, session, UbuntuSessionAction::Stop, cx);
    }

    /// 渲染 Ubuntu 桌面预览卡。
    ///
    /// 与 macOS 共享的预览不同：Ubuntu 没有“恢复/首次启动”阶段，也不把 QMP 单帧
    /// 这类内部实现细节当作用户文案。运行中直接给“打开控制台/停止本次会话”。
    pub(super) fn render_ubuntu_preview(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let id = machine.id();
        let entry = self.ubuntu_entry(machine.id());
        let session = self
            .ubuntu
            .status
            .as_ref()
            .and_then(|status| status.session.clone());
        let console_ready = session
            .as_ref()
            .is_some_and(|view| view.console_session > 0);
        let active = session.is_some();
        let (title, subtitle) = match entry {
            UbuntuEntry::Active { paused, .. } => (
                if paused {
                    "Ubuntu 已暂停"
                } else {
                    "Ubuntu 正在运行"
                },
                if paused {
                    "在安装卡片里继续或停止本次会话。".to_owned()
                } else if console_ready {
                    "可以打开本次的 Ubuntu 控制台；关闭窗口不会停止它。".to_owned()
                } else {
                    "控制台正在准备，稍后刷新状态。".to_owned()
                },
            ),
            UbuntuEntry::Loading => ("正在读取 Ubuntu 状态", "稍候会显示控制台入口。".to_owned()),
            UbuntuEntry::NeedsAttention => ("上次运行还没有确认结束", self.ubuntu_reason()),
            UbuntuEntry::Blocked => ("暂不能打开控制台", self.ubuntu_reason()),
            UbuntuEntry::ReadyToBoot => (
                "暂无画面",
                "从系统盘启动后，可在这里打开 Ubuntu 控制台。".to_owned(),
            ),
            UbuntuEntry::ReadyToInstall | UbuntuEntry::ReadyToTrial => (
                "暂无画面",
                "开始只读试用或安装后，可在这里打开 Ubuntu 控制台。".to_owned(),
            ),
        };
        let session_id = session.as_ref().map(|view| view.session).unwrap_or(0);
        components::card(cx)
            .overflow_hidden()
            .child(
                div()
                    .w_full()
                    .max_h(px(360.))
                    .aspect_ratio(16. / 9.)
                    .bg(rgb(0x10151D))
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .child(
                        Icon::new(gpui_kit::assets::IconName::Monitor)
                            .size(px(34.))
                            .text_color(rgb(0x8A97A8)),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_semibold()
                            .text_color(rgb(0xD6DDE7))
                            .child(title),
                    )
                    .child(
                        div()
                            .max_w(px(340.))
                            .text_center()
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(rgb(0x8A97A8))
                            .child(subtitle),
                    ),
            )
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .px_4()
                    .py_3()
                    .child(
                        v_flex()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_semibold()
                                    .text_color(cx.theme().foreground)
                                    .child("Ubuntu 控制台"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(if active {
                                        "只对本次会话有效"
                                    } else {
                                        "启动 Ubuntu 会话后可打开"
                                    }),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_1()
                            .child(
                                Button::new("ubuntu-preview-console")
                                    .secondary()
                                    .small()
                                    .label("打开控制台")
                                    .disabled(!active || !console_ready)
                                    .when(!active, |this| this.tooltip("先启动 Ubuntu 会话"))
                                    .when(active && !console_ready, |this| {
                                        this.tooltip("控制台正在准备；稍后刷新状态")
                                    })
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.open_desktop_id(id, window, cx)
                                    })),
                            )
                            .when(active, |this| {
                                this.child(
                                    Button::new("ubuntu-preview-stop")
                                        .ghost()
                                        .small()
                                        .label("停止")
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.stop_ubuntu_from_header(id, session_id, cx)
                                        })),
                                )
                            }),
                    ),
            )
            .into_any_element()
    }

    /// 从系统盘启动前确认“安装已完成/要从已有盘引导”。
    ///
    /// 为什么保留确认：产品无法验证来宾安装是否完成，也不能把盘内容默认视为已安装；
    /// 但已有系统盘不能被覆盖。确认后只以可写方式从原盘启动，不清空、不重建。
    pub(super) fn confirm_ubuntu_continue(
        &mut self,
        id: MachineId,
        revision: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() || self.ubuntu.pending.is_some() {
            return;
        }
        let Some(status) = self
            .ubuntu
            .status
            .as_ref()
            .filter(|status| status.machine_id == id && status.can_continue)
        else {
            return;
        };
        let body = if status.system_disk_content_unknown {
            "TaoVM 无法确认这块系统盘的内容，也不会清空或覆盖它。将继续尝试从该盘引导。\n\n只有你确认要从这块已有系统盘启动时才继续。"
                .to_owned()
        } else {
            "TaoVM 无法验证 Ubuntu 安装是否完成，也不会清空或覆盖系统盘。\n\n只有你在 Ubuntu 安装器中完成了安装，并确认要从系统盘启动时才继续。"
                .to_owned()
        };
        self.open_confirmation(
            "从系统盘启动",
            body,
            "从系统盘启动",
            move |this, _window, cx| {
                this.start_ubuntu(id, revision, UbuntuMode::Continue, cx);
            },
            window,
            cx,
        );
    }

    /// 安装前的显式确认：创建新盘是不可逆的副作用，不能一次点击就发生。
    pub(super) fn confirm_ubuntu_install(
        &mut self,
        id: MachineId,
        revision: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() || self.ubuntu.pending.is_some() {
            return;
        }
        let status = self
            .ubuntu
            .status
            .as_ref()
            .filter(|status| status.machine_id == id);
        let gib = status
            .and_then(|status| status.system_disk_gib)
            .unwrap_or(self.ubuntu.disk_gib);
        let retry = status.is_some_and(|status| status.system_disk_unused);
        let body = if retry {
            format!(
                "将沿用上次未使用的 {gib} GB 系统盘：不打开写入、不清空、不改写。随后从只读 ISO 启动安装器。\n\n安装是否完成由你在 Ubuntu 安装器中确认；完成后需手动选择“从系统盘启动”。"
            )
        } else {
            format!(
                "将在这台机器下新建一块 {gib} GB 的系统盘（与其他盘隔离），随后从只读 ISO 启动安装器。\n\nTaoVM 不会覆盖已有磁盘；安装是否完成由你在安装器中确认，完成后需手动选择“从系统盘启动”。"
            )
        };
        self.open_confirmation(
            "安装 Ubuntu 到新系统盘",
            body,
            "创建并启动安装器",
            move |this, _window, cx| {
                this.start_ubuntu(id, revision, UbuntuMode::Install, cx);
            },
            window,
            cx,
        );
    }

    /// 渲染 Ubuntu 安装卡。只含用户动作与事实。
    pub(super) fn render_ubuntu_installation(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let id = machine.id();
        let revision = machine.revision();
        let offline = machine.state().is_active();
        let busy = self.ubuntu.pending.is_some();
        let status = self.ubuntu.status.as_ref();
        let supported = status.map(|status| status.supported).unwrap_or(true);
        let session = status.and_then(|status| status.session.clone());
        let running = session.as_ref().is_some_and(|view| view.running);
        let paused = session.as_ref().is_some_and(|view| view.paused);
        let can_trial = status.is_some_and(|status| status.can_trial) && !offline;
        let can_install = status.is_some_and(|status| status.can_install) && !offline;
        let disk_retry = status.is_some_and(|status| status.system_disk_unused);
        // 有盘时容量由盘决定：沿用原容量（不扩容、不截断）。
        let shown_disk_gib = status
            .and_then(|status| status.system_disk_gib)
            .filter(|_| disk_retry)
            .unwrap_or(self.ubuntu.disk_gib);
        let can_continue = status.is_some_and(|status| status.can_continue) && !offline;
        let entry = UbuntuEntry::from_status(status);
        let actions = ubuntu_actions(entry);
        let card_title = if entry == UbuntuEntry::ReadyToInstall {
            "安装 Ubuntu"
        } else {
            "Ubuntu"
        };

        // 状态文本只说当前动作，不复述内部阶段。
        let (chip, chip_color) = match (&session, status) {
            (Some(view), _) if view.paused => ("已暂停", cx.theme().warning),
            (Some(_), _) => ("正在运行", cx.theme().success),
            (None, Some(status)) if !status.supported => ("不可用", cx.theme().warning),
            (None, Some(status)) if status.needs_reconciliation => ("需要确认", cx.theme().warning),
            (None, Some(_)) if entry == UbuntuEntry::ReadyToBoot => {
                ("已有系统盘", cx.theme().success)
            }
            (None, Some(_)) if entry == UbuntuEntry::ReadyToInstall => {
                ("可以开始", cx.theme().success)
            }
            (None, Some(_)) if entry == UbuntuEntry::ReadyToTrial => {
                ("可以只读试用", cx.theme().success)
            }
            (None, Some(_)) => ("等待处理", cx.theme().warning),
            (None, None) if self.ubuntu.loading => ("正在读取", cx.theme().muted_foreground),
            (None, None) => ("尚未读取", cx.theme().muted_foreground),
        };

        let mut body = v_flex().w_full().min_w_0().p_4().gap_3().child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(div().text_size(px(12.)).font_semibold().child(card_title))
                        .child(div().text_size(px(11.5)).text_color(chip_color).child(chip)),
                )
                .child(
                    Button::new("ubuntu-refresh")
                        .ghost()
                        .small()
                        .label("刷新状态")
                        .disabled(self.ubuntu.loading || busy)
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.ubuntu.status = None;
                            this.ubuntu.loading = false;
                            this.request_ubuntu_status(id, cx);
                        })),
                ),
        );

        body = body.child(components::hairline(cx));

        // 用户的当前动作。
        body = body.child(components::info_row(
            cx,
            "当前动作",
            current_action_text(session.as_ref(), status),
            true,
        ));
        if let Some(status) = status {
            body = body.child(components::info_row(
                cx,
                "安装镜像",
                match (&status.image_name, &status.image_version) {
                    (Some(name), Some(version)) if status.image_verified => {
                        format!("{name} · {version}（内容已核对）")
                    }
                    (Some(name), _) => format!("{name}（未通过核对）"),
                    _ => "尚未选择".to_owned(),
                },
                false,
            ));
            body = body.child(components::info_row(
                cx,
                "运行环境",
                // 卡片只给用户能核对的结论；哈希与清单留在诊断/运行环境页，
                // 不把一行长摘要挤进安装卡。
                if status.runtime_ready {
                    "已绑定（QEMU + EDK2，启动前复核）".to_owned()
                } else {
                    "尚未绑定".to_owned()
                },
                false,
            ));
            body = body.child(components::info_row(
                cx,
                "系统盘",
                status
                    .system_disk
                    .clone()
                    .unwrap_or_else(|| "尚未创建".to_owned()),
                false,
            ));
            if let Some(blocker) = &status.blocker {
                body = body.child(
                    div()
                        .w_full()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().warning)
                        .child(blocker.clone()),
                );
            }
            if let Some(install_blocker) = &status.install_blocker {
                body = body.child(
                    div()
                        .w_full()
                        .text_size(px(11.))
                        .line_height(px(16.))
                        .text_color(cx.theme().muted_foreground)
                        .child(install_blocker.clone()),
                );
            }
            if let Some(outcome) = &status.last_outcome {
                body = body.child(components::info_row(cx, "上次运行", outcome.clone(), false));
            }
        }
        if let Some(error) = &self.ubuntu.error {
            body = body.child(
                div()
                    .w_full()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().danger)
                    .child(error.clone()),
            );
        }

        // 按归一入口渲染动作：已有系统盘时只列“从系统盘启动”与试用，绝不出现
        // 安装按钮；新盘/可重试盘才列安装，且安装仍进入确认对话框。
        if !running && !paused && supported && !offline {
            for action in actions {
                match action {
                    UbuntuAction::BootFromDisk if can_continue => {
                        body = body.child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .gap_2()
                                .child(
                                    Button::new("ubuntu-continue")
                                        .primary()
                                        .small()
                                        .label("从系统盘启动")
                                        .disabled(busy)
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.confirm_ubuntu_continue(id, revision, window, cx)
                                        })),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(
                                            if status.is_some_and(|s| s.system_disk_content_unknown)
                                            {
                                                "盘内容无法确认；不会覆盖，只会尝试从该盘引导"
                                            } else {
                                                "需你确认安装已完成；盘不会被清空或覆盖"
                                            },
                                        ),
                                ),
                        );
                    }
                    UbuntuAction::Install if can_install => {
                        body = body.child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .gap_2()
                                .child(
                                    Button::new("ubuntu-install")
                                        .primary()
                                        .small()
                                        .label(if disk_retry {
                                            "重试安装…"
                                        } else {
                                            "安装到新系统盘…"
                                        })
                                        .disabled(busy)
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.confirm_ubuntu_install(id, revision, window, cx)
                                        })),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(if disk_retry {
                                            "沿用上次未使用的系统盘，不清空、不改写"
                                        } else {
                                            "新建独立系统盘，不会覆盖已有盘"
                                        }),
                                ),
                        );
                    }
                    UbuntuAction::Trial if can_trial => {
                        let trial_primary = entry == UbuntuEntry::ReadyToTrial;
                        body = body.child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .gap_2()
                                .child(
                                    Button::new("ubuntu-trial")
                                        .when(trial_primary, |this| this.primary())
                                        .when(!trial_primary, |this| this.secondary())
                                        .small()
                                        .label("只读试用")
                                        .disabled(busy)
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.start_ubuntu(id, revision, UbuntuMode::Trial, cx)
                                        })),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("不挂磁盘、不接网络；只用来查看安装器"),
                                ),
                        );
                    }
                    _ => {}
                }
            }
            if can_install && actions.contains(&UbuntuAction::Install) {
                body = body.child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(cx.theme().muted_foreground)
                                .child("系统盘容量"),
                        )
                        .child(
                            Button::new("ubuntu-disk-down")
                                .ghost()
                                .small()
                                .label("－")
                                .disabled(
                                    disk_retry
                                        || self.ubuntu.disk_gib
                                            <= taovm_application::MIN_UBUNTU_DISK_GIB,
                                )
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.ubuntu.disk_gib = this
                                        .ubuntu
                                        .disk_gib
                                        .saturating_sub(DISK_STEP_GIB)
                                        .max(taovm_application::MIN_UBUNTU_DISK_GIB);
                                    cx.notify();
                                })),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .font_semibold()
                                .child(format!("{shown_disk_gib} GB")),
                        )
                        .child(
                            Button::new("ubuntu-disk-up")
                                .ghost()
                                .small()
                                .label("＋")
                                .disabled(
                                    disk_retry
                                        || self.ubuntu.disk_gib
                                            >= taovm_application::MAX_UBUNTU_DISK_GIB,
                                )
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.ubuntu.disk_gib = this
                                        .ubuntu
                                        .disk_gib
                                        .saturating_add(DISK_STEP_GIB)
                                        .min(taovm_application::MAX_UBUNTU_DISK_GIB);
                                    cx.notify();
                                })),
                        ),
                );
            }
        }

        // 运行中的动作。
        if let Some(view) = session.as_ref().filter(|_| running || paused) {
            let session_id = view.session;
            body = body.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("ubuntu-console")
                            .secondary()
                            .small()
                            .label("打开控制台")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.open_desktop_id(id, window, cx)
                            })),
                    )
                    .when(!paused, |this| {
                        this.child(
                            Button::new("ubuntu-pause")
                                .ghost()
                                .small()
                                .label("暂停")
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.ubuntu_session_action(
                                        id,
                                        session_id,
                                        UbuntuSessionAction::Pause,
                                        cx,
                                    )
                                })),
                        )
                    })
                    .when(paused, |this| {
                        this.child(
                            Button::new("ubuntu-resume")
                                .ghost()
                                .small()
                                .label("继续")
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.ubuntu_session_action(
                                        id,
                                        session_id,
                                        UbuntuSessionAction::Resume,
                                        cx,
                                    )
                                })),
                        )
                    })
                    .child(
                        Button::new("ubuntu-stop")
                            .danger()
                            .small()
                            .label("停止")
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.ubuntu_session_action(
                                    id,
                                    session_id,
                                    UbuntuSessionAction::Stop,
                                    cx,
                                )
                            })),
                    ),
            );
        }

        // 需要确认的残留：只有后端判定会成功时才给按钮；否则只给准确原因，
        // 避免“点必失败”的环路（审阅 A）。
        if session.is_none() && status.is_some_and(|status| status.can_abandon) {
            body = body.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("ubuntu-abandon")
                            .secondary()
                            .small()
                            .label("已确认进程不在，标记结束")
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.ubuntu_session_action(id, 0, UbuntuSessionAction::Abandon, cx)
                            })),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(cx.theme().muted_foreground)
                            .child("先在任务管理器确认没有该 QEMU；TaoVM 不会替你结束进程"),
                    ),
            );
        } else if session.is_none()
            && let Some(blocker) = status.and_then(|status| status.abandon_blocker.as_ref())
        {
            body = body.child(
                div()
                    .w_full()
                    .text_size(px(11.))
                    .line_height(px(16.))
                    .text_color(cx.theme().warning)
                    .child(blocker.clone()),
            );
        }

        if !supported && status.is_some() {
            body = body.child(
                div()
                    .w_full()
                    .text_size(px(11.))
                    .text_color(cx.theme().muted_foreground)
                    .child("这里不支持该系统或架构；换一台 Linux x86_64 虚拟机。"),
            );
        }
        components::card(cx).child(body).into_any_element()
    }
}

/// 会话动作；与后端方法一一对应。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UbuntuSessionAction {
    Stop,
    Pause,
    Resume,
    Abandon,
}

/// “当前动作”文本：只描述用户现在看到的状态，不复述内部阶段。
fn current_action_text(
    session: Option<&taovm_application::UbuntuSessionView>,
    status: Option<&UbuntuInstallStatus>,
) -> String {
    if let Some(view) = session {
        let what = view.mode.action_label();
        if view.paused {
            return format!("{what}：已暂停，可从卡里继续");
        }
        return format!("{what}：正在运行，可在控制台里操作");
    }
    let Some(status) = status else {
        return "正在读取状态".to_owned();
    };
    if !status.supported {
        return "这个系统不受支持".to_owned();
    }
    if status.needs_reconciliation {
        return "上次运行没有确认结束；先确认进程已不在".to_owned();
    }
    if status.system_disk.is_some() {
        return if status.system_disk_unused {
            "上次安装未开始；可以用相同容量重试安装".to_owned()
        } else if status.system_disk_content_unknown {
            "系统盘内容无法确认；不会覆盖，可尝试从该盘启动".to_owned()
        } else {
            "从已有系统盘启动；也可只读试用".to_owned()
        };
    }
    if status.can_install {
        return "安装到新系统盘，或只读试用".to_owned();
    }
    if status.can_trial {
        return "只读试用；不会挂载磁盘或网络".to_owned();
    }
    if status.has_actions() {
        return "选择当前可用的 Ubuntu 动作".to_owned();
    }
    "先处理上面列出的阻断项".to_owned()
}

/// 页头、安装卡、桌面预览与右键菜单共用的 Ubuntu 入口状态。
///
/// 为什么要先折成一个状态再渲染：这些入口以前各自用 macOS 的能力位判断，Linux
/// 机器就会落到“启动不可用/查看原因”，而安装卡却显示“可以开始”。入口必须从同一
/// 事实派生，否则页头、预览、菜单与卡片一定会漂移。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UbuntuEntry {
    /// 状态尚未读取（或读取失败后重试中）。
    Loading,
    /// 本次 Ubuntu 会话正在运行或暂停。
    Active { paused: bool, console_ready: bool },
    /// 上次运行未结算，先处理残留。
    NeedsAttention,
    /// 已有可启动内容的系统盘：从系统盘启动是主操作，不能覆盖盘。
    ReadyToBoot,
    /// 还没有可启动盘或盘可证明未使用：经确认后安装到独立系统盘。
    ReadyToInstall,
    /// 不能安装但可只读试用（例如盘归属不明或运行环境只够试用）。
    ReadyToTrial,
    /// 被证据阻断（缺镜像/运行时、磁盘冲突等）。
    Blocked,
}

impl UbuntuEntry {
    /// 从应用层状态派生入口；不读取其它机器的数据。
    pub(super) fn from_status(status: Option<&UbuntuInstallStatus>) -> Self {
        let Some(status) = status else {
            return Self::Loading;
        };
        if !status.supported {
            return Self::Blocked;
        }
        if let Some(view) = status.session.as_ref() {
            return Self::Active {
                paused: view.paused,
                console_ready: view.console_session > 0,
            };
        }
        if status.needs_reconciliation {
            return Self::NeedsAttention;
        }
        // 已有可引导盘优先于安装/试用：不得在盘上再显示安装入口，
        // 也不得把试用排在启动之前。
        if status.can_continue {
            return Self::ReadyToBoot;
        }
        if status.can_install {
            return Self::ReadyToInstall;
        }
        if status.can_trial {
            return Self::ReadyToTrial;
        }
        Self::Blocked
    }
}

/// 卡片与右键菜单的统一动作集合/顺序。
///
/// 它不负责权限判断（权限仍来自后端 `can_*`）；只保证有盘时启动永远第一、
/// 不出现无效安装项，试用不会跑到启动前面。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UbuntuAction {
    BootFromDisk,
    Install,
    Trial,
}

/// 入口 → 动作顺序。`ReadyToBoot` 根本没有 `Install` 项，界面因此不会画出一个
/// 禁用的安装按钮；`ReadyToInstall` 才需要经确认安装。
pub(super) const fn ubuntu_actions(entry: UbuntuEntry) -> &'static [UbuntuAction] {
    match entry {
        UbuntuEntry::ReadyToBoot => &[UbuntuAction::BootFromDisk, UbuntuAction::Trial],
        UbuntuEntry::ReadyToInstall => &[UbuntuAction::Install, UbuntuAction::Trial],
        UbuntuEntry::ReadyToTrial => &[UbuntuAction::Trial],
        UbuntuEntry::Loading
        | UbuntuEntry::Active { .. }
        | UbuntuEntry::NeedsAttention
        | UbuntuEntry::Blocked => &[],
    }
}

/// 页头主动作。安装永远不是主动作：它只能从安装卡片的显式确认进入；
/// 已有可启动盘时“从系统盘启动”是明确的主操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UbuntuPrimaryAction {
    Loading,
    OpenConsole,
    BootFromDisk,
    OpenCard,
    Trial,
    ShowReason,
}

/// 入口 → 主动作。`ReadyToBoot` 直接走从盘启动（仍经确认对话框），
/// `ReadyToInstall` 只打开安装卡片，`ReadyToTrial` 直接开始只读试用。
pub(super) const fn ubuntu_primary_action(entry: UbuntuEntry) -> UbuntuPrimaryAction {
    match entry {
        UbuntuEntry::Loading => UbuntuPrimaryAction::Loading,
        UbuntuEntry::Active { .. } => UbuntuPrimaryAction::OpenConsole,
        UbuntuEntry::ReadyToBoot => UbuntuPrimaryAction::BootFromDisk,
        UbuntuEntry::ReadyToInstall => UbuntuPrimaryAction::OpenCard,
        UbuntuEntry::ReadyToTrial => UbuntuPrimaryAction::Trial,
        UbuntuEntry::NeedsAttention | UbuntuEntry::Blocked => UbuntuPrimaryAction::ShowReason,
    }
}

/// 右键/更多菜单所需的 Ubuntu 事实；没有读到这台机器的状态时为空。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UbuntuMenuState {
    /// 归一入口；未知状态为 `None`，由菜单保留“去概览确认”的路径。
    pub entry: Option<UbuntuEntry>,
    pub active: bool,
    pub paused: bool,
    pub console_ready: bool,
    pub can_trial: bool,
    pub can_install: bool,
    pub can_continue: bool,
    pub needs_attention: bool,
    pub session: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_domain::MachineId;

    /// 构造一个“可用”状态，测试只拨一项。
    fn ready_status() -> UbuntuInstallStatus {
        let mut status = UbuntuInstallStatus::unavailable(MachineId::new_v4(), "未接入");
        status.supported = true;
        status.blocker = None;
        status.runtime_ready = true;
        status.image_verified = true;
        status.can_trial = true;
        status.can_install = true;
        status
    }

    /// 入口分类必须覆盖读取中、活动会话、待处理、就绪与阻断。
    #[test]
    fn ubuntu_entry_covers_every_install_state() {
        assert_eq!(UbuntuEntry::from_status(None), UbuntuEntry::Loading);

        let mut blocked = ready_status();
        blocked.supported = false;
        assert_eq!(
            UbuntuEntry::from_status(Some(&blocked)),
            UbuntuEntry::Blocked
        );

        let ready = ready_status();
        assert_eq!(
            UbuntuEntry::from_status(Some(&ready)),
            UbuntuEntry::ReadyToInstall
        );

        let mut boot = ready_status();
        boot.can_trial = true;
        boot.can_install = false;
        boot.can_continue = true;
        boot.system_disk = Some("40 GiB".to_owned());
        assert_eq!(
            UbuntuEntry::from_status(Some(&boot)),
            UbuntuEntry::ReadyToBoot
        );

        let mut trial = ready_status();
        trial.can_install = false;
        trial.can_continue = false;
        trial.can_trial = true;
        assert_eq!(
            UbuntuEntry::from_status(Some(&trial)),
            UbuntuEntry::ReadyToTrial
        );

        let mut attention = ready_status();
        attention.can_trial = false;
        attention.can_install = false;
        attention.needs_reconciliation = true;
        assert_eq!(
            UbuntuEntry::from_status(Some(&attention)),
            UbuntuEntry::NeedsAttention
        );

        let mut active = ready_status();
        active.can_trial = false;
        active.can_install = false;
        active.session = Some(taovm_application::UbuntuSessionView {
            session: 3,
            mode: UbuntuMode::Trial,
            running: true,
            paused: false,
            pid: Some(1234),
            console_session: 9,
            detail: None,
        });
        assert_eq!(
            UbuntuEntry::from_status(Some(&active)),
            UbuntuEntry::Active {
                paused: false,
                console_ready: true
            }
        );
    }

    /// 页头主动作不得是“安装”：确认磁盘只能从卡片进入；已有可启动盘时
    /// “从系统盘启动”必须是明确主操作；活动会话先打开控制台。
    #[test]
    fn ubuntu_primary_action_never_installs() {
        assert_eq!(
            ubuntu_primary_action(UbuntuEntry::ReadyToInstall),
            UbuntuPrimaryAction::OpenCard
        );
        assert_eq!(
            ubuntu_primary_action(UbuntuEntry::ReadyToBoot),
            UbuntuPrimaryAction::BootFromDisk
        );
        assert_eq!(
            ubuntu_primary_action(UbuntuEntry::ReadyToTrial),
            UbuntuPrimaryAction::Trial
        );
        assert_eq!(
            ubuntu_primary_action(UbuntuEntry::Active {
                paused: false,
                console_ready: true
            }),
            UbuntuPrimaryAction::OpenConsole
        );
        assert_eq!(
            ubuntu_primary_action(UbuntuEntry::NeedsAttention),
            UbuntuPrimaryAction::ShowReason
        );
        assert_eq!(
            ubuntu_primary_action(UbuntuEntry::Blocked),
            UbuntuPrimaryAction::ShowReason
        );
        assert_eq!(
            ubuntu_primary_action(UbuntuEntry::Loading),
            UbuntuPrimaryAction::Loading
        );
    }

    /// 已有系统盘的状态必须把“从系统盘启动”排在首位，且动作集合里根本不
    /// 含安装；只有需安装的状态才列安装并保留确认。
    #[test]
    fn ready_to_boot_hides_install_and_orders_boot_before_trial() {
        assert_eq!(
            ubuntu_actions(UbuntuEntry::ReadyToBoot),
            &[UbuntuAction::BootFromDisk, UbuntuAction::Trial]
        );
        assert_eq!(
            ubuntu_actions(UbuntuEntry::ReadyToInstall),
            &[UbuntuAction::Install, UbuntuAction::Trial]
        );
        assert_eq!(
            ubuntu_actions(UbuntuEntry::ReadyToTrial),
            &[UbuntuAction::Trial]
        );
        for entry in [
            UbuntuEntry::Loading,
            UbuntuEntry::NeedsAttention,
            UbuntuEntry::Blocked,
            UbuntuEntry::Active {
                paused: false,
                console_ready: true,
            },
        ] {
            assert!(ubuntu_actions(entry).is_empty(), "{entry:?}");
        }
        let boot = ubuntu_actions(UbuntuEntry::ReadyToBoot);
        assert!(boot.first() == Some(&UbuntuAction::BootFromDisk));
        assert!(!boot.contains(&UbuntuAction::Install));
    }
}
