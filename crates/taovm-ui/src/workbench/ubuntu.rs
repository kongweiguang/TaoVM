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
    AnyElement, AppContext as _, Context, IntoElement, ParentElement as _, PathPromptOptions,
    Styled as _, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use std::sync::Arc;
use taovm_application::{
    UbuntuInstallStatus, UbuntuMode, UbuntuStartRequest, UbuntuToolsMediaView,
};
use taovm_domain::{Machine, MachineId};

/// 安装容量的默认值与步进。20 GiB 足够 Ubuntu Server 的最小安装加常用工具；
/// 步进 4 GiB 让键盘/鼠标都能快速调整，且不会一次跳过推荐区间。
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
    /// Tools 只读 ISO 正在后台校验/移除；期间禁止再次选择或启动。
    pub tools_media_pending: bool,
    /// 最近一次 Tools 介质操作的代次；取消/切机/新操作后旧结果作废。
    pub tools_media_generation: u64,
    /// 正在校验 Tools ISO 的取消令牌；取消在写选择记录前生效，保留旧选择。
    pub tools_media_cancel: Option<taovm_application::CancelToken>,
    /// Hashes, signatures and validation prose are opt-in technical details.
    pub show_technical_details: bool,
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
            tools_media_pending: false,
            tools_media_generation: 0,
            tools_media_cancel: None,
            show_technical_details: false,
        }
    }
}

impl UbuntuPanel {
    /// 切换机器时丢弃上一条机器的状态，避免把 A 的“可以开始”显示到 B 上。
    fn select_machine(&mut self, id: MachineId) {
        if self.machine != Some(id) {
            if let Some(cancel) = self.tools_media_cancel.take() {
                cancel.cancel();
            }
            self.machine = Some(id);
            self.status = None;
            self.loading = false;
            self.pending = None;
            self.error = None;
            self.tools_media_pending = false;
            self.show_technical_details = false;
            self.tools_media_generation = self.tools_media_generation.wrapping_add(1);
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

    /// Return the draft capacity only for the panel's own machine. A targeted
    /// menu action for another machine falls back to that machine's persisted
    /// spec instead of accidentally spending A's draft on B.
    fn ubuntu_disk_gib_for(&self, id: MachineId) -> u32 {
        if self.ubuntu.machine == Some(id) {
            return self.ubuntu.disk_gib;
        }
        self.machine_by_id(id)
            .and_then(|machine| u32::try_from(machine.spec().disk_gib).ok())
            .unwrap_or(DEFAULT_DISK_GIB)
    }

    /// 启动一次会话。容量只在安装时生效；请求仍然带着用户看到的值。
    fn start_ubuntu(
        &mut self,
        id: MachineId,
        revision: u64,
        mode: UbuntuMode,
        cx: &mut Context<Self>,
    ) {
        if self.ubuntu.pending.is_some() || self.ubuntu.tools_media_pending {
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
            disk_gib: self.ubuntu_disk_gib_for(id),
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
                        // A targeted action may finish while another machine is
                        // selected; never publish its status into that panel.
                        if this.ubuntu.machine == Some(id) {
                            this.ubuntu.status = Some(status);
                        }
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

    /// 选择/更换 Tools 光盘：后台先完整校验，再保存本机选择记录；这里不执行、
    /// 不挂载、不生成配对授权。旧结果按代次丢弃，取消不改写旧选择。
    fn select_ubuntu_tools_iso(&mut self, id: MachineId, path: String, cx: &mut Context<Self>) {
        if self.ubuntu.tools_media_pending {
            return;
        }
        let cancel = taovm_application::CancelToken::new();
        self.ubuntu.tools_media_pending = true;
        self.ubuntu.tools_media_generation = self.ubuntu.tools_media_generation.wrapping_add(1);
        let generation = self.ubuntu.tools_media_generation;
        self.ubuntu.tools_media_cancel = Some(cancel.clone());
        self.ubuntu.error = None;
        self.show_toast("正在校验 Tools 光盘…", ToastKind::Info, cx);
        let backend = Arc::clone(&self.backend);
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.select_ubuntu_tools_media_cancellable(id, path, &cancel)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.ubuntu.machine != Some(id)
                    || this.ubuntu.tools_media_generation != generation
                {
                    return;
                }
                this.ubuntu.tools_media_pending = false;
                this.ubuntu.tools_media_cancel = None;
                match result {
                    Ok(status) => {
                        this.ubuntu.status = Some(status);
                        this.ubuntu.error = None;
                        this.show_toast(
                            "已保存 Tools 光盘；不会自动运行或授权配对",
                            ToastKind::Success,
                            cx,
                        );
                    }
                    Err(error) => {
                        this.ubuntu.error = Some(error.message().to_owned());
                        if error.code() == taovm_application::ServiceErrorCode::Cancelled {
                            this.show_toast("已取消校验，之前的选择不变", ToastKind::Info, cx);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 取消正在进行的 Tools ISO 校验；只撤销本次校验，不改写旧选择、不启动进程。
    fn cancel_ubuntu_tools_iso_verification(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = self.ubuntu.tools_media_cancel.take() {
            cancel.cancel();
        }
        self.ubuntu.tools_media_generation = self.ubuntu.tools_media_generation.wrapping_add(1);
        self.ubuntu.tools_media_pending = false;
        self.show_toast("已取消校验，之前的选择不变", ToastKind::Info, cx);
        cx.notify();
    }

    /// 移除本机 Tools 光盘选择；只改本机记录，不删除用户 ISO，也不影响运行中的会话。
    fn clear_ubuntu_tools_iso(&mut self, id: MachineId, cx: &mut Context<Self>) {
        if self.ubuntu.tools_media_pending {
            return;
        }
        self.ubuntu.tools_media_pending = true;
        self.ubuntu.tools_media_generation = self.ubuntu.tools_media_generation.wrapping_add(1);
        let generation = self.ubuntu.tools_media_generation;
        self.ubuntu.tools_media_cancel = None;
        self.ubuntu.error = None;
        let backend = Arc::clone(&self.backend);
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.clear_ubuntu_tools_media(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.ubuntu.machine != Some(id)
                    || this.ubuntu.tools_media_generation != generation
                {
                    return;
                }
                this.ubuntu.tools_media_pending = false;
                match result {
                    Ok(status) => {
                        this.ubuntu.status = Some(status);
                        this.show_toast("已移除选择；ISO 文件未删除", ToastKind::Info, cx);
                    }
                    Err(error) => this.ubuntu.error = Some(error.message().to_owned()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 打开本地文件选择器；取消选择器不改变已保存的 Tools 光盘，只有确认文件后才
    /// 交给后台校验并按本机记录保存。
    fn pick_ubuntu_tools_iso(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.ubuntu.tools_media_pending {
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 TaoVM Tools 只读光盘（.iso）".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update_in(cx, |this, _window, cx| match picked {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.first() {
                        let path = path.to_string_lossy().into_owned();
                        this.select_ubuntu_tools_iso(id, path, cx);
                    }
                    cx.notify();
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    this.ubuntu.error = Some(format!("无法打开文件选择器：{error}"));
                    cx.notify();
                }
                Err(error) => {
                    this.ubuntu.error = Some(format!("文件选择器已关闭：{error}"));
                    cx.notify();
                }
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
                        if this.ubuntu.machine == Some(id) {
                            this.ubuntu.status = Some(status);
                        }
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
        "当前不能开始；刷新状态后重试".to_owned()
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
            can_trial: status.can_trial,
            can_install: status.can_install,
            can_continue: status.can_continue,
            needs_attention: status.needs_reconciliation,
            session: session.map(|view| view.session),
        })
    }

    /// 选中并打开概览的 Ubuntu 卡片。安装只能从卡片确认，不在快捷入口直接开始。
    pub(super) fn guide_to_ubuntu_card(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.select_machine_for_destination(
            id,
            super::WorkspacePage::Machines,
            DetailTab::Overview,
            window,
            cx,
        ) {
            return;
        }
        self.set_page(super::WorkspacePage::Machines, window, cx);
        self.set_tab(DetailTab::Overview, window, cx);
        self.show_toast(
            "在「安装 Ubuntu」卡片选择只读试用、安装或从系统盘启动",
            ToastKind::Info,
            cx,
        );
    }

    /// 右键入口的手动试用/从盘启动：Ubuntu 状态面板必须先成功切换到目标机；
    /// 脏草稿阻止导航时清洁拒绝，成功后按显式 id 读取修订。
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
        let Some(machine) = self.machine_by_id(id) else {
            return;
        };
        self.start_ubuntu(id, machine.revision(), mode, cx);
    }

    /// 右键入口停止本次 Ubuntu 会话；先通过目标机导航守卫，再把机器 id
    /// 与菜单读取到的会话编号一起交给后端，不能回落到 A。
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

    /// 刷新指定机器的 Ubuntu 状态；状态面板需要目标机可见，因此先走导航守卫。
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

    /// 用统一桌面入口渲染 Ubuntu 预览，停止操作仍使用本次 Ubuntu 会话编号。
    pub(super) fn render_ubuntu_preview(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let id = machine.id();
        let entry = self.ubuntu_entry(id);
        let session = self
            .ubuntu
            .status
            .as_ref()
            .filter(|status| status.machine_id == id)
            .and_then(|status| status.session.clone());
        let desktop = self.desktop_entry(machine);
        let active = session.is_some();
        let (title, subtitle) = match entry {
            UbuntuEntry::Active { paused, .. } => (
                if paused {
                    "Ubuntu 已暂停"
                } else {
                    "Ubuntu 正在运行"
                }
                .to_owned(),
                if desktop.is_ok() {
                    "控制台已就绪".to_owned()
                } else {
                    self.ubuntu_reason()
                },
            ),
            UbuntuEntry::Loading => (
                "正在读取 Ubuntu 状态".to_owned(),
                "稍候显示控制台入口".to_owned(),
            ),
            UbuntuEntry::NeedsAttention => ("上次运行尚待确认".to_owned(), self.ubuntu_reason()),
            UbuntuEntry::Blocked => ("暂不能打开控制台".to_owned(), self.ubuntu_reason()),
            UbuntuEntry::ReadyToBoot => (
                "可以从系统盘启动".to_owned(),
                "启动后这里显示控制台入口".to_owned(),
            ),
            UbuntuEntry::ReadyToInstall | UbuntuEntry::ReadyToTrial => (
                "尚未启动 Ubuntu".to_owned(),
                "选择安装或只读试用后继续".to_owned(),
            ),
        };
        let session_id = session.as_ref().map(|view| view.session).unwrap_or(0);
        // This is a status/action strip, not a fake screenshot placeholder.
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
                            .min_w_0()
                            .items_center()
                            .gap_2()
                            .child(components::status_dot(if desktop.is_ok() {
                                cx.theme().success
                            } else {
                                cx.theme().muted_foreground
                            }))
                            .child(
                                v_flex()
                                    .min_w_0()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .text_size(px(components::TEXT_CONTROL))
                                            .font_medium()
                                            .child(title),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .text_size(px(components::TEXT_CAPTION))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(subtitle),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_1()
                            .when(desktop.is_ok(), |this| {
                                this.child(
                                    Button::new("ubuntu-preview-console")
                                        .ghost()
                                        .small()
                                        .label("打开控制台")
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.open_desktop_id(id, window, cx)
                                        })),
                                )
                            })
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
        let network_note = self
            .machine_by_id(id)
            .map(|machine| {
                format!(
                    "{}\n{}",
                    ubuntu_continue_network_note(machine.spec()),
                    ubuntu_continue_tools_note(
                        machine.spec(),
                        status.tools_media.as_ref(),
                        status.tools_media_blocker.as_deref(),
                    )
                )
            })
            .unwrap_or_else(|| "从系统盘启动保持断开网络。".to_owned());
        let detail = if status.system_disk_content_unknown {
            "无法确认这块系统盘的内容，也不会清空或覆盖它。"
        } else {
            "无法确认 Ubuntu 是否安装完成，也不会清空或覆盖系统盘。"
        };
        let body = format!("{detail}\n\n{network_note}\n\n只有你确认要从系统盘启动时才继续。");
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

    /// 安装前确认：创建新盘是不可逆的副作用，不能一次点击就发生。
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
                "将沿用上次未使用的 {gib} GiB 系统盘（不清空、不改写），并从只读 ISO 启动安装器。\n\n安装完成后，请手动选择“从系统盘启动”；TaoVM 不会自动进入系统盘。"
            )
        } else {
            format!(
                "确认后才会新建一块 {gib} GiB 系统盘，并从只读 ISO 启动安装器；不会覆盖已有磁盘。\n\n安装完成后，请手动选择“从系统盘启动”；TaoVM 不会自动进入系统盘。"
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

    /// 渲染 Ubuntu 安装卡，控制台使用同一桌面入口，控制动作仍绑定原会话编号。
    pub(super) fn render_ubuntu_installation(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let id = machine.id();
        let revision = machine.revision();
        let offline = machine.state().is_active();
        let busy = self.ubuntu.pending.is_some() || self.ubuntu.tools_media_pending;
        let tools_media_pending = self.ubuntu.tools_media_pending;
        let tools_media_verifying = self.ubuntu.tools_media_cancel.is_some();
        let status = self.ubuntu.status.as_ref();
        let supported = status.map(|status| status.supported).unwrap_or(true);
        let session = status.and_then(|status| status.session.clone());
        let running = session.as_ref().is_some_and(|view| view.running);
        let paused = session.as_ref().is_some_and(|view| view.paused);
        let can_stop = status.is_some_and(|status| status.can_stop);
        let can_pause = status.is_some_and(|status| status.can_pause);
        let can_resume = status.is_some_and(|status| status.can_resume);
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

        let mut body = v_flex().w_full().min_w_0().p_3().gap_2().child(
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
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .text_color(chip_color)
                                .child(chip),
                        ),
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
                        format!("{name} · {version} · 已校验")
                    }
                    (Some(name), _) => format!("{name} · 未通过校验"),
                    _ => "未选择".to_owned(),
                },
                false,
            ));
            body = body.child(components::info_row(
                cx,
                "运行环境",
                if status.runtime_ready {
                    "已就绪"
                } else {
                    "未就绪"
                },
                false,
            ));
            body = body.child(components::info_row(
                cx,
                "系统盘",
                status
                    .system_disk
                    .clone()
                    .unwrap_or_else(|| "未创建".to_owned()),
                false,
            ));
            let selected_media = status.tools_media.as_ref();
            let active_mode = session.as_ref().map(|view| view.mode);
            // 联网与挂载分开写：未启用时卡片只在这里出现一次“断开”，其余区域
            // 不再重复网络说明；连接本机通道的隔离效果未完全确认，不写成已证明。
            body = body.child(components::info_row(
                cx,
                "联网",
                ubuntu_network_text(machine.spec(), active_mode),
                false,
            ));
            body = body.child(components::info_row(
                cx,
                "Tools 光盘",
                ubuntu_tools_mount_text(machine.spec(), selected_media.is_some(), active_mode),
                false,
            ));
            if selected_media.is_some() {
                body = body.child(
                    Button::new("ubuntu-technical-toggle")
                        .ghost()
                        .compact()
                        .label(if self.ubuntu.show_technical_details {
                            "收起技术详情"
                        } else {
                            "技术详情"
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ubuntu.show_technical_details =
                                !this.ubuntu.show_technical_details;
                            cx.notify();
                        })),
                );
            }
            if self.ubuntu.show_technical_details
                && let Some(media) = selected_media
            {
                body = body.child(
                    v_flex()
                        .w_full()
                        .gap_0p5()
                        .px_2()
                        .py_1()
                        .rounded_md()
                        .bg(cx.theme().muted)
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_semibold()
                                .child(format!(
                                    "{} · {} · {} 字节",
                                    media.file_name, media.version, media.size_bytes
                                )),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_size(px(components::TEXT_CAPTION))
                                .line_height(px(14.))
                                .text_color(cx.theme().foreground)
                                .child(format!("ISO SHA-256：{}", media.iso_sha256)),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_size(px(components::TEXT_CAPTION))
                                .line_height(px(14.))
                                .text_color(cx.theme().foreground)
                                .child(format!("清单 SHA-256：{}", media.manifest_sha256)),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_size(px(components::TEXT_CAPTION))
                                .line_height(px(14.))
                                .text_color(if media.unsigned {
                                    cx.theme().warning
                                } else {
                                    cx.theme().danger
                                })
                                .child(ubuntu_tools_signature_text(media)),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_size(px(components::TEXT_CAPTION))
                                .line_height(px(14.))
                                .text_color(cx.theme().muted_foreground)
                                .child(ubuntu_tools_validation_text()),
                        ),
                );
            }
            if let Some(problem) = &status.tools_media_blocker {
                body = body.child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(16.))
                        .text_color(cx.theme().warning)
                        .child(problem.clone()),
                );
            } else if selected_media.is_none()
                && let Some(hint) = ubuntu_tools_hint(machine.spec())
            {
                body = body.child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(15.))
                        .text_color(cx.theme().muted_foreground)
                        .child(hint),
                );
            }
            if status.can_select_tools_media || status.can_clear_tools_media || tools_media_pending
            {
                let can_select = status.can_select_tools_media && !tools_media_pending;
                let can_clear = status.can_clear_tools_media && !tools_media_pending;
                body = body.child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap_2()
                        .when(can_select, |this| {
                            this.child(
                                Button::new("ubuntu-tools-select")
                                    .secondary()
                                    .small()
                                    .label(if selected_media.is_some() {
                                        "更换光盘…"
                                    } else {
                                        "选择 Tools 光盘…"
                                    })
                                    .disabled(busy)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.pick_ubuntu_tools_iso(id, window, cx)
                                    })),
                            )
                        })
                        .when(can_clear, |this| {
                            this.child(
                                Button::new("ubuntu-tools-clear")
                                    .ghost()
                                    .small()
                                    .label("移除选择")
                                    .tooltip("只移除选择，不删除 ISO 文件")
                                    .disabled(busy)
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        this.clear_ubuntu_tools_iso(id, cx)
                                    })),
                            )
                        })
                        .when(tools_media_pending, |this| {
                            this.child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(if tools_media_verifying {
                                        "正在校验光盘…"
                                    } else {
                                        "正在更新选择…"
                                    }),
                            )
                            .when(tools_media_verifying, |this| {
                                this.child(
                                    Button::new("ubuntu-tools-cancel-verify")
                                        .secondary()
                                        .small()
                                        .label("取消校验")
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.cancel_ubuntu_tools_iso_verification(cx)
                                        })),
                                )
                            })
                        }),
                );
            }
            if let Some(blocker) = &status.blocker {
                body = body.child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().warning)
                        .child(blocker.clone()),
                );
            }
            if let Some(install_blocker) = &status.install_blocker {
                body = body.child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CAPTION))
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
                    .text_size(px(components::TEXT_CONTROL))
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
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(
                                            if status.is_some_and(|s| s.system_disk_content_unknown)
                                            {
                                                "内容无法确认；不会覆盖，只尝试从该盘启动"
                                            } else {
                                                "需确认安装已完成；不会清空或覆盖系统盘"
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
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(if disk_retry {
                                            "沿用原系统盘，不清空、不改写"
                                        } else {
                                            "新建独立系统盘，不覆盖已有盘"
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
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("不挂磁盘，只读查看安装器"),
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
                                .text_size(px(components::TEXT_CAPTION))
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
                                .text_size(px(components::TEXT_CONTROL))
                                .font_semibold()
                                .child(format!("{shown_disk_gib} GiB")),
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

        // 运行中的动作：只展示本进程确有控制句柄的能力；重开后只能观察的
        // adopted 会话不画必失败的暂停/继续/停止/控制台按钮。
        if let Some(view) = session.as_ref().filter(|_| running || paused) {
            let session_id = view.session;
            let console_ready = self.desktop_entry(machine).is_ok();
            if can_stop || can_pause || can_resume || console_ready {
                body = body.child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap_2()
                        .when(console_ready, |this| {
                            this.child(
                                Button::new("ubuntu-console")
                                    .secondary()
                                    .small()
                                    .label("打开控制台")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.open_desktop_id(id, window, cx)
                                    })),
                            )
                        })
                        .when(can_pause, |this| {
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
                        .when(can_resume, |this| {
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
                        .when(can_stop, |this| {
                            this.child(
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
                            )
                        }),
                );
            } else {
                body = body.child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().muted_foreground)
                        .child(
                            "重开后没有控制句柄，只能观察；请在系统中关闭该 QEMU 后刷新状态结算。",
                        ),
                );
            }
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
                            .text_size(px(components::TEXT_CAPTION))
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
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(16.))
                    .text_color(cx.theme().warning)
                    .child(blocker.clone()),
            );
        }

        if !supported && status.is_some() {
            body = body.child(
                div()
                    .w_full()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child("这里不支持该系统或架构；换一台 Linux x86_64 虚拟机。"),
            );
        }
        components::card(cx).child(body).into_any_element()
    }
}

/// 卡片“联网”行文案：只回答是否联网与何时联网，不重复工程参数。
///
/// 试用/安装的当前会话始终断开，不因配置里启用了系统盘启动通道而误报为在线；
/// 系统盘启动只连本机 Tools 通道，隔离效果尚未完全证实，不能写成已经证明。
fn ubuntu_network_text(
    spec: &taovm_domain::MachineSpec,
    active_mode: Option<UbuntuMode>,
) -> &'static str {
    if let Some(mode) = active_mode {
        if mode != UbuntuMode::Continue || !spec.ubuntu_continue_tools_enabled() {
            return "断开";
        }
        return "仅本机 Tools 通道（隔离未确认）";
    }
    if spec.ubuntu_continue_tools_enabled() {
        "从系统盘启动时仅连接本机 Tools 通道（隔离未确认）"
    } else {
        "断开"
    }
}

/// 卡片“Tools 光盘”行文案：按当前会话或下一次从系统盘启动说明是否/何时挂载。
///
/// 试用/安装会话即使配置启用了通道也不会挂载；未启用时不再重复网络状态。
/// 当前 Continue 会话只说启动配置附带只读光盘，真实挂载可由用户在来宾内确认；
/// 不把附带配置说成已完成运行时探测。
fn ubuntu_tools_mount_text(
    spec: &taovm_domain::MachineSpec,
    selected: bool,
    active_mode: Option<UbuntuMode>,
) -> &'static str {
    if let Some(mode) = active_mode {
        if mode != UbuntuMode::Continue {
            return "本次不挂载 Tools 光盘";
        }
        if !spec.ubuntu_continue_tools_enabled() {
            return if spec.guest_tools {
                "未启用 Tools 通道，未挂载"
            } else {
                "未启用 Tools，未挂载"
            };
        }
        return if selected {
            "本次附带只读光盘；不从光盘启动"
        } else {
            "本次未挂载 Tools 光盘"
        };
    }
    if !spec.ubuntu_continue_tools_enabled() {
        if spec.guest_tools {
            "未启用 Tools 通道，启动时不挂载"
        } else {
            "未启用 Tools，启动时不挂载"
        }
    } else if selected {
        "从系统盘启动时只读挂载；不从光盘启动"
    } else {
        "未选择光盘，启动时不挂载"
    }
}

/// 未选光盘时的下一步提示；不重复断网/挂载说明，只说明可预选与启动时挂载规则。
///
/// 未启用 Tools/通道时选择按钮仍允许把光盘保存为本机预选，因此不能写成
/// “启用后才可选择”；应明确预选可用、真正挂载只发生在启用且从系统盘启动时。
fn ubuntu_tools_hint(spec: &taovm_domain::MachineSpec) -> Option<&'static str> {
    if spec.ubuntu_continue_tools_enabled() {
        Some("选择后仅从系统盘启动时只读挂载。")
    } else if spec.guest_tools {
        Some("可先预选光盘；启用 Tools 通道后，仅从系统盘启动时只读挂载。")
    } else {
        Some("可先预选光盘；启用 Tools 后，仅从系统盘启动时只读挂载。")
    }
}

/// Tools 光盘完整性提示：区分选择时文件校验、只读属性与进入来宾后的挂载确认。
///
/// 保留只读与每次启动前重新校验提醒；不把校验通过说成隔离或运行时全部已验证。
fn ubuntu_tools_validation_text() -> &'static str {
    "只读光盘；选择时已校验，每次启动前重新校验；可在 Ubuntu 内确认挂载。"
}

/// Tools 光盘签名状态文案；保留完整性边界，不把未签名介质说成可信发布者产物。
fn ubuntu_tools_signature_text(media: &UbuntuToolsMediaView) -> String {
    if media.unsigned {
        format!(
            "签名状态：未签名开发介质（{} / {}；不证明发布者身份）",
            media.signature_status, media.signature_reason
        )
    } else {
        format!(
            "签名状态：非预期状态（{} / {}）",
            media.signature_status, media.signature_reason
        )
    }
}

/// 从系统盘启动确认框的 Tools 光盘说明。
///
/// 只说明本次何时挂载、只读/不从光盘启动、签名状态、每次启动前重验以及需要用户
/// 手动运行 Tools 与确认配对；未启用时只说不挂载，不重复网络说明。
fn ubuntu_continue_tools_note(
    spec: &taovm_domain::MachineSpec,
    media: Option<&UbuntuToolsMediaView>,
    blocker: Option<&str>,
) -> String {
    if !spec.ubuntu_continue_tools_enabled() {
        return if media.is_some() {
            "已保存的 Tools 光盘不会在这次启动挂载。".to_owned()
        } else {
            "这次不挂载 Tools 光盘。".to_owned()
        };
    }
    if let Some(problem) = blocker {
        return format!(
            "已选的 Tools 光盘当前不可用：{problem}。请重新选择或移除；启动前会重新校验，异常时不会挂载。"
        );
    }
    match media {
        Some(media) => format!(
            "启动时只读挂载 {}（{}），不从光盘启动；启动前会重新校验，进入 Ubuntu 后可确认挂载。\n{}；进入 Ubuntu 后请手动运行 Tools，再到互通页确认配对，TaoVM 不会自动执行或授权。",
            media.file_name,
            media.version,
            ubuntu_tools_signature_text(media)
        ),
        None => "这次不挂载 Tools 光盘；如需使用，请先在 Ubuntu 卡片选择并校验光盘。".to_owned(),
    }
}

/// 从系统盘启动确认框的网络说明。
///
/// 旧记录可能只启用了 Tools 却没有 Tools 通道：文案区分两者，但只在这里说一次
/// 是否断网；不出现底层转发参数，也不把未完全确认的网络隔离写成已经证明。
fn ubuntu_continue_network_note(spec: &taovm_domain::MachineSpec) -> String {
    if spec.ubuntu_continue_tools_enabled() {
        "联网：仅连接本机 Tools 通道（隔离未确认）。".to_owned()
    } else if spec.guest_tools {
        "这台机器启用了 TaoVM Tools，但未启用 Tools 通道：本次保持断开网络。".to_owned()
    } else {
        "本次保持断开网络。".to_owned()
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

/// “当前动作”文本：只描述启动状态与下一步，不复述工程术语或重复网络说明。
fn current_action_text(
    session: Option<&taovm_application::UbuntuSessionView>,
    status: Option<&UbuntuInstallStatus>,
) -> String {
    if let Some(view) = session {
        let what = view.mode.action_label();
        if view.paused {
            return format!("{what}：已暂停");
        }
        return format!("{what}：正在运行");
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
            "上次安装未开始；可重试安装".to_owned()
        } else if status.system_disk_content_unknown {
            "系统盘内容无法确认；可尝试从该盘启动".to_owned()
        } else {
            "从系统盘启动，或只读试用".to_owned()
        };
    }
    if status.can_install {
        return "安装到新系统盘，或只读试用".to_owned();
    }
    if status.can_trial {
        return "只读试用".to_owned();
    }
    if status.has_actions() {
        return "选择当前可用的操作".to_owned();
    }
    "先处理上面的问题".to_owned()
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
    Active { paused: bool },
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
    /// 从应用层状态派生 Ubuntu 生命周期入口，桌面可用性由实际连接判定。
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

/// 页头主动作。安装永远不是主动作：它只能从安装卡片确认进入；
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
            UbuntuEntry::Active { paused: false }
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
            ubuntu_primary_action(UbuntuEntry::Active { paused: false }),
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
            UbuntuEntry::Active { paused: false },
        ] {
            assert!(ubuntu_actions(entry).is_empty(), "{entry:?}");
        }
        let boot = ubuntu_actions(UbuntuEntry::ReadyToBoot);
        assert!(boot.first() == Some(&UbuntuAction::BootFromDisk));
        assert!(!boot.contains(&UbuntuAction::Install));
    }

    /// 确认框说明必须简短自然：说明只读、不从光盘启动、签名状态、重验与需用户
    /// 手动运行/确认配对；未启用时只由网络说明说一次断开，Tools 说明不重复。
    #[test]
    fn continue_tools_note_is_natural_and_never_auto_runs_or_mounts_implicitly() {
        let guest = taovm_domain::GuestProfile::new(
            taovm_domain::GuestFamily::Linux,
            taovm_domain::GuestArch::X86_64,
        );
        let disabled = taovm_domain::MachineSpec::new(
            taovm_domain::MachineName::parse("未启用 Ubuntu Tools").unwrap(),
            guest,
        );
        let media = UbuntuToolsMediaView {
            file_name: "TaoVM-Tools-0.1.0-linux-x64.iso".to_owned(),
            size_bytes: 4_818_944,
            iso_sha256: "a".repeat(64),
            manifest_schema: 2,
            manifest_sha256: "b".repeat(64),
            version: "0.1.0".to_owned(),
            signature_status: "unsigned".to_owned(),
            signature_reason: "no-signing-certificate".to_owned(),
            unsigned: true,
            note: "未签名开发介质（unsigned / no-signing-certificate）；不证明发布者身份"
                .to_owned(),
        };
        let disabled_note = ubuntu_continue_tools_note(&disabled, Some(&media), None);
        assert!(
            disabled_note.contains("不会在这次启动挂载"),
            "{disabled_note}"
        );
        assert!(!disabled_note.contains("断开"), "{disabled_note}");
        let disabled_dialog = format!(
            "{}\n{}",
            ubuntu_continue_network_note(&disabled),
            disabled_note
        );
        assert_eq!(
            disabled_dialog.matches("断开").count(),
            1,
            "{disabled_dialog}"
        );

        let enabled = disabled
            .with_guest_tools(true)
            .with_ubuntu_tools_network(true);
        let selected = ubuntu_continue_tools_note(&enabled, Some(&media), None);
        for needle in [
            "只读挂载",
            "不从光盘启动",
            "进入 Ubuntu 后可确认挂载",
            "重新校验",
            "不会自动执行或授权",
            "未签名开发介质",
            "不证明发布者身份",
            "手动运行 Tools",
        ] {
            assert!(selected.contains(needle), "missing {needle}: {selected}");
        }
        let not_selected = ubuntu_continue_tools_note(&enabled, None, None);
        assert!(not_selected.contains("不挂载 Tools 光盘"), "{not_selected}");
        assert!(not_selected.contains("选择并校验光盘"), "{not_selected}");
        assert!(!not_selected.contains("联网"), "{not_selected}");
        let problem = ubuntu_continue_tools_note(&enabled, Some(&media), Some("文件已变化"));
        assert!(problem.contains("文件已变化"), "{problem}");
        assert!(problem.contains("重新选择或移除"), "{problem}");
        assert!(problem.contains("不会挂载"), "{problem}");
        assert!(problem.contains("重新校验"), "{problem}");
    }

    /// 旧机器只启用 Tools 而未启用通道时，只说明不挂载且只出现一次断网；
    /// 启用通道时只说明连接本机通道且保留隔离未确认提示，不出现底层参数或额外术语。
    #[test]
    fn continue_note_distinguishes_legacy_tools_from_disabled_channel() {
        let guest = taovm_domain::GuestProfile::new(
            taovm_domain::GuestFamily::Linux,
            taovm_domain::GuestArch::X86_64,
        );
        let legacy = taovm_domain::MachineSpec::new(
            taovm_domain::MachineName::parse("旧 Ubuntu").unwrap(),
            guest,
        )
        .with_guest_tools(true);
        let legacy_network = ubuntu_continue_network_note(&legacy);
        let legacy_tools = ubuntu_continue_tools_note(&legacy, None, None);
        assert!(
            legacy_network.contains("启用了 TaoVM Tools"),
            "{legacy_network}"
        );
        assert!(
            legacy_network.contains("未启用 Tools 通道"),
            "{legacy_network}"
        );
        assert!(
            !legacy_network.contains("未启用 TaoVM Tools"),
            "{legacy_network}"
        );
        assert_eq!(
            legacy_network.matches("断开").count(),
            1,
            "{legacy_network}"
        );
        assert!(!legacy_tools.contains("断开"), "{legacy_tools}");
        let opted_in = legacy.with_ubuntu_tools_network(true);
        let opted_network = ubuntu_continue_network_note(&opted_in);
        assert!(opted_network.contains("本机 Tools 通道"), "{opted_network}");
        assert!(opted_network.contains("隔离未确认"), "{opted_network}");
    }

    /// 卡片与确认文案只保留状态、联网、挂载时机、签名与下一步；禁用/未启用时
    /// 断网只出现一次，绝不声称隔离已证明或泄露底层工程词。
    #[test]
    fn ubuntu_copy_is_concise_and_never_claims_verified_isolation() {
        let guest = taovm_domain::GuestProfile::new(
            taovm_domain::GuestFamily::Linux,
            taovm_domain::GuestArch::X86_64,
        );
        let disabled = taovm_domain::MachineSpec::new(
            taovm_domain::MachineName::parse("默认断网").unwrap(),
            guest,
        );
        let legacy = disabled.clone().with_guest_tools(true);
        let enabled = legacy.clone().with_ubuntu_tools_network(true);
        let media = UbuntuToolsMediaView {
            file_name: "TaoVM-Tools.iso".to_owned(),
            size_bytes: 1,
            iso_sha256: "a".repeat(64),
            manifest_schema: 2,
            manifest_sha256: "b".repeat(64),
            version: "0.1.0".to_owned(),
            signature_status: "unsigned".to_owned(),
            signature_reason: "no-signing-certificate".to_owned(),
            unsigned: true,
            note: String::new(),
        };
        assert_eq!(ubuntu_network_text(&disabled, None), "断开");
        for mode in [UbuntuMode::Trial, UbuntuMode::Install, UbuntuMode::Continue] {
            assert_eq!(ubuntu_network_text(&disabled, Some(mode)), "断开");
        }
        assert_eq!(
            ubuntu_network_text(&enabled, Some(UbuntuMode::Trial)),
            "断开"
        );
        assert_eq!(
            ubuntu_network_text(&enabled, Some(UbuntuMode::Install)),
            "断开"
        );
        assert!(ubuntu_network_text(&enabled, Some(UbuntuMode::Continue)).contains("隔离未确认"));
        assert!(ubuntu_network_text(&enabled, None).contains("从系统盘启动时"));
        assert!(!ubuntu_tools_mount_text(&disabled, false, None).contains("断开"));
        assert!(!ubuntu_tools_mount_text(&legacy, false, None).contains("断开"));
        assert_eq!(
            ubuntu_tools_mount_text(&enabled, false, None),
            "未选择光盘，启动时不挂载"
        );
        assert_eq!(
            ubuntu_tools_mount_text(&enabled, true, Some(UbuntuMode::Trial)),
            "本次不挂载 Tools 光盘"
        );
        let activity = ubuntu_tools_mount_text(&enabled, true, Some(UbuntuMode::Continue));
        assert_eq!(activity, "本次附带只读光盘；不从光盘启动");
        let validation = ubuntu_tools_validation_text();
        assert!(validation.contains("只读光盘"), "{validation}");
        assert!(validation.contains("每次启动前重新校验"), "{validation}");
        assert!(
            validation.contains("可在 Ubuntu 内确认挂载"),
            "{validation}"
        );
        let mounted = ubuntu_tools_mount_text(&enabled, true, None);
        assert!(mounted.contains("只读挂载"), "{mounted}");
        assert!(mounted.contains("不从光盘启动"), "{mounted}");
        let disabled_hint = ubuntu_tools_hint(&disabled).unwrap();
        assert!(disabled_hint.contains("可先预选光盘"), "{disabled_hint}");
        assert!(disabled_hint.contains("启用 Tools 后"), "{disabled_hint}");
        assert!(disabled_hint.contains("只读挂载"), "{disabled_hint}");
        assert!(!disabled_hint.contains("后可选择光盘"), "{disabled_hint}");
        let legacy_hint = ubuntu_tools_hint(&legacy).unwrap();
        assert!(legacy_hint.contains("可先预选光盘"), "{legacy_hint}");
        assert!(legacy_hint.contains("Tools 通道"), "{legacy_hint}");
        assert!(
            ubuntu_tools_hint(&enabled)
                .unwrap()
                .contains("仅从系统盘启动"),
            "{}",
            ubuntu_tools_hint(&enabled).unwrap()
        );
        let signature = ubuntu_tools_signature_text(&media);
        assert!(signature.contains("未签名开发介质"), "{signature}");
        assert!(signature.contains("不证明发布者身份"), "{signature}");
        assert!(signature.contains("unsigned"), "{signature}");
        let mut unexpected = media.clone();
        unexpected.unsigned = false;
        assert!(ubuntu_tools_signature_text(&unexpected).contains("非预期状态"));

        let visible_texts = [
            ubuntu_network_text(&disabled, None).to_owned(),
            ubuntu_tools_mount_text(&disabled, false, None).to_owned(),
            ubuntu_tools_hint(&disabled).unwrap().to_owned(),
            ubuntu_continue_network_note(&disabled),
            ubuntu_continue_tools_note(&disabled, None, None),
            ubuntu_continue_tools_note(&legacy, None, None),
            ubuntu_network_text(&enabled, None).to_owned(),
            ubuntu_tools_mount_text(&enabled, true, None).to_owned(),
            ubuntu_tools_hint(&enabled).unwrap().to_owned(),
            ubuntu_continue_network_note(&enabled),
            ubuntu_continue_tools_note(&enabled, Some(&media), None),
            validation.to_owned(),
            signature,
        ];
        for text in &visible_texts {
            for forbidden in [
                "\u{663e}\u{5f0f}",
                "guestfw\x64",
                "schem\x61",
                "\u{9a8c}\u{6536}",
                "restric\x74",
                "Conti\x6eue",
                "\u{5df2}\u{9694}\u{79bb}",
                "\u{9694}\u{79bb}\u{5df2}\u{8bc1}\u{660e}",
                "\u{672a}\u{5b9e}\u{6d4b}",
            ] {
                assert!(
                    !text.contains(forbidden),
                    "copy must not contain {forbidden}: {text}"
                );
            }
        }
        // 卡片未启用时只有“联网”行说一次断开；挂载说明/下一步提示不重复网络词。
        assert_eq!(
            ubuntu_network_text(&disabled, None).matches("断开").count(),
            1
        );
        for text in [
            ubuntu_tools_mount_text(&disabled, false, None),
            ubuntu_tools_hint(&disabled).unwrap(),
        ] {
            assert!(!text.contains("断开") && !text.contains("网络"), "{text}");
        }
    }
}
