// @author kongweiguang

//! Workspace pages: page header, four machine detail tabs, overview and images.
//! Tasks and activity are on-demand dialogs rather than permanent pages.
//!
//! Everything on these pages is derived from the persisted machine snapshot or
//! an explicit limitation. There are no sample machines, screenshots, progress
//! bars or resource numbers in this module.

use super::sidebar::{MachineMenuContext, machine_menu};
use super::{
    BusyKind, DetailTab, RetryAction, ShownError, ToastKind, Workbench, WorkspacePage, snapshots,
};
use crate::model::LayoutMetrics;
use crate::{components, model};
use ::gpui::{AnyElement, Context, IntoElement, ParentElement as _, Styled as _, Window, div, px};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, IconName, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    menu::DropdownMenu as _,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_domain::{GuestArch, GuestFamily, Machine, Timestamp};

mod installation;
mod pages;

use installation::{ReadyInstallationPresentation, ready_installation_presentation};

impl Workbench {
    /// Compose the page header, optional tabs, and the only scrolling container.
    /// The header stays fixed so long machine names and paths cannot push the
    /// primary actions out of view.
    pub(super) fn render_workspace(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        metrics: LayoutMetrics,
    ) -> impl IntoElement {
        if self.page == WorkspacePage::Machines && self.tab == DetailTab::Config {
            self.ensure_config_editor(window, cx);
            // 保存/放弃待应用后，被点的按钮可能已被移除；把焦点交还给配置搜索框，
            // 让键盘用户能继续编辑而不必重新 Tab 到页面顶部。延迟到本帧结束后
            // 执行，因为新建的输入框要等这一帧布局完成才可接收焦点。
            if std::mem::take(&mut self.config_focus_pending)
                && let Some(editor) = self.config.as_ref()
            {
                let handle = editor.search_focus(cx);
                let weak = cx.entity().downgrade();
                window.defer(cx, move |window, cx| {
                    let _ = weak.update(cx, |_, cx| {
                        if handle.is_rendered(window) {
                            window.focus(&handle, cx);
                        }
                    });
                });
            }
        }
        // Installation status is loaded from the mutable render path, not from a
        // pure view function; it only reads and is generation-guarded.
        if self.page == WorkspacePage::Machines
            && let Some(machine) = self.selected_machine()
        {
            self.ensure_installation_status(&machine, cx);
            // Ubuntu 状态：只读，不创建磁盘或进程；只在 Linux 机器上发起。
            self.ensure_ubuntu_status(&machine, cx);
            // Windows 11 只读预检：不执行介质、不读镜像内容；只在 Windows 机器上发起。
            self.ensure_windows_status(&machine, cx);
            // The unified Interop tab owns all three read models. Each ensure
            // method is generation-guarded, so rendering cannot start a write or
            // create a request loop while the section is visible.
            if self.tab == DetailTab::Interop {
                self.ensure_interop_status(&machine, cx);
                self.ensure_shares_status(&machine, window, cx);
                self.ensure_connection_status(&machine, window, cx);
            }
            // 快照页的只读事实（一致性 + 清单）同样从可变渲染路径读取：它是
            // generation-guarded 的读取，不会在纯视图函数里发起写操作。
            if self.tab == DetailTab::Snapshots {
                self.ensure_snapshot_status(&machine, cx);
            }
        }

        let selected = self.selected_machine();
        // A shortcut request is fixed above the scroll area: a request that the user
        // must confirm cannot be scrolled out of view or hidden behind a long page.
        let pending_shortcut = self.render_pending_shortcut(cx);
        let header: AnyElement = match self.page {
            WorkspacePage::Machines => {
                if let Some(machine) = selected.as_ref() {
                    self.render_machine_header(machine, cx, metrics)
                        .into_any_element()
                } else {
                    // The empty state owns the only title and primary action; a
                    // duplicate "我的虚拟机" page header would push it off-center.
                    div().into_any_element()
                }
            }
            WorkspacePage::Images => self
                .render_page_header(
                    "镜像库",
                    "Apple IPSW 与 Windows ISO：本地校验、去重，默认引用原文件。",
                    cx,
                )
                .into_any_element(),
        };

        let tabs = if self.page == WorkspacePage::Machines && selected.is_some() {
            Some(self.render_tabs(cx))
        } else {
            None
        };

        let content = match self.page {
            WorkspacePage::Machines => match selected.as_ref() {
                Some(machine) => self.render_machine_content(machine, cx, metrics),
                None => self.render_machines_empty(cx, metrics),
            },
            WorkspacePage::Images => self.render_images_page(cx),
        };

        let horizontal = if metrics.narrow { px(16.) } else { px(24.) };
        let centered_empty = self.page == WorkspacePage::Machines
            && selected.is_none()
            && self.machines.is_empty()
            && self.error.is_none();
        let content_area: AnyElement = if centered_empty {
            v_flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .items_center()
                .justify_center()
                .child(content)
                .into_any_element()
        } else {
            div()
                .id("workspace-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scroll()
                .child(
                    div()
                        .w_full()
                        .max_w(px(1180.))
                        .mx_auto()
                        .px(horizontal)
                        .py(if metrics.compact_height {
                            px(12.)
                        } else {
                            px(20.)
                        })
                        .child(content),
                )
                .into_any_element()
        };

        v_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex_col()
            .when_some(pending_shortcut, |this, banner| {
                this.child(
                    div()
                        .w_full()
                        .px(horizontal)
                        .pt(if metrics.compact_height {
                            px(10.)
                        } else {
                            px(16.)
                        })
                        .child(banner),
                )
            })
            .child(header)
            .when_some(tabs, |this, tabs| this.child(tabs))
            .child(content_area)
    }

    /// Header for the image/task pages. One secondary action at most; a page
    /// with no real action does not get a decorative primary button.
    fn render_page_header(
        &self,
        title: &'static str,
        subtitle: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        h_flex()
            .w_full()
            .items_start()
            .justify_between()
            .gap_4()
            .px(px(24.))
            .pt(px(20.))
            .pb_4()
            .child(
                v_flex()
                    .min_w_0()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(22.))
                            .font_semibold()
                            .text_color(cx.theme().foreground)
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child(subtitle),
                    ),
            )
    }

    /// Clean machine header: one state-appropriate primary action and one
    /// compact overflow menu. Configuration lives in the tab bar below, so it
    /// is intentionally not duplicated here.
    fn render_machine_header(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
        metrics: LayoutMetrics,
    ) -> impl IntoElement {
        let weak = cx.entity().downgrade();
        let context_machine = machine.clone();
        let id = machine.id();
        let favorite = self.preferences.is_favorite(id);
        let sort = self.preferences.sort;
        let state = machine.state();
        let family = machine.spec().guest.family;
        let macos_installation = super::macos_installation_only(family);
        let ubuntu_entry =
            (family == taovm_domain::GuestFamily::Linux).then(|| self.ubuntu_entry(id));
        let ubuntu_menu = self.ubuntu_menu_state(id);
        let install_running = self
            .installation
            .view(id)
            .is_some_and(|view| view.install_running());
        let desktop = self.desktop_entry(machine);
        let desktop_available = desktop.is_ok();
        let desktop_error = desktop.as_ref().err().copied();
        let can_start = macos_installation && state.is_settled() && machine.runtime().is_some();
        let install_entry = if macos_installation && state.is_settled() {
            self.install_entry(id)
        } else {
            None
        };
        let needs_observation = state.needs_observation();
        let intent = state.is_intent();
        let paused = state == taovm_domain::LifecycleState::Paused;
        let can_control = machine
            .capabilities()
            .is_available(taovm_domain::CapabilityId::MachinePause);
        let control_reason = machine
            .capabilities()
            .status(taovm_domain::CapabilityId::MachinePause)
            .blocking_text()
            .unwrap_or_else(|| "引擎未报告可控制".to_owned());

        let status_label = match ubuntu_entry {
            Some(super::ubuntu::UbuntuEntry::Active { paused, .. }) => {
                if paused {
                    "Ubuntu 已暂停"
                } else {
                    "Ubuntu 运行中"
                }
            }
            _ if install_running => "安装任务运行中",
            _ => state.label(),
        };
        let status_color = match ubuntu_entry {
            Some(super::ubuntu::UbuntuEntry::Active { paused, .. }) => {
                if paused {
                    cx.theme().warning
                } else {
                    cx.theme().success
                }
            }
            _ if install_running => cx.theme().primary,
            _ => components::status_color(cx, state),
        };
        let metadata = machine_header_metadata(
            status_label,
            family,
            machine.spec().guest.arch,
            &machine.spec().description,
        );

        // Select exactly one primary action. In particular, a running VM does
        // not get a second desktop button beside a second lifecycle button.
        let primary = if let Some(entry) = ubuntu_entry {
            self.render_ubuntu_header_action(machine, entry, desktop, cx)
        } else if needs_observation {
            Button::new("machine-observe")
                .primary()
                .small()
                .icon(IconName::RefreshCw)
                .label("刷新状态")
                .on_click(cx.listener(move |this, _, _window, cx| this.observe_machine_for(id, cx)))
        } else if intent {
            Button::new("machine-recover")
                .primary()
                .small()
                .icon(IconName::RefreshCw)
                .label("恢复状态")
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.open_recover_confirmation_for(id, window, cx)
                }))
        } else if paused && can_control {
            Button::new("machine-resume")
                .primary()
                .small()
                .icon(IconName::Play)
                .label("继续")
                .on_click(cx.listener(move |this, _, _window, cx| {
                    this.run_lifecycle_for(id, super::LifecycleAction::Resume, cx)
                }))
        } else if let Some(label) = install_entry {
            Button::new("machine-install")
                .primary()
                .small()
                .icon(IconName::Play)
                .label(label)
                .on_click(
                    cx.listener(move |this, _, window, cx| this.guide_to_install(id, window, cx)),
                )
        } else if can_start {
            Button::new("machine-start")
                .primary()
                .small()
                .icon(IconName::Play)
                .label("启动")
                .on_click(cx.listener(move |this, _, _window, cx| this.start_machine_for(id, cx)))
        } else if desktop_available {
            Button::new("machine-desktop")
                .primary()
                .small()
                .icon(IconName::Maximize)
                .label(if family == taovm_domain::GuestFamily::Linux {
                    "打开控制台"
                } else {
                    "打开桌面"
                })
                .on_click(
                    cx.listener(move |this, _, window, cx| this.open_desktop_id(id, window, cx)),
                )
        } else {
            let reason = if paused {
                control_reason.clone()
            } else if family == taovm_domain::GuestFamily::Linux {
                self.ubuntu_reason()
            } else if family == taovm_domain::GuestFamily::Windows {
                self.windows_reason()
            } else if let Some(reason) = desktop_error {
                reason.to_owned()
            } else {
                machine
                    .capabilities()
                    .status(taovm_domain::CapabilityId::MachineStart)
                    .blocking_text()
                    .unwrap_or_else(|| "请在概览中完成运行环境与安装检查".to_owned())
            };
            Button::new("machine-reason")
                .secondary()
                .small()
                .icon(IconName::Info)
                .label("查看原因")
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.open_limitation("暂不能继续", &reason, window, cx)
                }))
        };

        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_4()
            .px(if metrics.narrow { px(16.) } else { px(24.) })
            .pt(if metrics.compact_height {
                px(12.)
            } else {
                px(20.)
            })
            .pb_4()
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .gap_3()
                    .child(components::guest_tile(family, px(40.), cx))
                    .child(
                        v_flex()
                            .min_w_0()
                            .gap_1()
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(components::TEXT_TITLE))
                                    .font_semibold()
                                    .text_color(cx.theme().foreground)
                                    .child(machine.name().as_str().to_owned()),
                            )
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .items_center()
                                    .gap_1p5()
                                    .child(components::status_dot(status_color))
                                    .child(
                                        div()
                                            .min_w_0()
                                            .max_w(px(620.))
                                            .truncate()
                                            .text_size(px(components::TEXT_CAPTION))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(metadata),
                                    ),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap_1()
                    .child(primary)
                    .child(
                        components::icon_button(
                            "machine-more",
                            IconName::Ellipsis,
                            "更多操作",
                            "更多操作",
                        )
                        .dropdown_menu(move |menu, _, cx| {
                            machine_menu(
                                menu,
                                weak.clone(),
                                &context_machine,
                                MachineMenuContext {
                                    favorite,
                                    sort,
                                    state,
                                    install_entry,
                                    ubuntu: ubuntu_menu,
                                },
                                cx,
                            )
                        }),
                    ),
            )
    }

    /// Ubuntu 页头优先使用同机桌面入口，启动与安装动作沿用 Ubuntu 状态。
    fn render_ubuntu_header_action(
        &self,
        machine: &Machine,
        entry: super::ubuntu::UbuntuEntry,
        desktop: Result<super::dialogs::DesktopOpen, &'static str>,
        cx: &mut Context<Self>,
    ) -> Button {
        use super::ubuntu::{UbuntuPrimaryAction, ubuntu_primary_action};
        let id = machine.id();
        let revision = machine.revision();
        let pending = self.ubuntu.pending.is_some();
        let action = if desktop.is_ok() {
            UbuntuPrimaryAction::OpenConsole
        } else {
            ubuntu_primary_action(entry)
        };
        match action {
            UbuntuPrimaryAction::Loading => Button::new("machine-ubuntu-loading")
                .secondary()
                .small()
                .label("读取中…")
                .disabled(true),
            UbuntuPrimaryAction::OpenConsole => {
                let button =
                    Button::new("machine-ubuntu-console")
                        .secondary()
                        .small()
                        .icon(IconName::Maximize)
                        .label("打开控制台")
                        .disabled(desktop.is_err())
                        .when_some(desktop.err(), |this, reason| this.tooltip(reason))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.open_desktop_id(id, window, cx)
                        }));
                if desktop.is_ok() {
                    button.primary()
                } else {
                    button
                }
            }
            UbuntuPrimaryAction::BootFromDisk => Button::new("machine-ubuntu-continue")
                .primary()
                .small()
                .icon(IconName::Play)
                .label("从系统盘启动")
                .disabled(pending)
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.confirm_ubuntu_continue(id, revision, window, cx)
                })),
            UbuntuPrimaryAction::OpenCard => Button::new("machine-ubuntu-card")
                .primary()
                .small()
                .icon(IconName::Play)
                .label("安装 Ubuntu")
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.guide_to_ubuntu_card(id, window, cx)
                })),
            UbuntuPrimaryAction::Trial => Button::new("machine-ubuntu-trial")
                .primary()
                .small()
                .icon(IconName::Play)
                .label("只读试用")
                .disabled(pending)
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.select_and_start_ubuntu(
                        id,
                        taovm_application::UbuntuMode::Trial,
                        window,
                        cx,
                    )
                })),
            UbuntuPrimaryAction::ShowReason => {
                let reason = self.ubuntu_reason();
                Button::new("machine-ubuntu-reason")
                    .secondary()
                    .small()
                    .icon(IconName::Info)
                    .label("查看原因")
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.open_limitation("Ubuntu 还不能开始", &reason, window, cx)
                    }))
            }
        }
    }

    /// Detail tabs use a 2px underline and text weight, not only color. Each tab
    /// is a button for keyboard focus; left/right cycle the tab set from a focused
    /// tab instead of requiring the pointer.
    fn render_tabs(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let mut tabs = h_flex()
            .w_full()
            .items_end()
            .gap_5()
            .px(px(24.))
            .border_b_1()
            .border_color(cx.theme().border);
        for tab in DetailTab::ALL {
            let selected = self.tab == tab;
            tabs =
                tabs.child(
                    v_flex()
                        .items_center()
                        .gap_0p5()
                        .child(
                            Button::new(format!("detail-tab-{}", tab.label()))
                                .ghost()
                                .compact()
                                .text_size(px(12.))
                                .when(selected, |this| {
                                    this.font_semibold().text_color(cx.theme().foreground)
                                })
                                .when(!selected, |this| {
                                    this.text_color(cx.theme().muted_foreground)
                                })
                                .label(tab.label())
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.set_tab(tab, window, cx)
                                }))
                                .on_key_down(cx.listener(
                                    move |this, event: &::gpui::KeyDownEvent, window, cx| {
                                        match event.keystroke.key.as_str() {
                                            "left" => this.cycle_tab(-1, window, cx),
                                            "right" => this.cycle_tab(1, window, cx),
                                            _ => {}
                                        }
                                    },
                                )),
                        )
                        .child(div().h(px(2.)).w(px(20.)).rounded(px(1.)).bg(if selected {
                            cx.theme().ring
                        } else {
                            cx.theme().transparent
                        })),
                );
        }
        tabs
    }

    /// Cycle the tab set when a focused tab receives left/right.
    fn cycle_tab(&mut self, delta: isize, window: &mut Window, cx: &mut Context<Self>) {
        let current = DetailTab::ALL
            .iter()
            .position(|tab| *tab == self.tab)
            .unwrap_or(0) as isize;
        let next = (current + delta).rem_euclid(DetailTab::ALL.len() as isize) as usize;
        self.set_tab(DetailTab::ALL[next], window, cx);
    }

    /// Content for the selected machine. Error banners are local to the page so
    /// retry does not require reopening the application.
    fn render_machine_content(
        &mut self,
        machine: &Machine,
        cx: &mut Context<Self>,
        metrics: LayoutMetrics,
    ) -> AnyElement {
        let mut content = v_flex().w_full().gap_4();
        if let Some(error) = self.error.clone() {
            content = content.child(self.render_error_banner(&error, cx));
        }
        let body = match self.tab {
            DetailTab::Overview => self.render_overview(machine, cx, metrics),
            DetailTab::Config => self.render_config(machine, cx, metrics),
            DetailTab::Interop => self.render_unified_interop(machine, cx),
            DetailTab::Snapshots => self.render_snapshots(cx),
        };
        content.child(body).into_any_element()
    }

    /// Render the frozen Interop IA as three clearly labelled sections. Wave 2A
    /// can streamline each section's interior without changing tab or command
    /// contracts in this file.
    fn render_unified_interop(&mut self, machine: &Machine, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(self.render_interop(cx))
            .child(components::hairline(cx))
            .child(components::section_heading(cx, "共享文件夹"))
            .child(self.render_shares(machine, cx))
            .child(components::hairline(cx))
            .child(components::section_heading(cx, "SSH / Kerminal"))
            .child(self.render_connection(cx))
            .into_any_element()
    }

    /// Inline error banner with a safe retry. Primary copy stays human-readable;
    /// internal wire codes remain in the diagnostic model rather than the banner.
    fn render_error_banner(&self, error: &ShownError, cx: &mut Context<Self>) -> impl IntoElement {
        let retry = error.retry;
        h_flex()
            .w_full()
            .items_start()
            .gap_3()
            .p_3()
            .rounded(px(8.))
            .border_1()
            .border_color(cx.theme().danger.alpha(0.35))
            .bg(cx.theme().danger.alpha(0.08))
            .child(
                Icon::new(IconName::CircleAlert)
                    .size(px(15.))
                    .text_color(cx.theme().danger),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .text_color(cx.theme().danger)
                            .child(error.error.message.clone()),
                    )
                    .when_some(error.error.hint.clone(), |this, hint| {
                        this.child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(hint),
                        )
                    }),
            )
            .when_some(retry, |this, retry| {
                this.child(
                    Button::new("error-retry")
                        .secondary()
                        .small()
                        .disabled(self.busy.is_some())
                        .label(match retry {
                            RetryAction::ReloadMachines => "重新读取",
                            RetryAction::SaveConfig => "重试保存",
                        })
                        .on_click(
                            cx.listener(move |this, _, window, cx| this.retry(retry, window, cx)),
                        ),
                )
            })
    }

    /// Empty machine workspace. Creation is the primary action; portable import
    /// is available here even on a fresh data root with zero machines, because
    /// import creates a new machine and must not require a placeholder VM.
    fn render_machines_empty(&self, cx: &mut Context<Self>, _metrics: LayoutMetrics) -> AnyElement {
        if self.loading {
            return v_flex()
                .w_full()
                .items_center()
                .justify_center()
                .p_12()
                .gap_2()
                .child(
                    Icon::new(IconName::Loader)
                        .size(px(24.))
                        .text_color(cx.theme().ring),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(cx.theme().muted_foreground)
                        .child("正在读取虚拟机…"),
                )
                .into_any_element();
        }
        if let Some(error) = self.error.clone() {
            return v_flex()
                .w_full()
                .gap_3()
                .child(self.render_error_banner(&error, cx))
                .into_any_element();
        }
        let action = Button::new("empty-new-machine")
            .primary()
            .icon(IconName::Plus)
            .label("新建虚拟机")
            .on_click(cx.listener(|this, _, window, cx| this.open_wizard(window, cx)));
        let import = Button::new("empty-import-portable")
            .ghost()
            .label("导入便携包…")
            .disabled(self.snapshots.busy())
            .on_click(
                cx.listener(|this, _, window, cx| this.pick_snapshot_portable_import(window, cx)),
            );
        let mut empty = v_flex()
            .items_center()
            .justify_center()
            .gap_3()
            .p_8()
            .max_w(px(460.))
            .text_center()
            .child(components::themed_brand_mark(px(64.), cx))
            .child(
                div()
                    .text_size(px(components::TEXT_TITLE))
                    .font_semibold()
                    .text_color(cx.theme().foreground)
                    .child("还没有虚拟机"),
            )
            .child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .line_height(px(20.))
                    .text_color(cx.theme().muted_foreground)
                    .child("创建一台虚拟机，或导入已有的便携包。"),
            )
            .child(h_flex().gap_2().child(action).child(import));
        if let Some(error) = self.snapshots.action_error.clone() {
            empty = empty.child(components::notice_panel(
                cx,
                error.message.clone(),
                error
                    .hint
                    .clone()
                    .unwrap_or_else(|| "确认原因后再重试；不会自动删除任何内容".into()),
            ));
        }
        if let (Some(kind), Some(progress)) =
            (self.snapshots.task_kind(), self.snapshots.progress())
        {
            empty = empty.child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .p_3()
                    .rounded(px(11.))
                    .border_1()
                    .border_color(cx.theme().border)
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(div().text_size(px(12.)).font_medium().child(format!(
                                "{} · {}",
                                kind.label(),
                                snapshots::progress_text(progress)
                            )))
                            .child(
                                Button::new("empty-snapshot-cancel")
                                    .ghost()
                                    .label("取消")
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.cancel_snapshot_task(cx)
                                    })),
                            ),
                    )
                    .child(snapshots::progress_bar(cx, progress)),
            );
        }
        empty.into_any_element()
    }

    /// Render the overview and use the shared desktop entry for the preview action and hint.
    fn render_overview(
        &mut self,
        machine: &Machine,
        cx: &mut Context<Self>,
        metrics: LayoutMetrics,
    ) -> AnyElement {
        let spec = machine.spec();
        let machine_id = machine.id();
        let revision = machine.revision();
        let active = machine.state().is_active();
        let desktop = self.desktop_entry(machine);
        let desktop_hint = desktop.map_or_else(|reason| reason, |entry| entry.hint());
        let draft_dirty = self.config_has_unsaved_changes(cx);
        // Boot evidence lives in the live catalog row, not in the machine's
        // binding snapshot; show it only while that exact reference is loaded.
        let live_image_boot = spec.image.as_ref().and_then(|binding| {
            self.images
                .records
                .iter()
                .find(|record| {
                    record.reference_id == binding.reference_id
                        && record.content_sha256 == binding.content_sha256
                })
                .and_then(|record| record.boot_label())
        });
        let image_summary = match &spec.image {
            Some(binding) => {
                let mut label = binding.display_name.clone();
                if let Some(boot) = live_image_boot.as_deref() {
                    label.push_str(&format!(" · {boot}"));
                }
                label
            }
            None => "未选择".to_owned(),
        };
        let image_detail = spec.image.as_ref().map_or_else(
            || "尚未绑定安装镜像".to_owned(),
            |binding| {
                format!(
                    "{}
{}
SHA-256：{}
大小：{} 字节",
                    binding.path,
                    binding.product_version,
                    binding.content_sha256,
                    binding.size_bytes
                )
            },
        );
        // Six scannable facts replace the former inspector wall. Full path and
        // hash evidence remains available on demand instead of dominating the page.
        let info = components::card(cx)
            .when(!metrics.stacked_detail(), |this| {
                this.w(px(310.)).flex_shrink_0()
            })
            .child(components::card_header(cx, "关键规格"))
            .child(
                v_flex()
                    .px_4()
                    .pb_2()
                    .child(components::info_row(
                        cx,
                        "系统与架构",
                        format!("{} {}", spec.guest.family.label(), spec.guest.arch.label()),
                        false,
                    ))
                    .child(components::info_row(
                        cx,
                        "处理器",
                        format!("{} 核", spec.cpu_count),
                        false,
                    ))
                    .child(components::info_row(
                        cx,
                        "内存",
                        model::memory_gib_label(spec.memory_mib),
                        false,
                    ))
                    .child(components::info_row(
                        cx,
                        "磁盘",
                        format!("{} GB", spec.disk_gib),
                        false,
                    ))
                    .child(components::info_row(
                        cx,
                        "网络",
                        model::network_label(&spec.network),
                        false,
                    ))
                    .child(components::info_row(cx, "镜像", image_summary, false)),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_1()
                    .px_4()
                    .pb_3()
                    .child(
                        Button::new("overview-edit-config")
                            .ghost()
                            .small()
                            .label("编辑配置")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.on_edit_config(machine_id, window, cx)
                            })),
                    )
                    .child(
                        components::icon_button(
                            "overview-change-image",
                            IconName::GalleryVerticalEnd,
                            "更换镜像",
                            "更换安装镜像…",
                        )
                        .disabled(self.busy.is_some() || active || draft_dirty)
                        .on_click(cx.listener(|this, _, _window, cx| {
                            if this.image_rebind_open {
                                this.close_image_rebind(cx);
                            } else {
                                this.open_image_rebind(cx);
                            }
                        })),
                    )
                    .child(
                        components::icon_button(
                            "overview-clear-image",
                            IconName::Delete,
                            "移除镜像绑定",
                            "移除镜像绑定…",
                        )
                        .disabled(
                            spec.image.is_none() || self.busy.is_some() || active || draft_dirty,
                        )
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.confirm_clear_machine_image(machine_id, revision, window, cx)
                            },
                        )),
                    )
                    .child(components::icon_button(
                        "overview-image-details",
                        IconName::Info,
                        "镜像详情",
                        image_detail,
                    )),
            );

        let ready_presentation = if spec.guest.family == GuestFamily::Macos {
            ready_installation_presentation(&self.installation, machine.state())
        } else {
            None
        };
        let compact_ready_stopped = matches!(
            ready_presentation,
            Some(ReadyInstallationPresentation::Summary | ReadyInstallationPresentation::Details)
        );
        let preview = if compact_ready_stopped {
            div().into_any_element()
        } else if machine.spec().guest.family == taovm_domain::GuestFamily::Linux {
            self.render_ubuntu_preview(machine, cx)
        } else {
            // A real session gets a compact action strip, never a fabricated
            // empty screenshot or placeholder box.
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
                                .child(components::status_dot(components::status_color(
                                    cx,
                                    machine.state(),
                                )))
                                .child(
                                    v_flex()
                                        .min_w_0()
                                        .gap_0p5()
                                        .child(
                                            div()
                                                .text_size(px(components::TEXT_CONTROL))
                                                .font_medium()
                                                .child("桌面"),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(px(components::TEXT_CAPTION))
                                                .text_color(cx.theme().muted_foreground)
                                                .child(if desktop.is_ok() {
                                                    "会话已就绪"
                                                } else {
                                                    machine.state().label()
                                                }),
                                        ),
                                ),
                        )
                        .when(desktop.is_ok(), |this| {
                            this.child(
                                Button::new("overview-desktop")
                                    .ghost()
                                    .small()
                                    .label("打开桌面")
                                    .tooltip(desktop_hint)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.open_desktop_id(machine_id, window, cx)
                                    })),
                            )
                        }),
                )
                .into_any_element()
        };

        let session_active = active || self.ubuntu_session_indicator(machine_id).is_some();
        let resources = if session_active {
            self.render_metrics_card(machine, cx, metrics)
        } else {
            div().into_any_element()
        };
        // Apps are useful only after the guest helper is actually connected;
        // do not dump helper_missing diagnostics onto the overview canvas.
        // A read-only snapshot lookup avoids auto-reconnecting just because the
        // overview happened to render.
        if session_active && spec.guest_tools {
            self.ensure_interop_readonly(machine, cx);
        }
        let tools_connected = self.interop_snapshot().is_some_and(|snapshot| {
            snapshot
                .channel
                .session
                .as_ref()
                .is_some_and(|session| session.is_open())
        });
        let apps = if session_active && spec.guest_tools && tools_connected {
            self.render_apps_card(machine, cx)
        } else {
            div().into_any_element()
        };

        let rebind_panel = if self.image_rebind_open {
            Some(self.render_image_rebind_panel(machine, cx))
        } else {
            None
        };
        let pending_panel = self.render_pending_overview_card(machine, cx);
        let installation = self.render_installation(machine, cx);
        // Favor the preview for active machines and admitted desktop sessions.
        let has_session =
            active || desktop.is_ok() || self.ubuntu_session_indicator(machine_id).is_some();
        let (first, second) = if has_session {
            (preview, installation)
        } else {
            (installation, preview)
        };
        let main = v_flex()
            .flex_1()
            .min_w_0()
            .gap_4()
            .when_some(pending_panel, |this, panel| this.child(panel))
            .when_some(rebind_panel, |this, panel| this.child(panel))
            .child(first)
            .child(second)
            .child(apps)
            .child(resources);

        if metrics.stacked_detail() {
            v_flex()
                .w_full()
                .gap_4()
                .child(main)
                .child(info)
                .into_any_element()
        } else {
            h_flex()
                .w_full()
                .items_start()
                .gap_5()
                .child(main)
                .child(info)
                .into_any_element()
        }
    }

    /// 概览上的待应用配置摘要。
    ///
    /// 只列真实的当前/待应用差异，不重复整张配置表；用户可直接查看配置、在引擎
    /// 支持且会话可确认时发起带风险确认的重启并应用，或取消正在进行的重启。
    /// 不支持/已关机/待确认时只展示原因，不出现点击无效的假按钮。
    fn render_pending_overview_card(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let pending = model::pending_rows(machine);
        if pending.is_empty() {
            return None;
        }
        let fields = pending
            .iter()
            .map(|row| row.field.label())
            .collect::<Vec<_>>()
            .join("、");
        let supported_fields = self
            .backend
            .supported_pending_fields_for(machine.spec().guest);
        let (applicable, ignored) = model::pending_rows_split(machine, supported_fields);
        let readiness = model::pending_restart_state(
            machine,
            self.backend.engine_availability(),
            supported_fields,
        );
        let busy = self.busy.is_some();
        let applying = self
            .pending_apply
            .as_ref()
            .is_some_and(|state| state.machine_id == machine.id());
        let cancel_requested = self
            .pending_apply
            .as_ref()
            .is_some_and(|state| state.cancel.is_cancelled());
        let dirty = self.config_has_unsaved_changes(cx);
        let status = if applying {
            if cancel_requested {
                "正在取消…已开始的关机/启动阶段会完成，待应用配置不会丢失。".to_owned()
            } else {
                "正在重启并应用；已开始的阶段不可中断，取消会在下次启动前生效。".to_owned()
            }
        } else {
            match &readiness {
                model::PendingRestartState::Ready => {
                    if ignored.is_empty() {
                        "点击后先检查宿主启动条件，通过后再确认关机重启；来宾中未保存的数据可能丢失，配置仅在启动成功后生效。"
                            .to_owned()
                    } else {
                        let applicable_names = applicable
                            .iter()
                            .map(|row| row.field.label())
                            .collect::<Vec<_>>()
                            .join("、");
                        let ignored_names = ignored
                            .iter()
                            .map(|field| field.label())
                            .collect::<Vec<_>>()
                            .join("、");
                        format!(
                            "本次只会应用：{applicable_names}；{ignored_names} 当前引擎不会消费，重启后仍保持待应用。"
                        )
                    }
                }
                model::PendingRestartState::InSync => "当前值与待应用值一致，无需重启。".to_owned(),
                model::PendingRestartState::Inactive(reason)
                | model::PendingRestartState::Unsupported(reason) => reason.clone(),
            }
        };
        let config_machine_id = machine.id();
        let mut actions = h_flex().items_center().gap_2().child(
            Button::new("overview-pending-open-config")
                .secondary()
                .small()
                .label("查看配置")
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.on_edit_config(config_machine_id, window, cx)
                })),
        );
        if applying {
            actions = actions.child(
                Button::new("overview-cancel-pending-restart")
                    .secondary()
                    .small()
                    .label(if cancel_requested {
                        "正在取消…"
                    } else {
                        "取消重启"
                    })
                    .disabled(cancel_requested)
                    .when(cancel_requested, |this| {
                        this.tooltip("取消请求已记录；等待当前阶段确认")
                    })
                    .on_click(cx.listener(|this, _, _window, cx| this.cancel_pending_restart(cx))),
            );
        } else if readiness.can_restart_apply() {
            actions = actions.child(
                Button::new("overview-apply-pending")
                    .secondary()
                    .small()
                    .label("重启并应用")
                    .disabled(busy || dirty)
                    .when(busy, |this| this.tooltip("请等待当前操作完成"))
                    .when(!busy && dirty, |this| {
                        this.tooltip("请先保存或放弃配置更改，再重启并应用")
                    })
                    .on_click(
                        cx.listener(|this, _, window, cx| this.confirm_pending_restart(window, cx)),
                    ),
            );
        }
        let panel = components::notice_panel(
            cx,
            if ignored.is_empty() {
                format!("有 {} 项配置待下次启动生效", pending.len())
            } else {
                format!(
                    "有 {} 项待应用配置当前引擎不支持，{} 项可应用",
                    ignored.len(),
                    applicable.len()
                )
            },
            format!("{fields}；当前已生效值保持不变。"),
        )
        .child(
            v_flex()
                .w_full()
                .gap_2()
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(status),
                )
                .child(h_flex().w_full().justify_end().child(actions)),
        );
        Some(panel.into_any_element())
    }

    /// 资源监控卡：三列指标 + CPU 迷你图，紧凑到不抢首屏。
    ///
    /// 设计约束（与 DESIGN.md 4.2 一致）：
    /// - 只显示引擎进程的真实计数，不画来宾内部占用，也不放示例数据；
    /// - 没有有效会话时只说明原因；首个 CPU 点显示“—”；不可用原因不清空成 0；
    /// - 窄窗三列改为纵向堆叠，折叠后是一行摘要；折叠状态写回偏好。
    ///
    /// 视图不做 I/O：值来自 `self.metrics`（心跳从后端缓存取得），点击
    /// 只在内存里切换展开状态。
    fn render_metrics_card(
        &mut self,
        machine: &Machine,
        cx: &mut Context<Self>,
        metrics: LayoutMetrics,
    ) -> AnyElement {
        use taovm_application::MetricsReading;

        let machine_id = machine.id();
        let spec = machine.spec();
        let linux = spec.guest.family == taovm_domain::GuestFamily::Linux;
        // 只接受属于这台机器、当前代次且在运行范围内的采样；上一台/上一代的
        // 数字即使在心跳间隙也不会被误画到当前页面。
        //
        // Ubuntu 会话不写领域生命周期，因此 Linux 来宾不靠 `machine.state()`
        // 也不靠一次性的 `ubuntu` 面板状态判定：缓存样本只会在后端确认
        // 许可/引擎仍在运行时存在，会话停止后的下一次心跳会把它清掉。
        let sample = self.metrics.sample().filter(|sample| {
            sample.machine_id == machine_id
                && model::metrics_sample_visible(
                    linux,
                    machine.state().is_active(),
                    machine.session_generation(),
                    sample.generation,
                )
        });
        let expanded = self.metrics_expanded;
        let now = now();
        let foreground = self.window_active;
        // 暂停事实：正常运行取领域状态；Ubuntu 取引擎观察随样本到达的 paused。
        let paused = model::metrics_is_paused(
            machine.state() == taovm_domain::LifecycleState::Paused,
            sample,
        );
        let reading = sample.map(|sample| &sample.reading);

        let header = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .pt_3()
            .pb_1()
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_semibold()
                            .text_color(cx.theme().foreground)
                            .child("资源监控"),
                    )
                    .child(metrics_badge(
                        cx,
                        foreground,
                        paused,
                        machine.state().is_active(),
                        reading,
                    )),
            )
            .child(
                Button::new(format!("metrics-toggle-{}", machine_id.canonical()))
                    .ghost()
                    .compact()
                    .icon(if expanded {
                        IconName::ChevronUp
                    } else {
                        IconName::ChevronDown
                    })
                    .aria_expanded(expanded)
                    .accessibility_label(if expanded {
                        "折叠资源监控"
                    } else {
                        "展开资源监控"
                    })
                    .tooltip(if expanded {
                        "折叠为一行摘要；选择会被记住"
                    } else {
                        "展开三列指标与迷你图"
                    })
                    .on_click(cx.listener(|this, _, _window, cx| this.toggle_metrics(cx))),
            );

        let body = if !expanded {
            v_flex()
                .px_4()
                .pb_3()
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().muted_foreground)
                        .child(model::metrics_compact_line(sample, now)),
                )
                .into_any_element()
        } else {
            match reading {
                Some(MetricsReading::Usage {
                    cpu_percent,
                    memory_bytes,
                    disk_read_bytes,
                    disk_written_bytes,
                    cpu_history,
                }) => {
                    let memory_fraction = (*memory_bytes)
                        .map(|bytes| model::metrics_memory_fraction(bytes, spec.memory_mib))
                        .unwrap_or(0.0);
                    let memory_value = model::metrics_counter_label(*memory_bytes);
                    let memory_hint = match memory_bytes {
                        Some(_) => format!(
                            "上限 {} · {}%",
                            model::memory_gib_label(spec.memory_mib),
                            (memory_fraction * 100.0).round()
                        ),
                        None => "系统未提供可读的内存计数".to_owned(),
                    };
                    let disk_hint = if disk_read_bytes.is_none() && disk_written_bytes.is_none() {
                        "系统未提供可读的磁盘 I/O 计数".to_owned()
                    } else {
                        format!(
                            "写 {} · 自引擎启动累计",
                            model::metrics_counter_label(*disk_written_bytes)
                        )
                    };
                    let cpu = metric_column(
                        cx,
                        IconName::Cpu,
                        "处理器",
                        model::metrics_cpu_label(*cpu_percent),
                        format!("{} 核 · 单核口径", spec.cpu_count),
                        cpu_sparkline(cx, cpu_history, spec.cpu_count),
                    );
                    let memory = metric_column(
                        cx,
                        IconName::MemoryStick,
                        "内存",
                        memory_value,
                        memory_hint,
                        memory_meter(cx, memory_fraction),
                    );
                    let disk = metric_column(
                        cx,
                        IconName::HardDrive,
                        "磁盘 I/O",
                        format!("读 {}", model::metrics_counter_label(*disk_read_bytes)),
                        disk_hint,
                        disk_meter(cx, *disk_read_bytes, *disk_written_bytes),
                    );
                    // Stack metrics when a narrow window limits their reading width.
                    let columns = if metrics.narrow {
                        v_flex()
                            .w_full()
                            .gap_3()
                            .child(cpu)
                            .child(memory)
                            .child(disk)
                            .into_any_element()
                    } else {
                        h_flex()
                            .w_full()
                            .items_stretch()
                            .gap_4()
                            .child(cpu)
                            .child(metric_divider(cx))
                            .child(memory)
                            .child(metric_divider(cx))
                            .child(disk)
                            .into_any_element()
                    };
                    let sampled_at = sample.map(|value| value.sampled_at).unwrap_or(now);
                    v_flex()
                        .w_full()
                        .px_4()
                        .pb_3()
                        .gap_2()
                        .child(columns)
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!(
                                    "运行时长 {} · 采样 {}",
                                    uptime_label(machine, now),
                                    model::metrics_age_label(sampled_at, now),
                                )),
                        )
                        .into_any_element()
                }
                Some(MetricsReading::Unavailable { reason }) => v_flex()
                    .w_full()
                    .px_4()
                    .pb_3()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(cx.theme().warning)
                            .child(reason.message()),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().muted_foreground)
                            .child("数值已清除；刷新状态后会按新会话重新采样，不会沿用旧读数。"),
                    )
                    .into_any_element(),
                None => v_flex()
                    .w_full()
                    .px_4()
                    .pb_3()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(cx.theme().foreground)
                            .child(if machine.state().is_active() {
                                "正在等待首个采样点"
                            } else {
                                "暂无可显示的资源数据"
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().muted_foreground)
                            .child(if machine.state().is_active() {
                                "前台每秒、后台每 5 秒采样；首个采样点不显示 CPU 百分比。"
                            } else {
                                "没有已核实的运行会话或尚未完成首个采样；没有有效会话时不显示示例数据。"
                            }),
                    )
                    .into_any_element(),
            }
        };

        components::card(cx)
            .child(header)
            .child(body)
            .into_any_element()
    }
}

/// Build the single metadata line beneath a machine title. Status, OS/architecture
/// and an optional description share one truncation boundary instead of stacking
/// redundant rows; the caller supplies the already-resolved status label.
fn machine_header_metadata(
    status_label: &str,
    family: GuestFamily,
    arch: GuestArch,
    description: &str,
) -> String {
    let mut metadata = format!("{status_label} · {} {}", family.label(), arch.label());
    if !description.trim().is_empty() {
        metadata.push_str(" · ");
        metadata.push_str(description.trim());
    }
    metadata
}

/// Format the current domain session's uptime without inventing a guest-side
/// metric. Ubuntu sessions without a domain timestamp honestly show a dash.
fn uptime_label(machine: &Machine, now: Timestamp) -> String {
    let Some(session) = machine.session() else {
        return "—".to_owned();
    };
    let elapsed = now
        .millis()
        .saturating_sub(session.started_at().millis())
        .max(0);
    let hours = elapsed / 3_600_000;
    let minutes = (elapsed / 60_000) % 60;
    if hours > 0 {
        format!("{hours} 小时 {minutes} 分钟")
    } else {
        format!("{minutes} 分钟")
    }
}

/// 资源卡的状态徽标：文字必须存在，颜色只作辅助。
fn metrics_badge(
    cx: &App,
    foreground: bool,
    paused: bool,
    active: bool,
    reading: Option<&taovm_application::MetricsReading>,
) -> Div {
    use taovm_application::MetricsReading;
    let (color, text) = match reading {
        Some(MetricsReading::Usage { .. }) => {
            let color = if paused {
                cx.theme().warning
            } else {
                cx.theme().success
            };
            let cadence = if foreground {
                "实时 · 1 秒"
            } else {
                "后台 · 5 秒"
            };
            (
                color,
                if paused {
                    "已暂停 · 仍在采样"
                } else {
                    cadence
                },
            )
        }
        Some(MetricsReading::Unavailable { .. }) => (cx.theme().warning, "无读数"),
        // 没有样本时不能把“已关机/无会话”说成“等待采样”。
        None if active => (cx.theme().muted_foreground, "等待采样"),
        None => (cx.theme().muted_foreground, "无数据"),
    };
    h_flex()
        .items_center()
        .gap_1()
        .child(components::status_dot(color))
        .child(
            div()
                .text_size(px(components::TEXT_CONTROL))
                .text_color(cx.theme().muted_foreground)
                .child(text),
        )
}

/// 一列指标：图标 + 标签、主值、说明与一个 22px 的图形。
///
/// 固定图形高度是为了让三列底部对齐；窄窗堆叠时同样保持同一节奏。
fn metric_column(
    cx: &App,
    icon: IconName,
    label: &'static str,
    value: String,
    hint: String,
    chart: AnyElement,
) -> Div {
    v_flex()
        .flex_1()
        .min_w_0()
        .gap_1()
        .child(
            h_flex()
                .items_center()
                .gap_1()
                .child(
                    Icon::new(icon)
                        .size(px(12.))
                        .text_color(cx.theme().muted_foreground),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().muted_foreground)
                        .child(label),
                ),
        )
        .child(
            components::numeric_text(cx)
                .text_lg()
                .font_semibold()
                .text_color(cx.theme().foreground)
                .child(value),
        )
        .child(chart)
        .child(
            div()
                .text_size(px(components::TEXT_CONTROL))
                .text_color(cx.theme().muted_foreground)
                .child(hint),
        )
}

/// 列间分隔线。宽度固定 1px，不参与平均分配。
fn metric_divider(cx: &App) -> Div {
    div().w(px(1.)).flex_shrink_0().bg(cx.theme().border)
}

/// CPU 迷你图。只用真实采样点；没有历史时画一条基线，不画编造的小柱子。
fn cpu_sparkline(cx: &App, history: &[f32], vcpus: u16) -> AnyElement {
    let mut line = h_flex()
        .w_full()
        .h_6()
        .items_end()
        .gap(px(1.))
        .overflow_hidden();
    if history.is_empty() {
        line = line.child(
            div()
                .w_full()
                .h(px(2.))
                .rounded(px(1.))
                .bg(cx.theme().border),
        );
    } else {
        for point in history
            .iter()
            .rev()
            .take(taovm_application::METRICS_HISTORY_LEN)
            .rev()
        {
            let fraction = model::metrics_cpu_fraction(Some(*point), vcpus);
            line = line.child(
                div()
                    .flex_1()
                    .min_w(px(1.))
                    .h(::gpui::rems(0.15 + fraction * 1.1))
                    .rounded_full()
                    .bg(cx.theme().ring.alpha(0.50 + fraction * 0.45)),
            );
        }
    }
    line.into_any_element()
}

/// 内存占比条。没有上限（异常数据）时保持空轨道，不推断容量。
fn memory_meter(cx: &App, fraction: f32) -> AnyElement {
    let fraction = fraction.clamp(0.0, 1.0);
    h_flex()
        .w_full()
        .h(px(22.))
        .items_center()
        .child(
            div()
                .w_full()
                .h(px(4.))
                .rounded(px(2.))
                .bg(cx.theme().muted)
                .child(
                    div()
                        .h_full()
                        .w(::gpui::relative(fraction))
                        .rounded(px(2.))
                        .bg(if fraction >= 0.9 {
                            cx.theme().warning
                        } else {
                            cx.theme().success
                        }),
                ),
        )
        .into_any_element()
}

/// 累计读写构成条。两段都按真实字节比例分配；总数为 0 或计数不可读时只留空轨道。
fn disk_meter(cx: &App, read: Option<u64>, written: Option<u64>) -> AnyElement {
    let read_bytes = read.unwrap_or(0);
    let written_bytes = written.unwrap_or(0);
    let total = read_bytes.saturating_add(written_bytes);
    let read_fraction = if total == 0 {
        0.0
    } else {
        read_bytes as f32 / total as f32
    };
    let mut track = h_flex()
        .w_full()
        .h(px(4.))
        .rounded(px(2.))
        .overflow_hidden()
        .bg(cx.theme().muted);
    if total > 0 {
        track = track
            .child(
                div()
                    .h_full()
                    .w(::gpui::relative(read_fraction))
                    .bg(cx.theme().ring),
            )
            .child(
                div()
                    .h_full()
                    .flex_1()
                    .bg(cx.theme().muted_foreground.alpha(0.65)),
            );
    }
    h_flex()
        .w_full()
        .h(px(22.))
        .items_center()
        .child(track)
        .into_any_element()
}

/// Wall-clock millis for relative labels. The UI's clock is only used for
/// presentation; persisted timestamps remain the domain values. It is shared
/// with the interop page so both pages show the same "now".
pub(super) fn now() -> Timestamp {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default();
    Timestamp::from_millis(millis)
}

#[cfg(test)]
mod tests {
    use super::machine_header_metadata;
    use taovm_domain::{GuestArch, GuestFamily};

    /// The header keeps status and platform on one line and appends only a real
    /// description, rather than recreating the old second metadata row.
    #[test]
    fn machine_header_combines_status_platform_and_optional_description() {
        assert_eq!(
            machine_header_metadata("已关机", GuestFamily::Macos, GuestArch::Aarch64, ""),
            "已关机 · macOS ARM64"
        );
        assert_eq!(
            machine_header_metadata("已关机", GuestFamily::Macos, GuestArch::Aarch64, "开发机",),
            "已关机 · macOS ARM64 · 开发机"
        );
    }
}
