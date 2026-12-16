// @author kongweiguang

//! Window shell rendering: title bar, body layout, status bar and toast.
//! State transitions and use-case calls remain in the parent module.

/// 窄窗抽屉宽度。
///
/// 为什么单独成常量：790×600 是验收最小窗口，此时侧栏变成图标轨 + 抽屉；
/// 抽屉要能容纳机器名、状态与右键菜单入口。把它固定下来并做下限断言，避免
/// 后续改布局时把可操作宽度压到不可读。
pub(super) const NARROW_SIDEBAR_WIDTH: f32 = 236.;

use super::{ToastKind, Workbench, WorkspacePage};
use crate::{
    PRODUCT_NAME,
    actions::{CycleAppearance, FollowSystem, SwitchToDark, SwitchToLight},
    appearance::{self, AppearancePreference},
    components,
    model::LayoutMetrics,
    shortcuts,
};
use ::gpui::{
    AnyElement, Context, IntoElement, MouseButton, ParentElement as _, Styled as _, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, IconName, Sizable as _, StyledExt as _, TitleBar,
    button::{Button, ButtonVariants as _},
    h_flex,
    menu::{DropdownMenu as _, PopupMenu},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_application::ControlChannelState;

impl Workbench {
    /// Give the brand a fixed leading position and keep global commands quiet.
    fn render_title_bar(&self, cx: &mut Context<Self>, metrics: LayoutMetrics) -> impl IntoElement {
        let appearance = appearance::current(cx);
        let toggle_icon = if self.preferences.sidebar_collapsed {
            IconName::PanelLeftOpen
        } else {
            IconName::PanelLeftClose
        };
        let toggle_label = if self.preferences.sidebar_collapsed {
            "展开侧栏"
        } else {
            "收起侧栏"
        };
        let new_label = "新建虚拟机";

        TitleBar::new().child(
            h_flex()
                .w_full()
                .h_full()
                .items_center()
                .justify_between()
                .gap_3()
                .pr_2()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(components::themed_brand_mark(px(23.), cx))
                        .when(!metrics.narrow, |this| {
                            this.child(
                                div()
                                    .text_size(px(13.))
                                    .font_semibold()
                                    .text_color(cx.theme().foreground)
                                    .child(PRODUCT_NAME),
                            )
                        })
                        .child(
                            components::icon_button(
                                "toggle-sidebar",
                                toggle_icon,
                                toggle_label,
                                toggle_label,
                            )
                            // 自己持有焦点句柄：收起侧栏/关闭抽屉后焦点回到开关，
                            // 否则焦点停在已被隐藏的控件上。
                            .track_focus(&self.sidebar_toggle_focus)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.toggle_sidebar(window, cx)),
                            ),
                        )
                        .when(!metrics.tight, |this| {
                            this.child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(self.page.label()),
                            )
                        }),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_1()
                        .child(
                            components::icon_button(
                                "appearance",
                                appearance_icon(appearance),
                                format!("外观：{}", appearance.label()),
                                "外观",
                            )
                            .dropdown_menu(move |menu, _, _| appearance_menu(menu, appearance)),
                        )
                        .child(
                            Button::new("new-machine")
                                .secondary()
                                .outline()
                                .small()
                                .icon(IconName::Plus)
                                .when(metrics.narrow, |this| {
                                    this.tooltip(new_label).accessibility_label(new_label)
                                })
                                .when(!metrics.narrow, |this| this.label(new_label))
                                .on_click(
                                    cx.listener(|this, _, window, cx| this.open_wizard(window, cx)),
                                ),
                        ),
                ),
        )
    }

    /// Status-bar tooltip: the exact reason when the channel is down, and the
    /// authorization state otherwise. Never says a client is connected just
    /// because the channel is open.
    pub(super) fn control_tooltip(&self) -> String {
        match &self.control_snapshot.channel {
            ControlChannelState::Unavailable { message, hint } => {
                format!("本地控制通道未启动：{message}（{hint}）")
            }
            ControlChannelState::Running => {
                if self.control_snapshot.paused {
                    "用户已接管：AI 写入暂停，读取仍可用；点击查看授权与客户端".to_owned()
                } else if self.control_snapshot.enabled {
                    format!(
                        "控制通道已启用，已配对 {} 个客户端；点击管理授权",
                        self.control_snapshot.paired_clients
                    )
                } else {
                    "AI 控制入口默认关闭；点击在设置中启用并逐个配对客户端".to_owned()
                }
            }
        }
    }

    /// Status bar: real counts only. The control entry is reported by its actual
    /// state and stays clickable so the reason for a stopped channel is reachable.
    fn render_status_bar(
        &self,
        cx: &mut Context<Self>,
        metrics: LayoutMetrics,
    ) -> impl IntoElement {
        let running_tasks = self.active_task_count();
        let running_machines = self.running_count();
        let diagnostics = self.startup_notices.len()
            + self.load_issues.len()
            + usize::from(self.pref_error.is_some());
        let control_ink = match self.control_snapshot.channel {
            ControlChannelState::Unavailable { .. } => cx.theme().muted_foreground,
            ControlChannelState::Running if self.control_snapshot.paused => cx.theme().warning,
            ControlChannelState::Running if self.control_snapshot.enabled => cx.theme().ring,
            ControlChannelState::Running => cx.theme().muted_foreground,
        };
        let running_ink = if running_machines > 0 {
            cx.theme().success
        } else {
            cx.theme().muted_foreground
        };
        let control_label = self.control_status_label();

        h_flex()
            .h(px(if metrics.very_compact_height {
                26.
            } else {
                28.
            }))
            .w_full()
            .flex_shrink_0()
            .items_center()
            .justify_between()
            .px_3()
            .gap_3()
            .bg(cx.theme().status_bar)
            .border_t_1()
            .border_color(cx.theme().status_bar_border)
            .child(
                h_flex()
                    .min_w_0()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("本机 · {}", self.host.label())),
                    )
                    .child(
                        div()
                            .w(px(1.))
                            .h_3()
                            .flex_shrink_0()
                            .bg(cx.theme().status_bar_border),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_1()
                            .flex_shrink_0()
                            .child(components::status_dot(running_ink))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("{running_machines} 台运行中")),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_1()
                    .child(
                        Button::new("status-mcp")
                            .ghost()
                            .compact()
                            .small()
                            .accessibility_label(control_label)
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1()
                                    .child(components::status_dot(control_ink))
                                    .child(div().text_size(px(11.5)).child(control_label)),
                            )
                            .tooltip(self.control_tooltip())
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_settings(
                                    crate::settings::SettingsSection::Mcp,
                                    window,
                                    cx,
                                )
                            })),
                    )
                    .child(
                        Button::new("status-tasks")
                            .ghost()
                            .small()
                            .compact()
                            .text_size(px(11.5))
                            .label(if running_tasks == 0 {
                                "无运行任务".to_owned()
                            } else {
                                format!("{running_tasks} 个任务")
                            })
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.set_page(WorkspacePage::Tasks, cx)
                            })),
                    )
                    .child(
                        Button::new("status-diagnostics")
                            .ghost()
                            .small()
                            .compact()
                            .text_size(px(11.5))
                            .icon(IconName::CircleAlert)
                            .when(diagnostics > 0, |this| {
                                this.label(format!("诊断 {diagnostics}"))
                            })
                            .when(diagnostics == 0, |this| this.label("诊断"))
                            .tooltip("打开存储与恢复诊断")
                            .on_click(
                                cx.listener(|this, _, window, cx| {
                                    this.open_diagnostics(window, cx)
                                }),
                            ),
                    ),
            )
    }

    /// Draw one toast above the page. It is not focusable and never blocks input.
    fn render_toast(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let toast = self.toast.as_ref()?;
        let (icon, color) = match toast.kind {
            ToastKind::Success => (IconName::CircleCheck, cx.theme().success),
            ToastKind::Info => (IconName::Info, cx.theme().ring),
        };
        Some(
            div()
                .absolute()
                .bottom(px(40.))
                .right(px(16.))
                .w(px(340.))
                .p_3()
                .rounded(px(10.))
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().popover)
                .shadow_md()
                .child(
                    h_flex()
                        .items_start()
                        .gap_2()
                        .child(
                            gpui_kit::component::Icon::new(icon)
                                .size(px(15.))
                                .text_color(color),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .text_size(px(12.))
                                .line_height(px(18.))
                                .text_color(cx.theme().foreground)
                                .child(toast.message.clone()),
                        ),
                )
                .into_any_element(),
        )
    }

    /// Full-window composition. The root is the only element with `size_full`;
    /// the workspace scroll container is inside, so the window itself never
    /// scrolls horizontally or vertically.
    pub(super) fn render_shell(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        if !self.started {
            // Why a full startup and not just the first list load: `render_shell` runs
            // inside the window-creation frame, i.e. **before** the desktop entry gets
            // the window back and calls `start`. Setting `started` here without
            // running the rest made `start()` a no-op later, so the control poll and
            // the hand-off wait never started: a second-launch request was queued and
            // acknowledged while the banner never appeared and the window never
            // changed a pixel (native probe 2026-12-14). Delegating to the single
            // startup entry keeps the defensive render path and guarantees exactly one
            // owner of the whole sequence.
            self.start(cx);
        }

        if std::mem::take(&mut self.search_focus_pending) {
            let weak = cx.entity().downgrade();
            window.on_next_frame(move |window, cx| {
                let Some(workbench) = weak.upgrade() else {
                    return;
                };
                workbench.update(cx, |this, cx| {
                    if this.preferences.sidebar_collapsed {
                        return;
                    }
                    let search_handle = this.search.read(cx).focus_handle(cx).clone();
                    if search_handle.is_rendered(window) {
                        window.focus(&search_handle, cx);
                    }
                });
            });
        }

        if std::mem::take(&mut self.focus_list_pending) {
            let weak = cx.entity().downgrade();
            window.on_next_frame(move |window, cx| {
                let Some(workbench) = weak.upgrade() else {
                    return;
                };
                workbench.update(cx, |this, cx| {
                    if this.list_focus.is_rendered(window) && this.rename.is_none() {
                        window.focus(&this.list_focus, cx);
                    }
                });
            });
        }

        // 拖拽结束（放下或取消）后不能再残留插入线或边缘滚动：事件不会为
        // “拖到窗口外松手”送 drop，所以每帧按实际拖拽状态清理一次，无需额外通知。
        if !cx.has_active_drag() {
            self.sidebar_drop = None;
            self.stop_edge_autoscroll();
        }

        let metrics = LayoutMetrics::for_size(window.bounds().size);

        // 侧栏与详情页共用安装状态来决定当前阶段的入口。请求在后台执行。
        if let Some(machine) = self.selected_machine() {
            self.ensure_installation_status(&machine, cx);
        }

        let mut body = h_flex().flex_1().min_h_0().w_full().relative();
        if metrics.narrow {
            body = body.child(self.render_sidebar_rail(cx, metrics));
            body = body.child(self.render_workspace(window, cx, metrics));
            if !self.preferences.sidebar_collapsed {
                let drawer_width = px(NARROW_SIDEBAR_WIDTH);
                let drawer = div()
                    .absolute()
                    .left_0()
                    .top_0()
                    .bottom_0()
                    .w(drawer_width)
                    .bg(cx.theme().sidebar)
                    .border_r_1()
                    .border_color(cx.theme().border)
                    .shadow_lg()
                    .child(self.render_sidebar_full(cx, metrics, drawer_width));
                let backdrop = div()
                    .absolute()
                    .left(px(58.))
                    .top_0()
                    .right_0()
                    .bottom_0()
                    .bg(cx.theme().overlay)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.preferences.sidebar_collapsed = true;
                            this.sidebar_restore_list_focus = false;
                            this.focus_sidebar_toggle(window, cx);
                            this.persist_preferences(cx);
                            cx.notify();
                        }),
                    );
                body = body.child(backdrop).child(drawer);
            }
        } else {
            if self.preferences.sidebar_collapsed {
                body = body.child(self.render_sidebar_rail(cx, metrics));
            } else {
                let width = px(self.preferences.sidebar_width);
                body = body.child(self.render_sidebar_full(cx, metrics, width));
                body = body.child(self.render_sidebar_resizer(cx));
            }
            body = body.child(self.render_workspace(window, cx, metrics));
        }

        let toast = self.render_toast(cx);
        let guest_drop_panel =
            crate::workbench::drop::render_guest_drop_panel(&self.guest_drop, cx);
        v_flex()
            .id("taovm-workbench")
            .relative()
            .size_full()
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(Self::on_toggle_sidebar))
            .on_action(cx.listener(Self::on_focus_search))
            .on_action(cx.listener(Self::on_new_machine))
            .on_action(cx.listener(Self::on_rename_selected))
            .on_action(cx.listener(Self::on_show_about))
            .on_action(cx.listener(Self::on_close_overlay))
            .on_drop(
                cx.listener(|this, paths: &::gpui::ExternalPaths, _window, cx| {
                    this.on_guest_drop(paths, cx)
                }),
            )
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_title_bar(cx, metrics))
            .when_some(guest_drop_panel, |this, panel| this.child(panel))
            .child(body)
            .child(self.render_status_bar(cx, metrics))
            .when_some(toast, |this, toast| this.child(toast))
    }
}

/// Map the preference to a stable icon.
fn appearance_icon(preference: AppearancePreference) -> IconName {
    match preference {
        AppearancePreference::System => IconName::Palette,
        AppearancePreference::Light => IconName::Sun,
        AppearancePreference::Dark => IconName::Moon,
    }
}

/// Shared dropdown content for the title bar.
///
/// Items dispatch global actions, so the menu keeps working after it takes focus.
/// The cycle hint is shown here once and nowhere else in the interface.
fn appearance_menu(menu: PopupMenu, current: AppearancePreference) -> PopupMenu {
    menu.menu_with_check(
        AppearancePreference::System.label(),
        current == AppearancePreference::System,
        Box::new(FollowSystem),
    )
    .menu_with_check(
        AppearancePreference::Light.label(),
        current == AppearancePreference::Light,
        Box::new(SwitchToLight),
    )
    .menu_with_check(
        AppearancePreference::Dark.label(),
        current == AppearancePreference::Dark,
        Box::new(SwitchToDark),
    )
    .separator()
    .menu(
        format!("切换外观（{}）", shortcuts::CYCLE_APPEARANCE_LABEL),
        Box::new(CycleAppearance),
    )
}
