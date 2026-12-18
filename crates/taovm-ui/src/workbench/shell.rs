// @author kongweiguang

//! Window shell rendering: a clean title bar, responsive body and floating toast.
//! State transitions and use-case calls remain in the parent module.

/// 窄窗抽屉宽度。
///
/// 为什么单独成常量：790×600 是验收最小窗口，抽屉要能容纳机器名、状态与
/// 右键菜单入口。抽屉是临时浮层，不再为收起状态保留 58px 图标轨。
pub(super) const NARROW_SIDEBAR_WIDTH: f32 = 236.;

use super::{ToastKind, Workbench};
use crate::{
    PRODUCT_NAME,
    actions::{CycleAppearance, FollowSystem, SwitchToDark, SwitchToLight},
    appearance::{self, AppearancePreference},
    components,
    model::LayoutMetrics,
    shortcuts, titlebar,
};
use ::gpui::{
    AnyElement, Context, InteractiveElement as _, IntoElement, MouseButton, ParentElement as _,
    Styled as _, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, IconName, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    menu::{DropdownMenu as _, PopupMenu, PopupMenuItem},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_application::ControlChannelState;

impl Workbench {
    /// Give the brand a fixed leading position and keep global commands quiet.
    /// Interactive controls stay outside the drag region so Windows hit-testing
    /// routes clicks to the buttons instead of the native caption bar.
    fn render_title_bar(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        metrics: LayoutMetrics,
    ) -> AnyElement {
        let appearance = appearance::current(cx);
        let narrow = metrics.narrow;
        let sidebar_open = if narrow {
            self.narrow_drawer_open
        } else {
            !self.preferences.sidebar_collapsed
        };
        let toggle_icon = if sidebar_open {
            IconName::PanelLeftClose
        } else {
            IconName::PanelLeftOpen
        };
        let toggle_label = if sidebar_open {
            "收起侧栏"
        } else {
            "展开侧栏"
        };
        let new_label = "新建虚拟机";

        let left = h_flex()
            .items_center()
            .gap_2()
            .child(components::themed_brand_mark(px(20.), cx))
            .when(!narrow, |this| {
                this.child(
                    div()
                        .text_size(px(13.))
                        .font_semibold()
                        .text_color(cx.theme().foreground)
                        .child(PRODUCT_NAME),
                )
            })
            .child(
                components::icon_button("toggle-sidebar", toggle_icon, toggle_label, toggle_label)
                    // 自己持有焦点句柄：收起侧栏/关闭抽屉后焦点回到开关，
                    // 否则焦点停在已被隐藏的控件上。
                    .track_focus(&self.sidebar_toggle_focus)
                    .on_click(cx.listener(|this, _, window, cx| this.toggle_sidebar(window, cx))),
            )
            .into_any_element();

        let task_count = self.active_task_count();
        let interrupted_count = self.interrupted_task_count();
        let ai_paused =
            ai_write_paused(&self.control_snapshot.channel, self.control_snapshot.paused);
        let menu_weak = cx.entity().downgrade();
        let mut right = h_flex().items_center().gap_1();

        // Task chrome exists only when there is real work or an interrupted
        // operation. In particular, Interrupted is not terminal in the domain.
        if let Some(label) = task_pill_label(task_count, interrupted_count) {
            let tooltip = if interrupted_count > 0 {
                format!("{task_count} 个未结束任务，其中 {interrupted_count} 项已中断；点击处理")
            } else {
                format!("{task_count} 个进行中的任务；点击查看")
            };
            right = right.child(
                Button::new("titlebar-tasks")
                    .ghost()
                    .compact()
                    .small()
                    .text_size(px(11.5))
                    .label(label)
                    .tooltip(tooltip)
                    .on_click(
                        cx.listener(|this, _, window, cx| this.open_tasks_dialog(window, cx)),
                    ),
            );
        }

        // A paused channel is a user takeover, not an AI takeover. Keep the
        // warning subtle and completely absent during normal operation.
        if ai_paused {
            right = right.child(
                Button::new("titlebar-ai-paused")
                    .ghost()
                    .compact()
                    .small()
                    .text_size(px(11.5))
                    .text_color(cx.theme().warning)
                    .label("AI 写入已暂停")
                    .tooltip(self.control_tooltip())
                    .accessibility_label(self.control_status_label())
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_settings(crate::settings::SettingsSection::Mcp, window, cx)
                    })),
            );
        }

        right = right
            .child(
                components::icon_button(
                    "appearance",
                    appearance_icon(appearance),
                    format!("外观：{}", appearance.label()),
                    "外观",
                )
                .dropdown_menu(move |menu, _, _| {
                    appearance_menu(menu, appearance, menu_weak.clone())
                }),
            )
            .child(
                Button::new("new-machine")
                    .secondary()
                    .outline()
                    .small()
                    .icon(IconName::Plus)
                    .when(narrow, |this| {
                        this.tooltip(new_label).accessibility_label(new_label)
                    })
                    .when(!narrow, |this| this.label(new_label))
                    .on_click(cx.listener(|this, _, window, cx| this.open_wizard(window, cx))),
            );

        titlebar::window_title_bar(
            "workbench-titlebar",
            left,
            Some(right.into_any_element()),
            window,
            cx,
        )
    }

    /// Tooltip for the conditional AI warning pill. The exact reason when the
    /// channel is down remains available to Settings; never claims a client is
    /// connected just because the channel is open.
    pub(super) fn control_tooltip(&self) -> String {
        match &self.control_snapshot.channel {
            ControlChannelState::Unavailable { message, hint } => {
                format!("本地控制通道未启动：{message}（{hint}）")
            }
            ControlChannelState::Running => {
                if self.control_snapshot.paused {
                    "用户已接管（AI 写入已暂停），读取仍可用；点击查看授权与客户端".to_owned()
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

    /// Draw one floating toast above the page. It is not focusable and never
    /// blocks input; there is no permanent status bar underneath it.
    fn render_toast(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let toast = self.toast.as_ref()?;
        let (icon, color) = match toast.kind {
            ToastKind::Success => (IconName::CircleCheck, cx.theme().success),
            ToastKind::Info => (IconName::Info, cx.theme().ring),
        };
        Some(
            div()
                .absolute()
                .bottom(px(16.))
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

    /// Dismiss only the ephemeral narrow drawer. Both pointer buttons use this
    /// path so the backdrop cannot leak a context menu or click to the workspace;
    /// most importantly, this transition never writes `sidebar_collapsed`.
    fn dismiss_narrow_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.narrow_drawer_open = false;
        self.sidebar_restore_list_focus = false;
        self.focus_sidebar_toggle(window, cx);
        cx.notify();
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
            // the hand-off wait never started. Delegating to the single startup entry
            // keeps the defensive render path and guarantees exactly one owner.
            self.start(cx);
        }

        if std::mem::take(&mut self.search_focus_pending) {
            let weak = cx.entity().downgrade();
            window.on_next_frame(move |window, cx| {
                let Some(workbench) = weak.upgrade() else {
                    return;
                };
                workbench.update(cx, |this, cx| {
                    let narrow = window.bounds().size.width < px(900.);
                    if (narrow && !this.narrow_drawer_open)
                        || (!narrow && this.preferences.sidebar_collapsed)
                    {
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
        // Drawer state belongs to one narrow layout only. Resizing to a wide
        // window closes the ephemeral layer without writing preferences.
        if !metrics.narrow {
            self.narrow_drawer_open = false;
        }

        let mut body = h_flex().flex_1().min_h_0().w_full().relative();
        if metrics.narrow {
            // The workspace always gets the full width below 900px. The drawer
            // and backdrop are siblings above it, never a permanent icon rail.
            body = body.child(self.render_workspace(window, cx, metrics));
            if self.narrow_drawer_open {
                // Keep the previous hidden marker until render_sidebar_full
                // consumes it, so the first drawer frame force-reveals selection.
                let drawer_width = px(NARROW_SIDEBAR_WIDTH);
                let drawer = components::occluding_panel("narrow-sidebar-drawer")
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
                    .id("narrow-sidebar-backdrop")
                    .absolute()
                    // Start at the drawer's right edge, never underneath it at
                    // the old 58px rail offset: no hitbox may bleed into the drawer.
                    .left(drawer_width)
                    .top_0()
                    .right_0()
                    .bottom_0()
                    .bg(cx.theme().overlay)
                    .occlude()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            cx.stop_propagation();
                            this.dismiss_narrow_drawer(window, cx);
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(|this, _, window, cx| {
                            cx.stop_propagation();
                            this.dismiss_narrow_drawer(window, cx);
                        }),
                    );
                // Drawer is last and occluding, so clicks inside it cannot reach
                // either the backdrop or the workspace underneath.
                body = body.child(backdrop).child(drawer);
            } else {
                self.sidebar_full_hidden = true;
            }
        } else {
            if self.preferences.sidebar_collapsed {
                // Zero chrome: no 58px rail and no resizer are rendered.
                self.sidebar_full_hidden = true;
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
            .key_context(shortcuts::CONTEXT_WORKBENCH)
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
            .child(self.render_title_bar(window, cx, metrics))
            .when_some(guest_drop_panel, |this, panel| this.child(panel))
            .child(body)
            .when_some(toast, |this, toast| this.child(toast))
    }
}

/// Conditional task chrome: zero active work means no pill at all. Interrupted
/// work gets the recovery-oriented label instead of looking like ordinary progress.
fn task_pill_label(active: usize, interrupted: usize) -> Option<String> {
    if active == 0 {
        None
    } else if interrupted > 0 {
        Some(format!("{interrupted} 项待处理"))
    } else {
        Some(format!("{active} 个任务"))
    }
}

/// Only a running channel paused by the user owns the AI warning pill.
fn ai_write_paused(channel: &ControlChannelState, paused: bool) -> bool {
    matches!(channel, ControlChannelState::Running) && paused
}

/// Map the preference to a stable icon.
fn appearance_icon(preference: AppearancePreference) -> IconName {
    match preference {
        AppearancePreference::System => IconName::Palette,
        AppearancePreference::Light => IconName::Sun,
        AppearancePreference::Dark => IconName::Moon,
    }
}

/// Shared dropdown content for the title bar. Diagnostics remains reachable
/// here until Wave 2C embeds the full storage surface in Settings.
/// Items dispatch global actions, so the menu keeps working after it takes focus.
fn appearance_menu(
    menu: PopupMenu,
    current: AppearancePreference,
    weak: ::gpui::WeakEntity<Workbench>,
) -> PopupMenu {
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
    .separator()
    .item(
        PopupMenuItem::new("存储诊断").on_click(move |_, window, cx| {
            let _ = weak.update(cx, |this, cx| this.open_diagnostics(window, cx));
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::{ai_write_paused, task_pill_label};
    use taovm_application::ControlChannelState;

    /// Idle shells have zero task/AI chrome; interrupted work remains visible.
    #[test]
    fn conditional_pills_are_absent_unless_their_state_is_active() {
        assert_eq!(task_pill_label(0, 0), None);
        assert_eq!(task_pill_label(2, 0).as_deref(), Some("2 个任务"));
        assert_eq!(task_pill_label(2, 1).as_deref(), Some("1 项待处理"));
        assert!(ai_write_paused(&ControlChannelState::Running, true));
        assert!(!ai_write_paused(&ControlChannelState::Running, false));
        assert!(!ai_write_paused(
            &ControlChannelState::Unavailable {
                message: "offline".to_owned(),
                hint: "restart".to_owned(),
            },
            true,
        ));
    }
}
