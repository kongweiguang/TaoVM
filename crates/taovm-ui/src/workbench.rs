// @author kongweiguang

//! The native workbench shell: title bar, collapsible sidebar, empty state and
//! status bar. P03 intentionally stops at real shell interactions; it does not
//! fabricate machines, launch states or P05 pages.

use crate::{
    PRODUCT_NAME,
    actions::{
        CloseOverlay, CycleAppearance, FocusSearch, FollowSystem, ShowAbout, SwitchToDark,
        SwitchToLight, ToggleSidebar,
    },
    appearance::{self, AppearancePreference},
    shortcuts,
};
use gpui_kit::component::{
    ActiveTheme as _, IconName, Sizable as _, StyledExt as _, TitleBar, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    menu::{DropdownMenu as _, PopupMenu},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

/// Width from the interaction plan. The sidebar is fixed in P03; resizing is
/// part of the full P05 workbench and is deliberately not faked here.
const SIDEBAR_WIDTH: Pixels = px(240.);

/// Layout thresholds for the two axes that actually squeeze the shell.
///
/// Width below 860 keeps the 240px sidebar but reduces outer padding; height
/// below 560 shrinks the empty-state illustration and hides its hint so the
/// primary buttons stay reachable at the 560x360 minimum window size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellMetrics {
    pub compact_width: bool,
    pub compact_height: bool,
}

impl ShellMetrics {
    /// Derive both flags from the logical viewport size.
    ///
    /// Logical pixels are the same unit GPUI uses for window bounds, so the
    /// thresholds remain stable across 100%-200% DPI instead of shrinking with
    /// the physical framebuffer.
    pub fn for_size(size: Size<Pixels>) -> Self {
        Self {
            compact_width: size.width < px(860.),
            compact_height: size.height < px(560.),
        }
    }
}

/// The single workbench view of the only native window.
///
/// Subscriptions are stored on the view so they are released with the window.
/// The appearance preference itself lives in a GPUI global, not here, because
/// menu actions can run while the popup owns focus.
pub struct Workbench {
    focus_handle: FocusHandle,
    search: Entity<InputState>,
    sidebar_collapsed: bool,
    search_focus_pending: bool,
    _subscriptions: Vec<Subscription>,
    _appearance_subscription: Subscription,
}

impl Workbench {
    /// Construct the view, seed the theme from the real window, and retain the
    /// subscriptions that keep search filtering and system appearance live.
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        // `gpui_kit::init` installs a light theme before any window exists. The
        // first window is the first reliable source of the host appearance.
        appearance::sync_system_appearance(window.appearance(), cx);

        let focus_handle = cx.focus_handle();
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("搜索虚拟机"));

        let subscriptions = vec![cx.subscribe_in(
            &search,
            window,
            |_this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        )];

        // Appearance changes are window events, but the filter above is a view
        // subscription. Keeping both on the view makes their lifetime obvious.
        let weak = cx.entity().downgrade();
        let appearance_subscription = window.observe_window_appearance(move |window, cx| {
            if let Some(workbench) = weak.upgrade() {
                workbench.update(cx, |_this, cx| {
                    appearance::sync_system_appearance(window.appearance(), cx);
                });
            }
        });

        // Focusing synchronously in `new` can precede the view being mounted.
        // Defer one effect cycle so the initial keyboard target exists before
        // Tab or a global shortcut is handled.
        let initial_focus = focus_handle.clone();
        window.defer(cx, move |window, cx| {
            window.focus(&initial_focus, cx);
        });

        Self {
            focus_handle,
            search,
            sidebar_collapsed: false,
            search_focus_pending: false,
            _subscriptions: subscriptions,
            _appearance_subscription: appearance_subscription,
        }
    }

    /// Bindings are registered by the desktop entry before opening the window.
    ///
    /// GPUI Kit's Input context binds Ctrl/Cmd+F to its own text search and
    /// Escape to its input-specific handler. A global binding loses to that
    /// deeper context. The later Input-context duplicates are therefore part of
    /// the behavior, not decoration: they keep TaoVM's search focus and unified
    /// Esc handling authoritative while the search field is focused.
    pub fn key_bindings() -> Vec<KeyBinding> {
        let input_context = Some(shortcuts::INPUT_CONTEXT);
        vec![
            KeyBinding::new(shortcuts::TOGGLE_SIDEBAR, ToggleSidebar, None),
            KeyBinding::new(shortcuts::FOCUS_SEARCH, FocusSearch, None),
            KeyBinding::new(shortcuts::CYCLE_APPEARANCE, CycleAppearance, None),
            KeyBinding::new("f1", ShowAbout, None),
            KeyBinding::new("escape", CloseOverlay, None),
            KeyBinding::new(shortcuts::FOCUS_SEARCH, FocusSearch, input_context),
            KeyBinding::new("escape", CloseOverlay, input_context),
        ]
    }

    /// Toggle the sidebar from a button or the global keyboard action.
    ///
    /// Hiding a focused sidebar control without moving focus would leave the
    /// keyboard target on an element that is no longer rendered. Returning to
    /// the root keeps shortcuts and Esc reliable in the collapsed layout.
    fn toggle_sidebar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.sidebar_collapsed = !self.sidebar_collapsed;
        if self.sidebar_collapsed {
            // A later explicit collapse wins over a search-focus request that
            // has not reached its rendered frame yet.
            self.search_focus_pending = false;
        }
        window.focus(&self.focus_handle, cx);
        cx.notify();
    }

    /// Focus the search field without moving the caret or clearing text.
    ///
    /// When the sidebar is collapsed the input has no rendered focusable node,
    /// so focusing its handle immediately would leave focus nowhere and could
    /// swallow the next keystrokes. Expand first, keep focus on the valid root
    /// for this frame, and let `render` schedule the real focus on the next
    /// frame after the input exists.
    fn focus_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let search_handle = self.search.read(cx).focus_handle(cx).clone();
        let search_rendered = search_handle.is_rendered(window);
        if search_rendered && search_handle.is_focused(window) {
            return;
        }

        if should_defer_search_focus(
            self.sidebar_collapsed,
            self.search_focus_pending,
            search_rendered,
        ) {
            // The input is not in the current frame yet. Keep a valid root
            // target so keystrokes are not lost while the next frame mounts it.
            request_search_focus(&mut self.sidebar_collapsed, &mut self.search_focus_pending);
            window.focus(&self.focus_handle, cx);
            cx.notify();
        } else {
            // Expanded sidebar: the input is mounted, so focus it immediately
            // instead of making the user wait for another frame.
            window.focus(&search_handle, cx);
            cx.notify();
        }
    }

    /// Clear the filter and return focus to the workbench root.
    ///
    /// This is a real filter reset, not a visual-only hint: the empty state
    /// switches back to its "no machines yet" copy on the next render.
    fn clear_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search
            .update(cx, |state, cx| state.set_value("", window, cx));
        window.focus(&self.focus_handle, cx);
        cx.notify();
    }

    /// Esc clears the search from any focus position and returns focus to the
    /// workbench root. Dialogs and menus own their own Esc bindings, so this
    /// handler must not blur focus while an overlay is open. The Input-context
    /// binding above makes this the single cleanup path for the search field
    /// instead of GPUI Kit's input-only Escape handler.
    fn close_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let search_handle = self.search.read(cx).focus_handle(cx).clone();
        let has_text = !self.search.read(cx).value().is_empty();
        if search_handle.is_focused(window) || has_text {
            self.search
                .update(cx, |state, cx| state.set_value("", window, cx));
            window.focus(&self.focus_handle, cx);
            cx.notify();
        }
    }

    /// Explain the missing creation flow instead of opening an empty wizard or
    /// creating a fake machine. The dialog is intentionally short and sized to
    /// the current window so it cannot be clipped on the minimum layout.
    fn open_new_machine_info(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let width = dialog_width(window.bounds().size.width, 440.);
        window.open_dialog(cx, move |dialog, _window, cx| {
            dialog.title("新建虚拟机").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "当前版本还不支持创建虚拟机。创建功能开放后，\
                                 可在这里选择系统、镜像和硬件配置。",
                            ),
                    )
                    .child(
                        h_flex().justify_end().child(
                            Button::new("new-machine-ack")
                                .primary()
                                .label("知道了")
                                .on_click(|_, window, cx| window.close_dialog(cx)),
                        ),
                    ),
            )
        });
    }

    /// About panel doubles as the in-app keyboard reference. Its width follows
    /// the window and its body scrolls independently, so the fixed content
    /// cannot cover the close action on a 560x360 window.
    fn open_about(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let width = dialog_width(window.bounds().size.width, 470.);
        let content_max_height = about_scroll_height(window.bounds().size.height);

        window.open_dialog(cx, move |dialog, _window, cx| {
            dialog
                .title(format!("关于 {PRODUCT_NAME}"))
                .width(width)
                .child(
                    v_flex()
                        .gap_3()
                        .w_full()
                        .child(
                            div()
                                .id("about-scroll")
                                .max_h(content_max_height)
                                .overflow_y_scroll()
                                .child(about_content(cx)),
                        )
                        .child(
                            h_flex().justify_end().child(
                                Button::new("about-close")
                                    .primary()
                                    .label("关闭")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            ),
                        ),
                )
        });
    }

    /// Action adapter for Ctrl/Cmd+B; the title bar button uses the same state
    /// transition so both paths cannot drift.
    fn on_toggle_sidebar(
        &mut self,
        _: &ToggleSidebar,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_sidebar(window, cx);
    }

    /// Action adapter for Ctrl/Cmd+F; focusing is kept in one method so the
    /// sidebar input and the global shortcut share the same handle lookup.
    fn on_focus_search(&mut self, _: &FocusSearch, window: &mut Window, cx: &mut Context<Self>) {
        self.focus_search(window, cx);
    }

    /// Escape is deliberately narrow: overlays own their own dismissal, and
    /// this handler only resets the search field when it is the focused target.
    fn on_close_overlay(&mut self, _: &CloseOverlay, window: &mut Window, cx: &mut Context<Self>) {
        self.close_overlay(window, cx);
    }

    /// F1 opens the same about panel as the sidebar row, including the
    /// keyboard reference needed for a background acceptance run.
    fn on_show_about(&mut self, _: &ShowAbout, window: &mut Window, cx: &mut Context<Self>) {
        self.open_about(window, cx);
    }

    /// Build the custom title bar. `TitleBar` owns dragging, double-click and
    /// window controls; our content lives in its flexible middle row, so the
    /// window buttons are never covered.
    fn render_title_bar(
        &self,
        cx: &mut Context<Self>,
        appearance: AppearancePreference,
        metrics: ShellMetrics,
    ) -> impl IntoElement {
        let compact = metrics.compact_width;
        let toggle_icon = if self.sidebar_collapsed {
            IconName::PanelLeftOpen
        } else {
            IconName::PanelLeftClose
        };
        let toggle_tip = if self.sidebar_collapsed {
            format!("展开侧栏 ({})", shortcuts::TOGGLE_SIDEBAR_LABEL)
        } else {
            format!("收起侧栏 ({})", shortcuts::TOGGLE_SIDEBAR_LABEL)
        };
        let toggle_label = if self.sidebar_collapsed {
            "展开侧栏"
        } else {
            "收起侧栏"
        };
        let appearance_tip = format!("外观（{}）", shortcuts::CYCLE_APPEARANCE_LABEL);
        let primary = cx.theme().primary;
        let primary_foreground = cx.theme().primary_foreground;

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
                        .child(
                            Button::new("toggle-sidebar")
                                .ghost()
                                .small()
                                .icon(toggle_icon)
                                .accessibility_label(toggle_label)
                                .tooltip(toggle_tip)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.toggle_sidebar(window, cx)
                                })),
                        )
                        .child(brand_mark(px(22.), primary, primary_foreground))
                        .when(!compact, |this| {
                            this.child(div().text_sm().font_semibold().child(PRODUCT_NAME))
                        }),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_1()
                        .child(
                            Button::new("appearance")
                                .ghost()
                                .small()
                                .icon(appearance_icon(appearance))
                                .accessibility_label(format!("外观：{}", appearance.label()))
                                .tooltip(appearance_tip)
                                .dropdown_menu(move |menu, _, _| appearance_menu(menu, appearance)),
                        )
                        .child(if compact {
                            Button::new("new-machine")
                                .primary()
                                .small()
                                .icon(IconName::Plus)
                                .tooltip("新建虚拟机")
                                .accessibility_label("新建虚拟机")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_new_machine_info(window, cx)
                                }))
                        } else {
                            Button::new("new-machine")
                                .primary()
                                .small()
                                .icon(IconName::Plus)
                                .label("新建虚拟机")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_new_machine_info(window, cx)
                                }))
                        }),
                ),
        )
    }

    /// Sidebar content: real search, honest zero count, and only actions that
    /// work in P03. Library/tasks/settings pages belong to P05/P07.
    fn render_sidebar(
        &self,
        cx: &mut Context<Self>,
        appearance: AppearancePreference,
    ) -> impl IntoElement {
        let muted_foreground = cx.theme().muted_foreground;
        let sidebar_background = cx.theme().sidebar;
        let sidebar_border = cx.theme().sidebar_border;
        let appearance_label = format!("外观 · {}", appearance.label());

        v_flex()
            .w(SIDEBAR_WIDTH)
            .h_full()
            .flex_shrink_0()
            .bg(sidebar_background)
            .border_r_1()
            .border_color(sidebar_border)
            .child(
                v_flex()
                    .w_full()
                    .p_3()
                    .gap_3()
                    .child(Input::new(&self.search).small().w_full())
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .pt_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_semibold()
                                    .text_color(muted_foreground)
                                    .child("我的虚拟机"),
                            )
                            .child(div().text_xs().text_color(muted_foreground).child("0")),
                    ),
            )
            .child(div().flex_1())
            .child(
                v_flex()
                    .w_full()
                    .p_2()
                    .gap_1()
                    .border_t_1()
                    .border_color(sidebar_border)
                    .child(
                        Button::new("appearance-sidebar")
                            .ghost()
                            .small()
                            .w_full()
                            .justify_start()
                            .icon(appearance_icon(appearance))
                            .label(appearance_label)
                            .dropdown_menu(move |menu, _, _| appearance_menu(menu, appearance)),
                    )
                    .child(
                        Button::new("about-sidebar")
                            .ghost()
                            .small()
                            .w_full()
                            .justify_start()
                            .icon(IconName::Info)
                            .label(format!("关于 {PRODUCT_NAME}"))
                            .on_click(
                                cx.listener(|this, _, window, cx| this.open_about(window, cx)),
                            ),
                    ),
            )
    }

    /// Main content: one empty state. The sidebar already owns the list title
    /// and zero count, so repeating a page heading here would read as a broken
    /// dashboard rather than an intentional empty state.
    fn render_main(
        &self,
        cx: &mut Context<Self>,
        has_query: bool,
        metrics: ShellMetrics,
    ) -> impl IntoElement {
        let horizontal_padding = if metrics.compact_width {
            px(5.)
        } else {
            px(8.)
        };
        let vertical_padding = if metrics.compact_height {
            px(4.)
        } else {
            px(8.)
        };

        h_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .items_center()
            .justify_center()
            .px(horizontal_padding)
            .py(vertical_padding)
            .child(self.render_empty_state(cx, has_query, metrics))
    }

    /// The empty state has exactly one primary action. The search term is not
    /// echoed into the body: an unbounded string could force the centered block
    /// wider than the window or the 560px minimum layout.
    fn render_empty_state(
        &self,
        cx: &mut Context<Self>,
        has_query: bool,
        metrics: ShellMetrics,
    ) -> impl IntoElement {
        let muted = cx.theme().muted;
        let muted_foreground = cx.theme().muted_foreground;
        let border = cx.theme().border;
        let tile = if metrics.compact_height {
            px(64.)
        } else {
            px(96.)
        };
        let gap = if metrics.compact_height {
            px(2.)
        } else {
            px(4.)
        };

        let title = if has_query {
            "没有匹配的虚拟机"
        } else {
            "还没有虚拟机"
        };
        let body = if has_query {
            "清除搜索词后再试。"
        } else {
            "创建后，这里会显示虚拟机的状态和桌面。"
        };

        v_flex()
            .max_w(px(420.))
            .items_center()
            .gap(gap)
            .text_center()
            .child(empty_window_tile(tile, muted, border, muted_foreground))
            .child(
                v_flex()
                    .items_center()
                    .gap_2()
                    .child(div().text_lg().font_semibold().child(title))
                    .child(div().text_sm().text_color(muted_foreground).child(body)),
            )
            .child(if has_query {
                Button::new("clear-search")
                    .primary()
                    .label("清除搜索")
                    .on_click(cx.listener(|this, _, window, cx| this.clear_search(window, cx)))
            } else {
                Button::new("empty-new-machine")
                    .primary()
                    .icon(IconName::Plus)
                    .label("新建虚拟机")
                    .on_click(
                        cx.listener(|this, _, window, cx| this.open_new_machine_info(window, cx)),
                    )
            })
            .child(
                div()
                    .text_xs()
                    .text_color(muted_foreground)
                    .when(!metrics.compact_height, |this| {
                        this.child("按 F1 查看快捷键")
                    }),
            )
    }

    /// Status bar reports only the facts this shell knows: host and running
    /// machine count. Development-phase and integration states belong in the
    /// README/diagnostics, not in user-facing chrome.
    fn render_status_bar(&self, cx: &App) -> impl IntoElement {
        let muted_foreground = cx.theme().muted_foreground;

        h_flex()
            .h(px(28.))
            .w_full()
            .flex_shrink_0()
            .items_center()
            .px_3()
            .bg(cx.theme().title_bar)
            .border_t_1()
            .border_color(cx.theme().title_bar_border)
            .child(
                h_flex()
                    .gap_4()
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted_foreground)
                            .child(format!("本机 · {}", host_label())),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted_foreground)
                            .child("0 台运行中"),
                    ),
            )
    }
}

/// The root focus handle is also the Esc fallback target, so returning
/// here after a search must be possible even though the field owns focus.
impl Focusable for Workbench {
    /// Hand back the root handle so GPUI's focus restoration and the Esc
    /// fallback can always return to the shell after a transient field.
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for Workbench {
    /// Render the shell in one pass. The sidebar is omitted rather than given
    /// zero width when collapsed, so its border and controls cannot leak into
    /// the layout or keyboard traversal.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // The sidebar is part of this frame, so the input's focus handle is
        // registered by the time the post-frame callback runs. This is the
        // reliable half of the collapsed-sidebar Ctrl+F path.
        if std::mem::take(&mut self.search_focus_pending) {
            self.sidebar_collapsed = false;
            let weak = cx.entity().downgrade();
            window.on_next_frame(move |window, cx| {
                let Some(workbench) = weak.upgrade() else {
                    return;
                };
                workbench.update(cx, |this, cx| {
                    // A collapse before the callback must win over the stale
                    // focus request; never focus a handle that is no longer
                    // rendered.
                    if this.sidebar_collapsed {
                        return;
                    }
                    let search_handle = this.search.read(cx).focus_handle(cx).clone();
                    if search_handle.is_rendered(window) {
                        window.focus(&search_handle, cx);
                    }
                });
            });
        }

        let appearance = appearance::current(cx);
        let has_query = !self.search.read(cx).value().trim().is_empty();
        let background = cx.theme().background;
        let foreground = cx.theme().foreground;
        let collapsed = self.sidebar_collapsed;
        let metrics = ShellMetrics::for_size(window.bounds().size);

        let mut body = h_flex().flex_1().min_h_0().w_full();
        if !collapsed {
            body = body.child(self.render_sidebar(cx, appearance));
        }
        body = body.child(self.render_main(cx, has_query, metrics));

        v_flex()
            .id("taovm-workbench")
            .size_full()
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(Self::on_toggle_sidebar))
            .on_action(cx.listener(Self::on_focus_search))
            .on_action(cx.listener(Self::on_show_about))
            .on_action(cx.listener(Self::on_close_overlay))
            .bg(background)
            .text_color(foreground)
            .child(self.render_title_bar(cx, appearance, metrics))
            .child(body)
            .child(self.render_status_bar(cx))
    }
}

/// A search-focus request cannot target a handle that is absent from the last
/// rendered frame. This predicate is the regression boundary: collapsed,
/// already pending, or simply not yet rendered all require expansion plus a
/// post-frame focus instead of focusing the missing input handle directly.
fn should_defer_search_focus(
    sidebar_collapsed: bool,
    focus_pending: bool,
    search_rendered: bool,
) -> bool {
    sidebar_collapsed || focus_pending || !search_rendered
}

/// A search-focus request always expands the sidebar and defers the real
/// focus to the next rendered frame. Extracted so this ordering is unit-tested
/// without a window; reversing it is the original unrendered-handle bug.
fn request_search_focus(sidebar_collapsed: &mut bool, focus_pending: &mut bool) {
    *sidebar_collapsed = false;
    *focus_pending = true;
}

/// Keep dialogs inside the window with a fixed margin, while retaining a
/// readable minimum. The maximum differs per dialog so About can use more of a
/// wide window without making the short creation notice overly wide.
fn dialog_width(window_width: Pixels, preferred_max: f32) -> Pixels {
    px((window_width.as_f32() - 96.).clamp(320., preferred_max.max(320.)))
}

/// The About body scrolls inside this height, leaving room for the dialog
/// header, footer and margins. Without the bound, the fixed shortcut list is
/// clipped at the 560x360 minimum window.
fn about_scroll_height(window_height: Pixels) -> Pixels {
    px((window_height.as_f32() - 190.).clamp(120., 420.))
}

/// Draw a tiny window outline from theme tokens instead of reusing a generic
/// icon glyph. The previous frame icon read like a `#` at small sizes; this
/// shape stays legible and does not depend on an icon font.
fn empty_window_tile(size: Pixels, fill: Hsla, border: Hsla, ink: Hsla) -> Div {
    let inner_width = px(size.as_f32() * 0.46);
    let inner_height = px(size.as_f32() * 0.30);
    let title_bar_height = px((size.as_f32() * 0.06).max(3.));

    div()
        .size(size)
        .flex_shrink_0()
        .rounded(px(size.as_f32() * 0.22))
        .border_1()
        .border_color(border)
        .bg(fill)
        .flex()
        .items_center()
        .justify_center()
        .child(
            div()
                .w(inner_width)
                .h(inner_height)
                .rounded(px(4.))
                .border_1()
                .border_color(ink.alpha(0.55))
                .overflow_hidden()
                .child(div().h(title_bar_height).w_full().bg(ink.alpha(0.28))),
        )
}

/// A square brand mark drawn from theme tokens, avoiding a binary image asset
/// for a shape the renderer can produce deterministically at every DPI.
fn brand_mark(size: Pixels, background: Hsla, foreground: Hsla) -> Div {
    div()
        .size(size)
        .flex_shrink_0()
        .rounded(px(size.as_f32() * 0.28))
        .bg(background)
        .flex()
        .items_center()
        .justify_center()
        .child(
            div()
                .text_size(px(size.as_f32() * 0.5))
                .font_semibold()
                .text_color(foreground)
                .child("T"),
        )
}

/// Map the preference to a stable icon. `Palette` rather than a monitor icon
/// because "follow system" is not "use the external display".
fn appearance_icon(preference: AppearancePreference) -> IconName {
    match preference {
        AppearancePreference::System => IconName::Palette,
        AppearancePreference::Light => IconName::Sun,
        AppearancePreference::Dark => IconName::Moon,
    }
}

/// Shared dropdown content for both title bar and sidebar triggers.
///
/// Items dispatch global actions, so the menu keeps working after it takes
/// focus. Check marks reflect the preference captured at render time.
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
        format!("切换外观 ({})", shortcuts::CYCLE_APPEARANCE_LABEL),
        Box::new(CycleAppearance),
    )
}

/// About content is static, cheap, and rebuilt by the dialog layer. It uses
/// user-facing language only; implementation and phase details stay in the
/// repository documentation.
fn about_content(cx: &App) -> impl IntoElement {
    let muted_foreground = cx.theme().muted_foreground;
    let border = cx.theme().border;
    let primary = cx.theme().primary;
    let primary_foreground = cx.theme().primary_foreground;

    v_flex()
        .gap_4()
        .child(
            h_flex()
                .items_center()
                .gap_3()
                .child(brand_mark(px(40.), primary, primary_foreground))
                .child(
                    v_flex()
                        .gap_1()
                        .child(div().text_lg().font_semibold().child(PRODUCT_NAME))
                        .child(
                            div()
                                .text_sm()
                                .text_color(muted_foreground)
                                .child(format!("版本 {}", env!("CARGO_PKG_VERSION"))),
                        ),
                ),
        )
        .child(div().text_sm().text_color(muted_foreground).child(
            "TaoVM 是本地优先的虚拟机工作台。当前版本提供工作台界面与外观设置，\
             虚拟机的创建和运行尚未开放。",
        ))
        .child(div().h(px(1.)).w_full().bg(border))
        .child(
            v_flex()
                .gap_1()
                .child(shortcut_row(
                    cx,
                    "收起 / 展开侧栏",
                    shortcuts::TOGGLE_SIDEBAR_LABEL,
                ))
                .child(shortcut_row(cx, "聚焦搜索", shortcuts::FOCUS_SEARCH_LABEL))
                .child(shortcut_row(
                    cx,
                    "循环切换外观",
                    shortcuts::CYCLE_APPEARANCE_LABEL,
                ))
                .child(shortcut_row(cx, "关于", shortcuts::SHOW_ABOUT_LABEL))
                .child(shortcut_row(
                    cx,
                    "关闭弹窗 / 清除搜索",
                    shortcuts::CLOSE_OVERLAY_LABEL,
                )),
        )
}

/// One label/shortcut row in the about panel; the key cap is visual only and
/// never owns focus, so keyboard traversal stays on the real buttons.
fn shortcut_row(cx: &App, label: &'static str, keys: &'static str) -> impl IntoElement {
    let muted_foreground = cx.theme().muted_foreground;
    let border = cx.theme().border;

    h_flex()
        .items_center()
        .justify_between()
        .py_0p5()
        .child(div().text_sm().child(label))
        .child(
            div()
                .px_1p5()
                .py_0p5()
                .rounded(px(4.))
                .border_1()
                .border_color(border)
                .text_xs()
                .text_color(muted_foreground)
                .child(keys),
        )
}

/// Human host name for the status bar. The architecture gate is the authority
/// for supported targets; this label only describes the compiled binary.
fn host_label() -> &'static str {
    if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    }
}

#[cfg(test)]
mod keybinding_tests {
    use super::Workbench;
    use crate::shortcuts;
    use gpui_kit::component::input::{Escape, Search};
    use gpui_kit::{KeyBinding, KeyContext, Keymap, Keystroke};

    /// Build a keymap in the same order as startup: GPUI Kit's input context
    /// first, then TaoVM's bindings. This reproduces the actual precedence
    /// problem instead of asserting on the manifest text.
    fn keymap_with_input_defaults() -> Keymap {
        let mut keymap = Keymap::new(vec![
            KeyBinding::new(
                shortcuts::FOCUS_SEARCH,
                Search,
                Some(shortcuts::INPUT_CONTEXT),
            ),
            KeyBinding::new("escape", Escape, Some(shortcuts::INPUT_CONTEXT)),
        ]);
        keymap.add_bindings(Workbench::key_bindings());
        keymap
    }

    #[test]
    /// GPUI Kit binds Ctrl/Cmd+F to its input search. TaoVM's later binding in
    /// the same context must win, or Ctrl+F never reaches focus_search.
    fn focus_search_binding_has_precedence_over_input_search() {
        let keymap = keymap_with_input_defaults();
        let context = [KeyContext::parse(shortcuts::INPUT_CONTEXT).expect("valid context")];
        let keystrokes = [Keystroke::parse(shortcuts::FOCUS_SEARCH).expect("valid shortcut")];
        let (bindings, _) = keymap.bindings_for_input(&keystrokes, &context);
        assert_eq!(
            bindings.first().map(|binding| binding.action().name()),
            Some("taovm::FocusSearch")
        );
    }

    #[test]
    /// GPUI Kit binds Escape to its input-only Escape action. TaoVM must own the
    /// same context so Esc clears the query and restores focus in one place.
    fn close_overlay_binding_has_precedence_over_input_escape() {
        let keymap = keymap_with_input_defaults();
        let context = [KeyContext::parse(shortcuts::INPUT_CONTEXT).expect("valid context")];
        let keystrokes = [Keystroke::parse("escape").expect("valid shortcut")];
        let (bindings, _) = keymap.bindings_for_input(&keystrokes, &context);
        assert_eq!(
            bindings.first().map(|binding| binding.action().name()),
            Some("taovm::CloseOverlay")
        );
    }
}

#[cfg(test)]
mod focus_tests {
    use super::{request_search_focus, should_defer_search_focus};

    #[test]
    /// Collapsed, pending, or absent-from-frame all mean the input cannot
    /// receive focus yet; only an expanded, rendered input may be focused
    /// immediately.
    fn unrendered_input_always_defers_focus() {
        assert!(should_defer_search_focus(true, false, false));
        assert!(should_defer_search_focus(false, false, false));
        assert!(should_defer_search_focus(false, true, true));
        assert!(!should_defer_search_focus(false, false, true));
    }

    #[test]
    /// Ctrl+F after collapsing must reopen the sidebar and mark focus pending;
    /// focusing the old handle in the same turn is exactly what failed before.
    fn collapsed_sidebar_is_expanded_before_focus_is_deferred() {
        let mut collapsed = true;
        let mut pending = false;
        request_search_focus(&mut collapsed, &mut pending);
        assert!(!collapsed);
        assert!(pending);
    }
}

#[cfg(test)]
mod layout_tests {
    // Import only the pure layout types; the parent module's GPUI glob also
    // re-exports GPUI's `test` macro, which would shadow Rust's attribute here.
    use super::{ShellMetrics, about_scroll_height, dialog_width};
    use gpui_kit::{px, size};

    #[test]
    /// The default 1280x800 window must use the full layout, not the compact
    /// treatment reserved for constrained screens.
    fn default_window_is_comfortable() {
        let metrics = ShellMetrics::for_size(size(px(1280.), px(800.)));
        assert!(!metrics.compact_width);
        assert!(!metrics.compact_height);
    }

    #[test]
    /// Dialog width and the About scroll bound must stay inside the minimum
    /// window and retain their readable floors on smaller values.
    fn dialogs_fit_the_minimum_window() {
        assert_eq!(dialog_width(px(560.), 470.), px(464.));
        assert_eq!(dialog_width(px(400.), 470.), px(320.));
        assert_eq!(about_scroll_height(px(360.)), px(170.));
        assert_eq!(about_scroll_height(px(800.)), px(420.));
        assert_eq!(about_scroll_height(px(200.)), px(120.));
    }

    #[test]
    /// The declared 560x360 minimum must trigger both compact axes so the
    /// primary empty-state actions remain reachable without scrolling.
    fn minimum_window_is_compact_on_both_axes() {
        let metrics = ShellMetrics::for_size(size(px(560.), px(360.)));
        assert!(metrics.compact_width);
        assert!(metrics.compact_height);
    }

    #[test]
    /// A short but wide window still needs the compact height treatment; the
    /// two thresholds are independent by design.
    fn short_wide_window_compacts_only_height() {
        let metrics = ShellMetrics::for_size(size(px(1100.), px(420.)));
        assert!(!metrics.compact_width);
        assert!(metrics.compact_height);
    }

    #[test]
    /// A narrow but tall window compacts horizontal padding and leaves the
    /// illustration full size.
    fn narrow_tall_window_compacts_only_width() {
        let metrics = ShellMetrics::for_size(size(px(700.), px(900.)));
        assert!(metrics.compact_width);
        assert!(!metrics.compact_height);
    }
}
