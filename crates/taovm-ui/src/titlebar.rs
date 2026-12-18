// @author kongweiguang

//! Windows-safe shared title bar.
//!
//! GPUI Kit's `TitleBar::new()` wraps every child inside a single
//! `WindowControlArea::Drag` region. On Windows that region maps to the native
//! `HTCAPTION` hit target, so the operating system swallows clicks meant for
//! interactive buttons placed inside it. This module keeps the drag surface and
//! the interactive controls as siblings: only the dedicated flex spacer carries
//! `WindowControlArea::Drag`, while leading/trailing controls and the native
//! Min/Max/Close buttons sit outside it and receive their own hit areas.

use ::gpui::{
    AnyElement, App, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, Window, WindowControlArea, div, px,
};
use gpui_kit::component::{ActiveTheme as _, Icon, IconName, Sizable as _, h_flex};

/// Height shared by every TaoVM title bar. Kept in sync with the native window
/// control width so the Min/Max/Close hit targets stay square.
pub const TITLE_BAR_HEIGHT: f32 = 36.0;
/// Width of one native window-control button on non-macOS platforms.
const WINDOW_CONTROL_WIDTH: f32 = 36.0;
/// Minimum width reserved for the drag spacer so the window always remains
/// draggable even when both interactive regions grow.
const MIN_DRAG_WIDTH: f32 = 64.0;

/// Build the shared title bar with interactive regions isolated from the drag
/// surface.
///
/// The sibling order is deliberate: macOS leads with a traffic-light spacer,
/// then the caller's `left` controls, then the flexible drag region, then the
/// optional `right` controls, and finally the native window buttons on
/// non-macOS. No interactive element is ever nested inside the drag region, so
/// Windows hit-testing routes button clicks to the buttons instead of the
/// caption bar.
pub fn window_title_bar(
    id: &'static str,
    left: AnyElement,
    right: Option<AnyElement>,
    window: &Window,
    cx: &App,
) -> AnyElement {
    let mut bar = h_flex()
        .id(id)
        .w_full()
        .h(px(TITLE_BAR_HEIGHT))
        .flex_shrink_0()
        .items_center()
        .bg(cx.theme().title_bar)
        .border_b_1()
        .border_color(cx.theme().title_bar_border);

    if cfg!(target_os = "macos") && !window.is_fullscreen() {
        // Reserve the leading corner for the native traffic lights; the system
        // draws them on top of this spacer.
        bar = bar.child(div().w(px(72.)).h_full().flex_shrink_0());
    }

    bar = bar
        .child(
            h_flex()
                .items_center()
                .flex_shrink_0()
                .pl_3()
                .gap_2()
                .child(left),
        )
        .child(
            div()
                .id(format!("{id}-drag"))
                .flex_1()
                .min_w(px(MIN_DRAG_WIDTH))
                .h_full()
                .window_control_area(WindowControlArea::Drag),
        );

    if let Some(right) = right {
        bar = bar.child(
            h_flex()
                .items_center()
                .flex_shrink_0()
                .gap_1()
                .pr_2()
                .child(right),
        );
    }

    if !cfg!(target_os = "macos") {
        bar = bar.child(window_controls(window, cx));
    }

    bar.into_any_element()
}

/// Render the native Min/Max(or Restore)/Close buttons as siblings of the drag
/// region. Each button carries its own `WindowControlArea` so Windows routes
/// the click to the correct native hit target; the close button uses the danger
/// hover so a destructive action is visually distinct.
fn window_controls(window: &Window, cx: &App) -> AnyElement {
    let supported = window.window_controls();
    let mut controls = h_flex().items_center().flex_shrink_0().h_full();

    if supported.minimize {
        controls = controls.child(window_control_button(
            "min",
            WindowControlArea::Min,
            IconName::WindowMinimize,
            "最小化窗口",
            false,
            cx,
        ));
    }
    if supported.maximize {
        let (icon, label) = if window.is_maximized() {
            (IconName::WindowRestore, "还原窗口")
        } else {
            (IconName::WindowMaximize, "最大化窗口")
        };
        controls = controls.child(window_control_button(
            "max",
            WindowControlArea::Max,
            icon,
            label,
            false,
            cx,
        ));
    }
    controls
        .child(window_control_button(
            "close",
            WindowControlArea::Close,
            IconName::WindowClose,
            "关闭窗口",
            true,
            cx,
        ))
        .into_any_element()
}

/// One native window-control button with an accessible label and platform hit
/// area. Neutral buttons hover with the theme's secondary hover fill; the close
/// button hovers with the danger fill and its foreground so the destructive
/// target is unmistakable.
fn window_control_button(
    id: &'static str,
    area: WindowControlArea,
    icon: IconName,
    label: &'static str,
    is_close: bool,
    cx: &App,
) -> AnyElement {
    let hover_bg = if is_close {
        cx.theme().danger
    } else {
        cx.theme().secondary_hover
    };
    let hover_fg = if is_close {
        cx.theme().danger_foreground
    } else {
        cx.theme().secondary_foreground
    };
    div()
        .id(format!("titlebar-control-{id}"))
        .w(px(WINDOW_CONTROL_WIDTH))
        .h_full()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .text_color(cx.theme().foreground)
        .window_control_area(area)
        .hover(|style| style.bg(hover_bg).text_color(hover_fg))
        .child(Icon::new(icon).small())
        .aria_label(label)
        .into_any_element()
}
