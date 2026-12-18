// @author kongweiguang

//! Small presentation primitives shared by the workbench, wizard and settings.
//!
//! These helpers only draw theme tokens and accessible labels. Data reads and
//! mutations stay in the owning view; a component never performs I/O or calls the
//! backend itself.

use ::gpui::{
    AnyElement, App, Div, Hsla, InteractiveElement as _, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled as _, div, px, svg,
};
use gpui_kit::assets::IconName as GuestIconName;
use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    tooltip::Tooltip,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_domain::{ChangeEffect, GuestFamily, LifecycleState};

/// Named typography scale. Every text size in the workbench, wizard and
/// settings resolves through these constants so a future density adjustment
/// changes one place instead of dozens of inline `px(...)` literals.
pub const TEXT_CAPTION: f32 = 12.0;
pub const TEXT_CONTROL: f32 = 13.0;
pub const TEXT_BODY: f32 = 14.0;
pub const TEXT_SECTION: f32 = 15.0;
pub const TEXT_TITLE: f32 = 20.0;

/// Embed the authored mark independently of Kit's icon catalogue. GPUI uses
/// the SVG's alpha mask with the current celadon ink when the theme changes.
pub fn themed_brand_mark(size: impl Into<Length>, cx: &App) -> Div {
    const MARK: &[u8] = include_bytes!("../../../assets/brand/taovm-mark.svg");
    div()
        .size(size.into())
        .flex_shrink_0()
        .child(svg().data(MARK).size_full().text_color(cx.theme().ring))
}

/// System tile. Lucide's platform symbols replace rough two-letter labels so the
/// system stays recognisable at the 22-40px sizes used by the rail and wizard.
pub fn guest_tile(family: GuestFamily, size: Pixels, cx: &App) -> Div {
    let icon = match family {
        GuestFamily::Macos => GuestIconName::Apple,
        GuestFamily::Windows => GuestIconName::Monitor,
        GuestFamily::Linux => GuestIconName::Terminal,
    };
    div()
        .size(size)
        .flex_shrink_0()
        .rounded(cx.theme().radius.min(size / 4.))
        .bg(cx.theme().accent)
        .flex()
        .items_center()
        .justify_center()
        .child(
            Icon::new(icon)
                .size(px((size.as_f32() * 0.55).max(12.)))
                .text_color(cx.theme().accent_foreground),
        )
}

/// Small status dot plus text. Color is never the only signal.
pub fn status_badge(cx: &App, state: LifecycleState) -> Div {
    let color = status_color(cx, state);
    let soft = soft_status_color(cx, state);
    h_flex()
        .h(px(20.))
        .items_center()
        .gap_1()
        .px_2()
        .rounded_full()
        .flex_shrink_0()
        .bg(soft)
        .child(status_dot(color))
        .child(
            div()
                .text_size(px(11.5))
                .font_medium()
                .text_color(color)
                .child(state.label()),
        )
}

/// A fixed slot for semantic state ink. Pair it with visible text at the call site.
pub fn status_dot(color: Hsla) -> Div {
    div().size_1p5().flex_shrink_0().rounded_full().bg(color)
}

/// Status text without the badge chrome, for dense list rows.
pub fn status_color(cx: &App, state: LifecycleState) -> Hsla {
    match state {
        LifecycleState::Running => cx.theme().success,
        LifecycleState::Paused => cx.theme().warning,
        LifecycleState::Crashed => cx.theme().danger,
        LifecycleState::Starting
        | LifecycleState::Pausing
        | LifecycleState::Resuming
        | LifecycleState::Stopping => cx.theme().primary,
        LifecycleState::Stopped | LifecycleState::Unknown => cx.theme().muted_foreground,
    }
}

/// Soft background behind a status badge. A neutral state uses the inset surface
/// instead of a tinted semantic color.
fn soft_status_color(cx: &App, state: LifecycleState) -> Hsla {
    match state {
        LifecycleState::Running
        | LifecycleState::Paused
        | LifecycleState::Crashed
        | LifecycleState::Starting
        | LifecycleState::Pausing
        | LifecycleState::Resuming
        | LifecycleState::Stopping => status_color(cx, state).alpha(0.12),
        LifecycleState::Stopped | LifecycleState::Unknown => cx.theme().muted,
    }
}

/// Effective-timing badge from the domain contract, not a view-local guess.
pub fn effect_badge(cx: &App, effect: ChangeEffect) -> Div {
    let (background, foreground) = match effect {
        ChangeEffect::Immediate => (cx.theme().success.alpha(0.12), cx.theme().success),
        ChangeEffect::NextStart => (cx.theme().accent, cx.theme().accent_foreground),
        ChangeEffect::RequiresStopped => (cx.theme().warning.alpha(0.14), cx.theme().warning),
        ChangeEffect::Immutable => (cx.theme().muted, cx.theme().muted_foreground),
    };
    div()
        .px_2()
        .py_0p5()
        .rounded(px(9999.))
        .bg(background)
        .text_size(px(11.5))
        .font_medium()
        .text_color(foreground)
        .child(effect.label())
}

/// Base card for information panels. Cards do not nest; callers pass sections.
pub fn card(cx: &App) -> Div {
    div()
        .w_full()
        .min_w_0()
        .rounded(cx.theme().radius_lg)
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().group_box)
        .text_color(cx.theme().group_box_foreground)
}

/// Card header with one title and optional trailing element.
pub fn card_header(cx: &App, title: impl Into<SharedString>) -> Div {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .px_4()
        .pt_3()
        .pb_1()
        .child(
            div()
                .text_size(px(13.))
                .font_semibold()
                .text_color(cx.theme().foreground)
                .child(title.into()),
        )
}

/// Label/value row used by the overview information column.
pub fn info_row(
    cx: &App,
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    mono: bool,
) -> Div {
    let value = value.into();
    h_flex()
        .w_full()
        .items_start()
        .justify_between()
        .gap_3()
        .py_1p5()
        .border_b_1()
        .border_color(cx.theme().border.alpha(0.55))
        .child(
            div()
                .flex_shrink_0()
                .text_size(px(12.))
                .text_color(cx.theme().muted_foreground)
                .child(label.into()),
        )
        .child(
            div()
                .min_w_0()
                .text_right()
                .text_size(px(12.))
                .font_medium()
                .text_color(cx.theme().foreground)
                .when(mono, |this| {
                    this.font_family(cx.theme().mono_font_family.clone())
                })
                .child(value),
        )
}

/// The inspector uses a fixed label lane. Let the value shrink within its own
/// lane and keep the full string available on hover and to assistive technology.
pub fn inspector_row(
    cx: &App,
    label: &'static str,
    value: impl Into<SharedString>,
    mono: bool,
) -> Div {
    let value = value.into();
    let tooltip = value.clone();
    h_flex()
        .w_full()
        .min_w_0()
        .items_center()
        .gap_2()
        .py_1p5()
        .border_b_1()
        .border_color(cx.theme().border)
        .child(
            div()
                .w_20()
                .flex_shrink_0()
                .text_size(px(12.))
                .text_color(cx.theme().muted_foreground)
                .child(label),
        )
        .child(
            div()
                .id(format!("inspector-value-{label}"))
                .flex_1()
                .min_w_0()
                .text_right()
                .truncate()
                .text_size(px(12.))
                .font_medium()
                .when(mono, |this| {
                    this.font_family(cx.theme().mono_font_family.clone())
                })
                .aria_label(value.clone())
                .tooltip(move |window, cx| Tooltip::new(tooltip.clone()).build(window, cx))
                .child(value),
        )
}

/// Align navigation content inside Kit's centered Button content slot. The
/// button keeps keyboard, focus and selection semantics, including its name.
pub fn navigation_row(
    id: impl Into<::gpui::ElementId>,
    icon: impl Into<Icon>,
    label: impl Into<SharedString>,
    selected: bool,
    cx: &App,
) -> Button {
    let label = label.into();
    Button::new(id)
        .ghost()
        .w_full()
        .h_8()
        .px_2()
        .border_1()
        .selected(selected)
        .when(selected, |this| {
            this.border_color(cx.theme().list_active_border)
        })
        .accessibility_label(label.clone())
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .items_center()
                .gap_2()
                .child(nav_icon(icon, cx))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.))
                        .when(selected, |this| this.font_semibold())
                        .child(label),
                ),
        )
}

/// Use the same fixed icon lane for leading search and navigation glyphs.
pub fn nav_icon(icon: impl Into<Icon>, cx: &App) -> Div {
    h_flex()
        .size_4()
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .child(
            Icon::new(icon)
                .size_3p5()
                .text_color(cx.theme().muted_foreground),
        )
}

/// Monospace for changing numeric readings, using Kit's resolved platform font.
pub fn numeric_text(cx: &App) -> Div {
    div().font_family(cx.theme().mono_font_family.clone())
}

/// One icon button with a mandatory accessible name and tooltip.
pub fn icon_button(
    id: impl Into<::gpui::ElementId>,
    icon: IconName,
    label: impl Into<SharedString>,
    tooltip: impl Into<SharedString>,
) -> Button {
    let label = label.into();
    Button::new(id)
        .ghost()
        .compact()
        .icon(icon)
        .tooltip(tooltip)
        .accessibility_label(label)
}

/// One option in a hand-built segmented control. `Selectable` supplies the
/// selected styling; the caller supplies the action.
///
/// The caller must pass a stable `id` that is unique within the segmented
/// group. Deriving the id from the label caused two segments with the same
/// visible text in different groups to share one `ElementId`, which made GPUI
/// conflate their focus and hover state. The id is independent of the selected
/// state so toggling never hands the button a new focus handle.
pub fn segment(
    id: impl Into<::gpui::ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
) -> Button {
    let label = label.into();
    Button::new(id)
        .small()
        .compact()
        .selected(selected)
        .label(label.clone())
        .accessibility_label(label)
}

/// A panel that fully occludes pointer events directed at the views beneath
/// it. Drawers and modal overlays use this so a click on the panel never
/// leaks through to an underlying list row or button; the explicit
/// `stop_propagation` on mouse-down complements GPUI's `.occlude()` hit-test
/// blocking for platforms where the event still bubbles.
pub fn occluding_panel(id: impl Into<::gpui::ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .occlude()
        .on_mouse_down(::gpui::MouseButton::Left, |_, _, cx| {
            cx.stop_propagation();
        })
}

/// A consistent 15px semibold section header without a heavy card wrapper.
/// Section headings sit directly on the canvas so the page keeps a flat,
/// native hierarchy instead of nesting every group inside a bordered card.
pub fn section_heading(cx: &App, title: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(TEXT_SECTION))
        .font_semibold()
        .text_color(cx.theme().foreground)
        .child(title.into())
}

/// A compact inline informational panel. It never auto-dismisses: the reason for
/// a blocked action must stay readable.
pub fn notice_panel(
    cx: &App,
    title: impl Into<SharedString>,
    body: impl Into<SharedString>,
) -> Div {
    v_flex()
        .w_full()
        .gap_1()
        .p_3()
        .rounded(cx.theme().radius)
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().muted)
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    Icon::new(IconName::Info)
                        .size(px(13.))
                        .text_color(cx.theme().ring),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .font_semibold()
                        .text_color(cx.theme().foreground)
                        .child(title.into()),
                ),
        )
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(body.into()),
        )
}

/// Empty state with one real action. The action is optional because blocked
/// pages should explain the limitation rather than offer a dead button.
pub fn empty_state(
    cx: &App,
    icon: IconName,
    title: impl Into<SharedString>,
    body: impl Into<SharedString>,
    action: Option<AnyElement>,
) -> Div {
    v_flex()
        .items_center()
        .justify_center()
        .gap_3()
        .p_8()
        .max_w(px(460.))
        .text_center()
        .child(
            div()
                .size_11()
                .rounded(cx.theme().radius_lg)
                .bg(cx.theme().accent)
                .flex()
                .items_center()
                .justify_center()
                .child(Icon::new(icon).size(px(22.)).text_color(cx.theme().ring)),
        )
        .child(
            v_flex()
                .items_center()
                .gap_1()
                .child(
                    div()
                        .text_size(px(14.))
                        .font_semibold()
                        .text_color(cx.theme().foreground)
                        .child(title.into()),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .line_height(px(18.))
                        .text_color(cx.theme().muted_foreground)
                        .child(body.into()),
                ),
        )
        .when_some(action, |this, action| this.child(action))
}

/// A compact, explicitly empty viewport. Reserve full image proportions for
/// actual frames, so a missing preview does not push actions below the fold.
pub fn desktop_preview_state(
    cx: &App,
    title: impl Into<SharedString>,
    hint: impl Into<SharedString>,
) -> Div {
    div().px_4().pt_2().child(
        h_flex()
            .min_h_24()
            .w_full()
            .items_center()
            .gap_3()
            .p_4()
            .rounded(cx.theme().radius)
            .bg(cx.theme().muted)
            .child(nav_icon(GuestIconName::Monitor, cx))
            .child(
                v_flex()
                    .min_w_0()
                    .gap_1()
                    .child(div().text_sm().font_semibold().child(title.into()))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(hint.into()),
                    ),
            ),
    )
}

/// Separator line that does not turn into a second border.
pub fn hairline(cx: &App) -> Div {
    div().h(px(1.)).w_full().bg(cx.theme().border)
}
