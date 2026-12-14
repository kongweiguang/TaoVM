// @author kongweiguang

//! Small presentation primitives shared by the workbench, wizard and settings.
//!
//! These helpers only draw theme tokens and accessible labels. Data reads and
//! mutations stay in the owning view; a component never performs I/O or calls the
//! backend itself.

use ::gpui::{AnyElement, App, Div, Hsla, ParentElement as _, SharedString, Styled as _, div, px};
use gpui_kit::assets::IconName as GuestIconName;
use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_domain::{ChangeEffect, GuestFamily, LifecycleState};

/// The mark is three accent-coloured layers at the reviewed opacities rather
/// than a square tile with white glyphs: DESIGN.md treats it as one brand colour
/// so it stays legible on both surface ladders.
pub fn themed_brand_mark(size: Pixels, cx: &App) -> Div {
    let accent = cx.theme().ring;
    let bar_height = (size.as_f32() * 0.14).max(2.);
    let bar_width = size.as_f32() * 0.70;
    let gap = size.as_f32() * 0.10;
    let mut bars = v_flex()
        .items_center()
        .justify_center()
        .gap(px(gap))
        .w_full()
        .h_full();
    for (index, opacity) in [0.32, 0.58, 0.95].into_iter().enumerate() {
        let width = bar_width - index as f32 * size.as_f32() * 0.12;
        bars = bars.child(
            div()
                .w(px(width))
                .h(px(bar_height))
                .rounded(px(bar_height / 2.))
                .bg(accent.alpha(opacity)),
        );
    }
    div().size(size).flex_shrink_0().child(bars)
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
        .rounded(px(size.as_f32() * 0.27))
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
        .rounded(px(9999.))
        .bg(soft)
        .child(div().size(px(6.)).rounded(px(3.)).bg(color))
        .child(
            div()
                .text_size(px(11.5))
                .font_medium()
                .text_color(color)
                .child(state.label()),
        )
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
        .rounded(px(11.))
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().popover)
        .shadow_sm()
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
                .when(mono, |this| this.font_family("Cascadia Mono"))
                .child(value),
        )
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
/// The label is written to three places on purpose: the visible text, the
/// accessible name and the element id. Building only the id left a segmented
/// control that rendered as an empty button, so this helper — not the caller —
/// owns all three and a reuse cannot silently lose the visible label again.
///
/// The id is derived from the label **without** the selected state: including it
/// would hand the button a new focus handle on every toggle, and a keyboard user
/// pressing Enter on a segment would lose focus. Labels must therefore be unique
/// within one segmented group, which is also what a user sees.
pub fn segment(label: impl Into<SharedString>, selected: bool) -> Button {
    let label = label.into();
    Button::new(format!("segment-{label}"))
        .small()
        .compact()
        .selected(selected)
        .label(label.clone())
        .accessibility_label(label)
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
        .rounded(px(8.))
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().accent.alpha(0.55))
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
                .size(px(44.))
                .rounded(px(12.))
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

/// Separator line that does not turn into a second border.
pub fn hairline(cx: &App) -> Div {
    div().h(px(1.)).w_full().bg(cx.theme().border)
}
