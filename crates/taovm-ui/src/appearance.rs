// @author kongweiguang

//! Appearance preference and TaoVM theme tokens.
//!
//! The reviewed specification defines one blue accent, four surface levels and
//! two explicit modes plus "follow system". The preference is a GPUI global
//! because menus dispatch actions while their popup owns focus. Theme changes are
//! written through the one function here so every window refreshes from the same
//! tokens; components never read a second palette.

use crate::actions::{CycleAppearance, FollowSystem, SwitchToDark, SwitchToLight};
use ::gpui::{App, Global, Hsla, WindowAppearance, px, rgb};
use gpui_kit::component::{Theme, ThemeMode};
use taovm_application::AppearanceMode;

/// Persisted appearance choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppearancePreference {
    /// Resolve to light or dark whenever the window reports a new appearance.
    #[default]
    System,
    Light,
    Dark,
}

impl Global for AppearancePreference {}

/// Preference behavior stays on one small type so the menu, shortcut, observer
/// and tests all resolve modes through the same function.
impl AppearancePreference {
    /// Menu order. "Follow system" is first because it is the default.
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    /// Human-readable label used by the title bar, menu and settings.
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "跟随系统",
            Self::Light => "浅色",
            Self::Dark => "深色",
        }
    }

    /// Convert the preference to a concrete theme mode.
    ///
    /// GPUI reports vibrant variants for translucent windows; both collapse to
    /// their base light/dark mode, which keeps token selection deterministic.
    pub fn resolve(self, system: WindowAppearance) -> ThemeMode {
        match self {
            Self::Light => ThemeMode::Light,
            Self::Dark => ThemeMode::Dark,
            Self::System => match system {
                WindowAppearance::Dark | WindowAppearance::VibrantDark => ThemeMode::Dark,
                WindowAppearance::Light | WindowAppearance::VibrantLight => ThemeMode::Light,
            },
        }
    }

    /// Cycle used by the keyboard shortcut and the menu item.
    pub const fn next(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }

    /// Convert to the persisted application value.
    pub const fn stored(self) -> AppearanceMode {
        match self {
            Self::System => AppearanceMode::System,
            Self::Light => AppearanceMode::Light,
            Self::Dark => AppearanceMode::Dark,
        }
    }

    /// Restore from persisted preferences.
    pub const fn from_stored(mode: AppearanceMode) -> Self {
        match mode {
            AppearanceMode::System => Self::System,
            AppearanceMode::Light => Self::Light,
            AppearanceMode::Dark => Self::Dark,
        }
    }
}

/// Read the current preference, falling back to the default before init.
pub fn current(cx: &App) -> AppearancePreference {
    cx.try_global::<AppearancePreference>()
        .copied()
        .unwrap_or_default()
}

/// Initialize with the reviewed default and register global appearance actions.
///
/// Must run after `gpui_kit::init(cx)`, which installs the `Theme` global.
pub fn init(cx: &mut App) {
    init_with(cx, AppearancePreference::System);
}

/// Initialize with a preference restored from disk. This is separate from
/// [`init`] so the desktop entry can avoid a visible light-to-dark flash on
/// startup without giving the UI crate filesystem access.
pub fn init_with(cx: &mut App, preference: AppearancePreference) {
    cx.set_global(preference);
    apply_mode(preference.resolve(cx.window_appearance()), cx);

    cx.on_action(|_: &SwitchToLight, cx| set_preference(AppearancePreference::Light, cx));
    cx.on_action(|_: &SwitchToDark, cx| set_preference(AppearancePreference::Dark, cx));
    cx.on_action(|_: &FollowSystem, cx| set_preference(AppearancePreference::System, cx));
    cx.on_action(|_: &CycleAppearance, cx| {
        let next = current(cx).next();
        set_preference(next, cx);
    });
}

/// Store a preference and apply its resolved mode.
///
/// `set_global` runs first so a global observer (the workbench persistence hook)
/// already sees the new value when the theme change refreshes windows.
pub fn set_preference(preference: AppearancePreference, cx: &mut App) {
    cx.set_global(preference);
    let mode = preference.resolve(cx.window_appearance());
    apply_mode(mode, cx);
}

/// React to a window's system appearance change. Explicit choices are not
/// overwritten; only "follow system" reads the new value.
pub fn sync_system_appearance(system: WindowAppearance, cx: &mut App) {
    if current(cx) != AppearancePreference::System {
        return;
    }
    let mode = AppearancePreference::System.resolve(system);
    if Theme::global(cx).mode != mode {
        apply_mode(mode, cx);
    }
}

/// Apply the mode, then write the TaoVM palette over the library defaults.
///
/// `Theme::change` reloads a registered theme and would erase token overrides,
/// so token application must follow it rather than run once at startup.
fn apply_mode(mode: ThemeMode, cx: &mut App) {
    Theme::change(mode, None, cx);
    let palette = Palette::for_dark(mode.is_dark());
    Theme::update(cx, |theme| {
        theme.colors.background = palette.canvas;
        theme.colors.title_bar = palette.titlebar;
        theme.colors.title_bar_border = palette.border;
        theme.colors.status_bar = palette.titlebar;
        theme.colors.status_bar_border = palette.border;
        theme.colors.sidebar = palette.sidebar;
        theme.colors.sidebar_border = palette.border;
        theme.colors.sidebar_foreground = palette.text_primary;
        theme.colors.sidebar_accent = palette.selected;
        theme.colors.sidebar_accent_foreground = palette.text_primary;
        theme.colors.popover = palette.elevated;
        theme.colors.popover_foreground = palette.text_primary;
        theme.colors.foreground = palette.text_primary;
        theme.colors.muted_foreground = palette.text_tertiary;
        theme.colors.border = palette.border;
        theme.colors.input = palette.border_strong;
        theme.colors.list = palette.card;
        theme.colors.list_active = palette.selected;
        theme.colors.list_active_border = palette.selected_border;
        theme.colors.list_hover = palette.hover;
        theme.colors.accent = palette.accent_soft;
        theme.colors.accent_foreground = palette.accent_on_soft;
        theme.colors.primary = palette.accent_fill;
        theme.colors.primary_hover = palette.accent_fill_hover;
        theme.colors.primary_active = palette.accent_fill_pressed;
        theme.colors.primary_foreground = palette.on_accent;
        theme.colors.ring = palette.accent_icon;
        theme.colors.link = palette.accent_text;
        theme.colors.link_hover = palette.accent_text_hover;
        theme.colors.success = palette.success;
        theme.colors.success_foreground = palette.on_status;
        theme.colors.warning = palette.warning;
        theme.colors.warning_foreground = palette.on_status;
        theme.colors.danger = palette.danger;
        theme.colors.danger_foreground = palette.on_status;
        theme.colors.info = palette.accent_fill;
        theme.colors.info_foreground = palette.on_accent;
        theme.colors.table = palette.card;
        theme.colors.table_head = palette.inset;
        theme.colors.table_head_foreground = palette.text_tertiary;
        theme.colors.table_row_border = palette.border_soft;
        theme.colors.table_hover = palette.hover;
        theme.colors.table_active = palette.selected;
        theme.colors.table_active_border = palette.selected_border;
        theme.colors.tab_bar = palette.canvas;
        theme.colors.tab = palette.canvas;
        theme.colors.tab_active = palette.canvas;
        theme.colors.tab_foreground = palette.text_tertiary;
        theme.colors.tab_active_foreground = palette.text_primary;
        theme.colors.scrollbar = palette.canvas;
        theme.colors.scrollbar_thumb = palette.text_quaternary.alpha(0.45);
        theme.colors.scrollbar_thumb_hover = palette.text_tertiary.alpha(0.55);
        theme.colors.overlay = palette.overlay;
        theme.radius = px(8.);
        theme.radius_lg = px(11.);
        theme.window_radius = px(12.);
        theme.shadow = true;
    });
}

/// Reviewed palette. The values are duplicated from DESIGN.md by necessity: the
/// native renderer cannot import a CSS token file, and the test below pins the
/// two accent/surface values that other colors depend on.
#[derive(Debug, Clone, Copy)]
struct Palette {
    titlebar: Hsla,
    sidebar: Hsla,
    canvas: Hsla,
    card: Hsla,
    elevated: Hsla,
    inset: Hsla,
    border: Hsla,
    border_strong: Hsla,
    border_soft: Hsla,
    text_primary: Hsla,
    text_tertiary: Hsla,
    text_quaternary: Hsla,
    accent_icon: Hsla,
    accent_text: Hsla,
    accent_text_hover: Hsla,
    accent_on_soft: Hsla,
    accent_fill: Hsla,
    accent_fill_hover: Hsla,
    accent_fill_pressed: Hsla,
    accent_soft: Hsla,
    on_accent: Hsla,
    on_status: Hsla,
    hover: Hsla,
    selected: Hsla,
    selected_border: Hsla,
    success: Hsla,
    warning: Hsla,
    danger: Hsla,
    overlay: Hsla,
}

impl Palette {
    /// Select the reviewed light or dark token set. Dark is a distinct surface
    /// ladder, not an inversion of light.
    fn for_dark(dark: bool) -> Self {
        if dark {
            Self {
                titlebar: c(0x131519),
                sidebar: c(0x171A1F),
                canvas: c(0x1A1D22),
                card: c(0x20242A),
                elevated: c(0x272C34),
                inset: c(0x1C2026),
                border: c(0x2D333C),
                border_strong: c(0x3B434F),
                border_soft: c(0x262B33),
                text_primary: c(0xE7EBF1),
                text_tertiary: c(0x98A3B2),
                text_quaternary: c(0x7F8997),
                accent_icon: c(0x7AA8FF),
                accent_text: c(0x93B8FF),
                accent_text_hover: c(0xA9C6FF),
                accent_on_soft: c(0xA9C6FF),
                accent_fill: c(0x2F6FEB),
                accent_fill_hover: c(0x2862D3),
                accent_fill_pressed: c(0x1F53B9),
                accent_soft: c(0x1D2A40),
                on_accent: c(0xFFFFFF),
                on_status: c(0xFFFFFF),
                hover: c(0xFFFFFF).alpha(0.055),
                selected: c(0x243043),
                selected_border: c(0x30415A),
                success: c(0x58C894),
                warning: c(0xE1AB63),
                danger: c(0xF0847C),
                overlay: c(0x000000).alpha(0.58),
            }
        } else {
            Self {
                titlebar: c(0xEEF1F5),
                sidebar: c(0xF2F4F7),
                canvas: c(0xF7F8FA),
                card: c(0xFFFFFF),
                elevated: c(0xFFFFFF),
                inset: c(0xF5F7FA),
                border: c(0xE3E7ED),
                border_strong: c(0xD2D8E1),
                border_soft: c(0xEDF0F5),
                text_primary: c(0x1B2431),
                text_tertiary: c(0x5F6876),
                text_quaternary: c(0x98A2AF),
                accent_icon: c(0x2F6FEB),
                accent_text: c(0x2862D3),
                accent_text_hover: c(0x1F53B9),
                accent_on_soft: c(0x1F53B9),
                accent_fill: c(0x2F6FEB),
                accent_fill_hover: c(0x2862D3),
                accent_fill_pressed: c(0x1F53B9),
                accent_soft: c(0xE9F1FE),
                on_accent: c(0xFFFFFF),
                on_status: c(0xFFFFFF),
                hover: c(0x172437).alpha(0.055),
                selected: c(0xE8EEFA),
                selected_border: c(0xD3E0F7),
                success: c(0x157A52),
                warning: c(0x9A6212),
                danger: c(0xBF3B32),
                overlay: c(0x09101D).alpha(0.34),
            }
        }
    }
}

/// Convert a reviewed RGB literal to GPUI's Hsla.
fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Following the system must not get stuck on the light theme that
    /// `gpui_kit::init` installs before the first window exists.
    fn system_preference_tracks_the_window_appearance() {
        assert_eq!(
            AppearancePreference::System.resolve(WindowAppearance::Dark),
            ThemeMode::Dark
        );
        assert_eq!(
            AppearancePreference::System.resolve(WindowAppearance::VibrantLight),
            ThemeMode::Light
        );
    }

    #[test]
    /// A user choice must survive later system appearance changes.
    fn explicit_preference_wins_over_the_system() {
        assert_eq!(
            AppearancePreference::Light.resolve(WindowAppearance::Dark),
            ThemeMode::Light
        );
        assert_eq!(
            AppearancePreference::Dark.resolve(WindowAppearance::Light),
            ThemeMode::Dark
        );
    }

    #[test]
    /// The single shortcut must eventually offer all three states, including
    /// returning to the default.
    fn cycle_returns_to_follow_system() {
        let mut preference = AppearancePreference::System;
        for expected in [
            AppearancePreference::Light,
            AppearancePreference::Dark,
            AppearancePreference::System,
        ] {
            preference = preference.next();
            assert_eq!(preference, expected);
        }
    }

    #[test]
    /// Persisted modes round-trip without losing "follow system".
    fn stored_mode_round_trips() {
        for preference in AppearancePreference::ALL {
            assert_eq!(
                AppearancePreference::from_stored(preference.stored()),
                preference
            );
        }
    }

    #[test]
    /// The reviewed accent and surface tokens are the single source for every
    /// component. A change to the palette must be deliberate.
    fn palette_matches_the_reviewed_tokens() {
        let light = Palette::for_dark(false);
        assert_eq!(light.accent_fill, c(0x2F6FEB));
        assert_eq!(light.canvas, c(0xF7F8FA));
        assert_eq!(light.selected, c(0xE8EEFA));
        let dark = Palette::for_dark(true);
        assert_eq!(dark.canvas, c(0x1A1D22));
        assert_eq!(dark.accent_icon, c(0x7AA8FF));
    }
}
