// @author kongweiguang

//! Appearance preference and TaoVM theme tokens.
//!
//! The porcelain palette defines one celadon accent, distinct surface levels and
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
    Theme::update(cx, |theme| {
        apply_palette(theme, Palette::for_dark(mode.is_dark()))
    });
}

/// Keep the semantic and component-specific colors in step. Kit buttons read
/// `button_primary` and its state tokens, independently of `primary`.
fn apply_palette(theme: &mut Theme, palette: Palette) {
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
    theme.colors.group_box = palette.card;
    theme.colors.group_box_foreground = palette.text_primary;
    theme.colors.popover = palette.elevated;
    theme.colors.popover_foreground = palette.text_primary;
    theme.colors.foreground = palette.text_primary;
    theme.colors.muted = palette.inset;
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
    theme.colors.button_primary = palette.accent_fill;
    theme.colors.button_primary_hover = palette.accent_fill_hover;
    theme.colors.button_primary_active = palette.accent_fill_pressed;
    theme.colors.button_primary_foreground = palette.on_accent;
    theme.colors.secondary = palette.inset;
    theme.colors.secondary_foreground = palette.text_primary;
    theme.colors.secondary_hover = palette.hover_fill;
    theme.colors.secondary_active = palette.selected;
    theme.colors.button = palette.card;
    theme.colors.button_foreground = palette.text_primary;
    theme.colors.button_hover = palette.hover_fill;
    theme.colors.button_active = palette.selected;
    theme.colors.button_secondary = palette.inset;
    theme.colors.button_secondary_foreground = palette.text_primary;
    theme.colors.button_secondary_hover = palette.hover_fill;
    theme.colors.button_secondary_active = palette.selected;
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
    theme.colors.selection = palette.selected;
    theme.colors.caret = palette.accent_icon;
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
}

/// The product's two token sets. DESIGN.md documents their roles and the tests
/// cover the actual text, action and focus pairings in each mode.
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
    hover_fill: Hsla,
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
                titlebar: c(0x192426),
                sidebar: c(0x1A2527),
                canvas: c(0x10191B),
                card: c(0x202D30),
                elevated: c(0x2A383B),
                inset: c(0x162123),
                border: c(0x334145),
                border_strong: c(0x738686),
                border_soft: c(0x283639),
                text_primary: c(0xEAF1ED),
                text_tertiary: c(0xAABAB8),
                text_quaternary: c(0x839796),
                accent_icon: c(0x83C1C5),
                accent_text: c(0x9BCCD0),
                accent_text_hover: c(0xB1DADD),
                accent_on_soft: c(0xA4D2D3),
                accent_fill: c(0x83C1C5),
                accent_fill_hover: c(0x98CBCD),
                accent_fill_pressed: c(0x72B2B6),
                accent_soft: c(0x243C40),
                on_accent: c(0x132D31),
                on_status: c(0x172628),
                hover: c(0xEAF1ED).alpha(0.065),
                hover_fill: c(0x283639),
                selected: c(0x2B4448),
                selected_border: c(0x425A5D),
                success: c(0x82CCAB),
                warning: c(0xE6B477),
                danger: c(0xF49A91),
                overlay: c(0x090F11).alpha(0.60),
            }
        } else {
            Self {
                titlebar: c(0xF4F3EF),
                sidebar: c(0xEDEEEA),
                canvas: c(0xF6F5F1),
                card: c(0xFFFEFC),
                elevated: c(0xFFFFFF),
                inset: c(0xEFF1EE),
                border: c(0xDDDCD5),
                border_strong: c(0x7D8986),
                border_soft: c(0xECEBE5),
                text_primary: c(0x242F32),
                text_tertiary: c(0x536363),
                text_quaternary: c(0x718280),
                accent_icon: c(0x296978),
                accent_text: c(0x245D6A),
                accent_text_hover: c(0x194D58),
                accent_on_soft: c(0x245865),
                accent_fill: c(0x286473),
                accent_fill_hover: c(0x225966),
                accent_fill_pressed: c(0x1A4D58),
                accent_soft: c(0xE3EFEE),
                on_accent: c(0xFFFFFF),
                on_status: c(0xFFFFFF),
                hover: c(0x242F32).alpha(0.065),
                hover_fill: c(0xE5E9E5),
                selected: c(0xDCEAE8),
                selected_border: c(0xC4D9D5),
                success: c(0x156849),
                warning: c(0x825218),
                danger: c(0x9F3C37),
                overlay: c(0x1A2729).alpha(0.36),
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
    /// Pin the reviewed palette values and the actual Kit button mapping.
    fn palette_matches_the_reviewed_tokens() {
        let light = Palette::for_dark(false);
        assert_eq!(light.accent_fill, c(0x286473));
        assert_eq!(light.canvas, c(0xF6F5F1));
        assert_eq!(light.selected, c(0xDCEAE8));
        let dark = Palette::for_dark(true);
        assert_eq!(dark.canvas, c(0x10191B));
        assert_eq!(dark.accent_icon, c(0x83C1C5));
        for palette in [light, dark] {
            let mut theme = Theme::default();
            apply_palette(&mut theme, palette);
            assert_eq!(theme.button_primary, palette.accent_fill);
            assert_eq!(theme.button_primary_hover, palette.accent_fill_hover);
            assert_eq!(theme.button_primary_active, palette.accent_fill_pressed);
            assert_eq!(theme.button_primary_foreground, palette.on_accent);
            assert_eq!(theme.button_secondary, palette.inset);
        }
    }

    #[test]
    /// Guard readable text (4.5:1) and focus ink (3:1) on every revised surface.
    fn porcelain_palette_contrast() {
        for dark in [false, true] {
            let p = Palette::for_dark(dark);
            for surface in [
                p.canvas, p.sidebar, p.titlebar, p.card, p.elevated, p.inset, p.selected,
            ] {
                assert!(contrast(p.text_primary, surface) >= 4.5);
                assert!(contrast(p.text_tertiary, surface) >= 4.5);
                assert!(contrast(p.accent_icon, surface) >= 3.);
            }
            for fill in [p.accent_fill, p.accent_fill_hover, p.accent_fill_pressed] {
                assert!(contrast(p.on_accent, fill) >= 4.5);
            }
            assert!(contrast(p.accent_on_soft, p.accent_soft) >= 4.5);
            for status in [p.success, p.warning, p.danger] {
                assert!(contrast(status, p.card) >= 4.5);
                assert!(contrast(p.on_status, status) >= 4.5);
            }
        }
    }

    /// WCAG relative luminance for opaque sRGB theme pairs.
    fn contrast(a: Hsla, b: Hsla) -> f32 {
        fn luminance(color: Hsla) -> f32 {
            let color = ::gpui::Rgba::from(color);
            let linear = |value: f32| {
                if value <= 0.04045 {
                    value / 12.92
                } else {
                    ((value + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * linear(color.r) + 0.7152 * linear(color.g) + 0.0722 * linear(color.b)
        }
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }
}
