// @author kongweiguang

//! Appearance preference and TaoVM theme tokens.
//!
//! The Apple HIG neutral palette defines one cobalt accent, distinct surface
//! levels and two explicit modes plus "follow system". The preference is a GPUI
//! global because menus dispatch actions while their popup owns focus. Theme
//! changes are written through the one function here so every window refreshes
//! from the same tokens; components never read a second palette.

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
    let dark = mode.is_dark();
    Theme::update(cx, |theme| {
        apply_palette(theme, Palette::for_dark(dark), dark)
    });
}

/// Keep the semantic and component-specific colors in step. Kit buttons read
/// `button_primary` and its state tokens, independently of `primary`.
///
/// The switch track uses `border_strong` so an off switch stays visible against
/// a near-white panel; the thumb matches the accent foreground. Scrollbar
/// tracks are fully transparent so they never paint an opaque strip, and text
/// selection derives from the accent icon at a controlled alpha so it stays
/// crisp without washing out the underlying glyphs. Radii follow a concentric
/// 6/10/10 ladder so nested surfaces share a common center.
fn apply_palette(theme: &mut Theme, palette: Palette, dark: bool) {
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
    theme.colors.selection = palette.accent_icon.alpha(if dark { 0.28 } else { 0.22 });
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
    theme.colors.scrollbar = palette.canvas.alpha(0.);
    theme.colors.scrollbar_thumb = palette.text_quaternary.alpha(0.45);
    theme.colors.scrollbar_thumb_hover = palette.text_tertiary.alpha(0.55);
    theme.colors.switch = palette.border_strong;
    theme.colors.switch_thumb = palette.on_accent;
    theme.colors.overlay = palette.overlay;
    theme.radius = px(6.);
    theme.radius_lg = px(10.);
    theme.window_radius = px(10.);
    theme.shadow = true;
    #[cfg(target_os = "windows")]
    {
        // Segoe UI gives DirectWrite a crisp Latin face and lets it pick the
        // matching Chinese fallback per glyph, instead of a single CJK font
        // rendering Latin text with wrong metrics.
        theme.font_family = "Segoe UI".into();
    }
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
    /// ladder, not an inversion of light. Both follow the Apple HIG neutral
    /// gray scale with a single cobalt accent; no warm beige or green tint.
    fn for_dark(dark: bool) -> Self {
        if dark {
            Self {
                titlebar: c(0x161618),
                sidebar: c(0x161618),
                canvas: c(0x1C1C1E),
                card: c(0x242426),
                elevated: c(0x2C2C2E),
                inset: c(0x202022),
                border: c(0x38383A),
                border_strong: c(0x5C5C60),
                border_soft: c(0x2C2C2E),
                text_primary: c(0xF5F5F7),
                text_tertiary: c(0xA1A1A6),
                text_quaternary: c(0x7C7C82),
                accent_icon: c(0x64B5FF),
                accent_text: c(0x78B8FF),
                accent_text_hover: c(0x9ECEFF),
                accent_on_soft: c(0x9ECEFF),
                accent_fill: c(0x1166C2),
                accent_fill_hover: c(0x1974D1),
                accent_fill_pressed: c(0x0D57A8),
                accent_soft: c(0x1B3250),
                on_accent: c(0xFFFFFF),
                on_status: c(0x111113),
                hover: c(0xF5F5F7).alpha(0.065),
                hover_fill: c(0x2E2E32),
                selected: c(0x1E3554),
                selected_border: c(0x2E4E78),
                success: c(0x5CE08C),
                warning: c(0xF8C456),
                danger: c(0xFF8A80),
                overlay: c(0x000000).alpha(0.56),
            }
        } else {
            Self {
                titlebar: c(0xF5F5F7),
                sidebar: c(0xF5F5F7),
                canvas: c(0xFFFFFF),
                card: c(0xF7F7FA),
                elevated: c(0xFFFFFF),
                inset: c(0xF0F0F5),
                border: c(0xE5E5EA),
                border_strong: c(0xC7C7CC),
                border_soft: c(0xEFEFF4),
                text_primary: c(0x1D1D1F),
                text_tertiary: c(0x57575E),
                text_quaternary: c(0x6E6E73),
                accent_icon: c(0x0066CC),
                accent_text: c(0x005BB7),
                accent_text_hover: c(0x004494),
                accent_on_soft: c(0x004D99),
                accent_fill: c(0x0066CC),
                accent_fill_hover: c(0x0055B3),
                accent_fill_pressed: c(0x004494),
                accent_soft: c(0xE8F2FF),
                on_accent: c(0xFFFFFF),
                on_status: c(0xFFFFFF),
                hover: c(0x1D1D1F).alpha(0.055),
                hover_fill: c(0xE9E9EF),
                selected: c(0xDCEBFF),
                selected_border: c(0xB8D6FA),
                success: c(0x16743A),
                warning: c(0x925009),
                danger: c(0xC41E22),
                overlay: c(0x111113).alpha(0.32),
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
        assert_eq!(light.accent_fill, c(0x0066CC));
        assert_eq!(light.canvas, c(0xFFFFFF));
        assert_eq!(light.selected, c(0xDCEBFF));
        assert_eq!(light.titlebar, c(0xF5F5F7));
        let dark = Palette::for_dark(true);
        assert_eq!(dark.canvas, c(0x1C1C1E));
        assert_eq!(dark.accent_icon, c(0x64B5FF));
        assert_eq!(dark.titlebar, c(0x161618));
        for (palette, dark) in [(light, false), (dark, true)] {
            let mut theme = Theme::default();
            apply_palette(&mut theme, palette, dark);
            assert_eq!(theme.button_primary, palette.accent_fill);
            assert_eq!(theme.button_primary_hover, palette.accent_fill_hover);
            assert_eq!(theme.button_primary_active, palette.accent_fill_pressed);
            assert_eq!(theme.button_primary_foreground, palette.on_accent);
            assert_eq!(theme.button_secondary, palette.inset);
            assert_eq!(theme.colors.switch, palette.border_strong);
            assert_eq!(theme.colors.switch_thumb, palette.on_accent);
            assert_eq!(theme.colors.scrollbar, palette.canvas.alpha(0.));
            assert_eq!(theme.radius, px(6.));
            assert_eq!(theme.radius_lg, px(10.));
            assert_eq!(theme.window_radius, px(10.));
        }
    }

    #[test]
    /// Guard readable text (4.5:1) and focus ink (3:1) on every revised surface.
    /// Both modes use the Apple HIG neutral ladder with a cobalt accent; the
    /// assertions cover every content-text, button and status pairing so a
    /// future token tweak cannot silently drop a pair below WCAG AA.
    fn apple_neutral_palette_contrast() {
        for dark in [false, true] {
            let p = Palette::for_dark(dark);
            for surface in [
                p.canvas, p.sidebar, p.titlebar, p.card, p.elevated, p.inset, p.selected,
            ] {
                assert!(
                    contrast(p.text_primary, surface) >= 4.5,
                    "text_primary on surface (dark={dark})"
                );
                assert!(
                    contrast(p.text_tertiary, surface) >= 4.5,
                    "text_tertiary on surface (dark={dark})"
                );
                assert!(
                    contrast(p.accent_icon, surface) >= 3.,
                    "accent_icon on surface (dark={dark})"
                );
            }
            for fill in [p.accent_fill, p.accent_fill_hover, p.accent_fill_pressed] {
                assert!(
                    contrast(p.on_accent, fill) >= 4.5,
                    "on_accent on accent fill (dark={dark})"
                );
            }
            assert!(
                contrast(p.accent_on_soft, p.accent_soft) >= 4.5,
                "accent_on_soft on accent_soft (dark={dark})"
            );
            assert!(
                contrast(p.accent_text, p.canvas) >= 4.5,
                "accent_text on canvas (dark={dark})"
            );
            assert!(
                contrast(p.accent_text, p.elevated) >= 4.5,
                "accent_text on elevated (dark={dark})"
            );
            for status in [p.success, p.warning, p.danger] {
                assert!(
                    contrast(status, p.card) >= 4.5,
                    "status on card (dark={dark})"
                );
                assert!(
                    contrast(p.on_status, status) >= 4.5,
                    "on_status on status (dark={dark})"
                );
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
