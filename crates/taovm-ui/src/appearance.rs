// @author kongweiguang

//! Appearance preference and the only place that mutates the GPUI theme.
//!
//! P03 has two explicit modes plus "follow system". The preference is a GPUI
//! global instead of view state because the appearance menu dispatches actions
//! while its popup owns focus; a global handler still runs reliably, and every
//! window refreshes from the same source of truth.

use crate::actions::{CycleAppearance, FollowSystem, SwitchToDark, SwitchToLight};
use gpui::{App, Global, WindowAppearance};
use gpui_kit::component::{Theme, ThemeMode};

/// The persisted shape of the appearance choice.
///
/// P03 keeps this in memory: persistence needs the configuration repository
/// that P04 introduces, and writing a user file from a UI callback would break
/// the "no blocking IO on the UI thread" rule. The enum is already the shape a
/// later repository can serialize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppearancePreference {
    /// Resolve to light or dark whenever the window reports a new appearance.
    #[default]
    System,
    Light,
    Dark,
}

/// Make the preference readable from any window or action handler without
/// threading a view handle through the menu closure.
impl Global for AppearancePreference {}

/// Preference behavior is kept on one small type so the menu, shortcut,
/// observer and tests all resolve modes through the same function.
impl AppearancePreference {
    /// Menu order. "Follow system" comes first because it is the default and
    /// the least surprising choice on a fresh install.
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    /// Human-readable label used by the title bar tooltip and sidebar row.
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "跟随系统",
            Self::Light => "浅色",
            Self::Dark => "深色",
        }
    }

    /// Convert the preference to a concrete theme mode.
    ///
    /// This is pure and therefore unit-tested without a window. GPUI reports
    /// both vibrant variants; both collapse to their base light/dark mode.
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

    /// Cycle used by the keyboard shortcut and the menu's final item.
    ///
    /// System -> Light -> Dark -> System keeps "follow system" reachable
    /// without a separate reset command.
    pub const fn next(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }
}

/// Read the current preference, falling back to the default before init.
///
/// `try_global` keeps construction order harmless for tests and for a future
/// second window created before `init` runs.
pub fn current(cx: &App) -> AppearancePreference {
    cx.try_global::<AppearancePreference>()
        .copied()
        .unwrap_or_default()
}

/// Initialize the preference and register global appearance handlers.
///
/// Must run after `gpui_kit::init(cx)`, which installs the `Theme` global.
/// Handlers call `Theme::change(..., None, cx)` so they do not need a window;
/// GPUI refreshes every open window from the shared theme.
pub fn init(cx: &mut App) {
    if !cx.has_global::<AppearancePreference>() {
        cx.set_global(AppearancePreference::System);
    }

    // Start from the platform appearance instead of the hard-coded light
    // theme that `gpui_kit::init` installs. The window created next will sync
    // again with its own reported appearance.
    let mode = current(cx).resolve(cx.window_appearance());
    Theme::change(mode, None, cx);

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
/// Calling `set_global` first means a refresh triggered by `Theme::change`
/// already observes the new preference. If the resolved mode did not change we
/// still refresh windows so check marks and the sidebar label update.
pub fn set_preference(preference: AppearancePreference, cx: &mut App) {
    cx.set_global(preference);
    let mode = preference.resolve(cx.window_appearance());
    if Theme::global(cx).mode != mode {
        Theme::change(mode, None, cx);
    } else {
        cx.refresh_windows();
    }
}

/// React to a window's system appearance change.
///
/// Explicit light/dark choices are not overwritten. Only "follow system" reads
/// the new value; using the window argument avoids a second platform query.
pub fn sync_system_appearance(system: WindowAppearance, cx: &mut App) {
    if current(cx) != AppearancePreference::System {
        return;
    }
    let mode = AppearancePreference::System.resolve(system);
    if Theme::global(cx).mode != mode {
        Theme::change(mode, None, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Explicitly following the system must not get stuck on the light theme
    /// that `gpui_kit::init` installs before the first window exists.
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
    /// A user choice must survive later system appearance changes; this is the
    /// rule the window observer relies on.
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
    /// returning to the default, or users cannot undo a mode change.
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
    /// A fresh session should honor the OS theme rather than forcing light.
    fn default_is_follow_system() {
        assert_eq!(
            AppearancePreference::default(),
            AppearancePreference::System
        );
    }
}
