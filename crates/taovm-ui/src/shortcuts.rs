// @author kongweiguang

//! Keybinding strings and the labels shown in the about panel.
//!
//! Keeping both next to each other prevents the visual hint from drifting away
//! from the binding the window actually registers. macOS uses Command; the
//! other supported desktop host uses Control.

#[cfg(target_os = "macos")]
pub const TOGGLE_SIDEBAR: &str = "cmd-b";
#[cfg(not(target_os = "macos"))]
pub const TOGGLE_SIDEBAR: &str = "ctrl-b";

#[cfg(target_os = "macos")]
pub const FOCUS_SEARCH: &str = "cmd-f";
#[cfg(not(target_os = "macos"))]
pub const FOCUS_SEARCH: &str = "ctrl-f";

#[cfg(target_os = "macos")]
pub const CYCLE_APPEARANCE: &str = "cmd-shift-l";
#[cfg(not(target_os = "macos"))]
pub const CYCLE_APPEARANCE: &str = "ctrl-shift-l";

#[cfg(target_os = "macos")]
pub const TOGGLE_SIDEBAR_LABEL: &str = "⌘B";
#[cfg(not(target_os = "macos"))]
pub const TOGGLE_SIDEBAR_LABEL: &str = "Ctrl+B";

#[cfg(target_os = "macos")]
pub const FOCUS_SEARCH_LABEL: &str = "⌘F";
#[cfg(not(target_os = "macos"))]
pub const FOCUS_SEARCH_LABEL: &str = "Ctrl+F";

#[cfg(target_os = "macos")]
pub const CYCLE_APPEARANCE_LABEL: &str = "⌘⇧L";
#[cfg(not(target_os = "macos"))]
pub const CYCLE_APPEARANCE_LABEL: &str = "Ctrl+Shift+L";

pub const SHOW_ABOUT_LABEL: &str = "F1";
pub const CLOSE_OVERLAY_LABEL: &str = "Esc";

/// GPUI Kit's input context. TaoVM registers the two conflicting shortcuts at
/// this deeper context as well, so its root action wins over the library's
/// input-only Ctrl/Cmd+F and Escape bindings.
pub const INPUT_CONTEXT: &str = "Input";

/// One line per shortcut for the headless `--check` output.
///
/// This is generated from the same constants as keybinding registration, so a
/// future host port cannot accidentally document a different key.
pub fn summary() -> String {
    format!(
        "侧栏 {} · 搜索 {} · 外观 {} · 关于 {} · 关闭 {}",
        TOGGLE_SIDEBAR_LABEL,
        FOCUS_SEARCH_LABEL,
        CYCLE_APPEARANCE_LABEL,
        SHOW_ABOUT_LABEL,
        CLOSE_OVERLAY_LABEL
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// The about text and the registered binding are generated from the same
    /// constants; this pins both the content and the platform modifier.
    fn labels_are_platform_consistent() {
        let summary = summary();
        assert!(summary.contains(TOGGLE_SIDEBAR_LABEL));
        assert!(summary.contains(FOCUS_SEARCH_LABEL));
        assert!(summary.contains(CYCLE_APPEARANCE_LABEL));
        #[cfg(target_os = "macos")]
        assert!(TOGGLE_SIDEBAR_LABEL.starts_with('⌘'));
        #[cfg(not(target_os = "macos"))]
        assert!(TOGGLE_SIDEBAR_LABEL.starts_with("Ctrl+"));
    }
}
