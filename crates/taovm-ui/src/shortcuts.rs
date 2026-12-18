// @author kongweiguang

//! Keybinding strings and the labels shown in the about panel.
//!
//! Keeping both next to each other prevents the visual hint from drifting away
//! from the binding the window actually registers. macOS uses Command; the
//! other supported desktop host uses Control.

#[cfg(target_os = "macos")]
pub const NEW_MACHINE: &str = "cmd-n";
#[cfg(not(target_os = "macos"))]
pub const NEW_MACHINE: &str = "ctrl-n";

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

#[cfg(target_os = "macos")]
pub const NEW_MACHINE_LABEL: &str = "⌘N";
#[cfg(not(target_os = "macos"))]
pub const NEW_MACHINE_LABEL: &str = "Ctrl+N";

pub const RENAME_SELECTED_LABEL: &str = "F2";

/// 列表持焦时打开所选虚拟机的桌面。
pub const OPEN_DESKTOP_LABEL: &str = "Enter";

/// 列表获得焦点时移动所选机器在手动顺序中的位置。macOS 的 Alt 写作 Option，
/// 与工具栏提示保持一致；不另设全局绑定，以免在输入框里劫持上下键。
#[cfg(target_os = "macos")]
pub const MOVE_MACHINE_UP_LABEL: &str = "⌥↑";
#[cfg(not(target_os = "macos"))]
pub const MOVE_MACHINE_UP_LABEL: &str = "Alt+↑";

#[cfg(target_os = "macos")]
pub const MOVE_MACHINE_DOWN_LABEL: &str = "⌥↓";
#[cfg(not(target_os = "macos"))]
pub const MOVE_MACHINE_DOWN_LABEL: &str = "Alt+↓";

pub const SHOW_ABOUT_LABEL: &str = "F1";
pub const CLOSE_OVERLAY_LABEL: &str = "Esc";

/// GPUI Kit's input context. TaoVM registers the two conflicting shortcuts at
/// this deeper context as well, so its root action wins over the library's
/// input-only Ctrl/Cmd+F and Escape bindings.
pub const INPUT_CONTEXT: &str = "Input";

/// Key context attached to the Workbench root. Workbench-scoped shortcuts
/// (sidebar toggle, search focus, new machine, rename, about) only fire when
/// this context is on the focus stack, so they never intercept keys typed into
/// a guest console or app-proxy window.
pub const CONTEXT_WORKBENCH: &str = "TaoVMWorkbench";

/// Key context attached to the Settings window root. Escape and appearance
/// cycling work here without leaking into guest input surfaces.
pub const CONTEXT_SETTINGS: &str = "TaoVMSettings";

/// Key context attached to the Wizard window root. Escape closes the wizard
/// only while the wizard owns focus.
pub const CONTEXT_WIZARD: &str = "TaoVMWizard";

/// Key context attached to guest-input windows (DesktopView, AppsWindowView).
/// No host shortcut is bound at this context, so every key — including Escape
/// and Ctrl/Cmd+Shift+L — passes straight through to the guest VM.
pub const CONTEXT_GUEST_INPUT: &str = "TaoVMGuestInput";

/// One line per shortcut for the headless `--check` output.
///
/// Keep the headless and in-app shortcut labels in sync, including list actions.
pub fn summary() -> String {
    format!(
        "新建 {} · 重命名 {} · 打开桌面 {}（列表） · 侧栏 {} · 搜索 {} · 外观 {} · 关于 {} · 关闭 {} · 手动排序 {} / {}",
        NEW_MACHINE_LABEL,
        RENAME_SELECTED_LABEL,
        OPEN_DESKTOP_LABEL,
        TOGGLE_SIDEBAR_LABEL,
        FOCUS_SEARCH_LABEL,
        CYCLE_APPEARANCE_LABEL,
        SHOW_ABOUT_LABEL,
        CLOSE_OVERLAY_LABEL,
        MOVE_MACHINE_UP_LABEL,
        MOVE_MACHINE_DOWN_LABEL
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
        assert!(summary.contains(NEW_MACHINE_LABEL));
        assert!(summary.contains(RENAME_SELECTED_LABEL));
        assert!(summary.contains(FOCUS_SEARCH_LABEL));
        assert!(summary.contains(CYCLE_APPEARANCE_LABEL));
        // 键盘排序提示必须与真正生效的修饰键一致：列表只接受 Alt（macOS 为 Option）。
        assert!(summary.contains(MOVE_MACHINE_UP_LABEL));
        assert!(summary.contains(MOVE_MACHINE_DOWN_LABEL));
        #[cfg(target_os = "macos")]
        assert!(MOVE_MACHINE_UP_LABEL.starts_with('⌥'));
        #[cfg(not(target_os = "macos"))]
        assert!(MOVE_MACHINE_UP_LABEL.starts_with("Alt+"));
        #[cfg(target_os = "macos")]
        assert!(TOGGLE_SIDEBAR_LABEL.starts_with('⌘'));
        #[cfg(not(target_os = "macos"))]
        assert!(TOGGLE_SIDEBAR_LABEL.starts_with("Ctrl+"));
    }

    #[test]
    /// No host shortcut may be registered with a `None` context. A global
    /// binding would intercept keys — Escape, Ctrl/Cmd+Shift+L, Ctrl/Cmd+F —
    /// while the user types inside a guest console, because GPUI matches
    /// context-free bindings at every focus depth. Every binding must name an
    /// explicit window context so guest-input surfaces receive keys natively.
    fn no_binding_uses_a_global_context() {
        let bindings = crate::workbench::Workbench::key_bindings();
        assert!(
            !bindings.is_empty(),
            "key_bindings must return at least one binding"
        );
        for binding in &bindings {
            assert!(
                binding.predicate().is_some(),
                "binding for '{}' must declare an explicit context, not None",
                binding.action().name()
            );
        }
    }

    #[test]
    /// The four window contexts are distinct so a binding scoped to one window
    /// can never accidentally match another window's focus stack.
    fn window_contexts_are_distinct() {
        let contexts = [
            CONTEXT_WORKBENCH,
            CONTEXT_SETTINGS,
            CONTEXT_WIZARD,
            CONTEXT_GUEST_INPUT,
        ];
        for (i, a) in contexts.iter().enumerate() {
            for b in contexts.iter().skip(i + 1) {
                assert_ne!(a, b, "contexts must be unique: {a} == {b}");
            }
        }
    }
}
