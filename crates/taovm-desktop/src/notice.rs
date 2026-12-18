// @author kongweiguang

//! Native feedback for a launch that cannot reach the workbench.
//!
//! Why this module exists: a `.lnk` (or a second double-click of the executable)
//! starts the desktop without a console window the user is watching. Every
//! failure before the workbench window exists — missing data root, occupied
//! control channel, rejected or moved descriptor, another instance already
//! running — used to be one stderr line that flashed and disappeared, so the user
//! could not tell a broken shortcut from a slow start.
//!
//! Three outputs, in order of reliability:
//!
//! 1. a bounded, append-only line in `<root>/logs/launch.log` — only when the root
//!    is writable and not a link; a missing root is never created just to log,
//! 2. stderr, unchanged, for terminal launches and supervisors,
//! 3. a small native window with the reason and a close button.
//!
//! Boundaries: this module runs only on failure paths, never reads the
//! descriptor, never decides anything about authorization, and writes no secret.
//! It performs no process management and no shell invocation; the window is the
//! product's own GPUI stack, not a spawned dialog.

use std::path::{Path, PathBuf};

/// Upper bound for the launch log. The file only ever holds pre-window failures,
/// so a cap keeps a repeatedly double-clicked broken shortcut from growing
/// without limit in a user profile.
pub(super) const MAX_LAUNCH_LOG_BYTES: u64 = 64 * 1024;

/// One user-visible launch failure.
///
/// `message` is the exact sentence the user should read; `detail` carries the
/// actionable next step (for example "重新从管理应用导出"). Neither field may
/// contain a pairing code or a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LaunchProblem {
    pub title: String,
    pub message: String,
    pub detail: Option<String>,
}

impl LaunchProblem {
    /// Build a problem with a fixed title and one next step.
    pub(super) fn new(message: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            title: "TaoVM 无法完成这次启动".to_owned(),
            message: message.into(),
            detail: Some(detail.into()),
        }
    }

    /// Single-line form for stderr and the log: newlines are folded to spaces so
    /// one failure is always exactly one line.
    pub(super) fn one_line(&self) -> String {
        let mut text = format!("{}：{}", self.title, self.message);
        if let Some(detail) = self.detail.as_deref() {
            text.push('（');
            text.push_str(detail);
            text.push('）');
        }
        text.replace(['\r', '\n'], " ")
    }
}

/// Append one line to `<root>/logs/launch.log` and return its path.
///
/// Why not create the root: a shortcut whose root was deleted must report the
/// problem, not silently create an empty profile. A `logs` directory that is a
/// link or reparse point is refused for the same reason the rest of the product
/// refuses them: the log must not be written through an unknown target. Every
/// failure here is non-fatal — the stderr line and the window still happen.
pub(super) fn append_launch_log(root: &Path, problem: &LaunchProblem) -> Option<PathBuf> {
    if !root.is_dir() {
        return None;
    }
    let directory = root.join("logs");
    match std::fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => return None,
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(&directory).ok()?;
        }
        Err(_) => return None,
    }
    let path = directory.join("launch.log");
    let existing = std::fs::symlink_metadata(&path).ok();
    if let Some(metadata) = existing.as_ref()
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return None;
    }
    let oversized = existing
        .as_ref()
        .is_some_and(|metadata| metadata.len() >= MAX_LAUNCH_LOG_BYTES);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true);
    if oversized {
        // Rotate instead of growing forever: the newest failure is the useful one.
        options.truncate(true);
    } else {
        options.append(true);
    }
    let mut file = options.open(&path).ok()?;
    use std::io::Write as _;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_millis())
        .unwrap_or_default();
    let line = if oversized {
        format!("--- log 已按 {MAX_LAUNCH_LOG_BYTES} 字节上限轮换 ---\n")
    } else {
        String::new()
    };
    let entry = format!("{line}{stamp} {}\n", problem.one_line());
    file.write_all(entry.as_bytes()).ok()?;
    Some(path)
}

/// Report one launch failure: log when possible, always stderr, then the window.
///
/// Returns whether the native window could be shown. A `false` return means the
/// user is left with stderr only (for example when no display is available); the
/// caller still exits with a failure code, so a script can detect the failure.
pub(super) fn report(root: Option<&Path>, problem: &LaunchProblem) -> bool {
    let log = root.and_then(|root| append_launch_log(root, problem));
    report_stderr(problem);
    if let Some(path) = log {
        eprintln!("（详情已追加到 {}）", path.display());
    }
    // A display-less session or a broken graphics stack must not turn a clear
    // failure into a panic with an unrelated exit code: the window is the third
    // layer of feedback, not a requirement for reporting.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| show_window(problem))).unwrap_or(false)
}

/// stderr-only form, for a supervised, scripted or captured launch — an explicit
/// `--data-dir` without a shortcut, or any launch whose stderr is redirected. It
/// must not block on a window, so it writes the same log line and stderr sentence
/// and returns.
pub(super) fn report_without_window(root: Option<&Path>, problem: &LaunchProblem) {
    let log = root.and_then(|root| append_launch_log(root, problem));
    report_stderr(problem);
    if let Some(path) = log {
        eprintln!("（详情已追加到 {}）", path.display());
    }
}

/// The stderr line itself, shared by both report forms.
fn report_stderr(problem: &LaunchProblem) {
    eprintln!("{}", problem.one_line());
}

/// Show the failure in a small native window and return once it is closed.
///
/// Why the product's own window instead of a system dialog: a Win32 message box
/// needs a new `unsafe` FFI module, and the architecture gate only permits the two
/// reviewed modules. Reusing GPUI keeps this path in safe Rust and in the same
/// visual language as the rest of the product.
fn show_window(problem: &LaunchProblem) -> bool {
    use ::gpui::{
        AppContext as _, Context, FocusHandle, Focusable, IntoElement, ParentElement as _, Render,
        SharedString, Styled as _, Window, WindowBounds, div, px, size,
    };
    use gpui_kit::TitlebarOptions;
    use gpui_kit::component::{
        ActiveTheme as _, Sizable as _, StyledExt as _, TitleBar,
        button::{Button, ButtonVariants as _},
        h_flex, v_flex,
    };
    use taovm_ui::{appearance, components, titlebar};

    struct NoticeWindow(Option<::gpui::WindowId>);
    impl ::gpui::Global for NoticeWindow {}

    struct NoticeLifecycle {
        _closed: ::gpui::Subscription,
    }
    impl ::gpui::Global for NoticeLifecycle {}

    struct NoticeView {
        title: SharedString,
        message: SharedString,
        detail: Option<SharedString>,
        focus: FocusHandle,
    }

    impl Focusable for NoticeView {
        /// A dedicated handle so the window has one focus target; the close button
        /// takes it when clicked.
        fn focus_handle(&self, _: &::gpui::App) -> FocusHandle {
            self.focus.clone()
        }
    }

    impl Render for NoticeView {
        /// Shared draggable chrome, the exact reason, the next step, and one action.
        fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
            let left = h_flex()
                .items_center()
                .gap_2()
                .child(components::themed_brand_mark(px(18.), cx))
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .text_color(cx.theme().foreground)
                        .child(self.title.clone()),
                )
                .into_any_element();
            let title_bar = titlebar::window_title_bar("notice-titlebar", left, None, window, cx);
            v_flex()
                .size_full()
                .bg(cx.theme().background)
                .child(title_bar)
                .child(
                    v_flex()
                        .flex_1()
                        .gap_3()
                        .p_6()
                        .child(
                            div()
                                .text_size(px(components::TEXT_BODY))
                                .line_height(px(20.))
                                .text_color(cx.theme().foreground)
                                .child(self.message.clone()),
                        )
                        .children(self.detail.clone().map(|detail| {
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .line_height(px(18.))
                                .text_color(cx.theme().muted_foreground)
                                .child(detail)
                        }))
                        .child(
                            h_flex().w_full().justify_end().pt_2().child(
                                Button::new("launch-notice-close")
                                    .primary()
                                    .small()
                                    .label("关闭")
                                    .on_click(cx.listener(|_this, _, window, cx| {
                                        window.remove_window();
                                        cx.quit();
                                    })),
                            ),
                        ),
                )
        }
    }

    let title = SharedString::from(problem.title.clone());
    let message = SharedString::from(problem.message.clone());
    let detail = problem.detail.clone().map(SharedString::from);

    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            appearance::init_with(
                cx,
                appearance::AppearancePreference::from_stored(
                    taovm_application::AppearanceMode::System,
                ),
            );
            cx.set_global(NoticeWindow(None));
            let closed = cx.on_window_closed(|cx, window_id| {
                if cx
                    .try_global::<NoticeWindow>()
                    .and_then(|window| window.0)
                    .is_some_and(|id| id == window_id)
                {
                    cx.quit();
                }
            });
            cx.set_global(NoticeLifecycle { _closed: closed });
            let mut options = TitleBar::window_options();
            options.window_bounds = Some(WindowBounds::Windowed(::gpui::Bounds::new(
                ::gpui::point(px(120.), px(120.)),
                size(px(560.), px(320.)),
            )));
            options.window_min_size = Some(size(px(420.), px(240.)));
            options.titlebar = Some(TitlebarOptions {
                title: Some("TaoVM".into()),
                ..TitleBar::title_bar_options()
            });
            let opened = gpui_kit::open_window(options, cx, move |window, cx| {
                let entity = cx.new(|cx| NoticeView {
                    title,
                    message,
                    detail,
                    focus: cx.focus_handle(),
                });
                let focus = entity.read(cx).focus.clone();
                window.focus(&focus, cx);
                entity
            });
            match opened {
                Ok((handle, _)) => {
                    cx.set_global(NoticeWindow(Some(handle.window_id())));
                }
                Err(_) => cx.quit(),
            }
        });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary root that removes only itself.
    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "taovm-launch-notice-{label}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// One failure becomes exactly one appended line with time and reason.
    #[test]
    fn launch_log_appends_one_line_per_failure() {
        let root = TempRoot::new("append");
        let problem = LaunchProblem::new("工作台已在运行", "切换到已打开的窗口");
        let path = append_launch_log(&root.0, &problem).expect("log path");
        assert_eq!(path, root.0.join("logs").join("launch.log"));
        append_launch_log(&root.0, &problem).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.contains("工作台已在运行"));
        assert!(text.contains("切换到已打开的窗口"));
        // One entry never spans lines, even when the message contained one.
        let multiline = LaunchProblem::new("第一行\n第二行", "下一步\r\n再试");
        append_launch_log(&root.0, &multiline).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");
    }

    /// A missing root is reported, not created: a stale shortcut must not leave an
    /// empty profile behind.
    #[test]
    fn launch_log_never_creates_the_data_root() {
        let root = TempRoot::new("missing");
        let missing = root.0.join("deleted-profile");
        let problem = LaunchProblem::new("数据根不存在", "重新导出快捷方式");
        assert!(append_launch_log(&missing, &problem).is_none());
        assert!(!missing.exists());
    }

    /// The log stays bounded: a full log is rotated instead of growing forever.
    #[test]
    fn launch_log_rotates_at_the_cap() {
        let root = TempRoot::new("rotate");
        let directory = root.0.join("logs");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("launch.log");
        std::fs::write(&path, vec![b'x'; MAX_LAUNCH_LOG_BYTES as usize]).unwrap();
        let problem = LaunchProblem::new("轮换", "保留最新一条");
        append_launch_log(&root.0, &problem).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.len() < MAX_LAUNCH_LOG_BYTES as usize + 4096);
        assert!(text.contains("轮换"));
        assert!(text.contains("log 已按"));
    }

    /// The single-line form keeps the title, the reason and the next step.
    #[test]
    fn one_line_form_joins_every_field() {
        let problem = LaunchProblem::new("描述文件无法读取", "重新导出");
        let line = problem.one_line();
        assert!(line.starts_with("TaoVM 无法完成这次启动："));
        assert!(line.contains("描述文件无法读取"));
        assert!(line.contains("（重新导出）"));
    }
}
