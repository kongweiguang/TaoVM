// @author kongweiguang

//! TaoVM desktop entry.
//!
//! This binary owns platform startup: application init, window bounds, custom
//! title bar options and keybinding registration. All visual content and
//! window-local interaction live in `taovm-ui`.

#![forbid(unsafe_code)]

use gpui_kit::component::TitleBar;
use gpui_kit::{
    App, AppContext as _, Bounds, Global, Pixels, Subscription, TitlebarOptions, WindowBounds,
    WindowOptions, point, px, size,
};
use std::process::ExitCode;
use taovm_ui::{PRODUCT_NAME, Workbench, appearance, shortcuts};

/// No-argument startup opens the window; the remaining modes are headless so a
/// supervising acceptance run can inspect the build without touching the
/// foreground desktop.
enum Mode {
    Run,
    Check,
    Help,
}

/// Parse only the two documented flags. Rejecting extra arguments keeps the
/// entry point from silently accepting a future flag that has no behavior.
fn parse_mode(arguments: Vec<String>) -> Result<Mode, String> {
    match arguments.as_slice() {
        [] => Ok(Mode::Run),
        [flag] if flag == "--check" => Ok(Mode::Check),
        [flag] if flag == "--help" || flag == "-h" => Ok(Mode::Help),
        _ => Err(format!("未知参数：{}", arguments.join(" "))),
    }
}

/// Use a 1280 x 800 logical default, clamped to the usable area of the primary
/// display. This keeps the window inside small high-DPI screens instead of
/// scaling the application or changing the system's DPI settings.
fn initial_bounds(cx: &App) -> Bounds<Pixels> {
    const DEFAULT_WIDTH: f32 = 1280.;
    const DEFAULT_HEIGHT: f32 = 800.;
    const EDGE_MARGIN: f32 = 32.;

    let Some(display) = cx.primary_display() else {
        return Bounds::new(
            point(px(60.), px(60.)),
            size(px(DEFAULT_WIDTH), px(DEFAULT_HEIGHT)),
        );
    };

    let visible = display.visible_bounds();
    let available_width = (visible.size.width.as_f32() - EDGE_MARGIN).max(320.);
    let available_height = (visible.size.height.as_f32() - EDGE_MARGIN).max(240.);
    let width = DEFAULT_WIDTH.min(available_width);
    let height = DEFAULT_HEIGHT.min(available_height);
    let origin_x = visible.origin.x.as_f32() + (visible.size.width.as_f32() - width) / 2.;
    let origin_y = visible.origin.y.as_f32() + (visible.size.height.as_f32() - height) / 2.;

    Bounds::new(
        point(px(origin_x), px(origin_y)),
        size(px(width), px(height)),
    )
}

/// Build window options that let `TitleBar` own dragging and the native
/// controls while the application owns the visual title bar.
fn window_options(cx: &App) -> WindowOptions {
    let mut options = TitleBar::window_options();
    options.window_bounds = Some(WindowBounds::Windowed(initial_bounds(cx)));
    options.window_min_size = Some(size(px(560.), px(360.)));
    options.titlebar = Some(TitlebarOptions {
        title: Some(PRODUCT_NAME.into()),
        ..TitleBar::title_bar_options()
    });
    options
}

/// Keep the window-closed subscription alive for the whole application.
///
/// GPUI subscriptions are RAII: dropping the value unregisters the callback.
/// A global is the smallest owner that lives exactly as long as the app and
/// avoids leaking the subscription for a single-window shell.
struct WindowLifecycle {
    _subscription: Subscription,
}

impl Global for WindowLifecycle {}

/// A single-window TaoVM process must not outlive its main window. The future
/// multi-window workbench can relax this rule deliberately; until then, a
/// normal close is a normal process exit.
fn should_quit_after_window_close(remaining_windows: usize) -> bool {
    remaining_windows == 0
}

/// Map a fatal startup failure to a process exit code. `open_window` can fail
/// before any window or user state exists, so we terminate immediately instead
/// of relying on platform-specific quit behavior (macOS `NSApp terminate`
/// normally exits 0). This constant is factored out so the value is testable
/// without exiting the test process.
fn startup_failure_exit_code() -> i32 {
    1
}

/// Initialize GPUI, register lifecycle and appearance handlers, then open the
/// only window. `gpui_kit::init` must precede appearance init because it installs
/// the `Theme` global. A failed `open_window` is fatal: there is no window to
/// continue with and a scripted acceptance must see a non-zero status.
fn run_app() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            appearance::init(cx);
            cx.bind_keys(Workbench::key_bindings());

            let closed_subscription = cx.on_window_closed(|cx, _window_id| {
                if should_quit_after_window_close(cx.windows().len()) {
                    cx.quit();
                }
            });
            cx.set_global(WindowLifecycle {
                _subscription: closed_subscription,
            });

            if let Err(error) = gpui_kit::open_window(window_options(cx), cx, |window, cx| {
                cx.new(|cx| Workbench::new(window, cx))
            }) {
                eprintln!("无法创建 TaoVM 主窗口: {error}");
                std::process::exit(startup_failure_exit_code());
            }
        });
}

/// Headless evidence path. It proves the binary starts, reports its host and
/// the exact shortcuts, and exits without creating a window or touching user
/// data. This is what a background desktop acceptance can run first.
fn print_check() {
    println!("{PRODUCT_NAME} {}", env!("CARGO_PKG_VERSION"));
    println!("host: {} {}", std::env::consts::OS, std::env::consts::ARCH);
    println!("window: 1280x800 default, clamped to the primary display; minimum 560x360");
    println!("layout: compact below 860x560; sidebar remains collapsible with its shortcut");
    println!("lifecycle: startup failure exits 1; closing the last window quits the process");
    println!("shortcuts: {}", shortcuts::summary());
    println!("当前版本不创建虚拟机；--check 不打开窗口");
}

/// Print the documented entry-point surface without initializing GPUI.
fn print_help() {
    println!("{PRODUCT_NAME} {}", env!("CARGO_PKG_VERSION"));
    println!("用法: taovm-desktop [--check | --help]");
    println!("  (无参数)  打开原生工作台窗口");
    println!("  --check   只打印平台、窗口约束与键盘路径，不打开窗口");
    println!("  --help    显示本说明");
}

/// Keep GUI startup out of the CLI parse path so `--check`/`--help` can run in
/// a terminal-only session.
fn main() -> ExitCode {
    match parse_mode(std::env::args().skip(1).collect()) {
        Ok(Mode::Run) => {
            run_app();
            ExitCode::SUCCESS
        }
        Ok(Mode::Check) => {
            print_check();
            ExitCode::SUCCESS
        }
        Ok(Mode::Help) => {
            print_help();
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            print_help();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// `--check` and `--help` must stay terminal-only; accepting an unknown
    /// flag would make a future headless call ambiguous.
    fn accepts_only_the_documented_flags() {
        assert!(matches!(parse_mode(Vec::new()), Ok(Mode::Run)));
        assert!(matches!(
            parse_mode(vec!["--check".into()]),
            Ok(Mode::Check)
        ));
        assert!(matches!(parse_mode(vec!["--help".into()]), Ok(Mode::Help)));
        assert!(parse_mode(vec!["--check".into(), "--help".into()]).is_err());
        assert!(parse_mode(vec!["--unknown".into()]).is_err());
    }

    #[test]
    /// The last-window callback is the only thing that turns a normal close
    /// into process exit; pin the boundary so a second window is not broken.
    fn only_the_last_window_requests_quit() {
        assert!(should_quit_after_window_close(0));
        assert!(!should_quit_after_window_close(1));
        assert!(!should_quit_after_window_close(2));
    }

    #[test]
    /// A startup failure must exit 1 even on hosts where the normal quit path
    /// exits 0; pin the explicit fatal status used by `process::exit`.
    fn startup_failure_exit_code_is_one() {
        assert_eq!(startup_failure_exit_code(), 1);
    }
}
