// @author kongweiguang

//! TaoVM desktop entry.
//!
//! This binary owns platform startup: argument parsing, data-root resolution,
//! manager assembly, window bounds and keybinding registration. All visual content
//! and window-local interaction live in `taovm-ui`; persistence and use cases live
//! below the manager. Running the application never writes into the repository.

#![forbid(unsafe_code)]

use gpui_kit::component::TitleBar;
use gpui_kit::{
    App, AppContext as _, Bounds, Global, Pixels, Subscription, TitlebarOptions, WindowBounds,
    WindowId, WindowOptions, point, px, size,
};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use taovm_application::{LocalControlHost, WindowGeometry, WorkbenchPreferences};
use taovm_control::{ControlService, HostOptions, UnavailableControlHost};
use taovm_manager::Manager;
use taovm_manager::paths::default_data_root;
use taovm_ui::workbench::PreferencesSnapshot;
use taovm_ui::{PRODUCT_NAME, Workbench, appearance, shortcuts};

/// No-argument startup opens the window; the remaining modes are headless so a
/// supervising acceptance run can inspect the build without touching the
/// foreground desktop or creating a data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    Run,
    Check,
    Help,
}

/// Parsed command line. A data directory is optional and is only opened in Run
/// mode; Check and Help never create it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Command {
    mode: Mode,
    data_dir: Option<PathBuf>,
}

/// Parse the documented flags. `--data-dir` accepts both `--data-dir PATH` and
/// `--data-dir=PATH`; every other combination is rejected instead of being
/// silently ignored.
fn parse_args(arguments: Vec<String>) -> Result<Command, String> {
    let mut mode = Mode::Run;
    let mut data_dir = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        match argument.as_str() {
            "--check" => {
                if mode == Mode::Help {
                    return Err("--check 与 --help 不能同时使用".to_owned());
                }
                mode = Mode::Check;
            }
            "--help" | "-h" => {
                if mode == Mode::Check {
                    return Err("--check 与 --help 不能同时使用".to_owned());
                }
                mode = Mode::Help;
            }
            "--data-dir" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| "--data-dir 需要一个目录参数".to_owned())?;
                if value.is_empty() {
                    return Err("--data-dir 不能为空".to_owned());
                }
                data_dir = Some(PathBuf::from(value));
            }
            other if other.starts_with("--data-dir=") => {
                let value = &other["--data-dir=".len()..];
                if value.is_empty() {
                    return Err("--data-dir 不能为空".to_owned());
                }
                data_dir = Some(PathBuf::from(value));
            }
            other => return Err(format!("未知参数：{other}")),
        }
        index += 1;
    }
    Ok(Command { mode, data_dir })
}

/// Use the persisted logical window bounds when they are sane and still on a
/// visible display; otherwise center a 1280 x 800 default. This restores the last
/// position without letting an unplugged monitor hide the main window.
fn initial_bounds(cx: &App, preferences: &WorkbenchPreferences) -> Bounds<Pixels> {
    const DEFAULT_WIDTH: f32 = 1280.;
    const DEFAULT_HEIGHT: f32 = 800.;
    const EDGE_MARGIN: f32 = 32.;

    let Some(display) = cx.primary_display() else {
        let saved = preferences.window.and_then(WindowGeometry::sanitized);
        let (width, height) = saved
            .map(|geometry| (geometry.width, geometry.height))
            .unwrap_or((DEFAULT_WIDTH, DEFAULT_HEIGHT));
        let (x, y) = saved
            .map(|geometry| (geometry.x, geometry.y))
            .unwrap_or((60., 60.));
        return Bounds::new(point(px(x), px(y)), size(px(width), px(height)));
    };

    let visible = display.visible_bounds();
    let available_width = (visible.size.width.as_f32() - EDGE_MARGIN).max(320.);
    let available_height = (visible.size.height.as_f32() - EDGE_MARGIN).max(240.);
    let saved = preferences.window.and_then(WindowGeometry::sanitized);
    let width = saved
        .map(|geometry| geometry.width.min(available_width))
        .unwrap_or(DEFAULT_WIDTH.min(available_width));
    let height = saved
        .map(|geometry| geometry.height.min(available_height))
        .unwrap_or(DEFAULT_HEIGHT.min(available_height));
    let (origin_x, origin_y) = match saved {
        Some(geometry) => {
            let max_x = visible.origin.x.as_f32() + visible.size.width.as_f32() - width;
            let max_y = visible.origin.y.as_f32() + visible.size.height.as_f32() - height;
            (
                geometry.x.clamp(
                    visible.origin.x.as_f32(),
                    max_x.max(visible.origin.x.as_f32()),
                ),
                geometry.y.clamp(
                    visible.origin.y.as_f32(),
                    max_y.max(visible.origin.y.as_f32()),
                ),
            )
        }
        None => {
            let origin_x = visible.origin.x.as_f32() + (visible.size.width.as_f32() - width) / 2.;
            let origin_y = visible.origin.y.as_f32() + (visible.size.height.as_f32() - height) / 2.;
            (origin_x, origin_y)
        }
    };

    Bounds::new(
        point(px(origin_x), px(origin_y)),
        size(px(width), px(height)),
    )
}

/// Build window options that let `TitleBar` own dragging and native controls.
fn window_options(cx: &App, preferences: &WorkbenchPreferences) -> WindowOptions {
    let mut options = TitleBar::window_options();
    options.window_bounds = Some(WindowBounds::Windowed(initial_bounds(cx, preferences)));
    options.window_min_size = Some(size(px(790.), px(600.)));
    options.titlebar = Some(TitlebarOptions {
        title: Some(PRODUCT_NAME.into()),
        ..TitleBar::title_bar_options()
    });
    options
}

/// Store the main window id and keep the close subscription alive for the whole
/// application. Child windows do not keep the process alive on their own.
struct MainWindow(Option<WindowId>);
impl Global for MainWindow {}

/// The manager must outlive `run_app`'s setup so the data-root instance lock is
/// held for the whole process. The backend alone does not own it: dropping the
/// `Manager` early (as the P05 entry did) released the lock and let a second
/// manager bind the control pipe for the same data root.
struct ManagerLease(#[allow(dead_code)] Manager);
impl Global for ManagerLease {}

struct WindowLifecycle {
    _subscription: Subscription,
    _quit_subscription: Subscription,
}
impl Global for WindowLifecycle {}

/// Map a fatal startup/open failure to a process exit code. There is no usable
/// window to continue with, so a scripted run must see a non-zero status.
fn startup_failure_exit_code() -> i32 {
    1
}

/// Headless evidence path. It proves the binary starts, reports the host and the
/// exact shortcuts, and exits without opening a window or creating the data root.
fn print_check(command: &Command) {
    println!("{PRODUCT_NAME} {}", env!("CARGO_PKG_VERSION"));
    println!("host: {} {}", std::env::consts::OS, std::env::consts::ARCH);
    println!("window: 1280x800 default, clamped to the primary display; minimum 790x600");
    println!(
        "layout: sidebar 204-320 px, rail 58 px, detail stacks below 1150 px, rail below 900 px"
    );
    println!("shortcuts: {}", shortcuts::summary());
    println!(
        "AI control: 默认关闭；由工作台托管本地控制通道，可在 设置 → AI 与 MCP 中启用并逐个配对客户端"
    );
    println!(
        "MCP: taovm-mcp --stdio（每个客户端再加 --client-label）经本机命名管道调用同一管理器；本检查不启动通道、不配对、不调用客户端"
    );
    println!(
        "desktop: 安装阶段与正常运行共用的 QMP screendump 单帧窗口；关闭窗口不停止虚拟机，正常运行的启停/暂停/重启在机器页"
    );
    println!(
        "engine: 已安装到 Ready 的 macOS ARM64 可启动/暂停/继续/重启/关机；其它宿主或来宾保持明确不可用"
    );
    match command.data_dir.as_ref() {
        Some(path) => println!("data-dir: {}（仅打印，未创建）", path.display()),
        None => match default_data_root() {
            Ok(path) => println!("data-dir: {}（默认位置，未创建）", path.display()),
            Err(error) => println!("data-dir: 未确定（{error}）"),
        },
    }
    println!("安装/恢复入口仅在用户逐项确认后可用；--check 不打开窗口、不执行安装、不写入用户目录");
}

/// Print the documented entry-point surface without initializing GPUI.
fn print_help() {
    println!("{PRODUCT_NAME} {}", env!("CARGO_PKG_VERSION"));
    println!("用法: taovm-desktop [--data-dir <目录>] [--check | --help]");
    println!("  (无参数)              打开原生工作台窗口");
    println!("  --data-dir <目录>     使用隔离的数据根；默认使用本地用户 TaoVM 目录");
    println!("  --check               打印平台、窗口约束与键盘路径，不打开窗口、不创建目录");
    println!("  --help                显示本说明");
}

/// Resolve the root to open. Check/Help only print; Run opens it.
fn resolve_data_root(command: &Command) -> Result<PathBuf, String> {
    match command.data_dir.clone() {
        Some(path) => {
            if path.as_os_str().is_empty() {
                Err("数据目录不能为空".to_owned())
            } else {
                Ok(path)
            }
        }
        None => default_data_root(),
    }
}

/// Open the manager, restore preferences and run the native application.
fn run_app(root: PathBuf) {
    let manager = match Manager::open(root) {
        Ok(manager) => manager,
        Err(error) => {
            eprintln!("无法打开 TaoVM 数据目录：{error}");
            std::process::exit(startup_failure_exit_code());
        }
    };
    let backend = manager.backend();
    let host = backend.host_platform();
    let mut notices = manager.startup_notices();
    let preferences = match backend.load_preferences() {
        Ok(preferences) => preferences,
        Err(error) => {
            notices.push(format!(
                "工作台偏好无法读取（{}）；本次使用默认外观与侧栏设置",
                error.message()
            ));
            WorkbenchPreferences::default()
        }
    };
    let initial_appearance = appearance::AppearancePreference::from_stored(preferences.appearance);
    // Start the control host before the window so the CLI/MCP can already find it,
    // and keep the entry closed: running the workbench is not consent to AI
    // control. A startup failure does not stop the workbench; the settings page
    // shows the actual reason and the rest of the app keeps working.
    //
    // The host thread binds the Tokio named pipe inside its own runtime; the GPUI
    // main thread has no reactor, so this call only waits (bounded) for the
    // handshake. Never call `ManagerHost::open` here directly.
    let control_options = HostOptions::with_output(
        manager.data_root().clone(),
        manager.startup_notices(),
        |line| eprintln!("[control] {line}"),
    );
    let (control_service, control_failure) =
        match ControlService::start(control_options, backend.clone()) {
            Ok(service) => (Some(Arc::new(service)), None),
            Err(error) => {
                let rendered = error.render();
                notices.push(format!("本地控制通道未启动：{rendered}"));
                (None, Some(rendered))
            }
        };
    let control: Arc<dyn LocalControlHost> = match control_service.clone() {
        Some(service) => service,
        None => Arc::new(UnavailableControlHost::new(
            control_failure.unwrap_or_else(|| "本地控制通道未能启动".to_owned()),
            "修复启动提示中的问题后重新打开工作台；数据目录与同名通道必须在当前 Windows 用户下可用",
            manager.data_root(),
        )),
    };

    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            appearance::init_with(cx, initial_appearance);
            cx.bind_keys(Workbench::key_bindings());
            cx.set_global(MainWindow(None));
            // The data-root instance lock lives as long as this global. The pipe
            // host and every client call depend on there being exactly one owner.
            cx.set_global(ManagerLease(manager));

            let closed_subscription = cx.on_window_closed(|cx, window_id| {
                if cx
                    .try_global::<MainWindow>()
                    .and_then(|main| main.0)
                    .is_some_and(|id| id == window_id)
                {
                    cx.quit();
                }
            });

            // Flush the latest preferences from the background executor during
            // shutdown; the UI thread never opens or locks the file. Generation
            // checks in the store make an older in-flight write harmless.
            let backend_for_quit = backend.clone();
            let control_for_quit = control_service.clone();
            let quit_subscription = cx.on_app_quit(move |cx| {
                let snapshot = cx.try_global::<PreferencesSnapshot>().cloned();
                let backend = backend_for_quit.clone();
                let control = control_for_quit.clone();
                let async_cx = cx.to_async();
                async move {
                    if let Some(snapshot) = snapshot {
                        let _ = async_cx
                            .background_spawn(async move { backend.save_preferences(&snapshot.0) })
                            .await;
                    }
                    // Stop accepting, cancel in-flight requests and join the host
                    // thread. Doing this before GPUI tears down the window keeps a
                    // half-open pipe from outliving the process.
                    if let Some(control) = control {
                        let _ = async_cx
                            .background_spawn(async move { control.shutdown() })
                            .await;
                    }
                }
            });
            cx.set_global(WindowLifecycle {
                _subscription: closed_subscription,
                _quit_subscription: quit_subscription,
            });

            let backend_for_window = backend.clone();
            let control_for_window = control.clone();
            let preferences_for_window = preferences.clone();
            let notices_for_window = notices.clone();
            let opened =
                gpui_kit::open_window(window_options(cx, &preferences), cx, move |window, cx| {
                    cx.new(|cx| {
                        Workbench::new(
                            window,
                            cx,
                            backend_for_window,
                            control_for_window,
                            host,
                            preferences_for_window,
                            notices_for_window,
                        )
                    })
                });
            match opened {
                Ok((handle, workbench)) => {
                    let main_id = handle.window_id();
                    cx.set_global(MainWindow(Some(main_id)));
                    workbench.update(cx, |view, cx| view.start(cx));
                }
                Err(error) => {
                    eprintln!("无法创建 TaoVM 主窗口: {error}");
                    std::process::exit(startup_failure_exit_code());
                }
            }
        });
}

/// Keep headless modes out of the GUI path so `--check`/`--help` can run in a
/// terminal-only session without touching the desktop.
fn main() -> ExitCode {
    let command = match parse_args(std::env::args().skip(1).collect()) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("{message}");
            print_help();
            return ExitCode::from(2);
        }
    };
    match command.mode {
        Mode::Help => {
            print_help();
            ExitCode::SUCCESS
        }
        Mode::Check => {
            print_check(&command);
            ExitCode::SUCCESS
        }
        Mode::Run => match resolve_data_root(&command) {
            Ok(root) => {
                run_app(root);
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(2)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The entry point accepts only documented flags; a typo must fail instead of
    /// being ignored by a headless acceptance run.
    #[test]
    fn parses_documented_flags() {
        assert_eq!(
            parse_args(Vec::new()).unwrap(),
            Command {
                mode: Mode::Run,
                data_dir: None
            }
        );
        assert_eq!(
            parse_args(vec!["--check".into()]).unwrap(),
            Command {
                mode: Mode::Check,
                data_dir: None
            }
        );
        assert_eq!(
            parse_args(vec!["--help".into()]).unwrap(),
            Command {
                mode: Mode::Help,
                data_dir: None
            }
        );
        assert!(parse_args(vec!["--check".into(), "--help".into()]).is_err());
        assert!(parse_args(vec!["--unknown".into()]).is_err());
        assert!(parse_args(vec!["--data-dir".into()]).is_err());
    }

    /// Both data-dir spellings must resolve to the same command and never create
    /// or read the path during parsing.
    #[test]
    fn parses_data_dir_without_touching_it() {
        let separated = parse_args(vec![
            "--data-dir".into(),
            "C:\\tmp\\taovm-p05".into(),
            "--check".into(),
        ])
        .unwrap();
        let joined = parse_args(vec![
            "--check".into(),
            "--data-dir=C:\\tmp\\taovm-p05".into(),
        ])
        .unwrap();
        assert_eq!(
            separated.data_dir,
            Some(PathBuf::from("C:\\tmp\\taovm-p05"))
        );
        assert_eq!(joined.data_dir, separated.data_dir);
        assert_eq!(joined.mode, Mode::Check);
    }

    /// A startup failure must exit non-zero even on hosts where a normal quit
    /// exits zero; pin the explicit status.
    #[test]
    fn startup_failure_exit_code_is_one() {
        assert_eq!(startup_failure_exit_code(), 1);
    }

    /// The reviewed appearance values map one-to-one into persisted preferences.
    #[test]
    fn appearance_modes_round_trip() {
        for mode in [
            taovm_application::AppearanceMode::System,
            taovm_application::AppearanceMode::Light,
            taovm_application::AppearanceMode::Dark,
        ] {
            let preference = appearance::AppearancePreference::from_stored(mode);
            assert_eq!(preference.stored(), mode);
        }
    }
}
