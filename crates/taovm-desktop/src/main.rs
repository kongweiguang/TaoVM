// @author kongweiguang

//! TaoVM desktop entry.
//!
//! This binary owns platform startup: argument parsing, data-root resolution,
//! manager assembly, window bounds and keybinding registration. All visual content
//! and window-local interaction live in `taovm-ui`; persistence and use cases live
//! below the manager. Running the application never writes into the repository.
//!
//! Two launch shapes exist on purpose:
//!
//! * a cold start opens the manager, the control host and the window;
//! * a second launch for the same data root must **not** open a second manager. If
//!   it carries a host shortcut it hands that one request to the running workbench
//!   over the existing local control channel and exits; the workbench then asks the
//!   user to confirm. It cannot open an app by itself, and it carries no client
//!   identity, so pairing and authorization are untouched.

#![deny(unsafe_code)]

// The Windows Shell Link export is the only platform module allowed to opt out of
// the crate-wide `unsafe_code = deny`; every other module stays safe Rust.
mod macos_tools;
mod notice;
mod shell_link;

use gpui_kit::component::TitleBar;
use gpui_kit::{
    App, AppContext as _, Bounds, Global, Pixels, Subscription, TitlebarOptions, WindowBounds,
    WindowId, WindowOptions, point, px, size,
};
use macos_tools::{MacosToolsArgs, MacosToolsMediaRequest, MacosToolsRequest};
use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicIsize;
#[cfg(windows)]
use std::sync::atomic::Ordering;
use taovm_application::{LocalControlHost, WindowGeometry, WorkbenchPreferences};
use taovm_control::{ControlService, HostOptions, UnavailableControlHost};
use taovm_manager::Manager;
use taovm_manager::paths::default_data_root;
use taovm_platform_clipboard::shared_platform_text_clipboard;
use taovm_ui::workbench::handoff::handoff_channel;
use taovm_ui::workbench::{PreferencesSnapshot, WorkbenchStartup};
use taovm_ui::{PRODUCT_NAME, Workbench, appearance, shortcuts};

/// No-argument startup opens the window; the remaining modes are headless so a
/// supervising acceptance run can inspect the build without touching the
/// foreground desktop or creating a data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    Run,
    Check,
    Help,
    MacosToolsBootstrap(taovm_manager::macos_tools_bootstrap::BootstrapInput),
}

/// Parsed command line. A data directory is optional and is only opened in Run
/// mode; Check and Help never create it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Command {
    mode: Mode,
    data_dir: Option<PathBuf>,
    /// Isolated app-channel fixture. It is accepted only together with an explicit
    /// `--data-dir`, so a normal launch can never mix synthetic apps into a user
    /// profile.
    apps_fixture: bool,
    /// Explicit host shortcut file. It is parsed only in Run mode, after the
    /// manager is open; the parsed request is always queued for user confirmation
    /// and never activated by the startup path.
    open_shortcut: Option<PathBuf>,
    /// A complete, validated request consumed by this workbench launch only.
    macos_tools: Option<MacosToolsMediaRequest>,
}

/// Pull a separate value without consuming another option as its argument.
fn take_value(flag: &str, arguments: &mut impl Iterator<Item = String>) -> Result<String, String> {
    arguments
        .next()
        .filter(|value| !value.is_empty() && !value.starts_with("--") && value != "-h")
        .ok_or_else(|| format!("{flag} 需要一个非空参数值"))
}

/// Parse startup flags before opening the manager. A media request must be
/// complete and usable in the selected mode.
fn parse_args(arguments: Vec<String>) -> Result<Command, String> {
    let mut mode = Mode::Run;
    let mut data_dir = None;
    let mut apps_fixture = false;
    let mut open_shortcut = None;
    let mut macos_tools = MacosToolsArgs::default();
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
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
                data_dir = Some(PathBuf::from(take_value(&argument, &mut arguments)?));
            }
            "--open-shortcut" => {
                open_shortcut = Some(PathBuf::from(take_value(&argument, &mut arguments)?));
            }
            // The fixture channel exists only for isolated native-window checks on
            // a host without a macOS guest. Release builds reject the flag instead
            // of selecting synthetic guest state. A `cfg!` branch (a compile-time
            // constant, folded away) keeps one `apps_fixture` definition with the
            // same `mut` in both profiles; `#[cfg]` blocks left the binding
            // unmutated in release and tripped `unused_mut` under `-D warnings`.
            // It also requires an explicit `--data-dir` below.
            "--apps-fixture" => {
                if !cfg!(debug_assertions) {
                    return Err("--apps-fixture 仅在测试构建中可用".to_owned());
                }
                apps_fixture = true;
            }
            other if other.starts_with("--data-dir=") => {
                let value = &other["--data-dir=".len()..];
                if value.is_empty() {
                    return Err("--data-dir 不能为空".to_owned());
                }
                data_dir = Some(PathBuf::from(value));
            }
            other if other.starts_with("--open-shortcut=") => {
                let value = &other["--open-shortcut=".len()..];
                if value.is_empty() {
                    return Err("--open-shortcut 不能为空".to_owned());
                }
                open_shortcut = Some(PathBuf::from(value));
            }
            other => {
                if !macos_tools.read_arg(other, &mut arguments)? {
                    return Err(format!("未知参数：{other}"));
                }
            }
        }
    }
    if apps_fixture && data_dir.is_none() {
        return Err(
            "--apps-fixture 只能与 --data-dir 一起使用；隔离夹具不允许写入默认用户目录".to_owned(),
        );
    }
    let macos_tools = match macos_tools.finish(mode == Mode::Run)? {
        Some(MacosToolsRequest::Media(request)) => Some(request),
        Some(MacosToolsRequest::Download(input)) => {
            if data_dir.is_some() || open_shortcut.is_some() || apps_fixture {
                return Err("macOS Tools 回环下载是独立终端模式，与工作台启动参数互斥".to_owned());
            }
            mode = Mode::MacosToolsBootstrap(input);
            None
        }
        None => None,
    };
    Ok(Command {
        mode,
        data_dir,
        apps_fixture,
        open_shortcut,
        macos_tools,
    })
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
        "layout: sidebar 204-320 px, hides completely when collapsed, overlays as drawer below 900 px; detail stacks below 1150 px"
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
    println!("{}", ENGINE_CHECK_LINE);
    if command.apps_fixture {
        println!(
            "apps: 已启用隔离夹具（仅限 --data-dir 指定目录）；合成帧与按需发现的合成对话框，不含真实来宾或输入"
        );
    } else {
        println!(
            "apps: 应用目录与独立窗口经已配对工具连接接入 macOS 应用助手；未运行 taovm-tools --apps 时保持未就绪，不显示模拟数据"
        );
    }
    match command.open_shortcut.as_ref() {
        Some(path) => println!(
            "shortcut: {}（仅打印，未读取；Run 模式会先排队等待用户确认，.lnk 会同时带上导出时的 --data-dir）",
            path.display()
        ),
        None => println!("shortcut: 未请求宿主快捷方式"),
    }
    match command.data_dir.as_ref() {
        Some(path) => println!("data-dir: {}（仅打印，未创建）", path.display()),
        None => match default_data_root() {
            Ok(path) => println!("data-dir: {}（默认位置，未创建）", path.display()),
            Err(error) => println!("data-dir: 未确定（{error}）"),
        },
    }
    println!("安装/恢复入口仅在用户逐项确认后可用；--check 不打开窗口、不执行安装、不写入用户目录");
}

/// Headless capability summary. Keep Ubuntu x64's verified read-only trial /
/// install / boot-from-disk path visible next to the macOS ARM64 lifecycle; an
/// older line claimed only macOS and wrongly presented Ubuntu as unavailable.
const ENGINE_CHECK_LINE: &str = "engine: 已安装到 Ready 的 macOS ARM64 可启动/暂停/继续/重启/关机；Windows x64 上 Linux x86_64 的 Ubuntu 可只读试用、安装到新系统盘或从系统盘启动（需已校验 ISO 与受信运行时），由概览 Ubuntu 卡片提供；其它宿主或来宾保持明确不可用";

/// Print the documented entry-point surface without initializing GPUI.
/// List the complete opt-in bundle so callers can construct one media launch.
fn print_help() {
    println!("{PRODUCT_NAME} {}", env!("CARGO_PKG_VERSION"));
    println!("用法: taovm-desktop [--data-dir <目录>] [--open-shortcut <文件>] [--check | --help]");
    println!("  (无参数)              打开原生工作台窗口");
    println!("  --data-dir <目录>     使用隔离的数据根；默认使用本地用户 TaoVM 目录");
    println!(
        "  --open-shortcut <文件> 读取显式导出的宿主快捷方式并排队等待用户确认；不会自动打开应用"
    );
    println!("                         .lnk 同时带 --data-dir，所以只会在导出时的那个数据根里确认");
    #[cfg(debug_assertions)]
    println!("  --apps-fixture        仅限测试构建：启用应用目录夹具，必须与 --data-dir 同用");
    println!("  --check               打印平台、窗口约束与键盘路径，不打开窗口、不创建目录");
    println!("  --help                显示本说明");
    println!("\n实验性单次 macOS ARM64 Tools 只读介质启动（五个参数须全齐，无 --check / --help）");
    println!(
        "  --experimental-macos-tools-vm <UUID>  已安装到 Ready 的目标机器，需启用 Tools 和 NAT"
    );
    println!("  --tools-archive <绝对路径>             可信 Tools 归档");
    println!("  --tools-archive-sha256 <SHA256>        归档的可信 SHA-256");
    println!("  --tools-installer <绝对路径>           可信 Install.command");
    println!("  --tools-installer-sha256 <SHA256>      脚本的可信 SHA-256");
    println!(
        "  --experimental-macos-tools-bootstrap  使用以上四个文件参数开启回环下载，须在交互终端运行"
    );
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

/// Whether a shortcut launch must refuse instead of creating a fresh data root.
///
/// A `.lnk` exported from a profile carries that profile as `--data-dir`. If the
/// directory is gone (profile removed, drive unplugged) then starting normally
/// would create an empty root and only afterwards report that the machine is
/// unknown — a surprise new directory plus a misleading "shortcut is broken".
/// Refusing before the manager opens keeps both facts explicit and writes nothing.
/// A relative root is resolved against the working directory, exactly as the
/// manager would resolve it.
fn stale_shortcut_root(
    open_shortcut: Option<&std::path::Path>,
    root: &std::path::Path,
) -> Option<String> {
    open_shortcut?;
    if root.is_dir() {
        return None;
    }
    Some(format!(
        "快捷方式指向的数据根不存在：{}；未创建新目录，也未打开工作台",
        root.display()
    ))
}

/// Open the manager, restore preferences and run the native application.
///
/// Startup order is deliberate: the manager (and therefore the data-root instance
/// lock) comes first. A cold launch consumes the media request after the control
/// service is assembled and the main window opens.
fn run_app(root: PathBuf, command: Command, notify: bool) {
    let Command {
        apps_fixture,
        open_shortcut,
        macos_tools,
        ..
    } = command;
    #[cfg(debug_assertions)]
    let apps_mode = if apps_fixture {
        taovm_manager::apps::AppsChannelMode::Fixture
    } else {
        taovm_manager::apps::AppsChannelMode::Production
    };
    // Release builds have exactly one adapter; the flag is rejected by the
    // argument parser before this point.
    #[cfg(not(debug_assertions))]
    let apps_mode = {
        let _ = apps_fixture;
        taovm_manager::apps::AppsChannelMode::Production
    };
    // A shortcut launch is pinned to the profile it was exported from. Refuse
    // before the manager opens rather than creating an empty root and then failing
    // to find the machine.
    if let Some(message) = stale_shortcut_root(open_shortcut.as_deref(), &root) {
        fail_before_window(
            Some(&root),
            notify,
            notice::LaunchProblem::new(
                message,
                "未创建任何目录；如需继续使用该入口，请在原数据根可用后重新导出",
            ),
        );
    }
    let manager = match Manager::open_with_apps_and_text_clipboard(
        root.clone(),
        apps_mode,
        shared_platform_text_clipboard(),
    ) {
        Ok(manager) => manager,
        Err(error) if error.is_instance_busy() => {
            if macos_tools.is_some() {
                fail_before_window(
                    Some(&root),
                    notify,
                    notice::LaunchProblem::new(
                        "该数据目录已有 TaoVM 管理器，无法执行 Tools 介质启动",
                        "退出占用该数据目录的工作台或 CLI host，再用完整参数启动工作台",
                    ),
                );
            }
            hand_off_to_running_workbench(&root, open_shortcut.as_deref(), notify);
            return;
        }
        Err(error) => {
            fail_before_window(
                Some(&root),
                notify,
                notice::LaunchProblem::new(
                    error.message().to_owned(),
                    error
                        .hint()
                        .unwrap_or("检查数据目录、权限与运行时状态后重试")
                        .to_owned(),
                ),
            );
        }
    };
    let backend = manager.backend();
    let host = backend.host_platform();
    // The wake-up is created before the control host starts, so a request that
    // arrives immediately after the window opens still reaches the view. The view
    // parks one future on it (no timer, no idle work); the manager only gets a
    // non-blocking notifier, so the control-host thread never waits for the UI.
    let (handoff_wake, handoff_events) = handoff_channel();
    let owned_backend = manager.backend_handle();
    owned_backend.set_request_notifier(handoff_wake.notifier());
    // The Shell Link folder picker needs an owner so it cannot fall behind the main
    // window. The handle is captured once the GPUI window exists; the exporter
    // reads it later, and `0` means "not available yet" (refused, not guessed).
    let owner = Arc::new(AtomicIsize::new(0));
    let shortcut_links: Arc<dyn taovm_application::HostShortcutLinkExporter> =
        Arc::new(shell_link::PlatformShortcutLinkExporter::new(owner.clone()));
    // Kerminal 打开只在用户点击连接页按钮后经平台端口交给系统默认处理程序；
    // 构造时不检查安装、不启动 Kerminal、不执行命令。
    let kerminal_links: Arc<dyn taovm_application::KerminalLinkOpener> =
        Arc::new(shell_link::PlatformKerminalLinkOpener::new());
    #[cfg(not(windows))]
    let _ = &owner;
    let mut notices = manager.startup_notices();
    // A shortcut request is decoded and queued here, but never activated on the
    // startup path. A parse failure becomes a visible notice instead of an empty
    // route; the workbench still opens so the user can fix or ignore it.
    let queued_shortcut = match open_shortcut.as_ref() {
        Some(path) => match backend.apps_read_shortcut(path.display().to_string()) {
            Ok(shortcut) => Some(shortcut),
            Err(error) => {
                let hint = error
                    .hint()
                    .map(|hint| format!("；{hint}"))
                    .unwrap_or_default();
                notices.push(format!(
                    "宿主快捷方式无法读取（{}）：{}{hint}",
                    error.message(),
                    error.wire_code()
                ));
                None
            }
        },
        None => None,
    };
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
            let shortcut_for_window = queued_shortcut.clone();
            let links_for_window = shortcut_links.clone();
            let kerminal_links_for_window = kerminal_links.clone();
            let handoff_events_for_window = handoff_events.clone();
            let opened =
                gpui_kit::open_window(window_options(cx, &preferences), cx, move |window, cx| {
                    cx.new(|cx| {
                        Workbench::new(
                            window,
                            cx,
                            backend_for_window,
                            control_for_window,
                            host,
                            WorkbenchStartup {
                                preferences: preferences_for_window,
                                notices: notices_for_window,
                                pending_shortcut: shortcut_for_window,
                                shortcut_links: links_for_window,
                                kerminal_links: kerminal_links_for_window,
                                handoff_events: handoff_events_for_window,
                            },
                        )
                    })
                });
            match opened {
                Ok((handle, workbench)) => {
                    let main_id = handle.window_id();
                    // Capture the native handle so the Shell Link folder picker is
                    // modal to this window instead of appearing behind it.
                    #[cfg(windows)]
                    {
                        let owner_for_window = owner.clone();
                        let _ = handle.update(cx, move |_, window, _| {
                            use raw_window_handle::{HasWindowHandle as _, RawWindowHandle};
                            if let Ok(raw) = window.window_handle()
                                && let RawWindowHandle::Win32(win32) = raw.as_raw()
                            {
                                owner_for_window.store(win32.hwnd.get(), Ordering::SeqCst);
                            }
                        });
                    }
                    cx.set_global(MainWindow(Some(main_id)));
                    workbench.update(cx, |view, cx| {
                        view.start(cx);
                        if let Some(request) = macos_tools {
                            view.start_macos_tools_on_open(
                                move || request.start_on(&owned_backend),
                                cx,
                            );
                        }
                    });
                }
                Err(error) => {
                    eprintln!("无法创建 TaoVM 主窗口: {error}");
                    std::process::exit(startup_failure_exit_code());
                }
            }
        });
}

/// Deliver this launch's one shortcut request to the manager already serving the
/// same data root, then return without opening a manager.
///
/// Why it lives here and not in the view: the hand-off happens before any window,
/// any GPUI runtime and any manager exists, so the "one manager per data root"
/// rule cannot be raced from the UI. Failures are reported honestly and never
/// turned into "the app is opening"; a refusal keeps the request out of the queue
/// and tells the user to use the workbench instead. Nothing here creates a client
/// identity, a pairing record or a broader authorization, so a second launch can
/// never widen who may control the machine.
fn hand_off_to_running_workbench(
    root: &std::path::Path,
    open_shortcut: Option<&std::path::Path>,
    notify: bool,
) {
    let Some(descriptor) = open_shortcut else {
        fail_with(
            Some(root),
            notify,
            notice::LaunchProblem::new(
                "该数据目录已有 TaoVM 工作台在运行，本次没有启动第二个管理器，也没有新的请求",
                "切换到已打开的窗口继续使用",
            ),
            false,
        )
    };
    match taovm_control::deliver_shortcut_handoff(root, descriptor) {
        Ok(outcome) if outcome.queued => {
            eprintln!("{}", outcome.message);
            eprintln!(
                "桌面工作台会显示确认提示；确认前不会打开应用。若当前只有 CLI host 在运行，它不会代为确认。"
            );
        }
        Ok(outcome) => {
            fail_with(
                Some(root),
                notify,
                notice::LaunchProblem::new(
                    outcome.message,
                    "从工作台的“管理应用”重新导出快捷方式，或在工作台里直接打开该应用",
                ),
                true,
            );
        }
        Err(error) => {
            fail_with(
                Some(root),
                notify,
                notice::LaunchProblem::new(
                    error.message().to_owned(),
                    error
                        .hint()
                        .unwrap_or("确认工作台仍在运行，且本地控制通道未被其他程序占用")
                        .to_owned(),
                ),
                true,
            );
        }
    }
}

/// Report a pre-window failure and exit non-zero.
///
/// The native window appears only for an interactive launch of a shortcut or of a
/// double-clicked executable; [`wants_native_notice`] owns that rule and the
/// reasons. Every other case (explicit `--data-dir`, `--check`, a redirected or
/// captured stderr) keeps the fast stderr-only exit plus the log line, so a
/// script that reproduces the exact `.lnk` arguments is never blocked by a modal
/// window. The log line is written whenever the root is writable, in both modes.
fn fail_before_window(
    root: Option<&std::path::Path>,
    notify: bool,
    problem: notice::LaunchProblem,
) -> ! {
    fail_with(root, notify, problem, true)
}

/// Shared exit path for the two failure styles above.
fn fail_with(
    root: Option<&std::path::Path>,
    notify: bool,
    problem: notice::LaunchProblem,
    failure: bool,
) -> ! {
    if notify {
        notice::report(root, &problem);
    } else {
        notice::report_without_window(root, &problem);
    }
    let code = if failure {
        startup_failure_exit_code()
    } else {
        0
    };
    std::process::exit(code)
}

/// Whether a pre-window failure should be shown in a native window.
///
/// Three signals, and deliberately no user-facing switch:
///
/// * **Interactive stderr.** A redirected or captured stderr means a supervisor,
///   harness or script is watching the process; that case must never be blocked by
///   a modal window, even when it reproduces the exact `.lnk` arguments. A console
///   created for a double-click *is* interactive, which is how a manual launch is
///   told apart from a captured one.
/// * **Shortcut launch** (`.lnk`) or **default-root launch** (double-clicking the
///   executable): the user has no readable console, so silence looks like "nothing
///   happened".
/// * An explicit `--data-dir` without a shortcut is a supervised or scripted run.
///
/// `--check` and `--help` never reach this function: they exit in their own mode
/// before any manager or window code runs.
fn wants_native_notice(has_shortcut: bool, explicit_root: bool, interactive: bool) -> bool {
    interactive && (has_shortcut || !explicit_root)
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
        Mode::MacosToolsBootstrap(input) => macos_tools::run_bootstrap(input),
        Mode::Run => match resolve_data_root(&command) {
            Ok(root) => {
                let notify = wants_native_notice(
                    command.open_shortcut.is_some(),
                    command.data_dir.is_some(),
                    // A redirected stderr is the strongest std-only signal that a
                    // supervisor is watching; it wins over the shortcut heuristic
                    // so a scripted replay of `.lnk` arguments is never blocked.
                    std::io::stderr().is_terminal(),
                );
                run_app(root, command, notify);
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
                data_dir: None,
                apps_fixture: false,
                open_shortcut: None,
                macos_tools: None,
            }
        );
        assert_eq!(
            parse_args(vec!["--check".into()]).unwrap(),
            Command {
                mode: Mode::Check,
                data_dir: None,
                apps_fixture: false,
                open_shortcut: None,
                macos_tools: None,
            }
        );
        assert_eq!(
            parse_args(vec!["--help".into()]).unwrap(),
            Command {
                mode: Mode::Help,
                data_dir: None,
                apps_fixture: false,
                open_shortcut: None,
                macos_tools: None,
            }
        );
        assert!(parse_args(vec!["--check".into(), "--help".into()]).is_err());
        assert!(parse_args(vec!["--unknown".into()]).is_err());
        assert!(parse_args(vec!["--data-dir".into()]).is_err());
        // The fixture must never be reachable without an explicit private root:
        // a debug run against the default profile would mix synthetic apps into
        // the user's own launcher.
        assert!(parse_args(vec!["--apps-fixture".into()]).is_err());
        assert!(
            parse_args(vec![
                "--apps-fixture".into(),
                "--data-dir".into(),
                "C:\\tmp\\taovm-p19b".into(),
            ])
            .unwrap()
            .apps_fixture
        );
    }

    /// A shortcut file is parsed later in Run mode; the argument parser only
    /// records the path and still rejects an empty value.
    #[test]
    fn parses_open_shortcut_without_reading_it() {
        let command = parse_args(vec![
            "--open-shortcut".into(),
            "C:\\tmp\\taovm-p19b\\shortcut.json".into(),
        ])
        .unwrap();
        assert_eq!(
            command.open_shortcut,
            Some(PathBuf::from("C:\\tmp\\taovm-p19b\\shortcut.json"))
        );
        let joined = parse_args(vec![
            "--open-shortcut=C:\\tmp\\taovm-p19b\\shortcut.json".into(),
        ])
        .unwrap();
        assert_eq!(joined.open_shortcut, command.open_shortcut);
        assert!(parse_args(vec!["--open-shortcut".into()]).is_err());
        assert!(parse_args(vec!["--open-shortcut=".into()]).is_err());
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

    /// A shortcut launch and a double-clicked executable have no console the user
    /// can read; an explicit `--data-dir` is a supervised run where stderr is the
    /// whole story. The interactive-terminal check is what keeps a script that
    /// reproduces the exact `.lnk` arguments out of a modal window: a captured
    /// stderr never opens one, even though the shortcut flag is set.
    #[test]
    fn native_notice_is_limited_to_interactive_launches_without_a_console() {
        // The `.lnk` case: shortcut + explicit root + a real console.
        assert!(wants_native_notice(true, true, true));
        // The reviewed contradiction: the same arguments, but captured output.
        assert!(
            !wants_native_notice(true, true, false),
            "a script replaying .lnk arguments must not be blocked"
        );
        // Double-clicked executable, default root.
        assert!(wants_native_notice(false, false, true));
        assert!(!wants_native_notice(false, false, false));
        // Supervised explicit root, with or without a shortcut.
        assert!(!wants_native_notice(false, true, true));
        assert!(!wants_native_notice(false, true, false));
    }

    /// A startup failure must exit non-zero even on hosts where a normal quit
    /// exits zero; pin the explicit status.
    #[test]
    fn startup_failure_exit_code_is_one() {
        assert_eq!(startup_failure_exit_code(), 1);
    }

    /// A `.lnk` carries its own data root. If that root is gone, the launch must
    /// refuse instead of creating an empty profile and then claiming the machine
    /// is unknown.
    #[test]
    fn stale_shortcut_root_refuses_a_missing_profile() {
        let base =
            std::env::temp_dir().join(format!("taovm-p19b-stale-root-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let existing = base.join("profile");
        std::fs::create_dir_all(&existing).unwrap();
        let shortcut = base.join("shortcut.taovm-shortcut.json");

        // No shortcut request: a normal launch keeps its old behaviour.
        assert!(stale_shortcut_root(None, &existing).is_none());
        assert!(stale_shortcut_root(None, &base.join("missing")).is_none());
        // Shortcut + existing profile: the manager opens normally.
        assert!(stale_shortcut_root(Some(&shortcut), &existing).is_none());
        // Shortcut + missing profile: refuse before anything is created.
        let missing = base.join("deleted-profile");
        let message = stale_shortcut_root(Some(&shortcut), &missing).expect("refusal");
        assert!(message.contains("数据根不存在"), "{message}");
        assert!(!missing.exists(), "the guard must not create the root");
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// The headless summary must not regress to the stale macOS-only capability
    /// claim: Ubuntu x64 trial/install/boot is a real supported chain.
    #[test]
    fn check_mentions_ubuntu_capability() {
        assert!(ENGINE_CHECK_LINE.contains("macOS ARM64"));
        assert!(ENGINE_CHECK_LINE.contains("Ubuntu"));
        assert!(ENGINE_CHECK_LINE.contains("只读试用"));
        assert!(ENGINE_CHECK_LINE.contains("安装到新系统盘"));
        assert!(ENGINE_CHECK_LINE.contains("从系统盘启动"));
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
