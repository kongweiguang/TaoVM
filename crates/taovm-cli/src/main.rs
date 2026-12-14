// @author kongweiguang

//! TaoVM local CLI.
//!
//! Two modes:
//!
//! * `host` starts the headless manager host. It is the terminal stand-in for the
//!   desktop window: it owns the data root, prints the console where the user
//!   approves pairing and can revoke or take over control.
//! * every other command is a client of that host over the restricted local
//!   channel. It never opens the database itself, so it cannot become a second
//!   manager or bypass the use cases. When the desktop workbench is running, its
//!   settings page is the user channel and `host` refuses a second manager.
//!
//! Exit codes: `0` success, `2` refused for authorization reasons (unpaired,
//! revoked, taken over), `1` any other failure. Scripts should branch on the code
//! from `--json`; the exit code is the coarse signal.

use clap::{Parser, Subcommand};
use std::process::ExitCode;
use std::time::Duration;
use taovm_application::CancelToken;
use taovm_cli::output;
use taovm_control::{
    ClientIdentity, ControlClient, ControlOp, HostOptions, ManagerHost, args, codes, identity, pipe,
};
use taovm_manager::Manager;

/// Command line surface.
#[derive(Debug, Parser)]
#[command(
    name = "taovm-cli",
    version,
    about = "TaoVM 本地命令行：经受限本地通道操作管理器",
    long_about = None,
    disable_help_subcommand = true
)]
struct Cli {
    /// 数据目录。省略时使用 %LOCALAPPDATA%\TaoVM
    #[arg(long, global = true, value_name = "DIR")]
    data_root: Option<std::path::PathBuf>,

    /// 客户端身份目录。省略时使用 %LOCALAPPDATA%\TaoVM\control\cli
    #[arg(long, global = true, value_name = "DIR")]
    client_home: Option<std::path::PathBuf>,

    /// 输出单行 JSON 信封（{"ok":true,"data":…} / {"ok":false,"error":…}）
    #[arg(long, global = true)]
    json: bool,

    /// 单个请求的时限（毫秒，上限 90000）
    #[arg(long, global = true, value_name = "MS", default_value_t = 30_000)]
    timeout_ms: u64,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 启动无界面管理器并承载本地控制通道（同一数据目录只允许一个）
    Host,
    /// 请求一次性配对：配对码显示在本窗口，由用户在 TaoVM 设置或 host 窗口批准
    Pair {
        /// 要配对的入口类型：cli（默认）或 mcp。两种类型使用不同的身份规则：
        /// cli 有一个默认目录，mcp 必须用 --client-label 或 --client-home 标明身份。
        #[arg(long, value_parser = [identity::KIND_CLI, identity::KIND_MCP], default_value = identity::KIND_CLI)]
        kind: String,
        /// 客户端名称，必须与 MCP 配置中的 --client-label 一致。MCP 必填
        /// （或用 --client-home）；名称只用于区分与撤销，不参与授权。
        #[arg(long, value_name = "名称")]
        client_label: Option<String>,
    },
    /// 查询管理器、授权与用户接管状态
    Status,
    /// 虚拟机管理
    Vm {
        #[command(subcommand)]
        command: VmCommand,
    },
    /// 任务查询与取消
    Task {
        #[command(subcommand)]
        command: TaskCommand,
    },
    /// 镜像库（只读；导入与删除在管理器中完成）
    Image {
        #[command(subcommand)]
        command: ImageCommand,
    },
    /// 安装与恢复状态（只读；安装仍需用户在机器页面确认）
    Install {
        #[command(subcommand)]
        command: InstallCommand,
    },
}

#[derive(Debug, Subcommand)]
enum VmCommand {
    /// 列出全部虚拟机和无法读取的记录
    List,
    /// 读取一台虚拟机的完整记录
    Get {
        /// 虚拟机标识（vm list 输出的 UUID）
        vm_id: String,
    },
    /// 创建虚拟机配置（不安装、不启动）
    Create {
        /// 名称（1 至 64 个字符，重复名称会被拒绝）
        #[arg(long)]
        name: String,
        /// 系统类型：macos、windows 或 linux
        #[arg(long)]
        guest: String,
        /// 架构：aarch64 或 x86_64（省略时 macOS 为 aarch64，其余为 x86_64）
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        cpu: Option<u16>,
        #[arg(long)]
        memory_mib: Option<u64>,
        #[arg(long)]
        disk_gib: Option<u64>,
    },
    /// 修改名称、描述、处理器、内存或磁盘（共享目录与固件不在控制接口范围）
    Update {
        vm_id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        cpu: Option<u16>,
        #[arg(long)]
        memory_mib: Option<u64>,
        /// 磁盘容量（GiB）；只允许增大，缩小需用户在管理器中确认
        #[arg(long)]
        disk_gib: Option<u64>,
        /// 期望修订号；省略时读取当前修订并交由用例校验
        #[arg(long)]
        revision: Option<u64>,
    },
    /// 请求启动；未接入引擎时返回结构化不可用
    Start {
        vm_id: String,
        #[arg(long)]
        revision: Option<u64>,
    },
    /// 请求正常关机
    Stop {
        vm_id: String,
        #[arg(long)]
        generation: Option<u64>,
    },
    /// 请求暂停
    Pause { vm_id: String },
    /// 请求继续
    Resume { vm_id: String },
}

#[derive(Debug, Subcommand)]
enum TaskCommand {
    /// 列出任务，可按虚拟机过滤
    List {
        #[arg(long)]
        vm: Option<String>,
    },
    /// 读取单个任务
    Get { vm: String, task: String },
    /// 记录取消意图
    Cancel {
        vm: String,
        task: String,
        #[arg(long)]
        revision: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum ImageCommand {
    /// 列出镜像库引用、可信状态与占用情况（不含宿主路径）
    List,
}

#[derive(Debug, Subcommand)]
enum InstallCommand {
    /// 读取安装/恢复阶段与重开对账结果（只读；仅 macOS ARM64 有 P09 阶段）
    Status {
        /// 虚拟机标识
        vm: String,
    },
}

/// Binary entry point. The body lives in [`main_entry`] so the test-only example
/// in `taovm-mcp` can drive exactly this CLI without a second implementation.
#[allow(dead_code)] // Used as the binary entry; unused when compiled as a module.
fn main() -> ExitCode {
    main_entry()
}

/// Entry point: build a runtime once, then block on command dispatch.
///
/// Public so `cargo test` can run the real CLI through a Cargo-built example. It
/// must stay behaviourally identical to the product binary: the example is the
/// external test's CLI, not a reimplementation.
pub fn main_entry() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("无法启动异步运行时：{error}");
            return ExitCode::from(1);
        }
    };
    let exit = runtime.block_on(run(cli));
    // Do not wait for blocking use cases (for example an in-flight read-only host
    // probe) when the process is exiting: their cancellation was already requested
    // by the caller. This keeps `quit`/EOF from turning into a long wait.
    runtime.shutdown_background();
    exit
}

/// Dispatch one parsed command.
///
/// Every branch returns an exit code instead of panicking, so a script sees a
/// stable result even when the manager is missing or the request is refused.
async fn run(cli: Cli) -> ExitCode {
    match &cli.command {
        Command::Host => run_host(&cli).await,
        Command::Pair { kind, client_label } => run_pair(&cli, kind, client_label.as_deref()).await,
        Command::Status => {
            run_client(&cli, ControlOp::ControlStatus, serde_json::Value::Null).await
        }
        Command::Vm { command } => run_vm(&cli, command).await,
        Command::Task { command } => run_task(&cli, command).await,
        Command::Image { command } => match command {
            ImageCommand::List => {
                run_client(&cli, ControlOp::ImageList, serde_json::Value::Null).await
            }
        },
        Command::Install { command } => match command {
            InstallCommand::Status { vm } => {
                let args = args::encode(&args::VmRefArgs { vm_id: vm.clone() });
                run_client(&cli, ControlOp::InstallStatus, args).await
            }
        },
    }
}

/// Start the headless manager host and keep it alive until the user quits.
///
/// The `Manager` value is held for the whole call: it owns the data-root instance
/// lock, which is what stops a second manager from serving the same root. The
/// lock is released last, after the channel has closed.
async fn run_host(cli: &Cli) -> ExitCode {
    let data_root = match resolve_data_root(cli) {
        Ok(path) => path,
        Err(error) => return report_error(cli, &error),
    };
    let manager = match Manager::open(data_root.clone()) {
        Ok(manager) => manager,
        Err(error) => {
            let error = taovm_control::ControlError::from(error);
            return report_error(cli, &error);
        }
    };
    let options = HostOptions::to_stdout(data_root, manager.startup_notices());
    let host = match ManagerHost::open(options, manager.backend()) {
        Ok(host) => host,
        Err(error) => return report_error(cli, &error),
    };
    host.announce();
    let console = host.console();
    // Stdin is the user channel. If it ends, the host stops: approvals, revocation
    // and takeover would otherwise be unreachable while already-paired clients
    // stay authorized. This also means a `host` started without a console does not
    // leave an enabled channel behind.
    tokio::spawn(async move {
        console
            .serve_user_channel(tokio::io::BufReader::new(tokio::io::stdin()), |line| {
                println!("{line}")
            })
            .await;
    });

    let result = host.run().await;
    drop(manager);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => report_error(cli, &error),
    }
}

/// Pair one identity once. The code is printed here and entered by the user in
/// the TaoVM settings window or the host console; neither side can complete this
/// alone.
///
/// `--kind mcp` must name the client (`--client-label`) or point at its directory
/// (`--client-home`); the MCP server resolves the same identity with the same
/// rule, so one approval covers exactly one MCP client. The name is display and
/// revocation scope only — it never grants access.
async fn run_pair(cli: &Cli, kind: &str, client_label: Option<&str>) -> ExitCode {
    let data_root = match resolve_data_root(cli) {
        Ok(path) => path,
        Err(error) => return report_error(cli, &error),
    };
    let (home, label) =
        match identity::resolve_identity_home(kind, cli.client_home.clone(), client_label) {
            Ok(value) => value,
            Err(error) => return report_error(cli, &error),
        };
    let client = match build_client_with_home(&data_root, home, kind, &label, client_timeout(cli)) {
        Ok(client) => client,
        Err(error) => return report_error(cli, &error),
    };
    let outcome = client
        .pair(|code| {
            println!("配对码：{code}");
            println!(
                "  请在 TaoVM 设置 → AI 与 MCP（或 taovm-cli host 窗口）输入该配对码以批准（{} 秒内有效，仅可使用一次）。",
                taovm_control::PAIRING_TTL.as_secs()
            );
            println!("  配对码只用于本次批准；不要把它发给其他程序或网络对端。");
        })
        .await;
    match outcome {
        Ok(taovm_control::client::PairOutcome::AlreadyPaired) => {
            println!(
                "该客户端此前已配对，授权仍然有效（{}）。",
                client.identity().client_id()
            );
            ExitCode::SUCCESS
        }
        Ok(taovm_control::client::PairOutcome::Paired) => {
            println!(
                "配对已批准：{}（{}）。该授权长期有效，覆盖现有和新建虚拟机。",
                client.identity().label(),
                client.identity().client_id()
            );
            ExitCode::SUCCESS
        }
        Err(error) => report_error(cli, &error),
    }
}

/// Run one VM subcommand.
async fn run_vm(cli: &Cli, command: &VmCommand) -> ExitCode {
    match command {
        VmCommand::List => run_client(cli, ControlOp::VmList, serde_json::Value::Null).await,
        VmCommand::Get { vm_id } => {
            let args = args::encode(&args::VmRefArgs {
                vm_id: vm_id.clone(),
            });
            run_client(cli, ControlOp::VmGet, args).await
        }
        VmCommand::Create {
            name,
            guest,
            arch,
            description,
            cpu,
            memory_mib,
            disk_gib,
        } => {
            let args = args::encode(&args::CreateVmArgs {
                name: name.clone(),
                guest_family: guest.clone(),
                guest_arch: arch.clone(),
                description: description.clone(),
                cpu_count: *cpu,
                memory_mib: *memory_mib,
                disk_gib: *disk_gib,
            });
            run_client(cli, ControlOp::VmCreate, args).await
        }
        VmCommand::Update {
            vm_id,
            name,
            description,
            cpu,
            memory_mib,
            disk_gib,
            revision,
        } => {
            let args = args::encode(&args::UpdateVmArgs {
                vm_id: vm_id.clone(),
                expected_revision: *revision,
                name: name.clone(),
                description: description.clone(),
                cpu_count: *cpu,
                memory_mib: *memory_mib,
                disk_gib: *disk_gib,
            });
            run_client(cli, ControlOp::VmUpdate, args).await
        }
        VmCommand::Start { vm_id, revision } => {
            let args = args::encode(&args::StartVmArgs {
                vm_id: vm_id.clone(),
                expected_revision: *revision,
            });
            run_client(cli, ControlOp::VmStart, args).await
        }
        VmCommand::Stop { vm_id, generation } => {
            let args = args::encode(&args::StopVmArgs {
                vm_id: vm_id.clone(),
                expected_generation: *generation,
            });
            run_client(cli, ControlOp::VmStop, args).await
        }
        VmCommand::Pause { vm_id } => {
            let args = args::encode(&args::VmRefArgs {
                vm_id: vm_id.clone(),
            });
            run_client(cli, ControlOp::VmPause, args).await
        }
        VmCommand::Resume { vm_id } => {
            let args = args::encode(&args::VmRefArgs {
                vm_id: vm_id.clone(),
            });
            run_client(cli, ControlOp::VmResume, args).await
        }
    }
}

/// Run one task subcommand.
async fn run_task(cli: &Cli, command: &TaskCommand) -> ExitCode {
    match command {
        TaskCommand::List { vm } => {
            let args = args::encode(&args::TaskListArgs { vm_id: vm.clone() });
            run_client(cli, ControlOp::TaskList, args).await
        }
        TaskCommand::Get { vm, task } => {
            let args = args::encode(&args::TaskRefArgs {
                vm_id: vm.clone(),
                task_id: task.clone(),
            });
            run_client(cli, ControlOp::TaskGet, args).await
        }
        TaskCommand::Cancel { vm, task, revision } => {
            let args = args::encode(&args::TaskCancelArgs {
                vm_id: vm.clone(),
                task_id: task.clone(),
                expected_revision: *revision,
            });
            run_client(cli, ControlOp::TaskCancel, args).await
        }
    }
}

/// Call one operation and render the result, mapping failures to exit codes.
async fn run_client(cli: &Cli, op: ControlOp, arguments: serde_json::Value) -> ExitCode {
    let data_root = match resolve_data_root(cli) {
        Ok(path) => path,
        Err(error) => return report_error(cli, &error),
    };
    let client = match build_client(cli, &data_root) {
        Ok(client) => client,
        Err(error) => return report_error(cli, &error),
    };

    let cancel = CancelToken::new();
    let watcher_cancel = cancel.clone();
    // Ctrl+C cancels the in-flight request instead of leaving a half-observed
    // operation: the client sends one `cancel` frame and reports the real answer.
    let watcher = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            watcher_cancel.cancel();
        }
    });
    let result = client.call(op, arguments, cancel.clone()).await;
    watcher.abort();

    match result {
        Ok(data) => {
            if cli.json {
                println!("{}", output::json_success(&data));
            } else {
                println!("{}", output::summarize(op, &data));
            }
            ExitCode::SUCCESS
        }
        Err(error) => report_error(cli, &error),
    }
}

/// Load or create the CLI identity and bind a client.
fn build_client(
    cli: &Cli,
    data_root: &std::path::Path,
) -> Result<ControlClient, taovm_control::ControlError> {
    let home = match &cli.client_home {
        Some(home) => home.clone(),
        None => identity::default_client_home(identity::KIND_CLI)?,
    };
    build_client_with_home(
        data_root,
        home,
        identity::KIND_CLI,
        identity::LABEL_CLI,
        client_timeout(cli),
    )
}

/// Clamp the caller's deadline to the documented server maximum.
fn client_timeout(cli: &Cli) -> Duration {
    Duration::from_millis(cli.timeout_ms.clamp(1, 90_000))
}

/// Bind a client to one identity directory.
///
/// The directory is resolved by the caller (`build_client` for CLI commands,
/// `resolve_identity_home` for pairing) so both processes use the same rule and an
/// MCP identity is never silently replaced by the CLI default.
fn build_client_with_home(
    data_root: &std::path::Path,
    home: std::path::PathBuf,
    kind: &str,
    label: &str,
    timeout: Duration,
) -> Result<ControlClient, taovm_control::ControlError> {
    let identity =
        ClientIdentity::load_or_create(&identity::IdentityOptions::new(home, kind, label))?;
    ControlClient::new(data_root, identity, timeout)
}

/// Resolve the data root from the flag or the platform default.
///
/// A missing environment is an error instead of a fallback to the working
/// directory: a CLI run must never create state inside a source checkout.
fn resolve_data_root(cli: &Cli) -> Result<std::path::PathBuf, taovm_control::ControlError> {
    match &cli.data_root {
        Some(root) => Ok(root.clone()),
        None => pipe::default_root(),
    }
}

/// Print a failure in the selected format. Authorization refusals use exit code 2
/// so a script can distinguish "not allowed" from "the manager said no".
fn report_error(cli: &Cli, error: &taovm_control::ControlError) -> ExitCode {
    if cli.json {
        println!("{}", output::json_failure(error));
    } else {
        eprintln!("{}", output::human_error(error));
    }
    if error.code() == codes::MANAGER_UNAVAILABLE {
        ExitCode::from(1)
    } else if error.is_authorization() {
        ExitCode::from(2)
    } else {
        ExitCode::from(1)
    }
}
