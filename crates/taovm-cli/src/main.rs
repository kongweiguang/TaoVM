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
    Host {
        /// 调试构建可用隔离夹具代替 macOS 应用助手，须显式指定 --data-root。
        #[arg(long)]
        apps_fixture: bool,
        #[command(flatten)]
        macos_tools: MacosToolsArgs,
    },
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
    /// 已登记运行时元数据（只读；导入/切换在管理器完成）
    Runtime {
        #[command(subcommand)]
        command: RuntimeCommand,
    },
    /// 网络配置与转发事实（只读；修改在机器配置页完成）
    Network {
        #[command(subcommand)]
        command: NetworkCommand,
    },
    /// 来宾 Tools 互通状态（只读；配对/重连由用户操作）
    Tools {
        #[command(subcommand)]
        command: ToolsCommand,
    },
    /// 停机一致性快照（创建/取消/列表；不含恢复、删除与克隆）
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommand,
    },
    /// 应用目录、启动与宿主独立窗口
    App {
        #[command(subcommand)]
        command: AppCommand,
    },
    /// 代理窗口（只读列表与聚焦）
    Window {
        #[command(subcommand)]
        command: WindowCommand,
    },
}

/// These options are available only on the locally owned host. The complete
/// set is required so no saved selection or guessed digest can authorize media.
#[derive(Debug, clap::Args)]
struct MacosToolsArgs {
    /// 实验性单次启动：目标 macOS ARM64 机器 UUID；来宾可见性尚未实机验证
    #[arg(long, requires_all = ["tools_archive", "tools_archive_sha256", "tools_installer", "tools_installer_sha256"])]
    experimental_macos_tools_vm: Option<String>,
    /// 可信来源的 Tools tar.gz（绝对路径）
    #[arg(long, requires = "experimental_macos_tools_vm")]
    tools_archive: Option<std::path::PathBuf>,
    /// 上述 tar.gz 的可信 SHA-256
    #[arg(long, requires = "experimental_macos_tools_vm")]
    tools_archive_sha256: Option<String>,
    /// 可信来源的 Install.command（绝对路径）
    #[arg(long, requires = "experimental_macos_tools_vm")]
    tools_installer: Option<std::path::PathBuf>,
    /// 上述 Install.command 的可信 SHA-256
    #[arg(long, requires = "experimental_macos_tools_vm")]
    tools_installer_sha256: Option<String>,
}

impl MacosToolsArgs {
    /// Clap requires all fields together; retaining Option makes the default
    /// host invocation explicitly free of any media request.
    fn request(&self) -> Option<(String, taovm_application::MacosToolsInput)> {
        Some((
            self.experimental_macos_tools_vm.clone()?,
            taovm_application::MacosToolsInput {
                archive: self.tools_archive.clone()?,
                archive_sha256: self.tools_archive_sha256.clone()?,
                installer: self.tools_installer.clone()?,
                installer_sha256: self.tools_installer_sha256.clone()?,
                host_fingerprint: String::new(),
                tools_port: 0,
            },
        ))
    }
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
    /// 在已确认运行的受控会话内重启来宾（同一进程与代次，不是 stop+start）
    Restart {
        vm_id: String,
        #[arg(long)]
        generation: Option<u64>,
    },
    /// 读取这台机器已脱敏的活动记录（只读）
    Logs { vm_id: String },
    /// 只读聚合诊断（机器/存储/运行时/资源/互通/网络/活动）
    Diagnose { vm_id: String },
    /// 请求暂停
    Pause { vm_id: String },
    /// 请求继续
    Resume { vm_id: String },
    /// 在来宾中执行一条结构化命令（程序 + 参数，不经 shell；仅宿主允许列表内的普通账户程序）
    Exec {
        vm_id: String,
        /// 最多等待执行结果多少毫秒；0 表示只受理（默认 5000，上限 15000）
        #[arg(long, value_name = "MS")]
        wait_ms: Option<u64>,
        /// 命令自身的超时毫秒数（省略用宿主策略默认值）
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
        /// 输出字节上限（省略用宿主策略默认值）
        #[arg(long, value_name = "BYTES")]
        max_output_bytes: Option<u64>,
        /// 展示与审计标签（进入审计前会脱敏）
        #[arg(long)]
        label: Option<String>,
        /// 绝对工作目录
        #[arg(long)]
        cwd: Option<String>,
        /// 幂等键（UUID）；同键同请求返回同一终端
        #[arg(long)]
        request_id: Option<String>,
        /// 程序及其参数，写在 `--` 之后，例如 `vm exec <id> -- uname -a`
        #[arg(last = true, required = true, value_name = "PROGRAM")]
        command: Vec<String>,
    },
    /// 创建交互终端（终端模式，可写 stdin），同样只接受结构化程序 + 参数
    TerminalCreate {
        vm_id: String,
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        cwd: Option<String>,
        #[arg(last = true, required = true, value_name = "PROGRAM")]
        command: Vec<String>,
    },
    /// 向自己创建的终端写入 stdin（单次最多 8 KiB）
    TerminalWrite {
        vm_id: String,
        terminal: String,
        data: String,
    },
    /// 读取终端状态与输出；不给 --terminal 时列出终端与最近审计
    TerminalRead {
        vm_id: String,
        #[arg(long)]
        terminal: Option<String>,
        #[arg(long, value_name = "SEQ")]
        after_seq: Option<u64>,
        #[arg(long, value_name = "N")]
        max_chunks: Option<u32>,
    },
    /// 关闭/取消自己创建的终端
    TerminalClose { vm_id: String, terminal: String },
    /// 列出来宾显式授权根内目录一层（只读；只接受根标识与相对路径）
    FileList {
        vm_id: String,
        root: String,
        #[arg(long)]
        path: Option<String>,
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
    },
    /// 读取来宾受控根内文件的有界分块（只读；非 --json 时把内容写到标准输出）
    FileRead {
        vm_id: String,
        root: String,
        path: String,
        #[arg(long, value_name = "BYTES")]
        offset: Option<u64>,
        #[arg(long, value_name = "BYTES")]
        max_bytes: Option<u32>,
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
    },
    /// 原子写入一个小文本到受控根内（单块≤16 KiB；默认不覆盖）
    FileWrite {
        vm_id: String,
        root: String,
        path: String,
        text: String,
        #[arg(long)]
        overwrite: bool,
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
    },
    /// 分块上传本地文件到来宾受控根（内容分块经控制通道，路径不发送）
    FileUpload {
        vm_id: String,
        root: String,
        path: String,
        #[arg(long, value_name = "FILE")]
        from: String,
        #[arg(long)]
        overwrite: bool,
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
    },
    /// 分块下载来宾受控根内文件到本地路径（只接受来宾根与相对路径）
    FileDownload {
        vm_id: String,
        root: String,
        path: String,
        #[arg(long, value_name = "FILE")]
        to: String,
        #[arg(long)]
        overwrite: bool,
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
    },
    /// 在同一来宾授权根内原子移动文件
    FileMove {
        vm_id: String,
        root: String,
        from: String,
        to: String,
        #[arg(long)]
        overwrite: bool,
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
    },
    /// 读取引擎进程的 CPU/内存/磁盘 I/O（只读；数据来自工作台后台真实采样）
    Metrics { vm_id: String },
    /// 读取控制台状态（只读）：会话、启动代次、画面尺寸、帧年龄、用户接管与写入权持有者
    Screen { vm_id: String },
    /// 取一帧控制台画面；给 --out 时写入 PNG 文件
    Capture {
        vm_id: String,
        /// 写入 PNG 的本地文件路径；不给就只显示帧标记
        #[arg(long, value_name = "FILE")]
        out: Option<String>,
        /// 只接受序号大于该值的帧（省略时取一张比现在新的图）
        #[arg(long, value_name = "FRAME")]
        after_frame: Option<u64>,
        /// 等待新帧的上限（毫秒，上限 5000）
        #[arg(long, value_name = "MS")]
        wait_ms: Option<u64>,
    },
    /// 取原图中的矩形区域；只接受完整落在画面内的区域，PNG 只含所选区域
    Region {
        vm_id: String,
        /// 区域左上角在原图中的 X 坐标（像素）
        #[arg(long)]
        x: u32,
        /// 区域左上角在原图中的 Y 坐标（像素）
        #[arg(long)]
        y: u32,
        /// 区域宽度（像素，必须大于 0）
        #[arg(long)]
        width: u32,
        /// 区域高度（像素，必须大于 0）
        #[arg(long)]
        height: u32,
        /// 写入 PNG 的本地文件路径；不给就只显示区域与帧标记
        #[arg(long, value_name = "FILE")]
        out: Option<String>,
        /// 只接受序号大于该值的帧（省略时取一张比现在新的图）
        #[arg(long, value_name = "FRAME")]
        after_frame: Option<u64>,
        /// 等待新帧的上限（毫秒，上限 5000）
        #[arg(long, value_name = "MS")]
        wait_ms: Option<u64>,
    },
    /// 一次性键鼠操作：先截图取权，发送后立即交回写入权
    Input {
        vm_id: String,
        /// 把绝对指针移到 X Y
        #[arg(long, num_args = 2, value_names = ["X", "Y"])]
        r#move: Option<Vec<u32>>,
        /// 在 X Y 点击一次
        #[arg(long, num_args = 2, value_names = ["X", "Y"])]
        click: Option<Vec<u32>>,
        /// 从 X1 Y1 拖到 X2 Y2
        #[arg(long, num_args = 4, value_names = ["X1", "Y1", "X2", "Y2"])]
        drag: Option<Vec<u32>>,
        /// 在当前指针位置滚动 ±档数（上限 ±10）
        #[arg(long)]
        scroll: Option<i32>,
        /// 具名键：return/escape/tab/backspace/arrow_*
        #[arg(long, value_name = "KEY")]
        key: Option<String>,
        /// 组合键，如 ctrl+shift+t
        #[arg(long, value_name = "COMBO")]
        hotkey: Option<String>,
        /// 鼠标按键（left/middle/right）
        #[arg(long, default_value = "left")]
        button: String,
    },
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

#[derive(Debug, Subcommand)]
enum RuntimeCommand {
    /// 列出已登记的运行时元数据（不含宿主路径；不导入、不切换）
    List,
}

#[derive(Debug, Subcommand)]
enum NetworkCommand {
    /// 读取一台机器的网络配置与转发事实（只读；桥接网卡名隐藏）
    Get {
        /// 虚拟机标识
        vm: String,
    },
}

#[derive(Debug, Subcommand)]
enum ToolsCommand {
    /// 读取来宾互通快照与执行/文件面状态（只读；不返回配对码/密钥）
    Status {
        /// 虚拟机标识
        vm: String,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotCommand {
    /// 列出快照、无法创建的原因与当前复制进度（只读）
    List {
        /// 虚拟机标识
        vm: String,
    },
    /// 受理一次停机一致性快照复制（返回只表示已受理）
    Create {
        /// 虚拟机标识
        vm: String,
        /// 名称；省略时按已有条目数生成
        #[arg(long)]
        label: Option<String>,
        /// 重试一个未完成快照的标识（snapshot list 输出）
        #[arg(long, value_name = "SNAPSHOT_ID")]
        retry: Option<String>,
    },
    /// 请求取消本客户端受理、且刚观察到的那一次快照复制（已写入内容保留）
    Cancel {
        /// 虚拟机标识
        vm: String,
    },
    /// 从已核验快照克隆成新机器（受理后返回 task；原机/原快照只读）
    Clone {
        /// 快照所属的原虚拟机标识
        vm: String,
        /// 快照标识（snapshot list 输出）
        snapshot: String,
        /// 新机器名称；省略时自动生成并保证唯一
        #[arg(long)]
        name: Option<String>,
        /// 显式确认会写入新磁盘并创建新虚拟机
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AppCommand {
    /// 列出应用目录与两个启动分组（只读；不含图标字节与宿主路径）
    List {
        /// 虚拟机标识
        vm: String,
        /// 重新读取一次应用目录（有界读取；不改布局、不启动应用）
        #[arg(long)]
        refresh: bool,
    },
    /// 启动或复用应用；已有窗口时复用，不重复启动，也不主动抢焦点
    /// （置前请用 window focus）
    Open {
        /// 虚拟机标识
        vm: String,
        /// bundle id，例如 com.apple.Safari
        bundle: String,
        /// 在宿主显示为独立窗口（默认只在来宾桌面里激活）
        #[arg(long)]
        standalone: bool,
        /// 期望启动代次；省略时使用当前代次
        #[arg(long)]
        generation: Option<u64>,
        /// 等待工作台确认展示的上限（毫秒，默认 2500，上限 10000）
        #[arg(long, value_name = "MS")]
        wait_ms: Option<u64>,
    },
    /// 为已运行的应用附着宿主独立窗口；不会启动新进程
    Attach {
        /// 虚拟机标识
        vm: String,
        /// bundle id，例如 com.apple.Safari
        bundle: String,
        /// 期望启动代次；省略时使用当前代次
        #[arg(long)]
        generation: Option<u64>,
        /// 等待工作台确认展示的上限（毫秒，默认 2500，上限 10000）
        #[arg(long, value_name = "MS")]
        wait_ms: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum WindowCommand {
    /// 列出代理窗口、展示状态与焦点（只读）
    List {
        /// 虚拟机标识
        vm: String,
    },
    /// 聚焦一个已存在的代理窗口；窗口不存在时拒绝，不新建
    Focus {
        /// 虚拟机标识
        vm: String,
        /// 窗口键（window list 输出）
        window_key: u64,
        /// 期望启动代次；省略时使用当前代次
        #[arg(long)]
        generation: Option<u64>,
        /// 等待工作台确认聚焦的上限（毫秒，默认 2500，上限 10000）
        #[arg(long, value_name = "MS")]
        wait_ms: Option<u64>,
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
    // P16 集成后 CLI 子命令（exec7 的终端/撤销、region2 的局部截图、文件六项）
    // 与既有控制命令一起由 clap 在启动时构造完整命令树；debug 构建下该帧超过
    // Windows 主线程默认 1 MiB 栈，直接解析会栈溢出。改为显式大栈工作线程，
    // 保持解析、运行时与退出码语义不变，并让所有入口（产品二进制与测试示例）
    // 走同一条路径。
    let worker = std::thread::Builder::new()
        .name("taovm-cli".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(run_main_entry);
    match worker {
        Ok(handle) => handle.join().unwrap_or_else(|_| ExitCode::from(1)),
        Err(error) => {
            eprintln!("无法启动 CLI 工作线程：{error}");
            ExitCode::from(1)
        }
    }
}

/// 在大栈工作线程内执行原有 CLI 解析、异步运行时与分发。
///
/// 拆出来是为了让 [`main_entry`] 统一约束线程栈大小，而不是在 clap 生成代码中
/// 拼接易漂移的手工栈调整；退出时仍由调用方保证不等待后台阻塞任务。
fn run_main_entry() -> ExitCode {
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
        Command::Host {
            apps_fixture,
            macos_tools,
        } => run_host(&cli, *apps_fixture, macos_tools).await,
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
        Command::Runtime { command } => match command {
            RuntimeCommand::List => {
                run_client(&cli, ControlOp::RuntimeList, serde_json::Value::Null).await
            }
        },
        Command::Network { command } => match command {
            NetworkCommand::Get { vm } => {
                let args = args::encode(&args::VmRefArgs { vm_id: vm.clone() });
                run_client(&cli, ControlOp::NetworkGet, args).await
            }
        },
        Command::Tools { command } => match command {
            ToolsCommand::Status { vm } => {
                let args = args::encode(&args::VmRefArgs { vm_id: vm.clone() });
                run_client(&cli, ControlOp::ToolsStatus, args).await
            }
        },
        Command::Snapshot { command } => run_snapshot(&cli, command).await,
        Command::App { command } => run_app(&cli, command).await,
        Command::Window { command } => run_window(&cli, command).await,
    }
}

/// Open the manager the host will serve.
///
/// `--apps-fixture` is a developer-only switch: it needs an explicit data root, is
/// rejected by release builds, and never turns into a fallback when the normal
/// manager fails to open.
///
/// Cargo applies `cfg(test)` only to the CLI test target. The manager dependency
/// exposes its fixture variant to callers with debug assertions enabled.
fn open_host_manager(
    data_root: std::path::PathBuf,
    apps_fixture: bool,
    explicit_root: bool,
) -> Result<Manager, taovm_control::ControlError> {
    if !apps_fixture {
        return Manager::open(data_root).map_err(taovm_control::ControlError::from);
    }
    if !explicit_root {
        return Err(taovm_control::ControlError::new(
            codes::INVALID_REQUEST,
            "--apps-fixture 只能与 --data-root 一起使用",
        ));
    }
    #[cfg(debug_assertions)]
    {
        Manager::open_with_apps(data_root, taovm_manager::apps::AppsChannelMode::Fixture)
            .map_err(taovm_control::ControlError::from)
    }
    #[cfg(not(debug_assertions))]
    {
        Err(taovm_control::ControlError::new(
            codes::INVALID_REQUEST,
            "--apps-fixture 仅在测试构建中可用；发布构建没有合成应用数据",
        ))
    }
}

/// Start the headless manager host and keep it alive until the user quits.
///
/// The `Manager` value is held for the whole call: it owns the data-root instance
/// lock, which is what stops a second manager from serving the same root. The
/// lock is released last, after the channel has closed. An optional explicit
/// Tools request uses this same owner and does not add a shared control command.
async fn run_host(cli: &Cli, apps_fixture: bool, macos_tools: &MacosToolsArgs) -> ExitCode {
    let data_root = match resolve_data_root(cli) {
        Ok(path) => path,
        Err(error) => return report_error(cli, &error),
    };
    // 为什么单独成函数：调试构建要构造隔离夹具，发布构建要拒绝参数；把 cfg 封在
    // 一个返回 `Result` 的函数里，避免 `run_host` 出现“一个分支返回 ()、另一个
    // 返回 Result”这类只在发布构建才暴露的类型错。
    let manager = match open_host_manager(data_root.clone(), apps_fixture, cli.data_root.is_some())
    {
        Ok(manager) => manager,
        Err(error) => return report_error(cli, &error),
    };
    let options = HostOptions::to_stdout(data_root, manager.startup_notices());
    let host = match ManagerHost::open(options, manager.backend()) {
        Ok(host) => host,
        Err(error) => return report_error(cli, &error),
    };
    host.announce();
    let mut media_start_failed = false;
    if let Some((machine, input)) = macos_tools.request() {
        println!("实验性 Tools 介质启动：来宾能否看到介质尚未实机验证；关机后普通启动不附带。");
        let backend = manager.backend_handle();
        match tokio::task::spawn_blocking(move || backend.start_macos_tools_local(&machine, input))
            .await
        {
            Ok(Ok(result)) => println!(
                "虚拟机启动请求已确认，运行代次 {}；这不代表来宾已识别介质。",
                result.generation
            ),
            Ok(Err(error)) => {
                eprintln!("Tools 介质启动未确认：{error}");
                media_start_failed = true;
            }
            Err(error) => {
                eprintln!("Tools 介质启动工作线程未确认：{error}");
                media_start_failed = true;
            }
        }
    }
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
        Ok(()) if media_start_failed => ExitCode::from(1),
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
        VmCommand::Restart { vm_id, generation } => {
            let args = args::encode(&args::RestartVmArgs {
                vm_id: vm_id.clone(),
                expected_generation: *generation,
            });
            run_client(cli, ControlOp::VmRestart, args).await
        }
        VmCommand::Logs { vm_id } => {
            let args = args::encode(&args::VmRefArgs {
                vm_id: vm_id.clone(),
            });
            run_client(cli, ControlOp::VmLogs, args).await
        }
        VmCommand::Diagnose { vm_id } => {
            let args = args::encode(&args::VmRefArgs {
                vm_id: vm_id.clone(),
            });
            run_client(cli, ControlOp::VmDiagnose, args).await
        }
        VmCommand::Pause { vm_id } => {
            let args = args::encode(&args::VmRefArgs {
                vm_id: vm_id.clone(),
            });
            run_client(cli, ControlOp::VmPause, args).await
        }
        VmCommand::Metrics { vm_id } => {
            let args = args::encode(&args::VmRefArgs {
                vm_id: vm_id.clone(),
            });
            run_client(cli, ControlOp::VmMetrics, args).await
        }
        VmCommand::Resume { vm_id } => {
            let args = args::encode(&args::VmRefArgs {
                vm_id: vm_id.clone(),
            });
            run_client(cli, ControlOp::VmResume, args).await
        }
        VmCommand::Screen { vm_id } => {
            let args = args::encode(&args::ScreenStateArgs {
                vm_id: vm_id.clone(),
            });
            run_client(cli, ControlOp::ScreenState, args).await
        }
        VmCommand::Exec {
            vm_id,
            wait_ms,
            timeout_ms,
            max_output_bytes,
            label,
            cwd,
            request_id,
            command,
        } => {
            let (program, rest) = split_program(command);
            let args = args::encode(&args::GuestExecArgs {
                vm_id: vm_id.clone(),
                program,
                args: Some(rest),
                cwd: cwd.clone(),
                env: None,
                timeout_ms: *timeout_ms,
                max_output_bytes: *max_output_bytes,
                label: label.clone(),
                request_id: request_id.clone(),
                wait_ms: *wait_ms,
            });
            run_exec_command(cli, ControlOp::GuestExec, args).await
        }
        VmCommand::TerminalCreate {
            vm_id,
            timeout_ms,
            label,
            cwd,
            command,
        } => {
            let (program, rest) = split_program(command);
            let args = args::encode(&args::GuestExecArgs {
                vm_id: vm_id.clone(),
                program,
                args: Some(rest),
                cwd: cwd.clone(),
                env: None,
                timeout_ms: *timeout_ms,
                max_output_bytes: None,
                label: label.clone(),
                request_id: None,
                wait_ms: Some(0),
            });
            run_exec_command(cli, ControlOp::TerminalCreate, args).await
        }
        VmCommand::TerminalWrite {
            vm_id,
            terminal,
            data,
        } => {
            let args = args::encode(&args::TerminalWriteArgs {
                vm_id: vm_id.clone(),
                terminal: terminal.clone(),
                data: data.clone(),
            });
            run_client(cli, ControlOp::TerminalWrite, args).await
        }
        VmCommand::TerminalRead {
            vm_id,
            terminal,
            after_seq,
            max_chunks,
        } => {
            let args = args::encode(&args::TerminalReadArgs {
                vm_id: vm_id.clone(),
                terminal: terminal.clone(),
                after_seq: *after_seq,
                max_chunks: *max_chunks,
            });
            run_client(cli, ControlOp::TerminalRead, args).await
        }
        VmCommand::TerminalClose { vm_id, terminal } => {
            let args = args::encode(&args::TerminalCloseArgs {
                vm_id: vm_id.clone(),
                terminal: terminal.clone(),
            });
            run_client(cli, ControlOp::TerminalClose, args).await
        }
        VmCommand::FileList {
            vm_id,
            root,
            path,
            timeout_ms,
        } => {
            let args = args::encode(&args::FileListArgs {
                vm_id: vm_id.clone(),
                root: root.clone(),
                path: path.clone(),
                timeout_ms: *timeout_ms,
            });
            run_client(cli, ControlOp::FileList, args).await
        }
        VmCommand::FileRead {
            vm_id,
            root,
            path,
            offset,
            max_bytes,
            timeout_ms,
        } => {
            let args = args::encode(&args::FileReadArgs {
                vm_id: vm_id.clone(),
                root: root.clone(),
                path: path.clone(),
                offset: *offset,
                max_bytes: *max_bytes,
                timeout_ms: *timeout_ms,
            });
            run_file_read(cli, args).await
        }
        VmCommand::FileWrite {
            vm_id,
            root,
            path,
            text,
            overwrite,
            timeout_ms,
        } => {
            use base64::Engine as _;
            let args = args::encode(&args::FileWriteArgs {
                vm_id: vm_id.clone(),
                root: root.clone(),
                path: path.clone(),
                data_base64: base64::engine::general_purpose::STANDARD.encode(text.as_bytes()),
                overwrite: *overwrite,
                sha256: None,
                timeout_ms: *timeout_ms,
            });
            run_client(cli, ControlOp::FileWrite, args).await
        }
        VmCommand::FileUpload {
            vm_id,
            root,
            path,
            from,
            overwrite,
            timeout_ms,
        } => run_file_upload(cli, vm_id, root, path, from, *overwrite, *timeout_ms).await,
        VmCommand::FileDownload {
            vm_id,
            root,
            path,
            to,
            overwrite,
            timeout_ms,
        } => run_file_download(cli, vm_id, root, path, to, *overwrite, *timeout_ms).await,
        VmCommand::FileMove {
            vm_id,
            root,
            from,
            to,
            overwrite,
            timeout_ms,
        } => {
            let args = args::encode(&args::FileMoveArgs {
                vm_id: vm_id.clone(),
                root: root.clone(),
                from: from.clone(),
                to: to.clone(),
                overwrite: *overwrite,
                timeout_ms: *timeout_ms,
            });
            run_client(cli, ControlOp::FileMove, args).await
        }
        VmCommand::Capture {
            vm_id,
            out,
            after_frame,
            wait_ms,
        } => run_capture(cli, vm_id, out.as_deref(), *after_frame, *wait_ms).await,
        VmCommand::Region {
            vm_id,
            x,
            y,
            width,
            height,
            out,
            after_frame,
            wait_ms,
        } => {
            let args = args::ScreenRegionArgs {
                vm_id: vm_id.clone(),
                x: *x,
                y: *y,
                width: *width,
                height: *height,
                expect_session: None,
                expect_generation: None,
                after_frame: *after_frame,
                timeout_ms: *wait_ms,
            };
            run_region(cli, args, out.as_deref()).await
        }
        VmCommand::Input {
            vm_id,
            r#move,
            click,
            drag,
            scroll,
            key,
            hotkey,
            button,
        } => match single_input_action(r#move, click, drag, scroll, key, hotkey) {
            Ok(action) => run_vm_input(cli, vm_id, action, button).await,
            Err(message) => {
                let error = taovm_control::ControlError::new(codes::INVALID_REQUEST, message);
                report_error(cli, &error)
            }
        },
    }
}

/// CLI 一次能表达的键鼠动作。一次调用只做一件事：把多个动作写成一条命令
/// 会让“哪一步失败”变得含糊，而这里每个动作都会单独取权。
enum InputAction {
    Move(u32, u32),
    Click(u32, u32),
    Drag(u32, u32, u32, u32),
    Scroll(i32),
    Key(String),
    Hotkey(String),
}

/// 要求恰好给出一个动作。两个都不给或都给都拒绝，不猜测用户意图。
fn single_input_action(
    movement: &Option<Vec<u32>>,
    click: &Option<Vec<u32>>,
    drag: &Option<Vec<u32>>,
    scroll: &Option<i32>,
    key: &Option<String>,
    hotkey: &Option<String>,
) -> Result<InputAction, String> {
    let provided: Vec<&'static str> = [
        movement.is_some().then_some("--move"),
        click.is_some().then_some("--click"),
        drag.is_some().then_some("--drag"),
        scroll.is_some().then_some("--scroll"),
        key.is_some().then_some("--key"),
        hotkey.is_some().then_some("--hotkey"),
    ]
    .into_iter()
    .flatten()
    .collect();
    match provided.as_slice() {
        [] => Err("需要恰好一个动作：--move/--click/--drag/--scroll/--key/--hotkey".to_owned()),
        [_, extra, ..] => Err(format!(
            "一次只能发送一个动作，收到 {provided:?}（多余的 {extra}）"
        )),
        [_] => {
            if let Some(points) = movement {
                return Ok(InputAction::Move(
                    coordinate(points, 0)?,
                    coordinate(points, 1)?,
                ));
            }
            if let Some(points) = click {
                return Ok(InputAction::Click(
                    coordinate(points, 0)?,
                    coordinate(points, 1)?,
                ));
            }
            if let Some(points) = drag {
                return Ok(InputAction::Drag(
                    coordinate(points, 0)?,
                    coordinate(points, 1)?,
                    coordinate(points, 2)?,
                    coordinate(points, 3)?,
                ));
            }
            if let Some(notches) = scroll {
                return Ok(InputAction::Scroll(*notches));
            }
            if let Some(key) = key {
                return Ok(InputAction::Key(key.clone()));
            }
            match hotkey {
                Some(combo) => Ok(InputAction::Hotkey(combo.clone())),
                None => Err("没有可发送的动作".to_owned()),
            }
        }
    }
}

/// 取出坐标数组的第 `index` 项。clap 已经保证数量，这里是防御性的。
fn coordinate(points: &[u32], index: usize) -> Result<u32, String> {
    points
        .get(index)
        .copied()
        .ok_or_else(|| format!("坐标参数不足（缺少第 {} 个值）", index + 1))
}

/// 截图并可选写入文件。
///
/// 终端是人类界面，所以这里允许用户指定一个本地 PNG 路径；路径只出现在本次
/// 输出里，不进日志，也不成为控制面参数。不给 `--out` 时只显示帧标记——
/// 把 base64 打印到终端既没用，也等于把画面写进终端记录。
async fn run_capture(
    cli: &Cli,
    vm_id: &str,
    out: Option<&str>,
    after_frame: Option<u64>,
    wait_ms: Option<u64>,
) -> ExitCode {
    let args = args::encode(&args::ScreenCaptureArgs {
        vm_id: vm_id.to_owned(),
        expect_session: None,
        expect_generation: None,
        after_frame,
        timeout_ms: wait_ms,
    });
    run_screenshot(cli, ControlOp::ScreenCapture, args, out).await
}

/// 取原图局部区域并可选写入 PNG。
///
/// 区域坐标是原图像素；管理器会校验越界与溢出，CLI 只负责把同一份参数结构
/// 编码到控制面，不在本地先裁切或夹取。JSON 输出同样省略 base64，与整帧截图一致。
async fn run_region(cli: &Cli, request: args::ScreenRegionArgs, out: Option<&str>) -> ExitCode {
    let encoded = args::encode(&request);
    run_screenshot(cli, ControlOp::ScreenRegion, encoded, out).await
}

/// 整帧与区域截图共用的 CLI 输出路径。
///
/// 为什么不各自拷贝一份：`--json` 必须始终剔除 `image.base64`（不能因为命令不同
/// 就把画面写进终端记录），`--out` 失败时也必须保留已取到图片的事实；一个出口
/// 保证两种截图行为一致，`summarize` 只负责人类可读文案。
async fn run_screenshot(
    cli: &Cli,
    op: ControlOp,
    args: serde_json::Value,
    out: Option<&str>,
) -> ExitCode {
    let data_root = match resolve_data_root(cli) {
        Ok(path) => path,
        Err(error) => return report_error(cli, &error),
    };
    let client = match build_client(cli, &data_root) {
        Ok(client) => client,
        Err(error) => return report_error(cli, &error),
    };
    let data = match client.call(op, args, CancelToken::new()).await {
        Ok(data) => data,
        Err(error) => return report_error(cli, &error),
    };
    if cli.json {
        // JSON 信封里去掉 base64：即使 --json 也不把图片写进管道或日志。
        let mut redacted = data.clone();
        if let Some(image) = redacted
            .get_mut("image")
            .and_then(|value| value.as_object_mut())
        {
            image.remove("base64");
        }
        println!("{}", output::json_success(&redacted));
        return ExitCode::SUCCESS;
    }
    let mut text = output::summarize(op, &data);
    if let Some(path) = out {
        let encoded = data
            .get("image")
            .and_then(|image| image.get("base64"))
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        match write_png(path, encoded) {
            Ok(bytes) => text.push_str(&format!("\n已写入 {path}（{bytes} 字节 PNG）")),
            Err(message) => {
                text.push_str(&format!("\n截图取到了，但写入 {path} 失败：{message}"));
                println!("{text}");
                return ExitCode::from(1);
            }
        }
    } else {
        text.push_str("\n未给 --out：只显示标记，图片不写入终端");
    }
    println!("{text}");
    ExitCode::SUCCESS
}

/// 把 base64 的 PNG 写到用户指定路径。
fn write_png(path: &str, encoded: &str) -> Result<usize, String> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| format!("截图数据无法解码：{error}"))?;
    std::fs::write(path, &bytes).map_err(|error| format!("{error}"))?;
    Ok(bytes.len())
}

/// 一次性键鼠操作：截图 → 取权 → 发送 → 交回写入权。
///
/// 为什么 CLI 每次都重新截图：命令行没有“刚刚看过的那张图”，拿一个几秒前的
/// 帧序号去点击会被闸门拒绝（那是正确行为）。这里用刚取到的帧，坐标就是当前
/// 画面上的像素位置。无论输入成败都走到 `input_release`，不让一次失败把写入权
/// 留在后台。
async fn run_vm_input(cli: &Cli, vm_id: &str, action: InputAction, button: &str) -> ExitCode {
    let data_root = match resolve_data_root(cli) {
        Ok(path) => path,
        Err(error) => return report_error(cli, &error),
    };
    let client = match build_client(cli, &data_root) {
        Ok(client) => client,
        Err(error) => return report_error(cli, &error),
    };
    let capture = match client
        .call(
            ControlOp::ScreenCapture,
            args::encode(&args::ScreenCaptureArgs {
                vm_id: vm_id.to_owned(),
                expect_session: None,
                expect_generation: None,
                after_frame: None,
                timeout_ms: None,
            }),
            CancelToken::new(),
        )
        .await
    {
        Ok(data) => data,
        Err(error) => return report_error(cli, &error),
    };
    let session = capture
        .get("frame")
        .and_then(|frame| frame.get("session"))
        .and_then(|value| value.as_u64())
        .unwrap_or_default();
    let frame_seq = capture
        .get("frame")
        .and_then(|frame| frame.get("seq"))
        .and_then(|value| value.as_u64())
        .unwrap_or_default();
    if session == 0 || frame_seq == 0 {
        let error = taovm_control::ControlError::new(
            codes::SCREEN_STALE,
            "截图回执里没有可用的会话或帧序号",
        );
        return report_error(cli, &error);
    }
    let claim = match client
        .call(
            ControlOp::InputClaim,
            args::encode(&args::InputClaimArgs {
                vm_id: vm_id.to_owned(),
                frame_seq,
                expect_session: Some(session),
                expect_generation: None,
                hold: None,
            }),
            CancelToken::new(),
        )
        .await
    {
        Ok(data) => data,
        Err(error) => return report_error(cli, &error),
    };
    let token = match claim.get("lease_token").and_then(|value| value.as_str()) {
        Some(token) => token.to_owned(),
        None => {
            let error = taovm_control::ControlError::new(
                codes::WRITER_LEASE_REQUIRED,
                "取权回执没有包含写入能力",
            );
            return report_error(cli, &error);
        }
    };
    let (op, arguments) = match input_arguments(vm_id, &action, session, frame_seq, &token, button)
    {
        Ok(pair) => pair,
        Err(message) => {
            let error = taovm_control::ControlError::new(codes::INVALID_REQUEST, message);
            return report_error(cli, &error);
        }
    };
    let outcome = client.call(op, arguments, CancelToken::new()).await;
    // 不论成败都交回写入权：失败时这步是清理，成功时这是“一次操作结束”。
    let release = client
        .call(
            ControlOp::InputRelease,
            args::encode(&args::InputReleaseArgs {
                vm_id: vm_id.to_owned(),
                lease_token: Some(token),
            }),
            CancelToken::new(),
        )
        .await;
    match outcome {
        Ok(data) => {
            let mut text = output::summarize(op, &data);
            match release {
                Ok(released) => {
                    let acknowledged = released
                        .get("release_acknowledged")
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false);
                    text.push_str(if acknowledged {
                        "\n已交回键鼠写入权并释放按住的键"
                    } else {
                        "\n已交回键鼠写入权；释放回执未确认，请用 vm screen 核对"
                    });
                }
                Err(error) => {
                    text.push_str(&format!(
                        "\n警告：交回写入权失败（{}）：{}",
                        error.code(),
                        error.message()
                    ));
                }
            }
            if cli.json {
                println!("{}", output::json_success(&data));
            } else {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            if !cli.json {
                let mut text = output::human_error(&error);
                text.push_str("\n写入权已尽力交回；重新截图取权后再操作，不要重发本次输入");
                println!("{text}");
            }
            report_error(cli, &error)
        }
    }
}

/// 把 CLI 动作翻译成控制面操作与参数。`ctrl+shift+t` 拆成修饰键与目标键。
fn input_arguments(
    vm_id: &str,
    action: &InputAction,
    session: u64,
    frame_seq: u64,
    token: &str,
    button: &str,
) -> Result<(ControlOp, serde_json::Value), String> {
    let base = || -> serde_json::Value {
        serde_json::json!({
            "vm_id": vm_id,
            "lease_token": token,
            "session": session,
            "frame_seq": frame_seq,
        })
    };
    let mut value = base();
    let op = match action {
        InputAction::Move(x, y) => {
            value["x"] = serde_json::json!(x);
            value["y"] = serde_json::json!(y);
            ControlOp::MouseMove
        }
        InputAction::Click(x, y) => {
            value["x"] = serde_json::json!(x);
            value["y"] = serde_json::json!(y);
            value["button"] = serde_json::json!(button);
            ControlOp::MouseClick
        }
        InputAction::Drag(from_x, from_y, to_x, to_y) => {
            value["from_x"] = serde_json::json!(from_x);
            value["from_y"] = serde_json::json!(from_y);
            value["to_x"] = serde_json::json!(to_x);
            value["to_y"] = serde_json::json!(to_y);
            value["button"] = serde_json::json!(button);
            ControlOp::MouseDrag
        }
        InputAction::Scroll(notches) => {
            value["notches"] = serde_json::json!(notches);
            ControlOp::Scroll
        }
        InputAction::Key(key) => {
            value["key"] = serde_json::json!(key);
            ControlOp::KeyPress
        }
        InputAction::Hotkey(combo) => {
            let (modifiers, key) = split_combo(combo)?;
            value["modifiers"] = serde_json::json!(modifiers);
            value["key"] = serde_json::json!(key);
            ControlOp::Hotkey
        }
    };
    Ok((op, value))
}

/// 拆分 `ctrl+shift+t` 这类组合键。
///
/// 分隔符取“不是最后一个字符”的最后一个 `+`：这样 `ctrl++` 能表达“Ctrl 加 `+`”，
/// 而 `ctrl+` 因为后面没有目标键而被拒绝。修饰键按顺序保留，空修饰键或空目标键
/// 一律拒绝，不做“猜一个默认键”的补救。
fn split_combo(combo: &str) -> Result<(Vec<String>, String), String> {
    let bytes = combo.as_bytes();
    let Some(position) = bytes
        .iter()
        .enumerate()
        .rev()
        .find(|(index, byte)| **byte == b'+' && *index + 1 < bytes.len())
        .map(|(index, _)| index)
    else {
        return Err(format!("组合键 {combo} 需要形如 ctrl+t 或 ctrl++ 的写法"));
    };
    // `position` 是一个 ASCII `+` 的下标，所以两侧都是字符边界。
    let modifiers = &combo[..position];
    let key = &combo[position + 1..];
    let modifiers: Vec<String> = modifiers
        .split('+')
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .collect();
    if modifiers.is_empty() {
        return Err(format!("组合键 {combo} 缺少修饰键；普通按键请用 --key"));
    }
    if key.is_empty() {
        return Err(format!("组合键 {combo} 缺少目标键"));
    }
    Ok((modifiers, key.to_owned()))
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

/// Run one snapshot subcommand.
///
/// 三条命令直接对应控制目录里的三个操作，没有第四条“恢复/删除”：这些动作在本阶段
/// 没有任何入口，因此也没有可以拼出来的请求。
async fn run_snapshot(cli: &Cli, command: &SnapshotCommand) -> ExitCode {
    match command {
        SnapshotCommand::List { vm } => {
            let args = args::encode(&args::VmRefArgs { vm_id: vm.clone() });
            run_client(cli, ControlOp::SnapshotList, args).await
        }
        SnapshotCommand::Create { vm, label, retry } => {
            let args = args::encode(&args::SnapshotCreateArgs {
                vm_id: vm.clone(),
                label: label.clone(),
                retry_of: retry.clone(),
            });
            run_client(cli, ControlOp::SnapshotCreate, args).await
        }
        SnapshotCommand::Cancel { vm } => {
            let args = args::encode(&args::SnapshotCancelArgs { vm_id: vm.clone() });
            run_client(cli, ControlOp::SnapshotCancel, args).await
        }
        SnapshotCommand::Clone {
            vm,
            snapshot,
            name,
            yes,
        } => {
            if !yes {
                eprintln!("克隆会写入一张新的整盘副本并创建一台新虚拟机；确认后加 --yes 重试。");
                return ExitCode::from(2);
            }
            let args = args::encode(&args::CloneVmArgs {
                vm_id: vm.clone(),
                snapshot_id: snapshot.clone(),
                name: name.clone(),
                confirm: true,
            });
            run_client(cli, ControlOp::VmClone, args).await
        }
    }
}

/// Run one app subcommand.
///
/// `--standalone` only selects the detached-window group; it never adds a path,
/// launch argument or command. `generation`/`wait_ms` are the same generation
/// guard and bounded wait the MCP tools expose, so both surfaces refuse a stale
/// session and report “accepted” instead of inventing “presented”.
async fn run_app(cli: &Cli, command: &AppCommand) -> ExitCode {
    match command {
        AppCommand::List { vm, refresh } => {
            let args = args::encode(&args::AppListArgs {
                vm_id: vm.clone(),
                refresh: refresh.then_some(true),
            });
            run_client(cli, ControlOp::AppList, args).await
        }
        AppCommand::Open {
            vm,
            bundle,
            standalone,
            generation,
            wait_ms,
        } => {
            let args = args::encode(&args::AppLaunchArgs {
                vm_id: vm.clone(),
                bundle: bundle.clone(),
                mode: Some(
                    if *standalone {
                        "detached_window"
                    } else {
                        "quick_launch"
                    }
                    .to_owned(),
                ),
                expect_generation: *generation,
                wait_ms: *wait_ms,
            });
            run_client(cli, ControlOp::AppLaunch, args).await
        }
        AppCommand::Attach {
            vm,
            bundle,
            generation,
            wait_ms,
        } => {
            let args = args::encode(&args::AppAttachArgs {
                vm_id: vm.clone(),
                bundle: bundle.clone(),
                expect_generation: *generation,
                wait_ms: *wait_ms,
            });
            run_client(cli, ControlOp::AppAttach, args).await
        }
    }
}

/// Run one window subcommand. Focusing takes the exact key from `window list`;
/// there is no name or index that could select a different window.
async fn run_window(cli: &Cli, command: &WindowCommand) -> ExitCode {
    match command {
        WindowCommand::List { vm } => {
            let args = args::encode(&args::WindowListArgs { vm_id: vm.clone() });
            run_client(cli, ControlOp::WindowList, args).await
        }
        WindowCommand::Focus {
            vm,
            window_key,
            generation,
            wait_ms,
        } => {
            let args = args::encode(&args::WindowFocusArgs {
                vm_id: vm.clone(),
                window_key: *window_key,
                expect_generation: *generation,
                wait_ms: *wait_ms,
            });
            run_client(cli, ControlOp::WindowFocus, args).await
        }
    }
}

/// 把 `--` 之后的参数拆成（程序，参数列表）。
///
/// 第一个元素就是程序，其余逐项作为参数：CLI 不把参数拼成字符串，也不解释任何
/// shell 语法；空程序保持为空，交由控制面与宿主策略拒绝。
fn split_program(command: &[String]) -> (String, Vec<String>) {
    let mut iter = command.iter();
    let program = iter.next().cloned().unwrap_or_default();
    (program, iter.cloned().collect())
}

/// 以一个小 helper 绑定客户端并执行一次文件读取。
///
/// 非 `--json` 模式直接将解码后的字节写到标准输出（不做 UTF-8 假设）；
/// `--json` 模式保留控制面结构，包含 base64 与分块摘要。
async fn run_file_read(cli: &Cli, arguments: serde_json::Value) -> ExitCode {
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
    let watcher = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            watcher_cancel.cancel();
        }
    });
    let data = match client.call(ControlOp::FileRead, arguments, cancel).await {
        Ok(data) => data,
        Err(error) => {
            watcher.abort();
            return report_error(cli, &error);
        }
    };
    watcher.abort();
    if cli.json {
        println!("{}", output::json_success(&data));
        return ExitCode::SUCCESS;
    }
    use base64::Engine as _;
    let encoded = data["data_base64"].as_str().unwrap_or_default();
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        let error =
            taovm_control::ControlError::new(codes::INTERNAL, "文件读取回执不是合法 base64");
        return report_error(cli, &error);
    };
    use std::io::Write as _;
    if std::io::stdout().write_all(&bytes).is_err() {
        let error = taovm_control::ControlError::new(codes::INTERNAL, "无法写出标准输出");
        return report_error(cli, &error);
    }
    ExitCode::SUCCESS
}

/// 计算字节的 SHA-256 十六进制摘要（CLI 下载分块校验用）。
fn cli_sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// 流式计算本地文件完整摘要，保持固定 16 KiB 缓冲而不把大文件读进内存。
fn cli_sha256_file(path: &std::path::Path) -> Result<String, ()> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).map_err(|_| ())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|_| ())?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// 分块上传本地文件；只把有界内容块与来宾相对路径送到控制通道。
///
/// 本地路径在 CLI 进程中读取，从不进入控制请求；每轮最多 16 KiB 原始字节，
/// 最后一块携带完整内容摘要供来宾提交前校验。
async fn run_file_upload(
    cli: &Cli,
    vm_id: &str,
    root: &str,
    path: &str,
    from: &str,
    overwrite: bool,
    timeout_ms: Option<u64>,
) -> ExitCode {
    const CHUNK: usize = 16 * 1024;
    let data_root = match resolve_data_root(cli) {
        Ok(path) => path,
        Err(error) => return report_error(cli, &error),
    };
    let client = match build_client(cli, &data_root) {
        Ok(client) => client,
        Err(error) => return report_error(cli, &error),
    };
    let local_error =
        |message: &'static str| taovm_control::ControlError::new(codes::INVALID_REQUEST, message);
    let metadata = match std::fs::metadata(from) {
        Ok(metadata) if metadata.is_file() => metadata,
        _ => return report_error(cli, &local_error("本地源路径不是普通文件")),
    };
    let total = metadata.len();
    // 先流式计算完整摘要，避免把整个文件读进内存；上传时再按块重新读取。
    let Ok(expected_sha) = cli_sha256_file(std::path::Path::new(from)) else {
        return report_error(cli, &local_error("读取本地源文件失败"));
    };
    let mut file = match std::fs::File::open(from) {
        Ok(file) => file,
        Err(_) => return report_error(cli, &local_error("无法重新打开本地源文件")),
    };
    use base64::Engine as _;
    use std::io::Read as _;
    let mut offset = 0u64;
    let mut upload_id: Option<String> = None;
    let mut last;
    loop {
        let mut buffer = vec![0u8; CHUNK];
        let read = match file.read(&mut buffer) {
            Ok(read) => read,
            Err(_) => return report_error(cli, &local_error("读取本地源文件失败")),
        };
        buffer.truncate(read);
        let finish = offset.saturating_add(read as u64) >= total;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&buffer);
        let arguments = args::encode(&args::FileUploadArgs {
            vm_id: vm_id.to_owned(),
            root: root.to_owned(),
            path: path.to_owned(),
            upload_id: upload_id.clone(),
            offset: Some(offset),
            data_base64: encoded,
            finish: Some(finish),
            overwrite,
            sha256: if finish {
                Some(expected_sha.clone())
            } else {
                None
            },
            timeout_ms,
        });
        let cancel = CancelToken::new();
        let watcher_cancel = cancel.clone();
        let watcher = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                watcher_cancel.cancel();
            }
        });
        let response = match client.call(ControlOp::FileUpload, arguments, cancel).await {
            Ok(response) => response,
            Err(error) => {
                watcher.abort();
                return report_error(cli, &error);
            }
        };
        watcher.abort();
        if let Some(id) = response["upload_id"].as_str() {
            upload_id = Some(id.to_owned());
        }
        offset = offset.saturating_add(read as u64);
        last = response;
        if finish {
            break;
        }
        if read == 0 {
            return report_error(cli, &local_error("本地源文件在读取中意外结束"));
        }
    }
    let valid_receipt = last["committed"].as_bool() == Some(true)
        && last["bytes"].as_u64() == Some(total)
        && last["sha256"].as_str() == Some(expected_sha.as_str());
    if !valid_receipt {
        let error = taovm_control::ControlError::new(
            codes::INTERNAL,
            "来宾上传提交回执与本地摘要/字节数不一致",
        );
        return report_error(cli, &error);
    }
    if cli.json {
        println!("{}", output::json_success(&last));
    } else {
        println!("{}", output::summarize(ControlOp::FileUpload, &last));
    }
    ExitCode::SUCCESS
}

/// 把已写好的本地临时文件发布到目标路径，保持默认不覆盖与失败保留旧文件。
///
/// 默认使用硬链接或排他复制（原子不替换）；显式覆盖在 Unix 直接用 `rename`
/// 原子替换，在 Windows 先同目录备份旧目标，再替换并在失败时恢复，绝不在
/// rename 前删除旧文件。临时文件在成功发布后删除，失败由调用方守卫清理。
fn publish_local_download(
    temp: &std::path::Path,
    target: &std::path::Path,
    overwrite: bool,
) -> Result<(), &'static str> {
    if !overwrite {
        match std::fs::hard_link(temp, target) {
            Ok(()) => {
                let _ = std::fs::remove_file(temp);
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err("本地目标已存在；需要替换时显式加 --overwrite");
            }
            Err(_) => {
                let mut source =
                    std::fs::File::open(temp).map_err(|_| "无法读取本地下载临时文件")?;
                let mut destination = match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(target)
                {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err("本地目标已存在；需要替换时显式加 --overwrite");
                    }
                    Err(_) => return Err("无法创建本地目标文件"),
                };
                let copied = std::io::copy(&mut source, &mut destination)
                    .and_then(|_| destination.sync_all());
                if copied.is_err() {
                    drop(destination);
                    let _ = std::fs::remove_file(target);
                    return Err("无法写入本地目标文件");
                }
                drop(destination);
                let _ = std::fs::remove_file(temp);
                return Ok(());
            }
        }
    }
    #[cfg(unix)]
    {
        std::fs::rename(temp, target).map_err(|_| "无法发布本地下载文件")
    }
    #[cfg(not(unix))]
    {
        let target_exists = target.exists();
        if !target_exists {
            return std::fs::rename(temp, target).map_err(|_| "无法发布本地下载文件");
        }
        let backup = target.with_file_name(format!(
            ".taovm-replace-{}-{}.bak",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::rename(target, &backup).map_err(|_| "无法备份本地旧目标文件")?;
        if std::fs::rename(temp, target).is_err() {
            let _ = std::fs::rename(&backup, target);
            return Err("无法发布本地下载文件");
        }
        let _ = std::fs::remove_file(&backup);
        Ok(())
    }
}

/// 删除失败遗留的本地临时文件；只在成功重命名后取消清理。
struct LocalTempGuard {
    path: Option<std::path::PathBuf>,
}

impl LocalTempGuard {
    /// 记录待清理临时文件。
    fn new(path: std::path::PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// 成功发布后取消清理。
    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for LocalTempGuard {
    /// 失败/中断时删除半成品，不破坏目标旧文件。
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// 分块下载到来宾根外本地路径；CLI 本地路径不发送给控制面。
async fn run_file_download(
    cli: &Cli,
    vm_id: &str,
    root: &str,
    path: &str,
    to: &str,
    overwrite: bool,
    timeout_ms: Option<u64>,
) -> ExitCode {
    const CHUNK: u32 = 16 * 1024;
    let data_root = match resolve_data_root(cli) {
        Ok(path) => path,
        Err(error) => return report_error(cli, &error),
    };
    let client = match build_client(cli, &data_root) {
        Ok(client) => client,
        Err(error) => return report_error(cli, &error),
    };
    let local_error =
        |message: &'static str| taovm_control::ControlError::new(codes::INVALID_REQUEST, message);
    let target = std::path::PathBuf::from(to);
    if target.exists() && !overwrite {
        return report_error(
            cli,
            &local_error("本地目标已存在；需要替换时显式加 --overwrite"),
        );
    }
    let parent = match target.parent() {
        Some(parent) if parent.as_os_str().is_empty() || parent.is_dir() => {
            if parent.as_os_str().is_empty() {
                std::path::PathBuf::from(".")
            } else {
                parent.to_path_buf()
            }
        }
        _ => return report_error(cli, &local_error("本地目标父目录不存在")),
    };
    let temp_path = parent.join(format!(
        ".taovm-download-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0)
    ));
    let mut temp = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
    {
        Ok(file) => file,
        Err(_) => return report_error(cli, &local_error("无法创建本地临时文件")),
    };
    let mut guard = LocalTempGuard::new(temp_path.clone());
    use base64::Engine as _;
    use std::io::Write as _;
    let mut offset = 0u64;
    let mut total_written = 0u64;
    let mut last;
    loop {
        let arguments = args::encode(&args::FileDownloadArgs {
            vm_id: vm_id.to_owned(),
            root: root.to_owned(),
            path: path.to_owned(),
            offset: Some(offset),
            max_bytes: Some(CHUNK),
            timeout_ms,
        });
        let cancel = CancelToken::new();
        let watcher_cancel = cancel.clone();
        let watcher = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                watcher_cancel.cancel();
            }
        });
        let response = match client
            .call(ControlOp::FileDownload, arguments, cancel)
            .await
        {
            Ok(response) => response,
            Err(error) => {
                watcher.abort();
                return report_error(cli, &error);
            }
        };
        watcher.abort();
        let encoded = response["data_base64"].as_str().unwrap_or_default();
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
            return report_error(cli, &local_error("下载分块不是合法 base64"));
        };
        let expected_chunk = response["chunk_sha256"].as_str().unwrap_or_default();
        if cli_sha256_hex(&bytes) != expected_chunk {
            return report_error(cli, &local_error("下载分块摘要不匹配"));
        }
        if temp.write_all(&bytes).is_err() {
            return report_error(cli, &local_error("写入本地临时文件失败"));
        }
        total_written = total_written.saturating_add(bytes.len() as u64);
        let next_offset = response["next_offset"].as_u64().unwrap_or(offset);
        let eof = response["eof"].as_bool().unwrap_or(false);
        let size = response["size"].as_u64().unwrap_or(total_written);
        last = serde_json::json!({
            "operation": "file_download",
            "root": root,
            "path": path,
            "bytes": total_written,
            "size": size,
            "sha256": cli_sha256_hex(&bytes),
            "eof": eof,
        });
        if eof {
            if total_written != size {
                return report_error(cli, &local_error("下载完成但字节数与文件大小不一致"));
            }
            break;
        }
        if next_offset <= offset {
            return report_error(cli, &local_error("下载游标未前进"));
        }
        offset = next_offset;
    }
    if temp.sync_all().is_err() {
        return report_error(cli, &local_error("刷新本地临时文件失败"));
    }
    drop(temp);
    if let Err(message) = publish_local_download(&temp_path, &target, overwrite) {
        return report_error(cli, &local_error(message));
    }
    guard.disarm();
    // 完整内容摘要从落盘文件重新流式计算，输出只包含元数据，不回传本地路径。
    let Ok(digest) = cli_sha256_file(&target) else {
        return report_error(cli, &local_error("无法重新读取下载落盘文件"));
    };
    if let Some(object) = last.as_object_mut() {
        object.insert("sha256".to_owned(), serde_json::Value::String(digest));
    }
    if cli.json {
        println!("{}", output::json_success(&last));
    } else {
        println!("{}", output::summarize(ControlOp::FileDownload, &last));
    }
    ExitCode::SUCCESS
}

/// 执行/创建终端命令的 CLI 入口：退出码严格区分“已受理”与“执行成功”。
///
/// - `0`：确有终局结果且成功（正常退出、退出码 0、未截断）；
/// - `1`：确有终局结果但未成功（非零退出/失败/超时/取消/接管/截断）；
/// - `2`：只受理、等待到期仍无终局（既不是失败也不是成功）；
/// - 其它拒绝/连接错误沿用 `report_error` 的退出码。
async fn run_exec_command(cli: &Cli, op: ControlOp, arguments: serde_json::Value) -> ExitCode {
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
    let watcher = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            watcher_cancel.cancel();
        }
    });
    let data = match client.call(op, arguments, cancel).await {
        Ok(data) => data,
        Err(error) => {
            watcher.abort();
            return report_error(cli, &error);
        }
    };
    watcher.abort();
    if cli.json {
        println!("{}", output::json_success(&data));
    } else {
        println!("{}", output::summarize(op, &data));
    }
    match data.get("result").filter(|value| !value.is_null()) {
        Some(result) if result["succeeded"].as_bool().unwrap_or(false) => ExitCode::SUCCESS,
        Some(_) => ExitCode::from(1),
        None => ExitCode::from(2),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// An explicit data root still requires a debug build for fixture startup.
    #[cfg(not(debug_assertions))]
    #[test]
    fn release_host_rejects_apps_fixture_with_explicit_root() {
        let error = open_host_manager(std::path::PathBuf::new(), true, true)
            .err()
            .expect("release host must refuse the fixture");
        assert_eq!(error.code(), codes::INVALID_REQUEST);
        assert!(error.message().contains("发布构建没有合成应用数据"));
    }

    /// A local media boot needs all four trusted inputs and is absent from
    /// ordinary host runs; partial flags must never silently become None.
    #[test]
    fn macos_tools_host_requires_every_explicit_input() {
        let default = Cli::try_parse_from(["taovm", "host"]).unwrap();
        match default.command {
            Command::Host { macos_tools, .. } => assert!(macos_tools.request().is_none()),
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(
            Cli::try_parse_from(["taovm", "host", "--experimental-macos-tools-vm", "123"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["taovm", "host", "--tools-archive", "C:\\fixture.tgz"]).is_err()
        );
        let full = Cli::try_parse_from([
            "taovm",
            "host",
            "--experimental-macos-tools-vm",
            "123",
            "--tools-archive",
            "C:\\fixture.tgz",
            "--tools-archive-sha256",
            "archive-hash",
            "--tools-installer",
            "C:\\fixture.command",
            "--tools-installer-sha256",
            "installer-hash",
        ])
        .unwrap();
        match full.command {
            Command::Host { macos_tools, .. } => assert!(macos_tools.request().is_some()),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    /// 组合键拆分必须把最后一个 `+` 当作分隔符，这样 `ctrl++`（Shift 加号）
    /// 也能表达；缺修饰键或缺目标键一律拒绝，不猜用户意图。
    #[test]
    fn combos_split_on_the_last_plus() {
        let (modifiers, key) = split_combo("ctrl+shift+t").expect("split");
        assert_eq!(modifiers, vec!["ctrl".to_owned(), "shift".to_owned()]);
        assert_eq!(key, "t");
        let (modifiers, key) = split_combo("Ctrl++").expect("split");
        assert_eq!(modifiers, vec!["ctrl".to_owned()]);
        assert_eq!(key, "+");
        assert!(split_combo("ctrl").is_err(), "no separator");
        assert!(split_combo("+t").is_err(), "no modifier");
    }

    /// 克隆子命令必须要求显式快照与 `--yes`，不能靠省略参数变成“猜一个来源”。
    #[test]
    fn snapshot_clone_requires_snapshot_and_confirmation() {
        let cli = Cli::try_parse_from([
            "taovm",
            "snapshot",
            "clone",
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222222",
            "--name",
            "副本",
            "--yes",
        ])
        .expect("parse clone");
        match cli.command {
            Command::Snapshot {
                command:
                    SnapshotCommand::Clone {
                        vm,
                        snapshot,
                        name,
                        yes,
                    },
            } => {
                assert_eq!(vm, "11111111-1111-4111-8111-111111111111");
                assert_eq!(snapshot, "22222222-2222-4222-8222-222222222222");
                assert_eq!(name.as_deref(), Some("副本"));
                assert!(yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let missing = Cli::try_parse_from([
            "taovm",
            "snapshot",
            "clone",
            "11111111-1111-4111-8111-111111111111",
        ]);
        assert!(missing.is_err(), "快照标识与 --yes 不能省略");
    }

    /// 一次只接受一个动作：两个都给或都不给都是错误，避免“先移动再点击”
    /// 这类含糊请求被静默拆成两个不同语义的操作。
    #[test]
    fn only_one_input_action_is_accepted() {
        assert!(single_input_action(&Some(vec![1, 2]), &None, &None, &None, &None, &None).is_ok());
        assert!(
            single_input_action(
                &Some(vec![1, 2]),
                &Some(vec![3, 4]),
                &None,
                &None,
                &None,
                &None
            )
            .is_err(),
            "two actions must be refused"
        );
        assert!(
            single_input_action(&None, &None, &None, &None, &None, &None).is_err(),
            "no action must be refused"
        );
        assert!(
            single_input_action(&Some(vec![1]), &None, &None, &None, &None, &None).is_err(),
            "an incomplete coordinate pair must be refused"
        );
    }

    /// `vm region` 必须完整给出原图坐标与尺寸，并且可带输出路径/帧下界参数。
    #[test]
    fn region_command_requires_complete_geometry() {
        let cli = Cli::try_parse_from([
            "taovm",
            "vm",
            "region",
            "11111111-1111-4111-8111-111111111111",
            "--x",
            "10",
            "--y",
            "20",
            "--width",
            "30",
            "--height",
            "40",
            "--out",
            "region.png",
            "--after-frame",
            "7",
        ])
        .expect("parse region");
        match cli.command {
            Command::Vm {
                command:
                    VmCommand::Region {
                        vm_id,
                        x,
                        y,
                        width,
                        height,
                        out,
                        after_frame,
                        ..
                    },
            } => {
                assert_eq!(vm_id, "11111111-1111-4111-8111-111111111111");
                assert_eq!((x, y, width, height), (10, 20, 30, 40));
                assert_eq!(out.as_deref(), Some("region.png"));
                assert_eq!(after_frame, Some(7));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(
            Cli::try_parse_from([
                "taovm",
                "vm",
                "region",
                "11111111-1111-4111-8111-111111111111",
                "--x",
                "1",
            ])
            .is_err(),
            "x/y/width/height 都必须给出"
        );
    }

    /// `vm exec` 的参数保持结构化：第一个是程序，其余逐项是参数，不拼成字符串。
    #[test]
    fn exec_arguments_stay_structured() {
        let command = vec!["uname".to_owned(), "-a".to_owned(), "-s".to_owned()];
        let (program, args) = split_program(&command);
        assert_eq!(program, "uname");
        assert_eq!(args, vec!["-a".to_owned(), "-s".to_owned()]);
        // 空命令保持空程序，交由控制面/宿主策略拒绝，不在 CLI 里编造默认程序。
        assert_eq!(split_program(&[]), (String::new(), Vec::new()));
        // shell 元字符只是字面参数，不会被 CLI 解释或丢弃。
        let (program, args) = split_program(&["echo".to_owned(), "a; rm -rf /".to_owned()]);
        assert_eq!(program, "echo");
        assert_eq!(args, vec!["a; rm -rf /".to_owned()]);
    }

    /// 本地下载发布：默认不覆盖、显式覆盖不先删除旧文件，失败保留旧目标。
    #[test]
    fn local_publish_is_atomic_and_preserves_existing_on_failure() {
        let base = std::env::temp_dir().join(format!(
            "taovm-cli-publish-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&base).unwrap();
        let target = base.join("target.bin");
        let temp = base.join("temp.bin");
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(&temp, b"new").unwrap();
        assert!(publish_local_download(&temp, &target, false).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert!(temp.exists());
        // 显式覆盖成功替换。
        assert!(publish_local_download(&temp, &target, true).is_ok());
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(!temp.exists());
        // 覆盖时源临时文件缺失：必须保留旧目标并清理备份。
        let missing = base.join("missing.bin");
        assert!(publish_local_download(&missing, &target, true).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        let leftovers: Vec<_> = std::fs::read_dir(&base)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".taovm-replace-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover backups: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 文件子命令只接收来宾根与相对路径；本地 --from/--to 是 CLI 本地参数，
    /// 不进入控制参数结构。
    #[test]
    fn file_commands_parse_root_and_relative_paths() {
        let cli = Cli::try_parse_from([
            "taovm",
            "vm",
            "file-list",
            "11111111-1111-4111-8111-111111111111",
            "work",
            "--path",
            "docs",
        ])
        .expect("parse file-list");
        assert!(matches!(
            cli.command,
            Command::Vm {
                command: VmCommand::FileList { .. }
            }
        ));
        let upload = Cli::try_parse_from([
            "taovm",
            "vm",
            "file-upload",
            "11111111-1111-4111-8111-111111111111",
            "work",
            "docs/a.bin",
            "--from",
            "local.bin",
            "--overwrite",
        ])
        .expect("parse file-upload");
        assert!(matches!(
            upload.command,
            Command::Vm {
                command: VmCommand::FileUpload { .. }
            }
        ));
        let download = Cli::try_parse_from([
            "taovm",
            "vm",
            "file-download",
            "11111111-1111-4111-8111-111111111111",
            "work",
            "docs/a.bin",
            "--to",
            "local.bin",
        ])
        .expect("parse file-download");
        assert!(matches!(
            download.command,
            Command::Vm {
                command: VmCommand::FileDownload { .. }
            }
        ));
        let written = Cli::try_parse_from([
            "taovm",
            "vm",
            "file-write",
            "11111111-1111-4111-8111-111111111111",
            "work",
            "docs/a.txt",
            "hello",
        ])
        .expect("parse file-write");
        assert!(matches!(
            written.command,
            Command::Vm {
                command: VmCommand::FileWrite { .. }
            }
        ));
    }

    /// P15/P16 新增 CLI 命令各有独立入口：重启、日志/诊断以及运行时/网络/Tools
    /// 只读分组；参数形状由同一 clap 解析器验证。
    #[test]
    fn restart_and_read_only_diagnostics_parse() {
        let vm_id = "11111111-1111-4111-8111-111111111111";
        let restart = Cli::try_parse_from(["taovm", "vm", "restart", vm_id, "--generation", "3"])
            .expect("parse restart");
        assert!(matches!(
            restart.command,
            Command::Vm {
                command: VmCommand::Restart {
                    generation: Some(3),
                    ..
                }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["taovm", "vm", "logs", vm_id])
                .expect("parse logs")
                .command,
            Command::Vm {
                command: VmCommand::Logs { .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["taovm", "vm", "diagnose", vm_id])
                .expect("parse diagnose")
                .command,
            Command::Vm {
                command: VmCommand::Diagnose { .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["taovm", "runtime", "list"])
                .expect("parse runtime list")
                .command,
            Command::Runtime {
                command: RuntimeCommand::List
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["taovm", "network", "get", vm_id])
                .expect("parse network get")
                .command,
            Command::Network {
                command: NetworkCommand::Get { .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["taovm", "tools", "status", vm_id])
                .expect("parse tools status")
                .command,
            Command::Tools {
                command: ToolsCommand::Status { .. }
            }
        ));
    }
}
