// @author kongweiguang
//!
//! 子进程执行与等待策略。
//!
//! 安全取舍：
//! - 所有等待/终止都通过 `std::process::Child` 句柄完成。Windows 上句柄打开期间
//!   PID 不会被复用，因此没有“按 PID 杀错进程”的窗口；本模块不提供按 PID 操作。
//! - 参数是独立 argv，从不经过 cmd.exe/PowerShell；环境变量在 `env_clear()` 后
//!   只放回白名单键，避免继承用户的 QEMU/VK/TEMP 覆盖。
//! - `Drop` 是最后一道清理保证：正常退出、超时、取消、panic 展开都走同一句柄。
//! - 等待/超时逻辑抽成 [`ChildControl`]，测试用脚本化替身验证，不需要启动外部程序。
//!
//! 本模块只接受本适配器构造的 [`CommandSpec`]；媒体/引导计划分别从 P09 的
//! `ProcessCommand` 转换，QEMU 从已校验的 `FinalBootPlan` 转换。

use crate::cancel::InstallCancelToken;
use crate::error::{Result, blocked};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, sync_channel};
use std::time::{Duration, Instant};
use taovm_images::CancelToken;
use taovm_restore::ErrorCode;
use taovm_restore::command::ProcessCommand;
use taovm_stambha::process::{ExitInfo, isolated_env};

/// 等待子进程的轮询间隔。10 ms 足够细，又不会忙等。
const EXIT_POLL: Duration = Duration::from_millis(10);
/// 终止后等待句柄回收的上限；超时必须报错，不能报告“已清理”。
const KILL_WAIT: Duration = Duration::from_secs(10);
/// 捕获 stdout（boot-plan JSON）的上限。启动计划只有几 KiB，8 MiB 足够。
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
/// stderr 尾部用于诊断的上限。
const STDERR_TAIL_BYTES: u64 = 8 * 1024;
const REIMS_VGPU_WINDOW: &str = "REIMS_VGPU_WINDOW";
/// 允许传给子进程的环境变量键。路径型值还会额外检查落在各自根内。
const ENV_ALLOWLIST: [&str; 13] = [
    "SystemRoot",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "NUMBER_OF_PROCESSORS",
    "PATH",
    "TEMP",
    "TMP",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "HOME",
];

/// 子进程的标准流去向。QMP 需要管道；媒体制作写日志文件；其余不继承父进程流。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StdioTarget {
    Null,
    Pipe,
    File(PathBuf),
}

/// 一次受控调用的完整描述。构造后即校验，避免“参数拼错但看起来跑起来了”。
#[derive(Debug, Clone)]
pub(crate) struct CommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub stdout: StdioTarget,
    pub stderr: StdioTarget,
    pub timeout: Duration,
}

impl CommandSpec {
    /// 从 P09 的固定 argv 描述构造媒体/引导计划调用。日志路径必须位于 recovery
    /// 根内；`path_prepend` 只允许运行时自带目录，不允许用户任意 PATH。
    pub(crate) fn from_process_command(
        command: &ProcessCommand,
        workspace_root: &Path,
    ) -> Result<Self> {
        command.validate()?;
        let workspace_root =
            taovm_restore::fsx::canonicalize_existing(workspace_root, "command workspace root")?;
        let program = ensure_program(&command.program)?;
        let cwd = ensure_directory(&command.cwd, &workspace_root, "command working directory")?;
        let stderr = match &command.stderr_path {
            Some(path) => StdioTarget::File(ensure_log_path(path, &workspace_root)?),
            None => StdioTarget::Null,
        };
        // `stdout_path=None` 表示调用方要捕获结构化输出（boot-plan）。
        let stdout = match &command.stdout_path {
            Some(path) => StdioTarget::File(ensure_log_path(path, &workspace_root)?),
            None => StdioTarget::Pipe,
        };
        let mut env = base_env(&program, &cwd);
        merge_command_env(&mut env, &command.env, &workspace_root)?;
        apply_path_prepend(&mut env, &command.path_prepend)?;
        let spec = Self {
            program,
            args: command.args.clone(),
            cwd,
            env,
            stdout,
            stderr,
            timeout: Duration::from_millis(command.timeout_ms),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// 构造 QEMU 调用。QMP 独占 stdout。安装后 macOS 托管显卡的独立窗口
    /// 会抢占前台焦点，因此由调用方按已校验的启动阶段关闭它。
    pub(crate) fn for_qemu(
        program: PathBuf,
        args: Vec<String>,
        cwd: PathBuf,
        workspace_root: &Path,
        stderr_log: PathBuf,
        hosted_reims: bool,
    ) -> Result<Self> {
        let workspace_root =
            taovm_restore::fsx::canonicalize_existing(workspace_root, "QEMU workspace root")?;
        let program = ensure_program(&program)?;
        let cwd = ensure_directory(&cwd, &workspace_root, "QEMU working directory")?;
        let stderr = StdioTarget::File(ensure_log_path(&stderr_log, &workspace_root)?);
        let mut env = base_env(&program, &cwd);
        if hosted_reims {
            env.insert(REIMS_VGPU_WINDOW.to_owned(), "0".to_owned());
        }
        // QEMU 只需要它自己的 bin 目录在 PATH；不继承用户的 Vulkan/QEMU_* 变量。
        let qemu_dir = program
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| program.clone());
        apply_path_prepend(&mut env, &[qemu_dir])?;
        let spec = Self {
            program,
            args,
            cwd,
            env,
            stdout: StdioTarget::Pipe,
            stderr,
            timeout: Duration::from_secs(24 * 60 * 60),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// 执行前自检：拒绝任意环境项；Reims 窗口只允许内部固定值 0，不能
    /// 从媒体或 boot-plan 命令的环境合并入口传入。
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.program.is_absolute() || !self.cwd.is_absolute() {
            return Err(blocked(
                ErrorCode::InvalidPath,
                "command program and working directory must be absolute",
                "fix the runtime layout; relative paths would resolve against an unexpected directory",
            ));
        }
        if self.timeout.is_zero() {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "command timeout must be greater than zero",
                "fix the command description; a zero timeout would hang the job",
            ));
        }
        for arg in &self.args {
            if arg.contains('\0') || arg.contains('\n') || arg.contains('\r') {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "command argument contains NUL or a line break",
                    "rebuild the command from validated paths; never concatenate user text",
                ));
            }
        }
        for (key, value) in &self.env {
            if !(ENV_ALLOWLIST.contains(&key.as_str())
                || (key == REIMS_VGPU_WINDOW && value == "0"))
            {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    format!("environment variable {key:?} is not in the allowlist"),
                    "extend the allowlist only after a security review; do not inherit the parent environment",
                ));
            }
            if value.contains('\0') {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    format!("environment variable {key:?} contains NUL"),
                    "fix the value source; never pass binary data through the environment",
                ));
            }
        }
        Ok(())
    }
}

/// 受控子进程。所有清理路径都收敛到 `Drop`。
pub(crate) struct SupervisedChild {
    child: Child,
    stdout: Option<ChildStdout>,
    stdin: Option<ChildStdin>,
    stderr_path: Option<PathBuf>,
}

impl SupervisedChild {
    /// 启动子进程。`env_clear()` 后只放回白名单；Windows 上加 CREATE_NO_WINDOW，
    /// 避免弹出控制台窗口。stderr 文件用追加模式，重试时保留历史现场。
    pub(crate) fn spawn(spec: &CommandSpec) -> Result<Self> {
        spec.validate()?;
        std::fs::create_dir_all(spec.cwd.join("temp")).map_err(|error| {
            blocked(
                ErrorCode::Io,
                format!(
                    "create command temp directory in {}: {error}",
                    spec.cwd.display()
                ),
                "ensure the recovery directory is writable",
            )
        })?;
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .current_dir(&spec.cwd)
            .env_clear()
            .stdin(if matches!(spec.stdout, StdioTarget::Pipe) {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(stdio_for(&spec.stdout)?)
            .stderr(stdio_for(&spec.stderr)?);
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW = 0x0800_0000：子进程无控制台，管道仍可用。
            command.creation_flags(0x0800_0000);
        }
        let mut child = command.spawn().map_err(|error| {
            blocked(
                ErrorCode::ProcessFailed,
                format!("spawn {}: {error}", spec.program.display()),
                "verify the runtime copy is intact and executable; do not substitute another program",
            )
        })?;
        let stdout = child.stdout.take();
        let stdin = child.stdin.take();
        let stderr_path = match &spec.stderr {
            StdioTarget::File(path) => Some(path.clone()),
            _ => None,
        };
        Ok(Self {
            child,
            stdout,
            stdin,
            stderr_path,
        })
    }

    /// 交出 stdout 供 QMP 读取。只允许取一次，避免两个读取者互相偷帧。
    pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    /// 交出 stdin 供 QMP 写入。只允许取一次。
    pub(crate) fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    /// 子进程 PID，仅用于 ACK/证据；清理永远走句柄。
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// 非阻塞查询退出状态；一旦拿到就由 `Child::try_wait` 缓存。
    pub(crate) fn try_wait(&mut self) -> Result<Option<ExitInfo>> {
        match self.child.try_wait() {
            Ok(Some(status)) => Ok(Some(exit_info(status, Duration::ZERO, false))),
            Ok(None) => Ok(None),
            Err(error) => Err(blocked(
                ErrorCode::ProcessFailed,
                format!("query child exit: {error}"),
                "the child handle is no longer reliable; stop and reconcile the machine",
            )),
        }
    }

    /// 有界等待；取消/超时返回对应原因，由调用方决定是否终止。
    pub(crate) fn wait_exit(
        &mut self,
        timeout: Duration,
        cancel: &CancelToken,
    ) -> Result<WaitOutcome> {
        wait_for_exit(self, timeout, cancel)
    }

    /// 按句柄终止并回收。先确认是否已自行退出，避免把崩溃写成“被我们终止”；
    /// 10 秒内仍未回收则报错，不伪装清理成功。
    pub(crate) fn terminate(&mut self) -> Result<ExitInfo> {
        if let Some(exit) = self.try_wait()? {
            return Ok(exit);
        }
        let started = Instant::now();
        match self.child.kill() {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(error) => {
                // kill 失败不一定代表进程还在；继续等待一次真实状态。
                let _ = error;
            }
        }
        loop {
            if let Some(mut exit) = self.try_wait()? {
                exit.terminated = true;
                exit.waited_ms = started.elapsed().as_millis();
                return Ok(exit);
            }
            if started.elapsed() >= KILL_WAIT {
                return Err(blocked(
                    ErrorCode::ProcessFailed,
                    format!(
                        "child {} did not exit within {KILL_WAIT:?} after kill",
                        self.child.id()
                    ),
                    "inspect the machine and logs; do not fall back to killing by PID",
                ));
            }
            std::thread::sleep(EXIT_POLL);
        }
    }

    /// 读取 stderr 日志尾部（有界），用于把失败原因带回报告。
    pub(crate) fn stderr_tail(&self) -> String {
        self.stderr_path
            .as_deref()
            .and_then(|path| read_tail(path, STDERR_TAIL_BYTES).ok())
            .unwrap_or_default()
    }
}

impl Drop for SupervisedChild {
    /// 兜底清理。为什么必须写在 Drop：媒体、引导计划、QMP 和 panic 有多条早退
    /// 路径，把清理散在各处必然漏一条。
    fn drop(&mut self) {
        self.stdin = None;
        let _ = self.child.kill();
        let started = Instant::now();
        while started.elapsed() < KILL_WAIT {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => std::thread::sleep(EXIT_POLL),
            }
        }
        self.stdout = None;
    }
}

/// 等待结果。取消优先于超时，避免把用户停止报成机器超时。
#[derive(Debug, Clone)]
pub(crate) enum WaitOutcome {
    Exited(ExitInfo),
    TimedOut,
    Cancelled,
}

/// 等待策略的抽象。测试替身只需实现“轮询退出/按句柄终止”，因此能在不启动
/// 外部程序的前提下验证超时、取消与清理顺序。
pub(crate) trait ChildControl {
    fn poll_exit(&mut self) -> Result<Option<ExitInfo>>;
}

impl ChildControl for SupervisedChild {
    fn poll_exit(&mut self) -> Result<Option<ExitInfo>> {
        self.try_wait()
    }
}

/// 有界轮询。每轮先看取消，再看退出，最后看超时；顺序与用户意图一致。
pub(crate) fn wait_for_exit<C: ChildControl>(
    child: &mut C,
    timeout: Duration,
    cancel: &CancelToken,
) -> Result<WaitOutcome> {
    let started = Instant::now();
    loop {
        if cancel.is_cancelled() {
            return Ok(WaitOutcome::Cancelled);
        }
        if let Some(mut exit) = child.poll_exit()? {
            exit.waited_ms = started.elapsed().as_millis();
            return Ok(WaitOutcome::Exited(exit));
        }
        if started.elapsed() >= timeout {
            return Ok(WaitOutcome::TimedOut);
        }
        std::thread::sleep(EXIT_POLL);
    }
}

/// 一次阻塞调用的结果。`timed_out`/`cancelled` 与 `exit` 同时保留，便于报告
/// 说明“是我们终止的”还是“进程自己退出的”。
#[derive(Debug)]
pub(crate) struct RunResult {
    pub exit: Option<ExitInfo>,
    pub stdout: Vec<u8>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u128,
    pub stderr_tail: String,
}

/// 运行一个短时命令（媒体制作或 boot-plan），带超时/取消/有界 stdout。
/// 超时或取消时先按句柄终止，再返回结果；不会把未完成的 JSON 当作有效计划。
pub(crate) fn run_to_completion(
    spec: &CommandSpec,
    cancel: &InstallCancelToken,
) -> Result<RunResult> {
    let started = Instant::now();
    let mut child = SupervisedChild::spawn(spec)?;
    let images = cancel.images();
    let reader = match (&spec.stdout, child.take_stdout()) {
        (StdioTarget::Pipe, Some(stdout)) => Some(spawn_reader(stdout)),
        _ => None,
    };
    let mut timed_out = false;
    let mut cancelled = false;
    let exit = match child.wait_exit(spec.timeout, &images)? {
        WaitOutcome::Exited(info) => info,
        WaitOutcome::TimedOut => {
            timed_out = true;
            child.terminate()?
        }
        WaitOutcome::Cancelled => {
            cancelled = true;
            child.terminate()?
        }
    };
    let stdout = match reader {
        Some(rx) => rx.recv_timeout(KILL_WAIT).map_err(|error| {
            blocked(
                ErrorCode::ProcessFailed,
                format!("collect command stdout: {error}"),
                "the child pipe did not close; inspect the machine logs",
            )
        })??,
        None => Vec::new(),
    };
    let stderr_tail = child.stderr_tail();
    Ok(RunResult {
        exit: Some(exit),
        stdout,
        timed_out,
        cancelled,
        duration_ms: started.elapsed().as_millis(),
        stderr_tail,
    })
}

/// 在独立线程里读取有界 stdout，避免等待子进程时阻塞读取导致死锁。
fn spawn_reader(mut stdout: ChildStdout) -> Receiver<Result<Vec<u8>>> {
    let (tx, rx) = sync_channel(1);
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let mut limited = stdout.by_ref().take((MAX_CAPTURE_BYTES + 1) as u64);
        let result = limited.read_to_end(&mut buffer).map_err(|error| {
            blocked(
                ErrorCode::Io,
                format!("read child stdout: {error}"),
                "inspect the child process and retry",
            )
        });
        let result = result.and_then(|_| {
            if buffer.len() > MAX_CAPTURE_BYTES {
                Err(blocked(
                    ErrorCode::InvalidInput,
                    format!("child stdout exceeded {MAX_CAPTURE_BYTES} bytes"),
                    "reject oversized structured output; do not parse a truncated document",
                ))
            } else {
                Ok(buffer)
            }
        });
        let _ = tx.send(result);
    });
    rx
}

/// 把 `ExitStatus` 转成稳定证据；`waited_ms` 由调用方补。
fn exit_info(status: ExitStatus, waited: Duration, terminated: bool) -> ExitInfo {
    ExitInfo {
        code: status.code(),
        success: status.success(),
        waited_ms: waited.as_millis(),
        terminated,
    }
}

/// 校验程序是绝对路径的真实普通文件，且不是重解析点。
fn ensure_program(program: &Path) -> Result<PathBuf> {
    if !program.is_absolute() {
        return Err(blocked(
            ErrorCode::InvalidPath,
            format!("program must be absolute: {}", program.display()),
            "fix the runtime layout; never resolve an executable against the current directory",
        ));
    }
    let metadata = std::fs::symlink_metadata(program).map_err(|error| {
        blocked(
            ErrorCode::RuntimeFileMissing,
            format!("program is missing: {} ({error})", program.display()),
            "re-import or re-verify the runtime copy",
        )
    })?;
    if taovm_stambha::fsutil::is_reparse_point(&metadata) || !metadata.is_file() {
        return Err(blocked(
            ErrorCode::PathConflict,
            format!("program is a link or non-file: {}", program.display()),
            "use a regular executable inside the verified copy",
        ));
    }
    Ok(program.to_path_buf())
}

/// 校验工作目录存在且位于 recovery/data 根内。
fn ensure_directory(path: &Path, root: &Path, context: &str) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(blocked(
            ErrorCode::InvalidPath,
            format!("{context} must be absolute: {}", path.display()),
            "fix the recovery layout",
        ));
    }
    let canonical = taovm_restore::fsx::canonicalize_existing(path, context)?;
    if !taovm_restore::fsx::is_within(root, &canonical) {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!(
                "{context} {} is outside {}",
                canonical.display(),
                root.display()
            ),
            "keep child working directories inside the machine recovery",
        ));
    }
    Ok(canonical)
}

/// 校验日志路径位于 workspace 根内，并确保父目录真实存在。日志只追加，不覆盖
/// 既有现场；路径本身不允许是链接。
///
/// 包含校验使用 `is_within_canonical`：调用方传入的 `root` 已 canonicalize（长路径），
/// 而 `path` 可能仍是 `temp_dir()` 给出的 8.3 短路径；词法比较会把同一目录误判为
/// 越界。双侧统一规范化后短/长形式正确判定为内部，真正的链接逃逸经 canonicalize
/// 解析后仍落在根外照常拒绝；父目录与日志文件的 reparse point 检查保留在比较之后，
/// 不放宽符号链接/junction 拒绝逻辑。
fn ensure_log_path(path: &Path, root: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(blocked(
            ErrorCode::InvalidPath,
            format!("log path must be absolute: {}", path.display()),
            "fix the command description",
        ));
    }
    if !taovm_restore::fsx::is_within_canonical(root, path, "log path")? {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!("log path {} is outside {}", path.display(), root.display()),
            "write logs only inside the machine recovery",
        ));
    }
    if let Some(parent) = path.parent() {
        let metadata = std::fs::symlink_metadata(parent).map_err(|error| {
            blocked(
                ErrorCode::Io,
                format!("stat log parent {}: {error}", parent.display()),
                "ensure the recovery directory exists",
            )
        })?;
        if taovm_stambha::fsutil::is_reparse_point(&metadata) || !metadata.is_dir() {
            return Err(blocked(
                ErrorCode::PathConflict,
                format!(
                    "log parent is a link or non-directory: {}",
                    parent.display()
                ),
                "inspect the recovery directory; do not redirect logs through a junction",
            ));
        }
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && (taovm_stambha::fsutil::is_reparse_point(&metadata) || !metadata.is_file())
    {
        return Err(blocked(
            ErrorCode::PathConflict,
            format!("log path is a link or non-file: {}", path.display()),
            "remove the replacement entry after inspection; do not append through a link",
        ));
    }
    Ok(path.to_path_buf())
}

/// 基础环境：只保留 Windows 系统定位变量与运行时目录的 PATH。TEMP 固定到
/// recovery/temp，避免写用户临时目录。
fn base_env(program: &Path, cwd: &Path) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (key, value) in isolated_env(program.parent().unwrap_or(program), cwd) {
        if ENV_ALLOWLIST.contains(&key.as_str()) {
            env.insert(key, value);
        }
    }
    env
}

/// 合并 P09 给出的环境白名单项；路径型值必须落在 recovery 根内，防止把
/// XDG/TEMP 指向用户目录。
fn merge_command_env(
    env: &mut BTreeMap<String, String>,
    extra: &BTreeMap<String, String>,
    workspace_root: &Path,
) -> Result<()> {
    for (key, value) in extra {
        if !ENV_ALLOWLIST.contains(&key.as_str()) {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("command environment key {key:?} is not allowed"),
                "fix the command description; do not add arbitrary environment variables",
            ));
        }
        if matches!(
            key.as_str(),
            "TEMP"
                | "TMP"
                | "TMPDIR"
                | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME"
                | "XDG_CACHE_HOME"
                | "HOME"
        ) {
            let path = PathBuf::from(value);
            if !path.is_absolute()
                || !taovm_restore::fsx::is_within_canonical(workspace_root, &path, key)?
            {
                return Err(blocked(
                    ErrorCode::PathEscape,
                    format!("{key} points outside the machine recovery: {value}"),
                    "keep temporary/config directories inside recovery",
                ));
            }
            std::fs::create_dir_all(&path).map_err(|error| {
                blocked(
                    ErrorCode::Io,
                    format!("create {key} directory {}: {error}", path.display()),
                    "ensure the recovery directory is writable",
                )
            })?;
        }
        env.insert(key.clone(), value.clone());
    }
    Ok(())
}

/// 把运行时自带目录放到 PATH 前面，而不是继承整个父 PATH。这样 QEMU/stela-dev
/// 能找到同目录运行库，又不会意外加载用户安装目录中的同名 DLL。
fn apply_path_prepend(env: &mut BTreeMap<String, String>, prepend: &[PathBuf]) -> Result<()> {
    let mut paths = Vec::with_capacity(prepend.len() + 1);
    for path in prepend {
        if !path.is_absolute() {
            return Err(blocked(
                ErrorCode::InvalidPath,
                format!("PATH entry must be absolute: {}", path.display()),
                "fix the runtime layout",
            ));
        }
        if !paths.contains(path) {
            paths.push(path.clone());
        }
    }
    if !paths.is_empty() {
        let joined = std::env::join_paths(&paths).map_err(|error| {
            blocked(
                ErrorCode::InvalidInput,
                format!("compose PATH: {error}"),
                "runtime paths must not contain the platform path separator",
            )
        })?;
        env.insert("PATH".to_owned(), joined.to_string_lossy().to_string());
    }
    Ok(())
}

/// 把标准流目标转成 `Stdio`；文件以追加方式打开，保证重试不丢失败现场。
fn stdio_for(target: &StdioTarget) -> Result<Stdio> {
    match target {
        StdioTarget::Null => Ok(Stdio::null()),
        StdioTarget::Pipe => Ok(Stdio::piped()),
        StdioTarget::File(path) => std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map(Stdio::from)
            .map_err(|error| {
                blocked(
                    ErrorCode::Io,
                    format!("open command log {}: {error}", path.display()),
                    "ensure the recovery directory is writable and the log is not a link",
                )
            }),
    }
}

/// 有界读取文件尾部，供失败报告引用；文件缺失时返回空而不是报错。
fn read_tail(path: &Path, max_bytes: u64) -> Result<String> {
    let mut file = std::fs::File::open(path).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("open log {}: {error}", path.display()),
            "inspect the machine logs",
        )
    })?;
    let len = file
        .metadata()
        .map_err(|error| {
            blocked(
                ErrorCode::Io,
                format!("stat log {}: {error}", path.display()),
                "inspect the machine logs",
            )
        })?
        .len();
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start)).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("seek log {}: {error}", path.display()),
            "inspect the machine logs",
        )
    })?;
    let mut buffer = Vec::new();
    file.take(max_bytes)
        .read_to_end(&mut buffer)
        .map_err(|error| {
            blocked(
                ErrorCode::Io,
                format!("read log {}: {error}", path.display()),
                "inspect the machine logs",
            )
        })?;
    Ok(String::from_utf8_lossy(&buffer).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 脚本化子进程替身：第 N 次轮询后报告退出。
    struct FakeChild {
        polls_left: usize,
        exit: Option<ExitInfo>,
    }

    impl ChildControl for FakeChild {
        fn poll_exit(&mut self) -> Result<Option<ExitInfo>> {
            if self.polls_left == 0 {
                return Ok(self.exit.clone());
            }
            self.polls_left -= 1;
            Ok(None)
        }
    }

    fn exit() -> ExitInfo {
        ExitInfo {
            code: Some(0),
            success: true,
            waited_ms: 0,
            terminated: false,
        }
    }

    /// 退出应被返回；等待不能在已退出后继续轮询。
    #[test]
    fn wait_returns_exit() {
        let mut child = FakeChild {
            polls_left: 2,
            exit: Some(exit()),
        };
        let outcome =
            wait_for_exit(&mut child, Duration::from_secs(1), &CancelToken::new()).expect("wait");
        assert!(matches!(outcome, WaitOutcome::Exited(_)));
    }

    /// 超时只报告超时；是否 kill 由调用方决定，等待函数不擅自终止。
    #[test]
    fn wait_reports_timeout_without_killing() {
        let mut child = FakeChild {
            polls_left: usize::MAX,
            exit: None,
        };
        let outcome = wait_for_exit(&mut child, Duration::from_millis(30), &CancelToken::new())
            .expect("wait");
        assert!(matches!(outcome, WaitOutcome::TimedOut));
    }

    /// 取消优先于超时，且不依赖子进程自行退出。
    #[test]
    fn cancellation_is_observed_before_timeout() {
        let mut child = FakeChild {
            polls_left: usize::MAX,
            exit: None,
        };
        let cancel = CancelToken::new();
        cancel.cancel();
        let outcome = wait_for_exit(&mut child, Duration::from_secs(5), &cancel).expect("wait");
        assert!(matches!(outcome, WaitOutcome::Cancelled));
    }

    /// 使用当前测试二进制自身的隐藏子模式起真实进程，覆盖 spawn/等待/超时/
    /// 按句柄终止/Drop；不启动任何真实引擎或系统命令。
    fn child_spec(mode: &str, stdout: StdioTarget, timeout: Duration) -> (CommandSpec, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "taovm-install-child-{}-{mode}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("child dir");
        let mut env = BTreeMap::new();
        if let Ok(value) = std::env::var("SystemRoot") {
            env.insert("SystemRoot".to_owned(), value);
        }
        let spec = CommandSpec {
            program: std::env::current_exe().expect("test exe"),
            args: vec![
                "--exact".to_owned(),
                format!("child_fixture::{mode}"),
                "--ignored".to_owned(),
                "--nocapture".to_owned(),
            ],
            cwd: dir.clone(),
            env,
            stdout,
            stderr: StdioTarget::File(dir.join("stderr.log")),
            timeout,
        };
        (spec, dir)
    }

    /// 真实子进程正常退出且 stdout 被有界捕获。
    #[test]
    fn real_child_echo_is_captured() {
        let (spec, dir) = child_spec("child_echo", StdioTarget::Pipe, Duration::from_secs(10));
        let result = run_to_completion(&spec, &InstallCancelToken::new()).expect("run child");
        assert!(!result.timed_out && !result.cancelled);
        assert_eq!(result.exit.as_ref().and_then(|exit| exit.code), Some(0));
        assert!(
            String::from_utf8_lossy(&result.stdout).contains("taovm-child-echo"),
            "stdout: {}",
            String::from_utf8_lossy(&result.stdout)
        );
        std::fs::remove_dir_all(dir).ok();
    }

    /// 真实子进程非零退出，stderr 追加日志保留现场。
    #[test]
    fn real_child_nonzero_exit_and_stderr_are_preserved() {
        let (spec, dir) = child_spec("child_exit7", StdioTarget::Null, Duration::from_secs(10));
        let result = run_to_completion(&spec, &InstallCancelToken::new()).expect("run child");
        assert_eq!(result.exit.as_ref().and_then(|exit| exit.code), Some(7));
        assert!(result.stderr_tail.contains("taovm-child-exit7"));
        let log = std::fs::read_to_string(dir.join("stderr.log")).expect("stderr log");
        assert!(log.contains("taovm-child-exit7"));
        std::fs::remove_dir_all(dir).ok();
    }

    /// 超时必须按句柄终止并返回 terminated 证据，不能超时后留下子进程。
    #[test]
    fn real_child_timeout_is_terminated() {
        let (spec, dir) = child_spec("child_sleep", StdioTarget::Null, Duration::from_millis(100));
        let result = run_to_completion(&spec, &InstallCancelToken::new()).expect("run child");
        assert!(result.timed_out);
        let exit = result.exit.expect("exit after timeout");
        assert!(exit.terminated);
        std::fs::remove_dir_all(dir).ok();
    }

    /// 取消在等待点生效，随后按句柄终止并回收。
    #[test]
    fn real_child_cancellation_is_terminated() {
        let (spec, dir) = child_spec("child_sleep", StdioTarget::Null, Duration::from_secs(10));
        let cancel = InstallCancelToken::new();
        cancel.cancel();
        let result = run_to_completion(&spec, &cancel).expect("run child");
        assert!(result.cancelled);
        assert!(result.exit.expect("exit after cancel").terminated);
        std::fs::remove_dir_all(dir).ok();
    }

    /// terminate 与 Drop 都必须按句柄回收；用 sysinfo 只读身份确认 PID 已不在。
    #[test]
    fn real_child_terminate_and_drop_reap_handle() {
        let (spec, dir) = child_spec("child_sleep", StdioTarget::Null, Duration::from_secs(10));
        let mut child = SupervisedChild::spawn(&spec).expect("spawn");
        let pid = child.pid();
        std::thread::sleep(Duration::from_millis(100));
        let identity = taovm_stambha::process::ProcessIdentity::capture(pid);
        assert!(identity.is_same_process_running(), "child should be alive");
        let exit = child.terminate().expect("terminate");
        assert!(exit.terminated);
        std::thread::sleep(Duration::from_millis(100));
        assert!(!identity.is_same_process_running(), "terminate must reap");

        let child = SupervisedChild::spawn(&spec).expect("spawn again");
        let pid = child.pid();
        std::thread::sleep(Duration::from_millis(100));
        let identity = taovm_stambha::process::ProcessIdentity::capture(pid);
        assert!(identity.is_same_process_running(), "child should be alive");
        drop(child);
        let started = std::time::Instant::now();
        while identity.is_same_process_running() && started.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!identity.is_same_process_running(), "Drop must reap");
        std::fs::remove_dir_all(dir).ok();
    }

    /// 外部命令仍不能设置 Reims 窗口或 Vulkan 覆盖项，路径值不得逃逸 recovery。
    #[test]
    fn command_spec_rejects_unlisted_env_and_escape() {
        let root = std::env::temp_dir().join(format!("taovm-install-env-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("root");
        let exe = root.join("tool.exe");
        std::fs::write(&exe, b"not executed").expect("exe");
        let command = ProcessCommand {
            program: exe.clone(),
            args: vec![],
            cwd: root.clone(),
            path_prepend: vec![],
            env: BTreeMap::from([("VK_ICD_FILENAMES".to_owned(), "x".to_owned())]),
            stdout_path: None,
            stderr_path: None,
            timeout_ms: 1000,
        };
        let error = CommandSpec::from_process_command(&command, &root).expect_err("env");
        assert_eq!(error.code(), ErrorCode::InvalidInput);

        let window_override = ProcessCommand {
            env: BTreeMap::from([(REIMS_VGPU_WINDOW.to_owned(), "0".to_owned())]),
            ..command.clone()
        };
        let error = CommandSpec::from_process_command(&window_override, &root)
            .expect_err("only internal QEMU setup sets the Reims window");
        assert_eq!(error.code(), ErrorCode::InvalidInput);

        let command = ProcessCommand {
            env: BTreeMap::from([("TEMP".to_owned(), "/outside".to_owned())]),
            ..command
        };
        let error = CommandSpec::from_process_command(&command, &root).expect_err("escape");
        assert_eq!(error.code(), ErrorCode::PathEscape);
        std::fs::remove_dir_all(&root).ok();
    }

    /// 只构造进程规格，验证固定无窗口值能通过最终执行校验且仅用于对应路径。
    #[test]
    fn hosted_qemu_spec_sets_the_fixed_reims_window_environment() {
        let root = std::env::temp_dir().join(format!("taovm-install-env-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("root");
        let exe = root.join("tool.exe");
        std::fs::write(&exe, b"not executed").expect("exe");
        for hosted_reims in [true, false] {
            let mut spec = CommandSpec::for_qemu(
                exe.clone(),
                vec!["-qmp".to_owned(), "stdio".to_owned()],
                root.clone(),
                &root,
                root.join("qemu.stderr"),
                hosted_reims,
            )
            .expect("validated QEMU spec");
            assert_eq!(
                spec.env.get(REIMS_VGPU_WINDOW).map(String::as_str),
                hosted_reims.then_some("0")
            );
            spec.env
                .insert(REIMS_VGPU_WINDOW.to_owned(), "1".to_owned());
            assert_eq!(
                spec.validate().expect_err("window override").code(),
                ErrorCode::InvalidInput
            );
        }
        std::fs::remove_dir_all(root).expect("cleanup");
    }

    /// 参数中的换行必须被拒绝，防止通过 argv 注入第二行脚本/命令。
    #[test]
    fn args_reject_line_breaks() {
        let spec = CommandSpec {
            program: std::env::current_exe().expect("exe"),
            args: vec!["a\nb".to_owned()],
            cwd: std::env::temp_dir(),
            env: BTreeMap::new(),
            stdout: StdioTarget::Null,
            stderr: StdioTarget::Null,
            timeout: Duration::from_secs(1),
        };
        let error = spec.validate().expect_err("newline");
        assert_eq!(error.code(), ErrorCode::InvalidInput);
    }
}
