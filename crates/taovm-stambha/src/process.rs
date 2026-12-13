// @author kongweiguang
//! 后端进程的启动、身份、日志、超时、取消与按句柄清理。
//!
//! 为什么这样设计（安全约束）：
//! - **只用子进程句柄操作**：终止/等待/回收都走 `std::process::Child`。Windows 上 `Child`
//!   持有一个进程句柄，句柄打开期间系统不会复用该 pid，因此不存在"pid 被复用后杀错进程"
//!   的窗口；本模块也从不提供"按 pid 操作"的接口。
//! - **身份由安全库读取**：pid + 启动时间 + 映像路径来自 `sysinfo`，用于报告与核对
//!   "这个 pid 现在还是不是当初那个进程"；即使核对为否，也不会据此向 pid 发任何操作。
//! - **不依赖后台全局 Ctrl-C**：取消通过 `CancelToken` 由调用方驱动（工作台/测试用
//!   `--cancel-after-ms`）。没有进程级信号处理器，也就没有"handler 抢在清理之前退出"的问题。
//! - **零 unsafe**：本 crate `#![forbid(unsafe_code)]`，所有平台差异由标准库与 sysinfo 承担。
//!
//! `Drop` 是最后一道清理保证：无论正常退出、超时、取消还是 panic 展开，只要句柄还在
//! 本结构里，就一定会 kill + wait。

use crate::error::{Error, Result};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// 等待子进程退出的轮询间隔。10 ms 对内 1 秒级的启停足够细，又不会空转耗 CPU。
const EXIT_POLL: Duration = Duration::from_millis(10);
/// 强制终止后等待句柄回收的上限。超时说明进程不受控，必须报错而不是假装清理成功。
const KILL_WAIT: Duration = Duration::from_secs(10);
/// 读取 stderr 尾部用于诊断的最大字节数。
pub const LOG_TAIL_BYTES: u64 = 4096;

/// 引擎启动描述。构造期即做校验，避免"参数拼错但看起来跑起来了"。
#[derive(Debug, Clone)]
pub struct EngineSpec {
    /// 必须是绝对路径且指向存在的普通文件。
    pub program: PathBuf,
    /// 独立参数；不经过 shell，不含任何从用户输入直接拼接的字符串。
    pub args: Vec<String>,
    /// 工作目录必须是绝对路径，且由调用方保证是本组件的隔离目录。
    pub work_dir: PathBuf,
    /// 传给子进程的环境变量白名单（其余全部清空）。
    pub env: Vec<(String, String)>,
}

impl EngineSpec {
    /// 构造并校验启动描述。只接受绝对路径：相对路径会随工作目录变化而指向不同程序，
    /// 这正是"固定绝对路径"要排除的情形。
    pub fn new(
        program: impl Into<PathBuf>,
        args: Vec<String>,
        work_dir: impl Into<PathBuf>,
    ) -> Result<Self> {
        let program = program.into();
        if !program.is_absolute() {
            return Err(Error::plan(format!(
                "engine path must be absolute, got {}",
                program.display()
            )));
        }
        let meta = std::fs::metadata(&program).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                Error::MissingFile {
                    path: program.display().to_string(),
                }
            } else {
                Error::io(format!("stat {}", program.display()), &err)
            }
        })?;
        if !meta.is_file() || crate::fsutil::is_reparse_point(&meta) {
            return Err(Error::plan(format!(
                "engine path must be a regular file, got {}",
                program.display()
            )));
        }
        let work_dir = work_dir.into();
        if !work_dir.is_absolute() {
            return Err(Error::plan(format!(
                "engine work dir must be absolute, got {}",
                work_dir.display()
            )));
        }
        crate::fsutil::create_dir_all(&work_dir)?;
        Ok(EngineSpec {
            program,
            args,
            work_dir,
            env: Vec::new(),
        })
    }

    /// 追加环境变量白名单项。同名键覆盖前值，避免 PATH 出现两份。
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        let value = value.into();
        self.env
            .retain(|(existing, _)| !existing.eq_ignore_ascii_case(&key));
        self.env.push((key, value));
        self
    }

    /// 用于日志与报告的字符串形式。只用于展示，实际启动永远走参数向量。
    pub fn command_line(&self) -> String {
        let mut out = format!("\"{}\"", self.program.display());
        for arg in &self.args {
            out.push(' ');
            out.push_str(arg);
        }
        out
    }
}

/// 进程身份：pid + 启动时间 + 映像路径。
///
/// 注意：这是**报告与核对**用的身份，不是操作目标。终止/等待一律通过 `Child` 句柄完成。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    /// 进程启动时间（sysinfo 口径：系统启动以来的秒数）。同 pid 不同启动时间即 pid 复用。
    pub start_time: Option<u64>,
    pub image_path: Option<String>,
}

/// 进程身份读取结果。`NotRunning` 与 `Unavailable` 必须分开：前者可以安全地
/// 写回“进程已退出”，后者只说明本机拿不到证据，不能据此假装成功或重复启动。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessProbe {
    Running(ProcessIdentity),
    NotRunning,
    Unavailable { reason: String },
}

/// 按映像路径扫描的结果。只在用户显式要求对账时调用；不按 PID 做任何操作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageProcessScan {
    Processes(Vec<ImageProcessCandidate>),
    Unavailable { reason: String },
}

/// 一个可能属于同路径 QEMU 的进程。`same_image` 为 true 表示映像路径精确等于
/// 受信 QEMU；为 false 表示只按进程名命中（例如映像不可读或同名但路径不同），
/// 调用方**不得**静默跳过，必须要求归属证据或 fail closed。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageProcessCandidate {
    pub identity: ProcessIdentity,
    pub same_image: bool,
}

impl ProcessIdentity {
    /// 读取身份。进程已退出或权限不足时字段为 `None`，而不是报错：
    /// 身份读不到不该阻止清理（清理走句柄）。
    pub fn capture(pid: u32) -> Self {
        let (start_time, image_path) = read_identity(pid);
        ProcessIdentity {
            pid,
            start_time,
            image_path,
        }
    }

    /// 判断“这个 pid 现在还是不是当初那个进程”。只用于核对与报告；
    /// 返回 `false` 时调用方**不得**改为按 pid 发操作。
    pub fn is_same_process_running(&self) -> bool {
        match (self.start_time, read_identity(self.pid).0) {
            // 两次都读到启动时间：必须完全一致。
            (Some(expected), Some(actual)) => expected == actual,
            // 读不到启动时间时无法证明同一进程，保守返回 false（不声称仍在运行）。
            _ => false,
        }
    }

    pub fn describe(&self) -> String {
        format!(
            "pid={} start_time={} image={}",
            self.pid,
            self.start_time
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".to_owned()),
            self.image_path.as_deref().unwrap_or("unknown")
        )
    }
}

/// 读取一个 PID 的当前事实，并区分“没有这个进程”和“系统不允许读取”。
///
/// `sysinfo` 初始化失败或进程表不可用时返回 `Unavailable`；进程确实不在时返回
/// `NotRunning`。调用方只能在 `NotRunning` 时把持久化的 Running 写回 Exited。
pub fn probe_process(pid: u32) -> ProcessProbe {
    let Ok(mut system) = System::new() else {
        return ProcessProbe::Unavailable {
            reason: "系统进程表不可用".to_owned(),
        };
    };
    let pid_value = Pid::from_u32(pid);
    let kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid_value]), true, kind);
    match system.process(pid_value) {
        Some(process) => ProcessProbe::Running(ProcessIdentity {
            pid,
            start_time: Some(process.start_time()),
            image_path: process.exe().map(|path| path.display().to_string()),
        }),
        None => ProcessProbe::NotRunning,
    }
}

/// 扫描当前进程表中映像路径等于给定 QEMU、或进程名等于该 QEMU 文件名的进程。
/// 只读，不发送任何信号。返回候选而不是 PID 列表：调用方必须用“PID + 启动时间 +
/// 已知运行时”证明候选属于其他机器，否则 fail closed。绝不读取命令行。
pub fn processes_with_image(image: &Path) -> ImageProcessScan {
    let Ok(system) = System::new_all() else {
        return ImageProcessScan::Unavailable {
            reason: "系统进程表不可用".to_owned(),
        };
    };
    let image_name = image
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned);
    let image_stem = image
        .file_stem()
        .and_then(|name| name.to_str())
        .map(str::to_owned);
    let mut candidates = Vec::new();
    for (pid, process) in system.processes() {
        let exe = process.exe();
        let same_image = exe.is_some_and(|path| process_paths_match(path, image));
        let name_matches = {
            let actual = process.name().to_string_lossy();
            let matches = |expected: Option<&str>| {
                expected.is_some_and(|expected| {
                    #[cfg(windows)]
                    {
                        actual.eq_ignore_ascii_case(expected)
                    }
                    #[cfg(not(windows))]
                    {
                        actual == expected
                    }
                })
            };
            matches(image_name.as_deref()) || matches(image_stem.as_deref())
        };
        if same_image || name_matches {
            candidates.push(ImageProcessCandidate {
                identity: ProcessIdentity {
                    pid: pid.as_u32(),
                    start_time: Some(process.start_time()),
                    image_path: exe.map(|path| path.display().to_string()),
                },
                same_image,
            });
        }
    }
    candidates.sort_by_key(|candidate| candidate.identity.pid);
    ImageProcessScan::Processes(candidates)
}

/// 比较进程映像与受信 QEMU 路径。Windows 大小写不敏感；无法规范化的路径按
/// 原始字符串保守比较，不做“前缀相同”之类会误认的判断。
fn process_paths_match(left: &Path, right: &Path) -> bool {
    let left = std::fs::canonicalize(left).unwrap_or_else(|_| left.to_path_buf());
    let right = std::fs::canonicalize(right).unwrap_or_else(|_| right.to_path_buf());
    #[cfg(windows)]
    {
        left.to_string_lossy()
            .eq_ignore_ascii_case(&right.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

/// 用 sysinfo 读取 (启动时间, 映像路径)。只刷新目标 pid，不遍历全表。
fn read_identity(pid: u32) -> (Option<u64>, Option<String>) {
    let pid = Pid::from_u32(pid);
    // `System::new()` 在 0.40 返回 Result（内部平台初始化可能失败）；取不到就如实返回空身份。
    let Ok(mut system) = System::new() else {
        return (None, None);
    };
    // 只请求 exe 字段：身份核对需要映像路径，其余 CPU/内存/磁盘用量与这里无关。
    let kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, kind);
    match system.process(pid) {
        Some(process) => (
            Some(process.start_time()),
            process.exe().map(|path| path.display().to_string()),
        ),
        None => (None, None),
    }
}

/// 退出结果。`terminated` 表示是本组件主动终止的（取消/超时/清理）。
#[derive(Debug, Clone)]
pub struct ExitInfo {
    pub code: Option<i32>,
    pub success: bool,
    pub waited_ms: u128,
    pub terminated: bool,
}

impl ExitInfo {
    fn from_status(status: ExitStatus, waited: Duration, terminated: bool) -> Self {
        ExitInfo {
            code: status.code(),
            success: status.success(),
            waited_ms: waited.as_millis(),
            terminated,
        }
    }
}

/// 正在运行（或已退出）的后端进程。所有清理路径都收敛到 `Drop`。
pub struct EngineProcess {
    child: Option<Child>,
    spec: EngineSpec,
    identity: ProcessIdentity,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr_log: PathBuf,
    stderr_thread: Option<std::thread::JoinHandle<()>>,
    exit: Option<ExitInfo>,
    spawn_ms: u128,
    notes: Vec<String>,
}

impl EngineProcess {
    /// 启动子进程。设计要点：
    /// - `env_clear()` 后只放回白名单：避免继承用户的 Vulkan/QMP/TEMP 覆盖项，
    ///   否则"独立参数"会被环境变量悄悄改写；
    /// - stdin/stdout 走管道给 QMP，stderr 落到工作目录日志，既保留证据又不阻塞管道；
    /// - Windows 上加 CREATE_NO_WINDOW（标准库的安全 API），避免弹出控制台窗口。
    pub fn spawn(spec: EngineSpec) -> Result<Self> {
        crate::fsutil::create_dir_all(&spec.work_dir)?;
        let stderr_log = spec.work_dir.join("engine.stderr.log");
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&stderr_log)
            .map_err(|err| Error::io(format!("open {}", stderr_log.display()), &err))?;

        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .current_dir(&spec.work_dir)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW = 0x0800_0000：子进程无控制台，管道仍可用。
            command.creation_flags(0x0800_0000);
        }

        let started = Instant::now();
        let mut child = command.spawn().map_err(|err| {
            Error::process(format!("spawn {}", spec.program.display()), err.to_string())
        })?;
        let spawn_ms = started.elapsed().as_millis();
        let identity = ProcessIdentity::capture(child.id());
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        // stderr 由独立线程搬运到日志文件：主线程只做 QMP，不会被慢日志拖住。
        let stderr_thread = stderr.map(|mut stderr| {
            let mut log_file = log_file;
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match stderr.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let _ = log_file.write_all(&buf[..n]);
                            let _ = log_file.flush();
                        }
                        Err(_) => break,
                    }
                }
            })
        });

        Ok(EngineProcess {
            child: Some(child),
            spec,
            identity,
            stdin,
            stdout,
            stderr_log,
            stderr_thread,
            exit: None,
            spawn_ms,
            notes: Vec::new(),
        })
    }

    pub fn identity(&self) -> &ProcessIdentity {
        &self.identity
    }

    pub fn spec(&self) -> &EngineSpec {
        &self.spec
    }

    pub fn spawn_ms(&self) -> u128 {
        self.spawn_ms
    }

    pub fn log_path(&self) -> &Path {
        &self.stderr_log
    }

    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// 交出 stdout 供 QMP 读取。只允许取一次：两个读取者会互相偷帧。
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    /// 交出 stdin 供 QMP 写入。与 stdout 同理只允许取一次。
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    pub fn pid(&self) -> u32 {
        self.identity.pid
    }

    /// 非阻塞查询退出状态；一旦拿到就缓存，避免多次 wait 产生不一致结果。
    pub fn try_wait(&mut self) -> Result<Option<ExitInfo>> {
        if let Some(exit) = &self.exit {
            return Ok(Some(exit.clone()));
        }
        let Some(child) = self.child.as_mut() else {
            return Ok(self.exit.clone());
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                let info = ExitInfo::from_status(status, Duration::ZERO, false);
                self.exit = Some(info.clone());
                Ok(Some(info))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(Error::process("try_wait", err.to_string())),
        }
    }

    /// 有界等待退出。超时返回 `Ok(None)`，由调用方决定是取消还是报错。
    pub fn wait_exit(&mut self, timeout: Duration) -> Result<Option<ExitInfo>> {
        let started = Instant::now();
        loop {
            if let Some(mut exit) = self.try_wait()? {
                exit.waited_ms = started.elapsed().as_millis();
                return Ok(Some(exit));
            }
            if started.elapsed() >= timeout {
                return Ok(None);
            }
            std::thread::sleep(EXIT_POLL);
        }
    }

    /// 按句柄终止并回收。
    ///
    /// 设计取舍：先确认是否已自行退出（避免把崩溃写成"被我们终止"），再 `kill` + `wait`；
    /// 若 10 秒内仍未回收，返回错误而不是报告"已清理"。
    pub fn terminate(&mut self) -> Result<ExitInfo> {
        if let Some(exit) = &self.exit {
            return Ok(exit.clone());
        }
        if let Some(exit) = self.try_wait()? {
            self.notes
                .push("process had already exited before terminate()".to_owned());
            return Ok(exit);
        }
        let started = Instant::now();
        if let Some(child) = self.child.as_mut() {
            // 子进程可能刚好自己退出，kill 的失败不应掩盖已退出的事实。
            match child.kill() {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
                    self.notes.push(format!("kill skipped: {err}"));
                }
                Err(err) => {
                    self.notes.push(format!("kill reported: {err}"));
                }
            }
        }
        let Some(status) = self.wait_status(KILL_WAIT)? else {
            return Err(Error::process(
                format!("terminate pid {}", self.pid()),
                format!("process did not exit within {KILL_WAIT:?}"),
            ));
        };
        let info = ExitInfo::from_status(status, started.elapsed(), true);
        self.exit = Some(info.clone());
        Ok(info)
    }

    fn wait_status(&mut self, timeout: Duration) -> Result<Option<ExitStatus>> {
        let started = Instant::now();
        loop {
            let Some(child) = self.child.as_mut() else {
                return Ok(None);
            };
            match child.try_wait() {
                Ok(Some(status)) => return Ok(Some(status)),
                Ok(None) => {}
                Err(err) => return Err(Error::process("wait", err.to_string())),
            }
            if started.elapsed() >= timeout {
                return Ok(None);
            }
            std::thread::sleep(EXIT_POLL);
        }
    }

    /// 读取 stderr 日志尾部（有界），用于把失败原因带回报告。
    pub fn read_log_tail(&self) -> String {
        read_tail(&self.stderr_log, LOG_TAIL_BYTES).unwrap_or_default()
    }

    /// 等待 stderr 搬运线程结束。只应在子进程已退出（或已 terminate）后调用：
    /// 管道 EOF 才会让该线程返回。
    pub fn join_log(&mut self) {
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EngineProcess {
    /// 兜底清理。为什么必须写在 Drop：探测流程有 6 条早退路径（解析失败、握手超时、
    /// 命令超时、取消、退出非零、panic），把清理散在各处必然漏一条。
    fn drop(&mut self) {
        // 先关写端，避免对端永远等不到 EOF。
        self.stdin = None;
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let started = Instant::now();
            while started.elapsed() < KILL_WAIT {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => std::thread::sleep(EXIT_POLL),
                    Err(_) => break,
                }
            }
        }
        if let Some(handle) = self.stderr_thread.take() {
            // stderr 线程读端会随子进程退出而 EOF；join 保证日志写完再离开。
            let _ = handle.join();
        }
        self.stdout = None;
    }
}

fn read_tail(path: &Path, max_bytes: u64) -> Result<String> {
    let mut file = std::fs::File::open(path)
        .map_err(|err| Error::io(format!("open {}", path.display()), &err))?;
    let len = file
        .metadata()
        .map_err(|err| Error::io(format!("stat {}", path.display()), &err))?
        .len();
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start))
        .map_err(|err| Error::io(format!("seek {}", path.display()), &err))?;
    let mut buf = Vec::new();
    file.take(max_bytes)
        .read_to_end(&mut buf)
        .map_err(|err| Error::io(format!("read {}", path.display()), &err))?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

/// 引擎环境白名单。为什么只给这几项：
/// QEMU 需要 SYSTEMROOT 定位系统 DLL，需要 PATH 找到同目录的运行库，需要可写的
/// TEMP；其它变量（尤其 VK_*/QEMU_*）会改变后端行为，绝不能被父进程继承。
pub fn isolated_env(engine_dir: &Path, work_dir: &Path) -> Vec<(String, String)> {
    let mut env = Vec::new();
    for key in [
        "SystemRoot",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "NUMBER_OF_PROCESSORS",
    ] {
        if let Ok(value) = std::env::var(key) {
            env.push((key.to_owned(), value));
        }
    }
    env.push(("PATH".to_owned(), engine_dir.display().to_string()));
    let temp = work_dir.join("temp");
    let temp_value = temp.display().to_string();
    env.push(("TEMP".to_owned(), temp_value.clone()));
    env.push(("TMP".to_owned(), temp_value.clone()));
    env.push(("TMPDIR".to_owned(), temp_value));
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 相对路径必须被拒绝：它会随工作目录变化指向不同程序，"固定绝对路径"失效。
    #[test]
    fn rejects_relative_engine_path() {
        let err = EngineSpec::new("qemu.exe", vec![], std::env::temp_dir()).expect_err("relative");
        assert_eq!(err.code(), "plan");
    }

    /// 身份读取必须给出启动时间与映像路径（安全库口径），并据此区分进程生命周期。
    ///
    /// 正向断言用本进程（一定存活），反向断言用已退出的子进程：
    /// 前者证明 sysinfo 接线可用，后者证明不会把复用 pid 当成"当初那个进程"。
    #[test]
    fn identity_tracks_process_lifecycle_without_unsafe() {
        let me = ProcessIdentity::capture(std::process::id());
        assert!(
            me.start_time.is_some(),
            "sysinfo must report a start time for the running test process: {me:?}"
        );
        assert!(
            me.image_path
                .as_deref()
                .is_some_and(|path| path.to_ascii_lowercase().contains("taovm")),
            "image path should point at the test binary, got {:?}",
            me.image_path
        );
        assert!(me.is_same_process_running());

        let mut child = Command::new(std::env::current_exe().expect("exe"))
            .arg("--list")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let identity = ProcessIdentity::capture(child.id());
        let _ = child.wait();
        let started = Instant::now();
        while identity.is_same_process_running() && started.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(EXIT_POLL);
        }
        assert!(!identity.is_same_process_running());
    }

    /// 进程已退出必须返回 `NotRunning`，而不是让调用方误判为“身份未知”并永久
    /// 阻断；读取当前测试进程则必须返回 Running 且带启动时间。
    #[test]
    fn probe_distinguishes_running_from_not_running() {
        match probe_process(std::process::id()) {
            ProcessProbe::Running(identity) => assert!(identity.start_time.is_some()),
            other => panic!("current process should be Running, got {other:?}"),
        }

        let mut child = Command::new(std::env::current_exe().expect("exe"))
            .arg("--list")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let pid = child.id();
        let _ = child.wait();
        let started = Instant::now();
        loop {
            match probe_process(pid) {
                ProcessProbe::NotRunning => break,
                ProcessProbe::Running(_) if started.elapsed() < Duration::from_secs(5) => {
                    std::thread::sleep(EXIT_POLL);
                }
                other => panic!("exited child should be NotRunning, got {other:?}"),
            }
        }
    }

    /// 映像路径比较必须精确到同一路径，不能把同目录不同程序或前缀相同当成同一个。
    #[test]
    fn process_image_comparison_is_exact() {
        let exe = std::env::current_exe().expect("exe");
        assert!(process_paths_match(&exe, &exe));
        let sibling = exe.with_file_name("another-taovm-test.exe");
        assert!(!process_paths_match(&exe, &sibling));
    }
}
