// @author kongweiguang
//! 来宾侧真实执行器：结构化 argv、不经过 shell、不继承完整环境。
//!
//! 这个文件是整个仓库里唯一会真正派生进程的地方。它只在来宾工具里编译与
//! 运行，宿主适配器与协议层都没有引用它。
//!
//! 为什么用读取线程而不是非阻塞管道：`std::process` 只给我们阻塞的
//! `ChildStdout`/`ChildStderr`，把管道的读写模式改成非阻塞需要平台特例与
//! 不安全代码；而轮询驱动的上层要求 `read` 立即返回。两个读取线程把字节搬进
//! 一个有界通道，`read` 只做 `try_recv`，因此一个慢/沉默的命令不会卡住整条
//! 会话。线程随管道关闭自行结束。
//!
//! 约束与取舍：
//! - 子进程环境是「基线变量 + 请求点名的来宾变量」，不是完整继承。这样 AI
//!   请求的命令不会顺手看到用户环境里的云凭据（它仍可能读文件，这不是安全
//!   边界，只是减少意外泄露）。
//! - 程序由策略与执行器双重校验；这里不解析 shell 语法，也不做重定向。
//! - 测试构建内硬拒绝派生进程：`cargo test` 不能误触宿主上的真实程序。
//! - **未在真实来宾（macOS/Windows/Linux 客体）验收**：本轮只在回环里用
//!   脚本化执行器验证了协议与状态机。

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender};
use std::thread::JoinHandle;

use taovm_guest_exec::request::OutputStream;
use taovm_guest_exec::{ExecMode, ExecPlan, GuestProcess, ProcessRunner, RunnerError};

/// 每个读取线程单次搬运的字节数。
///
/// 取 4 KiB：小于策略的单块上限（16 KiB），因此一块永远能放进一个输出事件；
/// 又足够大，长输出不会因为分块过碎而把帧数放大。
const READ_CHUNK: usize = 4 * 1024;

/// 透传给子进程的非敏感基线变量。
///
/// 它们是「程序能正常跑起来」的最小集合（可执行查找、临时目录、区域设置、
/// 平台系统目录）。名字都是大写比较，Windows 上大小写不敏感。
const BASELINE_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
];

/// Linux 上允许解析系统可执行文件的固定受信目录。
///
/// 不读取 PATH、不信任当前目录或可写下载目录：同一 basename 只会在这些目录中
/// 解析，且显式绝对路径也只能落在这些目录内，避免白名单被同名可执行文件绕过。
const LINUX_TRUSTED_PROGRAM_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// macOS 使用与 Linux 相同的固定系统目录集合；`/usr/local/bin` 等可写目录不在内。
const MACOS_TRUSTED_PROGRAM_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// 子进程的固定 PATH；即使诊断程序自身需要查找辅助程序，也不会看到可写目录。
const LINUX_TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// macOS 子进程也只看固定系统目录，不使用登录 shell 或 Homebrew 注入的 PATH。
const MACOS_TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// 执行器解析程序时采用的平台规则；抽成枚举是为了在 Windows 上也能独立验证
/// macOS 的固定目录/路径规则，而不必真的在 macOS 上派生进程。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProgramPlatform {
    Linux,
    MacOs,
    Windows,
}

impl ProgramPlatform {
    /// 当前编译目标的平台规则。
    fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }

    /// 该平台唯一允许解析可执行文件的固定目录。
    ///
    /// Windows 只从 OS 安装根的 `System32`/`SysWOW64` 解析：这两个目录由
    /// 操作系统安装决定且普通用户不可写，不读取 PATH、当前目录或可写下载目录。
    /// macOS 与 Linux 共用 `/usr/bin`、`/bin`、`/usr/sbin`、`/sbin`。
    fn trusted_dirs(self) -> Vec<PathBuf> {
        match self {
            Self::Linux => LINUX_TRUSTED_PROGRAM_DIRS
                .iter()
                .map(PathBuf::from)
                .collect(),
            Self::MacOs => MACOS_TRUSTED_PROGRAM_DIRS
                .iter()
                .map(PathBuf::from)
                .collect(),
            Self::Windows => windows_trusted_program_dirs(),
        }
    }

    /// 子进程的固定 PATH；不让子进程再从可写目录查找辅助程序。
    fn trusted_path(self, dirs: &[PathBuf]) -> OsString {
        match self {
            Self::Linux => OsString::from(LINUX_TRUSTED_PATH),
            Self::MacOs => OsString::from(MACOS_TRUSTED_PATH),
            Self::Windows => std::env::join_paths(dirs.iter()).unwrap_or_default(),
        }
    }
}

/// 计算 Windows 的固定受信系统目录。
///
/// 只接受绝对的 OS 安装根（`SystemRoot`，缺失时退回 `WINDIR`），再拼出
/// `System32` 与 `SysWOW64`；环境变量给出相对路径或缺失时返回空列表，让执行器
/// 失败关闭。绝不把 PATH 或当前目录并入候选集。
fn windows_trusted_program_dirs() -> Vec<PathBuf> {
    let Some(root) = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    else {
        return Vec::new();
    };
    let system32 = root.join("System32");
    let syswow64 = root.join("SysWOW64");
    if system32 == syswow64 {
        vec![system32]
    } else {
        vec![system32, syswow64]
    }
}

/// 真实执行器。
#[derive(Debug, Default)]
pub struct SystemRunner;

impl SystemRunner {
    /// 新建执行器；无状态，可复用。
    pub fn new() -> Self {
        Self
    }
}

impl ProcessRunner for SystemRunner {
    /// 派生一个来宾进程。
    ///
    /// 只调用 `Command::new(program).args(args)`：没有任何 shell、没有字符串
    /// 拼接、没有管道操作符，因此参数里的 `;`、`|`、`$()` 都只是普通字节。
    fn start(&mut self, plan: &ExecPlan) -> Result<Box<dyn GuestProcess>, RunnerError> {
        if cfg!(test) {
            // 测试构建里绝不派生：验收用脚本化执行器，这里只保护误用。
            return Err(RunnerError::Failed {
                reason: "system runner is disabled in test builds",
            });
        }
        let platform = ProgramPlatform::current();
        validate_macos_remote_login_invocation(platform, plan)?;
        let trusted_dirs = platform.trusted_dirs();
        let program = resolve_trusted_program(&plan.program, &trusted_dirs)?;
        let mut command = Command::new(program);
        command.args(&plan.args);
        if let Some(cwd) = &plan.cwd {
            command.current_dir(cwd);
        }
        command.env_clear();
        for name in BASELINE_ENV {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        // 请求点名的变量只在来宾环境里存在时透传；值从不上线，也不落配置。
        for name in &plan.env {
            if !BASELINE_ENV.contains(&name.as_str())
                && let Some(value) = std::env::var_os(name)
            {
                command.env(name, value);
            }
        }
        // 所有平台都把子进程 PATH 固定为受信系统目录，防止子进程从可写目录查找
        // 同名辅助程序；Windows 同时仍以解析出的完整规范路径派生。
        command.env("PATH", platform.trusted_path(&trusted_dirs));
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|_| RunnerError::Failed {
            reason: "spawn failed",
        })?;
        let (tx, rx) = std::sync::mpsc::channel();
        let mut readers = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            readers.push(spawn_reader(stdout, OutputStream::Stdout, tx.clone()));
        }
        if let Some(stderr) = child.stderr.take() {
            readers.push(spawn_reader(stderr, OutputStream::Stderr, tx));
        }
        Ok(Box::new(SystemProcess {
            stdin: match child.stdin.take() {
                Some(pipe) => NonBlockingStdin::spawn(pipe),
                None => NonBlockingStdin::closed(),
            },
            child,
            drain: OutputDrain {
                chunks: rx,
                leftover: VecDeque::new(),
            },
            readers,
            exit: None,
        }))
    }
}

/// macOS 的三个系统工具只用于封闭的远程登录操作，不能因为写入程序允许列表
/// 就允许配对宿主拼接任意网络目标、launchctl 子命令或 systemsetup 参数。
/// 单次模式与空环境/工作目录也防止借同一程序获得交互输入或额外上下文。
fn validate_macos_remote_login_invocation(
    platform: ProgramPlatform,
    plan: &ExecPlan,
) -> Result<(), RunnerError> {
    if platform != ProgramPlatform::MacOs {
        return Ok(());
    }
    let name = plan.program.rsplit(['/', '\\']).next().unwrap_or("");
    let allowed: &[&[&str]] = match name {
        "nc" => &[&["-v", "-w", "1", "127.0.0.1", "22"]],
        "systemsetup" => &[
            &["-getremotelogin"],
            &["-setremotelogin", "on"],
            &["-f", "-setremotelogin", "off"],
        ],
        "launchctl" => &[
            &[
                "bootstrap",
                "system",
                "/System/Library/LaunchDaemons/ssh.plist",
            ],
            &[
                "bootout",
                "system",
                "/System/Library/LaunchDaemons/ssh.plist",
            ],
        ],
        _ => return Ok(()),
    };
    if plan.mode != ExecMode::OneShot
        || plan.cwd.is_some()
        || !plan.env.is_empty()
        || !allowed.iter().any(|args| {
            plan.args
                .iter()
                .map(String::as_str)
                .eq(args.iter().copied())
        })
    {
        return Err(RunnerError::NotAllowed {
            reason: "macOS remote login invocation is restricted",
        });
    }
    Ok(())
}

/// 解析受信系统可执行文件：裸名只查 `trusted_dirs`，绝对路径必须位于其中。
///
/// 这是所有平台共用的可独立测试解析器（Linux/macOS/Windows 只改变固定目录与
/// 扩展名规则），约束如下：
/// - 不读取 PATH、当前目录或请求自带的工作目录；裸名只在固定受信目录查找。
/// - 绝对路径必须 canonicalize 到受信目录的直接子文件，最终路径以规范化完整
///   文件路径返回，杜绝“同名绝对路径”指向用户可写文件。
/// - Windows 只接受 `.exe`（裸名自动补 `.exe`），拒绝脚本/启动器扩展名、续流
///   冒号、尾部点号以及指向重解析点的目录/文件；macOS 与 Windows 都拒绝最终
///   目标是符号链接/重解析点，避免目录内链接把程序改指向别处。
/// - 拒绝相对路径、父段、目录、非普通文件、canonical basename 与请求不一致的
///   别名；Unix 还要求可执行位。
fn resolve_trusted_program(
    program: &str,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, RunnerError> {
    resolve_trusted_program_for(ProgramPlatform::current(), program, trusted_dirs)
}

/// 以显式平台规则解析受信程序；独立测试可传入合成受信目录与平台枚举。
///
/// 目录与文件判定都基于真实文件系统并返回 canonical 路径；任何一步不满足
/// 约束都统一返回稳定的“非受信系统可执行程序”失败，`SystemRunner` 绝不回退到
/// `Command::new(plan.program)` 的 PATH/当前目录解析。
pub(crate) fn resolve_trusted_program_for(
    platform: ProgramPlatform,
    program: &str,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, RunnerError> {
    let failed = || RunnerError::Failed {
        reason: "program is not a trusted system executable",
    };
    if program.is_empty() || program.contains('\0') || program.trim() != program {
        return Err(failed());
    }
    // 非 Windows 上反斜杠是合法文件名字符但会与策略层跨平台 basename 规则混淆；
    // Windows 测试宿主上运行 macOS 逻辑测试时保留宿主路径分隔符。
    if !cfg!(windows) && program.contains('\\') {
        return Err(failed());
    }
    if program.ends_with('/') || program.ends_with('\\') {
        return Err(failed());
    }
    if program.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(failed());
    }
    let requested_name = program_basename(program).ok_or_else(failed)?;
    if taovm_guest_exec::policy::has_blocked_program_extension(program) {
        return Err(failed());
    }

    // Windows 只允许无后缀（自动补 `.exe`）或 `.exe`，并拒绝尾点/冒号造成的
    // Win32 名字折叠或 NTFS 备用数据流；其他平台保留原名字进行精确比较。
    let mut expected_name = requested_name.to_owned();
    if platform == ProgramPlatform::Windows {
        if requested_name.ends_with('.')
            || requested_name.ends_with(' ')
            || requested_name.contains(':')
        {
            return Err(failed());
        }
        if let Some(dot) = requested_name.rfind('.') {
            let stem = &requested_name[..dot];
            let extension = &requested_name[dot + 1..];
            if stem.is_empty() || !extension.eq_ignore_ascii_case("exe") {
                return Err(failed());
            }
        } else {
            expected_name.push_str(".exe");
        }
    }
    if program.starts_with("//") || program.starts_with("\\\\") {
        // UNC 路径可能触发网络解析，而且固定受信目录都是本地系统目录；直接拒绝。
        if platform == ProgramPlatform::Windows {
            return Err(failed());
        }
    }

    let mut canonical_dirs: Vec<PathBuf> = Vec::new();
    for dir in trusted_dirs {
        if platform == ProgramPlatform::Windows
            && (path_has_link_or_reparse_component(platform, dir)
                || std::fs::symlink_metadata(dir)
                    .is_ok_and(|metadata| is_link_or_reparse(&metadata)))
        {
            continue;
        }
        if let Ok(canonical) = std::fs::canonicalize(dir)
            && let Ok(metadata) = std::fs::metadata(&canonical)
            && metadata.is_dir()
            && !(platform == ProgramPlatform::Windows && is_link_or_reparse(&metadata))
            && !canonical_dirs
                .iter()
                .any(|existing| paths_equal(platform, existing, &canonical))
        {
            canonical_dirs.push(canonical);
        }
    }
    if canonical_dirs.is_empty() {
        return Err(failed());
    }

    let is_trusted_file = |candidate: &Path| -> Option<PathBuf> {
        // Linux 保持既有的符号链接语义（canonical 后再核对父目录/basename）；
        // Windows 与 macOS 先看最终组件自身，符号链接/重解析点直接拒绝，避免
        // 目录内链接或 junction 把同名程序重定向到别处。
        if platform != ProgramPlatform::Linux {
            if platform == ProgramPlatform::Windows
                && path_has_link_or_reparse_component(platform, candidate)
            {
                return None;
            }
            let metadata = std::fs::symlink_metadata(candidate).ok()?;
            if is_link_or_reparse(&metadata) {
                return None;
            }
            if platform == ProgramPlatform::Windows && !metadata.is_file() {
                return None;
            }
        }
        let canonical = std::fs::canonicalize(candidate).ok()?;
        let metadata = std::fs::metadata(&canonical).ok()?;
        if !metadata.is_file() {
            return None;
        }
        if platform != ProgramPlatform::Linux && is_link_or_reparse(&metadata) {
            return None;
        }
        let parent = canonical.parent()?;
        if !canonical_dirs
            .iter()
            .any(|dir| paths_equal(platform, dir, parent))
        {
            return None;
        }
        #[cfg(unix)]
        if platform != ProgramPlatform::Windows {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return None;
            }
        }
        Some(canonical)
    };

    let path = Path::new(program);
    if is_absolute_for(platform, program) {
        // Windows 显式无后缀路径与裸名一致补 `.exe`，这样 `System32\whoami`
        // 与 `System32\whoami.exe` 落到同一个规范化完整文件；外部目录仍会被
        // 受信父目录检查拒绝。
        let candidate = if platform == ProgramPlatform::Windows
            && !expected_name.eq_ignore_ascii_case(requested_name)
        {
            path.with_file_name(&expected_name)
        } else {
            path.to_path_buf()
        };
        let canonical = is_trusted_file(&candidate).ok_or_else(failed)?;
        let canonical_name = canonical
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(failed)?;
        if !program_name_matches(platform, &expected_name, canonical_name) {
            return Err(failed());
        }
        return Ok(canonical);
    }
    if program.contains('/') || program.contains('\\') {
        return Err(failed());
    }
    if platform == ProgramPlatform::Windows && program.contains(':') {
        return Err(failed());
    }
    let lookup_name = if platform == ProgramPlatform::Windows {
        expected_name.as_str()
    } else {
        requested_name
    };
    for dir in &canonical_dirs {
        let candidate = dir.join(lookup_name);
        if let Some(canonical) = is_trusted_file(&candidate) {
            let canonical_name = canonical
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if program_name_matches(platform, lookup_name, canonical_name) {
                return Ok(canonical);
            }
        }
    }
    Err(failed())
}

/// 取程序路径最后一段；尾部带分隔符的路径不是可执行文件，返回 `None`。
///
/// 同时接受 `/` 与 `\` 以便 Windows 规则在逻辑测试里独立于宿主分隔符验证。
fn program_basename(program: &str) -> Option<&str> {
    if program.ends_with('/') || program.ends_with('\\') {
        return None;
    }
    program
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
}

/// 判断路径在给定平台规则下是否为绝对路径。
///
/// Windows 只认盘符绝对路径（`C:\` 或 `C:/`），UNC 与根相对路径都不进入受信
/// 解析；Unix/macOS 使用宿主 `Path::is_absolute` 并兼容 POSIX 根路径，便于在
/// Windows 宿主上对固定目录规则做逻辑测试。
fn is_absolute_for(platform: ProgramPlatform, program: &str) -> bool {
    match platform {
        ProgramPlatform::Windows => {
            let bytes = program.as_bytes();
            bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')
        }
        ProgramPlatform::Linux | ProgramPlatform::MacOs => {
            program.starts_with('/') || Path::new(program).is_absolute()
        }
    }
}

/// 跨平台比较两个 canonical 路径；Windows 文件系统与路径大小写不敏感。
fn paths_equal(platform: ProgramPlatform, left: &Path, right: &Path) -> bool {
    if platform == ProgramPlatform::Windows {
        left.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&right.as_os_str().to_string_lossy())
    } else {
        left == right
    }
}

/// 比较请求归一化后的文件名与 canonical 文件名。
///
/// Windows 大小写不敏感（`WHOAMI.EXE` 与 `whoami.exe` 同一文件）；Unix/macOS
/// 保持字节精确，避免允许列表里的 `uname` 被执行成另一个大小写文件。
fn program_name_matches(platform: ProgramPlatform, expected: &str, actual: &str) -> bool {
    if platform == ProgramPlatform::Windows {
        expected.eq_ignore_ascii_case(actual)
    } else {
        expected == actual
    }
}

/// 路径任一级组件是否为符号链接或 Windows 重解析点。
///
/// 仅对 Windows 规则检查每一级已存在组件：即使最终文件本身是普通文件，
/// 中间目录若是 junction 也可能把请求路径重定向到别处；逐级用
/// `symlink_metadata` 检查避免 `canonicalize` 先把链接跟丢。
/// 关键约束：`Component::Prefix`（如 `C:`）本身是盘符相对路径，会按进程当前
/// 目录解析；绝不能对它调用 `symlink_metadata`，只从 `RootDir`（`C:\`）之后的
/// 组件开始检查，否则从联接 cwd 启动时所有系统命令都会被误判为落在重解析点。
fn path_has_link_or_reparse_component(platform: ProgramPlatform, path: &Path) -> bool {
    if platform != ProgramPlatform::Windows {
        return false;
    }
    let mut current = PathBuf::new();
    let mut rooted = false;
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
                continue;
            }
            std::path::Component::RootDir => {
                current.push(component.as_os_str());
                rooted = true;
            }
            std::path::Component::CurDir => continue,
            std::path::Component::ParentDir => return true,
            std::path::Component::Normal(part) => {
                if !rooted {
                    return true;
                }
                current.push(part);
            }
        }
        if std::fs::symlink_metadata(&current).is_ok_and(|metadata| is_link_or_reparse(&metadata)) {
            return true;
        }
    }
    false
}

/// 是否为符号链接或 Windows 重解析点（junction、mount point 等）。
///
/// 先看 `FileType::is_symlink()`，再用 `MetadataExt::file_attributes()` 检查
/// `FILE_ATTRIBUTE_REPARSE_POINT`：Rust 的 `is_symlink` 不覆盖所有重解析标签，
/// 只有两者都查才能拒绝 junction 之类的目录重定向。
fn is_link_or_reparse(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// 起一个读取线程，把管道内容搬进通道；线程在 EOF 或读错误时结束。
fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    stream: OutputStream,
    tx: Sender<(OutputStream, Vec<u8>)>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; READ_CHUNK];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    if tx.send((stream, buffer[..read].to_vec())).is_err() {
                        // 上层已丢弃进程（取消/接管），没人再需要这段输出。
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
}

/// 非阻塞 stdin 队列：调用方只入队，阻塞写由专用线程完成。
///
/// 轮询循环是单线程的：直接 `write_all` 到一个已写满的管道会把整条通道卡住，
/// 后续输出读取、超时检查与取消动作全部停止响应（反例：终端模式运行
/// `sleep` 并连续写入接近上限的 64 KiB，管道约 16 KiB 就满）。这里把写操作
/// 移到线程里，调用方永远只做一次内存入队；单终端 stdin 总量受策略上限
/// （默认 64 KiB）约束，所以无界通道实际上是有界的。线程在管道写失败（进程
/// 被杀）或收到关闭消息时自行退出，不阻塞调用方。
struct NonBlockingStdin {
    tx: Option<Sender<StdinMessage>>,
}

/// 写到线程的消息。
enum StdinMessage {
    /// 一段待写字节。
    Data(Vec<u8>),
    /// 关闭管道（发 EOF）。
    Close,
}

impl NonBlockingStdin {
    /// 为给定管道启动写线程；线程失败不会影响调用方入队以外的路径。
    fn spawn<W: Write + Send + 'static>(mut writer: W) -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<StdinMessage>();
        let _ = std::thread::Builder::new()
            .name("taovm-guest-stdin".to_owned())
            .spawn(move || {
                while let Ok(message) = rx.recv() {
                    match message {
                        StdinMessage::Data(bytes) => {
                            if writer
                                .write_all(&bytes)
                                .and_then(|()| writer.flush())
                                .is_err()
                            {
                                break;
                            }
                        }
                        StdinMessage::Close => break,
                    }
                }
                drop(writer);
            });
        Self { tx: Some(tx) }
    }

    /// 没有 stdin 管道时使用：任何写入都返回失败。
    fn closed() -> Self {
        Self { tx: None }
    }

    /// 入队一段 stdin；不等待管道真的写出去。
    fn write(&mut self, bytes: &[u8]) -> Result<usize, RunnerError> {
        let Some(tx) = self.tx.as_ref() else {
            return Err(RunnerError::Failed {
                reason: "stdin is closed",
            });
        };
        tx.send(StdinMessage::Data(bytes.to_vec()))
            .map_err(|_| RunnerError::Failed {
                reason: "stdin writer stopped",
            })?;
        Ok(bytes.len())
    }

    /// 发送关闭消息并丢弃发送端；重复调用是幂等的。
    fn close(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(StdinMessage::Close);
        }
    }
}

impl Drop for NonBlockingStdin {
    /// 对象被丢弃时关闭 stdin，避免写线程永远等下去。
    fn drop(&mut self) {
        self.close();
    }
}

/// 已从读取线程搬出、等待上层取走的输出，以及“何时可以报告退出”的判定。
///
/// 单独成结构是为了让退出竞态可以在测试里复现：真实执行器在测试构建里拒绝
/// 派生进程，但“子进程已退出、读取线程还没把最后一段送进通道”的判定逻辑不
/// 需要真的起进程也能验证。
struct OutputDrain {
    chunks: Receiver<(OutputStream, Vec<u8>)>,
    /// 已从通道取出、还没交给上层的分块（`read` 的 `max` 可能小于一块）。
    leftover: VecDeque<(OutputStream, Vec<u8>)>,
}

impl OutputDrain {
    /// 把通道里已到达的分块移到本地缓冲；不阻塞。
    fn drain_channel(&mut self) {
        while let Ok(chunk) = self.chunks.try_recv() {
            self.leftover.push_back(chunk);
        }
    }

    /// 是否还有等待上层取走的输出。
    fn has_pending(&self) -> bool {
        !self.leftover.is_empty()
    }

    /// 取一块不超过 `max` 字节的输出；没有就返回 `None`。
    fn take(&mut self, max: usize) -> Option<(OutputStream, Vec<u8>)> {
        self.drain_channel();
        let limit = max.max(1);
        let (stream, bytes) = self.leftover.pop_front()?;
        if bytes.len() <= limit {
            return Some((stream, bytes));
        }
        let (head, tail) = bytes.split_at(limit);
        self.leftover.push_front((stream, tail.to_vec()));
        Some((stream, head.to_vec()))
    }
}

/// 判断是否可以把退出码报告给上层。
///
/// 三个条件同时成立才报告：输出缓冲已空、读取线程全部结束、并且在确认读取线程
/// 结束**之后**再把通道抽干仍为空。最后一个条件不能省：第一次 `try_wait` 可能
/// 看到子进程已退出但读取线程还在跑（缓存退出码并返回 `None`）；第二次调用时
/// 读取线程可能刚把最后一段放进通道就结束，此时通道里有数据，必须先让上层读走，
/// 否则宿主收到 `Exited` 后会把这段输出当成终态后的迟到数据丢弃。旧实现直接返回
/// 已缓存的退出码，正好漏掉这一段。
fn resolved_exit(
    cached: Option<i32>,
    readers_running: bool,
    drain: &mut OutputDrain,
) -> Option<i32> {
    drain.drain_channel();
    if drain.has_pending() {
        return None;
    }
    let code = cached?;
    if readers_running {
        return None;
    }
    // 读取线程已全部结束：它们的最后一次发送发生在结束之前，所以现在再抽一次
    // 能覆盖“刚才抽干之后、线程结束之前”送进来的尾块。
    drain.drain_channel();
    if drain.has_pending() {
        return None;
    }
    Some(code)
}

/// 一个真实来宾进程。
struct SystemProcess {
    child: Child,
    stdin: NonBlockingStdin,
    drain: OutputDrain,
    readers: Vec<JoinHandle<()>>,
    exit: Option<i32>,
}

impl Drop for SystemProcess {
    /// 进程对象离开作用域时终止并回收子进程。
    ///
    /// 上层（`GuestExecHost`）析构时已先调 `kill`，这里是最后一道保险：读取线程
    /// 持着管道，子进程不结束它们也不会退出。先杀再等，避免僵尸进程。
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.try_wait();
    }
}

impl GuestProcess for SystemProcess {
    /// 非阻塞读取：先把积压分块按 `max` 切出去，再从通道取新的一块。
    fn read(&mut self, max: usize) -> Result<Option<(OutputStream, Vec<u8>)>, RunnerError> {
        Ok(self.drain.take(max))
    }

    /// 写入 stdin：只入队，实际写由线程完成；管道已关闭时返回失败而不是静默丢弃。
    fn write_stdin(&mut self, data: &str) -> Result<usize, RunnerError> {
        self.stdin.write(data.as_bytes())
    }

    /// 关闭 stdin：发送关闭消息，写线程退出时丢弃管道句柄（发 EOF）。
    fn close_stdin(&mut self) -> Result<(), RunnerError> {
        self.stdin.close();
        Ok(())
    }

    /// 终止进程；kill 之后仍会尝试回收，避免留下僵尸进程。
    fn kill(&mut self) -> Result<(), RunnerError> {
        let _ = self.child.kill();
        let _ = self.child.try_wait();
        Ok(())
    }

    /// 非阻塞取退出码。
    ///
    /// 退出码一旦从子进程拿到就缓存，但“缓存存在”不等于可以报告：还必须等所有
    /// 读取线程结束并把最后一块输出交给上层。否则宿主收到 `Exited` 后会把随后
    /// 到达的尾段当成终态后的迟到数据丢弃。
    fn try_wait(&mut self) -> Result<Option<i32>, RunnerError> {
        let cached = match self.exit {
            Some(code) => Some(code),
            None => match self.child.try_wait() {
                Ok(None) => None,
                Ok(Some(status)) => {
                    let code = status.code().unwrap_or(-1);
                    self.exit = Some(code);
                    Some(code)
                }
                Err(_) => {
                    return Err(RunnerError::Failed {
                        reason: "wait failed",
                    });
                }
            },
        };
        let readers_running = self.readers.iter().any(|reader| !reader.is_finished());
        Ok(resolved_exit(cached, readers_running, &mut self.drain))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use taovm_guest_exec::ExecMode;

    fn plan(program: &str) -> ExecPlan {
        ExecPlan {
            program: program.to_owned(),
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            timeout_ms: 1_000,
            max_output_bytes: 1_024,
            mode: ExecMode::OneShot,
            label: None,
        }
    }

    /// 固定命令允许正常的远程登录操作，拒绝任意地址、子命令、交互输入与环境。
    #[test]
    fn remote_login_macos_commands_are_constrained_before_spawn() {
        for (program, args) in [
            ("nc", vec!["-v", "-w", "1", "127.0.0.1", "22"]),
            ("systemsetup", vec!["-getremotelogin"]),
            ("systemsetup", vec!["-setremotelogin", "on"]),
            ("systemsetup", vec!["-f", "-setremotelogin", "off"]),
            (
                "launchctl",
                vec![
                    "bootstrap",
                    "system",
                    "/System/Library/LaunchDaemons/ssh.plist",
                ],
            ),
            (
                "launchctl",
                vec![
                    "bootout",
                    "system",
                    "/System/Library/LaunchDaemons/ssh.plist",
                ],
            ),
        ] {
            let mut request = plan(program);
            request.args = args.iter().map(|arg| (*arg).to_owned()).collect();
            assert!(
                validate_macos_remote_login_invocation(ProgramPlatform::MacOs, &request).is_ok()
            );
            request.args.push("unexpected".to_owned());
            assert!(
                validate_macos_remote_login_invocation(ProgramPlatform::MacOs, &request).is_err()
            );
            request.args.pop();
            request.mode = ExecMode::Terminal;
            assert!(
                validate_macos_remote_login_invocation(ProgramPlatform::MacOs, &request).is_err()
            );
            request.mode = ExecMode::OneShot;
            request.env.push("USER".to_owned());
            assert!(
                validate_macos_remote_login_invocation(ProgramPlatform::MacOs, &request).is_err()
            );
        }
        let mut request = plan("nc");
        request.args = ["-v", "-w", "1", "192.0.2.1", "22"]
            .iter()
            .map(|v| (*v).to_owned())
            .collect();
        assert!(validate_macos_remote_login_invocation(ProgramPlatform::MacOs, &request).is_err());
        assert!(validate_macos_remote_login_invocation(ProgramPlatform::Linux, &request).is_ok());
    }

    /// 测试构建内执行器必须拒绝派生：`cargo test` 不能碰宿主上的真实程序。
    #[test]
    fn system_runner_refuses_to_spawn_in_test_builds() {
        let mut runner = SystemRunner::new();
        let error = runner
            .start(&plan("uname"))
            .err()
            .expect("test builds must not spawn");
        assert_eq!(error.code(), taovm_guest_exec::error::codes::RUNNER_FAILED);
        match error {
            RunnerError::Failed { reason } => assert!(reason.contains("test builds")),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// 受信解析只查 fixed trusted dirs，忽略任何外来 PATH/同名文件，并拒绝
    /// 受信目录外的绝对路径、相对路径和缺失程序；用合成临时目录在宿主验证。
    #[test]
    fn trusted_program_resolution_ignores_foreign_paths_and_rejects_aliases() {
        let base = tempfile::Builder::new()
            .prefix("taovm-runner-trusted-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let trusted = base.path().join("trusted-bin");
        let foreign = base.path().join("foreign-bin");
        std::fs::create_dir_all(&trusted).unwrap();
        std::fs::create_dir_all(&foreign).unwrap();
        // Windows 执行器只接受 `.exe` 文件；夹具按宿主规则命名，Linux/macOS
        // 保留原来的无后缀可执行文件，既有 Linux 回归断言不变。
        let fixture_name = if cfg!(windows) {
            "diagnostic.exe"
        } else {
            "diagnostic"
        };
        let requested_name = "diagnostic";
        let trusted_tool = trusted.join(fixture_name);
        let foreign_tool = foreign.join(fixture_name);
        std::fs::write(&trusted_tool, b"trusted").unwrap();
        std::fs::write(&foreign_tool, b"foreign").unwrap();
        // Linux 上真实解析器要求可执行位；夹具显式设为 0755，保证该测试在
        // 真实 Linux `cargo test` 中不会因默认 0644 文件被拒绝而失败。
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&trusted_tool).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&trusted_tool, permissions).unwrap();
            let mut foreign_permissions = std::fs::metadata(&foreign_tool).unwrap().permissions();
            foreign_permissions.set_mode(0o755);
            std::fs::set_permissions(&foreign_tool, foreign_permissions).unwrap();
        }

        let resolved =
            resolve_trusted_program(requested_name, std::slice::from_ref(&trusted)).unwrap();
        assert_eq!(resolved, std::fs::canonicalize(&trusted_tool).unwrap());
        let explicit = resolve_trusted_program(
            trusted_tool.to_str().unwrap(),
            std::slice::from_ref(&trusted),
        )
        .unwrap();
        assert_eq!(explicit, resolved);
        assert!(
            resolve_trusted_program(
                foreign_tool.to_str().unwrap(),
                std::slice::from_ref(&trusted)
            )
            .is_err()
        );
        assert!(resolve_trusted_program("missing", std::slice::from_ref(&trusted)).is_err());
        assert!(resolve_trusted_program("./diagnostic", std::slice::from_ref(&trusted)).is_err());

        // 非可执行普通文件在 Unix 上必须被拒绝。
        #[cfg(unix)]
        {
            let non_exec = trusted.join("read-only-diagnostic");
            std::fs::write(&non_exec, b"not executable").unwrap();
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&non_exec).unwrap().permissions();
            permissions.set_mode(0o644);
            std::fs::set_permissions(&non_exec, permissions).unwrap();
            assert!(resolve_trusted_program("read-only-diagnostic", &[trusted]).is_err());
        }
    }

    /// 基线变量名单必须包含可执行查找与临时目录；否则真实来宾上大量程序会失效。
    #[test]
    fn baseline_environment_covers_the_essentials() {
        for name in ["PATH", "TMPDIR", "HOME", "LANG"] {
            assert!(BASELINE_ENV.contains(&name), "{name}");
        }
        // 加载器注入变量不在基线里：它们是策略拒绝名单里的同类。
        for name in ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES"] {
            assert!(!BASELINE_ENV.contains(&name), "{name}");
        }
    }

    /// 底层写入阻塞时，stdin 入队不得卡住轮询线程；放开后数据按顺序到达。
    ///
    /// 复现审查反例：终端模式运行 `sleep` 并连续写入接近 64 KiB，管道约 16 KiB
    /// 就写满。旧实现同步 `write_all`，单线程循环卡在第三次写入上，来宾超时与
    /// 宿主取消全部失效。这里用一个受闸门控制的 Sink 模拟写满的管道。
    #[test]
    fn stdin_writes_never_block_the_poll_loop() {
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::{Duration, Instant};

        struct Gate {
            open: Mutex<bool>,
            ready: Condvar,
        }
        struct BlockingSink {
            gate: Arc<Gate>,
            received: Arc<Mutex<Vec<u8>>>,
        }
        impl Write for BlockingSink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let mut open = self.gate.open.lock().unwrap();
                while !*open {
                    open = self.gate.ready.wait(open).unwrap();
                }
                self.received.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let gate = Arc::new(Gate {
            open: Mutex::new(false),
            ready: Condvar::new(),
        });
        let received = Arc::new(Mutex::new(Vec::new()));
        let mut stdin = NonBlockingStdin::spawn(BlockingSink {
            gate: Arc::clone(&gate),
            received: Arc::clone(&received),
        });

        let started = Instant::now();
        for _ in 0..8 {
            stdin.write(&[b'x'; 8 * 1024]).unwrap();
        }
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "enqueue must not block on a full pipe"
        );
        assert!(
            received.lock().unwrap().is_empty(),
            "nothing may be written while the pipe is blocked"
        );

        *gate.open.lock().unwrap() = true;
        gate.ready.notify_all();
        let deadline = Instant::now() + Duration::from_secs(5);
        while received.lock().unwrap().len() < 64 * 1024 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(received.lock().unwrap().len(), 64 * 1024);
        stdin.close();
        assert!(matches!(
            stdin.write(b"late"),
            Err(RunnerError::Failed { .. })
        ));
    }

    /// 已缓存退出码后仍必须等读取线程结束并抽干尾块。
    ///
    /// 复现审查反例：子进程写完尾段即退出，第一次 `try_wait` 缓存退出码并返回
    /// `None`（读线程未结束）；第二次 `try_wait` 时读线程刚把最后一块放进通道
    /// 就结束。旧实现看到已缓存退出码就直接报 `Some`，随后到达的尾块被宿主按
    /// 终态忽略。该判定不依赖真实进程，用通道直接驱动。
    #[test]
    fn cached_exit_waits_for_readers_and_the_final_chunk() {
        let (tx, rx) = std::sync::mpsc::channel::<(OutputStream, Vec<u8>)>();
        let mut drain = OutputDrain {
            chunks: rx,
            leftover: VecDeque::new(),
        };

        // 第一次 try_wait：子进程已退出，但读取线程还没把最后一段送过来。
        assert_eq!(resolved_exit(Some(0), true, &mut drain), None);
        // 第二次 try_wait：读取线程把尾块送入通道后结束。旧实现在这里直接返回
        // Some(0)；修复后必须先让上层把尾块读走。
        tx.send((OutputStream::Stdout, b"tail".to_vec())).unwrap();
        drop(tx);
        assert_eq!(
            resolved_exit(Some(0), false, &mut drain),
            None,
            "the final chunk must be surfaced before reporting the exit"
        );
        assert_eq!(drain.take(16).expect("tail chunk").1, b"tail");
        // 尾块取走后才允许报告退出；之后重复调用仍然报告同一退出码。
        assert_eq!(resolved_exit(Some(0), false, &mut drain), Some(0));
        assert_eq!(resolved_exit(Some(0), false, &mut drain), Some(0));

        // 读取线程仍在跑时，即使缓冲为空也不能报退出（第一次分支）。
        let (_keep_tx, rx_still_open) = std::sync::mpsc::channel::<(OutputStream, Vec<u8>)>();
        let mut drain = OutputDrain {
            chunks: rx_still_open,
            leftover: VecDeque::new(),
        };
        assert_eq!(resolved_exit(Some(7), true, &mut drain), None);
        assert_eq!(resolved_exit(Some(7), false, &mut drain), Some(7));
    }

    /// 平台固定目录与路径形状规则不需要真实派生即可验证：Windows 拒绝脚本
    /// 扩展/UNC/尾部点/备用数据流，Linux 与 macOS 共享四个固定系统目录。
    #[test]
    fn platform_fixed_dirs_and_rejected_shapes_are_explicit() {
        let macos_dirs: Vec<PathBuf> = ProgramPlatform::MacOs.trusted_dirs();
        assert_eq!(
            macos_dirs,
            ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
                .map(PathBuf::from)
                .to_vec()
        );
        assert_eq!(
            ProgramPlatform::MacOs.trusted_path(&macos_dirs),
            OsString::from(MACOS_TRUSTED_PATH)
        );
        let linux_dirs: Vec<PathBuf> = ProgramPlatform::Linux.trusted_dirs();
        assert_eq!(linux_dirs, macos_dirs);

        for platform in [
            ProgramPlatform::Linux,
            ProgramPlatform::MacOs,
            ProgramPlatform::Windows,
        ] {
            for program in [
                "",
                "./whoami",
                "../whoami",
                "sub/whoami",
                "whoami.cmd",
                "whoami.CMD",
                "whoami.bat",
                "whoami.ps1",
                "whoami.com",
                "whoami.cmd.",
            ] {
                assert!(
                    resolve_trusted_program_for(platform, program, &[]).is_err(),
                    "{platform:?} must reject {program:?}"
                );
            }
        }
        for program in [
            "whoami.",
            "whoami:stream",
            "\\\\server\\share\\whoami.exe",
            "//server/share/whoami.exe",
        ] {
            assert!(
                resolve_trusted_program_for(ProgramPlatform::Windows, program, &[]).is_err(),
                "{program}"
            );
        }
    }

    /// macOS 固定目录规则在宿主上做逻辑验证：同一解析器只查传入的固定目录，
    /// 拒绝外部绝对路径、相对路径与脚本扩展；真实 macOS 来宾执行另行验收。
    #[test]
    fn macos_resolution_rule_matches_linux_fixed_directories() {
        let base = tempfile::Builder::new()
            .prefix("taovm-runner-macos-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let trusted = base.path().join("trusted-bin");
        let foreign = base.path().join("foreign-bin");
        std::fs::create_dir_all(&trusted).unwrap();
        std::fs::create_dir_all(&foreign).unwrap();
        let trusted_tool = trusted.join("diagnostic");
        let exe_tool = trusted.join("diagnostic.exe");
        let foreign_tool = foreign.join("diagnostic");
        let script_tool = trusted.join("diagnostic.cmd");
        std::fs::write(&trusted_tool, b"trusted").unwrap();
        std::fs::write(&exe_tool, b"different exe file").unwrap();
        std::fs::write(&foreign_tool, b"foreign").unwrap();
        std::fs::write(&script_tool, b"script").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&trusted_tool, &exe_tool, &foreign_tool, &script_tool] {
                let mut permissions = std::fs::metadata(path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(path, permissions).unwrap();
            }
        }

        // macOS 与 Linux 共用同一固定目录与解析规则；在任一宿主上都能用合成
        // 目录验证两者对裸名、受信绝对路径、外部路径/脚本/相对路径的结论一致。
        for platform in [ProgramPlatform::MacOs, ProgramPlatform::Linux] {
            let resolved =
                resolve_trusted_program_for(platform, "diagnostic", std::slice::from_ref(&trusted))
                    .unwrap();
            // Unix 不剥除也不补 `.exe`：同目录存在 diagnostic.exe 时，裸名仍只
            // 命中 diagnostic；显式 .exe 请求才落到另一个 exact 文件。
            assert_eq!(resolved, std::fs::canonicalize(&trusted_tool).unwrap());
            assert_eq!(
                resolve_trusted_program_for(
                    platform,
                    "diagnostic.exe",
                    std::slice::from_ref(&trusted),
                )
                .unwrap(),
                std::fs::canonicalize(&exe_tool).unwrap()
            );
            let explicit = resolve_trusted_program_for(
                platform,
                trusted_tool.to_str().unwrap(),
                std::slice::from_ref(&trusted),
            )
            .unwrap();
            assert_eq!(explicit, resolved);
            assert!(
                resolve_trusted_program_for(
                    platform,
                    foreign_tool.to_str().unwrap(),
                    std::slice::from_ref(&trusted),
                )
                .is_err()
            );
            assert!(
                resolve_trusted_program_for(
                    platform,
                    "diagnostic.cmd",
                    std::slice::from_ref(&trusted),
                )
                .is_err()
            );
            assert!(
                resolve_trusted_program_for(
                    platform,
                    "./diagnostic",
                    std::slice::from_ref(&trusted),
                )
                .is_err()
            );
        }
    }

    /// Windows 规则独立回归：同名假 `whoami.exe` 放在外部临时目录时，裸名仍只
    /// 命中受信目录里的文件，任何外部绝对路径/脚本扩展/重解析点都拒绝。
    /// 本测试只做解析不派生进程；真实执行由非测试隔离探针验证。
    #[cfg(windows)]
    #[test]
    fn windows_resolution_rejects_foreign_whoami_and_reparse_points() {
        let base = tempfile::Builder::new()
            .prefix("taovm-runner-windows-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let trusted = base.path().join("trusted-bin");
        let foreign = base.path().join("foreign-bin");
        std::fs::create_dir_all(&trusted).unwrap();
        std::fs::create_dir_all(&foreign).unwrap();
        let trusted_tool = trusted.join("whoami.exe");
        let foreign_tool = foreign.join("whoami.exe");
        let script_tool = trusted.join("whoami.cmd");
        let batch_tool = trusted.join("whoami.bat");
        std::fs::write(&trusted_tool, b"trusted").unwrap();
        std::fs::write(&foreign_tool, b"foreign").unwrap();
        std::fs::write(&script_tool, b"script").unwrap();
        std::fs::write(&batch_tool, b"batch").unwrap();

        let resolved = resolve_trusted_program_for(
            ProgramPlatform::Windows,
            "whoami",
            std::slice::from_ref(&trusted),
        )
        .unwrap();
        assert_eq!(resolved, std::fs::canonicalize(&trusted_tool).unwrap());
        let explicit = resolve_trusted_program_for(
            ProgramPlatform::Windows,
            trusted_tool.to_str().unwrap(),
            std::slice::from_ref(&trusted),
        )
        .unwrap();
        assert_eq!(explicit, resolved);
        assert!(
            resolve_trusted_program_for(
                ProgramPlatform::Windows,
                foreign_tool.to_str().unwrap(),
                std::slice::from_ref(&trusted),
            )
            .is_err()
        );
        for program in ["whoami.cmd", "whoami.bat", "whoami.COM"] {
            assert!(
                resolve_trusted_program_for(
                    ProgramPlatform::Windows,
                    program,
                    std::slice::from_ref(&trusted),
                )
                .is_err(),
                "{program}"
            );
        }

        // 固定系统目录必须真实包含系统自带的 whoami.exe；不读取 PATH/当前目录。
        let system_dirs = ProgramPlatform::Windows.trusted_dirs();
        assert!(!system_dirs.is_empty());
        for dir in &system_dirs {
            assert!(dir.is_absolute());
            let name = dir.file_name().and_then(|name| name.to_str()).unwrap();
            assert!(name.eq_ignore_ascii_case("System32") || name.eq_ignore_ascii_case("SysWOW64"));
        }
        let system = resolve_trusted_program_for(ProgramPlatform::Windows, "whoami", &system_dirs)
            .expect("system whoami.exe must resolve without spawning");
        assert!(
            system
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("whoami.exe"))
        );
        assert!(
            resolve_trusted_program_for(
                ProgramPlatform::Windows,
                foreign_tool.to_str().unwrap(),
                &system_dirs,
            )
            .is_err()
        );

        // 若当前账户能创建符号链接/重解析点，解析器必须拒绝它指向的受信目录内
        // 同名目标；无权限创建时仍由 Windows 属性的 `is_link_or_reparse` 分支保障。
        let link_tool = trusted.join("linked.exe");
        let real_tool = trusted.join("real.exe");
        std::fs::write(&real_tool, b"real").unwrap();
        if std::os::windows::fs::symlink_file(&real_tool, &link_tool).is_ok() {
            assert!(
                resolve_trusted_program_for(
                    ProgramPlatform::Windows,
                    "linked",
                    std::slice::from_ref(&trusted),
                )
                .is_err()
            );
        }
    }
}
