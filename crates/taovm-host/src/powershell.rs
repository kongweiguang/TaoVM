// @author kongweiguang

//! 固定内容 PowerShell 子进程。
//!
//! 设计原因与约束：
//! - 只运行库内常量脚本，绝不把用户路径拼进命令文本；数据目录通过环境变量传入，
//!   脚本把它当字符串数据使用。
//! - 使用 `-EncodedCommand`（UTF-16LE + Base64）避免引号、换行和中文在 5.1/7.x
//!   之间的编码差异，也避免命令行注入。
//! - 创建进程时设置 `CREATE_NO_WINDOW`，后台探测不会闪出控制台窗口。
//! - stdout/stderr 由独立线程读取，主线程只轮询退出状态；超时或取消时终止进程，
//!   防止 PowerShell 或 Vulkan 驱动调用卡住整个 UI。
//! - 输出有上限，避免异常脚本把大量文本读进内存。

use crate::CancelToken;
use crate::runtime::is_within;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use taovm_application::host::PowerShellHost;

/// Windows `CREATE_NO_WINDOW`。使用常量而不是新增 windows-sys 依赖。
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 单个输出流最多保留 1 MiB；超出部分继续读取但丢弃，避免子进程因管道写满阻塞。
const OUTPUT_CAP: usize = 1024 * 1024;

/// Windows CreateProcess 命令行上限（UTF-16 码元）。`-EncodedCommand` 的
/// UTF-16LE+Base64 文本会让脚本膨胀约 2.67 倍；超过上限时 CreateProcess 失败，
/// 整个脚本分区都会无故降级为 Unknown。
const WINDOWS_COMMAND_LINE_LIMIT: usize = 32_767;
/// 固定脚本在 Windows 上的安全预算：为可执行文件路径、引号和固定开关预留
/// 足够余量；超过预算的脚本必须在 spawn 前明确失败，而不是让整次探测失灵。
const WINDOWS_COMMAND_LINE_SAFE_LIMIT: usize = 30_000;
/// `-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
/// -EncodedCommand <arg>` 与引号/空格的安全估算。
const POWERSHELL_ARGUMENT_OVERHEAD_CHARS: usize = 128;

/// 成功执行的脚本输出。`host` 记录实际使用的 PowerShell 可执行文件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScriptOutput {
    pub host: String,
    pub stdout: String,
    pub stderr: String,
}

/// Official Microsoft Store publisher id used by the PowerShell package.
/// A package with any other publisher id is not treated as trusted.
const MICROSOFT_PUBLISHER_ID: &str = "8wekyb3d8bbwe";

/// A trusted interpreter selected once per probe.
///
/// Selection happens before any script runs. Keeping the path and its provenance
/// together prevents the report from claiming a Store/MSI host while a different
/// binary actually produced the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScriptHost {
    pub path: PathBuf,
    pub kind: PowerShellHost,
}

impl ScriptHost {
    /// Full path for the report. This is a system path, never a user directory.
    pub(crate) fn display_path(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

/// Fixed read-only query used only to locate the official Store package.
///
/// `Get-AppxPackage` is an OS API, not a user-supplied command or path. The Rust
/// side validates the publisher id, the install root and the executable before
/// using the result; the script never launches anything itself.
pub(crate) const STORE_DISCOVERY_SCRIPT: &str = r#"$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
try {
    $utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $false
    [Console]::OutputEncoding = $utf8
    $OutputEncoding = $utf8
} catch { }
try {
    $items = @(Get-AppxPackage -Name Microsoft.PowerShell -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            publisher_id = [string]$_.PublisherId
            install_location = [string]$_.InstallLocation
            architecture = [string]$_.Architecture
        }
    })
    @{ found = ($items.Count -gt 0); packages = @($items) } | ConvertTo-Json -Depth 4 -Compress
} catch {
    @{ found = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Depth 3 -Compress
}
"#;

/// One package row returned by [`STORE_DISCOVERY_SCRIPT`].
#[derive(Debug, Default, serde::Deserialize)]
struct RawStorePackage {
    #[serde(default)]
    publisher_id: Option<String>,
    #[serde(default)]
    install_location: Option<String>,
    #[serde(default)]
    architecture: Option<String>,
}

/// Top-level Store discovery result.
#[derive(Debug, Default, serde::Deserialize)]
struct RawStoreDiscovery {
    #[serde(default)]
    found: bool,
    #[serde(default)]
    packages: Vec<RawStorePackage>,
}

/// Standard MSI install locations. Only absolute, system-managed paths are used;
/// a custom MSI target is not guessed, and the probe falls back with a label.
fn msi_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(root) = std::env::var_os(key) {
            candidates.push(
                Path::new(&root)
                    .join("PowerShell")
                    .join("7")
                    .join("pwsh.exe"),
            );
        }
    }
    candidates
}

/// System Windows PowerShell 5.1. It is only used when no trusted PowerShell 7
/// is found, and the report labels it as a fallback.
fn windows_powershell_51() -> Option<PathBuf> {
    std::env::var_os("SystemRoot").map(|root| {
        Path::new(&root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe")
    })
}

/// Protected Store package roots. A Store candidate must resolve below one of
/// these; an arbitrary user directory with a lookalike folder name is rejected.
fn windows_apps_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(root) = std::env::var_os(key) {
            roots.push(Path::new(&root).join("WindowsApps"));
        }
    }
    roots
}

/// Store package architecture token for the current process.
fn current_store_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Select a trusted interpreter: standard MSI first, then the official Store
/// package, then the clearly labeled Windows PowerShell 5.1 fallback.
///
/// The Store lookup uses 5.1 as a read-only `Get-AppxPackage` helper. That is a
/// different decision from using 5.1 to run the probe: the returned package is
/// validated and the main scripts run with Store `pwsh.exe`. `PATH`, the process
/// working directory and app execution aliases are never consulted.
pub(crate) fn discover_script_host(
    timeout: Duration,
    cancel: &CancelToken,
) -> Result<ScriptHost, ScriptFailure> {
    if cancel.is_cancelled() {
        return Err(ScriptFailure::Cancelled);
    }
    for path in msi_candidates() {
        if path.is_file() {
            return Ok(ScriptHost {
                path,
                kind: PowerShellHost::Pwsh7Msi,
            });
        }
    }

    let Some(shell) = windows_powershell_51().filter(|path| path.is_file()) else {
        return Err(ScriptFailure::NotFound);
    };
    let fallback = ScriptHost {
        path: shell,
        kind: PowerShellHost::WindowsPowerShell51,
    };
    match run_script(&fallback, STORE_DISCOVERY_SCRIPT, &[], timeout, cancel) {
        Ok(output) => {
            if let Some(packages) = parse_store_discovery(&output.stdout)
                && let Some(host) = store_host_from_packages(&packages, &windows_apps_roots())
            {
                return Ok(host);
            }
        }
        Err(ScriptFailure::Cancelled) => return Err(ScriptFailure::Cancelled),
        // A failed discovery query is not fatal: the 5.1 fallback still runs the
        // probe, and the report labels that fact.
        Err(_) => {}
    }
    Ok(fallback)
}

/// Parse the fixed discovery JSON. BOM and stray prompt text are tolerated; a
/// `found=false` result is not an error but yields no candidates.
fn parse_store_discovery(text: &str) -> Option<Vec<RawStorePackage>> {
    let text = text.trim_start_matches('\u{feff}');
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if start > end {
        return None;
    }
    let raw: RawStoreDiscovery = serde_json::from_str(text.get(start..=end)?).ok()?;
    if raw.found && !raw.packages.is_empty() {
        Some(raw.packages)
    } else {
        None
    }
}

/// Validate Store candidates against the publisher id and protected roots.
///
/// Preference is given to the package matching this process architecture; a
/// different valid architecture is used only when no exact match exists.
/// Validation is intentionally local and synchronous so it can be tested without
/// installing a package.
fn store_host_from_packages(packages: &[RawStorePackage], roots: &[PathBuf]) -> Option<ScriptHost> {
    let arch = current_store_arch();
    let mut same_arch = None;
    let mut other_arch = None;
    for package in packages {
        if package.publisher_id.as_deref() != Some(MICROSOFT_PUBLISHER_ID) {
            continue;
        }
        let Some(location) = package
            .install_location
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let location = Path::new(location);
        if !location.is_absolute()
            || location.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
            || !roots.iter().any(|root| is_within(root, location))
        {
            continue;
        }
        let Some(folder) = location.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !folder.starts_with("Microsoft.PowerShell_") || !folder.ends_with("__8wekyb3d8bbwe") {
            continue;
        }
        let executable = location.join("pwsh.exe");
        if !executable.is_file() {
            continue;
        }
        let candidate = ScriptHost {
            path: executable,
            kind: PowerShellHost::Pwsh7Store,
        };
        if package
            .architecture
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(arch))
        {
            same_arch = Some(candidate);
            break;
        }
        other_arch.get_or_insert(candidate);
    }
    same_arch.or(other_arch)
}

/// Run one fixed script with an already selected trusted host.
///
/// There is no secondary search: if the chosen host disappears between selection
/// and spawn, the failure is reported instead of silently running another binary.
pub(crate) fn run_script(
    host: &ScriptHost,
    script: &str,
    env: &[(&str, &OsStr)],
    timeout: Duration,
    cancel: &CancelToken,
) -> Result<ScriptOutput, ScriptFailure> {
    if cancel.is_cancelled() {
        return Err(ScriptFailure::Cancelled);
    }

    let encoded = encode_utf16le_base64(script);
    let host_label = host.display_path();
    let estimated_chars = estimated_command_line_chars(&host.path, &encoded);
    const {
        assert!(WINDOWS_COMMAND_LINE_SAFE_LIMIT < WINDOWS_COMMAND_LINE_LIMIT);
    }
    if estimated_chars > WINDOWS_COMMAND_LINE_SAFE_LIMIT {
        return Err(ScriptFailure::TooLarge {
            host: host_label,
            chars: estimated_chars,
            limit: WINDOWS_COMMAND_LINE_SAFE_LIMIT,
        });
    }
    let mut command = Command::new(&host.path);
    command
        .arg("-NoLogo")
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-EncodedCommand")
        .arg(&encoded)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // 关闭 PowerShell 遥测/更新检查，探测不应产生额外网络行为。
        .env("POWERSHELL_TELEMETRY_OPTOUT", "1")
        .env("POWERSHELL_UPDATECHECK", "Off")
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1");
    for (key, value) in env {
        command.env(key, value);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    match command.spawn() {
        Ok(child) => run_child(host_label, child, timeout, cancel),
        Err(error) => Err(ScriptFailure::Spawn {
            host: host_label,
            message: error.to_string(),
        }),
    }
}

/// 脚本失败分类。`Timeout` 与 `Cancelled` 由调用方决定是否终止整个探测。
#[derive(Debug)]
pub(crate) enum ScriptFailure {
    /// `pwsh.exe` 与 `powershell.exe` 都不存在。
    NotFound,
    /// `-EncodedCommand` 加上解释器路径后的命令行超过 Windows 安全预算；
    /// 在 spawn 前拒绝，避免 CreateProcess 失败吞掉整个探测分区。
    TooLarge {
        host: String,
        chars: usize,
        limit: usize,
    },
    Spawn {
        host: String,
        message: String,
    },
    Io {
        host: String,
        message: String,
    },
    Timeout {
        host: String,
        timeout: Duration,
    },
    Cancelled,
}

impl fmt::Display for ScriptFailure {
    /// 生成可直接放进 `Unknown.reason` 的文本，不暴露环境变量或用户路径。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => formatter.write_str(
                "未在受信任的系统位置找到 PowerShell 7 或 Windows PowerShell 5.1；不会按当前目录、PATH 或应用别名搜索",
            ),
            Self::TooLarge {
                host,
                chars,
                limit,
            } => write!(
                formatter,
                "{host} 的脚本编码后命令行约 {chars} 字符，超过 Windows 安全上限 {limit}；请拆分固定脚本"
            ),
            Self::Spawn { host, message } => write!(formatter, "无法启动 {host}: {message}"),
            Self::Io { host, message } => write!(formatter, "{host} 输出读取失败: {message}"),
            Self::Timeout { host, timeout } => {
                write!(formatter, "{host} 在 {} 秒内未结束", timeout.as_secs_f64())
            }
            Self::Cancelled => formatter.write_str("PowerShell 调用已取消"),
        }
    }
}

/// 等待子进程结束并收集输出。轮询而不是阻塞 `wait`，才能在超时/取消时杀进程。
fn run_child(
    host: String,
    mut child: Child,
    timeout: Duration,
    cancel: &CancelToken,
) -> Result<ScriptOutput, ScriptFailure> {
    let Some(stdout) = child.stdout.take() else {
        terminate(&mut child);
        return Err(ScriptFailure::Io {
            host,
            message: "stdout 管道不可用".to_owned(),
        });
    };
    let Some(stderr) = child.stderr.take() else {
        terminate(&mut child);
        return Err(ScriptFailure::Io {
            host,
            message: "stderr 管道不可用".to_owned(),
        });
    };

    let stdout_reader = thread::spawn(move || read_capped(stdout));
    let stderr_reader = thread::spawn(move || read_capped(stderr));

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let mut cancelled = false;
    let mut wait_error = None;

    loop {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(error) => {
                wait_error = Some(error.to_string());
                break;
            }
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    if timed_out || cancelled || wait_error.is_some() {
        terminate(&mut child);
    }

    let stdout = join_reader(&host, stdout_reader)?;
    let stderr = join_reader(&host, stderr_reader)?;

    if let Some(message) = wait_error {
        return Err(ScriptFailure::Io { host, message });
    }
    if cancelled {
        return Err(ScriptFailure::Cancelled);
    }
    if timed_out {
        return Err(ScriptFailure::Timeout { host, timeout });
    }

    Ok(ScriptOutput {
        host,
        stdout,
        stderr,
    })
}

/// 终止并回收子进程。忽略错误：此处只做清理，原始失败更有诊断价值。
fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// 等待读取线程结束。线程 panic 说明管道状态异常，按 I/O 失败处理。
fn join_reader(
    host: &str,
    handle: thread::JoinHandle<io::Result<String>>,
) -> Result<String, ScriptFailure> {
    match handle.join() {
        Ok(Ok(text)) => Ok(text),
        Ok(Err(error)) => Err(ScriptFailure::Io {
            host: host.to_owned(),
            message: error.to_string(),
        }),
        Err(_) => Err(ScriptFailure::Io {
            host: host.to_owned(),
            message: "输出读取线程异常退出".to_owned(),
        }),
    }
}

/// 读取整个输出流但最多保留 [`OUTPUT_CAP`] 字节，保证子进程不会因管道写满阻塞。
fn read_capped(mut reader: impl Read) -> io::Result<String> {
    let mut stored = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if stored.len() < OUTPUT_CAP {
            let keep = (OUTPUT_CAP - stored.len()).min(read);
            stored.extend_from_slice(&buffer[..keep]);
        }
    }
    Ok(String::from_utf8_lossy(&stored).into_owned())
}

/// 估算 PowerShell 命令行长度（UTF-16 码元）：解释器路径 + 固定开关 + Base64。
/// 不需要真正启动进程即可在测试与运行前拒绝超长脚本。
fn estimated_command_line_chars(host_path: &Path, encoded: &str) -> usize {
    host_path
        .to_string_lossy()
        .encode_utf16()
        .count()
        .saturating_add(POWERSHELL_ARGUMENT_OVERHEAD_CHARS)
        .saturating_add(encoded.len())
}

/// 把脚本编码成 PowerShell `-EncodedCommand` 需要的 UTF-16LE Base64。
fn encode_utf16le_base64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len().saturating_mul(2));
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&bytes)
}

/// 标准 Base64（带 `=` 填充）。只为避免为一次编码引入额外依赖。
fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let first = chunk.first().copied().unwrap_or(0);
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(TABLE[(first >> 2) as usize] as char);
        output.push(TABLE[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(third & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{
        RawStorePackage, STORE_DISCOVERY_SCRIPT, ScriptFailure, ScriptHost,
        WINDOWS_COMMAND_LINE_SAFE_LIMIT, base64_encode, discover_script_host,
        encode_utf16le_base64, estimated_command_line_chars, msi_candidates, parse_store_discovery,
        run_script, store_host_from_packages, windows_powershell_51,
    };
    use crate::CancelToken;
    use crate::script::{SECURITY_SCRIPT, SYSTEM_SCRIPT, VULKAN_SCRIPT};
    use crate::test_support::TempDir;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};
    use taovm_application::host::PowerShellHost;

    /// 固定 UTF-16LE 编码结果，覆盖 ASCII 与中文，防止 5.1 回退时脚本被错误解码。
    #[test]
    fn encoded_command_uses_utf16le() {
        assert_eq!(base64_encode(b"abc"), "YWJj");
        assert_eq!(encode_utf16le_base64("abc"), "YQBiAGMA");
        assert_eq!(encode_utf16le_base64("中"), "LU4=");
    }

    /// The discovery script is a fixed constant: no user path interpolation and
    /// no dynamic execution. Only `Get-AppxPackage` reads the OS package list.
    #[test]
    fn store_discovery_script_is_fixed() {
        assert!(STORE_DISCOVERY_SCRIPT.contains("Get-AppxPackage"));
        assert!(!STORE_DISCOVERY_SCRIPT.contains("Invoke-Expression"));
        assert!(!STORE_DISCOVERY_SCRIPT.contains("${"));
    }

    /// MSI and 5.1 candidates must be absolute, system-installed paths. A bare
    /// name would let an untrusted working directory win the search.
    #[test]
    #[cfg(windows)]
    fn candidates_are_absolute_system_paths() {
        let msi = msi_candidates();
        assert!(!msi.is_empty());
        for path in &msi {
            assert!(path.is_absolute(), "{} 必须是绝对路径", path.display());
            assert_eq!(
                path.file_name().and_then(|name| name.to_str()),
                Some("pwsh.exe")
            );
        }
        let shell = windows_powershell_51().expect("SystemRoot 应可用");
        assert!(shell.is_absolute());
        assert_eq!(
            shell.file_name().and_then(|name| name.to_str()),
            Some("powershell.exe")
        );
    }

    /// Discovery must produce an absolute trusted host: MSI/Store pwsh or the
    /// explicitly labeled 5.1 fallback. This is hardware independent.
    #[test]
    #[cfg(windows)]
    fn discovery_returns_a_trusted_host() {
        let cancel = CancelToken::new();
        let host = discover_script_host(Duration::from_secs(20), &cancel)
            .expect("应找到受信任的 PowerShell");
        assert!(host.path.is_absolute());
        match host.kind {
            PowerShellHost::Pwsh7Msi | PowerShellHost::Pwsh7Store => assert!(
                host.path.ends_with("pwsh.exe"),
                "{} 应为 pwsh.exe",
                host.path.display()
            ),
            PowerShellHost::WindowsPowerShell51 => assert!(
                host.path.ends_with("powershell.exe"),
                "{} 应为 powershell.exe",
                host.path.display()
            ),
        }
    }

    /// 真跑一个最小脚本，确认选择、参数组装、无窗口启动和输出读取链路可用。
    #[test]
    #[cfg(windows)]
    fn runs_a_fixed_script() {
        let cancel = CancelToken::new();
        let host =
            discover_script_host(Duration::from_secs(20), &cancel).expect("PowerShell 应可用");
        let output = run_script(
            &host,
            "Write-Output 'probe-ok'",
            &[],
            Duration::from_secs(20),
            &cancel,
        )
        .expect("脚本应运行");
        assert_eq!(output.stdout.trim(), "probe-ok");
        assert!(output.host.ends_with(".exe"));
    }

    /// 超时必须杀掉子进程并返回 `Timeout`，否则 UI 会一直等待。
    #[test]
    #[cfg(windows)]
    fn timeout_kills_child() {
        let cancel = CancelToken::new();
        let host =
            discover_script_host(Duration::from_secs(20), &cancel).expect("PowerShell 应可用");
        let started = Instant::now();
        let result = run_script(
            &host,
            "Start-Sleep -Seconds 5",
            &[],
            Duration::from_millis(300),
            &cancel,
        );
        assert!(matches!(result, Err(ScriptFailure::Timeout { .. })));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "超时后应立即返回"
        );
    }

    /// 所有固定脚本经 UTF-16LE+Base64 编码后都必须留在 Windows 命令行安全预算内；
    /// 用最长的官方 Store 路径估算，避免再次出现整段系统事实无法启动。
    #[test]
    fn fixed_scripts_fit_windows_command_line_limit() {
        let host_path = Path::new(
            "C:\\Program Files\\WindowsApps\\Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe\\pwsh.exe",
        );
        for (name, script) in [
            ("system", SYSTEM_SCRIPT),
            ("security", SECURITY_SCRIPT),
            ("vulkan", VULKAN_SCRIPT),
            ("store-discovery", STORE_DISCOVERY_SCRIPT),
        ] {
            let encoded = encode_utf16le_base64(script);
            let chars = estimated_command_line_chars(host_path, &encoded);
            assert!(
                chars <= WINDOWS_COMMAND_LINE_SAFE_LIMIT,
                "{name} 脚本编码后命令行 {chars} 超过安全上限 {WINDOWS_COMMAND_LINE_SAFE_LIMIT}"
            );
        }
    }

    /// 超长脚本必须在 spawn 前明确返回 TooLarge，而不是让 CreateProcess 失败；
    /// 测试使用不存在的解释器路径，确保没有真正启动进程。
    #[test]
    fn oversized_script_is_refused_before_spawn() {
        let host = ScriptHost {
            path: PathBuf::from("C:\\definitely-missing\\pwsh.exe"),
            kind: PowerShellHost::Pwsh7Msi,
        };
        let cancel = CancelToken::new();
        let result = run_script(
            &host,
            &"X".repeat(50_000),
            &[],
            Duration::from_secs(5),
            &cancel,
        );
        assert!(matches!(result, Err(ScriptFailure::TooLarge { .. })));
    }

    /// 预先取消时不应启动任何子进程：无论是选择解释器还是运行脚本。
    #[test]
    fn pre_cancelled_never_spawns() {
        let cancel = CancelToken::new();
        cancel.cancel();
        assert!(matches!(
            discover_script_host(Duration::from_secs(5), &cancel),
            Err(ScriptFailure::Cancelled)
        ));
        let host = ScriptHost {
            path: PathBuf::from("C:\\definitely-missing\\pwsh.exe"),
            kind: PowerShellHost::Pwsh7Msi,
        };
        let result = run_script(
            &host,
            "Write-Output 'x'",
            &[],
            Duration::from_secs(5),
            &cancel,
        );
        assert!(matches!(result, Err(ScriptFailure::Cancelled)));
    }

    /// Store validation must reject a different publisher, a path outside the
    /// protected WindowsApps root, and a package without `pwsh.exe`.
    #[test]
    fn store_package_validation_checks_publisher_root_and_executable() {
        let temp = TempDir::new("store-package");
        let root = temp.path().join("WindowsApps");
        let folder = root.join("Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe");
        std::fs::create_dir_all(&folder).expect("创建包目录");
        std::fs::write(folder.join("pwsh.exe"), b"x").expect("写 pwsh");

        let package = |publisher: &str, location: &Path| RawStorePackage {
            publisher_id: Some(publisher.to_owned()),
            install_location: Some(location.display().to_string()),
            architecture: Some("X64".to_owned()),
        };

        let host = store_host_from_packages(
            &[package("8wekyb3d8bbwe", &folder)],
            std::slice::from_ref(&root),
        )
        .expect("合法 Store 包应被接受");
        assert_eq!(host.kind, PowerShellHost::Pwsh7Store);
        assert_eq!(host.path, folder.join("pwsh.exe"));

        assert!(
            store_host_from_packages(
                &[package("not-microsoft", &folder)],
                std::slice::from_ref(&root)
            )
            .is_none()
        );

        let outside = temp
            .path()
            .join("Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe");
        std::fs::create_dir_all(&outside).expect("创建外部目录");
        std::fs::write(outside.join("pwsh.exe"), b"x").expect("写外部 pwsh");
        assert!(
            store_host_from_packages(
                &[package("8wekyb3d8bbwe", &outside)],
                std::slice::from_ref(&root)
            )
            .is_none()
        );

        let missing = root.join("Microsoft.PowerShell_7.7.0.0_x64__missing__8wekyb3d8bbwe");
        std::fs::create_dir_all(&missing).expect("创建缺少 exe 的目录");
        assert!(
            store_host_from_packages(
                &[package("8wekyb3d8bbwe", &missing)],
                std::slice::from_ref(&root)
            )
            .is_none()
        );

        // A path that only looks contained because of `..` must be rejected even
        // though its final component is a valid package folder name.
        let traversal = folder
            .join("..")
            .join(folder.file_name().expect("folder name"));
        assert!(
            store_host_from_packages(
                &[package("8wekyb3d8bbwe", &traversal)],
                std::slice::from_ref(&root)
            )
            .is_none()
        );
    }

    /// The package matching the process architecture wins over another valid
    /// architecture, so an x64 host does not run an arm64 Store package.
    #[test]
    fn store_prefers_the_matching_architecture() {
        let temp = TempDir::new("store-arch");
        let root = temp.path().join("WindowsApps");
        let arch = super::current_store_arch();
        let matching = root.join(format!(
            "Microsoft.PowerShell_7.7.0.0_{arch}__8wekyb3d8bbwe"
        ));
        let other = root.join("Microsoft.PowerShell_7.7.0.0_other__8wekyb3d8bbwe");
        for folder in [&matching, &other] {
            std::fs::create_dir_all(folder).expect("创建目录");
            std::fs::write(folder.join("pwsh.exe"), b"x").expect("写 pwsh");
        }
        let package = |location: &Path, arch: &str| RawStorePackage {
            publisher_id: Some("8wekyb3d8bbwe".to_owned()),
            install_location: Some(location.display().to_string()),
            architecture: Some(arch.to_owned()),
        };
        let host = store_host_from_packages(
            &[package(&other, "other"), package(&matching, arch)],
            std::slice::from_ref(&root),
        )
        .expect("应有匹配架构的包");
        assert!(host.path.starts_with(&matching));
    }

    /// Discovery JSON may carry a BOM or prompt noise; `found=false` is normal.
    #[test]
    fn parses_store_discovery_json() {
        let payload = serde_json::json!({
            "found": true,
            "packages": [{
                "publisher_id": "8wekyb3d8bbwe",
                "install_location": "C:\\Program Files\\WindowsApps\\Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe",
                "architecture": "X64"
            }]
        });
        let text = format!("\u{feff}提示\r\n{payload}\r\n");
        let packages = parse_store_discovery(&text).expect("应解析出包");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].publisher_id.as_deref(), Some("8wekyb3d8bbwe"));
        assert!(
            parse_store_discovery("{\"found\":false,\"packages\":[]}").is_none(),
            "未安装时不应产生候选"
        );
        assert!(parse_store_discovery("not json").is_none());
    }
}
