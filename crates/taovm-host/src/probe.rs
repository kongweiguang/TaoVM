// @author kongweiguang

//! 统一探测入口。
//!
//! UI 与 CLI 只需要构造 [`ProbeOptions`] 并调用 [`HostProbe::probe`]；需要后台可
//! 取消时调用 [`HostProbe::probe_with_cancel`]。所有分区失败都降级为 `Unknown`
//! 并保留原因，只有取消、整体超时和入口参数错误才返回 [`ProbeError`]。

use crate::CancelToken;
use crate::compat::{CompatInput, build_advisories};
use crate::error::ProbeError;
use crate::firmware::inspect_firmware;
use crate::powershell::{ScriptFailure, discover_script_host, run_script};
use crate::runtime::inspect_runtime;
use crate::script::{
    SECURITY_SCRIPT, SYSTEM_SCRIPT, VULKAN_SCRIPT, map_security, map_system, map_vulkan,
    parse_security, parse_system, parse_vulkan, unmeasured_snapshot,
};
use crate::{DiskSource, HostReport, Outcome, REPORT_SCHEMA};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use taovm_application::host::MAX_FIRMWARE_PATHS;

/// 探测参数。默认超时足够覆盖 PowerShell 首次编译 C# 和 940 个文件哈希。
///
/// 显式传入的 `data_dir`、`runtime_dir` 与 `firmware_paths` 必须是绝对路径。
/// 适配器不再把相对路径拼到进程当前目录，避免 CLI/MCP 读到用户看不到的位置；
/// 不传 `data_dir` 时才按当前工作目录统计，并在报告中标注来源。
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    /// 数据盘统计目录；不传时使用当前工作目录，并在报告 `source` 中标注。
    /// 显式传入时必须是绝对路径。
    pub data_dir: Option<PathBuf>,
    /// 显式运行时目录；必须是绝对路径；不传则完全不读取任何运行时。
    pub runtime_dir: Option<PathBuf>,
    /// 显式固件文件；必须是绝对路径；可重复，上限为
    /// [`taovm_application::host::MAX_FIRMWARE_PATHS`]。只读取这些路径，不扫描其他目录。
    pub firmware_paths: Vec<PathBuf>,
    /// 单个 PowerShell 子进程超时。
    pub command_timeout: Duration,
    /// 整个探测的总超时，包含哈希与所有子进程。
    pub overall_timeout: Duration,
}

impl Default for ProbeOptions {
    /// 保守默认值：单命令 25 秒、总探测 120 秒；正常实测在十秒内完成。
    fn default() -> Self {
        Self {
            data_dir: None,
            runtime_dir: None,
            firmware_paths: Vec::new(),
            command_timeout: Duration::from_secs(25),
            overall_timeout: Duration::from_secs(120),
        }
    }
}

impl ProbeOptions {
    /// 创建默认参数。
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置数据盘统计目录。
    pub fn with_data_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(path.into());
        self
    }

    /// 设置显式运行时目录。
    pub fn with_runtime_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.runtime_dir = Some(path.into());
        self
    }

    /// 追加一个显式固件路径，可多次调用。
    pub fn with_firmware(mut self, path: impl Into<PathBuf>) -> Self {
        self.firmware_paths.push(path.into());
        self
    }

    /// 设置单个 PowerShell 子进程超时。
    pub fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    /// 设置整个探测的总超时。
    pub fn with_overall_timeout(mut self, timeout: Duration) -> Self {
        self.overall_timeout = timeout;
        self
    }
}

/// 可复用的宿主探测器。构造只保存参数，不产生 I/O；真正读取发生在 `probe*`。
#[derive(Debug, Clone)]
pub struct HostProbe {
    options: ProbeOptions,
}

impl HostProbe {
    /// 使用给定参数创建探测器。
    pub fn new(options: ProbeOptions) -> Self {
        Self { options }
    }

    /// 查看当前参数，UI 可据此展示“数据目录/运行时/固件”来源。
    pub fn options(&self) -> &ProbeOptions {
        &self.options
    }

    /// 执行一次探测。内部创建新的取消令牌，适合 CLI 或一次性诊断。
    pub fn probe(&self) -> Result<HostReport, ProbeError> {
        self.probe_with_cancel(&CancelToken::new())
    }

    /// 执行一次可取消探测。调用方可在另一个线程持有克隆的令牌并调用 `cancel()`。
    pub fn probe_with_cancel(&self, cancel: &CancelToken) -> Result<HostReport, ProbeError> {
        let started = Instant::now();
        let deadline = started
            .checked_add(self.options.overall_timeout)
            .ok_or_else(|| ProbeError::InvalidOptions("总超时过大，无法计算截止时间".to_owned()))?;
        ensure_cancel(cancel)?;
        ensure_time(deadline, "开始探测", self.options.overall_timeout)?;

        let (data_dir, data_source) = self.resolve_data_dir()?;
        let runtime_dir = self
            .options
            .runtime_dir
            .as_deref()
            .map(|path| require_absolute(path, "运行时目录"))
            .transpose()?;
        if self.options.firmware_paths.len() > MAX_FIRMWARE_PATHS {
            return Err(ProbeError::InvalidOptions(format!(
                "一次最多核验 {MAX_FIRMWARE_PATHS} 个固件文件，当前为 {} 个",
                self.options.firmware_paths.len()
            )));
        }
        let firmware_paths = self
            .options
            .firmware_paths
            .iter()
            .map(|path| require_absolute(path, "固件文件"))
            .collect::<Result<Vec<_>, _>>()?;

        let mut notes = base_notes();
        if data_source == DiskSource::CurrentDirectory {
            notes.push("未显式指定数据目录，按当前工作目录所在盘统计容量。".to_owned());
        }
        if runtime_dir.is_none() {
            notes.push("未传入运行时目录；未核验运行时版本与文件完整性。".to_owned());
        }
        if firmware_paths.is_empty() {
            notes.push("未传入固件路径；未计算独立固件 SHA-256。".to_owned());
        }

        let data_dir_os = data_dir.as_os_str();
        let env: [(&str, &OsStr); 1] = [("TAOVM_PROBE_DATA_DIR", data_dir_os)];
        let command_timeout = self.command_timeout(deadline, "选择 PowerShell")?;
        let script_host = match discover_script_host(command_timeout, cancel) {
            Ok(host) => {
                if host.kind.is_fallback() {
                    notes.push(
                        "未找到受信任的 PowerShell 7；已回退系统自带 Windows PowerShell 5.1。"
                            .to_owned(),
                    );
                }
                Some(host)
            }
            Err(ScriptFailure::Cancelled) => return Err(ProbeError::Cancelled),
            Err(failure) => {
                notes.push(format!("未找到可用的受信任 PowerShell: {failure}"));
                None
            }
        };

        let mut snapshot;
        let vulkan_result;
        if let Some(host) = &script_host {
            let command_timeout = self.command_timeout(deadline, "运行系统事实脚本")?;
            snapshot = match run_script(host, SYSTEM_SCRIPT, &env, command_timeout, cancel) {
                Ok(output) => match parse_system(&output.stdout) {
                    Ok(raw) => {
                        map_system(&raw, Some((output.host.as_str(), host.kind)), data_source)
                    }
                    Err(reason) => {
                        let detail = with_stderr(&reason, &output.stderr);
                        notes.push(format!("系统事实 JSON 无法使用: {detail}"));
                        unmeasured_snapshot(&detail)
                    }
                },
                Err(ScriptFailure::Cancelled) => return Err(ProbeError::Cancelled),
                Err(failure) => {
                    let reason = failure.to_string();
                    notes.push(format!("系统事实脚本失败: {reason}"));
                    unmeasured_snapshot(&reason)
                }
            };

            // 平台安全脚本独立运行：它的失败只把 platform_security 降级为
            // Unknown，不覆盖已取得的系统/内存/数据盘事实。
            let command_timeout = self.command_timeout(deadline, "运行平台安全脚本")?;
            snapshot.platform_security =
                match run_script(host, SECURITY_SCRIPT, &[], command_timeout, cancel) {
                    Ok(output) => match parse_security(&output.stdout) {
                        Ok(raw) => map_security(&raw),
                        Err(reason) => {
                            let detail = with_stderr(&reason, &output.stderr);
                            notes.push(format!("平台安全 JSON 无法使用: {detail}"));
                            Outcome::unknown(detail)
                        }
                    },
                    Err(ScriptFailure::Cancelled) => return Err(ProbeError::Cancelled),
                    Err(failure) => {
                        let reason = failure.to_string();
                        notes.push(format!("平台安全脚本失败: {reason}"));
                        Outcome::unknown(reason)
                    }
                };

            let command_timeout = self.command_timeout(deadline, "运行 Vulkan 枚举脚本")?;
            vulkan_result = match run_script(host, VULKAN_SCRIPT, &[], command_timeout, cancel) {
                Ok(output) => parse_vulkan(&output.stdout)
                    .map_err(|reason| with_stderr(&reason, &output.stderr)),
                Err(ScriptFailure::Cancelled) => return Err(ProbeError::Cancelled),
                Err(failure) => Err(failure.to_string()),
            };
        } else {
            let reason = "未找到受信任的 PowerShell 7 或 Windows PowerShell 5.1";
            snapshot = unmeasured_snapshot(reason);
            vulkan_result = Err(reason.to_owned());
        };
        let mut vulkan = map_vulkan(vulkan_result);
        // loader 已确认缺失时，Vulkan 脚本的“找不到 DLL”应归为不可用而不是未知。
        if let Outcome::Unavailable { reason } = &snapshot.graphics.vulkan_loader {
            vulkan = Outcome::unavailable(reason.clone());
        }
        snapshot.graphics.vulkan = vulkan;

        ensure_time(deadline, "核验运行时", self.options.overall_timeout)?;
        let runtime = match runtime_dir.as_deref() {
            Some(dir) => Some(inspect_runtime(dir, deadline, cancel)?),
            None => None,
        };

        ensure_time(deadline, "核验固件", self.options.overall_timeout)?;
        let mut firmware = Vec::with_capacity(firmware_paths.len());
        for path in &firmware_paths {
            ensure_cancel(cancel)?;
            ensure_time(deadline, "核验固件", self.options.overall_timeout)?;
            firmware.push(inspect_firmware(path, runtime.as_ref(), deadline, cancel)?);
        }

        let advisories = build_advisories(&CompatInput {
            host: &snapshot.host,
            cpu: &snapshot.cpu,
            memory: &snapshot.memory,
            data_disk: &snapshot.disk,
            whpx: &snapshot.whpx,
            graphics: &snapshot.graphics,
            network: &snapshot.network,
            runtime: runtime.as_ref(),
            firmware: &firmware,
        });

        let generated_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0);

        Ok(HostReport {
            schema: REPORT_SCHEMA.to_owned(),
            generated_at_unix_ms,
            duration_ms: started.elapsed().as_millis() as u64,
            host: snapshot.host,
            cpu: snapshot.cpu,
            memory: snapshot.memory,
            data_disk: snapshot.disk,
            whpx: snapshot.whpx,
            platform_security: snapshot.platform_security,
            graphics: snapshot.graphics,
            network: snapshot.network,
            runtime,
            firmware,
            advisories,
            notes,
        })
    }

    /// 解析数据目录及来源；不传时用当前工作目录，显式传入时必须是绝对路径。
    fn resolve_data_dir(&self) -> Result<(PathBuf, DiskSource), ProbeError> {
        match self.options.data_dir.as_deref() {
            Some(path) => Ok((require_absolute(path, "数据目录")?, DiskSource::Explicit)),
            None => {
                let current = std::env::current_dir().map_err(|source| ProbeError::Io {
                    stage: "读取当前工作目录",
                    source,
                })?;
                Ok((current, DiskSource::CurrentDirectory))
            }
        }
    }

    /// 计算本次子进程可用的超时：不突破总截止时间，也不超过单命令上限。
    fn command_timeout(
        &self,
        deadline: Instant,
        stage: &'static str,
    ) -> Result<Duration, ProbeError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ProbeError::TimedOut {
                stage,
                timeout: self.options.overall_timeout,
            });
        }
        Ok(remaining.min(self.options.command_timeout))
    }
}

/// 校验显式路径必须是绝对路径。
///
/// 适配器被 CLI/MCP 直接调用时也可能收到相对路径；把它拼到进程当前目录会让
/// 报告与实际读取位置不一致，因此这里直接拒绝，不做任何 CWD 拼接。
/// 是否存在的判断留给后续分区，避免把“尚不存在的目标”误报为参数错误。
fn require_absolute(path: &Path, stage: &'static str) -> Result<PathBuf, ProbeError> {
    if path.as_os_str().is_empty() {
        return Err(ProbeError::InvalidOptions("路径不能为空".to_owned()));
    }
    if !path.is_absolute() {
        return Err(ProbeError::InvalidOptions(format!(
            "{stage}必须是绝对路径：{}；不会相对当前工作目录解析",
            path.display()
        )));
    }
    Ok(path.to_path_buf())
}

/// 取消时立即返回；分区内部也会重复检查。
fn ensure_cancel(cancel: &CancelToken) -> Result<(), ProbeError> {
    if cancel.is_cancelled() {
        Err(ProbeError::Cancelled)
    } else {
        Ok(())
    }
}

/// 总截止时间已到则返回致命超时；单个子进程超时由分区自行降级。
fn ensure_time(
    deadline: Instant,
    stage: &'static str,
    overall: Duration,
) -> Result<(), ProbeError> {
    if Instant::now() >= deadline {
        Err(ProbeError::TimedOut {
            stage,
            timeout: overall,
        })
    } else {
        Ok(())
    }
}

/// 在解析错误后附上 PowerShell stderr 片段，便于定位 5.1/7.x 差异。
fn with_stderr(reason: &str, stderr: &str) -> String {
    let stderr = short(stderr.trim(), 200);
    if stderr.is_empty() {
        reason.to_owned()
    } else {
        format!("{reason}; stderr: {stderr}")
    }
}

/// 按字符截断长文本，避免中文被切在 UTF-8 中间。
fn short(text: &str, max_chars: usize) -> String {
    let mut output: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        output.push('…');
    }
    output
}

/// 固定说明：明确探测边界，避免把“测到”误解成“能启动”。
fn base_notes() -> Vec<String> {
    vec![
        "只读探测：未请求管理员权限、未安装驱动、未启动虚拟机、未执行运行时或固件中的任何二进制。".to_owned(),
        "PowerShell 只从受信任的 MSI/官方商店安装或系统自带 5.1 启动；不使用 PATH、当前工作目录或应用执行别名。".to_owned(),
        "WHPX 仅调用 WHvGetCapability(HypervisorPresent)；API 成功不等于虚拟机可启动。".to_owned(),
        "平台安全只读查询固件类型、Secure Boot 与 TPM 状态；宿主事实不代表来宾固件或组件已经核验。".to_owned(),
        "Vulkan 仅创建实例并枚举物理设备，未创建逻辑设备、未渲染；不证明 vGPU/Metal2Vulkan 可启动 macOS。".to_owned(),
        "NAT 使用 QEMU 用户态网络，不依赖宿主网卡或 Npcap；本次未建立网络，连通性未验证。".to_owned(),
        "报告不主动采集主机名、用户名、MAC、IP、网关、DNS、凭据或卷序列号；显式传入资产只保留末级名称与哈希。".to_owned(),
    ]
}
