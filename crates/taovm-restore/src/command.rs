// @author kongweiguang
//!
//! 真实调用的命令描述与 JSON 启动计划解析。
//!
//! 所有实际调用都表示为 `program + args[]`；本库只生成可核对的 argv，
//! 不在预检/准备路径里启动任何外部程序。
//! 从不经过 cmd.exe/PowerShell。路径参数始终是独立 argv 元素，带空格或中文也不会被
//! 二次解释。这里记录 preview.3 的两个入口：stela-dev 制作介质、stambha-engine
//! 生成 QEMU 启动计划；QEMU 本身的启动由 P08 执行。

use crate::error::{Error, ErrorCode, Result};
use crate::fsx::{ensure_regular_file, is_within, same_canonical_path, sha256_bytes};
use crate::layout::RecoveryLayout;
use crate::runtime::{
    FIRMWARE_CODE, FIRMWARE_EFI, FIRMWARE_VARS, QEMU_SYSTEM, STAMBHA_API, STAMBHA_ENGINE, STELA_DEV,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// 介质制作工具的超时；上游用 1 小时，机械硬盘实测约 20 分钟。
pub const MEDIA_PREPARE_TIMEOUT_MS: u64 = 60 * 60 * 1000;
/// boot-plan 只是生成 JSON，不应长时间运行。
pub const BOOT_PLAN_TIMEOUT_MS: u64 = 2 * 60 * 1000;

/// 恢复链路的三个阶段。`Restore` 无窗口；后两个阶段由运行时宿主窗口显示。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchPhase {
    Restore,
    FirstBoot,
    SetupAssistant,
}

impl LaunchPhase {
    /// 稳定的阶段名，用于日志、状态和 P08 接口。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Restore => "restore",
            Self::FirstBoot => "first_boot",
            Self::SetupAssistant => "setup_assistant",
        }
    }
}

/// P08 启动 QEMU 前必须落实的恢复期设备约束。数据化描述让 P08 可以独立实现
/// 参数改写，也便于在主控验收时逐项核对，而不是把规则藏在注释里。
///
/// 网络不在这里列字段：`-netdev` 的值只能来自本次启动已核对的 P04 投影
/// （`RecoveryLayout::p04().network()`），否则就会出现“需求里说开、计划里另一套”
/// 的第二份真相。切换只要写一个布尔值就能把监听面打开，这正是不能保留它的原因。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QemuRequirements {
    pub phase: LaunchPhase,
    pub display_none: bool,
    pub hosted_gpu: bool,
    pub no_reboot: bool,
    pub media_bus: String,
    pub qmp_socket: PathBuf,
}

impl QemuRequirements {
    /// 恢复阶段关闭宿主 GPU、追加 `-no-reboot`，防止安装器再次引导擦盘；
    /// 首次启动/设置助理启用宿主 GPU 的 `reims-graphics-pci` 路径。
    pub fn for_phase(phase: LaunchPhase, qmp_socket: &Path) -> Self {
        Self {
            phase,
            display_none: true,
            hosted_gpu: !matches!(phase, LaunchPhase::Restore),
            no_reboot: matches!(phase, LaunchPhase::Restore),
            media_bus: "nvme".to_string(),
            qmp_socket: qmp_socket.to_path_buf(),
        }
    }
}

/// 一个可执行文件调用。stdout/stderr 为 `None` 时表示由执行者捕获，否则追加写入文件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    /// 放在继承的 PATH 前面的目录，通常包含 runtime/bin 与 qemu/bin。
    pub path_prepend: Vec<PathBuf>,
    /// 显式覆盖的环境变量；执行者继承父环境但不得把凭据写进这里。
    pub env: BTreeMap<String, String>,
    pub stdout_path: Option<PathBuf>,
    pub stderr_path: Option<PathBuf>,
    pub timeout_ms: u64,
}

impl ProcessCommand {
    /// 渲染人类可读命令。仅用于展示/证据，绝不把该字符串交给 shell。
    pub fn display(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(quote_display(&self.program.to_string_lossy()));
        for arg in &self.args {
            parts.push(quote_display(arg));
        }
        parts.join(" ")
    }

    /// 计算“程序 + 参数 + 工作目录 + 环境”的稳定指纹，供 P08 证明实际跑的是
    /// 计划中的那一条命令；它不是 MAC，只用于一致性核对。
    pub fn fingerprint(&self) -> String {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"taovm-process-command-v1\0");
        push_field(&mut bytes, self.program.to_string_lossy().as_bytes());
        bytes.extend_from_slice(&(self.args.len() as u64).to_le_bytes());
        for arg in &self.args {
            push_field(&mut bytes, arg.as_bytes());
        }
        push_field(&mut bytes, self.cwd.to_string_lossy().as_bytes());
        bytes.extend_from_slice(&(self.path_prepend.len() as u64).to_le_bytes());
        for path in &self.path_prepend {
            push_field(&mut bytes, path.to_string_lossy().as_bytes());
        }
        bytes.extend_from_slice(&(self.env.len() as u64).to_le_bytes());
        for (key, value) in &self.env {
            push_field(&mut bytes, key.as_bytes());
            push_field(&mut bytes, value.as_bytes());
        }
        sha256_bytes(&bytes)
    }

    /// 检查描述本身是否可安全执行：绝对路径、参数无 NUL/换行、超时为正。
    pub fn validate(&self) -> Result<()> {
        if !self.program.is_absolute() || !self.cwd.is_absolute() {
            return Err(Error::new(
                ErrorCode::InvalidPath,
                "command program and working directory must be absolute",
            ));
        }
        if self.timeout_ms == 0 {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "command timeout must be greater than zero",
            ));
        }
        for arg in &self.args {
            if arg.contains('\0') || arg.contains('\n') || arg.contains('\r') {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "command argument contains NUL or a line break",
                ));
            }
        }
        Ok(())
    }
}

/// 展示用引号；不实现 shell 转义，因为执行路径根本不拼接字符串。
fn quote_display(value: &str) -> String {
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", value.replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

/// 长度前缀编码，避免 `ab`+`c` 与 `a`+`bc` 产生同一指纹。
fn push_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value);
}

/// 计算最终 QEMU argv 的稳定指纹，供 P08 在 `LaunchAck` 中证明实际参数。
/// 使用长度前缀，避免不同参数拼接后产生同一摘要；不是 MAC。
pub fn fingerprint_args(args: &[String]) -> String {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"taovm-qemu-args-v1\0");
    bytes.extend_from_slice(&(args.len() as u64).to_le_bytes());
    for arg in args {
        push_field(&mut bytes, arg.as_bytes());
    }
    sha256_bytes(&bytes)
}

/// 运行时命令所需路径。只做路径组合，不读取/执行任何文件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeCommandPaths {
    pub runtime_dir: PathBuf,
}

impl RuntimeCommandPaths {
    /// 从运行时根目录构造；预检已经校验过这些文件，这里仍在使用前做存在性检查。
    pub fn new(runtime_dir: &Path) -> Self {
        Self {
            runtime_dir: runtime_dir.to_path_buf(),
        }
    }

    /// `bin/stela-dev.exe`，介质制作入口。
    pub fn stela_dev(&self) -> PathBuf {
        self.join_relative(STELA_DEV)
    }

    /// `bin/stambha-engine.exe`，启动计划入口。
    pub fn engine(&self) -> PathBuf {
        self.join_relative(STAMBHA_ENGINE)
    }

    /// `qemu/bin/qemu-system-x86_64.exe`。
    pub fn qemu(&self) -> PathBuf {
        self.join_relative(QEMU_SYSTEM)
    }

    /// `firmware/stambha.efi`。
    pub fn firmware_efi(&self) -> PathBuf {
        self.join_relative(FIRMWARE_EFI)
    }

    /// `firmware/edk2-code.fd`。
    pub fn firmware_code(&self) -> PathBuf {
        self.join_relative(FIRMWARE_CODE)
    }

    /// `firmware/edk2-vars.fd`。
    pub fn firmware_vars(&self) -> PathBuf {
        self.join_relative(FIRMWARE_VARS)
    }

    /// 把清单风格的 `/` 相对路径逐段拼到运行时根，Windows 上统一显示反斜杠。
    fn join_relative(&self, relative: &str) -> PathBuf {
        relative
            .split('/')
            .fold(self.runtime_dir.clone(), |path, part| path.join(part))
    }

    /// 子进程 PATH 前置目录：runtime/bin 与 runtime/qemu/bin。
    fn path_prepend(&self) -> Vec<PathBuf> {
        vec![
            self.runtime_dir.join("bin"),
            self.runtime_dir.join("qemu").join("bin"),
        ]
    }
}

/// 已生成的介质路径。restore 用 installer/system，首次启动用 installed-boot/system。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPaths {
    pub installer_raw: PathBuf,
    pub system_raw: PathBuf,
    pub installed_boot: PathBuf,
}

/// 构造 preview.3 介质制作命令：
/// `stela-dev.exe hosted-install --ipsw <abs> --efi <runtime>/firmware/stambha.efi
///  --output <machine>/install [--development-restore]`。
/// 该命令会写数 GB 介质并联系 Apple 签名服务，P09 只生成描述，不执行。
pub fn build_media_prepare_command(
    machine: &RecoveryLayout,
    runtime: &RuntimeCommandPaths,
    ipsw: &Path,
    development_restore: bool,
) -> Result<ProcessCommand> {
    let program = runtime.stela_dev();
    ensure_regular_file(&program, "stela-dev executable")?;
    // 绝对化 IPSW，避免子进程按 cwd 解析相对路径；预检也使用同一规则。
    let ipsw = crate::fsx::absolutize(ipsw)?;
    let install_dir = machine.install_dir();
    if install_dir.exists() {
        return Err(Error::new(
            ErrorCode::MediaExists,
            format!(
                "media output already exists; refusing to overwrite: {}",
                install_dir.display()
            ),
        ));
    }
    let mut args = vec![
        "hosted-install".to_string(),
        "--ipsw".to_string(),
        ipsw.to_string_lossy().to_string(),
        "--efi".to_string(),
        runtime.firmware_efi().to_string_lossy().to_string(),
        "--output".to_string(),
        install_dir.to_string_lossy().to_string(),
    ];
    if development_restore {
        args.push("--development-restore".to_string());
    }
    let command = ProcessCommand {
        program,
        args,
        cwd: machine.recovery_dir().to_path_buf(),
        path_prepend: runtime.path_prepend(),
        env: machine_env(machine),
        stdout_path: Some(machine.media_stdout_log()),
        stderr_path: Some(machine.media_stderr_log()),
        timeout_ms: MEDIA_PREPARE_TIMEOUT_MS,
    };
    command.validate()?;
    Ok(command)
}

/// 构造 preview.3 启动计划命令。它只输出 JSON，不启动虚拟机：
/// `stambha-engine.exe boot-plan --qemu ... --firmware-code ... --firmware-vars ...
///  --vm-dir ... --memory-mib ... --cpus ... (--usb-image ... --disk ... | --boot-volume ... --disk ...)`.
/// 恢复阶段故意不传 `--boot-volume`，避免安装器再次引导擦盘。
pub fn build_boot_plan_command(
    machine: &RecoveryLayout,
    runtime: &RuntimeCommandPaths,
    cpus: u32,
    memory_mib: u64,
    phase: LaunchPhase,
    media: &MediaPaths,
) -> Result<ProcessCommand> {
    let program = runtime.engine();
    ensure_regular_file(&program, "stambha-engine executable")?;
    let mut args = vec![
        "boot-plan".to_string(),
        "--qemu".to_string(),
        runtime.qemu().to_string_lossy().to_string(),
        "--firmware-code".to_string(),
        runtime.firmware_code().to_string_lossy().to_string(),
        "--firmware-vars".to_string(),
        machine.firmware_vars().to_string_lossy().to_string(),
        "--vm-dir".to_string(),
        machine.recovery_dir().to_string_lossy().to_string(),
        "--memory-mib".to_string(),
        memory_mib.to_string(),
        "--cpus".to_string(),
        cpus.to_string(),
    ];
    match phase {
        LaunchPhase::Restore => {
            args.push("--usb-image".to_string());
            args.push(media.installer_raw.to_string_lossy().to_string());
            args.push("--disk".to_string());
            args.push(media.system_raw.to_string_lossy().to_string());
        }
        LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => {
            args.push("--boot-volume".to_string());
            args.push(media.installed_boot.to_string_lossy().to_string());
            args.push("--disk".to_string());
            args.push(media.system_raw.to_string_lossy().to_string());
        }
    }
    let command = ProcessCommand {
        program,
        args,
        cwd: machine.recovery_dir().to_path_buf(),
        path_prepend: runtime.path_prepend(),
        env: machine_env(machine),
        // stdout 是 P08 必须捕获并解析的 JSON 计划，不能写进日志后丢失。
        stdout_path: None,
        stderr_path: Some(
            machine
                .recovery_dir()
                .join(format!("boot-plan.{}.stderr.log", phase.as_str())),
        ),
        timeout_ms: BOOT_PLAN_TIMEOUT_MS,
    };
    command.validate()?;
    Ok(command)
}

/// 子进程环境隔离：TEMP/XDG 全部落在机器目录内，避免污染用户级目录。
/// 这里不写 PATH 值；执行器会把它作为前置目录合并到继承 PATH。
fn machine_env(machine: &RecoveryLayout) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "XDG_CONFIG_HOME".to_string(),
        machine.xdg_config_dir().to_string_lossy().to_string(),
    );
    env.insert(
        "XDG_DATA_HOME".to_string(),
        machine.xdg_data_dir().to_string_lossy().to_string(),
    );
    env.insert(
        "XDG_CACHE_HOME".to_string(),
        machine.xdg_cache_dir().to_string_lossy().to_string(),
    );
    for key in ["TEMP", "TMP", "TMPDIR"] {
        env.insert(
            key.to_string(),
            machine.temp_dir().to_string_lossy().to_string(),
        );
    }
    env
}

/// stambha-engine 输出的启动计划。字段名来自上游 `stambhaPlan` JSON。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPlan {
    #[serde(rename = "runtime_api")]
    pub runtime_api: String,
    #[serde(rename = "exe_path")]
    pub exe_path: PathBuf,
    pub args: Vec<String>,
    #[serde(rename = "work_dir")]
    pub work_dir: PathBuf,
    #[serde(rename = "serial_log")]
    pub serial_log: PathBuf,
}

/// 解析启动计划前必须知道的期望值，防止引擎返回另一台机器或其他 QEMU 的计划。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPlanExpectation {
    pub runtime_api: String,
    pub qemu_exe: PathBuf,
    pub work_dir: PathBuf,
    pub serial_log: PathBuf,
}

impl BootPlanExpectation {
    /// 为某台机器构造期望值；路径全部来自受控布局与运行时根。
    pub fn for_machine(machine: &RecoveryLayout, runtime: &RuntimeCommandPaths) -> Self {
        Self {
            runtime_api: STAMBHA_API.to_string(),
            qemu_exe: runtime.qemu(),
            work_dir: machine.recovery_dir().to_path_buf(),
            serial_log: machine.serial_log(),
        }
    }
}

/// 解析并校验 boot-plan JSON。路径用规范化比较，避免斜杠/大小写在 Windows 上误判。
pub fn parse_boot_plan(bytes: &[u8], expected: &BootPlanExpectation) -> Result<BootPlan> {
    let plan: BootPlan = serde_json::from_slice(bytes)
        .map_err(|e| Error::json("parse stambha boot-plan output", &e))?;
    if plan.runtime_api != expected.runtime_api {
        return Err(Error::new(
            ErrorCode::RuntimeApiMismatch,
            format!(
                "boot-plan API {:?} does not match {:?}",
                plan.runtime_api, expected.runtime_api
            ),
        ));
    }
    if plan.args.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "boot-plan returned no QEMU arguments",
        ));
    }
    for arg in &plan.args {
        if arg.contains('\0') || arg.contains('\n') || arg.contains('\r') {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "boot-plan returned an argument with NUL or a line break",
            ));
        }
    }
    if !same_canonical_path(&plan.exe_path, &expected.qemu_exe, "boot-plan QEMU path")? {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            format!(
                "boot-plan QEMU path {} does not match runtime {}",
                plan.exe_path.display(),
                expected.qemu_exe.display()
            ),
        ));
    }
    if !same_canonical_path(&plan.work_dir, &expected.work_dir, "boot-plan work dir")? {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            format!(
                "boot-plan work dir {} does not match machine {}",
                plan.work_dir.display(),
                expected.work_dir.display()
            ),
        ));
    }
    if !same_canonical_path(
        &plan.serial_log,
        &expected.serial_log,
        "boot-plan serial log",
    )? {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            format!(
                "boot-plan serial log {} does not match {}",
                plan.serial_log.display(),
                expected.serial_log.display()
            ),
        ));
    }
    Ok(plan)
}

/// 恢复阶段 QEMU 参数的硬性不变量，供 P08 在 spawn 前自检。
/// 只检查恢复必需项，不干涉 P08 追加的 QMP/调试参数。
pub fn validate_restore_qemu_args(args: &[String]) -> Result<()> {
    if !has_flag_value(args, "-display", "none") {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "restore QEMU plan must run with -display none",
        ));
    }
    if !args.iter().any(|arg| arg == "-no-reboot") {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "restore QEMU plan must include -no-reboot",
        ));
    }
    if !has_flag_value(args, "-netdev", "user,id=stela-net") {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "restore QEMU plan must include the stela-net user network",
        ));
    }
    let media_device = args.windows(2).any(|pair| {
        pair[0] == "-device"
            && pair[1].starts_with("nvme,drive=volume")
            && pair[1].contains("serial=STELAMEDIA")
            && pair[1].contains("bootindex=0")
    });
    if !media_device {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "restore QEMU plan must attach installer.raw as the NVMe STELAMEDIA boot device",
        ));
    }
    if args
        .iter()
        .any(|arg| arg.contains("usb-storage,drive=volume"))
    {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "restore QEMU plan still uses USB storage for the installer; preview.3 requires NVMe",
        ));
    }
    if args.iter().any(|arg| arg.contains("reims-graphics-pci")) {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "restore must not enable the hosted Reims GPU device",
        ));
    }
    Ok(())
}

/// 在成对参数中查找 `flag` 后紧跟的精确值；QEMU 参数是成对 argv，不做字符串拼接。
fn has_flag_value(args: &[String], flag: &str, value: &str) -> bool {
    args.windows(2)
        .any(|pair| pair[0] == flag && pair[1] == value)
}

/// 保留原有严格入口：未知阶段的调用方必须提供实际存在且不同于系统盘的安装盘。
pub fn validate_media_paths(machine: &RecoveryLayout, media: &MediaPaths) -> Result<()> {
    validate_media_paths_inner(machine, media, false)
}

/// 只有明确退场且处于后续启动阶段时，才允许安装盘缺席；恢复阶段仍必须
/// 检查真实安装盘，不能借退场标志跳过路径或同文件保护。
pub(crate) fn validate_media_paths_for_phase(
    machine: &RecoveryLayout,
    media: &MediaPaths,
    phase: LaunchPhase,
    installer_retired: bool,
) -> Result<()> {
    if phase == LaunchPhase::Restore && installer_retired {
        return Err(Error::new(
            ErrorCode::MediaFileMissing,
            "retired installer cannot be used for restore",
        ));
    }
    validate_media_paths_inner(machine, media, installer_retired)
}

/// 所有阶段都检查受控目录与启动卷；未退场的安装盘还须与系统盘逐一规范化比较。
fn validate_media_paths_inner(
    machine: &RecoveryLayout,
    media: &MediaPaths,
    installer_retired: bool,
) -> Result<()> {
    // 回执校验会把 install 目录规范化成 Windows 扩展路径；这里也规范化后再比较，
    // 避免 `C:\...` 与 `\\?\C:\...` 被误判为不同目录。
    let install =
        crate::fsx::canonicalize_existing(&machine.install_dir(), "media install directory")?;
    for path in [
        &media.installer_raw,
        &media.system_raw,
        &media.installed_boot,
    ] {
        if !is_within(&install, path) {
            return Err(Error::new(
                ErrorCode::PathEscape,
                format!(
                    "media path {} is outside {}",
                    path.display(),
                    install.display()
                ),
            ));
        }
    }
    if !media.installed_boot.is_dir() {
        return Err(Error::new(
            ErrorCode::MediaFileMissing,
            format!(
                "installed boot directory missing: {}",
                media.installed_boot.display()
            ),
        ));
    }
    if !installer_retired
        && same_canonical_path(&media.installer_raw, &media.system_raw, "media files")?
    {
        return Err(Error::new(
            ErrorCode::MediaReceiptMismatch,
            "installer.raw and system.raw must be different files",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证参数指纹对长度前缀敏感，避免不同参数拼接后撞同一摘要。
    #[test]
    fn fingerprint_is_unambiguous() {
        let mut first = ProcessCommand {
            program: PathBuf::from("C:/runtime/bin/tool.exe"),
            args: vec!["ab".into(), "c".into()],
            cwd: PathBuf::from("C:/vm"),
            path_prepend: vec![],
            env: BTreeMap::new(),
            stdout_path: None,
            stderr_path: None,
            timeout_ms: 1000,
        };
        let second = ProcessCommand {
            args: vec!["a".into(), "bc".into()],
            ..first.clone()
        };
        assert_ne!(first.fingerprint(), second.fingerprint());
        first.args = vec!["ab".into(), "c".into()];
        assert_eq!(first.fingerprint(), first.fingerprint());
    }

    /// 验证最终 QEMU argv 指纹对参数边界敏感，P08 不能把不同 argv 报成同一指纹。
    #[test]
    fn argv_fingerprint_is_unambiguous() {
        assert_ne!(
            fingerprint_args(&["ab".into(), "c".into()]),
            fingerprint_args(&["a".into(), "bc".into()])
        );
        assert_eq!(
            fingerprint_args(&["-display".into(), "none".into()]),
            fingerprint_args(&["-display".into(), "none".into()])
        );
    }

    /// 验证恢复必需参数缺失会被拒绝，防止 P08 用错误的显示/介质模式启动。
    #[test]
    fn restore_invariants_require_nvme_and_no_reboot() {
        let args = vec![
            "-display".to_string(),
            "none".to_string(),
            "-no-reboot".to_string(),
            "-netdev".to_string(),
            "user,id=stela-net".to_string(),
            "-device".to_string(),
            "nvme,drive=volume,serial=STELAMEDIA,bootindex=0".to_string(),
        ];
        validate_restore_qemu_args(&args).expect("valid");
        let mut bad = args.clone();
        bad.retain(|arg| arg != "-no-reboot");
        assert!(validate_restore_qemu_args(&bad).is_err());
    }
}
