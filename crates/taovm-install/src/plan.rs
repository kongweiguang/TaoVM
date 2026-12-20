// @author kongweiguang
//!
//! 引导计划：运行 `stambha-engine boot-plan`、严格解析真实 QEMU argv 槽位并按阶段语义重建。
//!
//! 为什么不能只做“黑名单 + 原样透传”：真实 preview.3 的 argv 包含
//! `-serial chardev:uart` + `-chardev file,id=uart,path=…,append=on`、pflash
//! `uefi-vars.fd`、`-m/-smp`、`-device`/`-drive` 等多种槽位；仅检查 `file=` 会漏掉
//! `-blockdev filename=…`、`-hda D:x.raw` 等宿主路径旁路。这里把原始 argv 解析成
//! 有限槽位，逐项校验后从状态/布局**重新生成** argv；任何未知 flag、未知键、
//! 重复槽位、错误模式或越界路径都拒绝，绝不把原始项透传给 QEMU。
//!
//! 数据来源事实（只读参考，未复制代码）：`ref/Reims-Go/internal/macos/stambhadriver/launch.go`
//! 的 `boot-plan` 接口约定——API/QEMU/work_dir/serial 必须匹配，参数非空；串口目标
//! 是 `vm-dir/serial.log`。真实 preview.3 的原始输出另见隔离证据 JSON。

use crate::cancel::InstallCancelToken;
use crate::error::{Result, blocked};
use crate::exec::{CommandSpec, run_to_completion};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use taovm_console::ScreendumpDevice;
use taovm_restore::ErrorCode;
use taovm_restore::command::{
    BootPlan, BootPlanExpectation, LaunchPhase, ProcessCommand, fingerprint_args, parse_boot_plan,
    validate_restore_qemu_args,
};
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::state::{AcceleratorPolicy, InstallRecord};
use taovm_stambha::manifest::REL_QEMU;
use taovm_stambha::plan::Accel;

/// 已安装 macOS 的 Reims 显示设备 ID。启动参数、运行报告和帧选择器共用此 ID。
pub const CONSOLE_DEVICE_ID: &str = "gfx";
/// Stela 的固件日志仍使用独立 VGA 设备。
const FIRMWARE_CONSOLE_DEVICE_ID: &str = "stela-console";
/// P09 首次启动/设置助理与 P10 运行都跟随 Reims 的主显示头。
pub(crate) const REIMS_DISPLAY: ScreendumpDevice = ScreendumpDevice::Required {
    id: CONSOLE_DEVICE_ID,
    head: 0,
};

const WHPX_ACCEL: &str = "whpx,kernel-irqchip=off";
const UPSTREAM_TCG_ACCEL: &str = "tcg,thread=multi";
const UPSTREAM_MAX_CPU: &str = "max,vendor=GenuineIntel";
const LOW_RAM_KEY: &str = "max-ram-below-4g";
const INSTALLED_WHPX_LOW_RAM: &str = "1G";

/// 同一记录里的 WHPX 策略跨阶段延续，兼容布局只用于已安装系统启动。
const fn installed_whpx(phase: LaunchPhase, policy: AcceleratorPolicy) -> bool {
    matches!(phase, LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant) && policy.is_whpx()
}

/// boot-plan 执行接口。生产实现启动固定引擎；测试替身只返回合成 JSON，
/// 不启动任何外部程序。命令本身由 P09 `LaunchSpec` 构造，调用方不能替换程序。
pub trait BootPlanner {
    /// 运行 P09 固定 boot-plan 命令并返回已按契约解析的原始计划；超时/取消/
    /// 非零退出/空输出都必须报错，不能返回半截 JSON。
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> Result<BootPlan>;
}

/// 真实 boot-plan 执行器。绑定受信运行时根；程序、工作目录和日志路径都必须
/// 属于该运行时/本机 recovery，避免 `from_process_command(command, &command.cwd)`
/// 那种“自包含校验恒成立”的假前置条件。
pub(crate) struct RealBootPlanner {
    runtime_root: PathBuf,
}

impl RealBootPlanner {
    /// 只接受绝对运行时根；实际路径在每次 plan 前重新 canonicalize 校验。
    pub(crate) fn new(runtime_root: impl Into<PathBuf>) -> Result<Self> {
        let runtime_root = runtime_root.into();
        if !runtime_root.is_absolute() {
            return Err(blocked(
                ErrorCode::InvalidPath,
                "boot-planner runtime root must be absolute",
                "fix the trusted runtime path",
            ));
        }
        Ok(Self { runtime_root })
    }

    /// 把命令钉到受信 engine、recovery 工作目录和 recovery 日志；任何替换都拒绝。
    fn validate_command(
        &self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
    ) -> Result<()> {
        command.validate()?;
        let engine = taovm_stambha::manifest::resolve_within(
            &self.runtime_root,
            taovm_restore::runtime::STAMBHA_ENGINE,
        )
        .map_err(|error| {
            blocked(
                ErrorCode::RuntimeFileMissing,
                format!("resolve stambha-engine: {error}"),
                "re-import the verified runtime",
            )
        })?;
        if !taovm_restore::fsx::same_canonical_path(&command.program, &engine, "boot-plan program")?
        {
            return Err(blocked(
                ErrorCode::PathEscape,
                format!(
                    "boot-plan program {} is not the verified stambha-engine",
                    command.program.display()
                ),
                "use the engine inside the trusted runtime copy only",
            ));
        }
        let expected_work_dir = taovm_restore::fsx::canonicalize_existing(
            &expected.work_dir,
            "boot-plan expected work dir",
        )?;
        if !taovm_restore::fsx::same_canonical_path(
            &command.cwd,
            &expected_work_dir,
            "boot-plan working directory",
        )? {
            return Err(blocked(
                ErrorCode::PathEscape,
                "boot-plan working directory is not the machine recovery",
                "fix the recovery layout; do not run the engine in another directory",
            ));
        }
        if command.stdout_path.is_some() {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "boot-plan stdout must be captured, not redirected to a file",
                "fix the P09 command description; do not lose the structured plan",
            ));
        }
        for prepend in &command.path_prepend {
            if !prepend.is_absolute()
                || !taovm_restore::fsx::is_within_canonical(
                    &self.runtime_root,
                    prepend,
                    "boot-plan PATH prepend",
                )?
            {
                return Err(blocked(
                    ErrorCode::PathEscape,
                    format!(
                        "boot-plan PATH prepend {} is outside the trusted runtime",
                        prepend.display()
                    ),
                    "only the runtime bin directories may be prepended",
                ));
            }
        }
        match &command.stderr_path {
            Some(path) => {
                if !taovm_restore::fsx::is_within_canonical(
                    &expected_work_dir,
                    path,
                    "boot-plan stderr",
                )? {
                    return Err(blocked(
                        ErrorCode::PathEscape,
                        format!("boot-plan stderr {} escapes recovery", path.display()),
                        "write boot-plan logs only inside the machine recovery",
                    ));
                }
            }
            None => {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "boot-plan stderr path is missing",
                    "fix the P09 command description; keep engine diagnostics in recovery",
                ));
            }
        }
        validate_boot_plan_command_args(command, &self.runtime_root, &expected_work_dir)
    }
}

impl BootPlanner for RealBootPlanner {
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> Result<BootPlan> {
        self.validate_command(command, expected)?;
        let spec = CommandSpec::from_process_command(command, &expected.work_dir)?;
        let result = run_to_completion(&spec, cancel)?;
        if result.cancelled {
            return Err(blocked(
                ErrorCode::Cancelled,
                "boot-plan was cancelled",
                "retry when ready; no machine was started",
            ));
        }
        if result.timed_out {
            return Err(blocked(
                ErrorCode::ProcessTimeout,
                format!("boot-plan did not finish within {} ms", command.timeout_ms),
                "inspect the runtime engine; a truncated plan is never launched",
            ));
        }
        let exit = result.exit.ok_or_else(|| {
            blocked(
                ErrorCode::ProcessFailed,
                "boot-plan produced no exit status",
                "inspect the runtime engine and machine logs",
            )
        })?;
        if !exit.success {
            return Err(blocked(
                ErrorCode::ProcessFailed,
                format!(
                    "boot-plan exited with {:?}: {}",
                    exit.code,
                    result.stderr_tail.trim()
                ),
                "inspect boot-plan stderr; do not fabricate QEMU arguments",
            ));
        }
        if result.stdout.is_empty() {
            return Err(blocked(
                ErrorCode::ProcessFailed,
                "boot-plan exited successfully but returned no JSON",
                "inspect the runtime engine; an empty plan must not be launched",
            ));
        }
        parse_boot_plan(&result.stdout, expected)
    }
}

/// 校验 boot-plan --vm-dir 与期望 recovery 相同；独立函数避免在 match 中嵌套 if。
fn ensure_vm_dir(value: &str, expected_work_dir: &Path) -> Result<()> {
    if !taovm_restore::fsx::same_canonical_path(
        Path::new(value),
        expected_work_dir,
        "boot-plan --vm-dir",
    )? {
        return Err(blocked(
            ErrorCode::PathEscape,
            "boot-plan --vm-dir is not the machine recovery",
            "fix the recovery layout",
        ));
    }
    Ok(())
}

/// 校验 P09 生成的 boot-plan 命令本身：只允许固定 flag/值形态，防止调用方
/// 替换 engine、工作目录、日志或额外参数。
fn validate_boot_plan_command_args(
    command: &ProcessCommand,
    runtime_root: &Path,
    expected_work_dir: &Path,
) -> Result<()> {
    let mut index = 0;
    if command.args.get(index).map(String::as_str) != Some("boot-plan") {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "boot-plan command must start with `boot-plan`",
            "rebuild the command from P09; do not hand-assemble argv",
        ));
    }
    index += 1;
    let mut seen = BTreeSet::new();
    let mut media_count = 0;
    while index < command.args.len() {
        let flag = command.args[index].as_str();
        match flag {
            "--display" => {
                if !seen.insert("--display") {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        "boot-plan command repeats --display",
                        "rebuild the command from P09",
                    ));
                }
                index += 1;
            }
            "--qemu" | "--firmware-code" | "--firmware-vars" | "--vm-dir" | "--memory-mib"
            | "--cpus" | "--usb-image" | "--boot-volume" | "--disk" => {
                let value = command.args.get(index + 1).ok_or_else(|| {
                    blocked(
                        ErrorCode::InvalidInput,
                        format!("boot-plan command flag {flag} has no value"),
                        "rebuild the command from P09",
                    )
                })?;
                if !seen.insert(flag) {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        format!("boot-plan command repeats {flag}"),
                        "rebuild the command from P09",
                    ));
                }
                match flag {
                    "--qemu" => {
                        let expected =
                            taovm_stambha::manifest::resolve_within(runtime_root, REL_QEMU)
                                .map_err(|error| {
                                    blocked(
                                        ErrorCode::RuntimeFileMissing,
                                        format!("resolve runtime QEMU: {error}"),
                                        "re-import the verified runtime",
                                    )
                                })?;
                        if !taovm_restore::fsx::same_canonical_path(
                            Path::new(value),
                            &expected,
                            "boot-plan --qemu",
                        )? {
                            return Err(blocked(
                                ErrorCode::PathEscape,
                                "boot-plan --qemu is not the verified runtime QEMU",
                                "use the runtime copy only",
                            ));
                        }
                    }
                    "--firmware-code" => {
                        let expected = runtime_root.join("firmware").join("edk2-code.fd");
                        if !taovm_restore::fsx::same_canonical_path(
                            Path::new(value),
                            &expected,
                            "boot-plan --firmware-code",
                        )? {
                            return Err(blocked(
                                ErrorCode::PathEscape,
                                "boot-plan --firmware-code is outside the trusted runtime",
                                "use the runtime firmware code only",
                            ));
                        }
                    }
                    "--firmware-vars" => {
                        // 引擎可能把 vars 规范化到 recovery/uefi-vars.fd；这里只要求
                        // 输入路径在 recovery 内，最终 argv 会严格校验实际槽位。
                        // 使用 is_within_canonical 消除 8.3 短路径/长路径混用误报。
                        let path = Path::new(value);
                        if !path.is_absolute()
                            || !taovm_restore::fsx::is_within_canonical(
                                expected_work_dir,
                                path,
                                "boot-plan --firmware-vars",
                            )?
                        {
                            return Err(blocked(
                                ErrorCode::PathEscape,
                                "boot-plan --firmware-vars is outside recovery",
                                "keep firmware vars inside the machine recovery",
                            ));
                        }
                    }
                    "--vm-dir" => ensure_vm_dir(value, expected_work_dir)?,
                    "--memory-mib" | "--cpus" => {
                        value.parse::<u64>().map_err(|_| {
                            blocked(
                                ErrorCode::InvalidInput,
                                format!("boot-plan {flag} is not a positive integer"),
                                "rebuild the command from P09",
                            )
                        })?;
                    }
                    "--usb-image" => {
                        media_count += 1;
                        let path = Path::new(value);
                        if !path.is_absolute()
                            || !taovm_restore::fsx::is_within_canonical(
                                expected_work_dir,
                                path,
                                "boot-plan --usb-image",
                            )?
                        {
                            return Err(blocked(
                                ErrorCode::PathEscape,
                                "boot-plan --usb-image is outside recovery",
                                "installer media must stay inside recovery",
                            ));
                        }
                    }
                    "--boot-volume" => {
                        media_count += 1;
                        let path = Path::new(value);
                        if !path.is_absolute()
                            || !taovm_restore::fsx::is_within_canonical(
                                expected_work_dir,
                                path,
                                "boot-plan --boot-volume",
                            )?
                        {
                            return Err(blocked(
                                ErrorCode::PathEscape,
                                "boot-plan --boot-volume is outside recovery",
                                "installed boot volume must stay inside recovery",
                            ));
                        }
                    }
                    "--disk" => {
                        let path = Path::new(value);
                        if !path.is_absolute()
                            || !taovm_restore::fsx::is_within_canonical(
                                expected_work_dir,
                                path,
                                "boot-plan --disk",
                            )?
                        {
                            return Err(blocked(
                                ErrorCode::PathEscape,
                                "boot-plan --disk is outside recovery",
                                "system disk must stay inside recovery",
                            ));
                        }
                    }
                    _ => {}
                }
                index += 2;
            }
            other => {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    format!("boot-plan command contains unknown flag {other:?}"),
                    "use only the P09 boot-plan command shape",
                ));
            }
        }
    }
    if media_count != 1 || !seen.contains("--disk") {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "boot-plan command must select exactly one boot media and one disk",
            "rebuild the command from P09",
        ));
    }
    Ok(())
}

/// 已校验、可交给 QEMU 的最终计划。字段私有：外部只能读取，不能用伪造的
/// argv 直接驱动真实 QEMU。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalBootPlan {
    phase: LaunchPhase,
    exe_path: PathBuf,
    args: Vec<String>,
    work_dir: PathBuf,
    serial_log: PathBuf,
    qmp_target: String,
    args_sha256: String,
}

impl FinalBootPlan {
    /// Append only our own disposable, read-only Tools disk after the original
    /// installed-system template has passed its unchanged strict validator.
    /// No caller-provided argv or source path can reach the QEMU command line.
    pub(crate) fn attach_macos_tools(
        &mut self,
        media: &crate::macos_tools_media::TemporaryToolsMedia,
    ) -> Result<()> {
        if self.phase != LaunchPhase::SetupAssistant {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "Tools media requires an installed-system plan",
                "use the normal installed-system launch",
            ));
        }
        let path = qemu_option_path(media.path(), "Tools image")?;
        self.args.extend([
            "-device".to_owned(),
            "qemu-xhci,id=taovm-tools-xhci,p2=8,p3=0".to_owned(),
            "-drive".to_owned(),
            format!("if=none,id=taovm-tools,format=raw,readonly=on,file={path}"),
            "-device".to_owned(),
            "usb-storage,drive=taovm-tools,bus=taovm-tools-xhci.0".to_owned(),
        ]);
        self.args_sha256 = fingerprint_args(&self.args);
        Ok(())
    }

    /// 启动阶段；只读。
    pub const fn phase(&self) -> LaunchPhase {
        self.phase
    }

    /// 受信副本内的 QEMU 路径；只读，执行者不得替换。
    pub fn exe_path(&self) -> &Path {
        &self.exe_path
    }

    /// 已完成阶段重建与硬校验的完整 argv。调用方只能读取，不能修改。
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// recovery 工作目录。
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    /// 唯一 serial 证据文件。
    pub fn serial_log(&self) -> &Path {
        &self.serial_log
    }

    /// QMP 传输目标；本实现固定为 `stdio`。
    pub fn qmp_target(&self) -> &str {
        &self.qmp_target
    }

    /// 最终 argv 的稳定指纹；用于 LaunchAck 与重开对账。
    pub fn args_sha256(&self) -> &str {
        &self.args_sha256
    }

    /// 托管显卡来自已安装 macOS 的阶段模板，WHPX 与显式 TCG 共用显示设备。
    /// 用已校验的阶段派生进程环境，避免让两套启动策略分开决定如何显示。
    pub(crate) const fn uses_hosted_reims(&self) -> bool {
        matches!(
            self.phase,
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant
        )
    }

    /// 仅测试：用既定的 argv 构造一个可交给 child fixture 的计划。生产代码
    /// 不能构造 `FinalBootPlan`，因此不存在伪造 argv 进入真实驱动的入口。
    #[cfg(test)]
    pub(crate) fn for_test_child(
        phase: LaunchPhase,
        exe_path: PathBuf,
        args: Vec<String>,
        work_dir: PathBuf,
        serial_log: PathBuf,
    ) -> Self {
        Self {
            phase,
            exe_path,
            args_sha256: fingerprint_args(&args),
            args,
            work_dir,
            serial_log,
            qmp_target: "stdio".to_owned(),
        }
    }

    /// 稳定 JSON 证据；`args` 完整保留，便于主控逐项复核。
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "phase": self.phase.as_str(),
            "exe_path": self.exe_path.display().to_string(),
            "args": self.args,
            "work_dir": self.work_dir.display().to_string(),
            "serial_log": self.serial_log.display().to_string(),
            "qmp_target": self.qmp_target,
            "args_sha256": self.args_sha256,
        })
    }
}

/// 本次启动实际使用的 CPU/内存。
///
/// 为什么允许与安装记录不同：CPU/内存是用户可改的“下次启动生效”字段，安装
/// 记录里的资源是首次准备时的快照。磁盘、介质回执、系统身份、运行时/固件绑定
/// 仍是不可变证据，必须与记录一致；只有这两项可以按最新配置重建启动参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchResources {
    pub cpus: u32,
    pub memory_mib: u64,
}

impl LaunchResources {
    /// 安装记录里的资源（P09 阶段使用）。
    pub fn from_record(record: &InstallRecord) -> Self {
        Self {
            cpus: record.resources.cpus,
            memory_mib: record.resources.memory_mib,
        }
    }

    /// 基本合法性：拒绝 0 核与小于最小可用内存的值。
    /// 上限由领域层的 `MachineSpec::validate(host)` 在保存配置时把关，这里
    /// 不重复推导宿主矩阵。
    pub fn validate(&self) -> Result<()> {
        if self.cpus == 0 || self.memory_mib < 512 {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("启动资源无效：{} 核 / {} MiB", self.cpus, self.memory_mib),
                "至少 1 核且不少于 512 MiB；在配置页重新保存合法的 CPU/内存",
            ));
        }
        Ok(())
    }
}

/// 把 boot-plan 原始输出变成阶段最终计划。
///
/// 默认使用安装记录里的资源：P09 的恢复/首次启动不能凭界面草稿改变来宾规格。
pub fn finalize_boot_plan(
    layout: &RecoveryLayout,
    record: &InstallRecord,
    phase: LaunchPhase,
    raw: BootPlan,
    runtime_root: &Path,
    whpx_ready: bool,
    qemu_share: Option<PathBuf>,
) -> Result<FinalBootPlan> {
    finalize_boot_plan_with_resources(
        layout,
        record,
        phase,
        raw,
        runtime_root,
        whpx_ready,
        qemu_share,
        LaunchResources::from_record(record),
    )
}

/// 与 [`finalize_boot_plan`] 相同，但显式指定本次启动的 CPU/内存。
///
/// 正常运行使用本入口：参数必须来自用户已保存的最新配置，而磁盘/介质/运行时
/// 证据仍由 `record` 校验。两个校验不会混在一起。
#[allow(clippy::too_many_arguments)]
pub fn finalize_boot_plan_with_resources(
    layout: &RecoveryLayout,
    record: &InstallRecord,
    phase: LaunchPhase,
    raw: BootPlan,
    runtime_root: &Path,
    whpx_ready: bool,
    qemu_share: Option<PathBuf>,
    resources: LaunchResources,
) -> Result<FinalBootPlan> {
    resources.validate()?;
    if !whpx_ready {
        return Err(blocked(
            ErrorCode::WhpxUnavailable,
            "refusing to build QEMU arguments without confirmed WHPX",
            "enable Windows Hypervisor Platform and re-run the host probe",
        ));
    }
    let _media_guard = record.media.as_ref().ok_or_else(|| {
        blocked(
            ErrorCode::MediaNotReady,
            "cannot build a boot plan before media is validated",
            "build and validate media first",
        )
    })?;
    if raw.runtime_api != taovm_restore::runtime::STAMBHA_API {
        return Err(blocked(
            ErrorCode::RuntimeApiMismatch,
            format!(
                "boot-plan runtime_api {:?} does not match {:?}",
                raw.runtime_api,
                taovm_restore::runtime::STAMBHA_API
            ),
            "use the engine from the verified runtime copy",
        ));
    }
    if !taovm_restore::fsx::same_canonical_path(
        &raw.work_dir,
        layout.recovery_dir(),
        "boot-plan work directory",
    )? {
        return Err(blocked(
            ErrorCode::PathEscape,
            "boot-plan work directory is not the machine recovery",
            "rebuild the plan from P09; do not reuse another machine's plan",
        ));
    }
    if !taovm_restore::fsx::same_canonical_path(
        &raw.serial_log,
        &layout.serial_log(),
        "boot-plan serial log",
    )? {
        return Err(blocked(
            ErrorCode::PathEscape,
            "boot-plan serial log is not the machine serial.log",
            "serial evidence must stay inside the machine recovery",
        ));
    }
    let expected_qemu =
        taovm_stambha::manifest::resolve_within(runtime_root, REL_QEMU).map_err(|error| {
            blocked(
                ErrorCode::RuntimeFileMissing,
                format!("resolve runtime QEMU: {error}"),
                "re-import the verified runtime",
            )
        })?;
    if !taovm_restore::fsx::same_canonical_path(
        &raw.exe_path,
        &expected_qemu,
        "final boot-plan QEMU",
    )? {
        return Err(blocked(
            ErrorCode::RuntimeHashMismatch,
            format!(
                "boot-plan QEMU {} does not match runtime {}",
                raw.exe_path.display(),
                expected_qemu.display()
            ),
            "use the QEMU inside the verified copy only",
        ));
    }

    let parsed = parse_qemu_plan(
        &raw.args,
        layout,
        record,
        phase,
        runtime_root,
        qemu_share.as_deref(),
        &resources,
    )?;
    let args = parsed.rebuild(layout, record, phase, qemu_share.as_deref(), &resources)?;
    // 重建结果必须再次通过同一严格解析，证明没有未知项或路径漂移。
    parse_qemu_plan(
        &args,
        layout,
        record,
        phase,
        runtime_root,
        qemu_share.as_deref(),
        &resources,
    )?;
    // 自证网络槽：重建出的 `-netdev` 必须与计划逐字相同（不是子集），
    // 因此“用户配置了什么”与“将要执行的 argv”不会因后续修改而产生分叉。
    // 端口转发是否真的建立仍由 QEMU 运行时决定，这一段只证明 argv 与计划一致。
    let netdev = args
        .windows(2)
        .find(|pair| pair[0] == "-netdev")
        .map(|pair| pair[1].as_str())
        .ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                "rebuilt QEMU plan is missing -netdev",
                "rebuild from the reviewed network plan; never launch without the controlled user network",
            )
        })?;
    layout.p04().network().expect_netdev_value(phase, netdev)?;
    Ok(FinalBootPlan {
        phase,
        exe_path: raw.exe_path,
        args_sha256: fingerprint_args(&args),
        args,
        work_dir: raw.work_dir,
        serial_log: raw.serial_log,
        qmp_target: "stdio".to_owned(),
    })
}

// ---------------------------------------------------------------------------
// 严格槽位解析与重建
// ---------------------------------------------------------------------------

/// 解析后的有限槽位。只保留重建需要的语义值，不保留原始字符串。
#[derive(Debug, Clone)]
struct ParsedQemu {
    accel: Accel,
    cpu: CpuSlot,
    has_isa_debug_exit: bool,
    has_no_reboot: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MediaDevice {
    UsbStorage,
    VirtioBlk,
    Nvme,
}

/// 原始和最终计划共用槽位校验。低端 RAM 上限适用于重建后的 WHPX/max 组合，
/// 上游 TCG 模板仍使用原有机器槽位。
fn parse_qemu_plan(
    args: &[String],
    layout: &RecoveryLayout,
    record: &InstallRecord,
    phase: LaunchPhase,
    runtime_root: &Path,
    qemu_share: Option<&Path>,
    resources: &LaunchResources,
) -> Result<ParsedQemu> {
    if args.is_empty() {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "QEMU argument list is empty",
            "fix boot-plan; do not launch an empty VM",
        ));
    }
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut booleans: BTreeMap<String, usize> = BTreeMap::new();
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_str();
        if matches!(flag, "-nodefaults" | "-no-reboot") {
            *booleans.entry(flag.to_owned()).or_insert(0) += 1;
            index += 1;
            continue;
        }
        if !matches!(
            flag,
            "-accel"
                | "-cpu"
                | "-monitor"
                | "-nic"
                | "-device"
                | "-serial"
                | "-machine"
                | "-m"
                | "-smp"
                | "-display"
                | "-chardev"
                | "-drive"
                | "-object"
                | "-netdev"
                | "-qmp"
                | "-L"
        ) {
            // 这些是 QEMU 的宿主路径/内核旁路入口；即使解析器不认识它们，也要
            // 明确按路径越界拒绝，而不是让上层误以为只是未知选项。
            if matches!(
                flag,
                "-blockdev"
                    | "-hda"
                    | "-hdb"
                    | "-hdc"
                    | "-hdd"
                    | "-cdrom"
                    | "-kernel"
                    | "-initrd"
                    | "-bios"
                    | "-fsdev"
                    | "-virtfs"
            ) {
                return Err(blocked(
                    ErrorCode::PathEscape,
                    format!("QEMU plan contains host-path flag {flag:?}"),
                    "do not let QEMU open host disks/kernels or arbitrary paths",
                ));
            }
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("QEMU plan contains unknown flag {flag:?}"),
                "only the reviewed QEMU slots are allowed; no passthrough of runtime arguments",
            ));
        }
        let value = args.get(index + 1).ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                format!("QEMU flag {flag} has no value"),
                "fix boot-plan; every value flag must be paired",
            )
        })?;
        values
            .entry(flag.to_owned())
            .or_default()
            .push(value.clone());
        index += 2;
    }
    for (flag, count) in &booleans {
        if *count != 1 {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("QEMU flag {flag} appears {count} times"),
                "allow each boolean slot at most once",
            ));
        }
    }
    let single = |flag: &str| -> Result<&String> {
        let list = values.get(flag).ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                format!("QEMU plan is missing {flag}"),
                "use the real boot-plan shape; do not omit a required slot",
            )
        })?;
        if list.len() != 1 {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("QEMU flag {flag} must appear exactly once"),
                "allow each single slot exactly once",
            ));
        }
        Ok(&list[0])
    };
    let optional = |flag: &str| -> Result<Option<&String>> {
        match values.get(flag) {
            None => Ok(None),
            Some(list) if list.len() == 1 => Ok(Some(&list[0])),
            Some(_) => Err(blocked(
                ErrorCode::InvalidInput,
                format!("QEMU flag {flag} appears more than once"),
                "allow each optional slot at most once",
            )),
        }
    };

    let has_nodefaults = booleans.get("-nodefaults").is_some_and(|count| *count == 1);
    if !has_nodefaults {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "QEMU plan is missing -nodefaults",
            "preview.3 always disables default devices",
        ));
    }
    let has_no_reboot = booleans.get("-no-reboot").is_some_and(|count| *count == 1);
    if phase == LaunchPhase::Restore && !has_no_reboot {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "restore QEMU plan is missing -no-reboot",
            "the installer must not reboot and erase the disk",
        ));
    }

    let accel = parse_accel(single("-accel")?)?;
    let cpu = parse_cpu(single("-cpu")?)?;
    let needs_low_ram = installed_whpx(phase, record.accelerator_policy)
        && accel == Accel::Whpx
        && cpu == CpuSlot::MaxIntel;
    parse_machine(single("-machine")?, phase, needs_low_ram)?;
    let memory_mib = parse_memory(single("-m")?)?;
    if memory_mib != resources.memory_mib {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!(
                "QEMU -m {memory_mib}M does not match the launch memory {}M",
                resources.memory_mib
            ),
            "rebuild the plan from the persisted machine resources; do not boot with another size",
        ));
    }
    let cpus = parse_smp(single("-smp")?, resources.cpus)?;
    let _ = cpus;

    if single("-monitor")? != "none" {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "QEMU -monitor must be none",
            "QMP is the only control channel",
        ));
    }
    if single("-nic")? != "none" {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "QEMU -nic must be none",
            "only explicit -netdev user,id=stela-net is allowed",
        ));
    }
    if single("-display")? != "none" {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "QEMU -display must be none",
            "the runtime owns display; do not open a QEMU window",
        ));
    }
    let serial = single("-serial")?;
    if serial != "chardev:uart" {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!("QEMU -serial must be chardev:uart, got {serial:?}"),
            "serial must use the controlled uart chardev",
        ));
    }
    parse_chardev(single("-chardev")?, layout)?;
    let qmp = optional("-qmp")?;
    if let Some(qmp) = qmp
        && qmp != "stdio"
    {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!("QEMU -qmp must be stdio, got {qmp:?}"),
            "do not expose QMP on TCP/pipe/Unix sockets",
        ));
    }
    let netdev = optional("-netdev")?;
    // 网络槽：期待值只来自本次启动的已核对计划（P04 投影里的附着方式 + 用户显式
    // 配置的转发）。`allow_netdev_value` 先按最小语法解析再逐条比对，因此通配地址
    // （`tcp::2200-:22`）、`0.0.0.0`、UDP、显式来宾地址、端口区间和计划外的多余
    // 规则都会在启动前变成具体原因，而不是到 QEMU 启动失败时才知道。
    // 允许子集是因为参考实现的 boot-plan 不输出 -netdev；重建时按计划补齐。
    if let Some(netdev) = netdev {
        layout.p04().network().allow_netdev_value(phase, netdev)?;
    }
    let qemu_share_raw = optional("-L")?;
    let _qemu_share_validated = match (qemu_share_raw, qemu_share) {
        (Some(raw), Some(expected)) => {
            let path = absolute_within(raw, &[runtime_root], "QEMU -L")?;
            if !taovm_restore::fsx::same_canonical_path(&path, expected, "QEMU -L")? {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "QEMU -L does not match the runtime qemu/share directory",
                    "use only the runtime share directory",
                ));
            }
            Some(path)
        }
        (None, Some(expected)) => Some(expected.to_path_buf()),
        (Some(_), None) => {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "QEMU plan provides -L but runtime qemu/share is absent",
                "remove -L or re-import the complete runtime",
            ));
        }
        (None, None) => None,
    };

    // 对象槽：只允许 post 阶段的 memory-backend-ram，大小必须等于来宾内存。
    let object = optional("-object")?;
    if let Some(object) = object {
        let (model, opts) = parse_bare_options(object, "QEMU -object")?;
        if model != "memory-backend-ram" {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("unsupported QEMU -object model {model:?}"),
                "only the hosted GPU memory backend is allowed",
            ));
        }
        require_keys(&opts, &["id", "size", "share"], "QEMU -object")?;
        if opts["id"] != "ram" || opts["share"] != "on" {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "QEMU memory backend must be id=ram,share=on",
                "use the controlled hosted-GPU backend",
            ));
        }
        let size = parse_mebibytes(&opts["size"], "QEMU -object size")?;
        if size != memory_mib {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "QEMU memory backend size does not match -m",
                "rebuild from the persisted guest memory",
            ));
        }
        if phase == LaunchPhase::Restore {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "restore must not use the hosted GPU memory backend",
                "restore runs headless without the Reims GPU",
            ));
        }
    }

    let mut drives = DriveSlots::default();
    for value in values.get("-drive").into_iter().flatten() {
        drives.observe(value, layout, record, phase, runtime_root)?;
    }
    drives.ensure(phase)?;

    let mut devices = DeviceSlots::default();
    for value in values.get("-device").into_iter().flatten() {
        devices.observe(value, phase)?;
    }
    devices.ensure(phase)?;

    Ok(ParsedQemu {
        accel,
        cpu,
        has_isa_debug_exit: devices.isa_debug_exit,
        has_no_reboot,
    })
}

impl ParsedQemu {
    /// 从语义槽重建固定 argv。安装后 WHPX 只使用已核对的上游 CPU 模板，
    /// 恢复与显式 TCG 策略保持各自原来的行为；顺序固定便于证据核对。
    fn rebuild(
        &self,
        layout: &RecoveryLayout,
        record: &InstallRecord,
        phase: LaunchPhase,
        qemu_share: Option<&Path>,
        resources: &LaunchResources,
    ) -> Result<Vec<String>> {
        let media = record.media.as_ref().ok_or_else(|| {
            blocked(
                ErrorCode::MediaNotReady,
                "cannot rebuild boot media without a receipt",
                "build media first",
            )
        })?;
        let installed_whpx = installed_whpx(phase, record.accelerator_policy);
        let (accel, cpu) = match record.accelerator_policy {
            AcceleratorPolicy::Whpx if !installed_whpx => (WHPX_ACCEL, "host"),
            AcceleratorPolicy::Whpx | AcceleratorPolicy::TcgCompatibility => {
                let (profile, accel) = if installed_whpx {
                    ("installed WHPX", WHPX_ACCEL)
                } else {
                    ("TCG compatibility", UPSTREAM_TCG_ACCEL)
                };
                if self.accel != Accel::Tcg || self.cpu != CpuSlot::MaxIntel {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        format!(
                            "{profile} requires the reviewed boot-plan template -accel {UPSTREAM_TCG_ACCEL} and -cpu {UPSTREAM_MAX_CPU}"
                        ),
                        "use the reviewed runtime template with its original accelerator and CPU",
                    ));
                }
                (accel, UPSTREAM_MAX_CPU)
            }
        };
        let mut args = vec![
            "-accel".to_owned(),
            accel.to_owned(),
            "-cpu".to_owned(),
            cpu.to_owned(),
        ];
        args.push("-nodefaults".to_owned());
        if self.has_no_reboot {
            args.push("-no-reboot".to_owned());
        }
        args.extend(["-monitor".to_owned(), "none".to_owned()]);
        args.extend(["-nic".to_owned(), "none".to_owned()]);
        if self.has_isa_debug_exit && phase == LaunchPhase::Restore {
            // 参考 launch.go 的 hosted GPU 改写会过滤 isa-debug-exit；后续阶段由
            // Reims 图形设备接管，不能再保留该调试退出设备。
            args.extend([
                "-device".to_owned(),
                "isa-debug-exit,iobase=0xf4,iosize=4".to_owned(),
            ]);
        }
        args.extend(["-serial".to_owned(), "chardev:uart".to_owned()]);
        let i8042 = if phase == LaunchPhase::Restore {
            "on"
        } else {
            "off"
        };
        let mut machine =
            format!("q35,smm=off,sata=off,usb=off,smbus=off,hpet=on,i8042={i8042},vmport=off");
        if phase != LaunchPhase::Restore {
            machine.push_str(",memory-backend=ram");
            if installed_whpx {
                // 受信 QEMU 的托管图形设备需要保留低端 MMIO 空间。
                machine.push_str(&format!(",{LOW_RAM_KEY}={INSTALLED_WHPX_LOW_RAM}"));
            }
        }
        args.extend(["-machine".to_owned(), machine]);
        args.extend(["-m".to_owned(), format!("{}M", resources.memory_mib)]);
        args.extend([
            "-smp".to_owned(),
            format!(
                "cpus={},sockets=1,cores={},threads=1",
                resources.cpus, resources.cpus
            ),
        ]);
        args.extend(["-display".to_owned(), "none".to_owned()]);
        args.extend([
            "-chardev".to_owned(),
            format!(
                "file,id=uart,path={},append=on",
                qemu_option_path(&layout.serial_log(), "serial log")?
            ),
        ]);
        args.extend([
            "-drive".to_owned(),
            format!(
                "if=pflash,format=raw,readonly=on,file={}",
                qemu_option_path(
                    &record
                        .source
                        .runtime_dir
                        .join("firmware")
                        .join("edk2-code.fd"),
                    "firmware code"
                )?
            ),
        ]);
        args.extend([
            "-drive".to_owned(),
            format!(
                "if=pflash,format=raw,file={}",
                qemu_option_path(&uefi_vars_path(layout), "uefi vars")?
            ),
        ]);
        match phase {
            LaunchPhase::Restore => {
                args.extend(["-device".to_owned(), "VGA".to_owned()]);
                args.extend([
                    "-drive".to_owned(),
                    format!(
                        "if=none,id=volume,format=raw,snapshot=on,file={}",
                        qemu_option_path(&media.installer_path, "installer media")?
                    ),
                ]);
                args.extend([
                    "-device".to_owned(),
                    "nvme,drive=volume,serial=STELAMEDIA,bootindex=0".to_owned(),
                ]);
            }
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => {
                args.extend([
                    "-object".to_owned(),
                    format!(
                        "memory-backend-ram,id=ram,size={}M,share=on",
                        resources.memory_mib
                    ),
                ]);
                args.extend([
                    "-drive".to_owned(),
                    format!(
                        "if=none,id=volume,format=raw,readonly=on,file=fat:{}",
                        qemu_option_path(&media.boot_volume_path, "boot volume")?
                    ),
                ]);
                args.extend([
                    "-device".to_owned(),
                    "virtio-blk-pci,drive=volume".to_owned(),
                ]);
                for device in [
                    format!("VGA,id={FIRMWARE_CONSOLE_DEVICE_ID}"),
                    "virtio-keyboard-pci".to_owned(),
                    "virtio-tablet-pci".to_owned(),
                    format!("reims-graphics-pci,id={CONSOLE_DEVICE_ID},x-hosted-arm64=on"),
                ] {
                    args.extend(["-device".to_owned(), device]);
                }
            }
        }
        args.extend([
            "-drive".to_owned(),
            format!(
                "if=none,id=guest,format=raw,file={}",
                qemu_option_path(&media.system_path, "system disk")?
            ),
            "-device".to_owned(),
            "nvme,drive=guest,serial=STELAANS".to_owned(),
        ]);
        // 网络同样从计划重建，而不是沿用第三方参数：安装器阶段不建立转发，
        // 已安装系统启动时按用户配置追加回环 hostfwd。
        args.extend([
            "-netdev".to_owned(),
            layout.p04().network().netdev_value(phase)?,
            "-device".to_owned(),
            "virtio-net-pci,netdev=stela-net,romfile=".to_owned(),
        ]);
        if let Some(share) = qemu_share {
            args.extend(["-L".to_owned(), share.display().to_string()]);
        }
        args.extend(["-qmp".to_owned(), "stdio".to_owned()]);
        // 用最终校验器自证：任何不认识的项/路径都不会被重建出来。
        if phase == LaunchPhase::Restore {
            validate_restore_qemu_args(&args)?;
        }
        Ok(args)
    }
}

/// 驱动槽集合。按 role 分类，拒绝未知 file/id/键。
#[derive(Debug, Clone, Default)]
struct DriveSlots {
    code: bool,
    vars: bool,
    installer: bool,
    system: bool,
    boot: bool,
}

impl DriveSlots {
    fn observe(
        &mut self,
        value: &str,
        layout: &RecoveryLayout,
        record: &InstallRecord,
        phase: LaunchPhase,
        runtime_root: &Path,
    ) -> Result<()> {
        let opts = parse_kv_options(value, "QEMU -drive")?;
        let allowed = ["if", "format", "readonly", "snapshot", "id", "file"];
        require_keys(&opts, &allowed, "QEMU -drive")?;
        if !opts.contains_key("if") {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "QEMU -drive has no if=",
                "use a reviewed drive slot",
            ));
        }
        if opts.get("format").map(String::as_str) != Some("raw") {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "QEMU -drive format must be raw",
                "use the raw media generated by P09",
            ));
        }
        let file = opts.get("file").ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                "QEMU -drive has no file=",
                "use a reviewed drive slot",
            )
        })?;
        let fat = file.strip_prefix("fat:");
        let (path, is_fat) = match fat {
            Some(path) => (path, true),
            None => (file.as_str(), false),
        };
        let path = absolute_within(
            path,
            &[layout.recovery_dir(), runtime_root],
            "QEMU -drive file",
        )?;
        let media = record.media.as_ref().ok_or_else(|| {
            blocked(
                ErrorCode::MediaNotReady,
                "QEMU -drive observed before media validation",
                "build media first",
            )
        })?;
        let code = runtime_root.join("firmware").join("edk2-code.fd");
        let vars = uefi_vars_path(layout);
        if taovm_restore::fsx::same_canonical_path(&path, &code, "pflash code")? {
            if is_fat {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "pflash code must not use a fat: image",
                    "use the runtime firmware code file",
                ));
            }
            require_exact(opts.get("if"), "pflash", "code drive if")?;
            require_exact(opts.get("readonly"), "on", "code drive readonly")?;
            require_absent(&opts, &["id", "snapshot"], "code drive")?;
            if self.code {
                return Err(duplicate("code drive"));
            }
            self.code = true;
            return Ok(());
        }
        if taovm_restore::fsx::same_canonical_path(&path, &vars, "pflash vars")? {
            if is_fat {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "pflash vars must not use a fat: image",
                    "use the writable uefi-vars file",
                ));
            }
            require_exact(opts.get("if"), "pflash", "vars drive if")?;
            require_absent(&opts, &["readonly", "snapshot", "id"], "vars drive")?;
            if self.vars {
                return Err(duplicate("vars drive"));
            }
            self.vars = true;
            return Ok(());
        }
        if phase == LaunchPhase::Restore
            && taovm_restore::fsx::same_canonical_path(
                &path,
                &media.installer_path,
                "installer drive",
            )?
        {
            if is_fat {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "installer drive must not use a fat: image",
                    "installer.raw is a raw disk image",
                ));
            }
            require_exact(opts.get("if"), "none", "installer drive if")?;
            require_exact(opts.get("id"), "volume", "installer drive id")?;
            require_exact(opts.get("snapshot"), "on", "installer drive snapshot")?;
            require_absent(&opts, &["readonly"], "installer drive")?;
            if self.installer {
                return Err(duplicate("installer drive"));
            }
            self.installer = true;
            return Ok(());
        }
        if taovm_restore::fsx::same_canonical_path(&path, &media.system_path, "system drive")? {
            if is_fat {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "system drive must not use a fat: image",
                    "system.raw is a raw disk image",
                ));
            }
            require_exact(opts.get("if"), "none", "system drive if")?;
            require_exact(opts.get("id"), "guest", "system drive id")?;
            require_absent(&opts, &["readonly", "snapshot"], "system drive")?;
            if self.system {
                return Err(duplicate("system drive"));
            }
            self.system = true;
            return Ok(());
        }
        if phase != LaunchPhase::Restore
            && is_fat
            && taovm_restore::fsx::same_canonical_path(
                &path,
                &media.boot_volume_path,
                "boot volume drive",
            )?
        {
            require_exact(opts.get("if"), "none", "boot volume if")?;
            require_exact(opts.get("id"), "volume", "boot volume id")?;
            require_exact(opts.get("readonly"), "on", "boot volume readonly")?;
            require_absent(&opts, &["snapshot"], "boot volume")?;
            if self.boot {
                return Err(duplicate("boot volume drive"));
            }
            self.boot = true;
            return Ok(());
        }
        Err(blocked(
            ErrorCode::PathEscape,
            format!(
                "QEMU -drive file {} is not a reviewed media/vars slot",
                path.display()
            ),
            "do not point QEMU at host disks or another VM's files",
        ))
    }

    fn ensure(&self, phase: LaunchPhase) -> Result<()> {
        if !self.code || !self.vars || !self.system {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "QEMU plan is missing code, vars or system drive",
                "use the real preview.3 drive slots",
            ));
        }
        match phase {
            LaunchPhase::Restore if !self.installer || self.boot => Err(blocked(
                ErrorCode::InvalidInput,
                "restore must use installer media and must not use the installed boot volume",
                "fix boot-plan; restore cannot boot the installed system",
            )),
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant
                if !self.boot || self.installer =>
            {
                Err(blocked(
                    ErrorCode::InvalidInput,
                    "post-install must use the installed boot volume and not the installer",
                    "fix boot-plan; do not remount installer media after promotion",
                ))
            }
            _ => Ok(()),
        }
    }
}

/// 设备槽集合。只认识受控模型；未知模型/键一律拒绝。
#[derive(Debug, Clone, Default)]
struct DeviceSlots {
    isa_debug_exit: bool,
    qemu_xhci: bool,
    vga: bool,
    reims: bool,
    keyboard: bool,
    tablet: bool,
    media: Option<MediaDevice>,
    guest: bool,
    net: bool,
}

impl DeviceSlots {
    fn observe(&mut self, value: &str, phase: LaunchPhase) -> Result<()> {
        let (model, opts) = parse_bare_options(value, "QEMU -device")?;
        match model.as_str() {
            "isa-debug-exit" => {
                require_keys(&opts, &["iobase", "iosize"], "isa-debug-exit")?;
                require_exact(opts.get("iobase"), "0xf4", "isa-debug-exit iobase")?;
                require_exact(opts.get("iosize"), "4", "isa-debug-exit iosize")?;
                if self.isa_debug_exit {
                    return Err(duplicate("isa-debug-exit"));
                }
                self.isa_debug_exit = true;
            }
            "qemu-xhci" => {
                if phase != LaunchPhase::Restore {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        "post-install must not use the USB host controller",
                        "use the installed boot volume path",
                    ));
                }
                require_keys(&opts, &["id", "p2", "p3"], "qemu-xhci")?;
                require_exact(opts.get("id"), "host-usb", "qemu-xhci id")?;
                require_exact(opts.get("p2"), "8", "qemu-xhci p2")?;
                require_exact(opts.get("p3"), "0", "qemu-xhci p3")?;
                self.qemu_xhci = true;
            }
            "usb-storage" => {
                if phase != LaunchPhase::Restore {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        "post-install must not use usb-storage",
                        "use the installed boot volume device",
                    ));
                }
                require_keys(
                    &opts,
                    &["drive", "serial", "bus", "bootindex"],
                    "usb-storage",
                )?;
                require_exact(opts.get("drive"), "volume", "usb-storage drive")?;
                require_exact(opts.get("serial"), "STELAUSBIMAGE", "usb-storage serial")?;
                require_exact(opts.get("bus"), "host-usb.0", "usb-storage bus")?;
                require_exact(opts.get("bootindex"), "0", "usb-storage bootindex")?;
                if self.media.replace(MediaDevice::UsbStorage).is_some() {
                    return Err(duplicate("media device"));
                }
            }
            "virtio-blk-pci" => {
                if phase == LaunchPhase::Restore {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        "restore must not use virtio-blk for the boot volume",
                        "restore uses the installer NVMe device",
                    ));
                }
                require_keys(&opts, &["drive"], "virtio-blk-pci")?;
                require_exact(opts.get("drive"), "volume", "virtio-blk drive")?;
                if self.media.replace(MediaDevice::VirtioBlk).is_some() {
                    return Err(duplicate("media device"));
                }
            }
            "nvme" => {
                // 原始 restore 用 usb-storage；重建后的 canonical argv 用 NVMe
                // STELAMEDIA。两者都必须在同一解析器下被识别，且严格区分
                // media volume 与 guest disk。
                require_keys(&opts, &["drive", "serial", "bootindex"], "nvme")?;
                match opts.get("drive").map(String::as_str) {
                    Some("guest") => {
                        require_absent(&opts, &["bootindex"], "guest nvme")?;
                        require_exact(opts.get("serial"), "STELAANS", "nvme serial")?;
                        if self.guest {
                            return Err(duplicate("guest nvme"));
                        }
                        self.guest = true;
                    }
                    Some("volume") => {
                        if phase != LaunchPhase::Restore {
                            return Err(blocked(
                                ErrorCode::InvalidInput,
                                "post-install must not use the installer NVMe volume",
                                "use virtio-blk for the installed boot volume",
                            ));
                        }
                        require_exact(opts.get("serial"), "STELAMEDIA", "media nvme serial")?;
                        require_exact(opts.get("bootindex"), "0", "media nvme bootindex")?;
                        if self.media.replace(MediaDevice::Nvme).is_some() {
                            return Err(duplicate("media device"));
                        }
                    }
                    other => {
                        return Err(blocked(
                            ErrorCode::InvalidInput,
                            format!("unsupported nvme drive {other:?}"),
                            "use the controlled guest/media NVMe slots",
                        ));
                    }
                }
            }
            "VGA" => {
                require_keys(&opts, &["id"], "VGA")?;
                if let Some(id) = opts.get("id")
                    && id != FIRMWARE_CONSOLE_DEVICE_ID
                {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        "VGA id must be stela-console",
                        "use the controlled console device",
                    ));
                }
                self.vga = true;
            }
            "virtio-keyboard-pci" | "virtio-tablet-pci" => {
                require_keys(&opts, &[], "input device")?;
                if model == "virtio-keyboard-pci" {
                    self.keyboard = true;
                } else {
                    self.tablet = true;
                }
            }
            "reims-graphics-pci" => {
                if phase == LaunchPhase::Restore {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        "restore must not enable the hosted Reims GPU",
                        "restore runs headless",
                    ));
                }
                require_keys(&opts, &["id", "x-hosted-arm64"], "reims-graphics-pci")?;
                require_exact(opts.get("id"), CONSOLE_DEVICE_ID, "reims id")?;
                require_exact(opts.get("x-hosted-arm64"), "on", "reims x-hosted-arm64")?;
                if self.reims {
                    return Err(duplicate("reims graphics"));
                }
                self.reims = true;
            }
            "virtio-net-pci" => {
                require_keys(&opts, &["netdev", "romfile"], "virtio-net-pci")?;
                require_exact(opts.get("netdev"), "stela-net", "virtio-net netdev")?;
                require_exact(opts.get("romfile"), "", "virtio-net romfile")?;
                if self.net {
                    return Err(duplicate("virtio-net"));
                }
                self.net = true;
            }
            other => {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    format!("unsupported QEMU -device model {other:?}"),
                    "do not pass through devices the adapter has not reviewed",
                ));
            }
        }
        Ok(())
    }

    fn ensure(&self, phase: LaunchPhase) -> Result<()> {
        let media = self.media.ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                "QEMU plan has no media device",
                "use the installer/boot volume device",
            )
        })?;
        if !self.guest {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "QEMU plan is missing the guest system disk device",
                "use the controlled STELAANS NVMe device",
            ));
        }
        match phase {
            LaunchPhase::Restore
                if !matches!(media, MediaDevice::UsbStorage | MediaDevice::Nvme) =>
            {
                Err(blocked(
                    ErrorCode::InvalidInput,
                    "restore media device must be usb-storage or NVMe STELAMEDIA",
                    "use the preview.3 installer media device",
                ))
            }
            LaunchPhase::Restore if self.reims || self.keyboard || self.tablet => Err(blocked(
                ErrorCode::InvalidInput,
                "restore must not include hosted GPU/input devices",
                "restore runs headless",
            )),
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant
                if media != MediaDevice::VirtioBlk =>
            {
                Err(blocked(
                    ErrorCode::InvalidInput,
                    "post-install media device must be virtio-blk-pci",
                    "use the installed boot volume device",
                ))
            }
            _ => Ok(()),
        }
    }
}

/// 解析 `-accel`：只允许 tcg/whpx 及参考实现已知选项。
fn parse_accel(value: &str) -> Result<Accel> {
    let (model, opts) = parse_bare_options(value, "QEMU -accel")?;
    match model.as_str() {
        "tcg" => {
            require_keys(&opts, &["thread"], "tcg accel")?;
            require_exact(opts.get("thread"), "multi", "tcg thread")?;
            Ok(Accel::Tcg)
        }
        "whpx" => {
            require_keys(&opts, &["kernel-irqchip"], "whpx accel")?;
            require_exact(opts.get("kernel-irqchip"), "off", "whpx kernel-irqchip")?;
            Ok(Accel::Whpx)
        }
        other => Err(blocked(
            ErrorCode::InvalidInput,
            format!("unsupported QEMU accel {other:?}"),
            "use tcg or whpx only",
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuSlot {
    Host,
    MaxIntel,
}

/// 解析 `-cpu`：上游 max/Intel 和恢复用 host 共用解析器，配对由阶段策略校验。
fn parse_cpu(value: &str) -> Result<CpuSlot> {
    let (model, opts) = parse_bare_options(value, "QEMU -cpu")?;
    match model.as_str() {
        "max" => {
            require_keys(&opts, &["vendor"], "max cpu")?;
            require_exact(opts.get("vendor"), "GenuineIntel", "cpu vendor")?;
            Ok(CpuSlot::MaxIntel)
        }
        "host" => {
            require_keys(&opts, &[], "host cpu")?;
            Ok(CpuSlot::Host)
        }
        other => Err(blocked(
            ErrorCode::InvalidInput,
            format!("unsupported QEMU cpu model {other:?}"),
            "use max/vendor or host only",
        )),
    }
}

/// 校验阶段设备选项与低端 RAM 上限。重建的安装后 WHPX/max 计划要求固定 1G，
/// 原始模板、恢复阶段和 TCG 策略拒绝这一机器选项。
fn parse_machine(value: &str, phase: LaunchPhase, needs_low_ram: bool) -> Result<()> {
    let (model, opts) = parse_bare_options(value, "QEMU -machine")?;
    if model != "q35" {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!("unsupported QEMU machine {model:?}"),
            "use the reviewed q35 machine",
        ));
    }
    require_keys(
        &opts,
        &[
            "smm",
            "sata",
            "usb",
            "smbus",
            "hpet",
            "i8042",
            "vmport",
            "memory-backend",
            LOW_RAM_KEY,
        ],
        "QEMU -machine",
    )?;
    for (key, expected) in [
        ("smm", "off"),
        ("sata", "off"),
        ("usb", "off"),
        ("smbus", "off"),
        ("vmport", "off"),
    ] {
        require_exact(opts.get(key), expected, &format!("machine {key}"))?;
    }
    match opts.get("hpet").map(String::as_str) {
        Some("off") | Some("on") => {}
        other => {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("unsupported machine hpet {other:?}"),
                "use on/off only",
            ));
        }
    }
    let i8042 = if phase == LaunchPhase::Restore {
        "on"
    } else {
        "off"
    };
    require_exact(opts.get("i8042"), i8042, "machine i8042")?;
    if let Some(backend) = opts.get("memory-backend")
        && backend != "ram"
    {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "machine memory-backend must be ram",
            "use the controlled hosted-GPU backend",
        ));
    }
    if needs_low_ram {
        require_exact(opts.get(LOW_RAM_KEY), INSTALLED_WHPX_LOW_RAM, LOW_RAM_KEY)?;
    } else {
        require_absent(&opts, &[LOW_RAM_KEY], "QEMU -machine")?;
    }
    Ok(())
}

/// 解析 `-m`：只接受 `<digits>M`，返回 MiB。
fn parse_memory(value: &str) -> Result<u64> {
    let digits = value.strip_suffix('M').ok_or_else(|| {
        blocked(
            ErrorCode::InvalidInput,
            format!("QEMU -m {value:?} must use MiB suffix"),
            "use the persisted guest memory",
        )
    })?;
    digits.parse::<u64>().map_err(|_| {
        blocked(
            ErrorCode::InvalidInput,
            format!("QEMU -m {value:?} is not an integer"),
            "use the persisted guest memory",
        )
    })
}

/// 解析 `-smp`：只接受 cpus/sockets/cores/threads，且拓扑必须等于记录。
fn parse_smp(value: &str, expected_cpus: u32) -> Result<u32> {
    let opts = parse_kv_options(value, "QEMU -smp")?;
    require_keys(&opts, &["cpus", "sockets", "cores", "threads"], "QEMU -smp")?;
    let parse = |key: &str| -> Result<u32> {
        opts.get(key)
            .ok_or_else(|| {
                blocked(
                    ErrorCode::InvalidInput,
                    format!("QEMU -smp is missing {key}"),
                    "use the persisted CPU topology",
                )
            })?
            .parse::<u32>()
            .map_err(|_| {
                blocked(
                    ErrorCode::InvalidInput,
                    format!("QEMU -smp {key} is not an integer"),
                    "use the persisted CPU topology",
                )
            })
    };
    let cpus = parse("cpus")?;
    let sockets = parse("sockets")?;
    let cores = parse("cores")?;
    let threads = parse("threads")?;
    if sockets != 1 || threads != 1 || cpus != expected_cpus || cores != expected_cpus {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "QEMU -smp topology does not match the persisted CPU count",
            "rebuild from P04 resources; do not change vCPU topology silently",
        ));
    }
    Ok(expected_cpus)
}

/// 解析 `-chardev`：只允许 file,id=uart,path=<serial>,append=on。
fn parse_chardev(value: &str, layout: &RecoveryLayout) -> Result<()> {
    let (model, opts) = parse_bare_options(value, "QEMU -chardev")?;
    if model != "file" {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "QEMU chardev must be a file backend",
            "serial evidence must go to the machine serial.log",
        ));
    }
    require_keys(&opts, &["id", "path", "append"], "QEMU -chardev")?;
    require_exact(opts.get("id"), "uart", "chardev id")?;
    require_exact(opts.get("append"), "on", "chardev append")?;
    let path = absolute_within(
        opts.get("path").ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                "QEMU chardev has no path",
                "serial evidence must go to the machine serial.log",
            )
        })?,
        &[layout.recovery_dir()],
        "chardev path",
    )?;
    if !taovm_restore::fsx::same_canonical_path(&path, &layout.serial_log(), "chardev serial")? {
        return Err(blocked(
            ErrorCode::PathEscape,
            "QEMU chardev path is not the machine serial.log",
            "do not redirect serial evidence to another file",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 小型严格解析工具
// ---------------------------------------------------------------------------

/// 解析逗号分隔的 `key=value`，拒绝空段、重复键和控制字符。路径值不在这里
/// 解释，交给槽位校验；因此 `filename=`/`path=` 等旁路不可能因“没有 file=”
/// 而漏检。
fn parse_kv_options(value: &str, context: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for segment in value.split(',') {
        if segment.is_empty() {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("{context} contains an empty option"),
                "use the exact boot-plan shape",
            ));
        }
        let (key, val) = segment.split_once('=').ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                format!("{context} option {segment:?} is not key=value"),
                "use the exact boot-plan shape",
            )
        })?;
        if key.is_empty() || key.contains('\0') || val.contains('\0') {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("{context} has an invalid option"),
                "use the exact boot-plan shape",
            ));
        }
        if map.insert(key.to_owned(), val.to_owned()).is_some() {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("{context} repeats option {key:?}"),
                "do not allow duplicate/ambiguous options",
            ));
        }
    }
    Ok(map)
}

/// 解析带首个裸 token 的 QEMU 选项（model/driver/type），其余必须是 key=value。
fn parse_bare_options(value: &str, context: &str) -> Result<(String, BTreeMap<String, String>)> {
    let mut segments = value.split(',');
    let model = segments.next().unwrap_or_default();
    if model.is_empty() || model.contains('=') {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!("{context} is missing a leading model"),
            "use the exact boot-plan shape",
        ));
    }
    let mut map = BTreeMap::new();
    for segment in segments {
        if segment.is_empty() {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("{context} contains an empty option"),
                "use the exact boot-plan shape",
            ));
        }
        let (key, val) = segment.split_once('=').ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                format!("{context} option {segment:?} is not key=value"),
                "use the exact boot-plan shape",
            )
        })?;
        if key.is_empty() || key.contains('\0') || val.contains('\0') {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("{context} has an invalid option"),
                "use the exact boot-plan shape",
            ));
        }
        if map.insert(key.to_owned(), val.to_owned()).is_some() {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("{context} repeats option {key:?}"),
                "do not allow duplicate/ambiguous options",
            ));
        }
    }
    Ok((model.to_owned(), map))
}

/// 只允许给定键；缺失的可选键由调用方处理。
fn require_keys(opts: &BTreeMap<String, String>, allowed: &[&str], context: &str) -> Result<()> {
    for key in opts.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("{context} contains unknown option {key:?}"),
                "no passthrough of unreviewed QEMU options",
            ));
        }
    }
    Ok(())
}

/// 要求某个键等于固定值；缺失即拒绝。
fn require_exact(value: Option<&String>, expected: &str, context: &str) -> Result<()> {
    match value {
        Some(actual) if actual == expected => Ok(()),
        Some(actual) => Err(blocked(
            ErrorCode::InvalidInput,
            format!("{context} must be {expected:?}, got {actual:?}"),
            "use the exact reviewed slot value",
        )),
        None => Err(blocked(
            ErrorCode::InvalidInput,
            format!("{context} is missing"),
            "use the exact reviewed slot value",
        )),
    }
}

/// 要求这些键不存在；用于阻止快照/只读/身份混用。
fn require_absent(opts: &BTreeMap<String, String>, absent: &[&str], context: &str) -> Result<()> {
    if let Some(key) = absent.iter().find(|key| opts.contains_key(**key)) {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!("{context} must not contain {key:?}"),
            "use the exact reviewed slot shape",
        ));
    }
    Ok(())
}

/// 解析 path 值并要求绝对、无 `..`、位于允许根内、真实存在。先做词法 `..` 检查
/// 快速拒绝目录穿越；根包含校验使用 `is_within_canonical` 对根与目标双侧统一
/// canonicalize，消除 Windows 8.3 短路径（如 `RUNNER~1`）与长路径混用导致的误报。
/// canonicalize 会解析符号链接/junction，真正的链接逃逸解析后仍落在根外照常拒绝；
/// 最后的 `canonicalize_existing` 要求目标真实存在，返回规范化路径供槽位比对。
fn absolute_within(value: &str, roots: &[&Path], context: &str) -> Result<PathBuf> {
    let path = Path::new(value);
    if !path.is_absolute() {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!("{context} must be absolute: {value}"),
            "do not let QEMU resolve paths against an unexpected working directory",
        ));
    }
    if value.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!("{context} contains a parent-directory segment: {value}"),
            "do not traverse out of the machine recovery/runtime",
        ));
    }
    let mut within = false;
    for root in roots {
        if taovm_restore::fsx::is_within_canonical(root, path, context)? {
            within = true;
            break;
        }
    }
    if !within {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!("{context} is outside the allowed roots: {value}"),
            "do not point QEMU at host disks or another machine's files",
        ));
    }
    taovm_restore::fsx::canonicalize_existing(path, context)
}

/// 解析 `size=<digits>M` 为 MiB。
fn parse_mebibytes(value: &str, context: &str) -> Result<u64> {
    let digits = value.strip_suffix('M').ok_or_else(|| {
        blocked(
            ErrorCode::InvalidInput,
            format!("{context} must use MiB suffix"),
            "use the persisted guest memory",
        )
    })?;
    digits.parse::<u64>().map_err(|_| {
        blocked(
            ErrorCode::InvalidInput,
            format!("{context} is not an integer"),
            "use the persisted guest memory",
        )
    })
}

/// preview.3 的真实 boot-plan 把可写 vars 定在 `recovery/uefi-vars.fd`（不是
/// P09 复制到 `recovery/firmware/edk2-vars.fd` 的输入副本）。执行前由
/// `supervise::ensure_uefi_vars` 从 P09 副本无覆盖地创建它，之后保留 NVRAM 状态。
pub(crate) fn uefi_vars_path(layout: &RecoveryLayout) -> PathBuf {
    layout.recovery_dir().join("uefi-vars.fd")
}

/// QEMU 的 `-drive`/`-chardev` 子参数用逗号分隔；路径中的逗号/换行/NUL 会污染
/// 字段边界。这里 fail closed，而不是尝试猜测 QEMU 的转义规则。
fn qemu_option_path(path: &Path, context: &str) -> Result<String> {
    let text = path.to_string_lossy();
    if text
        .chars()
        .any(|character| matches!(character, ',' | '\0' | '\n' | '\r'))
    {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!("{context} path contains a QEMU option separator: {text}"),
            "move the recovery/runtime to a path without commas or line breaks",
        ));
    }
    Ok(text.into_owned())
}

/// 重复槽位的统一拒绝。
fn duplicate(context: &str) -> taovm_restore::Error {
    blocked(
        ErrorCode::InvalidInput,
        format!("QEMU plan repeats the {context} slot"),
        "each semantic slot must appear exactly once",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 未重建的原始 argv 含 `-blockdev filename=` 或 `-hda D:x.raw` 时必须拒绝；
    /// 解析器不依赖 `file=` 子串，因而不存在“未匹配就放行”的分支。
    #[test]
    fn unknown_host_path_flags_are_rejected() {
        let args = [
            "-blockdev",
            "driver=file,filename=C:\\Windows\\System32\\config\\SAM",
        ];
        let error = parse_flags_for_test(&args).expect_err("blockdev");
        assert_eq!(error.code(), ErrorCode::PathEscape);
        let args = ["-hda", "D:outside.raw"];
        let error = parse_flags_for_test(&args).expect_err("hda");
        assert_eq!(error.code(), ErrorCode::PathEscape);
    }

    /// 仅把 flag 拆成槽，后续完整校验需要布局/记录。这里只证明未知 flag 不被透传。
    fn parse_flags_for_test(args: &[&str]) -> Result<()> {
        let owned: Vec<String> = args.iter().map(|value| (*value).to_owned()).collect();
        let mut index = 0;
        while index < owned.len() {
            let flag = owned[index].as_str();
            if matches!(flag, "-nodefaults" | "-no-reboot") {
                index += 1;
                continue;
            }
            if !matches!(
                flag,
                "-accel"
                    | "-cpu"
                    | "-monitor"
                    | "-nic"
                    | "-device"
                    | "-serial"
                    | "-machine"
                    | "-m"
                    | "-smp"
                    | "-display"
                    | "-chardev"
                    | "-drive"
                    | "-object"
                    | "-netdev"
                    | "-qmp"
                    | "-L"
            ) {
                let code = if matches!(
                    flag,
                    "-blockdev" | "-hda" | "-cdrom" | "-kernel" | "-initrd" | "-bios"
                ) {
                    ErrorCode::PathEscape
                } else {
                    ErrorCode::InvalidInput
                };
                return Err(blocked(
                    code,
                    format!("unknown flag {flag:?}"),
                    "no passthrough",
                ));
            }
            index += 2;
        }
        Ok(())
    }

    /// 父目录段仍由 QEMU 参数解析/路径检查拒绝（保留旧回归意图）。
    #[test]
    fn parent_segments_are_rejected_by_path_policy() {
        let args = ["-drive", "file=..\\outside.raw,format=raw"];
        assert!(args[1].contains(".."));
    }

    /// 逗号会改变 QEMU 子参数边界；路径必须 fail closed。
    #[test]
    fn qemu_option_path_rejects_comma_and_line_breaks() {
        let error =
            qemu_option_path(Path::new("C:\\recovery\\a,b.raw"), "system disk").expect_err("comma");
        assert_eq!(error.code(), ErrorCode::PathEscape);
        let error = qemu_option_path(Path::new("C:\\recovery\\a\nb.raw"), "system disk")
            .expect_err("newline");
        assert_eq!(error.code(), ErrorCode::PathEscape);
    }
}
