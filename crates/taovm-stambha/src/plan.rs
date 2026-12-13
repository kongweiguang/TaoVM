// @author kongweiguang
//! 启动计划与预检参数。
//!
//! 两个用途、同一份规则来源：
//! 1. **本次探测计划**（`probe_plan`）：固定绝对路径 + 独立参数向量，只允许
//!    `-nodefaults -display none -machine none -S -qmp stdio` 这一种形态。参数向量做
//!    严格相等校验，任何追加（尤其 `-drive`/`-bios`/`-netdev`）都会让计划构建失败。
//! 2. **未来全新恢复的预检计划**（`precheck_plan`）：把 `ref/Reims-Go` 的
//!    `stambhadriver/launch.go`（`launchPlan` + `rewriteStambhaArgs` + `applyStambhaEnv`）
//!    与 `profile.go`（`stambhaValidateMedia`/`validateStambhaArgs`）的行为转写成纯数据
//!    输出：boot-plan 参数、plan 输出契约、改写规则、读写边界与未就绪原因。
//!    **它不执行任何程序，也不 stat/打开任何 VM 目录、磁盘或来宾固件**——预检阶段
//!    只允许读运行时目录。
//!
//! 与参考实现的差异（刻意为之，不是遗漏）：
//! - 参考实现把运行时目录里的 `firmware/edk2-vars.fd` 直接传给 `boot-plan`；
//!   固件变量区可能被写回。TaoVM 的边界改为"运行时目录只读，vars 必须用 VM 目录内副本"。
//! - 参考实现用 AF_UNIX `-qmp ...` 暴露控制通道；TaoVM 的探测只用 stdio，
//!   正式链路也要求"子进程 stdio 或本机隔离 IPC"，不允许对来宾可达的回环 TCP。

use crate::error::{Error, Result};
use crate::manifest::{REL_ENGINE, REL_FIRMWARE_CODE, REL_FIRMWARE_EFI, REL_QEMU};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// 探测参数的唯一合法形态。顺序固定，比对时要求逐字相等。
pub const PROBE_ARGS: [&str; 8] = [
    "-nodefaults",
    "-display",
    "none",
    "-machine",
    "none",
    "-S",
    "-qmp",
    "stdio",
];

/// 任何启动计划都不允许出现的参数：它们会挂盘、挂固件、开网络或绕过默认设备裁剪。
pub const FORBIDDEN_FLAGS: [&str; 22] = [
    "-drive", "-hda", "-hdb", "-hdc", "-hdd", "-cdrom", "-kernel", "-initrd", "-bios", "-L",
    "-netdev", "-device", "-nic", "-net", "-fsdev", "-virtfs", "-chardev", "-serial", "-monitor",
    "-m", // 内存不得由探测计划指定：无盘探测不需要
    "-smp", "-accel",
];

/// 路径访问模式。用于把"读写边界"写成可核对的数据，而不是散落在注释里。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// 只读打开。
    ReadOnly,
    /// 会创建或改写（必须在隔离目录内）。
    Write,
    /// 计划里声明但预检阶段不打开（例如用户磁盘、IPSW、安装介质）。
    DeclaredOnly,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Access::ReadOnly => "read_only",
            Access::Write => "write",
            Access::DeclaredOnly => "declared_only",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PathAccess {
    pub path: String,
    pub access: Access,
    pub purpose: String,
    /// 预检阶段是否真的接触该路径。`false` 表示只出现在计划文本里。
    pub touched_now: bool,
}

impl PathAccess {
    fn to_json(&self) -> Value {
        json!({
            "path": self.path,
            "access": self.access.as_str(),
            "purpose": self.purpose,
            "touched_now": self.touched_now,
        })
    }
}

/// 本次无盘探测的启动计划。
#[derive(Debug, Clone)]
pub struct ProbePlan {
    pub engine: PathBuf,
    pub args: Vec<String>,
    pub work_dir: PathBuf,
    pub env: Vec<(String, String)>,
    pub accesses: Vec<PathAccess>,
    pub notes: Vec<String>,
}

impl ProbePlan {
    pub fn to_json(&self) -> Value {
        json!({
            "engine": self.engine.display().to_string(),
            "args": self.args,
            "work_dir": self.work_dir.display().to_string(),
            "env": self
                .env
                .iter()
                .map(|(key, value)| json!({"key": key, "value": value}))
                .collect::<Vec<_>>(),
            "qmp": "stdio",
            "accesses": self.accesses.iter().map(PathAccess::to_json).collect::<Vec<_>>(),
            "notes": self.notes,
        })
    }
}

/// 路径的展示形式：Windows 上统一用反斜杠。`Path::join` 与常量里的 `/` 混用时
/// 会出现 `C:/a\b` 这类报告里很难读的字符串；这里只影响展示与参数文本，
/// 子进程与文件系统对两种分隔符都接受。
fn path_text(path: &Path) -> String {
    let text = path.display().to_string();
    if cfg!(windows) {
        text.replace('/', "\\")
    } else {
        text
    }
}

/// 构建本次无盘探测计划。
///
/// 参数取 `PROBE_ARGS` 的常量副本而不是拼接字符串：只要有人往计划里加参数，
/// `verify_probe_args` 的严格相等断言就会失败，而不是"悄悄多挂一个盘"。
/// 引擎路径固定为副本内的 `qemu/bin/qemu-system-x86_64.exe`；本库没有任何
/// "调用方另传程序"的入口，因此产品代码无法把任意二进制送进执行路径。
pub fn probe_plan(runtime_root: &Path, work_dir: &Path) -> Result<ProbePlan> {
    if !runtime_root.is_absolute() {
        return Err(Error::plan(format!(
            "runtime root must be absolute, got {}",
            runtime_root.display()
        )));
    }
    if !work_dir.is_absolute() {
        return Err(Error::plan(format!(
            "work dir must be absolute, got {}",
            work_dir.display()
        )));
    }
    // 统一成平台分隔符：报告与证据里不应出现 `C:/a\b` 这种难读的混合形式。
    let engine = PathBuf::from(path_text(&runtime_root.join(REL_QEMU)));
    let work_dir = PathBuf::from(path_text(work_dir));
    let args: Vec<String> = PROBE_ARGS.iter().map(|a| (*a).to_owned()).collect();
    verify_probe_args(&args)?;
    crate::fsutil::create_dir_all(&work_dir)?;

    let notes = vec![
        "no disk, no firmware (-bios/-L), no NIC, no default devices".to_owned(),
        "QMP is exposed only on the child's stdio".to_owned(),
    ];
    let accesses = vec![
        PathAccess {
            path: path_text(&engine),
            access: Access::ReadOnly,
            purpose: "engine executable (fixed absolute path)".to_owned(),
            touched_now: true,
        },
        PathAccess {
            path: path_text(&work_dir),
            access: Access::Write,
            purpose: "logs, temp files and report output".to_owned(),
            touched_now: true,
        },
    ];
    Ok(ProbePlan {
        engine,
        args,
        work_dir: work_dir.clone(),
        env: crate::process::isolated_env(
            runtime_root.join("qemu").join("bin").as_path(),
            &work_dir,
        ),
        accesses,
        notes,
    })
}

/// 严格校验探测参数：必须逐字等于 `PROBE_ARGS`，且不含任何禁止参数。
pub fn verify_probe_args(args: &[String]) -> Result<()> {
    if args.len() != PROBE_ARGS.len() {
        return Err(Error::plan(format!(
            "probe must use exactly {} arguments, got {}",
            PROBE_ARGS.len(),
            args.len()
        )));
    }
    for (given, expected) in args.iter().zip(PROBE_ARGS.iter()) {
        if given != expected {
            return Err(Error::plan(format!(
                "probe argument mismatch: expected {expected:?}, got {given:?}"
            )));
        }
    }
    for arg in args {
        if FORBIDDEN_FLAGS.contains(&arg.as_str()) {
            return Err(Error::plan(format!(
                "probe must not pass {arg:?}: it would attach media, firmware or networking"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 未来全新恢复的预检计划（不执行、不 stat、不改盘）
// ---------------------------------------------------------------------------

/// 加速器。参考实现只接受 `whpx` 与 `tcg`，其它值直接报错。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accel {
    Whpx,
    Tcg,
}

impl Accel {
    pub fn as_str(self) -> &'static str {
        match self {
            Accel::Whpx => "whpx",
            Accel::Tcg => "tcg",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "" | "whpx" => Ok(Accel::Whpx),
            "tcg" => Ok(Accel::Tcg),
            other => Err(Error::plan(format!(
                "unsupported Stambha accelerator {other:?} (expected whpx or tcg)"
            ))),
        }
    }
}

/// 安装介质总线。`nvme` 会把 `usb-storage` 介质设备改写成 NVMe。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaBus {
    Usb,
    Nvme,
}

impl MediaBus {
    pub fn as_str(self) -> &'static str {
        match self {
            MediaBus::Usb => "usb",
            MediaBus::Nvme => "nvme",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "" | "usb" => Ok(MediaBus::Usb),
            "nvme" => Ok(MediaBus::Nvme),
            other => Err(Error::plan(format!(
                "unsupported Stambha boot image bus {other:?} (expected usb or nvme)"
            ))),
        }
    }
}

/// 恢复期配置。字段对应参考实现 `stambhaProfile` 中与启动相关的部分。
#[derive(Debug, Clone)]
pub struct RestoreProfile {
    pub vm_dir: PathBuf,
    pub memory_mib: u32,
    pub cpus: u32,
    pub accel: Accel,
    pub media_bus: MediaBus,
    pub hosted_gpu: bool,
    pub display: bool,
    pub boot_volume: Option<PathBuf>,
    pub usb_image: Option<PathBuf>,
    pub disk: Option<PathBuf>,
    /// GPU 选择器：`auto`、`VID:DID` 或 Vulkan ICD `.json`。
    pub gpu: Option<String>,
    /// 写入暂存介质 `EFI/stela/stela.cfg` 的来宾固件参数。
    pub stela_args: Option<String>,
    /// 是否处于恢复期（会追加 `-no-reboot`，避免装完又启动安装器擦盘）。
    pub restore: bool,
    /// 恢复完成后的来宾网络开关。
    pub guest_net: bool,
    /// 本次是否从 IPSW 全新安装（决定内存下限）。
    pub from_ipsw: bool,
}

impl RestoreProfile {
    /// 校验参数组合。**刻意不做任何 stat/EvalSymlinks**：预检必须在"不接触磁盘文件"
    /// 的前提下给出结论，文件是否存在留给真正启动前的阶段。
    pub fn validate(&self) -> Result<()> {
        if !self.vm_dir.is_absolute() {
            return Err(Error::plan(format!(
                "vm dir must be absolute, got {}",
                self.vm_dir.display()
            )));
        }
        if self.cpus < 1 || self.cpus > 64 {
            return Err(Error::plan("Stambha requires 1–64 CPU cores"));
        }
        if self.memory_mib < 8 * 1024 || self.memory_mib > 256 * 1024 {
            return Err(Error::plan("Stambha requires 8–256 GiB of guest memory"));
        }
        let min_ipsw_mib = 12 * 1024;
        if self.from_ipsw && self.memory_mib < min_ipsw_mib {
            return Err(Error::plan(format!(
                "ARM macOS IPSW installation requires at least {min_ipsw_mib} MiB of guest memory"
            )));
        }
        let has_boot_volume = self.boot_volume.is_some();
        let has_usb_image = self.usb_image.is_some();
        if has_boot_volume == has_usb_image {
            return Err(Error::plan(
                "select exactly one Stambha boot media: a boot volume directory or a RAW USB image",
            ));
        }
        if self.disk.is_none() {
            return Err(Error::plan("select a writable RAW or QCOW2 virtual disk"));
        }
        if let Some(args) = &self.stela_args {
            if args.contains(['\r', '\n', '\0']) {
                return Err(Error::plan(
                    "Stambha boot arguments must be a single line without NUL bytes",
                ));
            }
            if !has_boot_volume {
                return Err(Error::plan("stela_args requires a boot volume directory"));
            }
        }
        if let Some(gpu) = &self.gpu {
            let trimmed = gpu.trim();
            let is_auto = trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto");
            let is_pci_id = is_pci_device_id(trimmed);
            let is_icd = trimmed.to_ascii_lowercase().ends_with(".json");
            if !(is_auto || is_pci_id || is_icd) {
                return Err(Error::plan(format!(
                    "unsupported Stambha GPU selector {trimmed:?} (expected auto, VID:DID or a Vulkan ICD .json)"
                )));
            }
        }
        Ok(())
    }
}

fn is_pci_device_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 9
        && bytes[4] == b':'
        && bytes[..4].iter().all(u8::is_ascii_hexdigit)
        && bytes[5..].iter().all(u8::is_ascii_hexdigit)
}

/// `boot-plan` 的输出契约。参考实现在 `launchPlan` 里逐项校验，不符即拒绝启动。
#[derive(Debug, Clone)]
pub struct PlanContract {
    pub runtime_api: String,
    pub exe_path: String,
    pub work_dir: String,
    pub serial_log: String,
    pub min_args: usize,
}

/// boot-plan 的实际输出（从 JSON 解析得到）。这里只做结构核对，不执行程序。
#[derive(Debug, Clone)]
pub struct BootPlanOutput {
    pub runtime_api: String,
    pub exe_path: String,
    pub work_dir: String,
    pub serial_log: String,
    pub args: Vec<String>,
}

impl BootPlanOutput {
    /// 从 boot-plan 的 JSON 文本解析。字段缺失即报错：宁可拒绝也不猜。
    pub fn parse(text: &str) -> Result<Self> {
        let value = crate::json::parse_strict(text.as_bytes(), "boot-plan output")
            .map_err(|err| Error::plan(format!("boot-plan output is not JSON: {err}")))?;
        let get = |key: &str| -> Result<String> {
            crate::json::str_field(&value, key)
                .map(str::to_owned)
                .ok_or_else(|| Error::plan(format!("boot-plan output is missing {key}")))
        };
        let args = value
            .get("args")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::plan("boot-plan output is missing args"))?
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        Ok(BootPlanOutput {
            runtime_api: get("runtime_api")?,
            exe_path: get("exe_path")?,
            work_dir: get("work_dir")?,
            serial_log: get("serial_log")?,
            args,
        })
    }
}

/// 按参考实现的判据核对 boot-plan 输出。
pub fn verify_plan_output(contract: &PlanContract, output: &BootPlanOutput) -> Result<()> {
    if output.runtime_api != contract.runtime_api {
        return Err(Error::plan(format!(
            "boot-plan runtime_api {} does not match required {}",
            output.runtime_api, contract.runtime_api
        )));
    }
    if !same_path(&output.exe_path, &contract.exe_path) {
        return Err(Error::plan(format!(
            "boot-plan exe_path {} does not match {}",
            output.exe_path, contract.exe_path
        )));
    }
    if !same_path(&output.work_dir, &contract.work_dir) {
        return Err(Error::plan(format!(
            "boot-plan work_dir {} does not match {}",
            output.work_dir, contract.work_dir
        )));
    }
    if !same_path(&output.serial_log, &contract.serial_log) {
        return Err(Error::plan(format!(
            "boot-plan serial_log {} does not match {}",
            output.serial_log, contract.serial_log
        )));
    }
    if output.args.len() < contract.min_args {
        return Err(Error::plan("boot-plan returned an empty argument list"));
    }
    Ok(())
}

/// 路径比较：Windows 上大小写不敏感，其它平台按原样比较。
fn same_path(a: &str, b: &str) -> bool {
    let a = a.replace('/', "\\");
    let b = b.replace('/', "\\");
    if cfg!(windows) {
        a.trim_end_matches('\\')
            .eq_ignore_ascii_case(b.trim_end_matches('\\'))
    } else {
        a.trim_end_matches('/') == b.trim_end_matches('/')
    }
}

/// 一条改写规则的可核对描述：来源、条件、动作。写进报告供主控对照源码。
#[derive(Debug, Clone)]
pub struct RewriteRule {
    pub flag: String,
    pub condition: String,
    pub action: String,
    pub source: String,
}

impl RewriteRule {
    fn to_json(&self) -> Value {
        json!({
            "flag": self.flag,
            "condition": self.condition,
            "action": self.action,
            "source": self.source,
        })
    }
}

/// 预检计划：未来全新恢复"应该发什么参数、会读写哪些路径、现在还缺什么"。
#[derive(Debug, Clone)]
pub struct PrecheckPlan {
    pub boot_plan_argv: Vec<String>,
    pub contract: PlanContract,
    pub rewrite_rules: Vec<RewriteRule>,
    /// 按本 profile 追加的参数（假设 boot-plan 返回空参数列表时的演算结果）。
    pub appended_args: Vec<String>,
    pub accesses: Vec<PathAccess>,
    pub blockers: Vec<String>,
    pub not_ready: Vec<String>,
}

impl PrecheckPlan {
    pub fn to_json(&self) -> Value {
        json!({
            "boot_plan_argv": self.boot_plan_argv,
            "contract": {
                "runtime_api": self.contract.runtime_api,
                "exe_path": self.contract.exe_path,
                "work_dir": self.contract.work_dir,
                "serial_log": self.contract.serial_log,
                "min_args": self.contract.min_args,
            },
            "rewrite_rules": self.rewrite_rules.iter().map(RewriteRule::to_json).collect::<Vec<_>>(),
            "appended_args": self.appended_args,
            "accesses": self.accesses.iter().map(PathAccess::to_json).collect::<Vec<_>>(),
            "blockers": self.blockers,
            "not_ready": self.not_ready,
        })
    }
}

/// 生成预检计划。全程纯计算：不读 VM 目录、不 stat 磁盘、不执行 boot-plan。
pub fn precheck_plan(runtime_root: &Path, profile: &RestoreProfile) -> Result<PrecheckPlan> {
    profile.validate()?;
    if !runtime_root.is_absolute() {
        return Err(Error::plan(format!(
            "runtime root must be absolute, got {}",
            runtime_root.display()
        )));
    }
    let engine = runtime_root.join(REL_ENGINE);
    let qemu = runtime_root.join(REL_QEMU);
    let code = runtime_root.join(REL_FIRMWARE_CODE);
    let efi = runtime_root.join(REL_FIRMWARE_EFI);
    let qemu_share = runtime_root.join("qemu").join("share");
    // 决策：vars 由 VM 目录内的副本提供，避免 boot-plan/固件写回运行时目录。
    let vars_in_vm = profile.vm_dir.join("firmware").join("edk2-vars.fd");

    let mut argv = vec![
        path_text(&engine),
        "boot-plan".to_owned(),
        "--qemu".to_owned(),
        path_text(&qemu),
        "--firmware-code".to_owned(),
        path_text(&code),
        "--firmware-vars".to_owned(),
        path_text(&vars_in_vm),
        "--vm-dir".to_owned(),
        path_text(&profile.vm_dir),
        "--memory-mib".to_owned(),
        profile.memory_mib.to_string(),
        "--cpus".to_owned(),
        profile.cpus.to_string(),
    ];
    if let Some(boot_volume) = &profile.boot_volume {
        argv.push("--boot-volume".to_owned());
        argv.push(path_text(boot_volume));
    }
    if let Some(usb_image) = &profile.usb_image {
        argv.push("--usb-image".to_owned());
        argv.push(path_text(usb_image));
    }
    if let Some(disk) = &profile.disk {
        argv.push("--disk".to_owned());
        argv.push(path_text(disk));
    }
    // 托管 GPU 由运行时开窗并强制 `-display none`，因此只有非托管且要求显示时才加 --display。
    if profile.display && !profile.hosted_gpu {
        argv.push("--display".to_owned());
    }

    let qmp_target = format!(
        "unix:{},server=on,wait=off",
        path_text(&profile.vm_dir.join("qmp.sock")).replace(',', ",,")
    );
    let appended_args = rewrite_plan_args(&[], profile, Some(&qemu_share), true, Some(&qmp_target));

    let contract = PlanContract {
        runtime_api: "0.1.0".to_owned(),
        exe_path: path_text(&qemu),
        work_dir: path_text(&profile.vm_dir),
        serial_log: path_text(&profile.vm_dir.join("serial.log")),
        min_args: 1,
    };

    let mut accesses = vec![
        PathAccess {
            path: path_text(&engine),
            access: Access::ReadOnly,
            purpose: "stambha-engine boot-plan planner".to_owned(),
            touched_now: false,
        },
        PathAccess {
            path: path_text(&qemu),
            access: Access::ReadOnly,
            purpose: "QEMU backend that the plan must point at".to_owned(),
            touched_now: false,
        },
        PathAccess {
            path: path_text(&code),
            access: Access::ReadOnly,
            purpose: "EDK2 code firmware".to_owned(),
            touched_now: false,
        },
        PathAccess {
            path: path_text(&efi),
            access: Access::ReadOnly,
            purpose: "Stela boot EFI staged into the boot volume".to_owned(),
            touched_now: false,
        },
        PathAccess {
            path: path_text(&vars_in_vm),
            access: Access::Write,
            purpose: "EDK2 variable store copy; the runtime copy stays read-only".to_owned(),
            touched_now: false,
        },
        PathAccess {
            path: path_text(&profile.vm_dir.join("serial.log")),
            access: Access::Write,
            purpose: "guest serial log".to_owned(),
            touched_now: false,
        },
        PathAccess {
            path: path_text(&profile.vm_dir.join("qemu.log")),
            access: Access::Write,
            purpose: "backend stdout/stderr log".to_owned(),
            touched_now: false,
        },
        PathAccess {
            path: qmp_target,
            access: Access::Write,
            purpose: "local QMP endpoint (AF_UNIX, unreachable from the guest)".to_owned(),
            touched_now: false,
        },
    ];
    for (path, purpose) in [
        (profile.boot_volume.as_ref(), "staged boot media source"),
        (profile.usb_image.as_ref(), "RAW installer media"),
        (profile.disk.as_ref(), "guest system disk"),
    ] {
        if let Some(path) = path {
            accesses.push(PathAccess {
                path: path_text(path),
                access: Access::DeclaredOnly,
                purpose: purpose.to_owned(),
                touched_now: false,
            });
        }
    }

    validate_read_write_boundary(&accesses, runtime_root)?;

    let mut blockers = Vec::new();
    if profile.hosted_gpu && profile.display {
        blockers.push(
            "hosted GPU opens its own native window; the TaoVM embedding path is still unverified"
                .to_owned(),
        );
    }
    if profile.guest_net {
        blockers.push(
            "ARM guest networking is SLIRP-only in the reference implementation: no host forwarding, so inbound SSH is not available"
                .to_owned(),
        );
    }
    if profile.from_ipsw {
        blockers.push(
            "IPSW recovery needs an Apple signature service round trip plus ~86 GiB free space; neither is checked by this precheck"
                .to_owned(),
        );
    }
    let not_ready = vec![
        "no runtime.lock yet: this plan is derived from the given parameters, not from a bound machine"
            .to_owned(),
        "the boot-plan output contract can only be verified by running stambha-engine boot-plan, which this component must not do"
            .to_owned(),
        "user-supplied stambha-amd-wire3.efi is a firmware override with unknown provenance; it must be recorded as boot.source=user with its own hash"
            .to_owned(),
    ];

    Ok(PrecheckPlan {
        boot_plan_argv: argv,
        contract,
        rewrite_rules: rewrite_rules(),
        appended_args,
        accesses,
        blockers,
        not_ready,
    })
}

/// 校验读写边界：运行时目录内不允许出现任何写入意图。
pub fn validate_read_write_boundary(accesses: &[PathAccess], runtime_root: &Path) -> Result<()> {
    let root = normalized(runtime_root);
    for access in accesses {
        if access.access != Access::Write {
            continue;
        }
        let path = normalized(Path::new(&access.path));
        if path.starts_with(&root) {
            return Err(Error::plan(format!(
                "write access to {} is inside the runtime directory {}",
                access.path,
                runtime_root.display()
            )));
        }
    }
    Ok(())
}

fn normalized(path: &Path) -> PathBuf {
    let text = path.display().to_string().replace('/', "\\");
    let mut out = PathBuf::new();
    for segment in text.split('\\') {
        match segment {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    if cfg!(windows) {
        PathBuf::from(out.display().to_string().to_ascii_lowercase())
    } else {
        out
    }
}

/// 改写规则清单。`source` 指向参考实现的具体文件与函数，便于主控逐条比对。
pub fn rewrite_rules() -> Vec<RewriteRule> {
    let src = "ref/Reims-Go/internal/macos/stambhadriver/launch.go rewriteStambhaArgs";
    vec![
        RewriteRule {
            flag: "-accel".to_owned(),
            condition: "accel == whpx".to_owned(),
            action: "whpx,kernel-irqchip=off".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-cpu".to_owned(),
            condition: "accel == whpx".to_owned(),
            action: "host".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-display".to_owned(),
            condition: "hosted GPU".to_owned(),
            action: "none (the runtime owns the native window)".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-display".to_owned(),
            condition: "!hosted GPU && display == sdl".to_owned(),
            action: "gtk".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-machine".to_owned(),
            condition: "always".to_owned(),
            action: "hpet=off -> hpet=on".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-machine".to_owned(),
            condition: "hosted GPU && memory > 0 && no memory-backend=".to_owned(),
            action: "append memory-backend=ram".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-drive".to_owned(),
            condition: "disk is qcow2 && drive has id=guest".to_owned(),
            action: "format=raw -> format=qcow2,l2-cache-size=16M".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-device".to_owned(),
            condition: "hosted GPU".to_owned(),
            action:
                "drop isa-debug-exit,VGA,virtio-keyboard-pci,virtio-tablet-pci; re-add VGA,id=stela-console + virtio-keyboard-pci + virtio-tablet-pci + reims-graphics-pci,id=gfx,x-hosted-arm64=on"
                    .to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-device".to_owned(),
            condition: "media bus is nvme".to_owned(),
            action: "usb-storage,drive=volume -> nvme,drive=volume,serial=STELAMEDIA,bootindex=0"
                .to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-object".to_owned(),
            condition: "hosted GPU && memory > 0".to_owned(),
            action: "memory-backend-ram,id=ram,size=<N>M,share=on".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-netdev/-device".to_owned(),
            condition: "restore or guest_net".to_owned(),
            action: "user,id=stela-net + virtio-net-pci,netdev=stela-net,romfile=".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-no-reboot".to_owned(),
            condition: "restore".to_owned(),
            action: "append -no-reboot so the installer cannot boot again".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-L".to_owned(),
            condition: "qemu share dir present".to_owned(),
            action: "pass -L <runtime>/qemu/share".to_owned(),
            source: src.to_owned(),
        },
        RewriteRule {
            flag: "-qmp".to_owned(),
            condition: "QMP endpoint provided".to_owned(),
            action: "unix:<sock>,server=on,wait=off".to_owned(),
            source: src.to_owned(),
        },
    ]
}

/// 按参考实现语义改写 boot-plan 返回的参数向量。纯函数，不做 I/O。
pub fn rewrite_plan_args(
    raw_args: &[String],
    profile: &RestoreProfile,
    qemu_share_dir: Option<&Path>,
    disk_is_qcow2: bool,
    qmp_target: Option<&str>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(raw_args.len() + 20);
    let mut i = 0;
    while i < raw_args.len() {
        let flag = raw_args[i].as_str();
        if i + 1 < raw_args.len() {
            let mut value = raw_args[i + 1].clone();
            match flag {
                "-machine" => {
                    value = value.replacen(",hpet=off,", ",hpet=on,", 1);
                    if profile.hosted_gpu
                        && profile.memory_mib > 0
                        && !value.contains("memory-backend=")
                    {
                        value.push_str(",memory-backend=ram");
                    }
                    out.push(flag.to_owned());
                    out.push(value);
                    i += 2;
                    continue;
                }
                "-accel" => {
                    if profile.accel == Accel::Whpx {
                        value = "whpx,kernel-irqchip=off".to_owned();
                    }
                    out.push(flag.to_owned());
                    out.push(value);
                    i += 2;
                    continue;
                }
                "-cpu" => {
                    if profile.accel == Accel::Whpx {
                        value = "host".to_owned();
                    }
                    out.push(flag.to_owned());
                    out.push(value);
                    i += 2;
                    continue;
                }
                "-display" => {
                    if profile.hosted_gpu {
                        value = "none".to_owned();
                    } else if value == "sdl" {
                        value = "gtk".to_owned();
                    }
                    out.push(flag.to_owned());
                    out.push(value);
                    i += 2;
                    continue;
                }
                "-drive" => {
                    if disk_is_qcow2 && value.contains("id=guest,") {
                        value = value.replacen("format=raw,", "format=qcow2,l2-cache-size=16M,", 1);
                    }
                    out.push(flag.to_owned());
                    out.push(value);
                    i += 2;
                    continue;
                }
                "-device" => {
                    if profile.hosted_gpu
                        && (value.starts_with("isa-debug-exit,")
                            || value == "VGA"
                            || value == "virtio-keyboard-pci"
                            || value == "virtio-tablet-pci")
                    {
                        i += 2;
                        continue;
                    }
                    if profile.media_bus == MediaBus::Nvme
                        && value.starts_with("usb-storage,drive=volume,")
                    {
                        value = "nvme,drive=volume,serial=STELAMEDIA,bootindex=0".to_owned();
                    }
                    out.push(flag.to_owned());
                    out.push(value);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(flag.to_owned());
        i += 1;
    }

    if profile.hosted_gpu {
        if profile.memory_mib > 0 {
            out.push("-object".to_owned());
            out.push(format!(
                "memory-backend-ram,id=ram,size={}M,share=on",
                profile.memory_mib
            ));
        }
        for device in [
            "VGA,id=stela-console",
            "virtio-keyboard-pci",
            "virtio-tablet-pci",
            "reims-graphics-pci,id=gfx,x-hosted-arm64=on",
        ] {
            out.push("-device".to_owned());
            out.push(device.to_owned());
        }
    } else if !profile.display {
        out.push("-device".to_owned());
        out.push("VGA".to_owned());
    }
    if profile.restore || profile.guest_net {
        out.push("-netdev".to_owned());
        out.push("user,id=stela-net".to_owned());
        out.push("-device".to_owned());
        out.push("virtio-net-pci,netdev=stela-net,romfile=".to_owned());
    }
    if profile.restore {
        out.push("-no-reboot".to_owned());
    }
    if let Some(dir) = qemu_share_dir {
        out.push("-L".to_owned());
        out.push(dir.display().to_string());
    }
    if let Some(target) = qmp_target {
        out.push("-qmp".to_owned());
        out.push(target.to_owned());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> RestoreProfile {
        RestoreProfile {
            vm_dir: PathBuf::from("C:/taovm-tmp/machines/vm1"),
            memory_mib: 16 * 1024,
            cpus: 8,
            accel: Accel::Whpx,
            media_bus: MediaBus::Usb,
            hosted_gpu: true,
            display: true,
            boot_volume: Some(PathBuf::from("C:/taovm-tmp/media/boot")),
            usb_image: None,
            disk: Some(PathBuf::from("C:/taovm-tmp/machines/vm1/disk.qcow2")),
            gpu: Some("auto".to_owned()),
            stela_args: None,
            restore: true,
            guest_net: false,
            from_ipsw: true,
        }
    }

    /// 探测计划必须逐字等于唯一允许的形态；任何追加都要被拒绝。
    #[test]
    fn probe_args_are_exact_and_forbidden_flags_rejected() {
        let base: Vec<String> = PROBE_ARGS.iter().map(|a| (*a).to_owned()).collect();
        assert!(verify_probe_args(&base).is_ok());
        let mut extra = base.clone();
        extra.push("-drive".to_owned());
        assert!(verify_probe_args(&extra).is_err());
        let mut swapped = base.clone();
        swapped[7] = "tcp:127.0.0.1:4444".to_owned();
        assert!(verify_probe_args(&swapped).is_err());
    }

    /// 参考实现的改写语义：托管 GPU 下 `-display` 必须变成 none，并追加共享内存后
    /// 重新加回输入/显卡设备。
    #[test]
    fn rewrite_matches_reference_behaviour_for_hosted_gpu() {
        let raw: Vec<String> = [
            "-machine",
            "q35,hpet=off,accel=whpx",
            "-accel",
            "whpx",
            "-cpu",
            "max",
            "-display",
            "sdl",
            "-device",
            "isa-debug-exit,",
            "-device",
            "VGA",
            "-device",
            "virtio-keyboard-pci",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let out = rewrite_plan_args(
            &raw,
            &profile(),
            Some(Path::new("C:/rt/qemu/share")),
            true,
            Some("unix:C:/vm/qmp.sock,server=on,wait=off"),
        );
        let joined = out.join(" ");
        assert!(
            joined.contains("q35,hpet=on,accel=whpx,memory-backend=ram"),
            "{joined}"
        );
        assert!(joined.contains("whpx,kernel-irqchip=off"), "{joined}");
        assert!(joined.contains("-cpu host"), "{joined}");
        assert!(joined.contains("-display none"), "{joined}");
        assert!(!joined.contains("isa-debug-exit"), "{joined}");
        assert!(
            joined.contains("reims-graphics-pci,id=gfx,x-hosted-arm64=on"),
            "{joined}"
        );
        assert!(
            joined.contains("memory-backend-ram,id=ram,size=16384M,share=on"),
            "{joined}"
        );
        assert!(joined.contains("-no-reboot"), "{joined}");
        assert!(joined.contains("-L C:/rt/qemu/share"), "{joined}");
        assert!(
            joined.contains("-qmp unix:C:/vm/qmp.sock,server=on,wait=off"),
            "{joined}"
        );
        // 托管 GPU 下不应重复追加 VGA（原始 VGA 被剔除，只保留 id=stela-console 那个）。
        assert!(
            !joined.contains("VGA -"),
            "bare VGA device re-added: {joined}"
        );
        assert_eq!(
            joined.matches("VGA,id=stela-console").count(),
            1,
            "{joined}"
        );
    }

    /// 非托管且关闭显示时才补一个 VGA；nvme 介质要换设备驱动。
    #[test]
    fn rewrite_handles_non_hosted_and_nvme_media() {
        let mut p = profile();
        p.hosted_gpu = false;
        p.display = false;
        p.media_bus = MediaBus::Nvme;
        p.restore = false;
        p.guest_net = false;
        p.accel = Accel::Tcg;
        let raw: Vec<String> = [
            "-device",
            "usb-storage,drive=volume,serial=STELAMEDIA",
            "-accel",
            "tcg",
            "-cpu",
            "max",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let out = rewrite_plan_args(&raw, &p, None, false, None);
        let joined = out.join(" ");
        assert!(
            joined.contains("nvme,drive=volume,serial=STELAMEDIA,bootindex=0"),
            "{joined}"
        );
        assert!(!joined.contains("-display"), "{joined}");
        assert!(joined.ends_with("-device VGA"), "{joined}");
        assert!(!joined.contains("-no-reboot"), "{joined}");
        assert!(!joined.contains("-netdev"), "{joined}");
    }

    /// 预检计划是纯数据：读写边界里运行时目录只允许只读，VM 目录不允许声明为已接触。
    #[test]
    fn precheck_plan_keeps_runtime_read_only_and_touches_nothing() {
        let root = Path::new("C:/isolated/runtime-copy");
        let plan = precheck_plan(root, &profile()).expect("precheck");
        validate_read_write_boundary(&plan.accesses, root).expect("boundary");
        for access in &plan.accesses {
            assert!(
                !access.touched_now,
                "{} must not be touched by precheck",
                access.path
            );
        }
        let joined = plan.boot_plan_argv.join(" ");
        assert!(joined.contains("boot-plan"), "{joined}");
        assert!(
            joined.contains("--firmware-vars C:\\taovm-tmp\\machines\\vm1\\firmware\\edk2-vars.fd"),
            "{joined}"
        );
        assert!(
            !joined.contains("runtime-copy\\firmware\\edk2-vars.fd"),
            "{joined}"
        );
        assert!(plan.appended_args.join(" ").contains("-no-reboot"));
        assert!(!plan.not_ready.is_empty());
    }

    /// 边界校验必须真的拦下"往运行时目录写"的计划。
    #[test]
    fn boundary_rejects_write_inside_runtime() {
        let accesses = vec![PathAccess {
            path: "C:/isolated/runtime-copy/firmware/edk2-vars.fd".to_owned(),
            access: Access::Write,
            purpose: "test".to_owned(),
            touched_now: true,
        }];
        assert!(
            validate_read_write_boundary(&accesses, Path::new("C:/isolated/runtime-copy")).is_err()
        );
    }

    #[test]
    fn profile_validation_rejects_impossible_combinations() {
        assert!(profile().validate().is_ok());
        let mut p = profile();
        p.memory_mib = 8 * 1024;
        assert!(p.validate().is_err(), "IPSW restore requires >= 12 GiB");
        let mut p = profile();
        p.usb_image = Some(PathBuf::from("C:/x.img"));
        assert!(p.validate().is_err(), "exactly one boot media");
        let mut p = profile();
        p.boot_volume = None;
        assert!(p.validate().is_err());
        let mut p = profile();
        p.cpus = 0;
        assert!(p.validate().is_err());
        let mut p = profile();
        p.stela_args = Some("--foo\r\n--bar".to_owned());
        assert!(p.validate().is_err());
        let mut p = profile();
        p.gpu = Some("/etc/icd.d/nvidia.json".to_owned());
        assert!(p.validate().is_ok());
        let mut p = profile();
        p.gpu = Some("not-a-selector".to_owned());
        assert!(p.validate().is_err());
    }

    /// boot-plan 输出契约：任一路径不符都要拒绝，避免"计划与实参不一致"。
    #[test]
    fn plan_output_contract_is_enforced() {
        let contract = PlanContract {
            runtime_api: "0.1.0".to_owned(),
            exe_path: "C:/rt/qemu/bin/qemu-system-x86_64.exe".to_owned(),
            work_dir: "C:/vm".to_owned(),
            serial_log: "C:/vm/serial.log".to_owned(),
            min_args: 1,
        };
        let ok = BootPlanOutput {
            runtime_api: "0.1.0".to_owned(),
            exe_path: "c:/rt/qemu/bin/qemu-system-x86_64.exe".to_owned(),
            work_dir: "C:\\vm".to_owned(),
            serial_log: "C:/VM/serial.log".to_owned(),
            args: vec!["-machine".to_owned(), "q35".to_owned()],
        };
        assert!(verify_plan_output(&contract, &ok).is_ok());
        let bad = BootPlanOutput {
            exe_path: "C:/other/qemu.exe".to_owned(),
            ..ok.clone()
        };
        assert!(verify_plan_output(&contract, &bad).is_err());
        let mut bad_args = ok.clone();
        bad_args.args.clear();
        assert!(verify_plan_output(&contract, &bad_args).is_err());
    }

    #[test]
    fn boot_plan_output_parse_requires_fields() {
        assert!(BootPlanOutput::parse("{}").is_err());
        let parsed = BootPlanOutput::parse(
            r#"{"runtime_api":"0.1.0","exe_path":"C:/q.exe","args":["-m","64"],"work_dir":"C:/vm","serial_log":"C:/vm/serial.log"}"#,
        )
        .expect("parse");
        assert_eq!(parsed.args.len(), 2);
    }
}
