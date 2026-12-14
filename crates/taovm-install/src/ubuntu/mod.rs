// @author kongweiguang
//!
//! P20c：Ubuntu x64 安装与只读试用的执行适配器。
//!
//! 为什么需要独立模块：P09/P10 的执行链是“IPSW → Stambha 恢复 → macOS 系统盘”，
//! 它的证据（介质回执、串口阶段、NVRAM 身份）只对 Apple 恢复有意义。Ubuntu 的
//! 事实完全不同：
//!
//! - 安装由人在来宾安装器里完成，产品**不能**从镜像、串口或退出码推断“装好了”；
//! - 试用与安装的差别只是“有没有一块新系统盘”，不需要恢复状态机；
//! - 两种路径都必须能证明用的是同一个受信 QEMU/EDK2 与同一个已校验 ISO。
//!
//! 因此这里复用受信任的底层事实（运行时批准与执行前闸门、进程身份、QMP 客户端、
//! 单帧控制台），但**不复用**恢复状态机：任何“自动完成安装”的推断都是伪造行为。
//!
//! 安全边界：
//! - 只接受数据根 `<data-root>/runtimes/` 下经批准条目与执行前闸门复核的运行时；
//! - ISO 路径由镜像库绑定提供，每次启动前重新比对大小与 SHA-256；
//! - argv 只由本模块的固定模板生成，并在 spawn 前按白名单校验，禁止透传宿主
//!   任意路径、内核/initrd、字符设备或网络后端；
//! - 磁盘只在 `machines/<uuid>/disks/` 下用 `create_new` 创建，已存在的任何文件
//!   都不覆盖；容量不足时明确阻断；
//! - 不提供 CLI、任意命令入口，也不按 PID 操作进程：终止只走自己持有的
//!   `Child` 句柄。
//!
//! 未验证项（不得写成可用）：真实 Ubuntu 安装完整流程、安装后从系统盘启动、
//! 真实来宾下的输入延迟与画面一致性。产品内只记录“启动过安装器/试用介质”，
//! 从不标记“已安装”。

mod engine;
mod plan;
mod session;
mod tools_media;
mod verify;

use uuid::Uuid;

pub use engine::{
    AbandonPrecheck, UBUNTU_IDLE_WAIT, UbuntuConsole, UbuntuEngine, UbuntuRuntimeSource,
    UbuntuSession, UbuntuStartFailure, UbuntuTerminalObserver, VerifiedRuntimeSource,
};
pub use plan::{
    CONSOLE_DEVICE_ID, TOOLS_CD_DEVICE, TOOLS_CD_DRIVE_ID, TOOLS_CHARDEV_ID, TOOLS_GUEST_ADDRESS,
    TOOLS_GUEST_ENDPOINT, TOOLS_GUEST_PORT, TOOLS_HOST_ADDRESS, TOOLS_NETDEV_ID, TOOLS_NIC_DEVICE,
    UBUNTU_CONSOLE_PHASE, UbuntuBootPlan, UbuntuPlanInputs, boot_order_for, build_boot_plan,
    validate_ubuntu_args,
};
pub use session::{
    DiskProvenance, UBUNTU_SESSION_FILE, UBUNTU_SESSION_SCHEMA, UbuntuDiskInfo,
    UbuntuLaunchEvidence, UbuntuRunPhase, UbuntuRunRecord, UbuntuSnapshot, now_ms,
    read_session_record, write_abandoned_record, write_session_record,
};
pub use tools_media::{
    MAX_TOOLS_MEDIA_RECORD_BYTES, TOOLS_MEDIA_UNSIGNED_NOTE, UBUNTU_TOOLS_MEDIA_FILE,
    UBUNTU_TOOLS_MEDIA_SCHEMA, UbuntuToolsMediaSelection, clear_tools_media,
    lightweight_tools_media_problem, prepare_tools_media_selection, read_tools_media,
    select_tools_media, tools_media_record_clearable, tools_media_record_path,
    tools_media_storage_ready, verify_selected_tools_media, write_tools_media_selection,
};
pub use verify::{
    DISK_FREE_SPACE_RESERVE_GIB, MAX_DISK_GIB, MIN_DISK_GIB, UEFI_VARS_REL, UbuntuDiskSpec,
    UbuntuIsoMedium, UbuntuIsoReceipt, UbuntuRuntime, UbuntuRuntimePin, create_system_disk,
    ensure_independent_vars, inspect_system_disk, verify_iso_medium, verify_ubuntu_runtime,
};

// 退出事实与运行状态沿用 P10c 的同一套词汇：`RunState` 的 `Unverified` 与
// `Exited` 语义（“无法证明”不是“已停止”）在这里完全一致，再定义一套只会让
// 界面把两者混为一谈。
pub use crate::runtime::{RunExit, RunExitReason, RunObservation, RunState};

/// 一次 Ubuntu 会话要做什么。
///
/// 三个值对应三种不同的 argv 与不同的副作用，不能互相替代：`Trial` 永远不挂盘，
/// `Install` 只写这台机器的新系统盘，`Continue` 不再挂安装介质。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UbuntuMode {
    /// 只读试用：挂载只读 ISO，无系统盘、无网络。
    Trial,
    /// 安装：只读 ISO + 本机新建的独立系统盘。
    Install,
    /// 从系统盘继续启动：不挂安装介质，只读打开上次创建的系统盘。
    Continue,
}

impl UbuntuMode {
    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trial => "trial",
            Self::Install => "install",
            Self::Continue => "continue",
        }
    }

    /// 界面展示文本，只描述用户看到的动作。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Trial => "只读试用",
            Self::Install => "安装到新系统盘",
            Self::Continue => "从系统盘启动",
        }
    }

    /// 是否使用安装介质（ISO）。`Continue` 不挂 ISO，避免从介质重新进入安装器。
    pub const fn uses_medium(self) -> bool {
        matches!(self, Self::Trial | Self::Install)
    }

    /// 是否使用系统盘。
    pub const fn uses_system_disk(self) -> bool {
        matches!(self, Self::Install | Self::Continue)
    }
}

/// 启动请求。所有外部路径都是调用方已经绑定并校验过的值，本模块仍会逐项复核。
///
/// `cpus`/`memory_mib` 来自用户已保存的配置；`disk_gib` 只在 `Install` 时使用。
/// 资源上下界由领域层保证，这里仍保留检查，因为适配器是可以被单独调用的边界。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuStartRequest {
    pub machine_id: Uuid,
    pub mode: UbuntuMode,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u32,
    pub iso: UbuntuIsoMedium,
    pub runtime: UbuntuRuntimePin,
    /// 宿主 WHPX 是否在本次启动前被重新确认。未确认时拒绝启动，而不是降级到
    /// TCG：计划里明确要求同架构硬件虚拟化，静默降级会让验收结果失真。
    pub whpx_ready: bool,
    /// 仅 `Continue` 且用户主动启用 Tools 时，宿主回环监听预分配的固定端口。
    /// 其余模式必须为 None，保持 `-nic none`。
    pub tools_host_port: Option<u16>,
    /// 仅 Continue+Tools 且用户显式选择的 Tools 只读介质记录；引擎会在写许可前
    /// 重新完整校验文件字节与封存摘要，再作为独立固定只读 CD-ROM 挂载。
    pub tools_iso: Option<UbuntuToolsMediaSelection>,
}

/// 启动成功后的证据。每一项都是现场测量或实际生成的值，调用方据此写能力报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuStartReport {
    pub machine_id: Uuid,
    /// 引擎分配的会话编号；后续控制必须带它，旧窗口不能控制新会话。
    pub session: u64,
    pub mode: UbuntuMode,
    pub pid: u32,
    pub args_sha256: String,
    pub engine_sha256: String,
    pub iso_sha256: String,
    pub vars_sha256: String,
    pub console_session: u64,
    /// `Continue` + Tools 的固定宿主回环端口；None 表示本次会话无网络。
    pub tools_host_port: Option<u16>,
    /// 本次真正挂载的 Tools 只读 ISO 摘要/版本；None 表示未挂载（不隐式挂载）。
    pub tools_iso_sha256: Option<String>,
    pub tools_iso_manifest_sha256: Option<String>,
    pub tools_iso_version: Option<String>,
    /// 本次会话使用的系统盘（`Trial` 为 None）。
    pub disk: Option<UbuntuDiskInfo>,
}

impl UbuntuStartReport {
    /// 供能力报告引用的证据文本：写明实际核对的运行时、ISO 与磁盘。
    pub fn evidence(&self) -> String {
        let disk = match &self.disk {
            Some(disk) => format!("新系统盘 {}（{}）", disk.rel_path, disk.size_label()),
            None => "不挂任何磁盘".to_owned(),
        };
        let network = match self.tools_host_port {
            Some(port) => format!(
                "固定受限 Tools 通道配置（来宾 {} → 宿主 127.0.0.1:{port}；restrict=on 隔离效果待真实来宾验收）",
                TOOLS_GUEST_ENDPOINT
            ),
            None => "无网络".to_owned(),
        };
        let tools_media = match (&self.tools_iso_sha256, &self.tools_iso_version) {
            (Some(sha256), Some(version)) => format!(
                "；Tools 只读介质 {version}（ISO {}…，清单 {}…，完整校验通过，unsigned 开发未签名；不自动执行/授权）",
                short_hash(sha256),
                short_hash(self.tools_iso_manifest_sha256.as_deref().unwrap_or(""))
            ),
            _ => "；未挂载 Tools 只读介质".to_owned(),
        };
        format!(
            "{}；QEMU {}…；EDK2 {}…；ISO {}…；{}；{network}{tools_media}",
            self.mode.label(),
            short_hash(&self.engine_sha256),
            short_hash(&self.vars_sha256),
            short_hash(&self.iso_sha256),
            disk
        )
    }
}

/// 报告与错误里只显示摘要前缀，避免把 64 位哈希铺满一行。
fn short_hash(value: &str) -> &str {
    value.get(..12).unwrap_or(value)
}

#[cfg(test)]
mod tests;
