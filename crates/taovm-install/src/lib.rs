// @author kongweiguang
#![deny(unsafe_code)]

//! TaoVM P09c/P09d：可被 Manager 接入的合法全新恢复后端适配器。
//!
//! 组成关系：
//! - `taovm-restore` 拥有 recovery 状态机、预检、介质回执、启动许可与串口解析；
//! - `taovm-stambha` 拥有受信运行时副本标记、批准条目、完整性闸门与 QMP 客户端；
//! - 本 crate 只做“把两者接起来”的执行适配：现场摘要、介质制作、boot-plan
//!   改写/校验、QEMU 进程监督、取消/超时/重开对账，以及可测试的 Child 句柄管理。
//!
//! 安全边界：
//! - 不提供 CLI、任意命令或任意程序入口；所有外部程序来自 P09 固定 argv 或
//!   受信副本内的固定路径。
//! - `unsafe` 只在唯一的 Windows 平台模块 `listener_windows` 内开启（主控批准的
//!   窄 API `GetExtendedTcpTable`），其余代码由这里的 `deny(unsafe_code)` 与
//!   workspace lint 共同禁止；架构门禁另外钉住“仅此一个文件出现 unsafe”。
//! - 用户授权必须由调用层显式传入；适配器不会从环境、旧状态或“没有拒绝”推断
//!   授权。缺少授权、运行时/清单/锁/摘要/固件不符时一律拒绝。
//! - 不修改 P04 投影、SQLite、UI 或 Manager；不删除用户数据；失败现场只重命名
//!   到 recovery 内的隔离目录。
//! - QMP 只走子进程 stdio（`-qmp stdio`），不使用 TCP/命名管道；终止只走
//!   `Child` 句柄，不按 PID 操作。
//!
//! 未验证项（不得在产品中写成可用）：真实 macOS 安装、真实 stela-dev 介质、
//! 真实 QEMU 启动/首帧、AMD 固件兼容性、Apple FDR/许可。当前测试只使用合成
//! IPSW/运行时/介质与脚本化驱动。

pub mod authorization;
mod boot_efi;
mod boot_stage;
pub mod cancel;
pub mod driver;
pub mod error;
mod exec;
pub mod forward;
/// 唯一的平台专属模块：窄 API 监听归属查询。其它平台不编译它，也就不会
/// 多出第二条 `unsafe` 路径。
#[cfg(windows)]
mod listener_windows;
pub mod macos_tools_media;
pub mod media;
pub mod plan;
pub mod ports;
pub mod prepare;
pub mod reconcile;
pub mod runtime;
pub mod supervise;
pub mod trust;
// P20c：Ubuntu x64 的安装/试用执行适配器。与 P09 恢复状态机分离：产品不会从
// 任何证据推断“Ubuntu 已安装完成”，只记录启动器运行过、用户手动确认继续启动。
pub mod ubuntu;

pub use authorization::{InstallAuthorization, RestoreMode, RetryAuthorization};
pub use cancel::InstallCancelToken;
pub use driver::{DriverSpawn, MachineDriver, QmpEventInfo, QmpStatus, StopReport};
pub use error::Result;
pub use media::{MediaExecutor, MediaReport, MediaRun, produce_media, produce_media_with_default};
pub use plan::{
    BootPlanner, FinalBootPlan, LaunchResources, finalize_boot_plan,
    finalize_boot_plan_with_resources,
};
pub use ports::{
    PortLease, PortReservations, ReservationRole, SystemLoopbackProbe, ensure_forward_ports,
    ensure_forward_ports_with,
};
pub use prepare::{OpenReport, PrepareOptions, PrepareReport, PrepareRequest, PreparedInstall};
pub use reconcile::{
    InstallProcessGate, KnownProcessOwner, Reconciliation, abandon_unreconciled_launch,
    install_process_gate, reconcile,
};
pub use runtime::{
    ControlHandle, ForwardEvidence, ForwardEvidenceSource, ForwardReport, ForwardReportState,
    ForwardRuleReport, LaunchFactory, ListenerOwner, ListenerOwnership, RUN_SESSION_FILE,
    RUN_SESSION_SCHEMA, RunConsole, RunExit, RunExitReason, RunLaunch, RunLaunchReport,
    RunObservation, RunPreflightSummary, RunRequest, RunSession, RunSessionPhase, RunSessionRecord,
    RunStartFailure, RunState, RuntimeEngine, SessionEvidence, classify_run_permit,
};
pub use supervise::{
    DriveReport, PhaseOutcome, PhaseReport, SupervisorSettings, drive_until_settled,
    drive_until_settled_with_console, drive_with_defaults, drive_with_defaults_and_console,
    drive_with_defaults_console_and_media_progress, run_phase, run_phase_with_console,
    run_phase_with_defaults,
};
pub use taovm_restore::preflight::{HostFacts, MediaAuthorization};
pub use taovm_restore::{Error, ErrorCode};
pub use trust::{RuntimeTrust, TrustedRuntime, ensure_record_matches, verify_trusted_runtime};

/// P10 控制台类型从 install 门面转出；Manager/UI 不需要新增依赖边，也不会
/// 直接接触 QMP 客户端或进程句柄。
pub mod console {
    pub use taovm_console::*;
}

/// 组件标识，避免与产品版本号混淆。
pub const COMPONENT: &str = "taovm-install";

/// 监督循环当前阶段的稳定编码。Manager 的进度回调在 `drive_until_settled`
/// 借用会话时无法再借用 `PreparedInstall`，因此通过原子量读取。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ObservedPhase {
    Unknown = 0,
    Restore = 1,
    FirstBoot = 2,
    SetupAssistant = 3,
}

impl ObservedPhase {
    /// 从原子量解码；未知值按 `Unknown` 处理，不猜测阶段。
    pub const fn from_code(value: u8) -> Self {
        match value {
            1 => Self::Restore,
            2 => Self::FirstBoot,
            3 => Self::SetupAssistant,
            _ => Self::Unknown,
        }
    }

    /// 编码值；与 `from_code` 成对维护。
    pub const fn code(self) -> u8 {
        self as u8
    }
}

#[cfg(test)]
mod child_fixture;
#[cfg(test)]
mod tests;
