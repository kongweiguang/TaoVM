// @author kongweiguang
//!
//! P10c 正常运行引擎：把「已经安装完成」的 ARM 机器从受信运行时启动、观察、
//! 控制并回收。
//!
//! 为什么不复用安装阶段的监督循环：P09 的 `PreparedInstall` 持有安装状态、
//! 校验 P04 修订未变，并在结束时推进 `restore-state.json`。正常运行不能写任何
//! 安装状态，也不能因为用户改过配置就拒绝启动；它需要的是另一组事实：
//! - 安装确实到达 `Ready`（`Stage::is_terminal_success`）；
//! - 介质回执仍在，boot volume 与系统盘仍是回执绑定的文件对象；
//! - 运行时仍是通过批准条目与执行前闸门的受信副本，且与安装记录一致；
//! - 启动方案由 `stambha-engine boot-plan` 生成并经 `finalize_boot_plan` 严格
//!   校验（绝不重新挂安装盘，也不要求已退役的 installer）。
//!
//! 与 P09 共享的东西刻意保持单一实现：`RealBootPlanner`、`RealMachineDriver`、
//! `finalize_boot_plan`、NVRAM 身份校验、QMP 客户端与控制台门面。这样“安装时
//! 能跑的参数/闸门”与“正常运行时能跑的参数/闸门”不会漂移。
//!
//! 生命周期语义（不伪造）：
//! - `start` 先写**启动许可**（`run-session.json` 的 `Launching`），再生成计划、
//!   spawn、握手；只有 QMP 确认后才写成 `Running` 并登记进程身份。
//! - 暂停/继续/重启都通过同一路 QMP 串行执行；重启是 `system_reset`，不换代次。
//! - 停止先礼貌 `system_powerdown`，超时后 `quit`，最后只按 `Child` 句柄终止；
//!   只有真正回收到退出事实才报告 `Stopped`/`Crashed`。
//! - 重开客户端后，本进程没有会话时只按持久化许可 + 进程身份对账：能证明是当初
//!   那个进程就报 `Running`（但**没有控制句柄**，不能假装能停），能证明它已不在
//!   才报退出；证明不了的一律 `Unverified`，并保留显式“放弃未确认运行”入口。
//!
//! 本模块不提供 CLI、不接受任意可执行文件/参数，也不按 PID 操作进程。

use crate::cancel::InstallCancelToken;
use crate::driver::{DriverSpawn, MachineDriver};
use crate::error::{Result, blocked};
use crate::forward::{LiveFacts, system_listener_ownership};
use crate::plan::{
    BootPlanner, CONSOLE_DEVICE_ID, FinalBootPlan, LaunchResources, REIMS_DISPLAY,
    finalize_boot_plan_with_resources,
};
use crate::ports::{PortLease, PortReservations, SystemLoopbackProbe};
use crate::reconcile::{InstallProcessGate, install_process_gate};
use crate::supervise::{ensure_uefi_vars_for, qemu_share_dir_for};
use crate::trust::{RuntimeTrust, TrustedRuntime, ensure_record_matches, verify_trusted_runtime};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use taovm_console::{ConsoleHub, ConsoleOptions, ScreendumpLimits};
use taovm_images::{CancelToken as ImageCancelToken, NoopProgress};
use taovm_restore::command::{LaunchPhase, ProcessCommand, QemuRequirements, RuntimeCommandPaths};
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::network::{LoopbackForward, LoopbackPortProbe, NetworkPlan};
use taovm_restore::state::{InstallRecord, LaunchPermit, LaunchSpec, Stage};
use taovm_restore::store::RecoveryRunLock;
use taovm_restore::time::Timestamp;
use taovm_restore::{Error, ErrorCode};
use taovm_stambha::manifest::REL_QEMU;
use taovm_stambha::process::{ExitInfo, ProcessIdentity, ProcessProbe};
use uuid::Uuid;

/// 持久化启动许可的 schema。字段含义变化必须递增。
pub const RUN_SESSION_SCHEMA: u32 = 1;
/// 运行许可文件名；位于 `machines/<uuid>/recovery/`。
pub const RUN_SESSION_FILE: &str = "run-session.json";
/// 许可文件上限；它只保存身份与哈希，不保存日志或凭据。
const MAX_SESSION_BYTES: u64 = 128 * 1024;
/// 等待“已启动”确认的上限。boot-plan 自带 2 分钟超时，握手 20 秒，这里再留余量。
const START_TIMEOUT: Duration = Duration::from_secs(240);
/// 普通状态/暂停/继续/重启的等待上限。QMP 单命令 5 秒，留出排队与取帧时间。
const CONTROL_TIMEOUT: Duration = Duration::from_secs(20);
/// 停止的总等待上限：礼貌关机宽限 + quit 宽限 + 句柄终止都包含在内。
const STOP_TIMEOUT: Duration = Duration::from_secs(150);
/// 默认礼貌关机宽限。真实来宾关机可能需要一段时间，超时后走 quit。
const DEFAULT_STOP_GRACE: Duration = Duration::from_secs(45);
/// 监督循环空闲等待上限；既避免忙轮询/增加空闲唤醒，也保留进程退出的
/// 有界轮询。ConsoleHub 输入/刷新或控制/停止到达时会提前唤醒，不会被这个
/// 常量拖住。
const IDLE_WAIT: Duration = Duration::from_millis(100);
/// 逐字节轮询进程退出的间隔（只在停止路径使用，不进入常规循环）。
const EXIT_POLL: Duration = Duration::from_millis(25);

/// 正常运行使用“已安装系统”的启动方案。
///
/// 这里沿用 `SetupAssistant` 这一档，是因为 preview.3 的 boot-plan 只用“是否
/// 传 `--boot-volume`”区分安装器与已安装系统；已安装系统的 argv（内置 boot
/// volume + 系统盘 + 控制台设备）与设置助理阶段完全相同。它是计划形状，不是
/// 安装状态机阶段：正常运行不会写 `restore-state.json`，也不会重新挂安装盘。
const RUN_PLAN_PHASE: LaunchPhase = LaunchPhase::SetupAssistant;

/// 一次正常运行前的请求。`machine_id` 用于定位 P04 机器目录；资源与运行时绑定
/// 必须与安装记录一致，否则启动会与当初安装的引导链不符。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRequest {
    pub machine_id: Uuid,
    pub generation: u64,
    pub cpus: u32,
    pub memory_mib: u64,
    /// P04 运行时锁记录的清单摘要（`RuntimeLock::manifest_sha256`）。
    ///
    /// 为什么必须传：安装记录描述“当初用哪份副本安装”，P04 锁描述“现在用户
    /// 选择哪份副本”。两者不同就意味着安装后换绑过运行时，正常运行不能默默用
    /// 其中一份启动，必须拒绝并要求重新准备。
    pub runtime_manifest_sha256: String,
    /// P04 锁里的 EDK2 code 摘要；必须等于安装记录里的同一文件。
    pub firmware_edk2_code: String,
    /// P04 锁里的 EDK2 vars 摘要；只在使用默认固件时比较。
    pub firmware_edk2_vars: Option<String>,
    /// 当前配置是否选择了 NAT 网络。
    ///
    /// 为什么由调用方显式告知：preview.3 的启动计划固定使用 `-netdev user`，桥接/
    /// 仅主机/断开还没有被重新生成的 argv 支持。默默用 NAT 代替用户选的桥接就是
    /// 伪造行为，因此这里拒绝而不是降级。
    pub network_nat: bool,
    pub whpx_ready: bool,
    /// One explicit launch only; ordinary starts always pass None.
    pub macos_tools: Option<crate::macos_tools_media::MacosToolsInput>,
}

/// 预检证据摘要。只包含可复核事实，不含用户凭据或绝对路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPreflightSummary {
    pub machine_id: Uuid,
    pub display_name: String,
    pub stage: Stage,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
    pub runtime_manifest_sha256: String,
    pub engine_sha256: String,
    pub media_receipt_sha256: String,
    pub installer_retired: bool,
    pub verified_files: usize,
}

impl RunPreflightSummary {
    /// 供能力报告使用的证据文本：写明实际核对过的运行时与介质回执，而不是
    /// “已就绪”这种无法复核的结论。
    pub fn evidence(&self) -> String {
        format!(
            "stambha 运行时清单 {}… 与 QEMU {}… 已通过执行前闸门；安装阶段 {}；介质回执 {}…；{} 核 / {} MiB；核对文件 {} 个",
            short_hash(&self.runtime_manifest_sha256),
            short_hash(&self.engine_sha256),
            self.stage.as_str(),
            short_hash(&self.media_receipt_sha256),
            self.cpus,
            self.memory_mib,
            self.verified_files
        )
    }
}

/// 一次请求的完整预检，包含启动计划所需的输入。
///
/// 字段私有：外部只能通过 [`RuntimeEngine::preflight`] 拿到摘要，不能自己拼
/// 一份“看起来合法”的启动输入交给驱动。
pub struct RunPreflight {
    machine_id: Uuid,
    layout: RecoveryLayout,
    record: InstallRecord,
    trusted: TrustedRuntime,
    boot_plan_command: ProcessCommand,
    boot_plan_expectation: taovm_restore::command::BootPlanExpectation,
    qemu_share: Option<PathBuf>,
    whpx_ready: bool,
    /// 本次启动实际使用的资源（来自用户已保存的最新配置）。
    resources: LaunchResources,
    /// 本次启动的网络计划（P04 投影里的附着方式 + 用户显式配置的转发）。
    ///
    /// 为什么在预检里就确定：启动计划（argv）必须与“写进运行证据的那份规则”
    /// 来自同一份投影；否则启动后记录的规则和实际 argv 可能不同。
    network: NetworkPlan,
    /// Never stored in the machine projection or reused by a later run.
    macos_tools: Option<crate::macos_tools_media::MacosToolsInput>,
    /// 只有真正启动时才持有 recovery 排它锁；只读预检不占锁。
    _permission: Option<RecoveryRunLock>,
}

impl RunPreflight {
    /// 只读摘要，供能力探测与诊断展示。
    pub fn summary(&self) -> RunPreflightSummary {
        RunPreflightSummary {
            machine_id: self.machine_id,
            display_name: self.record.display_name.clone(),
            stage: self.record.stage,
            cpus: self.resources.cpus,
            memory_mib: self.resources.memory_mib,
            disk_gib: self.record.resources.disk_gib,
            runtime_manifest_sha256: self.trusted.manifest_sha256.clone(),
            engine_sha256: self.trusted.engine_sha256.clone(),
            media_receipt_sha256: self
                .record
                .media
                .as_ref()
                .map(|media| media.receipt_sha256.clone())
                .unwrap_or_default(),
            installer_retired: self
                .record
                .media
                .as_ref()
                .is_some_and(|media| media.installer_retired),
            verified_files: self.trusted.verified_files,
        }
    }
}

/// 退出原因。它与 `ExitInfo` 分开：退出码只能说明进程怎么结束，原因还要结合
/// “是谁请求停止”才能区分正常关机与异常退出。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunExitReason {
    /// 来宾自行关机/重启后退出。
    GuestShutdown,
    /// 用户显式请求停止，最终按句柄回收或礼貌退出。
    UserStop,
    /// 没有停止请求，进程以失败状态退出。
    EngineCrash,
    /// 启动阶段失败，进程可能根本没建立。
    LaunchFailed,
    /// 用户显式确认放弃无法证明的启动许可；不是对进程的终止。
    ExplicitAbandon,
}

impl RunExitReason {
    /// 稳定文本，用于诊断与证据。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GuestShutdown => "guest_shutdown",
            Self::UserStop => "user_stop",
            Self::EngineCrash => "engine_crash",
            Self::LaunchFailed => "launch_failed",
            Self::ExplicitAbandon => "explicit_abandon",
        }
    }

    /// 是否应当把机器记录为“已关机”。启动失败也属于“没有虚拟机在运行”，
    /// 因此与正常关机同属一个安全终态；只有非停止请求下的非零退出才是异常。
    pub const fn is_normal_stop(self) -> bool {
        matches!(
            self,
            Self::GuestShutdown | Self::UserStop | Self::ExplicitAbandon | Self::LaunchFailed
        )
    }
}

/// `stop` 等待的终态；超时与“未确认回收”必须分开。
enum TerminalWait {
    Exited(RunExit),
    Unverified,
    TimedOut,
}

/// 一次真实退出事实。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunExit {
    pub code: Option<i32>,
    pub success: bool,
    pub terminated: bool,
    pub reason: RunExitReason,
    pub waited_ms: u128,
    /// 是否真正拿到了“进程已结束”的回收事实（wait 返回退出码，或 terminate
    /// 成功回收）。
    ///
    /// 为什么必须随退出事实一起传递：停止/终止都失败时，进程可能仍活着；
    /// 那种情况不能写成 `Exited`，否则下一次启动的旧许可检查会把它当成已结束。
    pub reclaimed: bool,
}

/// 运行状态：只可能是引擎实际观测到的几种之一。`Starting` 只在本进程内、
/// 启动确认之前存在；它不会变成持久化的机器状态。
///
/// `Unverified` 专门表示“监督线程已结束，但没有拿到进程已退出的可靠事实”：
/// 进程可能仍在运行。它不是失败退出，也不是已停止，不能写进运行许可的
/// `Exited`，只能让启动/控制继续按未确认处理。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    Starting,
    Running,
    Paused,
    Unverified,
    Exited(RunExit),
}

impl RunState {
    /// 稳定文本；用于诊断，不用于分支。
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Unverified => "unverified",
            Self::Exited(_) => "exited",
        }
    }
}

/// 一次观测结果。`pid` 只在能证明时出现。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunObservation {
    pub machine_id: Uuid,
    pub generation: u64,
    pub state: RunState,
    pub pid: Option<u32>,
    pub detail: Option<String>,
}

/// 启动成功后的证据。调用方据此构造引擎观测；`pid`/哈希都是真实执行事实。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLaunchReport {
    pub machine_id: Uuid,
    pub generation: u64,
    pub pid: u32,
    pub args_sha256: String,
    pub engine_sha256: String,
    pub console_device: Option<String>,
    /// 本次启动写进 argv 的回环转发规则。它只是“要求了什么”，不是“已在监听”：
    /// 真实监听必须由 [`RuntimeEngine::forward_report`] 现场取证。
    pub port_forwards: Vec<LoopbackForward>,
}

/// 转发报告的类型与判定在 [`crate::forward`]。这里只保留引擎侧的取证与入口，
/// 避免“证据组合”与“系统调用”混在同一个文件里。
pub use crate::forward::{
    ForwardEvidence, ForwardEvidenceSource, ForwardReport, ForwardReportState, ForwardRuleReport,
    ListenerOwner, ListenerOwnership,
};

/// 启动失败。`may_have_started` 决定调用方能否把状态回退成“已关机”。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunStartFailure {
    pub error: Error,
    /// true 表示可能已有 QEMU 子进程；上层必须按“未知”处理，先观测再决策。
    pub may_have_started: bool,
}

/// 控制台句柄：门面 + 会话代次。界面用代次绑定帧与输入，旧窗口不能控制新会话。
#[derive(Clone)]
pub struct RunConsole {
    pub session: u64,
    pub hub: Arc<ConsoleHub>,
}

/// 适配器工厂：生产返回真实 boot-plan 执行器与真实 QEMU 驱动；测试注入脚本化
/// 替身。所有工厂产物仍然经过 `finalize_boot_plan` 与驱动内的执行前闸门。
pub trait LaunchFactory: Send + Sync {
    /// 为一次启动创建计划器与驱动。驱动必须独占一个进程，不能复用别的会话。
    fn launch(&self, preflight: &RunPreflight) -> Result<RunLaunch>;
}

/// 一次启动要用的适配器。
pub struct RunLaunch {
    pub planner: Box<dyn BootPlanner + Send>,
    pub driver: Box<dyn MachineDriver>,
}

/// 生产适配器。驱动在构造时取受信运行时根与哈希；计划器固定受信 engine。
pub(crate) struct RealLaunchFactory;

impl LaunchFactory for RealLaunchFactory {
    fn launch(&self, preflight: &RunPreflight) -> Result<RunLaunch> {
        let planner = crate::plan::RealBootPlanner::new(preflight.trusted.root.clone())?;
        let driver = crate::driver::RealMachineDriver::for_layout(
            &preflight.layout,
            preflight.trusted.root.clone(),
            preflight.trusted.engine_sha256.clone(),
            preflight.trusted.firmware.edk2_code.clone(),
            preflight.trusted.manifest.clone(),
        )?;
        Ok(RunLaunch {
            planner: Box::new(planner),
            driver: Box::new(driver),
        })
    }
}

/// 持久化的启动许可。`phase` 是证据的一部分：`Launching` 表示“已授权但未确认
/// 进程”，`Running` 表示“已记录进程身份”。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSessionRecord {
    pub schema_version: u32,
    pub machine_id: Uuid,
    pub generation: u64,
    pub phase: RunSessionPhase,
    pub permit_id: Uuid,
    pub pid: Option<u32>,
    /// 进程启动时间（sysinfo 口径）。没有它就无法证明 pid 未被复用。
    pub process_start_time: Option<u64>,
    pub qemu_args_sha256: String,
    pub runtime_manifest_sha256: String,
    pub engine_sha256: String,
    pub console_device: Option<String>,
    pub started_at: Timestamp,
    /// 本次启动真正带上的回环转发规则（来自启动时的网络计划）。
    ///
    /// 为什么不从当前配置反推：配置可以改，argv 不会变。`#[serde(default)]`
    /// 让缺少该字段的旧许可仍能读入；调用方必须把空列表当成“本记录没有转发证据”，
    /// 而不是“没有转发”。
    #[serde(default)]
    pub port_forwards: Vec<LoopbackForward>,
    /// 写许可前是否真的做过“每个宿主端口可独占绑定”的检查。
    ///
    /// 这是“启动那一刻没人监听”的证据：没有它，报告只能把归属链条列为缺失，
    /// 而不能把监听归到本次启动。旧许可缺该字段时为 false。
    #[serde(default)]
    pub port_check_passed: bool,
    /// 最近一次记录的时间；只用于诊断。
    pub updated_at: Timestamp,
    /// 终态原因；`None` 表示仍可能运行。
    pub exit_reason: Option<RunExitReason>,
    pub exit_code: Option<i32>,
    pub exit_success: Option<bool>,
    pub note: Option<String>,
}

/// 许可阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunSessionPhase {
    Launching,
    Running,
    Exited,
}

impl RunSessionPhase {
    /// 稳定文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Launching => "launching",
            Self::Running => "running",
            Self::Exited => "exited",
        }
    }
}

/// 从持久化许可与系统进程表得到的事实。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvidence {
    /// 仍是当初那个进程对象。没有控制句柄，因此只能观察，不能假装能停。
    Live { pid: u32, identity: ProcessIdentity },
    /// 能证明绑定的进程已不在（退出或 pid 已被复用）。
    Gone { detail: String },
    /// 无法证明：许可未记录进程、进程表不可读、身份字段缺失等。
    Unknown { detail: String },
}

/// 控制面证据：本进程到底能不能对这台机器发命令。
///
/// 为什么单独暴露：能力报告必须在不承诺控制的情况下说明原因；“观察到运行中”
/// 不等于“本进程能暂停或关机”。它只读一个小型许可文件并核对进程身份，不做
/// 运行时哈希或宿主探测。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlHandle {
    /// 本进程持有同一路 QMP 会话，命令可以执行。
    InProcess,
    /// 进程仍被证明是当初那个，但本进程没有控制句柄（重启后常见）。
    Adopted,
    /// 许可不完整/进程表不可读，连是否在运行都不能证明。
    Unconfirmed,
    /// 没有活动进程；下一次启动会重新取得句柄。
    None,
}

/// 会话终态的通知端口。
///
/// 为什么需要它：来宾自然关机、引擎崩溃与“停止未确认回收”都发生在监督线程里，
/// 没有任何用户动作，也没有界面刷新。授权（本次运行的 32 字节秘密与绑定该代次
/// 的回环监听）必须在那一刻就被废止，不能等到下一次快照或观察。
///
/// 为什么定义在这里而不是应用层：`taovm-install` 不得依赖 `taovm-application`
/// （依赖方向由架构门禁锁定），所以这里只暴露原始事实（机器、代次）；把事实
/// 翻译成 `RunSessionAuthority::terminate` 与关闭监听是装配层的事。
///
/// 调用约束：在监督线程里同步调用，每次会话只通知一次；实现必须短、不得阻塞、
/// 不得同步等待同一会话的停止结果，也不得 panic 传播，否则会影响会话收尾。
pub trait RunTerminalObserver: Send + Sync {
    /// 会话到达终态（`Exited`/`Unverified`）；`generation` 是该会话绑定的代次。
    fn session_terminated(&self, machine_id: Uuid, generation: u64);
}

/// 正常运行引擎。`sessions` 只保存本进程内的活会话；跨进程事实一律通过
/// `run-session.json` + 进程身份读取，绝不从内存推断。
pub struct RuntimeEngine {
    data_root: PathBuf,
    trust: RuntimeTrust,
    factory: Arc<dyn LaunchFactory>,
    sessions: Mutex<BTreeMap<Uuid, Arc<RunSession>>>,
    stop_grace: Duration,
    /// 终态观察者；由装配层在构造后注入（引擎本身不知道授权语义）。
    terminal_observer: Mutex<Option<Arc<dyn RunTerminalObserver>>>,
    /// 系统进程表扫描。
    ///
    /// 为什么要可注入：放弃未确认许可前的“同映像进程”检查必须 fail closed，
    /// 而所有测试夹具都叫同一个 QEMU 文件名；并行测试时真实扫描会把无关夹具
    /// 判成“这台机器仍可能在跑”。P09 在 885fe49 已用同样方式注入扫描，这里
    /// 沿用同一取舍：生产入口只能用真实扫描，测试注入合成候选，被校验的逻辑
    ///（锁、许可、归属判定）保持不变。
    process_scan: Arc<RunProcessScan>,
    /// 单 PID 身份探测，用于启动前核对安装记录里的 `restore.process` /
    /// `post_install.process`。
    ///
    /// 为什么需要：P09 到 `Ready` 后 QEMU 可能仍在运行，只有安装记录里的 PID
    /// 与启动时间能证明这台机器的系统盘是否仍被旧 QEMU 占用。测试注入合成事实，
    /// 因而不依赖本机是否恰好存在同名进程。生产固定使用 `probe_process`。
    process_probe: Arc<RunProcessProbe>,
    /// 进程内的回环端口预留账本。
    ///
    /// 为什么需要：真实独占绑定只能证明“此刻没人监听”，两个并发启动可以先后探测
    /// 成功、再由 QEMU 抢同一个端口；失败发生在 spawn 之后，已经写下启动许可。
    /// 账本把“探测成功”与“本次启动拥有该端口”绑在同一处。
    ports: Arc<PortReservations>,
    /// 回环端口探测（真实独占绑定）。测试注入假实现，因而不绑定任何端口。
    port_probe: Arc<dyn LoopbackPortProbe>,
    /// 监听归属查询。生产装配在 Windows 上读系统 IPv4 TCP 监听表（单一平台模块），
    /// 其它宿主返回“不可用”；测试注入确定性答案验证判定分支。报告只把它当作一条
    /// 现场事实：归属核对成功也不能把重开后的 `Observed` 升成 `Confirmed`。
    ownership: Arc<dyn ListenerOwnership>,
}

/// 同映像进程扫描函数；返回候选时必须包含“只按名称命中”的项。
type RunProcessScan = dyn Fn(&Path) -> taovm_stambha::process::ImageProcessScan + Send + Sync;

/// 单 PID 身份探测函数。
type RunProcessProbe = dyn Fn(u32) -> ProcessProbe + Send + Sync;

impl std::fmt::Debug for RuntimeEngine {
    /// 引擎不打印会话句柄或通道，只报告根目录与是否还有活动会话。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sessions = self
            .sessions
            .lock()
            .map(|sessions| sessions.len())
            .unwrap_or_default();
        formatter
            .debug_struct("RuntimeEngine")
            .field("data_root", &self.data_root)
            .field("sessions", &sessions)
            .finish()
    }
}

impl RuntimeEngine {
    /// 生产构造：内置 preview.3 批准条目与真实适配器。
    pub fn new(data_root: PathBuf) -> Self {
        Self {
            data_root,
            trust: RuntimeTrust::preview3(),
            factory: Arc::new(RealLaunchFactory),
            sessions: Mutex::new(BTreeMap::new()),
            stop_grace: DEFAULT_STOP_GRACE,
            terminal_observer: Mutex::new(None),
            process_scan: Arc::new(taovm_stambha::process::processes_with_image),
            process_probe: Arc::new(taovm_stambha::process::probe_process),
            ports: PortReservations::shared(),
            port_probe: Arc::new(SystemLoopbackProbe),
            ownership: system_listener_ownership(),
        }
    }

    /// 注入会话终态观察者（每个引擎只需一个）。
    ///
    /// 为什么是构造后注入而不是构造参数：引擎在 `Manager::open` 里先于互通
    /// 适配器建立（控制台路由需要它），而终态回调要用适配器关端口；注入式
    /// 接线允许两者按真实依赖顺序装配，同时保持 `RuntimeEngine` 不知道授权语义。
    ///
    /// 只在启动后生效：已经结束的会话不会被回溯通知，装配层必须自己收敛旧事实。
    pub fn set_terminal_observer(&self, observer: Arc<dyn RunTerminalObserver>) {
        *self
            .terminal_observer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(observer);
    }

    /// 当前终态观察者（克隆一份给会话）。
    fn terminal_observer(&self) -> Option<Arc<dyn RunTerminalObserver>> {
        self.terminal_observer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// 替换监听归属查询（仅测试）。
    ///
    /// 生产装配没有这条入口：归属事实一旦能被产品代码替换，“已观察到监听”
    /// 就可能被伪造。
    #[cfg(test)]
    pub(crate) fn with_listener_ownership(mut self, ownership: Arc<dyn ListenerOwnership>) -> Self {
        self.ownership = ownership;
        self
    }

    /// 替换端口探测（仅测试）。
    ///
    /// 生产装配没有这条入口：端口预检一旦能被产品代码替换，“启动前真实独占绑定”
    /// 就名存实亡。
    #[cfg(test)]
    pub(crate) fn with_port_probe(mut self, probe: Arc<dyn LoopbackPortProbe>) -> Self {
        self.port_probe = probe;
        self
    }

    /// 替换端口账本（仅测试）：验证“同一进程内两台机器抢同一端口”的冲突。
    #[cfg(test)]
    pub(crate) fn with_ports(mut self, ports: Arc<PortReservations>) -> Self {
        self.ports = ports;
        self
    }

    /// 替换适配器工厂。只用于隔离测试与未来已审核引擎；预检、启动计划校验与
    /// 控制台门面不会被替换。
    pub fn with_launch_factory(mut self, factory: Arc<dyn LaunchFactory>) -> Self {
        self.factory = factory;
        self
    }

    /// 替换同映像进程扫描（仅测试）。
    ///
    /// 生产装配没有这条入口：放弃许可的进程检查一旦能被产品代码替换，fail
    /// closed 就名存实亡。
    #[cfg(test)]
    pub(crate) fn with_process_scan(
        mut self,
        scan: Arc<dyn Fn(&Path) -> taovm_stambha::process::ImageProcessScan + Send + Sync>,
    ) -> Self {
        self.process_scan = scan;
        self
    }

    /// 替换单 PID 身份探测（仅测试）。
    ///
    /// 启动前的安装进程门禁依赖“旧 QEMU 是否仍存活”这一事实；测试必须能给出
    /// 确定答案（存活/已退出/不可读），不能靠本机是否刚好有同名进程。
    #[cfg(test)]
    pub(crate) fn with_process_probe(
        mut self,
        probe: Arc<dyn Fn(u32) -> ProcessProbe + Send + Sync>,
    ) -> Self {
        self.process_probe = probe;
        self
    }

    /// 替换批准条目。生产入口不存在该调用；测试用它把合成运行时登记为受信。
    #[cfg(test)]
    pub(crate) fn with_trust(mut self, trust: RuntimeTrust) -> Self {
        self.trust = trust;
        self
    }

    /// 缩短礼貌关机宽限，避免测试等待真实来宾的超时。
    #[cfg(test)]
    pub(crate) fn with_stop_grace(mut self, grace: Duration) -> Self {
        self.stop_grace = grace;
        self
    }

    /// 数据根只读访问，供诊断断言使用。
    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    /// 机器目录；路径由数据根与 UUID 组成，不接受调用方拼接。
    fn machine_dir(&self, machine_id: Uuid) -> PathBuf {
        self.data_root
            .join("machines")
            .join(machine_id.hyphenated().to_string())
    }

    /// 只做只读预检并返回证据摘要。不取锁、不写文件、不启动进程。
    pub fn preflight(&self, request: &RunRequest) -> Result<RunPreflightSummary> {
        let preflight = self.inspect(request, false)?;
        Ok(preflight.summary())
    }

    /// 完整预检：证据 + 绑定 + 受信运行时 + 启动计划输入，并取得 recovery 排它锁。
    fn inspect(&self, request: &RunRequest, lock: bool) -> Result<RunPreflight> {
        let machine_dir = self.machine_dir(request.machine_id);
        let layout = RecoveryLayout::open(&machine_dir)?;
        if layout.machine_id() != request.machine_id {
            return Err(blocked(
                ErrorCode::P04MachineMismatch,
                "machine directory UUID does not match the request",
                "reopen the original machine directory; do not copy recovery files",
            ));
        }
        if taovm_restore::store::read_prepared_state(&machine_dir)?.is_none() {
            return Err(blocked(
                ErrorCode::StateMissing,
                "这台虚拟机还没有已准备的恢复目录",
                "先完成全新安装；正常运行不会创建或重建恢复目录",
            ));
        }
        // 启动路径先取得 recovery 排它锁，再重新读取权威记录：所有作为启动
        // 依据的事实（安装阶段、安装进程、启动许可）都来自锁内读取。只靠
        // `ManagerBackend` 内存里的安装会话不是跨进程互斥。
        //
        // 只读预检不持锁，但同样核对记录；把“能预检”当成“可启动”仍由
        // `start` 的锁内检查把关。
        let permission = if lock {
            Some(RecoveryRunLock::acquire(&machine_dir)?)
        } else {
            None
        };
        let prepared =
            taovm_restore::store::read_prepared_state(&machine_dir)?.ok_or_else(|| {
                blocked(
                    ErrorCode::StateMissing,
                    "取得 recovery 排它锁后恢复记录消失",
                    "重新打开安装卡片检查恢复目录；不要手工删除或替换 install.json",
                )
            })?;
        let record = prepared.record;
        record.validate()?;
        if !record.stage.is_terminal_success() {
            return Err(blocked(
                ErrorCode::RestoreIncomplete,
                format!(
                    "安装尚未完成（阶段 {}），不能以正常运行方式启动",
                    record.stage.as_str()
                ),
                "回到安装卡片继续恢复/首次启动；正常运行只接受已到达 Ready 的系统",
            ));
        }
        // P09 到达 Ready 后会让 QEMU 继续运行（首次启动/设置助理）。安装记录里的
        // `restore.process`/`post_install.process` 是唯一能证明这台机器系统盘是否
        // 仍被安装阶段 QEMU 占用的权威事实：
        // - 许可未 ACK、进程仍存活、身份不可读或记录自相矛盾 → 拒绝重开盘；
        // - 只有“PID 已不在或启动时间不同”这种可靠退出证据才允许继续正常启动；
        // - 本模块不写安装状态，退出后的安装记录由现有安装卡片对账。
        match install_process_gate(&record, self.process_probe.as_ref()) {
            InstallProcessGate::Clear | InstallProcessGate::Exited { .. } => {}
            InstallProcessGate::Blocked { phase, detail } => {
                // 这是明确未执行（没有写运行许可、没有 spawn），所以用可回退的
                // "系统盘被安装阶段占用" 分类；不能用 LaunchNotReconciled，否则
                // 服务会把机器保持在 Starting，逼用户对一个没开始的会话做对账。
                return Err(blocked(
                    ErrorCode::MachineBusy,
                    format!("{phase}阶段的安装进程事实不能证明系统盘空闲：{detail}"),
                    "先在安装卡片刷新状态：仍被证明存活的 QEMU 由用户关闭；未确认的启动许可用「放弃未确认启动…」按现有流程写回退出；完成前不要启动第二台共用同一系统盘的 QEMU",
                ));
            }
        }
        let media = record.media.clone().ok_or_else(|| {
            blocked(
                ErrorCode::MediaReceiptMissing,
                "安装记录没有介质回执，无法证明系统盘身份",
                "重新准备并完成安装；不要手工编辑 install.json",
            )
        })?;
        media.verify_installed_identity()?;

        // P04 锁与安装记录必须描述同一条引导链：换绑过运行时/固件后，已安装
        // 的系统没有被重新准备，不能拿新副本“看起来能跑”就启动。
        if !request
            .runtime_manifest_sha256
            .eq_ignore_ascii_case(&record.runtime.manifest_sha256)
        {
            return Err(blocked(
                ErrorCode::RuntimeManifestMismatch,
                format!(
                    "P04 绑定运行时清单 {}… 与安装记录 {}… 不一致",
                    short_hash(&request.runtime_manifest_sha256),
                    short_hash(&record.runtime.manifest_sha256)
                ),
                "恢复原来的运行时绑定，或重新准备这台机器；正常运行不会用未参与安装的副本引导",
            ));
        }
        let recorded_code = record
            .runtime
            .file(taovm_restore::runtime::FIRMWARE_CODE)
            .map(|file| file.sha256.clone())
            .ok_or_else(|| {
                blocked(
                    ErrorCode::RuntimeFileMissing,
                    "安装记录没有 EDK2 code 摘要",
                    "重新准备并完成安装",
                )
            })?;
        if !request
            .firmware_edk2_code
            .eq_ignore_ascii_case(&recorded_code)
        {
            return Err(blocked(
                ErrorCode::RuntimeHashMismatch,
                "P04 固件摘要与安装记录不一致",
                "恢复安装时的固件绑定，或重新准备这台机器",
            ));
        }
        if let Some(vars) = request.firmware_edk2_vars.as_deref() {
            let recorded_vars = record
                .runtime
                .file(taovm_restore::runtime::FIRMWARE_VARS)
                .map(|file| file.sha256.clone())
                .ok_or_else(|| {
                    blocked(
                        ErrorCode::RuntimeFileMissing,
                        "安装记录没有 EDK2 vars 摘要",
                        "重新准备并完成安装",
                    )
                })?;
            if !vars.eq_ignore_ascii_case(&recorded_vars) {
                return Err(blocked(
                    ErrorCode::RuntimeHashMismatch,
                    "P04 固件变量摘要与安装记录不一致",
                    "恢复安装时的固件绑定，或重新准备这台机器",
                ));
            }
        }

        if request.cpus == 0 || request.memory_mib < 512 {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!(
                    "启动资源无效：{} 核 / {} MiB",
                    request.cpus, request.memory_mib
                ),
                "至少 1 核且不少于 512 MiB；在配置页重新保存合法的 CPU/内存",
            ));
        }

        if !request.network_nat {
            return Err(blocked(
                ErrorCode::Unsupported,
                "当前运行引擎只支持 NAT 网络，不能按配置的桥接/仅主机/断开启动",
                "把网络模式改为 NAT；其它模式在后续阶段实现后再提供入口",
            ));
        }
        // 网络计划只能来自本次启动读到的 P04 投影。它同时排除两件事：
        // 1. 投影被改成了非 NAT（此时不生成 argv，也不默默按 NAT 启动）；
        // 2. 投影里有非法/重复的转发规则（P04Binding::read 已在构造时拒绝）。
        let network = layout.p04().network().clone();
        if !network.attachment().supports_loopback_forwarding() {
            return Err(blocked(
                ErrorCode::Unsupported,
                format!(
                    "这台机器的网络配置为{}；当前运行引擎只实现 NAT 环回转发",
                    network.attachment().describe()
                ),
                "在配置页把网络改为 NAT 后再启动；不会用 NAT 代替你选择的网络模式",
            ));
        }

        let trusted =
            verify_trusted_runtime(&record.source.runtime_dir, &self.trust, &self.data_root)?;
        ensure_record_matches(&machine_dir, &record, &trusted)?;
        // 正常运行绝不能重新挂安装器：受信运行时之外，还要确认启动方案只会使用
        // 已安装的 boot volume 与系统盘。`finalize_boot_plan` 会在生成 argv 后再次
        // 严格拒绝 installer 槽位，这里提前给出更清楚的原因。
        if record
            .media
            .as_ref()
            .is_some_and(|media| media.boot_volume_path.as_os_str().is_empty())
        {
            return Err(blocked(
                ErrorCode::MediaFileMissing,
                "安装记录没有已安装启动卷路径",
                "重新准备并完成安装；正常运行不会回退到安装器",
            ));
        }

        let resources = LaunchResources {
            cpus: request.cpus,
            memory_mib: request.memory_mib,
        };
        resources.validate()?;
        let (boot_plan_command, boot_plan_expectation) =
            run_boot_plan_command(&layout, &record, &trusted, &resources)?;
        let qemu_share = qemu_share_dir_for(&trusted.root)?;
        Ok(RunPreflight {
            machine_id: request.machine_id,
            macos_tools: request.macos_tools.clone(),
            layout,
            record,
            trusted,
            boot_plan_command,
            boot_plan_expectation,
            qemu_share,
            whpx_ready: request.whpx_ready,
            resources,
            network,
            _permission: permission,
        })
    }

    /// 启动一台已安装的机器。
    ///
    /// 顺序是安全边界的核心：先在磁盘上写 `Launching` 许可，再生成计划/spawn。
    /// 这样即使进程在 spawn 与记录 PID 之间崩溃，重开时也只会看到“许可未确认”，
    /// 而不是“从来没有启动过”。
    pub fn start(
        &self,
        request: &RunRequest,
        cancel: InstallCancelToken,
    ) -> std::result::Result<RunLaunchReport, RunStartFailure> {
        // 先查本进程会话，再取 recovery 锁：否则并发启动会先撞上“锁被自己持有”的
        // `MachineBusy`，把“已有会话”说成“另一个进程占用”。
        {
            let sessions = self
                .sessions
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if sessions.contains_key(&request.machine_id) {
                return Err(RunStartFailure {
                    error: blocked(
                        ErrorCode::LaunchAlreadyPending,
                        "这台虚拟机在本进程内已有运行会话",
                        "等待当前会话结束；不要并发启动第二个 QEMU",
                    ),
                    may_have_started: false,
                });
            }
        }
        let preflight = self
            .inspect(request, true)
            .map_err(|error| RunStartFailure {
                error,
                may_have_started: false,
            })?;
        let machine_id = request.machine_id;
        let prior = read_session_record(&preflight.layout).map_err(|error| RunStartFailure {
            error,
            may_have_started: false,
        })?;
        if let Some(prior) = prior {
            match classify_session(&prior, self.process_probe.as_ref()) {
                SessionEvidence::Live { pid, .. } => {
                    return Err(RunStartFailure {
                        error: blocked(
                            ErrorCode::LaunchNotReconciled,
                            format!(
                                "上次启动的 QEMU（pid {pid}）仍被记录为运行中；本进程没有它的控制句柄"
                            ),
                            "先刷新状态确认，并在确认后关闭该进程；TaoVM 不会终止不明身份的进程",
                        ),
                        may_have_started: false,
                    });
                }
                SessionEvidence::Unknown { detail } => {
                    return Err(RunStartFailure {
                        error: blocked(
                            ErrorCode::LaunchNotReconciled,
                            format!("无法确认上次启动的进程：{detail}"),
                            "先刷新状态；若系统进程表也读不到，不要并发启动，等待可核对后再试",
                        ),
                        may_have_started: false,
                    });
                }
                SessionEvidence::Gone { .. } => {}
            }
        }

        let permit_id = Uuid::new_v4();
        // 端口预检必须发生在写 `Launching` 之前：一旦写出许可，状态就代表“可能已写盘”，
        // 而可预见的端口冲突不应该留下启动痕迹。顺序是“账本原子占位 → 锁外真实
        // 独占绑定 → 确认或回滚本次占位”；先占位才能让并发启动在探测窗口里就冲突。
        let lease = self
            .ports
            .reserve(
                machine_id,
                request.generation,
                &preflight.network,
                RUN_PLAN_PHASE,
                self.port_probe.as_ref(),
            )
            .map_err(|error| RunStartFailure {
                error,
                may_have_started: false,
            })?;
        let forwards = if NetworkPlan::forwards_in_phase(RUN_PLAN_PHASE) {
            preflight.network.forwards().to_vec()
        } else {
            Vec::new()
        };
        let now = Timestamp::now();
        let mut record = RunSessionRecord {
            schema_version: RUN_SESSION_SCHEMA,
            machine_id,
            generation: request.generation,
            phase: RunSessionPhase::Launching,
            permit_id,
            pid: None,
            process_start_time: None,
            qemu_args_sha256: String::new(),
            runtime_manifest_sha256: preflight.trusted.manifest_sha256.clone(),
            engine_sha256: preflight.trusted.engine_sha256.clone(),
            console_device: Some(CONSOLE_DEVICE_ID.to_owned()),
            started_at: now.clone(),
            updated_at: now,
            exit_reason: None,
            exit_code: None,
            exit_success: None,
            note: None,
            port_forwards: forwards.clone(),
            // 走到这里已经完成真实独占绑定探测与预留（见上面的 reserve）。
            port_check_passed: true,
        };
        write_session_record(&preflight.layout, &record).map_err(|error| RunStartFailure {
            error,
            may_have_started: false,
        })?;

        let launch = match self.factory.launch(&preflight) {
            Ok(launch) => launch,
            Err(error) => {
                record.phase = RunSessionPhase::Exited;
                record.exit_reason = Some(RunExitReason::LaunchFailed);
                record.exit_success = Some(false);
                record.note = Some("适配器创建失败；未启动进程".to_owned());
                record.updated_at = Timestamp::now();
                let _ = write_session_record(&preflight.layout, &record);
                return Err(RunStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        };

        let session = RunSession::prepare(
            machine_id,
            request.generation,
            self.stop_grace,
            self.terminal_observer(),
            forwards,
        );
        let (ready_tx, ready_rx) = sync_channel(1);
        let thread_session = session.clone();
        let thread_record = record.clone();
        // 线程创建失败时不能再读 `preflight`（它已被 move 进闭包）；先把 recovery
        // 路径留下来，写入函数还会校验它确实是 `recovery/`。
        let recovery_dir = preflight.layout.recovery_dir().to_path_buf();
        let builder =
            std::thread::Builder::new().name(format!("taovm-run-{}", short_uuid(machine_id)));
        let handle = builder.spawn(move || {
            supervise(
                thread_session,
                launch,
                preflight,
                thread_record,
                cancel,
                ready_tx,
                lease,
            );
        });
        if let Err(error) = handle {
            // 线程都没建立时一定没有进程；许可写回退出，避免留下 Launching。
            let mut record = record;
            record.phase = RunSessionPhase::Exited;
            record.exit_reason = Some(RunExitReason::LaunchFailed);
            record.exit_success = Some(false);
            record.note = Some(format!("监督线程创建失败：{error}"));
            record.updated_at = Timestamp::now();
            let _ = write_session_record_in(&recovery_dir, &record);
            return Err(RunStartFailure {
                error: blocked(
                    ErrorCode::ProcessFailed,
                    format!("无法创建监督线程：{error}"),
                    "重启 TaoVM 后重试；没有启动任何 QEMU",
                ),
                may_have_started: false,
            });
        }

        match ready_rx.recv_timeout(START_TIMEOUT) {
            Ok(Ok(report)) => {
                self.sessions
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .insert(machine_id, session);
                Ok(report)
            }
            Ok(Err(failure)) => {
                // 线程已退出或正在按句柄清理；只有 `may_have_started` 为 false 时
                // 才能保证没有进程。否则登记会话，让观察去收敛真实状态。
                if failure.may_have_started {
                    self.sessions
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .insert(machine_id, session);
                }
                Err(failure)
            }
            Err(_) => {
                // 超时不是“没启动”：线程仍可能持有子进程。登记会话并要求调用方
                // 先观测，绝不回退成“已关机”。
                session.request_stop();
                self.sessions
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .insert(machine_id, session);
                Err(RunStartFailure {
                    error: blocked(
                        ErrorCode::ProcessTimeout,
                        format!("等待引擎确认启动超过 {} 秒", START_TIMEOUT.as_secs()),
                        "先刷新状态确认；已请求停止，未确认前不会把机器当作已关机",
                    ),
                    may_have_started: true,
                })
            }
        }
    }

    /// 停止会话并等待真实退出事实及观察者完成；已发布终态也不能绕过通知。
    pub fn stop(&self, machine_id: Uuid, generation: u64) -> Result<RunExit> {
        let session = self.session(machine_id)?;
        session.ensure_generation(generation)?;
        let status = session.current_state();
        if !matches!(status, RunState::Exited(_) | RunState::Unverified) {
            session.request_stop();
        }
        match session.wait_terminal(STOP_TIMEOUT) {
            TerminalWait::Exited(exit) => {
                // 退出事实已写回磁盘；丢掉内存会话，下一次启动才会看到“已结束”而不是
                // 被自己的旧会话挡住。观察仍可从许可文件得到同一退出记录。
                self.forget_session(machine_id, &session);
                Ok(exit)
            }
            TerminalWait::Unverified => {
                self.forget_session(machine_id, &session);
                Err(stop_unconfirmed())
            }
            TerminalWait::TimedOut => Err(blocked(
                ErrorCode::ProcessTimeout,
                format!(
                    "已请求停止，但 {} 秒内未完成退出确认与会话收尾",
                    STOP_TIMEOUT.as_secs()
                ),
                "先刷新状态确认；不要按 PID 结束进程，也不要把未确认当作已关机",
            )),
        }
    }

    /// 暂停。必须在同一 QMP 会话内完成并由 `query-status` 确认。
    pub fn pause(&self, machine_id: Uuid, generation: u64) -> Result<()> {
        let session = self.session(machine_id)?;
        session.ensure_generation(generation)?;
        session.control(RunCommandKind::Pause)
    }

    /// 继续。
    pub fn resume(&self, machine_id: Uuid, generation: u64) -> Result<()> {
        let session = self.session(machine_id)?;
        session.ensure_generation(generation)?;
        session.control(RunCommandKind::Resume)
    }

    /// 来宾复位（不是换代的停止再启动）。
    pub fn restart(&self, machine_id: Uuid, generation: u64) -> Result<()> {
        let session = self.session(machine_id)?;
        session.ensure_generation(generation)?;
        session.control(RunCommandKind::Restart)
    }

    /// 观测当前状态。本进程有会话时问 QMP/看退出记录；否则只按持久化许可与
    /// 进程身份对账。
    pub fn observe(&self, machine_id: Uuid, generation: Option<u64>) -> Result<RunObservation> {
        if let Some(session) = self.session_opt(machine_id) {
            if let Some(expected) = generation
                && expected != session.generation
            {
                return Err(blocked(
                    ErrorCode::StageTransitionInvalid,
                    format!(
                        "请求观测的是代次 {expected}，当前会话代次为 {}",
                        session.generation
                    ),
                    "重新读取当前会话代次后再查询",
                ));
            }
            let state = session.current_state();
            if state == RunState::Unverified {
                // 停止/启动清理未能确认回收：会话已结束，但进程可能仍在运行。
                // 丢掉内存会话，让观测走“许可 + 进程身份”的权威路径；不能在这里
                // 返回 Exited，也不能把未知报成已停止。
                self.forget(machine_id);
            } else {
                if state == RunState::Starting {
                    // 启动许可已写、进程可能正在建立：此时既不能报 Running（QMP 未确认），
                    // 也不能报 Stopped（可能已经有进程），只能请调用方稍后重新观测。
                    return Err(blocked(
                        ErrorCode::LaunchNotReconciled,
                        "启动尚未确认，本进程还没有可以报告的引擎状态",
                        "稍后重新刷新状态；不要同时再启动一次",
                    ));
                }
                if matches!(state, RunState::Exited(_)) {
                    let exit = match &state {
                        RunState::Exited(exit) => exit.clone(),
                        _ => unreachable!(),
                    };
                    // A recorded exit is reported once more, then forgotten so a later
                    // start does not inherit a stale session object.
                    self.forget(machine_id);
                    return Ok(RunObservation {
                        machine_id,
                        generation: session.generation,
                        state: RunState::Exited(exit),
                        pid: Some(session.pid()),
                        detail: Some("引擎已退出；这是最后一次观测".to_owned()),
                    });
                }
                return Ok(RunObservation {
                    machine_id,
                    generation: session.generation,
                    state,
                    pid: Some(session.pid()),
                    detail: None,
                });
            }
        }
        let layout = RecoveryLayout::open(&self.machine_dir(machine_id))?;
        let Some(record) = read_session_record(&layout)? else {
            return Err(blocked(
                ErrorCode::LaunchNotReconciled,
                "本进程没有这台机器的运行记录，无法证明它当前的状态",
                "确认没有运行中的 QEMU 后，用机器右键菜单的「放弃未确认运行…」写回退出；否则先关闭占用它的进程",
            ));
        };
        if let Some(expected) = generation
            && expected != record.generation
        {
            return Err(blocked(
                ErrorCode::StageTransitionInvalid,
                format!(
                    "运行记录代次为 {}，与请求的 {expected} 不一致",
                    record.generation
                ),
                "重新读取当前会话代次后再查询",
            ));
        }
        match classify_session(&record, self.process_probe.as_ref()) {
            SessionEvidence::Live { pid, .. } => {
                // 没有 P04 会话（调用方传 None）却检测到活进程，说明库记录与实机
                // 不一致。不能凭空报 Running（领域会拒绝），也不能报 Stopped，
                // 只能要求用户先核对。
                if generation.is_none() {
                    return Err(blocked(
                        ErrorCode::LaunchNotReconciled,
                        format!("检测到 pid {pid} 仍与上次启动记录一致，但数据库没有运行会话"),
                        "先检查系统进程表；不要直接启动第二台，避免并发运行同一个磁盘",
                    ));
                }
                Ok(RunObservation {
                    machine_id,
                    generation: record.generation,
                    state: RunState::Running,
                    pid: Some(pid),
                    detail: Some(
                        "进程身份与上次启动记录一致，但本进程没有控制句柄；只能观察，不能假装能暂停或停止"
                            .to_owned(),
                    ),
                })
            }
            SessionEvidence::Gone { detail } => {
                // 只有许可自己写了 `Exited` 才能引用它的退出原因。许可停在
                // `Running`/`Launching` 而进程已不在，说明客户端没来得及写回退出
                // 事实；此时把原因猜成“来宾正常关机”会把崩溃写成干净关机。
                let (reason, success) = match record.phase {
                    RunSessionPhase::Exited => {
                        // 旧/损坏记录可能没有原因：保守按异常退出处理。
                        let reason = record.exit_reason.unwrap_or(RunExitReason::EngineCrash);
                        (
                            reason,
                            record.exit_success.unwrap_or(reason.is_normal_stop()),
                        )
                    }
                    RunSessionPhase::Launching | RunSessionPhase::Running => {
                        (RunExitReason::EngineCrash, false)
                    }
                };
                Ok(RunObservation {
                    machine_id,
                    // 没有会话的终止事实用代次 0：领域只在无会话时接受 0。
                    generation: generation.unwrap_or(0),
                    state: RunState::Exited(RunExit {
                        code: record.exit_code,
                        success,
                        terminated: false,
                        reason,
                        waited_ms: 0,
                        reclaimed: true,
                    }),
                    pid: None,
                    detail: Some(detail),
                })
            }
            SessionEvidence::Unknown { detail } => Err(blocked(
                ErrorCode::LaunchNotReconciled,
                format!("无法证明这台机器的运行状态：{detail}"),
                "先检查系统进程表；确认没有运行中的 QEMU 后，用机器右键菜单的「放弃未确认运行…」写回退出",
            )),
        }
    }

    /// 显式放弃一个无法证明的启动许可。
    ///
    /// 只写回“用户确认后认为进程已不在”的证据，绝不终止任何进程。调用方必须
    /// 先让用户检查系统进程表并显式确认。
    ///
    /// 三种“没有可用许可”的事实必须分开：
    /// - 文件存在且可读：按进程身份判断；
    /// - 文件**不存在**：可能是从未写入（在 inspect 阶段就被结束）或被删除。
    ///   这两种情况都不能单独证明“没有启动过”，所以必须先取得 recovery 排它锁
    ///   （证明没有活动会话）再排除同映像进程，最后才允许显式放弃；
    /// - 文件**无法读取/损坏**：不当作“不存在”，直接拒绝并保留现场。
    ///
    /// `generation` 来自 P04 当前会话，写入的退出事实必须能在该代次上被观测。
    pub fn abandon_unconfirmed(
        &self,
        machine_id: Uuid,
        generation: u64,
        confirmed: bool,
    ) -> Result<RunObservation> {
        if !confirmed {
            return Err(blocked(
                ErrorCode::RetryNotAllowed,
                "放弃未确认运行需要用户显式确认",
                "先在任务管理器确认没有该运行时的 QEMU，再使用机器右键菜单的「放弃未确认运行…」",
            ));
        }
        let layout = RecoveryLayout::open(&self.machine_dir(machine_id))?;
        let prepared = taovm_restore::store::read_prepared_state(&self.machine_dir(machine_id))?
            .ok_or_else(|| {
                blocked(
                    ErrorCode::StateMissing,
                    "找不到已准备的恢复目录",
                    "刷新状态；不要手工删除或替换恢复目录",
                )
            })?;
        // 取得排它锁：另一个进程若仍持有 recovery（安装或运行中），它的 QEMU 可能
        // 就在跑。锁被占时不能放弃，也不能凭“许可文件不存在”推断未启动。
        let _permission =
            RecoveryRunLock::acquire(&self.machine_dir(machine_id)).map_err(|error| {
                blocked(
                    ErrorCode::MachineBusy,
                    format!("恢复目录正被另一个会话持有，不能放弃：{error}"),
                    "关闭占用恢复目录的 TaoVM 会话（或等待安装结束）后重试；不要删除锁文件",
                )
            })?;
        // 即使许可不存在，也要排除仍在运行的同一 QEMU 映像。没有命令行归属证据时
        // 对任何候选进程 fail closed。
        ensure_no_run_process(
            self.process_scan.as_ref(),
            &prepared.record.source.runtime_dir,
        )?;

        let now = Timestamp::now();
        let existing = match read_session_record(&layout) {
            Ok(record) => record,
            Err(error) => {
                // 读不到（损坏/权限/链接）与“缺失”是不同事实：不能把无法读取当成
                // 可再次开盘。保留现场，让用户/主控检查。
                return Err(blocked(
                    error.code(),
                    format!("运行许可无法读取，不能放弃：{}", error.diagnostic.message),
                    "不要删除或手改 run-session.json；修复文件权限/内容后再试，必要时保留现场诊断",
                ));
            }
        };
        let mut updated = match existing {
            Some(record) => {
                match classify_session(&record, self.process_probe.as_ref()) {
                    SessionEvidence::Live { pid, .. } => {
                        return Err(blocked(
                            ErrorCode::LaunchNotReconciled,
                            format!("pid {pid} 仍能证明是当初启动的进程，不能放弃"),
                            "等待或由用户关闭该进程；TaoVM 不会按 PID 终止",
                        ));
                    }
                    SessionEvidence::Unknown { detail } => {
                        // 只有“许可未记录进程”时才允许继续；身份缺失/进程表不可读
                        // 必须保持不解。
                        if record.pid.is_some() {
                            return Err(blocked(
                                ErrorCode::LaunchNotReconciled,
                                format!("无法确认进程身份，不能放弃：{detail}"),
                                "稍后重新对账；不要删除 run-session.json 来绕过检查",
                            ));
                        }
                    }
                    SessionEvidence::Gone { .. } => {}
                }
                let mut record = record;
                record.generation = generation;
                record
            }
            None => {
                // 许可从未写入或被删除：锁与进程排除都已通过，才允许按用户确认
                // 创建一条“明确放弃”的退出记录。
                RunSessionRecord {
                    schema_version: RUN_SESSION_SCHEMA,
                    machine_id,
                    generation,
                    phase: RunSessionPhase::Launching,
                    permit_id: Uuid::new_v4(),
                    pid: None,
                    process_start_time: None,
                    qemu_args_sha256: String::new(),
                    runtime_manifest_sha256: prepared.record.runtime.manifest_sha256.clone(),
                    engine_sha256: prepared
                        .record
                        .runtime
                        .file(taovm_restore::runtime::QEMU_SYSTEM)
                        .map(|file| file.sha256.clone())
                        .unwrap_or_default(),
                    console_device: Some(CONSOLE_DEVICE_ID.to_owned()),
                    started_at: now.clone(),
                    updated_at: now.clone(),
                    exit_reason: None,
                    exit_code: None,
                    exit_success: None,
                    note: Some(
                        "运行许可缺失：用户确认系统中没有该运行时的 QEMU，且恢复目录未被占用"
                            .to_owned(),
                    ),
                    // 放弃路径不取证任何转发：空列表代表“本记录没有转发证据”。
                    port_forwards: Vec::new(),
                    port_check_passed: false,
                }
            }
        };
        updated.phase = RunSessionPhase::Exited;
        updated.exit_reason = Some(RunExitReason::ExplicitAbandon);
        updated.exit_success = Some(true);
        updated.exit_code = None;
        updated.updated_at = now;
        if updated.note.is_none() {
            updated.note = Some("用户确认系统中没有该运行时的 QEMU 后放弃未确认启动".to_owned());
        }
        write_session_record(&layout, &updated)?;
        self.forget(machine_id);
        Ok(RunObservation {
            machine_id,
            generation: updated.generation,
            state: RunState::Exited(RunExit {
                code: None,
                success: true,
                terminated: false,
                reason: RunExitReason::ExplicitAbandon,
                waited_ms: 0,
                reclaimed: true,
            }),
            pid: None,
            detail: Some("已按用户确认写回退出；没有终止任何进程".to_owned()),
        })
    }

    /// 现场生成一份回环转发报告。
    ///
    /// 规则只来自**启动时写入的证据**：受控会话 / 运行许可 / 安装记录。当前配置
    /// （包括待生效的改动）不参与判定——否则用户删掉一条转发，仍开着的监听就会从
    /// 界面上消失，而这正是“把配置当监听”的错误。
    ///
    /// 证据顺序：受控会话 → 运行许可 → 安装/首次启动记录。每份证据都先核对“记录的
    /// 进程身份是否仍存活”：必须同时对上 pid 与进程启动时间，且两者来自同一机器、
    /// 同一代次的同一份记录；只凭 pid 相同不足以认定归属（PID 会被系统复用）。
    /// 没有控制通道时报告降级为 `Observed` 并列出缺失条件（QEMU 自报、监听归属），
    /// 由界面显示可证明的事实与处理路径，不猜、不绕过。
    pub fn forward_report(&self, machine_id: Uuid, generation: u64) -> Result<ForwardReport> {
        let checked_at = Timestamp::now();
        let layout = RecoveryLayout::open(&self.machine_dir(machine_id))?;
        let run_record = read_session_record(&layout)?;
        let session = self.session_opt(machine_id);

        // 1) 受控会话：代次不一致时仍要展示“本次启动的规则”，但不能把它当答案。
        if let Some(session) = session.as_ref() {
            let mut evidence = self.session_evidence(session, run_record.as_ref());
            if session.generation != generation {
                return Ok(generation_mismatch_report(
                    machine_id,
                    generation,
                    &evidence,
                    session.generation,
                    checked_at,
                ));
            }
            // 会话句柄存在不等于“就是当初那个进程”：还要核对同一份许可里的
            // 机器/代次/pid/启动时间。只有核对通过才能声称存活。
            let liveness = self.session_identity(session, run_record.as_ref());
            let alive = matches!(liveness, SessionIdentity::Live { .. });
            evidence.identity_verified = alive;
            let slirp = Some(
                session
                    .audit_forwards(CONTROL_TIMEOUT)
                    .map_err(|error| error.to_string()),
            );
            let mut report = crate::forward::build_report(
                machine_id,
                generation,
                Some(&evidence),
                LiveFacts {
                    process_alive: alive,
                    control_channel: true,
                    slirp,
                    probe: self.port_probe.as_ref(),
                    ownership: self.ownership.as_ref(),
                },
                checked_at,
            );
            match liveness {
                SessionIdentity::Live { .. } => {}
                SessionIdentity::Gone { detail } => {
                    report.facts.push(format!("进程身份已不在：{detail}"))
                }
                SessionIdentity::Unknown { detail } => {
                    // `build_report` 在 `process_alive=false` 时会先判“进程已不在”；
                    // 身份未知不能这样断言，改成待确认并给出处理路径。
                    report.state = ForwardReportState::Unconfirmed;
                    report.detail = format!(
                        "无法证明受控会话的 QEMU 身份：{detail}；同一个 pid 不能证明还是当初的进程"
                    );
                    report
                        .missing
                        .push(format!("无法证明受控会话的 QEMU 身份：{detail}"));
                    report.missing.push(
                        "先刷新状态；运行许可缺失或不符时，用「放弃未确认运行…」写回退出，或关闭后重新启动以恢复受控会话"
                            .to_owned(),
                    );
                }
            }
            return Ok(report);
        }

        // 2) 运行许可：重开后没有控制通道，但规则、pid 与启动时间都是启动时写的。
        if let Some(record) = run_record.as_ref() {
            return Ok(self.report_from_run_permit(machine_id, generation, record, checked_at));
        }

        // 3) 安装/首次启动阶段的监督会话（P09 到 Ready 后 QEMU 仍可能继续运行）。
        if let Some(prepared) =
            taovm_restore::store::read_prepared_state(&self.machine_dir(machine_id))?
        {
            return Ok(self.report_from_install(
                machine_id,
                generation,
                &prepared.record,
                checked_at,
            ));
        }

        // 4) 没有任何启动证据：既不能说“未配置转发”，也不能说“没有监听”。
        Ok(crate::forward::build_report(
            machine_id,
            generation,
            None,
            LiveFacts {
                process_alive: false,
                control_channel: false,
                slirp: None,
                probe: self.port_probe.as_ref(),
                ownership: self.ownership.as_ref(),
            },
            checked_at,
        ))
    }

    /// 受控会话的权威身份：会话 pid + **同一份**运行许可的启动时间，再用系统
    /// 进程表核对。
    ///
    /// 为什么不能只看“会话还在 `sessions` 里”：句柄存在只证明本进程发起过启动，
    /// 不证明系统里的 pid 还是当初那个进程，也不证明运行许可没被旧代次覆盖。
    /// 机器、代次、pid、启动时间任一项不成立都返回 `Unknown`，由报告降为
    /// `Unconfirmed`，绝不把两个来源的字段拼成一对“看起来可信”的身份。
    fn session_identity(
        &self,
        session: &RunSession,
        record: Option<&RunSessionRecord>,
    ) -> SessionIdentity {
        let pid = session.pid();
        if pid == 0 {
            return SessionIdentity::Unknown {
                detail: "会话尚未记录 QEMU 的 pid（可能仍在启动）".to_owned(),
            };
        }
        let Some(record) = record else {
            return SessionIdentity::Unknown {
                detail: "缺少运行许可，无法核对进程身份".to_owned(),
            };
        };
        if record.machine_id != session.machine_id {
            return SessionIdentity::Unknown {
                detail: "运行许可属于另一台机器".to_owned(),
            };
        }
        if record.generation != session.generation {
            return SessionIdentity::Unknown {
                detail: format!(
                    "运行许可代次 {} 与会话代次 {} 不一致",
                    record.generation, session.generation
                ),
            };
        }
        if record.pid != Some(pid) {
            return SessionIdentity::Unknown {
                detail: format!(
                    "运行许可 pid {} 与会话 pid {pid} 不一致",
                    record
                        .pid
                        .map_or_else(|| "未知".to_owned(), |value| value.to_string())
                ),
            };
        }
        let Some(start_time) = record.process_start_time else {
            return SessionIdentity::Unknown {
                detail: "运行许可缺少进程启动时间，不能排除 PID 复用".to_owned(),
            };
        };
        let identity = classify_identity(pid, Some(start_time), self.process_probe.as_ref());
        // 与运行许可分支保持同一语义：记录退出但 pid+启动时间仍证明存活是矛盾证据，
        // 不能因为会话句柄还在就重新声称“已确认”。
        if record.phase == RunSessionPhase::Exited
            && matches!(identity, SessionIdentity::Live { .. })
        {
            return SessionIdentity::Unknown {
                detail: "运行许可记录已退出，但 pid 与启动时间仍证明该进程存活；记录与现场矛盾"
                    .to_owned(),
            };
        }
        identity
    }

    /// 受控会话的证据：规则来自会话（启动时写进 argv 的那份），身份来自**同一份**
    /// 运行许可。
    ///
    /// 为什么必须按 (机器, 代次, pid) 过滤许可：会话句柄只知道 pid，启动时间只在
    /// 许可里；把别份许可的启动时间拼到当前 pid 上，会把 PID 复用或旧代次误当成
    /// 同一次启动。过滤不通过时宁可让启动时间留空，由报告列成缺失，也不猜。
    fn session_evidence(
        &self,
        session: &RunSession,
        record: Option<&RunSessionRecord>,
    ) -> ForwardEvidence {
        let pid = (session.pid() != 0).then_some(session.pid());
        let matched = record.filter(|record| {
            pid.is_some()
                && record.machine_id == session.machine_id
                && record.generation == session.generation
                && record.pid == pid
        });
        ForwardEvidence {
            source: ForwardEvidenceSource::RunSession {
                generation: session.generation,
            },
            pid,
            process_start_time: matched.and_then(|record| record.process_start_time),
            rules: session.forwards().to_vec(),
            launcher_checked: matched.is_some_and(|record| record.port_check_passed),
            identity_verified: false,
        }
    }

    /// 由运行许可生成报告（重开后的主路径）。
    ///
    /// 三种事实分开：许可记录退出 → 失效；进程被证明不在 → 失效；身份无法证明
    /// （许可停在 `Launching`、进程表不可读、缺少启动时间）→ 待确认，并提示处理路径。
    fn report_from_run_permit(
        &self,
        machine_id: Uuid,
        generation: u64,
        record: &RunSessionRecord,
        checked_at: Timestamp,
    ) -> ForwardReport {
        let source = ForwardEvidenceSource::PersistedRun {
            generation: record.generation,
        };
        // 许可里的规则与身份只属于 `record.generation` 这一次启动；先装成一份
        // 证据，后续每条分支都引用它，避免“pid 取会话、启动时间取旧许可”。
        let mut evidence = ForwardEvidence {
            source,
            pid: record.pid,
            process_start_time: record.process_start_time,
            rules: record.port_forwards.clone(),
            launcher_checked: record.port_check_passed,
            identity_verified: false,
        };
        // 调用方给了非 0 代次时必须与许可一致：不一致时仍展示许可里的规则，但不能
        // 把它当作本次请求的事实（否则旧会话的监听会被算到新一次运行上）。
        if generation != 0 && generation != record.generation {
            return generation_mismatch_report(
                machine_id,
                generation,
                &evidence,
                record.generation,
                checked_at,
            );
        }
        // 身份核对只认 pid + 启动时间；`Exited` 也必须核对，旧客户端/手工编辑/
        // 写回竞态都可能留下“已退出但进程仍活着”的许可。
        let liveness = match record.pid {
            Some(pid) => {
                classify_identity(pid, record.process_start_time, self.process_probe.as_ref())
            }
            None if record.phase == RunSessionPhase::Exited => SessionIdentity::Gone {
                detail: "运行许可没有记录进程 pid".to_owned(),
            },
            None => SessionIdentity::Unknown {
                detail: "运行许可尚未记录进程 pid（可能在 spawn 与记录之间中断）".to_owned(),
            },
        };
        evidence.identity_verified = matches!(liveness, SessionIdentity::Live { .. });
        if record.phase == RunSessionPhase::Exited {
            // “记录退出”不是“进程已结束”的证据：只有核对为 Gone 才允许宣布失效。
            return match liveness {
                SessionIdentity::Gone { detail } => {
                    let mut report = crate::forward::exited_report(
                        machine_id,
                        record.generation,
                        &evidence,
                        record.exit_reason,
                        checked_at,
                    );
                    report.facts.push(format!("进程身份核对：{detail}"));
                    report
                }
                SessionIdentity::Live { .. } => uninspected_report(
                    machine_id,
                    record.generation,
                    &evidence,
                    "退出记录矛盾",
                    "许可记录为已退出，但 pid 与启动时间仍证明该 QEMU 存活；不能把转发当成已失效"
                        .to_owned(),
                    vec![
                        "记录与现场矛盾：先刷新状态，确认该进程的真实状态".to_owned(),
                        "未核对端口监听、监听归属与 QEMU 自报（不声称已建立或已失效）".to_owned(),
                    ],
                    checked_at,
                ),
                SessionIdentity::Unknown { detail } => uninspected_report(
                    machine_id,
                    record.generation,
                    &evidence,
                    "进程身份未核对",
                    format!("许可记录为已退出，但无法证明进程身份：{detail}"),
                    vec![
                        "无法证明该 QEMU 已结束，不能按旧结论释放转发或系统盘".to_owned(),
                        "未核对端口监听、监听归属与 QEMU 自报（不声称已建立或已失效）".to_owned(),
                    ],
                    checked_at,
                ),
            };
        }
        let alive = matches!(liveness, SessionIdentity::Live { .. });
        let mut report = crate::forward::build_report(
            machine_id,
            record.generation,
            Some(&evidence),
            LiveFacts {
                process_alive: alive,
                control_channel: false,
                slirp: None,
                probe: self.port_probe.as_ref(),
                ownership: self.ownership.as_ref(),
            },
            checked_at,
        );
        match liveness {
            SessionIdentity::Live { .. } => {}
            SessionIdentity::Gone { detail } => {
                report.facts.push(format!("进程身份已不在：{detail}"));
            }
            SessionIdentity::Unknown { detail } => {
                // 无法证明身份时不能报“已失效”（可能仍在运行），也不能报“已观察”。
                report.state = ForwardReportState::Unconfirmed;
                report.detail =
                    format!("无法证明运行许可中的 QEMU 身份：{detail}；不能用当前配置或旧结论代替");
                report.missing.push(
                    "先刷新状态；确认系统中没有该 QEMU 后，用「放弃未确认运行…」写回退出，或关闭后重新启动以恢复受控会话"
                        .to_owned(),
                );
            }
        }
        report
    }

    /// 由安装记录生成报告（安装后首启阶段的监听取证入口）。
    ///
    /// 规则只取 `launched_forwards()`（已 ACK 的那一份）；pid/启动时间取
    /// `post_install`（优先）或 `restore` 的进程证据。没有控制通道，因此最高
    /// 只能到 `Observed`，并明确列出缺失的 QEMU 自报与归属查询。
    fn report_from_install(
        &self,
        machine_id: Uuid,
        generation: u64,
        record: &taovm_restore::state::InstallRecord,
        checked_at: Timestamp,
    ) -> ForwardReport {
        let rules = record.launched_forwards().to_vec();
        let stage_attempt = |stage: Stage, attempt: u32| ForwardEvidenceSource::InstallPhase {
            stage: stage.as_str().to_owned(),
            attempt,
        };
        let (source, process) = match record
            .post_install
            .as_ref()
            .filter(|post| post.qemu_args_sha256.is_some())
        {
            Some(post) => (
                stage_attempt(post.stage, post.attempt),
                Some(post.process.clone()),
            ),
            None => match record
                .restore
                .as_ref()
                .filter(|restore| restore.qemu_args_sha256.is_some())
            {
                Some(restore) => (
                    stage_attempt(Stage::Restoring, restore.attempt),
                    Some(restore.process.clone()),
                ),
                None => (stage_attempt(record.stage, 0), None),
            },
        };
        let (pid, start_time) = match process.as_ref() {
            Some(taovm_restore::state::ProcessState::Running {
                pid,
                process_start_time,
                ..
            }) => (Some(*pid), *process_start_time),
            _ => (None, None),
        };
        if rules.is_empty() {
            // 没有已 ACK 的转发记录：不是“当前配置没有”，而是“这次启动没有证据”。
            let mut report = crate::forward::build_report(
                machine_id,
                generation,
                None,
                LiveFacts {
                    process_alive: false,
                    control_channel: false,
                    slirp: None,
                    probe: self.port_probe.as_ref(),
                    ownership: self.ownership.as_ref(),
                },
                checked_at,
            );
            report.detail = format!("安装记录（{}）没有已确认的转发规则", source.label());
            return report;
        }
        let mut evidence = ForwardEvidence {
            source,
            pid,
            process_start_time: start_time,
            rules,
            launcher_checked: record.port_check_passed(),
            identity_verified: false,
        };
        if matches!(
            process,
            Some(taovm_restore::state::ProcessState::Exited { .. })
        ) {
            return crate::forward::exited_report(
                machine_id, generation, &evidence, None, checked_at,
            );
        }
        let liveness = match (pid, start_time) {
            (Some(pid), Some(start)) => {
                classify_identity(pid, Some(start), self.process_probe.as_ref())
            }
            _ => SessionIdentity::Unknown {
                detail: "安装记录没有运行中的进程身份".to_owned(),
            },
        };
        let alive = matches!(liveness, SessionIdentity::Live { .. });
        evidence.identity_verified = alive;
        let mut report = crate::forward::build_report(
            machine_id,
            generation,
            Some(&evidence),
            LiveFacts {
                process_alive: alive,
                control_channel: false,
                slirp: None,
                probe: self.port_probe.as_ref(),
                ownership: self.ownership.as_ref(),
            },
            checked_at,
        );
        match liveness {
            SessionIdentity::Live { .. } => {}
            SessionIdentity::Gone { detail } => {
                // 与运行许可路径一致：把“为什么不是它”写进事实，界面不靠猜。
                report.facts.push(format!("进程身份已不在：{detail}"));
            }
            SessionIdentity::Unknown { detail } => {
                report.state = ForwardReportState::Unconfirmed;
                report.detail = format!("无法证明安装阶段 QEMU 的身份：{detail}");
                report
                    .missing
                    .push(format!("无法证明安装阶段 QEMU 的身份：{detail}"));
                report
                    .missing
                    .push("在安装卡片刷新状态，确认该 QEMU 是否仍在运行".to_owned());
            }
        }
        report
    }

    /// 当前控制台句柄。只在已确认会话存在时返回；不创建第二路 QMP。
    pub fn console(&self, machine_id: Uuid) -> Option<RunConsole> {
        self.session_opt(machine_id).map(|session| RunConsole {
            session: session.console_session(),
            hub: session.console.clone(),
        })
    }

    /// 是否有本进程内的活动会话（含刚退出但尚未观测的会话）。
    pub fn active_session(&self, machine_id: Uuid) -> bool {
        self.session_opt(machine_id).is_some()
    }

    /// 丢弃已结束（`Exited`/`Unverified`）的内存会话；返回是否移除。
    ///
    /// 为什么单独提供：工作台恢复与“放弃未确认运行”只能释放**已结束执行**的
    /// 会话；引擎仍在启动/控制中的会话必须保留，不能把正在执行的意图抢过来。
    pub fn discard_finished_session(&self, machine_id: Uuid) -> bool {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if sessions
            .get(&machine_id)
            .is_some_and(|session| session.is_finished())
        {
            sessions.remove(&machine_id);
            return true;
        }
        false
    }

    /// 当前控制面证据：本进程有没有可操作句柄。
    ///
    /// 不返回错误：读不到许可时按 `Unconfirmed` 处理（宁可不宣称控制，也不能
    /// 把“不知道”当成可控制）。不启动进程、不做哈希、不扫全表。
    pub fn control_handle(&self, machine_id: Uuid) -> ControlHandle {
        if self.session_opt(machine_id).is_some() {
            return ControlHandle::InProcess;
        }
        let Ok(layout) = RecoveryLayout::open(&self.machine_dir(machine_id)) else {
            return ControlHandle::Unconfirmed;
        };
        match read_session_record(&layout) {
            Ok(None) => ControlHandle::None,
            Ok(Some(record)) => match classify_session(&record, self.process_probe.as_ref()) {
                SessionEvidence::Live { .. } => ControlHandle::Adopted,
                SessionEvidence::Gone { .. } => ControlHandle::None,
                SessionEvidence::Unknown { .. } => ControlHandle::Unconfirmed,
            },
            Err(_) => ControlHandle::Unconfirmed,
        }
    }

    /// 读取上次运行许可（只用于状态/诊断，不创建任何文件）。
    pub fn session_record(&self, machine_id: Uuid) -> Result<Option<RunSessionRecord>> {
        let layout = RecoveryLayout::open(&self.machine_dir(machine_id))?;
        read_session_record(&layout)
    }

    /// 会话查找；锁只保护映射本身。
    fn session_opt(&self, machine_id: Uuid) -> Option<Arc<RunSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&machine_id)
            .cloned()
    }

    /// 取必须存在的会话；缺失时返回结构化错误而不是“已关机”。
    ///
    /// 如果许可仍能证明进程存活，但本进程没有句柄，必须明确说“不能控制”。
    /// 这既不是“没有进程”也不是“可以重试”：若只报一个笼统的“没有会话”，
    /// 上层会以为再点一次就能关机。
    fn session(&self, machine_id: Uuid) -> Result<Arc<RunSession>> {
        if let Some(session) = self.session_opt(machine_id) {
            return Ok(session);
        }
        if let Ok(layout) = RecoveryLayout::open(&self.machine_dir(machine_id))
            && let Ok(Some(record)) = read_session_record(&layout)
            && let SessionEvidence::Live { pid, .. } =
                classify_session(&record, self.process_probe.as_ref())
        {
            return Err(blocked(
                ErrorCode::LaunchNotReconciled,
                format!("进程身份仍与上次启动记录一致（pid {pid}），但本进程没有控制句柄"),
                "在系统中关闭该 QEMU 后刷新状态；TaoVM 不会按 PID 终止进程，也不能假装暂停或关机",
            ));
        }
        Err(blocked(
            ErrorCode::LaunchNotReconciled,
            "本进程没有这台机器的运行会话",
            "先刷新状态；重开客户端后没有控制句柄的会话不能被控制",
        ))
    }

    /// 丢弃已结束的会话对象。
    fn forget(&self, machine_id: Uuid) {
        self.sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .remove(&machine_id);
    }

    /// 等待期间旧会话可能已被观察移除并换代；只移除原句柄，不能误删新会话。
    fn forget_session(&self, machine_id: Uuid, expected: &Arc<RunSession>) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if sessions
            .get(&machine_id)
            .is_some_and(|current| Arc::ptr_eq(current, expected))
        {
            sessions.remove(&machine_id);
        }
    }
}

/// 只读分类一个持久化运行许可。
///
/// 为什么需要公开入口：P21 快照在复制系统盘之前必须证明“没有未确认的 QEMU”。
/// 这条判断与 P10 的启动/观测路径必须**完全一致**，因此这里复用 `classify_session`
/// 而不是在适配器里另写一套分类。`probe` 在生产固定传
/// `taovm_stambha::process::probe_process`；隔离测试注入确定事实，因此回归不依赖
/// 本机是否恰好有同名进程。
///
/// 返回 `Ok(None)` 表示根本没有运行许可文件：P10 在 spawn 之前先写 `Launching`
/// 许可，因此“缺文件”与“有启动意图”是两件事，调用方必须区分。
/// 返回的记录与分类一起给出，因为调用方需要 `phase` 区分“许可已写但没有 ACK”与
/// “许可损坏”。
pub fn classify_run_permit(
    machine_dir: &Path,
    probe: &Arc<dyn Fn(u32) -> ProcessProbe + Send + Sync>,
) -> Result<Option<(RunSessionRecord, SessionEvidence)>> {
    let layout = RecoveryLayout::open(machine_dir)?;
    let Some(record) = read_session_record(&layout)? else {
        return Ok(None);
    };
    let evidence = classify_session(&record, probe.as_ref());
    Ok(Some((record, evidence)))
}

/// 组装已安装系统的 boot-plan 命令与期望值。
///
/// 与 P09 的 `build_boot_plan_command` 完全同形：`--boot-volume` + `--disk`，
/// 绝不传 `--usb-image`。资源来自安装记录，而不是当前界面草稿。
fn run_boot_plan_command(
    layout: &RecoveryLayout,
    record: &InstallRecord,
    trusted: &TrustedRuntime,
    resources: &LaunchResources,
) -> Result<(ProcessCommand, taovm_restore::command::BootPlanExpectation)> {
    let media = record.media.as_ref().ok_or_else(|| {
        blocked(
            ErrorCode::MediaReceiptMissing,
            "安装记录没有介质回执",
            "重新准备并完成安装",
        )
    })?;
    let runtime = RuntimeCommandPaths::new(&trusted.root);
    let paths = taovm_restore::command::MediaPaths {
        installer_raw: media.installer_path.clone(),
        system_raw: media.system_path.clone(),
        installed_boot: media.boot_volume_path.clone(),
    };
    let command = taovm_restore::command::build_boot_plan_command(
        layout,
        &runtime,
        resources.cpus,
        resources.memory_mib,
        RUN_PLAN_PHASE,
        &paths,
    )?;
    let expectation = taovm_restore::command::BootPlanExpectation::for_machine(layout, &runtime);
    Ok((command, expectation))
}

/// 监督线程：计划 → spawn → 握手 → 控制台 → 串行控制/退出。
/// 持有恢复锁时才可修复启动 EFI；计划返回后再核验，避免使用变化的引导文件。
/// 单次 Tools 介质与受控进程同寿命；无法确认回收时保留介质及启动许可。
fn supervise(
    session: Arc<RunSession>,
    launch: RunLaunch,
    mut preflight: RunPreflight,
    mut record: RunSessionRecord,
    cancel: InstallCancelToken,
    ready: SyncSender<std::result::Result<RunLaunchReport, RunStartFailure>>,
    // 本次启动持有的端口预留；随监督线程存续，线程结束时（含启动失败与异常退出）
    // 自动释放，不会把“已结束会话”的端口永久占住。
    _lease: PortLease,
) {
    let RunLaunch {
        mut planner,
        mut driver,
    } = launch;
    let layout = preflight.layout.clone();
    let mut boot_stage: Option<crate::boot_stage::BootStage> = None;
    let mut tools_media = None;
    let mut tools_spawn_attempted = false;

    let started = (|| -> Result<(FinalBootPlan, DriverSpawn)> {
        // 启动前重新校验 boot volume 内容（系统盘已被来宾写入，不按初始哈希重算）
        // 与 NVRAM 身份；与安装阶段同一套实现，不允许“正常运行放宽一点”。
        verify_installed_media(&preflight.record)?;
        let media = preflight.record.media.as_ref().ok_or_else(|| {
            blocked(
                ErrorCode::MediaReceiptMissing,
                "missing media receipt",
                "inspect recovery state",
            )
        })?;
        crate::boot_efi::ensure_boot_efi(
            &layout,
            &preflight.record,
            media,
            &preflight.trusted,
            &cancel,
        )?;
        let stage = crate::boot_stage::BootStage::create(
            &layout,
            &preflight.record,
            &preflight.trusted,
            &cancel,
        )?;
        let command = stage.command(&preflight.boot_plan_command)?;
        let plan_record = stage.plan_record(&preflight.record)?;
        stage.verify(&cancel)?;
        boot_stage = Some(stage);
        ensure_uefi_vars_for(&layout, &preflight.trusted)?;
        let raw = planner.plan(&command, &preflight.boot_plan_expectation, &cancel)?;
        let mut plan = finalize_boot_plan_with_resources(
            &layout,
            &plan_record,
            RUN_PLAN_PHASE,
            raw,
            &preflight.trusted.root,
            preflight.whpx_ready,
            preflight.qemu_share.clone(),
            preflight.resources,
        )?;
        if let Some(input) = &preflight.macos_tools {
            if input.machine_id != preflight.machine_id {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "Tools media target does not match the running machine",
                    "rebuild the package for this machine",
                ));
            }
            let media = crate::macos_tools_media::TemporaryToolsMedia::create(
                &layout.temp_dir(),
                input,
                &cancel,
            )?;
            plan.attach_macos_tools(&media)?;
            tools_media = Some(media);
        }
        ensure_uefi_vars_for(&layout, &preflight.trusted)?;
        crate::boot_efi::verify_boot_efi(&layout, &preflight.record, &preflight.trusted, &cancel)?;
        if let Some(stage) = &mut boot_stage {
            stage.verify(&cancel)?;
        }
        let spec = run_launch_spec(&layout, &preflight, record.permit_id);
        if tools_media.is_some() {
            crate::macos_tools_media::check_cancel(&cancel)?;
        }
        if let Some(stage) = &mut boot_stage {
            stage.retain_until_reclaimed();
        }
        // spawn 失败仍可能已有子进程，只有确认回收才清理其只读介质。
        if let Some(media) = &mut tools_media {
            media.mark_in_use();
            tools_spawn_attempted = true;
        }
        let spawn = driver.spawn(&plan, &spec, &cancel)?;
        Ok((plan, spawn))
    })();

    let (plan, spawn) = match started {
        Ok(value) => value,
        Err(error) => {
            // The driver may fail after creating a child. Preserve both the
            // launching permit and image until an explicit reconciliation can
            // prove that no process still holds this backing file.
            if tools_spawn_attempted && driver.spawn_may_have_started() {
                session.finish(RunState::Unverified);
                session.end_console("介质启动的进程状态未确认");
                let _ = ready.send(Err(RunStartFailure {
                    error,
                    may_have_started: true,
                }));
                return;
            }
            if tools_spawn_attempted && let Some(media) = &mut tools_media {
                media.confirm_reclaimed();
            }
            if tools_spawn_attempted && let Some(stage) = &mut boot_stage {
                stage.reclaimed();
            }
            // 计划阶段失败：没有进程被创建。写回退出，让重开对账看到真实原因。
            record.phase = RunSessionPhase::Exited;
            record.exit_reason = Some(RunExitReason::LaunchFailed);
            record.exit_success = Some(false);
            record.note = Some(error.to_string());
            record.updated_at = Timestamp::now();
            let _ = write_session_record(&layout, &record);
            session.finish(RunState::Exited(RunExit {
                code: None,
                success: false,
                terminated: false,
                reason: RunExitReason::LaunchFailed,
                waited_ms: 0,
                reclaimed: true,
            }));
            session.end_console("启动方案未通过校验");
            // 调用方收到 `may_have_started: false` 后有权立即重试 `start()`。
            // 若恢复锁、Tools 介质与暂存尚未释放，重试会在低核 runner 上竞态撞上
            // 仍被本线程持有的 `restore.lock`（os error 33）。必须在发送完成信号
            // 之前显式 drop，确保调用方收到错误时资源已真正释放。
            // 安全边界：`may_have_started: true` 分支绝不能提前释放——进程可能仍
            // 持有这些文件，必须保留到显式对账确认回收。
            drop(preflight._permission.take());
            drop(tools_media.take());
            drop(boot_stage.take());
            let _ = ready.send(Err(RunStartFailure {
                error,
                may_have_started: false,
            }));
            return;
        }
    };

    // 进程已经存在：立即记录 pid 身份，之后任何失败都必须按句柄清理。
    session.set_pid(spawn.pid);
    record.phase = RunSessionPhase::Running;
    record.pid = Some(spawn.pid);
    record.process_start_time = ProcessIdentity::capture(spawn.pid).start_time;
    record.qemu_args_sha256 = plan.args_sha256().to_owned();
    record.updated_at = Timestamp::now();
    if let Err(error) = write_session_record(&layout, &record) {
        // 记录失败时不能继续：重启对账会看不到这个进程。按句柄停止并报告未知。
        let mut exit = stop_driver(&mut *driver, &session, &cancel, true, session.stop_grace());
        if exit.reclaimed
            && let Some(stage) = &mut boot_stage
        {
            stage.reclaimed();
        }
        exit.reason = RunExitReason::LaunchFailed;
        // 写回失败时也要尝试保留进程身份；只有真正回收才写 Exited。
        let reclaimed = persist_exit(&layout, &mut record, &exit, "启动记录写入失败");
        if exit.reclaimed
            && let Some(media) = &mut tools_media
        {
            media.confirm_reclaimed();
        }
        session.finish(if reclaimed {
            RunState::Exited(exit)
        } else {
            RunState::Unverified
        });
        session.end_console("启动记录写入失败");
        let _ = ready.send(Err(RunStartFailure {
            error,
            may_have_started: true,
        }));
        return;
    }

    if let Err(error) = driver.handshake(&cancel) {
        let mut exit = stop_driver(&mut *driver, &session, &cancel, true, session.stop_grace());
        if exit.reclaimed
            && let Some(stage) = &mut boot_stage
        {
            stage.reclaimed();
        }
        exit.reason = RunExitReason::LaunchFailed;
        let reclaimed = persist_exit(
            &layout,
            &mut record,
            &exit,
            &format!("QMP 握手失败：{error}"),
        );
        if exit.reclaimed
            && let Some(media) = &mut tools_media
        {
            media.confirm_reclaimed();
        }
        session.finish(if reclaimed {
            RunState::Exited(exit)
        } else {
            RunState::Unverified
        });
        session.end_console("QMP 握手失败");
        let _ = ready.send(Err(RunStartFailure {
            error,
            may_have_started: true,
        }));
        return;
    }

    // 控制台绑定失败不停止虚拟机：界面会显示原因并允许重试同一通道。
    let session_id = match attach_console(&layout, &mut *driver, &session.console) {
        Ok(session_id) => Some(session_id),
        Err(error) => {
            session
                .console
                .record_error("console_attach_failed", error.to_string());
            None
        }
    };
    session.set_console_session(session_id);

    // QMP 已确认通道可用，但“进程存在”不等于“来宾已经运行”：没有 `-S` 时
    // QEMU 报告 running，暂停状态会在后续控制里被单独确认。
    session.set_state(RunState::Running);
    let report = RunLaunchReport {
        machine_id: session.machine_id,
        generation: session.generation,
        pid: spawn.pid,
        args_sha256: spawn.args_sha256.clone(),
        engine_sha256: preflight.trusted.engine_sha256.clone(),
        console_device: Some(CONSOLE_DEVICE_ID.to_owned()),
        port_forwards: record.port_forwards.clone(),
    };
    if ready.send(Ok(report)).is_err() {
        // 调用方已经放弃等待（超时）；它已请求停止，这里继续按同一路径清理。
        session.request_stop();
    }

    // 主循环：控制台取帧/输入、串行控制、进程退出。
    //
    // 终态释放顺序约束：循环内各退出分支只记录 (final_state, console_end_reason)
    // 后 break，绝不在循环内调用 session.finish()。旧实现在循环内先 finish()
    // 唤醒 stop() 的 wait_terminal()、函数返回时才 drop restore.lock，调用方止停
    // 后立即 start() 会在低核 runner 上竞态撞上仍被持有的锁（os error 33）。
    // 统一的收尾顺序见循环之后的注释。
    let (final_state, console_end_reason): (RunState, &'static str) = loop {
        if let Some(channel) = driver.console_channel() {
            session.console.serve(channel, Instant::now());
        }
        if let Some(request) = session.take_request() {
            let outcome = apply_control(&mut *driver, &session, request.kind);
            if let Some(reply) = request.reply {
                let _ = reply.send(outcome);
            }
            // 防御性分支：apply_control 只设置 Running/Paused，正常路径不会产生
            // 终态；若状态已被置为 Exited，按当前状态收尾，释放顺序与其他分支
            // 完全一致。reply 先于 break 发送：控制命令不终止进程，唤醒控制调用方
            // 时锁仍由本线程持有且会话仍在运行，持锁语义正确。
            let state = session.current_state();
            if matches!(state, RunState::Exited(_)) {
                break (state, "控制命令后会话已进入终态");
            }
        }
        // 转发取证：向运行中的 QEMU 问它自己建立了哪些 slirp 转发。
        // 这一步只读命令（`info usernet`），不修改网络，也不建立新连接。
        if let Some(audit) = session.take_audit() {
            let _ = audit.reply.send(audit_slirp(&mut *driver));
        }
        if session.stop_requested() {
            let exit = stop_driver(&mut *driver, &session, &cancel, true, session.stop_grace());
            // 只有真正回收才写 Exited；未确认保留原许可，下一次启动仍会被
            // 进程身份挡住，不能开第二个 QEMU。
            let reclaimed = persist_exit(&layout, &mut record, &exit, "用户请求停止");
            if reclaimed {
                break (RunState::Exited(exit), "已停止");
            }
            break (RunState::Unverified, "停止未确认回收");
        }
        match driver.try_wait() {
            Ok(Some(exit_info)) => {
                let exit = classify_exit(exit_info, session.stop_requested());
                record.phase = RunSessionPhase::Exited;
                record.exit_reason = Some(exit.reason);
                record.exit_success = Some(exit.success);
                record.exit_code = exit.code;
                record.note = Some("进程自行退出".to_owned());
                record.updated_at = Timestamp::now();
                let _ = write_session_record(&layout, &record);
                let reason = if exit.success {
                    "来宾已关机"
                } else {
                    "引擎进程异常退出"
                };
                break (RunState::Exited(exit), reason);
            }
            Ok(None) => {}
            Err(error) => {
                // 读不到退出状态：再尝试按句柄终止。终止成功才写 Exited；
                // 否则保留原许可，让进程身份继续作为拒绝依据。
                let exit = match driver.terminate() {
                    Ok(info) => classify_exit(info, session.stop_requested()),
                    Err(_) => RunExit {
                        code: None,
                        success: false,
                        terminated: false,
                        reason: RunExitReason::EngineCrash,
                        waited_ms: 0,
                        reclaimed: false,
                    },
                };
                let reclaimed = persist_exit(
                    &layout,
                    &mut record,
                    &exit,
                    &format!("等待进程退出失败：{error}"),
                );
                if reclaimed {
                    break (RunState::Exited(exit), "无法读取进程退出状态");
                }
                break (RunState::Unverified, "退出状态不可读且未确认回收");
            }
        }
        session.wait_for_work(IDLE_WAIT);
    };
    // 收尾顺序是安全边界，与“循环内不再 finish()”的约束配对，严格按以下顺序：
    // 1. 仅当终态为 Exited 且 exit.reclaimed 时才标记并立即释放暂存与 Tools 介质；
    //    Unverified 或 !exit.reclaimed 绝不标记 reclaimed——进程可能仍占用这些
    //    文件，它们随函数返回按未标记语义原样保留（Drop 内会检查标记位）。
    // 2. 结束控制台会话（幂等），不留下“仍连接”的假状态。
    // 3. 释放 restore.lock：原有实现在函数返回时才 drop，这里前移到唤醒调用方之前。
    // 4. 最后才 session.finish() 唤醒 wait_terminal()/stop()：调用方被唤醒时锁与
    //    可回收资源都已真正释放，止停后立即重试 start() 不再竞态撞锁。
    if matches!(final_state, RunState::Exited(ref exit) if exit.reclaimed) {
        if let Some(stage) = &mut boot_stage {
            stage.reclaimed();
        }
        drop(boot_stage.take());
        if let Some(media) = &mut tools_media {
            media.confirm_reclaimed();
        }
        drop(tools_media.take());
    }
    session.end_console(console_end_reason);
    drop(preflight._permission.take());
    session.finish(final_state);
}

/// 组装驱动需要的启动描述。`phase` 只决定 boot-plan 形状，是已安装系统的
/// 启动方案；正常运行不写安装状态。
fn run_launch_spec(
    layout: &RecoveryLayout,
    preflight: &RunPreflight,
    permit_id: Uuid,
) -> LaunchSpec {
    LaunchSpec {
        phase: RUN_PLAN_PHASE,
        attempt: 1,
        permit: LaunchPermit {
            id: permit_id,
            machine_id: layout.machine_id(),
            phase: RUN_PLAN_PHASE,
            attempt: 1,
            requested_at: Timestamp::now(),
        },
        boot_plan_command: preflight.boot_plan_command.clone(),
        boot_plan_expectation: preflight.boot_plan_expectation.clone(),
        qemu: QemuRequirements::for_phase(RUN_PLAN_PHASE, &layout.qmp_socket()),
        serial_log: layout.serial_log(),
        qemu_stdout_log: layout.qemu_log(),
        qemu_stderr_log: layout.qemu_log(),
        timeout_ms: u64::try_from(taovm_restore::state::FIRST_BOOT_TIMEOUT_MS).unwrap_or(1_200_000),
    }
}

/// 绑定控制台到唯一 QMP 通道。显式选择 Reims 的来宾显示头，与设置助理同源。
/// 临时目录受 recovery 边界约束，防止 screendump 变成任意写入口。
fn attach_console(
    layout: &RecoveryLayout,
    driver: &mut dyn MachineDriver,
    hub: &ConsoleHub,
) -> Result<u64> {
    let Some(channel) = driver.console_channel() else {
        return Err(blocked(
            ErrorCode::ProcessFailed,
            "驱动没有暴露 QMP 控制台通道",
            "使用真实驱动；脚本化驱动没有画面",
        ));
    };
    let recovery = layout.recovery_dir();
    let screendump_root = layout.temp_dir().join("console");
    let screenshot_root = recovery.join("console").join("shots");
    ensure_console_dir(&screendump_root, recovery)?;
    ensure_console_dir(&screenshot_root, recovery)?;
    let options = ConsoleOptions {
        limits: ScreendumpLimits::default(),
        frame_max_age: Duration::from_millis(1500),
        screendump_root,
        screenshot_root,
        screendump_device: Some(REIMS_DISPLAY),
    };
    hub.begin_session("运行中", channel, options)
        .map_err(|error| {
            blocked(
                ErrorCode::ProcessFailed,
                format!("绑定控制台到现有 QMP 会话失败：{error}"),
                "虚拟机继续运行；桌面窗口显示原因并可重新取帧",
            )
        })
}

/// 控制台临时目录必须在 recovery 内且不是链接。
///
/// 包含校验使用 `is_within_canonical`：`path` 已 canonicalize 为长路径，而调用方
/// 传入的 `recovery` 可能仍是 8.3 短路径；词法比较会把同一目录误判为越界。
/// 双侧统一规范化后短/长形式正确判定为内部；canonicalize 会解析链接，
/// 真正的链接逃逸解析后仍落在根外照常拒绝。
fn ensure_console_dir(path: &Path, recovery: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("创建控制台目录 {} 失败：{error}", path.display()),
            "确认恢复目录可写；不要重定向控制台文件",
        )
    })?;
    let canonical = taovm_restore::fsx::canonicalize_existing(path, "控制台目录")?;
    if !taovm_restore::fsx::is_within_canonical(recovery, &canonical, "控制台目录")? {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!("控制台目录逃出恢复目录：{}", canonical.display()),
            "不要用链接/重解析点替换控制台目录",
        ));
    }
    Ok(())
}

/// 向运行中的 QEMU 询问它的 slirp 转发表。
///
/// 为什么用 HMP 而不是外部命令：`info usernet` 由被询问的那个 QEMU 进程自己执行，
/// 因此报告天然绑定到该进程（QMP 通道属于它）；相比 netsh/连接列表，它既不需要
/// 额外权限，也不存在“看到别人的监听却归给本会话”的问题。命令是固定常量，
/// 不拼接任何用户输入，也不改变网络状态。
fn audit_slirp(driver: &mut dyn MachineDriver) -> Result<String> {
    let Some(channel) = driver.console_channel() else {
        return Err(qmp_unavailable("转发取证"));
    };
    let value = channel
        .execute(
            "human-monitor-command",
            Some(serde_json::json!({ "command-line": "info usernet" })),
        )
        .map_err(|error| console_error("转发取证", error))?;
    value.as_str().map(str::to_owned).ok_or_else(|| {
        blocked(
            ErrorCode::ProcessFailed,
            "QEMU 的 usernet 报告不是文本",
            "稍后重试；不要把空报告当成没有转发",
        )
    })
}

/// 代次不一致时的报告：只列启动证据里的规则，**不**探测端口、**不**声称进程存活。
///
/// 为什么不能复用 `build_report`：它需要“进程是否存活”与“端口是否被占用”两类现场
/// 事实；代次不一致时证据属于另一次启动，任何现场结论都会把旧会话的事实算到当前
/// 请求上（之前这里硬编码 `process_alive: true`，界面会错误显示“QEMU 仍存活”）。
/// 因此这里只输出：已知规则（全部标为未取证）、代次不一致、以及尚未核验的项目。
fn generation_mismatch_report(
    machine_id: Uuid,
    generation: u64,
    evidence: &ForwardEvidence,
    recorded_generation: u64,
    checked_at: Timestamp,
) -> ForwardReport {
    uninspected_report(
        machine_id,
        generation,
        evidence,
        "代次不一致",
        format!(
            "请求的是代次 {generation}，记录/会话代次为 {recorded_generation}；没有把这次启动的规则当成请求对象，也没有核对该监听"
        ),
        vec![
            format!(
                "请求代次 {generation} 与记录/会话代次 {recorded_generation} 不一致，未核对进程身份"
            ),
            "未核对端口监听、监听归属与 QEMU 自报（不声称已建立或已失效）".to_owned(),
            "先刷新状态再读取转发报告".to_owned(),
        ],
        checked_at,
    )
}

/// 只列启动证据、不做现场取证的报告。
///
/// 用于“证据还在、但不能拿来核对”的两类情况：代次不一致，以及退出记录与进程
/// 身份矛盾/无法核对。规则一律标为未取证，避免把旧结论借给当前请求。
fn uninspected_report(
    machine_id: Uuid,
    generation: u64,
    evidence: &ForwardEvidence,
    reason: &str,
    detail: String,
    missing: Vec<String>,
    checked_at: Timestamp,
) -> ForwardReport {
    ForwardReport {
        machine_id,
        generation,
        source: Some(evidence.source.clone()),
        pid: evidence.pid,
        process_start_time: evidence.process_start_time,
        rules: evidence
            .rules
            .iter()
            .map(|rule| ForwardRuleReport {
                host_port: rule.host_port(),
                guest_port: rule.guest_port(),
                listener_present: false,
                owner: ListenerOwner::Unavailable(format!("未核验（{reason}）")),
                qemu_reported: false,
            })
            .collect(),
        facts: vec![evidence.describe()],
        missing,
        state: ForwardReportState::Unconfirmed,
        detail,
        checked_at,
    }
}

/// 运行状态的可读标签；仅用于错误文案。
fn state_label(state: RunState) -> &'static str {
    match state {
        RunState::Starting => "启动中",
        RunState::Running => "运行中",
        RunState::Paused => "已暂停",
        RunState::Exited(_) => "已退出",
        RunState::Unverified => "未确认",
    }
}

/// 执行一条控制命令并返回是否成功。失败原因原样带给调用方，不重试、不推断。
fn apply_control(
    driver: &mut dyn MachineDriver,
    session: &RunSession,
    kind: RunCommandKind,
) -> Result<()> {
    match kind {
        RunCommandKind::Pause => {
            {
                let Some(channel) = driver.console_channel() else {
                    return Err(qmp_unavailable("暂停"));
                };
                channel
                    .execute("stop", None)
                    .map_err(|error| console_error("暂停", error))?;
            }
            if wait_running_state(driver, false, Duration::from_secs(5))? {
                session.set_state(RunState::Paused);
                Ok(())
            } else {
                Err(blocked(
                    ErrorCode::ProcessFailed,
                    "已发送暂停，但引擎仍报告 running；未确认暂停",
                    "刷新状态后再试；不要把未确认当成已暂停",
                ))
            }
        }
        RunCommandKind::Resume => {
            {
                let Some(channel) = driver.console_channel() else {
                    return Err(qmp_unavailable("继续"));
                };
                channel
                    .execute("cont", None)
                    .map_err(|error| console_error("继续", error))?;
            }
            if wait_running_state(driver, true, Duration::from_secs(5))? {
                session.set_state(RunState::Running);
                Ok(())
            } else {
                Err(blocked(
                    ErrorCode::ProcessFailed,
                    "已发送继续，但引擎仍报告未运行；未确认继续",
                    "刷新状态后再试",
                ))
            }
        }
        RunCommandKind::Restart => {
            {
                let Some(channel) = driver.console_channel() else {
                    return Err(qmp_unavailable("重启"));
                };
                channel
                    .execute("system_reset", None)
                    .map_err(|error| console_error("重启", error))?;
            }
            // 复位是异步的；只有引擎重新报告 running 才算来宾已重新运行。
            if wait_running_state(driver, true, Duration::from_secs(10))? {
                session.set_state(RunState::Running);
                Ok(())
            } else {
                Err(blocked(
                    ErrorCode::ProcessFailed,
                    "已发送复位，但引擎没有报告来宾重新运行",
                    "刷新状态；若来宾已退出，按关机处理",
                ))
            }
        }
    }
}

/// 轮询 `query-status` 直到达到期望的 running 值或超时。
fn wait_running_state(
    driver: &mut dyn MachineDriver,
    expected_running: bool,
    timeout: Duration,
) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        match driver.query_status() {
            Ok(status) if status.running == expected_running => return Ok(true),
            Ok(_) => {}
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 停止驱动并回收句柄。顺序：礼貌关机（若来宾仍在运行）→ 等待宽限 → quit →
/// 按句柄等待/终止。`requested` 记录“这是用户请求”，用于区分正常/异常退出。
fn stop_driver(
    driver: &mut dyn MachineDriver,
    session: &RunSession,
    cancel: &InstallCancelToken,
    requested: bool,
    grace: Duration,
) -> RunExit {
    let paused = session.current_state() == RunState::Paused;
    if requested && !paused {
        if let Some(channel) = driver.console_channel() {
            let _ = channel.execute("system_powerdown", None);
        }
        let deadline = Instant::now() + grace;
        loop {
            match driver.try_wait() {
                Ok(Some(exit)) => return classify_exit(exit, requested),
                Ok(None) => {}
                Err(_) => break,
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(EXIT_POLL);
        }
    }
    match driver.request_stop(cancel) {
        Ok(report) => match report.exit {
            Some(exit) => classify_exit(exit, requested),
            None => RunExit {
                code: None,
                success: false,
                terminated: false,
                reason: if requested {
                    RunExitReason::UserStop
                } else {
                    RunExitReason::EngineCrash
                },
                waited_ms: 0,
                // quit 得到回应但没有退出事实：不能证明进程已回收。
                reclaimed: false,
            },
        },
        Err(_) => {
            // quit 失败后仍要按句柄终止；只有 terminate 成功才算回收。
            match driver.terminate() {
                Ok(exit) => classify_exit(exit, requested),
                Err(_) => RunExit {
                    code: None,
                    success: false,
                    terminated: false,
                    reason: RunExitReason::EngineCrash,
                    waited_ms: 0,
                    // terminate 也失败：进程可能仍占用系统盘。
                    reclaimed: false,
                },
            }
        }
    }
}

/// 把退出事实写回运行许可：只有**真正回收**才写 `Exited`。
///
/// 为什么不能无条件写：`request_stop` 没有退出事实、`terminate` 也失败时，进程
/// 可能仍活着并占用系统盘。写成 Exited 会让下一次启动的旧许可检查误以为已结束，
/// 从而开出第二个 QEMU。未确认时保留原 `phase`/pid/启动时间，只更新 note，让
/// 进程身份继续作为拒绝依据。返回是否写入了 `Exited`。
fn persist_exit(
    layout: &RecoveryLayout,
    record: &mut RunSessionRecord,
    exit: &RunExit,
    note: &str,
) -> bool {
    record.updated_at = Timestamp::now();
    if !exit.reclaimed {
        record.note = Some(format!(
            "{note}；停止/终止未确认回收，许可保持未结束（进程可能仍在运行）"
        ));
        let _ = write_session_record(layout, record);
        return false;
    }
    record.phase = RunSessionPhase::Exited;
    record.exit_reason = Some(exit.reason);
    record.exit_success = Some(exit.success);
    record.exit_code = exit.code;
    record.note = Some(note.to_owned());
    let _ = write_session_record(layout, record);
    true
}

/// 把进程退出映射为可区分的退出原因。
///
/// `success` 保留进程自己的退出码语义；是否算“已关机”由 `reason` 判定
/// （`RunExitReason::is_normal_stop`），不把“被我们终止”写成进程成功。
fn classify_exit(exit: ExitInfo, requested: bool) -> RunExit {
    let reason = if requested {
        RunExitReason::UserStop
    } else if exit.success {
        RunExitReason::GuestShutdown
    } else {
        RunExitReason::EngineCrash
    };
    RunExit {
        code: exit.code,
        success: exit.success || reason.is_normal_stop(),
        terminated: exit.terminated,
        reason,
        waited_ms: exit.waited_ms,
        // 来自真实 ExitInfo：进程已经结束。
        reclaimed: true,
    }
}

/// 停止/终止未能确认回收时的稳定错误。
///
/// 为什么不能返回退出事实：进程可能仍占用系统盘；返回 `Ok` 会让上层把它当成
/// 已关机。未确认必须保持于“进程可能存活”，下一次启动/观测才能据此拒绝。
fn stop_unconfirmed() -> Error {
    blocked(
        ErrorCode::ProcessTimeout,
        "已请求停止，但没有拿到进程已回收的可靠证据（quit 与按句柄终止都未确认）",
        "先刷新状态；在系统中确认该 QEMU 是否退出后再对账；不要启动第二台共用系统盘，也不要按 PID 终止",
    )
}

/// QMP 通道缺失时的稳定错误。
fn qmp_unavailable(action: &str) -> Error {
    blocked(
        ErrorCode::ProcessFailed,
        format!("没有可用的 QMP 通道，无法{action}"),
        "刷新状态；必要时停止后重新启动",
    )
}

/// 控制台通道错误映射为稳定诊断，保留“可能已发送”的语义。
fn console_error(action: &str, error: taovm_console::ConsoleError) -> Error {
    blocked(
        ErrorCode::ProcessFailed,
        format!("{action}失败：{error}"),
        "不要自动重放；先重新取帧/刷新状态，确认引擎仍可控制",
    )
}

/// 定位运行许可文件。
fn session_path(layout: &RecoveryLayout) -> PathBuf {
    layout.recovery_dir().join(RUN_SESSION_FILE)
}

/// 读取运行许可。缺失返回 None；损坏/链接/超限返回错误（不修复）。
fn read_session_record(layout: &RecoveryLayout) -> Result<Option<RunSessionRecord>> {
    let path = session_path(layout);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("运行许可不是普通文件：{}", path.display()),
                    "保留现场并检查；不要用链接替换 run-session.json",
                ));
            }
            let record: RunSessionRecord = taovm_restore::fsx::read_json(&path, MAX_SESSION_BYTES)?;
            if record.schema_version != RUN_SESSION_SCHEMA {
                return Err(blocked(
                    ErrorCode::StateCorrupt,
                    format!(
                        "运行许可 schema 为 {}，期望 {RUN_SESSION_SCHEMA}",
                        record.schema_version
                    ),
                    "使用当前版本重新启动；不要手工编辑许可",
                ));
            }
            if record.machine_id != layout.machine_id() {
                return Err(blocked(
                    ErrorCode::StateIdentityMismatch,
                    "运行许可属于另一台虚拟机",
                    "检查是否复制了 recovery 目录；不要跨机器复用许可",
                ));
            }
            Ok(Some(record))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(taovm_restore::Error::io(
            format!("stat {}", path.display()),
            &error,
        )),
    }
}

/// 原子写入运行许可。只写 recovery 内的固定文件名。
fn write_session_record(layout: &RecoveryLayout, record: &RunSessionRecord) -> Result<()> {
    write_session_record_in(layout.recovery_dir(), record)
}

/// 路径版本。调用方必须传 recovery 目录：运行许可只能出现在 P09 自己的
/// `recovery/` 下，不能污染 P04 机器目录或产品树。这里再做一次名字校验，
/// 让错误的调用路径立即失败而不是静默写到别处。
fn write_session_record_in(recovery: &Path, record: &RunSessionRecord) -> Result<()> {
    if recovery.file_name().and_then(|name| name.to_str()) != Some("recovery") {
        return Err(blocked(
            ErrorCode::InvalidPath,
            format!("运行许可只能写在机器 recovery 目录：{}", recovery.display()),
            "修正调用路径；不要向 P04 机器目录写运行状态",
        ));
    }
    let path = recovery.join(RUN_SESSION_FILE);
    taovm_restore::fsx::write_json_atomic(&path, record)
}

/// 单个 pid 的身份分类（不写任何状态）。
///
/// `expected_start` 为 `None`（旧状态/读取失败）时不把“pid 存在”当成当初那个
/// 进程；但 `NotRunning` 仍是可靠退出证据。
enum SessionIdentity {
    Live { pid: u32, identity: ProcessIdentity },
    Gone { detail: String },
    Unknown { detail: String },
}

/// 按持久化许可与系统进程表分类。
///
/// `Exited` 记录也要核对 `pid` + 启动时间：旧客户端、手工编辑或写回竞态都可能
/// 留下一份“已退出但进程仍活着”的许可。只凭 phase 就判 `Gone`，下一次启动会
/// 误信旧许可并开出第二个 QEMU。
fn classify_session(record: &RunSessionRecord, probe: &RunProcessProbe) -> SessionEvidence {
    if record.phase == RunSessionPhase::Exited {
        let recorded = match record.exit_reason {
            Some(reason) => format!("运行许可已记录退出（{}）", reason.as_str()),
            None => "运行许可已记录退出".to_owned(),
        };
        let Some(pid) = record.pid else {
            return SessionEvidence::Gone { detail: recorded };
        };
        return match classify_identity(pid, record.process_start_time, probe) {
            SessionIdentity::Live { identity, .. } => SessionEvidence::Unknown {
                detail: format!(
                    "{recorded}，但记录中的 QEMU 仍被证明存活（pid {pid}，{}）；不能把系统盘当成空闲",
                    identity.describe()
                ),
            },
            SessionIdentity::Gone { detail } => SessionEvidence::Gone {
                detail: format!("{recorded}；{detail}"),
            },
            SessionIdentity::Unknown { detail } => SessionEvidence::Unknown { detail },
        };
    }
    let Some(pid) = record.pid else {
        return SessionEvidence::Unknown {
            detail: "启动许可已写入，但没有记录进程身份（可能在 spawn 与记录之间中断）".to_owned(),
        };
    };
    match classify_identity(pid, record.process_start_time, probe) {
        SessionIdentity::Live { pid, identity } => SessionEvidence::Live { pid, identity },
        SessionIdentity::Gone { detail } => SessionEvidence::Gone { detail },
        SessionIdentity::Unknown { detail } => SessionEvidence::Unknown { detail },
    }
}

/// 分类一个记录在案的 pid：只有启动时间完全一致才算当初的进程。
fn classify_identity(
    pid: u32,
    expected_start: Option<u64>,
    probe: &RunProcessProbe,
) -> SessionIdentity {
    match probe(pid) {
        ProcessProbe::NotRunning => SessionIdentity::Gone {
            detail: format!("pid {pid} 已不在系统进程表中"),
        },
        ProcessProbe::Unavailable { reason } => SessionIdentity::Unknown {
            detail: format!("系统进程表不可用：{reason}"),
        },
        ProcessProbe::Running(identity) => match (expected_start, identity.start_time) {
            (Some(expected), Some(actual)) if expected == actual => {
                SessionIdentity::Live { pid, identity }
            }
            (Some(expected), Some(actual)) => SessionIdentity::Gone {
                detail: format!(
                    "pid {pid} 的启动时间与记录不同（记录 {expected}，当前 {actual}）；当初的进程已不在"
                ),
            },
            _ => SessionIdentity::Unknown {
                detail: format!("pid {pid} 的启动时间缺失或当前无法读取，不能证明它还是当初的进程"),
            },
        },
    }
}

/// 放弃未确认许可前的最后一道检查：系统必须能列出进程，且没有任何进程的映像
/// 等于受信 QEMU。没有命令行归属证据时，任何同映像进程都必须阻断。
///
/// 为什么要扫描映像：许可没有记录 PID 时（spawn 与写入之间中断），唯一的宿主
/// 事实就是“是否还有同一份 QEMU 在跑”。只要有一个候选，就不能把它归给别的
/// 机器——没有命令行归属证据时必须 fail closed。
fn ensure_no_run_process(scan: &RunProcessScan, runtime_dir: &Path) -> Result<()> {
    let qemu = runtime_dir.join(REL_QEMU);
    match scan(&qemu) {
        taovm_stambha::process::ImageProcessScan::Unavailable { reason } => Err(blocked(
            ErrorCode::LaunchNotReconciled,
            format!("系统进程表不可用，无法确认没有残留 QEMU：{reason}"),
            "稍后重新对账；不要在这种情况下放弃许可",
        )),
        taovm_stambha::process::ImageProcessScan::Processes(candidates) => {
            if candidates.is_empty() {
                return Ok(());
            }
            Err(blocked(
                ErrorCode::LaunchNotReconciled,
                format!(
                    "系统中仍有 {} 个使用同一 QEMU 映像的进程；无法证明它们不属于这台机器",
                    candidates.len()
                ),
                "关闭该 QEMU 或稍后重新对账；TaoVM 不会终止不明身份的进程",
            ))
        }
    }
}

/// 控制命令种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunCommandKind {
    Pause,
    Resume,
    Restart,
}

/// 一条待执行控制。
struct PendingControl {
    kind: RunCommandKind,
    reply: Option<SyncSender<Result<()>>>,
}

/// 一次 slirp 转发取证请求。
///
/// 为什么要走监督线程：QMP 通道只有一个，且只在监督线程里以 `&mut` 方式持有。
/// 报告不能自己另开连接，也不能把“计划”当成“监听”。
struct PendingAudit {
    reply: SyncSender<Result<String>>,
}

/// 会话控制队列；`stop_requested` 与队列在同一把锁下，避免“停止后又有暂停”竞态。
struct SessionControl {
    pending: Option<PendingControl>,
    audit: Option<PendingAudit>,
    stop_requested: bool,
}

/// 一次运行会话。字段用锁/原子量暴露给 UI、停止路径与监督线程。
pub struct RunSession {
    machine_id: Uuid,
    generation: u64,
    pid: AtomicU32,
    console: Arc<ConsoleHub>,
    console_session: AtomicU64,
    control: Mutex<SessionControl>,
    state: Mutex<RunState>,
    work: Condvar,
    /// 只与状态锁配对，避免监督循环与停止等待在不同锁上共用条件变量。
    terminal_changed: Condvar,
    started_at: Instant,
    finished: AtomicBool,
    /// 在状态锁保护下发布；停止返回前必须等待观察者调用结束。
    terminal_observer_finished: AtomicBool,
    /// 本次启动写进 argv 的回环转发规则。报告只能引用它，不能拿当前配置反推。
    forwards: Vec<LoopbackForward>,
    /// 礼貌关机宽限；由引擎配置（测试可缩短），不改变停止顺序。
    stop_grace: Duration,
    /// 终态观察者；只在第一次 `finish` 时被调用一次。
    terminal_observer: Option<Arc<dyn RunTerminalObserver>>,
    /// 终态已通知；防止重复 `finish`（停止与退出同时到达）重复废止授权。
    terminal_notified: AtomicBool,
}

impl RunSession {
    /// 新建尚未启动的会话；终态等待与控制队列分用条件变量，ConsoleHub
    /// 钩子只唤醒自身且不访问 QMP，避免新增锁序和第二条控制路径。
    fn prepare(
        machine_id: Uuid,
        generation: u64,
        stop_grace: Duration,
        terminal_observer: Option<Arc<dyn RunTerminalObserver>>,
        forwards: Vec<LoopbackForward>,
    ) -> Arc<Self> {
        let session = Arc::new(Self {
            machine_id,
            generation,
            pid: AtomicU32::new(0),
            console: Arc::new(ConsoleHub::new()),
            console_session: AtomicU64::new(0),
            control: Mutex::new(SessionControl {
                pending: None,
                audit: None,
                stop_requested: false,
            }),
            state: Mutex::new(RunState::Starting),
            work: Condvar::new(),
            terminal_changed: Condvar::new(),
            started_at: Instant::now(),
            finished: AtomicBool::new(false),
            terminal_observer_finished: AtomicBool::new(false),
            forwards,
            stop_grace,
            terminal_observer,
            terminal_notified: AtomicBool::new(false),
        });
        // 用 Weak 绑定 Hub 唤醒：监督线程等待自身控制/退出条件变量，Hub 的
        // 输入/观察/detach/end_session 到达时只发一次通知即唤醒；Weak 避免
        // session↔hub 循环引用，且不会增加第二条访问 QMP 的线程或路径。
        let weak = Arc::downgrade(&session);
        session.console.set_wake_hook(Arc::new(move || {
            if let Some(session) = weak.upgrade() {
                session.wake_supervisor();
            }
        }));
        session
    }

    /// 唤醒监督线程而不执行任何控制/QMP：Hub 回调在自身状态锁外调用，
    /// 这里必须持有 control 锁再 notify，与 wait_for_work 的“检查谓词→
    /// wait_timeout”原子衔接，避免在两者之间丢失 Hub 输入唤醒；只做通知，
    /// 不启动新线程、不改变会话状态。
    fn wake_supervisor(&self) {
        let _control = self
            .control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.work.notify_all();
    }

    /// 本次启动记录的转发规则（空表示没有配置或没有证据）。
    fn forwards(&self) -> &[LoopbackForward] {
        &self.forwards
    }

    /// 记录真实 PID。
    fn set_pid(&self, pid: u32) {
        self.pid.store(pid, Ordering::SeqCst);
    }

    /// 当前 PID；0 表示尚未 spawn。
    fn pid(&self) -> u32 {
        self.pid.load(Ordering::SeqCst)
    }

    /// 控制台会话代次；0 表示控制台未绑定。
    fn console_session(&self) -> u64 {
        self.console_session.load(Ordering::SeqCst)
    }

    /// 绑定控制台会话代次（门面自己的 u64 代次）。
    fn set_console_session(&self, session: Option<u64>) {
        self.console_session
            .store(session.unwrap_or(0), Ordering::SeqCst);
    }

    /// 设置状态并通知等待者。
    fn set_state(&self, next: RunState) {
        *self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = next;
        self.work.notify_all();
    }

    /// 只接受首次终态；先发布 finished，再在状态锁外通知观察者，最后唤醒
    /// 停止等待，防止调用方在授权和通道尚未收尾时继续执行。
    ///
    /// 终态同时是“授权必须结束”的事实，因此这里在锁外通知一次观察者：
    /// - 锁外调用：观察者会去取授权/通道的锁，不能与状态锁嵌套；
    /// - 只通知一次：停止与自行退出可能先后到达同一 `finish`，重复废止会跨代次误伤，
    ///   即使实现是幂等的，也不该在语义上依赖它。
    fn finish(&self, exit: RunState) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if self.finished.load(Ordering::SeqCst) {
            return;
        }
        *state = exit;
        self.finished.store(true, Ordering::SeqCst);
        drop(state);
        // 通过与 wait_for_work 相同的 control 锁通知：避免终态写入落在
        // “谓词检查→wait_timeout”之间时丢失唤醒。
        self.wake_supervisor();
        self.notify_terminated();
        // 同一状态锁串联谓词检查与完成通知，避免等待者错过最后一次唤醒。
        let _state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.terminal_observer_finished
            .store(true, Ordering::SeqCst);
        self.terminal_changed.notify_all();
    }

    /// 通知终态观察者（最多一次）。
    ///
    /// 为什么吸收 panic：监督线程负责写回退出事实；一个观察者缺陷不应该让
    /// 许可停在 `Launching`，那会把下一次启动阻断在一个本可解释的状态上。
    fn notify_terminated(&self) {
        if self.terminal_notified.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(observer) = &self.terminal_observer else {
            return;
        };
        let machine_id = self.machine_id;
        let generation = self.generation;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            observer.session_terminated(machine_id, generation);
        }));
        if result.is_err() {
            // 观察者失败不改变会话真相；下一次启动/观察会按代次重新收敛。
        }
    }

    /// 当前状态快照。
    fn current_state(&self) -> RunState {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// 校验调用方持有的会话代次；旧窗口/旧任务不能控制新会话。
    fn ensure_generation(&self, generation: u64) -> Result<()> {
        if generation == self.generation {
            return Ok(());
        }
        Err(blocked(
            ErrorCode::StageTransitionInvalid,
            format!(
                "请求的是会话代次 {generation}，当前会话代次为 {}",
                self.generation
            ),
            "刷新界面后按当前会话重新操作",
        ))
    }

    /// 请求停止（幂等）。返回后监督线程会在下一次循环执行停止路径。
    fn request_stop(&self) {
        let mut control = self
            .control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        control.stop_requested = true;
        drop(control);
        self.work.notify_all();
    }

    /// 是否已请求停止。
    fn stop_requested(&self) -> bool {
        self.control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .stop_requested
    }

    /// 等待终态及观察者完成，且始终受调用方超时约束；`Unverified` 是没有
    /// 回收事实，不能当成“已停止”，也不能与等待超时混为一谈。
    fn wait_terminal(&self, timeout: Duration) -> TerminalWait {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        loop {
            if self.terminal_observer_finished.load(Ordering::SeqCst) {
                match &*state {
                    RunState::Exited(exit) => return TerminalWait::Exited(exit.clone()),
                    RunState::Unverified => return TerminalWait::Unverified,
                    _ => {}
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return TerminalWait::TimedOut;
            }
            let (next, _) = self
                .terminal_changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poison| poison.into_inner());
            state = next;
        }
    }

    /// 提交一条控制命令并等待监督线程确认。
    fn control(&self, kind: RunCommandKind) -> Result<()> {
        let state = self.current_state();
        if let RunState::Exited(exit) = state {
            return Err(blocked(
                ErrorCode::ProcessFailed,
                format!(
                    "运行会话已退出（{}），不能再执行该控制",
                    exit.reason.as_str()
                ),
                "刷新状态；需要时重新启动",
            ));
        }
        if state == RunState::Unverified {
            return Err(blocked(
                ErrorCode::ProcessFailed,
                "运行会话的停止未确认，不能再执行控制",
                "先刷新状态；在系统中确认该 QEMU 是否退出后再对账",
            ));
        }
        let (reply, receiver) = sync_channel(1);
        {
            let mut control = self
                .control
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if control.pending.is_some() {
                return Err(blocked(
                    ErrorCode::LaunchAlreadyPending,
                    "已有控制命令在等待执行",
                    "等待当前操作完成后再试；不要并发重放",
                ));
            }
            control.pending = Some(PendingControl {
                kind,
                reply: Some(reply),
            });
        }
        self.work.notify_all();
        match receiver.recv_timeout(CONTROL_TIMEOUT) {
            Ok(result) => result,
            Err(_) => Err(blocked(
                ErrorCode::ProcessTimeout,
                "控制命令未在时限内确认；命令可能已发送",
                "不要自动重放；先刷新状态并重新截图",
            )),
        }
    }

    /// 监督线程取走一条待执行命令。
    fn take_request(&self) -> Option<PendingControl> {
        self.control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .pending
            .take()
    }

    /// 提交一次 slirp 转发取证，并等待监督线程把 QEMU 的原始报告带回来。
    ///
    /// 不设“降级为成功”：取不到报告就是 `Err`，调用方必须把转发报告标成未确认。
    fn audit_forwards(&self, timeout: Duration) -> Result<String> {
        let state = self.current_state();
        if !matches!(state, RunState::Running | RunState::Paused) {
            return Err(blocked(
                ErrorCode::LaunchNotReconciled,
                format!(
                    "会话状态为 {}，无法向该 QEMU 取证转发监听",
                    state_label(state)
                ),
                "先刷新状态；只有已确认运行的会话能报告监听",
            ));
        }
        let (reply, receiver) = sync_channel(1);
        {
            let mut control = self
                .control
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if control.audit.is_some() {
                return Err(blocked(
                    ErrorCode::LaunchAlreadyPending,
                    "已有一个转发取证请求在等待执行",
                    "等待当前取证完成后再试",
                ));
            }
            control.audit = Some(PendingAudit { reply });
        }
        self.work.notify_all();
        match receiver.recv_timeout(timeout) {
            Ok(result) => result,
            Err(_) => Err(blocked(
                ErrorCode::ProcessTimeout,
                "转发取证未在时限内返回",
                "稍后重新刷新；不会把超时当成已建立",
            )),
        }
    }

    /// 监督线程取走一次取证请求。
    fn take_audit(&self) -> Option<PendingAudit> {
        self.control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .audit
            .take()
    }

    /// 阻塞等待工作或超时。控制请求/停止/转发取证、ConsoleHub 输入/观察/
    /// detach/session 结束与 Hub 刷新期限都会及时唤醒；仍以调用方 timeout
    /// 封顶（保留进程退出轮询），空闲时只睡一次，不忙轮询。
    fn wait_for_work(&self, timeout: Duration) {
        let control = self
            .control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if self.finished.load(Ordering::SeqCst)
            || control.pending.is_some()
            || control.audit.is_some()
            || control.stop_requested
        {
            return;
        }
        let wait = self.console.wait_timeout_hint(timeout);
        if wait.is_zero() {
            return;
        }
        let _ = self
            .work
            .wait_timeout(control, wait)
            .unwrap_or_else(|poison| poison.into_inner());
    }

    /// 结束控制台会话；幂等。
    fn end_console(&self, reason: &str) {
        self.console.end_session(reason);
    }

    /// 会话已运行的时长；只用于诊断，不参与授权。
    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    /// 本次会话的礼貌关机宽限；停止顺序本身不随它变化。
    fn stop_grace(&self) -> Duration {
        self.stop_grace
    }

    /// 会话是否已结束。
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::SeqCst)
    }
}

/// 稳定短哈希，仅用于证据文本。
fn short_hash(value: &str) -> &str {
    value.get(..12).unwrap_or(value)
}

/// 机器 UUID 的短形式，用作线程名后缀。
fn short_uuid(machine_id: Uuid) -> String {
    machine_id.hyphenated().to_string()[..8].to_owned()
}

/// 只读校验媒体的内容（boot volume 哈希）；不重算已写入的系统盘。
///
/// 为什么不在预检里做：能力探测可能被界面频繁触发，而几十 GB 的 boot volume
/// 重算很慢。真正启动前必须完成内容校验，失败即拒绝，绝不带着未校验的介质启动。
fn verify_installed_media(record: &InstallRecord) -> Result<()> {
    let media = record.media.as_ref().ok_or_else(|| {
        blocked(
            ErrorCode::MediaReceiptMissing,
            "安装记录没有介质回执",
            "重新准备并完成安装",
        )
    })?;
    let cancel = ImageCancelToken::new();
    let mut progress = NoopProgress;
    media.verify_for_phase_with_policy(RUN_PLAN_PHASE, false, &cancel, &mut progress)
}

#[cfg(test)]
mod tests;
