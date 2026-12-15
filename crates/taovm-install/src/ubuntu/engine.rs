// @author kongweiguang
//!
//! Ubuntu x64 运行引擎：启动、单 QMP 控制台、停止与重开对账。
//!
//! 为什么与 P10c 的 `RuntimeEngine` 分开：后者的启动前提是“macOS 安装到达
//! `Ready`、介质回执仍在、boot volume 与系统盘是同一文件对象”，并由 Stambha
//! 生成 boot-plan。Ubuntu 没有这些事实，也不需要它们：它的事实是“受信 QEMU +
//! EDK2 + 已校验 ISO +（安装时）本机新盘”。把两者塞进一个状态机只能靠布尔分支，
//! 最终会让某一系统的证据变成另一系统的默认值。
//!
//! 共用的部分刻意保持单一实现：受信运行时复核（`trust`）、QEMU 进程句柄
//! （`taovm_stambha::process`）、QMP 客户端、单帧控制台（`taovm_console`）。
//!
//! 不伪造的行为：
//! - 只有真正收到 `process.try_wait()` 的退出事实才写 `Exited`；未确认回收时
//!   保留 `Running` 许可并报告 `Unverified`，下一次启动仍会被 PID 挡住。
//! - 安装是否成功不由产品判断：引擎只记录“安装器运行过/已退出”，界面把
//!   “从系统盘继续启动”留给用户手动确认。
//! - 重开客户端后没有控制句柄时，只能观察；不会按 PID 终止任何进程。

use crate::cancel::InstallCancelToken;
use crate::error::{Result, blocked, map_stambha};
use crate::ubuntu::plan::{
    CONSOLE_DEVICE_ID, UBUNTU_CONSOLE_PHASE, UbuntuBootPlan, UbuntuPlanInputs, build_boot_plan,
};
use crate::ubuntu::session::{
    UbuntuRunPhase, UbuntuRunRecord, UbuntuSnapshot, now_ms, read_session_record,
    write_abandoned_record, write_session_record,
};
use crate::ubuntu::tools_media::verify_selected_tools_media;
use crate::ubuntu::verify::{
    UbuntuDiskSpec, UbuntuRuntime, create_system_disk, ensure_independent_vars,
    inspect_system_disk, runtime_rel_under, verify_iso_medium, verify_media_identity,
    verify_tools_media_identity, verify_ubuntu_runtime,
};
use crate::ubuntu::{
    UbuntuDiskInfo, UbuntuMode, UbuntuStartReport, UbuntuStartRequest, UbuntuToolsMediaSelection,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use taovm_console::{
    Channel as ConsoleChannel, ConsoleError, ConsoleHub, ConsoleOptions, QmpFail as ConsoleQmpFail,
    ScreendumpDevice, ScreendumpLimits,
};
use taovm_restore::ErrorCode;
use taovm_restore::fsx;
use taovm_stambha::process::{EngineProcess, EngineSpec, ProcessIdentity, ProcessProbe};
use taovm_stambha::qmp::{DEFAULT_MAX_LINE_BYTES, QmpClient, QmpOptions};
use uuid::Uuid;

/// 监督循环空闲等待上限：既避免忙轮询与空闲增载，也保留进程退出的有界
/// 轮询；停止/控制请求与 ConsoleHub 输入/刷新/关窗到达时会提前唤醒。
pub const UBUNTU_IDLE_WAIT: Duration = Duration::from_millis(100);
/// 启动等待上限：spawn + QMP 握手 + 控制台绑定。
const START_TIMEOUT: Duration = Duration::from_secs(90);
/// 暂停/继续的确认等待上限（QMP 单命令 5 s，留排队余量）。
const CONTROL_TIMEOUT: Duration = Duration::from_secs(20);
/// 停止总上限：礼貌关机宽限 + quit 宽限 + 句柄终止。
const STOP_TIMEOUT: Duration = Duration::from_secs(150);
/// 默认礼貌关机宽限。Ubuntu 安装器可能正在写盘，先给它机会正常结束。
const DEFAULT_STOP_GRACE: Duration = Duration::from_secs(45);

/// Ubuntu 会话进入终态时的观察者。
///
/// 为什么需要它：来宾自然关机或崩溃没有用户点击，授权必须由监督线程直接
/// 废止；同时领域 `RunSession` 也要结算。回调在状态锁外恰好一次执行，观察
/// 者不得等待界面或同步等待同一会话的停止结果、不能 panic 传播。
pub trait UbuntuTerminalObserver: Send + Sync {
    /// 会话首次进入终态时在状态锁外回调；实现不得阻塞或等待界面。
    fn session_terminated(&self, machine_id: Uuid, session: u64, state: &crate::runtime::RunState);
}

/// 启动失败。`may_have_started` 决定上层能否把状态回退成“已关机”。
#[derive(Debug, Clone)]
pub struct UbuntuStartFailure {
    pub error: taovm_restore::Error,
    /// true 表示可能仍有 QEMU 子进程，或无法确认它已回收；上层必须按“未知”处理。
    /// 进程已确认回收且 `guest_started=false`（`-S` 后从未写 cont）时为 false，
    /// 因为此时没有仍可写盘的来宾。
    pub may_have_started: bool,
}

/// 控制台句柄：门面 + 会话代次。界面按代次绑定帧与输入。
#[derive(Clone)]
pub struct UbuntuConsole {
    pub session: u64,
    pub hub: Arc<ConsoleHub>,
}

/// 运行时来源。生产实现走 P08 的受信副本复核；隔离测试注入合成运行时，
/// 以便用真实子进程与真实 QMP 行协议验证监督逻辑（不加载固件/磁盘）。
pub trait UbuntuRuntimeSource: Send + Sync {
    /// 复核并返回 QEMU/EDK2 现场证据。
    fn resolve(
        &self,
        data_root: &Path,
        pin: &crate::ubuntu::UbuntuRuntimePin,
    ) -> Result<UbuntuRuntime>;
}

/// 生产实现：每次启动都重新走批准条目与执行前闸门。
pub struct VerifiedRuntimeSource;

impl UbuntuRuntimeSource for VerifiedRuntimeSource {
    fn resolve(
        &self,
        data_root: &Path,
        pin: &crate::ubuntu::UbuntuRuntimePin,
    ) -> Result<UbuntuRuntime> {
        verify_ubuntu_runtime(data_root, pin)
    }
}

/// 控制命令种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UbuntuCommandKind {
    Pause,
    Resume,
}

/// 一条待执行控制。`id` 用于超时路径原子撤销尚未被监督线程取走的请求，
/// 并区分“排队未发送”与“已发送但结果未知”。
struct PendingControl {
    id: u64,
    kind: UbuntuCommandKind,
    reply: Option<std::sync::mpsc::SyncSender<Result<()>>>,
}

/// 一条控制请求完成后的结算方式。
///
/// 为什么要区分“未执行”与“结果不确定”：QMP 明确拒绝/未发出可以证明状态未变；
/// 已发出但超时或查询失败则不能假装成功或失败，必须保留“状态待核实”直到下一次
/// 已确认结果或终态覆盖。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlResolution {
    Confirmed,
    NotApplied,
    Uncertain,
}

/// 会话控制队列；`stop_requested`、待执行请求与当前执行中的请求都在同一把锁下，
/// 保证停止优先和超时撤销都是原子判断；该锁从不嵌套状态锁，避免新增锁序。
struct SessionControl {
    pending: Option<PendingControl>,
    in_flight: Option<u64>,
    next_request_id: u64,
    stop_requested: bool,
    /// 已发送但未取得可证明反馈的控制请求；存在时 `observe()` 明确报告状态待核实。
    unverified: Option<u64>,
}

/// `Exited` 与 `Unverified` 都是不可再改写的会话终态；判断只在状态锁内/状态快照上做。
fn state_is_terminal(state: &crate::runtime::RunState) -> bool {
    matches!(
        state,
        crate::runtime::RunState::Exited(_) | crate::runtime::RunState::Unverified
    )
}

/// 已结束会话拒绝暂停/继续的明确原因：正常退出与未确认退出分开，不能用
/// “正在停止”误导调用方。
fn control_terminal_error(state: &crate::runtime::RunState) -> taovm_restore::Error {
    if matches!(state, crate::runtime::RunState::Unverified) {
        blocked(
            ErrorCode::LaunchNotReconciled,
            "会话已结束且退出状态未确认，不能暂停或继续",
            "先刷新状态并确认没有残留进程，再重新启动这台机器",
        )
    } else {
        blocked(
            ErrorCode::StageTransitionInvalid,
            "会话已结束，不能暂停或继续",
            "重新启动后在运行中的会话上操作",
        )
    }
}

/// 停止期间的拒绝：`canceled` 区分“新提交被拒”与“已排队请求被停止取消未执行”。
fn control_stopping_error(canceled: bool) -> taovm_restore::Error {
    if canceled {
        blocked(
            ErrorCode::MachineBusy,
            "会话正在停止，排队的控制命令已取消未执行",
            "等待关机完成后重新启动",
        )
    } else {
        blocked(
            ErrorCode::MachineBusy,
            "会话正在停止，控制命令未提交",
            "等待关机完成后重新启动",
        )
    }
}

/// 控制请求仍在队列中等待时超时：已原子撤销，明确未发送给引擎，后续不会迟到执行。
fn control_queued_timeout_error() -> taovm_restore::Error {
    blocked(
        ErrorCode::ProcessTimeout,
        "控制命令排队超时，未发送给引擎并已取消",
        "引擎未执行该命令；等待当前操作结束后再试",
    )
}

/// 控制命令已被取走/发送但等待确认超时：不能宣称未执行，明确标记状态待核实。
fn control_sent_timeout_error() -> taovm_restore::Error {
    blocked(
        ErrorCode::ProcessTimeout,
        "控制命令已发送但未在等待上限内确认，状态待核实",
        "不要重复发送同一命令；刷新状态观察引擎实际结果",
    )
}

/// 一次 Ubuntu 运行会话。字段用锁/原子量暴露给界面、停止路径与监督线程。
pub struct UbuntuSession {
    machine_id: Uuid,
    session: u64,
    mode: UbuntuMode,
    pid: AtomicU32,
    console: Arc<ConsoleHub>,
    console_session: AtomicU64,
    control: Mutex<SessionControl>,
    state: Mutex<crate::runtime::RunState>,
    work: Condvar,
    /// 只与状态锁配对，避免监督循环的控制锁与停止等待共用条件变量。
    terminal_changed: Condvar,
    finished: AtomicBool,
    /// 在状态锁保护下发布，停止等待必须同时看到终态和观察者调用完成。
    terminal_observer_finished: AtomicBool,
    stop_grace: Duration,
    terminal_observer: Option<Arc<dyn UbuntuTerminalObserver>>,
}

impl UbuntuSession {
    /// 新建尚未启动的会话；pid 与状态由监督线程填写，终态等待使用独立
    /// 条件变量以免跨锁复用；ConsoleHub 钩子只唤醒自身，不访问 QMP。
    fn prepare(
        machine_id: Uuid,
        session: u64,
        mode: UbuntuMode,
        stop_grace: Duration,
        terminal_observer: Option<Arc<dyn UbuntuTerminalObserver>>,
    ) -> Arc<Self> {
        let session_state = Arc::new(Self {
            machine_id,
            session,
            mode,
            pid: AtomicU32::new(0),
            console: Arc::new(ConsoleHub::new()),
            console_session: AtomicU64::new(0),
            control: Mutex::new(SessionControl {
                pending: None,
                in_flight: None,
                next_request_id: 1,
                stop_requested: false,
                unverified: None,
            }),
            state: Mutex::new(crate::runtime::RunState::Starting),
            work: Condvar::new(),
            terminal_changed: Condvar::new(),
            finished: AtomicBool::new(false),
            terminal_observer_finished: AtomicBool::new(false),
            stop_grace,
            terminal_observer,
        });
        // 只绑定唤醒回调：ConsoleHub 输入/观察/detach/结束在释放自身状态锁后
        // 通知本会话的条件变量，让唯一监督线程及时调用 serve；Weak 防止循环
        // 引用，回调不访问 QMP/进程，不改变 Ubuntu 启动与 NAT 计划。
        let weak = Arc::downgrade(&session_state);
        session_state.console.set_wake_hook(Arc::new(move || {
            if let Some(session) = weak.upgrade() {
                session.wake_supervisor();
            }
        }));
        session_state
    }

    /// 唤醒监督线程；Hub 回调可能在自身锁外调用，这里持有 control 锁再
    /// notify，与 wait_for_work 的谓词检查到 wait_timeout 原子衔接，避免丢失
    /// 输入/刷新唤醒；只做通知，不执行 QMP、文件操作或并行访问。
    fn wake_supervisor(&self) {
        let _control = self
            .control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.work.notify_all();
    }

    /// 本次会话的模式；界面据此显示“试用”或“安装”。
    pub fn mode(&self) -> UbuntuMode {
        self.mode
    }

    /// 引擎分配的会话编号；控制命令按它收敛。
    pub fn session(&self) -> u64 {
        self.session
    }

    /// 当前状态快照（克隆）。
    pub fn state(&self) -> crate::runtime::RunState {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// 是否已结束（监督线程已写出终态）。
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::SeqCst)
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

    /// 绑定控制台会话代次。
    fn set_console_session(&self, session: Option<u64>) {
        self.console_session
            .store(session.unwrap_or(0), Ordering::SeqCst);
    }

    /// 设置非终态并通知等待者；已进入 `Exited`/`Unverified` 后拒绝覆盖，
    /// 这样控制命令或迟到的监督写回都不能把已结束会话改回活动态。
    fn set_state(&self, next: crate::runtime::RunState) -> bool {
        let changed = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if state_is_terminal(&state) || state_is_terminal(&next) {
                false
            } else {
                *state = next;
                true
            }
        };
        if changed {
            self.work.notify_all();
        }
        changed
    }

    /// 读取当前终态快照；只在状态锁内判断，不与其他锁嵌套。
    fn terminal_state(&self) -> Option<crate::runtime::RunState> {
        let state = self.state();
        state_is_terminal(&state).then_some(state)
    }

    /// 把已经由 QMP 确认的控制结果写回内存会话状态，必须在回复控制调用方之前执行。
    ///
    /// 为什么不能只依赖 QMP 回复：`pause`/`resume` 调用方随后立刻通过 `observe()`
    /// 构造界面与资源监控看到的会话视图；若内存状态不跟着切换，`observe()` 会一直
    /// 返回 `Running`，导致“暂停成功但界面/指标仍显示运行中”。只在确认成功（Ok）
    /// 且会话尚未进入终态时切换；被拒绝、失败或已结束的会话都保持原状态，不能用
    /// 乐观写入覆盖终态或伪造成功。
    fn record_confirmed_control(&self, kind: UbuntuCommandKind, outcome: &Result<()>) -> bool {
        if outcome.is_err() {
            return false;
        }
        self.set_state(match kind {
            UbuntuCommandKind::Pause => crate::runtime::RunState::Paused,
            UbuntuCommandKind::Resume => crate::runtime::RunState::Running,
        })
    }

    /// 只接受第一个终态，并先发布 finished 供观察者回收活动许可；观察者在
    /// 状态锁外完成后才唤醒停止等待，避免停止返回时授权仍未结算。重复/迟到的
    /// 终态被忽略，观察者 panic 也不能让等待者永久阻塞。
    fn finish(&self, terminal: crate::runtime::RunState) -> bool {
        debug_assert!(
            state_is_terminal(&terminal),
            "finish only accepts terminal states"
        );
        let changed = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if state_is_terminal(&state) || !state_is_terminal(&terminal) {
                false
            } else {
                *state = terminal.clone();
                self.finished.store(true, Ordering::SeqCst);
                true
            }
        };
        if changed {
            // 与 wait_for_work 共用 control 锁通知，终态落在谓词检查与
            // wait_timeout 之间时也不会丢失唤醒。
            self.wake_supervisor();
            self.reject_pending_after_finish(&terminal);
            if let Some(observer) = &self.terminal_observer {
                // 观察者负责废止运行授权并关闭该代次通道；吸收 panic，确保
                // 退出事实与许可写回不因观察者缺陷停在半途。
                let machine_id = self.machine_id;
                let session = self.session;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    observer.session_terminated(machine_id, session, &terminal);
                }));
                let _ = result;
            }
            // 与 wait_terminal 使用同一状态锁发布完成并通知，避免等待者在
            // 检查与休眠之间错过通知。finished 仍先于回调，供管理器回收机锁。
            let _state = self
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            self.terminal_observer_finished
                .store(true, Ordering::SeqCst);
            self.terminal_changed.notify_all();
        }
        changed
    }

    /// 终态成立后清掉已排队但未取走的控制并立即回复终态错误；当前执行中的
    /// 请求属于监督线程自身，不在此锁内等待，避免引入新的锁序或阻塞。
    fn reject_pending_after_finish(&self, terminal: &crate::runtime::RunState) {
        {
            let mut control = self
                .control
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            control.unverified = None;
            if let Some(request) = control.pending.take()
                && let Some(reply) = request.reply
            {
                // 队列容量为 1 且没有其它发送者：在锁内回复不会阻塞，也消除
                // “已清队列但错误尚未入通道”与超时分支之间的判断窗口。
                let _ = reply.send(Err(control_terminal_error(terminal)));
            }
        }
        self.work.notify_all();
    }

    /// 校验调用方持有的会话编号；旧窗口不能控制新会话。
    fn ensure_session(&self, session: u64) -> Result<()> {
        if session == self.session {
            return Ok(());
        }
        Err(blocked(
            ErrorCode::StageTransitionInvalid,
            format!("请求的是会话 {session}，当前会话为 {}", self.session),
            "刷新界面后按当前会话重新操作",
        ))
    }

    /// 请求停止（幂等）。停止优先：在同一控制锁下置位并取走排队请求，原子地
    /// 取消尚未发送的控制并立即回复错误，防止停止后仍向 QMP 发送暂停/继续。
    fn request_stop(&self) {
        {
            let mut control = self
                .control
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            control.stop_requested = true;
            if let Some(request) = control.pending.take()
                && let Some(reply) = request.reply
            {
                // 锁内回复保证超时分支要么先撤销队列项、要么看到取消错误，
                // 不会把“停止已取消未发送”误判成“已发送待核实”。
                let _ = reply.send(Err(control_stopping_error(true)));
            }
        }
        self.work.notify_all();
    }

    /// 是否已请求停止。
    fn stop_requested(&self) -> bool {
        self.control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .stop_requested
    }

    /// 等待终态及观察者完成，避免停止返回时通知仍在执行；`Unverified`
    /// 不是超时，也不是已停止。观察者未完成时仍受调用方的等待上限约束。
    fn wait_terminal(&self, timeout: Duration) -> TerminalWait {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        loop {
            if self.terminal_observer_finished.load(Ordering::SeqCst) {
                match &*state {
                    crate::runtime::RunState::Exited(exit) => {
                        return TerminalWait::Exited(exit.clone());
                    }
                    crate::runtime::RunState::Unverified => return TerminalWait::Unverified,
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

    /// 提交一条控制命令并等待监督线程确认；生产等待上限固定为 `CONTROL_TIMEOUT`。
    fn control(&self, kind: UbuntuCommandKind) -> Result<()> {
        self.control_with_timeout(kind, CONTROL_TIMEOUT)
    }

    /// 提交控制并等待指定上限。超时后按请求标识原子判断：仍留在队列则撤销
    /// 并明确未发送；已被监督线程取走则标记“已发送、状态待核实”，不能悄悄
    /// 让迟到结果覆盖未确认语义，也不能隐瞒随后真正确认的引擎状态。
    fn control_with_timeout(&self, kind: UbuntuCommandKind, timeout: Duration) -> Result<()> {
        if self.is_finished() {
            return Err(control_terminal_error(&self.state()));
        }
        let (sender, receiver) = sync_channel(1);
        let id = {
            let mut control = self
                .control
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if control.stop_requested {
                return Err(control_stopping_error(false));
            }
            if control.pending.is_some() {
                return Err(blocked(
                    ErrorCode::MachineBusy,
                    "已有控制命令在等待确认",
                    "等待上一条命令完成后再试",
                ));
            }
            let id = control.next_request_id;
            control.next_request_id = control.next_request_id.saturating_add(1);
            control.pending = Some(PendingControl {
                id,
                kind,
                reply: Some(sender),
            });
            id
        };
        self.work.notify_all();
        // 入队后复核终态：若监督线程已结束但清队列发生在入队前，这里撤销自己的
        // 待处理项并报终态错误，避免空等到超时。
        if let Some(terminal) = self.terminal_state() {
            let canceled = {
                let mut control = self
                    .control
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                if control
                    .pending
                    .as_ref()
                    .is_some_and(|request| request.id == id)
                {
                    control.pending = None;
                    true
                } else {
                    false
                }
            };
            if canceled {
                return Err(control_terminal_error(&terminal));
            }
        }
        match receiver.recv_timeout(timeout) {
            Ok(result) => result,
            Err(RecvTimeoutError::Disconnected) => {
                let mut control = self
                    .control
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                if control.in_flight == Some(id) {
                    control.unverified = Some(id);
                }
                Err(blocked(
                    ErrorCode::ProcessFailed,
                    "控制命令通道已关闭，结果未确认",
                    "刷新状态；不要重复发送同一命令",
                ))
            }
            Err(RecvTimeoutError::Timeout) => {
                let queued_canceled = {
                    let mut control = self
                        .control
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    if control
                        .pending
                        .as_ref()
                        .is_some_and(|request| request.id == id)
                    {
                        control.pending = None;
                        Some(true)
                    } else if control.in_flight == Some(id) {
                        control.unverified = Some(id);
                        Some(false)
                    } else {
                        None
                    }
                };
                match queued_canceled {
                    Some(true) => Err(control_queued_timeout_error()),
                    Some(false) => Err(control_sent_timeout_error()),
                    None => match receiver.try_recv() {
                        Ok(result) => result,
                        Err(_) => Err(control_sent_timeout_error()),
                    },
                }
            }
        }
    }

    /// 取出待执行控制并登记为当前执行中；停止请求优先，停止标志置位后不再
    /// 取走任何排队控制（排队项已由 `request_stop` 原子清除并回复错误）。
    fn take_request(&self) -> Option<PendingControl> {
        let mut control = self
            .control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if control.stop_requested {
            return None;
        }
        let request = control.pending.take()?;
        control.in_flight = Some(request.id);
        Some(request)
    }

    /// 监督线程完成一次取走的控制后结算：清除执行中登记，并按结果决定是否
    /// 保留/清除“状态待核实”标记；本函数只碰控制锁，不嵌套状态锁。
    fn complete_request(&self, id: u64, resolution: ControlResolution) {
        let mut control = self
            .control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if control.in_flight == Some(id) {
            control.in_flight = None;
        }
        match resolution {
            ControlResolution::Confirmed => {
                control.unverified = None;
            }
            ControlResolution::NotApplied => {
                if control.unverified == Some(id) {
                    control.unverified = None;
                }
            }
            ControlResolution::Uncertain => {
                control.unverified = Some(id);
            }
        }
    }

    /// 是否有已发送但结果未确认的控制；只读控制锁，供 `observe()` 明确报告
    /// “状态待核实”，避免把最后已知状态伪装成已确认事实。
    fn control_unverified(&self) -> bool {
        self.control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .unverified
            .is_some()
    }

    /// 等待下一次唤醒，不做忙轮询。控制/停止、ConsoleHub 输入/观察/detach/
    /// 会话结束与 Hub 刷新期限都会提前唤醒；以 timeout 封顶保留进程退出
    /// 有界轮询，空闲时只阻塞一次，不增加后台唤醒频率。
    fn wait_for_work(&self, timeout: Duration) {
        let control = self
            .control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if self.finished.load(Ordering::SeqCst)
            || control.pending.is_some()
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
}

/// `stop` 等待的终态；超时与“未确认回收”必须分开。
enum TerminalWait {
    Exited(crate::runtime::RunExit),
    Unverified,
    TimedOut,
}

/// 同映像进程扫描函数的类型别名（隔离测试可注入确定结果）。
type ProcessScanFn = dyn Fn(&Path) -> taovm_stambha::process::ImageProcessScan + Send + Sync;

/// Ubuntu 运行引擎。按机器保存活动会话；没有会话时只读持久化许可。
pub struct UbuntuEngine {
    data_root: PathBuf,
    sessions: Mutex<BTreeMap<Uuid, Arc<UbuntuSession>>>,
    /// 引擎分配的会话编号；从 1 开始单调递增，只在控制命令里作为硬边界。
    next_session: AtomicU64,
    stop_grace: Duration,
    runtime_source: Arc<dyn UbuntuRuntimeSource>,
    /// 同映像进程扫描；隔离测试可注入确定结果。
    ///
    /// 为什么需要注入点：真实的 `processes_with_image` 会看到并行测试自己 spawn 的
    /// QMP 夹具，使“无进程时允许放弃”的回归变成随机结果。生产路径仍用真实扫描。
    process_scan: Option<Arc<ProcessScanFn>>,
    /// 终态回调；生产装配在启动前安装，只由监督线程触发。
    terminal_observer: Mutex<Option<Arc<dyn UbuntuTerminalObserver>>>,
}

impl UbuntuEngine {
    /// 绑定数据根。不创建目录、不启动进程、不读用户数据。
    pub fn new(data_root: PathBuf) -> Self {
        Self {
            data_root,
            sessions: Mutex::new(BTreeMap::new()),
            next_session: AtomicU64::new(1),
            stop_grace: DEFAULT_STOP_GRACE,
            runtime_source: Arc::new(VerifiedRuntimeSource),
            process_scan: None,
            terminal_observer: Mutex::new(None),
        }
    }

    /// 安装终态观察者（生产接线为授权废止、来宾通道清理与领域结算）。
    pub fn set_terminal_observer(&self, observer: Arc<dyn UbuntuTerminalObserver>) {
        *self
            .terminal_observer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(observer);
    }

    /// 读取当前终态观察者；只在准备新会话时调用。
    fn current_terminal_observer(&self) -> Option<Arc<dyn UbuntuTerminalObserver>> {
        self.terminal_observer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// 隔离测试注入：替换运行时来源与停止宽限。
    #[cfg(test)]
    pub(crate) fn with_test_runtime(
        mut self,
        source: Arc<dyn UbuntuRuntimeSource>,
        stop_grace: Duration,
    ) -> Self {
        self.runtime_source = source;
        self.stop_grace = stop_grace;
        self
    }

    /// 隔离测试注入同映像扫描结果；生产构造不会设置该项。
    #[cfg(test)]
    pub(crate) fn with_process_scan(
        mut self,
        scan: impl Fn(&Path) -> taovm_stambha::process::ImageProcessScan + Send + Sync + 'static,
    ) -> Self {
        self.process_scan = Some(Arc::new(scan));
        self
    }

    /// 同映像进程扫描；测试注入优先，否则走真实进程表。
    fn scan_processes(&self, engine_path: &Path) -> taovm_stambha::process::ImageProcessScan {
        match &self.process_scan {
            Some(scan) => scan(engine_path),
            None => taovm_stambha::process::processes_with_image(engine_path),
        }
    }

    /// 机器目录（`<data-root>/machines/<uuid>`）。目录必须是真实目录。
    fn machine_dir(&self, machine_id: Uuid) -> Result<PathBuf> {
        let machines = self.data_root.join("machines");
        let dir = machines.join(machine_id.hyphenated().to_string());
        let metadata = std::fs::symlink_metadata(&dir).map_err(|error| {
            blocked(
                ErrorCode::StateMissing,
                format!("机器目录不可读：{}（{error}）", dir.display()),
                "先在工作台创建这台虚拟机；不要手工搬移机器目录",
            )
        })?;
        if fsx::is_link_like(&metadata) || !metadata.is_dir() {
            return Err(blocked(
                ErrorCode::PathConflict,
                format!("机器目录不是真实目录：{}", dir.display()),
                "检查数据根；不要把机器目录指向其它位置",
            ));
        }
        Ok(dir)
    }

    /// 活动会话（未结束）。结束后仍留在表里供控制台/停止读取，重新启动时替换。
    fn active_session(&self, machine_id: Uuid) -> Option<Arc<UbuntuSession>> {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        sessions
            .get(&machine_id)
            .filter(|session| !session.is_finished())
            .cloned()
    }

    /// 是否存在活动会话（未结束）。
    pub fn has_active_session(&self, machine_id: Uuid) -> bool {
        self.active_session(machine_id).is_some()
    }

    /// 控制台句柄；没有活动控制台时返回 None（不建第二路 QMP）。
    pub fn console(&self, machine_id: Uuid) -> Option<UbuntuConsole> {
        let session = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&machine_id)
            .cloned()?;
        let session_id = session.console_session();
        if session_id == 0 {
            return None;
        }
        Some(UbuntuConsole {
            session: session_id,
            hub: Arc::clone(&session.console),
        })
    }

    /// 只读快照：持久化许可 + 系统盘。不创建进程，也不消费一次运行。
    pub fn snapshot(&self, machine_id: Uuid) -> Result<UbuntuSnapshot> {
        let dir = self.machine_dir(machine_id)?;
        let record = read_session_record(&dir)?;
        let disk = inspect_system_disk(&dir)?;
        Ok(UbuntuSnapshot {
            machine_id: machine_id.to_string(),
            record,
            disk,
        })
    }

    /// 启动一次会话。失败时返回 `may_have_started`，让上层区分“明确未执行”
    /// 与“可能已有进程”。
    pub fn start(
        &self,
        request: UbuntuStartRequest,
        cancel: &InstallCancelToken,
    ) -> std::result::Result<UbuntuStartReport, UbuntuStartFailure> {
        self.start_with_generation(request, None, cancel)
    }

    /// 以调用方预留的运行代次启动。
    ///
    /// 为什么需要显式代次：Ubuntu Continue 接入领域 `RunSession` 与
    /// `RunSessionAuthority` 后，引擎会话编号必须与领域代次完全一致，否则
    /// 配对持久化密钥的同代比较会拒绝真实连接。`None` 保留旧的自增编号
    /// 行为供试用/安装与隔离测试使用。
    pub fn start_with_generation(
        &self,
        request: UbuntuStartRequest,
        explicit_generation: Option<u64>,
        cancel: &InstallCancelToken,
    ) -> std::result::Result<UbuntuStartReport, UbuntuStartFailure> {
        if explicit_generation == Some(0) {
            return Err(UbuntuStartFailure {
                error: blocked(
                    ErrorCode::InvalidInput,
                    "运行代次必须大于 0",
                    "由领域层预留会话代次后再调用引擎",
                ),
                may_have_started: false,
            });
        }
        let machine_id = request.machine_id;
        let dir = match self.machine_dir(machine_id) {
            Ok(dir) => dir,
            Err(error) => {
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        };
        if !request.whpx_ready {
            return Err(UbuntuStartFailure {
                error: blocked(
                    ErrorCode::WhpxUnavailable,
                    "宿主 WHPX 未通过启动前确认",
                    "在运行环境设置中重新检测硬件虚拟化；TaoVM 不会用纯软件模拟冒充",
                ),
                may_have_started: false,
            });
        }
        if self.active_session(machine_id).is_some() {
            return Err(UbuntuStartFailure {
                error: blocked(
                    ErrorCode::LaunchAlreadyPending,
                    "这台机器已有正在运行的会话",
                    "先停止当前会话并等待确认退出",
                ),
                may_have_started: true,
            });
        }
        // 上一次许可可能对应仍在运行的进程；在这一步拒绝，绝不并发开第二个 QEMU。
        if let Err(error) = ensure_record_idle(&dir) {
            return Err(UbuntuStartFailure {
                error,
                may_have_started: true,
            });
        }
        if cancel.is_cancelled() {
            return Err(UbuntuStartFailure {
                error: blocked(
                    ErrorCode::Cancelled,
                    "启动请求已取消，未执行任何操作",
                    "重新发起启动",
                ),
                may_have_started: false,
            });
        }

        // 介质：安装与试用都必须重新比对大小与 SHA-256。
        let iso_receipt = if request.mode.uses_medium() {
            match verify_iso_medium(&request.iso, &cancel.images()) {
                Ok(receipt) => Some(receipt),
                Err(error) => {
                    return Err(UbuntuStartFailure {
                        error,
                        may_have_started: false,
                    });
                }
            }
        } else {
            None
        };
        // Tools 只读介质只在 Continue+Tools 且用户显式选择时出现；每次启动前都在
        // 写许可/建盘之前重新完整校验当前字节并与选择记录逐项绑定，变化/缺失/
        // 取消都阻断启动。普通断网 Continue、试用与安装绝不解引用任何选择记录。
        let tools_selection: Option<UbuntuToolsMediaSelection> = match (
            request.mode,
            request.tools_host_port,
            request.tools_iso.as_ref(),
        ) {
            (UbuntuMode::Continue, Some(_), Some(selection)) => {
                match verify_selected_tools_media(&dir, selection, cancel) {
                    Ok(verified) => Some(verified),
                    Err(error) => {
                        return Err(UbuntuStartFailure {
                            error,
                            may_have_started: false,
                        });
                    }
                }
            }
            (_, _, Some(_)) => {
                return Err(UbuntuStartFailure {
                    error: blocked(
                        ErrorCode::InvalidInput,
                        "只有 Continue 且启用受限 Tools 通道才允许挂载 Tools 只读介质",
                        "普通断网 Continue、试用与安装不挂载 Tools；请先启用受限通道并显式选择介质",
                    ),
                    may_have_started: false,
                });
            }
            (_, _, None) => None,
        };

        // 运行时：批准条目 + 执行前闸门 + 机器锁一致性。纯读，不写文件。
        let runtime = match self
            .runtime_source
            .resolve(&self.data_root, &request.runtime)
        {
            Ok(runtime) => runtime,
            Err(error) => {
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        };

        // 运行时相对路径必须先算好：许可只存相对路径，且同映像进程扫描要用它
        // 重新拼出 QEMU 程序。数据根可能带 Windows verbatim 前缀，而复核返回的
        // runtime.root 已规范化；用同根组件比较，不能直接字符串前缀比较。
        let runtime_rel = match runtime_rel_under(&self.data_root, &runtime.root) {
            Ok(relative) => relative,
            Err(error) => {
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        };

        // 计划与 vars 摘要都是纯读：写意图之前不需要创建任何数据文件。
        let disk_path = dir.join(crate::ubuntu::verify::SYSTEM_DISK_REL);
        let vars_path = dir.join(crate::ubuntu::UEFI_VARS_REL);
        let plan = match build_boot_plan(&UbuntuPlanInputs {
            mode: request.mode,
            cpus: request.cpus,
            memory_mib: request.memory_mib,
            engine: runtime.engine.clone(),
            code: runtime.code.clone(),
            vars: vars_path.clone(),
            share: runtime.share.clone(),
            iso: request.mode.uses_medium().then(|| request.iso.path.clone()),
            disk: (request.mode.uses_system_disk()).then(|| disk_path.clone()),
            tools_host_port: request.tools_host_port,
            tools_iso: tools_selection
                .as_ref()
                .map(|selection| PathBuf::from(&selection.path)),
        }) {
            Ok(plan) => plan,
            Err(error) => {
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        };
        let planned_vars_sha256 = match vars_digest_for_intent(&runtime, &dir) {
            Ok(digest) => digest,
            Err(error) => {
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        };

        // ---- 写盘临界区开始 ----
        // 先持有跨进程机锁（与 P04 的 FileOperationLock 同一 fs2 机制），再读许可、
        // 写意图、建盘。没有这一步，两个进程可以同时通过“没有许可”的检查并各自
        // 建盘/启动；也不能用 UI 的 pending 充当互斥。
        let _machine_lock = match UbuntuMachineLock::acquire(&dir) {
            Ok(lock) => lock,
            Err(error) => {
                // 只有“锁被另一个进程持有”（MachineBusy）才按“可能已有进程”处理；
                // 目录/锁文件本身的问题没有产生任何进程，是明确未执行。
                let may_have_started = error.code() == ErrorCode::MachineBusy;
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started,
                });
            }
        };
        // 锁内重新读取许可：不能信任锁外看到的状态。
        if let Err(error) = ensure_record_idle(&dir) {
            return Err(UbuntuStartFailure {
                error,
                may_have_started: true,
            });
        }
        let previous = match read_session_record(&dir) {
            Ok(previous) => previous,
            Err(error) => {
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        };

        // 盘计划在写意图之前纯读完成：不可用的盘（来历不明、空盘继续启动、
        // 容量不符）必须在任何写入之前拒绝，不能先写一条会污染归属的许可。
        let (disk_prior, disk_plan) =
            match plan_disk(request.mode, &dir, request.disk_gib, previous.as_ref()) {
                Ok(plan) => plan,
                Err(error) => {
                    return Err(UbuntuStartFailure {
                        error,
                        may_have_started: false,
                    });
                }
            };

        let permit_id = Uuid::new_v4().to_string();
        let mut record = UbuntuRunRecord::launch(
            permit_id,
            machine_id.to_string(),
            request.mode,
            crate::ubuntu::UbuntuLaunchEvidence {
                args_sha256: plan.args_sha256().to_owned(),
                engine_sha256: runtime.engine_sha256.clone(),
                iso_sha256: iso_receipt.as_ref().map(|receipt| receipt.sha256.clone()),
                tools_iso_sha256: tools_selection
                    .as_ref()
                    .map(|selection| selection.iso_sha256.clone()),
                tools_iso_manifest_sha256: tools_selection
                    .as_ref()
                    .map(|selection| selection.manifest_sha256.clone()),
                tools_iso_version: tools_selection
                    .as_ref()
                    .map(|selection| selection.version.clone()),
                vars_sha256: planned_vars_sha256,
                runtime_manifest_sha256: runtime.manifest_sha256.clone(),
                runtime_rel,
                disk_rel: request
                    .mode
                    .uses_system_disk()
                    .then(|| crate::ubuntu::verify::SYSTEM_DISK_REL.to_owned()),
                disk_gib: match request.mode {
                    // 只有安装会（重新）声明一块新盘；从系统盘启动不重新声明。
                    UbuntuMode::Install => Some(request.disk_gib),
                    _ => None,
                },
            },
        );
        // 归属只从许可传承：本次尝试不能把已用过的盘重新描述成“空盘”。
        record.disk_prior = disk_prior;
        // 意图必须先落盘：之后创建的盘才能用“许可 + 未写 spawn 意图”证明归属。
        // 这一步失败时不得创建任何数据文件。
        if let Err(error) = write_session_record(&dir, &record) {
            return Err(UbuntuStartFailure {
                error,
                may_have_started: false,
            });
        }

        // 按计划（新建 / 原样沿用）落实磁盘；沿用不打开写入。
        let disk = match apply_disk_plan(&dir, disk_plan) {
            Ok(disk) => disk,
            Err(error) => {
                let error = finish_unstarted(&dir, &mut record, error);
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        };
        let (vars_actual, vars_sha256) = match ensure_independent_vars(&runtime, &dir) {
            Ok(value) => value,
            Err(error) => {
                let error = finish_unstarted(&dir, &mut record, error);
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        };
        debug_assert_eq!(vars_actual, vars_path);
        if vars_sha256 != record.vars_sha256 {
            // 副本在意图之后被初始化或内容已存在：写回实际摘要，保证许可可复核。
            record.vars_sha256 = vars_sha256;
            record.updated_at_ms = now_ms();
            if let Err(error) = write_session_record(&dir, &record) {
                let error = finish_unstarted(&dir, &mut record, error);
                return Err(UbuntuStartFailure {
                    error,
                    may_have_started: false,
                });
            }
        }

        // 参数白名单比较的是字符串；这里再按真实文件身份确认“ISO ≠ 系统盘”，
        // 且系统盘位于本机 disks/。链接或不同路径写法无法绕过。
        let iso_path = request.mode.uses_medium().then(|| request.iso.path.clone());
        let tools_iso_path = tools_selection
            .as_ref()
            .map(|selection| PathBuf::from(&selection.path));
        let disk_path = disk
            .as_ref()
            .map(|_| dir.join(crate::ubuntu::verify::SYSTEM_DISK_REL));
        if let Err(error) = verify_media_identity(&dir, iso_path.as_deref(), disk_path.as_deref()) {
            let error = finish_unstarted(&dir, &mut record, error);
            return Err(UbuntuStartFailure {
                error,
                may_have_started: false,
            });
        }
        if let Err(error) =
            verify_tools_media_identity(&dir, tools_iso_path.as_deref(), disk_path.as_deref())
        {
            let error = finish_unstarted(&dir, &mut record, error);
            return Err(UbuntuStartFailure {
                error,
                may_have_started: false,
            });
        }

        // 写“即将 spawn”意图。从这里开始，即使进程崩溃，盘也不能再被判为未使用。
        record.spawn_intent = true;
        record.updated_at_ms = now_ms();
        if let Err(error) = write_session_record(&dir, &record) {
            // 该写入失败时盘尚未交付给任何进程；恢复为“可复用”的失败记录。
            record.spawn_intent = false;
            let error = finish_unstarted(&dir, &mut record, error);
            return Err(UbuntuStartFailure {
                error,
                may_have_started: false,
            });
        }

        let session_id = match explicit_generation {
            Some(generation) => {
                // 避免后续自动分配撞上已显式使用的代次。
                self.next_session
                    .fetch_max(generation.saturating_add(1), Ordering::SeqCst);
                generation
            }
            None => self.next_session.fetch_add(1, Ordering::SeqCst),
        };
        let session = UbuntuSession::prepare(
            machine_id,
            session_id,
            request.mode,
            self.stop_grace,
            self.current_terminal_observer(),
        );
        {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            sessions.insert(machine_id, Arc::clone(&session));
        }
        let cancel = cancel.clone();
        let (sender, receiver) = sync_channel(1);
        let mut recovery = record.clone();
        let supervisor = SupervisorInput {
            session: Arc::clone(&session),
            machine_dir: dir.clone(),
            record,
            plan,
            runtime,
            iso: iso_path.clone(),
            tools_iso: tools_iso_path.clone(),
            disk: disk_path.clone(),
            canceller: cancel,
            tools_host_port: request.tools_host_port,
        };
        let spawned = std::thread::Builder::new()
            .name(format!("taovm-ubuntu-{}", &machine_id.to_string()[..8]))
            .spawn(move || supervise(supervisor, sender));
        if let Err(error) = spawned {
            // 监督线程没建起来：没有进程，也没有执行过 spawn。移除刚插入的
            // 未完成会话句柄，避免活动会话表永远把它当成仍在启动；把意图恢复为
            // “可复用”，否则这块盘会永远停在“可能已使用”。
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if sessions
                .get(&machine_id)
                .is_some_and(|active| active.session() == session.session())
            {
                sessions.remove(&machine_id);
            }
            drop(sessions);
            recovery.spawn_intent = false;
            let error = finish_unstarted(
                &dir,
                &mut recovery,
                blocked(
                    ErrorCode::ProcessFailed,
                    format!("创建 Ubuntu 监督线程失败：{error}"),
                    "重启客户端后重试；不要并发启动同一台机器",
                ),
            );
            return Err(UbuntuStartFailure {
                error,
                may_have_started: false,
            });
        }

        match receiver.recv_timeout(START_TIMEOUT) {
            Ok(Ok(report)) => Ok(report),
            Ok(Err(failure)) => Err(failure),
            Err(_) => {
                // 调用方超时：请求停止并保留会话，让下一次观测结算。
                session.request_stop();
                Err(UbuntuStartFailure {
                    error: blocked(
                        ErrorCode::ProcessTimeout,
                        "等待启动确认超时",
                        "刷新状态；引擎会在监督线程里继续处理停止请求",
                    ),
                    may_have_started: true,
                })
            }
        }
    }

    /// 停止会话并等待回收事实与终态观察者；已结束的会话也不能绕过回调。
    pub fn stop(&self, machine_id: Uuid, session_id: u64) -> Result<crate::runtime::RunExit> {
        let session = self.session(machine_id)?;
        session.ensure_session(session_id)?;
        let already_finished = session.is_finished();
        if !already_finished {
            session.request_stop();
        }
        match session.wait_terminal(STOP_TIMEOUT) {
            TerminalWait::Exited(exit) => Ok(exit),
            TerminalWait::Unverified if already_finished => Err(blocked(
                ErrorCode::LaunchNotReconciled,
                "会话已结束但没有可引用的退出事实",
                "先刷新状态；必要时使用“放弃未确认运行”",
            )),
            TerminalWait::Unverified => Err(blocked(
                ErrorCode::ProcessFailed,
                "停止已请求，但未取得进程退出事实",
                "在任务管理器确认该 QEMU 已退出后刷新；TaoVM 不会按 PID 终止",
            )),
            TerminalWait::TimedOut => Err(blocked(
                ErrorCode::ProcessTimeout,
                "停止等待超时，进程可能仍在运行",
                "刷新状态先对账；不要重复启动同一台机器",
            )),
        }
    }

    /// 暂停：同一 QMP 发 `stop`，必须由引擎确认。
    pub fn pause(&self, machine_id: Uuid, session_id: u64) -> Result<()> {
        let session = self.session(machine_id)?;
        session.ensure_session(session_id)?;
        session.control(UbuntuCommandKind::Pause)
    }

    /// 继续：同一 QMP 发 `cont`。
    pub fn resume(&self, machine_id: Uuid, session_id: u64) -> Result<()> {
        let session = self.session(machine_id)?;
        session.ensure_session(session_id)?;
        session.control(UbuntuCommandKind::Resume)
    }

    /// 会话句柄；没有会话时给出明确原因（不是“已停止”）。
    fn session(&self, machine_id: Uuid) -> Result<Arc<UbuntuSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&machine_id)
            .cloned()
            .ok_or_else(|| {
                blocked(
                    ErrorCode::LaunchNotReconciled,
                    "本进程没有这台机器的控制句柄",
                    "启动后才有控制句柄；重开客户端只能观察，无法停止或暂停",
                )
            })
    }

    /// 观测当前事实。
    ///
    /// 返回 `None` 表示这台机器从未启动过（没有许可），与“已退出”严格区分。
    /// 没有内存会话时只按持久化许可 + 进程身份对账；能证明进程已不在时写回
    /// `Exited(EngineCrash)`，证明不了时报告 `Unverified` 且不改写许可。
    pub fn observe(&self, machine_id: Uuid) -> Result<Option<crate::runtime::RunObservation>> {
        let dir = self.machine_dir(machine_id)?;
        if let Some(session) = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&machine_id)
            .cloned()
        {
            let state = session.state();
            let pid = match session.pid() {
                0 => None,
                pid => Some(pid),
            };
            return Ok(Some(crate::runtime::RunObservation {
                machine_id,
                generation: session.session,
                detail: console_detail(&session),
                state,
                pid,
            }));
        }
        let Some(mut record) = read_session_record(&dir)? else {
            return Ok(None);
        };
        let state = reconcile_record(&dir, &mut record)?;
        let unverified = matches!(state, crate::runtime::RunState::Unverified);
        let detail = if unverified {
            "无法证明记录的进程已退出；先在任务管理器确认，再刷新".to_owned()
        } else {
            match record.phase {
                UbuntuRunPhase::Running => "重开后没有控制句柄；只能观察".to_owned(),
                UbuntuRunPhase::Launching => "上次启动许可未确认；可能仍有进程".to_owned(),
                UbuntuRunPhase::Exited => "上一次运行已结束".to_owned(),
            }
        };
        Ok(Some(crate::runtime::RunObservation {
            machine_id,
            generation: 0,
            state,
            pid: record.pid,
            detail: Some(detail),
        }))
    }

    /// 只读的放弃预判：决定界面是否应该提供“标记结束”入口。
    ///
    /// 界面不再凭 `needs_reconciliation` 就展示按钮；否则会出现“按钮必失败”的
    /// 环路（审阅 A）。判定与 [`Self::abandon_unconfirmed`] 使用同一函数。
    pub fn abandon_precheck(&self, machine_id: Uuid) -> Result<AbandonPrecheck> {
        let dir = self.machine_dir(machine_id)?;
        let Some(record) = read_session_record(&dir)? else {
            return Ok(AbandonPrecheck::NotNeeded);
        };
        self.abandon_decision(machine_id, &dir, &record)
    }

    /// 放弃的单一判定。只可读：不写许可、不终止进程。
    fn abandon_decision(
        &self,
        machine_id: Uuid,
        dir: &Path,
        record: &UbuntuRunRecord,
    ) -> Result<AbandonPrecheck> {
        if let Some(active) = self.active_session(machine_id)
            && !active.is_finished()
        {
            return Ok(AbandonPrecheck::Blocked {
                reason: "会话仍在执行；先等待停止完成".to_owned(),
            });
        }
        if record.phase == UbuntuRunPhase::Exited {
            let Some(pid) = record.pid else {
                return Ok(AbandonPrecheck::NotNeeded);
            };
            return Ok(
                match assess_lease(
                    Some(pid),
                    record.process_start_time,
                    taovm_stambha::process::probe_process(pid),
                ) {
                    LeaseVerdict::Gone => AbandonPrecheck::NotNeeded,
                    LeaseVerdict::Alive => AbandonPrecheck::Blocked {
                        reason: "运行许可已标记退出，但记录的进程仍被证明存活；先在任务管理器结束该 QEMU"
                            .to_owned(),
                    },
                    LeaseVerdict::Unknown => AbandonPrecheck::Blocked {
                        reason: "运行许可已标记退出，但该 PID 仍存在且无法证明是当初的 QEMU；先结束该进程，刷新会自动结算"
                            .to_owned(),
                    },
                },
            );
        }
        match record.pid {
            Some(pid) => Ok(
                match assess_lease(
                    Some(pid),
                    record.process_start_time,
                    taovm_stambha::process::probe_process(pid),
                ) {
                    LeaseVerdict::Alive => AbandonPrecheck::Blocked {
                        reason: "记录的进程仍被证明存活；先在任务管理器结束该 QEMU".to_owned(),
                    },
                    LeaseVerdict::Unknown => AbandonPrecheck::Blocked {
                        reason: "运行许可没有可比的进程启动时间，无法证明该 PID 就是当初的 QEMU；先在任务管理器结束该进程"
                            .to_owned(),
                    },
                    LeaseVerdict::Gone => AbandonPrecheck::Allowed,
                },
            ),
            None => self.scan_for_abandon(dir, record),
        }
    }

    /// 无 PID 记录的放弃可行性：只能靠同映像扫描证明“本机没有残留”。
    fn scan_for_abandon(&self, _dir: &Path, record: &UbuntuRunRecord) -> Result<AbandonPrecheck> {
        let engine = self
            .data_root
            .join("runtimes")
            .join(fsx::safe_relative_path(
                &record.runtime_rel,
                "运行时相对路径",
            )?)
            .join("qemu")
            .join("bin")
            .join("qemu-system-x86_64.exe");
        Ok(match self.scan_processes(&engine) {
            taovm_stambha::process::ImageProcessScan::Processes(candidates) => {
                if candidates.is_empty() {
                    AbandonPrecheck::Allowed
                } else {
                    AbandonPrecheck::Blocked {
                        reason: format!(
                            "上次启动没有记录进程身份，且本机仍有 {} 个使用同一 QEMU 的进程；无法证明它们不属于这台机器",
                            candidates.len()
                        ),
                    }
                }
            }
            taovm_stambha::process::ImageProcessScan::Unavailable { reason } => {
                AbandonPrecheck::Blocked {
                    reason: format!("进程表不可读：{reason}；无法确认没有残留进程"),
                }
            }
        })
    }

    /// 用户确认进程已不在后，写回一条可区分的放弃记录。
    ///
    /// 使用与预判相同的判定：`Allowed` 才写入，`NotNeeded`/`Blocked` 都带准确
    /// 原因返回；它不终止进程、不删除磁盘。全程持有跨进程机锁，避免与启动交错。
    pub fn abandon_unconfirmed(
        &self,
        machine_id: Uuid,
        session: u64,
        confirmed: bool,
    ) -> Result<UbuntuSnapshot> {
        if !confirmed {
            return Err(blocked(
                ErrorCode::MediaAuthorizationRequired,
                "放弃未确认运行需要用户显式确认",
                "先确认任务管理器里没有该 QEMU，再勾选确认",
            ));
        }
        let dir = self.machine_dir(machine_id)?;
        let _machine_lock = UbuntuMachineLock::acquire(&dir)?;
        if let Some(active) = self.active_session(machine_id) {
            if !active.is_finished() {
                return Err(blocked(
                    ErrorCode::MachineBusy,
                    "会话仍在执行，不能放弃",
                    "先等待停止完成；放弃入口只处理已无法证明的运行",
                ));
            }
            if session != 0 && active.session != session {
                return Err(blocked(
                    ErrorCode::StageTransitionInvalid,
                    "会话编号不匹配",
                    "刷新界面后按当前会话操作",
                ));
            }
        }
        let Some(mut record) = read_session_record(&dir)? else {
            return Err(blocked(
                ErrorCode::StateMissing,
                "没有可放弃的运行许可",
                "先刷新状态；没有许可时说明从未启动过",
            ));
        };
        match self.abandon_decision(machine_id, &dir, &record)? {
            AbandonPrecheck::Allowed => {}
            AbandonPrecheck::NotNeeded => {
                return Err(blocked(
                    ErrorCode::StageTransitionInvalid,
                    "上一次运行已结算为退出（或本就无法归属），不需要放弃",
                    "刷新状态即可；若显示的仍是待确认，请按提示处理进程后再刷新",
                ));
            }
            AbandonPrecheck::Blocked { reason } => {
                return Err(blocked(
                    ErrorCode::LaunchNotReconciled,
                    reason,
                    "按提示处理后再刷新；TaoVM 不会终止进程，也不会删除磁盘",
                ));
            }
        }
        write_abandoned_record(&dir, &mut record)?;
        self.snapshot(machine_id)
    }
}

/// 放弃入口的预判结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbandonPrecheck {
    /// 可以写入显式放弃。
    Allowed,
    /// 已经结算过，不需要放弃。
    NotNeeded,
    /// 无法可靠归属或仍有存活进程：拒绝并说明原因。
    Blocked { reason: String },
}

/// 监督线程输入；启动成功前不共享给其它路径。
struct SupervisorInput {
    session: Arc<UbuntuSession>,
    machine_dir: PathBuf,
    record: UbuntuRunRecord,
    plan: UbuntuBootPlan,
    runtime: UbuntuRuntime,
    /// 仅用于失败诊断脱敏；不参与启动参数生成。
    iso: Option<PathBuf>,
    tools_iso: Option<PathBuf>,
    disk: Option<PathBuf>,
    canceller: InstallCancelToken,
    tools_host_port: Option<u16>,
}

/// 监督线程：spawn → 写 Running 许可 → QMP 握手 → 控制台 → 主循环。
fn supervise(
    input: SupervisorInput,
    ready: std::sync::mpsc::SyncSender<std::result::Result<UbuntuStartReport, UbuntuStartFailure>>,
) {
    let SupervisorInput {
        session,
        machine_dir,
        mut record,
        plan,
        runtime,
        iso,
        tools_iso,
        disk,
        canceller,
        tools_host_port,
    } = input;
    let work_dir = machine_dir.join("ubuntu");
    // 记录 spawn 前的日志长度：失败时只读本次进程新增的 stderr，避免把旧运行的
    // 错误当成这次的引擎原因。
    let log_offset = std::fs::metadata(work_dir.join("engine.stderr.log"))
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let spec = match EngineSpec::new(
        runtime.engine.clone(),
        plan.args().to_vec(),
        work_dir.clone(),
    ) {
        Ok(spec) => spec,
        Err(error) => {
            let error = map_stambha("准备 QEMU 启动描述", error);
            // 还没有进程：许可仍可证明盘未被交付，允许无损重试。
            record.spawn_intent = false;
            fail_launch(&session, &machine_dir, &mut record, error.clone());
            let _ = ready.send(Err(UbuntuStartFailure {
                error,
                may_have_started: false,
            }));
            return;
        }
    };
    let spec = taovm_stambha::process::isolated_env(&runtime.engine, &work_dir)
        .into_iter()
        .fold(spec, |spec, (key, value)| spec.with_env(key, value));
    let mut process = match EngineProcess::spawn(spec) {
        Ok(process) => process,
        Err(error) => {
            let error = map_stambha("启动 QEMU", error);
            // spawn 返回错误意味着没有子进程；盘仍可证明未被交付。
            record.spawn_intent = false;
            fail_launch(&session, &machine_dir, &mut record, error.clone());
            let _ = ready.send(Err(UbuntuStartFailure {
                error,
                may_have_started: false,
            }));
            return;
        }
    };
    let pid = process.pid();
    session.set_pid(pid);
    record.phase = UbuntuRunPhase::Running;
    record.pid = Some(pid);
    // 刚 spawn 的子进程可能还读不到启动时间；重试后仍为 None 时，对账会把它
    // 当作“无法证明身份”而保守拒绝（见 assess_lease），不会误判为已退出。
    record.process_start_time = capture_start_time(pid);
    if record.process_start_time.is_none() {
        record.note = Some(
            "未能读取进程启动时间；重开对账会保守拒绝第二次启动，直到该 PID 确认不在".to_owned(),
        );
    } else {
        record.note = None;
    }
    record.updated_at_ms = now_ms();
    if let Err(error) = write_session_record(&machine_dir, &record) {
        // 记录失败时不能继续：重开对账看不到这个进程。按句柄停止并报未知。
        let exit = terminate_process(&mut process, &canceller);
        record.phase = UbuntuRunPhase::Exited;
        record.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
        record.exit_success = Some(false);
        record.exit_code = exit.code;
        record.note = Some("启动许可写入失败".to_owned());
        record.updated_at_ms = now_ms();
        let _ = write_session_record(&machine_dir, &record);
        session.finish(crate::runtime::RunState::Exited(exit));
        let _ = ready.send(Err(UbuntuStartFailure {
            error,
            may_have_started: true,
        }));
        return;
    }

    let (Some(stdout), Some(stdin)) = (process.take_stdout(), process.take_stdin()) else {
        // 没有 stdio 就没有 QMP，也无法给界面任何控制；按句柄终止并写回失败。
        let exit = terminate_process(&mut process, &canceller);
        let error = blocked(
            ErrorCode::ProcessFailed,
            "QEMU stdio 管道不可用",
            "无法建立 QMP；检查子进程创建后重试",
        );
        record.phase = UbuntuRunPhase::Exited;
        record.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
        record.exit_success = Some(false);
        record.exit_code = exit.code;
        record.note = Some(error.to_string());
        record.updated_at_ms = now_ms();
        let _ = write_session_record(&machine_dir, &record);
        session.finish(crate::runtime::RunState::Exited(exit));
        let _ = ready.send(Err(UbuntuStartFailure {
            error: blocked(
                ErrorCode::ProcessFailed,
                "QEMU stdio 管道不可用",
                "无法建立 QMP；检查子进程创建后重试",
            ),
            may_have_started: true,
        }));
        return;
    };
    let mut channel = UbuntuQmpChannel::new(QmpClient::start(
        stdout,
        stdin,
        QmpOptions {
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            handshake_timeout: Duration::from_secs(20),
            command_timeout: Duration::from_secs(5),
            cancel: Some(canceller.qemu()),
        },
    ));
    if let Err(error) = channel.qmp().handshake() {
        let error = map_stambha("QMP 握手", error);
        let exit = terminate_process(&mut process, &canceller);
        let detail = if exit.reclaimed {
            engine_failure_detail(
                &mut process,
                &machine_dir,
                &runtime,
                iso.as_deref(),
                tools_iso.as_deref(),
                disk.as_deref(),
                log_offset,
            )
        } else {
            // 进程尚未确认回收时不能 join stderr 线程（可能无限等待）。
            None
        };
        // QEMU 以 `-S` 启动；握手失败发生在写 cont 意图之前，来宾不可能执行。
        // 只有进程确实回收后才能把 `may_have_started` 降为 false。
        let may_have_started = !exit.reclaimed;
        let error = blocked(
            error.code(),
            match &detail {
                Some(detail) => format!("QMP 握手失败：{detail}"),
                None => format!("QMP 握手失败：{error}"),
            },
            "检查运行引擎与启动参数；系统盘不会被清空或覆盖，可安全重试安装",
        );
        record.failure_detail = detail;
        record.note = Some("QMP 握手失败".to_owned());
        if exit.reclaimed {
            record.phase = UbuntuRunPhase::Exited;
            record.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
            record.exit_success = Some(false);
            record.exit_code = exit.code;
            // 句柄已确认回收且 cont 从未写入：历史 PID 不再需要保留，避免
            // “PID 读不到启动时间”把可安全重试的暂停失败误判成身份未知。
            record.pid = None;
            record.process_start_time = None;
            record.updated_at_ms = now_ms();
            let _ = write_session_record(&machine_dir, &record);
            session.finish(crate::runtime::RunState::Exited(exit));
        } else {
            // 无法确认回收时不能写 Exited，否则下一次启动会以为盘已静止。
            record.phase = UbuntuRunPhase::Running;
            let _ = write_session_record(&machine_dir, &record);
            session.finish(crate::runtime::RunState::Unverified);
        }
        let _ = ready.send(Err(UbuntuStartFailure {
            error,
            may_have_started,
        }));
        return;
    }

    // 先写 `cont` 意图再发送命令：若写盘后进程崩溃，重开只能看到
    // `guest_started=Some(true)`，必须按“来宾可能已写盘”保守处理。
    record.guest_started = Some(true);
    record.updated_at_ms = now_ms();
    if let Err(error) = write_session_record(&machine_dir, &record) {
        // 记录未落盘且 cont 尚未发送；来宾仍未运行，恢复为可安全重试的状态。
        record.guest_started = Some(false);
        let exit = terminate_process(&mut process, &canceller);
        let reclaimed = exit.reclaimed;
        let detail = if reclaimed {
            engine_failure_detail(
                &mut process,
                &machine_dir,
                &runtime,
                iso.as_deref(),
                tools_iso.as_deref(),
                disk.as_deref(),
                log_offset,
            )
        } else {
            None
        };
        let error = blocked(
            ErrorCode::ProcessFailed,
            format!("写来宾启动意图失败：{error}"),
            "检查机器目录权限；来宾尚未运行，系统盘未被清空或覆盖",
        );
        record.failure_detail = detail;
        record.note = Some("写来宾启动意图失败".to_owned());
        if reclaimed {
            record.phase = UbuntuRunPhase::Exited;
            record.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
            record.exit_success = Some(false);
            record.exit_code = exit.code;
            // cont 未发送且句柄已回收：历史 PID 不再需要保留。
            record.pid = None;
            record.process_start_time = None;
            record.updated_at_ms = now_ms();
            let _ = write_session_record(&machine_dir, &record);
            session.finish(crate::runtime::RunState::Exited(exit));
        } else {
            record.phase = UbuntuRunPhase::Running;
            let _ = write_session_record(&machine_dir, &record);
            session.finish(crate::runtime::RunState::Unverified);
        }
        let _ = ready.send(Err(UbuntuStartFailure {
            error,
            may_have_started: !reclaimed,
        }));
        return;
    }
    let resume_attempt = apply_control(&mut channel, UbuntuCommandKind::Resume);
    if let Err(error) = resume_attempt.result {
        let exit = terminate_process(&mut process, &canceller);
        let reclaimed = exit.reclaimed;
        let detail = if reclaimed {
            engine_failure_detail(
                &mut process,
                &machine_dir,
                &runtime,
                iso.as_deref(),
                tools_iso.as_deref(),
                disk.as_deref(),
                log_offset,
            )
        } else {
            None
        };
        let error = blocked(
            error.code(),
            match &detail {
                Some(detail) => format!("启动来宾失败：{detail}"),
                None => format!("启动来宾失败：{error}"),
            },
            "来宾可能已经开始执行；系统盘不会被清空或覆盖，请新建虚拟机重装",
        );
        record.failure_detail = detail;
        record.note = Some("启动来宾失败".to_owned());
        if reclaimed {
            record.phase = UbuntuRunPhase::Exited;
            record.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
            record.exit_success = Some(false);
            record.exit_code = exit.code;
            // 句柄已确认回收；清掉历史 PID，避免 PID 被系统复用后
            // `assess_lease` 误判 Unknown 而永久阻断。`guest_started=true`
            // 已保留“来宾可能写过盘”的事实，归属仍是 Used。
            record.pid = None;
            record.process_start_time = None;
            record.updated_at_ms = now_ms();
            let _ = write_session_record(&machine_dir, &record);
            session.finish(crate::runtime::RunState::Exited(exit));
        } else {
            record.phase = UbuntuRunPhase::Running;
            let _ = write_session_record(&machine_dir, &record);
            session.finish(crate::runtime::RunState::Unverified);
        }
        let _ = ready.send(Err(UbuntuStartFailure {
            error,
            may_have_started: true,
        }));
        return;
    }

    // 控制台绑定失败不停止虚拟机：界面显示原因并允许重试同一通道。
    let console_session = match attach_console(&machine_dir, &mut channel, &session.console) {
        Ok(session_id) => session_id,
        Err(error) => {
            session
                .console
                .record_error("console_attach_failed", error.to_string());
            0
        }
    };
    session.set_console_session(Some(console_session));
    session.set_state(crate::runtime::RunState::Running);
    let report = UbuntuStartReport {
        machine_id: session.machine_id,
        session: session.session,
        mode: session.mode,
        pid,
        args_sha256: plan.args_sha256().to_owned(),
        engine_sha256: runtime.engine_sha256.clone(),
        iso_sha256: record.iso_sha256.clone().unwrap_or_default(),
        tools_iso_sha256: record.tools_iso_sha256.clone(),
        tools_iso_manifest_sha256: record.tools_iso_manifest_sha256.clone(),
        tools_iso_version: record.tools_iso_version.clone(),
        vars_sha256: record.vars_sha256.clone(),
        console_session,
        tools_host_port,
        disk: record.disk_rel.as_ref().map(|rel| UbuntuDiskInfo {
            rel_path: rel.clone(),
            size_bytes: inspect_system_disk(&machine_dir)
                .ok()
                .flatten()
                .map(|disk| disk.size_bytes)
                .unwrap_or(0),
        }),
    };
    if ready.send(Ok(report)).is_err() {
        // 调用方已放弃等待（超时）：继续按同一路径停止，避免留下无主进程。
        session.request_stop();
    }

    // 主循环：控制台取帧/输入、停止优先、串行控制、进程退出。
    loop {
        session.console.serve(&mut channel, Instant::now());
        // 停止优先：先检查停止请求，排队中的控制在同一控制锁内已被取消，
        // 避免停止标志置位后仍发送 stop/cont 或拖延回收。
        if session.stop_requested() {
            let exit = stop_process(&mut process, &mut channel, &canceller, session.stop_grace);
            let reclaimed = exit.reclaimed;
            record.phase = UbuntuRunPhase::Exited;
            record.exit_reason = Some(exit.reason);
            record.exit_success = Some(exit.success);
            record.exit_code = exit.code;
            record.note = Some(if reclaimed {
                "用户请求停止".to_owned()
            } else {
                "停止未确认回收；许可保留原进程身份".to_owned()
            });
            record.updated_at_ms = now_ms();
            if reclaimed {
                let _ = write_session_record(&machine_dir, &record);
                session.finish(crate::runtime::RunState::Exited(exit));
                session.console.end_session("已停止");
            } else {
                // 不写 Exited：记录留下的 PID 仍会阻断下一次启动。
                record.phase = UbuntuRunPhase::Running;
                let _ = write_session_record(&machine_dir, &record);
                session.finish(crate::runtime::RunState::Unverified);
                session.console.end_session("停止未确认回收");
            }
            break;
        }
        if let Some(request) = session.take_request() {
            // 取走后、发送前再次让停止优先：若停止请求刚好插入，撤销尚未发送的
            // 控制并立即回复错误，不向 QMP 产生暂停/继续副作用。
            if session.stop_requested() {
                session.complete_request(request.id, ControlResolution::NotApplied);
                if let Some(reply) = request.reply {
                    let _ = reply.send(Err(control_stopping_error(true)));
                }
                continue;
            }
            let attempt = apply_control(&mut channel, request.kind);
            let succeeded = attempt.result.is_ok();
            // 先落内存状态再回复：控制调用返回后紧接的 `observe()` 必须已经看到
            // Paused/Running，否则 manager 状态、界面与资源监控仍会显示旧状态。
            // 终态保护在状态锁内，迟到/重复的确认不能覆盖已结束会话。
            let _ = session.record_confirmed_control(request.kind, &attempt.result);
            let resolution = if succeeded {
                ControlResolution::Confirmed
            } else if attempt.uncertain {
                ControlResolution::Uncertain
            } else {
                ControlResolution::NotApplied
            };
            session.complete_request(request.id, resolution);
            let terminal = state_is_terminal(&session.state());
            if let Some(reply) = request.reply {
                let _ = reply.send(attempt.result);
            }
            if terminal {
                break;
            }
        }
        match process.try_wait() {
            Ok(Some(exit_info)) => {
                let exit = classify_exit(exit_info, session.stop_requested());
                record.phase = UbuntuRunPhase::Exited;
                record.exit_reason = Some(exit.reason);
                record.exit_success = Some(exit.success);
                record.exit_code = exit.code;
                record.note = Some("进程自行退出".to_owned());
                record.updated_at_ms = now_ms();
                let _ = write_session_record(&machine_dir, &record);
                let success = exit.success;
                session.finish(crate::runtime::RunState::Exited(exit));
                session.console.end_session(if success {
                    "来宾已关机"
                } else {
                    "引擎进程异常退出"
                });
                break;
            }
            Ok(None) => {}
            Err(error) => {
                let exit = terminate_process(&mut process, &canceller);
                let reclaimed = exit.reclaimed;
                record.phase = UbuntuRunPhase::Exited;
                record.exit_reason = Some(exit.reason);
                record.exit_success = Some(exit.success);
                record.exit_code = exit.code;
                record.note = Some(format!("等待进程退出失败：{error}"));
                record.updated_at_ms = now_ms();
                if reclaimed {
                    let _ = write_session_record(&machine_dir, &record);
                    session.finish(crate::runtime::RunState::Exited(exit));
                    session.console.end_session("无法读取进程退出状态");
                } else {
                    record.phase = UbuntuRunPhase::Running;
                    let _ = write_session_record(&machine_dir, &record);
                    session.finish(crate::runtime::RunState::Unverified);
                    session.console.end_session("退出状态不可读且未确认回收");
                }
                break;
            }
        }
        session.wait_for_work(UBUNTU_IDLE_WAIT);
    }
    session.console.end_session("Ubuntu 会话结束");
}

/// 从引擎 stderr 提取“最后一段实际原因”，并做安全脱敏。
///
/// 为什么必须脱敏：stderr 可能包含本次 argv 里的机器目录、运行时路径、ISO 或
/// 系统盘绝对路径。界面只应显示原因，不应把用户目录/文件名带进错误摘要。
/// 只取最后两行、折叠为单行并限长；识别不到的绝对路径也替换为 `<路径>`。
fn engine_failure_detail(
    process: &mut EngineProcess,
    machine_dir: &Path,
    runtime: &UbuntuRuntime,
    iso: Option<&Path>,
    tools_iso: Option<&Path>,
    disk: Option<&Path>,
    log_offset: u64,
) -> Option<String> {
    // 调用点都已完成 terminate/exit；等待 stderr 搬运线程结束再读尾部。
    process.join_log();
    let raw = read_log_since(process.log_path(), log_offset)?;
    let mut redactions: Vec<(&Path, &str)> = vec![
        (machine_dir, "<机器目录>"),
        (runtime.root.as_path(), "<运行时>"),
        (runtime.engine.as_path(), "<QEMU>"),
        (runtime.code.as_path(), "<固件>"),
        (runtime.vars_template.as_path(), "<固件变量>"),
    ];
    if let Some(share) = runtime.share.as_deref() {
        redactions.push((share, "<QEMU share>"));
    }
    if let Some(iso) = iso {
        redactions.push((iso, "<安装介质>"));
    }
    if let Some(tools_iso) = tools_iso {
        redactions.push((tools_iso, "<Tools 只读介质>"));
    }
    if let Some(disk) = disk {
        redactions.push((disk, "<系统盘>"));
    }
    sanitize_engine_text(&raw, &redactions)
}

/// 只读取本次进程追加的 stderr 片段（有界），避免旧运行日志冒充本次原因。
pub(crate) fn read_log_since(path: &Path, offset: u64) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if offset > len {
        // 日志被外部截断/替换：无法证明这段文本属于本次进程，宁可返回空。
        return None;
    }
    file.seek(SeekFrom::Start(offset.max(len.saturating_sub(8192))))
        .ok()?;
    let mut bytes = Vec::new();
    file.take(8192).read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// 把引擎 stderr 变成可展示的单行摘要。
///
/// 先替换本次已知路径，再清除控制字符/ANSI，最后只保留尾部两行并处理未识别
/// 的绝对路径。函数是纯函数，便于用合成 stderr 回归“错误摘要能看见原因但不泄漏
/// 用户路径”。
pub(crate) fn sanitize_engine_text(raw: &str, redactions: &[(&Path, &str)]) -> Option<String> {
    let mut text = raw.to_owned();
    let mut ordered: Vec<(String, &str)> = redactions
        .iter()
        .map(|(path, token)| (path.display().to_string(), *token))
        .filter(|(path, _)| !path.is_empty())
        .collect();
    // 长路径先替换，避免机器目录把更具体的固件/磁盘路径切成半截。
    ordered.sort_by_key(|(path, _)| std::cmp::Reverse(path.len()));
    for (path, token) in ordered {
        text = text.replace(&path, token);
    }

    let mut cleaned = String::with_capacity(text.len());
    let mut ansi = false;
    for character in text.chars() {
        if ansi {
            if character.is_ascii_alphabetic() {
                ansi = false;
            }
            continue;
        }
        if character == '\u{1b}' {
            ansi = true;
            continue;
        }
        if character.is_control() && character != '\n' && character != '\t' {
            continue;
        }
        cleaned.push(character);
    }
    let lines: Vec<&str> = cleaned
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let start = lines.len().saturating_sub(2);
    let joined = lines[start..].join(" | ");
    let redacted = redact_absolute_paths(&joined);
    let one_line = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.is_empty() {
        return None;
    }
    Some(truncate_chars(one_line, 320))
}

/// 把未识别的 Windows 盘符/UNC/Unix 绝对路径替换为 `<路径>`。
///
/// 这是已知路径替换之后的第二道闸：引擎日志还可能打印 DLL、临时文件等
/// 未传入本次计划的宿主路径。宁可少显示一点文本，也不把用户目录带进摘要。
fn redact_absolute_paths(input: &str) -> String {
    let characters: Vec<char> = input.chars().collect();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        let boundary = |previous: char| {
            !(previous.is_ascii_alphanumeric() || matches!(previous, '_' | '-' | '.' | '/' | '\\'))
        };
        let drive = character.is_ascii_alphabetic()
            && index + 2 < characters.len()
            && characters[index + 1] == ':'
            && matches!(characters[index + 2], '\\' | '/');
        let unc =
            character == '\\' && index + 1 < characters.len() && characters[index + 1] == '\\';
        // Unix 路径可能出现在括号/冒号/引号/等号后，例如 `(/home/x)`、`:(/var/x)`；
        // 不能把普通英文里的 `and/or` 当路径。
        let unix = character == '/'
            && index + 1 < characters.len()
            && !characters[index + 1].is_whitespace()
            && (index == 0 || boundary(characters[index - 1]));
        // 已知根目录被替换成占位符后，残留的 `\disks\...` 仍是宿主路径片段；
        // 只在边界处把它当 rooted path，不能误伤普通转义文本。
        let rooted = character == '\\'
            && !unc
            && index + 1 < characters.len()
            && !characters[index + 1].is_whitespace()
            && (index == 0 || boundary(characters[index - 1]));
        if drive || unc || unix || rooted {
            output.push_str("<路径>");
            index += 1;
            while index < characters.len()
                && !characters[index].is_whitespace()
                && !matches!(
                    characters[index],
                    '"' | '\'' | ')' | ']' | '}' | ',' | ';' | '；' | '。'
                )
            {
                index += 1;
            }
        } else {
            output.push(character);
            index += 1;
        }
    }
    output
}

/// 只按字符截断，避免把一个多字节字符切成非法 UTF-8；超长时保留省略号。
fn truncate_chars(mut text: String, limit: usize) -> String {
    if text.chars().count() > limit {
        text = text.chars().take(limit).collect::<String>();
        text.push('…');
    }
    text
}

/// 启动阶段失败：写回 `Exited(LaunchFailed)`，让重开对账看到真实原因。
///
/// 调用方负责在“确认没有 spawn 过”时把 `spawn_intent` 置回 false；本函数只写退出事实。
fn fail_launch(
    session: &Arc<UbuntuSession>,
    machine_dir: &Path,
    record: &mut UbuntuRunRecord,
    error: taovm_restore::Error,
) {
    record.phase = UbuntuRunPhase::Exited;
    record.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
    record.exit_success = Some(false);
    record.exit_code = None;
    record.note = Some(error.to_string());
    record.updated_at_ms = now_ms();
    let _ = write_session_record(machine_dir, record);
    session.finish(crate::runtime::RunState::Exited(crate::runtime::RunExit {
        code: None,
        success: false,
        terminated: false,
        reason: crate::runtime::RunExitReason::LaunchFailed,
        waited_ms: 0,
        reclaimed: true,
    }));
}

/// 绑定控制台到唯一 QMP 通道；目录必须在机器目录内。
fn attach_console(
    machine_dir: &Path,
    channel: &mut UbuntuQmpChannel,
    hub: &ConsoleHub,
) -> Result<u64> {
    let screendump_root = machine_dir.join("ubuntu").join("console");
    let screenshot_root = screendump_root.join("shots");
    std::fs::create_dir_all(&screendump_root).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("创建控制台目录失败：{error}"),
            "确认机器目录可写",
        )
    })?;
    std::fs::create_dir_all(&screenshot_root).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("创建截图目录失败：{error}"),
            "确认机器目录可写",
        )
    })?;
    let options = ConsoleOptions {
        limits: ScreendumpLimits::default(),
        frame_max_age: Duration::from_millis(1500),
        screendump_root,
        screenshot_root,
        screendump_device: Some(ScreendumpDevice::Preferred(CONSOLE_DEVICE_ID.to_owned())),
    };
    hub.begin_session(UBUNTU_CONSOLE_PHASE, channel, options)
        .map_err(|error| {
            blocked(
                ErrorCode::ProcessFailed,
                format!("绑定控制台失败：{error}"),
                "虚拟机继续运行；桌面窗口显示原因并可重新取帧",
            )
        })
}

/// 一次控制尝试的结果与不确定性标记。
///
/// 区分 QMP 明确未发出/被拒绝（状态未变）与已发送却未拿到可证明反馈（状态
/// 待核实）；后者不能被当作成功或“未执行”，必须保留给查询与后续处理。
struct ControlAttempt {
    result: Result<()>,
    uncertain: bool,
}

/// 执行一条串行控制：必须由 QMP 回复确认；明确未发出/被拒绝与已发送未确认
/// 分开报告，后者标记 uncertain 供会话层保留“状态待核实”。
fn apply_control(channel: &mut UbuntuQmpChannel, kind: UbuntuCommandKind) -> ControlAttempt {
    let command = match kind {
        UbuntuCommandKind::Pause => "stop",
        UbuntuCommandKind::Resume => "cont",
    };
    if let Err(error) = channel.qmp().execute(command) {
        let uncertain = !matches!(
            error.code(),
            "qmp_not_sent" | "qmp_command_rejected" | "qmp_unsupported"
        );
        let timed_out = error.is_timeout();
        let detail = map_stambha(command, error);
        let result = if uncertain {
            Err(blocked(
                if timed_out {
                    ErrorCode::ProcessTimeout
                } else {
                    ErrorCode::ProcessFailed
                },
                format!("控制命令已发送但未确认，状态待核实：{detail}"),
                "不要重复发送同一命令；刷新状态观察引擎实际结果",
            ))
        } else {
            Err(detail)
        };
        return ControlAttempt { result, uncertain };
    }
    let status = match channel.qmp().query_status() {
        Ok(status) => status,
        Err(error) => {
            // 控制命令已被 QMP 接受，随后状态查询失败或连接异常：命令可能已生效，
            // 不能按未执行处理，也不能伪造确认。
            let timed_out = error.is_timeout();
            let detail = map_stambha("query-status", error);
            return ControlAttempt {
                result: Err(blocked(
                    if timed_out {
                        ErrorCode::ProcessTimeout
                    } else {
                        ErrorCode::ProcessFailed
                    },
                    format!("控制命令已确认但状态查询失败，状态待核实：{detail}"),
                    "不要重复发送同一命令；稍后刷新状态确认引擎实际结果",
                )),
                uncertain: true,
            };
        }
    };
    let expected_running = matches!(kind, UbuntuCommandKind::Resume);
    if status.running != expected_running {
        return ControlAttempt {
            result: Err(blocked(
                ErrorCode::StageTransitionInvalid,
                format!(
                    "引擎未确认状态变化：期望 running={expected_running}，实际 {}",
                    status.running
                ),
                "刷新状态；不要重复发送同一条控制命令",
            )),
            uncertain: false,
        };
    }
    ControlAttempt {
        result: Ok(()),
        uncertain: false,
    }
}

/// 停止路径：礼貌关机 → quit → 句柄终止；只有回收事实才报告成功。
fn stop_process(
    process: &mut EngineProcess,
    channel: &mut UbuntuQmpChannel,
    cancel: &InstallCancelToken,
    grace: Duration,
) -> crate::runtime::RunExit {
    let started = Instant::now();
    // 礼貌关机：安装器可能正在写盘，先让它有机会正常结束。
    let _ = channel.qmp().execute("system_powerdown");
    if let Ok(Some(exit)) = process.wait_exit(grace) {
        return classify_exit(exit, true);
    }
    // `quit` 是 QEMU 的立即退出命令；失败不影响后面的句柄终止。
    let _ = channel.qmp().quit();
    if let Ok(Some(exit)) = process.wait_exit(Duration::from_secs(5)) {
        return classify_exit(exit, true);
    }
    let mut exit = terminate_process(process, cancel);
    exit.waited_ms = started.elapsed().as_millis();
    exit
}

/// 按句柄终止（不是按 PID），并保留是否真正回收。
fn terminate_process(
    process: &mut EngineProcess,
    _cancel: &InstallCancelToken,
) -> crate::runtime::RunExit {
    let started = Instant::now();
    match process.terminate() {
        Ok(info) => {
            let mut exit = classify_exit(info, true);
            exit.terminated = true;
            exit.waited_ms = started.elapsed().as_millis();
            exit
        }
        Err(_) => crate::runtime::RunExit {
            code: None,
            success: false,
            terminated: false,
            reason: crate::runtime::RunExitReason::EngineCrash,
            waited_ms: started.elapsed().as_millis(),
            reclaimed: false,
        },
    }
}

/// 把进程退出码翻译成退出原因；`stopping` 表示这是用户请求的停止。
fn classify_exit(
    info: taovm_stambha::process::ExitInfo,
    stopping: bool,
) -> crate::runtime::RunExit {
    let reason = if stopping {
        crate::runtime::RunExitReason::UserStop
    } else if info.success {
        crate::runtime::RunExitReason::GuestShutdown
    } else {
        crate::runtime::RunExitReason::EngineCrash
    };
    crate::runtime::RunExit {
        code: info.code,
        success: info.success,
        terminated: false,
        reason,
        waited_ms: 0,
        reclaimed: true,
    }
}

/// 许可与现场进程的一致性结论。
///
/// 三个值刻意分开：`Gone` 是“能证明已不在”，`Unknown` 是“无法证明”。任何
/// 将 `Unknown` 当作 `Gone` 的处理都会把一个活着的 QEMU 写出“已退出”，
/// 从而允许第二个实例写同一块盘。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseVerdict {
    /// 现场 PID 与许可记录的启动时间一致：就是当初那个进程。
    Alive,
    /// 能证明已不在：PID 不存在，或 PID 被另一个进程复用。
    Gone,
    /// 无法证明：进程表不可读，或许可没有可比的启动时间。
    Unknown,
}

/// 把“持久化身份 + 现场进程事实”折成一个可审计的结论。
///
/// 规则（fail closed）：
/// - 没有记录 PID → `Unknown`（`Launching` 中途失败）。
/// - 进程表不可读 → `Unknown`。
/// - 该 PID 不存在 → `Gone`。进程 PID 终生不变，“该 PID 不在”即“当初那个
///   进程不在”，与是否记录启动时间无关。
/// - 该 PID 存在且两侧启动时间都可读：相同→`Alive`，不同→`Gone`（PID 复用）。
/// - 该 PID 存在但任一側启动时间缺失 → `Unknown`。**不得**把“缺时间”当作
///   “时间不同”：刚 spawn 的子进程常读不到启动时间。
fn assess_lease(
    pid: Option<u32>,
    recorded_start: Option<u64>,
    probe: ProcessProbe,
) -> LeaseVerdict {
    if pid.is_none() {
        return LeaseVerdict::Unknown;
    }
    match probe {
        ProcessProbe::Unavailable { .. } => LeaseVerdict::Unknown,
        ProcessProbe::NotRunning => LeaseVerdict::Gone,
        ProcessProbe::Running(identity) => match (recorded_start, identity.start_time) {
            (Some(recorded), Some(observed)) if recorded == observed => LeaseVerdict::Alive,
            (Some(_), Some(_)) => LeaseVerdict::Gone,
            _ => LeaseVerdict::Unknown,
        },
    }
}

/// 跨进程机器锁：与 P04 的 `FileOperationLock` 使用同一机制（`fs2` 独占锁）。
///
/// 为什么不用 P04 的锁文件：那个锁由装配层在启停等生命周期操作里短暂持有，
/// 拿到就跑全生命周期会在同一进程里自相冲突。这里用同一个机制、同一把语义，
/// 但锁文件放在 `machines/<uuid>/ubuntu/session.lock`：它只保护“读许可 → 写意图 →
/// 建盘 / spawn”这一临界区，不阻塞状态读取。
struct UbuntuMachineLock {
    file: std::fs::File,
}

impl UbuntuMachineLock {
    /// 打开并独占 `ubuntu/session.lock`；已被另一个进程/句柄持有时立即返回错误。
    fn acquire(machine_dir: &Path) -> Result<Self> {
        let directory = machine_dir.join("ubuntu");
        match std::fs::symlink_metadata(&directory) {
            Ok(metadata) => {
                if fsx::is_link_like(&metadata) || !metadata.is_dir() {
                    return Err(blocked(
                        ErrorCode::PathConflict,
                        format!("{} 不是真实目录", directory.display()),
                        "检查机器目录；不要用链接或普通文件冒充 ubuntu/ 目录",
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(&directory).map_err(|error| {
                    blocked(
                        ErrorCode::Io,
                        format!("创建 {} 失败：{error}", directory.display()),
                        "确认机器目录可写",
                    )
                })?;
            }
            Err(error) => {
                return Err(blocked(
                    ErrorCode::Io,
                    format!("读取 {} 失败：{error}", directory.display()),
                    "检查机器目录权限",
                ));
            }
        }
        let path = directory.join("session.lock");
        if let Ok(metadata) = std::fs::symlink_metadata(&path)
            && (fsx::is_link_like(&metadata) || !metadata.is_file())
        {
            return Err(blocked(
                ErrorCode::PathConflict,
                format!("{} 不是普通文件", path.display()),
                "检查机器目录；不要用链接代替锁文件",
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| {
                blocked(
                    ErrorCode::Io,
                    format!("打开 {} 失败：{error}", path.display()),
                    "确认机器目录可写",
                )
            })?;
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Self { file }),
            Err(error) if is_lock_busy(&error) => Err(blocked(
                ErrorCode::MachineBusy,
                "另一个 TaoVM 进程正在操作这台机器（启动或放弃）",
                "等它完成后再试；锁随进程退出自动释放，不会留下需要手工清理的残留",
            )),
            Err(error) => Err(blocked(
                ErrorCode::Io,
                format!("获取机器锁失败：{error}"),
                "检查机器目录权限",
            )),
        }
    }
}

impl Drop for UbuntuMachineLock {
    /// 尽力解锁；句柄关闭也会释放 OS 锁。
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// 锁竞争判定：与 P04 锁实现保持同一组错误码（不依赖具体平台消息）。
fn is_lock_busy(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::WouldBlock
        || error.raw_os_error() == Some(33)
        || error.raw_os_error() == Some(11)
}

/// 只读地算出本次将要使用的 vars 摘要（写意图时用）。
///
/// 副本不存在时，其内容必等于锁定模板，所以直接用模板摘要；已存在时按实际内容
/// 计算（来宾写 NVRAM 是正常行为）。这样写意图不需要先把副本创建出来。
fn vars_digest_for_intent(runtime: &UbuntuRuntime, machine_dir: &Path) -> Result<String> {
    let dest = machine_dir.join(crate::ubuntu::UEFI_VARS_REL);
    match std::fs::symlink_metadata(&dest) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("vars 副本不是普通文件：{}", dest.display()),
                    "检查这台机器的 firmware 目录；不要把 NVRAM 指向宿主文件",
                ));
            }
            Ok(fsx::sha256_file(&dest, None)?.sha256)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(runtime.vars_sha256.clone())
        }
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("读取 {} 失败：{error}", dest.display()),
            "检查机器目录权限",
        )),
    }
}

/// 把许可写为“spawn 意图写入之前失败”，让这块盘保持可无损复用。
///
/// 只能在真的没有 spawn 过时调用；返回原错误供调用方抛出。它不会删除任何文件。
fn finish_unstarted(
    machine_dir: &Path,
    record: &mut UbuntuRunRecord,
    error: taovm_restore::Error,
) -> taovm_restore::Error {
    record.phase = UbuntuRunPhase::Exited;
    record.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
    record.exit_success = Some(false);
    record.exit_code = None;
    record.spawn_intent = false;
    record.note = Some(error.to_string());
    record.updated_at_ms = now_ms();
    let _ = write_session_record(machine_dir, record);
    error
}

/// 重开对账：只凭持久化许可与进程身份判断，能证明退出才写回。
fn reconcile_record(
    machine_dir: &Path,
    record: &mut UbuntuRunRecord,
) -> Result<crate::runtime::RunState> {
    match record.phase {
        UbuntuRunPhase::Exited => {
            // 记录写着已退出，但现场仍能证明是当初那个进程时不能放行。
            if let Some(pid) = record.pid {
                match assess_lease(
                    Some(pid),
                    record.process_start_time,
                    taovm_stambha::process::probe_process(pid),
                ) {
                    LeaseVerdict::Alive | LeaseVerdict::Unknown => {
                        return Ok(crate::runtime::RunState::Unverified);
                    }
                    LeaseVerdict::Gone => {}
                }
            }
            Ok(crate::runtime::RunState::Exited(crate::runtime::RunExit {
                code: record.exit_code,
                success: record.exit_success.unwrap_or(false),
                terminated: false,
                reason: record
                    .exit_reason
                    .unwrap_or(crate::runtime::RunExitReason::GuestShutdown),
                waited_ms: 0,
                reclaimed: true,
            }))
        }
        UbuntuRunPhase::Launching | UbuntuRunPhase::Running => {
            let Some(pid) = record.pid else {
                return Ok(crate::runtime::RunState::Unverified);
            };
            match assess_lease(
                Some(pid),
                record.process_start_time,
                taovm_stambha::process::probe_process(pid),
            ) {
                LeaseVerdict::Alive => Ok(crate::runtime::RunState::Running),
                LeaseVerdict::Gone => {
                    write_gone(machine_dir, record)?;
                    Ok(crate::runtime::RunState::Exited(crate::runtime::RunExit {
                        code: None,
                        success: false,
                        terminated: false,
                        reason: crate::runtime::RunExitReason::EngineCrash,
                        waited_ms: 0,
                        reclaimed: true,
                    }))
                }
                LeaseVerdict::Unknown => Ok(crate::runtime::RunState::Unverified),
            }
        }
    }
}

/// 写回“进程已不在但客户端没来得及记录”的异常退出；绝不猜成来宾正常关机。
fn write_gone(machine_dir: &Path, record: &mut UbuntuRunRecord) -> Result<()> {
    record.phase = UbuntuRunPhase::Exited;
    record.exit_reason = Some(crate::runtime::RunExitReason::EngineCrash);
    record.exit_success = Some(false);
    record.exit_code = None;
    record.note = Some("重开对账：进程已不在，客户端没来得及写回退出".to_owned());
    record.updated_at_ms = now_ms();
    write_session_record(machine_dir, record)
}

/// 启动前检查许可：仍可能对应进程时拒绝，避免第二个 QEMU 抢同一块系统盘。
///
/// 只有 `Gone` 才放行；`Unknown` 一律拒绝（审阅意见 1：不得仅凭时间缺失认定退出）。
fn ensure_record_idle(machine_dir: &Path) -> Result<()> {
    let Some(record) = read_session_record(machine_dir)? else {
        return Ok(());
    };
    match record.phase {
        UbuntuRunPhase::Exited => match record.pid {
            None => Ok(()),
            Some(pid) => match assess_lease(
                Some(pid),
                record.process_start_time,
                taovm_stambha::process::probe_process(pid),
            ) {
                LeaseVerdict::Alive => Err(blocked(
                    ErrorCode::MachineBusy,
                    "运行许可写着已退出，但记录的进程仍被证明存活",
                    "先关闭该 QEMU 并刷新状态；不要并发启动",
                )),
                LeaseVerdict::Gone => Ok(()),
                LeaseVerdict::Unknown => Err(blocked(
                    ErrorCode::LaunchNotReconciled,
                    "已退出许可里的 PID 仍存在，但没有可比的启动时间，无法证明它不是当初的 QEMU",
                    "先在任务管理器确认该进程；记录不能再被用来并发启动",
                )),
            },
        },
        UbuntuRunPhase::Launching => {
            let Some(pid) = record.pid else {
                return Err(blocked(
                    ErrorCode::LaunchNotReconciled,
                    "上一次启动许可已写入但未确认进程身份",
                    "确认系统中没有该 QEMU 后使用“放弃未确认运行”",
                ));
            };
            match assess_lease(
                Some(pid),
                record.process_start_time,
                taovm_stambha::process::probe_process(pid),
            ) {
                LeaseVerdict::Alive => Err(blocked(
                    ErrorCode::MachineBusy,
                    "上一次启动的进程仍被证明存活",
                    "先关闭它并刷新状态；TaoVM 不会并发启动第二台",
                )),
                LeaseVerdict::Gone => Ok(()),
                LeaseVerdict::Unknown => Err(blocked(
                    ErrorCode::LaunchNotReconciled,
                    "上一次启动许可无法证明进程已退出",
                    "先在任务管理器确认没有该 QEMU，再使用“放弃未确认运行”",
                )),
            }
        }
        UbuntuRunPhase::Running => {
            let Some(pid) = record.pid else {
                return Err(blocked(
                    ErrorCode::LaunchNotReconciled,
                    "运行许可缺少进程身份",
                    "确认系统中没有该 QEMU 后使用“放弃未确认运行”",
                ));
            };
            match assess_lease(
                Some(pid),
                record.process_start_time,
                taovm_stambha::process::probe_process(pid),
            ) {
                LeaseVerdict::Alive => Err(blocked(
                    ErrorCode::MachineBusy,
                    "上一次会话的进程仍在运行",
                    "先停止它并确认退出；TaoVM 不会并发启动第二台",
                )),
                LeaseVerdict::Gone => Ok(()),
                LeaseVerdict::Unknown => Err(blocked(
                    ErrorCode::LaunchNotReconciled,
                    "上一次会话的 PID 仍存在，但没有可比的启动时间，无法证明它不是当初的 QEMU",
                    "先在任务管理器确认该进程；若 PID 已不存在，刷新会自动结算",
                )),
            }
        }
    }
}

/// 安装用系统盘的决定。拆成纯函数是为了能在不创建 GiB 级文件的前提下
/// 回归“重试/拒绝/新建”三条分支。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiskDecision {
    /// 还没有系统盘：按请求容量新建。
    Create,
    /// 上一次在 spawn 前失败且容量一致：原样沿用（不写入、不截断）。
    Reuse,
}

/// 根据现有盘与上一次许可判断安装能否继续。
///
/// 只有“可证明未使用且容量相同”才允许沿用；其它情况一律拒绝，错误文本说明
/// 具体冲突（已使用 / 容量不同），不提供任何“覆盖”选项。
fn decide_disk(
    existing: Option<&UbuntuDiskInfo>,
    disk_gib: u32,
    previous: Option<&UbuntuRunRecord>,
) -> Result<DiskDecision> {
    let Some(existing) = existing else {
        return Ok(DiskDecision::Create);
    };
    let unused = previous.is_some_and(|record| record.disk_provably_unused(&existing.rel_path));
    if !unused {
        return Err(blocked(
            ErrorCode::MachineExists,
            "这台机器已经有系统盘；TaoVM 不会覆盖或格式化它",
            "要重新安装请新建一台虚拟机；若上次安装未开始，可刷新后重试安装",
        ));
    }
    let expected = u64::from(disk_gib) * 1024 * 1024 * 1024;
    if existing.size_bytes != expected {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!(
                "已有系统盘容量与本次请求不同（已有 {} GiB，请求 {disk_gib} GiB）",
                existing.size_bytes / (1024 * 1024 * 1024)
            ),
            "用原容量重试；TaoVM 不会改写、扩容或清空已有盘",
        ));
    }
    Ok(DiskDecision::Reuse)
}

/// 启动前的系统盘计划（纯读，不创建、不修改任何文件）。
enum DiskPlan {
    /// 试用：不挂盘。
    None,
    /// 安装：按请求容量新建。
    Create(u32),
    /// 原样沿用（不打开写入）。
    Reuse(UbuntuDiskInfo),
}

/// 只读地制定系统盘计划，并给出本次尝试应记录的“盘归属”。
///
/// 两个禁止：不得覆盖已存在文件（即使它看上去是空盘），不得对未被证明未使用的
/// 盘做重试。归属只来自许可：`Unused` 可重试，`Used`/`PossiblyUsed` 只能启动，
/// `Unknown` 一律拒绝。
fn plan_disk(
    mode: UbuntuMode,
    machine_dir: &Path,
    disk_gib: u32,
    previous: Option<&UbuntuRunRecord>,
) -> Result<(Option<crate::ubuntu::DiskProvenance>, DiskPlan)> {
    use crate::ubuntu::DiskProvenance;
    match mode {
        UbuntuMode::Trial => Ok((None, DiskPlan::None)),
        UbuntuMode::Install => {
            if !(crate::ubuntu::MIN_DISK_GIB..=crate::ubuntu::MAX_DISK_GIB).contains(&disk_gib) {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    format!(
                        "系统盘容量 {disk_gib} GiB 超出 {}..={} GiB",
                        crate::ubuntu::MIN_DISK_GIB,
                        crate::ubuntu::MAX_DISK_GIB
                    ),
                    "Ubuntu 服务器安装至少需要 8 GiB；按宿主剩余空间选择容量",
                ));
            }
            let existing = inspect_system_disk(machine_dir)?;
            match decide_disk(existing.as_ref(), disk_gib, previous)? {
                DiskDecision::Create => {
                    Ok((Some(DiskProvenance::Unused), DiskPlan::Create(disk_gib)))
                }
                DiskDecision::Reuse => {
                    let disk = existing.ok_or_else(|| {
                        blocked(
                            ErrorCode::StateCorrupt,
                            "决定沿用系统盘但无法读回它",
                            "刷新状态；不要手工创建或替换磁盘文件",
                        )
                    })?;
                    Ok((Some(DiskProvenance::Unused), DiskPlan::Reuse(disk)))
                }
            }
        }
        UbuntuMode::Continue => {
            let Some(disk) = inspect_system_disk(machine_dir)? else {
                return Err(blocked(
                    ErrorCode::MediaFileMissing,
                    "这台机器还没有系统盘",
                    "先执行一次“安装到新系统盘”，安装完成后再从这里启动",
                ));
            };
            let provenance = previous
                .map(|record| record.disk_provenance(&disk.rel_path))
                .unwrap_or(DiskProvenance::Unknown);
            match provenance {
                DiskProvenance::Used | DiskProvenance::PossiblyUsed => {
                    Ok((Some(provenance), DiskPlan::Reuse(disk)))
                }
                DiskProvenance::Unused => Err(blocked(
                    ErrorCode::MediaNotReady,
                    "系统盘从未被安装器使用过；先重试安装",
                    "这块盘仍是空的，不会被清空或覆盖；用相同容量重试安装",
                )),
                DiskProvenance::Unknown => Err(blocked(
                    ErrorCode::PathConflict,
                    "系统盘存在，但没有可归属的运行许可；TaoVM 不会在来历不明的盘上启动",
                    "保留该文件不动；若要使用这台机器，请新建虚拟机",
                )),
            }
        }
    }
}

/// 落实盘计划：只在 `Create` 时真的创建文件；沿用只返回已有信息。
fn apply_disk_plan(machine_dir: &Path, plan: DiskPlan) -> Result<Option<UbuntuDiskInfo>> {
    match plan {
        DiskPlan::None => Ok(None),
        DiskPlan::Create(disk_gib) => {
            create_system_disk(machine_dir, UbuntuDiskSpec { disk_gib }).map(Some)
        }
        DiskPlan::Reuse(disk) => Ok(Some(disk)),
    }
}

/// 刚 spawn 的子进程可能还读不到启动时间；短暂重试后再记录。
///
/// 仍取不到时保留 `None`：对账会把它当作“无法证明”并保守拒绝（见 [`assess_lease`]），
/// 而不是把它当成“时间不同 → 已退出”。
fn capture_start_time(pid: u32) -> Option<u64> {
    for attempt in 0..6u32 {
        if let Some(start_time) = ProcessIdentity::capture(pid).start_time {
            return Some(start_time);
        }
        if attempt < 5 {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    None
}

/// 控制台附加说明，供界面解释“能看不能停”。
fn console_detail(session: &UbuntuSession) -> Option<String> {
    match session.state() {
        crate::runtime::RunState::Exited(_) => Some("会话已结束".to_owned()),
        crate::runtime::RunState::Unverified => {
            Some("无法证明进程已退出；请先在系统中确认".to_owned())
        }
        _ if session.control_unverified() => {
            Some("控制命令已发送但未确认，状态待核实；请刷新观察引擎实际结果".to_owned())
        }
        _ if session.console_session() == 0 => {
            Some("控制台尚未绑定；画面来自 QMP screendump".to_owned())
        }
        _ => None,
    }
}

/// 把 stambha 的 QMP 失败映射成控制台错误，保留“未发出 / 已发出未确认”。
fn map_console_qmp(error: taovm_stambha::Error) -> ConsoleError {
    match error {
        taovm_stambha::Error::Qmp {
            phase,
            kind,
            command,
            id,
            detail,
            timed_out,
        } => {
            let kind = match kind {
                taovm_stambha::QmpFail::NotSent => ConsoleQmpFail::NotSent,
                taovm_stambha::QmpFail::SentUnacknowledged => ConsoleQmpFail::SentUnacknowledged,
                taovm_stambha::QmpFail::CommandRejected => ConsoleQmpFail::CommandRejected,
                taovm_stambha::QmpFail::Transport => ConsoleQmpFail::Transport,
                taovm_stambha::QmpFail::Malformed => ConsoleQmpFail::Malformed,
                taovm_stambha::QmpFail::Unsupported => ConsoleQmpFail::CommandRejected,
            };
            ConsoleError::Qmp {
                phase,
                kind,
                command,
                id,
                detail: if timed_out {
                    format!("{detail} (timed out before acknowledgement)")
                } else {
                    detail
                },
                timed_out,
            }
        }
        taovm_stambha::Error::Cancelled { phase } => ConsoleError::Timeout {
            phase,
            waited_ms: 0,
        },
        taovm_stambha::Error::Timeout { phase, waited_ms } => {
            ConsoleError::Timeout { phase, waited_ms }
        }
        other => ConsoleError::Qmp {
            phase: "console".to_owned(),
            kind: ConsoleQmpFail::Transport,
            command: None,
            id: None,
            detail: other.to_string(),
            timed_out: false,
        },
    }
}

/// 把 P09 已持有的 `QmpClient` 适配成控制台通道；不建立第二路 QMP。
struct UbuntuQmpChannel {
    qmp: QmpClient,
}

impl UbuntuQmpChannel {
    fn new(qmp: QmpClient) -> Self {
        Self { qmp }
    }

    /// 供握手/状态/停止复用同一会话。
    fn qmp(&mut self) -> &mut QmpClient {
        &mut self.qmp
    }
}

impl ConsoleChannel for UbuntuQmpChannel {
    fn execute(&mut self, command: &str, arguments: Option<Value>) -> taovm_console::Result<Value> {
        match arguments {
            Some(arguments) => self.qmp.execute_with(command, arguments),
            None => self.qmp.execute(command),
        }
        .map_err(map_console_qmp)
    }

    fn is_usable(&self) -> bool {
        self.qmp.is_usable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::common::{prime_scheduling_console, submit_scheduling_control};
    use crate::ubuntu::UbuntuLaunchEvidence;
    use taovm_stambha::process::{ProcessIdentity, ProcessProbe};

    /// 测试用会话：已进入 Running 且控制台已绑定，不启动任何进程。
    fn test_session() -> Arc<UbuntuSession> {
        let session = UbuntuSession::prepare(
            Uuid::nil(),
            1,
            UbuntuMode::Continue,
            Duration::from_millis(10),
            None,
        );
        assert!(session.set_state(crate::runtime::RunState::Running));
        session.set_console_session(Some(1));
        session
    }

    /// 构造一个确定的正常退出终态。
    fn exited_state() -> crate::runtime::RunState {
        crate::runtime::RunState::Exited(crate::runtime::RunExit {
            code: Some(0),
            success: true,
            terminated: false,
            reason: crate::runtime::RunExitReason::GuestShutdown,
            waited_ms: 0,
            reclaimed: true,
        })
    }

    /// 用通道暂停回调，确定性检验终态发布与通知完成之间的先后顺序。
    struct BlockingTerminalObserver {
        entered: std::sync::mpsc::Sender<(Uuid, u64, crate::runtime::RunState)>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl UbuntuTerminalObserver for BlockingTerminalObserver {
        /// 先报告回调已进入，再等待测试释放；不持有会话状态锁。
        fn session_terminated(
            &self,
            machine_id: Uuid,
            session: u64,
            state: &crate::runtime::RunState,
        ) {
            self.entered
                .send((machine_id, session, state.clone()))
                .unwrap();
            let _ = self.release.lock().unwrap().recv();
        }
    }

    /// 即使终态已可观测，停止等待也必须等观察者完成；覆盖正常退出、
    /// 用户停止、引擎失败与未确认回收，避免用调度时机或睡眠掩盖竞态。
    #[test]
    fn terminal_wait_observes_callback_completion() {
        let mut failed_exit = match exited_state() {
            crate::runtime::RunState::Exited(exit) => exit,
            _ => unreachable!(),
        };
        failed_exit.success = false;
        failed_exit.code = Some(1);
        failed_exit.reason = crate::runtime::RunExitReason::EngineCrash;
        let mut stopped_exit = failed_exit.clone();
        stopped_exit.reason = crate::runtime::RunExitReason::UserStop;
        for terminal in [
            exited_state(),
            crate::runtime::RunState::Exited(stopped_exit),
            crate::runtime::RunState::Exited(failed_exit),
            crate::runtime::RunState::Unverified,
        ] {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let observer = Arc::new(BlockingTerminalObserver {
                entered: entered_tx,
                release: Mutex::new(release_rx),
            });
            let session = UbuntuSession::prepare(
                Uuid::nil(),
                9,
                UbuntuMode::Trial,
                Duration::ZERO,
                Some(observer),
            );
            let finishing = {
                let session = Arc::clone(&session);
                let terminal = terminal.clone();
                std::thread::spawn(move || session.finish(terminal))
            };
            let observed = entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(observed, (Uuid::nil(), 9, terminal.clone()));
            assert_eq!(session.state(), terminal);
            let waited_for_callback = matches!(
                session.wait_terminal(Duration::ZERO),
                TerminalWait::TimedOut
            );
            let duplicate_rejected = !session.finish(crate::runtime::RunState::Unverified);
            release_tx.send(()).unwrap();
            assert!(finishing.join().unwrap());
            assert!(
                waited_for_callback,
                "terminal wait returned before observer completed"
            );
            assert!(duplicate_rejected, "a second terminal must not be reported");
            assert!(
                entered_rx.try_recv().is_err(),
                "observer must run exactly once"
            );
            match terminal {
                crate::runtime::RunState::Exited(expected) => {
                    match session.wait_terminal(Duration::ZERO) {
                        TerminalWait::Exited(actual) => assert_eq!(actual, expected),
                        _ => panic!("expected the confirmed exit"),
                    }
                }
                crate::runtime::RunState::Unverified => assert!(matches!(
                    session.wait_terminal(Duration::ZERO),
                    TerminalWait::Unverified
                )),
                _ => unreachable!(),
            }
        }
    }

    /// 停止既可能先于终态到达，也可能撞上已发布终态的回调；两条路径都不能
    /// 提前返回，否则调用者会在授权仍未撤销时开始后续工作。
    #[test]
    fn stop_waits_for_terminal_observer_on_both_paths() {
        for terminal_first in [false, true] {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let session = UbuntuSession::prepare(
                Uuid::nil(),
                9,
                UbuntuMode::Trial,
                Duration::ZERO,
                Some(Arc::new(BlockingTerminalObserver {
                    entered: entered_tx,
                    release: Mutex::new(release_rx),
                })),
            );
            let engine = Arc::new(UbuntuEngine::new(PathBuf::new()));
            engine
                .sessions
                .lock()
                .unwrap()
                .insert(Uuid::nil(), Arc::clone(&session));
            let finish = |session: &Arc<UbuntuSession>| {
                let session = Arc::clone(session);
                std::thread::spawn(move || session.finish(exited_state()))
            };
            let first_finish = terminal_first.then(|| finish(&session));
            if terminal_first {
                entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
            let stopper = {
                let engine = Arc::clone(&engine);
                std::thread::spawn(move || {
                    started_tx.send(()).unwrap();
                    stopped_tx.send(engine.stop(Uuid::nil(), 9)).unwrap();
                })
            };
            started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let finishing = if let Some(finishing) = first_finish {
                finishing
            } else {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !session.stop_requested() {
                    assert!(Instant::now() < deadline, "stop was not requested");
                    std::thread::yield_now();
                }
                let finishing = finish(&session);
                entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                finishing
            };
            let early = stopped_rx.recv_timeout(Duration::from_millis(100));
            let returned_early = early.is_ok();
            release_tx.send(()).unwrap();
            assert!(finishing.join().unwrap());
            let stopped = match early {
                Ok(result) => result,
                Err(_) => stopped_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            };
            stopper.join().unwrap();
            assert!(
                !returned_early,
                "stop returned before the observer completed"
            );
            assert!(stopped.unwrap().reclaimed);
            assert!(engine.stop(Uuid::nil(), 9).unwrap().reclaimed);
            assert!(
                entered_rx.try_recv().is_err(),
                "repeated stop must not notify twice"
            );
        }
    }

    /// 观察者缺陷不能传播到监督线程或让停止调用一直等待。
    #[test]
    fn observer_panic_does_not_prevent_terminal_wait() {
        struct PanicObserver;
        impl UbuntuTerminalObserver for PanicObserver {
            /// 模拟观察者失败，以验证退出事实仍能交付给等待者。
            fn session_terminated(&self, _: Uuid, _: u64, _: &crate::runtime::RunState) {
                panic!("observer fixture panic");
            }
        }
        let session = UbuntuSession::prepare(
            Uuid::nil(),
            9,
            UbuntuMode::Trial,
            Duration::ZERO,
            Some(Arc::new(PanicObserver)),
        );
        assert!(session.finish(exited_state()));
        assert!(matches!(
            session.wait_terminal(Duration::ZERO),
            TerminalWait::Exited(_)
        ));
        assert!(!session.finish(crate::runtime::RunState::Unverified));
    }

    /// 未确认回收仍须区分“停止前已结束”和“本次停止未确认”，避免同步观察者
    /// 后把已有的稳定错误码或未知状态改成成功。
    #[test]
    fn unverified_stop_keeps_existing_error_semantics() {
        let engine = Arc::new(UbuntuEngine::new(PathBuf::new()));
        let finished = test_session();
        engine
            .sessions
            .lock()
            .unwrap()
            .insert(Uuid::nil(), Arc::clone(&finished));
        assert!(finished.finish(crate::runtime::RunState::Unverified));
        let error = engine.stop(Uuid::nil(), 1).unwrap_err();
        assert_eq!(error.code(), ErrorCode::LaunchNotReconciled);

        let pending = test_session();
        engine
            .sessions
            .lock()
            .unwrap()
            .insert(Uuid::nil(), Arc::clone(&pending));
        let stopping = {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || engine.stop(Uuid::nil(), 1))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !pending.stop_requested() {
            assert!(Instant::now() < deadline, "stop was not requested");
            std::thread::yield_now();
        }
        assert!(pending.finish(crate::runtime::RunState::Unverified));
        let error = stopping.join().unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::ProcessFailed);
    }

    /// 测试用拒绝错误。
    fn failed_control() -> Result<()> {
        Err(blocked(
            ErrorCode::StageTransitionInvalid,
            "fixture rejected control",
            "刷新状态",
        ))
    }

    /// 有界等待控制请求进入队列；确定性地等到状态就绪，不依赖固定睡眠。
    fn wait_until_pending(session: &UbuntuSession) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let pending = session
                .control
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .pending
                .is_some();
            if pending {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "control request was not enqueued"
            );
            std::thread::yield_now();
        }
    }

    /// 有界等待监督线程取走控制请求并返回它，模拟 QMP 已发送阶段。
    fn take_request_when_ready(session: &UbuntuSession) -> PendingControl {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(request) = session.take_request() {
                return request;
            }
            assert!(Instant::now() < deadline, "control request was not taken");
            std::thread::yield_now();
        }
    }

    /// 已确认的暂停/继续必须切换会话内存状态；失败的命令不能改变原状态，
    /// 否则 `observe()` 会把失败包装成成功或让界面一直停在运行中。
    #[test]
    fn confirmed_controls_update_session_state() {
        let session = test_session();
        assert!(!session.record_confirmed_control(UbuntuCommandKind::Pause, &failed_control()));
        assert!(matches!(session.state(), crate::runtime::RunState::Running));

        assert!(session.record_confirmed_control(UbuntuCommandKind::Pause, &Ok(())));
        assert!(matches!(session.state(), crate::runtime::RunState::Paused));
        assert!(!session.record_confirmed_control(UbuntuCommandKind::Resume, &failed_control()));
        assert!(matches!(session.state(), crate::runtime::RunState::Paused));
        assert!(session.record_confirmed_control(UbuntuCommandKind::Resume, &Ok(())));
        assert!(matches!(session.state(), crate::runtime::RunState::Running));
    }

    /// 终态只写一次：`Exited`/`Unverified` 都拒绝迟到的状态切换、控制确认与
    /// 第二个终态，避免已结束会话被改回活动态或另一种终态。
    #[test]
    fn terminal_state_is_write_once_and_rejects_late_confirmations() {
        let session = test_session();
        assert!(session.finish(exited_state()));
        assert!(session.is_finished());
        assert!(matches!(
            session.state(),
            crate::runtime::RunState::Exited(_)
        ));
        assert!(!session.set_state(crate::runtime::RunState::Paused));
        assert!(!session.record_confirmed_control(UbuntuCommandKind::Pause, &Ok(())));
        assert!(!session.finish(crate::runtime::RunState::Unverified));
        assert!(matches!(
            session.state(),
            crate::runtime::RunState::Exited(_)
        ));

        let unverified = test_session();
        assert!(unverified.finish(crate::runtime::RunState::Unverified));
        assert!(!unverified.set_state(crate::runtime::RunState::Running));
        assert!(!unverified.record_confirmed_control(UbuntuCommandKind::Resume, &Ok(())));
        assert!(!unverified.finish(exited_state()));
        assert!(matches!(
            unverified.state(),
            crate::runtime::RunState::Unverified
        ));
    }

    /// 停止请求必须原子取消尚未取走的排队控制并立即回复错误；停止后、终态后
    /// 的新控制都要直接拒绝，终态错误不能伪装成“正在停止”。
    #[test]
    fn stop_cancels_pending_control_and_terminal_rejects_new_control() {
        let session = test_session();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || {
                session.control_with_timeout(UbuntuCommandKind::Pause, Duration::from_secs(5))
            })
        };
        wait_until_pending(&session);
        session.request_stop();
        let error = waiter
            .join()
            .expect("control thread")
            .expect_err("queued control must be canceled by stop");
        assert_eq!(error.code(), ErrorCode::MachineBusy);
        assert!(error.to_string().contains("已取消未执行"), "{error}");
        assert!(session.take_request().is_none());
        {
            let control = session
                .control
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            assert!(control.pending.is_none());
            assert!(control.in_flight.is_none());
        }

        let stopping = session
            .control_with_timeout(UbuntuCommandKind::Resume, Duration::from_millis(20))
            .expect_err("stopping session rejects control");
        assert_eq!(stopping.code(), ErrorCode::MachineBusy);
        assert!(stopping.to_string().contains("正在停止"), "{stopping}");

        assert!(session.finish(exited_state()));
        let ended = session
            .control_with_timeout(UbuntuCommandKind::Pause, Duration::from_millis(20))
            .expect_err("ended session rejects control");
        assert_eq!(ended.code(), ErrorCode::StageTransitionInvalid);
        assert!(ended.to_string().contains("会话已结束"), "{ended}");
    }

    /// 终态写入必须立即拒绝并回复等待中的排队控制，不能让调用方空等到超时。
    #[test]
    fn finish_rejects_waiting_control_with_terminal_error() {
        let session = test_session();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || {
                session.control_with_timeout(UbuntuCommandKind::Resume, Duration::from_secs(5))
            })
        };
        wait_until_pending(&session);
        assert!(session.finish(exited_state()));
        let error = waiter
            .join()
            .expect("control thread")
            .expect_err("terminal session rejects queued control");
        assert_eq!(error.code(), ErrorCode::StageTransitionInvalid);
        assert!(error.to_string().contains("会话已结束"), "{error}");
        assert!(session.take_request().is_none());
    }

    /// 仍留在队列、从未被监督线程取走的控制超时后必须原子撤销：调用方得到
    /// 明确“未发送并已取消”，状态不变且之后 `take_request` 取不到它。
    #[test]
    fn queued_control_timeout_cancels_without_execution() {
        let session = test_session();
        let error = session
            .control_with_timeout(UbuntuCommandKind::Pause, Duration::from_millis(25))
            .expect_err("queued control must time out");
        assert_eq!(error.code(), ErrorCode::ProcessTimeout);
        let text = error.to_string();
        assert!(text.contains("未发送") && text.contains("已取消"), "{text}");
        assert!(session.take_request().is_none());
        assert!(matches!(session.state(), crate::runtime::RunState::Running));
        assert!(!session.control_unverified());
        assert!(console_detail(&session).is_none());
    }

    /// 已被取走（已发送）的控制超时：首次观测必须明确“状态待核实”且不伪造
    /// 新状态；监督线程迟到拿到 QMP 确认后必须更新实际状态并清除待核实，
    /// 不能因为调用方已超时就把真实变化藏起来。
    #[test]
    fn sent_control_timeout_marks_unverified_and_late_confirmation_is_visible() {
        let session = test_session();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || {
                session.control_with_timeout(UbuntuCommandKind::Pause, Duration::from_millis(250))
            })
        };
        let request = take_request_when_ready(&session);
        let error = waiter
            .join()
            .expect("control thread")
            .expect_err("sent control timeout");
        assert_eq!(error.code(), ErrorCode::ProcessTimeout);
        let text = error.to_string();
        assert!(
            text.contains("已发送") && text.contains("状态待核实"),
            "{text}"
        );
        assert!(matches!(session.state(), crate::runtime::RunState::Running));
        assert!(session.control_unverified());
        assert!(
            console_detail(&session)
                .as_deref()
                .is_some_and(|detail| detail.contains("状态待核实")),
            "observe must expose pending verification"
        );

        assert!(session.record_confirmed_control(UbuntuCommandKind::Pause, &Ok(())));
        session.complete_request(request.id, ControlResolution::Confirmed);
        if let Some(reply) = request.reply {
            let _ = reply.send(Ok(()));
        }
        assert!(matches!(session.state(), crate::runtime::RunState::Paused));
        assert!(!session.control_unverified());
        assert!(console_detail(&session).is_none());
    }

    /// 已发送但 QMP 结果不确定时保留待核实标记；只有已确认结果或同一请求被
    /// 证明未执行才清除它，避免旧的未知状态被新错误掩盖。
    #[test]
    fn uncertain_control_keeps_verification_marker_until_resolved() {
        let session = test_session();
        {
            let mut control = session
                .control
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            control.in_flight = Some(7);
        }
        session.complete_request(7, ControlResolution::Uncertain);
        assert!(session.control_unverified());
        session.complete_request(8, ControlResolution::NotApplied);
        assert!(session.control_unverified());
        session.complete_request(7, ControlResolution::NotApplied);
        assert!(!session.control_unverified());
        session.complete_request(7, ControlResolution::Uncertain);
        session.complete_request(9, ControlResolution::Confirmed);
        assert!(!session.control_unverified());
    }

    /// 控制执行期间进程进入终态：迟到的 QMP 成功不能覆盖终态，等待方也必须
    /// 收到明确的结束结果，而不是把会话重新当成活动态。
    #[test]
    fn terminal_finish_wins_over_late_control_confirmation() {
        let session = test_session();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || {
                session.control_with_timeout(UbuntuCommandKind::Pause, Duration::from_secs(5))
            })
        };
        let request = take_request_when_ready(&session);
        assert!(session.finish(exited_state()));
        assert!(!session.record_confirmed_control(request.kind, &Ok(())));
        session.complete_request(request.id, ControlResolution::Confirmed);
        if let Some(reply) = request.reply {
            let _ = reply.send(Err(blocked(
                ErrorCode::StageTransitionInvalid,
                "会话已结束，不能暂停或继续",
                "重新启动后在运行中的会话上操作",
            )));
        }
        let error = waiter
            .join()
            .expect("control thread")
            .expect_err("late control rejected");
        assert_eq!(error.code(), ErrorCode::StageTransitionInvalid);
        assert!(matches!(
            session.state(),
            crate::runtime::RunState::Exited(_)
        ));
    }

    /// 构造一份许可，测试只改关心的字段。
    fn record(mode: UbuntuMode) -> UbuntuRunRecord {
        UbuntuRunRecord::launch(
            "permit".to_owned(),
            Uuid::nil().to_string(),
            mode,
            UbuntuLaunchEvidence {
                args_sha256: "a".repeat(64),
                engine_sha256: "b".repeat(64),
                iso_sha256: Some("c".repeat(64)),
                tools_iso_sha256: None,
                tools_iso_manifest_sha256: None,
                tools_iso_version: None,
                vars_sha256: "d".repeat(64),
                runtime_manifest_sha256: "e".repeat(64),
                runtime_rel: "synthetic".to_owned(),
                disk_rel: Some("disks/system.raw".to_owned()),
                disk_gib: Some(8),
            },
        )
    }

    /// 一个“现场进程”值。
    fn running(start_time: Option<u64>) -> ProcessProbe {
        ProcessProbe::Running(ProcessIdentity {
            pid: 4242,
            start_time,
            image_path: Some("qemu-system-x86_64.exe".to_owned()),
        })
    }

    /// 身份判定矩阵：只有“PID 不在”与“时间可比且不同”能证明退出；
    /// 时间缺失与进程表不可读都必须落到 Unknown。
    #[test]
    fn lease_verdict_never_treats_missing_identity_as_exit() {
        assert_eq!(
            assess_lease(None, None, running(None)),
            LeaseVerdict::Unknown
        );
        assert_eq!(
            assess_lease(
                Some(4242),
                None,
                ProcessProbe::Unavailable {
                    reason: "denied".to_owned()
                }
            ),
            LeaseVerdict::Unknown
        );
        assert_eq!(
            assess_lease(Some(4242), Some(10), ProcessProbe::NotRunning),
            LeaseVerdict::Gone
        );
        assert_eq!(
            assess_lease(Some(4242), Some(10), running(Some(10))),
            LeaseVerdict::Alive
        );
        assert_eq!(
            assess_lease(Some(4242), Some(10), running(Some(11))),
            LeaseVerdict::Gone
        );
        // 关键回归：许可没有启动时间、但 PID 仍在 → 未知，不得当作已退出。
        assert_eq!(
            assess_lease(Some(4242), None, running(Some(11))),
            LeaseVerdict::Unknown
        );
        assert_eq!(
            assess_lease(Some(4242), Some(10), running(None)),
            LeaseVerdict::Unknown
        );
    }

    /// 安装盘决定：无盘→新建；可证明未使用且容量相同→沿用；否则拒绝。
    #[test]
    fn disk_substitution_is_refused_but_proven_unused_is_reused() {
        let disk = UbuntuDiskInfo {
            rel_path: "disks/system.raw".to_owned(),
            size_bytes: 8 * 1024 * 1024 * 1024,
        };
        assert_eq!(decide_disk(None, 8, None).unwrap(), DiskDecision::Create);

        // 空盘但没有“spawn 前失败”的证据：拒绝，不覆盖。
        let error = decide_disk(Some(&disk), 8, None).unwrap_err();
        assert_eq!(error.code(), ErrorCode::MachineExists);

        // 有运行记录的盘（即使已退出）一律不能重装。
        let mut ran = record(UbuntuMode::Install);
        ran.phase = UbuntuRunPhase::Exited;
        ran.pid = Some(4242);
        ran.exit_reason = Some(crate::runtime::RunExitReason::UserStop);
        assert_eq!(
            decide_disk(Some(&disk), 8, Some(&ran)).unwrap_err().code(),
            ErrorCode::MachineExists
        );

        // 证明未使用且容量相同：沿用（不写入）。
        let mut failed = record(UbuntuMode::Install);
        failed.phase = UbuntuRunPhase::Exited;
        failed.pid = None;
        failed.disk_prior = Some(crate::ubuntu::DiskProvenance::Unused);
        failed.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
        assert_eq!(
            decide_disk(Some(&disk), 8, Some(&failed)).unwrap(),
            DiskDecision::Reuse
        );

        // 容量不同：拒绝，而不是偷偷扩容或截断。
        assert_eq!(
            decide_disk(Some(&disk), 20, Some(&failed))
                .unwrap_err()
                .code(),
            ErrorCode::InvalidInput
        );
    }

    /// Ubuntu 监督线程在 ConsoleHub 输入/刷新与 detach 时被及时唤醒；
    /// 空闲提示、退出轮询上限与输入释放约束不被调度扩展破坏。
    #[test]
    fn ubuntu_supervisor_wakes_for_console_input_and_detach_release() {
        let session = test_session();
        let (console_session, mut channel, _frame) = prime_scheduling_console(&session.console);

        let idle_hub = ConsoleHub::new();
        assert_eq!(
            idle_hub.wait_timeout_hint(Duration::from_millis(100)),
            Duration::from_millis(100),
            "idle hub must not shorten the supervisor idle wait"
        );
        assert!(
            session
                .console
                .wait_frame(console_session, 1, Duration::ZERO)
                .expect("arm baseline")
                .is_none()
        );
        assert_eq!(
            session.console.wait_timeout_hint(Duration::from_millis(25)),
            Duration::from_millis(25),
            "baseline deadline must not starve exit/timeout polling"
        );

        assert!(
            session
                .console
                .serve(&mut channel, Instant::now() + Duration::from_secs(20))
        );
        assert_eq!(
            session.console.wait_timeout_hint(Duration::from_secs(2)),
            Duration::from_secs(2)
        );

        // 未来到期的观察请求也必须唤醒旧睡眠的监督线程并重算期限。
        let quiet_seq = session.console.status().frame.expect("quiet frame").seq;
        let waiter = {
            let session = session.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                session.wait_for_work(Duration::from_secs(2));
                started.elapsed()
            })
        };
        assert!(
            session
                .console
                .wait_frame(console_session, quiet_seq, Duration::ZERO)
                .expect("arm future baseline")
                .is_none()
        );
        let elapsed = waiter.join().expect("observe waiter");
        assert!(
            elapsed < Duration::from_secs(1),
            "future observation request must wake supervisor to reschedule, took {elapsed:?}"
        );
        let hint = session.console.wait_timeout_hint(Duration::from_secs(2));
        assert!(
            hint > Duration::ZERO && hint <= Duration::from_millis(200),
            "future observation must recompute to the 200 ms baseline, got {hint:?}"
        );
        assert!(
            session
                .console
                .serve(&mut channel, Instant::now() + Duration::from_secs(25))
        );
        assert_eq!(
            session.console.wait_timeout_hint(Duration::from_secs(2)),
            Duration::from_secs(2)
        );
        let input_frame = session.console.status().frame.expect("quiet frame").id();

        let waiter = {
            let session = session.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                session.wait_for_work(Duration::from_secs(2));
                started.elapsed()
            })
        };
        let input_session = session.clone();
        let input = std::thread::spawn(move || {
            input_session.console.submit(
                console_session,
                taovm_console::Control::NamedKey {
                    frame: input_frame,
                    key: taovm_console::NamedKey::Return,
                },
                Duration::from_secs(2),
            )
        });
        let elapsed = waiter.join().expect("input waiter");
        assert!(
            elapsed < Duration::from_secs(1),
            "ConsoleHub input must wake supervisor promptly, took {elapsed:?}"
        );
        while !input.is_finished() {
            session.console.serve(&mut channel, Instant::now());
            std::thread::yield_now();
        }
        input.join().expect("input thread").expect("input accepted");
        assert_eq!(
            session
                .console
                .wait_timeout_hint(Duration::from_millis(100)),
            Duration::from_millis(50),
            "applied input must schedule one 50 ms refresh instead of spinning"
        );

        submit_scheduling_control(
            &session.console,
            &mut channel,
            console_session,
            taovm_console::Control::PointerPress {
                frame: input_frame,
                at: taovm_console::ViewportPoint { x: 4.0, y: 4.0 },
                button: taovm_console::MouseButton::Left,
            },
        )
        .expect("press pointer");
        assert!(channel.events.iter().any(|event| {
            event.get("type").and_then(|value| value.as_str()) == Some("btn")
                && event.pointer("/data/down") == Some(&serde_json::Value::Bool(true))
        }));
        channel.events.clear();
        assert!(
            session
                .console
                .serve(&mut channel, Instant::now() + Duration::from_secs(30))
        );
        assert_eq!(
            session.console.wait_timeout_hint(Duration::from_secs(2)),
            Duration::from_secs(2)
        );

        let waiter = {
            let session = session.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                session.wait_for_work(Duration::from_secs(2));
                started.elapsed()
            })
        };
        session.console.detach(console_session);
        let elapsed = waiter.join().expect("detach waiter");
        assert!(
            elapsed < Duration::from_secs(1),
            "detach must wake supervisor promptly, took {elapsed:?}"
        );
        assert!(session.console.serve(&mut channel, Instant::now()));
        assert!(!session.console.status().watching);
        assert!(session.console.status().attached);
        assert!(
            channel.events.iter().any(|event| {
                event.get("type").and_then(|value| value.as_str()) == Some("btn")
                    && event.get("data").is_some_and(|data| {
                        data.get("down") == Some(&serde_json::Value::Bool(false))
                            && data.get("button").and_then(|value| value.as_str()) == Some("left")
                    })
            }),
            "detach cleanup must release held pointer input"
        );
    }

    /// Ubuntu 监督等待会被暂停控制、停止请求与终态结束及时唤醒；空闲等待
    /// 实际阻塞（不忙等），请求在唤醒后仍由唯一监督线程取到且不遗漏。
    #[test]
    fn ubuntu_supervisor_wakes_for_control_stop_and_exit() {
        let session = test_session();
        let waiter = {
            let session = session.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                session.wait_for_work(Duration::from_secs(2));
                started.elapsed()
            })
        };
        let control = std::thread::spawn({
            let session = session.clone();
            move || session.control_with_timeout(UbuntuCommandKind::Pause, Duration::from_secs(2))
        });
        let elapsed = waiter.join().expect("pause waiter");
        assert!(
            elapsed < Duration::from_secs(1),
            "pause control must wake supervisor promptly, took {elapsed:?}"
        );
        let request = take_request_when_ready(&session);
        assert_eq!(request.kind, UbuntuCommandKind::Pause);
        assert!(session.record_confirmed_control(request.kind, &Ok(())));
        session.complete_request(request.id, ControlResolution::Confirmed);
        request
            .reply
            .expect("pause reply")
            .send(Ok(()))
            .expect("reply pause");
        control
            .join()
            .expect("pause control thread")
            .expect("pause confirmed");

        let waiter = {
            let session = session.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                session.wait_for_work(Duration::from_secs(2));
                started.elapsed()
            })
        };
        session.request_stop();
        let elapsed = waiter.join().expect("stop waiter");
        assert!(
            elapsed < Duration::from_secs(1),
            "stop request must wake supervisor promptly, took {elapsed:?}"
        );
        assert!(session.stop_requested());

        let exiting = test_session();
        let waiter = {
            let exiting = exiting.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                exiting.wait_for_work(Duration::from_secs(2));
                started.elapsed()
            })
        };
        assert!(exiting.finish(exited_state()));
        let elapsed = waiter.join().expect("exit waiter");
        assert!(
            elapsed < Duration::from_secs(1),
            "terminal finish must wake supervisor promptly, took {elapsed:?}"
        );
        assert!(exiting.is_finished());

        let idle = test_session();
        let started = Instant::now();
        idle.wait_for_work(Duration::from_millis(40));
        let idle_elapsed = started.elapsed();
        assert!(
            idle_elapsed >= Duration::from_millis(10),
            "idle wait must block instead of busy-spin: {idle_elapsed:?}"
        );
        assert!(idle_elapsed < Duration::from_secs(1));
    }
}
