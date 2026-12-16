// @author kongweiguang

//! 工作台运行引擎适配器：把 P04 的应用层 `EngineGateway` 接到 P10c 的
//! 正常运行引擎（`taovm-install::runtime`）。
//!
//! 为什么单独一层而不是让 `taovm-install` 实现应用端口：`taovm-install` 不得
//! 依赖 `taovm-application`（依赖方向由架构门禁锁定）。适配器只做三件事：
//! 1. 把领域值（spec / RuntimeLock）翻译成引擎的纯值请求；
//! 2. 把引擎的结构化错误映射成稳定的 `EngineErrorCode`，特别是把“无法证明”与
//!    “明确未执行”分开，避免服务层把仍在运行的机器回退成“已关机”；
//! 3. 生成机器级能力报告。能力必须写明实际核对过的运行时/介质证据，否则
//!    `Machine::begin_start` 会拒绝预留代次。
//!
//! 适配器不启动进程、不读磁盘：所有预检与执行都在引擎内完成。它也不保存会话，
//! 会话由 `WorkbenchEngine` 持有的 `RuntimeEngine` 管理。
//!
//! 为什么这里也不交付运行秘密：P12e 把“谁能签发运行秘密”与“引擎知道什么”
//! 分开了——引擎只提供受控存活事实（`RunSessionAuthority::confirm_live` /
//! `terminate`），宿主在用户主动开始配对时用系统 CSPRNG 签发。适配器不持有账本、
//! 不生成秘密，也不把秘密写进 QEMU argv 或环境变量。
//!
//! 授权失效必须覆盖“非 UI 操作”的退出：来宾自然关机、引擎崩溃、停止未确认回收
//! 都发生在引擎监督线程里，回调见 [`RunTerminationListener`]。这条路径不依赖界面
//! 刷新，也不依赖仓储里的持久会话属性。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use taovm_application::{
    CancelToken, ControlRequest, EngineAvailability, EngineError, EngineErrorCode, EngineGateway,
    NetworkScope, ObserveRequest, ProbeRequest, RunSessionAuthority, ServiceError,
    ServiceErrorCode, StartRequest,
};
use taovm_domain::{
    CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
    ConfigField, EngineObservation, EngineState, FirmwareSelection, GuestArch, GuestFamily,
    GuestProfile, HostPlatform, MachineId, MachineSpec, NetworkMode, RuntimeLock,
};
use taovm_install::runtime::{
    ControlHandle, RunObservation, RunRequest, RunSessionPhase, RunSessionRecord, RunStartFailure,
    RunState, RunTerminalObserver, RuntimeEngine,
};

/// 引擎版本标识；用于能力来源，缺失来源的“可用”会被领域拒绝。
const ENGINE_NAME: &str = "TaoVM Stambha 运行引擎";
const ENGINE_VERSION: &str = "preview.3";

/// 可注入的宿主事实探测端口；生产使用 P06 探测加可选 WHPX 临时分区自检，
/// 测试用人工调度的探测在测量期间触发虚拟机生命周期变化，覆盖真实预检路径。
type HostFactsProbe = dyn Fn(
        &std::path::Path,
        &CancelToken,
        bool,
    ) -> Result<taovm_restore::preflight::HostFacts, ServiceError>
    + Send
    + Sync;

/// 读取当前控制句柄与持久化运行记录的端口；生产走 RuntimeEngine，测试可人工调度。
type SessionFactsProbe =
    dyn Fn(MachineId) -> (ControlHandle, Option<RunSessionRecord>) + Send + Sync;

/// 真实进程身份探测端口；必须返回 PID + 启动时间，不能以 PID 存在冒充同一进程。
type ProcessIdentityProbe = dyn Fn(u32) -> taovm_stambha::process::ProcessProbe + Send + Sync;

/// 当前正常运行引擎真正消费的下次启动字段。
///
/// 只列进入 `RunRequest` 与启动计划的字段：CPU 与内存。磁盘容量、显示、共享、
/// Tools、网络与端口转发没有被 `RunRequest` 消费（部分由持久化 P04 投影驱动，
/// 待生效投影尚未写回时会使用旧值），因此不能在这里宣称支持并在启动后提交。
const SUPPORTED_PENDING_FIELDS: &[ConfigField] = &[ConfigField::CpuCount, ConfigField::MemoryMib];

/// Ubuntu x86_64 下一次启动由 `preview_ubuntu_launch`/启动快照真正消费的字段。
///
/// 受限 Tools 通道只属于 Ubuntu Continue 路径；不能因为 macOS 引擎不消费它而在
/// 运行中拒绝保存，否则既有 Ubuntu Continue+Tools 权限会被误删。
const UBUNTU_SUPPORTED_PENDING_FIELDS: &[ConfigField] = &[
    ConfigField::CpuCount,
    ConfigField::MemoryMib,
    ConfigField::GuestTools,
    ConfigField::UbuntuToolsNetwork,
];

/// 控制面事实（只影响能力文案，不影响执行门禁）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlState {
    InProcess,
    Adopted,
    Unconfirmed,
}

/// 引擎终态后需要应用层做的事（关闭绑定该代次的回环监听）。
///
/// 为什么与 `RunSessionAuthority` 分开：废止授权是引擎事实，必须由本适配器在
/// 终态时立即完成；关端口需要互通适配器，只能由装配层实现。两者都在引擎
/// 监督线程里被调用，UI/CLI/MCP 不持有它们。
pub trait RunTerminationListener: Send + Sync {
    /// 引擎确认某代次已结束（正常关机/崩溃/失控/被取代）。
    fn run_terminated(&self, machine: MachineId, generation: u64);
}

/// 终态桥：把监督线程的退出事实翻译成“废止授权 + 关闭旧监听”。
///
/// 顺序是刻意的：先废止秘密，再关端口。即使关端口失败（另一个进程持有），
/// 本次运行对已配对来宾的在途授权也已经不存在；反过来先关端口会留下一个
/// 仍能用旧秘密重配的窗口。
struct TerminalBridge {
    authority: Arc<dyn RunSessionAuthority>,
    /// 对装配层的**弱**引用。
    ///
    /// 为什么必须是 Weak：`ManagerBackend → WorkbenchEngine → RuntimeEngine →
    /// TerminalBridge → ManagerBackend` 会形成 Arc 环。环一旦形成，`Manager` 析构后
    /// 互通适配器永不析构，`Drop for GuestChannelService` 不执行 → 回环监听、监听
    /// 线程与 `channel.owner.lock` 一直被本进程占着，同根重开被判 `channel_busy`。
    ///
    /// 降级不影响安全：废止授权用的是强引用的 `authority`；只有“关端口”这一步
    /// 需要适配器，而适配器已经析构时端口也已随它释放。
    listener: Weak<dyn RunTerminationListener>,
    /// 与本进程会话内存预留表共享的句柄；终态回调立即按代次清理，不等 UI observe/stop。
    session_memory: Arc<Mutex<SessionMemoryTable>>,
}

impl TerminalBridge {
    /// 供装配层与回归构造：两个回调端口与会话内存预留表都必须由调用方提供。
    ///
    /// 监听者在这里立即被降为弱引用，调用方不靠“记得用 Weak”来避环。
    fn new(
        authority: Arc<dyn RunSessionAuthority>,
        listener: Arc<dyn RunTerminationListener>,
        session_memory: Arc<Mutex<SessionMemoryTable>>,
    ) -> Self {
        Self {
            authority,
            listener: Arc::downgrade(&listener),
            session_memory,
        }
    }
}

impl RunTerminalObserver for TerminalBridge {
    /// 监督线程回调：只做短事，不等待、不写盘、不 panic 传播。
    ///
    /// 为什么不能声称“不读磁盘”：`terminate` 之后的 `run_terminated` 会走应用层的
    /// 互通用例，而产品实现的凭据端口（`ManagerRunCredentials::state`）会先做一次
    /// **只读**的仓储一致性检查，用来回答“这台机器当前会话代次是多少”。这次读盘
    /// 不能省：没有它，本方法只能信任调用方给的代次，无法识破已换代/已删除的机器。
    /// 它也不改变调用者的事实地位：该读只用于判新旧，不作为存活证明，也不写回
    /// 任何状态；真正的权威仍是引擎给出的终态与 `RunSessionAuthority::terminate`。
    /// 约束是“短且只读”：这里不得执行安装、扫描目录、等待界面或获取跨进程锁。
    fn session_terminated(&self, machine_id: uuid::Uuid, generation: u64) {
        let machine = MachineId::from_uuid(machine_id);
        self.authority.terminate(machine, generation);
        // 终态事实一到就按代次撤销内存预留证据，不依赖之后是否有人 observe/stop；
        // 旧代次的迟到回调不会清掉更高代次的新记录。
        self.session_memory
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .end_session(machine, generation);
        // 装配层还在就关端口；已经析构就不必：端口随适配器的析构释放。
        if let Some(listener) = self.listener.upgrade() {
            listener.run_terminated(machine, generation);
        }
    }
}

/// 启动/接管成功后一次“引擎已配置”的接线快照。
struct RunSessionWiring {
    /// 引擎唯一可写的存活事实端口。
    authority: Arc<dyn RunSessionAuthority>,
}

/// 一条按会话代次绑定的来宾内存预留记录。
///
/// `active=false` 表示本次启动请求已经发出（包括不确定/超时返回路径），但仍未由
/// 受控 Running/Paused 观测确认占用；只有 `active=true` 才可能作为关机后释放证据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionMemoryReservation {
    memory_mib: u64,
    active: bool,
}

/// 按机器与代次维护会话内存预留及终态水位。
///
/// 为什么按 `(machine, generation)` 而不是只按机器：旧代次的迟到预留/终态回调
/// 不能覆盖或清掉新代次记录；同一代次的释放证据必须能与运行记录中的代次精确对应。
/// 为什么需要终态水位：监督线程可能在 `RuntimeEngine::start` 返回前就结束并触发
/// 终态回调；若之后才补写预留，就会留下“已结束会话仍占用内存”的幽灵证据。水位
/// 记录最高已结束代次，拒绝任何迟到或先到的写入，同时允许更高代次的新会话。
#[derive(Debug, Default)]
struct SessionMemoryTable {
    reservations: HashMap<(MachineId, u64), SessionMemoryReservation>,
    ended_generation: HashMap<MachineId, u64>,
}

/// 单台机器在某次读取瞬间的会话内存表快照（预留按代次排序，水位原样）。
///
/// 预检比较测量前后的完整快照，任何登记/激活/清理/终态水位变化都会被视为
/// 生命周期变化。
#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionMemoryTableSnapshot {
    reservations: Vec<(u64, u64, bool)>,
    ended_generation: Option<u64>,
}

impl SessionMemoryTableSnapshot {
    /// 该代次是否已被终态水位覆盖。
    fn is_ended(&self, generation: u64) -> bool {
        self.ended_generation
            .is_some_and(|ended| generation <= ended)
    }

    /// 读取某代次已激活的释放内存。
    fn active_memory(&self, generation: u64) -> Option<u64> {
        if self.is_ended(generation) {
            return None;
        }
        self.reservations
            .iter()
            .find(|(candidate, _, active)| *candidate == generation && *active)
            .map(|(_, memory_mib, _)| *memory_mib)
    }
}

/// 会话生命周期快照：控制句柄、持久化运行记录、内存表三者一起用于前后比较。
/// 当前受控会话的真实进程身份/存活证据。
///
/// `Live` 必须由系统进程表返回与运行许可记录的 PID **和启动时间**同时一致；
/// 仅 PID 存在、启动时间缺失/不符、进程表不可用或缺许可均不得视为存活。
#[derive(Debug, Clone, PartialEq, Eq)]
enum SessionProcessState {
    /// 没有本进程受控会话需要核验（停机或无控制句柄）。
    Absent,
    /// 记录中的 PID 与启动时间均被当前系统进程证明仍是同一个进程。
    Live { pid: u32, start_time: u64 },
    /// 进程已不在，或同 PID 的当前进程启动时间不符（旧进程已退出）。
    Gone,
    /// 缺少 PID/启动时间、许可矛盾或进程表不可用，无法证明存活。
    Unverified,
}

/// 会话生命周期快照：控制句柄、持久化运行记录、真实进程身份/存活与
/// 内存表预留/终态水位一起用于宿主测量前后的比较。
#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionLifecycleSnapshot {
    control: ControlHandle,
    record: Option<(u64, RunSessionPhase)>,
    process: SessionProcessState,
    memory: SessionMemoryTableSnapshot,
}

impl SessionLifecycleSnapshot {
    /// 只有同一活跃受控代次仍占用预留且真实进程身份已确认存活时，才返回
    /// 关机后将释放的内存；未确认/已退出一律不能加回。
    fn release_mib(&self) -> Option<u64> {
        if !matches!(self.control, ControlHandle::InProcess) {
            return None;
        }
        if !matches!(self.process, SessionProcessState::Live { .. }) {
            return None;
        }
        let (generation, phase) = self.record?;
        if phase == RunSessionPhase::Exited {
            return None;
        }
        self.memory.active_memory(generation)
    }

    /// 给出运行中控制会话的进程/生命周期阻断原因；停机时返回 None。
    fn process_blocker(&self) -> Option<&'static str> {
        match self.control {
            ControlHandle::None => None,
            ControlHandle::InProcess => match self.process {
                SessionProcessState::Live { .. } => None,
                SessionProcessState::Gone => Some(
                    "检测到运行进程已不在或身份不匹配（可能处于监督线程尚未结算的过渡窗口）；未执行关机，请刷新状态后重试",
                ),
                SessionProcessState::Unverified => Some(
                    "无法确认当前运行进程身份与存活（缺少启动时间、记录矛盾或进程表不可用）；拒绝预检，未执行关机",
                ),
                SessionProcessState::Absent => {
                    Some("当前控制会话缺少可核验的进程身份；拒绝预检，未执行关机")
                }
            },
            ControlHandle::Adopted => {
                Some("当前进程没有该虚拟机的控制句柄，不能执行重启预检；未执行关机")
            }
            ControlHandle::Unconfirmed => {
                Some("无法确认当前虚拟机是否仍在运行，不能执行重启预检；未执行关机")
            }
        }
    }
}

impl SessionMemoryTable {
    /// 某代次是否已有可信终态，迟到的预留/激活都不能越过这个事实。
    fn is_ended(&self, machine: MachineId, generation: u64) -> bool {
        self.ended_generation
            .get(&machine)
            .is_some_and(|ended| generation <= *ended)
    }

    /// 在发出真实启动请求前登记实际来宾内存；此时只保持未激活，不能用于预检释放。
    fn track_launch(&mut self, machine: MachineId, generation: u64, memory_mib: u64) {
        if self.is_ended(machine, generation) {
            return;
        }
        self.reservations.insert(
            (machine, generation),
            SessionMemoryReservation {
                memory_mib,
                active: false,
            },
        );
    }

    /// 由启动成功或受控 Running/Paused 观测确认占据内存；已结束/更旧代次拒绝激活。
    fn activate(&mut self, machine: MachineId, generation: u64) -> bool {
        if self.is_ended(machine, generation) {
            self.reservations.remove(&(machine, generation));
            return false;
        }
        match self.reservations.get_mut(&(machine, generation)) {
            Some(record) => {
                record.active = true;
                true
            }
            None => false,
        }
    }

    /// 启动前确认未创建进程时丢弃尚未激活的本次预留。
    fn discard_launch(&mut self, machine: MachineId, generation: u64) {
        let key = (machine, generation);
        if self
            .reservations
            .get(&key)
            .is_some_and(|record| !record.active)
        {
            self.reservations.remove(&key);
        }
    }

    /// 终态事实到达：记录水位并清掉同代次/更旧代次的预留，旧代次迟到回调不会
    /// 清掉更高代次的新记录。
    fn end_session(&mut self, machine: MachineId, generation: u64) {
        let ended = self.ended_generation.entry(machine).or_insert(0);
        if generation > *ended {
            *ended = generation;
        }
        self.reservations
            .retain(|(candidate, candidate_generation), _| {
                *candidate != machine || *candidate_generation > generation
            });
    }

    /// 只清理指定代次的记录（例如无控制句柄的 Adopted 会话），不写终态水位。
    fn clear_generation(&mut self, machine: MachineId, generation: u64) {
        self.reservations.remove(&(machine, generation));
    }

    /// 生成某机器的排序快照，供预检在测量前后比较生命周期是否变化。
    fn snapshot(&self, machine: MachineId) -> SessionMemoryTableSnapshot {
        let mut reservations: Vec<(u64, u64, bool)> = self
            .reservations
            .iter()
            .filter(|((candidate, _), _)| *candidate == machine)
            .map(|((_, generation), record)| (*generation, record.memory_mib, record.active))
            .collect();
        reservations.sort_unstable();
        SessionMemoryTableSnapshot {
            reservations,
            ended_generation: self.ended_generation.get(&machine).copied(),
        }
    }

    /// 测试辅助：原子读取某代次已激活的释放证据；终态水位或代次不符返回 None。
    #[cfg(test)]
    fn active_memory(&self, machine: MachineId, generation: u64) -> Option<u64> {
        if self.is_ended(machine, generation) {
            return None;
        }
        self.reservations
            .get(&(machine, generation))
            .filter(|record| record.active)
            .map(|record| record.memory_mib)
    }
}

/// 工作台运行引擎。`runtime` 也暴露给 Manager 的控制台路由使用。
pub struct WorkbenchEngine {
    runtime: Arc<RuntimeEngine>,
    data_root: PathBuf,
    host: HostPlatform,
    /// 装配层注入的授权端口；未注入时任何代次都不被确认（fail closed）。
    run_session: Mutex<Option<RunSessionWiring>>,
    /// 按会话代次维护的本进程来宾内存预留表。
    ///
    /// 为什么需要：重启前预检在旧会话仍在运行时测量系统可用提交内存，旧会话按全额
    /// 预留的来宾内存会在关机后释放。记录绑定真实启动代次与内存，只有受控会话已
    /// 确认占用、且运行记录仍显示该代次未退出时才作为释放证据；终态回调立即按代次
    /// 清理。不会估算或扣除其他进程占用，也不会把未知释放量算成正数。
    session_memory: Arc<Mutex<SessionMemoryTable>>,
    /// 宿主事实探测（含可选 WHPX 临时分区自检）；测试可人工调度并在测量期间
    /// 改变会话生命周期。测量全程不持有 `session_memory` 锁。
    host_facts_probe: Arc<HostFactsProbe>,
    /// 读取控制句柄与运行许可记录；测试可人工调度来模拟监督线程过渡窗口。
    session_facts_probe: Arc<SessionFactsProbe>,
    /// 进程身份/存活探测；生产使用系统进程表，测试可调度 PID 复用/退出。
    process_identity_probe: Arc<ProcessIdentityProbe>,
}

impl WorkbenchEngine {
    /// 绑定一个数据根。不启动任何进程，也不创建目录。
    pub fn new(data_root: PathBuf, host: HostPlatform) -> Self {
        let runtime = Arc::new(RuntimeEngine::new(data_root.clone()));
        let runtime_facts = runtime.clone();
        let session_facts_probe: Arc<SessionFactsProbe> = Arc::new(move |machine| {
            let uuid = machine.as_uuid();
            let control = runtime_facts.control_handle(uuid);
            let record = runtime_facts.session_record(uuid).ok().flatten();
            (control, record)
        });
        Self {
            runtime,
            data_root,
            host,
            run_session: Mutex::new(None),
            session_memory: Arc::new(Mutex::new(SessionMemoryTable::default())),
            host_facts_probe: Arc::new(|root, cancel, run_partition_check| {
                crate::restore::probe_host_facts(root, cancel, run_partition_check)
            }),
            session_facts_probe,
            process_identity_probe: Arc::new(taovm_stambha::process::probe_process),
        }
    }

    /// 在真实启动请求发出前登记本次投影请求的实际来宾内存（未激活）。
    fn track_session_launch(&self, machine: MachineId, generation: u64, memory_mib: u64) {
        self.session_memory
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .track_launch(machine, generation, memory_mib);
    }

    /// 由启动成功或受控 Running/Paused 观测确认该代次正在占用登记的内存。
    ///
    /// 返回 false 表示该代次已经结束或没有匹配的启动记录，调用方不能把它当作
    /// 有效运行会话。恢复/接管只补写原启动请求记录的内存，不猜测新值。
    fn activate_session_memory(&self, machine: MachineId, generation: u64) -> bool {
        self.session_memory
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .activate(machine, generation)
    }

    /// 启动明确未创建进程时丢弃尚未激活的预留，避免残留影响后续预检。
    fn discard_session_launch(&self, machine: MachineId, generation: u64) {
        self.session_memory
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .discard_launch(machine, generation);
    }

    /// 终态事实（回调/观测/确认退出）按代次清理预留并推进水位。
    fn mark_session_ended(&self, machine: MachineId, generation: u64) {
        self.session_memory
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .end_session(machine, generation);
    }

    /// 无控制句柄的 Adopted 会话只清理指定代次，不记终态水位。
    fn clear_session_memory(&self, machine: MachineId, generation: u64) {
        self.session_memory
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear_generation(machine, generation);
    }

    /// 生成一次会话生命周期快照（不自耗宿主测量）：控制句柄、持久化运行记录的
    /// 代次/阶段，以及内存表中该机器的预留与终态水位。
    ///
    /// 预检在宿主探测前后各取一次并在完成后比较：测量期间来宾退出、换代会
    /// 置位终态水位或改变记录时快照必不相等，预检直接拒绝而不是拿旧释放量继续。
    fn session_lifecycle_snapshot(&self, machine: MachineId) -> SessionLifecycleSnapshot {
        let table = self
            .session_memory
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.session_lifecycle_snapshot_with(&table, machine)
    }

    /// 在已持有的内存表快照下读取外部事实并组装生命周期快照。
    ///
    /// 持锁只覆盖短读取（句柄检查与小型运行记录），绝不跨宿主探测/WHPX 自检
    /// 等待；终态回调随后被阻塞片刻但不会与快照交错。
    fn session_lifecycle_snapshot_with(
        &self,
        table: &SessionMemoryTable,
        machine: MachineId,
    ) -> SessionLifecycleSnapshot {
        let (control, session_record) = (self.session_facts_probe)(machine);
        let process = self.capture_process_state(control, session_record.as_ref());
        let record = session_record
            .as_ref()
            .map(|record| (record.generation, record.phase));
        SessionLifecycleSnapshot {
            control,
            record,
            process,
            memory: table.snapshot(machine),
        }
    }

    /// 依据同一份运行许可记录的 PID + 启动时间核对真实进程身份/存活。
    ///
    /// 不以 PID 存在代替真实身份：启动时间缺失/不符、记录阶段已退出却仍存活、
    /// 许可缺失或探测不可用全部落成 `Unverified`/`Gone`，由预检拒绝。
    fn capture_process_state(
        &self,
        control: ControlHandle,
        record: Option<&RunSessionRecord>,
    ) -> SessionProcessState {
        if !matches!(control, ControlHandle::InProcess) {
            return SessionProcessState::Absent;
        }
        let Some(record) = record else {
            return SessionProcessState::Unverified;
        };
        if record.phase == RunSessionPhase::Exited {
            return SessionProcessState::Unverified;
        }
        let Some(pid) = record.pid else {
            return SessionProcessState::Unverified;
        };
        let Some(expected_start) = record.process_start_time else {
            return SessionProcessState::Unverified;
        };
        match (self.process_identity_probe)(pid) {
            taovm_stambha::process::ProcessProbe::NotRunning => SessionProcessState::Gone,
            taovm_stambha::process::ProcessProbe::Unavailable { .. } => {
                SessionProcessState::Unverified
            }
            taovm_stambha::process::ProcessProbe::Running(identity) => match identity.start_time {
                Some(actual) if actual == expected_start => SessionProcessState::Live {
                    pid,
                    start_time: expected_start,
                },
                Some(_) => SessionProcessState::Gone,
                None => SessionProcessState::Unverified,
            },
        }
    }

    /// 接线：引擎的唯一授权端口 + 终态后的应用层收敛。
    ///
    /// 只应由装配层在 `Manager::open` 里调用一次。为什么不是构造参数：引擎先于
    /// 互通适配器建立（控制台路由需要它），而终态回调要用适配器关端口。
    ///
    /// 桥里只存监听者的弱引用（见 [`TerminalBridge`]），因此本调用不会把装配层
    /// 与引擎绑成 Arc 环，`Manager` 仍可正常析构。
    pub fn attach_run_session(
        &self,
        authority: Arc<dyn RunSessionAuthority>,
        listener: Arc<dyn RunTerminationListener>,
    ) {
        self.runtime
            .set_terminal_observer(Arc::new(TerminalBridge::new(
                authority.clone(),
                listener,
                self.session_memory.clone(),
            )));
        *self
            .run_session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(RunSessionWiring { authority });
    }

    /// 当前授权端口（若有）。
    fn authority(&self) -> Option<Arc<dyn RunSessionAuthority>> {
        self.run_session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .as_ref()
            .map(|wiring| wiring.authority.clone())
    }

    /// 记录“该代次已被引擎确认受控存活”。
    ///
    /// 失败只可能是代次 0（引擎不会产生）；这里不回滚已经成功的启动事实，
    /// 而是保持“未确认”状态：下次观察会重新确认，配对在此之前仍然阻断。
    fn confirm_live(&self, machine: MachineId, generation: u64) {
        if let Some(authority) = self.authority() {
            let _ = authority.confirm_live(machine, generation);
        }
    }

    /// `start` 返回后的确认：被拒绝说明这段运行在确认前已经结束。
    ///
    /// 为什么不能忽略：监督线程可能在 `runtime.start` 向调用方返回之前就写出终态
    /// （来宾立刻关机/崩溃），发放器此时已记下终止水位；把启动报成 `Running` 会让
    /// 仓储写成运行中，并让一个已终止的代次重新获得配对授权。
    ///
    /// 返回 `Unverified` 而不是“失败”是准确的：进程可能已走，也可能仍在（停止未
    /// 确认回收），必须由观察结算，不能宣称成功，也不能假装从未启动。
    fn confirm_start_live(&self, machine: MachineId, generation: u64) -> Result<(), EngineError> {
        let Some(authority) = self.authority() else {
            return Ok(());
        };
        authority
            .confirm_live(machine, generation)
            .map_err(|error| {
                engine_error(
                    EngineErrorCode::Unverified,
                    format!("运行代次在启动返回前已结束：{}", error.message()),
                    Some("刷新状态让引擎观察后结算；不要用这个代次开始配对".to_owned()),
                )
            })
    }

    /// 废止某代次的授权；只清同代次，迟到的旧终态不会抹掉新会话。
    fn terminate(&self, machine: MachineId, generation: u64) {
        if let Some(authority) = self.authority() {
            authority.terminate(machine, generation);
        }
    }

    /// 观测结果是否仍能证明“受本进程控制”。
    ///
    /// 只有本进程持有 QMP 控制句柄，且引擎报告运行/暂停时才算；`Adopted`
    /// （重开后只能观察）、`Unconfirmed`（许可无法证明）与已退出都不能继续
    /// 持有配对授权。
    fn confirmed_survives(&self, machine: MachineId, state: &RunState) -> bool {
        matches!(state, RunState::Running | RunState::Paused)
            && matches!(
                self.runtime.control_handle(machine.as_uuid()),
                ControlHandle::InProcess
            )
    }

    /// 当前运行引擎的网络范围。与能力报告分开：能力是机器级，网络范围是引擎级，
    /// 用来在保存配置前阻断不支持的模式。
    pub fn supported_networks(&self) -> NetworkScope {
        NetworkScope::nat_only()
    }

    /// 运行时引擎句柄；Manager 用它复用同一路 QMP 控制台。
    pub fn runtime(&self) -> &Arc<RuntimeEngine> {
        &self.runtime
    }

    /// 当前宿主是否在本引擎的验收范围内。
    fn host_supported(&self) -> bool {
        self.host == HostPlatform::WindowsX64
    }

    /// 把领域值翻译成引擎请求。失败时返回 `None`，由调用方给出具体不可用原因。
    fn run_request(
        &self,
        machine_id: taovm_domain::MachineId,
        generation: u64,
        spec: &MachineSpec,
        runtime: &RuntimeLock,
        whpx_ready: bool,
    ) -> Option<RunRequest> {
        let FirmwareSelection::RuntimeDefault = runtime.firmware else {
            // 用户覆盖固件是另一条引导链；安装记录只描述默认链。让它进入启动
            // 需要重新准备与单独验收，不能靠“文件哈希对得上”就放行。
            return None;
        };
        Some(RunRequest {
            machine_id: machine_id.as_uuid(),
            generation,
            cpus: u32::from(spec.cpu_count),
            memory_mib: spec.memory_mib,
            runtime_manifest_sha256: runtime.manifest_sha256.as_str().to_owned(),
            firmware_edk2_code: runtime.firmware_digests.edk2_code.as_str().to_owned(),
            firmware_edk2_vars: runtime
                .firmware_digests
                .edk2_vars
                .as_ref()
                .map(|digest| digest.as_str().to_owned()),
            network_nat: spec.network == NetworkMode::Nat,
            whpx_ready,
            macos_tools: None,
        })
    }

    /// 计算一次启动能力结论；`run_partition_check` 只在关机前完整启动预检中为 true。
    ///
    /// 为什么 InProcess 会话也不能跳过这段：持有 QMP 只证明当前进程能控制现在，
    /// 不证明停机后能按待生效投影重新启动。待生效内存超过可提交内存、WHPX 临时分区
    /// 自检失败或启动计划不再成立时，必须在关机前给出不可用原因。能力探测（false）
    /// 保持只读不创建临时分区，但同样检查可提交内存，避免把明显不足的资源报告为可用。
    fn start_capability_status(
        &self,
        request: &ProbeRequest,
        run_partition_check: bool,
        cancel: &CancelToken,
    ) -> CapabilityStatus {
        let mut blockers = Vec::new();
        if !self.host_supported() {
            blockers.push(format!(
                "当前宿主（{}）尚未纳入运行引擎验收范围",
                self.host.label()
            ));
        }
        if request.spec.guest.family != GuestFamily::Macos
            || request.spec.guest.arch != GuestArch::Aarch64
        {
            blockers.push(format!(
                "当前运行引擎只支持 macOS ARM64，来宾为 {} {}",
                request.spec.guest.family,
                request.spec.guest.arch.label()
            ));
        }
        let mut evidence = None;
        let mut whpx_ready = false;
        // 测量前只取短生命周期快照，不持有内存表锁去做宿主探测。宿主探测完成
        // 后重新核验仍是同一活跃受控代次；期间退出/换代/被接管则拒绝且不关机。
        let before_session = self.session_lifecycle_snapshot(request.machine_id);
        if let Some(reason) = before_session.process_blocker() {
            blockers.push(reason.to_owned());
        }
        if blockers.is_empty() {
            let probe_result =
                (self.host_facts_probe)(&self.data_root, cancel, run_partition_check);
            let after_session = self.session_lifecycle_snapshot(request.machine_id);
            if after_session.process != before_session.process {
                let reason = match after_session.process {
                    SessionProcessState::Gone => {
                        "预检期间运行进程已退出或身份不符（可能处于监督线程尚未结算的过渡窗口）；未执行关机，请刷新状态后重试"
                    }
                    SessionProcessState::Unverified => {
                        "预检期间无法确认运行进程身份与存活；拒绝预检，未执行关机，请刷新状态后重试"
                    }
                    _ => {
                        "预检期间虚拟机运行生命周期已变化（可能已退出、重启或被接管）；未执行关机，请刷新状态后重试"
                    }
                };
                blockers.push(reason.to_owned());
            } else if after_session != before_session {
                blockers.push(
                    "预检期间虚拟机运行生命周期已变化（可能已退出、重启或被接管）；未执行关机，请刷新状态后重试"
                        .to_owned(),
                );
            } else {
                match probe_result {
                    Ok(facts) => {
                        let whpx_api = facts.whpx_api_present == Some(true);
                        if !whpx_api {
                            blockers.push(format!(
                                "WHPX 尚未确认可用：{}",
                                facts.note.clone().unwrap_or_else(|| {
                                    "宿主探测未报告 Windows Hypervisor Platform".to_owned()
                                })
                            ));
                        }
                        if run_partition_check {
                            whpx_ready = whpx_api
                                && facts.whpx_partition_passed == Some(true)
                                && facts.whpx_partition_released;
                            if whpx_api && !whpx_ready {
                                let detail = facts
                                    .whpx_partition_detail
                                    .clone()
                                    .or_else(|| facts.note.clone())
                                    .unwrap_or_else(|| {
                                        "临时 WHPX 分区未创建、未通过或未释放".to_owned()
                                    });
                                blockers.push(format!("WHPX 临时分区自检未通过：{detail}"));
                            }
                        }
                        let released_mib = before_session.release_mib().unwrap_or(0);
                        if let Some(reason) = memory_blocker_with_release(
                            facts.commit_available_mib,
                            released_mib,
                            request.spec.memory_mib,
                        ) {
                            blockers.push(reason);
                        }
                    }
                    Err(error) => blockers.push(format!("宿主探测未完成：{}", error.message())),
                }
            }
        }
        if blockers.is_empty() {
            let run = self.run_request(
                request.machine_id,
                0,
                &request.spec,
                &request.runtime,
                whpx_ready,
            );
            match run {
                None => blockers.push(
                    "绑定的固件来源是用户覆盖；正常运行只接受与安装记录一致的默认固件链".to_owned(),
                ),
                Some(run) => match self.runtime.preflight(&run) {
                    Ok(summary) => evidence = Some(summary.evidence()),
                    Err(error) => {
                        let mut text = error.to_string();
                        if let Some(remedy) = error.diagnostic.remediation.as_deref() {
                            text.push('；');
                            text.push_str(remedy);
                        }
                        blockers.push(text);
                    }
                },
            }
            // 启动计划预检期间也可能发生终态/换代；最终返回前再核验一次。
            if blockers.is_empty()
                && self.session_lifecycle_snapshot(request.machine_id) != before_session
            {
                blockers.push(
                    "预检期间虚拟机运行生命周期已变化（可能已退出、重启或被接管）；未执行关机，请刷新状态后重试"
                        .to_owned(),
                );
            }
        }
        match (&evidence, blockers.is_empty()) {
            (Some(evidence), true) => CapabilityStatus::available(evidence.clone())
                .unwrap_or(CapabilityStatus::Unverified),
            _ => CapabilityStatus::unavailable(
                blockers.join("；"),
                Some("完成全新安装并保持运行时/固件绑定不变后再启动".to_owned()),
            ),
        }
    }

    /// 组装带引擎来源的能力报告；来源失败时退回未验证而不是伪造可用。
    fn report_from_entries(
        &self,
        request: &ProbeRequest,
        entries: Vec<CapabilityEntry>,
    ) -> CapabilityReport {
        let source = CapabilitySource::new(ENGINE_NAME, ENGINE_VERSION)
            .map(|source| source.with_runtime(request.runtime.runtime));
        match source {
            Ok(source) => CapabilityReport::from_engine(source, entries)
                .unwrap_or_else(|_| CapabilityReport::unverified()),
            Err(_) => CapabilityReport::unverified(),
        }
    }

    /// 能力报告：把“这台机器现在能不能启动”写成可复核的结论。
    ///
    /// 设计约束：只读、不取 recovery 锁、不启动进程、不创建临时分区（完整分区自检
    /// 只在显式 `preflight_start` 与真正启动时执行）。即使本进程持有运行中会话的 QMP
    /// 句柄，也不把启动能力短路标成可用：启动能力必须根据本次待生效投影重新核对，
    /// 否则界面会拿过期的“可启动”报告允许先关机再失败。
    fn capability_report(&self, request: &ProbeRequest) -> CapabilityReport {
        match self.runtime.control_handle(request.machine_id.as_uuid()) {
            ControlHandle::InProcess => {
                let start = self.start_capability_status(request, false, &CancelToken::new());
                return self.control_report(request, ControlState::InProcess, Some(start));
            }
            ControlHandle::Adopted => {
                return self.control_report(request, ControlState::Adopted, None);
            }
            ControlHandle::Unconfirmed => {
                return self.control_report(request, ControlState::Unconfirmed, None);
            }
            ControlHandle::None => {}
        }
        let start_status = self.start_capability_status(request, false, &CancelToken::new());
        let mut entries = vec![CapabilityEntry {
            id: CapabilityId::MachineStart,
            status: start_status.clone(),
        }];
        // 暂停/继续/关机与启动共用同一路 QMP 会话；启动闸门通过才可能控制。
        for id in [CapabilityId::MachinePause, CapabilityId::MachineStop] {
            let status = match &start_status {
                CapabilityStatus::Available { evidence } => {
                    CapabilityStatus::available(format!("同一 QMP 会话支持控制命令（{evidence}）"))
                        .unwrap_or(CapabilityStatus::Unverified)
                }
                CapabilityStatus::Unavailable { reason, remedy } => {
                    CapabilityStatus::unavailable(reason.clone(), remedy.clone())
                }
                CapabilityStatus::Unverified => CapabilityStatus::Unverified,
            };
            entries.push(CapabilityEntry { id, status });
        }
        self.report_from_entries(request, entries)
    }

    /// 基于控制面事实的报告：明确区分“本进程能控制”与“只能观察”。
    ///
    /// 为什么不用“启动证据”推导暂停/关机：启动能力描述的是引擎能力，而重开后
    /// 一个仍在运行的 QEMU 可能没有控制句柄；把两者绑在一起会让界面在关机必失败
    /// 时仍然放行按钮。InProcess 时启动能力使用外部提供的真实启动预检结论，控制
    /// 能力才由本进程持有 QMP 会话推导。
    fn control_report(
        &self,
        request: &ProbeRequest,
        state: ControlState,
        start_override: Option<CapabilityStatus>,
    ) -> CapabilityReport {
        let (start, control) = match state {
            ControlState::InProcess => (
                start_override.unwrap_or_else(|| {
                    CapabilityStatus::unavailable(
                        "启动能力尚未通过检查",
                        Some("刷新能力后再启动".to_owned()),
                    )
                }),
                CapabilityStatus::available(
                    "本进程持有同一路 QMP 会话，暂停/继续/重启/关机可以执行",
                )
                .unwrap_or(CapabilityStatus::Unverified),
            ),
            ControlState::Adopted => {
                let reason = "重开后没有控制句柄：一个绑定的 QEMU 仍在运行，只能观察";
                let remedy =
                    Some("在系统中关闭该 QEMU 后刷新状态；TaoVM 不会按 PID 终止进程".to_owned());
                (
                    CapabilityStatus::unavailable(
                        format!("{reason}；不能启动第二台"),
                        remedy.clone(),
                    ),
                    CapabilityStatus::unavailable(
                        format!("{reason}；不能暂停、继续、重启或关机"),
                        remedy,
                    ),
                )
            }
            ControlState::Unconfirmed => {
                let reason = "启动许可无法证明，无法确认这台机器当前是否在运行";
                let remedy = Some(
                    "确认系统进程表里没有该 QEMU 后，用机器右键菜单的「放弃未确认运行…」写回退出"
                        .to_owned(),
                );
                (
                    CapabilityStatus::unavailable(reason, remedy.clone()),
                    CapabilityStatus::unavailable(reason, remedy),
                )
            }
        };
        let mut entries = vec![CapabilityEntry {
            id: CapabilityId::MachineStart,
            status: start,
        }];
        for id in [CapabilityId::MachinePause, CapabilityId::MachineStop] {
            entries.push(CapabilityEntry {
                id,
                status: control.clone(),
            });
        }
        self.report_from_entries(request, entries)
    }
}

impl EngineGateway for WorkbenchEngine {
    /// 网络能力按引擎解释：preview.3 启动计划固定 `-netdev user`，所以只支持
    /// NAT；桥接/仅主机/断开在后续阶段实现前必须保存阶段就阻断。
    fn network_scope(&self) -> NetworkScope {
        self.supported_networks()
    }

    /// 同一引擎承载两条链路时的家族范围：
    /// - macOS ARM64：preview.3 固定用户态网络，只支持 NAT；
    /// - Linux x86_64：Ubuntu 路径固定 `-nic none`，只支持断开；
    /// - 其它家族：保持引擎级范围（当前为 NAT），不让不能启动的机器扩大选项。
    fn network_scope_for(&self, guest: GuestProfile) -> NetworkScope {
        if guest.family == GuestFamily::Linux && guest.arch == GuestArch::X86_64 {
            NetworkScope::disconnected_only()
        } else {
            self.supported_networks()
        }
    }

    /// 构建层面已接入真实引擎；但不等于“任何机器都能启动”。
    ///
    /// 把两者分开报给 CLI/MCP：能力发现说“引擎已接入（Windows x64 验收范围）”，
    /// 每台机器的运行时、介质与回复安装证据仍由 `probe`/`start` 逐项门禁，失败
    /// 时由用例给出具体原因。不适用的宿主仍报不可用，避免在 macOS/Linux 上把
    /// 引擎说成可用。
    fn availability(&self) -> EngineAvailability {
        if !self.host_supported() {
            return EngineAvailability::unavailable(
                "当前宿主不在已验收的运行引擎范围内",
                "运行引擎只在 Windows x64 上验收；其他宿主需要单独实现与验收",
            );
        }
        EngineAvailability {
            available: true,
            message: "运行引擎已接入（Windows x64）；每台机器仍需通过运行时、介质与安装证据检查"
                .to_owned(),
            hint: None,
        }
    }

    /// 当前正常运行引擎只把 CPU 与内存放入实际启动请求；其他“下次启动”字段
    /// 不能被宣称为已应用。
    fn supported_pending_fields(&self) -> &'static [ConfigField] {
        SUPPORTED_PENDING_FIELDS
    }

    /// Ubuntu x64 的外部引擎按启动快照消费 CPU/内存/受限 Tools 字段；
    /// 其它家族保持 macOS 正常运行引擎的消费范围。
    fn supported_pending_fields_for(&self, guest: GuestProfile) -> &'static [ConfigField] {
        if guest.family == GuestFamily::Linux && guest.arch == GuestArch::X86_64 {
            UBUNTU_SUPPORTED_PENDING_FIELDS
        } else {
            SUPPORTED_PENDING_FIELDS
        }
    }

    /// 机器级能力探测；失败也返回报告（见 [`Self::capability_report`]）。
    fn probe(&self, request: &ProbeRequest) -> Result<CapabilityReport, EngineError> {
        Ok(self.capability_report(request))
    }

    /// 关机前的完整启动预检：执行与 start 相同的宿主事实（含临时 WHPX 分区
    /// 自检）、可提交内存、运行时/固件/启动计划检查，但不写启动许可、不 spawn。
    /// 运行中会话的 QMP 句柄不能作为可重启证据，本方法独立评估待生效投影。
    fn preflight_start(
        &self,
        request: &ProbeRequest,
        cancel: &CancelToken,
    ) -> Result<CapabilityReport, EngineError> {
        let status = self.start_capability_status(request, true, cancel);
        Ok(self.report_from_entries(
            request,
            vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status,
            }],
        ))
    }

    /// 启动已安装到 `Ready` 的机器。显式 Tools 输入只传给本次运行，仍经过相同
    /// 宿主、资源、固件和已安装状态门禁；不改变后续启动的默认输入。
    ///
    /// WHPX 在每次启动前重新确认：静态 API 存在不等于临时分区能建立，而后者是
    /// 真实 QEMU 能否使用 WHPX 的证据。确认失败会返回 `Rejected`（明确未执行），
    /// 服务回退到已关机并展示原因。
    fn start(&self, request: &StartRequest) -> Result<EngineObservation, EngineError> {
        let facts = crate::restore::probe_host_facts(&self.data_root, &CancelToken::new(), true)
            .map_err(|error| {
                engine_error(
                    EngineErrorCode::Rejected,
                    format!("启动前宿主确认未完成：{}", error.message()),
                    error.hint().map(str::to_owned),
                )
            })?;
        let whpx_ready = facts.whpx_api_present == Some(true)
            && facts.whpx_partition_passed == Some(true)
            && facts.whpx_partition_released;
        // 资源不足在启动之前就拒绝：QEMU 的共享内存后端会按全额预留，先碰磁盘/
        // 启动进程只会把一个可预见的失败变成“启动到一半”。
        if let Some(reason) = memory_blocker(facts.commit_available_mib, request.spec.memory_mib) {
            return Err(engine_error(
                EngineErrorCode::Rejected,
                reason,
                Some("关闭占用内存的程序或降低来宾内存后重试；没有写入或启动任何东西".to_owned()),
            ));
        }
        let Some(mut run) = self.run_request(
            request.machine_id,
            request.generation,
            &request.spec,
            &request.runtime,
            whpx_ready,
        ) else {
            return Err(EngineError::new(
                EngineErrorCode::Rejected,
                "绑定固件不是安装时使用的默认链，不能以正常运行方式启动",
            )
            .with_hint("恢复安装时的固件绑定，或重新准备这台机器"));
        };
        run.macos_tools = request.macos_tools.as_ref().map(|input| {
            taovm_install::macos_tools_media::MacosToolsInput {
                archive: input.archive.clone(),
                archive_sha256: input.archive_sha256.clone(),
                installer: input.installer.clone(),
                installer_sha256: input.installer_sha256.clone(),
                machine_id: request.machine_id.as_uuid(),
                host_fingerprint: input.host_fingerprint.clone(),
                tools_port: input.tools_port,
            }
        });
        // 在发出真实启动请求前记录本次实际内存请求（尚未激活）；即使引擎进入
        // 超时/不确定错误路径，后续观测恢复 Running 时仍能按同一代次补齐证据。
        self.track_session_launch(
            request.machine_id,
            request.generation,
            request.spec.memory_mib,
        );
        let report = match self
            .runtime
            .start(&run, taovm_install::InstallCancelToken::new())
        {
            Ok(report) => report,
            Err(failure) => {
                let may_have_started = failure.may_have_started;
                let error = map_start_failure(failure);
                if !may_have_started {
                    self.discard_session_launch(request.machine_id, request.generation);
                }
                return Err(error);
            }
        };
        // 启动成功 = 进程已 spawn、QMP 已握手、代次已固定，且控制句柄就在本进程里；
        // 这正是“受控且存活”的定义，因此在这里确认代次，配对此后才能签发秘密。
        // 但确认可能被拒绝（该代次在返回前已终止），那时不能把 Running 报给上层，
        // 也不能保留任何可被预检误用的释放证据。
        if let Err(error) = self.confirm_start_live(request.machine_id, report.generation) {
            self.mark_session_ended(request.machine_id, report.generation);
            return Err(error);
        }
        if !self.activate_session_memory(request.machine_id, report.generation) {
            self.mark_session_ended(request.machine_id, report.generation);
            return Err(engine_error(
                EngineErrorCode::Unverified,
                "运行代次在启动确认前已结束",
                Some("刷新状态让引擎观察后结算；不要用这个代次开始配对".to_owned()),
            ));
        }
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            report.generation,
            engine_label(&report.engine_sha256),
        )
        .with_detail(format!(
            "pid {}；QEMU argv {}…；控制台设备 {}；WHPX 临时分区自检通过",
            report.pid,
            short_hash(&report.args_sha256),
            report.console_device.as_deref().unwrap_or("默认")
        )))
    }

    /// 停止并返回真实退出事实。正常退出映射为 `Stopped`，异常退出映射为
    /// `Crashed`；没有“停止中”这种引擎状态。
    fn stop(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        match self
            .runtime
            .stop(request.machine_id.as_uuid(), request.generation)
        {
            Ok(exit) => {
                let state = if exit.reason.is_normal_stop() {
                    EngineState::Stopped
                } else {
                    EngineState::Crashed
                };
                // 引擎确认的退出事实（正常关机或崩溃）：本次运行的授权到此结束，
                // 同时按代次清理本代会话的内存预留记录，避免影响后续预检。
                // 与异步终态回调重复调用也是幂等的：`terminate` 只清同代次。
                self.terminate(request.machine_id, request.generation);
                self.mark_session_ended(request.machine_id, request.generation);
                Ok(
                    EngineObservation::from_engine(state, request.generation, ENGINE_NAME)
                        .with_detail(format!(
                            "退出码 {}；原因 {}；按句柄回收 {}",
                            exit.code
                                .map(|code| code.to_string())
                                .unwrap_or_else(|| "未知".to_owned()),
                            exit.reason.as_str(),
                            if exit.terminated { "是" } else { "否" }
                        )),
                )
            }
            Err(error) => Err(map_control_failure(error)),
        }
    }

    /// 暂停；必须由引擎确认 `running=false`。
    fn pause(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        self.runtime
            .pause(request.machine_id.as_uuid(), request.generation)
            .map_err(map_control_failure)?;
        Ok(EngineObservation::from_engine(
            EngineState::Paused,
            request.generation,
            ENGINE_NAME,
        ))
    }

    /// 继续；必须由引擎确认 `running=true`。
    fn resume(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        self.runtime
            .resume(request.machine_id.as_uuid(), request.generation)
            .map_err(map_control_failure)?;
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            request.generation,
            ENGINE_NAME,
        ))
    }

    /// 来宾复位；同一进程、同一代次。
    fn restart(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        self.runtime
            .restart(request.machine_id.as_uuid(), request.generation)
            .map_err(map_control_failure)?;
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            request.generation,
            ENGINE_NAME,
        ))
    }

    /// 观测：本进程有会话时问 QMP/看退出记录；否则只按持久化许可与进程身份
    /// 对账。无法证明时返回 `Unverified`，绝不猜测。
    fn observe(&self, request: &ObserveRequest) -> Result<EngineObservation, EngineError> {
        let observed = self
            .runtime
            .observe(request.machine_id.as_uuid(), request.generation)
            .map_err(map_observe_failure)?;
        // 授权跟着“控制事实”走，而不是跟着仓储里的会话记录走：
        // - 只有本进程仍持有控制句柄、且引擎报告运行/暂停，代次才算受控存活；
        // - 重开后只能观察（`Adopted`）、许可无法证明（`Unconfirmed`）、已退出
        //   与停止未确认回收（`Unverified`）都必须废止授权，否则一条不再受控的
        //   运行会继续持有配对能力。
        if self.confirmed_survives(request.machine_id, &observed.state) {
            self.confirm_live(request.machine_id, observed.generation);
            // 恢复/接管确认 Running/Paused 时按原启动请求代次补齐激活；如果启动
            // 返回路径曾经不确定或超时，预检不会漏掉真实占用中的内存。
            self.activate_session_memory(request.machine_id, observed.generation);
        } else if !matches!(observed.state, RunState::Starting) {
            self.terminate(request.machine_id, observed.generation);
            match observed.state {
                RunState::Exited(_) | RunState::Unverified => {
                    self.mark_session_ended(request.machine_id, observed.generation);
                }
                RunState::Running | RunState::Paused => {
                    // Adopted 会话没有本进程控制句柄，不能作为释放证据；只清理
                    // 同代次记录，不把它写成终态水位。
                    self.clear_session_memory(request.machine_id, observed.generation);
                }
                _ => {}
            }
        }
        observation_from(observed)
    }
}

/// 启动失败映射。
///
/// 关键规则：`may_have_started=false` 只说明“本次调用没有创建进程”，不等于
/// “这台机器现在没在运行”。许可无法证明时（`LaunchNotReconciled`）必须返回
/// `Unverified`，让服务保持启动意图并由观测决定真实状态。
fn map_start_failure(failure: RunStartFailure) -> EngineError {
    let message = failure.error.to_string();
    let hint = failure.error.diagnostic.remediation.clone();
    let code = if failure.may_have_started {
        EngineErrorCode::Failed
    } else {
        match failure.error.code() {
            taovm_restore::ErrorCode::LaunchNotReconciled
            | taovm_restore::ErrorCode::LaunchAlreadyPending => EngineErrorCode::Unverified,
            taovm_restore::ErrorCode::Cancelled => EngineErrorCode::Rejected,
            _ => EngineErrorCode::Rejected,
        }
    };
    engine_error(code, message, hint)
}

/// 控制失败映射。能证明“命令根本没执行”的归为 `Rejected`，其余归为 `Failed`
/// （后果未知，不能回退意图）。
fn map_control_failure(error: taovm_restore::Error) -> EngineError {
    let code = match error.code() {
        taovm_restore::ErrorCode::LaunchNotReconciled
        | taovm_restore::ErrorCode::StageTransitionInvalid
        | taovm_restore::ErrorCode::InvalidInput
        | taovm_restore::ErrorCode::LaunchAlreadyPending => EngineErrorCode::Rejected,
        _ => EngineErrorCode::Failed,
    };
    engine_error(
        code,
        error.to_string(),
        error.diagnostic.remediation.clone(),
    )
}

/// 观测失败映射：无法证明状态必须是 `Unverified`，不能伪装成“引擎不可用”而让
/// 上层重试成“已关机”。
fn map_observe_failure(error: taovm_restore::Error) -> EngineError {
    let code = match error.code() {
        taovm_restore::ErrorCode::LaunchNotReconciled => EngineErrorCode::Unverified,
        taovm_restore::ErrorCode::StageTransitionInvalid => EngineErrorCode::Rejected,
        _ => EngineErrorCode::Failed,
    };
    engine_error(
        code,
        error.to_string(),
        error.diagnostic.remediation.clone(),
    )
}

/// 宿主可提交内存不足以容纳来宾内存时的阻断原因。
///
/// 只比较已测得的 commit 可用量；未测得（None）时不假装足够，也不据此拒绝——
/// 真实分配会由 QEMU 的启动失败提供证据，且不能让 P06 探测缺口变成新的阻断。
fn memory_blocker(commit_available_mib: Option<u64>, requested_mib: u64) -> Option<String> {
    memory_blocker_with_release(commit_available_mib, 0, requested_mib)
}

/// 重启前预检的提交内存判断：只加回本机当前受控会话在关机后将释放的已记录预留。
///
/// 为什么不能直接拿当前 `commit_available` 比较：运行中 QEMU 已按全额预留来宾内存，
/// 这部分仍在系统可用提交之外，却会在停机后释放。这里只使用本进程成功启动时记录
/// 的来宾内存作为释放量，不估算、不扣除其他进程占用，也不根据宿主总量推算可用量；
/// 当前可用内存未测得时保持不阻断（与真实启动一致，由 QEMU 分配结果给出证据）。
fn memory_blocker_with_release(
    commit_available_mib: Option<u64>,
    released_by_current_session_mib: u64,
    requested_mib: u64,
) -> Option<String> {
    let available = commit_available_mib?;
    let after_release = available.saturating_add(released_by_current_session_mib);
    if requested_mib <= after_release {
        return None;
    }
    if released_by_current_session_mib > 0 {
        Some(format!(
            "宿主可提交内存不足：来宾需要 {requested_mib} MiB，关机后预计可用约 {after_release} MiB（当前可用约 {available} MiB，加上本机当前会话将释放约 {released_by_current_session_mib} MiB）"
        ))
    } else {
        Some(format!(
            "宿主可提交内存不足：来宾需要 {requested_mib} MiB，当前可用约 {available} MiB"
        ))
    }
}

/// 引擎错误 → 服务错误。用于 Manager 自己的入口（例如放弃未确认运行），
/// 而不是应用层的 `From<EngineError>` 映射。
pub(crate) fn map_run_error(error: taovm_restore::Error) -> ServiceError {
    let code = match error.code() {
        taovm_restore::ErrorCode::LaunchNotReconciled => ServiceErrorCode::EngineUnverified,
        taovm_restore::ErrorCode::RetryNotAllowed | taovm_restore::ErrorCode::InvalidInput => {
            ServiceErrorCode::InvalidRequest
        }
        taovm_restore::ErrorCode::MachineBusy => ServiceErrorCode::OperationInProgress,
        taovm_restore::ErrorCode::StateMissing => ServiceErrorCode::InvalidState,
        _ => ServiceErrorCode::EngineFailed,
    };
    let mapped = ServiceError::new(code, error.to_string());
    match error.diagnostic.remediation.clone() {
        Some(hint) => mapped.with_hint(hint),
        None => mapped,
    }
}

/// 统一构造带建议的引擎错误。
fn engine_error(
    code: EngineErrorCode,
    message: impl Into<String>,
    hint: Option<String>,
) -> EngineError {
    let error = EngineError::new(code, message);
    match hint {
        Some(hint) => error.with_hint(hint),
        None => error,
    }
}

/// 引擎观测 → 应用层观测。`Starting` 由适配器拒绝，不在这里猜。
fn observation_from(observed: RunObservation) -> Result<EngineObservation, EngineError> {
    let detail = observed.detail.clone();
    let state = match observed.state {
        RunState::Running => EngineState::Running,
        RunState::Paused => EngineState::Paused,
        RunState::Exited(exit) => {
            if exit.reason.is_normal_stop() {
                EngineState::Stopped
            } else {
                EngineState::Crashed
            }
        }
        RunState::Starting => {
            return Err(engine_error(
                EngineErrorCode::Unverified,
                "引擎仍在确认启动，没有可报告的权威状态",
                Some("稍后重新刷新状态；不要同时再启动一次".to_owned()),
            ));
        }
        RunState::Unverified => {
            // 停止/终止未确认回收：进程可能仍在运行，不能报 Stopped/Crashed。
            return Err(engine_error(
                EngineErrorCode::Unverified,
                "停止未确认回收，引擎没有可报告的权威状态",
                Some(
                    "在系统中确认该 QEMU 是否已退出后再刷新状态；不要启动第二台共用系统盘"
                        .to_owned(),
                ),
            ));
        }
    };
    let mut observation = EngineObservation::from_engine(state, observed.generation, ENGINE_NAME);
    if let Some(detail) = detail {
        observation = observation.with_detail(detail);
    }
    Ok(observation)
}

/// 引擎标签：引擎名 + 实际 QEMU 哈希前 12 位，证明报告来自哪个可执行文件。
fn engine_label(engine_sha256: &str) -> String {
    format!(
        "{ENGINE_NAME} {ENGINE_VERSION}（QEMU {}…）",
        short_hash(engine_sha256)
    )
}

/// 稳定短哈希。
fn short_hash(value: &str) -> &str {
    value.get(..12).unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use taovm_domain::{
        FirmwareDigests, MachineName, RuntimeApiVersion, RuntimeChannel, RuntimeDescriptor,
        RuntimeId, RuntimeKind, RuntimeVersion, Sha256Hex, Timestamp,
    };
    use taovm_install::Error;
    use taovm_restore::preflight::HostFacts;

    /// 构造合法 macOS ARM64 探针请求；仅用于不触达真实运行目录的预检路径测试。
    fn scheduled_probe_request(machine: MachineId) -> ProbeRequest {
        let spec = MachineSpec::new(
            MachineName::parse("生命周期预检").unwrap(),
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        )
        .with_memory_mib(16_384);
        let digest = |seed: &str| Sha256Hex::parse(&seed.repeat(64)).unwrap();
        let descriptor = RuntimeDescriptor {
            id: RuntimeId::new_v4(),
            kind: RuntimeKind::Stambha,
            version: RuntimeVersion::parse("preview.3").unwrap(),
            build: "test".to_owned(),
            api: RuntimeApiVersion::parse("0.1.0").unwrap(),
            channel: RuntimeChannel::Alpha,
            manifest_sha256: digest("a"),
            install_rel: "stambha/preview.3".to_owned(),
            verified: true,
            registered_at: Timestamp::from_millis(1),
        };
        let runtime = RuntimeLock::pin(
            &descriptor,
            FirmwareSelection::RuntimeDefault,
            FirmwareDigests {
                edk2_code: digest("b"),
                edk2_vars: Some(digest("c")),
                boot_efi: Some(digest("d")),
            },
            Timestamp::from_millis(2),
        )
        .unwrap();
        ProbeRequest {
            machine_id: machine,
            spec,
            runtime,
        }
    }

    /// 构造测试运行许可记录；字段必须与实际启动许可同形。
    fn scheduled_session_record(
        machine: MachineId,
        generation: u64,
        pid: Option<u32>,
        process_start_time: Option<u64>,
        phase: RunSessionPhase,
    ) -> RunSessionRecord {
        let record_time = taovm_restore::time::Timestamp::now();
        RunSessionRecord {
            schema_version: 1,
            machine_id: machine.as_uuid(),
            generation,
            phase,
            permit_id: uuid::Uuid::new_v4(),
            pid,
            process_start_time,
            qemu_args_sha256: "a".repeat(64),
            runtime_manifest_sha256: "b".repeat(64),
            engine_sha256: "c".repeat(64),
            console_device: Some("test".to_owned()),
            started_at: record_time.clone(),
            updated_at: record_time,
            exit_reason: None,
            exit_code: None,
            exit_success: None,
            note: None,
            port_forwards: Vec::new(),
            port_check_passed: false,
        }
    }

    /// 用注入的宿主探测、会话事实和进程探测构造引擎，覆盖实际 preflight_start 路径。
    fn scheduled_probe_engine_with_facts(
        table: Arc<Mutex<SessionMemoryTable>>,
        host_probe: Arc<HostFactsProbe>,
        session_facts: Arc<SessionFactsProbe>,
        process_probe: Arc<ProcessIdentityProbe>,
    ) -> WorkbenchEngine {
        let root = PathBuf::from(".");
        WorkbenchEngine {
            runtime: Arc::new(RuntimeEngine::new(root.clone())),
            data_root: root,
            host: HostPlatform::WindowsX64,
            run_session: Mutex::new(None),
            session_memory: table,
            host_facts_probe: host_probe,
            session_facts_probe: session_facts,
            process_identity_probe: process_probe,
        }
    }

    /// 默认无活动控制会话的调度引擎；需要真实控制证据的用例使用带事实版本。
    fn scheduled_probe_engine(
        table: Arc<Mutex<SessionMemoryTable>>,
        probe: Arc<HostFactsProbe>,
    ) -> WorkbenchEngine {
        scheduled_probe_engine_with_facts(
            table,
            probe,
            Arc::new(|_| (ControlHandle::None, None)),
            Arc::new(|_| taovm_stambha::process::ProcessProbe::NotRunning),
        )
    }

    /// 人工调度探测返回的宿主事实：默认 WHPX 自检通过、可提交内存由用例指定。
    fn scheduled_host_facts(commit_available_mib: Option<u64>, whpx_api: bool) -> HostFacts {
        HostFacts {
            commit_available_mib,
            whpx_api_present: Some(whpx_api),
            whpx_partition_passed: Some(true),
            whpx_partition_released: true,
            source: "人工调度宿主探测".to_owned(),
            ..HostFacts::default()
        }
    }

    /// 记录调用顺序的授权端口替身。
    #[derive(Default)]
    struct RecordingAuthority {
        terminated: Mutex<Vec<(MachineId, u64)>>,
        order: Arc<Mutex<Vec<&'static str>>>,
        /// true 表示发放器已记下该代次的终止水位：`confirm_live` 必须被拒绝。
        reject: bool,
    }

    impl RunSessionAuthority for RecordingAuthority {
        fn confirm_live(&self, _machine: MachineId, generation: u64) -> Result<(), ServiceError> {
            if self.reject {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    format!("运行代次 {generation} 已终止，不能再声明为受控存活"),
                )
                .with_hint("等待新的启动代次"));
            }
            Ok(())
        }

        fn terminate(&self, machine: MachineId, generation: u64) {
            self.terminated.lock().unwrap().push((machine, generation));
            self.order.lock().unwrap().push("authority");
        }
    }

    /// 记录调用顺序的应用层收敛替身。
    #[derive(Default)]
    struct RecordingListener {
        terminated: Mutex<Vec<(MachineId, u64)>>,
        order: Arc<Mutex<Vec<&'static str>>>,
    }

    impl RunTerminationListener for RecordingListener {
        fn run_terminated(&self, machine: MachineId, generation: u64) {
            self.terminated.lock().unwrap().push((machine, generation));
            self.order.lock().unwrap().push("listener");
        }
    }

    /// 终态桥只持弱引用：装配层被丢弃后必须真的析构，不能被桥的强引用吊住。
    ///
    /// 回归点：桥曾持有 `Arc<ManagerBackend>`，与
    /// `ManagerBackend → WorkbenchEngine → RuntimeEngine → TerminalBridge` 组成
    /// Arc 环，`Drop for GuestChannelService` 永不执行，端口与 owner 锁随进程存活
    /// 而永不释放。这里用析构标记证明弱引用确实不延长寿命，同时证明授权依然被
    /// 废止（安全动作不依赖适配器还活着）。
    #[test]
    fn terminal_bridge_does_not_keep_the_listener_alive() {
        struct DropFlagListener(Arc<AtomicBool>);

        impl RunTerminationListener for DropFlagListener {
            fn run_terminated(&self, _machine: MachineId, _generation: u64) {}
        }

        impl Drop for DropFlagListener {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let machine = MachineId::new_v4();
        let authority = Arc::new(RecordingAuthority::default());
        let dropped = Arc::new(AtomicBool::new(false));
        let listener = Arc::new(DropFlagListener(dropped.clone()));
        let bridge = TerminalBridge::new(
            authority.clone(),
            listener.clone(),
            Arc::new(Mutex::new(SessionMemoryTable::default())),
        );
        drop(listener);

        assert!(
            dropped.load(Ordering::SeqCst),
            "the bridge must not keep the application listener alive"
        );
        // 装配层已析构：仍必须废止授权，且不能 panic。
        RunTerminalObserver::session_terminated(&bridge, machine.as_uuid(), 9);
        assert_eq!(*authority.terminated.lock().unwrap(), vec![(machine, 9)]);
    }

    /// 启动确认被拒（该代次在返回前已终止）时，不能把启动报成 `Running`。
    ///
    /// 回归点：以前 `start` 忽略确认结果，于是一个已终止代次仍被报成运行中，
    /// 仓储写成 `Running`，配对被重新打开。现在改为如实返回 `Unverified`。
    #[test]
    fn a_start_confirmed_after_the_run_ended_is_unverified() {
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        let machine = MachineId::new_v4();
        let listener = Arc::new(RecordingListener::default());

        // 未接线（例如非 Windows 宿主装配 `NoEngine`）：不假装确认，也不阻断启动。
        assert!(engine.confirm_start_live(machine, 4).is_ok());

        engine.attach_run_session(
            Arc::new(RecordingAuthority {
                reject: true,
                ..RecordingAuthority::default()
            }),
            listener.clone(),
        );
        let error = engine
            .confirm_start_live(machine, 4)
            .expect_err("a terminated generation must not be reported as running");
        assert_eq!(error.code(), EngineErrorCode::Unverified);
        assert!(error.message().contains("已结束"), "{error:?}");
        assert!(
            error.hint().is_some_and(|hint| hint.contains("观察")),
            "the next step must be observation: {error:?}"
        );

        // 真正存活的代次仍然可以确认。
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        engine.attach_run_session(Arc::new(RecordingAuthority::default()), listener);
        assert!(engine.confirm_start_live(machine, 4).is_ok());
    }

    /// 终态桥必须原样传代次，并且先废止授权、再关端口。
    ///
    /// 顺序不能用“都一样有效”含糊：反过来先关端口时，旧秘密在两件事之间仍能
    /// 完成一次配对，而那正是必须废止的在途授权。
    #[test]
    fn terminal_bridge_revokes_before_closing_the_listener() {
        let machine = MachineId::new_v4();
        let order = Arc::new(Mutex::new(Vec::new()));
        let authority = Arc::new(RecordingAuthority {
            terminated: Mutex::new(Vec::new()),
            order: order.clone(),
            reject: false,
        });
        let listener = Arc::new(RecordingListener {
            terminated: Mutex::new(Vec::new()),
            order: order.clone(),
        });
        let bridge = TerminalBridge::new(
            authority.clone(),
            listener.clone(),
            Arc::new(Mutex::new(SessionMemoryTable::default())),
        );

        RunTerminalObserver::session_terminated(&bridge, machine.as_uuid(), 5);

        assert_eq!(
            *authority.terminated.lock().unwrap(),
            vec![(machine, 5)],
            "the engine generation must be passed through unchanged"
        );
        assert_eq!(*listener.terminated.lock().unwrap(), vec![(machine, 5)]);
        assert_eq!(
            *order.lock().unwrap(),
            vec!["authority", "listener"],
            "revoking the secret must happen before closing the listener"
        );
    }

    /// 没有控制句柄就不是“受控存活”：重开后的观察不能确认任何代次。
    ///
    /// 这条规则是“不依赖持久会话属性”的关键：仓库存着 `Running`，但本进程没有
    /// QMP 会话时，引擎不可确认存活，配对必须保持阻断。
    #[test]
    fn a_session_without_a_control_handle_is_never_confirmed() {
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        let machine = MachineId::new_v4();
        assert!(!engine.confirmed_survives(machine, &RunState::Running));
        assert!(!engine.confirmed_survives(machine, &RunState::Paused));
    }

    /// 正常运行引擎只把实际进入 RunRequest 的 CPU/内存声明为可应用的待生效
    /// 字段，不能把磁盘、显示、共享、Tools、网络或端口转发冒用为已支持。
    #[test]
    fn pending_support_contract_only_claims_consumed_fields() {
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        assert_eq!(
            engine.supported_pending_fields(),
            &[ConfigField::CpuCount, ConfigField::MemoryMib]
        );
        for unsupported in [
            ConfigField::DiskGib,
            ConfigField::Display,
            ConfigField::Shares,
            ConfigField::GuestTools,
            ConfigField::Network,
            ConfigField::PortForwards,
        ] {
            assert!(
                !engine.supported_pending_fields().contains(&unsupported),
                "{unsupported:?} is not consumed by RunRequest"
            );
        }
    }

    /// 资源不足必须在启动前阻断；未测得的 commit 不能当成不足。
    #[test]
    fn memory_blocker_only_uses_measured_commit() {
        assert!(
            memory_blocker(Some(8_192), 16_384)
                .unwrap_or_default()
                .contains("不足")
        );
        assert!(memory_blocker(Some(32_768), 16_384).is_none());
        assert!(memory_blocker(Some(16_384), 16_384).is_none());
        assert!(
            memory_blocker(None, 64 * 1024).is_none(),
            "a missing commit measurement must not block a real start attempt"
        );
    }

    /// 重启预检只加回本机当前会话将释放的预留内存；其他进程占用仍计入当前可用
    /// 内存的缺口，不能被忽略或按宿主总量重算。
    #[test]
    fn memory_blocker_for_restart_credits_only_current_session_release() {
        // 32 GB 宿主上 16 GB 来宾运行、当前仅余 8 GB 可用：内存不变的重启应可通过。
        assert!(memory_blocker_with_release(Some(8_192), 16_384, 16_384).is_none());
        // 提高到 32 GB 时 8 + 16 = 24 GB 仍不足，不能因为关机就误放行。
        assert!(
            memory_blocker_with_release(Some(8_192), 16_384, 32_768)
                .unwrap_or_default()
                .contains("不足")
        );
        // 恰好落在释放后的边界上可以通过。
        assert!(memory_blocker_with_release(Some(8_192), 16_384, 24_576).is_none());
        // 没有本机可释放会话时，其他进程占用必须继续形成阻断。
        assert!(
            memory_blocker_with_release(Some(4_096), 0, 8_192)
                .unwrap_or_default()
                .contains("不足")
        );
        assert!(memory_blocker_with_release(Some(0), 0, 512).is_some());
        assert!(memory_blocker_with_release(None, 16_384, 65_536).is_none());
    }

    /// 启动前登记的预留只有激活且代次匹配才算占用证据；未激活、已结束或没有
    /// 受控运行记录时预检不得把释放量加回。
    #[test]
    fn session_memory_reservation_requires_active_matching_generation() {
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        let machine = MachineId::new_v4();
        engine.track_session_launch(machine, 7, 16_384);
        {
            let table = engine.session_memory.lock().unwrap();
            assert_eq!(table.active_memory(machine, 7), None);
            assert_eq!(table.active_memory(machine, 8), None);
        }
        // 没有真实 RuntimeEngine 句柄/运行记录时，即使表里已激活也不能作为释放量。
        assert_eq!(
            engine.session_lifecycle_snapshot(machine).release_mib(),
            None
        );
        assert!(engine.activate_session_memory(machine, 7));
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(machine, 7),
            Some(16_384)
        );
        // 未激活的启动失败预留可丢弃，不影响其他机器的已激活记录。
        let other = MachineId::new_v4();
        engine.track_session_launch(other, 8, 4_096);
        engine.discard_session_launch(other, 8);
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(other, 8),
            None
        );
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(machine, 7),
            Some(16_384)
        );
        // 恢复/观测确认 Running 时对同一代次激活原启动请求记录的内存。
        let recovered = MachineId::new_v4();
        engine.track_session_launch(recovered, 9, 24_576);
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(recovered, 9),
            None
        );
        assert!(engine.activate_session_memory(recovered, 9));
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(recovered, 9),
            Some(24_576)
        );
    }

    /// 终态回调必须在没有后续 observe/stop 调用时就按代次清除预留；旧代次的
    /// 迟到回调不能清掉更高代次的新会话。
    #[test]
    fn terminal_callback_clears_reservation_before_observe() {
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        let machine = MachineId::new_v4();
        let authority = Arc::new(RecordingAuthority::default());
        let listener = Arc::new(RecordingListener::default());
        let bridge = TerminalBridge::new(authority, listener, engine.session_memory.clone());

        engine.track_session_launch(machine, 7, 16_384);
        assert!(engine.activate_session_memory(machine, 7));
        RunTerminalObserver::session_terminated(&bridge, machine.as_uuid(), 7);
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(machine, 7),
            None
        );

        engine.track_session_launch(machine, 8, 32_768);
        assert!(engine.activate_session_memory(machine, 8));
        // 旧代次 7 的迟到终态不能清掉代次 8。
        RunTerminalObserver::session_terminated(&bridge, machine.as_uuid(), 7);
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(machine, 8),
            Some(32_768)
        );
        RunTerminalObserver::session_terminated(&bridge, machine.as_uuid(), 8);
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(machine, 8),
            None
        );
    }

    /// 终态回调若先于启动返回/补记到达，终态水位必须阻止迟到记录被激活；
    /// 更高代次的新会话仍可正常登记与激活。
    #[test]
    fn terminal_watermark_blocks_late_or_early_activation_race() {
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        let machine = MachineId::new_v4();
        engine.mark_session_ended(machine, 9);
        engine.track_session_launch(machine, 9, 16_384);
        assert!(!engine.activate_session_memory(machine, 9));
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(machine, 9),
            None
        );
        engine.track_session_launch(machine, 10, 16_384);
        assert!(engine.activate_session_memory(machine, 10));
        assert_eq!(
            engine
                .session_memory
                .lock()
                .unwrap()
                .active_memory(machine, 10),
            Some(16_384)
        );
    }

    /// 单次生命周期快照只有同时满足控制句柄 InProcess、运行记录非 Exited 且代次
    /// 匹配、内存表已激活未被终态水位覆盖时才给出释放量。
    #[test]
    fn lifecycle_snapshot_release_requires_matching_active_controlled_generation() {
        let machine = MachineId::new_v4();
        let mut table = SessionMemoryTable::default();
        table.track_launch(machine, 5, 16_384);
        assert!(table.activate(machine, 5));
        let active = SessionLifecycleSnapshot {
            control: ControlHandle::InProcess,
            record: Some((5, RunSessionPhase::Running)),
            process: SessionProcessState::Live {
                pid: 42,
                start_time: 111,
            },
            memory: table.snapshot(machine),
        };
        assert_eq!(active.release_mib(), Some(16_384));
        // 句柄/系统记录代次或阶段/进程身份状态不一致时不能用该预留抵提交内存。
        let adopted = SessionLifecycleSnapshot {
            control: ControlHandle::Adopted,
            ..active.clone()
        };
        assert_eq!(adopted.release_mib(), None);
        let other_generation = SessionLifecycleSnapshot {
            record: Some((6, RunSessionPhase::Running)),
            ..active.clone()
        };
        assert_eq!(other_generation.release_mib(), None);
        let exited_record = SessionLifecycleSnapshot {
            record: Some((5, RunSessionPhase::Exited)),
            ..active.clone()
        };
        assert_eq!(exited_record.release_mib(), None);
        for process in [SessionProcessState::Gone, SessionProcessState::Unverified] {
            let blocked = SessionLifecycleSnapshot {
                process,
                ..active.clone()
            };
            assert_eq!(blocked.release_mib(), None);
        }
        table.end_session(machine, 5);
        let ended = SessionLifecycleSnapshot {
            memory: table.snapshot(machine),
            ..active
        };
        assert_eq!(ended.release_mib(), None);
    }

    /// 实际 `preflight_start` 路径用人工调度的宿主探测：探测期间发生终态/换代
    /// 清理时，即使可用提交内存加旧预留足够也必须拒绝，不能弹出确认/关机。
    #[test]
    fn preflight_start_rejects_lifecycle_change_during_scheduled_host_probe() {
        let machine = MachineId::new_v4();
        let table = Arc::new(Mutex::new(SessionMemoryTable::default()));
        {
            let mut guard = table.lock().unwrap();
            guard.track_launch(machine, 7, 16_384);
            assert!(guard.activate(machine, 7));
        }
        let probe_table = table.clone();
        let host_probe: Arc<HostFactsProbe> = Arc::new(move |_root, _cancel, _partition| {
            // 宿主探测期间不持有会话内存表锁；此时可正常完成终态清理。
            assert!(
                probe_table.try_lock().is_ok(),
                "preflight must not hold the session memory lock during host measurement"
            );
            probe_table.lock().unwrap().end_session(machine, 7);
            // 可用提交已包含来宾退出释放的 16 GiB；旧逻辑会再加一次 16 GiB 误通过。
            Ok(scheduled_host_facts(Some(5 * 1024), true))
        });
        let engine = scheduled_probe_engine(table.clone(), host_probe);
        let report = engine
            .preflight_start(&scheduled_probe_request(machine), &CancelToken::new())
            .unwrap();
        let status = report.status(CapabilityId::MachineStart);
        assert!(!status.is_available());
        let reason = status.blocking_text().unwrap_or_default();
        assert!(reason.contains("生命周期已变化"), "{reason}");
        assert!(reason.contains("未执行关机"), "{reason}");
        assert_eq!(table.lock().unwrap().active_memory(machine, 7), None);
    }

    /// 宿主探测全程必须在内存表锁之外完成；人工调度探测可独立短锁访问表，
    /// 探测完成后生命周期未变时继续正常评估其他阻断项。
    #[test]
    fn preflight_start_runs_scheduled_host_probe_without_holding_lock() {
        let machine = MachineId::new_v4();
        let table = Arc::new(Mutex::new(SessionMemoryTable::default()));
        {
            let mut guard = table.lock().unwrap();
            guard.track_launch(machine, 3, 16_384);
            assert!(guard.activate(machine, 3));
        }
        let probe_table = table.clone();
        let host_probe: Arc<HostFactsProbe> = Arc::new(move |_root, _cancel, _partition| {
            let guard = probe_table
                .try_lock()
                .expect("host probe must run without holding the memory table lock");
            assert_eq!(guard.active_memory(machine, 3), Some(16_384));
            drop(guard);
            Ok(scheduled_host_facts(Some(4_096), false))
        });
        let session_facts: Arc<SessionFactsProbe> = Arc::new(move |_| {
            (
                ControlHandle::InProcess,
                Some(scheduled_session_record(
                    machine,
                    3,
                    Some(4_242),
                    Some(1_111),
                    RunSessionPhase::Running,
                )),
            )
        });
        let process_probe: Arc<ProcessIdentityProbe> = Arc::new(|pid| {
            assert_eq!(pid, 4_242);
            taovm_stambha::process::ProcessProbe::Running(taovm_stambha::process::ProcessIdentity {
                pid,
                start_time: Some(1_111),
                image_path: None,
            })
        });
        let engine =
            scheduled_probe_engine_with_facts(table, host_probe, session_facts, process_probe);
        let report = engine
            .preflight_start(&scheduled_probe_request(machine), &CancelToken::new())
            .unwrap();
        let reason = report
            .status(CapabilityId::MachineStart)
            .blocking_text()
            .unwrap_or_default();
        assert!(reason.contains("WHPX 尚未确认可用"), "{reason}");
        assert!(!reason.contains("生命周期已变化"), "{reason}");
        assert!(!reason.contains("进程身份"), "{reason}");
    }

    /// 监督线程尚未发现进程退出时，快照里的控制句柄/许可/内存表未变，但
    /// 人工调度进程探测在宿主测量期间变为 Gone：实际 preflight_start 必须拒绝，
    /// 不能把已释放内存再加一次。
    #[test]
    fn preflight_start_rejects_process_exit_in_supervisor_transition_window() {
        let machine = MachineId::new_v4();
        let table = Arc::new(Mutex::new(SessionMemoryTable::default()));
        {
            let mut guard = table.lock().unwrap();
            guard.track_launch(machine, 7, 16_384);
            assert!(guard.activate(machine, 7));
        }
        let process_state = Arc::new(Mutex::new(taovm_stambha::process::ProcessProbe::Running(
            taovm_stambha::process::ProcessIdentity {
                pid: 4_242,
                start_time: Some(1_111),
                image_path: None,
            },
        )));
        let process_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let process_table = process_state.clone();
        let process_calls_probe = process_calls.clone();
        let process_probe: Arc<ProcessIdentityProbe> = Arc::new(move |pid| {
            process_calls_probe.fetch_add(1, Ordering::SeqCst);
            assert_eq!(pid, 4_242);
            process_table.lock().unwrap().clone()
        });
        let session_facts: Arc<SessionFactsProbe> = Arc::new(move |_| {
            (
                ControlHandle::InProcess,
                Some(scheduled_session_record(
                    machine,
                    7,
                    Some(4_242),
                    Some(1_111),
                    RunSessionPhase::Running,
                )),
            )
        });
        let host_state = process_state.clone();
        let host_probe: Arc<HostFactsProbe> = Arc::new(move |_root, _cancel, _partition| {
            // 进程已退出、提交内存已释放，但监督线程尚未写回 Exited/终态回调。
            *host_state.lock().unwrap() = taovm_stambha::process::ProcessProbe::NotRunning;
            Ok(scheduled_host_facts(Some(5 * 1024), true))
        });
        let engine = scheduled_probe_engine_with_facts(
            table.clone(),
            host_probe,
            session_facts,
            process_probe,
        );
        let report = engine
            .preflight_start(&scheduled_probe_request(machine), &CancelToken::new())
            .unwrap();
        let reason = report
            .status(CapabilityId::MachineStart)
            .blocking_text()
            .unwrap_or_default();
        assert!(
            reason.contains("预检期间运行进程已退出或身份不符"),
            "{reason}"
        );
        assert!(reason.contains("未执行关机"), "{reason}");
        assert!(process_calls.load(Ordering::SeqCst) >= 2);
        // 监督线程尚未记账，旧预留仍在表里；预检不能把它当释放证据继续。
        assert_eq!(
            table.lock().unwrap().active_memory(machine, 7),
            Some(16_384)
        );
    }

    /// PID 存在但启动时间不符（PID 复用）或进程表不可用/缺少启动时间时必须
    /// 拒绝预检，且不执行宿主测量，不把未确认身份当作存活。
    #[test]
    fn preflight_start_rejects_pid_reuse_and_unconfirmed_process_identity() {
        let cases = [
            (
                taovm_stambha::process::ProcessProbe::Running(
                    taovm_stambha::process::ProcessIdentity {
                        pid: 4_242,
                        start_time: Some(9_999),
                        image_path: None,
                    },
                ),
                "运行进程已不在或身份不匹配",
            ),
            (
                taovm_stambha::process::ProcessProbe::Unavailable {
                    reason: "进程表不可用".to_owned(),
                },
                "无法确认当前运行进程身份与存活",
            ),
            (
                taovm_stambha::process::ProcessProbe::Running(
                    taovm_stambha::process::ProcessIdentity {
                        pid: 4_242,
                        start_time: None,
                        image_path: None,
                    },
                ),
                "无法确认当前运行进程身份与存活",
            ),
        ];
        for (probe_state, expected_reason) in cases {
            let machine = MachineId::new_v4();
            let table = Arc::new(Mutex::new(SessionMemoryTable::default()));
            {
                let mut guard = table.lock().unwrap();
                guard.track_launch(machine, 4, 16_384);
                assert!(guard.activate(machine, 4));
            }
            let session_facts: Arc<SessionFactsProbe> = Arc::new(move |_| {
                (
                    ControlHandle::InProcess,
                    Some(scheduled_session_record(
                        machine,
                        4,
                        Some(4_242),
                        Some(1_111),
                        RunSessionPhase::Running,
                    )),
                )
            });
            let process_probe_state = probe_state.clone();
            let process_probe: Arc<ProcessIdentityProbe> =
                Arc::new(move |_| process_probe_state.clone());
            let measured = Arc::new(AtomicBool::new(false));
            let measured_host = measured.clone();
            let host_probe: Arc<HostFactsProbe> = Arc::new(move |_root, _cancel, _partition| {
                measured_host.store(true, Ordering::SeqCst);
                Ok(scheduled_host_facts(Some(5 * 1024), true))
            });
            let engine =
                scheduled_probe_engine_with_facts(table, host_probe, session_facts, process_probe);
            let report = engine
                .preflight_start(&scheduled_probe_request(machine), &CancelToken::new())
                .unwrap();
            let reason = report
                .status(CapabilityId::MachineStart)
                .blocking_text()
                .unwrap_or_default();
            assert!(reason.contains(expected_reason), "{reason}");
            assert!(reason.contains("未执行关机"), "{reason}");
            assert!(!measured.load(Ordering::SeqCst));
        }
    }

    /// 可证明“没有进程”的启动失败必须是 Rejected，服务才能回退到已关机。
    #[test]
    fn prelaunch_failure_is_definite() {
        let failure = RunStartFailure {
            error: Error::new(taovm_restore::ErrorCode::RestoreIncomplete, "安装尚未完成"),
            may_have_started: false,
        };
        assert_eq!(map_start_failure(failure).code(), EngineErrorCode::Rejected);
    }

    /// 安装阶段仍占用系统盘是明确未执行：服务必须回退到已关机，而不是把
    /// 机器留在 `Starting` 强迫用户对一个从未开始的会话做对账。
    #[test]
    fn an_install_process_block_is_a_definite_refusal() {
        let failure = RunStartFailure {
            error: Error::new(
                taovm_restore::ErrorCode::MachineBusy,
                "设置助理阶段的安装进程仍被证明在运行",
            ),
            may_have_started: false,
        };
        assert_eq!(map_start_failure(failure).code(), EngineErrorCode::Rejected);
    }

    /// 无法证明启动许可时必须是 Unverified：不能把可能仍在运行的机器回退成已关机。
    #[test]
    fn unproven_launch_is_not_rolled_back() {
        let failure = RunStartFailure {
            error: Error::new(
                taovm_restore::ErrorCode::LaunchNotReconciled,
                "无法确认上次启动的进程",
            ),
            may_have_started: false,
        };
        let mapped = map_start_failure(failure);
        assert_eq!(mapped.code(), EngineErrorCode::Unverified);
        assert!(!matches!(
            mapped.code(),
            EngineErrorCode::Rejected | EngineErrorCode::Unavailable
        ));
    }

    /// 进程可能已经存在时，引擎失败是“未知”而不是“未执行”。
    #[test]
    fn spawned_failure_is_unknown() {
        let failure = RunStartFailure {
            error: Error::new(taovm_restore::ErrorCode::ProcessFailed, "QMP 握手失败"),
            may_have_started: true,
        };
        assert_eq!(map_start_failure(failure).code(), EngineErrorCode::Failed);
    }

    /// 同进程已有会话不是“可以回退为已关机”的证明；必须让上层先观测。
    #[test]
    fn duplicate_session_refusal_is_not_a_rollback_proof() {
        let failure = RunStartFailure {
            error: Error::new(
                taovm_restore::ErrorCode::LaunchAlreadyPending,
                "本进程已有运行会话",
            ),
            may_have_started: false,
        };
        assert_eq!(
            map_start_failure(failure).code(),
            EngineErrorCode::Unverified
        );
    }

    /// 没有控制句柄的会话不能被说成“已执行停止”。
    #[test]
    fn control_without_a_handle_is_rejected() {
        let error = map_control_failure(Error::new(
            taovm_restore::ErrorCode::LaunchNotReconciled,
            "没有运行会话",
        ));
        assert_eq!(error.code(), EngineErrorCode::Rejected);
    }

    /// 观测无法证明时的稳定分类。
    #[test]
    fn unproven_state_is_unverified() {
        let error = map_observe_failure(Error::new(
            taovm_restore::ErrorCode::LaunchNotReconciled,
            "没有运行记录",
        ));
        assert_eq!(error.code(), EngineErrorCode::Unverified);
    }

    /// 退出原因决定停机分类：正常关机 → Stopped，异常退出 → Crashed。
    #[test]
    fn exit_reason_selects_the_engine_state() {
        let normal = RunObservation {
            machine_id: taovm_domain::MachineId::new_v4().as_uuid(),
            generation: 3,
            state: RunState::Exited(taovm_install::RunExit {
                code: Some(0),
                success: true,
                terminated: false,
                reason: taovm_install::RunExitReason::GuestShutdown,
                waited_ms: 0,
                reclaimed: true,
            }),
            pid: None,
            detail: None,
        };
        assert_eq!(
            observation_from(normal).unwrap().state(),
            EngineState::Stopped
        );
        let crash = RunObservation {
            machine_id: taovm_domain::MachineId::new_v4().as_uuid(),
            generation: 3,
            state: RunState::Exited(taovm_install::RunExit {
                code: Some(3),
                success: false,
                terminated: false,
                reason: taovm_install::RunExitReason::EngineCrash,
                waited_ms: 0,
                reclaimed: true,
            }),
            pid: None,
            detail: None,
        };
        assert_eq!(
            observation_from(crash).unwrap().state(),
            EngineState::Crashed
        );
    }

    /// 启动尚未确认时必须拒绝给出状态，而不是猜 Running。
    #[test]
    fn starting_is_not_reported_as_running() {
        let starting = RunObservation {
            machine_id: taovm_domain::MachineId::new_v4().as_uuid(),
            generation: 1,
            state: RunState::Starting,
            pid: None,
            detail: None,
        };
        assert_eq!(
            observation_from(starting).unwrap_err().code(),
            EngineErrorCode::Unverified
        );
    }
}
