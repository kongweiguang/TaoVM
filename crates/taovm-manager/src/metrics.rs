// @author kongweiguang

//! 资源监控在装配层的接线：已核实身份的引擎进程 → 唯一采样器 → 只读查询。
//!
//! 这里只做三件事，策略本体都在应用层：
//! 1. 从引擎**持久化的运行许可**里取出 pid 与启动时间（macOS 与 Ubuntu 两条
//!    路径都只做小型文件读取，不再另外探测进程表或系统盘）；
//! 2. 把目标交给唯一的采样适配器（`sysinfo` 采样器藏在适配器里，视图与控制
//!    通道都拿不到进程表），适配器在读取用量的同一次刷新里核对启动时间；
//! 3. 读取缓存，并按当前领域代次过滤，避免把上一代的值显示到重启后的会话上。
//!
//! 为什么不在管理器里起后台线程：计划 §9.1 要求“资源监控正常情况下每秒采样一次，
//! 后台自动降低频率”，且工作台是唯一能看到这些数字的入口。采样节奏由工作台窗口
//! 的心跳驱动（前台 1 秒、后台 5 秒），窗口关闭后心跳随视图结束，采样也就停止；
//! 管理器只保留一个采样适配器和一个缓存，不存在第二套频率或退出后仍在偷偷采样。
//! 这也让 `taovm-cli host`（没有工作台窗口）不会凭空产生采样值。
//!
//! 锁的边界（与注释一致，有专门回归）：
//! - `heartbeat`：只串行化心跳，防止定时心跳与窗口聚焦补采同时跑；查询不碰它；
//! - `probe`：只在“读一个进程的计数”期间持有，一次一台机器；
//! - `cache`：只在 `plan`/`record`/查询时持有，绝不跨越进程表读取。
//!   因此 N 台机器采样时，`vm_metrics` 只等一次极短的缓存锁，不等待整轮采样。
//!
//! 无有效会话时本模块返回空目标/空缓存：不写日志、不补 0、不保留上一台机器的值。

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard};
use taovm_application::{
    Clock, MachineMetrics, MetricsCache, MetricsProbe, MetricsProbeOutcome, MetricsTarget,
    MetricsTick, MetricsUnavailable, ProcessUsage,
};
use taovm_domain::{GuestFamily, LifecycleState, Machine, MachineId};
use taovm_install::ubuntu::{UbuntuRunPhase, UbuntuRunRecord};
use taovm_install::{RunSessionPhase, RunState};

/// 适配器：把 `taovm-stambha` 的只读采样包装成应用层端口。
///
/// 为什么在管理器而不是 `taovm-stambha` 里实现端口：架构门禁规定 stambha 不能
/// 依赖应用层；端口实现属于装配层，也正好让“进程身份来自哪个引擎记录”与
/// “如何读用量”在同一个文件里对齐。
struct StambhaMetricsProbe {
    sampler: taovm_stambha::metrics::ProcessMetricsSampler,
}

impl Default for StambhaMetricsProbe {
    /// 生产采样器：一个实例、复用的 `System`，保证 CPU 有可比的上一个计数点。
    fn default() -> Self {
        Self {
            sampler: taovm_stambha::metrics::ProcessMetricsSampler::new(),
        }
    }
}

impl MetricsProbe for StambhaMetricsProbe {
    /// 转译采样结论；身份核对由 stambha 采样器完成，本层不重算。
    fn sample(&mut self, pid: u32, process_start_time: u64) -> MetricsProbeOutcome {
        match self.sampler.sample(pid, process_start_time) {
            taovm_stambha::metrics::ProcessUsageSample::Usage(usage) => {
                MetricsProbeOutcome::Usage(ProcessUsage {
                    cpu_percent: usage.cpu_percent,
                    memory_bytes: usage.memory_bytes,
                    disk_read_bytes: usage.disk_read_bytes,
                    disk_written_bytes: usage.disk_written_bytes,
                })
            }
            taovm_stambha::metrics::ProcessUsageSample::NotRunning => {
                MetricsProbeOutcome::NotRunning
            }
            taovm_stambha::metrics::ProcessUsageSample::IdentityMismatch => {
                MetricsProbeOutcome::IdentityMismatch
            }
            taovm_stambha::metrics::ProcessUsageSample::Unverifiable { .. } => {
                MetricsProbeOutcome::Unreadable
            }
        }
    }

    /// 机器停止后释放采样器里该进程的 CPU 计数点；不做任何进程操作。
    fn forget(&mut self, pid: u32) {
        self.sampler.forget(pid);
    }
}

/// 适配器工厂：适配器 panic 后必须换一个干净实例，不能继续使用可能停在刷新
/// 中途的 `sysinfo::System`。
type ProbeFactory = dyn Fn() -> Box<dyn MetricsProbe> + Send + Sync;

/// 本进程唯一的资源采样适配器与缓存。
pub(crate) struct MetricsRuntime {
    clock: Arc<dyn Clock>,
    /// 只串行化心跳；只读查询从不获取它。
    heartbeat: Mutex<()>,
    /// 唯一的采样适配器；单台机器的进程表读取在此锁内完成。
    probe: Mutex<Box<dyn MetricsProbe>>,
    /// 适配器重建入口；生产固定回到全新的 stambha 采样器。
    probe_factory: Arc<ProbeFactory>,
    /// 采样缓存；`plan`/`record`/查询只做内存操作。
    cache: Mutex<MetricsCache>,
}

impl MetricsRuntime {
    /// 生产构造：系统时钟 + 唯一 stambha 采样器。构造不读进程表，也不启动线程。
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_factory(clock, Arc::new(|| Box::new(StambhaMetricsProbe::default())))
    }

    /// 内部构造：注入适配器工厂（生产与测试共用同一套锁/恢复逻辑）。
    fn with_factory(clock: Arc<dyn Clock>, probe_factory: Arc<ProbeFactory>) -> Self {
        Self {
            clock,
            heartbeat: Mutex::new(()),
            probe: Mutex::new(probe_factory()),
            probe_factory,
            cache: Mutex::new(MetricsCache::new()),
        }
    }

    /// 注入测试适配器工厂的构造。生产入口不存在这条路径，避免产品代码替换采样实现。
    #[cfg(test)]
    fn with_probe(clock: Arc<dyn Clock>, probe_factory: Arc<ProbeFactory>) -> Self {
        Self::with_factory(clock, probe_factory)
    }

    /// 取得适配器槽；锁被毒化（上一轮在持锁时 panic）时恢复锁并换一个全新实例，
    /// 返回的 `true` 提示调用方作废缓存里已经不可信的旧读数。
    fn probe_slot(&self) -> (MutexGuard<'_, Box<dyn MetricsProbe>>, bool) {
        match self.probe.lock() {
            Ok(guard) => (guard, false),
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                // 毒化标记是粘性的：不清除的话之后每次 lock 都会再进此分支，
                // 每轮都作废缓存。恢复后清除标记，让采样器真正回到正常路径。
                self.probe.clear_poison();
                *guard = (self.probe_factory)();
                (guard, true)
            }
        }
    }

    /// 把所有缓存值降级为不可读。缓存锁本身中毒也要恢复并清除标记——查询只碰
    /// 缓存锁，不能因为一次 panic 让它永久读到旧的 `Usage`。
    fn invalidate_all(&self) {
        let mut cache = match self.cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let cache = poisoned.into_inner();
                self.cache.clear_poison();
                cache
            }
        };
        cache.invalidate_all(MetricsUnavailable::Unreadable);
    }

    /// 一次心跳：先规划，再逐个目标短暂持有适配器锁采样，最后短暂持有缓存锁写回。
    ///
    /// 心跳锁串行化整轮，保证“单一批次、不重复采样同一台”；但查询路径只碰缓存
    /// 锁，所以即使某一台进程的读取很慢，`machine_metrics` 也不会等整轮结束。
    ///
    /// 故障一致性：适配器 panic 在持锁作用域内被 `catch_unwind` 截获并换成全新
    /// 适配器，本目标记为不可读；若心跳/适配器/缓存锁因任何原因已中毒，先恢复
    /// 锁并把全部缓存读数作废，不允许最后一次 `Usage` 继续以 `available=true` 存在。
    pub(crate) fn sample(&self, foreground: bool, targets: &[MetricsTarget]) -> MetricsTick {
        let _beat = match self.heartbeat.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                // 旧值来自一次被 panic 打断的批次，不可信：恢复锁并立即作废，
                // 而不是在 lock() 提前返回让旧 Usage 永远留着。
                let guard = poisoned.into_inner();
                // 同样清除粘性毒化标记，否则之后每轮都会重复作废。
                self.heartbeat.clear_poison();
                self.invalidate_all();
                guard
            }
        };
        // 适配器锁可能在上一轮持锁时被毒化（例如适配器内部在未被本函数包住的
        // 路径 panic）。即使本轮没有到期目标，也要换新适配器并作废旧读数。
        if self.probe.is_poisoned() {
            drop(self.probe_slot());
            self.invalidate_all();
        }
        let now = self.clock.now();
        let plan = {
            let mut cache = match self.cache.lock() {
                Ok(guard) => guard,
                Err(poisoned) => {
                    let mut cache = poisoned.into_inner();
                    self.cache.clear_poison();
                    // 缓存锁中毒说明上一轮写回可能只完成一半。
                    cache.invalidate_all(MetricsUnavailable::Unreadable);
                    cache
                }
            };
            cache.set_foreground(foreground);
            cache.plan(targets, now)
        };
        if !plan.dropped_pids.is_empty() {
            let (mut probe, replaced) = self.probe_slot();
            if replaced {
                self.invalidate_all();
            }
            for pid in &plan.dropped_pids {
                probe.forget(*pid);
            }
        }
        let mut outcomes = Vec::with_capacity(plan.due.len());
        for target in &plan.due {
            let mut panicked = false;
            let outcome = {
                let (mut probe, replaced) = self.probe_slot();
                if replaced {
                    self.invalidate_all();
                }
                // 适配器 panic 必须在这里被截获：若让它展开，心跳锁与适配器锁
                // 都会被毒化，后续心跳进不到采样逻辑，旧 Usage 就永远“新鲜”。
                match catch_unwind(AssertUnwindSafe(|| {
                    probe.sample(target.pid, target.process_start_time)
                })) {
                    Ok(outcome) => outcome,
                    Err(_) => {
                        panicked = true;
                        MetricsProbeOutcome::Unreadable
                    }
                }
            };
            if panicked {
                // 被 panic 的适配器实例状态不可信（可能停在进程表刷新途中），
                // 换一个全新实例；本目标已按“不可读”写回，后续目标继续采样。
                let (mut slot, _) = self.probe_slot();
                *slot = (self.probe_factory)();
            }
            outcomes.push((*target, outcome));
        }
        {
            let mut cache = match self.cache.lock() {
                Ok(guard) => guard,
                Err(poisoned) => {
                    let mut cache = poisoned.into_inner();
                    self.cache.clear_poison();
                    cache.invalidate_all(MetricsUnavailable::Unreadable);
                    cache
                }
            };
            for (target, outcome) in outcomes {
                cache.record(&target, outcome, now);
            }
        }
        plan.tick
    }

    /// 读取一台机器最近一次采样。只读缓存，不触发采样、不做 I/O，也不等待心跳。
    pub(crate) fn machine_metrics(&self, machine_id: MachineId) -> Option<MachineMetrics> {
        let cache = match self.cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut cache = poisoned.into_inner();
                self.cache.clear_poison();
                cache.invalidate_all(MetricsUnavailable::Unreadable);
                cache
            }
        };
        cache.machine_metrics(machine_id)
    }
}

/// 正常运行的运行许可：只有 `Running` 且带可证身份才可采样。
///
/// 与 `classify_session` 的区别：这里不做现场进程探测，只筛持久化记录；进程
/// 是否仍是当初那个由采样适配器在读取用量的同一次进程表刷新里核对（启动时间
/// 不一致返回身份不符）。这样每个心跳不再为每台机器新建一个 `System`。
fn record_identity(
    phase: RunSessionPhase,
    pid: Option<u32>,
    process_start_time: Option<u64>,
) -> Option<(u32, u64)> {
    if phase != RunSessionPhase::Running {
        return None;
    }
    let pid = pid?;
    let started = process_start_time.filter(|value| *value > 0)?;
    // pid 0 是 Windows 的空闲进程；引擎不可能以它运行。
    (pid > 0).then_some((pid, started))
}

/// Ubuntu 运行许可里的已核实身份。
///
/// 只取“许可阶段为 Running 且记录了 pid + 启动时间”的事实；真正的身份核对由
/// 采样适配器在读取用量的同一次进程表刷新里完成——PID 被复用时它会返回身份
/// 不符，同样不会给值。缺启动时间（spawn 后系统尚未读到）按不可证处理。
fn ubuntu_identity(record: &UbuntuRunRecord) -> Option<(u32, u64)> {
    if record.phase != UbuntuRunPhase::Running {
        return None;
    }
    let pid = record.pid?;
    let started = record.process_start_time.filter(|value| *value > 0)?;
    (pid > 0).then_some((pid, started))
}

/// 该机器的领域状态是否允许采样。
///
/// 只认 `Running`/`Paused`：意图态（Starting/Stopping）与 `Unknown` 都还没有
/// 可归属的已核实会话；`Crashed`/`Stopped` 更不应有值。Ubuntu 会话不写领域
/// 生命周期，因此 Linux 来宾走许可记录，不经过这个过滤器。
fn lifecycle_allows_metrics(state: LifecycleState) -> bool {
    matches!(state, LifecycleState::Running | LifecycleState::Paused)
}

impl crate::ManagerBackend {
    /// 收集当前所有“有已核实引擎身份”的机器。
    ///
    /// 约束：
    /// - 任何读取失败都按“没有目标”处理，不凭机器记录里的 `Running` 猜测进程；
    /// - 每次心跳只读小型运行许可（macOS 的 `run-session.json`、Ubuntu 的
    ///   `ubuntu/session.json`）；不调用 `classify_run_permit`/`probe_process`，
    ///   不探测系统盘，进程表只由唯一采样适配器按到期目标刷新；
    /// - Linux 来宾只认 Ubuntu 许可里的 Running 记录（领域状态对 Ubuntu 恒为
    ///   已关机，不能拿来判断）；活动会话的暂停状态取自引擎内存观察；
    /// - macOS/其他来宾要求领域状态为 Running/Paused，再叠加 `Running` 记录。
    pub(crate) fn metrics_targets(&self) -> Vec<MetricsTarget> {
        let Ok(machines) = self.service.list_machines() else {
            return Vec::new();
        };
        machines
            .iter()
            .filter_map(|machine| self.metrics_target_for(machine))
            .collect()
    }

    /// 单台机器的目标解析；把两条引擎路径与领域过滤放在一处，避免两个调用方
    /// （心跳与控制查询）各写一份判断。
    fn metrics_target_for(&self, machine: &Machine) -> Option<MetricsTarget> {
        let machine_id = machine.id();
        let generation = machine.session_generation().unwrap_or(0);
        if machine.spec().guest.family == GuestFamily::Linux {
            let machine_dir = self.store.data_root().machine_dir(machine_id).ok()?;
            let record = taovm_install::ubuntu::read_session_record(&machine_dir)
                .ok()
                .flatten()?;
            let (pid, started) = ubuntu_identity(&record)?;
            // 活动会话的内存观察只读原子量（不写盘、不探测进程表），用来区分
            // 暂停状态与代次；没有被本进程持有的会话（重开后只能观察）按许可
            // 记录判定，不调用会触发对账写回的 `observe`。
            let mut paused = false;
            if self
                .ubuntu_engine()
                .has_active_session(machine_id.as_uuid())
            {
                let observation = self
                    .ubuntu_engine()
                    .observe(machine_id.as_uuid())
                    .ok()
                    .flatten()?;
                if !matches!(observation.state, RunState::Running | RunState::Paused) {
                    return None;
                }
                // 现场会话的 pid 必须与许可一致；不一致说明不是同一进程。
                if observation.pid != Some(pid) {
                    return None;
                }
                paused = observation.state == RunState::Paused;
            }
            return Some(MetricsTarget {
                machine_id,
                generation,
                pid,
                process_start_time: started,
                paused,
            });
        }
        if !lifecycle_allows_metrics(machine.state()) {
            return None;
        }
        let (pid, started) = self.running_permit_identity(machine_id)?;
        Some(MetricsTarget {
            machine_id,
            generation,
            pid,
            process_start_time: started,
            paused: machine.state() == LifecycleState::Paused,
        })
    }

    /// macOS 正常运行许可的只读身份提取。
    ///
    /// 只读 `run-session.json`（经 `RuntimeEngine::session_record`，与启动/快照
    /// 读同一份权威记录），不触发进程探测；现场身份由采样适配器核对。
    fn running_permit_identity(&self, machine_id: MachineId) -> Option<(u32, u64)> {
        let record = self
            .runtime_engine()
            .runtime()
            .session_record(machine_id.as_uuid())
            .ok()
            .flatten()?;
        record_identity(record.phase, record.pid, record.process_start_time)
    }

    /// 一次资源心跳。先取目标（只读小型许可），再按“短暂适配器锁 + 短暂缓存锁”
    /// 采样写回。
    pub(crate) fn refresh_metrics(&self, foreground: bool) -> MetricsTick {
        let targets = self.metrics_targets();
        self.metrics.sample(foreground, &targets)
    }

    /// 读取一台机器的资源值，并按当前会话过滤。
    ///
    /// 为什么要再读一次机器记录：缓存可能还留着上一代/上一台进程的条目；
    /// 控制通道的查询不经过心跳，必须在返回值上做最后一道代次核对。
    /// - 非 Linux：状态必须仍是 Running/Paused，且代次一致；
    /// - Linux：代次 0 是正常值（Ubuntu 不写领域代次），只核对缓存存在。
    pub(crate) fn sampled_metrics(
        &self,
        machine_id: MachineId,
    ) -> Result<Option<MachineMetrics>, taovm_application::ServiceError> {
        let machine = self.service.get_machine(machine_id)?;
        let Some(sample) = self.metrics.machine_metrics(machine_id) else {
            return Ok(None);
        };
        let current_generation = machine.session_generation().unwrap_or(0);
        if sample.generation != current_generation {
            return Ok(None);
        }
        if machine.spec().guest.family != GuestFamily::Linux
            && !lifecycle_allows_metrics(machine.state())
        {
            return Ok(None);
        }
        Ok(Some(sample))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;
    use taovm_application::MetricsReading;
    use taovm_domain::Timestamp;
    use taovm_install::ubuntu::{UbuntuMode, UbuntuRunRecord};

    /// 固定时钟：让测试用确定的时间推进节流。
    struct FixedClock(Timestamp);
    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            self.0
        }
    }

    /// 可推进的时钟：同一运行时上模拟多个心跳时刻。
    struct ManualClock(AtomicI64);
    impl ManualClock {
        fn new(millis: i64) -> Self {
            Self(AtomicI64::new(millis))
        }
        fn set(&self, millis: i64) {
            self.0.store(millis, Ordering::SeqCst);
        }
    }
    impl Clock for ManualClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(self.0.load(Ordering::SeqCst))
        }
    }

    /// 合成目标：固定机器/代次/pid/启动时间，只用于驱动节流与恢复。
    fn target(id: MachineId) -> MetricsTarget {
        MetricsTarget {
            machine_id: id,
            generation: 1,
            pid: 4321,
            process_start_time: 77,
            paused: false,
        }
    }

    /// 只有 Running 且带可证身份才产生目标；Launching/Exited/缺时间都必须为空。
    #[test]
    fn only_running_records_with_identity_are_sampleable() {
        assert_eq!(
            record_identity(RunSessionPhase::Running, Some(123), Some(99)),
            Some((123, 99))
        );
        assert_eq!(
            record_identity(RunSessionPhase::Launching, Some(123), Some(99)),
            None
        );
        assert_eq!(
            record_identity(RunSessionPhase::Exited, Some(123), Some(99)),
            None
        );
        assert_eq!(
            record_identity(RunSessionPhase::Running, Some(123), Some(0)),
            None
        );
        assert_eq!(
            record_identity(RunSessionPhase::Running, Some(123), None),
            None
        );
        assert_eq!(
            record_identity(RunSessionPhase::Running, Some(0), Some(99)),
            None
        );
        assert_eq!(
            record_identity(RunSessionPhase::Running, None, Some(99)),
            None
        );
    }

    /// Ubuntu 许可必须是 Running 阶段且同时有 pid 与启动时间。
    #[test]
    fn ubuntu_identity_requires_running_phase_and_identity() {
        let mut record = UbuntuRunRecord::launch(
            "permit".to_owned(),
            "machine".to_owned(),
            UbuntuMode::Install,
            taovm_install::ubuntu::UbuntuLaunchEvidence {
                args_sha256: "a".repeat(64),
                engine_sha256: "b".repeat(64),
                iso_sha256: None,
                tools_iso_sha256: None,
                tools_iso_manifest_sha256: None,
                tools_iso_version: None,
                vars_sha256: "d".repeat(64),
                runtime_manifest_sha256: "e".repeat(64),
                runtime_rel: "stambha/preview.3".to_owned(),
                disk_rel: None,
                disk_gib: None,
            },
        );
        assert_eq!(ubuntu_identity(&record), None, "launching is not verified");
        record.phase = UbuntuRunPhase::Running;
        record.pid = Some(4321);
        record.process_start_time = Some(77);
        assert_eq!(ubuntu_identity(&record), Some((4321, 77)));
        record.process_start_time = Some(0);
        assert_eq!(ubuntu_identity(&record), None);
        record.process_start_time = Some(77);
        record.pid = None;
        assert_eq!(ubuntu_identity(&record), None);
    }

    /// 领域状态过滤：意图态与已结算态都不采样，避免“运行中”文案先于引擎证据。
    #[test]
    fn lifecycle_filter_matches_the_verifiable_states() {
        for state in [LifecycleState::Running, LifecycleState::Paused] {
            assert!(lifecycle_allows_metrics(state), "{state:?}");
        }
        for state in [
            LifecycleState::Stopped,
            LifecycleState::Crashed,
            LifecycleState::Starting,
            LifecycleState::Stopping,
            LifecycleState::Unknown,
            LifecycleState::Pausing,
            LifecycleState::Resuming,
        ] {
            assert!(!lifecycle_allows_metrics(state), "{state:?}");
        }
    }

    /// 阻塞适配器：第一次采样停在通道上，直到测试放行。
    ///
    /// 用它证明心跳进行中时缓存查询不被阻塞——如果缓存锁跨越了进程表读取，
    /// 这个测试会超时失败。
    struct BlockingProbe {
        started: mpsc::Sender<()>,
        release: Arc<Mutex<mpsc::Receiver<()>>>,
    }

    impl MetricsProbe for BlockingProbe {
        fn sample(&mut self, _pid: u32, _process_start_time: u64) -> MetricsProbeOutcome {
            let _ = self.started.send(());
            if let Ok(release) = self.release.lock() {
                let _ = release.recv_timeout(Duration::from_secs(5));
            }
            MetricsProbeOutcome::Usage(ProcessUsage {
                cpu_percent: Some(5.0),
                memory_bytes: Some(1024),
                disk_read_bytes: Some(1),
                disk_written_bytes: Some(2),
            })
        }
    }

    /// `vm_metrics` 的缓存读取不等待在途采样：心跳被一个慢适配器卡住时，
    /// `machine_metrics` 仍在短锁内返回。
    #[test]
    fn metrics_query_does_not_wait_for_a_slow_probe() {
        let id = MachineId::new_v4();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release = Arc::new(Mutex::new(release_rx));
        let factory_started = started_tx.clone();
        let factory = Arc::new(move || {
            Box::new(BlockingProbe {
                started: factory_started.clone(),
                release: release.clone(),
            }) as Box<dyn MetricsProbe>
        });
        let runtime = Arc::new(MetricsRuntime::with_probe(
            Arc::new(FixedClock(Timestamp::from_millis(1_000))),
            factory,
        ));
        let target = target(id);
        let sampling = runtime.clone();
        let handle = std::thread::spawn(move || sampling.sample(true, &[target]));
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the probe must start");

        // 在心跳仍被阻塞时读取缓存；用独立线程 + 超时，避免真的死锁时挂住测试。
        let (result_tx, result_rx) = mpsc::channel();
        let reading = runtime.clone();
        let reader = std::thread::spawn(move || {
            let _ = result_tx.send(reading.machine_metrics(id));
        });
        let result = result_rx.recv_timeout(Duration::from_millis(500));
        // 放行采样线程，保证测试失败时也不会留下阻塞线程。
        let _ = release_tx.send(());
        let _ = handle.join();
        let _ = reader.join();
        assert!(
            result.is_ok(),
            "machine_metrics must not wait for the in-flight process-table read"
        );
        assert_eq!(
            result.unwrap(),
            None,
            "no value exists before the beat finishes"
        );
    }

    /// 可用用量：CPU 取共享调用计数 × 10，便于分辨适配器是否被重建。
    fn usage_for_call(call: usize) -> MetricsProbeOutcome {
        MetricsProbeOutcome::Usage(ProcessUsage {
            cpu_percent: Some(call as f32 * 10.0),
            memory_bytes: Some(1024),
            disk_read_bytes: Some(1),
            disk_written_bytes: Some(2),
        })
    }

    /// 第二次调用 panic 的适配器；调用计数跨实例共享（模拟重建后的新实例）。
    struct PanicOnSecondProbe {
        calls: Arc<AtomicUsize>,
    }

    impl MetricsProbe for PanicOnSecondProbe {
        fn sample(&mut self, _pid: u32, _process_start_time: u64) -> MetricsProbeOutcome {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == 2 {
                panic!("simulated sysinfo panic");
            }
            usage_for_call(call)
        }
    }

    /// 适配器 panic 不能毒化心跳锁并留下永远 `available=true` 的旧读数：
    /// panic 在持锁作用域内被截获，目标本轮记为不可读、适配器换新，下一轮
    /// 心跳继续正常采样。
    #[test]
    fn panicking_probe_clears_stale_values_and_recovers() {
        let id = MachineId::new_v4();
        let clock = Arc::new(ManualClock::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let created = Arc::new(AtomicUsize::new(0));
        let factory_calls = calls.clone();
        let factory_created = created.clone();
        let factory = Arc::new(move || {
            factory_created.fetch_add(1, Ordering::SeqCst);
            Box::new(PanicOnSecondProbe {
                calls: factory_calls.clone(),
            }) as Box<dyn MetricsProbe>
        });
        let runtime = MetricsRuntime::with_probe(clock.clone(), factory);
        let targets = [target(id)];

        assert_eq!(runtime.sample(true, &targets).sampled, 1);
        match runtime.machine_metrics(id).unwrap().reading {
            MetricsReading::Usage { cpu_percent, .. } => assert_eq!(cpu_percent, Some(10.0)),
            other => panic!("unexpected reading: {other:?}"),
        }

        // 第二次采样 panic；调用本身不展开，panic 被截获并记为不可读。
        clock.set(1_000);
        let tick = runtime.sample(true, &targets);
        assert_eq!(tick.sampled, 1);
        let value = runtime.machine_metrics(id).expect("entry kept with reason");
        assert_eq!(
            value.reading,
            MetricsReading::Unavailable {
                reason: MetricsUnavailable::Unreadable
            },
            "a panicking probe must invalidate the last Usage"
        );
        assert!(
            !runtime.heartbeat.is_poisoned() && !runtime.probe.is_poisoned(),
            "no lock may stay poisoned after a probe panic"
        );
        assert_eq!(created.load(Ordering::SeqCst), 2, "adapter must be rebuilt");

        // 第三次采样使用全新适配器，继续给出真实读数（历史从新会话点重新开始）。
        clock.set(2_000);
        assert_eq!(runtime.sample(true, &targets).sampled, 1);
        match runtime.machine_metrics(id).unwrap().reading {
            MetricsReading::Usage {
                cpu_percent,
                cpu_history,
                ..
            } => {
                assert_eq!(cpu_percent, Some(30.0));
                assert_eq!(cpu_history, vec![30.0]);
            }
            other => panic!("unexpected reading: {other:?}"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    /// 即使心跳锁已被毒化（例如旧版本留下的状态/意外展开），下一轮也必须恢复
    /// 锁并作废旧 Usage，而不是在 `lock()` 提前返回让旧值一直“新鲜”。
    #[test]
    fn poisoned_heartbeat_invalidates_usage_instead_of_returning_early() {
        let id = MachineId::new_v4();
        let clock = Arc::new(ManualClock::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let factory_calls = calls.clone();
        struct CountingProbe {
            calls: Arc<AtomicUsize>,
        }
        impl MetricsProbe for CountingProbe {
            fn sample(&mut self, _pid: u32, _start: u64) -> MetricsProbeOutcome {
                let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                usage_for_call(call)
            }
        }
        let factory = Arc::new(move || {
            Box::new(CountingProbe {
                calls: factory_calls.clone(),
            }) as Box<dyn MetricsProbe>
        });
        let runtime = MetricsRuntime::with_probe(clock.clone(), factory);
        let targets = [target(id)];
        assert_eq!(runtime.sample(true, &targets).sampled, 1);

        let poisoned = catch_unwind(AssertUnwindSafe(|| {
            let _guard = runtime.heartbeat.lock().expect("heartbeat lock");
            panic!("poison heartbeat on purpose");
        }));
        assert!(poisoned.is_err());
        assert!(runtime.heartbeat.is_poisoned());

        // 100ms < 前台间隔：本轮不采样，但毒化的心跳锁必须被恢复并作废旧值。
        clock.set(100);
        let tick = runtime.sample(true, &targets);
        assert_eq!(tick.sampled, 0);
        assert_eq!(tick.skipped, 1);
        let value = runtime
            .machine_metrics(id)
            .expect("entry stays unavailable");
        assert_eq!(
            value.reading,
            MetricsReading::Unavailable {
                reason: MetricsUnavailable::Unreadable
            },
            "poisoned heartbeat must not leave the last Usage available"
        );
        assert!(!runtime.heartbeat.is_poisoned(), "lock recovered");

        // 到期后继续正常采样，证明恢复的是可运行的采样器而不是永久停摆。
        clock.set(1_000);
        assert_eq!(runtime.sample(true, &targets).sampled, 1);
        assert!(runtime.machine_metrics(id).unwrap().has_usage());
    }

    /// 适配器锁被毒化时同样要换新适配器并作废旧值（即使本轮没有到期目标）。
    #[test]
    fn poisoned_probe_lock_invalidates_usage_and_replaces_adapter() {
        let id = MachineId::new_v4();
        let clock = Arc::new(ManualClock::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let created = Arc::new(AtomicUsize::new(0));
        struct CountingProbe {
            calls: Arc<AtomicUsize>,
        }
        impl MetricsProbe for CountingProbe {
            fn sample(&mut self, _pid: u32, _start: u64) -> MetricsProbeOutcome {
                let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                usage_for_call(call)
            }
        }
        let factory_calls = calls.clone();
        let factory_created = created.clone();
        let factory = Arc::new(move || {
            factory_created.fetch_add(1, Ordering::SeqCst);
            Box::new(CountingProbe {
                calls: factory_calls.clone(),
            }) as Box<dyn MetricsProbe>
        });
        let runtime = MetricsRuntime::with_probe(clock.clone(), factory);
        let targets = [target(id)];
        assert_eq!(runtime.sample(true, &targets).sampled, 1);

        let poisoned = catch_unwind(AssertUnwindSafe(|| {
            let _guard = runtime.probe.lock().expect("probe lock");
            panic!("poison probe on purpose");
        }));
        assert!(poisoned.is_err());

        clock.set(100);
        let tick = runtime.sample(true, &targets);
        assert_eq!(
            tick.sampled, 0,
            "not due yet, but poison must still be handled"
        );
        let value = runtime
            .machine_metrics(id)
            .expect("entry stays unavailable");
        assert_eq!(
            value.reading,
            MetricsReading::Unavailable {
                reason: MetricsUnavailable::Unreadable
            }
        );
        assert!(!runtime.probe.is_poisoned(), "probe lock recovered");
        assert_eq!(created.load(Ordering::SeqCst), 2, "adapter must be rebuilt");

        clock.set(1_000);
        assert_eq!(runtime.sample(true, &targets).sampled, 1);
        assert!(runtime.machine_metrics(id).unwrap().has_usage());
    }

    /// 缓存锁被毒化时：恢复锁、清除标记并先作废可能写了一半的旧值，再按本轮
    /// 规划记录；不能让旧 `Usage` 在未到期的轮次里继续看起来可用。
    #[test]
    fn poisoned_cache_lock_invalidates_usage() {
        struct CountingProbe {
            calls: Arc<AtomicUsize>,
        }
        impl MetricsProbe for CountingProbe {
            fn sample(&mut self, _pid: u32, _start: u64) -> MetricsProbeOutcome {
                let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                usage_for_call(call)
            }
        }
        let id = MachineId::new_v4();
        let clock = Arc::new(ManualClock::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let factory_calls = calls.clone();
        let factory = Arc::new(move || {
            Box::new(CountingProbe {
                calls: factory_calls.clone(),
            }) as Box<dyn MetricsProbe>
        });
        let runtime = MetricsRuntime::with_probe(clock.clone(), factory);
        let targets = [target(id)];
        assert_eq!(runtime.sample(true, &targets).sampled, 1);

        let poisoned = catch_unwind(AssertUnwindSafe(|| {
            let _guard = runtime.cache.lock().expect("cache lock");
            panic!("poison cache on purpose");
        }));
        assert!(poisoned.is_err());
        assert!(runtime.cache.is_poisoned());

        clock.set(100);
        let tick = runtime.sample(true, &targets);
        assert_eq!(tick.sampled, 0, "not due yet; poison must still be handled");
        assert!(!runtime.cache.is_poisoned(), "cache lock recovered");
        let value = runtime
            .machine_metrics(id)
            .expect("entry stays unavailable");
        assert_eq!(
            value.reading,
            MetricsReading::Unavailable {
                reason: MetricsUnavailable::Unreadable
            }
        );

        clock.set(1_000);
        assert_eq!(runtime.sample(true, &targets).sampled, 1);
        assert!(runtime.machine_metrics(id).unwrap().has_usage());
    }
}
