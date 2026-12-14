// @author kongweiguang

//! 引擎进程资源监控的取值、采样节流与交接规则。
//!
//! 这一层只做策略与缓存，不做系统调用：
//! - 端口 [`MetricsProbe`] 由适配器实现（当前是 `taovm-stambha` 的 sysinfo 采样）；
//! - 每台机器的目标身份由装配层从引擎的持久化运行许可里取出；
//! - 时间由调用方传入（[`Timestamp`]），因此交错、节流与退出都能用固定时间测试。
//!
//! 为什么把“多久采一次”放在这里而不是 UI：前后台切换、窗口关闭与机器状态变化
//! 都会影响采样；如果节流散落在视图回调里，同一个采样器就可能被多个入口用不同
//! 频率驱动，既浪费 CPU 也无法保证“单一后台采样”。视图只负责按一个固定心跳
//! 调用装配层，装配层再把当前目标交给本模块。
//!
//! 缓存与适配器分开（[`MetricsCache`] 与 [`MetricsSampler`]）：装配层可以让
//! “规划/写入缓存”和“读取缓存”的锁极短，而把真正的进程表读取放在单独的适配器
//! 锁里、一次只包住一台机器；`vm_metrics` 查询只碰缓存锁，不等待整轮采样。
//!
//! 真实性规则（与计划 §9.1/§9.3 一致）：
//! - **没有已核实会话就没有值**：目标消失，缓存立即清除，不保留上一台机器的数字；
//! - **PID 复用不算同一会话**：采样器返回身份不符时只记录不可用原因，绝不沿用旧值；
//! - **首个 CPU 点未知**：没有时间区间时 `cpu_percent` 为 `None`，界面显示“—”，
//!   不显示编造的 0%；
//! - **读不到的计数器是未知**：内存与磁盘 I/O 用 `Option` 表示，`None` 不会被写成 0；
//! - **不伪造历史**：不可用或换代时清空迷你图数据，避免把两个会话的曲线连在一起。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use taovm_domain::{MachineId, Timestamp};

/// 前台（工作台窗口在前台）采样间隔。计划 §9.1 要求正常情况下每秒一次。
pub const METRICS_FOREGROUND_INTERVAL_MS: i64 = 1_000;
/// 后台（窗口失活/最小化）采样间隔。降频而不是停止：用户切回来时必须能立即
/// 看到接近当前的事实，同时不让一个看不见的窗口持续占用整机 CPU。
pub const METRICS_BACKGROUND_INTERVAL_MS: i64 = 5_000;
/// CPU 迷你图保留的采样点数。约等于前台 40 秒、后台 3 分 20 秒的窗口。
pub const METRICS_HISTORY_LEN: usize = 40;

/// 一台机器的采样目标：机器、启动代次与已核实的引擎进程身份。
///
/// `process_start_time` 必须来自引擎运行许可且大于 0；本类型不提供“只给 pid”
/// 的构造方式，避免调用方跳过身份核对。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsTarget {
    pub machine_id: MachineId,
    /// 领域启动代次；Ubuntu 会话不写领域代次时为 0，身份仍由 pid + 启动时间区分。
    pub generation: u64,
    pub pid: u32,
    pub process_start_time: u64,
    /// 引擎报告会话已暂停。暂停的引擎进程仍持有内存，因此继续采样；
    /// 它属于会话状态而不是采样身份，变化不应重置历史或丢弃条目。
    pub paused: bool,
}

impl MetricsTarget {
    /// 采样身份 = 机器 + 代次 + pid + 启动时间。`paused` 不参与比较：暂停/继续
    /// 是同一会话的状态变化，若参与会让每次切换都丢弃历史并立即补采。
    pub fn same_identity(&self, other: &Self) -> bool {
        self.machine_id == other.machine_id
            && self.generation == other.generation
            && self.pid == other.pid
            && self.process_start_time == other.process_start_time
    }
}

/// 适配器返回的进程用量（不含时间与身份，由本模块补上）。
///
/// 内存与磁盘 I/O 是 `Option`：`sysinfo` 在读取失败时只留下 0 或旧值、没有错误位，
/// 适配器必须把不可信的计数映射成 `None`。这里不允许用 0 冒充“已知为零”。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProcessUsage {
    /// 单核百分比；`None` 表示该进程的第一个采样点，没有可比区间。
    pub cpu_percent: Option<f32>,
    /// 常驻内存字节；`None` 表示系统没有提供可读的工作集计数。
    pub memory_bytes: Option<u64>,
    /// 自进程启动以来读取的字节；`None` 表示读不到 I/O 计数。
    pub disk_read_bytes: Option<u64>,
    /// 自进程启动以来写入的字节；`None` 表示读不到 I/O 计数。
    pub disk_written_bytes: Option<u64>,
}

/// 一次采样的结论。
#[derive(Debug, Clone, PartialEq)]
pub enum MetricsProbeOutcome {
    Usage(ProcessUsage),
    /// 进程已不在；可以结算为“已退出”。
    NotRunning,
    /// pid 仍存在但启动时间不同：PID 复用，不能把它的占用算到这台机器上。
    IdentityMismatch,
    /// 进程存在但读不到身份或用量；只能说明“不知道”。
    Unreadable,
}

/// 采样适配器端口。
///
/// 使用 `&mut self` 是刻意的：真实实现需要在多次调用之间保留进程表状态才能
/// 得到区间 CPU 占比。端口不是 `Sync` 的，因此一个进程只能有一个采样器在跑
/// （“单一后台采样”由类型本身保证一半，另一半由装配层的锁保证）。
pub trait MetricsProbe: Send {
    /// 按已核实的身份采样；实现必须自己再次核对 `process_start_time`。
    fn sample(&mut self, pid: u32, process_start_time: u64) -> MetricsProbeOutcome;

    /// 忘记一个已不再采样的 pid 的内部状态。
    ///
    /// 默认实现为空：纯函数适配器（测试替身）没有需要释放的状态。真实
    /// 采样器保留进程表条目，机器停止后要靠这里释放，避免一次会话里不断
    /// 堆积已结束进程的映像/命令行字符串。
    fn forget(&mut self, _pid: u32) {}
}

/// 没有数值时的结构化原因。文案只描述事实与下一步，不含宿主路径或 OS 错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricsUnavailable {
    /// 引擎进程已退出；机器状态可能还没刷新。
    NotRunning,
    /// pid 已被另一个进程复用，不能把它的占用归到这条会话。
    IdentityMismatch,
    /// 本机进程表读不到该进程的指标。
    Unreadable,
}

impl MetricsUnavailable {
    /// 面向用户与 MCP 的稳定说明。控制器只把这些文本当作解释，不据此推断状态。
    pub const fn message(self) -> &'static str {
        match self {
            Self::NotRunning => "引擎进程已退出；刷新状态后会结算，不会沿用最后的读数",
            Self::IdentityMismatch => {
                "该 PID 已被其他进程复用，不能把它的占用算到这台虚拟机；等待状态刷新"
            }
            Self::Unreadable => "本机进程表读不到该引擎进程的指标；不显示推测值",
        }
    }

    /// 稳定的机器可读原因，供控制通道分支。
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotRunning => "engine_not_running",
            Self::IdentityMismatch => "pid_reused",
            Self::Unreadable => "process_unreadable",
        }
    }
}

/// 一台机器最近一次采样的结果。没有值时只给原因，不给 0 或空曲线。
#[derive(Debug, Clone, PartialEq)]
pub enum MetricsReading {
    Usage {
        cpu_percent: Option<f32>,
        memory_bytes: Option<u64>,
        disk_read_bytes: Option<u64>,
        disk_written_bytes: Option<u64>,
        /// 最近的 CPU 百分比，旧值在前；只包含真实采样点。
        cpu_history: Vec<f32>,
    },
    Unavailable {
        reason: MetricsUnavailable,
    },
}

/// 采样缓存对外返回的值。
///
/// `sampled_at` 是**尝试**采样的时间，即使结果不可用也会前进；界面用它显示
/// “3 秒前”，因此用户不会把一次失败误认为实时读数。`paused` 来自引擎的会话
/// 状态（正常运行来自领域状态，Ubuntu 活动会话来自引擎观察）。
#[derive(Debug, Clone, PartialEq)]
pub struct MachineMetrics {
    pub machine_id: MachineId,
    pub generation: u64,
    pub pid: u32,
    pub paused: bool,
    pub sampled_at: Timestamp,
    pub reading: MetricsReading,
}

impl MachineMetrics {
    /// 是否包含真实数值；控制通道与界面都用它决定“有数据/无数据”。
    pub fn has_usage(&self) -> bool {
        matches!(self.reading, MetricsReading::Usage { .. })
    }
}

/// 一次 `sample` 的可观察结果，供测试与装配层确认“没有目标时不采样”。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetricsTick {
    /// 实际到期、将要（或已经）调用适配器的次数。
    pub sampled: usize,
    /// 被当前节流跳过的目标数（未到期，或同一机器重复出现）。
    pub skipped: usize,
    /// 因目标消失或身份变化被丢弃的缓存条目数。
    pub dropped: usize,
}

/// `plan` 的结果：本心跳应该采样哪些目标、释放哪些 pid、以及统计。
///
/// 把“规划”与“写入结果”分开，是为了让调用方在两个短锁之间执行真正的采样；
/// 单个适配器调用不持有缓存锁，查询方不会等待整批机器。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetricsPlan {
    /// 到期且应采样的目标（每台机器最多一个）。
    pub due: Vec<MetricsTarget>,
    /// 被丢弃条目对应的 pid；调用方负责让适配器释放其内部状态。
    pub dropped_pids: Vec<u32>,
    /// `sampled` 为到期数量；其余字段与 [`MetricsTick`] 同义。
    pub tick: MetricsTick,
}

/// 一条缓存条目。`target` 是采样时的权威身份；身份字段变化都意味着换会话。
#[derive(Debug, Clone)]
struct Entry {
    target: MetricsTarget,
    /// 上一次尝试采样的时间（成功或失败都会前进），决定下次到期时间。
    last_attempt_at: Timestamp,
    /// 最近一次尝试的时间，界面用它显示“几秒前”。
    sampled_at: Timestamp,
    reading: MetricsReading,
    /// 只保存真实 CPU 值；首个 `None` 点不进入历史。
    cpu_history: VecDeque<f32>,
}

impl Entry {
    /// 用一次采样结果替换条目；历史只在同一会话的连续真实点之间延续。
    fn apply(&mut self, usage: ProcessUsage, sampled_at: Timestamp) {
        let cpu = usage
            .cpu_percent
            .filter(|value| value.is_finite() && *value >= 0.0);
        if let Some(cpu) = cpu {
            self.cpu_history.push_back(cpu);
            while self.cpu_history.len() > METRICS_HISTORY_LEN {
                self.cpu_history.pop_front();
            }
        }
        self.reading = MetricsReading::Usage {
            cpu_percent: cpu,
            // 适配器已经完成可读性判定；这里原样保留 None，绝不补 0。
            memory_bytes: usage.memory_bytes,
            disk_read_bytes: usage.disk_read_bytes,
            disk_written_bytes: usage.disk_written_bytes,
            cpu_history: self.cpu_history.iter().copied().collect(),
        };
        self.sampled_at = sampled_at;
    }

    /// 采样失败：丢弃数值与历史，只留结构化原因。
    ///
    /// 为什么连历史一起丢弃：迷你图属于一次具体会话；进程退出或 pid 复用后
    /// 继续画旧曲线会让人以为趋势还在继续。
    fn mark_unavailable(&mut self, reason: MetricsUnavailable, sampled_at: Timestamp) {
        self.reading = MetricsReading::Unavailable { reason };
        self.cpu_history.clear();
        self.sampled_at = sampled_at;
    }

    /// 条目上的采样时间；新条目创建时与 `last_attempt_at` 相同。
    fn observed_at(&self) -> Timestamp {
        self.sampled_at
    }
}

/// 资源采样缓存与节流状态。不做系统调用，可在锁内极短持有。
///
/// 调用顺序固定为：`plan`（清理失效目标并挑出到期者）→ 在锁外采样 →
/// `record`（写回结果并推进节流时间）。同一缓存上的心跳由调用方串行化；
/// 本类型自身只保证单线程语义。
pub struct MetricsCache {
    foreground: bool,
    entries: BTreeMap<MachineId, Entry>,
}

impl Default for MetricsCache {
    /// 首次构造按前台频率；还没有任何缓存条目。
    fn default() -> Self {
        Self {
            foreground: true,
            entries: BTreeMap::new(),
        }
    }
}

impl MetricsCache {
    /// 空缓存，默认前台节流。
    pub fn new() -> Self {
        Self::default()
    }

    /// 切换前台/后台节流。立即对**后续**心跳生效：已经积累的时间会按新间隔
    /// 重新判断，所以从前台切到后台时不会立刻补采一次。
    pub fn set_foreground(&mut self, foreground: bool) {
        self.foreground = foreground;
    }

    /// 当前是否按前台频率采样；界面用它显示“实时/后台降频”。
    pub fn foreground(&self) -> bool {
        self.foreground
    }

    /// 当前节流间隔（毫秒）。
    pub fn interval_ms(&self) -> i64 {
        if self.foreground {
            METRICS_FOREGROUND_INTERVAL_MS
        } else {
            METRICS_BACKGROUND_INTERVAL_MS
        }
    }

    /// 规划一次心跳：清理失效条目、刷新暂停状态、选出到期目标。
    ///
    /// 顺序是刻意的：
    /// 1. 先清理不再属于当前目标的条目——机器停止或换代后，旧数字不能等到
    ///    下一次到期才消失；
    /// 2. 对身份未变的目标只同步 `paused` 等非身份状态，不清空历史、不改变
    ///    到期时间；
    /// 3. 再按当前间隔逐个挑出到期目标；同一台机器在一次心跳里最多一个。
    pub fn plan(&mut self, targets: &[MetricsTarget], now: Timestamp) -> MetricsPlan {
        let current: BTreeSet<MachineId> = targets.iter().map(|target| target.machine_id).collect();
        let before = self.entries.len();
        let mut dropped_pids = Vec::new();
        self.entries.retain(|machine_id, entry| {
            let keep = current.contains(machine_id)
                && targets.iter().any(|target| {
                    target.machine_id == *machine_id && target.same_identity(&entry.target)
                });
            if !keep {
                dropped_pids.push(entry.target.pid);
            }
            keep
        });
        let dropped = before - self.entries.len();
        for target in targets {
            if let Some(entry) = self.entries.get_mut(&target.machine_id)
                && entry.target.same_identity(target)
            {
                entry.target.paused = target.paused;
            }
        }

        let mut due = Vec::new();
        let mut seen = BTreeSet::new();
        let mut skipped = 0usize;
        let interval = self.interval_ms();
        for target in targets {
            if !seen.insert(target.machine_id) {
                // 同一台机器重复出现只采样一次；第二个目标计入跳过，
                // 让统计与实际调用次数一一对应。
                skipped += 1;
                continue;
            }
            let is_due = match self.entries.get(&target.machine_id) {
                None => true,
                Some(entry) => {
                    let elapsed = now.millis().saturating_sub(entry.last_attempt_at.millis());
                    // 系统时钟回拨不能把采样永久卡住：负间隔按“到期”处理。
                    elapsed < 0 || elapsed >= interval
                }
            };
            if is_due {
                due.push(*target);
            } else {
                skipped += 1;
            }
        }
        MetricsPlan {
            tick: MetricsTick {
                sampled: due.len(),
                skipped,
                dropped,
            },
            due,
            dropped_pids,
        }
    }

    /// 写回一台机器的一次采样结论，并推进其节流时间。
    ///
    /// 调用方保证 `target` 来自同一轮 `plan`、且同一缓存的心跳串行；若期间
    /// 条目已被清理（例如调用方显式 `clear`），这里按新条目重建。
    pub fn record(&mut self, target: &MetricsTarget, outcome: MetricsProbeOutcome, now: Timestamp) {
        let entry = self
            .entries
            .entry(target.machine_id)
            .or_insert_with(|| Entry {
                target: *target,
                last_attempt_at: now,
                sampled_at: now,
                reading: MetricsReading::Unavailable {
                    reason: MetricsUnavailable::Unreadable,
                },
                cpu_history: VecDeque::new(),
            });
        // `plan` 已清理旧身份；这里再写一次目标，保证 paused 变化被保存。
        entry.target = *target;
        entry.last_attempt_at = now;
        match outcome {
            MetricsProbeOutcome::Usage(usage) => entry.apply(usage, now),
            MetricsProbeOutcome::NotRunning => {
                entry.mark_unavailable(MetricsUnavailable::NotRunning, now)
            }
            MetricsProbeOutcome::IdentityMismatch => {
                entry.mark_unavailable(MetricsUnavailable::IdentityMismatch, now)
            }
            MetricsProbeOutcome::Unreadable => {
                entry.mark_unavailable(MetricsUnavailable::Unreadable, now)
            }
        }
    }

    /// 把所有已有条目的读数降级为不可用并清空历史。
    ///
    /// 为什么需要它：适配器 panic、适配器/缓存锁中毒后，最后一次 `Usage` 已经
    /// 不可信；若只等下一次采样或直接返回，查询方会一直把旧值当成
    /// `available=true`。这里只清数值与历史，保留条目的机器/进程身份与
    /// `last_attempt_at`，让下一个心跳仍按原节流节奏重试。
    pub fn invalidate_all(&mut self, reason: MetricsUnavailable) {
        for entry in self.entries.values_mut() {
            entry.reading = MetricsReading::Unavailable { reason };
            entry.cpu_history.clear();
        }
    }

    /// 读取一台机器最近一次采样；没有条目（未运行/未采样）时返回 `None`。
    pub fn machine_metrics(&self, machine_id: MachineId) -> Option<MachineMetrics> {
        let entry = self.entries.get(&machine_id)?;
        Some(MachineMetrics {
            machine_id,
            generation: entry.target.generation,
            pid: entry.target.pid,
            paused: entry.target.paused,
            sampled_at: entry.observed_at(),
            reading: entry.reading.clone(),
        })
    }

    /// 已缓存条目的数量（测试用；不暴露内部映射）。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 是否没有任何缓存条目。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 丢弃全部缓存值。窗口关闭或管理器停止采样时调用，避免旧值留在内存里。
    ///
    /// 不重置 `foreground`：它描述的是入口状态，不属于一次采样批次。
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// 单线程门面：把适配器与缓存绑在一起，便于测试与只在一个锁内完成采样的调用方。
///
/// 装配层为了缩短锁持有时间，可以直接使用 [`MetricsCache`] + 单独的适配器锁；
/// 两条路径共用同一份缓存规则，不存在第二套节流或清理逻辑。
pub struct MetricsSampler {
    probe: Box<dyn MetricsProbe>,
    cache: MetricsCache,
}

impl MetricsSampler {
    /// 用唯一的适配器构造；调用方负责让这一个实例活到进程/窗口结束。
    pub fn new(probe: Box<dyn MetricsProbe>) -> Self {
        Self {
            probe,
            cache: MetricsCache::new(),
        }
    }

    /// 切换前台/后台节流（见 [`MetricsCache::set_foreground`]）。
    pub fn set_foreground(&mut self, foreground: bool) {
        self.cache.set_foreground(foreground);
    }

    /// 当前是否按前台频率采样。
    pub fn foreground(&self) -> bool {
        self.cache.foreground()
    }

    /// 当前节流间隔（毫秒）。
    pub fn interval_ms(&self) -> i64 {
        self.cache.interval_ms()
    }

    /// 执行一次心跳：先规划，再逐个采样并写回。
    ///
    /// 这个门面持有适配器，因此整轮采样是串行的；单目标、双锁的装配层版本见
    /// `taovm-manager` 的 `MetricsRuntime`，两者复用同一套 `plan`/`record`。
    pub fn sample(&mut self, targets: &[MetricsTarget], now: Timestamp) -> MetricsTick {
        let plan = self.cache.plan(targets, now);
        for pid in &plan.dropped_pids {
            self.probe.forget(*pid);
        }
        for target in &plan.due {
            let outcome = self.probe.sample(target.pid, target.process_start_time);
            self.cache.record(target, outcome, now);
        }
        plan.tick
    }

    /// 读取一台机器最近一次采样。
    pub fn machine_metrics(&self, machine_id: MachineId) -> Option<MachineMetrics> {
        self.cache.machine_metrics(machine_id)
    }

    /// 已缓存条目的数量。
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// 是否没有任何缓存条目。
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    /// 丢弃全部缓存值（见 [`MetricsCache::clear`]）。
    pub fn clear(&mut self) {
        self.cache.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// 合成目标；启动时间用 11 这类明显非真实值，避免被误认为本机进程。
    fn target(id: MachineId, generation: u64, pid: u32, start: u64) -> MetricsTarget {
        MetricsTarget {
            machine_id: id,
            generation,
            pid,
            process_start_time: start,
            paused: false,
        }
    }

    /// 一次真实用量。CPU 用 `Some(12.5)`，另一处用 `None` 表达首个点。
    fn usage(cpu: Option<f32>, memory: u64) -> MetricsProbeOutcome {
        MetricsProbeOutcome::Usage(ProcessUsage {
            cpu_percent: cpu,
            memory_bytes: Some(memory),
            disk_read_bytes: Some(4096),
            disk_written_bytes: Some(8192),
        })
    }

    /// 脚本化适配器：记录调用，按队列返回结论。
    struct ScriptedProbe {
        calls: Vec<(u32, u64)>,
        forgotten: Vec<u32>,
        outcomes: VecDeque<MetricsProbeOutcome>,
    }

    impl ScriptedProbe {
        fn new(outcomes: impl IntoIterator<Item = MetricsProbeOutcome>) -> Self {
            Self {
                calls: Vec::new(),
                forgotten: Vec::new(),
                outcomes: outcomes.into_iter().collect(),
            }
        }
    }

    impl MetricsProbe for ScriptedProbe {
        fn sample(&mut self, pid: u32, process_start_time: u64) -> MetricsProbeOutcome {
            self.calls.push((pid, process_start_time));
            self.outcomes
                .pop_front()
                .unwrap_or(MetricsProbeOutcome::NotRunning)
        }

        fn forget(&mut self, pid: u32) {
            self.forgotten.push(pid);
        }
    }

    /// 时间辅助：`at(milliseconds)` 让测试读起来就是采样时刻。
    fn at(millis: i64) -> Timestamp {
        Timestamp::from_millis(millis)
    }

    /// 没有目标时不调用适配器，也不产生任何值。
    #[test]
    fn no_target_means_no_probe_and_no_values() {
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([])));
        let tick = sampler.sample(&[], at(0));
        assert_eq!(
            tick,
            MetricsTick {
                sampled: 0,
                skipped: 0,
                dropped: 0
            }
        );
        assert!(sampler.is_empty());
        assert_eq!(
            sampler.machine_metrics(MachineId::new_v4()),
            None,
            "no session must not invent a value"
        );
    }

    /// 首个采样立即发生；随后只有跨过前台 1 秒间隔才再次采样。
    #[test]
    fn first_sample_is_immediate_then_follows_the_foreground_interval() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([
            usage(None, 1024),
            usage(Some(12.5), 2048),
        ])));
        assert_eq!(sampler.sample(&targets, at(0)).sampled, 1);
        let first = sampler.machine_metrics(id).expect("first sample");
        assert!(first.has_usage());
        match first.reading {
            MetricsReading::Usage {
                cpu_percent,
                cpu_history,
                ..
            } => {
                assert_eq!(cpu_percent, None, "the first CPU point has no interval");
                assert!(cpu_history.is_empty(), "no point was invented");
            }
            other => panic!("unexpected reading: {other:?}"),
        }

        assert_eq!(sampler.sample(&targets, at(999)).sampled, 0);
        assert_eq!(sampler.sample(&targets, at(1000)).sampled, 1);
        let second = sampler.machine_metrics(id).expect("second sample");
        match second.reading {
            MetricsReading::Usage {
                cpu_percent,
                cpu_history,
                memory_bytes,
                ..
            } => {
                assert_eq!(cpu_percent, Some(12.5));
                assert_eq!(cpu_history, vec![12.5]);
                assert_eq!(memory_bytes, Some(2048));
            }
            other => panic!("unexpected reading: {other:?}"),
        }
    }

    /// 后台频率是前台的五分之一；切回前台后旧的时间差也可以立即到期。
    #[test]
    fn background_throttles_and_foreground_resumes() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([
            usage(None, 1024),
            usage(Some(1.0), 1024),
            usage(Some(2.0), 1024),
        ])));
        sampler.sample(&targets, at(0));

        sampler.set_foreground(false);
        assert_eq!(sampler.interval_ms(), METRICS_BACKGROUND_INTERVAL_MS);
        assert_eq!(sampler.sample(&targets, at(1000)).sampled, 0);
        assert_eq!(sampler.sample(&targets, at(4999)).sampled, 0);
        assert_eq!(sampler.sample(&targets, at(5000)).sampled, 1);

        sampler.set_foreground(true);
        assert_eq!(sampler.interval_ms(), METRICS_FOREGROUND_INTERVAL_MS);
        assert_eq!(sampler.sample(&targets, at(5001)).sampled, 0);
        assert_eq!(sampler.sample(&targets, at(6000)).sampled, 1);
    }

    /// 新代次在同一个心跳里立即替换旧值：不能等到旧条目的节流间隔结束。
    #[test]
    fn generation_change_discards_previous_values_immediately() {
        let id = MachineId::new_v4();
        let first = [target(id, 1, 100, 11)];
        let second = [target(id, 2, 200, 22)];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([
            usage(Some(40.0), 4096),
            usage(Some(5.0), 512),
        ])));
        // 首个点没有区间，因此这里仍会显示 CPU None；大小说明是新会话。
        sampler.sample(&first, at(0));
        let tick = sampler.sample(&second, at(100));
        assert_eq!(tick.sampled, 1, "a new session is due immediately");
        assert_eq!(tick.dropped, 1);
        let value = sampler.machine_metrics(id).expect("new session");
        assert_eq!(value.generation, 2);
        assert_eq!(value.pid, 200);
        match value.reading {
            MetricsReading::Usage {
                memory_bytes,
                cpu_history,
                ..
            } => {
                assert_eq!(memory_bytes, Some(512));
                // 旧会话的 40.0 不会带过来；新会话只保留自己的真实点。
                assert_eq!(cpu_history, vec![5.0], "history must reset");
            }
            other => panic!("unexpected reading: {other:?}"),
        }
    }

    /// 暂停/继续只改变会话状态：不丢弃缓存、不清空历史、不提前触发采样。
    #[test]
    fn paused_flag_updates_without_resetting_history() {
        let id = MachineId::new_v4();
        let running = [target(id, 1, 100, 11)];
        let mut paused_target = target(id, 1, 100, 11);
        paused_target.paused = true;
        let paused = [paused_target];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([
            usage(Some(10.0), 2048),
            usage(Some(3.0), 2048),
            usage(Some(2.0), 2048),
        ])));
        sampler.sample(&running, at(0));
        sampler.sample(&running, at(1000));
        assert!(!sampler.machine_metrics(id).unwrap().paused);

        // 同一秒内只同步状态：不采样、不丢条目、历史保持。
        let tick = sampler.sample(&paused, at(1500));
        assert_eq!(tick.sampled, 0);
        assert_eq!(tick.dropped, 0);
        let value = sampler.machine_metrics(id).expect("entry survives pause");
        assert!(value.paused, "paused must follow the engine state");
        match value.reading {
            MetricsReading::Usage { cpu_history, .. } => {
                assert_eq!(cpu_history, vec![10.0, 3.0])
            }
            other => panic!("unexpected reading: {other:?}"),
        }

        // 到下一次到期时继续采样，仍属于同一会话。
        assert_eq!(sampler.sample(&paused, at(2000)).sampled, 1);
        let value = sampler.machine_metrics(id).expect("entry after resume");
        assert!(value.paused);
        match value.reading {
            MetricsReading::Usage { cpu_history, .. } => {
                assert_eq!(cpu_history, vec![10.0, 3.0, 2.0])
            }
            other => panic!("unexpected reading: {other:?}"),
        }
    }

    /// pid 复用：适配器给出 IdentityMismatch 时立即清空数值与曲线，只留原因。
    #[test]
    fn pid_reuse_clears_values_and_reports_a_reason() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([
            usage(Some(30.0), 4096),
            MetricsProbeOutcome::IdentityMismatch,
        ])));
        sampler.sample(&targets, at(0));
        sampler.sample(&targets, at(1000));
        let value = sampler
            .machine_metrics(id)
            .expect("entry is kept with a reason");
        assert!(!value.has_usage());
        assert_eq!(
            value.reading,
            MetricsReading::Unavailable {
                reason: MetricsUnavailable::IdentityMismatch
            }
        );
        assert!(
            MetricsUnavailable::IdentityMismatch
                .message()
                .contains("复用"),
            "the reason must name PID reuse"
        );
    }

    /// 进程退出时不能保留最后一次读数；下一次心跳重试仍受节流约束。
    #[test]
    fn exit_drops_values_and_retries_only_on_the_interval() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([
            usage(Some(7.0), 2048),
            MetricsProbeOutcome::NotRunning,
            MetricsProbeOutcome::NotRunning,
        ])));
        sampler.sample(&targets, at(0));
        assert_eq!(sampler.sample(&targets, at(1000)).sampled, 1);
        let value = sampler.machine_metrics(id).expect("unavailable entry");
        assert_eq!(
            value.reading,
            MetricsReading::Unavailable {
                reason: MetricsUnavailable::NotRunning
            }
        );
        // 同一秒内不重复探测已退出的进程。
        assert_eq!(sampler.sample(&targets, at(1500)).sampled, 0);
        assert_eq!(sampler.sample(&targets, at(2000)).sampled, 1);
    }

    /// 目标消失（关机/删除）时缓存立即清除，不需要等到下一次采样。
    #[test]
    fn vanished_target_is_dropped_without_waiting_for_a_sample() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler =
            MetricsSampler::new(Box::new(ScriptedProbe::new([usage(Some(3.0), 1024)])));
        sampler.sample(&targets, at(0));
        let tick = sampler.sample(&[], at(1));
        assert_eq!(tick.dropped, 1);
        assert_eq!(sampler.machine_metrics(id), None);
    }

    /// 历史只保留最近 40 个真实点，并在不可用后清空。
    #[test]
    fn history_is_bounded_and_never_keeps_unavailable_points() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let outcomes = (0..(METRICS_HISTORY_LEN + 5)).map(|index| usage(Some(index as f32), 1024));
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new(outcomes)));
        for step in 0..(METRICS_HISTORY_LEN + 5) {
            sampler.sample(&targets, at(step as i64 * 1000));
        }
        let value = sampler.machine_metrics(id).expect("history");
        match value.reading {
            MetricsReading::Usage { cpu_history, .. } => {
                assert_eq!(cpu_history.len(), METRICS_HISTORY_LEN);
                assert_eq!(cpu_history.last().copied(), Some(44.0));
                assert_eq!(cpu_history.first().copied(), Some(5.0));
            }
            other => panic!("unexpected reading: {other:?}"),
        }
    }

    /// 同一台机器在一个心跳里出现两次只采样一次。
    #[test]
    fn duplicate_targets_sample_once() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11), target(id, 1, 100, 11)];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([usage(None, 1024)])));
        let tick = sampler.sample(&targets, at(0));
        assert_eq!(tick.sampled, 1);
        assert_eq!(sampler.len(), 1);
    }

    /// 系统时钟回拨不能把采样永久卡住；负间隔按到期处理。
    #[test]
    fn clock_regression_does_not_stall_sampling() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([
            usage(None, 1024),
            usage(Some(1.0), 1024),
        ])));
        sampler.sample(&targets, at(10_000));
        assert_eq!(sampler.sample(&targets, at(9_000)).sampled, 1);
    }

    /// 两次采样之间 CPU 为 None 时不进入历史；之后的真实点仍会追加。
    #[test]
    fn unknown_cpu_points_are_not_added_to_history() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([
            usage(None, 1024),
            usage(None, 1024),
            usage(Some(9.5), 1024),
        ])));
        sampler.sample(&targets, at(0));
        sampler.sample(&targets, at(1000));
        match sampler.machine_metrics(id).unwrap().reading {
            MetricsReading::Usage { cpu_history, .. } => assert!(cpu_history.is_empty()),
            other => panic!("unexpected reading: {other:?}"),
        }
        sampler.sample(&targets, at(2000));
        match sampler.machine_metrics(id).unwrap().reading {
            MetricsReading::Usage { cpu_history, .. } => assert_eq!(cpu_history, vec![9.5]),
            other => panic!("unexpected reading: {other:?}"),
        }
    }

    /// 内存/磁盘计数不可读时保持 `None`，不能被补成 0；真实 CPU 点仍照常记录。
    #[test]
    fn unreadable_memory_and_io_stay_unknown() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler =
            MetricsSampler::new(Box::new(ScriptedProbe::new([MetricsProbeOutcome::Usage(
                ProcessUsage {
                    cpu_percent: Some(4.0),
                    memory_bytes: None,
                    disk_read_bytes: None,
                    disk_written_bytes: None,
                },
            )])));
        sampler.sample(&targets, at(0));
        let value = sampler
            .machine_metrics(id)
            .expect("usage with unknown counters");
        assert!(value.has_usage());
        match value.reading {
            MetricsReading::Usage {
                cpu_percent,
                memory_bytes,
                disk_read_bytes,
                disk_written_bytes,
                cpu_history,
            } => {
                assert_eq!(cpu_percent, Some(4.0));
                assert_eq!(memory_bytes, None, "unknown memory must not become 0 B");
                assert_eq!(disk_read_bytes, None);
                assert_eq!(disk_written_bytes, None);
                assert_eq!(cpu_history, vec![4.0]);
            }
            other => panic!("unexpected reading: {other:?}"),
        }
    }

    /// 故障恢复入口 `invalidate_all`：旧 Usage 立即变为不可读（界面/控制通道不再
    /// 显示 `available=true`），历史清空，但不改变下次到期的节流时间。
    #[test]
    fn invalidate_all_drops_values_but_keeps_cadence() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler = MetricsSampler::new(Box::new(ScriptedProbe::new([
            usage(Some(10.0), 2048),
            usage(Some(20.0), 2048),
            usage(Some(30.0), 2048),
        ])));
        sampler.sample(&targets, at(0));
        sampler.sample(&targets, at(1000));
        sampler.cache.invalidate_all(MetricsUnavailable::Unreadable);
        let value = sampler
            .machine_metrics(id)
            .expect("entry keeps its identity");
        assert_eq!(
            value.reading,
            MetricsReading::Unavailable {
                reason: MetricsUnavailable::Unreadable
            }
        );
        // 仍然按上次尝试+1 秒到期，不会因故障恢复而每帧重试。
        assert_eq!(sampler.sample(&targets, at(1500)).sampled, 0);
        assert_eq!(sampler.sample(&targets, at(2000)).sampled, 1);
        match sampler.machine_metrics(id).unwrap().reading {
            MetricsReading::Usage { cpu_history, .. } => {
                assert_eq!(cpu_history, vec![30.0], "old history was cleared")
            }
            other => panic!("unexpected reading: {other:?}"),
        }
    }

    /// `clear` 丢弃全部值，用于窗口关闭；不会把“没有值”变成 0。
    #[test]
    fn clear_drops_every_cached_value() {
        let id = MachineId::new_v4();
        let targets = [target(id, 1, 100, 11)];
        let mut sampler =
            MetricsSampler::new(Box::new(ScriptedProbe::new([usage(Some(1.0), 1024)])));
        sampler.sample(&targets, at(0));
        sampler.clear();
        assert!(sampler.is_empty());
        assert_eq!(sampler.machine_metrics(id), None);
    }
}
