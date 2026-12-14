// @author kongweiguang

//! 引擎进程的 CPU、内存与磁盘 I/O 采样。
//!
//! 为什么放在这里而不是 UI 或应用层：本 crate 已经拥有 `process` 模块的
//! `ProcessIdentity`（pid + 启动时间 + 映像路径）与唯一一份 `sysinfo` 依赖；
//! 资源监控必须与“这个 pid 现在还是不是当初那个进程”使用同一条身份口径。
//! 视图与应用层只消费纯值，不接触进程表。
//!
//! 安全与真实性约束：
//! - 只读：不发送信号、不按 pid 终止、不打开句柄做写操作。
//! - 先核对启动时间再给值：pid 相同但启动时间不同即 PID 复用，返回
//!   [`ProcessUsageSample::IdentityMismatch`]，**绝不**把新进程的占用算到旧会话上。
//! - 没有可证明的时间（启动时间为 0/缺失）时返回
//!   [`ProcessUsageSample::Unverifiable`]，不能用“没读数”冒充 0。
//! - 第一次刷新没有上一个 CPU 计数点，`cpu_percent` 为 `None` 而不是 `0.0`：
//!   sysinfo 的首个 CPU 百分比没有时间区间，填 0 会让界面显示一个编造的“空闲”。
//! - 用量读取失败与进程已退出分开：前者只说明本机读不到，不能据此写回“已退出”。
//!
//! 采样频率不在这里决定。`System` 需要保留上一次刷新状态才能算出区间 CPU 占比，
//! 因此调用方必须复用一个 [`ProcessMetricsSampler`]（单一后台采样器），而不是
//! 每次新建。

use std::collections::BTreeMap;

use sysinfo::{DiskUsage, Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// 一次进程用量。字节数来自操作系统计数器，读不到时是 `None`。
///
/// 为什么内存/磁盘用 `Option`：`sysinfo` 在读取失败时不给错误位，只把值留在
/// 0（或上次读到的旧值）。直接暴露 0 会让界面与控制通道把“读不到”显示成
/// “0 B / 0 IO”，与“不显示推测值”相反。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProcessUsage {
    /// 单核百分比（多核进程可以超过 100）。`None` 表示这是该进程的第一次采样，
    /// 还没有可比的上一个计数点。
    pub cpu_percent: Option<f32>,
    /// 常驻内存（RSS）字节数；`None` 表示系统没有提供可读的工作集计数。
    pub memory_bytes: Option<u64>,
    /// 自进程启动以来读取的字节数（OS 累计计数器）；`None` 表示 I/O 计数器读不到。
    pub disk_read_bytes: Option<u64>,
    /// 自进程启动以来写入的字节数（OS 累计计数器）；`None` 表示 I/O 计数器读不到。
    pub disk_written_bytes: Option<u64>,
}

/// 采样结论。每个分支都对应一个可复核的现场事实。
#[derive(Debug, Clone, PartialEq)]
pub enum ProcessUsageSample {
    /// 身份核对通过，返回真实用量。
    Usage(ProcessUsage),
    /// 该 pid 已不在进程表中。
    NotRunning,
    /// pid 仍存在，但启动时间与记录不一致：这是另一个进程（PID 复用）。
    IdentityMismatch,
    /// 进程存在，但读不到可比的身份或用量；不能给出数值。
    Unverifiable { reason: &'static str },
}

/// 单一采样器。`System` 必须在多次调用间复用，才能得到区间 CPU 占比。
///
/// 每个 pid 只按调用方给的已核实身份采样；本类型不持有机器或会话状态，
/// 也不缓存用量。缓存与节流属于应用层，避免两处各自决定“多久采一次”。
pub struct ProcessMetricsSampler {
    /// `None` 只在系统进程表不可用时出现；构造不失败，让资源监控的故障
    /// 不阻断管理器启动。
    system: Option<System>,
    /// 上一次刷新到的进程启动时间。用于识别“同一个 pid 换了进程”，并让
    /// 复用 pid 的新进程从 `cpu_percent = None` 重新开始，而不是继承旧区间。
    last_start: BTreeMap<u32, u64>,
}

impl Default for ProcessMetricsSampler {
    /// 生产默认：读取本机进程表；失败时保留一个会如实报告不可用的采样器。
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMetricsSampler {
    /// 构造采样器。`System` 初始化失败不返回 `Err`：资源监控是只读辅助能力，
    /// 不能让它阻止管理器打开；此时每次采样都会返回 `Unverifiable`。
    pub fn new() -> Self {
        Self {
            system: System::new().ok(),
            last_start: BTreeMap::new(),
        }
    }

    /// 按已核实的 pid + 启动时间采样。
    ///
    /// 约束：
    /// - `expected_start_time` 必须大于 0。记录里的 0 表示“当时读不到”，
    ///   不是“系统启动瞬间”，拿它比较会把无关进程当成同一会话。
    /// - 每次调用只刷新这一个 pid；`remove_dead_processes = true` 让已退出的
    ///   进程从 `System` 中移除，pid 复用时不会留下旧条目，其它 pid 的 CPU
    ///   计数点不受影响（多台虚拟机可以共用一个采样器）。
    pub fn sample(&mut self, pid: u32, expected_start_time: u64) -> ProcessUsageSample {
        if pid == 0 || expected_start_time == 0 {
            return ProcessUsageSample::Unverifiable {
                reason: "缺少可比的进程启动时间",
            };
        }
        let Some(system) = self.system.as_mut() else {
            return ProcessUsageSample::Unverifiable {
                reason: "系统进程表不可用",
            };
        };
        let pid_value = Pid::from_u32(pid);
        // 刷新前先看缓存：同一 pid 且同一启动时间才说明存在上一个 CPU 计数点。
        let first = self
            .last_start
            .get(&pid)
            .is_none_or(|started| *started != expected_start_time);
        let kind = ProcessRefreshKind::nothing()
            .with_cpu()
            .with_memory()
            .with_disk_usage();
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid_value]), true, kind);
        let Some(process) = system.process(pid_value) else {
            self.last_start.remove(&pid);
            return ProcessUsageSample::NotRunning;
        };
        let observed_start = process.start_time();
        if observed_start == 0 {
            self.last_start.remove(&pid);
            return ProcessUsageSample::Unverifiable {
                reason: "读不到该进程的启动时间",
            };
        }
        if observed_start != expected_start_time {
            // 现场 pid 属于另一个进程。清掉计数点，下一次按新身份采样时
            // CPU 从 None 开始，旧区间的值不会被继承。
            self.last_start.remove(&pid);
            return ProcessUsageSample::IdentityMismatch;
        }
        self.last_start.insert(pid, observed_start);
        let (memory_bytes, disk_read_bytes, disk_written_bytes) =
            readable_counters(process.memory(), process.disk_usage());
        ProcessUsageSample::Usage(ProcessUsage {
            // 首个点没有区间；只有确认上一个点属于同一进程时才读 cpu_usage。
            cpu_percent: if first {
                None
            } else {
                let value = process.cpu_usage();
                value.is_finite().then_some(value)
            },
            memory_bytes,
            disk_read_bytes,
            disk_written_bytes,
        })
    }

    /// 忘记一个 pid 的 CPU 计数点。
    ///
    /// 为什么需要显式入口：会话结束后调用方停止采样该 pid，但 `System` 里
    /// 可能还留着条目；机器重启后若恰好复用同一个 pid，虽然启动时间核对会
    /// 拒绝旧身份，但保留旧条目没有意义。只清计数点，不做任何进程操作。
    pub fn forget(&mut self, pid: u32) {
        self.last_start.remove(&pid);
    }
}

/// 把 sysinfo 的原始计数转成“可读/不可读”。
///
/// 约束：sysinfo 在 `GetProcessMemoryInfo` / `GetProcessIoCounters` 失败时
/// 不报错，只保留 0 或旧值，因而没有可靠的错误位。
/// - 活着的引擎进程不可能有 0 工作集：0 一定是没读到，返回 `None`；
/// - 磁盘读写两个累计计数都为 0 时，无法区分“真的从未做过 I/O”和“计数器
///   读不到”。宁可显示未知也不显示编造的 0 B；只要有一个非 0，就把两个
///   计数器都当作可读（其中一个为零是真实事实）。
fn readable_counters(memory: u64, disk: DiskUsage) -> (Option<u64>, Option<u64>, Option<u64>) {
    let memory_bytes = (memory > 0).then_some(memory);
    let (read, written) = if disk.total_read_bytes == 0 && disk.total_written_bytes == 0 {
        (None, None)
    } else {
        (Some(disk.total_read_bytes), Some(disk.total_written_bytes))
    };
    (memory_bytes, read, written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;
    use std::time::Duration;

    /// 本机当前进程的真实身份；启动时间必须可读，测试才有意义。
    fn own_identity() -> (u32, u64) {
        let pid = std::process::id();
        let probe = crate::process::probe_process(pid);
        let crate::process::ProcessProbe::Running(identity) = probe else {
            panic!("the test process must be visible to the process table");
        };
        let start = identity
            .start_time
            .filter(|value| *value > 0)
            .expect("the test process must expose a start time");
        (pid, start)
    }

    /// 缺少可证明的身份时不读取任何用量：0 不是“未知”，不能作为启动时间。
    #[test]
    fn unprovable_identity_never_yields_values() {
        let mut sampler = ProcessMetricsSampler::new();
        for (pid, started) in [(0, 1), (std::process::id(), 0)] {
            match sampler.sample(pid, started) {
                ProcessUsageSample::Unverifiable { reason } => {
                    assert!(!reason.is_empty(), "reason must be displayable");
                }
                other => panic!("unexpected sample: {other:?}"),
            }
        }
    }

    /// 同一个 pid、不同启动时间就是另一个进程；不能返回它的内存或 I/O。
    #[test]
    fn reused_pid_is_never_reported_as_the_recorded_engine() {
        let (pid, started) = own_identity();
        let mut sampler = ProcessMetricsSampler::new();
        assert_eq!(
            sampler.sample(pid, started.saturating_add(1)),
            ProcessUsageSample::IdentityMismatch
        );
    }

    /// 真实的两次采样：首个点不给 CPU 值，第二个点给出可解释的百分比；
    /// 内存与 I/O 是操作系统事实（读不到时是 `None`）。
    #[test]
    fn second_sample_reports_a_real_interval() {
        let (pid, started) = own_identity();
        let mut sampler = ProcessMetricsSampler::new();
        let ProcessUsageSample::Usage(first) = sampler.sample(pid, started) else {
            panic!("the test process must be sampled");
        };
        assert_eq!(first.cpu_percent, None, "first refresh has no interval");
        assert!(
            first.memory_bytes.is_some_and(|bytes| bytes > 0),
            "RSS must be readable: {:?}",
            first.memory_bytes
        );

        // sysinfo 的 CPU 区间下限是 200ms；多等一点避免把边界抖动当失败。
        sleep(Duration::from_millis(300));
        let ProcessUsageSample::Usage(second) = sampler.sample(pid, started) else {
            panic!("the test process must still be sampled");
        };
        let cpu = second.cpu_percent.expect("second refresh has an interval");
        assert!(cpu.is_finite() && cpu >= 0.0, "cpu must be real: {cpu}");
        assert!(second.memory_bytes.is_some_and(|bytes| bytes > 0));
    }

    /// 读不到的计数必须是 `None`，不能作为 0 B 传给界面或控制通道。
    #[test]
    fn unreadable_counters_are_unknown_not_zero() {
        let zero = DiskUsage::default();
        assert_eq!(readable_counters(0, zero), (None, None, None));

        let one_sided = DiskUsage {
            total_read_bytes: 4096,
            total_written_bytes: 0,
            ..DiskUsage::default()
        };
        assert_eq!(
            readable_counters(1024, one_sided),
            (Some(1024), Some(4096), Some(0)),
            "one non-zero counter proves the I/O read succeeded; zero on the other side is real"
        );
    }

    /// 已不存在的 pid 与身份不符必须分开：前者可以结算“已退出”，后者只是一个
    /// 不同的进程。这里只验证采样结论，不对真实进程做任何操作。
    #[test]
    fn missing_process_is_not_running() {
        // 极高的 pid 在 Windows/Linux 的正常进程表里都不会出现；先确认现场，
        // 若恰好存在就让测试明确失败，而不是静默改成别的断言。
        let pid = u32::MAX - 3;
        assert!(
            matches!(
                crate::process::probe_process(pid),
                crate::process::ProcessProbe::NotRunning
            ),
            "test pid must be free for this assertion to mean anything"
        );
        let mut sampler = ProcessMetricsSampler::new();
        assert_eq!(sampler.sample(pid, 1), ProcessUsageSample::NotRunning);
    }
}
