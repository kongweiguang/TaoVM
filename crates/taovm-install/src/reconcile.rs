// @author kongweiguang
//!
//! 重开客户端后的进程对账。
//!
//! 进程状态与日志是两件不同的事实：
//! - `Launching` 只有 permit、没有 PID，无法证明子进程是否存在；绝不重新 spawn，
//!   也不猜测“应该已经退出”。
//! - `Running` 有 PID，但没有原 `Child` 句柄。这里只用 `sysinfo` 安全 API 读取
//!   PID 的启动时间/映像路径来**报告**身份；即使发现进程仍在，也绝不按 PID
//!   终止。没有句柄就没有安全清理路径，必须让用户/Manager 决定。
//! - PID 已不是当初那个进程（或已退出）时，补一次串口扫描并调用
//!   `on_process_exit(None, …)`，让状态机依据现有串口证据决定重试/续接/失败。
//!   这不会把“没看到完成标记”推断成安装成功。
//!
//! 对账本身只修正“进程已不在”的观测事实；它不生成 permit、不启动进程、不
//! 删除介质，也不要求用户授权（读取/修正观测不是新的写盘动作）。

use crate::error::{Result, blocked};
use std::path::Path;
use taovm_restore::fsx::absolutize;
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::serial::SerialProgress;
use taovm_restore::state::{ExitDecision, InstallRecord, NextAction, ProcessState, Stage};
use taovm_restore::time::Timestamp;
use taovm_restore::{ErrorCode, Orchestrator};

/// 归属证据：另一台机器的运行会话绑定 PID、启动时间与已知运行时映像。
/// 只有三者同时匹配，才允许把同路径进程从“本机未确认启动”的候选中排除。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownProcessOwner {
    pub pid: u32,
    pub start_time: u64,
    pub runtime_image: std::path::PathBuf,
}

/// 对账结论。`Unknown` 表示身份不可读或状态组合无法安全解释，调用方必须阻断
/// 新的启动，而不是把它当作“进程已退出”。
#[derive(Debug, Clone)]
pub enum Reconciliation {
    Idle {
        stage: Stage,
        next_action: NextAction,
        media_ready: bool,
    },
    Launching {
        phase: String,
        permit_id: uuid::Uuid,
        requested_at: Timestamp,
        message: String,
    },
    OrphanRunning {
        phase: String,
        pid: u32,
        identity: String,
        message: String,
    },
    ProcessGone {
        phase: String,
        decision: ExitDecision,
        serial_bytes: u64,
        percent: i32,
    },
    Unknown {
        stage: Stage,
        message: String,
    },
}

impl Reconciliation {
    /// 稳定 JSON 证据。`OrphanRunning` 不会被描述为可继续/成功。
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Idle {
                stage,
                next_action,
                media_ready,
            } => serde_json::json!({
                "reconciliation": "idle",
                "stage": stage.as_str(),
                "next_action": format!("{next_action:?}"),
                "media_ready": media_ready,
            }),
            Self::Launching {
                phase,
                permit_id,
                requested_at,
                message,
            } => serde_json::json!({
                "reconciliation": "launching",
                "phase": phase,
                "permit_id": permit_id.hyphenated().to_string(),
                "requested_at": requested_at,
                "message": message,
            }),
            Self::OrphanRunning {
                phase,
                pid,
                identity,
                message,
            } => serde_json::json!({
                "reconciliation": "orphan_running",
                "phase": phase,
                "pid": pid,
                "identity": identity,
                "message": message,
            }),
            Self::ProcessGone {
                phase,
                decision,
                serial_bytes,
                percent,
            } => serde_json::json!({
                "reconciliation": "process_gone",
                "phase": phase,
                "decision": format!("{decision:?}"),
                "serial_bytes": serial_bytes,
                "percent": percent,
            }),
            Self::Unknown { stage, message } => serde_json::json!({
                "reconciliation": "unknown",
                "stage": stage.as_str(),
                "message": message,
            }),
        }
    }

    /// 是否可以安全开始新的启动。只有 Idle/明确 Gone 才为真；OrphanRunning/
    /// Launching/Unknown 必须阻断，直到用户或 Manager 处理。
    pub fn may_launch(&self) -> bool {
        matches!(self, Self::Idle { .. } | Self::ProcessGone { .. })
    }
}

/// 打开已有 recovery 并对账。会取得 recovery OS 锁；另一个进程持有锁时返回
/// `MachineBusy`，不会并发修改状态。
pub fn reconcile(machine_dir: &Path) -> Result<Reconciliation> {
    reconcile_with_probe(machine_dir, &taovm_stambha::process::probe_process)
}

/// 进程事实由调用方提供，生产使用系统探测，测试注入合成事实，避免查询真实进程。
pub(crate) fn reconcile_with_probe(
    machine_dir: &Path,
    probe: &dyn Fn(u32) -> taovm_stambha::process::ProcessProbe,
) -> Result<Reconciliation> {
    let machine_dir = absolutize(machine_dir)?;
    let mut orchestrator = Orchestrator::open(&machine_dir)?;
    let layout = RecoveryLayout::open(&machine_dir)?;
    let record = orchestrator.record().clone();
    if record.machine_id != layout.machine_id() {
        return Err(blocked(
            ErrorCode::StateIdentityMismatch,
            "install record machine id does not match the P04 directory",
            "reopen the original machine; never copy recovery files between machines",
        ));
    }
    let phase_process = active_process(&record);
    let Some((phase, process)) = phase_process else {
        let next_action = orchestrator.next_action()?;
        return Ok(Reconciliation::Idle {
            stage: record.stage,
            next_action,
            media_ready: record.media.is_some(),
        });
    };
    let classification = classify_process(process, probe);
    match classification {
        ProcessClassification::Launching {
            permit_id,
            requested_at,
        } => Ok(Reconciliation::Launching {
            phase: phase.clone(),
            permit_id,
            requested_at,
            message: "启动许可已持久化但未确认；无法证明子进程是否存在。先确认任务管理器中没有该运行时的 QEMU，再使用“放弃未确认启动”让状态机依据现有串口证据写回，绝不自动再次启动"
                .to_owned(),
        }),
        ProcessClassification::Running { pid, identity } => Ok(Reconciliation::OrphanRunning {
            phase,
            pid,
            identity,
            message: "原始子进程句柄已丢失；QMP/stdio 不能安全重连，本适配器不会按 PID 终止。等待该进程退出或由用户在系统中关闭后，重新对账"
                .to_owned(),
        }),
        ProcessClassification::Unknown { pid, reason } => Ok(Reconciliation::Unknown {
            stage: record.stage,
            message: format!(
                "无法证明 pid {pid} 是否仍属于本次启动：{reason}。不会重复开盘；请稍后重新对账。若只是旧记录缺少启动时间且系统进程表可读，可在确认没有该运行时 QEMU 后放弃未确认启动；进程表不可读时不会开放该入口"
            ),
        }),
        ProcessClassification::Gone => {
            // 进程已不在；先扫描串口，再让状态机依据证据决定后续。退出码未知是
            // 诚实事实：调用方不能把 None 当成 0。
            let (progress, serial_bytes) = final_serial_or_terminal(&orchestrator, true)?;
            let decision = orchestrator.on_process_exit(
                None,
                &progress,
                serial_bytes,
                Timestamp::now(),
            )?;
            Ok(Reconciliation::ProcessGone {
                phase,
                decision,
                serial_bytes,
                percent: progress.percent,
            })
        }
    }
}

/// 进程已证实退出时可用已保存进度结算原盘上的安装后会话。恢复仍要求实际尾读，
/// 终态沿用旧证据。日志缺失不会产生任何新的成功证据。
fn final_serial_or_terminal(
    orchestrator: &Orchestrator,
    confirmed_process_gone: bool,
) -> Result<(SerialProgress, u64)> {
    match orchestrator.read_serial_tail() {
        Ok(value) => Ok(value),
        Err(error) => {
            let record = orchestrator.record();
            if matches!(record.stage, Stage::Failed | Stage::Blocked | Stage::Ready)
                && let Some(previous) = record.last_progress()
                && let Some((_, offset)) = record.serial_attempt_cursor()
            {
                return Ok((previous.clone(), offset));
            }
            if confirmed_process_gone
                && error.code() == ErrorCode::SerialUnreadable
                && record.restored_post_install_phase().is_some()
                && record
                    .post_install
                    .as_ref()
                    .is_some_and(|post| post.process.is_running())
                && let Some((mode, offset)) = record.serial_attempt_cursor()
            {
                let progress = record
                    .last_progress()
                    .cloned()
                    .unwrap_or_else(|| SerialProgress::new(mode));
                return Ok((progress, offset));
            }
            Err(error)
        }
    }
}

/// 当前活动进程的实际启动阶段与状态。首帧可能提前推进展示阶段，不能据此
/// 错报退出的是哪次启动；旧记录仍按原有阶段展示。
fn active_process(record: &taovm_restore::state::InstallRecord) -> Option<(String, &ProcessState)> {
    if let Some(restore) = &record.restore
        && restore.process.is_active()
    {
        return Some(("restore".to_owned(), &restore.process));
    }
    if let Some(post) = &record.post_install
        && post.process.is_active()
    {
        let phase = if post.launch_phase == Some(taovm_restore::command::LaunchPhase::FirstBoot)
            || (post.launch_phase.is_none() && post.stage == Stage::FirstBoot)
        {
            "first_boot"
        } else {
            "setup_assistant"
        };
        return Some((phase.to_owned(), &post.process));
    }
    None
}

/// 纯分类结果，供测试和 reconcile 共用。`Gone` 只在能证明“原来那个进程已不在”
/// 时返回；系统没有该进程与系统拒绝读取必须分开。
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProcessClassification {
    Launching {
        permit_id: uuid::Uuid,
        requested_at: Timestamp,
    },
    Running {
        pid: u32,
        identity: String,
    },
    Unknown {
        pid: u32,
        reason: String,
    },
    Gone,
}

/// 按 P09 进程状态分类。`probe` 抽象掉真实 sysinfo，测试可注入确定事实；
/// 生产传入 `probe_process`。
fn classify_process(
    process: &ProcessState,
    probe: &dyn Fn(u32) -> taovm_stambha::process::ProcessProbe,
) -> ProcessClassification {
    use taovm_stambha::process::ProcessProbe;
    match process {
        ProcessState::NotStarted | ProcessState::Exited { .. } => ProcessClassification::Gone,
        ProcessState::Launching {
            permit_id,
            requested_at,
        } => ProcessClassification::Launching {
            permit_id: *permit_id,
            requested_at: requested_at.clone(),
        },
        ProcessState::Running {
            pid,
            process_start_time,
            ..
        } => match probe(*pid) {
            // 系统明确没有这个 PID：可以安全地写回退出，让状态机依据串口决定。
            ProcessProbe::NotRunning => ProcessClassification::Gone,
            ProcessProbe::Unavailable { reason } => {
                ProcessClassification::Unknown { pid: *pid, reason }
            }
            ProcessProbe::Running(identity) => match (*process_start_time, identity.start_time) {
                // 启动时记录了启动时间，当前仍一致：确实是原进程。
                (Some(expected), Some(actual)) if expected == actual => {
                    ProcessClassification::Running {
                        pid: *pid,
                        identity: identity.describe(),
                    }
                }
                // 启动时间不同：PID 已被复用，原进程已不在。
                (Some(_), Some(_)) => ProcessClassification::Gone,
                // 旧状态没有启动时间，或当前读不到启动时间：不能证明是原进程，
                // 也不能据此重复开盘。
                _ => ProcessClassification::Unknown {
                    pid: *pid,
                    reason: "持久化状态没有进程启动时间，或当前无法读取启动时间".to_owned(),
                },
            },
        },
    }
}

/// 正常启动前的安装进程事实。
///
/// 为什么需要单独的只读判定：P09 到达 `Ready` 后会让 QEMU 继续运行（首次启动/
/// 设置助理阶段），而安装记录里的 `restore.process`/`post_install.process`
/// 是唯一能证明“这台机器的系统盘是否仍被安装阶段 QEMU 占用”的权威事实。
/// 正常运行引擎不能只看安装阶段、也不能只看本进程内存中的安装会话。
///
/// `Exited` 只在能可靠证明“当初那个进程已不在”时返回（PID 不存在或启动时间
/// 不同）；`Launching`、仍存活、身份不可读与多个活动记录一律 `Blocked`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallProcessGate {
    /// 记录里没有未结束的安装进程。
    Clear,
    /// 记录的安装进程已被可靠证明退出；可以继续正常启动。
    Exited { phase: &'static str, detail: String },
    /// 无法证明系统盘空闲；正常启动必须拒绝，不能重开盘。
    Blocked { phase: &'static str, detail: String },
}

/// 只读汇总 `restore.process` 与 `post_install.process`，不写安装状态。
///
/// `probe` 与重开对账 (`reconcile`) 共用同一 `classify_process` 分类；生产传
/// `probe_process`，隔离测试注入确定事实，因此回归不依赖本机是否恰好存在同名进程。
pub fn install_process_gate(
    record: &InstallRecord,
    probe: &dyn Fn(u32) -> taovm_stambha::process::ProcessProbe,
) -> InstallProcessGate {
    let mut active: Vec<(&'static str, &ProcessState)> = Vec::new();
    if let Some(restore) = &record.restore
        && restore.process.is_active()
    {
        active.push(("恢复", &restore.process));
    }
    if let Some(post) = &record.post_install
        && post.process.is_active()
    {
        let phase = if post.stage == Stage::FirstBoot {
            "首次启动"
        } else {
            "设置助理"
        };
        active.push((phase, &post.process));
    }
    if active.is_empty() {
        return InstallProcessGate::Clear;
    }
    if active.len() > 1 {
        // 正常状态机一次只允许一个活动进程；两条同时活动说明记录自相矛盾，
        // 不能猜哪一条才是占用系统盘的那个。
        return InstallProcessGate::Blocked {
            phase: "安装记录",
            detail: "同时存在多个未结束的安装进程记录；不能判断哪一个仍占用系统盘".to_owned(),
        };
    }
    let (phase, process) = active[0];
    match classify_process(process, probe) {
        ProcessClassification::Gone => InstallProcessGate::Exited {
            phase,
            detail: "记录的安装进程已被可靠证明退出（PID 不在或启动时间不同）".to_owned(),
        },
        ProcessClassification::Launching { permit_id, .. } => InstallProcessGate::Blocked {
            phase,
            detail: format!(
                "启动许可 {} 已写入但没有进程 ACK，不能据此认为没有 QEMU",
                permit_id.hyphenated()
            ),
        },
        ProcessClassification::Running { pid, identity } => InstallProcessGate::Blocked {
            phase,
            detail: format!("安装阶段的 QEMU 仍被证明在运行（pid {pid}，{identity}）"),
        },
        ProcessClassification::Unknown { pid, reason } => InstallProcessGate::Blocked {
            phase,
            detail: format!("pid {pid} 的身份无法证明：{reason}"),
        },
    }
}

/// 用户显式放弃一个**无法证明**的启动许可。
///
/// 只有在以下证据同时成立时才写回退出：
/// - 持久化状态仍是 `Launching`，或 `Running` 但旧状态没有启动时间；
/// - permit 与调用方确认的一致；
/// - 当前系统进程表中没有映像路径等于受信 QEMU 的进程。
///
/// 该函数不生成 permit、不启动进程、不删除介质；写回后仍由状态机依据现有串口
/// 证据决定 Failed/Retry/NeedsUser，绝不推断安装成功。
pub fn abandon_unreconciled_launch(
    machine_dir: &Path,
    expected_permit: &str,
    qemu_exe: &Path,
    known_other: &[KnownProcessOwner],
) -> Result<ExitDecision> {
    abandon_unreconciled_launch_with_scan(
        machine_dir,
        expected_permit,
        qemu_exe,
        known_other,
        &taovm_stambha::process::processes_with_image,
    )
}

/// 注入式实现：生产入口传入真实进程表扫描，隔离测试传入明确的合成候选。
/// 许可、归属与 fail-closed 逻辑与生产完全相同，测试不依赖本机是否恰好运行
/// 同名 QEMU，也不会因并行夹具造成间歇失败。
pub(crate) fn abandon_unreconciled_launch_with_scan(
    machine_dir: &Path,
    expected_permit: &str,
    qemu_exe: &Path,
    known_other: &[KnownProcessOwner],
    scan: &dyn Fn(&Path) -> taovm_stambha::process::ImageProcessScan,
) -> Result<ExitDecision> {
    use taovm_stambha::process::ImageProcessScan;
    let expected_permit = uuid::Uuid::parse_str(expected_permit).map_err(|error| {
        blocked(
            ErrorCode::InvalidInput,
            format!("launch permit is not a UUID: {error}"),
            "refresh the status and confirm the displayed permit again",
        )
    })?;
    let machine_dir = absolutize(machine_dir)?;
    let mut orchestrator = Orchestrator::open(&machine_dir)?;
    let record = orchestrator.record().clone();
    let Some((_phase, process)) = active_process(&record) else {
        return Err(blocked(
            ErrorCode::LaunchNotReconciled,
            "no active process state to abandon",
            "re-read the machine status; do not start another process",
        ));
    };
    let allowed = match process {
        ProcessState::Launching { permit_id, .. } => *permit_id == expected_permit,
        ProcessState::Running {
            permit_id,
            process_start_time,
            ..
        } => *permit_id == expected_permit && process_start_time.is_none(),
        _ => false,
    };
    if !allowed {
        return Err(blocked(
            ErrorCode::LaunchNotReconciled,
            "the launch permit no longer matches the persisted process state",
            "refresh the status; a proven-running process must be closed or waited for, not abandoned",
        ));
    }
    match scan(qemu_exe) {
        ImageProcessScan::Unavailable { reason } => {
            return Err(blocked(
                ErrorCode::LaunchNotReconciled,
                format!("cannot inspect the process table: {reason}"),
                "retry when the system process table is readable; do not start a second QEMU blind",
            ));
        }
        ImageProcessScan::Processes(candidates) => {
            let mut unowned = Vec::new();
            for candidate in candidates {
                if candidate_belongs_to_other(&candidate, qemu_exe, known_other) {
                    continue;
                }
                unowned.push(candidate);
            }
            if !unowned.is_empty() {
                let detail = unowned
                    .iter()
                    .map(|candidate| {
                        let pid = candidate.identity.pid;
                        if candidate.same_image {
                            format!("pid {pid} 使用同映像但未绑定到已确认的其他机器")
                        } else {
                            format!("pid {pid} 同名进程的映像不可读或路径不一致")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("；");
                return Err(blocked(
                    ErrorCode::LaunchNotReconciled,
                    format!("cannot prove the launch is abandoned: {detail}"),
                    "close/wait for the VM process or verify the other machine session; the adapter will not kill by PID, skip an unreadable image, or guess ownership",
                ));
            }
        }
    }
    let (progress, serial_bytes) = final_serial_or_terminal(&orchestrator, false)?;
    orchestrator.on_process_exit(None, &progress, serial_bytes, Timestamp::now())
}

/// 候选进程是否已被另一台机器的运行会话可靠绑定。要求 PID、启动时间、已知
/// 运行时映像三者同时匹配；映像不可读或启动时间缺失一律不算证据。
fn candidate_belongs_to_other(
    candidate: &taovm_stambha::process::ImageProcessCandidate,
    qemu_exe: &Path,
    known_other: &[KnownProcessOwner],
) -> bool {
    if !candidate.same_image {
        return false;
    }
    let Some(start_time) = candidate.identity.start_time else {
        return false;
    };
    known_other.iter().any(|owner| {
        owner.pid == candidate.identity.pid
            && owner.start_time == start_time
            && same_runtime_image(&owner.runtime_image, qemu_exe)
    })
}

/// 比较两个运行时映像路径；无法规范化时按平台规则比较文本，不做前缀猜测。
fn same_runtime_image(left: &Path, right: &Path) -> bool {
    let left = std::fs::canonicalize(left).unwrap_or_else(|_| left.to_path_buf());
    let right = std::fs::canonicalize(right).unwrap_or_else(|_| right.to_path_buf());
    #[cfg(windows)]
    {
        left.to_string_lossy()
            .eq_ignore_ascii_case(&right.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_stambha::process::{ImageProcessCandidate, ProcessIdentity, ProcessProbe};
    use uuid::Uuid;

    fn running(pid: u32, current_start: Option<u64>) -> ProcessProbe {
        match current_start {
            Some(start) => ProcessProbe::Running(ProcessIdentity {
                pid,
                start_time: Some(start),
                image_path: Some("C:/test/qemu.exe".to_owned()),
            }),
            None => ProcessProbe::Unavailable {
                reason: "process table unavailable".to_owned(),
            },
        }
    }

    fn persisted_running(pid: u32, process_start_time: Option<u64>) -> ProcessState {
        ProcessState::Running {
            permit_id: Uuid::new_v4(),
            pid,
            started_at: Timestamp::from_unix_ms(2),
            process_start_time,
        }
    }

    /// Launching 不能被猜成已退出。
    #[test]
    fn launching_is_not_treated_as_gone() {
        let process = ProcessState::Launching {
            permit_id: Uuid::new_v4(),
            requested_at: Timestamp::from_unix_ms(1),
        };
        let result = classify_process(&process, &|pid| running(pid, None));
        assert!(matches!(result, ProcessClassification::Launching { .. }));
    }

    /// 系统明确没有该 PID 时必须写回 Gone，不能再永久阻断。
    #[test]
    fn missing_process_is_gone_not_unknown() {
        let result = classify_process(&persisted_running(424242, Some(7)), &|_pid| {
            ProcessProbe::NotRunning
        });
        assert_eq!(result, ProcessClassification::Gone);
    }

    /// 系统拒绝读取/进程表不可用时必须阻断，而不是当成 Gone。
    #[test]
    fn unavailable_process_table_is_unknown() {
        let result = classify_process(&persisted_running(424242, Some(7)), &|pid| {
            running(pid, None)
        });
        assert!(matches!(
            result,
            ProcessClassification::Unknown { pid: 424242, .. }
        ));
    }

    /// 启动时间不同表示 PID 已被复用，原进程已不在。
    #[test]
    fn reused_pid_is_gone() {
        let result = classify_process(&persisted_running(424242, Some(7)), &|pid| {
            running(pid, Some(8))
        });
        assert_eq!(result, ProcessClassification::Gone);
    }

    /// 启动时间一致时才是原进程；旧状态没有启动时间时不能猜成还在运行。
    #[test]
    fn same_start_time_is_running_and_missing_identity_is_unknown() {
        let same = classify_process(&persisted_running(424242, Some(7)), &|pid| {
            running(pid, Some(7))
        });
        assert!(matches!(same, ProcessClassification::Running { .. }));
        let old = classify_process(&persisted_running(424242, None), &|pid| {
            running(pid, Some(7))
        });
        assert!(matches!(old, ProcessClassification::Unknown { .. }));
    }

    /// 已退出/未启动状态可安全进入重开流程。
    #[test]
    fn exited_process_is_gone() {
        let process = ProcessState::Exited {
            permit_id: Uuid::new_v4(),
            exit_code: Some(0),
            at: Timestamp::from_unix_ms(3),
        };
        assert_eq!(
            classify_process(&process, &|pid| running(pid, None)),
            ProcessClassification::Gone
        );
        assert_eq!(
            classify_process(&ProcessState::NotStarted, &|pid| running(pid, None)),
            ProcessClassification::Gone
        );
    }

    /// 同映像但未绑定、启动时间不同、映像不可读都不能被静默排除。
    #[test]
    fn other_owner_requires_pid_start_and_runtime() {
        let image = Path::new("C:/runtime/qemu/bin/qemu-system-x86_64.exe");
        let candidate = ImageProcessCandidate {
            identity: ProcessIdentity {
                pid: 42,
                start_time: Some(7),
                image_path: Some(image.display().to_string()),
            },
            same_image: true,
        };
        let known = vec![KnownProcessOwner {
            pid: 42,
            start_time: 7,
            runtime_image: image.to_path_buf(),
        }];
        assert!(candidate_belongs_to_other(&candidate, image, &known));

        let other_start = vec![KnownProcessOwner {
            pid: 42,
            start_time: 8,
            runtime_image: image.to_path_buf(),
        }];
        assert!(!candidate_belongs_to_other(&candidate, image, &other_start));

        let other_runtime = vec![KnownProcessOwner {
            pid: 42,
            start_time: 7,
            runtime_image: Path::new("C:/other-runtime/qemu/bin/qemu-system-x86_64.exe")
                .to_path_buf(),
        }];
        assert!(!candidate_belongs_to_other(
            &candidate,
            image,
            &other_runtime
        ));

        let unreadable = ImageProcessCandidate {
            same_image: false,
            ..candidate.clone()
        };
        assert!(!candidate_belongs_to_other(&unreadable, image, &known));
    }

    /// 只有 Idle/Gone 才允许新启动；孤立进程必须阻断。
    #[test]
    fn only_settled_reconciliations_allow_launch() {
        let idle = Reconciliation::Idle {
            stage: Stage::MediaReady,
            next_action: NextAction::LaunchRestore,
            media_ready: true,
        };
        assert!(idle.may_launch());
        let orphan = Reconciliation::OrphanRunning {
            phase: "restore".to_owned(),
            pid: 1,
            identity: "pid=1".to_owned(),
            message: "x".to_owned(),
        };
        assert!(!orphan.may_launch());
        let launching = Reconciliation::Launching {
            phase: "restore".to_owned(),
            permit_id: Uuid::new_v4(),
            requested_at: Timestamp::from_unix_ms(4),
            message: "x".to_owned(),
        };
        assert!(!launching.may_launch());
    }
}
