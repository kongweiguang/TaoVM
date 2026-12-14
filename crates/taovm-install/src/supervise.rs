// @author kongweiguang
//!
//! 单阶段监督与阶段自动衔接。
//!
//! 关键顺序（与 P09 状态机契约一致）：
//! 1. 启动前再次复核宿主事实、受信运行时、机器锁与介质；
//! 2. `begin_launch_with` 先持久化 `Launching` 并验证介质（可取消）；
//! 3. 运行 boot-plan（可取消/超时）→ 校验/改写 argv → spawn QEMU；
//! 4. spawn 成功后立即 ACK（带 PID、argv 指纹、QMP 端点证据），再握手；
//! 5. 轮询串口、进程退出、QMP 状态与状态机定时器；取消只记录请求，
//!    真正停止后调用 `on_process_exit`，由状态机决定 Stopped/Retry/续接；
//! 6. 任何失败都先停止子进程/写回进程退出，再返回；不会留下“状态 Running、
//!    实际进程已死”的假运行态。
//!
//! 成功判据只来自 P09 状态机：`ExitDecision::Ready` 需要 serial 的桌面/登录
//! 证据；不完整日志、QMP `running=false` 或退出码 0 都不会被当作安装成功。

use crate::cancel::InstallCancelToken;
use crate::driver::{MachineDriver, QmpEventInfo, StopReport};
use crate::error::{Result, blocked};
use crate::plan::{BootPlanner, finalize_boot_plan};
use crate::prepare::PreparedInstall;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use taovm_console::{ConsoleHub, ConsoleOptions, ScreendumpLimits};
use taovm_images::NoopProgress;
use taovm_restore::command::LaunchPhase;
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::serial::{SerialProgress, read_serial};
use taovm_restore::state::{ExitDecision, LaunchAck, NextAction, Stage, serial_mode_for};
use taovm_restore::time::Timestamp;
use taovm_restore::{Diagnostic, ErrorCode};

/// 监督轮询参数。默认 500 ms 一次串口扫描、每 10 次做一次 QMP 状态采样；
/// 测试可以缩短轮询，但状态机的总/静置超时不受它影响。
#[derive(Debug, Clone)]
pub struct SupervisorSettings {
    pub poll_interval: Duration,
    pub qmp_status_every: u32,
}

impl Default for SupervisorSettings {
    /// 生产默认值：足够细地观察串口增长，又不会让空闲轮询占满 CPU。
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(500),
            qmp_status_every: 10,
        }
    }
}

/// 控制台会话守卫。无论正常结束、错误返回还是 panic 展开，都关闭门面会话，
/// 避免界面在 QEMU 已不存在时仍收到“已连接”。它不停止进程——进程清理由
/// `stop_driver`/`SupervisedChild::Drop` 负责。
struct ConsoleSessionGuard<'a> {
    hub: Option<&'a ConsoleHub>,
    reason: String,
}

impl<'a> ConsoleSessionGuard<'a> {
    /// 新建守卫；`hub` 为空表示本阶段没有控制台。
    fn new(hub: Option<&'a ConsoleHub>) -> Self {
        Self {
            hub,
            reason: "阶段结束".to_owned(),
        }
    }

    /// 结束会话并记录原因。
    fn finish(&mut self, reason: &str) {
        self.reason = reason.to_owned();
        if let Some(hub) = self.hub.take() {
            hub.end_session(reason);
        }
    }
}

impl Drop for ConsoleSessionGuard<'_> {
    /// Drop 是最后一道防线：任何早退路径都不能留下“控制台仍连接”的假状态。
    fn drop(&mut self) {
        if let Some(hub) = self.hub.take() {
            hub.end_session(&self.reason);
        }
    }
}

/// 单阶段监督证据。`qmp_transport` 固定为 `stdio`，避免把状态里的 socket
/// 路径误读成实际建立的通道。
#[derive(Debug, Clone)]
pub struct PhaseReport {
    pub phase: LaunchPhase,
    pub attempt: u32,
    pub pid: Option<u32>,
    pub args_sha256: Option<String>,
    pub qmp_transport: &'static str,
    pub duration_ms: u128,
    pub serial_bytes: u64,
    pub last_progress_percent: i32,
    pub last_progress_step: Option<String>,
    pub qmp_status_queries: u64,
    pub qmp_events: Vec<QmpEventInfo>,
    pub exit_code: Option<i32>,
    pub stop_reason: Option<String>,
    pub cleaned_up: bool,
}

impl PhaseReport {
    /// 稳定 JSON 证据；不包含串口全文或凭据。
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "phase": self.phase.as_str(),
            "attempt": self.attempt,
            "pid": self.pid,
            "args_sha256": self.args_sha256,
            "qmp_transport": self.qmp_transport,
            "duration_ms": self.duration_ms.min(u64::MAX as u128) as u64,
            "serial_bytes": self.serial_bytes,
            "last_progress_percent": self.last_progress_percent,
            "last_progress_step": self.last_progress_step,
            "qmp_status_queries": self.qmp_status_queries,
            "qmp_events": self.qmp_events.iter().map(|event| serde_json::json!({
                "name": event.name,
                "reason": event.reason,
            })).collect::<Vec<_>>(),
            "exit_code": self.exit_code,
            "stop_reason": self.stop_reason,
            "cleaned_up": self.cleaned_up,
        })
    }
}

/// 单阶段结果。`fault` 非空表示监督期间发生 QMP/串口故障，但状态机已经收到
/// 进程退出并作出决策；调用方应把 fault 作为诊断展示，而不是丢弃已写回的状态。
#[derive(Debug, Clone)]
pub struct PhaseOutcome {
    pub phase: LaunchPhase,
    pub attempt: u32,
    pub decision: ExitDecision,
    pub report: PhaseReport,
    pub fault: Option<Diagnostic>,
}

/// 自动衔接结果。`retry_required` 为真时不会自动重跑破坏性恢复；Manager 必须
/// 让用户决定。`Ready` 只在状态机收到桌面/登录证据后出现。
#[derive(Debug, Clone)]
pub struct DriveReport {
    pub stage: Stage,
    pub phases: Vec<PhaseReport>,
    /// 每个阶段状态机给出的决策；保留给 Manager 展示，不参与控制。
    pub decisions: Vec<ExitDecision>,
    pub retry_required: bool,
    pub fault: Option<Diagnostic>,
}

/// 运行一个阶段直到进程退出/超时/取消/故障，并写回状态。
///
/// 调用方必须传入尚未启动的 driver；函数负责 spawn、ACK、握手和清理。返回
/// `Err` 只表示“启动前失败且状态已回退”或“停止后仍无法写回/清理”；进程运行
/// 期间的监督故障会放进 `PhaseOutcome.fault`，以便保留串口/QMP 证据。
///
/// 参数较多是刻意的：状态/阶段/重试授权/计划器/驱动/取消/进度/超时策略全部
/// 显式传入，避免隐藏全局状态；调用方必须逐项复核。
#[allow(clippy::too_many_arguments)]
pub fn run_phase(
    prepared: &mut PreparedInstall,
    phase: LaunchPhase,
    retry: Option<&crate::authorization::RetryAuthorization>,
    planner: &mut dyn BootPlanner,
    driver: &mut dyn MachineDriver,
    cancel: &InstallCancelToken,
    progress: &mut dyn FnMut(&SerialProgress),
    settings: &SupervisorSettings,
) -> Result<PhaseOutcome> {
    run_phase_with_console(
        prepared, phase, retry, planner, driver, cancel, progress, settings, None,
    )
}

/// 带可选控制台的阶段监督。控制台只借用 `driver` 已建立的唯一 QMP 通道；
/// 本函数不会启动第二个进程，也不会在界面关闭时停止虚拟机。
#[allow(clippy::too_many_arguments)]
pub fn run_phase_with_console(
    prepared: &mut PreparedInstall,
    phase: LaunchPhase,
    retry: Option<&crate::authorization::RetryAuthorization>,
    planner: &mut dyn BootPlanner,
    driver: &mut dyn MachineDriver,
    cancel: &InstallCancelToken,
    progress: &mut dyn FnMut(&SerialProgress),
    settings: &SupervisorSettings,
    console: Option<&ConsoleHub>,
) -> Result<PhaseOutcome> {
    prepared.ensure_authorized_for_phase(phase)?;
    ensure_next_action_matches(prepared, phase, retry)?;
    prepared.ensure_launch_host()?;
    prepared.refresh_trust()?;
    // 端口预留必须在 `begin_launch` 之前，且必须**占位**（不只探测）：一旦写出
    // Launching，状态就代表“可能已写盘”；而预留活到本阶段结束，安装路径与正常
    // 运行路径因此共用同一个端口空间。安装器阶段不转发，租约为空。
    let port_lease = prepared.reserve_forward_ports(phase)?;
    prepared.set_observed_phase(match phase {
        LaunchPhase::Restore => crate::ObservedPhase::Restore,
        LaunchPhase::FirstBoot => crate::ObservedPhase::FirstBoot,
        LaunchPhase::SetupAssistant => crate::ObservedPhase::SetupAssistant,
    });

    let started = Instant::now();
    let spec = prepared.orchestrator_mut().begin_launch_with(
        phase,
        Timestamp::now(),
        &cancel.images(),
        &mut NoopProgress,
    )?;
    let attempt = spec.attempt;

    // preview.3 的 boot-plan 输出把可写 vars 定在 recovery/uefi-vars.fd；在运行
    // engine 前就确保它存在，避免引擎因目标缺失而失败。首次从 P09 副本无覆盖
    // 创建，之后保留 NVRAM。
    if let Err(error) = ensure_uefi_vars(prepared) {
        return Err(abort_launch_error(prepared, error));
    }

    // boot-plan 失败时状态仍是 Launching；必须先写回一次进程退出，避免状态卡住。
    let raw = match planner.plan(&spec.boot_plan_command, &spec.boot_plan_expectation, cancel) {
        Ok(raw) => raw,
        Err(error) => return Err(abort_launch_error(prepared, error)),
    };
    let host = prepared.host_facts();
    // 只有 API present 与已释放的临时空分区同时成立时，才把 WHPX 视为可在
    // boot-plan 中使用；未知值一律按 false 处理，不猜测。
    let whpx_ready = host.is_some_and(|facts| {
        facts.whpx_api_present == Some(true)
            && facts.whpx_partition_passed == Some(true)
            && facts.whpx_partition_released
    });
    let plan = match finalize_boot_plan(
        prepared.layout(),
        prepared.record(),
        phase,
        raw,
        &prepared.trusted_runtime().root,
        whpx_ready,
        qemu_share_dir(prepared)?,
    ) {
        Ok(plan) => plan,
        Err(error) => return Err(abort_launch_error(prepared, error)),
    };

    // boot-plan 可能创建/改写 uefi-vars；spawn 前再核对模板与可写身份。合法
    // NVRAM 内容变化由硬链接身份接受，替换文件则拒绝。
    if let Err(error) = ensure_uefi_vars(prepared) {
        return Err(abort_launch_error(prepared, error));
    }

    let spawn = match driver.spawn(&plan, &spec, cancel) {
        Ok(spawn) => spawn,
        Err(error) => return Err(abort_launch_error(prepared, error)),
    };
    let ack = LaunchAck {
        permit_id: spec.permit.id,
        pid: spawn.pid,
        started_at: Timestamp::now(),
        qemu_args_sha256: spawn.args_sha256.clone(),
        qmp_socket: spawn.qmp_socket.clone(),
        // 记录 PID 的启动时间；读取失败保持 None，之后对账会把它当成“无法证明”
        // 而不是“已退出”或“仍可启动”。
        process_start_time: taovm_stambha::process::ProcessIdentity::capture(spawn.pid).start_time,
        // 记录本次真正写入 argv 的转发规则：重开之后可以用它回答“运行中的会话
        // 开过哪些转发”，而不是拿新配置反推。安装器阶段始终为空。
        port_forwards: if taovm_restore::network::NetworkPlan::forwards_in_phase(phase) {
            prepared.layout().p04().network().forwards().to_vec()
        } else {
            Vec::new()
        },
        // 走到这里说明上面的预留（真实独占绑定）已通过；这是报告“启动前端口空闲”
        // 的证据。安装器阶段没有端口，同样算“检查完成”。
        port_check_passed: true,
    };
    // 租约必须活过 spawn 与控制循环：提前丢弃会让另一个会话在“端口已探测通过、
    // 尚未真正监听”的窗口里抢到它。
    let _port_lease = port_lease;
    if let Err(error) = crate::driver::validate_qmp_socket(prepared.layout(), &ack.qmp_socket) {
        let _ = driver.terminate();
        return Err(abort_launch_error(prepared, error));
    }
    if let Err(error) = prepared.orchestrator_mut().acknowledge_launch(ack) {
        let _ = driver.terminate();
        return Err(abort_launch_error(prepared, error));
    }

    let mut qmp_status_queries = 0u64;
    let mut last_progress = baseline_progress(prepared);
    let mut poll_count = 0u64;
    let mut waiting_reported = false;
    let mut stop_reason: String;
    let mut fault: Option<Diagnostic> = None;
    let mut exit: Option<taovm_stambha::process::ExitInfo> = None;
    let mut final_serial_offset: Option<u64> = None;
    let mut console_guard = ConsoleSessionGuard::new(None);

    // 握手失败也属于“进程已启动但无法控制”：先停止并写回 Exit，再作为 fault
    // 返回。不能留下 Launching/Running 的假运行态。
    if let Err(error) = driver.handshake(cancel) {
        if cancel.is_cancelled() {
            prepared
                .orchestrator_mut()
                .mark_user_stopped(Timestamp::now())?;
            stop_reason = "user_cancelled".to_owned();
        } else {
            fault = Some(error.diagnostic.clone());
            stop_reason = "qmp_handshake_failed".to_owned();
        }
    } else {
        // 握手成功后立即绑定控制台；失败只记录说明，不能让“界面无画面”
        // 反向阻断 P09 的恢复/首次启动状态机。
        if let Some(hub) = console {
            match attach_console(prepared, phase, driver, hub) {
                Ok(()) => console_guard = ConsoleSessionGuard::new(Some(hub)),
                Err(error) => {
                    hub.record_error("console_attach_failed", error.to_string());
                    hub.note("P09 继续运行；桌面窗口会显示接入失败原因与重试入口");
                }
            }
        }
        loop {
            if cancel.is_cancelled() {
                prepared
                    .orchestrator_mut()
                    .mark_user_stopped(Timestamp::now())?;
                stop_reason = "user_cancelled".to_owned();
                break;
            }

            // 控制台服务在每次轮询前执行：采集一帧、串行应用少量控制；
            // 通道失败只记录到门面，真正停止仍由下面的 P09 路径决定。
            serve_console(driver, console);

            let maybe_exit = driver.try_wait()?;
            if let Some(exit_info) = maybe_exit {
                // 关键顺序：进程退出时先“只读”新增串口，再让 on_process_exit 统一
                // 合并。若先 poll_serial，帧就绪会把阶段从 FirstBoot 改成
                // SetupAssistant，退出决策就会误用后一个阶段的语义。
                match read_new_serial(prepared) {
                    Ok((serial, next_offset)) => {
                        progress(&serial);
                        last_progress = serial;
                        final_serial_offset = Some(next_offset);
                    }
                    Err(error) => {
                        fault = Some(error.diagnostic.clone());
                        stop_reason = "serial_unreadable".to_owned();
                        break;
                    }
                }
                exit = Some(exit_info);
                stop_reason = "process_exited".to_owned();
                break;
            }

            match prepared.orchestrator_mut().poll_serial(Timestamp::now()) {
                Ok(serial) => {
                    progress(&serial);
                    last_progress = serial;
                }
                Err(error) => {
                    fault = Some(error.diagnostic.clone());
                    stop_reason = "serial_unreadable".to_owned();
                    break;
                }
            }

            if let Some(diagnostic) = prepared
                .orchestrator_mut()
                .evaluate_timers(Timestamp::now())
            {
                fault = Some(diagnostic);
                stop_reason = "timer_expired".to_owned();
                break;
            }

            match prepared.orchestrator_mut().next_action()? {
                NextAction::Stop { reason, diagnostic } => {
                    fault = Some(diagnostic);
                    stop_reason = reason;
                    break;
                }
                NextAction::WaitingForUser { reason } if !waiting_reported => {
                    // Setup Assistant 首帧已出现。保持 QEMU 运行，让用户通过桌面
                    // 窗口完成设置；任务卡必须显示“等待用户”并允许停止。
                    if let Some(hub) = console {
                        hub.set_phase("设置助理（等待用户）");
                        hub.note("设置助理已出现；完成初始化后停止任务即可保留已安装系统盘");
                    }
                    let mut waiting = last_progress.clone();
                    waiting.phase_key = "waiting_for_user".to_owned();
                    waiting.step = Some(reason);
                    progress(&waiting);
                    waiting_reported = true;
                }
                NextAction::WaitingForUser { .. } => {}
                NextAction::Done { stage } if stage.is_terminal_success() => {
                    // 串口已经看到桌面/登录。不要在这里 stop：桌面窗口仍要可用，
                    // 用户明确停止后由 P09 按句柄回收并写回进程退出。
                    if let Some(hub) = console {
                        hub.set_phase("已就绪（虚拟机仍在运行）");
                        hub.note("系统已到达就绪；关闭桌面窗口不会停止虚拟机，停止任务才回收进程");
                    }
                }
                _ => {}
            }

            poll_count = poll_count.saturating_add(1);
            if settings.qmp_status_every > 0
                && poll_count.is_multiple_of(u64::from(settings.qmp_status_every))
            {
                match driver.query_status() {
                    Ok(_status) => qmp_status_queries = qmp_status_queries.saturating_add(1),
                    Err(error) => {
                        // 用户取消同时让 QMP 返回错误时，按用户意图记录 Stopped；
                        // 不要把取消包装成 QMP 故障或重试。
                        if cancel.is_cancelled() {
                            prepared
                                .orchestrator_mut()
                                .mark_user_stopped(Timestamp::now())?;
                            stop_reason = "user_cancelled".to_owned();
                        } else if let Some(exit_info) = driver.try_wait()? {
                            exit = Some(exit_info);
                            fault = Some(error.diagnostic.clone());
                            stop_reason = "qmp_lost_after_exit".to_owned();
                        } else {
                            fault = Some(error.diagnostic.clone());
                            stop_reason = "qmp_lost".to_owned();
                        }
                        break;
                    }
                }
            }

            // 有控制台时用条件变量等待请求/下一帧，替代固定 sleep；没有
            // 控制台时保持原有 500 ms 轮询，不引入额外唤醒。
            match console {
                Some(hub) => hub.wait_for_work(settings.poll_interval),
                None => std::thread::sleep(settings.poll_interval),
            }
        }
    }

    // 所有路径统一停止/回收；如果没有子进程（握手前失败）也要 join 关闭管道。
    let stop = match stop_driver(driver, cancel) {
        Ok(stop) => stop,
        Err(error) => {
            // 状态无法安全写回；保留错误让调用方要求人工对账。
            console_guard.finish("QEMU 停止失败");
            return Err(error);
        }
    };
    console_guard.finish("QEMU 已停止");
    let qmp_events = driver.qmp_events();
    if exit.is_none() {
        exit = stop.exit.clone();
    }
    if stop_reason.is_empty() {
        stop_reason = if stop.terminated {
            "terminated_by_handle".to_owned()
        } else {
            "qmp_stopped".to_owned()
        };
    }

    // 最后一次串口扫描必须发生在 on_process_exit 之前，避免丢掉退出前写入的
    // 完成/桌面标记。进程退出路径已经用只读扫描拿到 next_offset，不能再提交一次。
    let serial_bytes = if let Some(offset) = final_serial_offset {
        offset
    } else {
        if let Ok(serial) = prepared.orchestrator_mut().poll_serial(Timestamp::now()) {
            progress(&serial);
            last_progress = serial;
        }
        // 日志被截断/轮转时 on_process_exit 不能收到倒退的偏移；使用已记录偏移
        // 作为下界，把“无法读取新字节”保留为 fault，而不是让状态卡在 Running。
        let observed = prepared.orchestrator_mut().serial_size()?;
        let recorded = current_serial_offset(prepared)?;
        observed.max(recorded)
    };
    let exit_code = exit.as_ref().and_then(|info| info.code);
    let decision = prepared.orchestrator_mut().on_process_exit(
        exit_code,
        &last_progress,
        serial_bytes,
        Timestamp::now(),
    )?;

    let report = PhaseReport {
        phase,
        attempt,
        pid: Some(spawn.pid),
        args_sha256: Some(spawn.args_sha256),
        qmp_transport: "stdio",
        duration_ms: started.elapsed().as_millis(),
        serial_bytes,
        last_progress_percent: last_progress.percent,
        last_progress_step: last_progress.step.clone(),
        qmp_status_queries,
        qmp_events,
        exit_code,
        stop_reason: Some(stop_reason),
        cleaned_up: stop.exit.is_some(),
    };
    Ok(PhaseOutcome {
        phase,
        attempt,
        decision,
        report,
        fault,
    })
}

/// 把控制台会话接到当前阶段。只借用驱动已建立的 QMP 通道；目录必须位于
/// recovery 内，截图也不是可执行输入。
fn attach_console(
    prepared: &PreparedInstall,
    phase: LaunchPhase,
    driver: &mut dyn MachineDriver,
    hub: &ConsoleHub,
) -> Result<()> {
    let Some(channel) = driver.console_channel() else {
        return Err(blocked(
            ErrorCode::ProcessFailed,
            "driver does not expose a console channel",
            "use the real P09 driver for the desktop window; scripted drivers have no picture",
        ));
    };
    let options = console_options(prepared, phase)?;
    hub.begin_session(phase_label(phase), channel, options)
        .map(|_| ())
        .map_err(|error| {
            blocked(
                ErrorCode::ProcessFailed,
                format!("bind console to the existing QMP session: {error}"),
                "P09 keeps running; the window shows the reason and can retry without a second QMP",
            )
        })
}

/// 控制台参数。临时帧与截图都落在 recovery 内；设备 ID 是固定常量，不来自
/// 状态文件或用户输入。
fn console_options(prepared: &PreparedInstall, phase: LaunchPhase) -> Result<ConsoleOptions> {
    let recovery = prepared.layout().recovery_dir();
    let screendump_root = prepared.layout().temp_dir().join("console");
    let screenshot_root = recovery.join("console").join("shots");
    ensure_console_dir(&screendump_root, recovery)?;
    ensure_console_dir(&screenshot_root, recovery)?;
    Ok(ConsoleOptions {
        limits: ScreendumpLimits::default(),
        frame_max_age: Duration::from_millis(1500),
        screendump_root,
        screenshot_root,
        // 恢复阶段的 VGA 没有固定 id；首次启动/设置助理使用 plan 里同一个
        // `stela-console`。引擎拒绝 device 参数时，控制台会记录并回退一次。
        screendump_device: match phase {
            LaunchPhase::Restore => None,
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => {
                Some(crate::plan::CONSOLE_DEVICE_ID.to_owned())
            }
        },
    })
}

/// 校验控制台目录位于 recovery 内，且不是重解析点。目录由产品创建，但用户
/// 可以在机器目录里放 junction；不校验就会把 `screendump` 变成任意写入口。
fn ensure_console_dir(path: &Path, recovery: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("create console directory {}: {error}", path.display()),
            "ensure the recovery directory is writable; do not redirect console files",
        )
    })?;
    let canonical = taovm_restore::fsx::canonicalize_existing(path, "console directory")?;
    if !taovm_restore::fsx::is_within(recovery, &canonical) {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!(
                "console directory {} escapes the machine recovery",
                canonical.display()
            ),
            "remove the link/junction and retry; console frames must stay inside recovery",
        ));
    }
    let metadata = std::fs::symlink_metadata(&canonical).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("stat console directory {}: {error}", canonical.display()),
            "inspect the recovery directory",
        )
    })?;
    if taovm_stambha::fsutil::is_reparse_point(&metadata) || !metadata.is_dir() {
        return Err(blocked(
            ErrorCode::PathConflict,
            format!(
                "console directory is a link or non-directory: {}",
                canonical.display()
            ),
            "use a real directory inside recovery; do not redirect console output",
        ));
    }
    Ok(())
}

/// 每次轮询服务一次控制台；QMP 失败由门面记录，不在这里停止进程。
fn serve_console(driver: &mut dyn MachineDriver, hub: Option<&ConsoleHub>) {
    if let Some(hub) = hub
        && let Some(channel) = driver.console_channel()
    {
        hub.serve(channel, Instant::now());
    }
}

/// 阶段标签只用于界面/证据，不参与状态机判断。
fn phase_label(phase: LaunchPhase) -> &'static str {
    match phase {
        LaunchPhase::Restore => "恢复",
        LaunchPhase::FirstBoot => "首次启动",
        LaunchPhase::SetupAssistant => "设置助理",
    }
}

/// 确保 preview.3 期望的 `recovery/uefi-vars.fd` 存在，并区分“模板来源”与
/// “可写 NVRAM 身份”：
/// - 每次启动前都按 approved `edk2_vars` 哈希校验 `firmware/edk2-vars.fd` 模板；
/// - 首次从模板无覆盖复制，并创建硬链接身份 `uefi-vars.fd.taovm-id`；
/// - boot-plan 若已创建 uefi-vars.fd，则只在其内容仍等于 approved 模板时收养并
///   建立身份；
/// - 后续 QEMU 写入会改变内容，但只要身份硬链接仍指向同一文件对象就接受，
///   绝不再按初始内容误拒。
pub(crate) fn ensure_uefi_vars(prepared: &PreparedInstall) -> Result<PathBuf> {
    ensure_uefi_vars_for(prepared.layout(), prepared.trusted_runtime())
}

/// 同一套 NVRAM 规则，供不持有安装会话（`PreparedInstall`）的正常运行使用。
///
/// 为什么拆开：正常运行不能打开 P09 会话（那会校验 P04 修订未变并持有安装状态），
/// 但启动前的模板/身份校验必须与安装阶段完全一致，不能复制一份更宽松的实现。
pub(crate) fn ensure_uefi_vars_for(
    layout: &RecoveryLayout,
    trusted: &crate::trust::TrustedRuntime,
) -> Result<PathBuf> {
    let dest = crate::plan::uefi_vars_path(layout);
    let identity = dest.with_file_name("uefi-vars.fd.taovm-id");
    let template = layout.firmware_vars();
    let template_meta = std::fs::symlink_metadata(&template).map_err(|error| {
        blocked(
            ErrorCode::MediaFileMissing,
            format!(
                "stat firmware vars template {}: {error}",
                template.display()
            ),
            "re-prepare the recovery; the approved edk2-vars copy is missing",
        )
    })?;
    if taovm_restore::fsx::is_link_like(&template_meta) || !template_meta.is_file() {
        return Err(blocked(
            ErrorCode::PathConflict,
            format!(
                "firmware vars template is a link or non-file: {}",
                template.display()
            ),
            "re-prepare the recovery from a real runtime copy",
        ));
    }
    let (template_hash, _) =
        taovm_stambha::sha256::hash_file(&template, taovm_stambha::sha256::MAX_HASH_FILE_BYTES)
            .map_err(|error| {
                blocked(
                    ErrorCode::RuntimeHashMismatch,
                    format!("hash firmware vars template: {error}"),
                    "re-import the verified runtime; do not use an unreviewed vars template",
                )
            })?;
    if !template_hash.eq_ignore_ascii_case(&trusted.firmware.edk2_vars) {
        return Err(blocked(
            ErrorCode::RuntimeHashMismatch,
            format!(
                "firmware vars template changed: expected {}, got {template_hash}",
                trusted.firmware.edk2_vars
            ),
            "restore the approved runtime; do not initialize uefi-vars from a replaced template",
        ));
    }

    match std::fs::symlink_metadata(&dest) {
        Ok(metadata) => {
            if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("uefi-vars path is a link or non-file: {}", dest.display()),
                    "inspect the recovery; do not redirect firmware vars through a link",
                ));
            }
            ensure_uefi_vars_identity(&dest, &identity, &template_hash)?;
            Ok(dest)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            copy_file_new(&template, &dest)?;
            create_uefi_vars_identity(&dest, &identity)?;
            Ok(dest)
        }
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("stat uefi-vars {}: {error}", dest.display()),
            "inspect the recovery directory",
        )),
    }
}

/// 校验已有可写 vars 的身份硬链接；仅在没有身份时，才允许用“内容仍等于
/// approved 模板”这一事实收养 boot-plan 刚创建的文件。
fn ensure_uefi_vars_identity(dest: &Path, identity: &Path, template_hash: &str) -> Result<()> {
    match std::fs::symlink_metadata(identity) {
        Ok(metadata) => {
            if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!(
                        "uefi-vars identity is a link or non-file: {}",
                        identity.display()
                    ),
                    "inspect the recovery; do not replace the identity link",
                ));
            }
            let same = same_file::is_same_file(dest, identity).map_err(|error| {
                blocked(
                    ErrorCode::RuntimeHashMismatch,
                    format!("compare writable vars identity: {error}"),
                    "do not continue when the writable vars identity cannot be verified",
                )
            })?;
            if !same {
                return Err(blocked(
                    ErrorCode::RuntimeHashMismatch,
                    "writable uefi-vars was replaced or is not the bound file object",
                    "do not launch with a replaced NVRAM file; restore the original file",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let (dest_hash, _) =
                taovm_stambha::sha256::hash_file(dest, taovm_stambha::sha256::MAX_HASH_FILE_BYTES)
                    .map_err(|error| {
                        blocked(
                            ErrorCode::RuntimeHashMismatch,
                            format!("hash existing uefi-vars before adoption: {error}"),
                            "inspect the recovery; do not adopt an unreadable NVRAM file",
                        )
                    })?;
            if !dest_hash.eq_ignore_ascii_case(template_hash) {
                return Err(blocked(
                    ErrorCode::RuntimeHashMismatch,
                    "writable uefi-vars has no identity link and differs from the approved template",
                    "do not adopt a modified NVRAM file; inspect/recreate the recovery",
                ));
            }
            create_uefi_vars_identity(dest, identity)
        }
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("stat uefi-vars identity {}: {error}", identity.display()),
            "inspect the recovery directory",
        )),
    }
}

/// 创建可写 vars 的硬链接身份。硬链接必须成功；不提供“退化为长度/时间”的路径。
fn create_uefi_vars_identity(dest: &Path, identity: &Path) -> Result<()> {
    match std::fs::hard_link(dest, identity) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let same = same_file::is_same_file(dest, identity).map_err(|error| {
                blocked(
                    ErrorCode::RuntimeHashMismatch,
                    format!("compare concurrent vars identity: {error}"),
                    "do not continue when the writable vars identity cannot be verified",
                )
            })?;
            if same {
                Ok(())
            } else {
                Err(blocked(
                    ErrorCode::RuntimeHashMismatch,
                    "writable uefi-vars identity already points at another file",
                    "inspect the recovery; do not replace the NVRAM identity link",
                ))
            }
        }
        Err(error) => Err(blocked(
            ErrorCode::PathConflict,
            format!(
                "create writable vars identity {} -> {}: {error}",
                dest.display(),
                identity.display()
            ),
            "use a filesystem with hard-link support; do not weaken NVRAM identity",
        )),
    }
}

/// 从 approved 模板创建新的 uefi-vars.fd；`create_new` 保证不覆盖任何已有文件。
fn copy_file_new(source: &Path, dest: &Path) -> Result<()> {
    let mut input = std::fs::File::open(source).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("open firmware vars template {}: {error}", source.display()),
            "inspect the recovery directory",
        )
    })?;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|error| {
            blocked(
                ErrorCode::Io,
                format!("create uefi-vars {}: {error}", dest.display()),
                "do not overwrite an existing NVRAM file",
            )
        })?;
    std::io::copy(&mut input, &mut output).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("copy firmware vars to {}: {error}", dest.display()),
            "do not continue with a partial vars file",
        )
    })?;
    output.sync_all().map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("sync uefi-vars {}: {error}", dest.display()),
            "do not continue with an unsynced vars file",
        )
    })
}

/// 生产入口：用真实 boot-plan/QEMU 驱动运行一个阶段。真实执行器保持 crate
/// 私有，调用方无法把任意 `ProcessCommand` 或 `FinalBootPlan` 直接交给它；
/// 命令由 P09 `LaunchSpec` 构造，最终 argv 由 `finalize_boot_plan` 校验。
pub fn run_phase_with_defaults(
    prepared: &mut PreparedInstall,
    phase: LaunchPhase,
    retry: Option<&crate::authorization::RetryAuthorization>,
    cancel: &InstallCancelToken,
    progress: &mut dyn FnMut(&SerialProgress),
    settings: &SupervisorSettings,
) -> Result<PhaseOutcome> {
    let mut planner = crate::plan::RealBootPlanner::new(prepared.trusted_runtime().root.clone())?;
    let mut driver = crate::driver::RealMachineDriver::for_layout(
        prepared.layout(),
        prepared.trusted_runtime().root.clone(),
        prepared.trusted_runtime().engine_sha256.clone(),
        prepared.trusted_runtime().firmware.edk2_code.clone(),
        prepared.trusted_runtime().manifest.clone(),
    )?;
    run_phase(
        prepared,
        phase,
        retry,
        &mut planner,
        &mut driver,
        cancel,
        progress,
        settings,
    )
}

/// 生产入口：自动衔接全部阶段，使用真实 boot-plan/QEMU 驱动。
pub fn drive_with_defaults(
    prepared: &mut PreparedInstall,
    retry: Option<&crate::authorization::RetryAuthorization>,
    cancel: &InstallCancelToken,
    progress: &mut dyn FnMut(&SerialProgress),
    settings: &SupervisorSettings,
) -> Result<DriveReport> {
    drive_with_defaults_and_console(prepared, retry, cancel, progress, settings, None)
}

/// 带控制台的生产入口：真实驱动、唯一 QMP 通道、同样的阶段门禁。
pub fn drive_with_defaults_and_console(
    prepared: &mut PreparedInstall,
    retry: Option<&crate::authorization::RetryAuthorization>,
    cancel: &InstallCancelToken,
    progress: &mut dyn FnMut(&SerialProgress),
    settings: &SupervisorSettings,
    console: Option<&ConsoleHub>,
) -> Result<DriveReport> {
    let mut planner = crate::plan::RealBootPlanner::new(prepared.trusted_runtime().root.clone())?;
    let layout = prepared.layout().clone();
    let runtime_root = prepared.trusted_runtime().root.clone();
    let engine_sha256 = prepared.trusted_runtime().engine_sha256.clone();
    let firmware_code_sha256 = prepared.trusted_runtime().firmware.edk2_code.clone();
    let trusted_manifest = prepared.trusted_runtime().manifest.clone();
    let mut make_driver = move |_phase| {
        Ok(Box::new(crate::driver::RealMachineDriver::for_layout(
            &layout,
            runtime_root.clone(),
            engine_sha256.clone(),
            firmware_code_sha256.clone(),
            trusted_manifest.clone(),
        )?) as Box<dyn MachineDriver>)
    };
    drive_until_settled_with_console(
        prepared,
        retry,
        &mut planner,
        &mut make_driver,
        cancel,
        progress,
        settings,
        console,
    )
}

/// 自动衔接恢复 → 首次启动 → 设置助理。只自动继续“已安装系统”的后续阶段；
/// 恢复重试属于破坏性动作，交给用户决定，避免崩溃循环反复擦盘。
pub fn drive_until_settled(
    prepared: &mut PreparedInstall,
    retry: Option<&crate::authorization::RetryAuthorization>,
    planner: &mut dyn BootPlanner,
    make_driver: &mut dyn FnMut(LaunchPhase) -> Result<Box<dyn MachineDriver>>,
    cancel: &InstallCancelToken,
    progress: &mut dyn FnMut(&SerialProgress),
    settings: &SupervisorSettings,
) -> Result<DriveReport> {
    drive_until_settled_with_console(
        prepared,
        retry,
        planner,
        make_driver,
        cancel,
        progress,
        settings,
        None,
    )
}

/// 自动衔接恢复 → 首次启动 → 设置助理，并把同一个控制台门面传给每个阶段。
/// 每个阶段结束会关闭该阶段会话；下一阶段建立新代次，旧帧与旧坐标不会复用。
#[allow(clippy::too_many_arguments)]
pub fn drive_until_settled_with_console(
    prepared: &mut PreparedInstall,
    retry: Option<&crate::authorization::RetryAuthorization>,
    planner: &mut dyn BootPlanner,
    make_driver: &mut dyn FnMut(LaunchPhase) -> Result<Box<dyn MachineDriver>>,
    cancel: &InstallCancelToken,
    progress: &mut dyn FnMut(&SerialProgress),
    settings: &SupervisorSettings,
    console: Option<&ConsoleHub>,
) -> Result<DriveReport> {
    let mut phases = Vec::new();
    let mut decisions = Vec::new();
    let mut last_fault = None;
    for _ in 0..4 {
        let (phase, is_retry) = match prepared.next_action()? {
            NextAction::LaunchRestore => (LaunchPhase::Restore, false),
            NextAction::RetryRestore => (LaunchPhase::Restore, true),
            NextAction::LaunchFirstBoot => (LaunchPhase::FirstBoot, false),
            NextAction::RetryFirstBoot => (LaunchPhase::FirstBoot, true),
            NextAction::LaunchSetupAssistant => (LaunchPhase::SetupAssistant, false),
            NextAction::RetrySetupAssistant => (LaunchPhase::SetupAssistant, true),
            NextAction::Done { stage } => {
                return Ok(DriveReport {
                    stage,
                    phases,
                    decisions,
                    retry_required: false,
                    fault: last_fault,
                });
            }
            other => {
                return Err(blocked(
                    ErrorCode::StageTransitionInvalid,
                    format!("drive cannot continue from next action {other:?}"),
                    "reconcile the machine; do not guess the next phase",
                ));
            }
        };
        // 默认 drive 不消费 Retry*：没有显式一次性重试授权时立即返回，不 spawn。
        if is_retry && retry.is_none() {
            return Ok(DriveReport {
                stage: prepared.record().stage,
                phases,
                decisions,
                retry_required: true,
                fault: last_fault,
            });
        }
        let mut driver = make_driver(phase)?;
        let outcome = run_phase_with_console(
            prepared,
            phase,
            retry,
            planner,
            driver.as_mut(),
            cancel,
            progress,
            settings,
            console,
        )?;
        phases.push(outcome.report);
        decisions.push(outcome.decision.clone());
        if outcome.fault.is_some() {
            last_fault = outcome.fault;
        }
        match outcome.decision {
            ExitDecision::LaunchFirstBoot | ExitDecision::LaunchSetupAssistant => continue,
            ExitDecision::Ready => {
                return Ok(DriveReport {
                    stage: prepared.record().stage,
                    phases,
                    decisions,
                    retry_required: false,
                    fault: last_fault,
                });
            }
            ExitDecision::RetryAvailable { .. } => {
                return Ok(DriveReport {
                    stage: prepared.record().stage,
                    phases,
                    decisions,
                    retry_required: true,
                    fault: last_fault,
                });
            }
            ExitDecision::Stopped | ExitDecision::Failed | ExitDecision::NeedsUser { .. } => {
                return Ok(DriveReport {
                    stage: prepared.record().stage,
                    phases,
                    decisions,
                    retry_required: false,
                    fault: last_fault,
                });
            }
        }
    }
    Err(blocked(
        ErrorCode::StageTransitionInvalid,
        "phase chain exceeded four steps without settling",
        "inspect the state machine; do not loop phases automatically",
    ))
}

/// 停止驱动并回收。QMP quit 失败时退回句柄终止；两者都失败才返回错误。
fn stop_driver(driver: &mut dyn MachineDriver, cancel: &InstallCancelToken) -> Result<StopReport> {
    match driver.request_stop(cancel) {
        Ok(report) => {
            driver.join();
            Ok(report)
        }
        Err(stop_error) => match driver.terminate() {
            Ok(exit) => {
                driver.join();
                Ok(StopReport {
                    quit: format!("request_stop failed: {stop_error}"),
                    exit: Some(exit),
                    terminated: true,
                })
            }
            Err(terminate_error) => Err(blocked(
                ErrorCode::ProcessFailed,
                format!("cannot stop QEMU: request_stop={stop_error}; terminate={terminate_error}"),
                "inspect the process and logs; do not fall back to killing by PID",
            )),
        },
    }
}

/// 启动前失败时把 Launching 写回 Exited，让状态机回到可重试/待启动阶段。
/// 只用于尚未 spawn 或已按句柄回收的路径；失败时返回原始错误，调用方需对账。
fn abort_launch(prepared: &mut PreparedInstall) -> Result<ExitDecision> {
    let now = Timestamp::now();
    let progress = prepared.orchestrator_mut().poll_serial(now.clone())?;
    let serial_bytes = prepared.orchestrator_mut().serial_size()?;
    prepared
        .orchestrator_mut()
        .on_process_exit(None, &progress, serial_bytes, now)
}

/// 写回启动失败状态；若写回本身失败，把该事实附加到原始诊断，避免调用方只看到
/// 表层错误而不知道恢复目录仍停在 Launching。
fn abort_launch_error(
    prepared: &mut PreparedInstall,
    error: taovm_restore::Error,
) -> taovm_restore::Error {
    match abort_launch(prepared) {
        Ok(_) => error,
        Err(abort) => error.with_remediation(format!(
            "launch state could not be written back: {}; inspect the machine before retrying",
            abort.diagnostic.message
        )),
    }
}

/// 检查下一步动作确实是本阶段的启动；已有活动进程时必须走对账，不能重复 spawn。
fn ensure_next_action_matches(
    prepared: &PreparedInstall,
    phase: LaunchPhase,
    retry: Option<&crate::authorization::RetryAuthorization>,
) -> Result<()> {
    let action = prepared.next_action()?;
    let is_retry = matches!(
        &action,
        NextAction::RetryRestore | NextAction::RetryFirstBoot | NextAction::RetrySetupAssistant
    );
    if is_retry {
        let grant = retry.ok_or_else(|| {
            blocked(
                ErrorCode::RetryNotAllowed,
                "retry action requires an explicit one-shot RetryAuthorization",
                "ask the user to confirm this retry; do not auto-repeat destructive restores",
            )
        })?;
        if grant.phase() != phase {
            return Err(blocked(
                ErrorCode::RetryNotAllowed,
                "retry authorization phase does not match the pending action",
                "refresh the machine status and confirm the correct phase",
            ));
        }
        grant.ensure(prepared.record())?;
    }
    let allowed = match phase {
        LaunchPhase::Restore => matches!(
            &action,
            NextAction::LaunchRestore | NextAction::RetryRestore
        ),
        LaunchPhase::FirstBoot => matches!(
            &action,
            NextAction::LaunchFirstBoot | NextAction::RetryFirstBoot
        ),
        LaunchPhase::SetupAssistant => matches!(
            &action,
            NextAction::LaunchSetupAssistant | NextAction::RetrySetupAssistant
        ),
    };
    if allowed {
        Ok(())
    } else {
        Err(blocked(
            ErrorCode::LaunchNotReconciled,
            format!("next action for {} is {action:?}", phase.as_str()),
            "reconcile the existing launch before starting another process",
        ))
    }
}

/// 计算 QEMU 自带 share 目录；只在真实目录存在时传入 `-L`，不猜测路径。
fn qemu_share_dir(prepared: &PreparedInstall) -> Result<Option<std::path::PathBuf>> {
    qemu_share_dir_for(&prepared.trusted_runtime().root)
}

/// 运行时 `qemu/share` 校验，供安装阶段与正常运行共用。
///
/// 为什么要求它是普通目录：`-L` 会改变 QEMU 加载的 BIOS/键映射数据，junction 或
/// 重解析点会把“受信副本内目录”变成任意宿主路径。
pub(crate) fn qemu_share_dir_for(runtime_root: &Path) -> Result<Option<std::path::PathBuf>> {
    let share = runtime_root.join("qemu").join("share");
    match std::fs::symlink_metadata(&share) {
        Ok(metadata)
            if metadata.is_dir() && !taovm_stambha::fsutil::is_reparse_point(&metadata) =>
        {
            Ok(Some(share))
        }
        Ok(_) => Err(blocked(
            ErrorCode::PathConflict,
            format!(
                "QEMU share path is not a real directory: {}",
                share.display()
            ),
            "re-import the runtime; do not use a linked share directory",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("stat QEMU share {}: {error}", share.display()),
            "inspect the runtime copy",
        )),
    }
}

/// 只读扫描当前阶段的新增串口，不提交状态。用于“进程已退出”的分支，保证
/// `on_process_exit` 仍按退出前的阶段解释证据。
fn read_new_serial(prepared: &PreparedInstall) -> Result<(SerialProgress, u64)> {
    let record = prepared.record();
    let mode = serial_mode_for(record).ok_or_else(|| {
        blocked(
            ErrorCode::StageTransitionInvalid,
            format!("stage {} has no serial mode", record.stage.as_str()),
            "inspect the state machine; do not invent serial evidence",
        )
    })?;
    let offset = current_serial_offset(prepared)?;
    read_serial(&prepared.layout().serial_log(), offset, mode)
}

/// 读取已持久化的串口偏移，供只读扫描与“日志截断后仍写回 Exit”使用。
fn current_serial_offset(prepared: &PreparedInstall) -> Result<u64> {
    let record = prepared.record();
    match record.stage {
        Stage::Restoring => record
            .restore
            .as_ref()
            .map(|restore| restore.log_offset)
            .ok_or_else(|| {
                blocked(
                    ErrorCode::StateCorrupt,
                    "restoring stage has no restore attempt",
                    "inspect the recovery; do not reset offsets",
                )
            }),
        Stage::FirstBoot | Stage::SetupAssistant => record
            .post_install
            .as_ref()
            .map(|post| post.log_offset)
            .ok_or_else(|| {
                blocked(
                    ErrorCode::StateCorrupt,
                    "post-install stage has no state",
                    "inspect the recovery; do not reset offsets",
                )
            }),
        _ => Err(blocked(
            ErrorCode::StageTransitionInvalid,
            "stage has no serial offset",
            "inspect the machine stage",
        )),
    }
}

/// 当前阶段的初始串口进度；用于没有新字节时的稳定基线。
fn baseline_progress(prepared: &PreparedInstall) -> SerialProgress {
    serial_mode_for(prepared.record())
        .map(SerialProgress::new)
        .unwrap_or_else(|| {
            SerialProgress::new(taovm_restore::serial::SerialMode::Restore {
                development_restore: prepared.record().resources.development_restore,
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 监督默认轮询不应为零，否则会在状态机无进展时空转。
    #[test]
    fn default_poll_is_nonzero() {
        let settings = SupervisorSettings::default();
        assert!(!settings.poll_interval.is_zero());
        assert!(settings.qmp_status_every > 0);
    }

    /// P10 临时帧/截图目录必须留在 recovery 内；外部目录即使存在也拒绝。
    #[test]
    fn console_directories_must_stay_inside_recovery() {
        let root =
            std::env::temp_dir().join(format!("taovm-console-paths-{}", uuid::Uuid::new_v4()));
        let recovery = root.join("recovery");
        std::fs::create_dir_all(&recovery).expect("recovery");
        let inside = recovery.join("tmp").join("console");
        ensure_console_dir(&inside, &recovery).expect("inside recovery");
        assert!(inside.is_dir());

        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).expect("outside");
        let error = ensure_console_dir(&outside, &recovery).expect_err("outside must fail");
        assert_eq!(error.code(), ErrorCode::PathEscape);
        let _ = std::fs::remove_dir_all(&root);
    }
}
