// @author kongweiguang
//! 无盘后端探测的编排：预检（副本标记 + 批准清单 + 执行前完整性）→ 启动 → QMP 握手 →
//! 3 次 query-status → 正常退出 → 按句柄清理。
//!
//! 这是本次任务**唯一**允许真正启动后端的路径，约束写死在代码里：
//! - 引擎只能来自运行时副本的固定相对路径（`qemu/bin/qemu-system-x86_64.exe`），
//!   本模块不接受任何"调用方另传程序"的参数；
//! - 运行时必须是 `stage` 产出的副本（有标记且摘要与清单一致）；
//! - 运行时必须被**调用方提供的批准清单**认可（kind/api/commit/清单摘要/引擎哈希/固件哈希
//!   全部命中同一条条目），因此"改写 manifest 一起打包"也不会通过；
//! - 启动前再做一次执行前完整性校验（全量哈希 + 无清单外文件 + 无重解析点）；
//! - 参数只能是 `plan::PROBE_ARGS`；QMP 只走子进程 stdio。
//!
//! 结论口径：探测通过只说明"后端进程 + QMP 控制通道可用"，**不代表**正式虚拟机可用。

use crate::cancel::CancelToken;
use crate::error::{Error, Result};
use crate::integrity::{self, CopyMarker};
use crate::json::to_compact;
use crate::lock;
use crate::manifest::{self, Manifest, RuntimeRequirement};
use crate::plan::{ProbePlan, probe_plan, verify_probe_args};
use crate::policy::ApprovalPolicy;
use crate::process::{EngineProcess, EngineSpec, isolated_env};
use crate::qmp::{Greeting, QmpClient, QmpEvent, QmpOptions};
use crate::sha256;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// 探测设置。默认值即本次验收使用的值。
#[derive(Debug, Clone)]
pub struct ProbeSettings {
    pub runtime_root: PathBuf,
    /// 每次探测独占的工作目录（日志与临时文件只写这里）。
    pub work_dir: PathBuf,
    /// 批准清单。`None` 时探测直接失败：没有批准就没有执行。
    pub approval: Option<ApprovalPolicy>,
    pub handshake_timeout: Duration,
    pub command_timeout: Duration,
    pub exit_timeout: Duration,
    /// query-status 次数。验收要求 3 次，测试可以调小。
    pub status_queries: usize,
}

impl ProbeSettings {
    pub fn new(runtime_root: impl Into<PathBuf>, work_dir: impl Into<PathBuf>) -> Self {
        ProbeSettings {
            runtime_root: runtime_root.into(),
            work_dir: work_dir.into(),
            approval: None,
            handshake_timeout: Duration::from_secs(20),
            command_timeout: Duration::from_secs(5),
            exit_timeout: Duration::from_secs(15),
            status_queries: 3,
        }
    }

    /// 绑定批准清单。链式调用让测试与调用方的构造保持一行。
    pub fn with_approval(mut self, approval: ApprovalPolicy) -> Self {
        self.approval = Some(approval);
        self
    }
}

/// 预检结果（进入执行前必须全部成立）。
#[derive(Debug, Clone)]
pub struct Preflight {
    pub manifest_sha256: String,
    pub approved_commit: String,
    pub approved_engine_sha256: String,
    pub verified_files: usize,
    pub verified_bytes: u64,
}

/// 探测结论。`outcome` 是稳定标签：`completed` / `cancelled` / `timeout` / `failed`。
#[derive(Debug, Clone)]
pub struct ProbeReport {
    pub outcome: &'static str,
    pub failure: Option<ProbeFailure>,
    pub runtime_root: String,
    pub engine: String,
    pub engine_sha256: Option<String>,
    pub engine_sha256_expected: Option<String>,
    pub args: Vec<String>,
    pub work_dir: String,
    pub pid: Option<u32>,
    pub identity: Option<String>,
    pub spawn_ms: Option<u128>,
    pub preflight: Option<Preflight>,
    pub handshake: Option<GreetingInfo>,
    pub status_queries_expected: usize,
    pub statuses: Vec<StatusSample>,
    pub events: Vec<EventSample>,
    pub quit: Option<String>,
    pub exit: Option<ExitSample>,
    pub cleaned_up: bool,
    pub stderr_tail: String,
    pub total_ms: u128,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ProbeFailure {
    pub phase: String,
    pub code: &'static str,
    pub message: String,
    /// 请求是否已写出：影响能否重试，必须如实记录。
    pub ambiguous: bool,
}

#[derive(Debug, Clone)]
pub struct GreetingInfo {
    pub qemu_version: String,
    pub package: String,
    pub capabilities: Vec<String>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct StatusSample {
    pub status: String,
    pub running: bool,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct EventSample {
    pub name: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ExitSample {
    pub code: Option<i32>,
    pub success: bool,
    pub terminated_by_us: bool,
    pub waited_ms: u128,
}

impl ProbeReport {
    fn new(settings: &ProbeSettings) -> Self {
        ProbeReport {
            outcome: "failed",
            failure: None,
            runtime_root: settings.runtime_root.display().to_string(),
            engine: String::new(),
            engine_sha256: None,
            engine_sha256_expected: None,
            args: Vec::new(),
            work_dir: settings.work_dir.display().to_string(),
            pid: None,
            identity: None,
            spawn_ms: None,
            preflight: None,
            handshake: None,
            status_queries_expected: settings.status_queries,
            statuses: Vec::new(),
            events: Vec::new(),
            quit: None,
            exit: None,
            cleaned_up: false,
            stderr_tail: String::new(),
            total_ms: 0,
            notes: Vec::new(),
        }
    }

    pub fn ok(&self) -> bool {
        self.outcome == "completed"
    }

    /// 记录失败。`outcome` 由错误类型与取消状态共同决定，见 `classify`。
    fn fail(&mut self, phase: &str, err: &Error, cancelled: bool) {
        let (outcome, ambiguous) = classify(err, cancelled);
        self.outcome = outcome;
        self.failure = Some(ProbeFailure {
            phase: phase.to_owned(),
            code: err.code(),
            message: err.to_string(),
            ambiguous,
        });
    }

    pub fn to_json(&self) -> Value {
        json!({
            "component": crate::COMPONENT,
            "outcome": self.outcome,
            "ok": self.ok(),
            "failure": self.failure.as_ref().map(|failure| json!({
                "phase": failure.phase,
                "code": failure.code,
                "message": failure.message,
                "ambiguous": failure.ambiguous,
            })),
            "runtime_root": self.runtime_root,
            "engine": self.engine,
            "engine_sha256": self.engine_sha256,
            "engine_sha256_expected": self.engine_sha256_expected,
            "args": self.args,
            "work_dir": self.work_dir,
            "pid": self.pid,
            "identity": self.identity,
            "spawn_ms": self.spawn_ms.map(|value| value as u64),
            "preflight": self.preflight.as_ref().map(|preflight| json!({
                "manifest_sha256": preflight.manifest_sha256,
                "approved_commit": preflight.approved_commit,
                "approved_engine_sha256": preflight.approved_engine_sha256,
                "verified_files": preflight.verified_files,
                "verified_bytes": preflight.verified_bytes,
            })),
            "handshake": self.handshake.as_ref().map(|greeting| json!({
                "qemu_version": greeting.qemu_version,
                "package": greeting.package,
                "capabilities": greeting.capabilities,
                "elapsed_ms": greeting.elapsed_ms as u64,
            })),
            "status_queries": {
                "expected": self.status_queries_expected,
                "observed": self.statuses.len(),
                "samples": self.statuses.iter().map(|sample| json!({
                    "status": sample.status,
                    "running": sample.running,
                    "elapsed_ms": sample.elapsed_ms as u64,
                })).collect::<Vec<_>>(),
            },
            "events": self.events.iter().map(|event| json!({
                "name": event.name,
                "reason": event.reason,
            })).collect::<Vec<_>>(),
            "quit": self.quit,
            "exit": self.exit.as_ref().map(|exit| json!({
                "code": exit.code,
                "success": exit.success,
                "terminated_by_us": exit.terminated_by_us,
                "waited_ms": exit.waited_ms as u64,
            })),
            "cleaned_up": self.cleaned_up,
            "stderr_tail": self.stderr_tail,
            "total_ms": self.total_ms as u64,
            "notes": self.notes,
        })
    }
}

/// 判定结论标签。取消优先于其它原因（用户意图复位一切）；
/// 超时只在"确实是等待超时"时标记，避免把连接断开也说成超时。
fn classify(err: &Error, cancelled: bool) -> (&'static str, bool) {
    if cancelled || matches!(err, Error::Cancelled { .. }) {
        return ("cancelled", err.is_ambiguous());
    }
    if err.is_timeout() {
        return ("timeout", err.is_ambiguous());
    }
    ("failed", err.is_ambiguous())
}

/// 执行一次无盘探测。**永不返回 Err**：失败也产出完整报告，
/// 否则命令行就没有可留存的现场证据。
pub fn run_probe(settings: &ProbeSettings, cancel: &CancelToken) -> ProbeReport {
    let started = Instant::now();
    let mut report = ProbeReport::new(settings);

    // ---- 预检：计划 → 副本标记 → 清单/兼容性 → 引擎哈希 → 批准清单 → 执行前完整性 ----
    let plan = match build_plan(settings) {
        Ok(plan) => plan,
        Err(err) => return finish_failure(report, "plan", &err, cancel, started),
    };
    report.engine = plan.engine.display().to_string();
    report.args = plan.args.clone();
    report.notes.extend(plan.notes.iter().cloned());

    let manifest = match preflight(settings, &plan, &mut report) {
        Ok(preflight) => preflight,
        Err((phase, err)) => return finish_failure(report, phase, &err, cancel, started),
    };
    report.preflight = Some(manifest);
    report.engine_sha256_expected = report
        .preflight
        .as_ref()
        .map(|preflight| preflight.approved_engine_sha256.clone());

    if cancel.is_cancelled() {
        let err = Error::Cancelled {
            phase: "before_spawn".to_owned(),
        };
        return finish_failure(report, "before_spawn", &err, cancel, started);
    }

    let spec = match build_spec(&plan) {
        Ok(spec) => spec,
        Err(err) => return finish_failure(report, "spec", &err, cancel, started),
    };
    let mut process = match EngineProcess::spawn(spec) {
        Ok(process) => process,
        Err(err) => return finish_failure(report, "spawn", &err, cancel, started),
    };
    // 记录身份后立即保存一份：即使后面 take_stdout 失败也能报告是哪个进程。
    let identity = process.identity().clone();
    report.pid = Some(identity.pid);
    report.identity = Some(identity.describe());
    report.spawn_ms = Some(process.spawn_ms());

    let (Some(stdout), Some(stdin)) = (process.take_stdout(), process.take_stdin()) else {
        let err = Error::process("stdio", "engine stdio pipes are not available");
        report.fail("stdio", &err, cancel.is_cancelled());
        finish_with_cleanup(&mut report, &mut process, &mut None, started);
        return report;
    };

    let options = QmpOptions {
        max_line_bytes: crate::qmp::DEFAULT_MAX_LINE_BYTES,
        handshake_timeout: settings.handshake_timeout,
        command_timeout: settings.command_timeout,
        cancel: Some(cancel.clone()),
    };
    let mut client = QmpClient::start(stdout, stdin, options);

    // 握手。
    match client.handshake() {
        Ok(greeting) => {
            report.handshake = Some(GreetingInfo {
                qemu_version: greeting_version(&greeting),
                package: greeting.package.clone(),
                capabilities: greeting.capabilities.clone(),
                elapsed_ms: greeting.elapsed_ms,
            });
        }
        Err(err) => {
            report.fail("handshake", &err, cancel.is_cancelled());
            finish_with_cleanup(&mut report, &mut process, &mut Some(client), started);
            return report;
        }
    }

    // 连续 query-status。次数由设置决定，验收固定 3 次。
    for index in 0..settings.status_queries {
        if cancel.is_cancelled() {
            let err = Error::Cancelled {
                phase: format!("query-status#{}", index + 1),
            };
            report.fail("query-status", &err, true);
            break;
        }
        let sample_started = Instant::now();
        match client.query_status() {
            Ok(status) => report.statuses.push(StatusSample {
                status: status.status,
                running: status.running,
                elapsed_ms: sample_started.elapsed().as_millis(),
            }),
            Err(err) => {
                report.fail("query-status", &err, cancel.is_cancelled());
                break;
            }
        }
    }

    // 只有在前面全部成功时才尝试正常退出。
    if report.failure.is_none() {
        match client.quit() {
            Ok(outcome) => {
                report.quit = Some(match &outcome {
                    crate::qmp::QuitOutcome::ShutdownEvent(reason) => {
                        format!("shutdown_event({reason})")
                    }
                    crate::qmp::QuitOutcome::Ambiguous(detail) => format!("ambiguous({detail})"),
                    other => other.as_str().to_owned(),
                });
                if matches!(outcome, crate::qmp::QuitOutcome::Ambiguous(_)) {
                    report.notes.push(
                        "quit was not acknowledged; the exit status below decides whether the backend stopped cleanly"
                            .to_owned(),
                    );
                }
            }
            Err(err) => report.fail("quit", &err, cancel.is_cancelled()),
        }
        if report.failure.is_none() {
            match process.wait_exit(settings.exit_timeout) {
                Ok(Some(exit)) => {
                    report.exit = Some(ExitSample {
                        code: exit.code,
                        success: exit.success,
                        terminated_by_us: exit.terminated,
                        waited_ms: exit.waited_ms,
                    })
                }
                Ok(None) => {
                    let err = Error::Timeout {
                        phase: "exit".to_owned(),
                        waited_ms: settings.exit_timeout.as_millis() as u64,
                    };
                    report.fail("exit", &err, cancel.is_cancelled());
                }
                Err(err) => report.fail("exit", &err, cancel.is_cancelled()),
            }
        }
    }

    finish_with_cleanup(&mut report, &mut process, &mut Some(client), started);
    report
}

/// 预检失败也要走同一条收尾路径：直接返回 `(phase, error)`，由调用方统一落报告。
fn preflight(
    settings: &ProbeSettings,
    plan: &ProbePlan,
    report: &mut ProbeReport,
) -> std::result::Result<Preflight, (&'static str, Error)> {
    let marker = CopyMarker::read(&settings.runtime_root).map_err(|err| ("copy_marker", err))?;
    let manifest = Manifest::load(&settings.runtime_root.join("manifest.json"))
        .map_err(|err| ("manifest", err))?;
    if !marker
        .manifest_sha256
        .eq_ignore_ascii_case(&manifest.manifest_sha256)
    {
        return Err((
            "copy_marker",
            Error::verification("copy marker manifest_sha256 does not match the runtime manifest"),
        ));
    }
    let requirement = RuntimeRequirement::stambha_hosted();
    manifest::check_compatibility(&requirement, &manifest).map_err(|err| ("manifest", err))?;

    let (engine_sha256, _size) = sha256::hash_file(&plan.engine, sha256::MAX_HASH_FILE_BYTES)
        .map_err(|err| ("engine_hash", err))?;
    report.engine_sha256 = Some(engine_sha256.clone());

    let observed =
        lock::observe_firmware(&settings.runtime_root).map_err(|err| ("firmware", err))?;
    let approval = settings.approval.as_ref().ok_or_else(|| {
        (
            "approval",
            Error::policy(
                "no approval policy was provided; probe refuses to execute an unapproved runtime",
            ),
        )
    })?;
    let approved = approval
        .approve(&manifest, &engine_sha256, &observed)
        .map_err(|err| ("approval", err))?;

    // 执行前完整性：全量哈希 + 无清单外文件 + 无重解析点。放在批准之后、启动之前，
    // 确保"被批准的那一份"和"马上要执行的那一份"是同一份内容。
    let verified = integrity::verify_for_execution(&settings.runtime_root, &manifest)
        .map_err(|err| ("integrity", err))?;

    Ok(Preflight {
        manifest_sha256: manifest.manifest_sha256.clone(),
        approved_commit: approved.commit.clone(),
        approved_engine_sha256: approved.engine_sha256.clone(),
        verified_files: verified.checked_files,
        verified_bytes: verified.checked_bytes,
    })
}

fn build_plan(settings: &ProbeSettings) -> Result<ProbePlan> {
    let plan = probe_plan(&settings.runtime_root, &settings.work_dir)?;
    verify_probe_args(&plan.args)?;
    Ok(plan)
}

fn build_spec(plan: &ProbePlan) -> Result<EngineSpec> {
    let engine_dir = plan
        .engine
        .parent()
        .map(|parent| parent.to_path_buf())
        .unwrap_or_else(|| plan.engine.clone());
    let mut spec = EngineSpec::new(
        plan.engine.clone(),
        plan.args.clone(),
        plan.work_dir.clone(),
    )?;
    for (key, value) in isolated_env(&engine_dir, &plan.work_dir) {
        spec = spec.with_env(key, value);
    }
    Ok(spec)
}

fn greeting_version(greeting: &Greeting) -> String {
    let mut parts = Vec::new();
    for value in [
        greeting.qemu_major,
        greeting.qemu_minor,
        greeting.qemu_micro,
    ]
    .into_iter()
    .flatten()
    {
        parts.push(value.to_string());
    }
    if parts.is_empty() {
        "unknown".to_owned()
    } else {
        parts.join(".")
    }
}

/// 预检阶段的早退：没有子进程，只需记录失败与耗时。
///
/// `cleaned_up` 在这里为真，因为"没有任何子进程"本身满足"没有遗留进程"；
/// 报告里另加一条说明，避免读者误以为真的启动过又清理了。
fn finish_failure(
    mut report: ProbeReport,
    phase: &str,
    err: &Error,
    cancel: &CancelToken,
    started: Instant,
) -> ProbeReport {
    report.fail(phase, err, cancel.is_cancelled());
    report.cleaned_up = true;
    report
        .notes
        .push("no child process was spawned; nothing to clean up".to_owned());
    report.total_ms = started.elapsed().as_millis();
    report
}

/// 收尾：必要时终止、等日志落盘、验证句柄已回收，再填充报告。
///
/// 为什么清理要单独成函数：正常退出与四类异常都必须走同一段代码，
/// 否则"异常时确保按子进程句柄清理"就会出现分支遗漏。
fn finish_with_cleanup(
    report: &mut ProbeReport,
    process: &mut EngineProcess,
    client: &mut Option<QmpClient>,
    started: Instant,
) {
    if let Some(client) = client.take() {
        report.events = client
            .events()
            .iter()
            .map(|event: &QmpEvent| EventSample {
                name: event.name.clone(),
                reason: event.reason.clone(),
            })
            .collect();
    }

    // 先给一个短的宽限窗：如果后端已经在失败时自行退出，就如实记为"自然退出"，
    // 不要因为清理代码抢跑而把崩溃退出写成"被我们终止"。
    const CLEANUP_GRACE: Duration = Duration::from_millis(250);
    if report.exit.is_none() {
        match process.wait_exit(CLEANUP_GRACE) {
            Ok(Some(exit)) => {
                report.exit = Some(ExitSample {
                    code: exit.code,
                    success: exit.success,
                    terminated_by_us: false,
                    waited_ms: exit.waited_ms,
                });
                report
                    .notes
                    .push("engine exited on its own during the cleanup grace window".to_owned());
            }
            Ok(None) => {}
            Err(err) => report
                .notes
                .push(format!("wait during cleanup failed: {err}")),
        }
    }

    // 子进程仍在运行（取消/超时/刚失败）时一律按句柄终止。
    let still_running = matches!(process.try_wait(), Ok(None));
    if still_running {
        match process.terminate() {
            Ok(exit) => {
                report.exit = Some(ExitSample {
                    code: exit.code,
                    success: exit.success,
                    terminated_by_us: exit.terminated,
                    waited_ms: exit.waited_ms,
                });
                report
                    .notes
                    .push("child terminated by handle after failure/cancel".to_owned());
            }
            Err(err) => report.notes.push(format!("terminate failed: {err}")),
        }
    }
    process.join_log();
    report.stderr_tail = process.read_log_tail();

    let exited = matches!(process.try_wait(), Ok(Some(_)));
    // 身份核对只用于报告；即便它说"pid 仍在"，清理也已经通过句柄完成。
    let alive = process.identity().is_same_process_running();
    report.cleaned_up = exited && !alive;
    if !report.cleaned_up {
        report.notes.push(format!(
            "cleanup could not be confirmed: exited={exited} still_running={alive}"
        ));
    }

    // 全部成功且"quit 未被标为不确定"才记为 completed。
    if report.failure.is_none() {
        let statuses_ok = report.statuses.len() == report.status_queries_expected;
        let quit_clean = report
            .quit
            .as_deref()
            .is_some_and(|quit| !quit.starts_with("ambiguous"));
        let exit_ok = report.exit.as_ref().is_some_and(|exit| exit.success);
        if statuses_ok && quit_clean && exit_ok && report.cleaned_up {
            report.outcome = "completed";
        } else {
            let err = Error::verification(format!(
                "probe did not complete cleanly: statuses={} quit={:?} exit={:?} cleaned_up={}",
                report.statuses.len(),
                report.quit,
                report.exit.as_ref().map(|exit| exit.code),
                report.cleaned_up
            ));
            report.fail("criteria", &err, false);
        }
    }
    report.total_ms = started.elapsed().as_millis();
}

/// 报告文本：调用方的序列化输出使用它，保证与库里同一份序列化。
pub fn report_json_text(report: &ProbeReport) -> String {
    to_compact(&report.to_json())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// 结论分类是报告契约：取消优先、超时单独标记、其余归为失败。
    #[test]
    fn classification_prefers_cancel_then_timeout() {
        let timeout = Error::Timeout {
            phase: "handshake".to_owned(),
            waited_ms: 10,
        };
        assert_eq!(classify(&timeout, false).0, "timeout");
        assert!(
            !classify(&timeout, false).1,
            "handshake timeout is not ambiguous"
        );

        let sent = Error::qmp_timeout("command", Some("query-status"), Some("1"), "no reply");
        assert_eq!(classify(&sent, false).0, "timeout");
        assert!(
            classify(&sent, false).1,
            "sent command timeout is ambiguous"
        );

        let cancelled = Error::Cancelled {
            phase: "handshake".to_owned(),
        };
        assert_eq!(classify(&cancelled, false).0, "cancelled");
        assert_eq!(classify(&timeout, true).0, "cancelled");

        let rejected = Error::qmp(
            "command",
            crate::error::QmpFail::CommandRejected,
            Some("nope"),
            Some("2"),
            "CommandNotFound",
        );
        assert_eq!(classify(&rejected, false).0, "failed");
        assert!(!classify(&rejected, false).1);
    }

    /// 报告必须包含判定所需的全部字段，缺一个都会让主控无法独立复核。
    #[test]
    fn report_json_exposes_evidence_fields() {
        let settings = ProbeSettings::new("C:/iso/rt", "C:/iso/work");
        let mut report = ProbeReport::new(&settings);
        report.failure = Some(ProbeFailure {
            phase: "handshake".to_owned(),
            code: "timeout",
            message: "no greeting".to_owned(),
            ambiguous: false,
        });
        report.outcome = "timeout";
        report.cleaned_up = true;
        let value: Value = report.to_json();
        for key in [
            "outcome",
            "ok",
            "failure",
            "engine_sha256",
            "args",
            "preflight",
            "handshake",
            "status_queries",
            "events",
            "quit",
            "exit",
            "cleaned_up",
            "stderr_tail",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["outcome"].as_str(), Some("timeout"));
        assert_eq!(value["ok"].as_bool(), Some(false));
        // 序列化结果必须能被严格解析器读回。
        crate::json::parse_strict(report_json_text(&report).as_bytes(), "report").expect("json");
    }
}
