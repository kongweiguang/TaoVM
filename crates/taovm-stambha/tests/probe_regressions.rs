// @author kongweiguang
//! 探测编排回归：正常、取消、故障、超时、畸形帧，以及"没有批准/没有 stage/被注入"三类拒绝。
//!
//! 全部走与真实探测相同的代码路径：替身以运行时里 `qemu/bin/qemu-system-x86_64.exe` 的
//! 身份出现，清单与批准策略都由夹具生成，因此可重复、秒级、不接触真实磁盘与固件。

mod support;

use std::time::Duration;
use taovm_stambha::cancel::CancelToken;
use taovm_stambha::plan::PROBE_ARGS;
use taovm_stambha::probe::{ProbeSettings, run_probe};

/// 组装探测设置：已 stage 的 fixture + 批准策略。
fn settings(mode: &str) -> (ProbeSettings, support::StagedFixture) {
    let fixture = support::stage_fixture(mode);
    let mut settings = ProbeSettings::new(fixture.copy.clone(), fixture.work.clone());
    settings.approval = Some(fixture.policy.clone());
    settings.handshake_timeout = Duration::from_secs(10);
    settings.command_timeout = Duration::from_secs(5);
    settings.exit_timeout = Duration::from_secs(10);
    (settings, fixture)
}

/// 正常路径：3 次 query-status + 正常退出 + 已按句柄回收 + 预检证据齐全。
#[test]
fn probe_completes_normally() {
    let (settings, fixture) = settings("normal");
    let report = run_probe(&settings, &CancelToken::new());
    assert!(report.ok(), "report: {:?}", report.failure);
    assert_eq!(report.outcome, "completed");
    assert_eq!(report.statuses.len(), 3);
    assert_eq!(report.status_queries_expected, 3);
    assert!(report.cleaned_up);
    assert_eq!(report.args, PROBE_ARGS.map(str::to_owned).to_vec());
    assert!(report.handshake.is_some());
    assert_eq!(report.exit.as_ref().and_then(|exit| exit.code), Some(0));
    assert!(
        report.engine_sha256.is_some(),
        "engine hash must be recorded as evidence"
    );
    assert!(report.identity.is_some());
    let preflight = report.preflight.as_ref().expect("preflight evidence");
    assert_eq!(preflight.manifest_sha256, fixture.manifest.manifest_sha256);
    assert_eq!(preflight.approved_commit, fixture.manifest.commit);
    assert!(preflight.verified_files >= 7);
    // 报告必须能序列化成 JSON（调用方直接输出它）。
    let json = report.to_json();
    assert_eq!(json["outcome"].as_str(), Some("completed"));
}

/// 取消：定时撤销后必须按句柄终止并确认已回收，结论标为 cancelled。
#[test]
fn probe_cancels_and_cleans_up() {
    let (mut settings, _fixture) = settings("silent");
    // 沉默引擎不会回应握手，只能靠取消退出；保留较长握手超时以证明是"取消"而非"超时"。
    settings.handshake_timeout = Duration::from_secs(30);
    let token = CancelToken::new();
    token.cancel_after(Duration::from_millis(150));
    let started = std::time::Instant::now();
    let report = run_probe(&settings, &token);
    assert_eq!(report.outcome, "cancelled", "failure: {:?}", report.failure);
    assert!(report.cleaned_up, "child must be reaped by handle");
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "cancel must not wait for the full handshake timeout"
    );
    assert!(report.statuses.is_empty());
}

/// 故障：引擎启动即失败。必须记录退出码且不留下进程。
#[test]
fn probe_reports_fault_and_cleans_up() {
    let (settings, _fixture) = settings("exit");
    let report = run_probe(&settings, &CancelToken::new());
    assert_eq!(report.outcome, "failed", "failure: {:?}", report.failure);
    let failure = report.failure.as_ref().expect("failure detail");
    assert!(failure.code.starts_with("qmp_"), "code: {}", failure.code);
    assert!(report.cleaned_up);
    assert_eq!(report.exit.as_ref().and_then(|exit| exit.code), Some(3));
}

/// 超时：握手等不到 greeting。必须判 timeout，并在超时后终止子进程。
#[test]
fn probe_times_out_and_cleans_up() {
    let (mut settings, _fixture) = settings("silent");
    settings.handshake_timeout = support::SHORT;
    let report = run_probe(&settings, &CancelToken::new());
    assert_eq!(report.outcome, "timeout", "failure: {:?}", report.failure);
    let failure = report.failure.as_ref().expect("failure detail");
    assert_eq!(failure.code, "timeout");
    assert!(!failure.ambiguous, "handshake timeout sent nothing");
    assert!(report.cleaned_up);
    assert!(
        report
            .exit
            .as_ref()
            .is_some_and(|exit| exit.terminated_by_us),
        "timeout path must terminate the child"
    );
}

/// 畸形帧：结论为 failed 且带 qmp_malformed，说明不是超时也不是取消。
#[test]
fn probe_reports_malformed_frame() {
    let (mut settings, _fixture) = settings("oversize");
    settings.handshake_timeout = Duration::from_secs(10);
    let report = run_probe(&settings, &CancelToken::new());
    assert_eq!(report.outcome, "failed", "failure: {:?}", report.failure);
    assert_eq!(
        report.failure.as_ref().map(|f| f.code),
        Some("qmp_malformed")
    );
    assert!(report.cleaned_up);
}

/// 没有批准策略就不允许执行：这是"demo 接口不能变成生产通道"的落点。
#[test]
fn probe_requires_an_approval_policy() {
    let fixture = support::stage_fixture("normal");
    let settings = ProbeSettings::new(fixture.copy.clone(), fixture.work.clone());
    assert!(settings.approval.is_none());
    let report = run_probe(&settings, &CancelToken::new());
    assert_eq!(report.outcome, "failed");
    assert_eq!(report.failure.as_ref().map(|f| f.code), Some("policy"));
    assert_eq!(
        report.failure.as_ref().map(|f| f.phase.as_str()),
        Some("approval")
    );
    assert!(report.pid.is_none(), "nothing may be spawned");
}

/// 没有 stage 标记的目录（等于直接对原运行时执行）必须被拒绝。
#[test]
fn probe_requires_a_staged_copy() {
    let fixture = support::stage_fixture("normal");
    let mut settings = ProbeSettings::new(fixture.source.clone(), fixture.work.clone());
    settings.approval = Some(fixture.policy.clone());
    let report = run_probe(&settings, &CancelToken::new());
    assert_eq!(report.outcome, "failed");
    assert_eq!(
        report.failure.as_ref().map(|f| f.phase.as_str()),
        Some("copy_marker")
    );
    assert!(report.pid.is_none());
}

/// 引擎被换掉时，批准清单必须拦下：证明"批准的是具体可执行文件"而不只是清单摘要。
#[test]
fn probe_rejects_unapproved_engine() {
    let fixture = support::stage_fixture("normal");
    let mut policy = fixture.policy.clone();
    // 只改引擎哈希：清单摘要、commit、固件都仍然匹配，失败必须来自引擎这一维。
    policy.runtimes[0].engine_sha256 = "ab".repeat(32);
    let mut settings = ProbeSettings::new(fixture.copy.clone(), fixture.work.clone());
    settings.approval = Some(policy);
    let report = run_probe(&settings, &CancelToken::new());
    assert_eq!(report.outcome, "failed");
    assert_eq!(report.failure.as_ref().map(|f| f.code), Some("policy"));
    assert_eq!(
        report.failure.as_ref().map(|f| f.phase.as_str()),
        Some("approval")
    );
    assert!(report.pid.is_none());
}

/// stage 之后往副本里塞一个 DLL（模拟 DLL 搜索路径劫持）必须在启动前被拦下。
#[test]
fn probe_rejects_injected_file_after_stage() {
    let fixture = support::stage_fixture("normal");
    std::fs::write(fixture.copy.join("qemu/bin/injected.dll"), b"payload").expect("inject");
    let mut settings = ProbeSettings::new(fixture.copy.clone(), fixture.work.clone());
    settings.approval = Some(fixture.policy.clone());
    let report = run_probe(&settings, &CancelToken::new());
    assert_eq!(report.outcome, "failed");
    assert_eq!(
        report.failure.as_ref().map(|f| f.phase.as_str()),
        Some("integrity")
    );
    assert!(
        report
            .failure
            .as_ref()
            .is_some_and(|f| f.message.contains("injected.dll")),
        "failure: {:?}",
        report.failure
    );
    assert!(report.pid.is_none(), "must refuse before spawning");
}
