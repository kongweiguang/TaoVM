// @author kongweiguang
//! 副本标记与执行前闸门回归：只有 `stage` 产出并复核过、且之后未被改动的目录才允许执行。
//!
//! 这一层是"优先使用全新目录中完整性校验后的运行时副本而非原目录直接执行"的
//! 可验证落点，也是"stage 后不能被追加 DLL 或链接重定向"的检查点。

mod support;

use taovm_stambha::Error;
use taovm_stambha::integrity::{
    COPY_MARKER_FILE, CopyMarker, VerifyOptions, stage_verified_copy, verify_for_execution,
    verify_runtime,
};
use taovm_stambha::lock;

/// stage 产物必须带标记，且标记里的清单摘要与清单一致。
#[test]
fn stage_writes_marker_that_matches_manifest() {
    let base = support::unique_dir("stage-marker");
    let src = base.join("src");
    let dest = base.join("dest");
    std::fs::create_dir_all(&src).expect("src");
    let manifest = support::fixture_runtime(&src, "normal");

    let report =
        stage_verified_copy(&src, &dest, &manifest, &VerifyOptions::default()).expect("stage");
    assert!(report.verified);
    assert_eq!(report.copied_files, manifest.hashes.len());

    let marker = CopyMarker::read(&dest).expect("marker");
    assert_eq!(marker.manifest_sha256, manifest.manifest_sha256);
    assert_eq!(marker.copied_files, report.copied_files);
    assert!(marker.source.contains("src"));
    assert!(dest.join(COPY_MARKER_FILE).is_file());
}

/// 没有标记的目录不能被当作副本（这就是 `probe` 的前置检查）。
#[test]
fn missing_marker_is_rejected() {
    let base = support::unique_dir("stage-nomarker");
    std::fs::create_dir_all(&base).expect("dir");
    let err = CopyMarker::read(&base).expect_err("must reject");
    assert!(matches!(err, Error::Verification { .. }));
    assert!(err.to_string().contains("not a staged runtime copy"));
}

/// 副本被改动后，全量校验必须失败；标记不会替内容背书。
#[test]
fn tampered_copy_fails_verification() {
    let base = support::unique_dir("stage-tamper");
    let src = base.join("src");
    let dest = base.join("dest");
    std::fs::create_dir_all(&src).expect("src");
    let manifest = support::fixture_runtime(&src, "normal");
    stage_verified_copy(&src, &dest, &manifest, &VerifyOptions::default()).expect("stage");

    std::fs::write(dest.join("qemu/bin/qemu-system-x86_64.exe"), b"swapped").expect("tamper");
    let report = verify_runtime(&dest, &manifest, &VerifyOptions::default()).expect("verify");
    assert!(!report.ok());
    assert!(
        report
            .issues
            .iter()
            .any(|issue| issue.kind == "hash_mismatch")
    );
}

/// 追加一个 DLL（DLL 搜索路径劫持的最直接形态）必须在执行前被拒绝，
/// 而干净的副本（含 stage 自己的标记）必须放行。
#[test]
fn injected_dll_blocks_execution() {
    let base = support::unique_dir("stage-inject");
    let src = base.join("src");
    let dest = base.join("dest");
    std::fs::create_dir_all(&src).expect("src");
    let manifest = support::fixture_runtime(&src, "normal");
    stage_verified_copy(&src, &dest, &manifest, &VerifyOptions::default()).expect("stage");

    verify_for_execution(&dest, &manifest).expect("clean copy passes the gate");

    std::fs::write(dest.join("qemu/bin/extra.dll"), b"payload").expect("inject");
    let err = verify_for_execution(&dest, &manifest).expect_err("injected dll must be refused");
    assert_eq!(err.code(), "verification");
    assert!(err.to_string().contains("extra.dll"), "{err}");
}

/// 固件现场实测必须与清单声明一致；这条同时证明"锁的固件"与"实际固件"分开可得。
#[test]
fn observed_firmware_matches_manifest() {
    let base = support::unique_dir("firmware-observe");
    let src = base.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let manifest = support::fixture_runtime(&src, "normal");
    let observed = lock::observe_firmware(&src).expect("observe");
    assert_eq!(observed, manifest.firmware_hashes().expect("declared"));

    let readiness = lock::evaluate(
        None,
        &manifest,
        &observed,
        lock::PlanningState::NotEvaluated,
    );
    assert!(!readiness.ready);
    assert_eq!(readiness.lock.as_str(), "absent");
    assert_eq!(readiness.firmware.as_str(), "verified");
}
