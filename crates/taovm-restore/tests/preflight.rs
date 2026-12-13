// @author kongweiguang
//!
//! 只读预检的门禁测试。全部使用合成 P04 目录、运行时/IPSW；不读取真实用户数据，
//! 不执行任何运行时二进制，也不启动虚拟机。

mod common;

use common::*;
use std::fs;
use taovm_restore::error::ErrorCode;
use taovm_restore::preflight::{CheckStatus, run_preflight};
use taovm_restore::store::StateStore;

/// 合成 P04 机器 + 运行时/IPSW 可以通过准备门禁，且预检不向数据根写文件。
#[test]
fn synthetic_preflight_is_ready_and_read_only() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let data_root = request.machine_dir.parent().unwrap().parent().unwrap();
    let before = fs::read_dir(data_root).expect("read data root").count();
    let report = run_preflight(&request, None).expect("preflight");
    assert!(!report.has_failure(), "checks: {:?}", report.checks);
    assert!(report.gates.prepare_allowed);
    assert!(report.gates.media_plan_ready);
    assert!(report.gates.launch_prerequisites_met);
    assert!(report.runtime.is_some());
    assert!(report.image.is_some());
    assert!(report.commands.is_some());
    assert_eq!(report.p04.revision, 1);
    let digest_check = report
        .checks
        .iter()
        .find(|check| check.id == "PF-044")
        .expect("digest check");
    assert_eq!(digest_check.status, CheckStatus::Pass);
    let after = fs::read_dir(data_root).expect("read data root").count();
    assert_eq!(before, after, "preflight must not create files");
}

/// 运行时关键文件被篡改时阻断，而不是只看 manifest 自报。
#[test]
fn tampered_runtime_hash_blocks_preflight() {
    let dir = TestDir::new();
    let (request, runtime, _ipsw) = base_request(dir.path());
    fs::write(runtime.join("bin").join("stela-dev.exe"), b"tampered").expect("tamper");
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.has_failure());
    assert!(!report.gates.prepare_allowed);
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "PF-030")
        .expect("runtime check");
    assert_eq!(check.status, CheckStatus::Fail);
    assert!(
        check
            .evidence
            .as_deref()
            .is_some_and(|evidence| evidence.contains("runtime_hash_mismatch")),
        "evidence: {:?}",
        check.evidence
    );
}

/// 已有 recovery 目录阻断，避免覆盖已接入的安装状态。
#[test]
fn existing_recovery_blocks_preflight() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    fs::create_dir_all(request.machine_dir.join("recovery")).expect("precreate recovery");
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.has_failure());
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.id == "PF-005" && check.status == CheckStatus::Fail)
    );
}

/// P04 标记 UUID 与目录不匹配时直接拒绝，不写 recovery。
#[test]
fn p04_marker_mismatch_is_rejected() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let marker = request.machine_dir.join(".taovm-machine");
    fs::write(
        &marker,
        serde_json::to_vec(&serde_json::json!({
            "format_version": 1,
            "machine_id": uuid::Uuid::new_v4().hyphenated().to_string()
        }))
        .expect("marker"),
    )
    .expect("tamper marker");
    let error = run_preflight(&request, None).expect_err("must reject");
    assert_eq!(error.code(), ErrorCode::P04MachineMismatch);
    assert!(!request.machine_dir.join("recovery").exists());
}

/// P04 已有任务时不是“全新未安装配置”，预检阻断。
#[test]
fn p04_operations_block_preflight() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let machine_path = request.machine_dir.join("machine.json");
    let mut machine: serde_json::Value =
        serde_json::from_slice(&fs::read(&machine_path).expect("read projection"))
            .expect("parse projection");
    machine["machine"]["operations"] = serde_json::json!({
        "00000000-0000-4000-8000-000000000000": { "status": "running" }
    });
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize projection"),
    )
    .expect("write projection");
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.has_failure());
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.id == "PF-004" && check.status == CheckStatus::Fail)
    );
}

/// 非 macOS ARM64 的 P04 机器不能被接入。
#[test]
fn p04_non_macos_arm_is_rejected() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let machine_path = request.machine_dir.join("machine.json");
    let mut machine: serde_json::Value =
        serde_json::from_slice(&fs::read(&machine_path).expect("read projection"))
            .expect("parse projection");
    machine["machine"]["spec"]["guest"]["arch"] = serde_json::json!("x86_64");
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize projection"),
    )
    .expect("write projection");
    let error = run_preflight(&request, None).expect_err("must reject");
    assert_eq!(error.code(), ErrorCode::P04GuestUnsupported);
}

/// 86 GiB 硬线以下阻断；override 只用于测试，报告标注来源。
#[test]
fn insufficient_space_blocks_preflight() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.policy.space.free_override = Some(80 * 1024 * 1024 * 1024);
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.has_failure());
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "PF-050")
        .expect("space check");
    assert_eq!(check.status, CheckStatus::Fail);
    assert!(check.summary.contains("80.0 GiB"));
}

/// 声明参考 IPSW 哈希但不匹配时阻断。
#[test]
fn expected_ipsw_hash_mismatch_blocks_preflight() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.verified_ipsw_sha256 = Some("0".repeat(64));
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.has_failure());
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "PF-044")
        .expect("digest check");
    assert_eq!(check.status, CheckStatus::Fail);
}

/// build 与 preview.3 不匹配时阻断。
#[test]
fn wrong_build_blocks_preflight() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.expected_build = "26B132".to_string();
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.has_failure());
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.id == "PF-070" && check.status == CheckStatus::Fail)
    );
}

/// 运行时 kind 不符时阻断。
#[test]
fn wrong_runtime_kind_blocks_preflight() {
    let dir = TestDir::new();
    let (request, runtime, _ipsw) = base_request(dir.path());
    let manifest_path = runtime.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
            .expect("parse manifest");
    manifest["kind"] = serde_json::json!("other-kind");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.has_failure());
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "PF-030")
        .expect("runtime check");
    assert_eq!(check.status, CheckStatus::Fail);
}

/// 内部 BuildManifest 的 build 不因文件名误导而改变。
#[test]
fn internal_build_ignores_misleading_filename() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = run_preflight(&request, None).expect("preflight");
    let build = report
        .checks
        .iter()
        .find(|c| c.id == "PF-042")
        .expect("PF-042");
    assert_eq!(build.status, CheckStatus::Pass);
    assert!(
        build
            .evidence
            .as_deref()
            .is_some_and(|e| e.contains("build=26B131"))
    );
    assert!(
        request
            .ipsw_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains("misleading"))
    );
}

/// 内部清单被改成另一 build 时，PF-042/PF-070 必须失败，不能靠文件名通过。
#[test]
fn tampered_buildmanifest_blocks_metadata_match() {
    let dir = TestDir::new();
    let (mut request, _runtime, ipsw) = base_request(dir.path());
    synthetic_ipsw_at(&ipsw, "26B132");
    request.verified_ipsw_sha256 = Some(sha256_hex(&ipsw));
    let report = run_preflight(&request, None).expect("preflight");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-042" && c.status == CheckStatus::Fail)
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-070" && c.status == CheckStatus::Fail)
    );
}

/// P04 绑定的 product_build 与内部清单不一致时阻断。
#[test]
fn binding_build_mismatch_blocks() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let machine_path = request.machine_dir.join("machine.json");
    let mut machine: serde_json::Value =
        serde_json::from_slice(&fs::read(&machine_path).expect("read projection"))
            .expect("parse projection");
    machine["machine"]["spec"]["image"]["product_build"] = serde_json::json!("26B132");
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize"),
    )
    .expect("write projection");
    let report = run_preflight(&request, None).expect("preflight");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-042" && c.status == CheckStatus::Fail)
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-070" && c.status == CheckStatus::Fail)
    );
}

/// 未提供外层授权时只能到只读计划，不能标记可实际执行；外部授权与可信绑定时才放行执行门。
#[test]
fn media_execution_requires_outer_authorization_and_trusted_binding() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.gates.media_plan_ready);
    assert!(!report.gates.media_execution_allowed);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-045" && c.status == CheckStatus::Unverified)
    );

    let machine_path = request.machine_dir.join("machine.json");
    let mut machine: serde_json::Value =
        serde_json::from_slice(&fs::read(&machine_path).expect("read projection"))
            .expect("parse projection");
    machine["machine"]["spec"]["image"]["trust"] = serde_json::json!("trusted_digest");
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize"),
    )
    .expect("write projection");

    let mut authorized = request.clone();
    authorized.media_authorization = taovm_restore::preflight::MediaAuthorization {
        user_confirmed_terms: true,
        network_confirmed: true,
        trusted_source_confirmed: true,
    };
    let report = run_preflight(&authorized, None).expect("preflight");
    assert!(report.gates.media_plan_ready);
    assert!(report.gates.media_execution_allowed);
}

/// 产品 P04 用 `verified_digest` 表示“调用方提供摘要并已比对”；P09 必须把它
/// 与历史 `trusted_digest` 视为同一事实，同时仍不因只读预检而开放介质执行。
#[test]
fn verified_digest_is_trusted_but_media_execution_stays_closed() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let machine_path = request.machine_dir.join("machine.json");
    let mut machine: serde_json::Value =
        serde_json::from_slice(&fs::read(&machine_path).expect("read projection"))
            .expect("parse projection");
    machine["machine"]["spec"]["image"]["trust"] = serde_json::json!("verified_digest");
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize"),
    )
    .expect("write projection");

    let report = run_preflight(&request, None).expect("preflight");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-045" && c.status == CheckStatus::Pass),
        "verified_digest must be treated as trusted: {:?}",
        report.checks
    );
    assert!(report.gates.prepare_allowed);
    assert!(
        !report.gates.media_execution_allowed,
        "read-only preflight never accepts terms or authorizes media execution"
    );
}

/// 普通预检只显示历史摘要；prepare 必须在真正读取文件后才能创建 recovery。
#[test]
fn historical_digest_requires_prepare_recheck() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.verified_ipsw_sha256 = None;
    let report = run_preflight(&request, None).expect("preflight");
    assert!(
        report.gates.prepare_allowed,
        "non-digest gates should still allow a prepare attempt"
    );
    assert!(report.gates.digest_recheck_required);
    assert!(!report.gates.media_execution_allowed);
    assert!(!report.gates.launch_prerequisites_met);
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.id == "PF-044" && check.status == CheckStatus::Unverified)
    );

    let error = StateStore::prepare(&report, &request).expect_err("prepare must recheck");
    assert_eq!(error.code(), ErrorCode::IpswHashMismatch);
    assert!(!request.machine_dir.join("recovery").exists());
}

/// 缺少 P04 image binding 时不能推断镜像身份。
#[test]
fn missing_image_binding_blocks() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let machine_path = request.machine_dir.join("machine.json");
    let mut machine: serde_json::Value =
        serde_json::from_slice(&fs::read(&machine_path).expect("read projection"))
            .expect("parse projection");
    machine["machine"]["spec"]
        .as_object_mut()
        .expect("spec")
        .remove("image");
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize"),
    )
    .expect("write projection");
    let report = run_preflight(&request, None).expect("preflight");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-006" && c.status == CheckStatus::Fail)
    );
    assert!(!report.gates.prepare_allowed);
}

/// 标准恢复只给环境性说明，不把历史 AMRError 53 写成必然结果，也不推荐开发模式。
#[test]
fn standard_restore_is_environmental_not_a_universal_failure() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.development_restore = false;
    let report = run_preflight(&request, None).expect("preflight");
    assert!(!report.has_failure());
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "PF-014")
        .expect("standard note");
    assert_eq!(check.status, CheckStatus::Unverified);
    assert!(check.summary.contains("not a universal result"));
    assert!(!check.summary.to_lowercase().contains("use development"));
}
