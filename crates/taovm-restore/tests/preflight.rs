// @author kongweiguang
//!
//! 只读预检的门禁测试。全部使用合成 P04 目录、运行时/IPSW；不读取真实用户数据，
//! 不执行任何运行时二进制，也不启动虚拟机。

mod common;

use common::*;
use std::fs;
use taovm_restore::error::ErrorCode;
use taovm_restore::preflight::{
    CheckStatus, HostFacts, HostFeatureState, ReviewedSource, run_preflight,
    run_preflight_with_reviewed_sources,
};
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

/// 未提供外层授权或实时参考证据时只能到只读计划；历史 trust 值不能代替
/// 镜像库当前证据，即使被手工改成 verified_digest。
#[test]
fn media_execution_requires_outer_authorization_and_live_reference_evidence() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.catalog_trust = taovm_restore::preflight::CatalogTrustEvidence::default();
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.gates.media_plan_ready);
    assert!(!report.gates.media_execution_allowed);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-045" && c.status == CheckStatus::Unverified)
    );

    // Editing the historical binding must not manufacture live evidence.
    let machine_path = request.machine_dir.join("machine.json");
    let mut machine: serde_json::Value =
        serde_json::from_slice(&fs::read(&machine_path).expect("read projection"))
            .expect("parse projection");
    machine["machine"]["spec"]["image"]["trust"] = serde_json::json!("verified_reference");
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
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-045" && c.status == CheckStatus::Warn),
        "a historical claim without live evidence must be a warning: {:?}",
        report.checks
    );
    assert!(
        !report.gates.media_execution_allowed,
        "authorization must not upgrade a historical value into live evidence"
    );

    // Live reviewed evidence plus explicit authorization opens the execution gate.
    authorized.catalog_trust = taovm_restore::preflight::CatalogTrustEvidence {
        trust: "verified_reference".to_string(),
        content_sha256: Some(
            machine["machine"]["spec"]["image"]["content_sha256"]
                .as_str()
                .expect("image digest")
                .to_string(),
        ),
        source_url: Some(SYNTHETIC_SOURCE_URL.to_string()),
        source: "synthetic catalog".to_string(),
    };
    let sources = reviewed_sources_for(
        authorized
            .catalog_trust
            .content_sha256
            .as_deref()
            .expect("catalog digest"),
    );
    let report =
        run_preflight_with_reviewed_sources(&authorized, None, &sources).expect("preflight");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-045" && c.status == CheckStatus::Pass),
        "live reviewed evidence must pass: {:?}",
        report.checks
    );
    assert!(report.gates.media_plan_ready);
    assert!(report.gates.media_execution_allowed);
}

/// 同一摘要配一个新造的 HTTPS 地址不能代替内置摘要/URL 对；只有精确配对才
/// 是来源证据。
#[test]
fn fabricated_https_url_is_not_a_reviewed_source() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.media_authorization = taovm_restore::preflight::MediaAuthorization {
        user_confirmed_terms: true,
        network_confirmed: true,
        trusted_source_confirmed: true,
    };
    let digest = request
        .catalog_trust
        .content_sha256
        .clone()
        .expect("catalog digest");
    let fabricated = vec![ReviewedSource {
        sha256: digest.clone(),
        source_url: "https://example.test/another-name.ipsw".to_string(),
    }];
    let report =
        run_preflight_with_reviewed_sources(&request, None, &fabricated).expect("preflight");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-045" && c.status == CheckStatus::Warn),
        "a fabricated URL must not pass: {:?}",
        report.checks
    );
    assert!(
        !report.gates.media_execution_allowed,
        "authorization must not turn a fabricated URL into a reviewed source"
    );

    let exact = reviewed_sources_for(&digest);
    let report = run_preflight_with_reviewed_sources(&request, None, &exact).expect("preflight");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "PF-045" && c.status == CheckStatus::Pass),
        "the exact reviewed pair must pass: {:?}",
        report.checks
    );
    assert!(report.gates.media_execution_allowed);
}

/// 历史 `verified_digest` 只证明调用方提供过期望摘要，不证明官方来源；
/// 它不能让 PF-045 通过，也不能代替实时参考证据。
#[test]
fn historical_verified_digest_is_not_an_official_source() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.catalog_trust = taovm_restore::preflight::CatalogTrustEvidence::default();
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
            .any(|c| c.id == "PF-045" && c.status == CheckStatus::Unverified),
        "a caller-supplied digest must stay unverified as a source: {:?}",
        report.checks
    );
    assert!(report.gates.prepare_allowed);
    assert!(
        !report.gates.media_execution_allowed,
        "read-only preflight never accepts terms or authorizes media execution"
    );
}

/// 物理可用、提交余量、WHPX API 与可选功能分别成行；任何一项未知或冲突都
/// 不假定安装可启动；静态冲突保留，但动态分区自检通过时启动门可按真实证据开放。
#[test]
fn host_facts_are_separate_and_dynamic_gate_uses_partition_evidence() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.host = HostFacts {
        physical_available_mib: Some(64 * 1024),
        commit_limit_mib: Some(96 * 1024),
        commit_available_mib: Some(80 * 1024),
        whpx_api_present: Some(true),
        whpx_feature: Some(HostFeatureState::Disabled),
        whpx_partition_passed: Some(true),
        whpx_partition_released: true,
        whpx_partition_detail: Some("synthetic partition released".to_string()),
        note: Some("synthetic conflict".to_string()),
        source: "synthetic host".to_string(),
    };
    let report = run_preflight(&request, None).expect("preflight");
    let check = |id: &str| {
        report
            .checks
            .iter()
            .find(|check| check.id == id)
            .unwrap_or_else(|| panic!("missing {id}"))
    };
    assert_eq!(check("PF-022").status, CheckStatus::Pass);
    assert_eq!(check("PF-023").status, CheckStatus::Pass);
    assert_eq!(check("PF-024").status, CheckStatus::Warn);
    assert_eq!(check("PF-025").status, CheckStatus::Pass);
    assert!(
        check("PF-024").summary.contains("evidence conflict"),
        "the static conflict must stay visible: {:?}",
        check("PF-024").summary
    );
    assert!(
        report.gates.launch_prerequisites_met,
        "a passing temporary partition must not be rejected by static feature metadata"
    );
    assert!(
        report.gates.prepare_allowed,
        "read-only preparation is still allowed"
    );

    // Missing commit evidence is not a pass even when physical memory is enough.
    request.host.commit_available_mib = None;
    request.host.commit_limit_mib = None;
    let report = run_preflight(&request, None).expect("preflight");
    let memory = report
        .checks
        .iter()
        .find(|check| check.id == "PF-022")
        .expect("PF-022");
    assert_eq!(memory.status, CheckStatus::Warn);
    assert!(!report.gates.launch_prerequisites_met);

    // A measured commit shortfall is a hard failure.
    request.host.commit_limit_mib = Some(96 * 1024);
    request.host.commit_available_mib = Some(8 * 1024);
    let report = run_preflight(&request, None).expect("preflight");
    let memory = report
        .checks
        .iter()
        .find(|check| check.id == "PF-022")
        .expect("PF-022");
    assert_eq!(memory.status, CheckStatus::Fail);
    assert!(!report.gates.prepare_allowed);

    // With no facts at all, the host rows are explicitly unverified.
    request.host = HostFacts::default();
    let report = run_preflight(&request, None).expect("preflight");
    for id in ["PF-022", "PF-023", "PF-024", "PF-025"] {
        assert_eq!(
            report
                .checks
                .iter()
                .find(|check| check.id == id)
                .expect("host check")
                .status,
            CheckStatus::Unverified
        );
    }
}

/// 动态自检失败、未执行或未释放都不能开放启动/实际制作；但目录准备资格是
/// 独立问题，失败只显示为 Warn，不应被自检失败污染。
#[test]
fn partition_failure_or_missing_evidence_keeps_launch_and_media_closed() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.host.whpx_feature = Some(HostFeatureState::Disabled);
    request.host.whpx_partition_passed = Some(false);
    request.host.whpx_partition_released = false;
    request.host.whpx_partition_detail = Some("set_property=5 delete=null".to_string());
    let report = run_preflight(&request, None).expect("preflight");
    let check = |id: &str| {
        report
            .checks
            .iter()
            .find(|check| check.id == id)
            .unwrap_or_else(|| panic!("missing {id}"))
    };
    assert_eq!(check("PF-024").status, CheckStatus::Warn);
    assert_eq!(check("PF-025").status, CheckStatus::Warn);
    assert!(!report.gates.launch_prerequisites_met);
    assert!(
        report.gates.prepare_allowed,
        "a failed self-check must not remove directory-preparation eligibility"
    );

    // Actual media execution must be closed by the same dynamic gate, even when
    // the user authorization and all other media gates are satisfied.
    let mut authorized = request.clone();
    authorized.media_authorization = taovm_restore::preflight::MediaAuthorization {
        user_confirmed_terms: true,
        network_confirmed: true,
        trusted_source_confirmed: true,
    };
    let sources = reviewed_sources_for(
        authorized
            .catalog_trust
            .content_sha256
            .as_deref()
            .expect("catalog digest"),
    );
    let media =
        run_preflight_with_reviewed_sources(&authorized, None, &sources).expect("preflight");
    assert!(!media.gates.media_execution_allowed);
    assert!(media.gates.prepare_allowed);

    // Not executed / unavailable is unverified, not a pass and not a proven
    // WHPX failure; preparation stays possible but launch/media do not.
    request.host.whpx_partition_passed = None;
    request.host.whpx_partition_detail = Some("self-check unavailable".to_string());
    let report = run_preflight(&request, None).expect("preflight");
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "PF-025")
        .expect("PF-025");
    assert_eq!(check.status, CheckStatus::Unverified);
    assert!(!report.gates.launch_prerequisites_met);
    assert!(report.gates.prepare_allowed);

    let mut authorized = request.clone();
    authorized.media_authorization = taovm_restore::preflight::MediaAuthorization {
        user_confirmed_terms: true,
        network_confirmed: true,
        trusted_source_confirmed: true,
    };
    let media =
        run_preflight_with_reviewed_sources(&authorized, None, &sources).expect("preflight");
    assert!(!media.gates.media_execution_allowed);

    // A passing flag with released=false is contradictory and must not pass.
    request.host.whpx_partition_passed = Some(true);
    request.host.whpx_partition_released = false;
    let report = run_preflight(&request, None).expect("preflight");
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "PF-025")
        .expect("PF-025");
    assert_eq!(check.status, CheckStatus::Warn);
    assert!(!report.gates.launch_prerequisites_met);
    assert!(report.gates.prepare_allowed);
}

/// 镜像库声称已验证参考，但摘要与机器绑定不同：不能继承信任。
#[test]
fn live_reference_with_different_digest_does_not_inherit_trust() {
    let dir = TestDir::new();
    let (mut request, _runtime, _ipsw) = base_request(dir.path());
    request.catalog_trust.content_sha256 = Some("c".repeat(64));
    let report = run_preflight(&request, None).expect("preflight");
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "PF-045")
        .expect("PF-045");
    assert_eq!(check.status, CheckStatus::Warn);
    assert!(check.summary.contains("live digest matches=false"));
    assert!(!report.gates.media_execution_allowed);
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

/// 重开工作台时能从磁盘读回已准备的模式与阶段，不取得锁、不修改状态。
#[test]
fn prepared_recovery_is_readable_without_lock_or_writes() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    assert!(
        taovm_restore::store::read_prepared_record(&request.machine_dir)
            .expect("read absent")
            .is_none(),
        "a machine without recovery must report absence, not an error"
    );
    let (_orchestrator, prepared_request, _report) = prepared(dir.path());
    let state_path = taovm_restore::store::state_path(&prepared_request.machine_dir);
    let before = fs::read(&state_path).expect("read state before");
    // The orchestrator still holds the recovery OS lock; the status read must
    // not try to take it, otherwise reopening would fail while a session runs.
    let record = taovm_restore::store::read_prepared_record(&prepared_request.machine_dir)
        .expect("read prepared")
        .expect("prepared state");
    assert!(record.resources.development_restore);
    assert_eq!(record.stage, taovm_restore::state::Stage::Prepared);
    let verified = record
        .image
        .verified_content_sha256
        .as_ref()
        .expect("prepare must persist the streamed digest");
    let binding = record.p04.image.as_ref().expect("P04 binding");
    assert_eq!(verified, &binding.content_sha256);
    let after = fs::read(&state_path).expect("read state after");
    assert_eq!(
        before, after,
        "status read must not rewrite persisted state"
    );
}

/// 重命名只改变名称/修订/投影时仍可只读展示；启动关键字段变化必须归类为
/// Blocked。严格执行路径仍拒绝两种变化，不能被展示分类绕过。
#[test]
fn prepared_state_distinguishes_rename_from_launch_relevant_changes() {
    let dir = TestDir::new();
    let (_orchestrator, request, _report) = prepared(dir.path());
    let current = taovm_restore::store::read_prepared_state(&request.machine_dir)
        .expect("read prepared")
        .expect("prepared state");
    assert_eq!(
        current.projection,
        taovm_restore::store::PreparedProjection::Current
    );

    let machine_path = request.machine_dir.join("machine.json");
    let mut machine: serde_json::Value =
        serde_json::from_slice(&fs::read(&machine_path).expect("read projection"))
            .expect("parse projection");
    machine["machine"]["spec"]["name"] = serde_json::json!("Synthetic renamed");
    machine["machine"]["revision"] = serde_json::json!(2);
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize projection"),
    )
    .expect("write projection");

    let renamed = taovm_restore::store::read_prepared_state(&request.machine_dir)
        .expect("read renamed")
        .expect("prepared state");
    assert!(matches!(
        renamed.projection,
        taovm_restore::store::PreparedProjection::DisplayOnly {
            display_name_changed: true,
            revision_changed: true,
            ..
        }
    ));
    // The strict execution-path reader still rejects the same change.
    assert_eq!(
        taovm_restore::store::read_prepared_record(&request.machine_dir)
            .expect_err("strict read must reject revision change")
            .code(),
        ErrorCode::P04RevisionChanged
    );

    machine["machine"]["revision"] = serde_json::json!(3);
    machine["machine"]["spec"]["memory_mib"] = serde_json::json!(32768);
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize projection"),
    )
    .expect("write projection");
    let changed = taovm_restore::store::read_prepared_state(&request.machine_dir)
        .expect("read changed")
        .expect("prepared state");
    assert!(matches!(
        changed.projection,
        taovm_restore::store::PreparedProjection::Blocked(ref changes)
            if changes == &[taovm_restore::store::PreparedChange::Resources]
    ));

    // A projection/revision change without a name change can be a runtime or
    // config edit; it must be treated as launch-relevant, not as a rename.
    machine["machine"]["spec"]["name"] = serde_json::json!("Synthetic macOS ARM64");
    machine["machine"]["spec"]["memory_mib"] = serde_json::json!(16384);
    machine["machine"]["revision"] = serde_json::json!(4);
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize projection"),
    )
    .expect("write projection");
    let projection_only = taovm_restore::store::read_prepared_state(&request.machine_dir)
        .expect("read projection change")
        .expect("prepared state");
    assert!(matches!(
        projection_only.projection,
        taovm_restore::store::PreparedProjection::Blocked(ref changes)
            if changes == &[taovm_restore::store::PreparedChange::Projection]
    ));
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
