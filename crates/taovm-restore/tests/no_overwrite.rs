// @author kongweiguang
//!
//! 不可覆盖、P04 归属与身份一致性测试。只使用合成 P04 目录与测试临时数据；
//! 不会写入 P04 的 `.taovm-machine`、`machine.json` 或 `runtime.lock`。

mod common;

use common::*;
use std::fs;
use taovm_restore::error::ErrorCode;
use taovm_restore::orchestrator::Orchestrator;
use taovm_restore::preflight::run_preflight;
use taovm_restore::store::{StateStore, read_record, read_restore_lock};
use taovm_restore::time::Timestamp;

/// 同一 P04 机器第二次 prepare 被拒绝，且 recovery 状态逐字节不变。
#[test]
fn prepare_twice_same_machine_is_rejected_without_overwrite() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let first = Orchestrator::prepare(&report, &request).expect("first prepare");
    let machine_dir = first.machine_dir();
    let state_path = machine_dir.join("recovery").join("restore-state.json");
    let before = fs::read(&state_path).expect("read state");
    drop(first);
    let error = Orchestrator::prepare(&report, &request).expect_err("second prepare");
    assert_eq!(error.code(), ErrorCode::P04RecoveryExists);
    let after = fs::read(&state_path).expect("read state");
    assert_eq!(
        before, after,
        "existing recovery state must not be overwritten"
    );
}

/// A failure while building the unique staging tree must remove only that
/// attempt's staging directory, never `recovery/` or an unknown path.
#[test]
fn failed_prepare_removes_only_its_staging_and_can_retry() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let missing_runtime = dir.path().join("missing-runtime");
    fs::create_dir_all(&missing_runtime).expect("empty runtime dir");
    let mut bad = request.clone();
    bad.runtime_dir = missing_runtime;

    let error = StateStore::prepare(&report, &bad).expect_err("copy must fail");
    assert_ne!(error.code(), ErrorCode::P04RecoveryExists);
    assert!(!request.machine_dir.join("recovery").exists());
    assert!(
        request
            .machine_dir
            .join(taovm_restore::layout::PREPARE_LOCK_FILE)
            .is_file(),
        "the prepare lock must never be deleted"
    );
    let leftovers = staging_dirs(&request.machine_dir);
    assert!(
        leftovers.is_empty(),
        "staging was not cleaned: {leftovers:?}"
    );

    StateStore::prepare(&report, &request).expect("retry after cleanup");
    assert!(
        request
            .machine_dir
            .join("recovery")
            .join("restore-state.json")
            .is_file()
    );
    assert!(staging_dirs(&request.machine_dir).is_empty());
}

/// Two concurrent prepares for the same machine must have exactly one winner;
/// the loser must not delete the winner's staging or published recovery.
#[test]
fn concurrent_prepare_has_one_winner_and_recovery_survives() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let request = request.clone();
        let report = report.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            StateStore::prepare(&report, &request)
        }));
    }
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("prepare thread"))
        .collect();
    let successes = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(successes, 1, "expected one prepare winner: {results:?}");
    for result in results {
        if let Err(error) = result {
            assert!(
                matches!(
                    error.code(),
                    ErrorCode::MachineBusy | ErrorCode::P04RecoveryExists
                ),
                "unexpected loser error: {error}"
            );
        }
    }
    let recovery = request.machine_dir.join("recovery");
    assert!(recovery.join("restore-state.json").is_file());
    assert!(
        request
            .machine_dir
            .join(taovm_restore::layout::PREPARE_LOCK_FILE)
            .is_file()
    );
    assert!(staging_dirs(&request.machine_dir).is_empty());
}

/// A directory that merely looks like ours is never removed. A prepare with an
/// unrelated stale staging directory must leave its bytes intact.
#[test]
fn unknown_staging_directory_is_never_removed() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let unknown = request.machine_dir.join(format!(
        "{}{}",
        taovm_restore::layout::STAGING_PREFIX,
        "unknown"
    ));
    fs::create_dir_all(&unknown).expect("unknown staging");
    fs::write(unknown.join("sentinel.bin"), b"keep me").expect("sentinel");

    StateStore::prepare(&report, &request).expect("prepare in a new unique staging");
    assert_eq!(
        fs::read(unknown.join("sentinel.bin")).expect("sentinel survives"),
        b"keep me"
    );
    assert!(request.machine_dir.join("recovery").is_dir());
}

/// Even a staging directory that already contains a state file is not ours to
/// delete automatically. A crashed attempt must be inspected, not guessed.
#[test]
fn crashed_staging_with_state_is_never_removed() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let crashed = request.machine_dir.join(format!(
        "{}{}",
        taovm_restore::layout::STAGING_PREFIX,
        "crashed"
    ));
    fs::create_dir_all(&crashed).expect("crashed staging");
    fs::write(
        crashed.join("restore-state.json"),
        b"unreadable but not ours",
    )
    .expect("state sentinel");

    StateStore::prepare(&report, &request).expect("prepare in a new unique staging");
    assert_eq!(
        fs::read(crashed.join("restore-state.json")).expect("crashed state survives"),
        b"unreadable but not ours"
    );
    assert!(request.machine_dir.join("recovery").is_dir());
}

/// Helper: list only our staging-prefixed directories under a machine dir.
fn staging_dirs(machine_dir: &std::path::Path) -> Vec<String> {
    fs::read_dir(machine_dir)
        .expect("read machine dir")
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
        .filter(|name| name.starts_with(taovm_restore::layout::STAGING_PREFIX))
        .collect()
}

/// prepare 不修改 P04 根投影/标记，也不修改运行时/IPSW。
#[test]
fn prepare_does_not_modify_p04_or_sources() {
    let dir = TestDir::new();
    let (request, runtime, ipsw) = base_request(dir.path());
    let p04_files = [
        request.machine_dir.join(".taovm-machine"),
        request.machine_dir.join("machine.json"),
        request.machine_dir.join("runtime.lock"),
    ];
    let before_p04: Vec<_> = p04_files.iter().map(|path| sha256_hex(path)).collect();
    let manifest = runtime.join("manifest.json");
    let engine = runtime.join("bin").join("stela-dev.exe");
    let before_manifest = sha256_hex(&manifest);
    let before_engine = sha256_hex(&engine);
    let before_ipsw = sha256_hex(&ipsw);
    let report = ready_report(&request);
    let orchestrator = Orchestrator::prepare(&report, &request).expect("prepare");
    drop(orchestrator);
    for (path, before) in p04_files.iter().zip(before_p04) {
        assert_eq!(
            sha256_hex(path),
            before,
            "P04 file changed: {}",
            path.display()
        );
    }
    assert_eq!(sha256_hex(&manifest), before_manifest);
    assert_eq!(sha256_hex(&engine), before_engine);
    assert_eq!(sha256_hex(&ipsw), before_ipsw);
}

/// 状态中的 machine id 与 P04 目录不一致时拒绝读取，不自动修复。
#[test]
fn state_identity_mismatch_is_rejected() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let orchestrator = Orchestrator::prepare(&report, &request).expect("prepare");
    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);
    let state_path = machine_dir.join("recovery").join("restore-state.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read state")).expect("parse state");
    state["machine_id"] = serde_json::json!(uuid::Uuid::new_v4());
    fs::write(
        &state_path,
        serde_json::to_vec_pretty(&state).expect("serialize state"),
    )
    .expect("write tampered state");
    let error = read_record(&machine_dir).expect_err("must reject");
    assert_eq!(error.code(), ErrorCode::StateIdentityMismatch);
    let open_error = Orchestrator::open(&machine_dir).expect_err("open must reject");
    assert_eq!(open_error.code(), ErrorCode::StateIdentityMismatch);
}

/// 已有 recovery 目录阻断预检，避免覆盖。
#[test]
fn preexisting_recovery_blocks_preflight() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    fs::create_dir_all(request.machine_dir.join("recovery")).expect("precreate recovery");
    let report = run_preflight(&request, None).expect("preflight");
    assert!(report.has_failure());
    assert!(!report.gates.prepare_allowed);
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.id == "PF-005" && check.status == taovm_restore::CheckStatus::Fail)
    );
}

/// restore-lock.json 使用 P08 兼容字段，且绑定 build/模式/固件。
#[test]
fn restore_lock_uses_p08_contract() {
    let dir = TestDir::new();
    let (request, runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let orchestrator = Orchestrator::prepare(&report, &request).expect("prepare");
    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);
    let lock = read_restore_lock(&machine_dir).expect("read lock");
    assert_eq!(lock.schema, 1);
    assert_eq!(lock.runtime.kind, "stambha-hosted");
    assert_eq!(lock.runtime.api, "0.1.0");
    assert!(lock.install.is_none(), "no media yet");
    let raw: serde_json::Value = serde_json::from_slice(
        &fs::read(machine_dir.join("recovery").join("restore-lock.json")).expect("read lock bytes"),
    )
    .expect("parse lock json");
    assert_eq!(raw["schema"], 1);
    assert!(
        raw.get("license").is_none(),
        "P09 must not set license metadata"
    );
    assert!(raw.get("install").is_some());
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(runtime.join("manifest.json")).expect("read manifest"))
            .expect("parse manifest");
    let expected_efi = manifest["sha256"]["firmware/stambha.efi"]
        .as_str()
        .expect("efi hash");
    assert_eq!(lock.boot.efi_sha256, expected_efi);
    assert_eq!(lock.boot.source, "runtime");
    // P08 关键路径：vm_dir=recovery，serial/qemu/qmp/vars 都在 recovery 下。
    let recovery = machine_dir.join("recovery");
    assert!(recovery.join("restore-state.json").is_file());
    assert!(recovery.join("serial.log").is_file());
    assert!(recovery.join("qemu.log").is_file());
    assert!(recovery.join("firmware").join("edk2-vars.fd").is_file());
    assert!(
        !recovery.join("qmp.sock").exists(),
        "P08 creates QMP socket"
    );
}

/// 有介质后 restore-lock 的 install 段必须出现，并带 P09 阶段。
#[test]
fn restore_lock_install_tracks_media_stage() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);
    let lock = read_restore_lock(&machine_dir).expect("read lock");
    let install = lock.install.expect("install section");
    assert_eq!(
        install.media_id,
        machine_dir.file_name().unwrap().to_str().unwrap()
    );
    assert_eq!(install.stage, "restore_pending");
}

/// 状态提交使用 revision 检查，旧快照不会覆盖新状态。
#[test]
fn stale_state_commit_is_rejected() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let orchestrator = Orchestrator::prepare(&report, &request).expect("prepare");
    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);
    let mut store = StateStore::open(&machine_dir).expect("open store");
    let record = store.load().expect("load");
    let next = record.clone();
    let published = store
        .commit(&next, record.revision, Timestamp::now())
        .expect("first commit");
    assert_eq!(published.revision, record.revision + 1);
    let error = store
        .commit(&next, record.revision, Timestamp::now())
        .expect_err("stale commit must fail");
    assert_eq!(error.code(), ErrorCode::StateConflict);
}

/// 已有 install 目录时 next_action 拒绝生成介质命令，且原文件不被截断。
#[test]
fn existing_media_directory_blocks_media_command() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let orchestrator = Orchestrator::prepare(&report, &request).expect("prepare");
    let install = orchestrator.layout().install_dir();
    fs::create_dir(&install).expect("create install");
    let marker = install.join("user-file.txt");
    fs::write(&marker, b"keep me").expect("write marker");
    let error = orchestrator.next_action().expect_err("media exists");
    assert_eq!(error.code(), ErrorCode::MediaExists);
    assert_eq!(fs::read(&marker).expect("read marker"), b"keep me");
}

/// restore-lock.json 是 P08 投影；崩溃后缺失时 open 从状态修复，状态是权威。
#[test]
fn restore_lock_is_repaired_from_state_after_crash() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let orchestrator = Orchestrator::prepare(&report, &request).expect("prepare");
    let machine_dir = orchestrator.machine_dir();
    let lock_path = machine_dir.join("recovery").join("restore-lock.json");
    drop(orchestrator);
    fs::remove_file(&lock_path).expect("simulate crash before lock projection");
    let reopened = Orchestrator::open(&machine_dir).expect("open repairs lock");
    assert!(lock_path.is_file());
    assert_eq!(reopened.record().stage, taovm_restore::Stage::Prepared);
}

/// P04 机器配置修订变化后，已接入的 P09 状态拒绝静默继续。
#[test]
fn p04_revision_change_is_rejected_on_open() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let report = ready_report(&request);
    let orchestrator = Orchestrator::prepare(&report, &request).expect("prepare");
    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);
    let machine_path = machine_dir.join("machine.json");
    let mut machine: serde_json::Value =
        serde_json::from_slice(&fs::read(&machine_path).expect("read projection"))
            .expect("parse projection");
    machine["machine"]["revision"] = serde_json::json!(2);
    fs::write(
        &machine_path,
        serde_json::to_vec_pretty(&machine).expect("serialize projection"),
    )
    .expect("write projection");
    let error = Orchestrator::open(&machine_dir).expect_err("revision drift");
    assert_eq!(error.code(), ErrorCode::P04RevisionChanged);
}
