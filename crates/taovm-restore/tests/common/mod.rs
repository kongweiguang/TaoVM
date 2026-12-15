// @author kongweiguang
//!
//! 集成测试的合成输入。全部在系统临时目录的新 UUID 目录内创建，不读取真实
//! P04 数据库、运行时/IPSW，也不启动任何进程；这是模拟数据，报告会通过
//! `source=override` 等字段与真实运行区分。

#![allow(dead_code)]

use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use taovm_restore::command::{
    LaunchPhase, MediaPaths, RuntimeCommandPaths, build_boot_plan_command,
    build_media_prepare_command,
};
use taovm_restore::error::Result;
use taovm_restore::image::IpswPolicy;
use taovm_restore::orchestrator::Orchestrator;
use taovm_restore::preflight::{
    HostFacts, MediaAuthorization, PreflightPolicy, PreflightReport, PreflightRequest,
    ReviewedSource, run_preflight, run_preflight_with_reviewed_sources,
};
use taovm_restore::runtime::{RuntimePolicy, STAMBHA_API, STAMBHA_KIND};
use taovm_restore::space::SpacePolicy;
use taovm_restore::state::{LaunchAck, LaunchSpec, MediaReceipt, NextAction};
use taovm_restore::time::Timestamp;
use uuid::Uuid;

/// 测试临时目录；Drop 只删除本测试创建的 UUID 目录。
pub struct TestDir {
    path: PathBuf,
}

impl TestDir {
    /// 在系统临时目录创建唯一目录。
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!("taovm-restore-test-{}", Uuid::new_v4()));
        fs::create_dir(&path).expect("create test dir");
        Self { path }
    }

    /// 测试根路径。
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    /// 清理本测试目录；即使断言失败也会执行。
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// 写一个文件并自动创建父目录。
pub fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, bytes).expect("write test file");
}

/// 计算测试文件哈希；与生产代码使用同一 sha2 算法。
pub fn sha256_hex(path: &Path) -> String {
    let bytes = fs::read(path).expect("read hash file");
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 创建带 manifest 的最小合成运行时；文件不是可执行程序，只用于哈希/路径验证。
pub fn synthetic_runtime(root: &Path) -> PathBuf {
    let runtime = root.join("runtime");
    let files = [
        "bin/stela-dev.exe",
        "bin/stambha-engine.exe",
        "qemu/bin/qemu-system-x86_64.exe",
        "qemu/bin/qemu-img.exe",
        "firmware/stambha.efi",
        "firmware/edk2-code.fd",
        "firmware/edk2-vars.fd",
        "licenses/NOTICE.txt",
    ];
    let mut sha256 = serde_json::Map::new();
    for relative in files {
        let path = runtime.join(relative);
        write_file(&path, format!("synthetic-runtime-{relative}").as_bytes());
        sha256.insert(relative.to_string(), json!(sha256_hex(&path)));
    }
    let manifest = json!({
        "schema_version": 2,
        "name": "synthetic-stambha",
        "kind": STAMBHA_KIND,
        "runtime_api": STAMBHA_API,
        "commit": "stambha-arm64-preview.3-synthetic",
        "full_commit": "0000000000000000000000000000000000000000",
        "qemu_version": "QEMU synthetic",
        "channel": "alpha",
        "origin": "third-party",
        "publisher": "test",
        "license": "test-only",
        "capabilities": [
            "stambha.uefi",
            "stambha.qemu.boot-plan",
            "stambha.hosted-install"
        ],
        "file_count": sha256.len(),
        "raw_bytes": 1234,
        "sha256": sha256
    });
    write_file(
        &runtime.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)
            .expect("serialize manifest")
            .as_slice(),
    );
    runtime
}

/// 创建含 P07 可解析 BuildManifest 的小 ZIP；文件名只是干扰项，不参与识别。
pub fn synthetic_ipsw(root: &Path, build: &str) -> PathBuf {
    let path = root
        .join("images")
        .join(format!("misleading-{build}-name.ipsw"));
    synthetic_ipsw_at(&path, build);
    path
}

/// 在指定路径写一个最小的有效 BuildManifest XML；P07 读取内部字段。
pub fn synthetic_ipsw_at(path: &Path, build: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create image dir");
    }
    let file = File::create(path).expect("create ipsw");
    let mut writer = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default();
    writer
        .start_file("BuildManifest.plist", options)
        .expect("start build manifest");
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>ProductVersion</key><string>27.2.1</string>
<key>ProductBuildVersion</key><string>{build}</string>
<key>SupportedProductTypes</key><array><string>VirtualMac2,1</string></array>
<key>BuildIdentities</key><array><dict>
<key>Ap,SDKPlatform</key><string>macosx</string>
<key>Ap,ProductType</key><string>VirtualMac2,1</string>
<key>Info</key><dict><key>BuildNumber</key><string>{build}</string></dict>
</dict></array>
</dict></plist>"#
    );
    writer.write_all(xml.as_bytes()).expect("write build");
    writer
        .start_file("Restore.plist", options)
        .expect("start restore plist");
    writer
        .write_all(b"<?xml version=\"1.0\"?>")
        .expect("write restore");
    writer.finish().expect("finish ipsw");
}

/// Synthetic official-source pair used by tests that need the reviewed-source
/// gate. It is injected only through the testable entry point; production
/// preflight uses the compiled Apple table.
pub const SYNTHETIC_SOURCE_URL: &str =
    "https://example.test/UniversalMac_27.2.1_26B131_Restore.ipsw";

/// Build a reviewed source pair for the synthetic IPSW digest.
pub fn reviewed_sources_for(sha256: &str) -> Vec<ReviewedSource> {
    vec![ReviewedSource {
        sha256: sha256.to_owned(),
        source_url: SYNTHETIC_SOURCE_URL.to_string(),
    }]
}

/// 创建 P04 机器目录：marker + machine.json + runtime.lock 投影。只写测试临时根。
pub fn synthetic_p04_machine(
    root: &Path,
    image_sha: &str,
    image_size: u64,
    image_build: &str,
) -> PathBuf {
    let id = Uuid::new_v4();
    let data_root = root.join("data");
    let machine_dir = data_root.join("machines").join(id.hyphenated().to_string());
    fs::create_dir_all(&machine_dir).expect("create machine dir");
    write_file(
        &machine_dir.join(".taovm-machine"),
        serde_json::to_vec(&json!({
            "format_version": 1,
            "machine_id": id.hyphenated().to_string()
        }))
        .expect("marker")
        .as_slice(),
    );
    let machine = json!({
        "format_version": 1,
        "authority": "state.db",
        "machine": {
            "id": id.hyphenated().to_string(),
            "host": "windows_x64",
            "spec": {
                "name": "Synthetic macOS ARM64",
                "description": "",
                "guest": { "family": "macos", "arch": "aarch64" },
                "cpu_count": 8,
                "memory_mib": 16384,
                "disk_gib": 100,
                // 投影形状与产品 `machine_projection_bytes` 一致：网络是带 `mode` 的对象，
                // 不是字符串。写成字符串会让“读不到网络”被误当成合法配置。
                "network": { "mode": "nat" },
                "port_forwards": [],
                "clipboard": "bidirectional",
                "display": "auto",
                "shares": [],
                "guest_tools": true,
                "firmware": "runtime_default",
                "image": {
                    "reference_id": 1,
                    "content_sha256": image_sha,
                    "path": "synthetic/images/misleading-name.ipsw",
                    "display_name": "misleading-name.ipsw",
                    "family": "macos",
                    "platform": "macOS",
                    "product_version": "27.2.1",
                    "product_build": image_build,
                    "architectures": ["arm64"],
                    "size_bytes": image_size,
                    "trust": "unverified"
                }
            },
            "pending": {},
            "observed": { "state": "stopped" },
            "session": null,
            "lease": null,
            "generation": 0,
            "prior_state": null,
            "runtime": null,
            "previous_runtimes": [],
            "capabilities": {},
            "operations": {},
            "revision": 1,
            "created_at": { "unix_ms": 0, "rfc3339": "1970-01-01T00:00:00.000Z" },
            "updated_at": { "unix_ms": 0, "rfc3339": "1970-01-01T00:00:00.000Z" }
        }
    });
    write_file(
        &machine_dir.join("machine.json"),
        serde_json::to_vec_pretty(&machine)
            .expect("machine projection")
            .as_slice(),
    );
    write_file(
        &machine_dir.join("runtime.lock"),
        serde_json::to_vec_pretty(&json!({
            "format_version": 1,
            "machine_id": id.hyphenated().to_string(),
            "revision": 1,
            "runtime": null
        }))
        .expect("runtime projection")
        .as_slice(),
    );
    machine_dir
}

/// 构造可通过门禁的合成预检请求。空间与 IPSW 下限用显式 override，报告会标明来源。
pub fn base_request(root: &Path) -> (PreflightRequest, PathBuf, PathBuf) {
    let runtime = synthetic_runtime(root);
    let ipsw = synthetic_ipsw(root, "26B131");
    let image_sha = sha256_hex(&ipsw);
    let image_size = fs::metadata(&ipsw).expect("ipsw size").len();
    let machine_dir = synthetic_p04_machine(root, &image_sha, image_size, "26B131");
    let policy = PreflightPolicy {
        ipsw_min_bytes: 1,
        space: SpacePolicy {
            free_override: Some(200 * 1024 * 1024 * 1024),
            ..SpacePolicy::default()
        },
        runtime: RuntimePolicy {
            verify_all_files: true,
            ..RuntimePolicy::default()
        },
        ..PreflightPolicy::default()
    };
    let request = PreflightRequest {
        machine_dir,
        runtime_dir: runtime.clone(),
        ipsw_path: ipsw.clone(),
        expected_build: "26B131".to_string(),
        development_restore: true,
        verified_ipsw_sha256: Some(image_sha.clone()),
        media_authorization: taovm_restore::preflight::MediaAuthorization::default(),
        host: HostFacts {
            physical_available_mib: Some(64 * 1024),
            commit_limit_mib: Some(96 * 1024),
            commit_available_mib: Some(80 * 1024),
            whpx_api_present: Some(true),
            whpx_feature: Some(taovm_restore::preflight::HostFeatureState::Enabled),
            whpx_partition_passed: Some(true),
            whpx_partition_released: true,
            whpx_partition_detail: Some("synthetic temporary partition released".to_string()),
            note: None,
            source: "synthetic test".to_string(),
        },
        // The synthetic fixture supplies live catalog evidence so the reviewed
        // Apple trust path is exercised without a real image or real catalog.
        catalog_trust: taovm_restore::preflight::CatalogTrustEvidence {
            trust: "verified_reference".to_string(),
            content_sha256: Some(image_sha.clone()),
            source_url: Some(SYNTHETIC_SOURCE_URL.to_string()),
            source: "synthetic catalog".to_string(),
        },
        policy,
    };
    (request, runtime, ipsw)
}

/// 运行预检并断言准备/介质门禁通过；哈希未提供时总体是 Warn，不应有 Fail。
pub fn ready_report(request: &PreflightRequest) -> PreflightReport {
    let report = run_preflight(request, None).expect("preflight");
    assert!(
        !report.has_failure(),
        "preflight unexpectedly failed: {:?}",
        report.checks
    );
    assert!(report.gates.prepare_allowed, "prepare gate");
    assert!(report.gates.media_plan_ready, "media plan gate");
    assert!(report.gates.launch_prerequisites_met, "launch gate");
    report
}

/// 创建带外层执行授权的合成机器，仅用于测试 `media_execution_allowed` 真实闸门。
pub fn prepared_with_execution(root: &Path) -> (Orchestrator, PreflightRequest, PreflightReport) {
    let (mut request, _runtime, ipsw) = base_request(root);
    request.media_authorization = MediaAuthorization {
        user_confirmed_terms: true,
        network_confirmed: true,
        trusted_source_confirmed: true,
    };
    let sources = reviewed_sources_for(&sha256_hex(&ipsw));
    let report = run_preflight_with_reviewed_sources(&request, None, &sources).expect("preflight");
    assert!(
        report.gates.media_execution_allowed,
        "execution gate: {:?}",
        report.checks
    );
    let orchestrator = Orchestrator::prepare(&report, &request).expect("prepare machine");
    (orchestrator, request, report)
}

/// 创建合成机器并返回编排器；调用方持有锁直到测试结束。
pub fn prepared(root: &Path) -> (Orchestrator, PreflightRequest, PreflightReport) {
    let (request, _runtime, _ipsw) = base_request(root);
    let report = ready_report(&request);
    let orchestrator = Orchestrator::prepare(&report, &request).expect("prepare machine");
    (orchestrator, request, report)
}

/// 在 P09 recovery/install 写入 preview.3 形状的合成介质与回执，并记录到状态。
pub fn install_synthetic_media(orchestrator: &mut Orchestrator) {
    let install = orchestrator.layout().install_dir();
    fs::create_dir(&install).expect("create install dir");
    write_file(&install.join("installer.raw"), b"synthetic installer");
    write_file(&install.join("system.raw"), b"synthetic system");
    write_file(
        &install
            .join("installed-boot")
            .join("EFI")
            .join("stela")
            .join("stela.cfg"),
        b"boot-args\n",
    );
    let receipt = json!({
        "build": "26B131",
        "installer": "installer.raw",
        "boot_volume": "installed-boot",
        "disk": "system.raw",
        "development_restore": true
    });
    write_file(
        &install.join("install.json"),
        serde_json::to_vec_pretty(&receipt)
            .expect("serialize receipt")
            .as_slice(),
    );
    let receipt = MediaReceipt::load_and_validate(&install, "26B131", true, Timestamp::now())
        .expect("validate media");
    orchestrator
        .record_media(receipt, Timestamp::now())
        .expect("record media");
    assert!(matches!(
        orchestrator.next_action().expect("action"),
        NextAction::LaunchRestore
    ));
}

/// 追加串口文本；只写测试机器自己的 recovery/serial.log。
pub fn append_serial(orchestrator: &Orchestrator, text: &str) {
    let path = orchestrator.layout().serial_log();
    let mut file = OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open serial");
    file.write_all(text.as_bytes()).expect("append serial");
}

/// 构造与许可匹配的 ACK；固定为请求时间，保证合成时钟测试可重复。
pub fn ack_for(spec: &LaunchSpec, pid: u32) -> LaunchAck {
    LaunchAck {
        permit_id: spec.permit.id,
        pid,
        started_at: spec.permit.requested_at.clone(),
        qemu_args_sha256: spec.boot_plan_command.fingerprint(),
        qmp_socket: spec.qemu.qmp_socket.clone(),
        process_start_time: None,
        // 安装器阶段不建立转发；ACK 里出现规则会被 `InstallRecord::validate` 拒绝。
        port_forwards: Vec::new(),
        port_check_passed: true,
    }
}

/// 固定基准时间。
pub fn base_time() -> Timestamp {
    Timestamp::from_unix_ms(1_767_225_600_000)
}

/// 从基准时间偏移毫秒。
pub fn later(ms: i64) -> Timestamp {
    Timestamp::from_unix_ms(base_time().unix_ms() + ms)
}

/// 构造 boot-plan 命令的期望介质路径；仅用于命令参数断言。
pub fn expected_media(orchestrator: &Orchestrator) -> MediaPaths {
    let install = orchestrator.layout().install_dir();
    MediaPaths {
        installer_raw: install.join("installer.raw"),
        system_raw: install.join("system.raw"),
        installed_boot: install.join("installed-boot"),
    }
}

/// 构造 boot-plan 命令，用于参数断言。
pub fn boot_plan_command(
    orchestrator: &Orchestrator,
    request: &PreflightRequest,
    phase: LaunchPhase,
) -> Result<taovm_restore::command::ProcessCommand> {
    build_boot_plan_command(
        orchestrator.layout(),
        &RuntimeCommandPaths::new(&request.runtime_dir),
        orchestrator.layout().p04().record.cpus,
        orchestrator.layout().p04().record.memory_mib,
        phase,
        &expected_media(orchestrator),
    )
}

/// 构造介质制作命令，用于参数断言。
pub fn media_command(
    orchestrator: &Orchestrator,
    request: &PreflightRequest,
) -> Result<taovm_restore::command::ProcessCommand> {
    build_media_prepare_command(
        orchestrator.layout(),
        &RuntimeCommandPaths::new(&request.runtime_dir),
        &request.ipsw_path,
        request.development_restore,
    )
}

/// 仅用于确认合成 IPSW 策略能被测试显式缩小下限。
pub fn test_ipsw_policy() -> IpswPolicy {
    IpswPolicy { min_bytes: 1 }
}
