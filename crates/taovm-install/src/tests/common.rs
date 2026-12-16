// @author kongweiguang
//!
//! 隔离测试夹具：只生成临时合成文件，不读取真实 IPSW/运行时/固件，也不启动任何
//! 外部程序。所有启动路径都由脚本化 `MachineDriver`/`MediaExecutor` 代替，用来
//! 验证适配器的状态转换、校验与失败语义；这些替身不会进入生产入口。

#![allow(dead_code)]

use crate::authorization::{InstallAuthorization, RestoreMode};
use crate::cancel::InstallCancelToken;
use crate::driver::{DriverSpawn, MachineDriver, QmpEventInfo, QmpStatus, StopReport};
use crate::media::{MediaExecutor, MediaRun};
use crate::plan::{BootPlanner, FinalBootPlan};
use crate::prepare::{PrepareOptions, PrepareRequest};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use taovm_console::{
    Channel, ConsoleError, ConsoleHub, ConsoleOptions, Control, ControlReport, FrameId, QmpFail,
};
use taovm_restore::ErrorCode;
use taovm_restore::command::{BootPlan, BootPlanExpectation, ProcessCommand};
use taovm_restore::preflight::{
    CatalogTrustEvidence, HostFacts, MediaAuthorization, PreflightPolicy, ReviewedSource,
};
use taovm_restore::space::SpacePolicy;
use taovm_restore::state::LaunchSpec;
use taovm_restore::time::Timestamp;
use taovm_stambha::manifest::FirmwareHashes;
use taovm_stambha::policy::{ApprovalPolicy, ApprovedRuntime, POLICY_SCHEMA};
use taovm_stambha::process::ExitInfo;
use taovm_stambha::sha256;
use uuid::Uuid;

/// 合成机器/运行时/IPSW。字段是测试需要的路径与授权，不是产品状态。
pub struct Fixture {
    pub root: PathBuf,
    pub data_root: PathBuf,
    pub machine_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub ipsw_path: PathBuf,
    pub machine_id: Uuid,
    pub options: PrepareOptions,
    pub host: HostFacts,
    pub cancel: InstallCancelToken,
    /// 生成时使用的批准条目；运行时引擎测试必须用同一份才能复核同一份副本。
    pub policy: ApprovalPolicy,
}

impl Fixture {
    /// 生成完整但完全合成的 P04 机器、受信运行时副本和最小 IPSW。
    pub fn new(prefix: &str) -> Self {
        Self::build(prefix, None, &[])
    }

    /// 与 [`Self::new`] 相同，但把运行时里的 QEMU 换成真实可执行的 QMP 夹具。
    ///
    /// 为什么需要：P10c 的正常运行引擎会真正 spawn 子进程并走 QMP；合成文本
    /// 文件只能证明拒绝路径。夹具仍是临时文件，不加载固件/磁盘。
    pub fn with_qmp_runtime(prefix: &str) -> Self {
        Self::build(prefix, Some(qemu_fixture_exe()), &[])
    }

    /// QMP 夹具 + 显式配置的环回转发，用于验证启动参数、运行证据与转发报告。
    ///
    /// 端口由调用方给出（测试里通常取一个临时空闲端口），不写死任何真实服务端口。
    pub fn with_qmp_runtime_forwards(prefix: &str, forwards: &[(u16, u16)]) -> Self {
        Self::build(prefix, Some(qemu_fixture_exe()), forwards)
    }

    /// 构建夹具；`qemu_override` 只影响 QEMU 文件内容。
    fn build(prefix: &str, qemu_override: Option<PathBuf>, forwards: &[(u16, u16)]) -> Self {
        let root = std::env::temp_dir().join(format!("taovm-p09c-{prefix}-{}", Uuid::new_v4()));
        let data_root = root.join("data");
        let machine_id = Uuid::new_v4();
        let machine_dir = data_root
            .join("machines")
            .join(machine_id.hyphenated().to_string());
        let runtime_dir = data_root.join("runtimes").join("stambha").join("synthetic");
        let ipsw_path = root.join("images").join("synthetic.ipsw");
        std::fs::create_dir_all(&machine_dir).expect("machine dir");
        std::fs::create_dir_all(&runtime_dir).expect("runtime dir");
        std::fs::create_dir_all(ipsw_path.parent().expect("ipsw parent")).expect("image dir");

        let files = runtime_files();
        let mut hashes = BTreeMap::new();
        for (relative, bytes) in &files {
            let path = runtime_dir.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("runtime file dir");
            }
            if *relative == QEMU_FIXTURE_REL
                && let Some(source) = qemu_override.as_deref()
            {
                std::fs::copy(source, &path).expect("copy QMP fixture into runtime");
                let (hash, _) = sha256::hash_file(&path, sha256::MAX_HASH_FILE_BYTES)
                    .expect("hash QMP fixture");
                hashes.insert((*relative).to_owned(), hash);
                continue;
            }
            std::fs::write(&path, bytes).expect("runtime file");
            hashes.insert((*relative).to_owned(), sha256::hash_bytes(bytes));
        }
        let manifest = serde_json::json!({
            "schema_version": 2,
            "name": "synthetic-preview3",
            "kind": "stambha-hosted",
            "runtime_api": "0.1.0",
            "commit": "stambha-arm64-preview.3",
            "full_commit": "synthetic",
            "qemu_version": "QEMU synthetic",
            "capabilities": [
                "stambha.uefi",
                "stambha.qemu.boot-plan",
                "stambha.hosted-install"
            ],
            "file_count": files.len(),
            "sha256": hashes,
        });
        let manifest_bytes = serde_json::to_vec(&manifest).expect("manifest json");
        std::fs::write(runtime_dir.join("manifest.json"), &manifest_bytes).expect("manifest");
        let manifest_sha = sha256::hash_bytes(&manifest_bytes);
        let marker = serde_json::json!({
            "component": "taovm-stambha",
            "source": "synthetic fixture",
            "manifest_sha256": manifest_sha,
            "copied_files": files.len(),
            "copied_bytes": files.values().map(|bytes| bytes.len() as u64).sum::<u64>(),
            "verified_at_unix": 0,
            "verified": true,
        });
        std::fs::write(
            runtime_dir.join("taovm-verified-copy.json"),
            serde_json::to_vec(&marker).expect("marker"),
        )
        .expect("copy marker");

        let firmware_hashes = FirmwareHashes {
            edk2_code: hashes["firmware/edk2-code.fd"].clone(),
            edk2_vars: hashes["firmware/edk2-vars.fd"].clone(),
            stambha_efi: hashes["firmware/stambha.efi"].clone(),
        };
        let approval = ApprovalPolicy {
            schema: POLICY_SCHEMA,
            runtimes: vec![ApprovedRuntime::stambha(
                manifest_sha.clone(),
                "stambha-arm64-preview.3",
                hashes[QEMU_FIXTURE_REL].clone(),
                firmware_hashes,
            )],
        };

        write_ipsw(&ipsw_path);
        let ipsw_bytes = std::fs::read(&ipsw_path).expect("ipsw bytes");
        let ipsw_sha = sha256::hash_bytes(&ipsw_bytes);
        write_machine(
            &machine_dir,
            machine_id,
            &ipsw_path,
            &ipsw_sha,
            ipsw_bytes.len() as u64,
            forwards,
        );

        let space = SpacePolicy {
            min_free_bytes: 1,
            recommended_free_bytes: 1,
            safety_margin_bytes: 0,
            free_override: Some(200 * 1024 * 1024 * 1024),
            total_override: Some(500 * 1024 * 1024 * 1024),
        };
        // 合成来源与这张精确配对表一起传入，让 PF-045 仍按“摘要 + URL 同时命中”
        // 工作；生产路径没有这个入口，不能借此放宽官方来源校验。
        let source_url = "https://synthetic.invalid/synthetic.ipsw";
        let options = PrepareOptions::for_tests(
            PreflightPolicy {
                ipsw_min_bytes: 1,
                space,
                ..PreflightPolicy::default()
            },
            crate::trust::RuntimeTrust::with_policy(approval.clone()),
        )
        .with_reviewed_sources(vec![ReviewedSource {
            sha256: ipsw_sha.clone(),
            source_url: source_url.to_owned(),
        }]);
        Self {
            root,
            data_root,
            machine_dir,
            runtime_dir,
            ipsw_path,
            machine_id,
            options,
            host: HostFacts {
                physical_available_mib: Some(128 * 1024),
                commit_limit_mib: Some(256 * 1024),
                commit_available_mib: Some(160 * 1024),
                whpx_api_present: Some(true),
                whpx_feature: None,
                whpx_partition_passed: Some(true),
                whpx_partition_released: true,
                whpx_partition_detail: Some("synthetic partition released".to_owned()),
                note: None,
                source: "synthetic fixture".to_owned(),
            },
            cancel: InstallCancelToken::new(),
            policy: approval,
        }
    }

    /// 与夹具生成时一致的批准条目，供正常运行引擎复核同一份副本。
    pub fn trust(&self) -> crate::trust::RuntimeTrust {
        crate::trust::RuntimeTrust::with_policy(self.policy.clone())
    }

    /// 构造需要显式授权值的 PrepareRequest；每次调用复用同一授权。
    pub fn request(&self) -> PrepareRequest {
        PrepareRequest {
            authorization: self.authorization(RestoreMode::Development),
            machine_dir: self.machine_dir.clone(),
            runtime_dir: self.runtime_dir.clone(),
            ipsw_path: self.ipsw_path.clone(),
            host: self.host.clone(),
            catalog_trust: self.catalog_trust(),
            options: self.options.clone(),
        }
    }

    /// 镜像库实时证据；必须与 `with_reviewed_sources` 的摘要/URL 精确配对。
    fn catalog_trust(&self) -> CatalogTrustEvidence {
        let bytes = std::fs::read(&self.ipsw_path).expect("ipsw bytes");
        CatalogTrustEvidence {
            trust: "verified_reference".to_owned(),
            content_sha256: Some(sha256::hash_bytes(&bytes)),
            source_url: Some("https://synthetic.invalid/synthetic.ipsw".to_owned()),
            source: "synthetic catalog".to_owned(),
        }
    }

    /// 为指定机器/模式构造显式授权；负向测试可以传入另一台机器 ID。
    pub fn authorization(&self, mode: RestoreMode) -> InstallAuthorization {
        self.authorization_for(self.machine_id, mode)
    }

    /// 指定机器 ID 的显式授权。
    pub fn authorization_for(&self, machine_id: Uuid, mode: RestoreMode) -> InstallAuthorization {
        InstallAuthorization::explicit(
            machine_id,
            mode,
            MediaAuthorization {
                user_confirmed_terms: true,
                network_confirmed: true,
                trusted_source_confirmed: true,
            },
            Timestamp::now(),
        )
        .expect("authorization")
    }

    /// 清理本次测试创建的临时根；只删除夹具自己生成的目录。
    pub fn cleanup(&self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

/// 运行时关键文件。内容只是占位，真实执行永远不会发生。
/// QEMU 对应的 key 是 [`QEMU_FIXTURE_REL`]，`with_qmp_runtime` 会把它换成真实夹具。
fn runtime_files() -> BTreeMap<&'static str, Vec<u8>> {
    BTreeMap::from([
        ("bin/stela-dev.exe", b"synthetic stela-dev".to_vec()),
        (
            "bin/stambha-engine.exe",
            b"synthetic stambha-engine".to_vec(),
        ),
        (
            "qemu/bin/qemu-system-x86_64.exe",
            b"synthetic qemu-system".to_vec(),
        ),
        ("qemu/bin/qemu-img.exe", b"synthetic qemu-img".to_vec()),
        ("firmware/stambha.efi", b"synthetic stambha efi".to_vec()),
        ("firmware/edk2-code.fd", b"synthetic edk2 code".to_vec()),
        ("firmware/edk2-vars.fd", b"synthetic edk2 vars".to_vec()),
    ])
}

/// 夹具运行时中 QEMU 的相对路径；与 `taovm-stambha::manifest::REL_QEMU` 一致。
pub const QEMU_FIXTURE_REL: &str = "qemu/bin/qemu-system-x86_64.exe";

/// 定位 harness=false 的 `qemu_fixture` 替身可执行文件。
///
/// 为什么不扫描 `deps/qemu_fixture-<hash>.exe`：`deps/` 会保留旧构建的多个哈希
/// 产物，按名字或修改时间选都可能拿到不含新命令（例如 `cont`）的旧二进制；
/// 缓存复制/还原时 mtime 也不可靠。替身同时声明为 `[[example]]`，Cargo 会在
/// 当前 profile 下把它写到稳定的 `examples/qemu_fixture<EXE_SUFFIX>`（重建时
/// 覆盖同一路径），与 test 可执行文件同属一个 profile，跨平台/构建模式一致。
pub fn qemu_fixture_exe() -> PathBuf {
    let current = std::env::current_exe().expect("test exe");
    // target/<profile>/deps/<test>.exe -> target/<profile>/examples/qemu_fixture.exe
    let profile_dir = current
        .parent()
        .and_then(|deps| deps.parent())
        .expect("target profile directory");
    let path = profile_dir
        .join("examples")
        .join(format!("qemu_fixture{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.is_file(),
        "missing qemu_fixture example binary {path:?}; run `cargo test` for the package so Cargo builds the example target"
    );
    path
}

/// 写最小 P04 marker/投影；字段与 P04 读取器保持一致，不创建 SQLite。
fn write_machine(
    machine_dir: &Path,
    machine_id: Uuid,
    ipsw_path: &Path,
    ipsw_sha: &str,
    ipsw_bytes: u64,
    forwards: &[(u16, u16)],
) {
    let id = machine_id.hyphenated().to_string();
    std::fs::write(
        machine_dir.join(".taovm-machine"),
        serde_json::to_vec(&serde_json::json!({
            "format_version": 1,
            "machine_id": id.clone(),
        }))
        .expect("marker"),
    )
    .expect("marker");
    std::fs::write(
        machine_dir.join("runtime.lock"),
        serde_json::to_vec(&serde_json::json!({
            "format_version": 1,
            "machine_id": id.clone(),
        }))
        .expect("runtime projection"),
    )
    .expect("runtime projection");
    let machine = serde_json::json!({
        "format_version": 1,
        "authority": "state.db",
        "machine": {
            "id": id,
            "revision": 1,
            "spec": {
                "name": "P09c Synthetic",
                "guest": { "family": "macos", "arch": "aarch64" },
                "cpu_count": 4,
                "memory_mib": 16384,
                "disk_gib": 100,
                // 网络必须是带 mode 的对象（与产品投影一致）；旧夹具缺这个字段
                // 时无法证明“用户选的是 NAT”，不能默认为 NAT。
                "network": { "mode": "nat" },
                "port_forwards": forwards
                    .iter()
                    .map(|(host, guest)| serde_json::json!({
                        "host_port": host,
                        "guest_port": guest,
                    }))
                    .collect::<Vec<_>>(),
                "image": {
                    "reference_id": 1,
                    "content_sha256": ipsw_sha,
                    "path": ipsw_path.display().to_string(),
                    "display_name": "Synthetic macOS ARM64",
                    "family": "macos",
                    "platform": "macOS",
                    "product_version": "27.2.1",
                    "product_build": "26B131",
                    "architectures": ["arm64"],
                    "size_bytes": ipsw_bytes,
                    "trust": "verified_digest"
                }
            },
            "operations": {}
        }
    });
    std::fs::write(
        machine_dir.join("machine.json"),
        serde_json::to_vec(&machine).expect("machine json"),
    )
    .expect("machine projection");
}

/// 生成带内部 BuildManifest 的最小 ZIP；只用于 P07 只读识别。
fn write_ipsw(path: &Path) {
    use std::io::Write;
    let file = std::fs::File::create(path).expect("create ipsw");
    let mut writer = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default();
    writer
        .start_file("BuildManifest.plist", options)
        .expect("start manifest");
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>ProductVersion</key><string>27.2.1</string>
<key>ProductBuildVersion</key><string>26B131</string>
<key>SupportedProductTypes</key><array><string>VirtualMac2,1</string></array>
<key>BuildIdentities</key><array><dict>
<key>Ap,SDKPlatform</key><string>macosx</string>
<key>Ap,ProductType</key><string>VirtualMac2,1</string>
<key>Info</key><dict><key>BuildNumber</key><string>26B131</string></dict>
</dict></array>
</dict></plist>"#;
    writer.write_all(xml.as_bytes()).expect("write manifest");
    writer.finish().expect("finish ipsw");
}

/// 从固定 argv 描述中取某个 flag 的值；测试替身只读，不拼 shell。
pub fn arg_value(command: &ProcessCommand, flag: &str) -> Option<String> {
    command
        .args
        .windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

/// 合成介质执行器。成功时写完整回执；失败时留下部分目录，验证隔离/重试。
pub struct FakeMedia {
    pub failures_left: u32,
    /// 回执中的恢复模式必须与准备请求一致；标准恢复失败回归需要 false。
    pub development_restore: bool,
}

impl FakeMedia {
    pub fn ok() -> Self {
        Self {
            failures_left: 0,
            development_restore: true,
        }
    }

    /// 标准恢复介质回执；只用于验证非开发模式的 FDR 拒绝等终态回归。
    pub fn standard() -> Self {
        Self {
            failures_left: 0,
            development_restore: false,
        }
    }

    pub fn failing_once() -> Self {
        Self {
            failures_left: 1,
            development_restore: true,
        }
    }
}

impl MediaExecutor for FakeMedia {
    fn run(
        &mut self,
        command: &ProcessCommand,
        _cancel: &InstallCancelToken,
    ) -> Result<MediaRun, taovm_restore::Error> {
        let output = arg_value(command, "--output").ok_or_else(|| {
            taovm_restore::Error::new(ErrorCode::InvalidInput, "synthetic command has no --output")
        })?;
        let output = PathBuf::from(output);
        std::fs::create_dir_all(output.join("installed-boot").join("EFI").join("stela"))
            .map_err(|error| taovm_restore::Error::io("create synthetic media", &error))?;
        std::fs::write(output.join("installer.raw"), vec![7u8; 256])
            .map_err(|error| taovm_restore::Error::io("write installer", &error))?;
        std::fs::write(output.join("system.raw"), vec![9u8; 1024])
            .map_err(|error| taovm_restore::Error::io("write system", &error))?;
        std::fs::write(
            output
                .join("installed-boot")
                .join("EFI")
                .join("stela")
                .join("stela.cfg"),
            b"synthetic stela.cfg",
        )
        .map_err(|error| taovm_restore::Error::io("write stela.cfg", &error))?;
        std::fs::write(
            output.join("install.json"),
            serde_json::to_vec(&serde_json::json!({
                "build": "26B131",
                "installer": "installer.raw",
                "boot_volume": "installed-boot",
                "disk": "system.raw",
                "development_restore": self.development_restore,
            }))
            .expect("receipt json"),
        )
        .map_err(|error| taovm_restore::Error::io("write receipt", &error))?;

        if self.failures_left > 0 {
            self.failures_left -= 1;
            return Ok(MediaRun {
                exit: Some(ExitInfo {
                    code: Some(1),
                    success: false,
                    waited_ms: 1,
                    terminated: false,
                }),
                timed_out: false,
                cancelled: false,
                duration_ms: 1,
                stderr_tail: "synthetic media failure".to_owned(),
            });
        }
        Ok(MediaRun {
            exit: Some(ExitInfo {
                code: Some(0),
                success: true,
                waited_ms: 1,
                terminated: false,
            }),
            timed_out: false,
            cancelled: false,
            duration_ms: 1,
            stderr_tail: String::new(),
        })
    }
}

/// 在生成计划时替换 runtime QEMU 的测试 planner，用于模拟 boot-plan 运行期间的
/// TOCTOU 窗口；只写夹具临时文件。
pub struct MutatingQemuPlanner {
    pub qemu: PathBuf,
}

impl BootPlanner for MutatingQemuPlanner {
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> Result<BootPlan, taovm_restore::Error> {
        std::fs::write(&self.qemu, b"replaced-qemu-after-gate")
            .map_err(|error| taovm_restore::Error::io("replace QEMU", &error))?;
        FakeBootPlanner::new().plan(command, expected, cancel)
    }
}

/// 在生成计划时向 runtime `qemu/share` 新增文件的测试 planner，用于验证 spawn
/// 前的完整执行闸门能发现 `-L` 目录新增内容。
pub struct MutatingQemuSharePlanner {
    pub share: PathBuf,
}

impl BootPlanner for MutatingQemuSharePlanner {
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> Result<BootPlan, taovm_restore::Error> {
        std::fs::create_dir_all(&self.share)
            .map_err(|error| taovm_restore::Error::io("create qemu/share", &error))?;
        std::fs::write(self.share.join("injected.dll"), b"not-approved")
            .map_err(|error| taovm_restore::Error::io("inject qemu/share file", &error))?;
        FakeBootPlanner::new().plan(command, expected, cancel)
    }
}

/// 在生成计划时修改一个非 QEMU 清单文件，并同步重写 manifest.json，模拟攻击者
/// 试图让现场清单自洽。driver 必须仍以最初受信 manifest 哈希/快照拒绝。
pub struct MutatingManifestPlanner {
    pub runtime_root: PathBuf,
    pub relative: String,
}

impl BootPlanner for MutatingManifestPlanner {
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> Result<BootPlan, taovm_restore::Error> {
        let target = self.runtime_root.join(&self.relative);
        std::fs::write(&target, b"modified-after-gate")
            .map_err(|error| taovm_restore::Error::io("modify manifest file", &error))?;
        let (hash, _) =
            taovm_stambha::sha256::hash_file(&target, taovm_stambha::sha256::MAX_HASH_FILE_BYTES)
                .map_err(|error| crate::error::map_stambha("hash modified file", error))?;
        let manifest_path = self.runtime_root.join("manifest.json");
        let text = std::fs::read_to_string(&manifest_path)
            .map_err(|error| taovm_restore::Error::io("read manifest", &error))?;
        let mut manifest: serde_json::Value = serde_json::from_str(&text)
            .map_err(|error| taovm_restore::Error::json("manifest", &error))?;
        manifest["sha256"][&self.relative] = serde_json::Value::String(hash);
        std::fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest)
                .map_err(|error| taovm_restore::Error::json("manifest", &error))?,
        )
        .map_err(|error| taovm_restore::Error::io("write manifest", &error))?;
        FakeBootPlanner::new().plan(command, expected, cancel)
    }
}

/// 合成 boot-plan：从 P09 命令中取出介质路径，返回可被阶段改写/校验的参数。
pub struct FakeBootPlanner {
    pub extra_args: Vec<String>,
}

impl FakeBootPlanner {
    pub fn new() -> Self {
        Self {
            extra_args: Vec::new(),
        }
    }

    pub fn with_extra(args: Vec<String>) -> Self {
        Self { extra_args: args }
    }
}

impl BootPlanner for FakeBootPlanner {
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        _cancel: &InstallCancelToken,
    ) -> Result<BootPlan, taovm_restore::Error> {
        let serial = expected.serial_log.to_string_lossy().to_string();
        let firmware_code = arg_value(command, "--firmware-code").ok_or_else(|| {
            taovm_restore::Error::new(
                ErrorCode::InvalidInput,
                "synthetic boot-plan lacks --firmware-code",
            )
        })?;
        let memory = arg_value(command, "--memory-mib").unwrap_or_else(|| "16384".to_owned());
        let cpus = arg_value(command, "--cpus").unwrap_or_else(|| "4".to_owned());
        let restore = arg_value(command, "--usb-image").is_some();
        let i8042 = if restore { "on" } else { "off" };
        let mut args = vec![
            "-accel".to_owned(),
            "tcg,thread=multi".to_owned(),
            "-cpu".to_owned(),
            "max,vendor=GenuineIntel".to_owned(),
            "-nodefaults".to_owned(),
            "-no-reboot".to_owned(),
            "-monitor".to_owned(),
            "none".to_owned(),
            "-nic".to_owned(),
            "none".to_owned(),
            "-device".to_owned(),
            "isa-debug-exit,iobase=0xf4,iosize=4".to_owned(),
            "-serial".to_owned(),
            "chardev:uart".to_owned(),
            "-machine".to_owned(),
            format!("q35,smm=off,sata=off,usb=off,smbus=off,hpet=off,i8042={i8042},vmport=off"),
            "-m".to_owned(),
            format!("{memory}M"),
            "-smp".to_owned(),
            format!("cpus={cpus},sockets=1,cores={cpus},threads=1"),
            "-display".to_owned(),
            "none".to_owned(),
            "-chardev".to_owned(),
            format!("file,id=uart,path={serial},append=on"),
            "-drive".to_owned(),
            format!("if=pflash,format=raw,readonly=on,file={firmware_code}"),
            "-drive".to_owned(),
            format!(
                "if=pflash,format=raw,file={}",
                expected.work_dir.join("uefi-vars.fd").display()
            ),
        ];
        if let Some(usb) = arg_value(command, "--usb-image") {
            args.push("-device".to_owned());
            args.push("qemu-xhci,id=host-usb,p2=8,p3=0".to_owned());
            args.push("-drive".to_owned());
            args.push(format!(
                "if=none,id=volume,format=raw,snapshot=on,file={usb}"
            ));
            args.push("-device".to_owned());
            args.push(
                "usb-storage,drive=volume,serial=STELAUSBIMAGE,bus=host-usb.0,bootindex=0"
                    .to_owned(),
            );
        }
        if let Some(boot) = arg_value(command, "--boot-volume") {
            args.push("-drive".to_owned());
            args.push(format!(
                "if=none,id=volume,format=raw,readonly=on,file=fat:{boot}"
            ));
            args.push("-device".to_owned());
            args.push("virtio-blk-pci,drive=volume".to_owned());
        }
        if let Some(disk) = arg_value(command, "--disk") {
            args.push("-drive".to_owned());
            args.push(format!("if=none,id=guest,format=raw,file={disk}"));
            args.push("-device".to_owned());
            args.push("nvme,drive=guest,serial=STELAANS".to_owned());
        }
        args.extend(self.extra_args.iter().cloned());
        Ok(BootPlan {
            runtime_api: "0.1.0".to_owned(),
            exe_path: expected.qemu_exe.clone(),
            args,
            work_dir: expected.work_dir.clone(),
            serial_log: expected.serial_log.clone(),
        })
    }
}

/// 脚本化 QEMU 驱动：第一轮写入串口行，之后按配置报告退出。它不启动进程，
/// 也不读取真实日志以外的任何东西。
pub struct FakeDriver {
    lines: Vec<String>,
    serial_chunks: Vec<String>,
    tail_on_stop: Option<String>,
    polls: u32,
    exit_after: u32,
    exit: ExitInfo,
    serial_log: PathBuf,
    qmp_socket: PathBuf,
    args_sha256: String,
    cancel_on_first_poll: bool,
    cancel: Option<InstallCancelToken>,
    lines_at_exit: bool,
    fail_qmp: bool,
    disk_samples: Vec<u64>,
    disk_queries: usize,
    spawn_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    plan_assertion: Option<fn(&FinalBootPlan)>,
    cleanup_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    console: Option<FakeConsoleChannel>,
}

/// 控制台粘合测试用的脚本化通道：只回最小 QMP 形状并写一张 16×12 PPM。
/// 它不启动进程，也不冒充真实画面。
pub struct FakeConsoleChannel {
    ppm: Vec<u8>,
}

impl FakeConsoleChannel {
    /// 构造 16×12 的固定 P6 画面。
    pub fn new() -> Self {
        let mut ppm = b"P6\n16 12\n255\n".to_vec();
        ppm.extend(std::iter::repeat_n(0x5Au8, 16 * 12 * 3));
        Self { ppm }
    }
}

impl taovm_console::Channel for FakeConsoleChannel {
    /// 只实现控制台会发的命令；未知命令明确拒绝，便于发现接线错误。
    fn execute(
        &mut self,
        command: &str,
        arguments: Option<serde_json::Value>,
    ) -> taovm_console::Result<serde_json::Value> {
        match command {
            "query-mice" => Ok(serde_json::json!([
                {"name": "fake-tablet", "index": 0, "current": true, "absolute": true}
            ])),
            "screendump" => {
                let path = arguments
                    .and_then(|value| value.get("filename").cloned())
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .ok_or_else(|| {
                        taovm_console::ConsoleError::qmp(
                            "screendump",
                            taovm_console::QmpFail::Malformed,
                            Some(command),
                            None,
                            "missing filename",
                        )
                    })?;
                std::fs::write(path, &self.ppm).map_err(|error| {
                    taovm_console::ConsoleError::io("write fake screendump", &error)
                })?;
                Ok(serde_json::json!({}))
            }
            "input-send-event" => Ok(serde_json::json!({})),
            other => Err(taovm_console::ConsoleError::qmp(
                "command",
                taovm_console::QmpFail::CommandRejected,
                Some(other),
                None,
                "fake channel has no such command",
            )),
        }
    }

    fn is_usable(&self) -> bool {
        true
    }
}

impl FakeDriver {
    /// 默认按行输出，分片回归可显式指定每轮原始字节，避免启动任何真实进程。
    pub fn new(lines: Vec<&str>) -> Self {
        Self {
            lines: lines.into_iter().map(str::to_owned).collect(),
            serial_chunks: Vec::new(),
            tail_on_stop: None,
            polls: 0,
            exit_after: 3,
            exit: ExitInfo {
                code: Some(0),
                success: true,
                waited_ms: 1,
                terminated: false,
            },
            serial_log: PathBuf::new(),
            qmp_socket: PathBuf::new(),
            args_sha256: "a".repeat(64),
            cancel_on_first_poll: false,
            cancel: None,
            lines_at_exit: false,
            fail_qmp: false,
            disk_samples: Vec::new(),
            disk_queries: 0,
            spawn_count: None,
            plan_assertion: None,
            cleanup_count: None,
            console: None,
        }
    }

    /// 提供一个可截图的脚本化控制台通道，用于验证监督线程的 attach/serve。
    pub fn with_console(mut self) -> Self {
        self.console = Some(FakeConsoleChannel::new());
        self
    }

    /// 调整脚本退出前的轮询次数；控制台粘合测试需要足够时间取一帧。
    pub fn with_exit_after(mut self, polls: u32) -> Self {
        self.exit_after = polls;
        self
    }

    /// 每次进程探测追加一个原始片段，包括退出当轮；不自动添加换行，便于模拟
    /// 跨轮分片及进程退出时没有换行的最终日志。
    pub fn with_serial_chunks(mut self, chunks: Vec<&str>) -> Self {
        self.serial_chunks = chunks.into_iter().map(str::to_owned).collect();
        self
    }

    /// 停止时追加尾块，模拟终态形成与子进程结束之间的日志竞态。
    pub fn with_tail_on_stop(mut self, tail: &str) -> Self {
        self.tail_on_stop = Some(tail.to_owned());
        self
    }

    /// 共享 spawn 计数；用于断言“无显式重试授权时没有启动新进程”。
    pub fn with_spawn_counter(
        mut self,
        counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        self.spawn_count = Some(counter);
        self
    }

    /// 允许测试在实际 spawn 交界核对生产最终计划，无需执行 QEMU。
    pub fn with_plan_assertion(mut self, assertion: fn(&FinalBootPlan)) -> Self {
        self.plan_assertion = Some(assertion);
        self
    }

    /// 共享收尾计数；用于断言终态失败/阻断后确实调用了停止或终止子进程。
    pub fn with_cleanup_counter(
        mut self,
        counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        self.cleanup_count = Some(counter);
        self
    }

    /// 让 query-status 返回错误，验证监督层按句柄停止而不是把 QMP 错误当成功。
    pub fn fail_qmp(mut self) -> Self {
        self.fail_qmp = true;
        self
    }

    /// 提供系统盘累计写入样本，验证监督与状态机的接线而不启动真实 QEMU。
    pub fn with_disk_samples(mut self, samples: Vec<u64>) -> Self {
        self.disk_samples = samples;
        self
    }

    /// 把串口行延迟到“报告退出”的同一轮写入。真实首次启动可能在图形帧出现后
    /// 立即退出；状态机在观察帧时会先进入 SetupAssistant，测试需要覆盖这条顺序。
    pub fn lines_at_exit(mut self) -> Self {
        self.lines_at_exit = true;
        self
    }

    /// 在第一轮 `try_wait` 中请求取消，验证“记录取消 → 停止进程 → Stopped”顺序。
    pub fn cancel_on_first_poll(mut self) -> Self {
        self.cancel_on_first_poll = true;
        self
    }
}

impl MachineDriver for FakeDriver {
    /// 合成 PID 不关联宿主进程；不访问系统进程表。
    fn process_start_time(&self, _pid: u32) -> Option<u64> {
        None
    }

    /// 从最终计划取得串口和 argv 证据，测试可在任何进程副作用前核对参数。
    fn spawn(
        &mut self,
        plan: &crate::plan::FinalBootPlan,
        spec: &LaunchSpec,
        cancel: &InstallCancelToken,
    ) -> Result<DriverSpawn, taovm_restore::Error> {
        if let Some(assertion) = self.plan_assertion {
            assertion(plan);
        }
        self.serial_log = plan.serial_log().to_path_buf();
        self.qmp_socket = spec.qemu.qmp_socket.clone();
        self.args_sha256 = plan.args_sha256().to_owned();
        if self.cancel_on_first_poll {
            self.cancel = Some(cancel.clone());
        }
        if let Some(counter) = &self.spawn_count {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(DriverSpawn {
            pid: 4242,
            args_sha256: plan.args_sha256().to_owned(),
            qmp_socket: spec.qemu.qmp_socket.clone(),
        })
    }

    fn handshake(&mut self, _cancel: &InstallCancelToken) -> Result<(), taovm_restore::Error> {
        Ok(())
    }

    fn console_channel(&mut self) -> Option<&mut dyn taovm_console::Channel> {
        self.console
            .as_mut()
            .map(|channel| channel as &mut dyn taovm_console::Channel)
    }

    fn query_status(&mut self) -> Result<QmpStatus, taovm_restore::Error> {
        if self.fail_qmp {
            return Err(taovm_restore::Error::new(
                ErrorCode::ProcessFailed,
                "synthetic QMP loss",
            ));
        }
        Ok(QmpStatus {
            status: "prelaunch".to_owned(),
            running: false,
        })
    }

    /// 每轮返回下一个系统盘样本，缺失时明确返回无证据。
    fn query_guest_disk_written(&mut self) -> Result<Option<u64>, taovm_restore::Error> {
        let sample = self.disk_samples.get(self.disk_queries).copied();
        self.disk_queries += 1;
        Ok(sample)
    }

    /// 脚本按探测轮次输出，模拟仍运行或恰好在最后分片后退出的子进程。
    fn try_wait(&mut self) -> Result<Option<ExitInfo>, taovm_restore::Error> {
        self.polls = self.polls.saturating_add(1);
        let exited = self.polls >= self.exit_after;
        if !self.serial_chunks.is_empty() {
            if let Some(chunk) = self.serial_chunks.get((self.polls - 1) as usize) {
                self.write_serial(chunk)?;
            }
            return Ok(exited.then(|| self.exit.clone()));
        }
        if self.polls == 1 && !self.lines_at_exit {
            self.write_lines()?;
            if let Some(cancel) = &self.cancel {
                cancel.cancel();
            }
            return Ok(None);
        }
        if exited {
            if self.lines_at_exit {
                self.write_lines()?;
            }
            return Ok(Some(self.exit.clone()));
        }
        Ok(None)
    }

    /// 停止仅回收合成进程；可在退出时追加日志以重现尾读竞态。
    fn request_stop(
        &mut self,
        _cancel: &InstallCancelToken,
    ) -> Result<StopReport, taovm_restore::Error> {
        if let Some(tail) = &self.tail_on_stop {
            self.write_serial(tail)?;
        }
        if let Some(counter) = &self.cleanup_count {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(StopReport {
            quit: "synthetic".to_owned(),
            exit: Some(self.exit.clone()),
            terminated: false,
        })
    }

    fn terminate(&mut self) -> Result<ExitInfo, taovm_restore::Error> {
        if let Some(counter) = &self.cleanup_count {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(self.exit.clone())
    }

    fn join(&mut self) {}

    fn qmp_events(&self) -> Vec<QmpEventInfo> {
        Vec::new()
    }
}

/// 在安装接续和正常运行入口锁定实测的 4 核 16 GiB 参数与控制台设备，含配套键鼠。
pub fn assert_installed_whpx_plan(plan: &FinalBootPlan) {
    let args = plan.args();
    for (flag, value) in [
        ("-accel", "whpx,kernel-irqchip=off"),
        ("-cpu", "max,vendor=GenuineIntel"),
        ("-m", "16384M"),
        ("-smp", "cpus=4,sockets=1,cores=4,threads=1"),
        (
            "-machine",
            "q35,smm=off,sata=off,usb=off,smbus=off,hpet=on,i8042=off,vmport=off,memory-backend=ram,max-ram-below-4g=1G",
        ),
        ("-object", "memory-backend-ram,id=ram,size=16384M,share=on"),
        ("-device", "VGA,id=stela-console"),
        ("-device", "reims-graphics-pci,id=gfx,x-hosted-arm64=on"),
        ("-device", "virtio-keyboard-pci"),
        ("-device", "virtio-tablet-pci"),
        ("-device", "virtio-blk-pci,drive=volume"),
        ("-device", "nvme,drive=guest,serial=STELAANS"),
        ("-display", "none"),
        ("-qmp", "stdio"),
        ("-serial", "chardev:uart"),
    ] {
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == flag && pair[1] == value),
            "missing {flag} {value}"
        );
    }
    assert!(plan.uses_hosted_reims());
    for forbidden in ["installer.raw", "isa-debug-exit"] {
        assert!(!args.iter().any(|arg| arg.contains(forbidden)));
    }
}

impl FakeDriver {
    /// 把脚本行追加到本次阶段的 serial.log；路径由 `spawn` 从启动计划取得。
    fn write_lines(&self) -> Result<(), taovm_restore::Error> {
        let mut data = String::new();
        for line in &self.lines {
            data.push_str(line);
            data.push('\n');
        }
        self.write_serial(&data)
    }

    /// 只向当前合成机器的串口追加原始文本，不改变调用方提供的分片边界。
    fn write_serial(&self, data: &str) -> Result<(), taovm_restore::Error> {
        if data.is_empty() {
            return Ok(());
        }
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.serial_log)
            .map_err(|error| taovm_restore::Error::io("append synthetic serial", &error))?;
        file.write_all(data.as_bytes())
            .map_err(|error| taovm_restore::Error::io("write synthetic serial", &error))
    }
}

/// 供取消测试使用的“已取消”令牌；同时设置镜像与 QMP 两层。
pub fn cancelled() -> InstallCancelToken {
    let token = InstallCancelToken::new();
    token.cancel();
    token
}

/// 检查一个目录是否不存在（测试断言用）。
pub fn missing(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err()
}

/// 测试里常用的阶段串口标记。
pub const DEV_COMPLETE: &str = "DEVELOPMENT INSTALL protocol complete; TSS enabled, FDR offline/unprovisioned; installed boot remains unqualified";
pub const FRAME_READY: &str = "ReimsGraphics: present 1 shown, status 0";
pub const DESKTOP_READY: &str = "RGFX: newUserClient from Finder[123]";
pub const NO_MARKER: &str = "STEP 10%";

/// 断言错误码；失败时打印诊断信息，避免只看到“false”。
pub fn assert_code(error: &taovm_restore::Error, expected: ErrorCode) {
    assert_eq!(error.code(), expected, "unexpected error: {error:?}");
}

/// 调度测试专用的最小控制台通道：只响应 query-mice、screendump 与
/// input-send-event，像素为固定合成 PPM。它不启动进程、不联网、不触碰
/// 真实 VM/用户数据，用于验证监督循环的唤醒与制约，而不是真实引擎行为。
pub(crate) struct SchedulingConsoleChannel {
    ppm: Vec<u8>,
    pub(crate) events: Vec<serde_json::Value>,
}

impl SchedulingConsoleChannel {
    /// 构造 8×8 合成通道；足够让控制台取得一帧并接受键鼠控制。
    pub(crate) fn new() -> Self {
        let mut ppm = b"P6\n8 8\n255\n".to_vec();
        ppm.extend(std::iter::repeat_n(5u8, 8 * 8 * 3));
        SchedulingConsoleChannel {
            ppm,
            events: Vec::new(),
        }
    }
}

impl Channel for SchedulingConsoleChannel {
    /// 实现最小 QMP 子集；遇到未声明命令明确拒绝，不能把未知命令当作成功。
    fn execute(
        &mut self,
        command: &str,
        arguments: Option<serde_json::Value>,
    ) -> taovm_console::Result<serde_json::Value> {
        match command {
            "query-mice" => Ok(serde_json::json!([
                {
                    "name": "scheduling-test-tablet",
                    "index": 0,
                    "current": true,
                    "absolute": true
                }
            ])),
            "screendump" => {
                let path = arguments
                    .and_then(|value| value.get("filename").cloned())
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .expect("screendump filename");
                std::fs::write(path, &self.ppm)
                    .map_err(|err| ConsoleError::io("scheduling screendump", &err))?;
                Ok(serde_json::json!({}))
            }
            "input-send-event" => {
                if let Some(events) = arguments
                    .and_then(|value| value.get("events").cloned())
                    .and_then(|value| value.as_array().cloned())
                {
                    self.events.extend(events);
                }
                Ok(serde_json::json!({}))
            }
            other => Err(ConsoleError::qmp(
                "scheduling-test",
                QmpFail::CommandRejected,
                Some(other),
                None,
                "unsupported scheduling test command",
            )),
        }
    }

    /// 测试通道始终可用；断线路径由 taovm-console 自己的测试覆盖。
    fn is_usable(&self) -> bool {
        true
    }
}

/// 在测试门面上建立隔离控制台会话并取得可绑定帧。
///
/// 采集时刻故意放在未来（模拟时间），后续调度提示与刷新期限不随真实时钟
/// 抖动；这样既能确定性断言 timeout 封顶与 50 ms 提前刷新，又不需要睡眠。
/// 同时设置视口与焦点，使后续指针/键盘控制能通过输入闸门。
pub(crate) fn prime_scheduling_console(
    hub: &Arc<ConsoleHub>,
) -> (u64, SchedulingConsoleChannel, FrameId) {
    let root =
        std::env::temp_dir().join(format!("taovm-install-scheduling-{}", uuid::Uuid::new_v4()));
    let options = ConsoleOptions {
        screendump_root: root.join("frames"),
        screenshot_root: root.join("shots"),
        ..ConsoleOptions::default()
    };
    let mut channel = SchedulingConsoleChannel::new();
    let session = hub
        .begin_session("调度测试", &mut channel, options)
        .expect("begin scheduling console");
    hub.watch(session).expect("watch scheduling console");
    assert!(
        hub.wait_frame(session, 0, Duration::ZERO)
            .expect("prime wait_frame")
            .is_none()
    );
    let future = Instant::now() + Duration::from_secs(10);
    assert!(hub.serve(&mut channel, future));
    let frame = hub.status().frame.expect("primed frame").id();
    submit_scheduling_control(
        hub,
        &mut channel,
        session,
        Control::SetViewport {
            width: 8.0,
            height: 8.0,
        },
    )
    .expect("set scheduling viewport");
    submit_scheduling_control(hub, &mut channel, session, Control::FocusGained)
        .expect("focus scheduling console");
    (session, channel, frame)
}

/// 模拟唯一监督线程执行一条控制；轮询用 `serve` 排空队列并返回真实回执，
/// 不另建控制线程或第二条 QMP 路径。仅用于测试调度唤醒，不替代产品监督循环。
pub(crate) fn submit_scheduling_control(
    hub: &ConsoleHub,
    channel: &mut SchedulingConsoleChannel,
    session: u64,
    control: Control,
) -> taovm_console::Result<ControlReport> {
    std::thread::scope(|scope| {
        let call = scope.spawn(|| hub.submit(session, control, Duration::from_secs(2)));
        while !call.is_finished() {
            hub.serve(channel, Instant::now());
            std::thread::yield_now();
        }
        call.join().expect("scheduling submit thread")
    })
}
