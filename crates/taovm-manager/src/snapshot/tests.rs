// @author kongweiguang

//! P21b 快照适配器的隔离测试。
//!
//! 所有用例只使用自建的隔离临时根与合成数据（合成机器目录、合成安装记录、合成系统盘
//! 与固件变量、注入的进程事实），不访问真实虚拟机、用户目录、系统盘或网络。
//!
//! 目录之外的一切都只在本测试根内造：硬链接、伪造进度、断电现场都指向本测试自己新建
//! 的合成文件，不触碰任何用户数据。

use super::copy::{self, CopyLimits};
use super::manifest::{self, SnapshotAttempt, SnapshotLayout};
use super::{SnapshotStore, append_attempt, classify_copy};
use crate::{Manager, ManagerBackend};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use taovm_application::{
    CancelToken, MachineOperationLock, ServiceError, SnapshotBlockerCode, SnapshotCloneObserver,
    SnapshotCloneProgress, SnapshotCloneRequest, SnapshotCloneState, SnapshotCreateRequest,
    SnapshotDeleteRequest, SnapshotLibrary, SnapshotObserver, SnapshotPhase,
    SnapshotPortableExportRequest, SnapshotPortableImportRequest, SnapshotPortableState,
    SnapshotProgress, SnapshotReadiness, SnapshotRestoreRequest, SnapshotRestoreState,
    SnapshotState, SnapshotVerifyReport, SnapshotWorkspace, WorkbenchBackend,
};
use taovm_domain::{
    ConfigChange, GuestArch, GuestFamily, GuestProfile, Machine, MachineId, MachineName,
    MachineSpec, SnapshotId, Timestamp,
};
use taovm_infrastructure::SystemClock;
use taovm_restore::runtime::RuntimeIdentity;
use taovm_restore::state::{
    InstallRecord, MediaFile, MediaFileRole, MediaReceipt, ResourcePlan, SourcePaths, Stage,
};
use taovm_restore::time::Timestamp as RestoreTimestamp;
use taovm_stambha::process::{ProcessIdentity, ProcessProbe};

/// 隔离测试根：只删除自己创建的目录。
struct TempRoot(PathBuf);

impl TempRoot {
    /// 在系统临时目录下创建一个唯一根；产品代码从不删除用户目录。
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "taovm-snapshot-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// 测试根路径。
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    /// 只删除测试自己创建的东西。
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 记录进度的观察者，用来断言阶段推进与可取消性。
#[derive(Default)]
struct RecordingObserver {
    seen: std::sync::Mutex<Vec<SnapshotProgress>>,
}

impl SnapshotObserver for RecordingObserver {
    /// 只保存一份内存拷贝，不做 I/O。
    fn observe(&self, progress: SnapshotProgress) {
        self.seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(progress);
    }
}

impl RecordingObserver {
    /// 是否观察到某个阶段。
    fn saw(&self, phase: SnapshotPhase) -> bool {
        self.seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .any(|progress| progress.phase == phase)
    }
}

/// 进入复制阶段后立刻取消，用来稳定地造出“未完成快照”现场。
struct CancelOnCopy {
    token: CancelToken,
}

impl SnapshotObserver for CancelOnCopy {
    /// 第一次看到复制进度就取消：保证取消发生在写内容之后。
    fn observe(&self, progress: SnapshotProgress) {
        if progress.phase == SnapshotPhase::Copying && progress.bytes_done > 0 {
            self.token.cancel();
        }
    }
}

/// 进入复制阶段后立刻取消克隆，用来稳定造出“已创建目标机器但未完成”的现场。
struct CancelOnCloneCopy {
    token: CancelToken,
}

impl SnapshotCloneObserver for CancelOnCloneCopy {
    /// 第一次看到克隆复制进度就取消：目标机器此时已经建立并写入了 journal。
    fn observe(&self, progress: SnapshotCloneProgress) {
        if progress.phase == SnapshotPhase::Copying && progress.bytes_done > 0 {
            self.token.cancel();
        }
    }
}

/// 合成的机器 + 恢复目录 + 安装记录。字段都是测试构造的路径，不是产品状态。
struct Fixture {
    /// 拥有隔离临时根：`Drop` 时只删除本测试创建的目录，因此从不直接读。
    #[allow(dead_code)]
    root: TempRoot,
    backend: Arc<ManagerBackend>,
    store: Arc<SnapshotStore>,
    machine: Machine,
    machine_dir: PathBuf,
    disk_path: PathBuf,
    /// 合成系统盘的原始内容，用于逐字节比较。
    disk_bytes: Vec<u8>,
}

impl Fixture {
    /// 构造一台“安装已就绪”的合成机器。
    fn new(tag: &str) -> Self {
        Self::with_limits(tag, test_limits(), |_| ProcessProbe::NotRunning)
    }

    /// 与 [`Self::new`] 相同，但注入确定的进程事实与空间参数。
    fn with_limits(
        tag: &str,
        limits: CopyLimits,
        probe: impl Fn(u32) -> ProcessProbe + Send + Sync + 'static,
    ) -> Self {
        Self::with_disk(tag, limits, probe, default_disk())
    }

    /// 与 [`Self::with_limits`] 相同，但由调用方给出合成系统盘的内容。
    ///
    /// 为什么需要：策略停止（接管/禁用/撤销）必须能在**真实的复制过程中**到达，
    /// 6 MiB 的默认盘可能在第一次轮询之前就复制完了。大一点的合成盘把“正在复制”
    /// 的窗口拉长到足以稳定命中的量级，比“先睡一会儿再取消”可靠。
    fn with_disk(
        tag: &str,
        limits: CopyLimits,
        probe: impl Fn(u32) -> ProcessProbe + Send + Sync + 'static,
        disk_bytes: Vec<u8>,
    ) -> Self {
        let root = TempRoot::new(tag);
        let data_root = root.path().join("data");
        let manager = Manager::open(data_root).expect("manager opens an empty data root");
        let backend = manager.backend_handle();
        let machine = backend
            .create_machine(spec("快照夹具机器"))
            .expect("machine record");
        // 创建并绑定一份**真实可核验**的合成运行时目录（清单+关键文件+新 ID），
        // 使便携导入预检必须执行与真实运行时相同的全量身份/锁核验，而不是只
        // 相信注册行里的自报字段。
        let runtime = setup_snapshot_runtime(&backend, &machine);
        let machine_dir = backend
            .store
            .data_root()
            .machine_dir(machine.id())
            .expect("machine dir path");
        let disk_path = write_recovery(&machine_dir, &machine, &disk_bytes, &runtime);
        let store = Arc::new(
            SnapshotStore::new(
                backend.store.data_root().clone(),
                backend.service.clone(),
                Arc::new(SystemClock),
            )
            .with_probe(Arc::new(probe), limits),
        );
        Self {
            root,
            backend,
            store,
            machine,
            machine_dir,
            disk_path,
            disk_bytes,
        }
    }

    /// 快照根目录。
    fn snapshots_root(&self) -> PathBuf {
        self.machine_dir.join(manifest::SNAPSHOTS_DIR)
    }

    /// 布局。
    fn layout(&self) -> SnapshotLayout {
        SnapshotLayout::new(self.machine_dir.clone())
    }

    /// 创建一次快照，进度写入内存观察者。
    fn create(
        &self,
        request: SnapshotCreateRequest,
        cancel: &CancelToken,
    ) -> Result<taovm_application::SnapshotEntry, taovm_application::ServiceError> {
        self.store
            .create(&request, cancel, &RecordingObserver::default())
    }

    /// 造一个“取消后”的未完成快照，返回其标识。
    fn cancelled_snapshot(&self) -> (SnapshotId, String) {
        let cancel = CancelToken::new();
        let token = cancel.clone();
        let _ = self.store.create(
            &SnapshotCreateRequest::new(self.machine.id()),
            &cancel,
            &CancelOnCopy { token },
        );
        let library = self.store.library(self.machine.id()).unwrap();
        let entry = library.entries.first().expect("取消后应有未完成快照");
        (entry.id, entry.label.clone())
    }
}

/// 测试默认合成系统盘：1 MiB 数据 + 4 MiB 洞 + 1 MiB 数据（稀疏洞必须被识别）。
fn default_disk() -> Vec<u8> {
    let mut disk_bytes = vec![0x5A_u8; 1024 * 1024];
    disk_bytes.extend(std::iter::repeat_n(0_u8, 4 * 1024 * 1024));
    disk_bytes.extend(std::iter::repeat_n(0xA5_u8, 1024 * 1024));
    disk_bytes
}

/// 测试默认空间参数：不要求真实余量、小块、不覆盖实测空间。
fn test_limits() -> CopyLimits {
    CopyLimits {
        reserve_bytes: 0,
        chunk_bytes: 256 * 1024,
        free_override: None,
    }
}

/// macOS ARM64 的有效配置。
fn spec(name: &str) -> MachineSpec {
    let mut spec = MachineSpec::new(
        MachineName::parse(name).unwrap(),
        GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
    );
    spec.memory_mib = 16_384;
    spec
}

/// 列出快照目录里的暂存文件（`.staging-*`）。
fn staging_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(manifest::STAGING_PREFIX)
            && entry.file_type().is_ok_and(|t| t.is_file())
        {
            found.push(entry.path());
        }
    }
    found.sort();
    found
}

/// 为一台合成机器创建并绑定一份可被 `load_and_verify` 全量核验的运行时目录。
///
/// 它使用真实清单/关键文件哈希与新的本地 `RuntimeId`，使导入回归能覆盖“同身份
/// 不同 UUID 的本地已验证副本”，并在篡改测试中让预检真正读取本地文件。
fn setup_snapshot_runtime(backend: &ManagerBackend, machine: &Machine) -> RuntimeIdentity {
    let rel = "stambha/synthetic-preview";
    let runtime_dir = backend.store.data_root().runtimes_dir().join(rel);
    std::fs::create_dir_all(&runtime_dir).unwrap();
    let files: [(&str, Vec<u8>); 7] = [
        (taovm_restore::runtime::STELA_DEV, vec![0x33_u8; 1024]),
        (taovm_restore::runtime::STAMBHA_ENGINE, vec![0x34_u8; 1024]),
        (taovm_restore::runtime::QEMU_SYSTEM, vec![0x35_u8; 1024]),
        (taovm_restore::runtime::QEMU_IMG, vec![0x36_u8; 1024]),
        (taovm_restore::runtime::FIRMWARE_EFI, vec![0x31_u8; 1024]),
        (taovm_restore::runtime::FIRMWARE_CODE, vec![0x32_u8; 1024]),
        // 与 recovery/firmware/edk2-vars.fd 使用同一内容，满足安装记录对批准
        // 固件模板摘要的一致性要求。
        (taovm_restore::runtime::FIRMWARE_VARS, vec![0x11_u8; 65536]),
    ];
    let mut hashes = serde_json::Map::new();
    for (relative, bytes) in &files {
        let path = runtime_dir.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, bytes).unwrap();
        hashes.insert(
            (*relative).to_owned(),
            serde_json::json!(taovm_restore::fsx::sha256_bytes(bytes)),
        );
    }
    let full_commit = format!("c3f40085{}", "0".repeat(32));
    let manifest = serde_json::json!({
        "schema_version": 2,
        "name": "synthetic preview runtime",
        "kind": taovm_restore::runtime::STAMBHA_KIND,
        "runtime_api": taovm_restore::runtime::STAMBHA_API,
        "commit": "stambha-arm64-preview.3",
        "full_commit": full_commit,
        "qemu_version": "11.1.90",
        "channel": "custom",
        "origin": "synthetic",
        "publisher": "synthetic",
        "capabilities": [
            "stambha.uefi",
            "stambha.qemu.boot-plan",
            "stambha.hosted-install"
        ],
        "file_count": 7,
        "sha256": hashes
    });
    std::fs::write(
        runtime_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let probe = taovm_restore::runtime::load_and_verify(
        &runtime_dir,
        &taovm_restore::runtime::RuntimePolicy {
            verify_all_files: true,
            ..Default::default()
        },
    )
    .expect("synthetic runtime must verify");
    let identity = probe.identity;
    let descriptor = taovm_domain::RuntimeDescriptor {
        id: taovm_domain::RuntimeId::new_v4(),
        kind: taovm_domain::RuntimeKind::Stambha,
        version: taovm_domain::RuntimeVersion::parse(&identity.commit).unwrap(),
        build: identity.full_commit.as_deref().unwrap()[..12].to_owned(),
        api: taovm_domain::RuntimeApiVersion::parse(&identity.api).unwrap(),
        channel: taovm_domain::RuntimeChannel::Custom,
        manifest_sha256: taovm_domain::Sha256Hex::parse(&identity.manifest_sha256).unwrap(),
        install_rel: rel.to_owned(),
        verified: true,
        registered_at: Timestamp::from_millis(1),
    };
    backend
        .service
        .register_runtime(descriptor.clone(), &CancelToken::new())
        .unwrap();
    let code = identity
        .file(taovm_restore::runtime::FIRMWARE_CODE)
        .unwrap()
        .sha256
        .clone();
    let vars = identity
        .file(taovm_restore::runtime::FIRMWARE_VARS)
        .unwrap()
        .sha256
        .clone();
    backend
        .service
        .bind_runtime(
            machine.id(),
            machine.revision(),
            taovm_application::BindRuntimeRequest {
                runtime_id: descriptor.id,
                firmware: taovm_domain::FirmwareSelection::RuntimeDefault,
                digests: taovm_domain::FirmwareDigests {
                    edk2_code: taovm_domain::Sha256Hex::parse(&code).unwrap(),
                    edk2_vars: Some(taovm_domain::Sha256Hex::parse(&vars).unwrap()),
                    boot_efi: None,
                },
                allow_rebind: false,
            },
            &CancelToken::new(),
        )
        .unwrap();
    identity
}

/// 写出一套合成恢复目录，并返回系统盘路径。
///
/// 结构与 P09 真实产物一致（`recovery/install/system.raw` + 硬链接身份 +
/// `restore-state.json` + `restore.lock`），因此被测代码走的是真实读取器。
fn write_recovery(
    machine_dir: &Path,
    machine: &Machine,
    disk_bytes: &[u8],
    runtime: &RuntimeIdentity,
) -> PathBuf {
    let recovery = machine_dir.join("recovery");
    let install = recovery.join("install");
    std::fs::create_dir_all(recovery.join("firmware")).unwrap();
    std::fs::create_dir_all(install.join("installed-boot").join("EFI").join("stela")).unwrap();
    std::fs::write(
        recovery.join("firmware").join("edk2-vars.fd"),
        vec![0x11_u8; 65536],
    )
    .unwrap();
    // 真实可写 NVRAM：克隆必须复制它，而不是只复制上面的模板。
    std::fs::write(recovery.join("uefi-vars.fd"), vec![0x22_u8; 65536]).unwrap();
    // 空锁文件；产品只对它加排它锁，不写内容。
    std::fs::write(recovery.join("restore.lock"), []).unwrap();

    let system = install.join("system.raw");
    std::fs::write(&system, disk_bytes).unwrap();
    std::fs::hard_link(&system, install.join("system.raw.taovm-id")).unwrap();
    std::fs::write(install.join("installer.raw"), vec![0x01_u8; 4096]).unwrap();
    let stela = install
        .join("installed-boot")
        .join("EFI")
        .join("stela")
        .join("stela.cfg");
    std::fs::write(&stela, b"build=26B131\n").unwrap();

    let binding = taovm_restore::p04::P04Binding::read(machine_dir).expect("P04 binding");
    let disk_sha = taovm_restore::fsx::sha256_file(&system, None)
        .unwrap()
        .sha256;
    let receipt = MediaReceipt {
        build: "26B131".to_owned(),
        installer: "installer.raw".to_owned(),
        boot_volume: "installed-boot".to_owned(),
        disk: "system.raw".to_owned(),
        development_restore: false,
        install_dir: install.clone(),
        installer_path: install.join("installer.raw"),
        system_path: system.clone(),
        boot_volume_path: install.join("installed-boot"),
        receipt_sha256: taovm_restore::fsx::sha256_bytes(b"synthetic-receipt"),
        files: vec![
            MediaFile {
                relative: "installer.raw".to_owned(),
                bytes: 4096,
                sha256: taovm_restore::fsx::sha256_bytes(&vec![0x01_u8; 4096]),
                role: MediaFileRole::Installer,
            },
            MediaFile {
                relative: "system.raw".to_owned(),
                bytes: disk_bytes.len() as u64,
                sha256: disk_sha,
                role: MediaFileRole::SystemDisk,
            },
            MediaFile {
                relative: "installed-boot/EFI/stela/stela.cfg".to_owned(),
                bytes: 14,
                sha256: taovm_restore::fsx::sha256_bytes(b"build=26B131\n"),
                role: MediaFileRole::BootVolume,
            },
        ],
        system_disk_link: Some(install.join("system.raw.taovm-id")),
        installer_disk_link: None,
        installer_verified_allocation: None,
        installer_retired: true,
        validated_at: RestoreTimestamp::from_unix_ms(1),
    };
    let now = RestoreTimestamp::from_unix_ms(2);
    let mut record = InstallRecord::new(
        machine.id().as_uuid(),
        machine.name().as_str().to_owned(),
        now,
        SourcePaths {
            runtime_dir: machine_dir.join("runtime"),
            ipsw_path: machine_dir.join("images").join("synthetic.ipsw"),
        },
        runtime.clone(),
        taovm_restore::image::IpswIdentity {
            path: machine_dir.join("images").join("synthetic.ipsw"),
            bytes: 1024,
            modified_unix_ms: None,
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            display_name: "Synthetic macOS ARM64".to_owned(),
            models: vec!["Mac14,2".to_owned()],
            architectures: vec!["arm64".to_owned()],
            manifest_entry: "BuildManifest.plist".to_owned(),
            manifest_sha256: "5".repeat(64),
            manifest_bytes: 512,
            archive_entries: 1,
            warnings: Vec::new(),
            verified_content_sha256: Some("5".repeat(64)),
        },
        ResourcePlan {
            cpus: 4,
            memory_mib: 16_384,
            disk_gib: 100,
            expected_build: "26B131".to_owned(),
            development_restore: false,
        },
        binding.record.clone(),
    );
    // 直接构造“安装已就绪”的终态记录：本夹具不模拟状态机推进，只提供读取器需要的
    // 完整证据（阶段、写入过系统盘的事实、介质回执）。
    record.stage = Stage::Ready;
    record.system_disk_exposed = true;
    record.media = Some(receipt);
    record
        .validate()
        .expect("synthetic ready record must be valid");
    taovm_restore::fsx::write_json_new(&recovery.join("restore-state.json"), &record)
        .expect("restore state");
    system
}

/// 用已安装的合成机器走真实配置保存与概览读回，确保独立的 P04 修订可以推进。
#[test]
fn restore_status_stays_installed_after_fixed_port_save() {
    let fixture = Fixture::new("restore-ready-revision");
    let backend = &fixture.backend;
    let id = fixture.machine.id();
    let revision = current_revision(&fixture);
    let state_path = taovm_restore::store::state_path(&fixture.machine_dir);
    let before = std::fs::read(&state_path).unwrap();
    backend
        .update_config(
            id,
            revision,
            vec![ConfigChange::port_forwards(vec![
                taovm_domain::PortForward::new(42222, 22).unwrap(),
            ])],
        )
        .unwrap();
    assert!(current_revision(&fixture) > revision);

    let status = backend.restore_install_status(id).unwrap();
    assert_eq!(status.stage.as_deref(), Some("ready"));
    assert_eq!(status.installation_label, "已安装就绪");
    assert_eq!(
        status.preparation_state,
        taovm_application::RestorePreparationState::Current
    );
    assert!(status.changes.is_empty());
    assert!(!status.reconciliation.blocks_launch());
    assert!(!status.may_launch);
    assert!(!status.start_allowed());
    assert!(!status.retry_allowed());
    assert_eq!(std::fs::read(state_path).unwrap(), before);
}

/// 复制必须产出与源独立、内容一致的副本，并保留稀疏洞（写入量小于逻辑大小）。
#[test]
fn copy_is_independent_and_preserves_holes() {
    let root = TempRoot::new("copy");
    let source = root.path().join("system.raw");
    let destination = root.path().join(".staging-test.part");
    let mut content = vec![0xAB_u8; 1024 * 1024];
    content.extend(std::iter::repeat_n(0_u8, 8 * 1024 * 1024));
    content.extend(std::iter::repeat_n(0xCD_u8, 1024 * 1024));
    std::fs::write(&source, &content).unwrap();

    let cancel = CancelToken::new();
    let plan = copy::plan_source(&source, &cancel, test_limits(), &mut |_, _, _| {})
        .expect("规划必须成功");
    assert_eq!(plan.logical_bytes, content.len() as u64);
    assert_eq!(plan.payload_bytes, 2 * 1024 * 1024, "只有两块非零内容");
    let staged = copy::copy_planned(
        &source,
        &destination,
        &plan,
        &cancel,
        test_limits(),
        &mut |_, _, _| {},
    )
    .expect("复制必须成功");

    let report = staged.report().clone();
    assert_eq!(report.logical_bytes, content.len() as u64);
    assert_eq!(report.sha256, plan.sha256);
    assert!(
        report.stored_bytes < report.logical_bytes,
        "稀疏洞必须被跳过：写入 {} / 逻辑 {}",
        report.stored_bytes,
        report.logical_bytes
    );
    let final_path = root.path().join("system.raw.out");
    staged.publish(&final_path).expect("发布必须成功");
    assert!(!destination.exists(), "发布后暂存名不应留下");
    assert!(
        std::fs::metadata(&final_path)
            .unwrap()
            .permissions()
            .readonly(),
        "发布的副本必须只读"
    );
    let copied = std::fs::read(&final_path).unwrap();
    assert_eq!(copied, content, "副本内容必须与源逐字节一致");
    // 独立副本：改源不影响副本。
    std::fs::write(&source, vec![0_u8; content.len()]).unwrap();
    assert_eq!(std::fs::read(&final_path).unwrap(), content);
}

/// 取消必须在复制中途生效，暂存文件保留（不删除、不重写）。
#[test]
fn copy_can_be_cancelled_midway() {
    let root = TempRoot::new("cancel");
    let source = root.path().join("system.raw");
    let destination = root.path().join(".staging-test.part");
    std::fs::write(&source, vec![1_u8; 4 * 1024 * 1024]).unwrap();
    let cancel = CancelToken::new();
    let plan = copy::plan_source(&source, &cancel, test_limits(), &mut |_, _, _| {})
        .expect("规划必须成功");
    let token = cancel.clone();
    let error = copy::copy_planned(
        &source,
        &destination,
        &plan,
        &cancel,
        test_limits(),
        &mut |done, _, _| {
            if done >= 512 * 1024 {
                token.cancel();
            }
        },
    )
    .expect_err("取消后必须返回错误");
    assert_eq!(error.code(), taovm_application::ServiceErrorCode::Cancelled);
    assert!(destination.exists(), "取消不删除暂存文件");

    let (ok, _, issues) = copy::verify_existing(
        &destination,
        4 * 1024 * 1024,
        &"0".repeat(64),
        None,
        &CancelToken::new(),
        |_, _| {},
    )
    .expect("核验本身可以运行");
    assert!(!ok);
    assert!(!issues.is_empty());
}

/// 已存在的暂存路径必须被 `create_new` 拒绝：绝不截断、绝不覆盖。
#[test]
fn copy_never_reuses_an_existing_staging_path() {
    let root = TempRoot::new("no-reuse");
    let source = root.path().join("system.raw");
    let destination = root.path().join(".staging-taken.part");
    std::fs::write(&source, vec![7_u8; 4096]).unwrap();
    std::fs::write(&destination, b"occupied").unwrap();
    let cancel = CancelToken::new();
    let plan = copy::plan_source(&source, &cancel, test_limits(), &mut |_, _, _| {}).unwrap();
    let error = copy::copy_planned(
        &source,
        &destination,
        &plan,
        &cancel,
        test_limits(),
        &mut |_, _, _| {},
    )
    .expect_err("已存在的暂存路径必须拒绝");
    assert!(error.message().contains("已被占用"), "{}", error.message());
    assert_eq!(
        std::fs::read(&destination).unwrap(),
        b"occupied",
        "预存文件内容不得被改动"
    );
}

/// 空间不足必须在写任何内容之前拒绝。
#[test]
fn insufficient_space_blocks_before_writing() {
    let root = TempRoot::new("space");
    let source = root.path().join("system.raw");
    let destination = root.path().join(".staging-test.part");
    std::fs::write(&source, vec![7_u8; 64 * 1024]).unwrap();
    let cancel = CancelToken::new();
    let plan = copy::plan_source(&source, &cancel, test_limits(), &mut |_, _, _| {})
        .expect("规划必须成功");
    // 已计划写入 64 KiB，但只剩 32 KiB + 8 KiB 余量：必须拒绝。
    let limits = CopyLimits {
        reserve_bytes: 8 * 1024,
        chunk_bytes: 4096,
        free_override: Some(32 * 1024),
    };
    let error = copy::copy_planned(
        &source,
        &destination,
        &plan,
        &cancel,
        limits,
        &mut |_, _, _| {},
    )
    .expect_err("空间不足必须拒绝");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotFailed
    );
    assert!(error.message().contains("空间不足"), "{}", error.message());
    assert!(!destination.exists(), "拒绝时不能留下半个副本");
}

/// 估算必须把源盘所需字节算进去，而不只是“比固定余量大”。
#[test]
fn space_gate_accounts_for_the_planned_payload() {
    let root = TempRoot::new("space-plan");
    let source = root.path().join("system.raw");
    let destination = root.path().join(".staging-test.part");
    // 1 MiB 全非零：payload = 1 MiB。
    std::fs::write(&source, vec![3_u8; 1024 * 1024]).unwrap();
    let cancel = CancelToken::new();
    let plan = copy::plan_source(&source, &cancel, test_limits(), &mut |_, _, _| {}).unwrap();
    assert_eq!(plan.payload_bytes, 1024 * 1024);
    // 空闲 1.5 MiB、余量 1 MiB → 1.5 < 1 + 1，必须拒绝。
    let tight = CopyLimits {
        reserve_bytes: 1024 * 1024,
        chunk_bytes: 256 * 1024,
        free_override: Some(1024 * 1024 + 512 * 1024),
    };
    let error = copy::ensure_space_for(&destination, plan.payload_bytes, tight)
        .expect_err("计划量加余量不足时必须拒绝");
    assert!(error.message().contains("空间不足"), "{}", error.message());
}

/// **空间门禁必须按最坏逻辑尺寸**：NTFS 未设 sparse 时，在洞之后继续写会把洞零填充
/// 分配，所以"跳过全零块"的写入量不是空间需求的上界。
#[test]
fn space_gate_uses_the_worst_case_logical_size() {
    let root = TempRoot::new("space-hole");
    let source = root.path().join("system.raw");
    let destination = root.path().join(".staging-test.part");
    // 1 MiB 数据 + 4 MiB 洞 + 1 MiB 数据：payload 2 MiB，但最坏占用 6 MiB。
    let mut content = vec![0x5A_u8; 1024 * 1024];
    content.extend(std::iter::repeat_n(0_u8, 4 * 1024 * 1024));
    content.extend(std::iter::repeat_n(0xA5_u8, 1024 * 1024));
    std::fs::write(&source, &content).unwrap();
    let cancel = CancelToken::new();
    let plan = copy::plan_source(&source, &cancel, test_limits(), &mut |_, _, _| {}).unwrap();
    assert_eq!(plan.logical_bytes, 6 * 1024 * 1024);
    assert_eq!(plan.payload_bytes, 2 * 1024 * 1024);

    // 可用 3 MiB：按 payload 会放行，按最坏逻辑（6 MiB）必须拒绝。
    let payload_based = CopyLimits {
        reserve_bytes: 0,
        chunk_bytes: 256 * 1024,
        free_override: Some(3 * 1024 * 1024),
    };
    copy::ensure_space_for(&destination, plan.payload_bytes, payload_based)
        .expect("旧口径（按 payload）会放行——这正是要预防的");
    let error = copy::copy_planned(
        &source,
        &destination,
        &plan,
        &cancel,
        payload_based,
        &mut |_, _, _| {},
    )
    .expect_err("按最坏逻辑尺寸必须拒绝");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotFailed
    );
    assert!(error.message().contains("空间不足"), "{}", error.message());
    assert!(
        !destination.exists(),
        "拒绝时不能建立暂存文件，也不会有洞被零填充分配"
    );

    // 足够容纳最坏占用时放行，且仍按 payload 实际写入。
    let enough = CopyLimits {
        free_override: Some(6 * 1024 * 1024),
        ..payload_based
    };
    let staged = copy::copy_planned(
        &source,
        &destination,
        &plan,
        &cancel,
        enough,
        &mut |_, _, _| {},
    )
    .expect("按最坏口径空间充足时必须放行");
    assert_eq!(staged.report().stored_bytes, 2 * 1024 * 1024);
}

/// **真实卷查询回归**：首次创建时快照目录还不存在，必须从最近已存在的祖先读到
/// 真实可用空间（不得依赖平台对不存在路径的宽容）。
///
/// 这里用默认空间参数（`free_override: None`）在真实的 Windows 临时目录里查询，
/// 不是假实现。
#[test]
fn available_space_works_from_the_nearest_existing_ancestor() {
    let root = TempRoot::new("space-real");
    // 只建到 `data`：下面几层就是首次创建前的现场。
    let data = root.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let staging = data
        .join("machines")
        .join(SnapshotId::new_v4().canonical())
        .join(manifest::SNAPSHOTS_DIR)
        .join(SnapshotId::new_v4().canonical())
        .join(format!("{}probe.part", manifest::STAGING_PREFIX));
    assert!(!staging.parent().unwrap().exists(), "现场要求目录尚不存在");

    let free = copy::available_space(&staging, test_limits())
        .expect("必须能从最近已存在祖先查询真实可用空间");
    assert!(free > 0, "真实查询必须返回正数，当前 {free}");
    // 同一个卷上的真实目录应当给出一致量级（不比较精确值：测试期间主机可能在写盘）。
    let direct = copy::available_space(&data, test_limits()).expect("已存在目录直接查询");
    let diff = free.abs_diff(direct);
    assert!(
        diff < 1024 * 1024 * 1024,
        "祖先查询与直接查询相差过大：{free} vs {direct}"
    );
    // 不在这里断言“底层 API 对不存在路径失败”：Windows 上 `fs2` 会先用
    // `GetVolumePathNameW` 归约到卷根（容忍缺失子目录），Unix 的 `statvfs` 直接
    // 返回 ENOENT。两种平台行为不同，正是本模块显式解析祖先的原因；测试只验证
    // “首次创建的深度也能读到真实值”，不去断言不可靠的平台细节。
    // 也不构造 UNC/网络路径：本仓库的测试不触网。
}

/// 快照目录布局必须只从机器目录与标识推导；暂存名不可预测且带 `.staging-` 前缀。
#[test]
fn layout_paths_stay_inside_the_machine_directory() {
    let root = TempRoot::new("layout");
    let layout = SnapshotLayout::new(root.path().to_path_buf());
    let id = SnapshotId::new_v4();
    let dir = layout.snapshot_dir(id);
    assert!(dir.starts_with(root.path()));
    assert!(layout.manifest_path(id).starts_with(&dir));
    assert!(layout.attempts_dir(id).starts_with(&dir));
    assert!(layout.verifications_dir(id).starts_with(&dir));
    let first = layout.staging_path(id);
    let second = layout.staging_path(id);
    assert_ne!(first, second, "暂存名必须不可预测");
    assert!(
        first
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(manifest::STAGING_PREFIX)
    );
    assert!(manifest::safe_disk_name(Path::new("a..b")).is_err());
    assert_eq!(
        manifest::safe_disk_name(Path::new("system.raw")).unwrap(),
        "system.raw"
    );
}

/// 尚未安装的机器：readiness 明确阻断，create 不写任何东西。
#[test]
fn machine_without_install_is_blocked_without_writing() {
    let root = TempRoot::new("no-install");
    let manager = Manager::open(root.path().join("data")).unwrap();
    let backend = manager.backend_handle();
    let machine = backend.create_machine(spec("未安装机器")).unwrap();
    let store = SnapshotStore::new(
        backend.store.data_root().clone(),
        backend.service.clone(),
        Arc::new(SystemClock),
    );

    let readiness = store.readiness(machine.id()).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| blocker.code == taovm_application::SnapshotBlockerCode::NotInstalled),
        "{:?}",
        readiness.blockers
    );

    let error = store
        .create(
            &SnapshotCreateRequest::new(machine.id()),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("未安装必须拒绝");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    assert!(
        !machine_dir.join(manifest::SNAPSHOTS_DIR).exists(),
        "被阻断的请求不能创建快照目录"
    );
    assert!(!machine_dir.join("recovery").exists());
}

/// 正常路径：创建 → 列表 → 校验，且副本独立、只读、清单带来源事实。
#[test]
fn create_lists_and_verifies_an_independent_read_only_copy() {
    let fixture = Fixture::new("happy");
    let observer = RecordingObserver::default();

    let entry = fixture
        .store
        .create(
            &SnapshotCreateRequest::with_label(fixture.machine.id(), "  基线  "),
            &CancelToken::new(),
            &observer,
        )
        .expect("创建必须成功");

    assert_eq!(entry.state, SnapshotState::Complete);
    assert_eq!(entry.label, "基线");
    assert!(entry.is_usable());
    assert_eq!(entry.disk_bytes, fixture.disk_bytes.len() as u64);
    assert!(entry.stored_bytes < entry.disk_bytes, "稀疏洞必须被保留");
    let checksum = entry.checksum_sha256.clone().expect("必须记录摘要");
    assert_eq!(checksum.len(), 64);
    // 摘要必须覆盖整份内容（洞按全零计入），可直接与源盘内容比较。
    assert_eq!(
        checksum,
        taovm_restore::fsx::sha256_file(&fixture.disk_path, None)
            .unwrap()
            .sha256
    );
    assert!(observer.saw(SnapshotPhase::Planning));
    assert!(observer.saw(SnapshotPhase::Copying));
    assert!(observer.saw(SnapshotPhase::Verifying));
    assert!(observer.saw(SnapshotPhase::Publishing));

    // 副本是独立文件：长度一致、内容一致、只读。
    let layout = fixture.layout();
    let copy_path = layout.disk_path(entry.id, entry.disk_name.as_deref().unwrap());
    let copy_bytes = std::fs::read(&copy_path).unwrap();
    assert_eq!(copy_bytes, fixture.disk_bytes);
    assert!(
        std::fs::metadata(&copy_path)
            .unwrap()
            .permissions()
            .readonly(),
        "发布的快照副本必须只读"
    );
    // 发布后没有留下暂存文件。
    let dir = layout.snapshot_dir(entry.id);
    assert!(staging_files(&dir).is_empty(), "正常发布后不应残留暂存文件");
    // 改源盘不影响副本（独立复制而不是硬链接）。
    std::fs::write(&fixture.disk_path, vec![0_u8; fixture.disk_bytes.len()]).unwrap();
    assert_eq!(std::fs::read(&copy_path).unwrap(), fixture.disk_bytes);

    // 清单里必须有来源与排除项事实。
    let manifest = super::read_manifest(&layout.manifest_path(entry.id)).unwrap();
    assert_eq!(manifest.schema, taovm_application::SNAPSHOT_SCHEMA_VERSION);
    assert_eq!(manifest.source.system_disk_bytes, entry.disk_bytes);
    assert!(manifest.source.system_disk_relative.ends_with("system.raw"));
    assert_eq!(manifest.source.install_stage, "ready");
    assert!(manifest.firmware_vars.is_some(), "固件变量必须进入快照");
    assert!(
        manifest
            .excluded
            .contains(&"guest_pairing_identity".to_owned())
    );
    assert!(
        manifest
            .excluded
            .contains(&"user_shared_folders".to_owned())
    );

    // 列表：一个完整条目，没有 issue。
    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert_eq!(library.entries.len(), 1);
    assert!(library.issues.is_empty(), "{:?}", library.issues);
    assert_eq!(library.complete_count(), 1);

    // 校验：与清单摘要一致；结果追加在新文件里。
    let report = fixture
        .store
        .verify(
            fixture.machine.id(),
            entry.id,
            &CancelToken::new(),
            &observer,
        )
        .expect("校验必须成功");
    assert!(report.ok, "{:?}", report.issues);
    assert!(report.issues.is_empty());
    assert_eq!(report.checked_bytes, entry.disk_bytes);
    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert_eq!(library.entries[0].verify_ok, Some(true));
    assert!(library.entries[0].verified_at.is_some());
}

/// 副本被改写后，校验必须报告不一致，并且不删除任何东西。
#[allow(clippy::permissions_set_readonly_false)]
#[test]
fn verify_reports_tampering_without_deleting_the_snapshot() {
    let fixture = Fixture::new("tamper");
    let entry = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("创建必须成功");
    let layout = fixture.layout();
    let copy_path = layout.disk_path(entry.id, entry.disk_name.as_deref().unwrap());
    // 模拟外部改写：清掉只读位再写一个字节。
    let mut permissions = std::fs::metadata(&copy_path).unwrap().permissions();
    permissions.set_readonly(false);
    std::fs::set_permissions(&copy_path, permissions).unwrap();
    let mut bytes = std::fs::read(&copy_path).unwrap();
    bytes[0] ^= 0xFF;
    std::fs::write(&copy_path, &bytes).unwrap();

    let report = fixture
        .store
        .verify(
            fixture.machine.id(),
            entry.id,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("校验本身能完成");
    assert!(!report.ok);
    assert!(report.issues.iter().any(|issue| issue.contains("摘要")));
    assert!(copy_path.exists(), "校验失败不得删除快照");

    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert_eq!(library.entries.len(), 1);
    assert_eq!(library.entries[0].verify_ok, Some(false));
}

/// 另一进程持有机器锁时，readiness 与 create 都必须阻断。
#[test]
fn machine_lock_owned_elsewhere_blocks_creation() {
    let fixture = Fixture::new("machine-lock");
    // 用第二个锁适配器模拟“另一个进程/操作持有机器锁”。
    let guard =
        taovm_infrastructure::FileOperationLock::new(fixture.backend.store.data_root().clone())
            .try_acquire(fixture.machine.id())
            .expect("锁适配器可用")
            .expect("第一次取锁必须成功");

    let readiness = fixture.store.readiness(fixture.machine.id()).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| blocker.code == taovm_application::SnapshotBlockerCode::MachineBusy),
        "{:?}",
        readiness.blockers
    );

    let error = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect_err("锁被占用必须拒绝");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(!fixture.snapshots_root().exists());
    drop(guard);
    fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("锁释放后必须能创建");
}

/// 安装/运行会话持有 recovery 锁时不得复制系统盘。
#[test]
fn recovery_lock_owned_elsewhere_blocks_creation() {
    let fixture = Fixture::new("recovery-lock");
    let held = taovm_restore::store::RecoveryRunLock::acquire(&fixture.machine_dir)
        .expect("recovery 锁可取得");

    let error = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect_err("recovery 锁被占用必须拒绝");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(!fixture.snapshots_root().exists());
    drop(held);
    fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("锁释放后必须能创建");
}

/// 运行许可仍能证明 QEMU 存活时必须阻断；许可已可靠退出时放行。
#[test]
fn live_run_permit_blocks_and_exited_permit_allows() {
    let live = Fixture::with_limits("run-live", test_limits(), |pid| {
        ProcessProbe::Running(ProcessIdentity {
            pid,
            start_time: Some(100),
            image_path: None,
        })
    });
    write_run_permit(
        &live.machine_dir,
        live.machine.id(),
        false,
        Some(4242),
        Some(100),
    );
    let readiness = live.store.readiness(live.machine.id()).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| blocker.code
                == taovm_application::SnapshotBlockerCode::RunSessionUnconfirmed),
        "{:?}",
        readiness.blockers
    );
    let error = live
        .create(
            SnapshotCreateRequest::new(live.machine.id()),
            &CancelToken::new(),
        )
        .expect_err("有活进程必须拒绝");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );

    // 同一份许可 + “进程已不在”的事实 → 可靠退出，允许创建。
    let exited = Fixture::new("run-exited");
    write_run_permit(
        &exited.machine_dir,
        exited.machine.id(),
        false,
        Some(4242),
        Some(100),
    );
    let readiness = exited.store.readiness(exited.machine.id()).unwrap();
    assert!(readiness.ready, "{:?}", readiness.blockers);
    exited
        .create(
            SnapshotCreateRequest::new(exited.machine.id()),
            &CancelToken::new(),
        )
        .expect("可靠退出的许可必须放行");
}

/// 已写入但没有 ACK 的启动许可（`launching`、无 pid）必须阻断。
#[test]
fn unacknowledged_launch_permit_blocks_creation() {
    let fixture = Fixture::new("run-launching");
    write_run_permit(&fixture.machine_dir, fixture.machine.id(), true, None, None);
    let readiness = fixture.store.readiness(fixture.machine.id()).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| blocker.code
                == taovm_application::SnapshotBlockerCode::RunSessionUnconfirmed),
        "{:?}",
        readiness.blockers
    );
}

/// 取消后留下可重试的未完成快照；重试用**新**暂存文件完成，旧暂存保持不动。
#[test]
fn cancelled_snapshot_is_retriable_with_a_fresh_staging_file() {
    let fixture = Fixture::new("retry");
    let (id, label) = fixture.cancelled_snapshot();
    let layout = fixture.layout();
    let dir = layout.snapshot_dir(id);
    let first_staging = staging_files(&dir);
    assert_eq!(first_staging.len(), 1, "第一次尝试应留下一个暂存文件");
    let first_bytes = std::fs::read(&first_staging[0]).unwrap();

    let library = fixture.store.library(fixture.machine.id()).unwrap();
    let incomplete = &library.entries[0];
    assert_eq!(incomplete.state, SnapshotState::Cancelled);
    assert!(incomplete.can_retry());
    assert!(incomplete.issue.is_some(), "未完成必须有原因");
    assert!(!incomplete.is_usable());

    let entry = fixture
        .create(
            SnapshotCreateRequest::retry(fixture.machine.id(), id, label),
            &CancelToken::new(),
        )
        .expect("重试必须成功");
    assert_eq!(entry.id, id, "重试复用同一个快照目录");
    assert_eq!(entry.state, SnapshotState::Complete);
    assert_eq!(entry.attempt, 2);
    // 旧暂存文件仍在且内容不变（按设计不删除），新的暂存已经被发布。
    let remaining = staging_files(&dir);
    assert_eq!(remaining.len(), 1, "只剩第一次尝试的暂存文件");
    assert_eq!(remaining[0], first_staging[0]);
    assert_eq!(std::fs::read(&remaining[0]).unwrap(), first_bytes);

    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert_eq!(library.entries.len(), 1, "重试不产生重复条目");
    assert!(library.entries[0].is_usable());

    // 已发布的快照不允许再被“重试”覆盖。
    let error = fixture
        .create(
            SnapshotCreateRequest::retry(fixture.machine.id(), entry.id, "覆盖"),
            &CancelToken::new(),
        )
        .expect_err("已发布快照不得覆盖");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
}

/// 损坏目录、陌生目录名与散落文件必须各自报告，且不被删除或当成快照。
#[test]
fn damaged_directories_are_reported_and_preserved() {
    let fixture = Fixture::new("damaged");
    let good = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("创建一个完整快照");
    let root = fixture.snapshots_root();
    // 陌生目录名。
    std::fs::create_dir_all(root.join("not-a-snapshot")).unwrap();
    // 合法标识但清单损坏。
    let broken = SnapshotId::new_v4();
    std::fs::create_dir_all(root.join(broken.canonical())).unwrap();
    std::fs::write(
        root.join(broken.canonical()).join(manifest::MANIFEST_FILE),
        b"{",
    )
    .unwrap();
    // 散落文件。
    std::fs::write(root.join("stray.txt"), b"x").unwrap();

    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert_eq!(library.entries.len(), 1);
    assert_eq!(library.entries[0].id, good.id);
    assert_eq!(library.issues.len(), 3, "{:?}", library.issues);
    assert!(root.join("not-a-snapshot").is_dir());
    assert!(root.join(broken.canonical()).is_dir());
    assert!(root.join("stray.txt").is_file());
}

/// 只有进度记录、没有清单的目录（模拟崩溃）必须显示为未完成而不是完整。
#[test]
fn crash_between_copy_and_publish_shows_incomplete() {
    let fixture = Fixture::new("crash");
    let id = SnapshotId::new_v4();
    let layout = fixture.layout();
    std::fs::create_dir_all(layout.attempts_dir(id)).unwrap();
    let mut attempt = SnapshotAttempt {
        schema: taovm_application::SNAPSHOT_SCHEMA_VERSION,
        snapshot_id: id,
        machine_id: fixture.machine.id(),
        state: SnapshotState::Creating,
        attempt: 1,
        seq: 0,
        phase: SnapshotPhase::Copying,
        label: "崩溃现场".to_owned(),
        disk_name: "system.raw".to_owned(),
        started_at: Timestamp::from_millis(10),
        updated_at: Timestamp::from_millis(11),
        disk_bytes: Some(fixture.disk_bytes.len() as u64),
        payload_bytes: Some(fixture.disk_bytes.len() as u64),
        reason: None,
    };
    append_attempt(&layout, &mut attempt).unwrap();
    // 断电现场：一个写了一半的暂存文件。
    let partial = layout.staging_path(id);
    std::fs::write(&partial, &fixture.disk_bytes[..1024]).unwrap();

    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert_eq!(library.entries.len(), 1);
    let entry = &library.entries[0];
    assert_eq!(entry.state, SnapshotState::Creating);
    assert!(!entry.is_usable());
    assert!(entry.can_retry());
    assert!(entry.issue.is_some());

    // 重试：新暂存文件完成；旧断电现场原样保留。
    let entry = fixture
        .create(
            SnapshotCreateRequest::retry(fixture.machine.id(), id, "崩溃现场"),
            &CancelToken::new(),
        )
        .expect("重试崩溃现场必须成功");
    assert_eq!(entry.state, SnapshotState::Complete);
    assert_eq!(entry.attempt, 2);
    assert!(partial.exists(), "旧暂存现场必须保留");
    assert_eq!(std::fs::read(&partial).unwrap().len(), 1024);
}

/// 清单里的文件名被改成路径片段时，列表必须拒绝而不是拼出一个越界路径。
#[test]
fn manifest_with_a_path_like_disk_name_is_rejected() {
    let fixture = Fixture::new("manifest-name");
    let entry = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("创建必须成功");
    let layout = fixture.layout();
    let path = layout.manifest_path(entry.id);
    let mut manifest = super::read_manifest(&path).unwrap();
    manifest.disk.name = "../escaped.raw".to_owned();
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();

    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert!(library.entries.is_empty(), "不可信的清单不能变成条目");
    assert_eq!(library.issues.len(), 1);
    assert!(
        library.issues[0].message.contains("文件名不可用"),
        "{}",
        library.issues[0].message
    );
}

/// 空间门槛必须在建快照目录之前得出结论：被阻断时不能留下任何目录或记录。
#[test]
fn insufficient_space_blocks_creation_without_writing() {
    let fixture = Fixture::with_limits(
        "space-create",
        CopyLimits {
            // 余量 1 TiB、可用 1 MiB：无论源盘多小都不可能满足。
            reserve_bytes: 1024 * 1024 * 1024 * 1024,
            chunk_bytes: 256 * 1024,
            free_override: Some(1024 * 1024),
        },
        |_| ProcessProbe::NotRunning,
    );
    let error = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect_err("空间不足必须在写入前阻断");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotFailed
    );
    assert!(error.message().contains("空间不足"), "{}", error.message());
    assert!(
        !fixture.snapshots_root().exists(),
        "空间门禁失败不能留下快照目录或进度文件"
    );
}

/// **B1 回归（本轮重点）**：目录里已有一个指向无关文件的硬链接占着“看起来像暂存文件”
/// 的名字，再加上一份伪造的进度记录，重试必须完全不碰它：
/// 用不可预测的新名字写自己的暂存文件，旧文件内容与属性保持原样。
#[test]
fn retry_never_writes_an_unrelated_hardlinked_file() {
    let fixture = Fixture::new("forged-progress");
    let (id, label) = fixture.cancelled_snapshot();
    let layout = fixture.layout();
    let dir = layout.snapshot_dir(id);

    // 1) 在本测试自己的根里造一个“用户的无关文件”。
    let unrelated = fixture.root.path().join("unrelated-user-file.bin");
    let unrelated_bytes = vec![0x42_u8; 256 * 1024];
    std::fs::write(&unrelated, &unrelated_bytes).unwrap();
    // 2) 在快照目录里放一个指向它的硬链接，名字伪装成暂存文件。
    let planted = dir.join(format!("{}planted.part", manifest::STAGING_PREFIX));
    std::fs::hard_link(&unrelated, &planted).expect("同卷硬链接可用");
    // 3) 再伪造一份“上一次尝试”的进度记录，把它写得像正在进行中的复制。
    let mut forged = SnapshotAttempt {
        schema: taovm_application::SNAPSHOT_SCHEMA_VERSION,
        snapshot_id: id,
        machine_id: fixture.machine.id(),
        state: SnapshotState::Failed,
        attempt: 9,
        seq: 9,
        phase: SnapshotPhase::Copying,
        label: label.clone(),
        disk_name: "system.raw".to_owned(),
        started_at: Timestamp::from_millis(1),
        updated_at: Timestamp::from_millis(2),
        disk_bytes: Some(unrelated_bytes.len() as u64),
        payload_bytes: Some(unrelated_bytes.len() as u64),
        reason: Some("伪造的现场".to_owned()),
    };
    append_attempt(&layout, &mut forged).unwrap();

    let entry = fixture
        .create(
            SnapshotCreateRequest::retry(fixture.machine.id(), id, label),
            &CancelToken::new(),
        )
        .expect("重试必须成功");

    // 无关文件：内容与属性都没被改动，硬链接也还在。
    assert_eq!(
        std::fs::read(&unrelated).unwrap(),
        unrelated_bytes,
        "无关文件内容被改动"
    );
    assert!(
        !std::fs::metadata(&unrelated)
            .unwrap()
            .permissions()
            .readonly(),
        "无关文件属性被改动"
    );
    assert!(planted.exists(), "硬链接条目必须被保留");
    // 快照完成且没有指向伪装的暂存名。
    assert_eq!(entry.state, SnapshotState::Complete);
    assert_eq!(
        entry.disk_name.as_deref(),
        Some("system.raw"),
        "清单不能指向伪装的暂存文件"
    );
    assert_eq!(entry.attempt, 10, "尝试序号只用于编号，不用于选择路径");
    let manifest = super::read_manifest(&layout.manifest_path(id)).unwrap();
    assert_eq!(manifest.disk.name, "system.raw");
}

/// **伪造进度回归**：进度记录里的磁盘名如果带路径片段，那条记录必须被整条忽略：
/// 重试不采纳它、不把清单指向它、也不会去碰那个路径。
#[test]
fn forged_progress_with_a_path_like_name_is_ignored() {
    let fixture = Fixture::new("forged-name");
    let (id, label) = fixture.cancelled_snapshot();
    let layout = fixture.layout();
    let dir = layout.snapshot_dir(id);
    // 本测试自己的“受害文件”，在快照目录之外。
    let victim = fixture.root.path().join("victim.bin");
    std::fs::write(&victim, b"victim").unwrap();

    // 伪造一条比所有合法记录都“新”的进度记录（磁盘名是路径片段）。
    let mut forged = SnapshotAttempt {
        schema: taovm_application::SNAPSHOT_SCHEMA_VERSION,
        snapshot_id: id,
        machine_id: fixture.machine.id(),
        state: SnapshotState::Failed,
        attempt: 50,
        seq: 0,
        phase: SnapshotPhase::Copying,
        label: label.clone(),
        disk_name: "../../victim.bin".to_owned(),
        started_at: Timestamp::from_millis(1),
        updated_at: Timestamp::from_millis(2),
        disk_bytes: None,
        payload_bytes: None,
        reason: None,
    };
    append_attempt(&layout, &mut forged).unwrap();

    // 合法记录仍在，因此重试必须成功；但输出名只能是 system.raw。
    let entry = fixture
        .create(
            SnapshotCreateRequest::retry(fixture.machine.id(), id, label),
            &CancelToken::new(),
        )
        .expect("合法记录仍可用，重试应成功");
    assert_eq!(entry.state, SnapshotState::Complete);
    assert_eq!(entry.disk_name.as_deref(), Some("system.raw"));
    assert_eq!(entry.attempt, 2, "伪造记录里的尝试序号不参与编号");
    let manifest = super::read_manifest(&layout.manifest_path(id)).unwrap();
    assert_eq!(manifest.disk.name, "system.raw");
    // 受害文件与目录都没被碰过；伪造记录本身也保留（只忽略，不删除）。
    assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
    assert!(!dir.join("victim.bin").exists());
    assert!(dir.join("attempts").is_dir());
}
/// **断电恢复回归（改名后、清单前）**：重试只读核验并沿用已有正式副本，不重写。
#[test]
fn power_loss_after_publish_rename_adopts_the_verified_copy() {
    let fixture = Fixture::new("adopt");
    let entry = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("先做一份完好的快照");
    let layout = fixture.layout();
    let final_disk = layout.disk_path(entry.id, "system.raw");
    let modified_before = std::fs::metadata(&final_disk).unwrap().modified().unwrap();
    // 模拟“改名成功、清单未写”：删清单，追加一条可重试的进度记录。
    std::fs::remove_file(layout.manifest_path(entry.id)).unwrap();
    let mut attempt = super::latest_attempt(&layout, entry.id, fixture.machine.id())
        .unwrap()
        .unwrap();
    attempt.state = SnapshotState::Failed;
    attempt.reason = Some("模拟断电".to_owned());
    // 追加序号必须在旧记录之后，否则 (attempt, seq) 并列时无法确定谁是“最新”。
    attempt.seq = attempt.seq.saturating_add(1);
    append_attempt(&layout, &mut attempt).unwrap();

    let recovered = fixture
        .create(
            SnapshotCreateRequest::retry(fixture.machine.id(), entry.id, entry.label.clone()),
            &CancelToken::new(),
        )
        .expect("断电现场必须能通过重试恢复");
    assert_eq!(recovered.state, SnapshotState::Complete);
    assert_eq!(recovered.attempt, attempt.attempt + 1);
    assert_eq!(recovered.checksum_sha256, entry.checksum_sha256);
    // 沿用了已有副本：文件没有被重写（修改时间不变），也没有被改成别的属性。
    assert_eq!(
        std::fs::metadata(&final_disk).unwrap().modified().unwrap(),
        modified_before,
        "恢复分支应该沿用已校验的副本，而不是重写"
    );
    assert_eq!(std::fs::read(&final_disk).unwrap(), fixture.disk_bytes);
}

/// **断电恢复反向**：正式名是指向无关文件的硬链接时，重试必须阻断并保留现场。
#[allow(clippy::permissions_set_readonly_false)]
#[test]
fn power_loss_with_a_hardlinked_final_file_is_refused() {
    let fixture = Fixture::new("adopt-hardlink");
    let entry = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("先做一份完好的快照");
    let layout = fixture.layout();
    let final_disk = layout.disk_path(entry.id, "system.raw");
    std::fs::remove_file(layout.manifest_path(entry.id)).unwrap();
    let mut permissions = std::fs::metadata(&final_disk).unwrap().permissions();
    permissions.set_readonly(false);
    std::fs::set_permissions(&final_disk, permissions).unwrap();
    std::fs::remove_file(&final_disk).unwrap();
    // 换成一个指向“无关用户文件”的硬链接（内容故意与源盘不同，因此不会被当成副本）。
    let unrelated = fixture.root.path().join("unrelated.bin");
    std::fs::write(&unrelated, vec![0xEF_u8; 4096]).unwrap();
    std::fs::hard_link(&unrelated, &final_disk).unwrap();
    let mut attempt = super::latest_attempt(&layout, entry.id, fixture.machine.id())
        .unwrap()
        .unwrap();
    attempt.state = SnapshotState::Failed;
    attempt.seq = attempt.seq.saturating_add(1);
    append_attempt(&layout, &mut attempt).unwrap();

    let error = fixture
        .create(
            SnapshotCreateRequest::retry(fixture.machine.id(), entry.id, entry.label.clone()),
            &CancelToken::new(),
        )
        .expect_err("不能把硬链接接受为快照副本");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    // 无关文件内容与属性都没被动过。
    assert_eq!(std::fs::read(&unrelated).unwrap(), vec![0xEF_u8; 4096]);
    assert!(
        !std::fs::metadata(&unrelated)
            .unwrap()
            .permissions()
            .readonly()
    );
    assert!(!layout.manifest_path(entry.id).exists(), "不能发布清单");
}

/// **B4 回归**：落盘失败原因不能包含宿主绝对路径。
#[allow(clippy::permissions_set_readonly_false)]
#[test]
fn persisted_failure_reason_never_contains_host_paths() {
    let fixture = Fixture::new("paths");
    let entry = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("先做一份完好的快照");
    let layout = fixture.layout();
    let final_disk = layout.disk_path(entry.id, "system.raw");
    std::fs::remove_file(layout.manifest_path(entry.id)).unwrap();
    let mut permissions = std::fs::metadata(&final_disk).unwrap().permissions();
    permissions.set_readonly(false);
    std::fs::set_permissions(&final_disk, permissions).unwrap();
    std::fs::remove_file(&final_disk).unwrap();
    let unrelated = fixture.root.path().join("bad.bin");
    std::fs::write(&unrelated, vec![0x01_u8; 32]).unwrap();
    std::fs::hard_link(&unrelated, &final_disk).unwrap();
    let mut attempt = super::latest_attempt(&layout, entry.id, fixture.machine.id())
        .unwrap()
        .unwrap();
    attempt.state = SnapshotState::Failed;
    attempt.seq = attempt.seq.saturating_add(1);
    append_attempt(&layout, &mut attempt).unwrap();

    let _ = fixture.create(
        SnapshotCreateRequest::retry(fixture.machine.id(), entry.id, entry.label.clone()),
        &CancelToken::new(),
    );

    // 至少有一条失败记录，且所有进度记录都不含宿主路径。
    let mut saw_reason = false;
    for entry in std::fs::read_dir(layout.attempts_dir(entry.id))
        .unwrap()
        .flatten()
    {
        let text = std::fs::read_to_string(entry.path()).unwrap();
        let root = fixture.root.path().to_string_lossy().to_string();
        assert!(!text.contains(&root), "进度记录不得包含宿主路径：{text}");
        if let Ok(record) = taovm_restore::fsx::read_json::<SnapshotAttempt>(
            &entry.path(),
            manifest::MAX_DOCUMENT_BYTES,
        ) && let Some(reason) = record.reason
        {
            saw_reason = true;
            assert!(!reason.contains(":\\"), "原因不得包含盘符路径：{reason}");
            assert!(!reason.contains("\\\\"), "原因不得包含 UNC 路径：{reason}");
        }
    }
    assert!(saw_reason, "失败后必须写回原因");
}

/// 写入一份合成的运行许可（`run-session.json`）。
///
/// 用真实类型序列化而不是手拼 JSON：手拼很容易写出“看起来对、实际解析失败”的
/// 字符串，测试到的就变成了解析错误而不是门禁。
fn write_run_permit(
    machine_dir: &Path,
    machine: MachineId,
    launching: bool,
    pid: Option<u32>,
    start_time: Option<u64>,
) {
    let record = taovm_install::RunSessionRecord {
        schema_version: taovm_install::RUN_SESSION_SCHEMA,
        machine_id: machine.as_uuid(),
        generation: 1,
        phase: if launching {
            taovm_install::RunSessionPhase::Launching
        } else {
            taovm_install::RunSessionPhase::Running
        },
        permit_id: SnapshotId::new_v4().as_uuid(),
        pid,
        process_start_time: start_time,
        qemu_args_sha256: String::new(),
        runtime_manifest_sha256: String::new(),
        engine_sha256: String::new(),
        console_device: None,
        // 快照用例的合成许可不开启任何转发；但记录“启动前端口检查通过”，
        // 否则 P11d 的状态不变量会把这份许可当成手改过的证据。
        port_forwards: Vec::new(),
        port_check_passed: true,
        started_at: RestoreTimestamp::from_unix_ms(1),
        updated_at: RestoreTimestamp::from_unix_ms(2),
        exit_reason: None,
        exit_code: None,
        exit_success: None,
        note: None,
    };
    std::fs::write(
        machine_dir.join("recovery").join("run-session.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
}

/// 直接写一条可读的“未完成”进度记录，不复制任何内容：用来把快照数量推到上限。
///
/// 为什么用“未完成条目”而不是复制 N 份真实副本：未完成条目同样占用磁盘与目录，
/// 数量上限必须把它算进去；而复制 N 次只会让用例变慢，不会多覆盖一条规则。
fn seed_incomplete(fixture: &Fixture, id: SnapshotId, label: &str) {
    let layout = fixture.layout();
    std::fs::create_dir_all(layout.attempts_dir(id)).unwrap();
    let mut attempt = SnapshotAttempt {
        schema: taovm_application::SNAPSHOT_SCHEMA_VERSION,
        snapshot_id: id,
        machine_id: fixture.machine.id(),
        state: SnapshotState::Cancelled,
        attempt: 1,
        seq: 0,
        phase: SnapshotPhase::Copying,
        label: label.to_owned(),
        disk_name: "system.raw".to_owned(),
        started_at: Timestamp::from_millis(1),
        updated_at: Timestamp::from_millis(2),
        reason: Some("合成未完成条目".to_owned()),
        disk_bytes: Some(1),
        payload_bytes: Some(1),
    };
    append_attempt(&layout, &mut attempt).unwrap();
}

/// 快照目录数量（只数子目录，散落文件由列表报 issue）。
fn count_snapshot_dirs(root: &Path) -> usize {
    std::fs::read_dir(root)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
                .count()
        })
        .unwrap_or(0)
}

/// 数量上限：到上限时必须在建立任何目录之前拒绝，并说明本阶段没有删除入口。
#[test]
fn snapshot_count_cap_blocks_before_creating_a_directory() {
    let fixture = Fixture::new("count-cap");
    for _ in 0..taovm_application::MAX_SNAPSHOTS_PER_MACHINE {
        seed_incomplete(&fixture, SnapshotId::new_v4(), "合成条目");
    }
    let layout = fixture.layout();
    let before = count_snapshot_dirs(&layout.root());
    assert_eq!(before, taovm_application::MAX_SNAPSHOTS_PER_MACHINE);

    let error = fixture
        .store
        .create(
            &SnapshotCreateRequest::with_label(fixture.machine.id(), "再拍一个"),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("达到数量上限必须拒绝");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(
        error
            .message()
            .contains(&taovm_application::MAX_SNAPSHOTS_PER_MACHINE.to_string()),
        "{}",
        error.message()
    );
    assert!(
        error.hint().is_some_and(|hint| hint.contains("不提供删除")),
        "{:?}",
        error.hint()
    );
    assert_eq!(
        count_snapshot_dirs(&layout.root()),
        before,
        "拒绝时不得新建快照目录"
    );
}

/// 损坏清单的列表问题与校验错误都不得带宿主绝对路径。
///
/// 这些文本会原样进入 CLI/MCP 输出与界面：底层读取器的错误里带 `path.display()`，
/// 所以这里断言它被换成占位符，而不是靠“实现看起来没问题”。
#[test]
fn unreadable_manifest_messages_carry_no_host_paths() {
    let fixture = Fixture::new("redact");
    let layout = fixture.layout();
    let id = SnapshotId::new_v4();
    std::fs::create_dir_all(layout.snapshot_dir(id)).unwrap();
    std::fs::write(layout.manifest_path(id), b"{not json").unwrap();

    let library = fixture.store.library(fixture.machine.id()).unwrap();
    let issue = library
        .issues
        .iter()
        .find(|issue| issue.name == id.canonical())
        .expect("损坏目录必须作为 issue 报告");
    let root = fixture.root.path().to_string_lossy().to_string();
    assert!(!issue.message.contains(&root), "{}", issue.message);
    assert!(
        issue.message.contains("快照清单"),
        "路径必须换成占位符：{}",
        issue.message
    );

    let error = fixture
        .store
        .verify(
            fixture.machine.id(),
            id,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("损坏清单无法校验");
    assert!(!error.message().contains(&root), "{}", error.message());
    assert!(
        error.hint().is_none_or(|hint| !hint.contains(&root)),
        "{:?}",
        error.hint()
    );
}

/// 观察者转发链上的同步闸门：复制第一次写出内容后通知测试并暂停工作线程。
///
/// 为什么需要闸门：策略停止必须命中**正在写盘的真实复制**，但 `Copying` 与
/// `written_bytes > 0` 是会被后续阶段覆盖的瞬时进度。靠大文件或轮询窗口等待它
/// 会与工作线程赛跑——CI 上规划稍慢就超时，复制稍快或测试线程被调度走又会直接
/// 错过整个复制阶段。这里把首块写出变成显式握手：先转发进度让登记表看到
/// `Copying/written_bytes > 0`，再阻塞等待测试放行，取消因此一定发生在块边界。
struct CopyPauseGate {
    /// 首次写出内容时通知测试的一次性入口。
    reached: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    /// 测试放行复制的信号；一次性消费，重试不再经过这个闸门。
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl CopyPauseGate {
    /// 只在第一次满足“复制中且已写字节”的进度上阻塞。
    ///
    /// 等待带超时，避免测试在放行前 panic 时把工作线程永久挂住；后续块与重试
    /// 因为入口已被取走而直接通过，不会改变正常复制路径的进度语义。
    fn pause_after_first_written_block(&self, progress: SnapshotProgress) {
        if progress.phase != SnapshotPhase::Copying || progress.written_bytes == 0 {
            return;
        }
        let reached = self
            .reached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(reached) = reached else {
            return;
        };
        let _ = reached.send(());
        let release = self
            .release
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(release) = release {
            let _ = release.recv_timeout(std::time::Duration::from_secs(5));
        }
    }
}

/// 先转发进度再暂停的观察者包装；登记表在工作线程被挡住前已经拿到真实进度。
struct GatedProgressObserver<'a> {
    inner: &'a dyn SnapshotObserver,
    gate: Arc<CopyPauseGate>,
}

impl SnapshotObserver for GatedProgressObserver<'_> {
    /// 必须先调用内层观察者：测试读到的 `Copying/written_bytes > 0` 就是这一帧。
    fn observe(&self, progress: SnapshotProgress) {
        self.inner.observe(progress);
        self.gate.pause_after_first_written_block(progress);
    }
}

/// 在真实 `SnapshotStore` 外套一层同步观察者；复制、取消与落盘仍走真实适配器。
struct GatedWorkspace {
    inner: Arc<SnapshotStore>,
    gate: Arc<CopyPauseGate>,
}

impl SnapshotWorkspace for GatedWorkspace {
    /// 只读检查直接委托，测试不为门禁增加任何捷径。
    fn readiness(&self, machine_id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
        self.inner.readiness(machine_id)
    }

    /// 列表直接委托，保持磁盘事实的唯一来源。
    fn library(&self, machine_id: MachineId) -> Result<SnapshotLibrary, ServiceError> {
        self.inner.library(machine_id)
    }

    /// 创建时只包装进度观察者；真实复制与取消检查都在内层原样执行。
    fn create(
        &self,
        request: &SnapshotCreateRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<taovm_application::SnapshotEntry, ServiceError> {
        let gated = GatedProgressObserver {
            inner: observer,
            gate: self.gate.clone(),
        };
        self.inner.create(request, cancel, &gated)
    }

    /// 校验直接委托，测试不改变校验行为。
    fn verify(
        &self,
        machine_id: MachineId,
        id: SnapshotId,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotVerifyReport, ServiceError> {
        self.inner.verify(machine_id, id, cancel, observer)
    }
}

/// 策略停止（接管/禁用/撤销都走 `snapshot_stop_control_runs`）必须能在**真实复制中**
/// 到达：后台复制在下一个块检查点停下，写出“已取消”的进度记录，留下可重试的未完成
/// 条目；随后一次原样重试能把它做成完整快照。
///
/// 为什么用 512 KiB 合成盘 + 闸门而不是 64 MiB 盘 + 轮询：两个 256 KiB 块已经足够
/// 制造“首块已写、下一块尚未开始”的中间态，闸门保证测试一定在这个状态观察并取消，
/// 不依赖机器快慢、磁盘吞吐或线程调度；取消后只写出一块，重试再完整复制整份源盘。
#[test]
fn policy_stop_halts_a_running_copy_and_the_retry_completes_it() {
    use taovm_application::{SnapshotOrigin, SnapshotRunState};

    let disk = vec![0xC3_u8; 512 * 1024];
    let fixture = Fixture::with_disk(
        "policy-stop",
        test_limits(),
        |_| ProcessProbe::NotRunning,
        disk,
    );
    let machine_id = fixture.machine.id();
    let backend = fixture.backend.clone();
    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let gate = Arc::new(CopyPauseGate {
        reached: std::sync::Mutex::new(Some(reached_tx)),
        release: std::sync::Mutex::new(Some(release_rx)),
    });
    // 直接经登记表 `start` 启动真实后台线程，并让 SnapshotService 包住夹具的
    // SnapshotStore：`snapshot_start_task` 只多一层协调锁静默检查，登记、线程、
    // 取消令牌与 `stop_control` 仍是同一套生产代码；包装观察者才能把取消固定在
    // “首块已写”的同步点，而不是靠时间窗口猜复制有没有开始。
    let service = Arc::new(taovm_application::SnapshotService::new(
        Arc::new(GatedWorkspace {
            inner: fixture.store.clone(),
            gate,
        }),
        Arc::new(SystemClock),
    ));
    let accepted = backend
        .snapshot_runs
        .start(
            service,
            SnapshotCreateRequest::with_label(machine_id, "中途停止"),
            Some("client-a".to_owned()),
        )
        .expect("受理必须成功");
    assert_eq!(accepted.origin, SnapshotOrigin::Control);

    // 同步等待首块写出的进度回调：此时工作线程停在下一次取消检查之前。
    reached_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("复制应在写出第一块后到达同步点");
    let running = backend
        .snapshot_observation(machine_id)
        .unwrap()
        .running
        .expect("同步点必须仍有一条运行中的任务");
    assert_eq!(running.task_id, accepted.task_id);
    assert_eq!(running.phase, SnapshotPhase::Copying);
    assert_eq!(
        running.written_bytes,
        test_limits().chunk_bytes as u64,
        "同步点应已写出第一块内容"
    );

    // 接管/禁用/撤销在控制面都会调用这一个入口。
    assert_eq!(
        backend.snapshot_stop_control_runs(None),
        1,
        "必须命中那条运行"
    );
    assert!(
        backend
            .snapshot_observation(machine_id)
            .unwrap()
            .running
            .expect("放行前运行仍在登记表中")
            .cancel_requested,
        "策略停止必须置位这条运行的取消令牌"
    );
    release_tx.send(()).expect("放行复制工作线程");

    // 等它真的结束（工作线程写回终态）；终态是持久事实，不会像瞬时进度那样被覆盖。
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let observation = backend.snapshot_observation(machine_id).unwrap();
        if observation.running.is_none() && observation.last.is_some() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "停止后的运行必须在超时前写回终态"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(
        backend
            .snapshot_observation(machine_id)
            .unwrap()
            .running
            .is_none(),
        "停止后的运行不能一直显示为在跑"
    );

    // 磁盘事实：一个“已取消”的未完成条目，可以重试。
    let library = fixture.store.library(machine_id).unwrap();
    let entry = library.entries.first().expect("取消后必须留下未完成条目");
    assert_eq!(entry.state, SnapshotState::Cancelled);
    assert!(entry.can_retry());
    assert!(
        entry.issue.as_deref().is_some_and(|text| !text.is_empty()),
        "未完成条目必须带原因"
    );
    // 暂存文件恰好停在第一块之后：证明取消发生在复制中途，而不是复制完成后才生效。
    let layout = fixture.layout();
    let snapshot_dir = layout.snapshot_dir(entry.id);
    let first_staging = staging_files(&snapshot_dir);
    assert_eq!(first_staging.len(), 1, "取消后应留下一个半途暂存文件");
    let partial_len = std::fs::metadata(&first_staging[0]).unwrap().len();
    assert_eq!(
        partial_len,
        test_limits().chunk_bytes as u64,
        "取消必须在第二块开始前停下"
    );

    // 进程事实：终态可查，且写明是取消而不是失败。
    let outcome = backend
        .snapshot_observation(machine_id)
        .unwrap()
        .last
        .expect("必须有终态");
    assert_eq!(outcome.state, SnapshotRunState::Failed);
    assert!(outcome.cancel_requested);
    assert_eq!(
        outcome.code.as_deref(),
        Some("TAOVM_APP_CANCELLED"),
        "{:?}",
        outcome.code
    );

    // 半途停止后原样重试：目录沿用、内容重写，得到完整快照；旧暂存保留不动。
    let retried = fixture
        .store
        .create(
            &SnapshotCreateRequest::retry(machine_id, entry.id, entry.label.clone()),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("重试必须成功");
    assert_eq!(retried.id, entry.id);
    assert_eq!(retried.state, SnapshotState::Complete);
    assert!(retried.is_usable());
    assert_eq!(retried.attempt, entry.attempt + 1);
    assert_eq!(
        staging_files(&snapshot_dir),
        first_staging,
        "重试不覆盖或删除旧暂存文件"
    );
    assert_eq!(
        std::fs::metadata(&first_staging[0]).unwrap().len(),
        partial_len,
        "旧暂存文件内容长度不得被改动"
    );
    let published = layout.disk_path(retried.id, retried.disk_name.as_deref().unwrap());
    assert_eq!(
        std::fs::read(&published).unwrap(),
        fixture.disk_bytes,
        "重试必须产出与源盘逐字节一致的完整副本"
    );
    // 源盘未被改动：内容与摘要仍然一致。
    assert_eq!(
        std::fs::read(&fixture.disk_path).unwrap(),
        fixture.disk_bytes
    );
}

/// 门禁拒绝也必须是可查的终态：控制入口受理后，客户端不能“什么也查不到”。
///
/// 一致性/空间/数量门禁都在写任何字节之前返回，因此磁盘上没有记录——这类结局只能
/// 作为进程事实报告。用例同时断言：没有留下任何快照目录（拒绝不污染机器目录）。
#[test]
fn rejected_start_is_queryable_as_a_failed_run() {
    use taovm_application::SnapshotRunState;

    let root = TempRoot::new("rejected-start");
    let manager = Manager::open(root.path().join("data")).unwrap();
    let backend = manager.backend_handle();
    let machine = backend.create_machine(spec("未安装机器")).unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();

    let accepted = backend
        .snapshot_start_task(
            SnapshotCreateRequest::with_label(machine.id(), "未安装"),
            Some("client-a".to_owned()),
        )
        .expect("受理本身不检查安装状态");
    assert_eq!(accepted.machine_id, machine.id());

    let mut outcome = None;
    for _ in 0..600 {
        if let Some(found) = backend.snapshot_observation(machine.id()).unwrap().last {
            outcome = Some(found);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let outcome = outcome.expect("门禁拒绝必须写回终态");
    assert_eq!(outcome.state, SnapshotRunState::Failed);
    assert_eq!(
        outcome.code.as_deref(),
        Some("TAOVM_APP_SNAPSHOT_BLOCKED"),
        "{:?}",
        outcome.code
    );
    // 文案里可能带着 P09 读取器拼进去的宿主路径——这正是控制通道必须在出口统一
    // 脱敏的原因（管理器的库与终态保留原始事实，工作台本地显示需要它）。
    let message = outcome.message.as_deref().expect("失败必须带原因");
    assert!(!message.is_empty());
    assert!(!outcome.cancel_requested);
    assert!(
        !machine_dir.join(manifest::SNAPSHOTS_DIR).exists(),
        "被门禁拒绝的尝试不得创建快照目录"
    );
    assert!(
        backend
            .snapshot_observation(machine.id())
            .unwrap()
            .running
            .is_none()
    );
}

/// 磁盘上的进度记录是**不可信内容**：理由文本里紧贴汉字的盘符路径不得原样成为条目
/// 说明，类别必须来自结构化的尝试状态，文本必须限长。
///
/// 管理器本地保留原始文本（工作台显示需要诊断信息），控制通道出口再统一脱敏；
/// 因此这里断言的是“类别可靠 + 文本有限”，而不是“管理器里没有路径”。
#[test]
fn forged_progress_text_is_categorised_and_bounded() {
    use taovm_application::{SNAPSHOT_ISSUE_TEXT_MAX_CHARS, SnapshotEntryIssue};

    let fixture = Fixture::new("forged-text");
    let machine_id = fixture.machine.id();
    let layout = fixture.layout();
    let id = SnapshotId::new_v4();
    std::fs::create_dir_all(layout.attempts_dir(id)).unwrap();
    let mut attempt = SnapshotAttempt {
        schema: taovm_application::SNAPSHOT_SCHEMA_VERSION,
        snapshot_id: id,
        machine_id,
        state: SnapshotState::Failed,
        attempt: 1,
        seq: 0,
        phase: SnapshotPhase::Copying,
        label: "伪造".to_owned(),
        disk_name: "system.raw".to_owned(),
        started_at: Timestamp::from_millis(1),
        updated_at: Timestamp::from_millis(2),
        // 中文紧贴盘符：这正是旧脱敏规则漏掉的形态。
        reason: Some("复制C:\\data\\x\\a.json 失败".to_owned()),
        disk_bytes: Some(1),
        payload_bytes: Some(1),
    };
    append_attempt(&layout, &mut attempt).unwrap();
    // 第二条：超长理由必须被截断，不能把整段不可信文本塞给界面。
    let long = SnapshotId::new_v4();
    std::fs::create_dir_all(layout.attempts_dir(long)).unwrap();
    let mut long_attempt = SnapshotAttempt {
        snapshot_id: long,
        label: "超长".to_owned(),
        seq: 0,
        reason: Some("坏".repeat(SNAPSHOT_ISSUE_TEXT_MAX_CHARS + 50)),
        ..attempt
    };
    long_attempt.attempt = 1;
    append_attempt(&layout, &mut long_attempt).unwrap();

    let library = fixture.store.library(machine_id).unwrap();
    let forged = library
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .expect("伪造条目必须在列表里");
    assert_eq!(
        forged.issue_kind,
        Some(SnapshotEntryIssue::AttemptFailed),
        "类别必须由尝试状态推出，而不是解析文本"
    );
    assert!(
        forged
            .issue
            .as_deref()
            .is_some_and(|text| text.contains("data")),
        "管理器本地仍保留原始事实：{:?}",
        forged.issue
    );

    let bounded = library
        .entries
        .iter()
        .find(|entry| entry.id == long)
        .expect("超长条目必须在列表里");
    let text = bounded.issue.as_deref().expect("必须有说明");
    assert!(
        text.chars().count() <= SNAPSHOT_ISSUE_TEXT_MAX_CHARS + 1,
        "文本必须限长：{} 字符",
        text.chars().count()
    );
    assert!(text.ends_with('…'), "被截断时必须标明：{text}");
}

/// 连续两次受理各自拥有独立的运行标识，`last_run` 只会是**最后一次**的结局。
///
/// 这是审查复现的第二种形态：第二次受理后仍能看到第一次的失败终态。
#[test]
fn each_accepted_run_gets_its_own_terminal_outcome() {
    let root = TempRoot::new("run-ids");
    let manager = Manager::open(root.path().join("data")).unwrap();
    let backend = manager.backend_handle();
    let machine = backend.create_machine(spec("未安装机器")).unwrap();

    let wait_terminal = |backend: &ManagerBackend| {
        for _ in 0..600 {
            if let Some(outcome) = backend.snapshot_observation(machine.id()).unwrap().last {
                return outcome;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        panic!("两次受理都必须在 1.2 秒内给出终态");
    };

    let first = backend
        .snapshot_start_task(
            SnapshotCreateRequest::with_label(machine.id(), "第一次"),
            Some("client-a".to_owned()),
        )
        .expect("第一次受理");
    let first_outcome = wait_terminal(&backend);
    assert_eq!(first_outcome.task_id, first.task_id);
    assert_eq!(first_outcome.label.as_deref(), Some("第一次"));

    let second = backend
        .snapshot_start_task(
            SnapshotCreateRequest::with_label(machine.id(), "第二次"),
            Some("client-a".to_owned()),
        )
        .expect("第二次受理");
    assert_ne!(second.task_id, first.task_id);
    let second_outcome = wait_terminal(&backend);
    assert_eq!(
        second_outcome.task_id, second.task_id,
        "第二次的终态不能沿用第一次的结局"
    );
    assert_eq!(second_outcome.label.as_deref(), Some("第二次"));
    assert!(
        backend
            .snapshot_observation(machine.id())
            .unwrap()
            .running
            .is_none(),
        "终态之后不应再显示为在跑"
    );
}

/// 清单发布成功之后，辅助的进度记录写失败只能告警，不能把整次创建报成失败。
///
/// 这是审查复现的“成功被报成失败”：清单已经 `create_new + sync_all` 提交，
/// 但随后的完成记录写失败会让旧实现返回 Err；用户看到失败后重复创建，会再写
/// 一份整盘副本，而 `retry_of` 又因“已有清单”被拒。
///
/// 用例在 `Publishing` 阶段把 `attempts/` 换成普通文件（确定性故障注入），让
/// 发布后的完成记录必然失败；断言创建仍返回成功、带一条告警，且列表里条目仍
/// 可用。
#[test]
fn published_manifest_with_a_failed_progress_record_is_still_success() {
    let fixture = Fixture::new("publish-warning");
    // 观察者拿不到快照 id；用一个包装把真正的 attempts 目录在被调用时替换掉。
    // 先记下快照根，等第一次看到 Publishing 时删除该条目下的 attempts。
    struct BreakAttemptsOnPublish {
        root: std::path::PathBuf,
        broken: std::sync::atomic::AtomicBool,
    }
    impl SnapshotObserver for BreakAttemptsOnPublish {
        fn observe(&self, progress: SnapshotProgress) {
            if progress.phase != SnapshotPhase::Publishing
                || self.broken.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                return;
            }
            let Ok(entries) = std::fs::read_dir(&self.root) else {
                return;
            };
            for entry in entries.flatten() {
                let attempts = entry.path().join(manifest::ATTEMPTS_DIR);
                if attempts.is_dir() {
                    let _ = std::fs::remove_dir_all(&attempts);
                    let _ = std::fs::write(&attempts, b"not a directory");
                }
            }
        }
    }
    let observer = BreakAttemptsOnPublish {
        root: fixture.snapshots_root(),
        broken: std::sync::atomic::AtomicBool::new(false),
    };
    let entry = fixture
        .store
        .create(
            &SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
            &observer,
        )
        .expect("清单已提交，创建必须成功");
    assert_eq!(entry.state, SnapshotState::Complete);
    assert!(!entry.warnings.is_empty(), "辅助步骤失败必须告警");
    assert!(
        entry.warnings.iter().any(|w| w.contains("进度记录")),
        "告警必须说明是哪一步失败：{:?}",
        entry.warnings
    );
    assert!(entry.is_usable(), "告警不影响条目可用性");

    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert_eq!(library.entries.len(), 1);
    assert!(library.entries[0].is_usable());
    assert!(library.issues.is_empty(), "{:?}", library.issues);
}

/// 磁盘上的进度记录可被手改：超长、带控制字符的名称必须在展示前清洗。
#[test]
fn forged_progress_label_is_bounded_and_sanitised() {
    let fixture = Fixture::new("forged-label");
    let id = SnapshotId::new_v4();
    let raw = format!("{}{}", "长".repeat(400), "\u{7}注入");
    seed_incomplete(&fixture, id, &raw);
    let library = fixture.store.library(fixture.machine.id()).unwrap();
    let entry = library
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .expect("未完成条目必须可见");
    assert!(
        entry.label.chars().count() <= taovm_application::SNAPSHOT_LABEL_MAX_CHARS,
        "名称必须限长：{}",
        entry.label.chars().count()
    );
    assert!(!entry.label.chars().any(char::is_control), "不得含控制字符");
    assert!(!entry.label.is_empty());
}

/// 副本的问题分类顺序是契约：链接/共享优先于长度。
#[test]
fn copy_issue_prefers_link_and_share_over_length() {
    use taovm_application::SnapshotEntryIssue;
    let (kind, _) = classify_copy(true, false, 1, 2).expect("链接必须报分类");
    assert_eq!(kind, SnapshotEntryIssue::CopyLinked);
    let (kind, _) = classify_copy(false, true, 2, 2).expect("共享必须报分类");
    assert_eq!(kind, SnapshotEntryIssue::CopyShared);
    let (kind, _) = classify_copy(false, false, 1, 2).expect("长度不符必须报分类");
    assert_eq!(kind, SnapshotEntryIssue::CopyLength);
    assert!(classify_copy(false, false, 2, 2).is_none());
}

/// 启动前发现已登记的快照运行必须给出具体阶段，且不得取消或篡改该运行。
///
/// 启动不向协调锁登记（详见 `start_machine_cancellable` 的注释），因此这条检查
/// 是**提示性**的；真正的互斥由机器 OS 锁负责。回归锁定两件事：用户能看懂拒绝
/// 原因，以及拒绝本身没有副作用。
#[test]
fn start_hints_at_a_registered_snapshot_run_without_touching_it() {
    let fixture = Fixture::new("start-hint");
    let cancel = CancelToken::new();
    let progress = Arc::new(crate::snapshot::tasks::ProgressCell::default());
    let (reservation, status) = fixture
        .backend
        .snapshot_runs
        .begin(
            fixture.machine.id(),
            taovm_application::SnapshotOrigin::Desktop,
            None,
            &SnapshotCreateRequest::new(fixture.machine.id()),
            &cancel,
            progress,
        )
        .unwrap();
    let error = fixture
        .backend
        .start_machine(fixture.machine.id(), fixture.machine.revision())
        .expect_err("登记中的快照必须让启动得到具体拒绝");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::OperationInProgress
    );
    assert!(
        error.message().contains("正在创建快照"),
        "拒绝必须说明快照阶段：{}",
        error.message()
    );
    assert!(!cancel.is_cancelled(), "拒绝启动不得取消快照");
    assert_eq!(
        fixture
            .backend
            .snapshot_observation(fixture.machine.id())
            .unwrap()
            .running
            .unwrap()
            .task_id,
        status.task_id,
        "拒绝启动不得篡改登记"
    );
    drop(reservation);
}

/// 清单文件“存在但不完整”时不得降级成可重试条目。
///
/// 旧实现只看 `manifest_path.exists()` 拒绝重试，列表却回退到进度记录并标记
/// `can_retry=true`：界面说“可以重试”，重试又被“已有清单”拒绝，用户只剩手工
/// 删文件一条路。这里断言三处口径一致：列表报不可用 issue、重试与校验都指向
/// “保留现场并创建一个新快照”，且那块半截清单一字未动。
#[test]
fn incomplete_manifest_is_not_reported_as_retriable() {
    let fixture = Fixture::new("manifest-incomplete");
    let id = SnapshotId::new_v4();
    let layout = fixture.layout();
    let dir = layout.snapshot_dir(id);
    std::fs::create_dir_all(dir.join(manifest::ATTEMPTS_DIR)).unwrap();
    let manifest_path = layout.manifest_path(id);
    std::fs::write(&manifest_path, b"{\"schema\":1,").unwrap();
    seed_incomplete(&fixture, id, "半截清单");

    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert!(
        library.entries.is_empty(),
        "残缺清单不得伪装成可重试条目：{:?}",
        library.entries
    );
    let issue = library
        .issues
        .iter()
        .find(|issue| issue.code == "TAOVM_SNAPSHOT_MANIFEST_INCOMPLETE")
        .expect("必须报告清单不完整");
    assert!(issue.message.contains("保留"), "{}", issue.message);
    assert!(
        issue.message.contains("创建一个新快照"),
        "{}",
        issue.message
    );

    let blocked = fixture
        .store
        .create(
            &SnapshotCreateRequest::retry(fixture.machine.id(), id, "半截清单"),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("有清单的目录不能重试");
    assert_eq!(
        blocked.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(
        blocked.hint().unwrap_or("").contains("创建一个新快照"),
        "{:?}",
        blocked.hint()
    );
    assert!(
        blocked
            .hint()
            .unwrap_or("")
            .contains("重试只适用于没有清单的目录"),
        "{:?}",
        blocked.hint()
    );

    let verify = fixture
        .store
        .verify(
            fixture.machine.id(),
            id,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("残缺清单不能校验通过");
    assert_eq!(
        verify.code(),
        taovm_application::ServiceErrorCode::SnapshotVerifyFailed
    );
    assert!(
        verify.hint().unwrap_or("").contains("创建一个新快照"),
        "{:?}",
        verify.hint()
    );
    assert_eq!(
        std::fs::read(&manifest_path).unwrap(),
        b"{\"schema\":1,",
        "不得删除或改写残缺清单"
    );
}

/// 源盘已被删除时，独立性无法证明，校验必须失败并准确提示“源盘不存在”。
#[test]
fn verify_fails_closed_when_the_source_disk_is_missing() {
    let fixture = Fixture::new("source-missing");
    let entry = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("create snapshot");
    std::fs::remove_file(&fixture.disk_path).expect("remove synthetic source");
    let report = fixture
        .store
        .verify(
            fixture.machine.id(),
            entry.id,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("verify returns a report");
    assert!(!report.ok, "独立性无法证明时不得通过");
    assert!(
        report
            .issues
            .iter()
            .any(|issue| issue.contains("源盘已不存在")),
        "{:?}",
        report.issues
    );
}

/// 源盘不可访问（这里用目录触发打开失败）与“源盘不存在”必须给出不同提示。
#[test]
fn verify_distinguishes_an_inaccessible_source_from_a_missing_one() {
    let fixture = Fixture::new("source-inaccessible");
    let entry = fixture
        .create(
            SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
        )
        .expect("create snapshot");
    let copy_path = fixture.layout().disk_path(entry.id, "system.raw");
    let (ok, _, issues) = copy::verify_existing(
        &copy_path,
        entry.disk_bytes,
        entry.checksum_sha256.as_deref().expect("checksum"),
        Some(&fixture.machine_dir),
        &CancelToken::new(),
        |_, _| {},
    )
    .expect("verification runs");
    assert!(!ok, "不可访问的源盘不得当作独立");
    assert!(
        issues.iter().any(|issue| issue.contains("无法打开源盘")),
        "{issues:?}"
    );
    assert!(
        !issues.iter().any(|issue| issue.contains("源盘已不存在")),
        "不可访问不能被误报成缺失：{issues:?}"
    );
}

/// 真实管理器上的“刚创建、从未安装”机器：只给一个简洁可执行的阻断。
///
/// 这是私测截图复现的根因回归：无 recovery 目录时不得报“恢复目录被占用”，
/// 不得把 `stat`、宿主绝对路径、`os error 2` 带进消息，也不得叠加多个阻断。
#[test]
fn fresh_machine_readiness_is_one_clean_install_blocker() {
    let root = TempRoot::new("fresh-uninstalled");
    let data_root = root.path().join("data");
    let manager = Manager::open(data_root).expect("manager");
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec("未安装机"))
        .expect("machine record");
    assert!(
        !backend
            .store
            .data_root()
            .machine_dir(machine.id())
            .expect("machine dir")
            .join("recovery")
            .exists(),
        "前提：这台机器没有 recovery"
    );

    let readiness = backend
        .snapshot_readiness(machine.id())
        .expect("readiness is a fact, not a page error");
    assert!(!readiness.ready, "缺少证据绝不能放行");
    assert_eq!(readiness.blockers.len(), 1, "{:?}", readiness.blockers);
    let blocker = &readiness.blockers[0];
    assert_eq!(
        blocker.code,
        taovm_application::SnapshotBlockerCode::NotInstalled
    );
    assert!(blocker.hint.contains("安装"), "{}", blocker.hint);
    assert!(blocker.hint.contains("关机"), "{}", blocker.hint);
    let text = format!(
        "{} {} {:?}",
        blocker.message, blocker.hint, readiness.evidence
    );
    for forbidden in ["os error", "stat", "recovery", "被占用", "C:\\"] {
        assert!(!text.contains(forbidden), "{forbidden} 不得出现：{text}");
    }
    assert!(readiness.evidence.is_empty(), "未安装时不应报告锁证据");

    let error = backend
        .snapshot_create(
            SnapshotCreateRequest::new(machine.id()),
            &CancelToken::new(),
            Arc::new(RecordingObserver::default()),
        )
        .expect_err("未安装机器不能创建快照");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(
        error.message().contains("还没有安装系统"),
        "{}",
        error.message()
    );
    assert!(
        !error.message().contains("os error") && !error.message().contains("stat"),
        "{}",
        error.message()
    );
    assert!(
        !backend
            .store
            .data_root()
            .machine_dir(machine.id())
            .expect("machine dir")
            .join("snapshots")
            .exists(),
        "被阻断的创建不得留下快照目录"
    );
}

/// 已安装但系统盘文件缺失：阻断要指向缺盘，而不是“未安装”或“记录损坏”。
#[test]
fn installed_machine_with_missing_disk_is_cleanly_blocked() {
    let fixture = Fixture::new("missing-disk-readiness");
    std::fs::remove_file(&fixture.disk_path).expect("remove synthetic system disk");
    let readiness = fixture
        .store
        .readiness(fixture.machine.id())
        .expect("readiness");
    assert!(!readiness.ready);
    assert_eq!(readiness.blockers.len(), 1, "{:?}", readiness.blockers);
    let blocker = &readiness.blockers[0];
    assert_eq!(
        blocker.code,
        taovm_application::SnapshotBlockerCode::InstallDiskMissing
    );
    assert!(blocker.message.contains("系统盘"), "{}", blocker.message);
    assert!(
        !blocker.message.contains("os error") && !blocker.message.contains("stat"),
        "{}",
        blocker.message
    );
    let error = fixture
        .store
        .create(
            &SnapshotCreateRequest::new(fixture.machine.id()),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("缺盘不能创建");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(error.message().contains("系统盘"), "{}", error.message());
}

/// “恢复目录被占用”只在真的持有排它锁时成立；释放后应立即恢复可创建。
#[test]
fn recovery_busy_is_reported_only_when_the_lock_is_actually_held() {
    let fixture = Fixture::new("recovery-busy");
    let held = taovm_restore::store::RecoveryRunLock::acquire(&fixture.machine_dir)
        .expect("hold the recovery lock");
    let readiness = fixture
        .store
        .readiness(fixture.machine.id())
        .expect("readiness");
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| blocker.code == taovm_application::SnapshotBlockerCode::RecoveryBusy),
        "{:?}",
        readiness.blockers
    );
    drop(held);
    let readiness = fixture
        .store
        .readiness(fixture.machine.id())
        .expect("readiness after release");
    assert!(readiness.ready, "{:?}", readiness.blockers);
}

/// 建立一份“创建并显式校验通过”的快照，供克隆用例复用。
fn verified_snapshot(fixture: &Fixture) -> SnapshotId {
    let entry = fixture
        .create(
            SnapshotCreateRequest::with_label(fixture.machine.id(), "克隆基线"),
            &CancelToken::new(),
        )
        .expect("snapshot create");
    let report = fixture
        .store
        .verify(
            fixture.machine.id(),
            entry.id,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("snapshot verify");
    assert!(report.ok, "{:?}", report.issues);
    entry.id
}

/// 克隆必须创建新 UUID、复制独立且可写的系统盘/引导卷，并发布可读的 Ready 记录。
#[test]
fn clone_from_verified_snapshot_creates_a_new_machine_with_independent_files() {
    let fixture = Fixture::new("clone-ok");
    let snapshot = verified_snapshot(&fixture);
    let source_hash = taovm_restore::fsx::sha256_file(&fixture.disk_path, None)
        .unwrap()
        .sha256;

    let readiness = fixture
        .store
        .clone_readiness(fixture.machine.id(), snapshot)
        .expect("clone readiness");
    assert!(readiness.ready, "{:?}", readiness.blockers);
    assert!(readiness.disk_bytes > 0);
    assert!(readiness.boot_volume_bytes > 0);

    let report = fixture
        .store
        .clone_from_snapshot(
            &SnapshotCloneRequest::confirmed_as(fixture.machine.id(), snapshot, None),
            &CancelToken::new(),
            &taovm_application::NoopSnapshotCloneObserver,
        )
        .expect("clone");
    assert_ne!(
        report.target_machine_id,
        fixture.machine.id(),
        "必须是新 UUID"
    );
    let target_machine = fixture
        .backend
        .service
        .get_machine(report.target_machine_id)
        .expect("target machine");
    assert!(
        !target_machine.spec().guest_tools,
        "克隆不得自动继承来宾授权"
    );
    assert!(target_machine.spec().shares.is_empty(), "不得继承共享目录");
    assert!(
        target_machine.spec().port_forwards.is_empty(),
        "不得继承端口转发"
    );
    assert!(target_machine.spec().image.is_none(), "不得继承镜像绑定");
    assert_eq!(
        target_machine.spec().network,
        taovm_domain::NetworkMode::Nat
    );
    assert!(target_machine.session().is_none(), "新机器不得继承运行会话");
    assert!(target_machine.lease().is_none(), "新机器不得继承控制租约");
    assert!(
        report.target_name.contains("副本"),
        "{}",
        report.target_name
    );

    let target_dir = fixture
        .backend
        .store
        .data_root()
        .machine_dir(report.target_machine_id)
        .expect("target dir");
    let target_disk = target_dir
        .join("recovery")
        .join("install")
        .join("system.raw");
    let target_boot = target_dir
        .join("recovery")
        .join("install")
        .join("installed-boot")
        .join("EFI")
        .join("stela")
        .join("stela.cfg");
    let target_nvram = target_dir.join("recovery").join("uefi-vars.fd");
    let target_nvram_identity = target_dir.join("recovery").join("uefi-vars.fd.taovm-id");
    assert_eq!(std::fs::read(&target_disk).unwrap(), fixture.disk_bytes);
    assert_eq!(std::fs::read(&target_boot).unwrap(), b"build=26B131\n");
    assert_eq!(std::fs::read(&target_nvram).unwrap(), vec![0x22_u8; 65536]);
    let nvram_file = std::fs::File::open(&target_nvram).unwrap();
    let nvram_link = std::fs::File::open(&target_nvram_identity).unwrap();
    assert!(
        taovm_restore::fsx::same_file_handles(&nvram_file, &nvram_link).unwrap(),
        "克隆 NVRAM 必须带同一文件对象的身份链接"
    );
    let metadata = std::fs::metadata(&target_disk).unwrap();
    assert!(!metadata.permissions().readonly(), "目标系统盘必须可写");
    let source_file = std::fs::File::open(&fixture.disk_path).unwrap();
    let target_file = std::fs::File::open(&target_disk).unwrap();
    assert!(
        !taovm_restore::fsx::same_file_handles(&source_file, &target_file).unwrap(),
        "克隆磁盘不得与快照/源盘共用文件对象"
    );
    assert_eq!(std::fs::read(&target_boot).unwrap(), b"build=26B131\n");

    let prepared = taovm_restore::store::read_prepared_state(&target_dir)
        .expect("read prepared state")
        .expect("target has recovery state");
    assert_eq!(prepared.record.stage, Stage::Ready);
    assert_eq!(
        prepared.record.machine_id,
        report.target_machine_id.as_uuid()
    );
    assert!(prepared.record.system_disk_exposed);
    assert!(prepared.record.media.is_some());
    let status = fixture
        .store
        .clone_status(report.target_machine_id)
        .expect("clone status")
        .expect("clone journal");
    assert_eq!(status.state, SnapshotCloneState::Complete);
    assert_eq!(status.target_name, report.target_name);
    assert!(
        super::clone::clone_start_blocker(
            fixture.backend.store.data_root(),
            report.target_machine_id
        )
        .unwrap()
        .is_none(),
        "完成的克隆现场应允许正常启动门禁继续检查安装记录"
    );

    // 原机与快照均未被修改：源盘摘要不变，快照仍可列出并校验。
    assert_eq!(
        taovm_restore::fsx::sha256_file(&fixture.disk_path, None)
            .unwrap()
            .sha256,
        source_hash
    );
    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert_eq!(library.entries.len(), 1);
    assert!(library.entries[0].is_usable());
}

/// 崩溃/重开：仍为 running 的克隆现场必须收敛为 failed，且不删除目标机器。
#[test]
fn interrupted_clone_is_marked_failed_on_reopen_without_deleting_target() {
    let fixture = Fixture::new("clone-interrupted");
    let snapshot = verified_snapshot(&fixture);
    let report = fixture
        .store
        .clone_from_snapshot(
            &SnapshotCloneRequest::confirmed_as(fixture.machine.id(), snapshot, None),
            &CancelToken::new(),
            &taovm_application::NoopSnapshotCloneObserver,
        )
        .expect("clone");
    let target_dir = fixture
        .backend
        .store
        .data_root()
        .machine_dir(report.target_machine_id)
        .unwrap();
    let journal = target_dir.join("clone").join("clone.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
    value["status"]["state"] = serde_json::json!("running");
    std::fs::write(&journal, serde_json::to_vec(&value).unwrap()).unwrap();

    assert!(
        fixture
            .store
            .clone_status(report.target_machine_id)
            .unwrap()
            .is_some()
    );
    assert!(
        super::clone::reconcile_interrupted(
            fixture.backend.store.data_root(),
            report.target_machine_id,
            taovm_domain::Timestamp::from_millis(9),
        )
        .unwrap()
    );
    let status = fixture
        .store
        .clone_status(report.target_machine_id)
        .unwrap()
        .expect("journal");
    assert_eq!(status.state, SnapshotCloneState::Failed);
    assert_eq!(
        status.code.as_deref(),
        Some("TAOVM_SNAPSHOT_CLONE_INTERRUPTED")
    );
    assert!(
        super::clone::clone_start_blocker(
            fixture.backend.store.data_root(),
            report.target_machine_id
        )
        .unwrap()
        .is_some(),
        "failed 克隆现场不得被启动门禁放行"
    );
    assert!(target_dir.exists(), "收敛状态不得删除目标机器目录");
    assert!(
        fixture
            .backend
            .list_machines()
            .unwrap()
            .machines
            .iter()
            .any(|machine| machine.id() == report.target_machine_id)
    );
}

/// 缺固件模板时列表/UI 不能显示可克隆，必须在后端预检之前就给出阻断。
#[test]
fn snapshot_without_firmware_template_is_not_reported_as_clone_ready() {
    let fixture = Fixture::new("clone-no-firmware");
    let template = fixture
        .machine_dir
        .join("recovery")
        .join("firmware")
        .join("edk2-vars.fd");
    std::fs::remove_file(&template).unwrap();
    let entry = fixture
        .create(
            SnapshotCreateRequest::with_label(fixture.machine.id(), "缺模板"),
            &CancelToken::new(),
        )
        .expect("snapshot without firmware may be created for inspection");
    let report = fixture
        .store
        .verify(
            fixture.machine.id(),
            entry.id,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("verify");
    assert!(report.ok, "{:?}", report.issues);
    let library = fixture.store.library(fixture.machine.id()).unwrap();
    let listed = &library.entries[0];
    assert!(!listed.clone_ready, "缺固件模板不能 clone_ready");
    assert!(!listed.can_clone(), "缺固件模板不能显示克隆入口");
    assert!(
        listed
            .clone_blocker
            .as_deref()
            .is_some_and(|reason| reason.contains("固件")),
        "{:?}",
        listed.clone_blocker
    );
}

/// 源机固件模板被替换后，快照创建必须阻断，不能把未批准模板带进克隆。
#[test]
fn snapshot_creation_rejects_a_replaced_firmware_template() {
    let fixture = Fixture::new("firmware-template-replaced");
    std::fs::write(
        fixture
            .machine_dir
            .join("recovery")
            .join("firmware")
            .join("edk2-vars.fd"),
        vec![0x99_u8; 65536],
    )
    .unwrap();
    let readiness = fixture
        .store
        .readiness(fixture.machine.id())
        .expect("readiness");
    assert!(!readiness.ready);
    assert!(
        readiness.blockers.iter().any(|blocker| {
            blocker.code == taovm_application::SnapshotBlockerCode::FirmwareTemplateMismatch
        }),
        "{:?}",
        readiness.blockers
    );
    let error = fixture
        .create(
            SnapshotCreateRequest::with_label(fixture.machine.id(), "坏模板"),
            &CancelToken::new(),
        )
        .expect_err("replaced firmware template must not snapshot");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(error.message().contains("固件"), "{}", error.message());
    assert!(
        !fixture.snapshots_root().exists(),
        "模板前置阻断不得先复制整盘或创建快照目录"
    );
}

/// 清单不能带宿主路径：共享目录与镜像绑定必须先从投影里移除。
#[test]
fn manifest_never_contains_shared_folder_or_image_host_paths() {
    let root = TempRoot::new("manifest-paths");
    let manager = Manager::open(root.path().join("data")).unwrap();
    let backend = manager.backend_handle();
    let mut machine_spec = spec("路径投影");
    machine_spec.shares =
        vec![taovm_domain::SharedFolder::new("data", "D:\\secret\\share", true).unwrap()];
    let machine = backend.create_machine(machine_spec).expect("machine");
    let runtime = setup_snapshot_runtime(&backend, &machine);
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    write_recovery(&machine_dir, &machine, &default_disk(), &runtime);
    let store = SnapshotStore::new(
        backend.store.data_root().clone(),
        backend.service.clone(),
        Arc::new(SystemClock),
    );
    let entry = store
        .create(
            &SnapshotCreateRequest::with_label(machine.id(), "路径基线"),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("snapshot");
    let manifest_path = machine_dir
        .join(manifest::SNAPSHOTS_DIR)
        .join(entry.id.canonical())
        .join(manifest::MANIFEST_FILE);
    let raw = std::fs::read_to_string(&manifest_path).unwrap();
    assert!(!raw.contains("secret"), "{raw}");
    assert!(!raw.contains("host_path"), "{raw}");
    assert!(!raw.contains("reference_id"), "{raw}");
}

/// 克隆投影必须清掉共享目录、镜像路径、端口与桥接网卡名。
#[test]
fn clone_safe_spec_removes_host_paths_and_ports() {
    let mut machine_spec = spec("投影");
    machine_spec.description = "D:\\secret\\description".to_owned();
    machine_spec.shares =
        vec![taovm_domain::SharedFolder::new("data", "D:\\secret\\share", true).unwrap()];
    machine_spec.image = Some(taovm_domain::ImageBinding {
        reference_id: 7,
        content_sha256: "a".repeat(64),
        path: "D:\\secret\\image.ipsw".to_owned(),
        display_name: "image.ipsw".to_owned(),
        family: GuestFamily::Macos,
        platform: "macOS".to_owned(),
        product_version: "27.2.1".to_owned(),
        product_build: "26B131".to_owned(),
        architectures: vec![taovm_domain::ImageArch::Arm64],
        size_bytes: 1024,
        trust: taovm_domain::ImageTrust::Unverified,
    });
    machine_spec.network = taovm_domain::NetworkMode::Bridged {
        interface: "Ethernet Secret".to_owned(),
    };
    let safe = super::source::clone_safe_spec(&machine_spec);
    assert!(safe.shares.is_empty());
    assert!(safe.port_forwards.is_empty());
    assert!(safe.image.is_none());
    assert!(safe.description.is_empty());
    assert_eq!(safe.network, taovm_domain::NetworkMode::Nat);
    assert!(!safe.guest_tools);
    let raw = serde_json::to_string(&safe).unwrap();
    assert!(!raw.contains("secret"), "{raw}");
    assert!(!raw.contains("host_path"), "{raw}");
    assert!(!raw.contains("reference_id"), "{raw}");
}

/// 校验必须绑定整份清单：校验后改 boot 摘要（并同步改清单）不能让旧校验继续放行。
#[test]
fn clone_readiness_rejects_a_manifest_changed_after_verification() {
    let fixture = Fixture::new("clone-manifest-drift");
    let snapshot = verified_snapshot(&fixture);
    let layout = fixture.layout();
    let manifest_path = layout.manifest_path(snapshot);
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    value["boot_volume"]["files"][0]["sha256"] = serde_json::json!("b".repeat(64));
    std::fs::write(&manifest_path, serde_json::to_vec(&value).unwrap()).unwrap();
    let before = fixture.backend.list_machines().unwrap().machines.len();
    let readiness = fixture
        .store
        .clone_readiness(fixture.machine.id(), snapshot)
        .expect("readiness");
    assert!(
        !readiness.ready,
        "校验后改清单仍 ready：{:?}",
        readiness.blockers
    );
    assert!(readiness.blockers.iter().any(|blocker| {
        matches!(
            blocker.code,
            taovm_application::SnapshotBlockerCode::SnapshotNotVerified
                | taovm_application::SnapshotBlockerCode::SnapshotDamaged
        )
    }));
    let _ = fixture
        .store
        .clone_from_snapshot(
            &SnapshotCloneRequest::confirmed_as(fixture.machine.id(), snapshot, None),
            &CancelToken::new(),
            &taovm_application::NoopSnapshotCloneObserver,
        )
        .expect_err("drifted manifest must be refused");
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before
    );
}

/// 空间门禁必须把 NVRAM 字节算进去，空间恰好只够旧公式时不能在创建目标后才失败。
#[test]
fn clone_space_gate_includes_nvram_before_creating_a_target_machine() {
    let fixture = Fixture::new("clone-space-nvram");
    let snapshot = verified_snapshot(&fixture);
    let manifest_path = fixture.layout().manifest_path(snapshot);
    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let disk = value["disk"]["bytes"].as_u64().unwrap();
    let boot = value["boot_volume"]["bytes"].as_u64().unwrap();
    let firmware = value["firmware_vars"]["bytes"].as_u64().unwrap();
    let nvram = value["nvram"]["bytes"].as_u64().unwrap();
    assert!(nvram > 0);
    // 旧公式 = disk + boot + firmware + reserve；恰好够旧公式，但不够加 NVRAM。
    let free_without_nvram = disk + boot + firmware;
    let limits = CopyLimits {
        reserve_bytes: 0,
        chunk_bytes: 256 * 1024,
        free_override: Some(free_without_nvram),
    };
    let store = SnapshotStore::new(
        fixture.backend.store.data_root().clone(),
        fixture.backend.service.clone(),
        Arc::new(SystemClock),
    )
    .with_probe(Arc::new(|_| ProcessProbe::NotRunning), limits);
    let before = fixture.backend.list_machines().unwrap().machines.len();
    let error = store
        .clone_from_snapshot(
            &SnapshotCloneRequest::confirmed_as(fixture.machine.id(), snapshot, None),
            &CancelToken::new(),
            &taovm_application::NoopSnapshotCloneObserver,
        )
        .expect_err("nvram bytes must be included in the space gate");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(error.message().contains("空间不足"), "{}", error.message());
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before,
        "空间门禁拒绝不得创建目标机器"
    );
}

/// 预检缺文件必须在创建目标机器之前阻断，不能留下失败机器。
#[test]
fn clone_preflight_blocks_missing_boot_firmware_or_nvram_without_creating_a_machine() {
    for rel in ["boot", "firmware", "nvram"] {
        let fixture = Fixture::new(&format!("clone-missing-{rel}"));
        let snapshot = verified_snapshot(&fixture);
        let layout = fixture.layout();
        let path = match rel {
            "boot" => layout
                .boot_root(snapshot)
                .join("EFI")
                .join("stela")
                .join("stela.cfg"),
            "firmware" => layout.firmware_path(snapshot, "edk2-vars.fd"),
            _ => layout.nvram_path(snapshot),
        };
        std::fs::remove_file(&path).unwrap();
        let before = fixture.backend.list_machines().unwrap().machines.len();
        let readiness = fixture
            .store
            .clone_readiness(fixture.machine.id(), snapshot)
            .expect("readiness");
        assert!(
            !readiness.ready,
            "{rel} 缺失仍被放行：{:?}",
            readiness.blockers
        );
        let error = fixture
            .store
            .clone_from_snapshot(
                &SnapshotCloneRequest::confirmed_as(fixture.machine.id(), snapshot, None),
                &CancelToken::new(),
                &taovm_application::NoopSnapshotCloneObserver,
            )
            .expect_err("missing file must block");
        assert_eq!(
            error.code(),
            taovm_application::ServiceErrorCode::SnapshotBlocked
        );
        assert_eq!(
            fixture.backend.list_machines().unwrap().machines.len(),
            before,
            "{rel} 缺失时不得创建目标机器"
        );
    }
}

/// 克隆在目标机器建立后取消：错误必须带目标标识，目标机器与现场保留可定位。
#[test]
fn cancelled_clone_after_target_creation_reports_the_target_machine() {
    let fixture = Fixture::new("clone-cancel-target");
    let snapshot = verified_snapshot(&fixture);
    let cancel = CancelToken::new();
    let token = cancel.clone();
    let error = fixture
        .store
        .clone_from_snapshot(
            &SnapshotCloneRequest::confirmed_as(fixture.machine.id(), snapshot, None),
            &cancel,
            &CancelOnCloneCopy { token },
        )
        .expect_err("cancelled clone must fail");
    assert_eq!(error.code(), taovm_application::ServiceErrorCode::Cancelled);
    let target = error
        .target_machine()
        .expect("failed clone after target creation must carry target id");
    assert_ne!(target, fixture.machine.id());
    assert!(
        fixture
            .backend
            .list_machines()
            .unwrap()
            .machines
            .iter()
            .any(|machine| machine.id() == target),
        "目标机器必须保留并可见"
    );
    let status = fixture
        .store
        .clone_status(target)
        .unwrap()
        .expect("target journal");
    assert_eq!(status.state, SnapshotCloneState::Cancelled);
}

/// 后台 `snapshot_start_clone`（控制入口共用）必须真正跑完并回报目标机器。
#[test]
fn snapshot_start_clone_runs_in_the_background_and_reports_the_target() {
    let fixture = Fixture::new("clone-background");
    let snapshot = verified_snapshot(&fixture);
    let accepted = fixture
        .backend
        .snapshot_start_clone(
            SnapshotCloneRequest::confirmed_as(fixture.machine.id(), snapshot, None),
            Some("test-client".to_owned()),
        )
        .expect("accepted clone");
    assert_eq!(accepted.machine_id, fixture.machine.id());
    let mut outcome = None;
    for _ in 0..500 {
        if let Some(last) = fixture
            .backend
            .snapshot_observation(fixture.machine.id())
            .unwrap()
            .last
        {
            outcome = Some(last);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let outcome = outcome.expect("clone must finish");
    assert_eq!(
        outcome.state,
        taovm_application::SnapshotRunState::Succeeded,
        "{outcome:?}"
    );
    assert_eq!(outcome.task_id, accepted.task_id);
    assert_eq!(
        outcome.task_kind,
        taovm_application::SnapshotTaskKind::Clone
    );
    let target = outcome.target_machine_id.expect("target machine id");
    assert_ne!(target, fixture.machine.id());
    assert!(
        fixture
            .backend
            .list_machines()
            .unwrap()
            .machines
            .iter()
            .any(|machine| machine.id() == target),
        "目标机器必须出现在列表里"
    );
}

#[test]
fn clone_is_blocked_before_explicit_verification_and_creates_no_machine() {
    let fixture = Fixture::new("clone-unverified");
    let entry = fixture
        .create(
            SnapshotCreateRequest::with_label(fixture.machine.id(), "未校验"),
            &CancelToken::new(),
        )
        .expect("snapshot create");
    let before = fixture.backend.list_machines().unwrap().machines.len();
    let readiness = fixture
        .store
        .clone_readiness(fixture.machine.id(), entry.id)
        .expect("readiness");
    assert!(!readiness.ready);
    let error = fixture
        .store
        .clone_from_snapshot(
            &SnapshotCloneRequest::confirmed_as(fixture.machine.id(), entry.id, None),
            &CancelToken::new(),
            &taovm_application::NoopSnapshotCloneObserver,
        )
        .expect_err("unverified snapshot must be refused");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before
    );
}

/// 未确认的请求不写任何东西；确认是结构性的，不靠界面记得。
#[test]
fn clone_requires_explicit_confirmation() {
    let fixture = Fixture::new("clone-confirm");
    let snapshot = verified_snapshot(&fixture);
    let before = fixture.backend.list_machines().unwrap().machines.len();
    let error = fixture
        .store
        .clone_from_snapshot(
            &SnapshotCloneRequest::new(fixture.machine.id(), snapshot),
            &CancelToken::new(),
            &taovm_application::NoopSnapshotCloneObserver,
        )
        .expect_err("unconfirmed clone must be refused");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before
    );
}

/// 清单/引导卷里的路径片段必须被拒绝，不能借克隆写出机器目录。
#[test]
fn clone_path_and_link_guards_reject_escape_forms() {
    for name in [
        "../system.raw",
        "C:/system.raw",
        "a\\b",
        "a/../b",
        "a//b",
        ".. ",
        ".. .",
        "...",
        "CON",
        "NUL.txt",
        "COM1",
        "LPT9",
        "COM¹",
        "EFI/ .. /x",
        "EFI/a<b",
        "EFI/a>b",
        "EFI/a\"b",
        "EFI/a|b",
        "EFI/a?b",
        "EFI/a*b",
    ] {
        assert!(super::clone::clone_disk_name(name).is_err(), "{name}");
        assert!(super::clone::clone_relative_name(name).is_err(), "{name}");
    }
    let too_long = format!("EFI/{}/stela.cfg", "a".repeat(250));
    assert!(super::clone::clone_relative_name(&too_long).is_err());
    let too_many_segments = format!("EFI/{}/stela.cfg", vec!["a"; 130].join("/"));
    assert!(super::clone::clone_relative_name(&too_many_segments).is_err());
    assert!(super::clone::clone_disk_name("system.raw").is_ok());
    assert!(super::clone::clone_relative_name("EFI/stela/stela.cfg").is_ok());
    assert!(super::clone::clone_relative_name("EFI/../x").is_err());
    assert!(super::clone::clone_relative_name("COM10/x").is_ok());
}

/// 进入便携复制阶段后立刻取消，用来稳定制造未完成导出/导入现场。
struct CancelOnPortableCopy {
    token: CancelToken,
}

impl SnapshotObserver for CancelOnPortableCopy {
    /// 首次看到真实字节后置位取消；适配器会在下一个块边界停下。
    fn observe(&self, progress: SnapshotProgress) {
        if progress.phase == SnapshotPhase::Copying && progress.bytes_done > 0 {
            self.token.cancel();
        }
    }
}

/// 从便携包原始字节里解析公开清单 JSON；测试只验证包契约，不调用产品解析器。
fn portable_manifest_json(path: &Path) -> serde_json::Value {
    let bytes = std::fs::read(path).expect("portable bytes");
    assert!(bytes.len() >= 52, "package header");
    assert_eq!(&bytes[..8], b"TAOVMPKG");
    let manifest_len = u64::from_le_bytes(bytes[12..20].try_into().unwrap()) as usize;
    serde_json::from_slice(&bytes[52..52 + manifest_len]).expect("manifest json")
}

/// 重算引导卷目录摘要与总字节，使恶意的 Windows 别名/设备名路径测试与清单自洽。
fn recompute_boot_digest(manifest: &mut serde_json::Value) {
    let files = manifest["boot_volume"]["files"]
        .as_array_mut()
        .expect("boot files");
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    for file in files {
        let name = file["name"].as_str().expect("boot file name");
        let bytes = file["bytes"].as_u64().expect("boot file bytes");
        let sha = file["sha256"].as_str().expect("boot file sha");
        hasher.update(name.as_bytes());
        hasher.update([0]);
        hasher.update(bytes.to_le_bytes());
        hasher.update(sha.as_bytes());
        hasher.update([0]);
        total = total.saturating_add(bytes);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    manifest["boot_volume"]["bytes"] = serde_json::json!(total);
    manifest["boot_volume"]["sha256"] = serde_json::json!(hex);
}

/// 改写便携包清单并同步更新固定头摘要；用于验证恶意/损坏包在写目标前被拒。
fn rewrite_portable_manifest(path: &Path, mutate: impl FnOnce(&mut serde_json::Value)) {
    let bytes = std::fs::read(path).expect("portable bytes");
    let old_len = u64::from_le_bytes(bytes[12..20].try_into().unwrap()) as usize;
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&bytes[52..52 + old_len]).expect("manifest json");
    mutate(&mut manifest);
    let new_manifest = serde_json::to_vec_pretty(&manifest).unwrap();
    let digest: [u8; 32] = Sha256::digest(&new_manifest).into();
    let payload = &bytes[52 + old_len..];
    let mut rewritten = Vec::with_capacity(52 + new_manifest.len() + payload.len());
    rewritten.extend_from_slice(b"TAOVMPKG");
    rewritten.extend_from_slice(&1_u32.to_le_bytes());
    rewritten.extend_from_slice(&(new_manifest.len() as u64).to_le_bytes());
    rewritten.extend_from_slice(&digest);
    rewritten.extend_from_slice(&new_manifest);
    rewritten.extend_from_slice(payload);
    std::fs::write(path, rewritten).unwrap();
}

/// 递归复制测试自建的运行时文件树到新数据根（只操作隔离临时根）。
fn copy_test_tree(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).unwrap();
    for entry in std::fs::read_dir(source).unwrap().flatten() {
        let target = destination.join(entry.file_name());
        let metadata = entry.metadata().unwrap();
        if metadata.is_dir() {
            copy_test_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// 把源机锁定的运行时文件树按同一身份复制到新数据根并登记新 RuntimeId。
///
/// 真实设置页导入/校验运行时总会生成新的本地 `RuntimeId`，且目标机预检必须重新
/// 读取本机清单与关键文件。这里显式复制完整运行时目录并用新随机 ID 登记，避免
/// 伪造源 UUID 或只登记空壳描述绕过“跨数据根按身份重新核对运行时”。
fn register_runtime_from_lock(
    backend: &ManagerBackend,
    lock: &taovm_domain::RuntimeLock,
    source_runtime_dir: &Path,
    install_rel: &str,
) -> taovm_domain::RuntimeId {
    let local_id = taovm_domain::RuntimeId::new_v4();
    assert_ne!(local_id, lock.runtime);
    let destination = backend.store.data_root().runtimes_dir().join(install_rel);
    copy_test_tree(source_runtime_dir, &destination);
    let descriptor = taovm_domain::RuntimeDescriptor {
        id: local_id,
        kind: lock.kind,
        version: lock.version.clone(),
        build: lock.build.clone(),
        api: lock.api.clone(),
        channel: taovm_domain::RuntimeChannel::Custom,
        manifest_sha256: lock.manifest_sha256.clone(),
        install_rel: install_rel.to_owned(),
        verified: true,
        registered_at: Timestamp::from_millis(1),
    };
    backend
        .service
        .register_runtime(descriptor, &CancelToken::new())
        .expect("register matching runtime");
    local_id
}

/// 构造一个已导出并验证过的便携包路径。
fn exported_package(fixture: &Fixture, name: &str) -> (SnapshotId, PathBuf) {
    let snapshot = verified_snapshot(fixture);
    let destination = fixture.root.path().join(name);
    let report = fixture
        .store
        .portable_export(
            &SnapshotPortableExportRequest::confirmed_as(
                fixture.machine.id(),
                snapshot,
                destination.to_string_lossy().as_ref(),
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("portable export");
    assert!(report.package_bytes > 0);
    assert!(destination.is_file());
    (snapshot, destination)
}

/// 导出必须拒绝未确认请求与已存在目标，包内不得带身份、宿主路径或不可移植状态。
#[test]
fn portable_export_is_explicit_sanitized_and_never_overwrites() {
    // 候选基线新增的宿主授权位必须在统一投影里清除，不能随便携包带入目标机。
    let mut authorized = spec("带宿主授权的投影");
    authorized.clipboard_images = true;
    authorized.guest_tools = true;
    authorized.ubuntu_tools_network = true;
    let clean = authorized.portable_copy_spec();
    assert!(!clean.clipboard_images);
    assert!(!clean.ubuntu_tools_network);
    assert!(!clean.guest_tools);
    let fixture = Fixture::new("portable-export-sanitized");
    let snapshot = verified_snapshot(&fixture);
    let destination = fixture.root.path().join("machine.taovm-portable");
    let error = fixture
        .store
        .portable_export(
            &SnapshotPortableExportRequest::new(
                fixture.machine.id(),
                snapshot,
                destination.to_string_lossy().as_ref(),
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("unconfirmed export must fail");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(!destination.exists(), "未确认导出不能创建包");

    let report = fixture
        .store
        .portable_export(
            &SnapshotPortableExportRequest::confirmed_as(
                fixture.machine.id(),
                snapshot,
                destination.to_string_lossy().as_ref(),
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("export");
    assert_eq!(report.disk_sha256, {
        taovm_restore::fsx::sha256_file(&fixture.disk_path, None)
            .unwrap()
            .sha256
    });
    let raw = std::fs::read(&destination).unwrap();
    let manifest = portable_manifest_json(&destination);
    let manifest_text = serde_json::to_string(&manifest).unwrap();
    assert!(!manifest_text.contains(&fixture.machine.id().canonical()));
    assert!(!manifest_text.contains(&snapshot.canonical()));
    assert!(!manifest_text.contains(&fixture.root.path().to_string_lossy().to_string()));
    assert!(!manifest_text.contains("host_path"));
    assert!(manifest.get("snapshot_id").is_none());
    assert!(manifest.get("machine_id").is_none());
    assert_eq!(manifest["kind"], "taovm.portable-machine");
    assert_eq!(manifest["spec"]["guest_tools"], serde_json::json!(false));
    assert!(
        manifest["spec"]
            .get("clipboard_images")
            .is_none_or(|value| value == false)
    );
    assert!(
        manifest["spec"]
            .get("ubuntu_tools_network")
            .is_none_or(|value| value == false)
    );
    assert_eq!(manifest["spec"]["network"]["mode"], "nat");
    assert_eq!(manifest["spec"]["shares"], serde_json::json!([]));
    assert!(manifest["spec"].get("image").is_none());
    let payload_start = {
        let len = u64::from_le_bytes(raw[12..20].try_into().unwrap()) as usize;
        52 + len
    };
    assert!(raw.len() > payload_start);
    let disk_len = manifest["disk"]["bytes"].as_u64().unwrap() as usize;
    let embedded_disk_sha =
        taovm_restore::fsx::sha256_bytes(&raw[payload_start..payload_start + disk_len]);
    assert_eq!(
        embedded_disk_sha,
        manifest["disk"]["sha256"].as_str().unwrap()
    );

    // 已存在目标：即使内容完全相同也拒绝覆盖。
    let before = std::fs::read(&destination).unwrap();
    let error = fixture
        .store
        .portable_export(
            &SnapshotPortableExportRequest::confirmed_as(
                fixture.machine.id(),
                snapshot,
                destination.to_string_lossy().as_ref(),
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("existing target must be refused");
    assert!(error.message().contains("已存在"), "{}", error.message());
    assert_eq!(std::fs::read(&destination).unwrap(), before);
    // 原机与快照仍完整可用。
    assert_eq!(fixture.backend.list_machines().unwrap().machines.len(), 1);
    assert!(fixture.store.library(fixture.machine.id()).unwrap().entries[0].is_usable());
}

/// 取消导出必须在块边界停下：不发布半截目标包，原快照不变，重试可完整发布。
#[test]
fn portable_export_cancel_leaves_no_target_and_retry_succeeds() {
    let fixture = Fixture::new("portable-export-cancel");
    let snapshot = verified_snapshot(&fixture);
    let destination = fixture.root.path().join("cancelled.taovm-portable");
    let cancel = CancelToken::new();
    let token = cancel.clone();
    let error = fixture
        .store
        .portable_export(
            &SnapshotPortableExportRequest::confirmed_as(
                fixture.machine.id(),
                snapshot,
                destination.to_string_lossy().as_ref(),
            ),
            &cancel,
            &CancelOnPortableCopy { token },
        )
        .expect_err("cancelled export must fail");
    assert_eq!(error.code(), taovm_application::ServiceErrorCode::Cancelled);
    assert!(!destination.exists(), "取消不能发布目标包");
    let entries: Vec<_> = std::fs::read_dir(fixture.root.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries
            .iter()
            .any(|name| name.starts_with(".taovm-export-")),
        "取消保留本次暂存现场: {entries:?}"
    );
    let report = fixture
        .store
        .portable_export(
            &SnapshotPortableExportRequest::confirmed_as(
                fixture.machine.id(),
                snapshot,
                destination.to_string_lossy().as_ref(),
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("retry after cancel");
    assert!(report.package_bytes > 0);
    assert!(destination.is_file());
}

/// 跨数据根导入：先证明缺本机已验证运行时会阻断且不建机，再按同身份登记运行时成功导入。
#[test]
fn portable_import_into_new_root_reverifies_runtime_and_keeps_source_untouched() {
    let source = Fixture::new("portable-cross-source");
    let (_, package) = exported_package(&source, "cross.taovm-portable");
    let package_bytes = std::fs::read(&package).unwrap();
    let source_machine = source
        .backend
        .service
        .get_machine(source.machine.id())
        .expect("source machine");
    let lock = source_machine
        .runtime()
        .cloned()
        .expect("source runtime lock");

    let target_root = TempRoot::new("portable-cross-target");
    let target_data = target_root.path().join("data");
    let copied_package = target_root.path().join("cross.taovm-portable");
    std::fs::write(&copied_package, &package_bytes).unwrap();
    let manager = Manager::open(target_data).expect("new data root");
    let backend = manager.backend_handle();

    let readiness = backend
        .snapshot_portable_import_readiness(copied_package.to_string_lossy().into_owned())
        .expect("readiness without runtime");
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| { blocker.code == SnapshotBlockerCode::RuntimeUnavailable })
    );
    let error = backend
        .snapshot_portable_import(
            SnapshotPortableImportRequest::confirmed_as(
                copied_package.to_string_lossy().into_owned(),
                None,
            ),
            &CancelToken::new(),
            Arc::new(RecordingObserver::default()),
        )
        .expect_err("missing runtime must block import");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(
        backend.list_machines().unwrap().machines.is_empty(),
        "缺运行时不得创建目标机器"
    );

    let source_descriptor = source
        .backend
        .service
        .list_runtimes()
        .expect("source runtimes")
        .get(lock.runtime)
        .cloned()
        .expect("source descriptor");
    let source_runtime_dir = source
        .backend
        .store
        .data_root()
        .runtimes_dir()
        .join(&source_descriptor.install_rel);
    let local_runtime_id = register_runtime_from_lock(
        &backend,
        &lock,
        &source_runtime_dir,
        &source_descriptor.install_rel,
    );
    assert_ne!(local_runtime_id, lock.runtime, "本地导入生成新的运行时 ID");
    let readiness = backend
        .snapshot_portable_import_readiness(copied_package.to_string_lossy().into_owned())
        .expect("readiness with runtime");
    assert!(readiness.ready, "{:?}", readiness.blockers);
    assert!(!readiness.image_reverified, "镜像绑定不随包继承");
    assert!(readiness.warnings.iter().any(|line| line.contains("镜像")));

    let report = backend
        .snapshot_portable_import(
            SnapshotPortableImportRequest::confirmed_as(
                copied_package.to_string_lossy().into_owned(),
                None,
            ),
            &CancelToken::new(),
            Arc::new(RecordingObserver::default()),
        )
        .expect("portable import");
    assert_ne!(report.target_machine_id, source.machine.id());
    assert!(
        report.target_name.contains("导入"),
        "{}",
        report.target_name
    );
    assert_eq!(
        report.disk_sha256,
        taovm_restore::fsx::sha256_file(&source.disk_path, None)
            .unwrap()
            .sha256
    );
    let machine = backend
        .service
        .get_machine(report.target_machine_id)
        .expect("target machine");
    assert!(!machine.spec().guest_tools);
    assert!(!machine.spec().clipboard_images);
    assert!(!machine.spec().ubuntu_tools_network);
    assert!(machine.spec().shares.is_empty());
    assert!(machine.spec().port_forwards.is_empty());
    assert!(machine.spec().image.is_none());
    assert_eq!(machine.spec().network, taovm_domain::NetworkMode::Nat);
    assert_eq!(machine.spec().guest, source_machine.spec().guest);
    assert_eq!(machine.spec().cpu_count, source_machine.spec().cpu_count);
    assert_eq!(machine.spec().memory_mib, source_machine.spec().memory_mib);
    assert_eq!(machine.spec().disk_gib, source_machine.spec().disk_gib);
    assert_eq!(machine.spec().display, source_machine.spec().display);
    assert_eq!(machine.spec().clipboard, source_machine.spec().clipboard);
    let bound = machine.runtime().expect("target runtime lock");
    assert_eq!(bound.runtime, local_runtime_id, "必须绑定本机运行时 ID");
    assert_ne!(bound.runtime, lock.runtime, "不得沿用包内运行时 UUID");
    assert_eq!(bound.kind, lock.kind);
    assert_eq!(bound.version, lock.version);
    assert_eq!(bound.build, lock.build);
    assert_eq!(bound.api, lock.api);
    assert_eq!(bound.manifest_sha256, lock.manifest_sha256);
    assert_eq!(bound.firmware, lock.firmware);
    assert_eq!(bound.firmware_digests, lock.firmware_digests);
    assert!(machine.session().is_none());
    assert!(machine.lease().is_none());

    let target_dir = backend
        .store
        .data_root()
        .machine_dir(report.target_machine_id)
        .unwrap();
    assert_eq!(
        std::fs::read(target_dir.join("recovery/install/system.raw")).unwrap(),
        source.disk_bytes
    );
    assert_eq!(
        std::fs::read(target_dir.join("recovery/install/installed-boot/EFI/stela/stela.cfg"))
            .unwrap(),
        b"build=26B131\n"
    );
    assert_eq!(
        std::fs::read(target_dir.join("recovery/firmware/edk2-vars.fd")).unwrap(),
        vec![0x11_u8; 65536]
    );
    assert_eq!(
        std::fs::read(target_dir.join("recovery/uefi-vars.fd")).unwrap(),
        vec![0x22_u8; 65536]
    );
    let nvram_identity = target_dir.join("recovery/uefi-vars.fd.taovm-id");
    assert!(
        taovm_restore::fsx::same_file_handles(
            &std::fs::File::open(target_dir.join("recovery/uefi-vars.fd")).unwrap(),
            &std::fs::File::open(&nvram_identity).unwrap()
        )
        .unwrap(),
        "导入 NVRAM 必须建立新身份链接"
    );
    let status = backend
        .snapshot_portable_import_status(report.target_machine_id)
        .unwrap()
        .expect("import journal");
    assert_eq!(status.state, SnapshotPortableState::Complete);
    assert!(
        super::portable::import_start_blocker(backend.store.data_root(), report.target_machine_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(std::fs::read(&copied_package).unwrap(), package_bytes);
    assert_eq!(std::fs::read(&package).unwrap(), package_bytes);
}

/// 导入必须预检损坏/恶意清单：路径逃逸、身份不一致或非法字段都在建机前拒绝。
#[test]
fn portable_import_rejects_malicious_paths_and_identity_before_creating_machine() {
    for (tag, mutate, expected) in [
        (
            "disk-path",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["disk"]["name"] = serde_json::json!("../escape");
            }) as Box<dyn FnOnce(&mut serde_json::Value)>,
            SnapshotBlockerCode::PortablePathUnsafe,
        ),
        (
            "boot-path",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["boot_volume"]["files"][0]["name"] = serde_json::json!("../escape");
            }),
            SnapshotBlockerCode::PortablePathUnsafe,
        ),
        (
            "non-portable-state",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["spec"]["guest_tools"] = serde_json::json!(true);
            }),
            SnapshotBlockerCode::PortableInvalid,
        ),
        (
            "identity-mismatch",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["runtime_lock"]["api"] = serde_json::json!("9.9.9");
            }),
            SnapshotBlockerCode::PortableIdentityMismatch,
        ),
        (
            "unsupported-family",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["spec"]["guest"]["family"] = serde_json::json!("linux");
                manifest["spec"]["guest"]["arch"] = serde_json::json!("x86_64");
            }),
            SnapshotBlockerCode::PortableInvalid,
        ),
        (
            "windows-alias-path",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["boot_volume"]["files"][0]["name"] =
                    serde_json::json!(".. /.. /.../Payload.bat");
                recompute_boot_digest(manifest);
            }),
            SnapshotBlockerCode::PortablePathUnsafe,
        ),
        (
            "windows-device-name",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["boot_volume"]["files"][0]["name"] = serde_json::json!("CON/NUL.txt");
                recompute_boot_digest(manifest);
            }),
            SnapshotBlockerCode::PortablePathUnsafe,
        ),
        (
            "windows-illegal-char-path",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["boot_volume"]["files"][0]["name"] =
                    serde_json::json!("EFI/stela/bad?name.cfg");
                recompute_boot_digest(manifest);
            }),
            SnapshotBlockerCode::PortablePathUnsafe,
        ),
        (
            "user-override-firmware-tamper",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["runtime_lock"]["firmware"] = serde_json::json!({
                    "source": "user_override",
                    "sha256": "a".repeat(64),
                    "label": "tampered.efi"
                });
                manifest["runtime_lock"]["firmware_digests"]["boot_efi"] =
                    serde_json::json!("a".repeat(64));
            }),
            SnapshotBlockerCode::PortableInvalid,
        ),
        (
            "boot-file-case-alias",
            Box::new(|manifest: &mut serde_json::Value| {
                let files = manifest["boot_volume"]["files"]
                    .as_array_mut()
                    .expect("boot files");
                let mut second = files[0].clone();
                second["name"] = serde_json::json!("efi/stela/stela.cfg");
                files.push(second);
                recompute_boot_digest(manifest);
            }),
            SnapshotBlockerCode::PortablePathUnsafe,
        ),
        (
            "boot-dir-case-alias",
            Box::new(|manifest: &mut serde_json::Value| {
                let directories = manifest["boot_volume"]["directories"]
                    .as_array_mut()
                    .expect("boot dirs");
                directories.push(serde_json::json!("efi"));
            }),
            SnapshotBlockerCode::PortablePathUnsafe,
        ),
        (
            "boot-parent-case-mix",
            Box::new(|manifest: &mut serde_json::Value| {
                let files = manifest["boot_volume"]["files"]
                    .as_array_mut()
                    .expect("boot files");
                let mut second = files[0].clone();
                second["name"] = serde_json::json!("efi/extras/note.txt");
                files.push(second);
                recompute_boot_digest(manifest);
            }),
            SnapshotBlockerCode::PortablePathUnsafe,
        ),
        (
            "runtime-kind-tamper",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["runtime"]["kind"] = serde_json::json!("tampered-runtime");
            }),
            SnapshotBlockerCode::RuntimeUnavailable,
        ),
        (
            "runtime-commit-tamper",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["runtime"]["commit"] = serde_json::json!("tampered-commit");
            }),
            SnapshotBlockerCode::RuntimeUnavailable,
        ),
        (
            "runtime-file-hash-tamper",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["runtime"]["files"]["qemu/bin/qemu-system-x86_64.exe"]["sha256"] =
                    serde_json::json!("f".repeat(64));
            }),
            SnapshotBlockerCode::RuntimeUnavailable,
        ),
        (
            "runtime-firmware-hash-tamper",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["runtime"]["files"]["firmware/edk2-code.fd"]["sha256"] =
                    serde_json::json!("e".repeat(64));
            }),
            SnapshotBlockerCode::RuntimeUnavailable,
        ),
        (
            "runtime-file-missing",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["runtime"]["files"]
                    .as_object_mut()
                    .unwrap()
                    .remove("firmware/edk2-code.fd");
            }),
            SnapshotBlockerCode::RuntimeUnavailable,
        ),
        (
            "lock-firmware-code-tamper",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["runtime_lock"]["firmware_digests"]["edk2_code"] =
                    serde_json::json!("d".repeat(64));
            }),
            SnapshotBlockerCode::RuntimeUnavailable,
        ),
        (
            "lock-firmware-vars-missing",
            Box::new(|manifest: &mut serde_json::Value| {
                manifest["runtime_lock"]["firmware_digests"]["edk2_vars"] = serde_json::Value::Null;
            }),
            SnapshotBlockerCode::RuntimeUnavailable,
        ),
    ] {
        let fixture = Fixture::new(&format!("portable-malicious-{tag}"));
        let (_, package) = exported_package(&fixture, "malicious.taovm-portable");
        rewrite_portable_manifest(&package, mutate);
        let before = fixture.backend.list_machines().unwrap().machines.len();
        let readiness = fixture
            .store
            .portable_import_readiness(package.to_string_lossy().as_ref())
            .expect("readiness");
        assert!(!readiness.ready, "{tag} 应被拒绝");
        assert!(
            readiness
                .blockers
                .iter()
                .any(|blocker| blocker.code == expected),
            "{tag}: {:?}",
            readiness.blockers
        );
        let error = fixture
            .store
            .portable_import(
                &SnapshotPortableImportRequest::confirmed_as(
                    package.to_string_lossy().into_owned(),
                    None,
                ),
                &CancelToken::new(),
                &RecordingObserver::default(),
            )
            .expect_err("malicious package must not import");
        assert_eq!(
            error.code(),
            taovm_application::ServiceErrorCode::SnapshotBlocked
        );
        assert_eq!(
            fixture.backend.list_machines().unwrap().machines.len(),
            before,
            "{tag} 不得创建目标机器"
        );
        assert!(
            !error
                .message()
                .contains(&fixture.root.path().to_string_lossy().to_string()),
            "{tag} 错误不得泄露宿主绝对路径"
        );
    }
}

/// 截断、头摘要错误与内容位翻转都按损坏处理；负载损坏时保留 failed 目标现场。
#[test]
fn portable_import_reports_truncation_and_payload_damage_honestly() {
    // 截断包在预检阶段直接阻断，不建目标。
    let fixture = Fixture::new("portable-truncated");
    let (_, package) = exported_package(&fixture, "truncated.taovm-portable");
    let bytes = std::fs::read(&package).unwrap();
    std::fs::write(&package, &bytes[..bytes.len() - 1]).unwrap();
    let before = fixture.backend.list_machines().unwrap().machines.len();
    let readiness = fixture
        .store
        .portable_import_readiness(package.to_string_lossy().as_ref())
        .expect("readiness");
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| { blocker.code == SnapshotBlockerCode::PortableInvalid })
    );
    let _ = fixture
        .store
        .portable_import(
            &SnapshotPortableImportRequest::confirmed_as(
                package.to_string_lossy().into_owned(),
                None,
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("truncated package must fail");
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before
    );

    // 头摘要被改动：同样在预检阻断。
    let fixture = Fixture::new("portable-header-bad");
    let (_, package) = exported_package(&fixture, "header-bad.taovm-portable");
    let mut bytes = std::fs::read(&package).unwrap();
    bytes[21] ^= 0xFF;
    std::fs::write(&package, bytes).unwrap();
    let readiness = fixture
        .store
        .portable_import_readiness(package.to_string_lossy().as_ref())
        .expect("readiness");
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| { blocker.code == SnapshotBlockerCode::PortableInvalid })
    );

    // 负载位翻转：写入目标后复制阶段摘要校验失败，目标保留为 failed 现场。
    let fixture = Fixture::new("portable-payload-damage");
    let (_, package) = exported_package(&fixture, "payload-bad.taovm-portable");
    let mut bytes = std::fs::read(&package).unwrap();
    let manifest_len = u64::from_le_bytes(bytes[12..20].try_into().unwrap()) as usize;
    let payload_start = 52 + manifest_len;
    bytes[payload_start + 1024] ^= 0xFF;
    std::fs::write(&package, bytes).unwrap();
    let before = fixture.backend.list_machines().unwrap().machines.len();
    let error = fixture
        .store
        .portable_import(
            &SnapshotPortableImportRequest::confirmed_as(
                package.to_string_lossy().into_owned(),
                None,
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("damaged payload must fail");
    let target = error
        .target_machine()
        .expect("failed import after target creation must carry target id");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotVerifyFailed
    );
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before + 1,
        "目标记录保留供定位现场"
    );
    let status = fixture
        .store
        .portable_import_status(target)
        .unwrap()
        .expect("failed journal");
    assert_eq!(status.state, SnapshotPortableState::Failed);
    assert!(
        super::portable::import_start_blocker(fixture.backend.store.data_root(), target)
            .unwrap()
            .is_some(),
        "失败导入不得被启动门禁放行"
    );
    assert!(
        fixture
            .backend
            .store
            .data_root()
            .machine_dir(target)
            .unwrap()
            .exists()
    );
}

/// 导入在目标建立后取消：错误带目标标识，现场为 cancelled，重试使用新的 UUID。
#[test]
fn portable_import_cancel_reports_target_and_retry_uses_new_uuid() {
    let fixture = Fixture::new("portable-import-cancel");
    let (_, package) = exported_package(&fixture, "cancel-import.taovm-portable");
    let cancel = CancelToken::new();
    let token = cancel.clone();
    let error = fixture
        .store
        .portable_import(
            &SnapshotPortableImportRequest::confirmed_as(
                package.to_string_lossy().into_owned(),
                None,
            ),
            &cancel,
            &CancelOnPortableCopy { token },
        )
        .expect_err("cancelled import must fail");
    assert_eq!(error.code(), taovm_application::ServiceErrorCode::Cancelled);
    let target = error
        .target_machine()
        .expect("target id on cancelled import");
    assert_ne!(target, fixture.machine.id());
    let status = fixture
        .store
        .portable_import_status(target)
        .unwrap()
        .expect("cancelled journal");
    assert_eq!(status.state, SnapshotPortableState::Cancelled);
    assert!(
        super::portable::import_start_blocker(fixture.backend.store.data_root(), target)
            .unwrap()
            .is_some()
    );
    let report = fixture
        .store
        .portable_import(
            &SnapshotPortableImportRequest::confirmed_as(
                package.to_string_lossy().into_owned(),
                None,
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("retry import");
    assert_ne!(report.target_machine_id, target);
    assert_ne!(report.target_machine_id, fixture.machine.id());
    let names: Vec<String> = fixture
        .backend
        .list_machines()
        .unwrap()
        .machines
        .iter()
        .map(|machine| machine.name().as_str().to_owned())
        .collect();
    assert_eq!(names.len(), 3);
    let unique: std::collections::BTreeSet<_> = names.iter().collect();
    assert_eq!(unique.len(), names.len(), "名称不得覆盖同名机器: {names:?}");
}

/// 预检取消必须是 Err(Cancelled) 而不是“运行时不可用”阻断；长摘要结束后
/// 到达的取消也不能返回 ready 或弹出确认。
#[test]
fn portable_readiness_cancellation_is_an_error_not_a_blocker() {
    let fixture = Fixture::new("portable-readiness-cancel");
    let (_, package) = exported_package(&fixture, "readiness-cancel.taovm-portable");
    let before = fixture.backend.list_machines().unwrap().machines.len();

    // 运行时核验返回 Cancelled：必须原样上抛，不得包装成 RuntimeUnavailable 阻断。
    let cancel = CancelToken::new();
    let cancel_in_hook = cancel.clone();
    super::portable::set_readiness_test_hooks(
        Some(Box::new(move || cancel_in_hook.cancel())),
        None,
    );
    let error = fixture
        .store
        .portable_import_readiness_cancellable(package.to_string_lossy().as_ref(), &cancel)
        .expect_err("cancelled runtime verification must return Cancelled");
    assert_eq!(error.code(), taovm_application::ServiceErrorCode::Cancelled);

    // 摘要刚完成才取消：末段检查必须阻止返回值变成 ready。
    let cancel = CancelToken::new();
    let cancel_in_hook = cancel.clone();
    super::portable::set_readiness_test_hooks(
        None,
        Some(Box::new(move || cancel_in_hook.cancel())),
    );
    let error = fixture
        .store
        .portable_import_readiness_cancellable(package.to_string_lossy().as_ref(), &cancel)
        .expect_err("late cancel must still stop readiness");
    assert_eq!(error.code(), taovm_application::ServiceErrorCode::Cancelled);
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before,
        "取消预检不得创建任何机器"
    );
}

/// 本地运行时文件被替换或目录缺失时，导入预检必须重新核验并拒绝建机。
#[test]
fn portable_import_verifies_local_runtime_files_and_blocks_tamper() {
    let fixture = Fixture::new("portable-local-runtime-tamper");
    let (_, package) = exported_package(&fixture, "local-runtime-tamper.taovm-portable");
    let descriptor = fixture.backend.service.list_runtimes().unwrap().runtimes()[0].clone();
    let runtime_dir = fixture
        .backend
        .store
        .data_root()
        .runtimes_dir()
        .join(&descriptor.install_rel);
    let before = fixture.backend.list_machines().unwrap().machines.len();
    // 先篡改本地 QEMU 文件内容（与清单摘要不符）。
    std::fs::write(
        runtime_dir.join("qemu/bin/qemu-system-x86_64.exe"),
        vec![0x99_u8; 1024],
    )
    .unwrap();
    let readiness = fixture
        .store
        .portable_import_readiness(package.to_string_lossy().as_ref())
        .expect("readiness");
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| { blocker.code == SnapshotBlockerCode::RuntimeUnavailable })
    );
    let error = fixture
        .store
        .portable_import(
            &SnapshotPortableImportRequest::confirmed_as(
                package.to_string_lossy().into_owned(),
                None,
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("tampered local runtime must block import");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before,
        "本地运行时未通过核验时不得创建目标机器"
    );
    // 可取消预检：预先取消时不能读运行时或建机，导入同样返回 Cancelled。
    let cancelled = CancelToken::new();
    cancelled.cancel();
    let error = fixture
        .store
        .portable_import_readiness_cancellable(package.to_string_lossy().as_ref(), &cancelled)
        .expect_err("cancelled readiness must stop");
    assert_eq!(error.code(), taovm_application::ServiceErrorCode::Cancelled);
    let error = fixture
        .store
        .portable_import(
            &SnapshotPortableImportRequest::confirmed_as(
                package.to_string_lossy().into_owned(),
                None,
            ),
            &cancelled,
            &RecordingObserver::default(),
        )
        .expect_err("cancelled import must not create a target");
    assert_eq!(error.code(), taovm_application::ServiceErrorCode::Cancelled);
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before,
        "取消预检/导入不得创建目标机器"
    );
    // 再移除整个本地运行时目录：仍必须 fail closed。
    std::fs::remove_dir_all(&runtime_dir).unwrap();
    let readiness = fixture
        .store
        .portable_import_readiness(package.to_string_lossy().as_ref())
        .expect("readiness");
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| { blocker.code == SnapshotBlockerCode::RuntimeUnavailable })
    );
}

/// 目标数据根的 machines 目录被替换成外部 junction 时，预检与导入都必须拒绝
/// 建机，且不能在外部根目录里留下目标文件。
#[test]
fn portable_import_rejects_linked_target_root_before_creating_machine() {
    let fixture = Fixture::new("portable-linked-target-root");
    let (_, package) = exported_package(&fixture, "linked-target.taovm-portable");
    let data_root = fixture.backend.store.data_root().clone();
    let machines = data_root.machines_dir().to_path_buf();
    let external = fixture.root.path().join("external-machines");
    std::fs::rename(&machines, &external).unwrap();
    make_directory_link(&external, &machines);
    let before = fixture.backend.list_machines().unwrap().machines.len();
    let readiness = fixture
        .store
        .portable_import_readiness(package.to_string_lossy().as_ref())
        .expect("readiness");
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| { blocker.code == SnapshotBlockerCode::PortablePathUnsafe })
    );
    let error = fixture
        .store
        .portable_import(
            &SnapshotPortableImportRequest::confirmed_as(
                package.to_string_lossy().into_owned(),
                None,
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("linked machines root must block import");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before,
        "不得在外链根创建新机器记录"
    );
    assert_eq!(
        std::fs::read_dir(&external).unwrap().flatten().count(),
        1,
        "外部根中只能保留原有机器目录，不得多出导入目标"
    );
    #[cfg(windows)]
    std::fs::remove_dir(&machines).unwrap();
    #[cfg(unix)]
    std::fs::remove_file(&machines).unwrap();
    std::fs::rename(&external, &machines).unwrap();
}

/// 空间门禁必须在写导出暂存/创建导入目标之前拒绝；两类入口都覆盖。
#[test]
fn portable_space_gates_block_before_writing_or_creating_target() {
    let fixture = Fixture::new("portable-space");
    let snapshot = verified_snapshot(&fixture);
    let tight_limits = CopyLimits {
        reserve_bytes: 0,
        chunk_bytes: 256 * 1024,
        free_override: Some(1024),
    };
    let tight = SnapshotStore::new(
        fixture.backend.store.data_root().clone(),
        fixture.backend.service.clone(),
        Arc::new(SystemClock),
    )
    .with_probe(Arc::new(|_| ProcessProbe::NotRunning), tight_limits);
    let destination = fixture.root.path().join("no-space.taovm-portable");
    let error = tight
        .portable_export(
            &SnapshotPortableExportRequest::confirmed_as(
                fixture.machine.id(),
                snapshot,
                destination.to_string_lossy().as_ref(),
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("export space gate");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(error.message().contains("空间不足"), "{}", error.message());
    assert!(!destination.exists());
    let leftovers: Vec<_> = std::fs::read_dir(fixture.root.path())
        .unwrap()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".taovm-export-")
        })
        .collect();
    assert!(leftovers.is_empty(), "空间拒绝前不能建立暂存包");

    let (_, package) = exported_package(&fixture, "space-import.taovm-portable");
    let manifest = portable_manifest_json(&package);
    let disk = manifest["disk"]["bytes"].as_u64().unwrap();
    let boot = manifest["boot_volume"]["bytes"].as_u64().unwrap();
    let firmware = manifest["firmware_vars"]["bytes"].as_u64().unwrap();
    let nvram = manifest["nvram"]["bytes"].as_u64().unwrap();
    let required = disk + boot + firmware + nvram;
    let import_tight = CopyLimits {
        reserve_bytes: 0,
        chunk_bytes: 256 * 1024,
        free_override: Some(required - 1),
    };
    let store = SnapshotStore::new(
        fixture.backend.store.data_root().clone(),
        fixture.backend.service.clone(),
        Arc::new(SystemClock),
    )
    .with_probe(Arc::new(|_| ProcessProbe::NotRunning), import_tight);
    let before = fixture.backend.list_machines().unwrap().machines.len();
    let readiness = store
        .portable_import_readiness(package.to_string_lossy().as_ref())
        .expect("import readiness");
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| { blocker.code == SnapshotBlockerCode::PortableSpaceInsufficient })
    );
    let error = store
        .portable_import(
            &SnapshotPortableImportRequest::confirmed_as(
                package.to_string_lossy().into_owned(),
                None,
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("import space gate");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(error.message().contains("空间不足"), "{}", error.message());
    assert_eq!(
        fixture.backend.list_machines().unwrap().machines.len(),
        before,
        "空间不足不得创建目标机器"
    );
}

/// 导入中断现场在重开时收敛为 failed，保留目标且启动门禁继续阻断。
#[test]
fn portable_interrupted_import_is_failed_on_reopen_and_cannot_start() {
    let fixture = Fixture::new("portable-interrupted");
    let (_, package) = exported_package(&fixture, "interrupted.taovm-portable");
    let report = fixture
        .store
        .portable_import(
            &SnapshotPortableImportRequest::confirmed_as(
                package.to_string_lossy().into_owned(),
                None,
            ),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("import");
    let target_dir = fixture
        .backend
        .store
        .data_root()
        .machine_dir(report.target_machine_id)
        .unwrap();
    let journal_path = target_dir.join("portable/import.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&journal_path).unwrap()).unwrap();
    value["status"]["state"] = serde_json::json!("running");
    std::fs::write(&journal_path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(
        super::portable::reconcile_import_interrupted(
            fixture.backend.store.data_root(),
            report.target_machine_id,
            taovm_domain::Timestamp::from_millis(9),
        )
        .unwrap()
    );
    let status = fixture
        .store
        .portable_import_status(report.target_machine_id)
        .unwrap()
        .expect("journal");
    assert_eq!(status.state, SnapshotPortableState::Failed);
    assert_eq!(
        status.code.as_deref(),
        Some("TAOVM_SNAPSHOT_IMPORT_INTERRUPTED")
    );
    assert!(
        super::portable::import_start_blocker(
            fixture.backend.store.data_root(),
            report.target_machine_id
        )
        .unwrap()
        .is_some()
    );
    assert!(target_dir.exists());
    assert!(
        fixture
            .backend
            .list_machines()
            .unwrap()
            .machines
            .iter()
            .any(|machine| machine.id() == report.target_machine_id)
    );
}

/// 测试辅助：读取当前权威机器修订（绑定运行时后修订会推进）。
fn current_revision(fixture: &Fixture) -> u64 {
    fixture
        .backend
        .service
        .get_machine(fixture.machine.id())
        .unwrap()
        .revision()
}

/// 测试辅助：按快照标识取列表里的真实条目。
fn entry_by_id(fixture: &Fixture, id: SnapshotId) -> taovm_application::SnapshotEntry {
    fixture
        .store
        .library(fixture.machine.id())
        .unwrap()
        .entries
        .into_iter()
        .find(|entry| entry.id == id)
        .expect("snapshot entry")
}

/// 测试辅助：构造已确认的恢复请求，绑定当前机器修订与条目事实。
fn confirmed_restore(
    fixture: &Fixture,
    entry: &taovm_application::SnapshotEntry,
) -> SnapshotRestoreRequest {
    SnapshotRestoreRequest::for_entry(fixture.machine.id(), current_revision(fixture), entry)
        .expect("restore request")
        .confirm()
}

/// 测试辅助：构造已确认的删除请求。
fn confirmed_delete(
    fixture: &Fixture,
    entry: &taovm_application::SnapshotEntry,
) -> SnapshotDeleteRequest {
    SnapshotDeleteRequest::for_entry(fixture.machine.id(), current_revision(fixture), entry)
        .confirm()
}

/// 测试辅助：只给所有者加回写位，避免 Unix 上把测试文件放宽成 world-writable。
#[allow(clippy::permissions_set_readonly_false)]
fn test_writable_permissions(mut permissions: std::fs::Permissions) -> std::fs::Permissions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        permissions.set_mode(permissions.mode() | 0o200);
    }
    #[cfg(not(unix))]
    {
        permissions.set_readonly(false);
    }
    permissions
}

/// 测试辅助：解除只读属性并写入（模拟快照/现存文件被外部替换或写入）。
fn write_over_readonly(path: &Path, bytes: &[u8]) {
    let metadata = std::fs::symlink_metadata(path).expect("metadata");
    if metadata.permissions().readonly() {
        let permissions = test_writable_permissions(metadata.permissions());
        std::fs::set_permissions(path, permissions).expect("clear readonly");
    }
    std::fs::write(path, bytes).expect("write file");
}

/// 测试辅助：删除文件前解除只读属性。
fn remove_file_force(path: &Path) {
    let metadata = std::fs::symlink_metadata(path).expect("metadata");
    if metadata.permissions().readonly() {
        let permissions = test_writable_permissions(metadata.permissions());
        std::fs::set_permissions(path, permissions).expect("clear readonly");
    }
    std::fs::remove_file(path).expect("remove file");
}

/// 测试辅助：两个路径是否同一文件对象（硬链接/同对象）。
fn same_file(left: &Path, right: &Path) -> bool {
    let left = std::fs::File::open(left).expect("open left");
    let right = std::fs::File::open(right).expect("open right");
    taovm_restore::fsx::same_file_handles(&left, &right).expect("file identity")
}

/// 测试辅助：在合成根内创建目录 junction（Windows）/symlink（其它平台）。
fn make_directory_link(target: &Path, link: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        if std::os::windows::fs::symlink_dir(target, link).is_ok() {
            return;
        }
        // 无符号链接权限时使用目录 junction；用 raw_arg 传一条完整命令行，避免
        // Rust 对含空格的单个参数再次转义破坏 mklink 的 Link/Target 位置。
        let command = format!("mklink /J \"{}\" \"{}\"", link.display(), target.display());
        let output = std::process::Command::new("cmd")
            .arg("/C")
            .raw_arg(command)
            .output()
            .expect("mklink must run");
        assert!(
            output.status.success(),
            "junction creation failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("symlink");
    }
}

/// 短路径基目录与长路径目标必须在同一规范化基准上比较；两个方向都保留原始
/// 子路径逐段检查，尚不存在的叶子也不能因此被误报为越界。
#[test]
fn path_chain_accepts_mixed_short_and_long_forms() {
    let root = TempRoot::new("path-chain-short-long");
    let base = root.path().join("machine");
    std::fs::create_dir_all(base.join("recovery")).unwrap();
    let canonical_base = std::fs::canonicalize(&base).unwrap();
    let canonical_target = canonical_base.join("recovery").join("missing-state.json");
    super::ensure_path_chain_no_links(&base, &canonical_target, "混合路径")
        .expect("raw base and canonical target must be accepted");

    let raw_target = base.join("recovery").join("missing-state.json");
    super::ensure_path_chain_no_links(&canonical_base, &raw_target, "混合路径")
        .expect("canonical base and raw target must be accepted");
}

/// 规范化不能掩盖基目录自身或机器内部的链接；即使链接目标仍在机器内也必须拒绝。
#[test]
fn path_chain_rejects_base_and_internal_links() {
    let root = TempRoot::new("path-chain-links");
    let real_base = root.path().join("real-machine");
    std::fs::create_dir_all(real_base.join("recovery")).unwrap();
    let linked_base = root.path().join("linked-machine");
    make_directory_link(&real_base, &linked_base);
    let canonical_target = std::fs::canonicalize(&linked_base)
        .unwrap()
        .join("recovery");
    let error = super::ensure_path_chain_no_links(&linked_base, &canonical_target, "链接基目录")
        .expect_err("the raw base link must be rejected before canonicalize");
    assert!(error.message().contains("真实目录"), "{error}");
    let _ = std::fs::remove_dir(&linked_base);

    let base = root.path().join("machine");
    let actual = base.join("actual");
    std::fs::create_dir_all(&actual).unwrap();
    let canonical_base = std::fs::canonicalize(&base).unwrap();
    let alias = canonical_base.join("alias");
    make_directory_link(&std::fs::canonicalize(&actual).unwrap(), &alias);
    let error =
        super::ensure_path_chain_no_links(&base, &alias.join("missing-state.json"), "内部链接")
            .expect_err("an internal link must not be hidden by canonical containment");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    let _ = std::fs::remove_dir(&alias);

    let real_parent = root.path().join("real-parent");
    let aliased_base = real_parent.join("machine");
    std::fs::create_dir_all(aliased_base.join("recovery")).unwrap();
    let alias_parent = root.path().join("alias-parent");
    make_directory_link(&real_parent, &alias_parent);
    let error = super::ensure_path_chain_no_links(
        &aliased_base,
        &alias_parent.join("machine").join("recovery"),
        "父级链接",
    )
    .expect_err("a junction above an otherwise real base alias must be rejected");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    let _ = std::fs::remove_dir(&alias_parent);
}

/// 就地恢复替换系统盘/引导卷/NVRAM，旧盘与旧启动链留在可找回的备份目录。
#[test]
fn restore_replaces_artifacts_and_keeps_old_disk_and_boot_chain() {
    let fixture = Fixture::new("restore-ok");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    assert!(entry.can_restore());

    // 改动当前系统盘（同长度）、引导卷与 NVRAM：恢复后应回到快照内容，改动前
    // 的内容保存在备份目录。固件模板保持受信内容（被替换时安装门禁会先阻断）。
    let old_disk = vec![0x77_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &old_disk);
    let boot_dir = fixture.machine_dir.join("recovery/install/installed-boot");
    std::fs::write(boot_dir.join("old-only.txt"), b"old boot marker").unwrap();
    let stela_path = boot_dir.join("EFI/stela/stela.cfg");
    write_over_readonly(&stela_path, b"build=old\n");
    let nvram_path = fixture.machine_dir.join("recovery/uefi-vars.fd");
    let old_nvram = vec![0x66_u8; 65536];
    write_over_readonly(&nvram_path, &old_nvram);
    let firmware_path = fixture.machine_dir.join("recovery/firmware/edk2-vars.fd");
    let old_firmware = vec![0x33_u8; 65536];
    write_over_readonly(&firmware_path, &old_firmware);

    let request = confirmed_restore(&fixture, &entry);
    let report = fixture
        .store
        .restore(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect("restore succeeds");
    assert_eq!(report.snapshot_id, snapshot);
    assert_eq!(report.disk_sha256, entry.checksum_sha256.clone().unwrap());
    assert_eq!(
        std::fs::read(&fixture.disk_path).unwrap(),
        fixture.disk_bytes
    );
    let install = fixture.machine_dir.join("recovery/install");
    assert!(
        same_file(&fixture.disk_path, &install.join("system.raw.taovm-id")),
        "恢复后系统盘必须与身份链接是同一对象"
    );
    assert_eq!(
        std::fs::read(boot_dir.join("EFI/stela/stela.cfg")).unwrap(),
        b"build=26B131\n"
    );
    assert!(
        !boot_dir.join("old-only.txt").exists(),
        "恢复替换了引导卷目录"
    );
    assert_eq!(
        std::fs::read(&firmware_path).unwrap(),
        vec![0x11_u8; 65536],
        "恢复把被替换的固件模板换回快照里的受信模板"
    );
    assert_eq!(std::fs::read(&nvram_path).unwrap(), vec![0x22_u8; 65536]);
    assert!(
        same_file(
            &nvram_path,
            &fixture.machine_dir.join("recovery/uefi-vars.fd.taovm-id")
        ),
        "恢复后 NVRAM 身份链接必须与新 NVRAM 一致"
    );

    let backup = fixture.machine_dir.join(&report.backup_relative);
    assert_eq!(std::fs::read(backup.join("system.raw")).unwrap(), old_disk);
    assert!(same_file(
        &backup.join("system.raw"),
        &backup.join("system.raw.taovm-id")
    ));
    assert_eq!(
        std::fs::read(backup.join("installed-boot/old-only.txt")).unwrap(),
        b"old boot marker"
    );
    assert_eq!(
        std::fs::read(backup.join("installed-boot/EFI/stela/stela.cfg")).unwrap(),
        b"build=old\n"
    );
    assert_eq!(
        std::fs::read(backup.join("uefi-vars.fd")).unwrap(),
        old_nvram
    );
    assert_eq!(
        std::fs::read(backup.join("firmware/edk2-vars.fd")).unwrap(),
        old_firmware,
        "旧固件模板也保留在备份目录"
    );
    assert!(backup.join("backup.json").exists());

    let status = fixture
        .store
        .restore_status(fixture.machine.id())
        .unwrap()
        .expect("restore status");
    assert_eq!(status.state, SnapshotRestoreState::Committed);
    assert_eq!(
        status.backup_relative.as_deref(),
        Some(report.backup_relative.as_str())
    );
    assert!(
        fixture
            .store
            .library(fixture.machine.id())
            .unwrap()
            .entries
            .iter()
            .any(|item| item.id == snapshot),
        "恢复不删除快照"
    );
    let readiness = fixture.store.readiness(fixture.machine.id()).unwrap();
    assert!(readiness.ready, "{:?}", readiness.blockers);
}

/// 恢复必须要求确认、绑定机/盘/快照/修订，并在快照被篡改时于写盘前失败。
#[test]
fn restore_requires_confirmation_binding_and_full_snapshot_verification() {
    let fixture = Fixture::new("restore-bind");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let original = std::fs::read(&fixture.disk_path).unwrap();
    let journal = fixture
        .machine_dir
        .join("recovery/snapshot-restore/journal.json");

    let unconfirmed =
        SnapshotRestoreRequest::for_entry(fixture.machine.id(), current_revision(&fixture), &entry)
            .unwrap();
    let error = fixture
        .store
        .restore(
            &unconfirmed,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("unconfirmed restore must fail");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(!journal.exists());
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), original);

    let mut stale = confirmed_restore(&fixture, &entry);
    stale.expected_machine_revision += 1;
    let error = fixture
        .store
        .restore(&stale, &CancelToken::new(), &RecordingObserver::default())
        .expect_err("stale revision must fail");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(!journal.exists());

    let mut wrong_disk = confirmed_restore(&fixture, &entry);
    wrong_disk.expected_disk_sha256 = "0".repeat(64);
    let error = fixture
        .store
        .restore(
            &wrong_disk,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("wrong snapshot digest binding must fail");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(!journal.exists());

    // 篡改快照盘内容：全量校验失败，现存系统盘不动、不创建恢复事务。
    let snapshot_disk = fixture.layout().disk_path(snapshot, "system.raw");
    let mut tampered = std::fs::read(&snapshot_disk).unwrap();
    tampered[0] ^= 0xFF;
    write_over_readonly(&snapshot_disk, &tampered);
    let request = confirmed_restore(&fixture, &entry);
    let error = fixture
        .store
        .restore(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect_err("tampered snapshot must fail");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotVerifyFailed,
        "{error}"
    );
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), original);
    assert!(!journal.exists());
}

/// 空间不足与锁被占用都在写事务前阻断；不会留下恢复目录或改动系统盘。
#[test]
fn restore_space_gate_and_locks_block_before_creating_a_transaction() {
    let fixture = Fixture::new("restore-gates");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let request = confirmed_restore(&fixture, &entry);
    let original = std::fs::read(&fixture.disk_path).unwrap();
    let journal = fixture
        .machine_dir
        .join("recovery/snapshot-restore/journal.json");

    let tight = SnapshotStore::new(
        fixture.backend.store.data_root().clone(),
        fixture.backend.service.clone(),
        Arc::new(SystemClock),
    )
    .with_probe(
        Arc::new(|_| ProcessProbe::NotRunning),
        CopyLimits {
            reserve_bytes: 0,
            chunk_bytes: 256 * 1024,
            free_override: Some(1024),
        },
    );
    let error = tight
        .restore(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect_err("insufficient space must block");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(!journal.exists());
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), original);

    let held_recovery = taovm_restore::store::RecoveryRunLock::acquire(&fixture.machine_dir)
        .expect("hold recovery lock");
    let error = fixture
        .store
        .restore(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect_err("recovery lock busy must block");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(!journal.exists());
    drop(held_recovery);

    let held_machine =
        taovm_infrastructure::FileOperationLock::new(fixture.backend.store.data_root().clone())
            .try_acquire(fixture.machine.id())
            .unwrap()
            .expect("hold machine lock");
    let error = fixture
        .store
        .restore(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect_err("machine lock busy must block");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(!journal.exists());
    drop(held_machine);
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), original);
}

/// 恢复拒绝与现存盘共享硬链接的快照副本，也拒绝快照目录中的重解析点。
#[test]
fn restore_refuses_hardlinked_snapshot_copy_and_reparse_points() {
    let fixture = Fixture::new("restore-hardlink");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let snapshot_disk = fixture.layout().disk_path(snapshot, "system.raw");
    remove_file_force(&snapshot_disk);
    std::fs::hard_link(&fixture.disk_path, &snapshot_disk).unwrap();
    let request = confirmed_restore(&fixture, &entry);
    let original = std::fs::read(&fixture.disk_path).unwrap();
    let error = fixture
        .store
        .restore(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect_err("hardlinked snapshot disk must be refused");
    assert!(
        error.message().contains("硬链接") || error.message().contains("同一文件对象"),
        "{error}"
    );
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), original);
    assert!(
        !fixture
            .machine_dir
            .join("recovery/snapshot-restore/journal.json")
            .exists()
    );

    let reparse = Fixture::new("restore-reparse");
    let snapshot = verified_snapshot(&reparse);
    let entry = entry_by_id(&reparse, snapshot);
    let victim = reparse.root.path().join("victim-dir");
    std::fs::create_dir_all(&victim).unwrap();
    let link = reparse.layout().boot_root(snapshot).join("linked-dir");
    make_directory_link(&victim, &link);
    let request = confirmed_restore(&reparse, &entry);
    let error = reparse
        .store
        .restore(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect_err("reparse point in snapshot must be refused");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    let _ = std::fs::remove_dir(&link);
    assert!(
        !reparse
            .machine_dir
            .join("recovery/snapshot-restore/journal.json")
            .exists()
    );
}

/// 提交阶段断电/崩溃后重开：按日志安全回退到旧系统盘与旧启动链，新副本保留在暂存。
#[test]
fn restore_commit_crash_rolls_back_old_disk_on_reopen() {
    let fixture = Fixture::new("restore-crash");
    let snapshot = verified_snapshot(&fixture);
    let old_disk = vec![0x44_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &old_disk);
    let boot_dir = fixture.machine_dir.join("recovery/install/installed-boot");
    std::fs::write(boot_dir.join("old-only.txt"), b"old boot marker").unwrap();
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Committing,
    );
    write_matching_precommit(&fixture, &journal);

    let txid = journal.txid.clone();
    let root = fixture.machine_dir.join("recovery/snapshot-restore");
    let staging = root.join("staging").join(&txid);
    let backup = root.join("backups").join(&txid);
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&backup).unwrap();

    // 模拟提交在“旧盘/旧身份已移入备份、新盘与新身份已放到目标、引导卷也已换新”
    // 之后断电：恢复日志处于 Committing。
    let install = fixture.machine_dir.join("recovery/install");
    let disk_id = install.join("system.raw.taovm-id");
    std::fs::rename(&fixture.disk_path, backup.join("system.raw")).unwrap();
    std::fs::rename(&disk_id, backup.join("system.raw.taovm-id")).unwrap();
    std::fs::copy(
        fixture.layout().disk_path(snapshot, "system.raw"),
        &fixture.disk_path,
    )
    .unwrap();
    std::fs::hard_link(&fixture.disk_path, &disk_id).unwrap();
    std::fs::rename(&boot_dir, backup.join("installed-boot")).unwrap();
    std::fs::create_dir_all(boot_dir.join("EFI/stela")).unwrap();
    std::fs::write(boot_dir.join("EFI/stela/stela.cfg"), b"build=new\n").unwrap();
    let firmware_path = fixture.machine_dir.join("recovery/firmware/edk2-vars.fd");
    let nvram_path = fixture.machine_dir.join("recovery/uefi-vars.fd");
    std::fs::create_dir_all(backup.join("firmware")).unwrap();
    std::fs::rename(&firmware_path, backup.join("firmware/edk2-vars.fd")).unwrap();
    std::fs::rename(&nvram_path, backup.join("uefi-vars.fd")).unwrap();
    std::fs::write(&firmware_path, vec![0x33_u8; 65536]).unwrap();
    std::fs::write(&nvram_path, vec![0x66_u8; 65536]).unwrap();

    assert!(
        fixture
            .machine_dir
            .join("recovery/snapshot-restore/precommit")
            .join(format!("{txid}.json"))
            .exists(),
        "真实捕获流程必须落盘提交前指印"
    );
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    assert!(
        super::restore::restore_start_blocker(
            fixture.backend.store.data_root(),
            fixture.machine.id()
        )
        .unwrap()
        .is_some(),
        "未结算的恢复事务必须阻断启动"
    );

    let status = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(100),
    )
    .expect("reconcile")
    .expect("status");
    assert_eq!(status.state, SnapshotRestoreState::RolledBack);
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), old_disk);
    assert!(same_file(&fixture.disk_path, &disk_id));
    assert_eq!(
        std::fs::read(boot_dir.join("old-only.txt")).unwrap(),
        b"old boot marker"
    );
    assert_eq!(
        std::fs::read(boot_dir.join("EFI/stela/stela.cfg")).unwrap(),
        b"build=26B131\n",
        "旧引导卷内容必须回退"
    );
    assert!(
        staging.join("displaced").exists(),
        "新副本保留在暂存 displaced 目录"
    );
    assert!(staging.join("displaced/installed-boot").exists());
    assert!(!backup.join("system.raw").exists(), "旧盘已回退到原位置");
    assert!(!backup.join("installed-boot").exists());
    assert_eq!(std::fs::read(&firmware_path).unwrap(), vec![0x11_u8; 65536]);
    assert_eq!(std::fs::read(&nvram_path).unwrap(), vec![0x22_u8; 65536]);
    let after = super::restore::read_journal(&fixture.machine_dir, fixture.machine.id())
        .unwrap()
        .unwrap();
    assert_eq!(after.phase, super::restore::RestoreJournalPhase::RolledBack);
    assert!(
        super::restore::restore_start_blocker(
            fixture.backend.store.data_root(),
            fixture.machine.id()
        )
        .unwrap()
        .is_none(),
        "回退完成后恢复启动"
    );
    let readiness = fixture.store.readiness(fixture.machine.id()).unwrap();
    assert!(readiness.ready, "{:?}", readiness.blockers);
}

/// 复制阶段中断只标记失败且不触碰现存盘；重开后可看到明确的未修改状态。
#[test]
fn restore_staging_crash_keeps_live_disk_unchanged() {
    let fixture = Fixture::new("restore-staging-crash");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let manifest = super::read_manifest(&fixture.layout().manifest_path(snapshot)).unwrap();
    let original = std::fs::read(&fixture.disk_path).unwrap();
    let txid = super::manifest::new_token();
    let staging = fixture
        .machine_dir
        .join("recovery/snapshot-restore/staging")
        .join(&txid);
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("system.raw"), b"partial staging").unwrap();
    let journal = super::restore::RestoreJournal {
        schema: 1,
        txid: txid.clone(),
        machine_id: fixture.machine.id(),
        snapshot_id: snapshot,
        snapshot_label: entry.label.clone(),
        machine_revision: current_revision(&fixture),
        manifest_sha256: manifest.digest().unwrap(),
        disk_sha256: manifest.disk.sha256.clone(),
        disk_bytes: manifest.disk.bytes,
        boot_bytes: manifest.boot_volume.as_ref().unwrap().bytes,
        firmware_bytes: manifest.firmware_vars.as_ref().unwrap().bytes,
        nvram_bytes: manifest.nvram.as_ref().unwrap().bytes,
        target_disk_relative: "recovery/install/system.raw".to_owned(),
        target_disk_identity_relative: "recovery/install/system.raw.taovm-id".to_owned(),
        target_boot_relative: "recovery/install/installed-boot".to_owned(),
        target_firmware_relative: "recovery/firmware/edk2-vars.fd".to_owned(),
        target_nvram_relative: "recovery/uefi-vars.fd".to_owned(),
        target_nvram_identity_relative: "recovery/uefi-vars.fd.taovm-id".to_owned(),
        target_disk_existed: true,
        target_disk_identity_existed: true,
        target_boot_existed: true,
        target_firmware_existed: true,
        target_nvram_existed: true,
        target_nvram_identity_existed: false,
        staging_relative: format!("recovery/snapshot-restore/staging/{txid}"),
        backup_relative: format!("recovery/snapshot-restore/backups/{txid}"),
        phase: super::restore::RestoreJournalPhase::Staging,
        message: None,
        hint: None,
        started_at: Timestamp::from_millis(1),
        updated_at: Timestamp::from_millis(2),
    };
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    let status = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(100),
    )
    .unwrap()
    .unwrap();
    assert_eq!(status.state, SnapshotRestoreState::Failed);
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), original);
    assert!(staging.join("system.raw").exists(), "暂存现场保留供诊断");
    let readiness = fixture.store.readiness(fixture.machine.id()).unwrap();
    assert!(readiness.ready, "{:?}", readiness.blockers);
}

/// 连续两次就地恢复：旧盘备份各自保留、旧事务日志归档映射仍可追溯。
#[test]
fn repeated_restores_keep_each_old_disk_backup_and_history() {
    let fixture = Fixture::new("restore-history");
    let first = verified_snapshot(&fixture);
    let first_entry = entry_by_id(&fixture, first);
    let disk_a_old = vec![0x44_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &disk_a_old);
    let report_one = fixture
        .store
        .restore(
            &confirmed_restore(&fixture, &first_entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("first restore");
    let txid_one = fixture
        .store
        .restore_status(fixture.machine.id())
        .unwrap()
        .unwrap()
        .txid;
    assert!(
        fixture
            .machine_dir
            .join(&report_one.backup_relative)
            .join("system.raw")
            .exists()
    );

    // 第二次快照记录当前盘（0x55）；随后写入 0x66，再恢复回 0x55。
    let disk_b_source = vec![0x55_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &disk_b_source);
    let second = fixture
        .create(
            SnapshotCreateRequest::with_label(fixture.machine.id(), "第二次基线"),
            &CancelToken::new(),
        )
        .expect("second snapshot");
    let verified = fixture
        .store
        .verify(
            fixture.machine.id(),
            second.id,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .unwrap();
    assert!(verified.ok);
    let second_entry = entry_by_id(&fixture, second.id);
    let disk_b_current = vec![0x66_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &disk_b_current);
    let report_two = fixture
        .store
        .restore(
            &confirmed_restore(&fixture, &second_entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("second restore");
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), disk_b_source);
    assert_ne!(report_one.backup_relative, report_two.backup_relative);
    assert_eq!(
        std::fs::read(
            fixture
                .machine_dir
                .join(&report_one.backup_relative)
                .join("system.raw")
        )
        .unwrap(),
        disk_a_old
    );
    assert_eq!(
        std::fs::read(
            fixture
                .machine_dir
                .join(&report_two.backup_relative)
                .join("system.raw")
        )
        .unwrap(),
        disk_b_current
    );
    let history = fixture
        .machine_dir
        .join("recovery/snapshot-restore/history")
        .join(format!("{txid_one}.json"));
    assert!(history.exists(), "上一份完成日志应归档保留备份映射");
    let status = fixture
        .store
        .restore_status(fixture.machine.id())
        .unwrap()
        .unwrap();
    assert_eq!(status.state, SnapshotRestoreState::Committed);
    assert_eq!(
        status.backup_relative.as_deref(),
        Some(report_two.backup_relative.as_str())
    );
}

/// 删除完整/未完成快照：回收目录树、保留当前系统盘与恢复备份，并释放配额。
#[test]
fn delete_removes_complete_and_incomplete_snapshots_without_touching_live_data() {
    let fixture = Fixture::new("delete-ok");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let live_before = std::fs::read(&fixture.disk_path).unwrap();
    let request = confirmed_delete(&fixture, &entry);
    let report = fixture
        .store
        .delete(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect("delete succeeds");
    assert_eq!(report.snapshot_id, snapshot);
    assert_eq!(report.label, entry.label);
    assert!(report.freed_bytes > 0);
    assert!(!fixture.layout().snapshot_dir(snapshot).exists());
    assert!(
        !fixture
            .machine_dir
            .join("recovery/snapshot-delete.json")
            .exists()
    );
    assert!(
        fixture
            .store
            .library(fixture.machine.id())
            .unwrap()
            .entries
            .is_empty()
    );
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), live_before);

    let (incomplete, _label) = fixture.cancelled_snapshot();
    let incomplete_entry = entry_by_id(&fixture, incomplete);
    let report = fixture
        .store
        .delete(
            &confirmed_delete(&fixture, &incomplete_entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("delete incomplete snapshot");
    assert_eq!(report.snapshot_id, incomplete);
    assert!(!fixture.layout().snapshot_dir(incomplete).exists());
    assert!(
        fixture
            .store
            .library(fixture.machine.id())
            .unwrap()
            .entries
            .is_empty()
    );
}

/// 删除需要确认与绑定核对；链接/重解析点与硬链接共享都被拒绝并保留现场。
#[test]
fn delete_requires_binding_and_refuses_links_and_hardlinks() {
    let fixture = Fixture::new("delete-guards");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let snapshot_dir = fixture.layout().snapshot_dir(snapshot);
    let unconfirmed =
        SnapshotDeleteRequest::for_entry(fixture.machine.id(), current_revision(&fixture), &entry);
    let error = fixture
        .store
        .delete(
            &unconfirmed,
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("unconfirmed delete must fail");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked
    );
    assert!(snapshot_dir.exists());

    let mut stale = confirmed_delete(&fixture, &entry);
    stale.expected_machine_revision += 1;
    assert!(
        fixture
            .store
            .delete(&stale, &CancelToken::new(), &RecordingObserver::default())
            .is_err()
    );
    let mut changed = confirmed_delete(&fixture, &entry);
    changed.expected_attempt += 1;
    assert!(
        fixture
            .store
            .delete(&changed, &CancelToken::new(), &RecordingObserver::default())
            .is_err()
    );
    assert!(snapshot_dir.exists());

    // 硬链接到现存系统盘：拒绝删除，快照与系统盘都保留。
    let snapshot_disk = snapshot_dir.join("system.raw");
    let original_snapshot_disk = std::fs::read(&snapshot_disk).unwrap();
    remove_file_force(&snapshot_disk);
    std::fs::hard_link(&fixture.disk_path, &snapshot_disk).unwrap();
    let error = fixture
        .store
        .delete(
            &confirmed_delete(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("hardlinked snapshot file must be refused for delete");
    assert!(
        error.message().contains("硬链接") || error.message().contains("同一文件对象"),
        "{error}"
    );
    assert!(snapshot_dir.exists());
    assert!(fixture.disk_path.exists());
    assert_eq!(
        std::fs::read(&fixture.disk_path).unwrap(),
        original_snapshot_disk
    );

    // 重解析点（junction/symlink）在快照目录内：拒绝删除并保留目标目录。
    let reparse = Fixture::new("delete-reparse");
    let snapshot = verified_snapshot(&reparse);
    let entry = entry_by_id(&reparse, snapshot);
    let snapshot_dir = reparse.layout().snapshot_dir(snapshot);
    let victim = reparse.root.path().join("victim-delete-dir");
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::write(victim.join("keep.txt"), b"user data").unwrap();
    let link = snapshot_dir.join("boot").join("linked-dir");
    make_directory_link(&victim, &link);
    let error = reparse
        .store
        .delete(
            &confirmed_delete(&reparse, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("reparse point in snapshot must be refused for delete");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    assert!(snapshot_dir.exists());
    assert_eq!(
        std::fs::read(victim.join("keep.txt")).unwrap(),
        b"user data"
    );
    let _ = std::fs::remove_dir(&link);
}

/// 删除事务断电重开：改名提交前保留快照；提交后继续回收墓碑并清理日志。
#[test]
fn delete_transaction_reconciles_before_and_after_rename_commit() {
    let fixture = Fixture::new("delete-crash");
    let first = verified_snapshot(&fixture);
    let first_entry = entry_by_id(&fixture, first);
    let snapshots_root = fixture.layout().root();
    let original = snapshots_root.join(first.canonical());
    let txid = super::manifest::new_token();
    let tombstone_name = format!(".deleting-{first}-{txid}");
    let journal = super::delete::DeleteJournal {
        schema: 1,
        txid,
        machine_id: fixture.machine.id(),
        snapshot_id: first,
        snapshot_label: first_entry.label.clone(),
        original_name: first.canonical(),
        tombstone_name: tombstone_name.clone(),
        disk_name: Some("system.raw".to_owned()),
        phase: super::delete::DeleteJournalPhase::Renaming,
        started_at: Timestamp::from_millis(1),
        updated_at: Timestamp::from_millis(2),
    };
    // 改名之前断电：原快照保留，日志被安全清理。
    taovm_restore::fsx::write_json_new(
        &super::delete::delete_journal_path(&fixture.machine_dir),
        &journal,
    )
    .unwrap();
    let notice = super::delete::reconcile_delete_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(10),
    )
    .unwrap()
    .expect("notice");
    assert!(notice.contains("保持原样"), "{notice}");
    assert!(original.exists());
    assert!(!super::delete::delete_journal_path(&fixture.machine_dir).exists());

    // 改名之后断电：墓碑已被改名，重开必须继续回收墓碑且不恢复为有效快照。
    let txid = super::manifest::new_token();
    let tombstone_name = format!(".deleting-{first}-{txid}");
    let tombstone = snapshots_root.join(&tombstone_name);
    std::fs::rename(&original, &tombstone).unwrap();
    let journal = super::delete::DeleteJournal {
        schema: 1,
        txid,
        machine_id: fixture.machine.id(),
        snapshot_id: first,
        snapshot_label: first_entry.label.clone(),
        original_name: first.canonical(),
        tombstone_name,
        disk_name: Some("system.raw".to_owned()),
        phase: super::delete::DeleteJournalPhase::Deleting,
        started_at: Timestamp::from_millis(3),
        updated_at: Timestamp::from_millis(4),
    };
    taovm_restore::fsx::write_json_new(
        &super::delete::delete_journal_path(&fixture.machine_dir),
        &journal,
    )
    .unwrap();
    let notice = super::delete::reconcile_delete_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(20),
    )
    .unwrap()
    .expect("notice");
    assert!(notice.contains("继续完成"), "{notice}");
    assert!(!tombstone.exists(), "墓碑目录必须回收");
    assert!(!original.exists());
    assert!(!super::delete::delete_journal_path(&fixture.machine_dir).exists());
    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert!(library.entries.is_empty());
    assert!(library.issues.is_empty(), "{:?}", library.issues);
}

/// 管理器运行登记表排他：同机已有任务时恢复/删除在写任何东西前被拒绝。
#[test]
fn restore_and_delete_are_excluded_by_the_snapshot_run_registry() {
    let fixture = Fixture::new("maintenance-exclusive");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let restore = confirmed_restore(&fixture, &entry);
    let delete = confirmed_delete(&fixture, &entry);
    let cancel = CancelToken::new();
    let progress = Arc::new(super::tasks::ProgressCell::default());
    let (reservation, _status) = fixture
        .backend
        .snapshot_runs
        .begin_run(
            fixture.machine.id(),
            taovm_application::SnapshotTaskKind::Create,
            taovm_application::SnapshotOrigin::Desktop,
            None,
            Some("占位任务"),
            &cancel,
            progress,
        )
        .unwrap();
    let error = fixture
        .backend
        .snapshot_restore(
            restore,
            &CancelToken::new(),
            Arc::new(RecordingObserver::default()),
        )
        .expect_err("restore must be refused while another snapshot run is active");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::OperationInProgress
    );
    assert!(
        !fixture
            .machine_dir
            .join("recovery/snapshot-restore/journal.json")
            .exists()
    );
    let error = fixture
        .backend
        .snapshot_delete(
            delete,
            &CancelToken::new(),
            Arc::new(RecordingObserver::default()),
        )
        .expect_err("delete must be refused while another snapshot run is active");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::OperationInProgress
    );
    assert!(fixture.layout().snapshot_dir(snapshot).exists());
    drop(reservation);
}

/// 测试辅助：构造一份与当前机器/快照绑定都合法的恢复事务日志（不写盘）。
fn restore_journal_for(
    fixture: &Fixture,
    snapshot: SnapshotId,
    phase: super::restore::RestoreJournalPhase,
) -> super::restore::RestoreJournal {
    let entry = entry_by_id(fixture, snapshot);
    let manifest = super::read_manifest(&fixture.layout().manifest_path(snapshot)).unwrap();
    let txid = super::manifest::new_token();
    super::restore::RestoreJournal {
        schema: 1,
        txid: txid.clone(),
        machine_id: fixture.machine.id(),
        snapshot_id: snapshot,
        snapshot_label: entry.label.clone(),
        machine_revision: current_revision(fixture),
        manifest_sha256: manifest.digest().unwrap(),
        disk_sha256: manifest.disk.sha256.clone(),
        disk_bytes: manifest.disk.bytes,
        boot_bytes: manifest.boot_volume.as_ref().unwrap().bytes,
        firmware_bytes: manifest.firmware_vars.as_ref().unwrap().bytes,
        nvram_bytes: manifest.nvram.as_ref().unwrap().bytes,
        target_disk_relative: "recovery/install/system.raw".to_owned(),
        target_disk_identity_relative: "recovery/install/system.raw.taovm-id".to_owned(),
        target_boot_relative: "recovery/install/installed-boot".to_owned(),
        target_firmware_relative: "recovery/firmware/edk2-vars.fd".to_owned(),
        target_nvram_relative: "recovery/uefi-vars.fd".to_owned(),
        target_nvram_identity_relative: "recovery/uefi-vars.fd.taovm-id".to_owned(),
        target_disk_existed: true,
        target_disk_identity_existed: true,
        target_boot_existed: true,
        target_firmware_existed: true,
        target_nvram_existed: true,
        target_nvram_identity_existed: false,
        staging_relative: format!("recovery/snapshot-restore/staging/{txid}"),
        backup_relative: format!("recovery/snapshot-restore/backups/{txid}"),
        phase,
        message: None,
        hint: None,
        started_at: Timestamp::from_millis(1),
        updated_at: Timestamp::from_millis(2),
    }
}

/// 阻断 1：未结算的恢复日志必须同时阻断快照创建与删除（不只看启动/安装）。
#[test]
fn unsettled_restore_journal_blocks_snapshot_create_and_delete() {
    let fixture = Fixture::new("restore-journal-gate");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::RollingBack,
    );
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    assert!(
        super::restore::restore_start_blocker(
            fixture.backend.store.data_root(),
            fixture.machine.id()
        )
        .unwrap()
        .is_some()
    );

    let error = fixture
        .store
        .delete(
            &confirmed_delete(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("unsettled restore journal must block delete");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    assert!(fixture.layout().snapshot_dir(snapshot).exists());

    let error = fixture
        .create(
            SnapshotCreateRequest::with_label(fixture.machine.id(), "不应创建"),
            &CancelToken::new(),
        )
        .expect_err("unsettled restore journal must block create");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    assert_eq!(
        fixture
            .store
            .library(fixture.machine.id())
            .unwrap()
            .entries
            .len(),
        1,
        "被阻断的创建不能留下新快照目录"
    );
    let readiness = fixture.store.readiness(fixture.machine.id()).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness.blockers.iter().any(
            |blocker| blocker.code == taovm_application::SnapshotBlockerCode::RestoreInProgress
        ),
        "{:?}",
        readiness.blockers
    );
}

/// 阻断 2：恢复/删除的独占修订门拒绝并发改名/改配置/重绑/能力刷新；释放后旧确认失效。
#[test]
fn maintenance_gate_rejects_concurrent_mutations_and_stales_old_confirmation() {
    let fixture = Fixture::new("maintenance-gate");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let machine_id = fixture.machine.id();
    let revision = current_revision(&fixture);
    let guard = fixture
        .backend
        .service
        .begin_maintenance(machine_id)
        .expect("maintenance guard");
    let error = fixture
        .backend
        .service
        .update_config(
            machine_id,
            revision,
            vec![ConfigChange::name(MachineName::parse("并发改名").unwrap())],
            &CancelToken::new(),
        )
        .expect_err("config mutation must be rejected during maintenance");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::OperationInProgress,
        "{error}"
    );
    assert_eq!(current_revision(&fixture), revision);
    let error = fixture
        .backend
        .service
        .refresh_capabilities(machine_id)
        .expect_err("capability refresh must be rejected during maintenance");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::OperationInProgress,
        "{error}"
    );
    // 第二个维护请求也不能叠加进入。
    let error = fixture
        .backend
        .service
        .begin_maintenance(machine_id)
        .expect_err("second maintenance must be rejected");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::OperationInProgress,
        "{error}"
    );
    drop(guard);
    fixture
        .backend
        .service
        .update_config(
            machine_id,
            revision,
            vec![ConfigChange::name(
                MachineName::parse("释放后改名").unwrap(),
            )],
            &CancelToken::new(),
        )
        .expect("mutation succeeds after maintenance release");
    assert!(current_revision(&fixture) > revision);
    // 旧确认的修订已失效：删除必须拒绝且保留快照。
    let error = fixture
        .store
        .delete(
            &confirmed_delete(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("stale revision confirmation must be refused");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    assert!(fixture.layout().snapshot_dir(snapshot).exists());
}

/// 阻断 3：恢复硬链接矩阵补齐 固件↔目标盘 等交叉组合；Windows 无链接数 API 也拒绝。
#[test]
fn restore_hardlink_matrix_covers_cross_core_links() {
    // 让合成盘与固件模板同长度同内容，才能用硬链接构造“摘要/长度都合法”的
    // 固件↔目标盘交叉组合：旧实现只查 固件↔固件/NVRAM，漏掉这一对。
    let disk = vec![0x11_u8; 65536];
    let fixture = Fixture::with_disk(
        "restore-hl-matrix",
        test_limits(),
        |_| ProcessProbe::NotRunning,
        disk,
    );
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let snapshot_firmware = fixture.layout().firmware_path(snapshot, "edk2-vars.fd");
    remove_file_force(&snapshot_firmware);
    std::fs::hard_link(&fixture.disk_path, &snapshot_firmware).unwrap();
    let original = std::fs::read(&fixture.disk_path).unwrap();
    let error = fixture
        .store
        .restore(
            &confirmed_restore(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("firmware hardlinked to live disk must be refused");
    assert!(
        error.message().contains("硬链接") || error.message().contains("同一文件对象"),
        "{error}"
    );
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), original);
    assert!(
        !fixture
            .machine_dir
            .join("recovery/snapshot-restore/journal.json")
            .exists()
    );
}

/// 阻断 3：保护集枚举超限/超深/错误必须失败关闭，不能在截断后继续删除。
#[test]
fn protected_file_scan_fails_closed_on_cap_or_depth() {
    let fixture = Fixture::new("protected-scan-cap");
    let root = fixture.root.path().join("scan-root");
    std::fs::create_dir_all(&root).unwrap();
    for index in 0..3 {
        std::fs::write(root.join(format!("f{index}.bin")), b"x").unwrap();
    }
    let excluded = root.join("nonexistent");
    let mut files = Vec::new();
    super::delete::collect_protected_files(&root, &excluded, &mut files, 0, 2)
        .expect_err("entry cap must fail closed");
    let mut deep_root = root.clone();
    for _ in 0..34 {
        deep_root = deep_root.join("a");
    }
    std::fs::create_dir_all(&deep_root).unwrap();
    let mut files = Vec::new();
    super::delete::collect_protected_files(&root, &excluded, &mut files, 0, 1000)
        .expect_err("too-deep tree must fail closed");
}

/// 阻断 4：snapshots 根目录为 junction 时列表/删除拒绝，且不触碰外部快照。
#[test]
fn snapshot_root_reparse_point_is_refused_by_library_and_delete() {
    let fixture = Fixture::new("snapshot-root-junction");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let snapshots_root = fixture.layout().root();
    let snapshot_dir = fixture.layout().snapshot_dir(snapshot);
    let external = fixture.root.path().join("external-snapshots");
    std::fs::create_dir_all(&external).unwrap();
    std::fs::rename(&snapshot_dir, external.join(snapshot.canonical())).unwrap();
    std::fs::remove_dir(&snapshots_root).unwrap();
    make_directory_link(&external, &snapshots_root);

    let error = fixture
        .store
        .library(fixture.machine.id())
        .expect_err("library must refuse linked snapshots root");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    let error = fixture
        .store
        .delete(
            &confirmed_delete(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("delete must refuse linked snapshots root");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    assert!(external.join(snapshot.canonical()).exists());
    let _ = std::fs::remove_dir(&snapshots_root);
}

/// 阻断 4：recovery/install 子目录为 junction 时恢复拒绝，不覆盖外部安装目录。
#[test]
fn restore_refuses_recovery_install_junction() {
    let fixture = Fixture::new("restore-install-junction");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let install = fixture.machine_dir.join("recovery/install");
    let external = fixture.root.path().join("external-install");
    std::fs::rename(&install, &external).unwrap();
    make_directory_link(&external, &install);
    let before = std::fs::read(external.join("system.raw")).unwrap();
    let error = fixture
        .store
        .restore(
            &confirmed_restore(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("junction recovery/install must be refused");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    assert_eq!(std::fs::read(external.join("system.raw")).unwrap(), before);
    assert!(
        !fixture
            .machine_dir
            .join("recovery/snapshot-restore/journal.json")
            .exists()
    );
    let _ = std::fs::remove_dir(&install);
}

/// 阻断 5：清单发布临时文件可被删除；日志丢失的孤儿墓碑按严格命名与树核对回收。
#[test]
fn delete_allows_manifest_publish_temp_and_reclaims_orphan_tombstone() {
    let fixture = Fixture::new("delete-manifest-temp");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let snapshot_dir = fixture.layout().snapshot_dir(snapshot);
    let manifest = snapshot_dir.join("manifest.json");
    let temp = snapshot_dir.join(format!(
        ".manifest.json.{}.tmp",
        super::manifest::new_token().replace('-', "")
    ));
    let _ = std::fs::hard_link(&manifest, &temp);
    fixture
        .store
        .delete(
            &confirmed_delete(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("manifest publish temp must not block delete");
    assert!(!snapshot_dir.exists());

    let orphaned = Fixture::new("delete-orphan-tombstone");
    let snapshot = verified_snapshot(&orphaned);
    let snapshots_root = orphaned.layout().root();
    let original = orphaned.layout().snapshot_dir(snapshot);
    let txid = super::manifest::new_token();
    let tombstone = snapshots_root.join(format!(".deleting-{snapshot}-{txid}"));
    std::fs::rename(&original, &tombstone).unwrap();
    let notice = super::delete::reconcile_delete_at_start(
        orphaned.backend.store.data_root(),
        orphaned.machine.id(),
        Timestamp::from_millis(10),
    )
    .unwrap()
    .expect("orphan tombstone notice");
    assert!(notice.contains("墓碑"), "{notice}");
    assert!(!tombstone.exists());
    let library = orphaned.store.library(orphaned.machine.id()).unwrap();
    assert!(library.entries.is_empty());
    assert!(library.issues.is_empty(), "{:?}", library.issues);

    // 旧格式墓碑带可核对清单也兼容回收；无可核对清单则保留拒绝猜测。
    let legacy = Fixture::new("delete-legacy-orphan");
    let snapshot = verified_snapshot(&legacy);
    let snapshots_root = legacy.layout().root();
    let original = legacy.layout().snapshot_dir(snapshot);
    let txid = super::manifest::new_token();
    let tombstone = snapshots_root.join(format!(".deleting-{txid}"));
    std::fs::rename(&original, &tombstone).unwrap();
    let notice = super::delete::reconcile_delete_at_start(
        legacy.backend.store.data_root(),
        legacy.machine.id(),
        Timestamp::from_millis(20),
    )
    .unwrap()
    .expect("legacy orphan notice");
    assert!(notice.contains("墓碑"), "{notice}");
    assert!(!tombstone.exists());
}

/// 阻断 5/6：staged 日志但备份目录已出现（断电重排）必须回退而不是当“原盘未动”。
#[test]
fn staged_journal_with_backup_present_rolls_back_on_reopen() {
    let fixture = Fixture::new("staged-backup-rollback");
    let snapshot = verified_snapshot(&fixture);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Staged,
    );
    let old_disk = vec![0x44_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &old_disk);
    write_matching_precommit(&fixture, &journal);
    let install = fixture.machine_dir.join("recovery/install");
    let backup = fixture
        .machine_dir
        .join("recovery/snapshot-restore/backups")
        .join(&journal.txid);
    std::fs::create_dir_all(&backup).unwrap();
    // 日志仍为 staged，但备份已含旧盘、目标已是新盘：必须按回退处理。
    std::fs::rename(&fixture.disk_path, backup.join("system.raw")).unwrap();
    std::fs::rename(
        install.join("system.raw.taovm-id"),
        backup.join("system.raw.taovm-id"),
    )
    .unwrap();
    std::fs::copy(
        fixture.layout().disk_path(snapshot, "system.raw"),
        &fixture.disk_path,
    )
    .unwrap();
    std::fs::hard_link(&fixture.disk_path, install.join("system.raw.taovm-id")).unwrap();
    let boot_dir = install.join("installed-boot");
    std::fs::rename(&boot_dir, backup.join("installed-boot")).unwrap();
    let new_boot_tmp = install.join("new-boot-tmp");
    copy_dir_recursive(&fixture.layout().boot_root(snapshot), &new_boot_tmp);
    std::fs::rename(new_boot_tmp, &boot_dir).unwrap();
    let firmware_path = fixture.machine_dir.join("recovery/firmware/edk2-vars.fd");
    let nvram_path = fixture.machine_dir.join("recovery/uefi-vars.fd");
    std::fs::create_dir_all(backup.join("firmware")).unwrap();
    std::fs::rename(&firmware_path, backup.join("firmware/edk2-vars.fd")).unwrap();
    std::fs::rename(&nvram_path, backup.join("uefi-vars.fd")).unwrap();
    std::fs::write(&firmware_path, vec![0x33_u8; 65536]).unwrap();
    std::fs::write(&nvram_path, vec![0x66_u8; 65536]).unwrap();
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    let status = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(50),
    )
    .unwrap()
    .expect("rollback status");
    assert_eq!(status.state, SnapshotRestoreState::RolledBack);
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), old_disk);
    assert!(same_file(
        &fixture.disk_path,
        &install.join("system.raw.taovm-id")
    ));
}

/// 阻断 6：旧 rolling_back 事务让目标盘/身份暂缺时，重试恢复先回退再探测并一次成功。
#[test]
fn restore_settles_prior_rolling_back_journal_before_probe_and_retry() {
    let fixture = Fixture::new("restore-settle-prior");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::RollingBack,
    );
    let old_disk = vec![0x44_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &old_disk);
    let boot_dir = fixture.machine_dir.join("recovery/install/installed-boot");
    std::fs::write(boot_dir.join("old-only.txt"), b"old boot marker").unwrap();
    write_matching_precommit(&fixture, &journal);
    let install = fixture.machine_dir.join("recovery/install");
    let staging = fixture
        .machine_dir
        .join("recovery/snapshot-restore/staging")
        .join(&journal.txid);
    let backup = fixture
        .machine_dir
        .join("recovery/snapshot-restore/backups")
        .join(&journal.txid);
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&backup).unwrap();
    // 模拟提交中旧盘/旧身份/旧引导卷已移入备份、目标暂缺的现场。
    std::fs::rename(&fixture.disk_path, backup.join("system.raw")).unwrap();
    std::fs::rename(
        install.join("system.raw.taovm-id"),
        backup.join("system.raw.taovm-id"),
    )
    .unwrap();
    std::fs::rename(&boot_dir, backup.join("installed-boot")).unwrap();
    std::fs::create_dir_all(backup.join("firmware")).unwrap();
    std::fs::rename(
        fixture.machine_dir.join("recovery/firmware/edk2-vars.fd"),
        backup.join("firmware/edk2-vars.fd"),
    )
    .unwrap();
    std::fs::rename(
        fixture.machine_dir.join("recovery/uefi-vars.fd"),
        backup.join("uefi-vars.fd"),
    )
    .unwrap();
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    let report = fixture
        .store
        .restore(
            &confirmed_restore(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect("restore settles prior journal before probing and succeeds");
    assert_eq!(report.snapshot_id, snapshot);
    assert_eq!(
        std::fs::read(&fixture.disk_path).unwrap(),
        fixture.disk_bytes
    );
    assert!(same_file(
        &fixture.disk_path,
        &install.join("system.raw.taovm-id")
    ));
    let history = fixture
        .machine_dir
        .join("recovery/snapshot-restore/history")
        .join(format!("{}.json", journal.txid));
    assert!(history.exists(), "旧事务日志应归档保留");
    let new_backup = fixture.machine_dir.join(&report.backup_relative);
    assert_eq!(
        std::fs::read(new_backup.join("system.raw")).unwrap(),
        old_disk,
        "重试恢复的备份应包含回退后捕获的旧盘"
    );
    assert!(new_backup.join("installed-boot/old-only.txt").exists());
    let status = fixture
        .store
        .restore_status(fixture.machine.id())
        .unwrap()
        .expect("status");
    assert_eq!(status.state, SnapshotRestoreState::Committed);
}

/// 阻断 1：删除在取锁后核对修订，外部锁/生命周期推进后旧确认必须被拒绝。
#[test]
fn delete_checks_revision_under_lock_and_rejects_lifecycle_race() {
    let fixture = Fixture::new("delete-lock-revision");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let request = confirmed_delete(&fixture, &entry);
    let machine_id = fixture.machine.id();
    let held =
        taovm_infrastructure::FileOperationLock::new(fixture.backend.store.data_root().clone())
            .try_acquire(machine_id)
            .unwrap()
            .expect("hold machine lock like a lifecycle operation");
    let error = fixture
        .store
        .delete(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect_err("delete must not proceed while machine lock is held");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    // 模拟生命周期/观测在锁外仍推进了修订（例如改名或状态观测完成），释放锁
    // 后删除才能取锁；此时必须重读修订并发现旧确认过时。
    let revision = current_revision(&fixture);
    fixture
        .backend
        .service
        .update_config(
            machine_id,
            revision,
            vec![ConfigChange::name(
                MachineName::parse("删除前改名").unwrap(),
            )],
            &CancelToken::new(),
        )
        .expect("advance revision");
    drop(held);
    let error = fixture
        .store
        .delete(&request, &CancelToken::new(), &RecordingObserver::default())
        .expect_err("stale confirmed revision must be rejected after lock acquisition");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    assert!(fixture.layout().snapshot_dir(snapshot).exists());
}

/// 阻断 2：回退与重试在路径祖先为 junction 时不得移动机器外文件或接受外部备份。
#[test]
fn restore_rollback_refuses_ancestor_reparse_before_moving_external_files() {
    let fixture = Fixture::new("rollback-junction");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Committing,
    );
    let install = fixture.machine_dir.join("recovery/install");
    let external = fixture.root.path().join("external-install");
    std::fs::rename(&install, &external).unwrap();
    make_directory_link(&external, &install);
    let external_before = std::fs::read(external.join("system.raw")).unwrap();
    let backup = fixture
        .machine_dir
        .join("recovery/snapshot-restore/backups")
        .join(&journal.txid);
    std::fs::create_dir_all(&backup).unwrap();
    std::fs::write(backup.join("system.raw"), b"backup old disk").unwrap();
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();

    let error = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(20),
    )
    .expect_err("reconcile rollback must refuse junction ancestors");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    assert_eq!(
        std::fs::read(external.join("system.raw")).unwrap(),
        external_before,
        "外部安装目录的盘不得被回退移走"
    );
    assert!(
        !fixture
            .machine_dir
            .join("recovery/snapshot-restore/staging")
            .join(&journal.txid)
            .join("displaced")
            .join("system.raw")
            .exists(),
        "拒绝链检查前不得移动外部盘到 displaced"
    );
    let error = fixture
        .store
        .restore(
            &confirmed_restore(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .expect_err("restore retry must refuse junction before settling");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    assert_eq!(
        std::fs::read(external.join("system.raw")).unwrap(),
        external_before
    );
    let _ = std::fs::remove_dir(&install);
}

/// 阻断 2 补充：backups/<txid> 自身为 junction 时回退同样拒绝且不动外部备份。
#[test]
fn restore_rollback_refuses_junction_backup_directory() {
    let fixture = Fixture::new("rollback-backup-junction");
    let snapshot = verified_snapshot(&fixture);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Committing,
    );
    let backups_parent = fixture
        .machine_dir
        .join("recovery/snapshot-restore/backups");
    std::fs::create_dir_all(&backups_parent).unwrap();
    let external = fixture.root.path().join("external-backup");
    std::fs::create_dir_all(&external).unwrap();
    let external_disk = external.join("system.raw");
    std::fs::write(&external_disk, b"external old disk").unwrap();
    let backup = backups_parent.join(&journal.txid);
    make_directory_link(&external, &backup);
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    let error = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(30),
    )
    .expect_err("junction backup directory must be refused");
    assert!(
        error.message().contains("链接") || error.message().contains("重解析"),
        "{error}"
    );
    assert_eq!(std::fs::read(&external_disk).unwrap(), b"external old disk");
    assert!(external_disk.exists());
    let _ = std::fs::remove_dir(&backup);
}

/// 阻断 3：没有可核对清单/进度记录的孤儿墓碑不得删除，必须保留为 issue。
#[test]
fn orphan_tombstone_without_provenance_is_preserved() {
    let fixture = Fixture::new("orphan-unproven");
    let snapshot = verified_snapshot(&fixture);
    let snapshots_root = fixture.layout().root();

    // 1) 只有 boot/keep.txt，没有 manifest/attempts/删除日志。
    let txid = super::manifest::new_token();
    let fake_id = SnapshotId::new_v4();
    let unproven = snapshots_root.join(format!(".deleting-{fake_id}-{txid}"));
    std::fs::create_dir_all(unproven.join("boot")).unwrap();
    std::fs::write(unproven.join("boot/keep.txt"), b"user data").unwrap();

    // 2) 清单存在但属于另一个快照（与墓碑名标识不一致）。
    let manifest_source = fixture.layout().snapshot_dir(snapshot);
    let wrong_id = SnapshotId::new_v4();
    let txid2 = super::manifest::new_token();
    let mismatched = snapshots_root.join(format!(".deleting-{wrong_id}-{txid2}"));
    std::fs::create_dir_all(&mismatched).unwrap();
    for name in ["manifest.json", "boot"] {
        let source = manifest_source.join(name);
        let target = mismatched.join(name);
        if source.is_dir() {
            copy_dir_recursive(&source, &target);
        } else {
            std::fs::copy(&source, &target).unwrap();
        }
    }

    let notice = super::delete::reconcile_delete_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(40),
    )
    .expect("unproven tombstones are not fatal");
    assert!(notice.is_none(), "不得报告已回收: {notice:?}");
    assert!(
        unproven.join("boot/keep.txt").exists(),
        "不明归属内容不得删除"
    );
    assert!(mismatched.join("manifest.json").exists());
    assert!(mismatched.join("boot").exists());
    let library = fixture.store.library(fixture.machine.id()).unwrap();
    assert!(!library.issues.is_empty(), "未回收墓碑必须在 issues 可见");
}

/// 测试辅助：在合成根内递归复制目录（只用于复制自己创建的合成快照布局）。
fn copy_dir_recursive(source: &Path, target: &Path) {
    std::fs::create_dir_all(target).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let destination = target.join(entry.file_name());
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        if metadata.is_dir() {
            copy_dir_recursive(&path, &destination);
        } else {
            std::fs::copy(&path, &destination).unwrap();
        }
    }
}

/// 阻断 4：备份盘缺失时，即使目标盘存在且身份链接自洽，也不得把新盘当旧盘
/// 写出 `rolled_back`；无法证明旧盘原位时必须阻断。
#[test]
fn rollback_refuses_new_disk_when_backup_missing() {
    let fixture = Fixture::new("rollback-no-backup");
    let snapshot = verified_snapshot(&fixture);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Committing,
    );
    let install = fixture.machine_dir.join("recovery/install");
    let disk_id = install.join("system.raw.taovm-id");
    // 模拟提交后新盘已放在目标、新身份链接自洽，但旧盘备份条目丢失。
    remove_file_force(&disk_id);
    remove_file_force(&fixture.disk_path);
    std::fs::copy(
        fixture.layout().disk_path(snapshot, "system.raw"),
        &fixture.disk_path,
    )
    .unwrap();
    let new_disk_bytes = vec![0x99_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &new_disk_bytes);
    std::fs::hard_link(&fixture.disk_path, &disk_id).unwrap();
    let backup = fixture
        .machine_dir
        .join("recovery/snapshot-restore/backups")
        .join(&journal.txid);
    std::fs::create_dir_all(&backup).unwrap();
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();

    let error = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(50),
    )
    .expect_err("missing backup cannot be inferred as rolled back");
    assert!(
        error.message().contains("拒绝推断") || error.message().contains("无法证明"),
        "{error}"
    );
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), new_disk_bytes);
    let after = super::restore::read_journal(&fixture.machine_dir, fixture.machine.id())
        .unwrap()
        .unwrap();
    assert_ne!(
        after.phase,
        super::restore::RestoreJournalPhase::RolledBack,
        "不得随意推断已回退"
    );
    assert!(
        super::restore::restore_start_blocker(
            fixture.backend.store.data_root(),
            fixture.machine.id()
        )
        .unwrap()
        .is_some()
    );
}

/// 阻断 4 补充：旧日志停在 `staged` 且备份目录项也丢失时，若目标已被替换为
/// 新盘（无提交前指印或指印不符），不得标记 `failed` 放行，也不得推断已回退。
#[test]
fn staged_journal_with_missing_backup_and_replaced_disk_fails_closed() {
    let fixture = Fixture::new("staged-no-backup-new-disk");
    let snapshot = verified_snapshot(&fixture);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Staged,
    );
    let install = fixture.machine_dir.join("recovery/install");
    let disk_id = install.join("system.raw.taovm-id");
    remove_file_force(&disk_id);
    remove_file_force(&fixture.disk_path);
    std::fs::copy(
        fixture.layout().disk_path(snapshot, "system.raw"),
        &fixture.disk_path,
    )
    .unwrap();
    let new_disk_bytes = vec![0x88_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &new_disk_bytes);
    std::fs::hard_link(&fixture.disk_path, &disk_id).unwrap();
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();

    let error = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(60),
    )
    .expect_err("staged without backup/precommit proof must not infer untouched or rolled back");
    assert!(
        error.message().contains("拒绝推断")
            || error.message().contains("无法证明")
            || error.message().contains("备份"),
        "{error}"
    );
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), new_disk_bytes);
    let after = super::restore::read_journal(&fixture.machine_dir, fixture.machine.id())
        .unwrap()
        .unwrap();
    assert_ne!(after.phase, super::restore::RestoreJournalPhase::Failed);
    assert_ne!(after.phase, super::restore::RestoreJournalPhase::RolledBack);
    assert!(
        super::restore::restore_start_blocker(
            fixture.backend.store.data_root(),
            fixture.machine.id()
        )
        .unwrap()
        .is_some()
    );
}

/// 测试辅助：用生产捕获流程写一份真实提交前指印（含完整摘要），不手写摘要 JSON。
fn write_matching_precommit(fixture: &Fixture, journal: &super::restore::RestoreJournal) {
    super::restore::write_precommit_for_test(
        &fixture.machine_dir,
        journal,
        CopyLimits {
            reserve_bytes: 0,
            ..test_limits()
        },
    )
    .expect("capture real precommit stamps");
}
/// 本轮阻断：缺 precommit 指印时，备份只有旧盘、目标已是新启动链，回退不得
/// 凭存在性接受新 boot/firmware/NVRAM 并写出 `rolled_back`；应在任何移动前拒绝。
#[test]
fn rollback_without_precommit_rejects_new_boot_chain_before_moves() {
    let fixture = Fixture::new("rollback-no-precommit-new-boot");
    let snapshot = verified_snapshot(&fixture);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Committing,
    );
    let install = fixture.machine_dir.join("recovery/install");
    let backup = fixture
        .machine_dir
        .join("recovery/snapshot-restore/backups")
        .join(&journal.txid);
    std::fs::create_dir_all(&backup).unwrap();
    // 旧盘在备份、目标盘缺失；boot/firmware/NVRAM 目标为新内容且无备份。
    std::fs::rename(&fixture.disk_path, backup.join("system.raw")).unwrap();
    std::fs::rename(
        install.join("system.raw.taovm-id"),
        backup.join("system.raw.taovm-id"),
    )
    .unwrap();
    let boot_dir = install.join("installed-boot");
    std::fs::remove_dir_all(&boot_dir).unwrap();
    copy_dir_recursive(&fixture.layout().boot_root(snapshot), &boot_dir);
    std::fs::write(
        fixture.machine_dir.join("recovery/firmware/edk2-vars.fd"),
        vec![0x33_u8; 65536],
    )
    .unwrap();
    std::fs::write(
        fixture.machine_dir.join("recovery/uefi-vars.fd"),
        vec![0x66_u8; 65536],
    )
    .unwrap();
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();

    let error = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(70),
    )
    .expect_err("missing precommit must not accept new boot chain by existence");
    assert!(
        error.message().contains("无法证明")
            || error.message().contains("拒绝推断")
            || error.message().contains("提交前指印"),
        "{error}"
    );
    let after = super::restore::read_journal(&fixture.machine_dir, fixture.machine.id())
        .unwrap()
        .unwrap();
    assert_ne!(after.phase, super::restore::RestoreJournalPhase::RolledBack);
    assert!(!fixture.disk_path.exists(), "预检失败前不得移动旧盘到目标");
    assert!(backup.join("system.raw").exists());
    assert!(std::fs::read(install.join("installed-boot/EFI/stela/stela.cfg")).is_ok());
    assert_eq!(
        std::fs::read(fixture.machine_dir.join("recovery/firmware/edk2-vars.fd")).unwrap(),
        vec![0x33_u8; 65536]
    );
    assert!(
        super::restore::restore_start_blocker(
            fixture.backend.store.data_root(),
            fixture.machine.id()
        )
        .unwrap()
        .is_some()
    );
}

/// 指印存在且匹配旧目标时，`staged` 且备份目录缺失可安全标失败（原盘未动）。
#[test]
fn matching_precommit_allows_staged_failed_without_backup() {
    let fixture = Fixture::new("staged-matching-precommit");
    let snapshot = verified_snapshot(&fixture);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Staged,
    );
    let original = std::fs::read(&fixture.disk_path).unwrap();
    write_matching_precommit(&fixture, &journal);
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    let status = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(80),
    )
    .unwrap()
    .expect("failed status");
    assert_eq!(status.state, SnapshotRestoreState::Failed);
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), original);
    assert!(
        super::restore::restore_start_blocker(
            fixture.backend.store.data_root(),
            fixture.machine.id()
        )
        .unwrap()
        .is_none()
    );
}

/// 指印存在但内容已变化（即使长度相同/时间戳被保留）时必须 fail closed。
#[test]
fn precommit_checksum_mismatch_fails_closed_even_with_preserved_mtime() {
    let fixture = Fixture::new("precommit-mismatch");
    let snapshot = verified_snapshot(&fixture);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Staged,
    );
    write_matching_precommit(&fixture, &journal);
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    let firmware = fixture.machine_dir.join("recovery/firmware/edk2-vars.fd");
    let old_mtime = std::fs::symlink_metadata(&firmware)
        .unwrap()
        .modified()
        .ok();
    let mut changed = std::fs::read(&firmware).unwrap();
    changed[0] ^= 0xFF;
    std::fs::write(&firmware, &changed).unwrap();
    // 尽量保留修改时间，验证不能仅靠 mtime/长度或路径存在推断旧启动链。
    if let Some(mtime) = old_mtime
        && let Ok(handle) = std::fs::OpenOptions::new().write(true).open(&firmware)
    {
        let _ = handle.set_modified(mtime);
    }
    let error = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(90),
    )
    .expect_err("precommit checksum mismatch must fail closed");
    assert!(
        error.message().contains("拒绝推断")
            || error.message().contains("无法证明")
            || error.message().contains("提交前指印"),
        "{error}"
    );
    let after = super::restore::read_journal(&fixture.machine_dir, fixture.machine.id())
        .unwrap()
        .unwrap();
    assert_ne!(after.phase, super::restore::RestoreJournalPhase::Failed);
    assert_ne!(after.phase, super::restore::RestoreJournalPhase::RolledBack);
    assert!(
        super::restore::restore_start_blocker(
            fixture.backend.store.data_root(),
            fixture.machine.id()
        )
        .unwrap()
        .is_some()
    );
}

/// 测试辅助：用生产捕获指印后模拟“旧盘与旧启动链已进备份、新盘与新启动链
/// 已放目标”的完整提交断电现场；`capture_precommit=false` 用于缺指印回归。
fn stage_full_commit_crash(
    fixture: &Fixture,
    snapshot: SnapshotId,
    journal: &super::restore::RestoreJournal,
    capture_precommit: bool,
) {
    if capture_precommit {
        write_matching_precommit(fixture, journal);
    }
    let install = fixture.machine_dir.join("recovery/install");
    let backup = fixture
        .machine_dir
        .join("recovery/snapshot-restore/backups")
        .join(&journal.txid);
    std::fs::create_dir_all(&backup).unwrap();
    std::fs::create_dir_all(backup.join("firmware")).unwrap();
    std::fs::rename(&fixture.disk_path, backup.join("system.raw")).unwrap();
    std::fs::rename(
        install.join("system.raw.taovm-id"),
        backup.join("system.raw.taovm-id"),
    )
    .unwrap();
    let boot_dir = install.join("installed-boot");
    std::fs::rename(&boot_dir, backup.join("installed-boot")).unwrap();
    std::fs::rename(
        fixture.machine_dir.join("recovery/firmware/edk2-vars.fd"),
        backup.join("firmware/edk2-vars.fd"),
    )
    .unwrap();
    std::fs::rename(
        fixture.machine_dir.join("recovery/uefi-vars.fd"),
        backup.join("uefi-vars.fd"),
    )
    .unwrap();

    std::fs::copy(
        fixture.layout().disk_path(snapshot, "system.raw"),
        &fixture.disk_path,
    )
    .unwrap();
    let new_disk = vec![0x99_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &new_disk);
    std::fs::hard_link(&fixture.disk_path, install.join("system.raw.taovm-id")).unwrap();
    copy_dir_recursive(&fixture.layout().boot_root(snapshot), &boot_dir);
    std::fs::write(
        fixture.machine_dir.join("recovery/firmware/edk2-vars.fd"),
        vec![0x33_u8; 65536],
    )
    .unwrap();
    std::fs::write(
        fixture.machine_dir.join("recovery/uefi-vars.fd"),
        vec![0x66_u8; 65536],
    )
    .unwrap();
    super::restore::write_journal(&fixture.machine_dir, journal).unwrap();
}

/// 备份存在但缺提交前指印时同样必须 fail closed：不能用“存在”代替内容证明。
#[test]
fn rollback_rejects_backup_without_precommit_even_when_backups_present() {
    let fixture = Fixture::new("rollback-backup-no-precommit");
    let snapshot = verified_snapshot(&fixture);
    let old_disk = vec![0x44_u8; fixture.disk_bytes.len()];
    write_over_readonly(&fixture.disk_path, &old_disk);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Committing,
    );
    stage_full_commit_crash(&fixture, snapshot, &journal, false);
    let new_disk = std::fs::read(&fixture.disk_path).unwrap();
    let error = super::restore::reconcile_restore_at_start(
        fixture.backend.store.data_root(),
        fixture.machine.id(),
        Timestamp::from_millis(100),
    )
    .expect_err("backups without precommit stamps must not be accepted");
    assert!(
        error.message().contains("提交前指印") || error.message().contains("拒绝推断"),
        "{error}"
    );
    assert_eq!(std::fs::read(&fixture.disk_path).unwrap(), new_disk);
    let after = super::restore::read_journal(&fixture.machine_dir, fixture.machine.id())
        .unwrap()
        .unwrap();
    assert_ne!(after.phase, super::restore::RestoreJournalPhase::RolledBack);
    assert!(
        super::restore::restore_start_blocker(
            fixture.backend.store.data_root(),
            fixture.machine.id()
        )
        .unwrap()
        .is_some()
    );
}

/// 备份存在但内容与真实捕获的提交前指印不符（盘/引导卷/固件/NVRAM 任一损坏或
/// 被改写）时，回退必须在任何移动前拒绝，不得写出 `rolled_back`。
#[test]
fn rollback_rejects_corrupted_backup_content_despite_precommit() {
    for kind in ["disk", "boot", "firmware", "nvram"] {
        let fixture = Fixture::new(&format!("rollback-corrupt-{kind}"));
        let snapshot = verified_snapshot(&fixture);
        let old_disk = vec![0x44_u8; fixture.disk_bytes.len()];
        write_over_readonly(&fixture.disk_path, &old_disk);
        let journal = restore_journal_for(
            &fixture,
            snapshot,
            super::restore::RestoreJournalPhase::Committing,
        );
        stage_full_commit_crash(&fixture, snapshot, &journal, true);
        let backup = fixture
            .machine_dir
            .join("recovery/snapshot-restore/backups")
            .join(&journal.txid);
        match kind {
            "disk" => {
                let path = backup.join("system.raw");
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[0] ^= 0xFF;
                write_over_readonly(&path, &bytes);
            }
            "boot" => {
                let path = backup.join("installed-boot/EFI/stela/stela.cfg");
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[0] ^= 0xFF;
                write_over_readonly(&path, &bytes);
            }
            "firmware" => {
                let path = backup.join("firmware/edk2-vars.fd");
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[0] ^= 0xFF;
                write_over_readonly(&path, &bytes);
            }
            "nvram" => {
                let path = backup.join("uefi-vars.fd");
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[0] ^= 0xFF;
                write_over_readonly(&path, &bytes);
            }
            _ => unreachable!(),
        }
        let new_disk = std::fs::read(&fixture.disk_path).unwrap();
        let error = super::restore::reconcile_restore_at_start(
            fixture.backend.store.data_root(),
            fixture.machine.id(),
            Timestamp::from_millis(110),
        )
        .expect_err("corrupted backup content must fail closed");
        assert!(
            error.message().contains("提交前指印") || error.message().contains("不一致"),
            "{kind}: {error}"
        );
        assert_eq!(
            std::fs::read(&fixture.disk_path).unwrap(),
            new_disk,
            "{kind}: 指印/备份预检失败前不得移动任何文件"
        );
        let after = super::restore::read_journal(&fixture.machine_dir, fixture.machine.id())
            .unwrap()
            .unwrap();
        assert_ne!(after.phase, super::restore::RestoreJournalPhase::RolledBack);
        assert!(
            super::restore::restore_start_blocker(
                fixture.backend.store.data_root(),
                fixture.machine.id()
            )
            .unwrap()
            .is_some(),
            "{kind}"
        );
    }
}

/// 未结算的快照恢复/删除事务必须阻断整机移除、永久删除与启动。
///
/// 为什么放在管理器级：这些入口分别走整机列表管理与生命周期启动，不是快照
/// 适配器自己就能拦住的；测试通过真实 `ManagerBackend` 验证两边共享同一份
/// 持久门禁，避免快照现场被整机删除或启动覆盖。
#[test]
fn unsettled_snapshot_transactions_block_machine_removal_deletion_and_start() {
    let fixture = Fixture::new("management-snapshot-gate");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let machine_id = fixture.machine.id();
    let revision = current_revision(&fixture);
    let restore_journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::RollingBack,
    );
    super::restore::write_journal(&fixture.machine_dir, &restore_journal).unwrap();

    let plan = fixture
        .backend
        .prepare_machine_deletion(machine_id)
        .unwrap();
    assert!(!plan.can_delete, "未结算恢复事务时不能删除整机");
    assert!(
        plan.blockers.iter().any(|blocker| blocker.code
            == taovm_application::MachineManagementBlockerCode::ActiveWrite
            && blocker.message.contains("快照恢复事务尚未结算")),
        "{:?}",
        plan.blockers
    );
    let error = fixture
        .backend
        .remove_machine_from_list(machine_id, revision)
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::MachineRemovalBlocked,
        "{error}"
    );
    let request = taovm_application::MachineDeletionRequest {
        machine_id,
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token.clone(),
        confirmation_name: plan.machine_name.clone(),
        confirmed: true,
    };
    let error = fixture
        .backend
        .permanently_delete_machine(request, &CancelToken::new())
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::MachineDeletionBlocked,
        "{error}"
    );
    let error = fixture
        .backend
        .start_machine(machine_id, revision)
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    assert!(fixture.machine_dir.is_dir());
    assert!(fixture.layout().snapshot_dir(snapshot).is_dir());

    // 改留一份未结算的删除日志：同样的三个入口都必须被拦住。
    std::fs::remove_file(super::restore::journal_path(&fixture.machine_dir)).unwrap();
    let txid = super::manifest::new_token();
    let delete_journal = super::delete::DeleteJournal {
        schema: 1,
        txid: txid.clone(),
        machine_id,
        snapshot_id: snapshot,
        snapshot_label: entry.label.clone(),
        original_name: snapshot.canonical(),
        tombstone_name: format!(".deleting-{}-{}", snapshot.canonical(), txid),
        disk_name: None,
        phase: super::delete::DeleteJournalPhase::Renaming,
        started_at: Timestamp::from_millis(1),
        updated_at: Timestamp::from_millis(2),
    };
    taovm_restore::fsx::write_json_new(
        &super::delete::delete_journal_path(&fixture.machine_dir),
        &delete_journal,
    )
    .unwrap();
    let plan = fixture
        .backend
        .prepare_machine_deletion(machine_id)
        .unwrap();
    assert!(!plan.can_delete, "未结算删除事务时不能删除整机");
    assert!(
        plan.blockers.iter().any(|blocker| blocker.code
            == taovm_application::MachineManagementBlockerCode::ActiveWrite
            && blocker.message.contains("快照删除事务尚未结算")),
        "{:?}",
        plan.blockers
    );
    let error = fixture
        .backend
        .remove_machine_from_list(machine_id, revision)
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::MachineRemovalBlocked,
        "{error}"
    );
    let error = fixture
        .backend
        .start_machine(machine_id, revision)
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    assert!(fixture.layout().snapshot_dir(snapshot).is_dir());
}

/// 已移除机器的快照必须不可用，同时在就绪/列表与活动时间线留下可见反馈。
#[test]
fn removed_machine_snapshots_are_unavailable_with_visible_feedback() {
    let fixture = Fixture::new("removed-snapshot-unavailable");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let machine_id = fixture.machine.id();
    let revision = current_revision(&fixture);
    let removed = fixture
        .backend
        .remove_machine_from_list(machine_id, revision)
        .unwrap();
    assert!(removed.is_removed());

    let readiness = fixture.store.readiness(machine_id).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| blocker.code == taovm_application::SnapshotBlockerCode::MachineRemoved),
        "{:?}",
        readiness.blockers
    );
    let error = fixture.store.library(machine_id).unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    assert!(error.message().contains("已从列表移除"), "{error}");
    let error = fixture
        .store
        .delete(
            &confirmed_delete(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    let error = fixture
        .store
        .restore(
            &confirmed_restore(&fixture, &entry),
            &CancelToken::new(),
            &RecordingObserver::default(),
        )
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    assert!(fixture.layout().snapshot_dir(snapshot).is_dir());

    let observer: Arc<dyn SnapshotObserver> = Arc::new(RecordingObserver::default());
    let error = fixture
        .backend
        .snapshot_restore(
            confirmed_restore(&fixture, &entry),
            &CancelToken::new(),
            observer,
        )
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::SnapshotBlocked,
        "{error}"
    );
    let activity = fixture.backend.machine_activity(machine_id).unwrap();
    let started = activity
        .iter()
        .position(|entry| entry.kind == taovm_application::ActivityKind::SnapshotStarted)
        .expect("removed snapshot restore start event");
    let failed = activity
        .iter()
        .position(|entry| entry.kind == taovm_application::ActivityKind::SnapshotFailed)
        .expect("removed snapshot restore failed event");
    assert!(
        failed < started,
        "visible failure must be newer than start: {activity:#?}"
    );
    assert!(fixture.layout().snapshot_dir(snapshot).is_dir());
}

/// 已取消的恢复/删除请求必须在写任何事务日志前拒绝，原快照与系统盘保持不变。
#[test]
fn pre_cancelled_restore_and_delete_leave_no_transaction() {
    let fixture = Fixture::new("snapshot-cancel-precheck");
    let snapshot = verified_snapshot(&fixture);
    let entry = entry_by_id(&fixture, snapshot);
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = fixture
        .store
        .restore(
            &confirmed_restore(&fixture, &entry),
            &cancel,
            &RecordingObserver::default(),
        )
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::Cancelled,
        "{error}"
    );
    let error = fixture
        .store
        .delete(
            &confirmed_delete(&fixture, &entry),
            &cancel,
            &RecordingObserver::default(),
        )
        .unwrap_err();
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::Cancelled,
        "{error}"
    );
    assert!(!super::restore::journal_path(&fixture.machine_dir).exists());
    assert!(!super::delete::delete_journal_path(&fixture.machine_dir).exists());
    assert!(fixture.layout().snapshot_dir(snapshot).is_dir());
    assert_eq!(
        std::fs::read(&fixture.disk_path).unwrap(),
        fixture.disk_bytes
    );
}

/// 测试辅助：把夹具机器按真实永久删除顺序移入隔离目录并删除数据库行，
/// 保留删除日志供 `reconcile_pending_deletions` 续清测试使用。
fn move_fixture_into_pending_delete_tombstone(fixture: &Fixture, tombstone: &str) -> PathBuf {
    let data_root = fixture.backend.store.data_root().clone();
    let revision = current_revision(fixture);
    let (manifest, _) = taovm_transfer::machine_tree::scan_tree_manifest(
        &fixture.machine_dir,
        Some(taovm_infrastructure::paths::MACHINE_MARKER),
    )
    .unwrap();
    let journal = taovm_infrastructure::machine_removal::DeletionJournal::new(
        fixture.machine.id(),
        revision,
        tombstone.to_owned(),
    )
    .with_cleanup_manifest(serde_json::to_string(&manifest).unwrap());
    taovm_infrastructure::machine_removal::write_deletion_journal(&data_root, &journal).unwrap();
    let target = taovm_infrastructure::machine_removal::prepare_tombstone_destination(
        &data_root,
        fixture.machine.id(),
        tombstone,
    )
    .unwrap();
    taovm_transfer::machine_tree::move_tree_verified(
        &fixture.machine_dir,
        &target,
        Some(taovm_infrastructure::paths::MACHINE_MARKER),
        &manifest,
    )
    .unwrap();
    fixture
        .backend
        .store
        .delete_machine_row(fixture.machine.id(), revision, &CancelToken::new())
        .unwrap();
    target
}

/// 终态恢复日志（成功恢复后正常保留）不应阻塞永久删除收尾重开清理。
///
/// 为什么放在真实删除续清路径：先按删除日志名单与目录标记核验隔离目录，再
/// 通过快照日志解析/校验确认确为终态，最后才允许续清；完整走一遍能防止再次
/// 退化成“只看到 journal.json 文件存在就永久阻断管理器启动”。
#[test]
fn terminal_restore_journal_allows_permanent_delete_cleanup_reopen() {
    let fixture = Fixture::new("delete-terminal-restore-journal");
    let snapshot = verified_snapshot(&fixture);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Committed,
    );
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    let tombstone =
        taovm_infrastructure::machine_removal::generate_tombstone_name(fixture.machine.id());
    let tombstone_dir = move_fixture_into_pending_delete_tombstone(&fixture, &tombstone);
    let data_root = fixture.backend.store.data_root().clone();
    let lock = taovm_infrastructure::FileOperationLock::new(data_root.clone());
    let notices =
        crate::management::reconcile_pending_deletions(&fixture.backend.store, &lock).unwrap();
    assert!(
        notices
            .iter()
            .any(|notice| notice.contains("永久删除目录清理")),
        "{notices:?}"
    );
    assert!(
        !tombstone_dir.exists(),
        "terminal journal must not freeze cleanup"
    );
    assert!(
        !data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", fixture.machine.id().canonical()))
            .exists(),
        "deletion journal must be removed after cleanup"
    );
}

/// 未结算恢复日志仍必须阻断永久删除续清并保留隔离目录、删除日志与日志现场。
#[test]
fn unsettled_restore_journal_still_blocks_permanent_delete_cleanup() {
    let fixture = Fixture::new("delete-unsettled-restore-journal");
    let snapshot = verified_snapshot(&fixture);
    let journal = restore_journal_for(
        &fixture,
        snapshot,
        super::restore::RestoreJournalPhase::Committing,
    );
    super::restore::write_journal(&fixture.machine_dir, &journal).unwrap();
    let tombstone =
        taovm_infrastructure::machine_removal::generate_tombstone_name(fixture.machine.id());
    let tombstone_dir = move_fixture_into_pending_delete_tombstone(&fixture, &tombstone);
    let data_root = fixture.backend.store.data_root().clone();
    let lock = taovm_infrastructure::FileOperationLock::new(data_root.clone());
    let error = crate::management::reconcile_pending_deletions(&fixture.backend.store, &lock)
        .expect_err("unsettled restore journal must block cleanup");
    assert_eq!(
        error.code(),
        taovm_application::ServiceErrorCode::MachineDeletionBlocked,
        "{error}"
    );
    assert!(
        error.message().contains("未结算的快照恢复/删除事务"),
        "{error}"
    );
    assert!(tombstone_dir.exists());
    assert!(super::restore::journal_path(&tombstone_dir).exists());
    assert!(
        data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", fixture.machine.id().canonical()))
            .exists()
    );
}
