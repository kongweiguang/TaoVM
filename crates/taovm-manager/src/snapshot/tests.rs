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
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use taovm_application::{
    CancelToken, MachineOperationLock, ServiceError, SnapshotCloneObserver, SnapshotCloneProgress,
    SnapshotCloneRequest, SnapshotCloneState, SnapshotCreateRequest, SnapshotLibrary,
    SnapshotObserver, SnapshotPhase, SnapshotProgress, SnapshotReadiness, SnapshotState,
    SnapshotVerifyReport, SnapshotWorkspace, WorkbenchBackend,
};
use taovm_domain::{
    GuestArch, GuestFamily, GuestProfile, Machine, MachineId, MachineName, MachineSpec, SnapshotId,
    Timestamp,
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
        // 绑定同一份测试运行时，使 v2 快照记录完整的克隆所需身份。
        crate::tests::bind_test_runtime(&backend, &machine);
        let machine_dir = backend
            .store
            .data_root()
            .machine_dir(machine.id())
            .expect("machine dir path");
        let disk_path = write_recovery(&machine_dir, &machine, &disk_bytes);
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

/// 写出一套合成恢复目录，并返回系统盘路径。
///
/// 结构与 P09 真实产物一致（`recovery/install/system.raw` + 硬链接身份 +
/// `restore-state.json` + `restore.lock`），因此被测代码走的是真实读取器。
fn write_recovery(machine_dir: &Path, machine: &Machine, disk_bytes: &[u8]) -> PathBuf {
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
        installer_retired: true,
        validated_at: RestoreTimestamp::from_unix_ms(1),
    };
    let firmware_template_sha =
        taovm_restore::fsx::sha256_file(&recovery.join("firmware").join("edk2-vars.fd"), None)
            .unwrap()
            .sha256;
    let mut runtime_files = BTreeMap::new();
    for (relative, seed) in [
        (taovm_restore::runtime::FIRMWARE_EFI, "0"),
        (taovm_restore::runtime::FIRMWARE_CODE, "1"),
        (taovm_restore::runtime::FIRMWARE_VARS, "2"),
        (taovm_restore::runtime::STAMBHA_ENGINE, "3"),
    ] {
        let (bytes, sha256) = if relative == taovm_restore::runtime::FIRMWARE_VARS {
            (65536, firmware_template_sha.clone())
        } else {
            (1024, seed.repeat(64))
        };
        runtime_files.insert(
            relative.to_owned(),
            taovm_restore::runtime::FileIdentity {
                relative: relative.to_owned(),
                bytes,
                sha256,
            },
        );
    }
    let now = RestoreTimestamp::from_unix_ms(2);
    let mut record = InstallRecord::new(
        machine.id().as_uuid(),
        machine.name().as_str().to_owned(),
        now,
        SourcePaths {
            runtime_dir: machine_dir.join("runtime"),
            ipsw_path: machine_dir.join("images").join("synthetic.ipsw"),
        },
        RuntimeIdentity {
            kind: taovm_restore::runtime::STAMBHA_KIND.to_owned(),
            commit: "stambha-arm64-preview.3".to_owned(),
            full_commit: None,
            api: taovm_restore::runtime::STAMBHA_API.to_owned(),
            manifest_sha256: "4".repeat(64),
            qemu_version: None,
            channel: None,
            origin: None,
            publisher: None,
            capabilities: vec![
                "stambha.uefi".to_owned(),
                "stambha.qemu.boot-plan".to_owned(),
            ],
            files: runtime_files,
            full_manifest_verified: true,
            manifest_file_count: Some(3),
            manifest_hash_count: 3,
        },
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
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    write_recovery(&machine_dir, &machine, &default_disk());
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
    for name in ["../system.raw", "C:/system.raw", "a\\b", "a/../b", "a//b"] {
        assert!(super::clone::clone_disk_name(name).is_err(), "{name}");
        assert!(super::clone::clone_relative_name(name).is_err(), "{name}");
    }
    assert!(super::clone::clone_disk_name("system.raw").is_ok());
    assert!(super::clone::clone_relative_name("EFI/stela/stela.cfg").is_ok());
    assert!(super::clone::clone_relative_name("EFI/../x").is_err());
}
