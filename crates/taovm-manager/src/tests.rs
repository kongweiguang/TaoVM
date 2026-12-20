// @author kongweiguang

//! P05 assembly tests.
//!
//! These are headless and use a fresh temporary data root per test. They exercise
//! the real `MachineService`, SQLite store, projections and preferences file, not
//! a mocked view: create, save, switch selection, reopen, invalid input, the
//! no-engine start path, and projection recovery.

use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::PathBuf,
    sync::Arc,
    thread,
    time::{Duration, SystemTime},
};
use taovm_application::install::{
    InstallConsent, NoopRestoreInstallObserver, RestoreInstallRequest, RestoreInstallStatus,
};
use taovm_application::{
    ActivityKind, AppearanceMode, BindRuntimeRequest, DownloadReuseReason, ImageDownloadOutcome,
    ImageDownloadRequest, MachineRepository, MachineSort, NoopDownloadObserver, ServiceErrorCode,
};
use taovm_domain::{
    CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
    ConfigChange, ConfigField, FirmwareDigests, FirmwareSelection, GuestArch, GuestFamily,
    GuestProfile, HostPlatform, ImageTrust, MachineName, MachineSpec, NetworkMode, RebindPolicy,
    RuntimeApiVersion, RuntimeChannel, RuntimeDescriptor, RuntimeId, RuntimeKind, RuntimeVersion,
    Sha256Hex, Timestamp,
};

/// P10 stop test channel：只回答 query-mice；不启动进程、不写用户数据。
struct StopConsoleChannel;

impl taovm_install::console::Channel for StopConsoleChannel {
    fn execute(
        &mut self,
        command: &str,
        arguments: Option<serde_json::Value>,
    ) -> taovm_install::console::Result<serde_json::Value> {
        if command == "query-mice" {
            return Ok(serde_json::json!([
                {"name": "test-tablet", "index": 0, "current": true, "absolute": true}
            ]));
        }
        if command == "screendump" {
            let path = arguments
                .as_ref()
                .and_then(|value| value.get("filename"))
                .and_then(serde_json::Value::as_str)
                .expect("screendump filename");
            let mut ppm = b"P6\n4 3\n255\n".to_vec();
            ppm.extend(std::iter::repeat_n(1u8, 4 * 3 * 3));
            std::fs::write(path, ppm).expect("write test screendump");
            return Ok(serde_json::json!({}));
        }
        Err(taovm_install::console::ConsoleError::qmp(
            "command",
            taovm_install::console::QmpFail::CommandRejected,
            Some(command),
            None,
            "stop test channel only answers query-mice",
        ))
    }

    fn is_usable(&self) -> bool {
        true
    }
}

/// 构造一个测试用活动安装会话。控制台门面为空，取消槽未登记；这些用例只
/// 验证并发/占用判断，不启动 QEMU。
fn active_install(
    progress: Arc<crate::install::InstallProgressCell>,
) -> Arc<crate::install::ActiveInstall> {
    Arc::new(crate::install::ActiveInstall::new(
        progress,
        Arc::new(taovm_install::console::ConsoleHub::new()),
        Arc::new(std::sync::Mutex::new(None)),
    ))
}

/// Unique temporary root. Only this path is removed on drop, so a failure leaves
/// no state under the repository or the user's real TaoVM directory.
struct TempRoot(PathBuf);

impl TempRoot {
    /// Create under the process temp directory with a per-test suffix.
    fn new(label: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("taovm-p05-{label}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempRoot {
    /// Remove only this test's isolated root.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Build a valid spec for the requested family. macOS uses the ARM64 profile the
/// product supports and enough memory to pass the domain floor.
fn spec(family: GuestFamily, name: &str) -> MachineSpec {
    let arch = match family {
        GuestFamily::Macos => GuestArch::Aarch64,
        GuestFamily::Windows | GuestFamily::Linux => GuestArch::X86_64,
    };
    let mut spec = MachineSpec::new(
        MachineName::parse(name).unwrap(),
        GuestProfile::new(family, arch),
    );
    if family == GuestFamily::Macos {
        spec = spec.with_memory_mib(16_384);
    }
    spec
}

/// Deterministic digest for a test-only runtime descriptor. This is not claimed
/// to describe real firmware.
fn digest(seed: &str) -> Sha256Hex {
    let byte = seed.bytes().fold(0u8, |acc, value| acc.wrapping_add(value));
    Sha256Hex::parse(&format!("{byte:02x}").repeat(32)).unwrap()
}

/// Register and bind a verified test runtime so the no-engine test reaches the
/// capability gate instead of failing earlier on a missing runtime lock.
pub(crate) fn bind_test_runtime(backend: &ManagerBackend, machine: &Machine) {
    let descriptor = RuntimeDescriptor {
        id: RuntimeId::new_v4(),
        kind: RuntimeKind::Stambha,
        version: RuntimeVersion::parse("preview.3").unwrap(),
        build: "c3f40085".to_owned(),
        api: RuntimeApiVersion::parse("0.1.0").unwrap(),
        channel: RuntimeChannel::Alpha,
        manifest_sha256: Sha256Hex::parse(&"4".repeat(64)).unwrap(),
        install_rel: "stambha/preview.3".to_owned(),
        verified: true,
        registered_at: Timestamp::from_millis(1),
    };
    backend
        .service
        .register_runtime(descriptor.clone(), &CancelToken::new())
        .unwrap();
    backend
        .service
        .bind_runtime(
            machine.id(),
            machine.revision(),
            BindRuntimeRequest {
                runtime_id: descriptor.id,
                firmware: FirmwareSelection::RuntimeDefault,
                digests: FirmwareDigests {
                    edk2_code: digest("edk2"),
                    edk2_vars: None,
                    boot_efi: None,
                },
                allow_rebind: false,
            },
            &CancelToken::new(),
        )
        .unwrap();
}

/// Rename is persisted through the same use case as inline editing, and a
/// duplicate name is refused without changing the original record.
#[test]
fn rename_is_persisted_and_duplicate_is_refused() {
    let root = TempRoot::new("rename");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "原名"))
        .unwrap();
    backend
        .create_machine(spec(GuestFamily::Linux, "另一个"))
        .unwrap();

    let updated = backend
        .rename_machine(
            machine.id(),
            machine.revision(),
            MachineName::parse("新名称").unwrap(),
        )
        .unwrap();
    assert_eq!(updated.machine.name().as_str(), "新名称");

    let error = backend
        .rename_machine(
            machine.id(),
            updated.machine.revision(),
            MachineName::parse(" 另一个 ").unwrap(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::NameConflict);
    let reloaded = backend
        .list_machines()
        .unwrap()
        .machines
        .into_iter()
        .find(|candidate| candidate.id() == machine.id())
        .unwrap();
    assert_eq!(reloaded.name().as_str(), "新名称");
}

/// Real create, edit, preference save, process restart and projection readback.
#[test]
fn creates_saves_switches_and_reopens_real_state() {
    let root = TempRoot::new("roundtrip");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    assert_eq!(backend.host_platform(), HostPlatform::WindowsX64);
    assert!(backend.data_root_display().contains("taovm-p05-roundtrip"));

    let windows = backend
        .create_machine(spec(GuestFamily::Windows, "Windows 开发"))
        .unwrap();
    let macos = backend
        .create_machine(spec(GuestFamily::Macos, "macOS 开发"))
        .unwrap();
    let listed = backend.list_machines().unwrap();
    assert_eq!(listed.machines.len(), 2);
    assert!(listed.issues.is_empty());

    let edited = backend
        .update_config(
            windows.id(),
            windows.revision(),
            vec![ConfigChange::memory_mib(16_384)],
        )
        .unwrap();
    assert_eq!(edited.machine.spec().memory_mib, 16_384);
    assert!(edited.outcomes[0].applied);

    let preferences = WorkbenchPreferences {
        appearance: AppearanceMode::Dark,
        sidebar_width: 280.,
        last_selected: Some(macos.id()),
        // 手动排序必须跟随偏好文件重启保留：工作台的拖拽/上下移只写这份视图状态，
        // 机器记录不保存列表顺序。
        sort: MachineSort::Manual,
        manual_order: vec![macos.id(), windows.id()],
        favorites: vec![windows.id()],
        window: Some(taovm_application::WindowGeometry {
            x: 40.,
            y: 50.,
            width: 1280.,
            height: 800.,
        }),
        ..WorkbenchPreferences::default()
    };
    backend.save_preferences(&preferences).unwrap();

    drop(backend);
    drop(manager);

    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let listed = backend.list_machines().unwrap();
    assert_eq!(listed.machines.len(), 2);
    let reopened = listed
        .machines
        .iter()
        .find(|machine| machine.id() == windows.id())
        .expect("the edited machine must reopen");
    assert_eq!(reopened.spec().memory_mib, 16_384);

    let loaded = backend.load_preferences().unwrap();
    assert_eq!(loaded.appearance, AppearanceMode::Dark);
    assert_eq!(loaded.sidebar_width, 280.);
    assert_eq!(loaded.last_selected, Some(macos.id()));
    assert_eq!(loaded.sort, MachineSort::Manual);
    assert_eq!(loaded.manual_order, vec![macos.id(), windows.id()]);
    assert!(loaded.is_favorite(windows.id()));
    assert_eq!(
        loaded.window,
        Some(taovm_application::WindowGeometry {
            x: 40.,
            y: 50.,
            width: 1280.,
            height: 800.,
        })
    );

    let projection = root
        .0
        .join("machines")
        .join(windows.id().canonical())
        .join("machine.json");
    let bytes = fs::read(&projection).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        value["machine"]["spec"]["memory_mib"].as_u64(),
        Some(16_384),
        "projection must be rebuilt from the authoritative row"
    );
}

/// Global new-machine defaults survive reopen in `ui-state.json` but never
/// rewrite an existing machine's saved configuration.
#[test]
fn new_machine_defaults_persist_without_touching_existing_machines() {
    let root = TempRoot::new("defaults-existing");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "已有机器"))
        .unwrap();
    let original = machine.spec().clone();

    let mut preferences = backend.load_preferences().unwrap();
    preferences.new_machine_defaults.cpu_count = 8;
    preferences.new_machine_defaults.memory_mib = 12 * 1024;
    preferences.new_machine_defaults.disk_gib = 200;
    preferences.new_machine_defaults.network = NetworkMode::Disconnected;
    let expected_defaults = preferences.new_machine_defaults.clone();
    backend.save_preferences(&preferences).unwrap();

    let listed = backend.list_machines().unwrap();
    let same = listed
        .machines
        .iter()
        .find(|candidate| candidate.id() == machine.id())
        .expect("existing machine remains");
    assert_eq!(same.spec(), &original);
    drop(manager);

    let manager = Manager::open(root.0.clone()).unwrap();
    let reopened = manager.backend();
    assert_eq!(
        reopened.load_preferences().unwrap().new_machine_defaults,
        expected_defaults
    );
    let listed = reopened.list_machines().unwrap();
    assert_eq!(listed.machines[0].spec(), &original);
}

/// 没有待生效项时“放弃待应用更改”不写库、不推进修订；旧修订仍被拒绝。
///
/// 管理器层无法把机器跑起来（本轮没有引擎），所以这里固定的是接线与 CAS：
/// 真正的待生效投影与撤销语义在 domain/application 的用例里覆盖。
#[test]
fn discard_pending_without_pending_changes_writes_nothing() {
    let root = TempRoot::new("discard-pending");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "无待生效"))
        .unwrap();

    let result = backend
        .discard_pending(machine.id(), machine.revision())
        .unwrap();
    assert!(result.outcomes.is_empty());
    assert_eq!(result.machine.revision(), machine.revision());

    let stale = backend
        .discard_pending(machine.id(), machine.revision() + 9)
        .unwrap_err();
    assert_eq!(stale.code(), ServiceErrorCode::StaleRevision);
}

/// 未运行、无待应用差异的机器不能“重启并应用”：管理器入口与应用用例共同拒绝，
/// 不调用任何引擎命令、不推进修订，也不改动配置；Ubuntu x64 的消费范围按家族
/// 保留受限 Tools 字段，不能把既有 Ubuntu 权限误报为未消费。
#[test]
fn restart_and_apply_pending_rejects_an_inactive_machine_without_mutation() {
    let root = TempRoot::new("apply-pending-gate");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "未运行配置"))
        .unwrap();
    let supported = backend.supported_pending_fields();
    assert!(supported.contains(&ConfigField::CpuCount));
    assert!(supported.contains(&ConfigField::MemoryMib));
    assert!(
        !supported.contains(&ConfigField::PortForwards),
        "port forwards are not consumed by RunRequest and must not be advertised"
    );
    let error = backend
        .preflight_restart_apply(machine.id(), machine.revision(), 1, &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidState);
    let error = backend
        .restart_and_apply_pending(machine.id(), machine.revision(), 1, &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidState);
    let reloaded = backend.list_machines().unwrap().machines[0].clone();
    assert_eq!(reloaded.revision(), machine.revision());
    assert_eq!(reloaded.state(), LifecycleState::Stopped);
    assert_eq!(reloaded.spec(), machine.spec());
    assert!(reloaded.pending().is_empty());

    let ubuntu = backend
        .create_machine(
            spec(GuestFamily::Linux, "Ubuntu 权限").with_network(NetworkMode::Disconnected),
        )
        .unwrap();
    let ubuntu_supported = backend.supported_pending_fields_for(ubuntu.spec().guest);
    assert!(ubuntu_supported.contains(&ConfigField::CpuCount));
    assert!(ubuntu_supported.contains(&ConfigField::MemoryMib));
    assert!(ubuntu_supported.contains(&ConfigField::GuestTools));
    assert!(ubuntu_supported.contains(&ConfigField::UbuntuToolsNetwork));
}

/// Invalid domain values and duplicate names must be refused before a row is
/// written; the workbench relies on the same path as the wizard.
#[test]
fn invalid_inputs_are_refused_without_writing() {
    let root = TempRoot::new("invalid");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();

    let error = backend
        .create_machine(spec(GuestFamily::Windows, "坏配置").with_cpu_count(0))
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);

    let error = backend
        .create_machine(spec(GuestFamily::Macos, "macOS 小内存").with_memory_mib(8_192))
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);

    backend
        .create_machine(spec(GuestFamily::Linux, "Ubuntu 开发"))
        .unwrap();
    let error = backend
        .create_machine(spec(GuestFamily::Windows, "  ubuntu   开发  "))
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::NameConflict);

    let listed = backend.list_machines().unwrap();
    assert_eq!(listed.machines.len(), 1);
}

/// 未就绪的机器必须被能力闸门拦住：引擎报告具体阻断原因，状态保持已关机，
/// 绝不出现一个假的运行会话。
#[test]
fn unready_engine_blocks_start_and_never_reports_running() {
    let root = TempRoot::new("no-engine");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "macOS 实验"))
        .unwrap();
    bind_test_runtime(&manager.backend_handle(), &machine);

    let latest = backend.list_machines().unwrap().machines;
    let latest = latest.first().unwrap();
    let error = backend
        .start_machine(latest.id(), latest.revision())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
    assert!(
        error.message().contains("启动虚拟机不可用"),
        "unexpected message: {}",
        error.message()
    );
    // 阻断原因必须可执行：要么是宿主未确认，要么是安装/运行时证据不足。
    let text = format!("{}{}", error.message(), error.hint().unwrap_or_default());
    assert!(
        text.contains("运行时") || text.contains("WHPX") || text.contains("安装"),
        "blocker must name the actual reason: {text}"
    );

    let after = backend.list_machines().unwrap().machines;
    assert_eq!(after[0].state(), taovm_domain::LifecycleState::Stopped);
    assert!(after[0].session().is_none());
    // 能力报告已经写回，界面能看到“不可用”的依据而不是空报告。
    assert!(
        !after[0]
            .capabilities()
            .is_available(taovm_domain::CapabilityId::MachineStart)
    );
    assert!(
        after[0]
            .capabilities()
            .status(taovm_domain::CapabilityId::MachineStart)
            .blocking_text()
            .is_some()
    );
}

/// 放弃未确认运行必须先得到用户确认；未确认时不得触碰任何状态。
#[test]
fn abandon_requires_explicit_confirmation() {
    let root = TempRoot::new("abandon-gate");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "放弃闸门"))
        .unwrap();
    let error = backend
        .abandon_unconfirmed_run(machine.id(), false)
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
    assert_eq!(
        backend
            .list_machines()
            .unwrap()
            .machines
            .first()
            .unwrap()
            .state(),
        taovm_domain::LifecycleState::Stopped
    );
}

/// 已结算的机器没有“未确认运行”可放弃；不能借这个入口改写已关机记录。
#[test]
fn abandon_requires_an_active_unconfirmed_state() {
    let root = TempRoot::new("abandon-state");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "放弃状态"))
        .unwrap();
    let error = backend
        .abandon_unconfirmed_run(machine.id(), true)
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidState);
}

/// 重启不是“停止再启动”：未运行/待确认的机器会先被状态闸门拒绝，
/// 不会触达引擎。
#[test]
fn restart_requires_a_running_verified_session() {
    let root = TempRoot::new("restart-gate");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "重启闸门"))
        .unwrap();
    let error = backend.restart_machine(machine.id()).unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidState);
    assert_eq!(
        backend
            .list_machines()
            .unwrap()
            .machines
            .first()
            .unwrap()
            .state(),
        taovm_domain::LifecycleState::Stopped
    );
}

/// 引擎不支持的网络模式在保存阶段阻断；历史桥接配置必须能编辑其它字段并改回
/// NAT，不要求重装或新建磁盘。
#[test]
fn unsupported_network_is_rejected_at_save_and_can_be_reverted() {
    let root = TempRoot::new("network-scope");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();

    let mut bridged = spec(GuestFamily::Macos, "桥接受阻");
    bridged.network = NetworkMode::bridged("以太网").unwrap();
    let error = backend.create_machine(bridged).unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::NetworkUnsupported);
    assert!(
        error.hint().unwrap_or_default().contains("NAT"),
        "hint must point at the supported mode: {:?}",
        error.hint()
    );

    // 模拟旧版本已保存的桥接配置：直接写入权威仓库（绕过新的保存闸门）。
    let mut legacy_spec = spec(GuestFamily::Macos, "历史桥接");
    legacy_spec.network = NetworkMode::bridged("以太网").unwrap();
    let legacy = Machine::create(
        MachineId::new_v4(),
        legacy_spec,
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .unwrap();
    backend
        .service
        .machines()
        .insert(&legacy, &CancelToken::new())
        .unwrap();

    let updated = backend
        .update_config(
            legacy.id(),
            legacy.revision(),
            vec![ConfigChange::memory_mib(20_480)],
        )
        .unwrap();
    assert_eq!(updated.machine.spec().network, legacy.spec().network);

    let fixed = backend
        .update_config(
            legacy.id(),
            updated.machine.revision(),
            vec![ConfigChange::network(NetworkMode::Nat)],
        )
        .unwrap();
    assert_eq!(fixed.machine.spec().network, NetworkMode::Nat);
}

/// 真实验收条件：Linux x86_64、2 核 4 GiB 20 GiB、断开网络、无共享、Tools 关闭、
/// 剪贴板关闭。建机必须全部接受；网络默认与选项对齐后端（Ubuntu 只支持断开）。
#[test]
fn ubuntu_acceptance_spec_creates_with_disconnected_network() {
    let root = TempRoot::new("ubuntu-acceptance-network");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let scope = backend.network_scope_for(guest);
    assert!(!scope.nat && scope.disconnected);
    assert!(!scope.bridged && !scope.host_only);
    // 向导与 CLI/MCP 未显式选网络时都落到这个默认值。
    assert_eq!(scope.preferred_mode(), NetworkMode::Disconnected);

    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 只读试用验收").unwrap(), guest)
                .with_cpu_count(2)
                .with_memory_mib(4_096)
                .with_disk_gib(20)
                .with_network(NetworkMode::Disconnected)
                .with_shares(Vec::new())
                .with_guest_tools(false)
                .with_clipboard(taovm_domain::ClipboardPolicy::Disabled),
        )
        .unwrap();
    let spec = machine.spec();
    assert_eq!(spec.network, NetworkMode::Disconnected);
    assert!(spec.shares.is_empty());
    assert!(!spec.guest_tools);
    assert_eq!(spec.clipboard, taovm_domain::ClipboardPolicy::Disabled);
    // 默认值也必须对齐：同类机器的 MachineSpec::new 就是断开，且能直接建机
    // （CLI/MCP 的创建路径同样只调用这个构造器）。
    let default = MachineSpec::new(MachineName::parse("Ubuntu 默认网络").unwrap(), guest);
    assert_eq!(default.network, NetworkMode::Disconnected);
    let default_machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 默认建机").unwrap(), guest)
                .with_cpu_count(2)
                .with_memory_mib(4_096)
                .with_disk_gib(20),
        )
        .unwrap();
    assert_eq!(default_machine.spec().network, NetworkMode::Disconnected);
}

/// Ubuntu Continue+Tools 必须把领域 Running/已验证 RunSession 与
/// RunSessionAuthority 对齐：未确认存活前拒绝配对，确认后临时可配对，
/// terminate 后立即回收；普通新建 Ubuntu 默认不启用 Tools。
#[test]
fn ubuntu_session_domain_and_authority_follow_lifecycle() {
    let root = TempRoot::new("ubuntu-domain-session");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu Tools 会话").unwrap(), guest)
                .with_cpu_count(2)
                .with_memory_mib(4_096)
                .with_disk_gib(20),
        )
        .unwrap();
    // 新建 Ubuntu x64 默认关闭 Tools；用户必须主动打开。
    assert!(!machine.spec().guest_tools);
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let disabled = backend
        .service
        .begin_ubuntu_session(machine.id(), machine.revision(), holder.clone())
        .unwrap_err();
    assert_eq!(disabled.code(), ServiceErrorCode::InvalidState);

    let enabled = backend
        .update_config(
            machine.id(),
            machine.revision(),
            vec![
                ConfigChange::guest_tools(true),
                ConfigChange::ubuntu_tools_network(true),
            ],
        )
        .unwrap()
        .machine;
    bind_test_runtime(&backend, &enabled);
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (generation, launch_spec) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder)
        .unwrap();
    assert!(generation > 0);
    assert!(launch_spec.ubuntu_continue_tools_enabled());
    let starting = backend.service.get_machine(machine.id()).unwrap();
    assert_eq!(starting.state(), LifecycleState::Starting);
    let session = starting.session().expect("reserved session");
    assert_eq!(session.generation(), generation);
    assert!(!session.is_verified());

    let running = backend
        .service
        .record_ubuntu_session(
            machine.id(),
            generation,
            taovm_domain::EngineState::Running,
            Some("测试运行".to_owned()),
        )
        .unwrap()
        .expect("running machine");
    assert_eq!(running.state(), LifecycleState::Running);
    assert!(
        running
            .session()
            .is_some_and(|session| session.is_verified())
    );
    assert_eq!(running.session_generation(), Some(generation));

    // 领域已验证但发放器尚未 confirm_live：配对仍被阻断。
    let unconfirmed = backend.guest_interop(machine.id()).unwrap();
    assert!(unconfirmed.observation_confirmed);
    assert!(!unconfirmed.can_begin_pairing);

    taovm_application::RunSessionAuthority::confirm_live(
        backend.run_authority.as_ref(),
        machine.id(),
        generation,
    )
    .unwrap();
    let confirmed = backend.guest_interop(machine.id()).unwrap();
    assert!(
        confirmed.can_begin_pairing,
        "blockers: {:?}",
        confirmed.blockers
    );
    // Ubuntu 端点固定到 guestfwd 别名，不是 Stambha 的 10.0.2.2。
    assert_eq!(
        taovm_application::guest::UBUNTU_TOOLS_GUEST_ENDPOINT,
        taovm_install::ubuntu::TOOLS_GUEST_ENDPOINT
    );

    taovm_application::RunSessionAuthority::terminate(
        backend.run_authority.as_ref(),
        machine.id(),
        generation,
    );
    let _ = backend.guest.run_terminated(machine.id(), generation);
    let stopped = backend
        .service
        .record_ubuntu_session(
            machine.id(),
            generation,
            taovm_domain::EngineState::Stopped,
            Some("测试结束".to_owned()),
        )
        .unwrap()
        .expect("stopped machine");
    assert_eq!(stopped.state(), LifecycleState::Stopped);
    assert!(stopped.session().is_none());
    let snapshot = backend.guest_interop(machine.id()).unwrap();
    assert!(!snapshot.can_begin_pairing);
    // 迟到的旧代次观测不能把已结束机器重新写成运行中。
    assert!(
        backend
            .service
            .record_ubuntu_session(
                machine.id(),
                generation,
                taovm_domain::EngineState::Running,
                None,
            )
            .unwrap()
            .is_none()
    );
}

/// 旧 Ubuntu 记录（只有 guest_tools=true、缺少 ubuntu_tools_network）不得启用
/// 受限通道；新启用的通道位还必须与待生效投影一致。
#[test]
fn ubuntu_tools_route_requires_explicit_channel_opt_in() {
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let legacy = MachineSpec::new(MachineName::parse("旧 Ubuntu Tools").unwrap(), guest)
        .with_guest_tools(true);
    assert!(!legacy.ubuntu_tools_network);
    assert!(!crate::ubuntu::ubuntu_tools_route(
        taovm_application::UbuntuMode::Continue,
        &legacy
    ));
    let opted_in = legacy.clone().with_ubuntu_tools_network(true);
    assert!(crate::ubuntu::ubuntu_tools_route(
        taovm_application::UbuntuMode::Continue,
        &opted_in
    ));
    assert!(!crate::ubuntu::ubuntu_tools_route(
        taovm_application::UbuntuMode::Trial,
        &opted_in
    ));
    assert!(!crate::ubuntu::ubuntu_tools_route(
        taovm_application::UbuntuMode::Install,
        &opted_in
    ));
}

/// 回归：共享的受控登记表只有精确 `(machine, generation)` 命中时才把通道
/// 标为 guestfwd；未登记、换代、其它机器、失败/终态移除后都必须回退 Direct，
/// 且迟到旧代次的失败/移除不能删掉同机新登记。
#[test]
fn guestfwd_transport_registration_is_confined_to_exact_controlled_run() {
    let root = TempRoot::new("ubuntu-tools-route-registration");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let one = taovm_domain::MachineId::new_v4();
    let other = taovm_domain::MachineId::new_v4();
    use taovm_guest_host::GuestChannelTransport;

    assert_eq!(
        backend.ubuntu_tools_sessions.channel_transport(one, 5),
        GuestChannelTransport::Direct
    );
    backend.register_ubuntu_tools_session(one, 5);
    assert!(backend.has_ubuntu_tools_session(one, 5));
    assert_eq!(
        backend.ubuntu_tools_sessions.channel_transport(one, 5),
        GuestChannelTransport::Guestfwd
    );
    assert_eq!(
        backend.ubuntu_tools_sessions.channel_transport(one, 6),
        GuestChannelTransport::Direct
    );
    assert_eq!(
        backend.ubuntu_tools_sessions.channel_transport(other, 5),
        GuestChannelTransport::Direct
    );
    assert_eq!(
        backend.ubuntu_tools_sessions.channel_transport(one, 0),
        GuestChannelTransport::Direct
    );

    // 迟到/不匹配代次的终态或失败清理不碰当前登记。
    assert!(!backend.take_ubuntu_tools_session(one, 6));
    assert!(backend.has_ubuntu_tools_session(one, 5));
    assert_eq!(
        backend.ubuntu_tools_sessions.channel_transport(one, 5),
        GuestChannelTransport::Guestfwd
    );

    // 匹配终结后立即回退 Direct；同机新登记替换旧代次。
    assert!(backend.take_ubuntu_tools_session(one, 5));
    assert_eq!(
        backend.ubuntu_tools_sessions.channel_transport(one, 5),
        GuestChannelTransport::Direct
    );
    backend.register_ubuntu_tools_session(one, 7);
    backend.register_ubuntu_tools_session(one, 8);
    assert!(!backend.has_ubuntu_tools_session(one, 7));
    assert!(backend.has_ubuntu_tools_session(one, 8));
    assert_eq!(
        backend.ubuntu_tools_sessions.channel_transport(one, 7),
        GuestChannelTransport::Direct
    );
    assert_eq!(
        backend.ubuntu_tools_sessions.channel_transport(one, 8),
        GuestChannelTransport::Guestfwd
    );
}

/// 待生效配置投影必须驱动下一次实际启动与领域提交，且待生效关闭 Tools 时
/// Continue 不再接入受限通道。
#[test]
fn ubuntu_pending_changes_are_used_and_only_commit_with_projected_spec() {
    let root = TempRoot::new("ubuntu-pending-launch");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 待生效").unwrap(), guest)
                .with_cpu_count(2)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (generation, launch_spec) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder.clone())
        .unwrap();
    assert!(launch_spec.ubuntu_continue_tools_enabled());
    let running = backend
        .service
        .record_ubuntu_session(
            machine.id(),
            generation,
            taovm_domain::EngineState::Running,
            Some("运行".to_owned()),
        )
        .unwrap()
        .expect("running");
    let pending = backend
        .update_config(
            machine.id(),
            running.revision(),
            vec![
                ConfigChange::memory_mib(6_144),
                ConfigChange::guest_tools(false),
                ConfigChange::ubuntu_tools_network(false),
            ],
        )
        .unwrap()
        .machine;
    assert_eq!(pending.spec().memory_mib, 4_096);
    assert!(pending.spec().ubuntu_continue_tools_enabled());
    let projected = backend
        .service
        .preview_ubuntu_launch_spec(machine.id(), pending.revision())
        .unwrap();
    assert_eq!(projected.memory_mib, 6_144);
    assert!(!projected.guest_tools);
    assert!(!projected.ubuntu_continue_tools_enabled());
    assert!(!crate::ubuntu::ubuntu_tools_route(
        taovm_application::UbuntuMode::Continue,
        &projected
    ));

    // 结束当前会话后再次启动：有效投影 Tools 关闭，领域预留必须拒绝且不提交
    // pending；先让领域回到可启动的已停止状态。
    let stopped = backend
        .service
        .record_ubuntu_session(
            machine.id(),
            generation,
            taovm_domain::EngineState::Stopped,
            Some("停止".to_owned()),
        )
        .unwrap()
        .expect("stopped");
    assert_eq!(stopped.spec().memory_mib, 4_096);
    assert_eq!(stopped.pending().len(), 3);
    let refused = backend
        .service
        .begin_ubuntu_session(machine.id(), stopped.revision(), holder.clone())
        .unwrap_err();
    assert_eq!(refused.code(), ServiceErrorCode::InvalidState);
    let unchanged = backend.service.get_machine(machine.id()).unwrap();
    assert_eq!(unchanged.state(), LifecycleState::Stopped);
    assert_eq!(unchanged.spec().memory_mib, 4_096);
    assert!(unchanged.spec().ubuntu_continue_tools_enabled());
}

/// 待生效内存变更必须进入下一次 Ubuntu 引擎启动投影，并在确认运行时按该投影
/// 提交到已提交 spec（而不是启动旧值、记录新值）。
#[test]
fn ubuntu_pending_memory_launch_spec_commits_with_run() {
    let root = TempRoot::new("ubuntu-pending-commit");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 待生效提交").unwrap(), guest)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (gen1, _) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder.clone())
        .unwrap();
    let running = backend
        .service
        .record_ubuntu_session(machine.id(), gen1, taovm_domain::EngineState::Running, None)
        .unwrap()
        .unwrap();
    let pending = backend
        .update_config(
            machine.id(),
            running.revision(),
            vec![ConfigChange::memory_mib(6_144)],
        )
        .unwrap()
        .machine;
    assert_eq!(pending.spec().memory_mib, 4_096);
    assert_eq!(pending.pending().len(), 1);
    let stopped = backend
        .service
        .record_ubuntu_session(machine.id(), gen1, taovm_domain::EngineState::Stopped, None)
        .unwrap()
        .unwrap();
    assert_eq!(stopped.pending().len(), 1);
    let (gen2, launch_spec) = backend
        .service
        .begin_ubuntu_session(machine.id(), stopped.revision(), holder)
        .unwrap();
    assert!(gen2 > gen1);
    assert_eq!(launch_spec.memory_mib, 6_144);
    let confirmed = backend
        .service
        .record_ubuntu_session(machine.id(), gen2, taovm_domain::EngineState::Running, None)
        .unwrap()
        .unwrap();
    assert_eq!(confirmed.spec().memory_mib, 6_144);
    assert!(confirmed.pending().is_empty());
}

/// 重开后领域会话变为 Unknown：按 Ubuntu 持久化许可对账出进程已不在时，
/// 必须结算为 Crashed 并清除会话，恢复继续启动能力。
#[test]
fn ubuntu_reopen_reconciles_unknown_domain_when_process_is_gone() {
    let root = TempRoot::new("ubuntu-reopen-crashed");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 重开对账").unwrap(), guest)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (generation, _) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder)
        .unwrap();
    backend
        .service
        .record_ubuntu_session(
            machine.id(),
            generation,
            taovm_domain::EngineState::Running,
            Some("运行".to_owned()),
        )
        .unwrap();
    let dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let mut record = ubuntu_run_record(machine.id());
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Running;
    record.spawn_intent = true;
    record.pid = Some(u32::MAX - 1);
    record.process_start_time = Some(1);
    record.guest_started = Some(true);
    taovm_install::ubuntu::write_session_record(&dir, &record).unwrap();
    drop(manager);

    let reopened = Manager::open(root.0.clone()).unwrap();
    let reopened_backend = reopened.backend_handle();
    assert_eq!(
        reopened_backend
            .service
            .get_machine(machine.id())
            .unwrap()
            .state(),
        LifecycleState::Unknown
    );
    let observed = reopened_backend.observe_machine(machine.id()).unwrap();
    assert_eq!(observed.state, LifecycleState::Crashed);
    let stored = reopened_backend.service.get_machine(machine.id()).unwrap();
    assert_eq!(stored.state(), LifecycleState::Crashed);
    assert!(stored.session().is_none());
    assert!(stored.pending().is_empty());
}

/// 重开后领域 Unknown 且进程已不在时，显式放弃入口也必须能结算 Ubuntu 机器。
#[test]
fn ubuntu_reopen_abandon_settles_unknown_domain() {
    let root = TempRoot::new("ubuntu-reopen-abandon");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 放弃对账").unwrap(), guest)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (generation, _) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder)
        .unwrap();
    backend
        .service
        .record_ubuntu_session(
            machine.id(),
            generation,
            taovm_domain::EngineState::Running,
            Some("运行".to_owned()),
        )
        .unwrap();
    let dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let mut record = ubuntu_run_record(machine.id());
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Running;
    record.spawn_intent = true;
    record.pid = Some(u32::MAX - 1);
    record.process_start_time = Some(1);
    record.guest_started = Some(true);
    taovm_install::ubuntu::write_session_record(&dir, &record).unwrap();
    drop(manager);

    let reopened = Manager::open(root.0.clone()).unwrap();
    let reopened_backend = reopened.backend_handle();
    let abandoned = reopened_backend
        .abandon_unconfirmed_run(machine.id(), true)
        .unwrap();
    assert_eq!(abandoned.state(), LifecycleState::Stopped);
    assert!(abandoned.session().is_none());
    let engine_record = taovm_install::ubuntu::read_session_record(&dir)
        .unwrap()
        .expect("explicit abandon record");
    assert_eq!(
        engine_record.exit_reason,
        Some(taovm_install::ubuntu::RunExitReason::ExplicitAbandon)
    );
}

/// 重开后无法确认进程身份（Unverified）时，不得伪造 Stopped/Crashed；
/// 领域保持 Unknown，恢复入口返回明确的未确认错误。
#[test]
fn ubuntu_reopen_unverified_session_stays_unknown() {
    let root = TempRoot::new("ubuntu-reopen-unverified");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 未确认重开").unwrap(), guest)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (generation, _) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder)
        .unwrap();
    backend
        .service
        .record_ubuntu_session(
            machine.id(),
            generation,
            taovm_domain::EngineState::Running,
            Some("运行".to_owned()),
        )
        .unwrap();
    let dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let mut record = ubuntu_run_record(machine.id());
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Running;
    record.spawn_intent = true;
    // 当前测试进程真实存活但许可缺少启动时间 → assess_lease 必须判 Unknown。
    record.pid = Some(std::process::id());
    record.process_start_time = None;
    record.guest_started = Some(true);
    taovm_install::ubuntu::write_session_record(&dir, &record).unwrap();
    drop(manager);

    let reopened = Manager::open(root.0.clone()).unwrap();
    let reopened_backend = reopened.backend_handle();
    assert_eq!(
        reopened_backend
            .service
            .get_machine(machine.id())
            .unwrap()
            .state(),
        LifecycleState::Unknown
    );
    let error = reopened_backend.recover_machine(machine.id()).unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineUnverified);
    let stored = reopened_backend.service.get_machine(machine.id()).unwrap();
    assert_eq!(stored.state(), LifecycleState::Unknown);
    assert!(stored.session().is_some());
}

/// 启动期间的状态刷新/观测/恢复不得把进程内预留的领域 Starting 当作重开遗留，
/// 即使磁盘上还留着上一次运行（已退出）的 Ubuntu 许可。
#[test]
fn ubuntu_starting_marker_blocks_reconcile_from_consuming_old_permit() {
    let root = TempRoot::new("ubuntu-starting-race");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 启动竞争").unwrap(), guest)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let mut old_record = ubuntu_run_record(machine.id());
    old_record.phase = taovm_install::ubuntu::UbuntuRunPhase::Exited;
    old_record.exit_reason = Some(taovm_install::ubuntu::RunExitReason::LaunchFailed);
    taovm_install::ubuntu::write_session_record(&dir, &old_record).unwrap();

    let guard = backend.begin_ubuntu_starting(machine.id());
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let started = backend
        .service
        .begin_ubuntu_session_with_snapshot(machine.id(), fresh.revision(), holder)
        .unwrap();
    let generation = started.generation;
    backend.register_ubuntu_tools_session(machine.id(), generation);

    // 启动期间 Manager 拒绝配置/待生效写入，避免并发变更与启动快照交错。
    let current = backend.service.get_machine(machine.id()).unwrap();
    let config_error = backend
        .update_config(
            machine.id(),
            current.revision(),
            vec![ConfigChange::memory_mib(8_192)],
        )
        .unwrap_err();
    assert_eq!(config_error.code(), ServiceErrorCode::InvalidState);

    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(
        status
            .blocker
            .as_deref()
            .is_some_and(|text| text.contains("正在启动")),
        "blocker: {:?}",
        status.blocker
    );
    assert_eq!(
        backend.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Starting
    );
    let observed = backend.observe_machine(machine.id()).unwrap_err();
    assert_eq!(observed.code(), ServiceErrorCode::EngineUnverified);
    let recovered = backend.recover_machine(machine.id()).unwrap_err();
    assert_eq!(recovered.code(), ServiceErrorCode::InvalidState);
    assert_eq!(
        backend.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Starting
    );

    let _ = backend.take_ubuntu_tools_session(machine.id(), generation);
    let _ = backend
        .service
        .abort_ubuntu_session(machine.id(), generation, "test cleanup");
    drop(guard);
    assert_eq!(
        backend.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Stopped
    );
}

/// 启动确认只提交启动时捕获的 pending 快照；启动期间并发新增的待生效项
/// 保留到下一次启动，且领域提交结果与实际启动网络一致。
#[test]
fn ubuntu_confirm_commits_launch_snapshot_and_keeps_concurrent_pending() {
    let root = TempRoot::new("ubuntu-launch-snapshot");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 启动快照").unwrap(), guest)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (gen1, _) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder.clone())
        .unwrap();
    let running = backend
        .service
        .record_ubuntu_session(machine.id(), gen1, taovm_domain::EngineState::Running, None)
        .unwrap()
        .unwrap();
    let pending = backend
        .update_config(
            machine.id(),
            running.revision(),
            vec![ConfigChange::memory_mib(6_144)],
        )
        .unwrap()
        .machine;
    assert_eq!(pending.pending().len(), 1);
    let stopped = backend
        .service
        .record_ubuntu_session(machine.id(), gen1, taovm_domain::EngineState::Stopped, None)
        .unwrap()
        .unwrap();
    let started = backend
        .service
        .begin_ubuntu_session_with_snapshot(machine.id(), stopped.revision(), holder)
        .unwrap();
    assert_eq!(started.launch_spec.memory_mib, 6_144);
    assert_eq!(started.pending_snapshot.len(), 1);

    // 模拟 Starting 期间另一个应用层调用写入新的待生效通道关闭；它不应被本次
    // 启动确认提交（实际 QEMU 仍按启用通道的 launch_spec 启动）。
    let current = backend.service.get_machine(machine.id()).unwrap();
    backend
        .update_config(
            machine.id(),
            current.revision(),
            vec![ConfigChange::ubuntu_tools_network(false)],
        )
        .unwrap();
    let confirmed = backend
        .service
        .confirm_ubuntu_session_running(
            machine.id(),
            started.generation,
            &started.pending_snapshot,
            Some("运行".to_owned()),
        )
        .unwrap()
        .unwrap();
    assert_eq!(confirmed.spec().memory_mib, 6_144);
    assert!(confirmed.spec().ubuntu_continue_tools_enabled());
    assert_eq!(confirmed.pending().len(), 1);
    assert_eq!(
        confirmed.pending().changes()[0].field,
        taovm_domain::ConfigField::UbuntuToolsNetwork
    );
}

/// 启动标记覆盖断网/试用/安装等所有 Ubuntu 启动：期间配置、放弃待生效与
/// 通用观测/恢复都按启动中拒绝，不再只保护 Tools 通道路径。
#[test]
fn ubuntu_starting_marker_covers_offline_starts_and_blocks_config() {
    let root = TempRoot::new("ubuntu-starting-offline-marker");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 断网启动保护").unwrap(), guest)
                .with_memory_mib(4_096),
        )
        .unwrap();
    let guard = backend.begin_ubuntu_starting(machine.id());
    let current = backend.service.get_machine(machine.id()).unwrap();
    let config_error = backend
        .update_config(
            machine.id(),
            current.revision(),
            vec![ConfigChange::memory_mib(8_192)],
        )
        .unwrap_err();
    assert_eq!(config_error.code(), ServiceErrorCode::InvalidState);
    let discard_error = backend
        .discard_pending(machine.id(), current.revision())
        .unwrap_err();
    assert_eq!(discard_error.code(), ServiceErrorCode::InvalidState);
    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(
        status
            .blocker
            .as_deref()
            .is_some_and(|text| text.contains("正在启动")),
        "blocker: {:?}",
        status.blocker
    );
    let observed = backend.observe_machine(machine.id()).unwrap_err();
    assert_eq!(observed.code(), ServiceErrorCode::EngineUnverified);
    let recovered = backend.recover_machine(machine.id()).unwrap_err();
    assert_eq!(recovered.code(), ServiceErrorCode::InvalidState);
    drop(guard);
    assert_eq!(
        backend
            .service
            .get_machine(machine.id())
            .unwrap()
            .spec()
            .memory_mib,
        4_096
    );
}

/// 启动快照只提交仍与当前 pending 相同的项：被放弃或被立即生效新配置覆盖的
/// 旧 pending 不得被写回 spec 覆盖/复活。
#[test]
fn ubuntu_offline_launch_snapshot_skips_discarded_or_overwritten_pending() {
    let root = TempRoot::new("ubuntu-snapshot-no-resurrect");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 快照不复活").unwrap(), guest)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (gen1, _) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder.clone())
        .unwrap();
    let running = backend
        .service
        .record_ubuntu_session(machine.id(), gen1, taovm_domain::EngineState::Running, None)
        .unwrap()
        .unwrap();
    backend
        .update_config(
            machine.id(),
            running.revision(),
            vec![ConfigChange::memory_mib(6_144)],
        )
        .unwrap();
    let stopped = backend
        .service
        .record_ubuntu_session(machine.id(), gen1, taovm_domain::EngineState::Stopped, None)
        .unwrap()
        .unwrap();
    let preview = backend
        .service
        .preview_ubuntu_launch(machine.id(), stopped.revision())
        .unwrap();
    assert_eq!(preview.pending_snapshot.len(), 1);
    let discarded = backend
        .service
        .discard_pending(machine.id(), stopped.revision(), &CancelToken::new())
        .unwrap()
        .machine;
    assert!(discarded.pending().is_empty());
    let committed = backend
        .service
        .commit_ubuntu_launch_snapshot(machine.id(), &preview.pending_snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(committed.spec().memory_mib, 4_096);
    assert!(committed.pending().is_empty());

    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (gen2, _) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder)
        .unwrap();
    let running = backend
        .service
        .record_ubuntu_session(machine.id(), gen2, taovm_domain::EngineState::Running, None)
        .unwrap()
        .unwrap();
    backend
        .update_config(
            machine.id(),
            running.revision(),
            vec![ConfigChange::memory_mib(7_680)],
        )
        .unwrap();
    let stopped = backend
        .service
        .record_ubuntu_session(machine.id(), gen2, taovm_domain::EngineState::Stopped, None)
        .unwrap()
        .unwrap();
    let preview = backend
        .service
        .preview_ubuntu_launch(machine.id(), stopped.revision())
        .unwrap();
    assert_eq!(preview.spec.memory_mib, 7_680);
    let overwritten = backend
        .update_config(
            machine.id(),
            stopped.revision(),
            vec![ConfigChange::memory_mib(8_192)],
        )
        .unwrap()
        .machine;
    assert_eq!(overwritten.spec().memory_mib, 8_192);
    assert!(overwritten.pending().is_empty());
    let committed = backend
        .service
        .commit_ubuntu_launch_snapshot(machine.id(), &preview.pending_snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(committed.spec().memory_mib, 8_192);
    assert!(committed.pending().is_empty());
}

/// 不创建领域 RunSession 的 Ubuntu 启动成功后，启动快照也能提交到已提交 spec；
/// 重复提交幂等，不留下旧 pending。
#[test]
fn ubuntu_offline_launch_commits_pending_snapshot() {
    let root = TempRoot::new("ubuntu-offline-commit");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 断网提交").unwrap(), guest)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let (gen1, _) = backend
        .service
        .begin_ubuntu_session(machine.id(), fresh.revision(), holder)
        .unwrap();
    let running = backend
        .service
        .record_ubuntu_session(machine.id(), gen1, taovm_domain::EngineState::Running, None)
        .unwrap()
        .unwrap();
    let pending = backend
        .update_config(
            machine.id(),
            running.revision(),
            vec![ConfigChange::memory_mib(6_144)],
        )
        .unwrap()
        .machine;
    let stopped = backend
        .service
        .record_ubuntu_session(machine.id(), gen1, taovm_domain::EngineState::Stopped, None)
        .unwrap()
        .unwrap();
    assert_eq!(pending.pending().len(), 1);
    let preview = backend
        .service
        .preview_ubuntu_launch(machine.id(), stopped.revision())
        .unwrap();
    let committed = backend
        .service
        .commit_ubuntu_launch_snapshot(machine.id(), &preview.pending_snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(committed.spec().memory_mib, 6_144);
    assert!(committed.pending().is_empty());
    let again = backend
        .service
        .commit_ubuntu_launch_snapshot(machine.id(), &preview.pending_snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(again.revision(), committed.revision());
}

/// 通用 observe_machine/recover_machine 对没有领域会话的 Ubuntu 试用/安装/旧
/// Continue 不能因缺少 RunSession 就报告已停止；引擎报告运行中时必须返回未确认
/// 错误并保持领域状态不变。
#[test]
fn ubuntu_observe_machine_does_not_report_unmanaged_running_session_as_stopped() {
    let root = TempRoot::new("ubuntu-unmanaged-observe");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(MachineSpec::new(
            MachineName::parse("Ubuntu 无领域会话").unwrap(),
            guest,
        ))
        .unwrap();
    let dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let mut record = ubuntu_run_record(machine.id());
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Running;
    record.spawn_intent = true;
    record.pid = Some(std::process::id());
    record.process_start_time =
        taovm_stambha::process::ProcessIdentity::capture(std::process::id()).start_time;
    record.guest_started = Some(true);
    taovm_install::ubuntu::write_session_record(&dir, &record).unwrap();

    let observed = backend.observe_machine(machine.id()).unwrap_err();
    assert_eq!(observed.code(), ServiceErrorCode::EngineUnverified);
    let recovered = backend.recover_machine(machine.id()).unwrap_err();
    assert_eq!(recovered.code(), ServiceErrorCode::EngineUnverified);
    assert_eq!(
        backend.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Stopped
    );
}

/// 构造隔离测试用 Ubuntu 运行许可（不创建任何真实磁盘/进程）。
fn ubuntu_run_record(machine_id: MachineId) -> taovm_install::ubuntu::UbuntuRunRecord {
    taovm_install::ubuntu::UbuntuRunRecord::launch(
        "permit".to_owned(),
        machine_id.as_uuid().to_string(),
        taovm_install::ubuntu::UbuntuMode::Continue,
        taovm_install::ubuntu::UbuntuLaunchEvidence {
            args_sha256: "a".repeat(64),
            engine_sha256: "b".repeat(64),
            iso_sha256: None,
            tools_iso_sha256: None,
            tools_iso_manifest_sha256: None,
            tools_iso_version: None,
            vars_sha256: "c".repeat(64),
            runtime_manifest_sha256: "d".repeat(64),
            runtime_rel: "synthetic/p20c".to_owned(),
            disk_rel: Some("disks/system.raw".to_owned()),
            disk_gib: None,
        },
    )
}

/// 旧试用记录可能存的是 NAT（当时没被拦住），而 Ubuntu 实际是 `-nic none`。
/// 必须非破坏性降级：原记录不改、状态明确说明、其它字段仍可编辑，改为断开即
/// 可继续；新建 NAT 则在保存阶段拒绝。
#[test]
fn ubuntu_nat_is_rejected_and_legacy_nat_degrades_then_migrates() {
    let root = TempRoot::new("ubuntu-legacy-nat");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let nat_spec = MachineSpec::new(MachineName::parse("Ubuntu 旧 NAT").unwrap(), guest)
        .with_memory_mib(4_096)
        .with_network(NetworkMode::Nat);
    let error = backend.create_machine(nat_spec.clone()).unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::NetworkUnsupported);
    assert!(
        error.hint().unwrap_or_default().contains("断开"),
        "hint: {:?}",
        error.hint()
    );
    assert!(backend.list_machines().unwrap().machines.is_empty());

    // 直接写入权威仓库，模拟旧客户端留下的 NAT 记录。
    let legacy = Machine::create(
        MachineId::new_v4(),
        nat_spec,
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .unwrap();
    backend
        .service
        .machines()
        .insert(&legacy, &CancelToken::new())
        .unwrap();

    let status = backend.ubuntu_install_status(legacy.id()).unwrap();
    assert!(
        status
            .blocker
            .as_deref()
            .is_some_and(|text| text.contains("只支持「断开」") && text.contains("NAT")),
        "blocker: {:?}",
        status.blocker
    );
    assert!(!status.can_trial && !status.can_install && !status.can_continue);
    // 记录没有被改写。
    let stored = backend.service.get_machine(legacy.id()).unwrap();
    assert_eq!(stored.spec().network, NetworkMode::Nat);

    // 启动前也会再校验一次，错误必须指向配置页而不是让用户重建机器。
    let blocked = backend
        .start_ubuntu_session(taovm_application::UbuntuStartRequest {
            machine_id: legacy.id(),
            mode: taovm_application::UbuntuMode::Trial,
            expected_revision: stored.revision(),
            disk_gib: 20,
        })
        .unwrap_err();
    assert_eq!(blocked.code(), ServiceErrorCode::InvalidState);
    assert!(
        blocked.message().contains("只支持「断开」"),
        "message: {}",
        blocked.message()
    );
    assert!(
        blocked.hint().unwrap_or_default().contains("网络配置"),
        "hint: {:?}",
        blocked.hint()
    );

    // 编辑其它字段仍允许（旧记录不会把配置页锁死）。
    let edited = backend
        .update_config(
            legacy.id(),
            stored.revision(),
            vec![ConfigChange::memory_mib(6_144)],
        )
        .unwrap();
    assert_eq!(edited.machine.spec().network, NetworkMode::Nat);

    // 改为断开：保存成功，阻断消失。
    let fixed = backend
        .update_config(
            legacy.id(),
            edited.machine.revision(),
            vec![ConfigChange::network(NetworkMode::Disconnected)],
        )
        .unwrap();
    assert_eq!(fixed.machine.spec().network, NetworkMode::Disconnected);
    let status = backend.ubuntu_install_status(legacy.id()).unwrap();
    assert!(
        !status
            .blocker
            .as_deref()
            .is_some_and(|text| text.contains("只支持「断开」")),
        "network blocker must clear: {:?}",
        status.blocker
    );
}

/// 重开后一个仍存活的进程只能观察：能力报告不得宣称可暂停/可关机，控制命令
/// 必须明确说“没有控制句柄”，且不按 PID 操作。
#[test]
fn adopted_live_session_is_never_reported_as_controllable() {
    let root = TempRoot::new("adopted-live");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "重开只读"))
        .unwrap();
    bind_test_runtime(&backend, &machine);

    // 只补 P09 运行许可：控制面证据只读许可与进程身份，不要求安装记录。
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let recovery = machine_dir.join("recovery");
    std::fs::create_dir_all(&recovery).unwrap();
    let identity = taovm_stambha::process::ProcessIdentity::capture(std::process::id());
    let record = serde_json::json!({
        "schema_version": taovm_install::RUN_SESSION_SCHEMA,
        "machine_id": machine.id().canonical(),
        "generation": 1,
        "phase": "running",
        "permit_id": "00000000-0000-4000-8000-000000000001",
        "pid": std::process::id(),
        "process_start_time": identity.start_time,
        "qemu_args_sha256": "",
        "runtime_manifest_sha256": "",
        "engine_sha256": "",
        "console_device": null,
        "started_at": {"unix_ms": 1, "rfc3339": "1970-01-01T00:00:00.001Z"},
        "updated_at": {"unix_ms": 1, "rfc3339": "1970-01-01T00:00:00.001Z"},
        "exit_reason": null,
        "exit_code": null,
        "exit_success": null,
        "note": null
    });
    std::fs::write(
        recovery.join(taovm_install::RUN_SESSION_FILE),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();

    let fresh = backend.service.get_machine(machine.id()).unwrap();
    let runtime = fresh.runtime().expect("runtime bound").clone();
    let probe = taovm_application::EngineGateway::probe(
        backend.runtime_engine().as_ref(),
        &taovm_application::ProbeRequest {
            machine_id: machine.id(),
            spec: fresh.spec().clone(),
            runtime,
        },
    )
    .expect("probe");
    for id in [
        taovm_domain::CapabilityId::MachineStart,
        taovm_domain::CapabilityId::MachinePause,
        taovm_domain::CapabilityId::MachineStop,
    ] {
        assert!(
            !probe.is_available(id),
            "{id:?} must not be claimed while the handle is gone"
        );
        let text = probe.status(id).blocking_text().unwrap_or_default();
        assert!(
            text.contains("控制句柄") || text.contains("不能启动第二台"),
            "blocker must name the missing handle: {text}"
        );
    }

    let error = backend
        .runtime_engine()
        .runtime()
        .stop(machine.id().as_uuid(), 1)
        .expect_err("no control handle");
    assert!(
        error.diagnostic.message.contains("控制句柄"),
        "unexpected error: {error}"
    );

    // 失败启动没有确认任何存活代次，也没有签发秘密：互通保持未就绪，不会用
    // 明文 token 或本地推算值让配对“看起来可用”。
    assert!(
        manager.run_credentials.is_empty(),
        "a failed start must not confirm a generation or issue a run secret"
    );
    let snapshot = backend.guest_interop(machine.id()).unwrap();
    assert!(!snapshot.can_begin_pairing);
    // 机器已关机时“先启动”与“没有运行会话”是同一个原因；快照只保留一条，
    // 不再重复报 no_run_session。仍然必须把配对阻断。
    assert_eq!(
        snapshot.blockers.len(),
        1,
        "one merged reason expected: {:?}",
        snapshot.blockers
    );
    assert_eq!(
        snapshot.blockers[0].code,
        taovm_application::GuestBlockerCode::MachineNotRunning,
        "pairing must stay blocked without a delivered secret: {:?}",
        snapshot.blockers
    );
}

/// 只有安装会话拥有“停止任务”；没有安装会话时，桌面窗口不得停掉虚拟机。
#[test]
fn console_stop_requires_an_install_session() {
    let root = TempRoot::new("console-stop");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "控制台停止"))
        .unwrap();
    let error = backend.console_request_stop(machine.id(), 1).unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ConsoleUnavailable);
    let hint = error.hint().unwrap_or_default();
    assert!(
        hint.contains("启动") || hint.contains("关机"),
        "hint must point at a real entry point: {hint}"
    );
    // 仍然不允许通过关闭窗口/停止任务结束进程。
    assert!(
        !hint.contains("按 PID") && !hint.contains("结束进程"),
        "hint must not suggest killing a process: {hint}"
    );
}

/// Revision CAS is the UI's stale-response guard at the data layer. A stale save
/// must not overwrite the newer edit.
#[test]
fn stale_config_edit_does_not_overwrite() {
    let root = TempRoot::new("stale");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "并发测试"))
        .unwrap();
    let first = backend
        .update_config(
            machine.id(),
            machine.revision(),
            vec![ConfigChange::memory_mib(16_384)],
        )
        .unwrap();
    let error = backend
        .update_config(
            machine.id(),
            machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::StaleRevision);
    assert!(error.is_retryable());
    let reloaded = backend
        .list_machines()
        .unwrap()
        .machines
        .into_iter()
        .find(|candidate| candidate.id() == machine.id())
        .unwrap();
    assert_eq!(reloaded.spec().memory_mib, 16_384);
    assert_eq!(reloaded.revision(), first.machine.revision());
}

/// A damaged derived projection is repaired on reopen from SQLite; the machine
/// list must remain healthy and startup notices must explain the repair.
#[test]
fn damaged_projection_is_reported_and_repaired() {
    let root = TempRoot::new("recovery");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "恢复测试"))
        .unwrap();
    drop(backend);
    drop(manager);

    let projection = root
        .0
        .join("machines")
        .join(machine.id().canonical())
        .join("machine.json");
    fs::write(&projection, b"not json").unwrap();

    let manager = Manager::open(root.0.clone()).unwrap();
    assert!(
        manager
            .startup_notices()
            .iter()
            .any(|notice| notice.contains("已修复")),
        "startup notices: {:?}",
        manager.startup_notices()
    );
    let backend = manager.backend();
    let listed = backend.list_machines().unwrap();
    assert_eq!(listed.machines.len(), 1);
    let repaired = fs::read(&projection).unwrap();
    serde_json::from_slice::<serde_json::Value>(&repaired).expect("projection must be valid JSON");
}

/// Selecting another machine is view state, but reopening must restore it only
/// when the record still exists. Preferences are normalized on load.
#[test]
fn saved_selection_survives_restart() {
    let root = TempRoot::new("selection");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Debian"))
        .unwrap();
    let mut preferences = backend.load_preferences().unwrap();
    preferences.last_selected = Some(machine.id());
    preferences.sidebar_collapsed = true;
    backend.save_preferences(&preferences).unwrap();
    drop(backend);
    drop(manager);

    let manager = Manager::open(root.0.clone()).unwrap();
    let loaded = manager.backend().load_preferences().unwrap();
    assert_eq!(loaded.last_selected, Some(machine.id()));
    assert!(loaded.sidebar_collapsed);
}

/// The probe request is built from the manager's data root and only from the
/// paths the caller named; empty/duplicate entries are dropped rather than
/// scanned. This is the regression against "look for the old runtime".
#[test]
fn probe_options_use_the_data_root_and_explicit_assets() {
    let root = TempRoot::new("probe-options");
    let request = HostProbeRequest {
        runtime_dir: Some(format!("{}\\runtime", root.0.display())),
        firmware_paths: vec![
            "  ".to_owned(),
            format!("{}\\a.efi", root.0.display()),
            format!("{}\\A.EFI", root.0.display()),
        ],
    };
    let options = probe_options(&root.0, &request).expect("显式绝对路径应通过");
    assert_eq!(options.data_dir.as_deref(), Some(root.0.as_path()));
    assert_eq!(options.firmware_paths.len(), 1);
    assert_eq!(
        options.runtime_dir.as_deref(),
        Some(root.0.join("runtime").as_path())
    );
}

/// A relative path would be resolved against the process working directory,
/// which the user cannot see in settings, so it must be rejected before any
/// child process starts.
#[test]
fn probe_rejects_relative_assets_without_spawning() {
    let root = TempRoot::new("probe-relative");
    let request = HostProbeRequest {
        runtime_dir: Some("runtimes\\stambha".to_owned()),
        firmware_paths: Vec::new(),
    };
    let error = probe_options(&root.0, &request).unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
    assert!(error.message().contains("绝对路径"));

    let too_many = HostProbeRequest {
        runtime_dir: None,
        firmware_paths: (0..=taovm_application::host::MAX_FIRMWARE_PATHS)
            .map(|index| format!("{}\\{index}.efi", root.0.display()))
            .collect(),
    };
    let error = probe_options(&root.0, &too_many).unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
}

/// A pre-cancelled token must end the probe immediately; nothing is spawned and
/// no report is invented.
#[test]
fn cancelled_host_probe_returns_cancelled() {
    let root = TempRoot::new("probe-cancel");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let request = HostProbeRequest {
        runtime_dir: Some(root.0.join("missing-runtime").display().to_string()),
        firmware_paths: Vec::new(),
    };
    let cancel = CancelToken::new();
    cancel.cancel();
    let started = std::time::Instant::now();
    let error = backend
        .probe_host_environment(request, &cancel)
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::Cancelled);
    assert!(!error.is_retryable());
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

/// A probe timeout is a safe retry because the probe is read-only; an invalid
/// option is not retryable until the path is corrected.
#[test]
fn probe_errors_keep_their_category() {
    let timeout = map_probe_error(taovm_host::ProbeError::TimedOut {
        stage: "核验运行时",
        timeout: std::time::Duration::from_secs(120),
    });
    assert_eq!(timeout.code(), ServiceErrorCode::HostProbeTimedOut);
    assert!(timeout.is_retryable());
    assert!(timeout.message().contains("核验运行时"));

    let invalid = map_probe_error(taovm_host::ProbeError::InvalidOptions(
        "路径不能为空".to_owned(),
    ));
    assert_eq!(invalid.code(), ServiceErrorCode::InvalidRequest);
    assert!(!invalid.is_retryable());

    let cancelled = map_probe_error(taovm_host::ProbeError::Cancelled);
    assert_eq!(cancelled.code(), ServiceErrorCode::Cancelled);
}

// ---------------------------------------------------------------------------
// P07b image library and machine-image binding
// ---------------------------------------------------------------------------

/// Build a tiny but structurally valid IPSW for adapter tests.
///
/// The real catalog reads only the root BuildManifest.plist; every version/build
/// value below is placed in the manifest, never in the file name. The helper is
/// intentionally local to tests so no synthetic image ships with the product.
fn synthetic_ipsw(path: &PathBuf, version: &str, build: &str, models: &[&str]) {
    synthetic_ipsw_with_pad(path, version, build, models, 64 * 1024);
}

/// Same fixture with a caller-chosen padding entry. Download tests need a payload
/// large enough to observe pause/resume progress, while the importer still sees a
/// valid BuildManifest at the ZIP root.
fn synthetic_ipsw_with_pad(
    path: &PathBuf,
    version: &str,
    build: &str,
    models: &[&str],
    pad_bytes: usize,
) {
    use std::io::Write as _;
    let identities = models
        .iter()
        .map(|model| {
            format!(
                "<dict><key>Ap,ProductType</key><string>{model}</string>\
                 <key>Ap,SDKPlatform</key><string>macosx</string>\
                 <key>Info</key><dict><key>BuildNumber</key><string>{build}</string></dict></dict>"
            )
        })
        .collect::<String>();
    let supported = models
        .iter()
        .map(|model| format!("<string>{model}</string>"))
        .collect::<String>();
    let manifest = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <plist version=\"1.0\"><dict>\
         <key>BuildIdentities</key><array>{identities}</array>\
         <key>ProductBuildVersion</key><string>{build}</string>\
         <key>ProductVersion</key><string>{version}</string>\
         <key>SupportedProductTypes</key><array>{supported}</array>\
         </dict></plist>\n"
    );
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let file = fs::File::create(path).unwrap();
    let mut writer = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    writer.start_file("BuildManifest.plist", options).unwrap();
    writer.write_all(manifest.as_bytes()).unwrap();
    writer.start_file("Firmware/pad.bin", options).unwrap();
    // Deterministic pseudo-random padding instead of zeros: download tests need
    // a payload whose size is close to the requested pad, because deflate turns
    // a zero block into a few hundred bytes. The bytes are still reproducible.
    let mut state = 0x1234_5678_u32;
    let pad = (0..pad_bytes)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect::<Vec<u8>>();
    writer.write_all(&pad).unwrap();
    writer.finish().unwrap();
}

/// Build a tiny but structurally valid Ubuntu ISO for adapter tests.
///
/// The fixture contains a real primary volume descriptor, directory records and
/// the Ubuntu live-media tree. Version, architecture and boot facts must come
/// from this content, not from the `.iso` suffix.
fn synthetic_ubuntu_iso(path: &PathBuf, release_line: &str, efi_file: &str) {
    const BLOCK: usize = 2048;
    const SQUASHFS_BYTES: usize = 1024 * 1024;
    const SQUASHFS_SECTORS: usize = SQUASHFS_BYTES / BLOCK;
    const EFI_LBA: usize = 29 + SQUASHFS_SECTORS;
    const ISOLINUX_LBA: usize = EFI_LBA + 1;
    const TOTAL_SECTORS: usize = ISOLINUX_LBA + 1;

    fn both_u32(target: &mut [u8], offset: usize, value: u32) {
        target[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        target[offset + 4..offset + 8].copy_from_slice(&value.to_be_bytes());
    }
    fn both_u16(target: &mut [u8], offset: usize, value: u16) {
        target[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        target[offset + 2..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    fn record_len(name: &str) -> usize {
        let raw = 33 + name.len();
        raw + (raw % 2)
    }
    fn dir_size(children: &[&str]) -> u32 {
        let mut size = 34 + 34;
        for name in children {
            size += record_len(name);
        }
        u32::try_from(size).expect("directory size")
    }
    fn put_record(
        target: &mut [u8],
        position: usize,
        lba: u32,
        size: u32,
        is_dir: bool,
        name: &[u8],
    ) -> usize {
        let unpadded = 33 + name.len();
        let length = unpadded + (unpadded % 2);
        let record = &mut target[position..position + length];
        record.fill(0);
        record[0] = u8::try_from(length).expect("record length");
        both_u32(record, 2, lba);
        both_u32(record, 10, size);
        record[18..25].copy_from_slice(&[124, 1, 1, 0, 0, 0, 0]);
        record[25] = if is_dir { 0x02 } else { 0x00 };
        both_u16(record, 28, 1);
        record[32] = u8::try_from(name.len()).expect("name length");
        record[33..33 + name.len()].copy_from_slice(name);
        position + length
    }

    let info_size = u32::try_from(release_line.len()).expect("release size");
    let boot_dir_size = dir_size(&[efi_file]);
    let total_bytes = TOTAL_SECTORS * BLOCK;
    let mut image = vec![0_u8; total_bytes];

    {
        let pvd = &mut image[16 * BLOCK..17 * BLOCK];
        pvd[0] = 1;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        pvd[40..52].copy_from_slice(b"UBUNTU TEST ");
        both_u32(
            pvd,
            80,
            u32::try_from(TOTAL_SECTORS).expect("volume sectors"),
        );
        both_u16(pvd, 120, 1);
        both_u16(pvd, 124, 1);
        both_u16(pvd, 128, 2048);
        put_record(pvd, 156, 20, 224, true, &[0]);
    }
    {
        // El Torito EFI boot record at sector 17, terminator at 18, catalog at
        // 19. Directory data starts at 20; a valid EFI catalog entry is required
        // for the reader to prove UEFI bootability.
        let boot = &mut image[17 * BLOCK..18 * BLOCK];
        boot[0] = 0;
        boot[1..6].copy_from_slice(b"CD001");
        boot[6] = 1;
        boot[7..7 + 23].copy_from_slice(b"EL TORITO SPECIFICATION");
        boot[71..75].copy_from_slice(&19_u32.to_le_bytes());
        let terminator = &mut image[18 * BLOCK..19 * BLOCK];
        terminator[0] = 255;
        terminator[1..6].copy_from_slice(b"CD001");
        terminator[6] = 1;
        let catalog = &mut image[19 * BLOCK..20 * BLOCK];
        catalog[0] = 1;
        catalog[1] = 0xEF;
        catalog[4..14].copy_from_slice(b"TaoVM test");
        catalog[30] = 0x55;
        catalog[31] = 0xAA;
        let sum = catalog[..32].chunks_exact(2).fold(0_u16, |acc, pair| {
            acc.wrapping_add(u16::from_le_bytes([pair[0], pair[1]]))
        });
        catalog[28..30].copy_from_slice(&0_u16.wrapping_sub(sum).to_le_bytes());
        catalog[32] = 0x88;
    }

    // Root directory at sector 20.
    {
        let dir = &mut image[20 * BLOCK..21 * BLOCK];
        let mut position = put_record(dir, 0, 20, 224, true, &[0]);
        position = put_record(dir, position, 20, 224, true, &[1]);
        position = put_record(dir, position, 21, 108, true, b".DISK");
        position = put_record(dir, position, 22, 208, true, b"CASPER");
        position = put_record(dir, position, 23, 106, true, b"EFI");
        put_record(dir, position, 25, 116, true, b"ISOLINUX");
    }
    // `.disk/info` directory at sector 21.
    {
        let dir = &mut image[21 * BLOCK..22 * BLOCK];
        let mut position = put_record(dir, 0, 21, 108, true, &[0]);
        position = put_record(dir, position, 20, 224, true, &[1]);
        put_record(dir, position, 26, info_size, false, b"INFO.;1");
    }
    // casper directory at sector 22.
    {
        let dir = &mut image[22 * BLOCK..23 * BLOCK];
        let mut position = put_record(dir, 0, 22, 208, true, &[0]);
        position = put_record(dir, position, 20, 224, true, &[1]);
        position = put_record(dir, position, 27, 64, false, b"VMLINUZ.;1");
        position = put_record(dir, position, 28, 64, false, b"INITRD.;1");
        put_record(
            dir,
            position,
            29,
            u32::try_from(SQUASHFS_BYTES).expect("squashfs size"),
            false,
            b"FILESYSTEM.SQUASHFS;1",
        );
    }
    // EFI and EFI/BOOT directories.
    {
        let dir = &mut image[23 * BLOCK..24 * BLOCK];
        let mut position = put_record(dir, 0, 23, 106, true, &[0]);
        position = put_record(dir, position, 20, 224, true, &[1]);
        put_record(dir, position, 24, boot_dir_size, true, b"BOOT");
    }
    {
        let dir = &mut image[24 * BLOCK..25 * BLOCK];
        let mut position = put_record(dir, 0, 24, boot_dir_size, true, &[0]);
        position = put_record(dir, position, 23, 106, true, &[1]);
        put_record(
            dir,
            position,
            u32::try_from(EFI_LBA).expect("efi lba"),
            512,
            false,
            efi_file.as_bytes(),
        );
    }
    // isolinux directory.
    {
        let dir = &mut image[25 * BLOCK..26 * BLOCK];
        let mut position = put_record(dir, 0, 25, 116, true, &[0]);
        position = put_record(dir, position, 20, 224, true, &[1]);
        put_record(
            dir,
            position,
            u32::try_from(ISOLINUX_LBA).expect("isolinux lba"),
            512,
            false,
            b"ISOLINUX.BIN;1",
        );
    }

    image[26 * BLOCK..26 * BLOCK + release_line.len()].copy_from_slice(release_line.as_bytes());
    image[27 * BLOCK..27 * BLOCK + 64].fill(1);
    image[28 * BLOCK..28 * BLOCK + 64].fill(2);
    image[29 * BLOCK..(29 + SQUASHFS_SECTORS) * BLOCK].fill(3);
    {
        let header = &mut image[29 * BLOCK..29 * BLOCK + 96];
        header[0..4].copy_from_slice(b"hsqs");
        header[4..8].copy_from_slice(&1_u32.to_le_bytes());
        header[12..16].copy_from_slice(&131_072_u32.to_le_bytes());
        header[20..22].copy_from_slice(&4_u16.to_le_bytes());
        header[22..24].copy_from_slice(&17_u16.to_le_bytes());
        header[26..28].copy_from_slice(&1_u16.to_le_bytes());
        header[28..30].copy_from_slice(&4_u16.to_le_bytes());
        header[30..32].copy_from_slice(&0_u16.to_le_bytes());
        header[32..40].copy_from_slice(&1_u64.to_le_bytes());
        header[40..48].copy_from_slice(
            &u64::try_from(SQUASHFS_BYTES)
                .expect("squashfs bytes")
                .to_le_bytes(),
        );
        header[48..56].copy_from_slice(&96_u64.to_le_bytes());
        header[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
        header[64..72].copy_from_slice(&96_u64.to_le_bytes());
        header[72..80].copy_from_slice(&96_u64.to_le_bytes());
        header[80..88].copy_from_slice(&u64::MAX.to_le_bytes());
        header[88..96].copy_from_slice(&u64::MAX.to_le_bytes());
    }
    image[EFI_LBA * BLOCK..EFI_LBA * BLOCK + 512].fill(4);
    image[ISOLINUX_LBA * BLOCK..ISOLINUX_LBA * BLOCK + 512].fill(5);

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, &image).unwrap();
}

/// Builds one tiny structurally valid Windows 11 ISO for adapter tests. The WIM
/// XML is UTF-16LE at offset 208 and the EFI boot catalog/file prove UEFI.
fn synthetic_windows_iso(path: &PathBuf, arch_code: u32, build: u32) {
    const BLOCK: usize = 2048;
    fn both_u32(target: &mut [u8], offset: usize, value: u32) {
        target[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        target[offset + 4..offset + 8].copy_from_slice(&value.to_be_bytes());
    }
    fn both_u16(target: &mut [u8], offset: usize, value: u16) {
        target[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        target[offset + 2..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    fn record_len(name: &str) -> usize {
        let raw = 33 + name.len();
        raw + (raw % 2)
    }
    fn put_record(
        target: &mut [u8],
        position: usize,
        lba: u32,
        size: u32,
        is_dir: bool,
        name: &[u8],
    ) -> usize {
        let unpadded = 33 + name.len();
        let length = unpadded + (unpadded % 2);
        let record = &mut target[position..position + length];
        record.fill(0);
        record[0] = u8::try_from(length).expect("record length");
        both_u32(record, 2, lba);
        both_u32(record, 10, size);
        record[18..25].copy_from_slice(&[124, 1, 1, 0, 0, 0, 0]);
        record[25] = if is_dir { 0x02 } else { 0x00 };
        both_u16(record, 28, 1);
        record[32] = u8::try_from(name.len()).expect("name length");
        record[33..33 + name.len()].copy_from_slice(name);
        position + length
    }
    let xml = format!(
        "<?xml version=\"1.0\"?><WIM><IMAGE INDEX=\"1\"><NAME>Windows 11 Pro</NAME><WINDOWS><ARCH>{arch_code}</ARCH><EDITIONID>Professional</EDITIONID><INSTALLATIONTYPE>Client</INSTALLATIONTYPE><PRODUCTTYPE>WinNT</PRODUCTTYPE><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>{build}</BUILD><UBR>1742</UBR></VERSION></WINDOWS></IMAGE></WIM>"
    );
    let mut xml_bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        xml_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut wim = vec![0_u8; 208 + xml_bytes.len()];
    wim[0..8].copy_from_slice(b"MSWIM\0\0\0");
    wim[8..12].copy_from_slice(&208_u32.to_le_bytes());
    wim[12..16].copy_from_slice(&0x0001_0D00_u32.to_le_bytes());
    wim[40..42].copy_from_slice(&1_u16.to_le_bytes());
    wim[42..44].copy_from_slice(&1_u16.to_le_bytes());
    wim[44..48].copy_from_slice(&1_u32.to_le_bytes());
    let xml_size = u64::try_from(xml_bytes.len()).expect("xml size");
    wim[72..80].copy_from_slice(&xml_size.to_le_bytes());
    wim[80..88].copy_from_slice(&208_u64.to_le_bytes());
    wim[88..96].copy_from_slice(&xml_size.to_le_bytes());
    wim[208..].copy_from_slice(&xml_bytes);

    let install_lba = 24_usize;
    let install_sectors = wim.len().div_ceil(BLOCK);
    let efi_lba = install_lba + install_sectors;
    let total_sectors = efi_lba + 1;
    let mut image = vec![0_u8; total_sectors * BLOCK];
    {
        let pvd = &mut image[16 * BLOCK..17 * BLOCK];
        pvd[0] = 1;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        pvd[40..51].copy_from_slice(b"WINDOWS 11 ");
        both_u32(pvd, 80, u32::try_from(total_sectors).expect("sectors"));
        both_u16(pvd, 120, 1);
        both_u16(pvd, 124, 1);
        both_u16(pvd, 128, 2048);
        put_record(pvd, 156, 20, 160, true, &[0]);
    }
    {
        let boot = &mut image[17 * BLOCK..18 * BLOCK];
        boot[0] = 0;
        boot[1..6].copy_from_slice(b"CD001");
        boot[6] = 1;
        boot[7..7 + 23].copy_from_slice(b"EL TORITO SPECIFICATION");
        boot[71..75].copy_from_slice(&19_u32.to_le_bytes());
        let catalog = &mut image[19 * BLOCK..20 * BLOCK];
        catalog[0] = 1;
        catalog[1] = 0xEF;
        catalog[4..14].copy_from_slice(b"TaoVM test");
        catalog[30] = 0x55;
        catalog[31] = 0xAA;
        let sum = catalog[..32].chunks_exact(2).fold(0_u16, |acc, pair| {
            acc.wrapping_add(u16::from_le_bytes([pair[0], pair[1]]))
        });
        catalog[28..30].copy_from_slice(&0_u16.wrapping_sub(sum).to_le_bytes());
        catalog[32] = 0x88;
    }
    {
        let term = &mut image[18 * BLOCK..19 * BLOCK];
        term[0] = 255;
        term[1..6].copy_from_slice(b"CD001");
        term[6] = 1;
    }
    let root_size =
        u32::try_from(34 + 34 + record_len("SOURCES") + record_len("EFI")).expect("root size");
    let sources_size = u32::try_from(34 + 34 + record_len("INSTALL.WIM;1")).expect("sources size");
    let efi_size = u32::try_from(34 + 34 + record_len("BOOT")).expect("efi size");
    let boot_size = u32::try_from(34 + 34 + record_len("BOOTX64.EFI;1")).expect("boot size");
    {
        let dir = &mut image[20 * BLOCK..21 * BLOCK];
        let mut position = put_record(dir, 0, 20, root_size, true, &[0]);
        position = put_record(dir, position, 20, root_size, true, &[1]);
        position = put_record(dir, position, 21, sources_size, true, b"SOURCES");
        put_record(dir, position, 22, efi_size, true, b"EFI");
    }
    {
        let dir = &mut image[21 * BLOCK..22 * BLOCK];
        let mut position = put_record(dir, 0, 21, sources_size, true, &[0]);
        position = put_record(dir, position, 20, root_size, true, &[1]);
        put_record(
            dir,
            position,
            u32::try_from(install_lba).expect("install lba"),
            u32::try_from(wim.len()).expect("wim len"),
            false,
            b"INSTALL.WIM;1",
        );
    }
    {
        let dir = &mut image[22 * BLOCK..23 * BLOCK];
        let mut position = put_record(dir, 0, 22, efi_size, true, &[0]);
        position = put_record(dir, position, 20, root_size, true, &[1]);
        put_record(dir, position, 23, boot_size, true, b"BOOT");
    }
    {
        let dir = &mut image[23 * BLOCK..24 * BLOCK];
        let mut position = put_record(dir, 0, 23, boot_size, true, &[0]);
        position = put_record(dir, position, 22, efi_size, true, &[1]);
        put_record(
            dir,
            position,
            u32::try_from(efi_lba).expect("efi lba"),
            512,
            false,
            b"BOOTX64.EFI;1",
        );
    }
    image[install_lba * BLOCK..install_lba * BLOCK + wim.len()].copy_from_slice(&wim);
    image[efi_lba * BLOCK..efi_lba * BLOCK + 512].fill(4);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, &image).unwrap();
}

/// Import one file through the real adapter and return its bindable snapshot.
fn import_image(
    backend: &dyn taovm_application::WorkbenchBackend,
    path: &std::path::Path,
) -> taovm_application::ImageImportResult {
    backend
        .import_image(
            taovm_application::ImageImportRequest {
                path: path.to_string_lossy().into_owned(),
                expected_sha256: None,
                replace_changed: false,
                managed_copy: false,
            },
            &CancelToken::new(),
            std::sync::Arc::new(taovm_application::NoopImageObserver),
        )
        .unwrap()
}

/// Same import with the explicit same-path replacement opt-in.
fn import_image_replace(
    backend: &dyn taovm_application::WorkbenchBackend,
    path: &std::path::Path,
) -> Result<taovm_application::ImageImportResult, ServiceError> {
    backend.import_image(
        taovm_application::ImageImportRequest {
            path: path.to_string_lossy().into_owned(),
            expected_sha256: None,
            replace_changed: true,
            managed_copy: false,
        },
        &CancelToken::new(),
        std::sync::Arc::new(taovm_application::NoopImageObserver),
    )
}

/// Add a binding to a spec; the caller obtained it from a real catalog record.
fn with_binding(mut spec: MachineSpec, binding: taovm_domain::ImageBinding) -> MachineSpec {
    spec.image = Some(binding);
    spec
}

// The full first loop: import once, see it in the library, create a machine that
// binds it, block removal while used, and read the binding back after reopening.
#[test]
fn imported_image_binds_to_machine_and_survives_reopen() {
    let root = TempRoot::new("image-bind");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_test.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2", "VirtualMac2,1"]);
    let before = fs::read(&source).unwrap();

    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    assert!(backend.image_library().unwrap().images.is_empty());

    let imported = import_image(backend.as_ref(), &source);
    assert!(imported.hash_computed);
    assert!(!imported.deduplicated);
    assert_eq!(imported.record.product_version, "27.2.1");
    assert_eq!(imported.record.product_build, "26B131");
    assert!(imported.record.is_selectable());

    let library = backend.image_library().unwrap();
    assert_eq!(library.images.len(), 1);
    assert!(library.issues.is_empty());
    assert_eq!(backend.image_usage().unwrap(), Vec::new());

    let binding = imported.record.binding.clone().expect("macOS binding");
    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Macos, "镜像绑定机"),
            binding.clone(),
        ))
        .unwrap();
    assert_eq!(machine.spec().image.as_ref(), Some(&binding));

    let usage = backend.image_usage().unwrap();
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].reference_id, binding.reference_id);
    assert_eq!(usage[0].machines.len(), 1);
    assert_eq!(usage[0].machines[0].name, "镜像绑定机");

    let blocked = backend.remove_image(binding.reference_id).unwrap_err();
    assert_eq!(blocked.code(), ServiceErrorCode::ImageInUse);
    assert!(source.exists());

    drop(manager);
    let reopened = Manager::open(data_root).unwrap();
    let backend = reopened.backend();
    let record = backend
        .list_machines()
        .unwrap()
        .machines
        .into_iter()
        .next()
        .expect("machine survives reopen");
    let stored = record.spec().image.clone().expect("image binding persists");
    assert_eq!(stored.content_sha256, binding.content_sha256);
    assert_eq!(stored.reference_id, binding.reference_id);
    assert_eq!(backend.image_usage().unwrap()[0].machines.len(), 1);
    assert_eq!(
        fs::read(&source).unwrap(),
        before,
        "import must not alter the file"
    );
}

// A removed reference must not be usable by a wizard-held snapshot, and a family
// mismatch must be refused before the machine is inserted.
#[test]
fn stale_or_mismatched_binding_never_creates_a_machine() {
    let root = TempRoot::new("image-stale");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("ipsw").join("a.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();

    let imported = import_image(backend.as_ref(), &source);
    let binding = imported.record.binding.clone().unwrap();

    let mismatch = backend
        .create_machine(with_binding(
            spec(GuestFamily::Windows, "错误绑定"),
            binding.clone(),
        ))
        .unwrap_err();
    assert_eq!(mismatch.code(), ServiceErrorCode::ImageStaleBinding);
    assert!(backend.list_machines().unwrap().machines.is_empty());

    backend.remove_image(binding.reference_id).unwrap();
    let stale = backend
        .create_machine(with_binding(
            spec(GuestFamily::Macos, "过期绑定"),
            binding.clone(),
        ))
        .unwrap_err();
    assert_eq!(stale.code(), ServiceErrorCode::ImageStaleBinding);
    assert!(backend.list_machines().unwrap().machines.is_empty());
    assert!(source.exists(), "removing a reference keeps the file");

    // The file can be imported again as a new reference.
    let reimported = import_image(backend.as_ref(), &source);
    assert_ne!(reimported.record.reference_id, binding.reference_id);
    assert_eq!(
        reimported.record.content_sha256, binding.content_sha256,
        "same bytes keep the same content digest"
    );
}

// Rewriting an already referenced path is refused; the catalog must not swap
// content behind a machine binding without an explicit remove + import.
#[test]
fn changed_file_at_referenced_path_is_rejected() {
    let root = TempRoot::new("image-changed");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("change.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let first = import_image(backend.as_ref(), &source);

    synthetic_ipsw(&source, "27.2.1", "26B999", &["Mac14,3"]);
    let second = backend.import_image(
        taovm_application::ImageImportRequest {
            path: source.to_string_lossy().into_owned(),
            expected_sha256: None,
            replace_changed: false,
            managed_copy: false,
        },
        &CancelToken::new(),
        std::sync::Arc::new(taovm_application::NoopImageObserver),
    );
    let error = second.unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
    let library = backend.image_library().unwrap();
    assert_eq!(library.images.len(), 1);
    assert_eq!(
        library.images[0].content_sha256,
        first.record.content_sha256
    );
}

// A pre-cancelled import must return the cancelled code and leave no reference.
#[test]
fn cancelled_import_leaves_the_library_empty() {
    let root = TempRoot::new("image-cancel");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("cancel.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = backend
        .import_image(
            taovm_application::ImageImportRequest {
                path: source.to_string_lossy().into_owned(),
                expected_sha256: None,
                replace_changed: false,
                managed_copy: false,
            },
            &cancel,
            std::sync::Arc::new(taovm_application::NoopImageObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::Cancelled);
    assert!(backend.image_library().unwrap().images.is_empty());
    assert!(source.exists());
}

// P04 records written without an image must keep loading and saving unchanged.
#[test]
fn machine_without_image_still_round_trips() {
    let root = TempRoot::new("image-none");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "无镜像"))
        .unwrap();
    assert!(machine.spec().image.is_none());
    drop(manager);

    let reopened = Manager::open(data_root).unwrap();
    let loaded = reopened
        .backend()
        .list_machines()
        .unwrap()
        .machines
        .into_iter()
        .next()
        .unwrap();
    assert!(loaded.spec().image.is_none());
}

// Directory scanning is non-recursive and filters by extension only; the import
// still validates content afterwards.
#[test]
fn directory_scan_is_non_recursive_and_filters_ipsw() {
    let root = TempRoot::new("image-scan");
    let data_root = root.0.join("data");
    let scan_root = root.0.join("scan");
    fs::create_dir_all(scan_root.join("nested")).unwrap();
    fs::write(scan_root.join("a.ipsw"), b"placeholder").unwrap();
    fs::write(scan_root.join("b.txt"), b"not an image").unwrap();
    fs::write(scan_root.join("nested").join("c.ipsw"), b"nested").unwrap();
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let scan = backend
        .scan_image_directory(&scan_root.to_string_lossy())
        .unwrap();
    assert_eq!(scan.candidates.len(), 1);
    assert_eq!(scan.candidates[0].display_name, "a.ipsw");
    assert_eq!(scan.skipped, 2);
    assert!(!scan.truncated);
}

// Usage is derived from machine records and sorted by name, not cached in the
// catalog. Two machines may share one reference.
#[test]
fn image_usage_groups_multiple_machines() {
    let root = TempRoot::new("image-usage");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("shared.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let imported = import_image(backend.as_ref(), &source);
    let binding = imported.record.binding.clone().unwrap();
    backend
        .create_machine(with_binding(
            spec(GuestFamily::Macos, "Beta 环境"),
            binding.clone(),
        ))
        .unwrap();
    backend
        .create_machine(with_binding(
            spec(GuestFamily::Macos, "Alpha 环境"),
            binding.clone(),
        ))
        .unwrap();
    let usage = backend.image_usage().unwrap();
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].machines.len(), 2);
    assert_eq!(usage[0].machines[0].name, "Alpha 环境");
    assert_eq!(usage[0].machines[1].name, "Beta 环境");
}

// ---------------------------------------------------------------------------
// P07b rework: repair paths for the independent review
// ---------------------------------------------------------------------------

// Unknown-only models stay in the library but must not produce a bindable
// snapshot; the manager no longer offers a record that the domain would reject.
#[test]
fn unknown_architecture_is_visible_but_not_bindable() {
    let root = TempRoot::new("image-unknown");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("unknown.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["MacUnknown99,1"]);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let imported = import_image(backend.as_ref(), &source);
    assert!(imported.record.binding.is_none());
    assert!(!imported.record.is_selectable());
    assert_eq!(imported.record.architecture_label(), "未识别");
    let library = backend.image_library().unwrap();
    assert_eq!(library.images.len(), 1);
    assert!(!library.images[0].is_selectable());
    backend.remove_image(imported.record.reference_id).unwrap();
    assert!(source.exists());
}

// A stopped machine can explicitly rebind or clear its image. This is the real
// release path for an in-use reference (no delete-machine workaround).
#[test]
fn stopped_machine_can_rebind_and_clear_image_to_release_references() {
    let root = TempRoot::new("image-rebind");
    let data_root = root.0.join("data");
    let first = root.0.join("source").join("first.ipsw");
    let second = root.0.join("source").join("second.ipsw");
    synthetic_ipsw(&first, "27.2.1", "26B131", &["Mac14,2"]);
    synthetic_ipsw(&second, "27.2.1", "26B132", &["Mac14,3"]);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let first_image = import_image(backend.as_ref(), &first);
    let second_image = import_image(backend.as_ref(), &second);
    let first_binding = first_image.record.binding.clone().unwrap();
    let second_binding = second_image.record.binding.clone().unwrap();
    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Macos, "换镜像机"),
            first_binding.clone(),
        ))
        .unwrap();

    let rebound = backend
        .update_config(
            machine.id(),
            machine.revision(),
            vec![ConfigChange::image(Some(second_binding.clone()))],
        )
        .unwrap();
    assert_eq!(rebound.machine.spec().image.as_ref(), Some(&second_binding));
    let usage = backend.image_usage().unwrap();
    assert_eq!(
        usage
            .iter()
            .find(|entry| entry.reference_id == first_binding.reference_id)
            .map(|entry| entry.machines.len())
            .unwrap_or(0),
        0
    );
    assert_eq!(
        usage
            .iter()
            .find(|entry| entry.reference_id == second_binding.reference_id)
            .map(|entry| entry.machines.len())
            .unwrap_or(0),
        1
    );
    backend.remove_image(first_binding.reference_id).unwrap();
    assert!(first.exists());

    let cleared = backend
        .update_config(
            machine.id(),
            rebound.machine.revision(),
            vec![ConfigChange::image(None)],
        )
        .unwrap();
    assert!(cleared.machine.spec().image.is_none());
    backend.remove_image(second_binding.reference_id).unwrap();
    assert!(second.exists());
}

// P20win: Windows 11 x64 ISO recognition, binding, persisted WIM/EFI evidence,
// read-only preflight gaps (preview.3 EDK2 is not Windows firmware), and the
// authorization-before-read gate.
#[test]
fn windows_iso_binds_windows_machine_and_preflight_lists_verified_component_gaps() {
    use taovm_application::host::{FirmwareMode, Outcome, TpmFacts};
    use taovm_application::{
        WindowsComponentEvidence, WindowsHostFacts, WindowsInstallAuthorization,
        WindowsInstallRequest, WindowsPreflightInput,
    };
    let root = TempRoot::new("windows-iso-bind");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("windows-11.iso");
    synthetic_windows_iso(&source, 9, 26100);
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let concrete = manager.backend_handle();
    let imported = import_image(backend.as_ref(), &source);
    assert_eq!(
        imported.record.container,
        taovm_application::ImageContainer::Iso
    );
    assert_eq!(imported.record.platform, "Windows");
    assert_eq!(imported.record.product_version, "Windows 11");
    assert_eq!(imported.record.product_build, "26100.1742");
    assert_eq!(imported.record.architecture_label(), "x86_64");
    assert_eq!(imported.record.trust, taovm_domain::ImageTrust::Unverified);
    let media = imported
        .record
        .windows_media
        .as_ref()
        .expect("windows media");
    assert_eq!(media.format_label, "WIM");
    assert_eq!(media.entry, "SOURCES/INSTALL.WIM");
    assert_eq!(media.edition, "Windows 11 Pro");
    assert!(media.is_windows_11);
    assert_eq!(
        imported.record.efi_boot_file.as_deref(),
        Some("EFI/BOOT/BOOTX64.EFI")
    );
    assert_eq!(imported.record.boot_label().as_deref(), Some("UEFI"));
    assert!(imported.record.rootfs_label().is_none());
    assert!(
        imported
            .record
            .windows_label()
            .is_some_and(|label| label.contains("WIM") && label.contains("Windows 11 Pro"))
    );
    let binding = imported.record.binding.clone().expect("Windows binding");
    assert_eq!(binding.family, GuestFamily::Windows);
    assert_eq!(binding.architectures, vec![taovm_domain::ImageArch::X86_64]);
    assert!(imported.record.is_selectable());

    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Windows, "Windows 11 预检"),
            binding.clone(),
        ))
        .unwrap();
    let host = WindowsHostFacts {
        firmware_mode: FirmwareMode::Uefi,
        secure_boot: Outcome::available(true),
        tpm: Outcome::available(TpmFacts {
            present: true,
            enabled: Some(true),
            activated: Some(true),
            spec_version: Some("2.0".to_owned()),
            ready: true,
            is_2_0: true,
        }),
        cpu_logical_threads: Some(16),
        physical_available_mib: Some(16 * 1024),
        commit_available_mib: Some(24 * 1024),
        commit_limit_mib: Some(32 * 1024),
        data_disk_free_bytes: Some(512 * 1024 * 1024 * 1024),
        whpx_api_present: Some(true),
        whpx_optional_feature: Some(taovm_application::host::FeatureState::Enabled),
        note: None,
    };
    let result = concrete
        .windows_preflight_with_facts(
            &machine,
            host.clone(),
            WindowsComponentEvidence::none(),
            None,
        )
        .unwrap();
    assert!(result.supported);
    assert!(result.image_ready);
    assert!(!result.installable);
    assert!(result.configuration_only);
    assert!(result.installation_label.contains("未安装"));
    assert_eq!(
        result.image_digest_state,
        taovm_application::WindowsImageDigestState::LocalDigest
    );
    assert!(result.image_trust_label.contains("已有本地"));
    assert!(!result.image_trust_label.contains("已计算"));
    for gap in &result.gaps {
        assert!(!gap.next_step.contains("登记"), "{}", gap.next_step);
        assert!(!gap.next_step.contains("注册"), "{}", gap.next_step);
        assert!(!gap.next_step.contains("导入"), "{}", gap.next_step);
    }
    // The imported ISO has only a local-streamed SHA-256 (Unverified), so the
    // source gate fails independently of the missing verified components.
    let source = result
        .checks
        .iter()
        .find(|check| check.id == "WIN-005")
        .expect("source check");
    assert_eq!(source.status, taovm_application::WindowsCheckStatus::Fail);
    assert!(source.summary.contains("本地 SHA-256"));
    assert!(result.gaps.iter().any(|gap| gap.id == "WIN-030"
        && gap.summary.contains("preview.3")
        && gap.summary.contains("EDK2")));
    assert!(result.gaps.iter().any(|gap| gap.id == "WIN-031"));
    assert!(result.gaps.iter().any(|gap| gap.id == "WIN-032"));
    assert!(result.gaps.iter().any(|gap| gap.id == "WIN-040"));
    // Complete authorization does not fill missing verified components.
    let authorized = concrete
        .windows_preflight_with_facts(
            &machine,
            host,
            WindowsComponentEvidence::none(),
            Some(WindowsInstallAuthorization::new(true, true, true)),
        )
        .unwrap();
    assert!(authorized.install_authorized);
    assert!(!authorized.installable);
    assert!(!authorized.prerequisites_met);
    let input = WindowsPreflightInput {
        machine_id: machine.id(),
        guest: machine.spec().guest,
        host_platform: taovm_domain::HostPlatform::WindowsX64,
        cpu_count: machine.spec().cpu_count,
        memory_mib: machine.spec().memory_mib,
        disk_gib: machine.spec().disk_gib,
        image: None,
        host: WindowsHostFacts::unmeasured("unused"),
        components: WindowsComponentEvidence::none(),
    };
    let no_image = taovm_application::evaluate_windows_preflight(&input, None);
    assert!(!no_image.installable);
    assert_eq!(
        no_image.image_digest_state,
        taovm_application::WindowsImageDigestState::NotSelected
    );
    assert!(no_image.image_trust_label.contains("未选择"));
    assert!(!no_image.image_trust_label.contains("已计算"));

    // Missing authorization is rejected before reading even a nonexistent machine.
    let error = backend
        .start_windows_install(WindowsInstallRequest {
            machine_id: taovm_domain::MachineId::new_v4(),
            expected_revision: 0,
            authorization: WindowsInstallAuthorization::new(true, true, false),
        })
        .unwrap_err();
    assert_eq!(
        error.code(),
        ServiceErrorCode::WindowsInstallAuthorizationRequired
    );
    assert!(error.message().contains("授权"), "{error}");
    assert!(
        error
            .hint()
            .is_some_and(|hint| hint.contains("不会绕过") || hint.contains("不会要求")),
        "{error}"
    );

    // Reopen persists the same WIM/EFI facts and machine binding.
    drop(manager);
    let reopened = Manager::open(data_root).unwrap();
    let backend = reopened.backend();
    let library = backend.image_library().unwrap();
    let persisted = library
        .images
        .iter()
        .find(|record| record.reference_id == binding.reference_id)
        .expect("Windows ISO persists");
    assert_eq!(persisted.product_version, "Windows 11");
    assert!(persisted.windows_media.is_some());
    assert_eq!(
        persisted.efi_boot_file.as_deref(),
        Some("EFI/BOOT/BOOTX64.EFI")
    );
}

/// A pre-cancelled Windows preflight returns Cancelled without probing the host
/// or writing anything; switching/retrying UI requests shares this token path.
#[test]
fn windows_preflight_cancellable_honors_pre_cancel() {
    let root = TempRoot::new("windows-preflight-cancel");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "Windows 取消预检"))
        .unwrap();
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = backend
        .windows_preflight_cancellable(machine.id(), &cancel)
        .expect_err("cancelled token must stop before probing");
    assert_eq!(error.code(), ServiceErrorCode::Cancelled);
}

/// Non-bindable Windows media stays visible with a Windows-specific reason, and
/// a non-Windows machine's Windows preflight fails closed without probing.
#[test]
fn windows_arm64_media_is_unbindable_and_non_windows_preflight_is_unsupported() {
    let root = TempRoot::new("windows-arm64-unbindable");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("windows-arm64.iso");
    synthetic_windows_iso(&source, 12, 26100);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let imported = import_image(backend.as_ref(), &source);
    assert!(imported.record.binding.is_none());
    assert!(imported.record.windows_media.is_some());
    assert!(!imported.record.is_selectable());
    assert!(
        imported
            .record
            .bind_note
            .as_deref()
            .is_some_and(|note| note.contains("x86_64") || note.contains("Windows 11"))
    );
    let linux = backend
        .create_machine(spec(GuestFamily::Linux, "非 Windows 预检"))
        .unwrap();
    let result = backend.windows_preflight(linux.id()).unwrap();
    assert!(!result.supported);
    assert!(!result.installable);
    assert!(!result.prerequisites_met);
    assert!(result.blocker.is_some());
}

// P20a: a Ubuntu ISO is recognised from its content, binds a Linux machine,
// can be rebound/cleared without deleting the machine, and survives a real
// manager reopen. Nothing here installs or starts a guest.
#[test]
fn ubuntu_iso_binds_linux_machine_rebinds_and_survives_reopen() {
    let root = TempRoot::new("ubuntu-iso-bind");
    let data_root = root.0.join("data");
    let first = root.0.join("source").join("ubuntu-24.04.3.iso");
    let second = root.0.join("source").join("ubuntu-22.04.5.iso");
    synthetic_ubuntu_iso(
        &first,
        "Ubuntu 24.04.3 LTS \"Noble Numbat\" - Release amd64 (20250805)\n",
        "BOOTX64.EFI;1",
    );
    synthetic_ubuntu_iso(
        &second,
        "Ubuntu 22.04.5 LTS \"Jammy Jellyfish\" - Release amd64 (20240912)\n",
        "BOOTX64.EFI;1",
    );

    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let first_image = import_image(backend.as_ref(), &first);
    assert_eq!(
        first_image.record.container,
        taovm_application::ImageContainer::Iso
    );
    assert_eq!(first_image.record.format_label, "ISO 9660");
    assert_eq!(first_image.record.product_version, "24.04.3 LTS");
    assert_eq!(first_image.record.product_build, "20250805");
    assert_eq!(
        first_image.record.boot_label().as_deref(),
        Some("BIOS + UEFI")
    );
    let first_binding = first_image.record.binding.clone().expect("Linux binding");
    assert_eq!(first_binding.family, GuestFamily::Linux);
    assert!(first_image.record.is_selectable());

    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Linux, "Ubuntu 开发"),
            first_binding.clone(),
        ))
        .unwrap();
    assert_eq!(machine.spec().image.as_ref(), Some(&first_binding));
    let blocked = backend
        .remove_image(first_binding.reference_id)
        .unwrap_err();
    assert_eq!(blocked.code(), ServiceErrorCode::ImageInUse);
    drop(manager);

    // Reopen: the catalog row and the machine binding must both be durable.
    let reopened = Manager::open(data_root).unwrap();
    let backend = reopened.backend();
    let library = backend.image_library().unwrap();
    let persisted = library
        .images
        .iter()
        .find(|record| record.reference_id == first_binding.reference_id)
        .expect("ISO reference persists");
    assert_eq!(persisted.container, taovm_application::ImageContainer::Iso);
    assert_eq!(persisted.product_version, "24.04.3 LTS");
    let machine = backend
        .list_machines()
        .unwrap()
        .machines
        .into_iter()
        .find(|candidate| candidate.id() == machine.id())
        .expect("machine persists");
    assert_eq!(machine.spec().image.as_ref(), Some(&first_binding));

    // Edit the binding through the same stopped-only config path, then clear it.
    let second_image = import_image(backend.as_ref(), &second);
    let second_binding = second_image.record.binding.clone().unwrap();
    let rebound = backend
        .update_config(
            machine.id(),
            machine.revision(),
            vec![ConfigChange::image(Some(second_binding.clone()))],
        )
        .unwrap();
    assert_eq!(rebound.machine.spec().image.as_ref(), Some(&second_binding));
    backend.remove_image(first_binding.reference_id).unwrap();
    assert!(first.exists(), "removing a reference never deletes the ISO");

    let cleared = backend
        .update_config(
            machine.id(),
            rebound.machine.revision(),
            vec![ConfigChange::image(None)],
        )
        .unwrap();
    assert!(cleared.machine.spec().image.is_none());
    backend.remove_image(second_binding.reference_id).unwrap();
    assert!(second.exists());
}

// A structurally valid ISO that is not an Ubuntu medium stays visible in the
// library with a concrete reason, but cannot be bound even by a hand-built
// binding.
#[test]
fn foreign_iso_is_listed_but_not_bindable() {
    let root = TempRoot::new("iso-foreign");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("other.iso");
    synthetic_ubuntu_iso(
        &source,
        "Debian GNU/Linux 12 \"Bookworm\" - Official amd64 NETINST (20230610)\n",
        "BOOTX64.EFI;1",
    );
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let imported = import_image(backend.as_ref(), &source);
    assert!(imported.record.binding.is_none());
    assert!(!imported.record.is_selectable());
    assert!(
        imported
            .record
            .bind_note
            .as_deref()
            .is_some_and(|note| note.contains("Ubuntu")),
        "{:?}",
        imported.record.bind_note
    );
    assert_eq!(backend.image_library().unwrap().images.len(), 1);

    let forged = taovm_domain::ImageBinding {
        reference_id: imported.record.reference_id,
        content_sha256: imported.record.content_sha256.clone(),
        path: imported.record.path.clone(),
        display_name: imported.record.display_name.clone(),
        family: GuestFamily::Linux,
        platform: "Ubuntu".to_owned(),
        product_version: "24.04.3 LTS".to_owned(),
        product_build: "20250805".to_owned(),
        architectures: vec![taovm_domain::ImageArch::X86_64],
        size_bytes: imported.record.size_bytes,
        trust: ImageTrust::Unverified,
    };
    let error = backend
        .create_machine(with_binding(spec(GuestFamily::Linux, "伪造绑定"), forged))
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
}

// A Linux ISO must not be forced onto another family or architecture: the live
// catalog re-validation rejects both.
#[test]
fn ubuntu_iso_is_rejected_for_windows_and_arm64_guests() {
    let root = TempRoot::new("iso-platform");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("amd64.iso");
    synthetic_ubuntu_iso(
        &source,
        "Ubuntu 24.04.3 LTS \"Noble Numbat\" - Release amd64 (20250805)\n",
        "BOOTX64.EFI;1",
    );
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let binding = import_image(backend.as_ref(), &source)
        .record
        .binding
        .clone()
        .unwrap();

    let windows = backend
        .create_machine(with_binding(
            spec(GuestFamily::Windows, "Windows 误绑"),
            binding.clone(),
        ))
        .unwrap_err();
    assert_eq!(windows.code(), ServiceErrorCode::ImageStaleBinding);

    let arm_spec = MachineSpec::new(
        MachineName::parse("Linux ARM").unwrap(),
        GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64),
    );
    let arm = backend
        .create_machine(with_binding(arm_spec, binding))
        .unwrap_err();
    assert_eq!(arm.code(), ServiceErrorCode::ImageStaleBinding);
}

// Ubuntu 状态必须把“缺镜像/缺运行环境”分开说明，同时在两者都不满足时拒绝启动，
// 且不得创建系统盘。这里不伪造运行时：绑定预览版需要真实批准条目，离线只能验证
// 拒绝路径，真正的执行路径由隔离执行器测试覆盖。
#[test]
fn ubuntu_status_names_the_missing_piece_and_refuses_start() {
    let root = TempRoot::new("ubuntu-status");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("amd64.iso");
    synthetic_ubuntu_iso(
        &source,
        "Ubuntu 24.04.5 LTS \"Noble Numbat\" - Release amd64 (20260909)\n",
        "BOOTX64.EFI;1",
    );
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let binding = import_image(backend.as_ref(), &source)
        .record
        .binding
        .clone()
        .expect("Linux binding");
    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Linux, "Ubuntu 待绑定运行时"),
            binding,
        ))
        .unwrap();

    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(status.supported);
    assert!(!status.runtime_ready);
    assert!(status.image_verified, "synthetic ISO must be bindable");
    assert!(!status.can_trial && !status.can_install && !status.can_continue);
    assert!(
        status
            .blocker
            .as_deref()
            .is_some_and(|blocker| blocker.contains("还没有绑定运行环境")),
        "blocker: {:?}",
        status.blocker
    );
    assert_eq!(status.session, None);
    assert_eq!(status.system_disk, None);

    // 启动请求在写入任何东西之前被拒绝；安装不创建系统盘。
    let error = backend
        .start_ubuntu_session(taovm_application::UbuntuStartRequest {
            machine_id: machine.id(),
            mode: taovm_application::UbuntuMode::Install,
            expected_revision: machine.revision(),
            disk_gib: 20,
        })
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidState);
    let machine_dir = data_root
        .join("machines")
        .join(machine.id().as_uuid().hyphenated().to_string());
    assert!(!machine_dir.join("disks").join("system.raw").exists());
    assert!(!machine_dir.join("ubuntu").join("session.json").exists());

    // 未选择镜像的机器必须明确说明缺的是镜像，而不是笼统的“不可用”。
    let bare = backend
        .create_machine(spec(GuestFamily::Linux, "Ubuntu 未选镜像"))
        .unwrap();
    let status = backend.ubuntu_install_status(bare.id()).unwrap();
    assert!(!status.image_verified);
    assert!(
        status
            .blocker
            .as_deref()
            .is_some_and(|blocker| blocker.contains("尚未选择安装镜像")),
        "blocker: {:?}",
        status.blocker
    );
}

// 审阅意见 3：状态必须区分“盘可无损重试”与“盘已使用不可重装”，并且不能靠
// 删除/清空来解锁入口。这里不创建 GiB 级文件：状态只看许可与文件长度。
#[test]
fn ubuntu_status_distinguishes_retryable_disk_from_used_disk() {
    let root = TempRoot::new("ubuntu-disk-state");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("amd64.iso");
    synthetic_ubuntu_iso(
        &source,
        "Ubuntu 24.04.5 LTS \"Noble Numbat\" - Release amd64 (20260909)\n",
        "BOOTX64.EFI;1",
    );
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let binding = import_image(backend.as_ref(), &source)
        .record
        .binding
        .clone()
        .expect("Linux binding");
    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Linux, "Ubuntu 盘状态"),
            binding,
        ))
        .unwrap();
    let machine_dir = data_root
        .join("machines")
        .join(machine.id().as_uuid().hyphenated().to_string());
    std::fs::create_dir_all(machine_dir.join("disks")).unwrap();
    let disk = machine_dir.join("disks").join("system.raw");
    std::fs::write(&disk, b"not a real disk").unwrap();

    // spawn 前失败 → 可无损重试；安装入口不报“已有系统盘”。
    let mut record = taovm_install::ubuntu::UbuntuRunRecord::launch(
        "permit".to_owned(),
        machine.id().to_string(),
        taovm_install::ubuntu::UbuntuMode::Install,
        taovm_install::ubuntu::UbuntuLaunchEvidence {
            args_sha256: "a".repeat(64),
            engine_sha256: "b".repeat(64),
            iso_sha256: Some("c".repeat(64)),
            tools_iso_sha256: None,
            tools_iso_manifest_sha256: None,
            tools_iso_version: None,
            vars_sha256: "d".repeat(64),
            runtime_manifest_sha256: "e".repeat(64),
            runtime_rel: "stambha/synthetic".to_owned(),
            disk_rel: Some("disks/system.raw".to_owned()),
            disk_gib: Some(8),
        },
    );
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Exited;
    record.disk_prior = Some(taovm_install::ubuntu::DiskProvenance::Unused);
    record.exit_reason = Some(taovm_install::ubuntu::RunExitReason::LaunchFailed);
    record.failure_detail =
        Some("qemu-system-x86_64: -device ide-hd,drive=disk0: Can't create IDE unit 1".to_owned());
    taovm_install::ubuntu::write_session_record(&machine_dir, &record).unwrap();

    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(status.system_disk.is_some());
    assert!(status.system_disk_unused);
    assert!(
        status
            .last_outcome
            .as_deref()
            .is_some_and(|text| text.contains("Can't create IDE unit 1")),
        "status must expose the sanitized engine reason: {:?}",
        status.last_outcome
    );
    assert_eq!(
        status.system_disk_gib, None,
        "tiny test file is not a real disk"
    );
    assert_eq!(status.install_blocker, None);
    assert!(!status.can_continue, "空盘不能从系统盘启动");

    // 有过 PID 的运行 → 盘已被打开，禁止重装；入口保留明确阻断。
    record.pid = Some(4242);
    record.guest_started = Some(true);
    record.exit_reason = Some(taovm_install::ubuntu::RunExitReason::UserStop);
    taovm_install::ubuntu::write_session_record(&machine_dir, &record).unwrap();
    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(!status.system_disk_unused);
    assert!(
        status
            .install_blocker
            .as_deref()
            .is_some_and(|text| text.contains("不会覆盖")),
        "blocker: {:?}",
        status.install_blocker
    );
    // 盘内容从未被改写。
    assert_eq!(std::fs::read(&disk).unwrap(), b"not a real disk");

    // 盘存在但没有可归属的许可 → 既不能重装也不能从来历不明的盘启动。
    std::fs::remove_file(machine_dir.join("ubuntu").join("session.json")).unwrap();
    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(status.system_disk_content_unknown);
    assert!(!status.can_install);
    assert!(!status.can_continue);
    assert!(
        status
            .install_blocker
            .as_deref()
            .is_some_and(|text| text.contains("来历不明")),
        "blocker: {:?}",
        status.install_blocker
    );
}

// P21b 快照与 P20c Ubuntu 的交汇：未结算的 Ubuntu 许可必须能拦住快照复制，
// 不能因为“本进程没有内存会话”就把正在写的盘当成静止。
#[test]
fn unsettled_ubuntu_record_blocks_snapshot_source() {
    let root = TempRoot::new("ubuntu-snapshot-gate");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Ubuntu 快照闸门"))
        .unwrap();
    let machine_dir = data_root
        .join("machines")
        .join(machine.id().as_uuid().hyphenated().to_string());
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    let record = taovm_install::ubuntu::UbuntuRunRecord::launch(
        "permit".to_owned(),
        machine.id().to_string(),
        taovm_install::ubuntu::UbuntuMode::Trial,
        taovm_install::ubuntu::UbuntuLaunchEvidence {
            args_sha256: "a".repeat(64),
            engine_sha256: "b".repeat(64),
            iso_sha256: Some("c".repeat(64)),
            tools_iso_sha256: None,
            tools_iso_manifest_sha256: None,
            tools_iso_version: None,
            vars_sha256: "d".repeat(64),
            runtime_manifest_sha256: "e".repeat(64),
            runtime_rel: "stambha/synthetic".to_owned(),
            disk_rel: None,
            disk_gib: None,
        },
    );
    taovm_install::ubuntu::write_session_record(&machine_dir, &record).unwrap();

    let error = backend
        .ensure_snapshot_source_quiet(machine.id())
        .expect_err("unsettled Ubuntu record");
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked);
    assert!(error.message().contains("Ubuntu"), "{error}");

    // 结算后放行（仍可能因 P09 未安装而在下一步被拒，但不再归因于 Ubuntu 运行）。
    let mut settled = record.clone();
    settled.phase = taovm_install::ubuntu::UbuntuRunPhase::Exited;
    settled.exit_reason = Some(taovm_install::ubuntu::RunExitReason::UserStop);
    taovm_install::ubuntu::write_session_record(&machine_dir, &settled).unwrap();
    backend
        .ensure_snapshot_source_quiet(machine.id())
        .expect("settled Ubuntu record must not block snapshots");
}

// P20d：Ubuntu 快照页必须给出“当前只支持 macOS”的事实，而不是沿用 P09 的
// “还没有安装系统”；同一条阻断也用于直接创建入口。
#[test]
fn ubuntu_snapshot_readiness_is_explicitly_unsupported() {
    let root = TempRoot::new("ubuntu-snapshot-readiness");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Ubuntu 快照只读"))
        .unwrap();
    let readiness = backend.snapshot_readiness(machine.id()).unwrap();
    assert!(!readiness.ready);
    assert_eq!(readiness.blockers.len(), 1);
    assert_eq!(
        readiness.blockers[0].code,
        taovm_application::SnapshotBlockerCode::UnsupportedFamily
    );
    assert!(
        readiness.blockers[0].message.contains("macOS"),
        "{readiness:?}"
    );
    assert!(
        readiness.blockers[0].hint.contains("Ubuntu"),
        "{readiness:?}"
    );
}

// 审阅 A：许可已退出但 PID 身份不可比时，状态不得给出“必失败”的放弃按钮。
#[test]
fn ubuntu_status_hides_abandon_when_identity_is_unknown() {
    let root = TempRoot::new("ubuntu-abandon-status");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("amd64.iso");
    synthetic_ubuntu_iso(
        &source,
        "Ubuntu 24.04.5 LTS \"Noble Numbat\" - Release amd64 (20260909)\n",
        "BOOTX64.EFI;1",
    );
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let binding = import_image(backend.as_ref(), &source)
        .record
        .binding
        .clone()
        .expect("Linux binding");
    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Linux, "Ubuntu 放弃状态"),
            binding,
        ))
        .unwrap();
    let machine_dir = data_root
        .join("machines")
        .join(machine.id().as_uuid().hyphenated().to_string());
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    let mut record = taovm_install::ubuntu::UbuntuRunRecord::launch(
        "permit".to_owned(),
        machine.id().to_string(),
        taovm_install::ubuntu::UbuntuMode::Trial,
        taovm_install::ubuntu::UbuntuLaunchEvidence {
            args_sha256: "a".repeat(64),
            engine_sha256: "b".repeat(64),
            iso_sha256: Some("c".repeat(64)),
            tools_iso_sha256: None,
            tools_iso_manifest_sha256: None,
            tools_iso_version: None,
            vars_sha256: "d".repeat(64),
            runtime_manifest_sha256: "e".repeat(64),
            runtime_rel: "stambha/synthetic".to_owned(),
            disk_rel: None,
            disk_gib: None,
        },
    );
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Exited;
    record.pid = Some(std::process::id());
    record.process_start_time = None;
    record.exit_reason = Some(taovm_install::ubuntu::RunExitReason::LaunchFailed);
    taovm_install::ubuntu::write_session_record(&machine_dir, &record).unwrap();

    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(status.needs_reconciliation);
    assert!(!status.can_abandon, "identity unknown must hide abandon");
    assert!(
        status
            .abandon_blocker
            .as_deref()
            .is_some_and(|text| text.contains("无法证明")),
        "blocker: {:?}",
        status.abandon_blocker
    );
}

// 审阅 5：Ubuntu 会话必须持有与快照/生命周期相同的每机 OS 锁；另一持有者
// 不能让 Ubuntu 写入静默并行。
#[test]
fn ubuntu_lease_requires_the_machine_lock() {
    let root = TempRoot::new("ubuntu-machine-lock");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Ubuntu 机锁"))
        .unwrap();

    let lock = taovm_infrastructure::FileOperationLock::new(
        taovm_infrastructure::DataRoot::open(&data_root).expect("data root"),
    );
    let held = taovm_application::MachineOperationLock::try_acquire(&lock, machine.id())
        .expect("lock adapter")
        .expect("lock acquired");
    let error = backend
        .begin_ubuntu_lease(machine.id())
        .expect_err("machine lock owned");
    assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
    drop(held);

    backend
        .begin_ubuntu_lease(machine.id())
        .expect("lock released");
    backend.release_ubuntu_lease(machine.id());
}

// 审阅 E：来宾自行关机、界面没再读状态时，同卷下载不应被永久拒绝。
#[test]
fn stale_ubuntu_writer_is_reclaimed_before_refusing_downloads() {
    let root = TempRoot::new("ubuntu-writer-prune");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Ubuntu 回收"))
        .unwrap();

    // 登记一个没有任何活动会话的写入者（模拟来宾关机后未读状态）。
    backend
        .begin_ubuntu_lease(machine.id())
        .expect("writer lease");
    // 下载入口在检查前自动回收：不返回“正在运行 Ubuntu 安装会话”。
    let lease = backend
        .begin_download_session(vec![backend.install_volume()], "测试下载")
        .expect("stale writer must not block downloads");
    drop(lease);
}

// 审阅 5/E：Ubuntu 写入登记与下载/托管复制共享同一数据根时互斥，但已结束的
// 登记必须自动回收。离线只能确定性地验证：
// - 同卷下载会阻止 Ubuntu 启动（不产生登记）；
// - 没有活动会话的旧登记不会阻止下载（自动回收）；
// 有活动会话时阻止下载由 `has_active_session` 判定，其会话生命周期已在
// taovm-install 的 Ubuntu 会话测试里覆盖，这里不伪造活动会话。
#[test]
fn ubuntu_lease_excludes_same_volume_writes_and_reclaims_stale_entries() {
    let root = TempRoot::new("ubuntu-lease");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Ubuntu 租约"))
        .unwrap();

    let download = backend
        .begin_download_session(vec![backend.install_volume()], "测试下载")
        .expect("download lease");
    let error = backend
        .begin_ubuntu_lease(machine.id())
        .expect_err("download must block install");
    assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
    drop(download);

    // 登记（模拟会话已结束但界面尚未刷新）：下载入口自动回收，不误拒。
    backend
        .begin_ubuntu_lease(machine.id())
        .expect("install lease");
    let lease = backend
        .begin_download_session(vec![backend.install_volume()], "测试下载")
        .expect("stale writer must be reclaimed");
    drop(lease);
    backend.release_ubuntu_lease(machine.id());
}

// macOS 专属的 P09/Stambha 状态只属于 macOS ARM64。Linux x86_64 在 P20c 之后
// 可以绑定同一份受信运行时（取其中的 QEMU 与 EDK2），但安装/恢复状态、介质与
// 恢复预检仍然不适用；Windows 与 Linux ARM64 连运行环境也不适用。
#[test]
fn p09_status_is_macos_only_and_runtime_binding_is_scoped_by_family() {
    let root = TempRoot::new("linux-family-dispatch");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("amd64.iso");
    synthetic_ubuntu_iso(
        &source,
        "Ubuntu 24.04.5 LTS \"Noble Numbat\" - Release amd64 (20260909)\n",
        "BOOTX64.EFI;1",
    );
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let binding = import_image(backend.as_ref(), &source)
        .record
        .binding
        .clone()
        .expect("Linux binding");
    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Linux, "Ubuntu 家族分派"),
            binding,
        ))
        .unwrap();

    // Linux x86_64：P09 恢复状态仍然不适用，但拒绝信息必须指向 Ubuntu 入口，
    // 而不是把“已接入但入口不同”说成“未实现”。
    let status = backend.restore_install_status(machine.id()).unwrap_err();
    assert_eq!(status.code(), ServiceErrorCode::RestorePreflightFailed);
    assert!(status.message().contains("macOS ARM64"), "{status}");
    assert!(
        status
            .hint()
            .is_some_and(|hint| hint.contains("Ubuntu 安装与试用")),
        "{status}"
    );

    let preparation = backend.restore_preparation(machine.id()).unwrap_err();
    assert_eq!(preparation.code(), ServiceErrorCode::RestorePreflightFailed);

    // Linux x86_64：运行环境可以绑定（QEMU + EDK2），但还没有绑定。
    let runtime = backend.machine_runtime_status(machine.id()).unwrap();
    assert!(!runtime.bound);
    assert!(!runtime.ready);
    assert!(
        runtime
            .blockers
            .iter()
            .any(|blocker| blocker.contains("还没有绑定运行环境")),
        "blockers: {:?}",
        runtime.blockers
    );
    assert!(!runtime.blockers.iter().any(|blocker| {
        let lower = blocker.to_ascii_lowercase();
        lower.contains("stambha") || lower.contains("preview.3")
    }));

    // 绑定流程允许进入，但未登记的运行时仍然被拒绝。
    let error = backend
        .bind_machine_runtime(
            machine.id(),
            machine.revision(),
            RuntimeId::new_v4(),
            None,
            false,
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::RuntimeUnavailable);
}

// Windows 来宾与 Linux ARM64 都不进入运行环境路径：它们的执行链尚未接入，
// 状态必须是“不适用”，绑定在查运行时之前就被拒绝。
#[test]
fn unsupported_families_stay_out_of_the_runtime_path() {
    let root = TempRoot::new("unsupported-runtime");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();

    for (family, arch, name) in [
        (GuestFamily::Windows, GuestArch::X86_64, "Windows 未接入"),
        (GuestFamily::Linux, GuestArch::Aarch64, "Linux ARM64 未接入"),
    ] {
        let spec = MachineSpec::new(
            MachineName::parse(name).unwrap(),
            GuestProfile::new(family, arch),
        );
        let machine = backend.create_machine(spec).unwrap();
        let runtime = backend.machine_runtime_status(machine.id()).unwrap();
        assert!(!runtime.bound);
        assert!(!runtime.ready);
        assert_eq!(runtime.firmware_label, "不适用");
        assert!(
            runtime
                .blockers
                .iter()
                .any(|blocker| blocker.contains("尚未接入")),
            "blockers: {:?}",
            runtime.blockers
        );
        let error = backend
            .bind_machine_runtime(
                machine.id(),
                machine.revision(),
                RuntimeId::new_v4(),
                None,
                false,
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest, "{name}");
    }
}

// The macOS-only install/restore path must refuse a Linux ISO machine before it
// rehashes anything, so a valid Ubuntu image cannot surface an Apple-specific
// error or be treated as an IPSW.
#[test]
fn linux_iso_machine_never_enters_the_macos_restore_path() {
    use taovm_application::restore::{RestoreMode, RestorePreflightRequest};
    let root = TempRoot::new("iso-restore-guard");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("amd64.iso");
    synthetic_ubuntu_iso(
        &source,
        "Ubuntu 24.04.3 LTS \"Noble Numbat\" - Release amd64 (20250805)\n",
        "BOOTX64.EFI;1",
    );
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let binding = import_image(backend.as_ref(), &source)
        .record
        .binding
        .clone()
        .unwrap();
    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Linux, "Ubuntu 开发"),
            binding,
        ))
        .unwrap();
    let error = backend
        .restore_preflight(
            RestorePreflightRequest {
                machine_id: machine.id(),
                mode: RestoreMode::Development,
            },
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::RestorePreflightFailed);
    assert!(error.message().contains("macOS IPSW"), "{error}");
}

// The directory scan offers `.iso` and `.ipsw` names only as candidates; the
// content is still validated by the importer.
#[test]
fn directory_scan_lists_iso_and_ipsw_candidates() {
    let root = TempRoot::new("iso-scan");
    let data_root = root.0.join("data");
    let scan_root = root.0.join("scan");
    fs::create_dir_all(scan_root.join("nested")).unwrap();
    fs::write(scan_root.join("a.iso"), b"placeholder").unwrap();
    fs::write(scan_root.join("b.IPSW"), b"placeholder").unwrap();
    fs::write(scan_root.join("c.txt"), b"not an image").unwrap();
    fs::write(scan_root.join("nested").join("d.iso"), b"nested").unwrap();
    let manager = Manager::open(data_root).unwrap();
    let scan = manager
        .backend()
        .scan_image_directory(&scan_root.to_string_lossy())
        .unwrap();
    let names: Vec<&str> = scan
        .candidates
        .iter()
        .map(|candidate| candidate.display_name.as_str())
        .collect();
    assert_eq!(names, vec!["a.iso", "b.IPSW"]);
    assert!(scan.skipped >= 2);
}

// A compressed container is refused before a managed copy can stream it into
// the data root.
#[test]
fn compressed_iso_is_rejected_before_any_copy() {
    let root = TempRoot::new("iso-compressed");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("ubuntu.iso.gz");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::write(&source, b"\x1f\x8b\x08\x00compressed").unwrap();
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let error = backend
        .import_image(
            taovm_application::ImageImportRequest {
                path: source.to_string_lossy().into_owned(),
                expected_sha256: None,
                replace_changed: false,
                managed_copy: true,
            },
            &CancelToken::new(),
            std::sync::Arc::new(taovm_application::NoopImageObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
    assert!(error.message().contains("压缩"), "{error}");
    assert!(
        !data_root.join("images").exists(),
        "a rejected compressed file must not create the catalog or a managed copy"
    );
}

// Explicit same-path replacement is reachable only with the opt-in and is
// refused while a machine binds the old content. Clearing the binding makes the
// replacement possible without deleting the machine.
#[test]
fn explicit_changed_path_replacement_is_refused_while_in_use_then_works() {
    let root = TempRoot::new("image-replace-changed");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("change.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let first = import_image(backend.as_ref(), &source);
    let binding = first.record.binding.clone().unwrap();
    let machine = backend
        .create_machine(with_binding(
            spec(GuestFamily::Macos, "替换保护机"),
            binding.clone(),
        ))
        .unwrap();

    // The file is still unchanged at this point: the replacement opt-in must
    // take the identity fast path instead of being blocked by usage.
    let unchanged = import_image_replace(backend.as_ref(), &source).unwrap();
    assert!(!unchanged.hash_computed);
    synthetic_ipsw(&source, "27.2.1", "26B999", &["Mac14,9"]);
    let refused = import_image_replace(backend.as_ref(), &source).unwrap_err();
    assert_eq!(refused.code(), ServiceErrorCode::ImageInUse);
    let library = backend.image_library().unwrap();
    assert_eq!(library.images.len(), 1);
    assert_eq!(library.images[0].content_sha256, binding.content_sha256);
    assert_eq!(
        backend
            .list_machines()
            .unwrap()
            .machines
            .into_iter()
            .find(|stored| stored.id() == machine.id())
            .expect("machine remains")
            .spec()
            .image
            .as_ref()
            .expect("binding remains")
            .content_sha256,
        binding.content_sha256
    );

    backend
        .update_config(
            machine.id(),
            machine.revision(),
            vec![ConfigChange::image(None)],
        )
        .unwrap();
    let replaced = import_image_replace(backend.as_ref(), &source).unwrap();
    assert!(replaced.replaced);
    assert_ne!(replaced.record.content_sha256, binding.content_sha256);
    assert_eq!(replaced.record.reference_id, binding.reference_id);
    assert!(source.exists());
}

// One broken catalog row must not hide healthy references; the issue carries
// the ref id so the broken row can be removed explicitly.
#[test]
fn broken_catalog_row_is_reported_and_removable_without_hiding_others() {
    let root = TempRoot::new("image-broken-row");
    let data_root = root.0.join("data");
    let first = root.0.join("source").join("first.ipsw");
    let second = root.0.join("source").join("second.ipsw");
    synthetic_ipsw(&first, "27.2.1", "26B131", &["Mac14,2"]);
    synthetic_ipsw(&second, "27.2.1", "26B132", &["Mac14,3"]);
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let first_image = import_image(backend.as_ref(), &first);
    let second_image = import_image(backend.as_ref(), &second);
    let broken_id = second_image.record.reference_id;
    drop(manager);

    let connection =
        rusqlite::Connection::open(data_root.join("images").join("catalog.sqlite")).unwrap();
    connection
        .execute(
            "UPDATE image_contents SET metadata_json = '{'
             WHERE content_id = (SELECT content_id FROM image_references WHERE ref_id = ?1)",
            [broken_id],
        )
        .unwrap();
    drop(connection);

    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let library = backend.image_library().unwrap();
    assert_eq!(library.images.len(), 1);
    assert_eq!(
        library.images[0].reference_id,
        first_image.record.reference_id
    );
    assert_eq!(library.issues.len(), 1);
    assert_eq!(library.issues[0].reference_id, Some(broken_id));
    assert!(!library.issues[0].message.is_empty());

    backend.remove_image(broken_id).unwrap();
    let library = backend.image_library().unwrap();
    assert_eq!(library.images.len(), 1);
    assert!(library.issues.is_empty());
    assert!(second.exists());
}

// Damaged machine rows make usage unprovable. Removal must refuse instead of
// leaving a machine binding pointing at a deleted catalog reference.
#[test]
fn damaged_machine_record_blocks_reference_removal() {
    let root = TempRoot::new("image-broken-machine");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("image.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let imported = import_image(backend.as_ref(), &source);
    let reference_id = imported.record.reference_id;
    let _machine = backend
        .create_machine(spec(GuestFamily::Macos, "正常机"))
        .unwrap();
    drop(manager);

    let connection = rusqlite::Connection::open(data_root.join("state.db")).unwrap();
    let broken_id = taovm_domain::MachineId::new_v4().canonical();
    connection
        .execute(
            "INSERT INTO machines (id, name, name_key, revision, state, updated_at, payload)
             VALUES (?1, '损坏记录', '损坏记录', 1, 'stopped', 0, '{')",
            [broken_id],
        )
        .unwrap();
    drop(connection);

    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let error = backend.remove_image(reference_id).unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::StorageCorrupt);
    let library = backend.image_library().unwrap();
    assert_eq!(library.images.len(), 1);
    assert!(source.exists());
}

// Create + remove on one data root must be serialized by the catalog write lock:
// either the machine exists and the reference exists, or neither does.
//
// P15b adds a single-manager-per-data-root instance lock, so two managers can no
// longer coexist on one root (covered by second_manager_on_the_same_root_is_refused).
// The remaining race is between requests inside that one manager, which is what
// this test exercises with two threads on one backend.
#[test]
fn create_and_remove_through_one_manager_have_no_toctou_window() {
    let root = TempRoot::new("image-toctou");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("image.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let imported = import_image(backend.as_ref(), &source);
    let binding = imported.record.binding.clone().unwrap();
    let reference_id = binding.reference_id;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

    let (create_ok, remove_ok) = std::thread::scope(|scope| {
        let create_backend = backend.clone();
        let create_binding = binding.clone();
        let create_barrier = barrier.clone();
        let create = scope.spawn(move || {
            create_barrier.wait();
            create_backend
                .create_machine(with_binding(
                    spec(GuestFamily::Macos, "并发建机"),
                    create_binding,
                ))
                .is_ok()
        });
        let remove_backend = backend.clone();
        let remove_barrier = barrier.clone();
        let remove = scope.spawn(move || {
            remove_barrier.wait();
            remove_backend.remove_image(reference_id).is_ok()
        });
        (
            create.join().expect("create thread"),
            remove.join().expect("remove thread"),
        )
    });
    assert!(
        !(create_ok && remove_ok),
        "create and remove must not both succeed"
    );

    let machines = backend.list_machines().unwrap().machines;
    let images = backend.image_library().unwrap().images;
    let machine_bound = machines.iter().any(|machine| {
        machine
            .spec()
            .image
            .as_ref()
            .is_some_and(|image| image.reference_id == reference_id)
    });
    let reference_exists = images
        .iter()
        .any(|image| image.reference_id == reference_id);
    assert_eq!(
        machine_bound, reference_exists,
        "machine binding and catalog reference must agree (create_ok={create_ok}, remove_ok={remove_ok})"
    );
}

// Import and removal of the same reference may interleave, but no content row
// may survive without a reference.
#[test]
fn concurrent_import_and_remove_leave_no_orphan_content() {
    let root = TempRoot::new("image-import-remove-race");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("image.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let imported = import_image(backend.as_ref(), &source);
    let reference_id = imported.record.reference_id;
    let path = source.to_string_lossy().into_owned();

    std::thread::scope(|scope| {
        let import_backend = backend.clone();
        let import = scope.spawn(move || {
            import_backend.import_image(
                taovm_application::ImageImportRequest {
                    path,
                    expected_sha256: None,
                    replace_changed: false,
                    managed_copy: false,
                },
                &CancelToken::new(),
                std::sync::Arc::new(taovm_application::NoopImageObserver),
            )
        });
        let remove_backend = backend.clone();
        let remove = scope.spawn(move || remove_backend.remove_image(reference_id));
        let _ = import.join().expect("import thread");
        let _ = remove.join().expect("remove thread");
    });

    let catalog = taovm_images::ImageCatalog::open(&data_root).expect("reopen catalog");
    for content in catalog.list_contents().expect("contents") {
        assert!(
            content.reference_count > 0,
            "orphan content row left after the race"
        );
    }
}

// Same bytes, new file identity: the import must refresh the stored identity so
// the library/presence check does not immediately report "changed" after a
// reported success. This is the path the explicit replacement toggle uses.
#[test]
fn same_content_new_identity_refreshes_presence() {
    let root = TempRoot::new("image-same-content-new-identity");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("image.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend();
    let first = import_image(backend.as_ref(), &source);
    let bytes = fs::read(&source).unwrap();
    let copy = root.0.join("source").join("copy.ipsw");
    fs::write(&copy, &bytes).unwrap();
    let moved = root.0.join("source").join("original.ipsw");
    fs::rename(&source, &moved).unwrap();
    fs::rename(&copy, &source).unwrap();

    let replaced = import_image_replace(backend.as_ref(), &source).unwrap();
    assert_eq!(replaced.record.content_sha256, first.record.content_sha256);
    assert_eq!(
        replaced.record.presence,
        taovm_application::ImagePresence::Present,
        "identity must be refreshed, not reported as changed"
    );
    assert!(replaced.record.is_selectable());
    let library = backend.image_library().unwrap();
    assert_eq!(library.images.len(), 1);
    assert_eq!(
        library.images[0].presence,
        taovm_application::ImagePresence::Present
    );
    assert!(source.exists());
    assert!(moved.exists(), "the original fixture is retained");
}

/// Build a structurally valid but unapproved runtime directory. It is useful to
/// prove the product refuses a package whose hashes are not the reviewed ones,
/// without ever touching a real preview.3.
fn synthetic_runtime(root: &Path) -> PathBuf {
    let dir = root.join("stambha-synthetic");
    let files: &[(&str, &[u8])] = &[
        ("bin/stambha-engine.exe", b"engine"),
        ("qemu/bin/qemu-system-x86_64.exe", b"qemu"),
        ("qemu/bin/qemu-img.exe", b"qemu-img"),
        ("firmware/stambha.efi", b"efi"),
        ("firmware/edk2-code.fd", b"code"),
        ("firmware/edk2-vars.fd", b"vars"),
    ];
    let mut entries = Vec::new();
    for (relative, bytes) in files {
        let path = dir.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        entries.push(format!(
            "\"{relative}\":\"{}\"",
            taovm_stambha::sha256::hash_bytes(bytes)
        ));
    }
    let manifest = format!(
        "{{\"schema_version\":2,\"name\":\"synthetic\",\"commit\":\"stambha-arm64-preview.3\",\"full_commit\":\"ffffffffffffffffffffffffffffffffffffffff\",\"kind\":\"stambha-hosted\",\"runtime_api\":\"0.1.0\",\"file_count\":6,\"sha256\":{{{}}}}}",
        entries.join(",")
    );
    fs::write(dir.join("manifest.json"), manifest).unwrap();
    dir
}

/// A package with the right shape but wrong hashes is "checked" and explicitly
/// not approved. Import must refuse without creating a data-root directory.
#[test]
fn unreviewed_runtime_is_rejected_before_staging() {
    let root = TempRoot::new("runtime-unapproved");
    let data_root = root.0.join("data");
    let source = synthetic_runtime(&root.0);
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();

    let inspection = backend
        .inspect_runtime_source(source.to_str().unwrap())
        .expect("read-only inspection succeeds");
    assert!(!inspection.approved, "synthetic hashes are not preview.3");
    assert_eq!(inspection.kind, "stambha-hosted");
    assert_eq!(inspection.verified_files, 6);

    let unconfirmed = backend
        .import_runtime(
            taovm_application::RuntimeImportRequest {
                source_dir: source.to_string_lossy().into_owned(),
                trusted_source_confirmed: false,
                user_firmware_path: None,
            },
            &CancelToken::new(),
        )
        .expect_err("unconfirmed source must not import");
    assert_eq!(unconfirmed.code(), ServiceErrorCode::RuntimeSourceRejected);

    let error = backend
        .import_runtime(
            taovm_application::RuntimeImportRequest {
                source_dir: source.to_string_lossy().into_owned(),
                trusted_source_confirmed: true,
                user_firmware_path: None,
            },
            &CancelToken::new(),
        )
        .expect_err("unapproved runtime must not import");
    assert_eq!(error.code(), ServiceErrorCode::RuntimeSourceRejected);
    let runtimes = data_root.join("runtimes");
    assert!(
        !runtimes.exists()
            || fs::read_dir(&runtimes)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(true),
        "nothing may be staged for an unapproved runtime"
    );
}

/// An unbound machine must not offer a fake ready state, a diskless success or a
/// passing restore preflight. These are the three ways this phase could falsely
/// claim progress.
#[test]
fn unbound_machine_never_reports_ready_or_passed() {
    let root = TempRoot::new("runtime-unbound");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "macOS 未绑定"))
        .unwrap();

    let status = backend.machine_runtime_status(machine.id()).unwrap();
    assert!(!status.bound);
    assert!(!status.ready);
    assert!(status.runtime_id.is_none());

    let diskless = backend
        .run_diskless_qmp_check(machine.id(), &CancelToken::new())
        .expect_err("no runtime means no process");
    assert_eq!(diskless.code(), ServiceErrorCode::DisklessCheckFailed);

    let preflight = backend
        .restore_preflight(
            taovm_application::RestorePreflightRequest {
                machine_id: machine.id(),
                mode: taovm_application::RestoreMode::Development,
            },
            &CancelToken::new(),
        )
        .expect_err("no runtime means no restore preflight");
    assert_eq!(preflight.code(), ServiceErrorCode::RestorePreflightFailed);
    assert!(backend.registered_runtimes().unwrap().is_empty());
}

/// The workbench bind path never replaces an existing lock. Even when the staged
/// copy is missing, the original runtime id must remain the machine's lock.
#[test]
fn existing_runtime_lock_is_not_replaced_by_another_bind() {
    let root = TempRoot::new("runtime-no-rebind");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "macOS 已绑定"))
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let bound = backend.service.get_machine(machine.id()).unwrap();
    let original = bound.runtime().expect("test lock").runtime;

    let other = backend
        .service
        .list_runtimes()
        .unwrap()
        .runtimes()
        .first()
        .expect("registered test runtime")
        .id;
    let attempt = backend.bind_machine_runtime(machine.id(), bound.revision(), other, None, false);
    assert!(attempt.is_err(), "missing staged copy must not bind");
    let after = backend.service.get_machine(machine.id()).unwrap();
    assert_eq!(after.runtime().unwrap().runtime, original);
}

/// The live catalog row is promoted only by an actual streamed digest against the
/// reviewed table; the projected machine binding follows the live row without
/// rewriting the machine record. A forged stored claim is downgraded on read.
#[test]
fn reviewed_reference_projects_to_record_and_binding_without_rewriting_history() {
    let root = TempRoot::new("image-reviewed-projection");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("reviewed.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let report = taovm_images::hash_file(&source, &taovm_images::HashOptions::default(), &mut ())
        .expect("hash fixture");
    let digest_text = report.digest.to_string();
    let reviewed = taovm_images::AppleReference {
        source_url: "https://example.test/UniversalMac_27.2.1_26B131_Restore.ipsw",
        product_version: "27.2.1",
        product_build: "26B131",
        architectures: &[taovm_images::Architecture::Arm64],
        size_bytes: report.bytes_hashed,
        sha256: Box::leak(digest_text.clone().into_boxed_str()),
    };
    let mut catalog = taovm_images::ImageCatalog::open(&data_root).expect("catalog");
    let imported = catalog
        .import_ipsw_with_references(
            &taovm_images::IpswInspector,
            &source,
            &taovm_images::ImportOptions::default(),
            &mut (),
            std::slice::from_ref(&reviewed),
        )
        .expect("import with reviewed table");
    let reference = imported.reference().clone();
    assert_eq!(reference.trust, taovm_images::TrustState::ReferenceVerified);

    let record = crate::images::record_from_reference_with_references(
        &reference,
        taovm_application::ImagePresence::Present,
        std::slice::from_ref(&reviewed),
    );
    assert_eq!(record.trust, ImageTrust::ReferenceVerified);
    assert_eq!(
        record
            .source_reference
            .as_ref()
            .map(|source| source.source_url.as_str()),
        Some("https://example.test/UniversalMac_27.2.1_26B131_Restore.ipsw")
    );
    assert!(record.builtin_reference_known);
    assert_eq!(
        record.binding.as_ref().map(|binding| binding.trust),
        Some(ImageTrust::ReferenceVerified)
    );

    // A stored "verified_reference" is not accepted when the built-in table
    // does not contain the content: the read model downgrades instead of
    // repeating an unproven claim.
    let downgraded = crate::images::record_from_reference_with_references(
        &reference,
        taovm_application::ImagePresence::Present,
        &[],
    );
    assert_eq!(downgraded.trust, ImageTrust::Unverified);
    assert!(downgraded.source_reference.is_none());
    assert!(!downgraded.builtin_reference_known);
    assert_eq!(
        downgraded.binding.as_ref().map(|binding| binding.trust),
        Some(ImageTrust::Unverified)
    );
}

/// P06 facts keep physical availability, commit headroom, the WHPX API result and
/// the optional-feature state separate; a missing memory section stays unknown.
#[test]
fn host_report_maps_physical_commit_whpx_api_and_feature_separately() {
    use taovm_application::host::{
        FeatureState, GraphicsFacts, HostReport, MemoryFacts, NatFacts, NetworkFacts, Outcome,
        REPORT_SCHEMA, WhpxFacts,
    };

    let mut report = HostReport {
        schema: REPORT_SCHEMA.to_owned(),
        generated_at_unix_ms: 0,
        duration_ms: 0,
        host: Outcome::unknown("synthetic"),
        cpu: Outcome::unknown("synthetic"),
        memory: Outcome::available(MemoryFacts {
            total_bytes: 64 * 1024 * 1024 * 1024,
            free_physical_bytes: 32 * 1024 * 1024 * 1024,
            commit_limit_bytes: Some(96 * 1024 * 1024 * 1024),
            available_commit_bytes: Some(48 * 1024 * 1024 * 1024),
        }),
        data_disk: Outcome::unknown("synthetic"),
        whpx: Outcome::available(WhpxFacts {
            hypervisor_present: Some(true),
            optional_feature: Some(FeatureState::Disabled),
            api_call_succeeded: true,
            api_hresult: Some("0x00000000".to_owned()),
            api_hypervisor_present: Some(true),
            api_dll_present: true,
            api_dll_version: None,
            virtualization_firmware_enabled: Some(true),
            note: Some("evidence conflict".to_owned()),
        }),
        graphics: GraphicsFacts {
            adapters: Outcome::unknown("synthetic"),
            vulkan_loader: Outcome::unknown("synthetic"),
            vulkan: Outcome::unknown("synthetic"),
        },
        network: NetworkFacts {
            adapters: Outcome::unknown("synthetic"),
            npcap: Outcome::unknown("synthetic"),
            bridge: Outcome::unknown("synthetic"),
            nat: NatFacts {
                requires_host_adapter: false,
                requires_npcap: false,
            },
        },
        runtime: None,
        firmware: Vec::new(),
        platform_security: Outcome::unknown("synthetic"),
        advisories: Vec::new(),
        notes: Vec::new(),
    };

    let facts = crate::restore::host_facts_from_report(&report);
    assert_eq!(facts.physical_available_mib, Some(32 * 1024));
    assert_eq!(facts.commit_limit_mib, Some(96 * 1024));
    assert_eq!(facts.commit_available_mib, Some(48 * 1024));
    assert_eq!(facts.whpx_api_present, Some(true));
    assert_eq!(
        facts.whpx_feature,
        Some(taovm_restore::preflight::HostFeatureState::Disabled)
    );
    assert!(
        facts
            .note
            .as_deref()
            .is_some_and(|note| note.contains("evidence conflict")),
        "the conflict must be preserved: {:?}",
        facts.note
    );

    report.memory = Outcome::unknown("query failed");
    report.whpx = Outcome::unknown("query failed");
    let facts = crate::restore::host_facts_from_report(&report);
    assert!(facts.physical_available_mib.is_none());
    assert!(facts.commit_available_mib.is_none());
    assert!(facts.whpx_api_present.is_none());
    assert!(
        facts
            .note
            .as_deref()
            .is_some_and(|note| note.contains("query failed"))
    );
}

/// A P06 WHPX section that was unavailable may be supplemented by a passing
/// partition self-check's own present/written facts. A definitive P06 false is
/// never overwritten, and a failed/unavailable check never supplements.
#[test]
fn partition_self_check_backfills_only_a_passing_cycle() {
    use taovm_restore::preflight::HostFacts as RestoreHostFacts;

    let passing = taovm_host::WhpxPartitionReport {
        passed: Some(true),
        released: true,
        detail: "synthetic pass".to_owned(),
    };
    let mut facts = RestoreHostFacts {
        whpx_api_present: None,
        note: Some("P06 WHPX query failed".to_owned()),
        source: "P06 宿主探测（只读）".to_owned(),
        ..RestoreHostFacts::default()
    };
    crate::restore::apply_partition_report(&mut facts, &passing);
    assert_eq!(facts.whpx_api_present, Some(true));
    assert_eq!(facts.whpx_partition_passed, Some(true));
    assert!(facts.whpx_partition_released);
    let note = facts.note.as_deref().unwrap_or_default();
    assert!(note.contains("P06 WHPX query failed"), "note: {note}");
    assert!(note.contains("补充"), "note: {note}");
    assert!(
        facts.source.contains("本次临时分区自检"),
        "source: {}",
        facts.source
    );

    // A definitive P06 false is evidence of a conflict; do not overwrite it,
    // even if the dynamic cycle passed.
    let mut definitive = RestoreHostFacts {
        whpx_api_present: Some(false),
        note: Some("API reports hypervisor not present".to_owned()),
        source: "P06 宿主探测（只读）".to_owned(),
        ..RestoreHostFacts::default()
    };
    crate::restore::apply_partition_report(&mut definitive, &passing);
    assert_eq!(definitive.whpx_api_present, Some(false));
    assert_eq!(
        definitive.note.as_deref(),
        Some("API reports hypervisor not present")
    );

    // A failed or unavailable cycle never supplements the API fact.
    let failed = taovm_host::WhpxPartitionReport {
        passed: Some(false),
        released: true,
        detail: "synthetic failure".to_owned(),
    };
    let mut no_evidence = RestoreHostFacts {
        whpx_api_present: None,
        ..RestoreHostFacts::default()
    };
    crate::restore::apply_partition_report(&mut no_evidence, &failed);
    assert_eq!(no_evidence.whpx_api_present, None);
    assert_eq!(no_evidence.whpx_partition_passed, Some(false));

    let unavailable = taovm_host::WhpxPartitionReport {
        passed: None,
        released: false,
        detail: "synthetic unavailable".to_owned(),
    };
    let mut unavailable_facts = RestoreHostFacts {
        whpx_api_present: None,
        ..RestoreHostFacts::default()
    };
    crate::restore::apply_partition_report(&mut unavailable_facts, &unavailable);
    assert_eq!(unavailable_facts.whpx_api_present, None);
    assert_eq!(unavailable_facts.whpx_partition_passed, None);
}

/// Reopening reports "no recovery" as a normal state, not an error; the UI then
/// keeps the restore actions available.
#[test]
fn restore_preparation_absent_is_a_normal_state() {
    let root = TempRoot::new("restore-preparation-absent");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "无恢复准备"))
        .unwrap();
    let status = backend.restore_preparation(machine.id()).unwrap();
    assert!(!status.recovery_exists);
    assert_eq!(status.mode_label(), "未记录");
    assert!(status.installation_label.contains("未安装"));
}

/// Old/foreign catalogs are not migrated or rebuilt. The error must tell the user
/// to re-import and must not erase the machine's historical image binding.
#[test]
fn old_or_foreign_catalog_is_explained_and_machine_bindings_stay_visible() {
    let root = TempRoot::new("image-old-catalog");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let binding = taovm_domain::ImageBinding {
        reference_id: 1,
        content_sha256: "a".repeat(64),
        path: "D:\\images\\kept.ipsw".to_owned(),
        display_name: "kept.ipsw".to_owned(),
        family: GuestFamily::Macos,
        platform: "macOS".to_owned(),
        product_version: "27.2.1".to_owned(),
        product_build: "26B131".to_owned(),
        architectures: vec![taovm_domain::ImageArch::Arm64],
        size_bytes: 25_595_954_706,
        trust: ImageTrust::Unverified,
    };
    let machine = backend
        .service
        .create_machine(
            taovm_application::CreateMachineRequest::new(with_binding(
                spec(GuestFamily::Macos, "保留绑定"),
                binding.clone(),
            )),
            &CancelToken::new(),
        )
        .expect("create machine with historical image binding");

    let images = root.0.join("images");
    fs::create_dir_all(&images).unwrap();
    let catalog_path = images.join("catalog.sqlite");
    let connection = rusqlite::Connection::open(&catalog_path).unwrap();
    connection
        .pragma_update(None, "application_id", 0x5456_494D_i32)
        .unwrap();
    connection
        .pragma_update(None, "user_version", 1_i32)
        .unwrap();
    drop(connection);

    let error = backend
        .image_library()
        .expect_err("old catalog must not be migrated or rebuilt");
    assert_eq!(error.code(), ServiceErrorCode::ImageLibraryUnavailable);
    assert!(
        error.message().contains("不受当前版本支持"),
        "message: {}",
        error.message()
    );
    let hint = error.hint().unwrap_or_default();
    assert!(hint.contains("重新导入"), "hint: {hint}");
    assert!(hint.contains("不会自动迁移"), "hint: {hint}");
    assert!(hint.contains("绑定"), "hint: {hint}");

    // The machine database is independent of the image catalog; the historical
    // binding remains visible even while the image page is unavailable.
    let machines = backend.list_machines().expect("machine list still reads");
    assert_eq!(machines.machines.len(), 1);
    let stored = machines.machines[0]
        .spec()
        .image
        .as_ref()
        .expect("binding kept");
    assert_eq!(stored.content_sha256, binding.content_sha256);
    assert_eq!(
        stored.reference_id,
        machine.spec().image.as_ref().unwrap().reference_id
    );
}

/// The direct classifier must not reuse the old generic hint for a version
/// mismatch; it names the actionable path and the preservation of user files.
#[test]
fn catalog_version_error_hint_is_actionable() {
    let error = crate::images::map_image_error(taovm_images::ImageError::UnsupportedSchema {
        found: 1,
        supported: 2,
    });
    assert_eq!(error.code(), ServiceErrorCode::ImageLibraryUnavailable);
    assert!(error.message().contains("1") && error.message().contains("2"));
    let hint = error.hint().unwrap_or_default();
    assert!(hint.contains("重新导入"), "hint: {hint}");
    assert!(hint.contains("不会自动迁移"), "hint: {hint}");
}

/// Real preview.3 integration: inspect → import into a fresh data root → bind →
/// diskless QMP. Ignored by default because it requires the user-supplied
/// runtime and writes a ~225 MB temporary copy. It never touches the source
/// directory and removes only its own temporary data root on drop.
#[test]
#[ignore = "requires TAOVM_STAMBHA_RUNTIME and a temporary data root"]
fn real_preview3_import_bind_and_diskless_check() {
    use crate::runtime::inspect_runtime_dir;

    let source = std::env::var("TAOVM_STAMBHA_RUNTIME")
        .expect("set TAOVM_STAMBHA_RUNTIME to the extracted preview.3 directory");
    let root = TempRoot::new("runtime-real-preview3");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();

    let inspection = inspect_runtime_dir(std::path::Path::new(&source)).expect("inspect");
    assert!(inspection.approved, "fixture is not the reviewed preview.3");
    assert_eq!(
        inspection.manifest_sha256,
        taovm_stambha::preview3::PREVIEW3_MANIFEST_SHA256
    );
    assert_eq!(
        inspection.engine_sha256,
        taovm_stambha::preview3::PREVIEW3_ENGINE_SHA256
    );

    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "macOS real import"))
        .unwrap();
    let imported = backend
        .import_runtime(
            taovm_application::RuntimeImportRequest {
                source_dir: source.clone(),
                trusted_source_confirmed: true,
                user_firmware_path: None,
            },
            &CancelToken::new(),
        )
        .expect("import real preview.3");
    assert!(!imported.already_registered);
    let staged = std::path::PathBuf::from(&imported.destination);
    assert!(staged.join("taovm-verified-copy.json").is_file());
    assert!(
        staged.starts_with(root.0.join("runtimes")),
        "copy must live under the data root"
    );

    let again = backend
        .import_runtime(
            taovm_application::RuntimeImportRequest {
                source_dir: source,
                trusted_source_confirmed: true,
                user_firmware_path: None,
            },
            &CancelToken::new(),
        )
        .expect("second import is idempotent");
    assert!(again.already_registered);
    assert_eq!(again.runtime_id, imported.runtime_id);

    let before = backend.machine_runtime_status(machine.id()).unwrap();
    assert!(!before.bound);
    let bound = backend
        .bind_machine_runtime(
            machine.id(),
            machine.revision(),
            imported.runtime_id,
            None,
            false,
        )
        .expect("bind real runtime");
    assert!(bound.runtime().is_some());
    let status = backend.machine_runtime_status(machine.id()).unwrap();
    assert!(status.bound);
    assert!(status.ready, "blockers: {:?}", status.blockers);

    let diskless = backend
        .run_diskless_qmp_check(machine.id(), &CancelToken::new())
        .expect("diskless probe");
    assert!(diskless.ok, "probe: {diskless:?}");
    assert_eq!(diskless.status_queries, 3);
    assert!(diskless.cleaned_up);
    assert_eq!(
        diskless.engine_sha256.as_deref(),
        Some(taovm_stambha::preview3::PREVIEW3_ENGINE_SHA256)
    );
}

/// 未确认三项介质条款时，安装调用必须在读取/写入/探测宿主之前拒绝；恢复目录
/// 不存在时也不会被顺手创建。
#[test]
fn unauthorized_install_has_no_side_effects() {
    let root = TempRoot::new("install-consent");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "未授权安装"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let request = RestoreInstallRequest::new(
        machine.id(),
        taovm_application::RestoreMode::Development,
        InstallConsent::new(true, true, false),
        None,
    );
    let error = backend
        .run_restore_install(
            request,
            &CancelToken::new(),
            Arc::new(NoopRestoreInstallObserver),
        )
        .unwrap_err();
    assert_eq!(
        error.code(),
        ServiceErrorCode::RestoreInstallAuthorizationRequired
    );
    assert!(!machine_dir.join("recovery").exists());
    assert!(backend.active_install(machine.id()).is_none());
}

/// 完整确认后也必须已有恢复目录；安装路径不得自行创建/覆盖 recovery。
#[test]
fn install_requires_a_prepared_recovery() {
    let root = TempRoot::new("install-no-recovery");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "无恢复目录"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let request = RestoreInstallRequest::new(
        machine.id(),
        taovm_application::RestoreMode::Standard,
        InstallConsent::new(true, true, true),
        None,
    );
    let error = backend
        .run_restore_install(
            request,
            &CancelToken::new(),
            Arc::new(NoopRestoreInstallObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::RestoreInstallBlocked);
    assert!(!machine_dir.join("recovery").exists());
}

/// 后台任务运行期间不能并发改配置、改名、绑定运行时或启动同一台机器。
#[test]
fn active_install_blocks_concurrent_mutation_and_start() {
    let root = TempRoot::new("install-busy");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "占用的机器"))
        .unwrap();
    let progress = Arc::new(crate::install::InstallProgressCell::new(Arc::new(
        NoopRestoreInstallObserver,
    )));
    backend
        .active_installs
        .lock()
        .unwrap()
        .insert(machine.id(), active_install(progress));

    let rename = backend
        .rename_machine(
            machine.id(),
            machine.revision(),
            MachineName::parse("新名字").unwrap(),
        )
        .unwrap_err();
    assert_eq!(rename.code(), ServiceErrorCode::OperationInProgress);
    let edit = backend
        .update_config(
            machine.id(),
            machine.revision(),
            vec![ConfigChange::memory_mib(20_480)],
        )
        .unwrap_err();
    assert_eq!(edit.code(), ServiceErrorCode::OperationInProgress);
    let start = backend
        .start_machine(machine.id(), machine.revision())
        .unwrap_err();
    assert_eq!(start.code(), ServiceErrorCode::OperationInProgress);
}

/// 一台机器的后台安装不应全局阻断另一台机器的预检/状态读取；只有临时 WHPX
/// 分区自检在探测瞬间互斥。这里用未绑定运行时的 B 验证错误是“预检前置缺失”
/// 而不是“其他操作进行中”。
#[test]
fn active_install_on_one_machine_does_not_block_another_machine_preflight() {
    let root = TempRoot::new("install-cross-machine");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let first = backend
        .create_machine(spec(GuestFamily::Macos, "后台安装 A"))
        .unwrap();
    let second = backend
        .create_machine(spec(GuestFamily::Macos, "独立预检 B"))
        .unwrap();
    let progress = Arc::new(crate::install::InstallProgressCell::new(Arc::new(
        NoopRestoreInstallObserver,
    )));
    backend
        .active_installs
        .lock()
        .unwrap()
        .insert(first.id(), active_install(progress));

    let error = backend
        .restore_preflight(
            taovm_application::RestorePreflightRequest {
                machine_id: second.id(),
                mode: taovm_application::RestoreMode::Standard,
            },
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_ne!(error.code(), ServiceErrorCode::OperationInProgress);
    assert_eq!(error.code(), ServiceErrorCode::RestorePreflightFailed);

    let status = backend.restore_install_status(second.id()).unwrap();
    assert!(!status.recovery_exists);

    // Starting B is also not globally blocked by A; without a prepared recovery
    // it fails on its own precondition, not on another machine's session.
    let error = backend
        .run_restore_install(
            RestoreInstallRequest::new(
                second.id(),
                taovm_application::RestoreMode::Standard,
                InstallConsent::new(true, true, true),
                None,
            ),
            &CancelToken::new(),
            Arc::new(NoopRestoreInstallObserver),
        )
        .unwrap_err();
    assert_ne!(error.code(), ServiceErrorCode::OperationInProgress);
    assert_eq!(error.code(), ServiceErrorCode::RestoreInstallBlocked);
}

/// 没有恢复目录时状态读取返回 absent，不创建目录，也不把“未准备”写成失败。
#[test]
fn install_status_absent_is_normal_and_read_only() {
    let root = TempRoot::new("install-status-absent");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "没有恢复"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let status: RestoreInstallStatus = backend.restore_install_status(machine.id()).unwrap();
    assert!(!status.recovery_exists);
    assert_eq!(status.stage_label, "尚未准备");
    assert!(!status.start_allowed());
    assert!(!machine_dir.join("recovery").exists());
}

/// 活跃安装任务使用镜像时，镜像的移除/重定位/重新校验必须在应用层拒绝，
/// 避免运行中的媒体门禁读取被替换的证据。
#[test]
fn active_install_blocks_image_mutation_for_bound_reference() {
    let root = TempRoot::new("install-image-busy");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_test.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2", "VirtualMac2,1"]);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let imported = import_image(backend.as_ref(), &source);
    let binding = imported.record.binding.clone().expect("macOS binding");
    let machine = backend
        .create_machine(with_binding(spec(GuestFamily::Macos, "镜像占用"), binding))
        .unwrap();
    let progress = Arc::new(crate::install::InstallProgressCell::new(Arc::new(
        NoopRestoreInstallObserver,
    )));
    backend
        .active_installs
        .lock()
        .unwrap()
        .insert(machine.id(), active_install(progress));
    let error = backend
        .ensure_image_not_in_active_install(imported.record.reference_id)
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
    // 未被安装任务使用的引用不误报。
    backend
        .ensure_image_not_in_active_install(imported.record.reference_id + 1)
        .expect("other image is not in use");
}

/// P10：桌面“停止任务”必须取消当前安装会话登记的 P09 令牌，而不是发 quit
/// 或按 PID 操作；状态同时标记 stop_requested。
#[test]
fn console_stop_uses_the_registered_install_cancel_token() {
    let root = TempRoot::new("console-stop");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "停止任务"))
        .unwrap();
    let hub = Arc::new(taovm_install::console::ConsoleHub::new());
    let mut channel = StopConsoleChannel;
    let options = taovm_install::console::ConsoleOptions {
        limits: Default::default(),
        frame_max_age: std::time::Duration::from_secs(1),
        screendump_root: root.0.join("console-frames"),
        screenshot_root: root.0.join("console-shots"),
        screendump_device: None,
    };
    let session = hub
        .begin_session("设置助理", &mut channel, options)
        .expect("begin console session");
    let token = taovm_install::InstallCancelToken::new();
    let progress = Arc::new(crate::install::InstallProgressCell::new(Arc::new(
        NoopRestoreInstallObserver,
    )));
    backend.active_installs.lock().unwrap().insert(
        machine.id(),
        Arc::new(crate::install::ActiveInstall::new(
            progress,
            hub.clone(),
            Arc::new(std::sync::Mutex::new(Some(token.clone()))),
        )),
    );

    let status = backend.console_status(machine.id()).expect("status");
    assert!(status.attached);
    assert_eq!(status.session, session);
    hub.watch(session).expect("watch");
    hub.serve(&mut channel, std::time::Instant::now());
    let frame = backend
        .console_frame(machine.id(), session, 0, 1000)
        .expect("frame")
        .expect("one frame");
    assert_eq!(frame.info.session, session);
    assert_eq!((frame.info.width, frame.info.height), (4, 3));
    assert_eq!(frame.pixels.len(), 4 * 3 * 3);
    let stopped = backend
        .console_request_stop(machine.id(), session)
        .expect("request stop");
    assert!(stopped.stop_requested);
    assert!(
        token.is_cancelled(),
        "console stop must cancel the P09 token"
    );
}

/// P10：同一台机器重新开始任务会新建 Hub；manager 必须返回更大的全局代次，
/// 旧代次的控制请求必须被拒绝，不能把旧画面/旧点击投到新会话。
#[test]
fn console_restart_gets_a_new_session_and_rejects_old_control() {
    let root = TempRoot::new("console-restart");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "重开控制台"))
        .unwrap();
    let progress = Arc::new(crate::install::InstallProgressCell::new(Arc::new(
        NoopRestoreInstallObserver,
    )));
    let first = Arc::new(taovm_install::console::ConsoleHub::new());
    let mut first_channel = StopConsoleChannel;
    let first_options = taovm_install::console::ConsoleOptions {
        limits: Default::default(),
        frame_max_age: std::time::Duration::from_secs(1),
        screendump_root: root.0.join("first-frames"),
        screenshot_root: root.0.join("first-shots"),
        screendump_device: None,
    };
    let first_session = first
        .begin_session("首次启动", &mut first_channel, first_options)
        .expect("first session");
    backend.active_installs.lock().unwrap().insert(
        machine.id(),
        Arc::new(crate::install::ActiveInstall::new(
            progress.clone(),
            first,
            Arc::new(std::sync::Mutex::new(None)),
        )),
    );
    assert_eq!(
        backend.console_status(machine.id()).unwrap().session,
        first_session
    );

    let second = Arc::new(taovm_install::console::ConsoleHub::new());
    let mut second_channel = StopConsoleChannel;
    let second_options = taovm_install::console::ConsoleOptions {
        limits: Default::default(),
        frame_max_age: std::time::Duration::from_secs(1),
        screendump_root: root.0.join("second-frames"),
        screenshot_root: root.0.join("second-shots"),
        screendump_device: None,
    };
    let second_session = second
        .begin_session("首次启动", &mut second_channel, second_options)
        .expect("second session");
    assert!(second_session > first_session);
    backend.active_installs.lock().unwrap().insert(
        machine.id(),
        Arc::new(crate::install::ActiveInstall::new(
            progress,
            second,
            Arc::new(std::sync::Mutex::new(None)),
        )),
    );
    let status = backend.console_status(machine.id()).unwrap();
    assert_eq!(status.session, second_session);
    let error = backend
        .console_control(
            machine.id(),
            first_session,
            taovm_application::ConsoleControl::SetViewport {
                width: 16.0,
                height: 12.0,
            },
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ConsoleUnavailable);
    assert!(error.message().contains("console_stale_session"));
}

/// Minimal real HTTP/1.1 fixture for the download tests.
///
/// It binds `127.0.0.1:0`, serves exactly one request per connection and honours
/// `Range`/`If-Range` the way a correct origin does. Nothing here resolves a name
/// or opens a non-loopback socket, so the tests prove the real streaming and
/// resume path without contacting any network.
mod download_server {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    /// One request as the fixture saw it.
    #[derive(Clone, Debug)]
    pub struct Request {
        pub method: String,
        pub path: String,
        pub headers: BTreeMap<String, String>,
    }

    impl Request {
        /// Case-insensitive header lookup; the fixture lower-cases names.
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .get(&name.to_ascii_lowercase())
                .map(String::as_str)
        }
    }

    /// Scripted response.
    pub struct Reply {
        status: u16,
        reason: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Reply {
        /// Empty response with an explicit status.
        pub fn new(status: u16, reason: &'static str) -> Self {
            Self {
                status,
                reason,
                headers: Vec::new(),
                body: Vec::new(),
            }
        }

        /// `200 OK` carrying `body`.
        pub fn with_body(body: &[u8]) -> Self {
            let mut reply = Self::new(200, "OK");
            reply.body = body.to_vec();
            reply
        }

        /// Adds one header.
        pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
            self.headers.push((name.to_owned(), value.into()));
            self
        }

        /// Adds the strong validator used by resume.
        pub fn etag(self, value: &str) -> Self {
            self.header("etag", value)
        }

        /// Replaces the body so a status/header shape can be built first.
        pub fn set_body(mut self, body: &[u8]) -> Self {
            self.body = body.to_vec();
            self
        }
    }

    pub type Handler = Box<dyn FnMut(&Request) -> Reply + Send + 'static>;

    /// Loopback server on a random port.
    pub struct Server {
        addr: SocketAddr,
        requests: Arc<Mutex<Vec<Request>>>,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl Server {
        /// Binds an ephemeral loopback port and serves on a background thread.
        pub fn start(handler: Handler) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
            let addr = listener.local_addr().expect("local address");
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let worker_requests = Arc::clone(&requests);
            let worker_stop = Arc::clone(&stop);
            let thread =
                thread::spawn(move || serve(listener, &worker_requests, &worker_stop, handler));
            Self {
                addr,
                requests,
                stop,
                thread: Some(thread),
            }
        }

        /// Absolute URL for a path on this server.
        pub fn url(&self, path: &str) -> String {
            format!("http://{}{}", self.addr, path)
        }

        /// Number of requests received so far.
        pub fn request_count(&self) -> usize {
            self.requests.lock().map(|list| list.len()).unwrap_or(0)
        }

        /// Copy of the requests received so far, in order.
        pub fn requests(&self) -> Vec<Request> {
            self.requests
                .lock()
                .map(|list| list.clone())
                .unwrap_or_default()
        }
    }

    impl Drop for Server {
        /// Wake the accept loop with a loopback connection so the thread exits.
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.addr);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// Accept loop: one request per connection, then close.
    fn serve(
        listener: TcpListener,
        requests: &Arc<Mutex<Vec<Request>>>,
        stop: &Arc<AtomicBool>,
        mut handler: Handler,
    ) {
        for stream in listener.incoming() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = stream else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
            let Some(request) = read_request(&mut stream) else {
                continue;
            };
            let reply = {
                if let Ok(mut list) = requests.lock() {
                    list.push(request.clone());
                }
                handler(&request)
            };
            let _ = write_reply(&mut stream, &reply);
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Reads the request line and headers with a hard bound.
    fn read_request(stream: &mut TcpStream) -> Option<Request> {
        let mut reader = BufReader::new(stream.try_clone().ok()?);
        let mut head = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).ok()? == 0 {
                return None;
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            head.push_str(&line);
            if head.len() > 16 * 1024 {
                return None;
            }
        }
        let mut lines = head.split("\r\n");
        let request_line = lines.next()?;
        let mut parts = request_line.split(' ');
        let method = parts.next()?.to_owned();
        let path = parts.next()?.to_owned();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        Some(Request {
            method,
            path,
            headers,
        })
    }

    /// Writes the status line, headers and body.
    fn write_reply(stream: &mut TcpStream, reply: &Reply) -> std::io::Result<()> {
        let mut head = format!("HTTP/1.1 {} {}\r\n", reply.status, reply.reason);
        let has_length = reply
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
        for (name, value) in &reply.headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        if !has_length {
            head.push_str(&format!("Content-Length: {}\r\n", reply.body.len()));
        }
        head.push_str("Connection: close\r\n\r\n");
        stream.write_all(head.as_bytes())?;
        stream.write_all(&reply.body)
    }

    /// Serves `body` honouring `Range`/`If-Range`, including a full response when
    /// the validator does not match (the downloader's restart path).
    pub fn serve_range(request: &Request, body: &[u8], etag: &str) -> Reply {
        let mut full = Reply::with_body(body)
            .etag(etag)
            .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT");
        let Some(range) = request.header("range") else {
            return full;
        };
        let validator_ok = request.header("if-range").is_none_or(|value| value == etag);
        if !validator_ok {
            return full;
        }
        let Some(offset) = range
            .strip_prefix("bytes=")
            .and_then(|value| value.strip_suffix('-'))
            .and_then(|value| value.parse::<usize>().ok())
        else {
            return full;
        };
        if offset >= body.len() {
            return Reply::new(416, "Range Not Satisfiable");
        }
        let slice = &body[offset..];
        full = Reply::new(206, "Partial Content")
            .header(
                "content-range",
                format!(
                    "bytes {offset}-{}/{total}",
                    body.len() - 1,
                    total = body.len()
                ),
            )
            .header("content-length", slice.len().to_string())
            .etag(etag)
            .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
            .set_body(slice);
        full
    }
}

/// Lower-case SHA-256 used to state the expected digest in download tests.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Build a request for the downloaded payload in `dir`.
fn download_request(
    server: &download_server::Server,
    dir: &std::path::Path,
) -> ImageDownloadRequest {
    ImageDownloadRequest::new(
        server.url("/image.ipsw"),
        dir.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    )
}

/// A completed HTTPS download must become a verified catalog row with a distinct
/// origin, and a second copy of the same bytes must reuse the content record
/// instead of duplicating it. The URL must never appear in a catalog field.
#[test]
fn https_download_imports_with_download_origin_and_reuses_content() {
    let root = TempRoot::new("download-import");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_download.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let payload = fs::read(&source).unwrap();
    let expected = sha256_hex(&payload);
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"v1\"")
    }));
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();

    let first_dir = root.0.join("downloads-one");
    let second_dir = root.0.join("downloads-two");
    fs::create_dir_all(&first_dir).unwrap();
    fs::create_dir_all(&second_dir).unwrap();

    let first = download_request(&server, &first_dir).with_expected_sha256(Some(expected.clone()));
    let outcome = backend
        .download_image_with_policy(
            &first,
            taovm_download::DownloadPolicy::for_loopback_tests(),
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("download completes and imports");
    let (summary, import) = match outcome {
        ImageDownloadOutcome::Completed(completed) => (completed.summary, completed.import),
        other => panic!("expected completed, got {other:?}"),
    };
    assert!(summary.digest_verified);
    assert_eq!(summary.sha256, expected);
    assert_eq!(summary.size_bytes, payload.len() as u64);
    assert_eq!(import.record.content_sha256, expected);
    assert_eq!(import.record.origin_label, "HTTPS 下载（用户提供地址）");
    assert!(!import.deduplicated);
    assert!(import.record.is_selectable());
    assert_eq!(fs::read(first_dir.join("image.ipsw")).unwrap(), payload);

    let second =
        download_request(&server, &second_dir).with_expected_sha256(Some(expected.clone()));
    let outcome = backend
        .download_image_with_policy(
            &second,
            taovm_download::DownloadPolicy::for_loopback_tests(),
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("second download reuses the existing content");
    match outcome {
        ImageDownloadOutcome::Reused {
            record,
            reason: DownloadReuseReason::DownloadedContent,
            note,
        } => {
            assert_eq!(record.content_sha256, expected);
            assert_eq!(record.reference_id, 1);
            assert!(note.contains("downloads-two"), "note: {note}");
        }
        other => panic!("expected reused content, got {other:?}"),
    }

    let library = backend.image_library().unwrap();
    assert_eq!(
        library.images.len(),
        1,
        "an already-present digest must not create a second reference"
    );
    assert!(library.issues.is_empty());
    assert!(library.images.iter().all(|record| {
        record.content_sha256 == expected
            && record.origin_label.contains("HTTPS 下载")
            && !record.path.contains("127.0.0.1")
    }));
    // The direct pipeline bypassed the preflight, so both transfers ran; the
    // second file is retained on disk even though no second reference was made.
    assert_eq!(server.request_count(), 2);
    assert!(second_dir.join("image.ipsw").exists());
    let requests = server.requests();
    assert!(
        requests
            .iter()
            .all(|request| request.method == "GET" && request.path == "/image.ipsw")
    );
    assert!(
        requests
            .iter()
            .all(|request| request.header("authorization").is_none()),
        "TaoVM must never attach an official credential"
    );
    assert!(
        requests
            .iter()
            .all(|request| request.header("accept-encoding") == Some("identity")),
        "a compressed body would invalidate byte-accurate resume"
    );
}

/// Pause must keep the partial file and report the exact byte position, and a
/// later run must continue from it instead of restarting. The request carries a
/// rate limit so the pause is deterministic rather than racing a fast loopback.
#[test]
fn paused_download_keeps_partial_and_resumes_to_a_complete_import() {
    let root = TempRoot::new("download-pause");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_pause.ipsw");
    synthetic_ipsw_with_pad(&source, "27.2.1", "26B131", &["Mac14,2"], 512 * 1024);
    let payload = fs::read(&source).unwrap();
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"v1\"")
    }));
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let dir = root.0.join("downloads");
    fs::create_dir_all(&dir).unwrap();
    let request = download_request(&server, &dir);

    let pause = CancelToken::new();
    let cancel = CancelToken::new();
    let pause_from_ui = pause.clone();
    let pauser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        pause_from_ui.cancel();
    });
    let mut policy = taovm_download::DownloadPolicy::for_loopback_tests();
    policy.max_bytes_per_second = Some(64 * 1024);
    let outcome = backend
        .download_image_with_policy(
            &request,
            policy,
            &pause,
            &cancel,
            Arc::new(NoopDownloadObserver),
        )
        .expect("pause is a normal outcome");
    let _ = pauser.join();
    let partial = match outcome {
        ImageDownloadOutcome::Paused { partial_bytes } => partial_bytes,
        other => panic!("expected paused, got {other:?}"),
    };
    assert!(
        partial > 0 && partial < payload.len() as u64,
        "partial {partial} of {}",
        payload.len()
    );
    assert_eq!(
        fs::metadata(dir.join("image.ipsw.part")).unwrap().len(),
        partial
    );
    assert!(!dir.join("image.ipsw").exists());
    assert!(backend.image_library().unwrap().images.is_empty());
    let status = backend
        .image_download_status_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
        )
        .expect("probe")
        .expect("partial exists");
    assert_eq!(status.partial_bytes, partial);
    assert!(status.belongs_to_source);

    let outcome = backend
        .download_image_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("resume completes");
    match outcome {
        ImageDownloadOutcome::Completed(completed) => {
            let summary = completed.summary;
            let import = completed.import;
            assert_eq!(summary.resumed_from, partial);
            assert_eq!(summary.sha256, sha256_hex(&payload));
            assert_eq!(import.record.content_sha256, summary.sha256);
        }
        other => panic!("expected completed, got {other:?}"),
    }
    assert_eq!(fs::read(dir.join("image.ipsw")).unwrap(), payload);
    assert!(!dir.join("image.ipsw.part").exists());
    assert!(!dir.join("image.ipsw.part.json").exists());
    assert_eq!(backend.image_library().unwrap().images.len(), 1);
}

/// Cancel is a separate action from pause: after the user confirms it, only the
/// partial and sidecar files are removed, no final image is created, and no
/// catalog row is written.
#[test]
fn cancelled_download_removes_only_partial_state() {
    let root = TempRoot::new("download-cancel");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_cancel.ipsw");
    synthetic_ipsw_with_pad(&source, "27.2.1", "26B131", &["Mac14,2"], 512 * 1024);
    let payload = fs::read(&source).unwrap();
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"v1\"")
    }));
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let dir = root.0.join("downloads");
    fs::create_dir_all(&dir).unwrap();
    let request = download_request(&server, &dir);

    let cancel = CancelToken::new();
    let cancel_from_ui = cancel.clone();
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        cancel_from_ui.cancel();
    });
    let mut policy = taovm_download::DownloadPolicy::for_loopback_tests();
    policy.max_bytes_per_second = Some(64 * 1024);
    let outcome = backend
        .download_image_with_policy(
            &request,
            policy,
            &CancelToken::new(),
            &cancel,
            Arc::new(NoopDownloadObserver),
        )
        .expect("cancel is an explicit outcome");
    let _ = canceller.join();
    assert!(matches!(outcome, ImageDownloadOutcome::Cancelled));
    assert!(!dir.join("image.ipsw").exists());
    assert!(!dir.join("image.ipsw.part").exists());
    assert!(!dir.join("image.ipsw.part.json").exists());
    assert!(backend.image_library().unwrap().images.is_empty());
    let probe_request = ImageDownloadRequest::new(
        "https://updates.example.invalid/image.ipsw",
        dir.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    );
    assert_eq!(
        backend
            .image_download_status_with_policy(
                &probe_request,
                taovm_download::DownloadPolicy::for_loopback_tests(),
            )
            .unwrap(),
        None
    );
}

/// The production entry must refuse cleartext and an existing target before any
/// socket is opened, preserve the existing file, and never echo the URL.
#[test]
fn production_download_refuses_cleartext_and_existing_target() {
    let root = TempRoot::new("download-refusal");
    let manager = Manager::open(root.0.join("data")).unwrap();
    let backend = manager.backend_handle();
    let dir = root.0.join("downloads");
    fs::create_dir_all(&dir).unwrap();
    let sentinel = b"an existing file that must not be replaced".to_vec();
    fs::write(dir.join("image.ipsw"), &sentinel).unwrap();

    let existing = ImageDownloadRequest::new(
        "https://updates.example.invalid/image.ipsw",
        dir.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    );
    let error = backend
        .download_image(
            &existing,
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
    assert!(error.message().contains("已存在"), "{}", error.message());
    assert_eq!(fs::read(dir.join("image.ipsw")).unwrap(), sentinel);

    let cleartext = ImageDownloadRequest::new(
        "http://127.0.0.1:9/image.ipsw",
        dir.to_string_lossy().into_owned(),
        "other.ipsw".to_owned(),
    );
    let error = backend
        .download_image(
            &cleartext,
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
    assert!(error.message().contains("HTTPS"), "{}", error.message());
    assert!(
        !error.message().contains("127.0.0.1"),
        "message leaked the URL: {}",
        error.message()
    );
}

/// The downloader's literal limits are mapped to an actionable, non-retryable
/// rejection instead of a generic failure; the temporary state is removed.
#[test]
fn digest_mismatch_is_not_shown_as_a_successful_download() {
    let root = TempRoot::new("download-digest");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_digest.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let payload = fs::read(&source).unwrap();
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"v1\"")
    }));
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let dir = root.0.join("downloads");
    fs::create_dir_all(&dir).unwrap();
    let request = download_request(&server, &dir).with_expected_sha256(Some("0".repeat(64)));

    let error = backend
        .download_image_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ImageDownloadFailed);
    assert!(
        !error.is_retryable(),
        "a digest mismatch needs a new expectation"
    );
    assert!(error.message().contains("SHA-256"));
    assert!(!dir.join("image.ipsw").exists());
    assert!(!dir.join("image.ipsw.part").exists());
    assert!(backend.image_library().unwrap().images.is_empty());
}

/// A known digest already present in the library must short-circuit before the
/// target check or any socket. This is the review's "内置记录或已知摘要命中" path.
#[test]
fn known_digest_reuses_library_without_network() {
    let root = TempRoot::new("download-reuse-library");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_reuse.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let payload = fs::read(&source).unwrap();
    let digest = sha256_hex(&payload);
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let imported = import_image(backend.as_ref(), &source);
    assert_eq!(imported.record.content_sha256, digest);

    let downloads = root.0.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    let request = ImageDownloadRequest::new(
        "https://updates.example.invalid/UniversalMac_reuse.ipsw",
        downloads.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    )
    .with_expected_sha256(Some(digest.clone()));
    let outcome = backend
        .download_image(
            &request,
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("known digest reuses the library");
    match outcome {
        ImageDownloadOutcome::Reused {
            record,
            reason: DownloadReuseReason::LibraryContent,
            note,
        } => {
            assert_eq!(record.content_sha256, digest);
            assert_eq!(record.reference_id, imported.record.reference_id);
            assert!(note.contains("未重新下载"), "note: {note}");
        }
        other => panic!("expected library reuse, got {other:?}"),
    }
    assert!(!downloads.join("image.ipsw").exists());
    assert_eq!(backend.image_library().unwrap().images.len(), 1);
}

/// A target that already exists with the known digest is verified and imported
/// without a transfer. The reference records that it was reused, not downloaded.
#[test]
fn existing_target_with_known_digest_is_verified_and_reused() {
    let root = TempRoot::new("download-reuse-target");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_existing.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let payload = fs::read(&source).unwrap();
    let digest = sha256_hex(&payload);
    let downloads = root.0.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    fs::write(downloads.join("existing.ipsw"), &payload).unwrap();
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();

    let request = ImageDownloadRequest::new(
        "https://updates.example.invalid/existing.ipsw",
        downloads.to_string_lossy().into_owned(),
        "existing.ipsw".to_owned(),
    )
    .with_expected_sha256(Some(digest.clone()));
    let outcome = backend
        .download_image(
            &request,
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("existing target is verified and imported");
    match outcome {
        ImageDownloadOutcome::Reused {
            record,
            reason: DownloadReuseReason::ExistingFile,
            note,
        } => {
            assert!(record.path.ends_with("existing.ipsw"));
            assert_eq!(record.origin_label, "复用已有文件（未重新下载）");
            assert_eq!(record.content_sha256, digest);
            assert!(note.contains("未重新下载"), "note: {note}");
        }
        other => panic!("expected target reuse, got {other:?}"),
    }
    assert_eq!(fs::read(downloads.join("existing.ipsw")).unwrap(), payload);
    assert_eq!(backend.image_library().unwrap().images.len(), 1);
}

/// A non-IPSW transfer is a successful download that is deliberately not
/// imported. It must not surface as an import failure or a catalog row, and the
/// file stays in the chosen directory.
#[test]
fn non_ipsw_download_is_saved_without_import() {
    let root = TempRoot::new("download-only-iso");
    let data_root = root.0.join("data");
    let payload = b"this is an ISO fixture, not an IPSW".to_vec();
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"iso-v1\"")
    }));
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let downloads = root.0.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    let request = ImageDownloadRequest::new(
        server.url("/ubuntu.iso"),
        downloads.to_string_lossy().into_owned(),
        "ubuntu.iso".to_owned(),
    );

    let outcome = backend
        .download_image_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("ISO is downloaded without import");
    match outcome {
        ImageDownloadOutcome::DownloadOnly { summary, reason } => {
            assert_eq!(reason, taovm_application::DownloadOnlyReason::NotIpsw);
            assert_eq!(summary.sha256, sha256_hex(&payload));
            assert!(summary.path.ends_with("ubuntu.iso"));
        }
        other => panic!("expected download-only, got {other:?}"),
    }
    assert_eq!(fs::read(downloads.join("ubuntu.iso")).unwrap(), payload);
    assert!(backend.image_library().unwrap().images.is_empty());
}

/// Even an IPSW can be downloaded without import when the user explicitly asks
/// for that. The result is a published file, not a catalog row.
#[test]
fn user_can_choose_download_only_for_an_ipsw() {
    let root = TempRoot::new("download-only-choice");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_choice.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let payload = fs::read(&source).unwrap();
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"v1\"")
    }));
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let downloads = root.0.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    let request = ImageDownloadRequest::new(
        server.url("/image.ipsw"),
        downloads.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    )
    .with_import_after_download(false);

    let outcome = backend
        .download_image_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("download-only by choice");
    match outcome {
        ImageDownloadOutcome::DownloadOnly { reason, .. } => {
            assert_eq!(reason, taovm_application::DownloadOnlyReason::UserChosen);
        }
        other => panic!("expected download-only, got {other:?}"),
    }
    assert!(downloads.join("image.ipsw").exists());
    assert!(backend.image_library().unwrap().images.is_empty());
}

/// Import one file with the explicit managed-copy option.
fn import_image_managed(
    backend: &ManagerBackend,
    path: &std::path::Path,
) -> Result<taovm_application::ImageImportResult, ServiceError> {
    backend.import_image(
        taovm_application::ImageImportRequest {
            path: path.to_string_lossy().into_owned(),
            expected_sha256: None,
            replace_changed: false,
            managed_copy: true,
        },
        &CancelToken::new(),
        Arc::new(taovm_application::NoopImageObserver),
    )
}

/// The managed copy is content-addressed under the data root, leaves the source
/// untouched, and a second import reuses the same copy instead of writing a
/// second file. The catalog origin is the copy, not a download claim.
#[test]
fn managed_import_copies_dedupes_and_keeps_the_source() {
    let root = TempRoot::new("managed-import");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("UniversalMac_managed.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let payload = fs::read(&source).unwrap();
    let digest = sha256_hex(&payload);
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();

    let first = import_image_managed(backend.as_ref(), &source).expect("managed import");
    assert_eq!(first.record.origin_label, "托管副本");
    assert_eq!(first.record.content_sha256, digest);
    assert!(first.record.path.contains("images"));
    assert!(first.record.path.contains("managed"));
    assert!(first.record.path.contains(&digest));
    assert!(std::path::Path::new(&first.record.path).is_file());
    assert_eq!(fs::read(&source).unwrap(), payload);

    let second = import_image_managed(backend.as_ref(), &source).expect("managed reuse");
    assert_eq!(second.record.path, first.record.path);
    assert_eq!(second.record.reference_id, first.record.reference_id);
    let digest_dir = std::path::Path::new(&first.record.path)
        .parent()
        .expect("digest dir");
    let files = fs::read_dir(digest_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_file())
        .count();
    assert_eq!(files, 1, "same content must reuse the managed copy");
    assert_eq!(backend.image_library().unwrap().images.len(), 1);
}

/// Cancelling before the copy starts must not create a managed file or a catalog
/// row. The source is untouched.
#[test]
fn cancelled_managed_copy_leaves_no_reference() {
    let root = TempRoot::new("managed-cancel");
    let data_root = root.0.join("data");
    let source = root
        .0
        .join("source")
        .join("UniversalMac_managed_cancel.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = backend
        .import_image(
            taovm_application::ImageImportRequest {
                path: source.to_string_lossy().into_owned(),
                expected_sha256: None,
                replace_changed: false,
                managed_copy: true,
            },
            &cancel,
            Arc::new(taovm_application::NoopImageObserver),
        )
        .expect_err("cancelled");
    assert_eq!(error.code(), ServiceErrorCode::Cancelled);
    assert!(backend.image_library().unwrap().images.is_empty());
    assert!(source.exists());
    let managed = data_root.join("images").join("managed");
    if managed.exists() {
        let incoming = managed.join(".incoming");
        assert!(!incoming.exists() || fs::read_dir(incoming).unwrap().count() == 0);
    }
}

/// The manager's pause/cancel entry only deletes a partial after the pasted link
/// matches its sidecar. A different link gets a refusal and the bytes stay.
#[test]
fn paused_partial_is_only_deleted_after_the_same_link_is_proven() {
    let root = TempRoot::new("download-pause-ownership");
    let data_root = root.0.join("data");
    let payload = vec![0x5a_u8; 2 * 1024 * 1024];
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"v1\"")
    }));
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let dir = root.0.join("downloads");
    fs::create_dir_all(&dir).unwrap();
    let request = ImageDownloadRequest::new(
        server.url("/image.iso"),
        dir.to_string_lossy().into_owned(),
        "image.iso".to_owned(),
    );

    let pause = CancelToken::new();
    let pause_from_ui = pause.clone();
    let pauser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        pause_from_ui.cancel();
    });
    let mut policy = taovm_download::DownloadPolicy::for_loopback_tests();
    policy.max_bytes_per_second = Some(64 * 1024);
    let outcome = backend
        .download_image_with_policy(
            &request,
            policy,
            &pause,
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("pause");
    let _ = pauser.join();
    assert!(matches!(outcome, ImageDownloadOutcome::Paused { .. }));
    let part = dir.join("image.iso.part");
    let kept = fs::read(&part).unwrap();

    let status = backend
        .image_download_status_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
        )
        .expect("same link probe")
        .expect("partial exists");
    assert!(status.partial_bytes > 0);
    assert!(status.belongs_to_source);
    assert!(status.prefix_intact);

    let foreign = ImageDownloadRequest::new(
        server.url("/another-image.iso"),
        dir.to_string_lossy().into_owned(),
        "image.iso".to_owned(),
    );
    let foreign_status = backend
        .image_download_status_with_policy(
            &foreign,
            taovm_download::DownloadPolicy::for_loopback_tests(),
        )
        .expect("foreign probe")
        .expect("partial exists");
    assert!(!foreign_status.belongs_to_source);
    assert!(!foreign_status.prefix_intact);
    let error = backend
        .discard_image_download_with_policy(
            &foreign,
            taovm_download::DownloadPolicy::for_loopback_tests(),
        )
        .expect_err("foreign partial cannot be deleted");
    assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
    assert_eq!(fs::read(&part).unwrap(), kept, "foreign bytes untouched");

    backend
        .discard_image_download_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
        )
        .expect("matching link may delete");
    assert!(!part.exists());
    assert!(!dir.join("image.iso.part.json").exists());
}

/// A managed download copies the verified file under the data root, keeps the
/// downloaded original, and references the managed copy with the managed origin.
#[test]
fn managed_download_copies_into_storage_and_keeps_the_download() {
    let root = TempRoot::new("managed-download");
    let data_root = root.0.join("data");
    let source = root
        .0
        .join("source")
        .join("UniversalMac_managed_download.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let payload = fs::read(&source).unwrap();
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"v1\"")
    }));
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let downloads = root.0.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    let request = ImageDownloadRequest::new(
        server.url("/image.ipsw"),
        downloads.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    )
    .with_managed_copy(true);

    let outcome = backend
        .download_image_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("managed download completes");
    let (summary, import) = match outcome {
        ImageDownloadOutcome::Completed(completed) => (completed.summary, completed.import),
        other => panic!("expected completed, got {other:?}"),
    };
    assert!(summary.managed_copy);
    assert_eq!(import.record.origin_label, "托管副本");
    let managed_path = summary.managed_path.expect("managed path");
    assert_eq!(
        fs::canonicalize(&managed_path).unwrap(),
        fs::canonicalize(std::path::Path::new(&import.record.path)).unwrap()
    );
    assert!(
        managed_path.contains("images") && managed_path.contains("managed"),
        "managed path: {managed_path}"
    );
    assert_eq!(fs::read(&managed_path).unwrap(), payload);
    assert_eq!(fs::read(downloads.join("image.ipsw")).unwrap(), payload);
    assert_eq!(backend.image_library().unwrap().images.len(), 1);
}

/// A managed copy of a recognized container that fails content inspection is
/// not deleted. An unrecognized container is refused *before* the copy, so this
/// test uses a ZIP without BuildManifest: it is copied, then rejected by the
/// IPSW inspector. The error names the retained copy; the original is untouched.
#[test]
fn failed_managed_import_keeps_the_copy_and_names_it() {
    use std::io::Write as _;
    let root = TempRoot::new("managed-reject");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("not-an-image.iso");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    {
        let file = fs::File::create(&source).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        writer
            .start_file("readme.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"not an ipsw").unwrap();
        writer.finish().unwrap();
    }
    let source_bytes = fs::read(&source).unwrap();
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let error = import_image_managed(backend.as_ref(), &source).expect_err("no manifest");
    assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
    let hint = error.hint().unwrap_or_default();
    assert!(hint.contains("托管副本保留在"), "hint: {hint}");
    assert!(hint.contains("原文件未修改"), "hint: {hint}");
    assert_eq!(fs::read(&source).unwrap(), source_bytes);
    assert!(backend.image_library().unwrap().images.is_empty());
    let managed = data_root.join("images").join("managed");
    let files = if managed.exists() {
        fs::read_dir(&managed)
            .unwrap()
            .filter_map(Result::ok)
            .flat_map(|entry| fs::read_dir(entry.path()).into_iter().flatten())
            .filter_map(Result::ok)
            .filter(|entry| entry.path().is_file())
            .count()
    } else {
        0
    };
    assert_eq!(files, 1, "the failed import keeps its verified copy");
}

/// An explicit managed-choice download must honor the copy even when the same
/// digest is already in the library as a local reference. It verifies the existing
/// file, copies it into the managed store and creates the managed reference; no
/// network connection or second download is involved.
#[test]
fn managed_choice_copies_an_existing_library_reference_without_download() {
    let root = TempRoot::new("download-reuse-managed");
    let data_root = root.0.join("data");
    let source = root
        .0
        .join("source")
        .join("UniversalMac_reuse_managed.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let payload = fs::read(&source).unwrap();
    let digest = sha256_hex(&payload);
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let imported = import_image(backend.as_ref(), &source);
    assert_eq!(imported.record.origin_label, "本地文件");

    let downloads = root.0.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    let request = ImageDownloadRequest::new(
        "https://updates.example.invalid/UniversalMac_reuse_managed.ipsw",
        downloads.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    )
    .with_expected_sha256(Some(digest.clone()))
    .with_managed_copy(true);
    let outcome = backend
        .download_image(
            &request,
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("managed reuse");
    match outcome {
        ImageDownloadOutcome::Reused { record, note, .. } => {
            assert_eq!(record.origin_label, "托管副本");
            assert_eq!(record.content_sha256, digest);
            assert!(note.contains("已复制到托管目录"), "note: {note}");
            assert!(std::path::Path::new(&record.path).is_file());
        }
        other => panic!("expected managed reuse, got {other:?}"),
    }
    assert!(!downloads.join("image.ipsw").exists());
    assert_eq!(fs::read(&source).unwrap(), payload);
    assert_eq!(backend.image_library().unwrap().images.len(), 2);
}

/// The pause entry survives a real manager reopen through `ui-state.json` and
/// contains no URL or credential, so a restart can offer continue/cancel without
/// remembering the link. Deletion still requires pasting the link again.
#[test]
fn paused_download_record_survives_reopen_without_a_url() {
    let root = TempRoot::new("paused-prefs");
    let data_root = root.0.join("data");
    let downloads = root.0.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let mut preferences = backend.load_preferences().unwrap();
    preferences.paused_downloads = vec![taovm_application::PausedDownload {
        directory: downloads.to_string_lossy().into_owned(),
        file_name: "image.ipsw".to_owned(),
        partial_bytes: 4096,
        updated_at: 7,
        import_after_download: true,
        managed_copy: false,
        expected_sha256: Some("a".repeat(64)),
    }];
    backend.save_preferences(&preferences).unwrap();
    drop(manager);

    let raw = fs::read_to_string(data_root.join("ui-state.json")).unwrap();
    assert!(
        !raw.to_ascii_lowercase().contains("https://"),
        "pause state must not persist a URL"
    );
    assert!(!raw.contains("Authorization"));

    let reopened = Manager::open(data_root).unwrap();
    let loaded = reopened.backend().load_preferences().unwrap();
    assert_eq!(loaded.paused_downloads.len(), 1);
    let entry = &loaded.paused_downloads[0];
    assert_eq!(entry.file_name, "image.ipsw");
    assert_eq!(entry.partial_bytes, 4096);
    assert_eq!(entry.expected_sha256, Some("a".repeat(64)));
    assert_eq!(entry.directory, downloads.to_string_lossy());
}

/// The review regression: an explicit managed choice must still be honored when
/// the library already contains the same content after the transfer. The finished
/// file is copied into the managed store, not discarded as a reused reference;
/// this never performs a second download.
#[test]
fn explicit_managed_copy_is_honored_after_a_completed_transfer() {
    let root = TempRoot::new("managed-after-transfer");
    let data_root = root.0.join("data");
    let source = root
        .0
        .join("source")
        .join("UniversalMac_managed_after.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let payload = fs::read(&source).unwrap();
    let digest = sha256_hex(&payload);
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"v1\"")
    }));
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let local = import_image(backend.as_ref(), &source);
    assert_eq!(local.record.origin_label, "本地文件");

    let downloads = root.0.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    // No expected digest so the production preflight cannot skip the transfer;
    // the direct policy pipeline below is the transfer under test.
    let request = ImageDownloadRequest::new(
        server.url("/image.ipsw"),
        downloads.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    )
    .with_managed_copy(true);
    let outcome = backend
        .download_image_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("managed copy after transfer");
    let (summary, import) = match outcome {
        ImageDownloadOutcome::Completed(completed) => (completed.summary, completed.import),
        other => panic!("expected completed managed copy, got {other:?}"),
    };
    assert!(
        summary.managed_path.is_some(),
        "managed choice must not be skipped by library reuse"
    );
    assert_eq!(import.record.origin_label, "托管副本");
    assert_eq!(import.record.content_sha256, digest);
    assert_eq!(fs::read(downloads.join("image.ipsw")).unwrap(), payload);
    let library = backend.image_library().unwrap();
    assert_eq!(library.images.len(), 2);
    assert!(library.images.iter().any(|r| r.origin_label == "本地文件"));
    assert!(library.images.iter().any(|r| r.origin_label == "托管副本"));
}

/// A download target inside the TaoVM data root must be refused before a socket
/// or a `.part` exists. The data root holds the catalog, machine directories and
/// managed copies; a temporary file next to them would look like product state
/// and could later be confused with a managed copy.
#[test]
fn a_download_target_inside_the_data_root_is_refused() {
    let root = TempRoot::new("download-reserved");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let request = ImageDownloadRequest::new(
        "https://downloads.example.invalid/image.ipsw",
        data_root.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    );

    let error = backend
        .download_image(
            &request,
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
    assert!(
        error.message().contains("数据目录"),
        "message must name the reserved directory: {}",
        error.message()
    );
    assert!(
        !data_root.join("image.ipsw.part").exists(),
        "no temporary file may be created inside the data root"
    );
    assert!(!data_root.join("image.ipsw").exists());
}

/// An installation and a download writing the same volume must not run at the
/// same time: the install measured free space before the transfer, and a large
/// download can make it fail halfway. The download is refused before any network
/// request, while reads stay available.
#[test]
fn an_active_install_blocks_a_download_on_the_same_volume() {
    let root = TempRoot::new("download-install-gate");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "安装占用的机器"))
        .unwrap();
    let progress = Arc::new(crate::install::InstallProgressCell::new(Arc::new(
        NoopRestoreInstallObserver,
    )));
    backend
        .active_installs
        .lock()
        .unwrap()
        .insert(machine.id(), active_install(progress));
    let downloads = root.0.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    let request = ImageDownloadRequest::new(
        "https://downloads.example.invalid/image.ipsw",
        downloads.to_string_lossy().into_owned(),
        "image.ipsw".to_owned(),
    );

    let error = backend
        .download_image(
            &request,
            &CancelToken::new(),
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
    assert!(error.message().contains("安装"));
    assert!(!downloads.join("image.ipsw.part").exists());
    // Read-only listing is not part of the gate.
    assert!(backend.image_library().is_ok());
}

/// The reverse direction: an installation cannot start while a download writes
/// the data-root volume, and a download on another volume does not block it.
#[test]
fn an_active_download_blocks_an_install_on_the_same_volume_only() {
    let root = TempRoot::new("install-download-gate");
    let manager = Manager::open(root.0.join("data")).unwrap();
    let backend = manager.backend_handle();

    let lease = backend
        .begin_download_session(vec![backend.install_volume()], "镜像下载")
        .expect("lease");
    let error = backend
        .ensure_no_download_on_install_volume()
        .expect_err("same-volume download blocks the install");
    assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
    drop(lease);

    let other = backend
        .begin_download_session(
            vec![crate::paths::VolumeKey::Unknown(
                "another-volume".to_owned(),
            )],
            "镜像下载",
        )
        .expect("other volume lease");
    backend
        .ensure_no_download_on_install_volume()
        .expect("a download on another volume does not block the install");
    drop(other);
}

/// A managed copy writes the data root, so it takes the same lease as a download
/// and is refused while an installation runs. Nothing is copied.
#[test]
fn a_managed_copy_import_is_refused_while_an_install_runs() {
    let root = TempRoot::new("managed-install-gate");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "托管的机器"))
        .unwrap();
    let progress = Arc::new(crate::install::InstallProgressCell::new(Arc::new(
        NoopRestoreInstallObserver,
    )));
    backend
        .active_installs
        .lock()
        .unwrap()
        .insert(machine.id(), active_install(progress));
    let source = root.0.join("source").join("UniversalMac_managed.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let request = ImageImportRequest {
        path: source.to_string_lossy().into_owned(),
        expected_sha256: None,
        replace_changed: false,
        managed_copy: true,
    };

    let error = backend
        .import_image(
            request,
            &CancelToken::new(),
            Arc::new(taovm_application::NoopImageObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
    assert!(
        !data_root.join("images").join("managed").exists(),
        "the copy must not start"
    );
}

/// Bytes whose prefix no longer matches the checkpoint are never deleted or
/// truncated; the explicit preserve action keeps them under a recovery name and
/// frees the original name. The catalog stays untouched.
#[test]
fn an_unverifiable_partial_is_preserved_aside_instead_of_deleted() {
    let root = TempRoot::new("download-preserve");
    let data_root = root.0.join("data");
    let payload = vec![7_u8; 384 * 1024];
    let served = payload.clone();
    let server = download_server::Server::start(Box::new(move |request| {
        download_server::serve_range(request, &served, "\"v1\"")
    }));
    let manager = Manager::open(data_root).unwrap();
    let backend = manager.backend_handle();
    let dir = root.0.join("downloads");
    fs::create_dir_all(&dir).unwrap();
    let request = download_request(&server, &dir);

    let pause = CancelToken::new();
    let pause_from_ui = pause.clone();
    let pauser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        pause_from_ui.cancel();
    });
    let mut policy = taovm_download::DownloadPolicy::for_loopback_tests();
    policy.max_bytes_per_second = Some(64 * 1024);
    let _ = backend
        .download_image_with_policy(
            &request,
            policy,
            &pause,
            &CancelToken::new(),
            Arc::new(NoopDownloadObserver),
        )
        .expect("paused");
    let _ = pauser.join();
    let part = dir.join("image.ipsw.part");
    assert!(part.exists(), "paused download keeps its partial");
    fs::write(&part, b"replaced bytes").expect("replace partial");

    let preserved = backend
        .preserve_image_download_with_policy(
            &request,
            taovm_download::DownloadPolicy::for_loopback_tests(),
        )
        .expect("preserve succeeds")
        .expect("something to preserve");
    let kept = preserved.part_path.expect("kept path");
    assert!(kept.ends_with(".part.recovered"));
    assert_eq!(fs::read(&kept).expect("kept bytes"), b"replaced bytes");
    assert!(!part.exists());
    assert!(!dir.join("image.ipsw.part.json").exists());
    assert!(!dir.join("image.ipsw").exists());
    assert!(backend.image_library().unwrap().images.is_empty());
}

/// A second manager on the same data root must fail before it opens SQLite, and
/// the lock must be released when the first manager is dropped. This is the
/// guarantee the CLI/MCP control channel relies on: one manager per data root.
///
/// Why this is a manager test and not a control test: the lock belongs to the
/// manager, so the CLI, the MCP host and the desktop all inherit it without each
/// entry point inventing its own "am I the only one" rule.
#[test]
fn second_manager_on_the_same_root_is_refused() {
    let root = TempRoot::new("instance");
    let first = Manager::open(root.0.clone()).unwrap();
    let error = match Manager::open(root.0.clone()) {
        Ok(_) => panic!("a second manager on the same root must be refused"),
        Err(error) => error,
    };
    assert!(error.message().contains("已有 TaoVM 管理器"), "{error}");
    assert!(
        error
            .hint()
            .is_some_and(|hint| hint.contains("只允许一个管理器")),
        "{error}"
    );
    drop(first);
    let second = Manager::open(root.0.clone()).expect("the lock must be released on drop");
    assert!(
        second
            .data_root()
            .to_string_lossy()
            .contains("taovm-p05-instance")
    );
}

/// Capability discovery must describe the adapter that is actually wired.
///
/// Why the branch: since P10d the manager wires the real normal-run engine on
/// Windows x64 and `NoEngine` elsewhere, so a single hard-coded expectation would
/// either hide a regression on Windows or claim an engine on a host that has none.
/// Both branches assert a reason and a next step, not just a boolean.
#[test]
fn engine_availability_reports_the_wired_adapter() {
    let root = TempRoot::new("engine");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let availability = backend.engine_availability();
    if backend.host_platform() == HostPlatform::WindowsX64 {
        assert!(availability.available, "{availability:?}");
        assert!(availability.message.contains("运行引擎已接入"));
        assert!(availability.hint.is_none());
    } else {
        assert!(!availability.available, "{availability:?}");
        assert!(availability.message.contains("尚未接入运行引擎"));
        assert!(
            availability.hint.is_some(),
            "an unavailable engine needs a hint"
        );
    }
}

/// 析构回归：`Manager` 析构必须真正释放后端与它的互通适配器。
///
/// 回归点：引擎终态回调曾经持久持有 `Arc<ManagerBackend>`，与
/// `ManagerBackend → WorkbenchEngine → RuntimeEngine → TerminalBridge` 组成 Arc 环，
/// 于是 `Drop for GuestChannelService` 永不执行，回环监听、监听线程与
/// `channel.owner.lock` 一直被本进程占着，同根重开被判 `channel_busy`。
#[test]
fn dropping_the_manager_releases_the_backend() {
    let root = TempRoot::new("guest-drop-cycle");
    let manager = Manager::open(root.0.clone()).expect("open");
    let backend = manager.backend_handle();
    let weak = Arc::downgrade(&backend);
    drop(backend);
    drop(manager);
    assert!(
        weak.upgrade().is_none(),
        "the engine termination bridge must not keep the assembly alive (Arc cycle)"
    );
}

/// A desktop media launch that fails the ordinary runtime gate must release
/// its unused reservation while the manager is still serving the workbench.
#[cfg(windows)]
#[test]
fn desktop_macos_tools_refusal_releases_the_prepared_port() {
    let root = TempRoot::new("desktop-tools-refusal");
    let manager = Manager::open(root.0.clone()).expect("open isolated manager");
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Macos, "介质启动端口回归").with_guest_tools(true))
        .expect("create uninstalled machine without a runtime binding");
    let endpoint = backend.prepare_macos_tools(machine.id()).expect("prepare");
    let address = (std::net::Ipv4Addr::LOCALHOST, endpoint.tools_port);
    assert!(std::net::TcpListener::bind(address).is_err());

    let error = backend
        .start_macos_tools_from_desktop(
            machine.id(),
            taovm_application::MacosToolsInput {
                archive: root.0.join("unused.tar.gz"),
                archive_sha256: "a".repeat(64),
                installer: root.0.join("Install.command"),
                installer_sha256: "b".repeat(64),
                host_fingerprint: String::new(),
                tools_port: 0,
            },
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::RuntimeUnavailable);
    let current = backend.service.get_machine(machine.id()).unwrap();
    assert_eq!(current.generation(), machine.generation());
    let rebound = std::net::TcpListener::bind(address);
    assert!(rebound.is_ok(), "unused port must be released: {rebound:?}");
}

/// 析构回归：通道适配器被丢弃时必须关掉回环监听并释放端口。
///
/// 为什么单独测这一层：`Drop for GuestChannelService` 是“管理器销毁后端口一定
/// 释放”的最后一道保证；它一旦因为所有权问题不执行，同进程重开同一数据根就会
/// 被 `channel.owner.lock` 判成 `channel_busy`，而界面只会显示“另一个实例在占用”。
#[test]
fn dropping_the_channel_host_releases_the_loopback_port() {
    let root = TempRoot::new("guest-drop-port");
    let settings = GuestChannelSettings::in_data_root(&root.0);
    let channel_root = settings.channel_root.clone();
    let service =
        GuestChannelService::new(settings, Arc::new(PlatformStoreFactory::new(channel_root)))
            .expect("channel service");
    let staging = root.0.join("share-staging");
    std::fs::create_dir_all(&staging).expect("share staging");
    let shares = Arc::new(taovm_application::SharedFolderService::new(
        Arc::new(crate::shares::ShareRecordFile::in_root(&root.0)),
        staging,
    ));
    let host = crate::guest::ManagerGuestHost::new(
        service,
        shares,
        crate::guest::UbuntuToolsSessions::new(),
    );
    let machine = MachineId::new_v4();
    let credential =
        taovm_application::GuestRunCredential::new(1, [0x31u8; 32]).expect("credential");
    let status = taovm_application::GuestChannelHost::start(&host, machine, &credential)
        .expect("start binds loopback");
    let address = status.address.clone().expect("a bound address");
    assert!(status.listening, "the adapter must report the listener");
    assert!(
        std::net::TcpListener::bind(&address).is_err(),
        "while the host is alive the port must be taken: {address}"
    );

    drop(host);

    let rebound = std::net::TcpListener::bind(&address);
    assert!(
        rebound.is_ok(),
        "dropping the host must close the listener and release its lock: {rebound:?}"
    );
}

/// P11 资源监控：只从引擎许可里的已核实身份采样真实进程；退出后值必须消失。
///
/// 为什么用 Ubuntu 许可做装配层用例：Ubuntu 会话不写领域生命周期，所以这条路径
/// 恰好能证明“目标来自引擎持久化事实，而不是机器记录的 Running 文案”。本进程
/// 的 pid + 启动时间就当作引擎进程，采样走真实的 `sysinfo`，不注入假用量。
#[test]
fn resource_metrics_require_a_verified_identity_and_do_not_survive_exit() {
    use taovm_application::{Clock, MetricsReading, MetricsTarget, MetricsUnavailable};

    /// 固定时钟：让身份不符的分支绕过 1 秒节流，不必让测试真的等待。
    struct FixedClock(Timestamp);
    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            self.0
        }
    }

    let root = TempRoot::new("resource-metrics");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "资源监控"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();

    // 引擎许可：Running 且带真实 pid + 启动时间。
    let identity = taovm_stambha::process::ProcessIdentity::capture(std::process::id());
    let started = identity
        .start_time
        .filter(|value| *value > 0)
        .expect("the test process must expose a start time");
    let mut record = taovm_install::ubuntu::UbuntuRunRecord::launch(
        "permit-metrics".to_owned(),
        machine.id().to_string(),
        taovm_install::ubuntu::UbuntuMode::Install,
        taovm_install::ubuntu::UbuntuLaunchEvidence {
            args_sha256: "a".repeat(64),
            engine_sha256: "b".repeat(64),
            iso_sha256: None,
            tools_iso_sha256: None,
            tools_iso_manifest_sha256: None,
            tools_iso_version: None,
            vars_sha256: "d".repeat(64),
            runtime_manifest_sha256: "e".repeat(64),
            runtime_rel: "stambha/preview.3".to_owned(),
            disk_rel: None,
            disk_gib: None,
        },
    );
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Running;
    record.pid = Some(std::process::id());
    record.process_start_time = Some(started);
    taovm_install::ubuntu::write_session_record(&machine_dir, &record).unwrap();

    let targets = backend.metrics_targets();
    assert_eq!(targets.len(), 1, "only the verified permit is a target");
    assert_eq!(targets[0].machine_id, machine.id());
    assert_eq!(targets[0].pid, std::process::id());
    assert_eq!(targets[0].process_start_time, started);

    backend.refresh_machine_metrics(true).unwrap();
    let sample = backend
        .machine_metrics(machine.id())
        .unwrap()
        .expect("the running session must produce a real sample");
    match sample.reading {
        MetricsReading::Usage { memory_bytes, .. } => {
            assert!(
                memory_bytes.is_some_and(|bytes| bytes > 0),
                "RSS must be a readable OS fact, not a placeholder: {memory_bytes:?}"
            );
        }
        other => panic!("unexpected reading: {other:?}"),
    }

    // PID 复用：pid 相同、启动时间不同。真实采样器必须拒绝给值，测试用固定时钟
    // 跳过 1 秒节流，而不是等待真实时间。
    let runtime =
        crate::metrics::MetricsRuntime::new(Arc::new(FixedClock(Timestamp::from_millis(10_000))));
    runtime.sample(
        true,
        &[MetricsTarget {
            machine_id: machine.id(),
            generation: 0,
            pid: std::process::id(),
            process_start_time: started.saturating_add(1),
            paused: false,
        }],
    );
    let reused = runtime
        .machine_metrics(machine.id())
        .expect("the mismatched identity must not erase the reason");
    assert_eq!(
        reused.reading,
        MetricsReading::Unavailable {
            reason: MetricsUnavailable::IdentityMismatch
        }
    );

    // 许可结算为退出后，下一次心跳立即丢掉目标与缓存（不必等到采样间隔）。
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Exited;
    taovm_install::ubuntu::write_session_record(&machine_dir, &record).unwrap();
    assert!(
        backend.metrics_targets().is_empty(),
        "exited is not sampleable"
    );
    backend.refresh_machine_metrics(true).unwrap();
    assert_eq!(
        backend.machine_metrics(machine.id()).unwrap(),
        None,
        "an exited engine must not keep its last values"
    );
}

/// 同一管理器执行真实动作：按机器记录时间线、只存稳定码并在重开后读回。
#[test]
fn activity_records_real_actions_per_machine_and_survives_reopen() {
    let root = TempRoot::new("activity-actions");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let mac = backend
        .create_machine(spec(GuestFamily::Macos, "活动 macOS"))
        .unwrap();
    let windows = backend
        .create_machine(spec(GuestFamily::Windows, "活动 Windows"))
        .unwrap();

    let start_error = backend
        .start_machine(mac.id(), mac.revision())
        .expect_err("未安装机器不能启动");
    assert!(!start_error.message().is_empty());
    let install_error = backend
        .run_restore_install(
            RestoreInstallRequest::new(
                mac.id(),
                taovm_application::RestoreMode::Standard,
                InstallConsent::new(false, false, false),
                None,
            ),
            &CancelToken::new(),
            Arc::new(NoopRestoreInstallObserver),
        )
        .expect_err("未确认授权不能开始安装");
    assert!(!install_error.message().is_empty());
    backend
        .rename_machine(
            windows.id(),
            windows.revision(),
            MachineName::parse("活动 Windows 改名").unwrap(),
        )
        .unwrap();

    // 后台快照受理后由真实适配器门禁失败；开始与失败终态都要落到同一时间线。
    let snapshot = backend
        .snapshot_start_task(SnapshotCreateRequest::new(mac.id()), None)
        .expect("快照任务应先被受理");
    assert_eq!(snapshot.machine_id, mac.id());
    let mut finished = false;
    for _ in 0..200 {
        if backend
            .snapshot_observation(mac.id())
            .unwrap()
            .last
            .is_some()
        {
            finished = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(finished, "后台快照应在 2 秒内写入失败终态");

    let mac_activity = backend.machine_activity(mac.id()).unwrap();
    assert!(
        mac_activity
            .iter()
            .any(|entry| entry.kind == ActivityKind::MachineCreated)
    );
    assert!(
        mac_activity
            .iter()
            .any(|entry| entry.kind == ActivityKind::PowerFailed)
    );
    assert!(
        mac_activity
            .iter()
            .any(|entry| entry.kind == ActivityKind::InstallFailed)
    );
    assert!(
        mac_activity
            .iter()
            .any(|entry| entry.kind == ActivityKind::SnapshotStarted)
    );
    assert!(
        mac_activity
            .iter()
            .any(|entry| entry.kind == ActivityKind::SnapshotFailed)
    );
    let started_index = mac_activity
        .iter()
        .position(|entry| entry.kind == ActivityKind::SnapshotStarted)
        .unwrap();
    let failed_index = mac_activity
        .iter()
        .position(|entry| entry.kind == ActivityKind::SnapshotFailed)
        .unwrap();
    assert!(
        failed_index < started_index,
        "terminal event must be newer than start event: {mac_activity:#?}"
    );
    assert!(
        mac_activity.iter().any(|entry| entry
            .detail_code
            .as_deref()
            .is_some_and(|code| code.starts_with("TAOVM_APP_"))),
        "failure must keep only a stable wire code"
    );
    assert!(
        mac_activity
            .iter()
            .all(|entry| entry.machine_id == Some(mac.id()))
    );
    let serialized = serde_json::to_string(&mac_activity).unwrap();
    assert!(!serialized.contains(root.0.to_string_lossy().as_ref()));
    assert!(!serialized.contains("三项明确确认"));
    assert!(!serialized.contains("启动虚拟机不可用"));

    let windows_activity = backend.machine_activity(windows.id()).unwrap();
    assert!(
        windows_activity
            .iter()
            .any(|entry| entry.kind == ActivityKind::ConfigUpdated)
    );
    assert!(
        windows_activity
            .iter()
            .all(|entry| entry.machine_id == Some(windows.id()))
    );
    assert!(
        windows_activity
            .iter()
            .all(|entry| entry.kind != ActivityKind::PowerFailed)
    );

    drop(manager);
    let reopened = Manager::open(root.0.clone()).unwrap();
    let backend = reopened.backend();
    let reopened_mac = backend.machine_activity(mac.id()).unwrap();
    assert!(
        reopened_mac
            .iter()
            .any(|entry| entry.kind == ActivityKind::PowerFailed)
    );
    assert!(
        reopened_mac
            .iter()
            .any(|entry| entry.kind == ActivityKind::SnapshotFailed)
    );
    let reopened_windows = backend.machine_activity(windows.id()).unwrap();
    assert!(
        reopened_windows
            .iter()
            .any(|entry| entry.kind == ActivityKind::ConfigUpdated)
    );
}

/// Manager 侧活动读取失败同样不透传数据根路径或 SQLite 原文。
#[test]
fn manager_activity_read_error_is_redacted() {
    let root = TempRoot::new("activity-read-error");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "读错脱敏"))
        .unwrap();
    let connection = rusqlite::Connection::open(root.0.join("state.db")).unwrap();
    connection.execute_batch("DROP TABLE events;").unwrap();
    let error = backend.machine_activity(machine.id()).unwrap_err();
    let combined = format!(
        "{} {} {} {}",
        error.wire_code(),
        error.message(),
        error.hint().unwrap_or_default(),
        error
    );
    assert!(!combined.contains("taovm-p05-"), "{combined}");
    assert!(
        !combined.contains(root.0.to_string_lossy().as_ref()),
        "{combined}"
    );
    assert!(!combined.contains("state.db"), "{combined}");
    assert!(!combined.contains("no such table"), "{combined}");
    assert!(!combined.contains("events"), "{combined}");
}

/// 无效机器请求失败后不得写入活动或挤占全局事件配额。
#[test]
fn invalid_machine_requests_do_not_add_activity() {
    let root = TempRoot::new("activity-invalid-machine");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let real = backend
        .create_machine(spec(GuestFamily::Windows, "真实机器"))
        .unwrap();
    let unknown = MachineId::new_v4();
    let total = |root: &std::path::Path| -> i64 {
        rusqlite::Connection::open(root.join("state.db"))
            .unwrap()
            .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
            .unwrap()
    };
    let before = total(&root.0);
    let _ = backend.start_machine(unknown, 1);
    let _ = backend.observe_machine(unknown);
    let _ = backend.pause_machine(unknown);
    let _ = backend.resume_machine(unknown);
    let _ = backend.restart_machine(unknown);
    assert_eq!(total(&root.0), before);
    assert!(backend.machine_activity(unknown).unwrap().is_empty());
    assert!(
        backend
            .machine_activity(real.id())
            .unwrap()
            .iter()
            .any(|entry| entry.kind == ActivityKind::MachineCreated)
    );
}

/// 安装准备（重算 IPSW、创建 recovery）也记录开始/失败/取消。
#[test]
fn prepare_restore_records_start_failure_and_cancel() {
    let root = TempRoot::new("activity-prepare");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let mac = backend
        .create_machine(spec(GuestFamily::Macos, "准备任务机"))
        .unwrap();
    let request = || taovm_application::RestorePreflightRequest {
        machine_id: mac.id(),
        mode: taovm_application::RestoreMode::Standard,
    };

    let failed = backend.prepare_restore(
        request(),
        &CancelToken::new(),
        Arc::new(taovm_application::NoopRestorePrepareObserver),
    );
    assert!(failed.is_err());
    let activity = backend.machine_activity(mac.id()).unwrap();
    assert!(activity.iter().any(|entry| {
        entry.kind == ActivityKind::InstallStarted
            && entry.detail_code.as_deref() == Some("PREPARE")
    }));
    assert!(activity.iter().any(|entry| {
        entry.kind == ActivityKind::InstallFailed
            && entry
                .detail_code
                .as_deref()
                .is_some_and(|code| code.starts_with("TAOVM_APP_"))
    }));

    let cancel = CancelToken::new();
    cancel.cancel();
    let cancelled = backend.prepare_restore(
        request(),
        &cancel,
        Arc::new(taovm_application::NoopRestorePrepareObserver),
    );
    assert!(cancelled.is_err());
    let activity = backend.machine_activity(mac.id()).unwrap();
    assert_eq!(
        activity.first().unwrap().kind,
        ActivityKind::InstallCancelled
    );
    assert_eq!(
        activity
            .iter()
            .filter(|entry| entry.kind == ActivityKind::InstallStarted
                && entry.detail_code.as_deref() == Some("PREPARE"))
            .count(),
        1,
        "pre-cancelled prepare must not record a start"
    );
}

/// 重开管理器时活动的持久化会话进入待确认，并记录一条“接管”事件。
#[test]
fn manager_open_records_takeover_for_unconfirmed_session() {
    let root = TempRoot::new("activity-takeover");
    let machine = Machine::create(
        MachineId::new_v4(),
        spec(GuestFamily::Macos, "接管测试机"),
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .unwrap();
    let runtime = RuntimeDescriptor {
        id: RuntimeId::new_v4(),
        kind: RuntimeKind::Stambha,
        version: RuntimeVersion::parse("preview.3").unwrap(),
        build: "c3f40085".to_owned(),
        api: RuntimeApiVersion::parse("0.1.0").unwrap(),
        channel: RuntimeChannel::Alpha,
        manifest_sha256: Sha256Hex::parse(&"4".repeat(64)).unwrap(),
        install_rel: "stambha/preview.3".to_owned(),
        verified: true,
        registered_at: Timestamp::from_millis(1),
    };
    let mut machine = machine;
    machine
        .bind_runtime(
            &runtime,
            FirmwareSelection::RuntimeDefault,
            FirmwareDigests {
                edk2_code: digest("edk2"),
                edk2_vars: None,
                boot_efi: None,
            },
            RebindPolicy::refuse(),
            Timestamp::from_millis(2),
        )
        .unwrap();
    let source = CapabilitySource::new("stambha", "preview.3").unwrap();
    machine
        .set_capabilities(
            CapabilityReport::from_engine(
                source,
                vec![CapabilityEntry {
                    id: CapabilityId::MachineStart,
                    status: CapabilityStatus::available("测试引擎自检通过").unwrap(),
                }],
            )
            .unwrap(),
            Timestamp::from_millis(3),
        )
        .unwrap();
    let revision = machine.revision();
    let holder = ClientHolder::new(ClientKind::Desktop, "重开接管测试").unwrap();
    machine
        .begin_start(holder, revision, Timestamp::from_millis(4))
        .unwrap();
    {
        let store = SqliteStore::open(root.0.clone()).unwrap();
        store.insert(&machine, &CancelToken::new()).unwrap();
    }

    let manager = Manager::open(root.0.clone()).unwrap();
    let activity = manager
        .backend_handle()
        .machine_activity(machine.id())
        .unwrap();
    assert_eq!(
        activity
            .iter()
            .filter(|entry| entry.kind == ActivityKind::Takeover)
            .count(),
        1,
        "first reopen must record one takeover: {activity:#?}"
    );
    let current = manager
        .backend()
        .list_machines()
        .unwrap()
        .machines
        .into_iter()
        .find(|candidate| candidate.id() == machine.id())
        .unwrap();
    assert_eq!(current.state(), LifecycleState::Unknown);
    drop(manager);

    // 已是 Unknown 的机器再次重开不应重复写“已接管运行会话”。
    let reopened = Manager::open(root.0.clone()).unwrap();
    let again = reopened
        .backend_handle()
        .machine_activity(machine.id())
        .unwrap();
    assert_eq!(
        again
            .iter()
            .filter(|entry| entry.kind == ActivityKind::Takeover)
            .count(),
        1,
        "second reopen must not duplicate takeover: {again:#?}"
    );
}

// ---- P05/P21 列表管理与永久删除（合成临时目录，不触碰真实机器/用户数据） ----

/// 无损移除只隐藏记录；文件、标记、外部共享与重开后的恢复都保持完整。
#[test]
fn lossless_remove_and_restore_survive_reopen() {
    let root = TempRoot::new("manage-lossless");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "无损移除"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let payload = machine_dir.join("user-data.bin");
    fs::write(&payload, b"synthetic payload").unwrap();
    let marker_before = fs::read(machine_dir.join(".taovm-machine")).unwrap();
    let external = root.0.join("external-share");
    fs::create_dir_all(&external).unwrap();
    fs::write(external.join("keep.txt"), b"keep").unwrap();

    let removed = backend
        .remove_machine_from_list(machine.id(), machine.revision())
        .unwrap();
    assert!(removed.is_removed());
    assert!(removed.removed_at().is_some());
    assert!(backend.list_machines().unwrap().machines.is_empty());
    assert_eq!(backend.list_removed_machines().unwrap().len(), 1);
    assert!(machine_dir.is_dir());
    assert_eq!(fs::read(&payload).unwrap(), b"synthetic payload");
    assert_eq!(
        fs::read(machine_dir.join(".taovm-machine")).unwrap(),
        marker_before
    );
    assert_eq!(fs::read(external.join("keep.txt")).unwrap(), b"keep");
    // 打开所在目录对已移除但归属仍可证明的机器也可用，且只传入规范受管路径。
    let mut opened = None;
    let result = backend
        .open_machine_directory_with(machine.id(), |path| {
            opened = Some(path.to_path_buf());
            Ok(())
        })
        .unwrap();
    assert_eq!(
        opened.as_deref(),
        Some(fs::canonicalize(&machine_dir).unwrap().as_path())
    );
    assert!(result.directory.ends_with(&machine.id().canonical()));

    // 移除会推进修订；旧修订不能覆盖或再次恢复。
    let stale = backend
        .restore_machine_to_list(machine.id(), machine.revision())
        .unwrap_err();
    assert_eq!(stale.code(), ServiceErrorCode::StaleRevision);
    drop(backend);
    drop(manager);

    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    assert!(backend.list_machines().unwrap().machines.is_empty());
    let removed = backend.list_removed_machines().unwrap();
    assert_eq!(removed.len(), 1);
    assert!(removed[0].is_removed());
    let restored = backend
        .restore_machine_to_list(removed[0].id(), removed[0].revision())
        .unwrap();
    assert!(!restored.is_removed());
    assert_eq!(backend.list_machines().unwrap().machines.len(), 1);
    assert!(backend.list_removed_machines().unwrap().is_empty());
    assert_eq!(fs::read(&payload).unwrap(), b"synthetic payload");
    assert_eq!(
        fs::read(machine_dir.join(".taovm-machine")).unwrap(),
        marker_before
    );
    assert_eq!(fs::read(external.join("keep.txt")).unwrap(), b"keep");
    drop(backend);
    drop(manager);

    let manager = Manager::open(root.0.clone()).unwrap();
    assert_eq!(manager.backend().list_machines().unwrap().machines.len(), 1);
}

/// 永久删除在墓碑改名后必须堵住并发重命名/配置更新/能力刷新，并保证重启可打开。
///
/// 测试用线程局部钩子把删除暂停在“目录已改名、数据库行尚未删除”的确定窗口；
/// 此时若维护门缺失，更新会成功并重建原机器目录，随后删行 CAS 失败且回滚失败，
/// 重开管理器会被日志/墓碑/原目录并存阻断。
#[test]
fn permanent_delete_blocks_concurrent_config_updates_and_reopens() {
    let root = TempRoot::new("manage-delete-maintenance-race");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let api = manager.backend();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "删除并发目标"))
        .unwrap();
    let target_dir = backend.store.data_root().machine_dir(target.id()).unwrap();
    fs::write(target_dir.join("payload.bin"), b"delete me").unwrap();
    let plan = backend.prepare_machine_deletion(target.id()).unwrap();
    assert!(plan.can_delete, "{:?}", plan.blockers);
    let revision = plan.expected_revision;
    let request = taovm_application::MachineDeletionRequest {
        machine_id: target.id(),
        expected_revision: revision,
        plan_token: plan.plan_token.clone(),
        confirmation_name: plan.machine_name.clone(),
        confirmed: true,
    };

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
    let delete_backend = backend.clone();
    let deletion = thread::spawn(move || {
        crate::management::set_deletion_after_tombstone_hook(Some(Box::new(move || {
            entered_tx.send(()).expect("signal tombstone hook");
            resume_rx.recv().expect("wait for resume");
        })));
        delete_backend.permanently_delete_machine(request, &CancelToken::new())
    });
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("deletion must reach the tombstone window");
    assert!(
        !target_dir.exists(),
        "目录已移入墓碑，原机器路径必须保持缺失"
    );

    // 重命名、批量配置更新与服务能力刷新都应在维护期间被拒绝，且不得推进修订
    // 或通过投影重建 machines/<uuid>。
    let rename = api
        .rename_machine(
            target.id(),
            revision,
            MachineName::parse("并发改名").unwrap(),
        )
        .expect_err("rename must be blocked during permanent deletion");
    assert_eq!(rename.code(), ServiceErrorCode::OperationInProgress);
    let update = api
        .update_config(
            target.id(),
            revision,
            vec![ConfigChange::memory_mib(20_480)],
        )
        .expect_err("config update must be blocked during permanent deletion");
    assert_eq!(update.code(), ServiceErrorCode::OperationInProgress);
    let refresh = backend
        .service
        .refresh_capabilities(target.id())
        .expect_err("capability refresh must be blocked during permanent deletion");
    assert_eq!(refresh.code(), ServiceErrorCode::OperationInProgress);
    assert_eq!(
        backend.service.get_machine(target.id()).unwrap().revision(),
        revision,
        "被拒绝的并发写入不得推进修订"
    );
    assert!(
        !target_dir.exists(),
        "被拒绝的并发写入不得经投影重建原机器目录"
    );

    resume_tx.send(()).expect("resume deletion");
    let receipt = deletion
        .join()
        .expect("deletion thread must not panic")
        .expect("deletion must complete after concurrent writes are blocked");
    assert_eq!(receipt.machine_id, target.id());
    assert!(!target_dir.exists());
    drop(api);
    drop(backend);
    drop(manager);

    // 重开必须成功，不能留下删除日志/墓碑/重建目录并存的阻断现场。
    let reopened = Manager::open(root.0.clone()).expect("manager must reopen cleanly");
    assert!(
        reopened.startup_notices().is_empty(),
        "{:?}",
        reopened.startup_notices()
    );
    assert!(
        reopened
            .backend()
            .list_machines()
            .unwrap()
            .machines
            .is_empty()
    );
    assert!(
        !reopened
            .data_root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
}

/// 永久删除必须同时满足本机确认、目标名称、修订与一次性令牌；成功只删目标。
#[test]
fn permanent_delete_requires_local_confirmation_and_removes_only_target() {
    let root = TempRoot::new("manage-delete-confirm");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "待删除"))
        .unwrap();
    let other = backend
        .create_machine(spec(GuestFamily::Linux, "另一台"))
        .unwrap();
    let target_dir = backend.store.data_root().machine_dir(target.id()).unwrap();
    let other_dir = backend.store.data_root().machine_dir(other.id()).unwrap();
    fs::write(other_dir.join("other.bin"), b"other data").unwrap();
    fs::write(target_dir.join("machine.bin"), b"target data").unwrap();

    let plan = backend.prepare_machine_deletion(target.id()).unwrap();
    assert!(plan.can_delete);
    assert!(plan.blockers.is_empty());
    assert!(!plan.plan_token.is_empty());
    let request = taovm_application::MachineDeletionRequest {
        machine_id: target.id(),
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token.clone(),
        confirmation_name: plan.machine_name.clone(),
        confirmed: false,
    };
    let error = backend
        .permanently_delete_machine(request.clone(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(
        error.code(),
        ServiceErrorCode::MachineDeletionConfirmationRequired
    );
    assert!(target_dir.is_dir());

    let mut wrong_name = request.clone();
    wrong_name.confirmed = true;
    wrong_name.confirmation_name = "名称不对".to_owned();
    let error = backend
        .permanently_delete_machine(wrong_name, &CancelToken::new())
        .unwrap_err();
    assert_eq!(
        error.code(),
        ServiceErrorCode::MachineDeletionConfirmationRequired
    );
    assert!(target_dir.is_dir());

    let mut wrong_token = request.clone();
    wrong_token.confirmed = true;
    wrong_token.plan_token = "not-the-plan".to_owned();
    let error = backend
        .permanently_delete_machine(wrong_token, &CancelToken::new())
        .unwrap_err();
    assert_eq!(
        error.code(),
        ServiceErrorCode::MachineDeletionConfirmationRequired
    );
    // 错令牌已使旧预检失效，必须重新预检。
    let mut stale_plan = request.clone();
    stale_plan.confirmed = true;
    let error = backend
        .permanently_delete_machine(stale_plan, &CancelToken::new())
        .unwrap_err();
    assert_eq!(
        error.code(),
        ServiceErrorCode::MachineDeletionConfirmationRequired
    );

    let plan = backend.prepare_machine_deletion(target.id()).unwrap();
    let mut stale_revision = taovm_application::MachineDeletionRequest {
        machine_id: target.id(),
        expected_revision: plan.expected_revision + 1,
        plan_token: plan.plan_token.clone(),
        confirmation_name: plan.machine_name.clone(),
        confirmed: true,
    };
    let error = backend
        .permanently_delete_machine(stale_revision.clone(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::StaleRevision);
    let plan = backend.prepare_machine_deletion(target.id()).unwrap();
    stale_revision.expected_revision = plan.expected_revision;
    stale_revision.plan_token = plan.plan_token.clone();
    stale_revision.confirmation_name = plan.machine_name.clone();
    let receipt = backend
        .permanently_delete_machine(stale_revision, &CancelToken::new())
        .unwrap();
    assert_eq!(receipt.machine_id, target.id());
    assert!(!target_dir.exists());
    assert!(backend.service.get_machine(target.id()).is_err());
    assert!(backend.list_removed_machines().unwrap().is_empty());
    // 其它机器与其目录不受影响。
    assert_eq!(backend.list_machines().unwrap().machines.len(), 1);
    assert_eq!(
        fs::read(other_dir.join("other.bin")).unwrap(),
        b"other data"
    );
    assert!(other_dir.is_dir());
    // 预检令牌只在本进程有效：重开后即使有旧请求也必须重新预检。
    drop(backend);
    drop(manager);
    let manager = Manager::open(root.0.clone()).unwrap();
    assert_eq!(manager.backend().list_machines().unwrap().machines.len(), 1);
    assert!(
        manager.startup_notices().is_empty(),
        "clean delete leaves no pending journal"
    );
}

/// 尚未确认或已取消的删除不会写入日志、不改数据库、不动目录。
#[test]
fn cancelled_or_prechecked_delete_leaves_machine_intact() {
    let root = TempRoot::new("manage-cancel");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "取消删除"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    fs::write(machine_dir.join("keep.bin"), b"keep").unwrap();
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    let request = taovm_application::MachineDeletionRequest {
        machine_id: machine.id(),
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token.clone(),
        confirmation_name: plan.machine_name.clone(),
        confirmed: true,
    };
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = backend
        .permanently_delete_machine(request, &cancel)
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::Cancelled);
    assert!(machine_dir.is_dir());
    assert_eq!(fs::read(machine_dir.join("keep.bin")).unwrap(), b"keep");
    assert_eq!(backend.list_machines().unwrap().machines.len(), 1);
    assert!(
        !backend.store.data_root().root().join("deletions").exists()
            || fs::read_dir(backend.store.data_root().root().join("deletions"))
                .unwrap()
                .next()
                .is_none()
    );
    // 同一预检令牌在取消未消费时仍可用于显式重试。
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    let request = taovm_application::MachineDeletionRequest {
        machine_id: machine.id(),
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token.clone(),
        confirmation_name: plan.machine_name.clone(),
        confirmed: true,
    };
    backend
        .permanently_delete_machine(request, &CancelToken::new())
        .unwrap();
    assert!(!machine_dir.exists());
}

/// 运行中的状态、未结束任务或后台安装会话都阻断列表移除和永久删除。
#[test]
fn active_state_or_tasks_block_remove_and_delete() {
    let root = TempRoot::new("manage-active-blockers");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "活动阻断"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let operation = backend
        .service
        .begin_operation(
            machine.id(),
            machine.revision(),
            taovm_domain::OperationKind::Install,
            &CancelToken::new(),
        )
        .unwrap();
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(plan.blockers.iter().any(|blocker| {
        blocker.code == taovm_application::MachineManagementBlockerCode::ActiveTask
    }));
    let remove = backend
        .remove_machine_from_list(machine.id(), operation.machine.revision())
        .unwrap_err();
    assert_eq!(remove.code(), ServiceErrorCode::MachineRemovalBlocked);
    let request = taovm_application::MachineDeletionRequest {
        machine_id: machine.id(),
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token.clone(),
        confirmation_name: plan.machine_name.clone(),
        confirmed: true,
    };
    let delete = backend
        .permanently_delete_machine(request, &CancelToken::new())
        .unwrap_err();
    assert_eq!(delete.code(), ServiceErrorCode::MachineDeletionBlocked);
    assert!(machine_dir.is_dir());

    // 结束任务后安装会话仍阻断：另一个 Session 也是活动写入。
    let operation = backend
        .service
        .fail_operation(
            machine.id(),
            operation.machine.revision(),
            operation.operation.id(),
            "测试结束".to_owned(),
            &CancelToken::new(),
        )
        .unwrap();
    let progress = Arc::new(crate::install::InstallProgressCell::new(Arc::new(
        NoopRestoreInstallObserver,
    )));
    backend
        .active_installs
        .lock()
        .unwrap()
        .insert(machine.id(), active_install(progress));
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(plan.blockers.iter().any(|blocker| {
        blocker.code == taovm_application::MachineManagementBlockerCode::ActiveWrite
    }));
    let remove = backend
        .remove_machine_from_list(machine.id(), operation.machine.revision())
        .unwrap_err();
    assert_eq!(remove.code(), ServiceErrorCode::MachineRemovalBlocked);
    backend
        .active_installs
        .lock()
        .unwrap()
        .remove(&machine.id());
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    assert!(plan.can_delete);
}

/// 共享目录配置/镜像绑定落在目标目录内时阻断；外部路径在删除后保持不变。
#[test]
fn protected_external_paths_are_blocked_but_never_deleted() {
    let root = TempRoot::new("manage-protected-paths");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "受保护路径"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(target.id()).unwrap();
    let external_dir = root.0.join("external-share");
    fs::create_dir_all(&external_dir).unwrap();
    fs::write(external_dir.join("doc.txt"), b"external").unwrap();
    let external_image = root.0.join("external.ipsw");
    fs::write(&external_image, b"synthetic image bytes").unwrap();

    // 外部共享：不重叠，可以删除；共享目录内容保持不变。
    let share =
        taovm_domain::SharedFolder::new("docs", external_dir.to_string_lossy(), true).unwrap();
    let updated = backend
        .service
        .update_config(
            target.id(),
            target.revision(),
            vec![ConfigChange::shares(vec![share])],
            &CancelToken::new(),
        )
        .unwrap();
    // 外部镜像绑定（直接走领域更新，避免依赖真实镜像库）：路径在目标目录外。
    let binding = taovm_domain::ImageBinding {
        reference_id: 7,
        content_sha256: "a".repeat(64),
        path: external_image.to_string_lossy().into_owned(),
        display_name: "synthetic.ipsw".to_owned(),
        family: GuestFamily::Windows,
        platform: "Windows".to_owned(),
        product_version: "Test".to_owned(),
        product_build: "1".to_owned(),
        architectures: vec![taovm_domain::ImageArch::X86_64],
        size_bytes: 22,
        trust: taovm_domain::ImageTrust::Unverified,
    };
    let _image_updated = backend
        .service
        .update_config(
            target.id(),
            updated.machine.revision(),
            vec![ConfigChange::image(Some(binding.clone()))],
            &CancelToken::new(),
        )
        .unwrap();
    let plan = backend.prepare_machine_deletion(target.id()).unwrap();
    assert!(
        plan.can_delete,
        "external image/share must not overlap: {:?}",
        plan.blockers
    );
    let request = taovm_application::MachineDeletionRequest {
        machine_id: target.id(),
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token,
        confirmation_name: plan.machine_name,
        confirmed: true,
    };
    backend
        .permanently_delete_machine(request, &CancelToken::new())
        .unwrap();
    assert!(!machine_dir.exists());
    assert_eq!(fs::read(external_image).unwrap(), b"synthetic image bytes");
    assert_eq!(fs::read(external_dir.join("doc.txt")).unwrap(), b"external");
    assert!(external_dir.is_dir());

    // 共享目录指向目标机器目录内部：必须阻断，且不删除该目录。
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "重叠目标"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let inside = machine_dir.join("inside-share");
    fs::create_dir_all(&inside).unwrap();
    let share = taovm_domain::SharedFolder::new("inside", inside.to_string_lossy(), true).unwrap();
    let updated_machine = backend
        .service
        .update_config(
            machine.id(),
            machine.revision(),
            vec![ConfigChange::shares(vec![share])],
            &CancelToken::new(),
        )
        .unwrap();
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(plan.blockers.iter().any(|blocker| {
        blocker.code == taovm_application::MachineManagementBlockerCode::ProtectedPathOverlap
    }));
    let remove = backend
        .remove_machine_from_list(machine.id(), updated_machine.machine.revision())
        .unwrap_err();
    assert_eq!(remove.code(), ServiceErrorCode::MachineRemovalBlocked);
    assert!(inside.is_dir());
}

/// 外来目录、错误标记与链接别名都不能被移除或删除；外部目标保持不变。
#[test]
fn foreign_marker_and_link_aliases_block_management() {
    let root = TempRoot::new("manage-alias");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "别名受限"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let marker = fs::read(machine_dir.join(".taovm-machine")).unwrap();
    // 换成外来目录（没有标记）：预检和移除都必须阻断，外来文件保留。
    let backup = root.0.join("machine-backup");
    fs::rename(&machine_dir, &backup).unwrap();
    fs::create_dir_all(&machine_dir).unwrap();
    fs::write(machine_dir.join("foreign.txt"), b"do not delete").unwrap();
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(plan.blockers.iter().any(|blocker| {
        blocker.code == taovm_application::MachineManagementBlockerCode::ForeignDirectory
    }));
    let error = backend
        .remove_machine_from_list(machine.id(), machine.revision())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::MachineRemovalBlocked);
    let mut opened = false;
    let error = backend
        .open_machine_directory_with(machine.id(), |_| {
            opened = true;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::MachineRemovalBlocked);
    assert!(!opened);
    assert_eq!(
        fs::read(machine_dir.join("foreign.txt")).unwrap(),
        b"do not delete"
    );
    fs::remove_dir_all(&machine_dir).unwrap();
    fs::rename(&backup, &machine_dir).unwrap();
    assert_eq!(
        fs::read(machine_dir.join(".taovm-machine")).unwrap(),
        marker
    );

    // 目录本身替换为链接/联接：若当前环境允许创建，则必须阻断并保留目标。
    let outside = root.0.join("outside-dir");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.txt"), b"outside").unwrap();
    let real_dir = root.0.join("real-machine-dir");
    fs::rename(&machine_dir, &real_dir).unwrap();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_dir(&outside, &machine_dir);
    #[cfg(not(windows))]
    let linked = std::os::unix::fs::symlink(&outside, &machine_dir);
    if linked.is_err() {
        // 无链接权限的环境无法构造该现场；恢复真实目录后跳过，不伪造通过。
        fs::rename(&real_dir, &machine_dir).unwrap();
        eprintln!("symlink fixture unavailable; link alias assertion skipped");
        return;
    }
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(plan.blockers.iter().any(|blocker| {
        let code = blocker.code;
        code == taovm_application::MachineManagementBlockerCode::PathAliasOrLink
            || code == taovm_application::MachineManagementBlockerCode::UnsafeTreeEntry
    }));
    let error = backend
        .remove_machine_from_list(machine.id(), machine.revision())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::MachineRemovalBlocked);
    assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"outside");
    #[cfg(windows)]
    let _ = fs::remove_dir(&machine_dir);
    #[cfg(not(windows))]
    let _ = fs::remove_file(&machine_dir);
    fs::rename(&real_dir, &machine_dir).unwrap();
}

/// 全新停机的 macOS/Linux 机器也必须能通过只读预检；不能把平台适配器的
/// “不支持该系统”误报成活动会话或坏归属。
#[test]
fn deletion_preflight_accepts_stopped_macos_and_linux_machines() {
    let root = TempRoot::new("manage-families");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    for (family, name) in [
        (GuestFamily::Macos, "macOS 预检"),
        (GuestFamily::Linux, "Linux 预检"),
    ] {
        let machine = backend.create_machine(spec(family, name)).unwrap();
        let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
        assert!(
            plan.can_delete,
            "{family:?} stopped machine should be deletable in preflight: {:?}",
            plan.blockers
        );
        let removed = backend
            .remove_machine_from_list(machine.id(), machine.revision())
            .unwrap();
        assert!(removed.is_removed());
    }
}

/// 树外硬链接在 Windows/Unix 都必须在扫描阶段阻断；外部目标内容与只读属性
/// 保持不变，内部成对硬链接（如受管盘身份标记）仍允许被整棵树清理。
#[test]
fn hardlink_target_is_never_altered() {
    let root = TempRoot::new("manage-hardlink");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "硬链接"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let external = root.0.join("hardlink-target.bin");
    fs::write(&external, b"shared bytes").unwrap();
    let mut permissions = fs::metadata(&external).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&external, permissions).unwrap();
    let inside_link = machine_dir.join("linked.bin");
    fs::hard_link(&external, &inside_link).unwrap();
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(plan.blockers.iter().any(|blocker| {
        blocker.code == taovm_application::MachineManagementBlockerCode::UnsafeTreeEntry
    }));
    let request = taovm_application::MachineDeletionRequest {
        machine_id: machine.id(),
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token.clone(),
        confirmation_name: plan.machine_name.clone(),
        confirmed: true,
    };
    let error = backend
        .permanently_delete_machine(request, &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::MachineDeletionBlocked);
    assert!(machine_dir.is_dir());
    assert_eq!(fs::read(&external).unwrap(), b"shared bytes");
    assert!(fs::metadata(&external).unwrap().permissions().readonly());

    // 内部成对硬链接不是树外共享：可正常预检并删除只读文件与整棵树。
    let internal = backend
        .create_machine(spec(GuestFamily::Windows, "内部硬链接"))
        .unwrap();
    let internal_dir = backend
        .store
        .data_root()
        .machine_dir(internal.id())
        .unwrap();
    let first = internal_dir.join("payload.bin");
    let second = internal_dir.join("payload.bin.taovm-id");
    fs::write(&first, b"internal bytes").unwrap();
    let mut permissions = fs::metadata(&first).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&first, permissions).unwrap();
    fs::hard_link(&first, &second).unwrap();
    let plan = backend.prepare_machine_deletion(internal.id()).unwrap();
    assert!(
        plan.can_delete,
        "internal hardlinks must stay deletable: {:?}",
        plan.blockers
    );
    let request = taovm_application::MachineDeletionRequest {
        machine_id: internal.id(),
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token,
        confirmation_name: plan.machine_name,
        confirmed: true,
    };
    backend
        .permanently_delete_machine(request, &CancelToken::new())
        .unwrap();
    assert!(!internal_dir.exists());
}

/// 其它机器共享台账（包含已确认目录，不必出现在 spec.shares）必须保护目标
/// 机器；台账损坏时 fail closed。共享新增预检也拒绝落在机器目录内的路径。
#[test]
fn all_machine_share_ledgers_protect_target_and_corrupt_ledger_blocks() {
    let root = TempRoot::new("manage-other-share-ledger");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let other = backend
        .create_machine(spec(GuestFamily::Windows, "共享方 A"))
        .unwrap();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "被删方 B"))
        .unwrap();
    let target_dir = backend.store.data_root().machine_dir(target.id()).unwrap();
    let shared_inside = target_dir.join("shared-data");
    fs::create_dir_all(&shared_inside).unwrap();
    fs::write(shared_inside.join("keep.txt"), b"shared keep").unwrap();

    // 新增共享确认阶段就直接拒绝落入受管机器目录的路径，并撤销待确认请求。
    let error = backend
        .share_prepare(other.id(), &shared_inside.to_string_lossy(), "leak")
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SharedFolderRejected);
    assert!(shared_inside.is_dir());
    let view = backend.shared_folders(other.id()).unwrap();
    assert!(view.folders.is_empty());

    // 绕过 share_prepare 直接产生待确认请求，确认入口也必须再次阻断并撤销。
    let pending = backend
        .shares
        .prepare(other.id(), &shared_inside.to_string_lossy(), "leak-confirm")
        .unwrap();
    let error = backend
        .share_confirm(other.id(), &pending.request_id, false)
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SharedFolderRejected);
    assert!(
        backend
            .shares
            .pending_host_path(other.id(), &pending.request_id)
            .is_err()
    );

    // 构造历史/外部写入的合法 A 台账记录，其 root 位于 B 机器目录内；
    // 即使它不在 spec.shares 中，删除 B 也必须看到并阻断。
    let staging = root.0.join("ledger-staging");
    fs::create_dir_all(&staging).unwrap();
    let mut ledger = taovm_transfer::ShareLedger::new(other.id().as_uuid(), &staging).unwrap();
    let preview = ledger.request(&shared_inside, "legacy-share").unwrap();
    ledger
        .confirm(taovm_transfer::ShareConfirmation::approve(
            preview.request_id(),
            false,
        ))
        .unwrap();
    let ledger_file = crate::shares::ShareRecordFile::in_root(backend.store.data_root().root());
    taovm_application::ShareEvidenceStore::save(&ledger_file, other.id(), &ledger.snapshot())
        .unwrap();

    let plan = backend.prepare_machine_deletion(target.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(plan.blockers.iter().any(|blocker| {
        blocker.code == taovm_application::MachineManagementBlockerCode::ProtectedPathOverlap
    }));
    let error = backend
        .remove_machine_from_list(target.id(), target.revision())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::MachineRemovalBlocked);
    assert_eq!(
        fs::read(shared_inside.join("keep.txt")).unwrap(),
        b"shared keep"
    );

    // 其它机器台账损坏/无法解析：不能当成空台账放行。
    let ledger_path = backend
        .store
        .data_root()
        .root()
        .join("share-ledgers")
        .join(format!("{}.json", other.id().canonical()));
    fs::write(&ledger_path, b"{ not json").unwrap();
    let plan = backend.prepare_machine_deletion(target.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(plan.blockers.iter().any(|blocker| {
        blocker.code == taovm_application::MachineManagementBlockerCode::ShareLedgerUnverified
    }));
}

/// 克隆现场损坏/为链接不是“没有克隆”：预检必须按活动写入阻断。
#[test]
fn corrupt_clone_journal_blocks_remove_and_delete() {
    let root = TempRoot::new("manage-clone-corrupt");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "坏克隆现场"))
        .unwrap();
    let machine_dir = backend.store.data_root().machine_dir(machine.id()).unwrap();
    let clone_dir = machine_dir.join("clone");
    fs::create_dir_all(&clone_dir).unwrap();
    fs::write(clone_dir.join("clone.json"), b"{ not json").unwrap();
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(plan.blockers.iter().any(|blocker| {
        blocker.code == taovm_application::MachineManagementBlockerCode::ActiveWrite
    }));
    let error = backend
        .remove_machine_from_list(machine.id(), machine.revision())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::MachineRemovalBlocked);
    let request = taovm_application::MachineDeletionRequest {
        machine_id: machine.id(),
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token,
        confirmation_name: plan.machine_name,
        confirmed: true,
    };
    let error = backend
        .permanently_delete_machine(request, &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::MachineDeletionBlocked);
    assert!(machine_dir.is_dir());
}

/// 构造带核验清单的删除日志：清单必须在目录改名之前从原目录扫描，模拟
/// 真实删除流程持久化的根身份与完整条目。仅用于本文件的临时合成目录。
fn write_manifest_journal(
    data_root: &taovm_infrastructure::DataRoot,
    id: taovm_domain::MachineId,
    revision: u64,
    tombstone: String,
) {
    let directory = data_root.machine_dir(id).unwrap();
    let (manifest, _) = taovm_transfer::machine_tree::scan_tree_manifest(
        &directory,
        Some(taovm_infrastructure::paths::MACHINE_MARKER),
    )
    .unwrap();
    let journal =
        taovm_infrastructure::machine_removal::DeletionJournal::new(id, revision, tombstone)
            .with_cleanup_manifest(serde_json::to_string(&manifest).unwrap());
    taovm_infrastructure::machine_removal::write_deletion_journal(data_root, &journal).unwrap();
}

/// 测试夹具：用生产同款句柄清单移动把原目录移入隔离区；调用前应已写好
/// 包含同份清单的删除日志，确保模拟现场与真实删除流程一致。
fn move_to_tombstone_for_test(
    data_root: &taovm_infrastructure::DataRoot,
    id: taovm_domain::MachineId,
    tombstone: &str,
) -> PathBuf {
    let source = data_root.machine_dir(id).unwrap();
    let (manifest, _) = taovm_transfer::machine_tree::scan_tree_manifest(
        &source,
        Some(taovm_infrastructure::paths::MACHINE_MARKER),
    )
    .unwrap();
    let target = taovm_infrastructure::machine_removal::prepare_tombstone_destination(
        data_root, id, tombstone,
    )
    .unwrap();
    taovm_transfer::machine_tree::move_tree_verified(
        &source,
        &target,
        Some(taovm_infrastructure::paths::MACHINE_MARKER),
        &manifest,
    )
    .unwrap();
    target
}

/// 恢复续清遇到被替换为链接的子树必须阻断并保留树外目标内容。
#[test]
fn recovery_cleanup_rejects_replaced_child_link() {
    let root = TempRoot::new("manage-recover-link");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "恢复链接阻断"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let target_dir = data_root.machine_dir(target.id()).unwrap();
    let nested = target_dir.join("nested");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("inside.bin"), b"inside").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(target.id());
    write_manifest_journal(
        &data_root,
        target.id(),
        target.revision(),
        tombstone.clone(),
    );
    let tombstone_dir = move_to_tombstone_for_test(&data_root, target.id(), &tombstone);
    backend
        .store
        .delete_machine_row(target.id(), target.revision(), &CancelToken::new())
        .unwrap();
    let outside = root.0.join("outside-tree");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.txt"), b"outside").unwrap();
    let replaced = tombstone_dir.join("nested");
    fs::remove_dir_all(&replaced).unwrap();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_dir(&outside, &replaced);
    #[cfg(not(windows))]
    let linked = std::os::unix::fs::symlink(&outside, &replaced);
    if linked.is_err() {
        eprintln!("symlink fixture unavailable; recovery link assertion skipped");
        return;
    }
    drop(backend);
    drop(manager);
    let error = Manager::open(root.0.clone())
        .err()
        .expect("cleanup must fail closed");
    let text = error.to_string();
    assert!(
        text.contains("链接") || text.contains("安全清理"),
        "unexpected error: {text}"
    );
    assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"outside");
    assert!(tombstone_dir.exists());
    assert!(
        data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
}

/// 中断点一：日志已写并改名到隔离区、数据库行尚未删除，重开必须回滚恢复。
#[test]
fn reopen_rolls_back_renamed_but_uncommitted_delete() {
    let root = TempRoot::new("manage-recover-rollback");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "中断回滚"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let machine_dir = data_root.machine_dir(machine.id()).unwrap();
    fs::write(machine_dir.join("work.bin"), b"work").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(machine.id());
    write_manifest_journal(
        &data_root,
        machine.id(),
        machine.revision(),
        tombstone.clone(),
    );
    move_to_tombstone_for_test(&data_root, machine.id(), &tombstone);
    assert!(!machine_dir.exists());
    drop(backend);
    drop(manager);

    let manager = Manager::open(root.0.clone()).unwrap();
    let notices = manager.startup_notices();
    assert!(
        notices.iter().any(|notice| notice.contains("已恢复原目录")),
        "{notices:?}"
    );
    assert!(machine_dir.is_dir());
    assert_eq!(fs::read(machine_dir.join("work.bin")).unwrap(), b"work");
    let list = manager.backend().list_machines().unwrap();
    assert_eq!(list.machines.len(), 1);
    assert!(
        !data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", machine.id().canonical()))
            .exists()
    );
}

/// 中断点二：数据库行已删、隔离目录只清理了一部分，重开继续安全清理。
#[test]
fn reopen_continues_interrupted_cleanup_without_touching_other_machine() {
    let root = TempRoot::new("manage-recover-cleanup");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "中断清理"))
        .unwrap();
    let other = backend
        .create_machine(spec(GuestFamily::Windows, "旁观机器"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let target_dir = data_root.machine_dir(target.id()).unwrap();
    let other_dir = data_root.machine_dir(other.id()).unwrap();
    fs::write(other_dir.join("other.bin"), b"other").unwrap();
    fs::create_dir_all(target_dir.join("nested")).unwrap();
    fs::write(target_dir.join("nested").join("partial.bin"), b"partial").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(target.id());
    write_manifest_journal(
        &data_root,
        target.id(),
        target.revision(),
        tombstone.clone(),
    );
    let tombstone_dir = move_to_tombstone_for_test(&data_root, target.id(), &tombstone);
    backend
        .store
        .delete_machine_row(target.id(), target.revision(), &CancelToken::new())
        .unwrap();
    // 模拟清理到一半进程退出：删除一个文件，保留标记与其余目录。
    fs::remove_file(tombstone_dir.join("nested").join("partial.bin")).unwrap();
    drop(backend);
    drop(manager);

    let manager = Manager::open(root.0.clone()).unwrap();
    let notices = manager.startup_notices();
    assert!(
        notices
            .iter()
            .any(|notice| notice.contains("继续完成上次未完成的永久删除")),
        "{notices:?}"
    );
    assert!(!target_dir.exists());
    assert!(!tombstone_dir.exists());
    assert!(
        !data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
    let list = manager.backend().list_machines().unwrap();
    assert_eq!(list.machines.len(), 1);
    assert_eq!(list.machines[0].id(), other.id());
    assert_eq!(fs::read(other_dir.join("other.bin")).unwrap(), b"other");
}

/// 并发两次删除同一目标：只有一个成功，另一个明确失败，其它机器不受影响。
#[test]
fn concurrent_permanent_delete_has_one_winner() {
    let root = TempRoot::new("manage-concurrent");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "并发目标"))
        .unwrap();
    let other = backend
        .create_machine(spec(GuestFamily::Windows, "并发旁观"))
        .unwrap();
    let other_dir = backend.store.data_root().machine_dir(other.id()).unwrap();
    fs::write(other_dir.join("other.bin"), b"other").unwrap();
    let plan = backend.prepare_machine_deletion(target.id()).unwrap();
    let request = taovm_application::MachineDeletionRequest {
        machine_id: target.id(),
        expected_revision: plan.expected_revision,
        plan_token: plan.plan_token,
        confirmation_name: plan.machine_name,
        confirmed: true,
    };
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let backend = backend.clone();
        let request = request.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            backend.permanently_delete_machine(request, &CancelToken::new())
        }));
    }
    let mut ok = 0;
    let mut err = 0;
    for handle in handles {
        match handle.join().unwrap() {
            Ok(_) => ok += 1,
            Err(_) => err += 1,
        }
    }
    assert_eq!(ok, 1);
    assert_eq!(err, 1);
    assert!(backend.service.get_machine(target.id()).is_err());
    assert_eq!(backend.list_machines().unwrap().machines.len(), 1);
    assert_eq!(fs::read(other_dir.join("other.bin")).unwrap(), b"other");
    assert!(
        !backend
            .store
            .data_root()
            .root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
}

/// 恢复续清前被插入树外硬链接（无需链接权限即可构造）：必须阻断并保留外部
/// 目标及只读属性，同时保留删除日志/隔离目录供修复后重试。
#[test]
fn recovery_cleanup_rejects_inserted_external_hardlink() {
    let root = TempRoot::new("manage-recover-hardlink");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "恢复硬链接阻断"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(target.id());
    write_manifest_journal(
        &data_root,
        target.id(),
        target.revision(),
        tombstone.clone(),
    );
    let tombstone_dir = move_to_tombstone_for_test(&data_root, target.id(), &tombstone);
    backend
        .store
        .delete_machine_row(target.id(), target.revision(), &CancelToken::new())
        .unwrap();
    let outside = root.0.join("outside-hardlink.bin");
    fs::write(&outside, b"outside bytes").unwrap();
    let mut permissions = fs::metadata(&outside).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&outside, permissions).unwrap();
    fs::hard_link(&outside, tombstone_dir.join("injected-link.bin")).unwrap();
    drop(backend);
    drop(manager);
    let error = Manager::open(root.0.clone())
        .err()
        .expect("cleanup must fail closed");
    let text = error.to_string();
    assert!(
        text.contains("硬链接") || text.contains("安全清理"),
        "unexpected error: {text}"
    );
    assert_eq!(fs::read(&outside).unwrap(), b"outside bytes");
    assert!(fs::metadata(&outside).unwrap().permissions().readonly());
    assert!(tombstone_dir.exists());
    assert!(
        data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
}

/// 恢复续清时隔离目录被塞入核验清单之外的普通文件：即使没有链接，也必须
/// 按清单阻断并保留原文件、新文件与删除日志，不能递归删除新内容。
#[test]
fn recovery_cleanup_rejects_new_ordinary_file() {
    let root = TempRoot::new("manage-recover-new-file");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "恢复新增文件阻断"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let target_dir = data_root.machine_dir(target.id()).unwrap();
    fs::write(target_dir.join("original.bin"), b"original").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(target.id());
    write_manifest_journal(
        &data_root,
        target.id(),
        target.revision(),
        tombstone.clone(),
    );
    let tombstone_dir = move_to_tombstone_for_test(&data_root, target.id(), &tombstone);
    backend
        .store
        .delete_machine_row(target.id(), target.revision(), &CancelToken::new())
        .unwrap();
    fs::write(tombstone_dir.join("new-file.bin"), b"new").unwrap();
    drop(backend);
    drop(manager);

    let error = Manager::open(root.0.clone())
        .err()
        .expect("cleanup must reject new ordinary file");
    let text = error.to_string();
    assert!(
        text.contains("核验清单") || text.contains("安全清理"),
        "unexpected error: {text}"
    );
    assert_eq!(
        fs::read(tombstone_dir.join("new-file.bin")).unwrap(),
        b"new"
    );
    assert_eq!(
        fs::read(tombstone_dir.join("original.bin")).unwrap(),
        b"original"
    );
    assert!(tombstone_dir.exists());
    assert!(
        data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
}

/// 恢复续清时把子目录换成同卷真实普通目录：即使子目录内都是普通文件，
/// 身份与清单不一致也必须阻断并保留新旧两个目录。
#[test]
fn recovery_cleanup_rejects_replaced_nested_directory() {
    let root = TempRoot::new("manage-recover-replaced-dir");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "恢复换入目录阻断"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let target_dir = data_root.machine_dir(target.id()).unwrap();
    fs::create_dir_all(target_dir.join("nested")).unwrap();
    fs::write(target_dir.join("nested").join("original.bin"), b"original").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(target.id());
    write_manifest_journal(
        &data_root,
        target.id(),
        target.revision(),
        tombstone.clone(),
    );
    let tombstone_dir = move_to_tombstone_for_test(&data_root, target.id(), &tombstone);
    backend
        .store
        .delete_machine_row(target.id(), target.revision(), &CancelToken::new())
        .unwrap();
    let nested = tombstone_dir.join("nested");
    let moved_original = root.0.join("moved-nested");
    fs::rename(&nested, &moved_original).unwrap();
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("swapped.bin"), b"swapped").unwrap();
    drop(backend);
    drop(manager);

    let error = Manager::open(root.0.clone())
        .err()
        .expect("cleanup must reject replaced directory");
    let text = error.to_string();
    assert!(
        text.contains("核验清单") || text.contains("安全清理"),
        "unexpected error: {text}"
    );
    assert_eq!(fs::read(nested.join("swapped.bin")).unwrap(), b"swapped");
    assert_eq!(
        fs::read(moved_original.join("original.bin")).unwrap(),
        b"original"
    );
    assert!(tombstone_dir.exists());
    assert!(
        data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
}

/// 恢复续清时整个隔离根被换成带复制标记的另一真实目录：根身份与持久化
/// 清单不一致必须阻断，不能因为标记 UUID 匹配就递归删除换入目录。
#[test]
fn recovery_cleanup_rejects_replaced_root() {
    let root = TempRoot::new("manage-recover-replaced-root");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "恢复换根阻断"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let target_dir = data_root.machine_dir(target.id()).unwrap();
    fs::write(target_dir.join("original.bin"), b"original").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(target.id());
    write_manifest_journal(
        &data_root,
        target.id(),
        target.revision(),
        tombstone.clone(),
    );
    let tombstone_dir = move_to_tombstone_for_test(&data_root, target.id(), &tombstone);
    backend
        .store
        .delete_machine_row(target.id(), target.revision(), &CancelToken::new())
        .unwrap();
    let moved_original = root.0.join("moved-tombstone-original");
    fs::rename(&tombstone_dir, &moved_original).unwrap();
    fs::create_dir_all(&tombstone_dir).unwrap();
    fs::copy(
        moved_original.join(taovm_infrastructure::paths::MACHINE_MARKER),
        tombstone_dir.join(taovm_infrastructure::paths::MACHINE_MARKER),
    )
    .unwrap();
    fs::write(tombstone_dir.join("replacement.bin"), b"replacement").unwrap();
    drop(backend);
    drop(manager);

    let error = Manager::open(root.0.clone())
        .err()
        .expect("cleanup must reject replaced root");
    let text = error.to_string();
    assert!(
        text.contains("核验清单") || text.contains("安全清理") || text.contains("身份"),
        "unexpected error: {text}"
    );
    assert_eq!(
        fs::read(tombstone_dir.join("replacement.bin")).unwrap(),
        b"replacement"
    );
    assert_eq!(
        fs::read(moved_original.join("original.bin")).unwrap(),
        b"original"
    );
    assert!(
        data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
}

/// 回滚分支同样严格：数据库行尚在时把隔离目录换入带标记的另一真实目录，
/// 必须拒绝改名回机器位置，保留机器行与两个目录现场。
#[test]
fn reopen_rollback_rejects_replaced_tombstone() {
    let root = TempRoot::new("manage-recover-rollback-replaced");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "回滚换根阻断"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let machine_dir = data_root.machine_dir(machine.id()).unwrap();
    fs::write(machine_dir.join("original.bin"), b"original").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(machine.id());
    write_manifest_journal(
        &data_root,
        machine.id(),
        machine.revision(),
        tombstone.clone(),
    );
    let tombstone_dir = move_to_tombstone_for_test(&data_root, machine.id(), &tombstone);
    let moved_original = root.0.join("moved-rollback-original");
    fs::rename(&tombstone_dir, &moved_original).unwrap();
    fs::create_dir_all(&tombstone_dir).unwrap();
    fs::copy(
        moved_original.join(taovm_infrastructure::paths::MACHINE_MARKER),
        tombstone_dir.join(taovm_infrastructure::paths::MACHINE_MARKER),
    )
    .unwrap();
    fs::write(tombstone_dir.join("replacement.bin"), b"replacement").unwrap();
    drop(backend);
    drop(manager);

    let error = Manager::open(root.0.clone())
        .err()
        .expect("rollback must reject replaced tombstone");
    let text = error.to_string();
    assert!(
        text.contains("核验清单") || text.contains("回滚") || text.contains("身份"),
        "unexpected error: {text}"
    );
    assert!(!machine_dir.exists());
    assert_eq!(
        fs::read(tombstone_dir.join("replacement.bin")).unwrap(),
        b"replacement"
    );
    assert_eq!(
        fs::read(moved_original.join("original.bin")).unwrap(),
        b"original"
    );
    assert!(
        data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", machine.id().canonical()))
            .exists()
    );
}

/// Unix 平台永久删除预检必须显式拒绝，不把路径式递归删除包装为可用能力。
#[cfg(not(windows))]
#[test]
fn permanent_delete_preflight_is_refused_on_unix() {
    let root = TempRoot::new("manage-unix-prefight");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "Unix拒绝永久删除"))
        .unwrap();
    let directory = backend.store.data_root().machine_dir(machine.id()).unwrap();
    fs::write(directory.join("keep.bin"), b"keep").unwrap();
    let plan = backend.prepare_machine_deletion(machine.id()).unwrap();
    assert!(!plan.can_delete);
    assert!(
        plan.blockers
            .iter()
            .any(|blocker| blocker.message.contains("永久删除被拒绝"))
    );
    assert_eq!(fs::read(directory.join("keep.bin")).unwrap(), b"keep");
}

/// 回滚改名必须在同一钉住句柄上先核验完整清单：隔离目录被塞入新普通文件后
/// 重开必须拒绝回滚，保留机器记录、原隔离内容、新文件与可诊断日志。
#[test]
fn reopen_rollback_rejects_inserted_file_and_keeps_diagnostics() {
    let root = TempRoot::new("manage-rollback-extra");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Windows, "回滚新增文件保留诊断"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let machine_dir = data_root.machine_dir(machine.id()).unwrap();
    fs::write(machine_dir.join("original.bin"), b"original").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(machine.id());
    write_manifest_journal(
        &data_root,
        machine.id(),
        machine.revision(),
        tombstone.clone(),
    );
    let tombstone_dir = move_to_tombstone_for_test(&data_root, machine.id(), &tombstone);
    fs::write(tombstone_dir.join("new-file.bin"), b"new").unwrap();
    drop(backend);
    drop(manager);

    let error = Manager::open(root.0.clone())
        .err()
        .expect("rollback must reject changed tombstone");
    let text = error.to_string();
    assert!(
        text.contains("回滚") && text.contains("核验"),
        "unexpected error: {text}"
    );
    assert!(
        error.hint().unwrap_or("").contains("保留"),
        "missing diagnostic hint: {text}"
    );
    assert!(!machine_dir.exists());
    assert_eq!(
        fs::read(tombstone_dir.join("original.bin")).unwrap(),
        b"original"
    );
    assert_eq!(
        fs::read(tombstone_dir.join("new-file.bin")).unwrap(),
        b"new"
    );
    let journals = taovm_infrastructure::machine_removal::read_deletion_journals(&data_root)
        .expect("diagnostic journal must remain readable");
    assert_eq!(journals.len(), 1);
    assert!(
        journals[0]
            .cleanup_manifest
            .as_deref()
            .is_some_and(|manifest| !manifest.is_empty()),
        "journal manifest diagnostics must be preserved"
    );
}

/// Windows 遗留现场（行已删、原目录仍在）：必须通过句柄级清单核验后再移入
/// 隔离区并清理，不能先按路径移动再验证。
#[cfg(windows)]
#[test]
fn reopen_legacy_original_dir_is_verified_moved_and_cleaned() {
    let root = TempRoot::new("manage-legacy-cleanup");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "遗留目录核验清理"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let target_dir = data_root.machine_dir(target.id()).unwrap();
    fs::write(target_dir.join("legacy.bin"), b"legacy").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(target.id());
    write_manifest_journal(
        &data_root,
        target.id(),
        target.revision(),
        tombstone.clone(),
    );
    // 仅删除数据库行，保留原机器目录，构造 (None, true, false) 遗留现场。
    backend
        .store
        .delete_machine_row(target.id(), target.revision(), &CancelToken::new())
        .unwrap();
    drop(backend);
    drop(manager);

    let manager = Manager::open(root.0.clone()).expect("verified legacy cleanup should succeed");
    let notices = manager.startup_notices();
    assert!(
        notices.iter().any(|notice| notice.contains("遗留")),
        "{notices:?}"
    );
    assert!(!target_dir.exists());
    let tombstone_path =
        taovm_infrastructure::machine_removal::tombstone_path(&data_root, target.id(), &tombstone)
            .unwrap();
    assert!(!tombstone_path.exists());
    assert!(
        !data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
}

/// Unix 遗留现场必须在移动/改写之前显式拒绝，保留原目录、隔离区与诊断日志。
#[cfg(not(windows))]
#[test]
fn reopen_legacy_original_dir_refuses_before_move_on_unix() {
    let root = TempRoot::new("manage-legacy-unix");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Windows, "Unix遗留目录拒绝移动"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let target_dir = data_root.machine_dir(target.id()).unwrap();
    fs::write(target_dir.join("legacy.bin"), b"legacy").unwrap();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(target.id());
    write_manifest_journal(
        &data_root,
        target.id(),
        target.revision(),
        tombstone.clone(),
    );
    backend
        .store
        .delete_machine_row(target.id(), target.revision(), &CancelToken::new())
        .unwrap();
    drop(backend);
    drop(manager);

    let error = Manager::open(root.0.clone())
        .err()
        .expect("Unix legacy cleanup must refuse before moving");
    let text = error.to_string();
    assert!(
        text.contains("拒绝移动") || text.contains("无法"),
        "unexpected error: {text}"
    );
    assert!(
        error.hint().unwrap_or("").contains("未改动")
            || error.hint().unwrap_or("").contains("保留")
    );
    assert_eq!(fs::read(target_dir.join("legacy.bin")).unwrap(), b"legacy");
    let tombstone_path =
        taovm_infrastructure::machine_removal::tombstone_path(&data_root, target.id(), &tombstone)
            .unwrap();
    assert!(!tombstone_path.exists());
    assert!(
        data_root
            .root()
            .join("deletions")
            .join(format!("{}.json", target.id().canonical()))
            .exists()
    );
}

/// 写入一份格式合法的 Tools 只读介质选择记录；只供状态/隔离/清除测试使用。
fn write_tools_media_record_for_test(
    machine_dir: &std::path::Path,
    iso_path: &std::path::Path,
    sha256: &str,
) {
    fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    let record = serde_json::json!({
        "schema": 1,
        "path": iso_path.to_string_lossy(),
        "size_bytes": 1,
        "iso_sha256": sha256,
        "manifest_schema": 2,
        "manifest_sha256": "b".repeat(64),
        "version": "0.1.0",
        "signature_status": "unsigned",
        "signature_reason": "no-signing-certificate"
    });
    fs::write(
        machine_dir.join("ubuntu").join("tools-media.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
}

/// Tools 只读介质按机器目录隔离；状态展示摘要与未签名状态，清除只删本机记录。
#[test]
fn ubuntu_tools_media_is_per_machine_and_clear_only_removes_record() {
    let root = TempRoot::new("ubuntu-tools-media-isolation");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let a = backend
        .create_machine(spec(GuestFamily::Linux, "Tools 介质 A"))
        .unwrap();
    let b = backend
        .create_machine(spec(GuestFamily::Linux, "Tools 介质 B"))
        .unwrap();
    let dir_a = data_root
        .join("machines")
        .join(a.id().as_uuid().hyphenated().to_string());
    let dir_b = data_root
        .join("machines")
        .join(b.id().as_uuid().hyphenated().to_string());
    let iso = root.0.join("dummy-tools.iso");
    fs::write(&iso, b"x").unwrap();
    let digest = "a".repeat(64);
    write_tools_media_record_for_test(&dir_a, &iso, &digest);

    let status_a = backend.ubuntu_install_status(a.id()).unwrap();
    let view = status_a.tools_media.expect("A selected media");
    assert_eq!(view.file_name, "dummy-tools.iso");
    assert_eq!(view.version, "0.1.0");
    assert_eq!(view.iso_sha256, digest);
    assert_eq!(view.signature_status, "unsigned");
    assert_eq!(view.signature_reason, "no-signing-certificate");
    assert!(view.unsigned);
    assert!(view.note.contains("不证明发布者身份"), "{}", view.note);
    assert!(status_a.tools_media_blocker.is_none());
    assert!(status_a.can_select_tools_media);
    assert!(status_a.can_clear_tools_media);

    let status_b = backend.ubuntu_install_status(b.id()).unwrap();
    assert!(status_b.tools_media.is_none());
    assert!(!status_b.can_clear_tools_media);
    assert!(status_b.can_select_tools_media);

    // 非法 ISO 被拒且保留 A 的旧选择；相对路径被直接拒绝。
    let invalid = root.0.join("bad.iso");
    fs::write(&invalid, b"bad").unwrap();
    let error = backend
        .select_ubuntu_tools_media(a.id(), invalid.to_string_lossy().into_owned())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
    let relative = backend
        .select_ubuntu_tools_media(a.id(), "relative.iso".to_owned())
        .unwrap_err();
    assert_eq!(relative.code(), ServiceErrorCode::InvalidRequest);
    assert_eq!(
        backend
            .ubuntu_install_status(a.id())
            .unwrap()
            .tools_media
            .unwrap()
            .iso_sha256,
        digest
    );

    let cleared = backend.clear_ubuntu_tools_media(a.id()).unwrap();
    assert!(cleared.tools_media.is_none());
    assert!(!cleared.can_clear_tools_media);
    assert!(iso.is_file(), "清除选择不能删除用户 ISO");
    assert!(!dir_b.join("ubuntu").join("tools-media.json").exists());

    // 损坏记录不伪装成没有选择，也不影响 B；移除后恢复干净状态。
    fs::create_dir_all(dir_b.join("ubuntu")).unwrap();
    fs::write(dir_b.join("ubuntu").join("tools-media.json"), b"not-json").unwrap();
    let corrupt = backend.ubuntu_install_status(b.id()).unwrap();
    assert!(corrupt.tools_media.is_none());
    assert!(
        corrupt
            .tools_media_blocker
            .as_deref()
            .is_some_and(|text| text.contains("选择记录不可用")),
        "blocker: {:?}",
        corrupt.tools_media_blocker
    );
    assert!(corrupt.can_clear_tools_media);
    let recovered = backend.clear_ubuntu_tools_media(b.id()).unwrap();
    assert!(recovered.tools_media_blocker.is_none());
}

/// 启动中禁止选择/移除 Tools 介质，也不把正在启动误当成空闲；不碰已有记录。
#[test]
fn ubuntu_tools_media_changes_are_refused_while_starting() {
    let root = TempRoot::new("ubuntu-tools-media-starting");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let handle = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Tools 启动保护"))
        .unwrap();
    let dir = data_root
        .join("machines")
        .join(machine.id().as_uuid().hyphenated().to_string());
    let iso = root.0.join("dummy-tools.iso");
    fs::write(&iso, b"x").unwrap();
    write_tools_media_record_for_test(&dir, &iso, &"c".repeat(64));
    let guard = handle.begin_ubuntu_starting(machine.id());

    let select_error = backend
        .select_ubuntu_tools_media(machine.id(), iso.to_string_lossy().into_owned())
        .unwrap_err();
    assert_eq!(select_error.code(), ServiceErrorCode::InvalidState);
    let clear_error = backend.clear_ubuntu_tools_media(machine.id()).unwrap_err();
    assert_eq!(clear_error.code(), ServiceErrorCode::InvalidState);
    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(!status.can_select_tools_media);
    assert!(!status.can_clear_tools_media);
    assert!(status.tools_media.is_some());
    assert!(dir.join("ubuntu").join("tools-media.json").is_file());
    drop(guard);
    assert!(
        backend
            .ubuntu_install_status(machine.id())
            .unwrap()
            .can_clear_tools_media
    );
}

/// 构造文件链接夹具；环境不允许创建链接时返回 Err，测试不得伪装通过。
fn create_file_link_for_test(
    target: &std::path::Path,
    link: &std::path::Path,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link)
    }
}

/// 构造目录链接夹具；Windows 在符号链接不可用时回退到标准用户即可创建的
/// junction，确保重解析点拒绝分支不会因权限而静默跳过，两种创建失败都返回 Err。
fn create_dir_link_for_test(
    target: &std::path::Path,
    link: &std::path::Path,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;

        match std::os::windows::fs::symlink_dir(target, link) {
            Ok(()) => Ok(()),
            Err(symlink_error) => {
                // raw_arg 避免 Rust 对含空格的完整命令行再次转义，破坏 mklink 参数位置。
                let command = format!("mklink /J \"{}\" \"{}\"", link.display(), target.display());
                let output = std::process::Command::new("cmd")
                    .arg("/C")
                    .raw_arg(command)
                    .output()?;
                if output.status.success() {
                    Ok(())
                } else {
                    Err(std::io::Error::other(format!(
                        "symlink_dir failed: {symlink_error}; mklink /J failed: {}{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    )))
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link)
    }
}

/// 只移除测试创建的目录链接入口，不跟随目标。
fn remove_dir_link_for_test(link: &std::path::Path) {
    #[cfg(windows)]
    {
        let _ = std::fs::remove_dir(link);
    }
    #[cfg(not(windows))]
    {
        let _ = std::fs::remove_file(link);
    }
}

/// 构造一份合法字段的选择记录，用于提交前复核与权限检查测试。
fn dummy_tools_media_selection(
    iso: &std::path::Path,
) -> taovm_install::ubuntu::UbuntuToolsMediaSelection {
    taovm_install::ubuntu::UbuntuToolsMediaSelection {
        schema: taovm_install::ubuntu::UBUNTU_TOOLS_MEDIA_SCHEMA,
        path: iso.to_string_lossy().into_owned(),
        size_bytes: 1,
        iso_sha256: "a".repeat(64),
        manifest_schema: 2,
        manifest_sha256: "b".repeat(64),
        version: "0.1.0".to_owned(),
        signature_status: "unsigned".to_owned(),
        signature_reason: "no-signing-certificate".to_owned(),
    }
}

/// 机器目录被外来目录、错误 marker 或目录链接替换时，Tools 介质读/写/删都必须
/// 在入口拒绝，不能顺着路径访问或修改数据根之外的内容。
#[test]
fn ubuntu_tools_media_rejects_foreign_marker_and_link_machine_dirs() {
    let root = TempRoot::new("ubuntu-tools-media-dir-identity");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Tools 目录校验"))
        .unwrap();
    let machine_dir = data_root
        .join("machines")
        .join(machine.id().as_uuid().hyphenated().to_string());
    let iso = root.0.join("dummy-tools.iso");
    fs::write(&iso, b"x").unwrap();

    // 1) 外来真实目录（无 TaoVM marker）——即使里面有记录也不能读取、写入或删除。
    let backup = root.0.join("machine-backup");
    fs::rename(&machine_dir, &backup).unwrap();
    fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    let foreign_record = machine_dir.join("ubuntu").join("tools-media.json");
    fs::write(&foreign_record, b"foreign-keep").unwrap();
    let status_error = backend.ubuntu_install_status(machine.id()).unwrap_err();
    assert_eq!(
        status_error.code(),
        ServiceErrorCode::Storage,
        "{status_error:?}"
    );
    assert!(
        status_error.message().contains("标记") || status_error.message().contains("目录"),
        "{status_error:?}"
    );
    let select_error = backend
        .select_ubuntu_tools_media(machine.id(), iso.to_string_lossy().into_owned())
        .unwrap_err();
    assert_eq!(
        select_error.code(),
        ServiceErrorCode::Storage,
        "{select_error:?}"
    );
    let clear_error = backend.clear_ubuntu_tools_media(machine.id()).unwrap_err();
    assert_eq!(
        clear_error.code(),
        ServiceErrorCode::Storage,
        "{clear_error:?}"
    );
    assert_eq!(fs::read(&foreign_record).unwrap(), b"foreign-keep");
    assert!(
        !machine_dir
            .join("ubuntu")
            .join("tools-media.json.tmp")
            .exists()
    );
    fs::remove_dir_all(&machine_dir).unwrap();
    fs::rename(&backup, &machine_dir).unwrap();

    // 2) 合法真实目录但 marker 属于另一台机器：同样不能接管。
    fs::rename(&machine_dir, &backup).unwrap();
    fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    let marker = serde_json::json!({
        "format_version": 1,
        "machine_id": taovm_domain::MachineId::new_v4().canonical(),
    });
    fs::write(
        machine_dir.join(taovm_infrastructure::paths::MACHINE_MARKER),
        serde_json::to_vec(&marker).unwrap(),
    )
    .unwrap();
    fs::write(&foreign_record, b"other-marker-keep").unwrap();
    assert_eq!(
        backend
            .ubuntu_install_status(machine.id())
            .unwrap_err()
            .code(),
        ServiceErrorCode::Storage
    );
    assert_eq!(
        backend
            .select_ubuntu_tools_media(machine.id(), iso.to_string_lossy().into_owned())
            .unwrap_err()
            .code(),
        ServiceErrorCode::Storage
    );
    assert_eq!(
        backend
            .clear_ubuntu_tools_media(machine.id())
            .unwrap_err()
            .code(),
        ServiceErrorCode::Storage
    );
    assert_eq!(fs::read(&foreign_record).unwrap(), b"other-marker-keep");
    fs::remove_dir_all(&machine_dir).unwrap();
    fs::rename(&backup, &machine_dir).unwrap();

    // 3) 机器目录本身替换为目录链接：若环境允许创建链接，拒绝且外部目标保持不变。
    let outside = root.0.join("outside-tools-media");
    fs::create_dir_all(outside.join("ubuntu")).unwrap();
    let outside_record = outside.join("ubuntu").join("tools-media.json");
    fs::write(&outside_record, b"linked-keep").unwrap();
    fs::rename(&machine_dir, &backup).unwrap();
    if create_dir_link_for_test(&outside, &machine_dir).is_ok() {
        assert_eq!(
            backend
                .ubuntu_install_status(machine.id())
                .unwrap_err()
                .code(),
            ServiceErrorCode::Storage
        );
        assert_eq!(
            backend
                .select_ubuntu_tools_media(machine.id(), iso.to_string_lossy().into_owned())
                .unwrap_err()
                .code(),
            ServiceErrorCode::Storage
        );
        assert_eq!(
            backend
                .clear_ubuntu_tools_media(machine.id())
                .unwrap_err()
                .code(),
            ServiceErrorCode::Storage
        );
        assert_eq!(fs::read(&outside_record).unwrap(), b"linked-keep");
        remove_dir_link_for_test(&machine_dir);
    } else {
        eprintln!("symlink fixture unavailable; machine-dir link assertion skipped");
    }
    fs::rename(&backup, &machine_dir).unwrap();
}

/// 损坏记录位的移除入口必须与实际能力一致：目录不显示/不允许移除，链接只删
/// 链接本身（不跟随目标），普通损坏文件可移除。
#[test]
fn ubuntu_tools_media_damaged_record_entry_is_consistent_and_removable() {
    let root = TempRoot::new("ubuntu-tools-media-entry");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Tools 记录入口"))
        .unwrap();
    let machine_dir = data_root
        .join("machines")
        .join(machine.id().as_uuid().hyphenated().to_string());
    let iso = root.0.join("dummy-tools.iso");
    fs::write(&iso, b"x").unwrap();
    write_tools_media_record_for_test(&machine_dir, &iso, &"c".repeat(64));
    let record = machine_dir.join("ubuntu").join("tools-media.json");

    // 记录位是普通目录：不能覆盖也不能递归删除，不显示必失败的按钮。
    fs::remove_file(&record).unwrap();
    fs::create_dir(&record).unwrap();
    fs::write(record.join("keep.txt"), b"keep").unwrap();
    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(status.tools_media.is_none());
    assert!(status.tools_media_blocker.is_some());
    assert!(!status.can_select_tools_media);
    assert!(!status.can_clear_tools_media);
    let error = backend.clear_ubuntu_tools_media(machine.id()).unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidState, "{error:?}");
    assert!(record.join("keep.txt").is_file());
    fs::remove_dir_all(&record).unwrap();

    // 记录位是文件链接：显示可移除，移除只删除链接本身，外部目标保持不变。
    let target = root.0.join("outside-record-target");
    fs::write(&target, b"target-keep").unwrap();
    if create_file_link_for_test(&target, &record).is_ok() {
        let status = backend.ubuntu_install_status(machine.id()).unwrap();
        assert!(status.tools_media.is_none());
        assert!(status.tools_media_blocker.is_some());
        assert!(!status.can_select_tools_media);
        assert!(status.can_clear_tools_media);
        let cleared = backend.clear_ubuntu_tools_media(machine.id()).unwrap();
        assert!(cleared.tools_media_blocker.is_none());
        assert!(cleared.can_select_tools_media);
        assert!(!cleared.can_clear_tools_media);
        assert_eq!(fs::read(&target).unwrap(), b"target-keep");
        assert!(fs::symlink_metadata(&record).is_err());
    } else {
        eprintln!("symlink fixture unavailable; record link assertion skipped");
    }

    // 普通损坏文件仍可安全移除，移除后恢复干净状态。
    fs::write(&record, b"not-json").unwrap();
    let corrupt = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(corrupt.tools_media.is_none());
    assert!(corrupt.tools_media_blocker.is_some());
    assert!(corrupt.can_select_tools_media);
    assert!(corrupt.can_clear_tools_media);
    let cleared = backend.clear_ubuntu_tools_media(machine.id()).unwrap();
    assert!(cleared.tools_media_blocker.is_none());
}

/// 选择提交前必须重新核对同机权限/取消与目录 marker：准备后启动标记置位、
/// 取消令牌置位或目录被替换都必须拒绝写入，不能沿用检查时的旧结论。
#[test]
fn ubuntu_tools_media_commit_rechecks_permissions_and_directory() {
    let root = TempRoot::new("ubuntu-tools-media-commit");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend();
    let handle = manager.backend_handle();
    let machine = backend
        .create_machine(spec(GuestFamily::Linux, "Tools 提交复核"))
        .unwrap();
    let machine_dir = data_root
        .join("machines")
        .join(machine.id().as_uuid().hyphenated().to_string());
    let iso = root.0.join("dummy-tools.iso");
    fs::write(&iso, b"x").unwrap();
    let selection = dummy_tools_media_selection(&iso);
    let cancel = CancelToken::new();
    let record = machine_dir.join("ubuntu").join("tools-media.json");

    // 准备后出现启动标记：提交拒绝，不能写入记录。
    let guard = handle.begin_ubuntu_starting(machine.id());
    let error = handle
        .commit_ubuntu_tools_media_selection(machine.id(), &machine_dir, &selection, &cancel)
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidState, "{error:?}");
    assert!(!record.exists());
    drop(guard);

    // 准备后取消：同样拒绝提交。
    let cancelled = CancelToken::new();
    cancelled.cancel();
    let error = handle
        .commit_ubuntu_tools_media_selection(machine.id(), &machine_dir, &selection, &cancelled)
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::Cancelled, "{error:?}");
    assert!(!record.exists());

    // 准备后机器目录被外来目录替换：marker 复核拒绝，不在外来目录写记录。
    let backup = root.0.join("machine-backup");
    fs::rename(&machine_dir, &backup).unwrap();
    fs::create_dir_all(&machine_dir).unwrap();
    let error = handle
        .commit_ubuntu_tools_media_selection(machine.id(), &machine_dir, &selection, &cancel)
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::Storage, "{error:?}");
    assert!(!machine_dir.join("ubuntu").exists());
    fs::remove_dir_all(&machine_dir).unwrap();
    fs::rename(&backup, &machine_dir).unwrap();

    // 目录与权限都未变时提交成功，状态可读取该记录。
    handle
        .commit_ubuntu_tools_media_selection(machine.id(), &machine_dir, &selection, &cancel)
        .unwrap();
    assert!(record.is_file());
    let status = backend.ubuntu_install_status(machine.id()).unwrap();
    assert!(status.tools_media.is_some());
    assert!(status.tools_media_blocker.is_none());
}

/// Tools 介质锁按机器隔离：一台机器的慢哈希期间，另一台机器的锁仍可立即获取。
#[test]
fn ubuntu_tools_media_locks_are_per_machine() {
    let root = TempRoot::new("ubuntu-tools-media-lock-isolation");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend();
    let handle = manager.backend_handle();
    let a = backend
        .create_machine(spec(GuestFamily::Linux, "Tools 锁 A"))
        .unwrap();
    let b = backend
        .create_machine(spec(GuestFamily::Linux, "Tools 锁 B"))
        .unwrap();
    let lock_a = handle.ubuntu_tools_media_lock_for(a.id());
    let lock_b = handle.ubuntu_tools_media_lock_for(b.id());
    assert!(!std::sync::Arc::ptr_eq(&lock_a, &lock_b));
    assert!(std::sync::Arc::ptr_eq(
        &lock_a,
        &handle.ubuntu_tools_media_lock_for(a.id())
    ));
    let guard = lock_a.lock().unwrap();
    assert!(lock_b.try_lock().is_ok(), "机器 A 的介质锁不得阻塞机器 B");
    drop(guard);
}

/// 交叉中断保护：整机删除续清理隔离目录前必须发现未结算的快照恢复/删除事务，
/// 保留现场并拒绝清理，而不是把含快照事务日志的目录当作普通待删树删掉。
#[test]
fn machine_deletion_reconcile_refuses_tombstone_with_unsettled_snapshot_transaction() {
    let root = TempRoot::new("manage-cross-snapshot-journal");
    let manager = Manager::open(root.0.clone()).unwrap();
    let backend = manager.backend_handle();
    let target = backend
        .create_machine(spec(GuestFamily::Macos, "交叉中断保留"))
        .unwrap();
    let data_root = backend.store.data_root().clone();
    let tombstone = taovm_infrastructure::machine_removal::generate_tombstone_name(target.id());
    write_manifest_journal(
        &data_root,
        target.id(),
        target.revision(),
        tombstone.clone(),
    );
    let tombstone_dir = move_to_tombstone_for_test(&data_root, target.id(), &tombstone);
    backend
        .store
        .delete_machine_row(target.id(), target.revision(), &CancelToken::new())
        .unwrap();
    let snapshot_journal_dir = tombstone_dir.join("recovery").join("snapshot-restore");
    fs::create_dir_all(&snapshot_journal_dir).unwrap();
    let snapshot_journal = snapshot_journal_dir.join("journal.json");
    fs::write(&snapshot_journal, b"{\"schema\":1}").unwrap();
    drop(backend);
    drop(manager);

    let error = match Manager::open(root.0.clone()) {
        Ok(_) => panic!("must refuse cleanup"),
        Err(error) => error,
    };
    assert!(
        error.message().contains("快照恢复事务日志未通过校验"),
        "{}",
        error.message()
    );
    assert!(tombstone_dir.is_dir(), "tombstone must be preserved");
    assert_eq!(
        fs::read(&snapshot_journal).unwrap(),
        b"{\"schema\":1}",
        "snapshot journal must not be deleted"
    );
}

/// 构造一份确认绑定完整、仅用于测试 Ubuntu 门禁的恢复请求。
///
/// 为什么不从快照条目构造：这些用例验证管理入口在进入适配器前就因 Ubuntu
/// 启动/运行/未确认被拒绝，请求字段只需要通过应用层形状；不会创建真实快照。
fn ubuntu_snapshot_restore_probe(
    machine_id: MachineId,
    revision: u64,
) -> taovm_application::SnapshotRestoreRequest {
    taovm_application::SnapshotRestoreRequest {
        machine_id,
        snapshot_id: taovm_domain::SnapshotId::new_v4(),
        expected_machine_revision: revision,
        expected_disk_name: "system.raw".to_owned(),
        expected_disk_bytes: 1024,
        expected_disk_sha256: "a".repeat(64),
        expected_snapshot_state: taovm_application::SnapshotState::Complete,
        expected_snapshot_attempt: 1,
        confirmed: true,
    }
}

/// 构造一份确认绑定完整、仅用于测试 Ubuntu 门禁的删除请求。
fn ubuntu_snapshot_delete_probe(
    machine_id: MachineId,
    revision: u64,
) -> taovm_application::SnapshotDeleteRequest {
    taovm_application::SnapshotDeleteRequest {
        machine_id,
        snapshot_id: taovm_domain::SnapshotId::new_v4(),
        expected_machine_revision: revision,
        expected_state: taovm_application::SnapshotState::Complete,
        expected_attempt: 1,
        expected_disk_bytes: 1024,
        expected_checksum_sha256: Some("a".repeat(64)),
        confirmed: true,
    }
}

/// Ubuntu 启动标记、领域运行中与未结算运行许可都必须阻断快照、恢复、删除及整机管理。
///
/// 为什么覆盖多种状态来源：启动预留可能只有内存标记；运行中可能已进入领域
/// Running；重开后可能只剩持久许可 Running/Launching。任一入口若绕过统一的
/// Ubuntu 静止闸门，都可能在系统盘仍被写入时复制、回退或删除。
#[test]
fn ubuntu_starting_and_running_block_snapshot_restore_delete_and_management() {
    let root = TempRoot::new("ubuntu-snapshot-restore-gate");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 快照恢复闸门").unwrap(), guest)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let id = machine.id();
    let revision = backend.service.get_machine(id).unwrap().revision();

    // 1) 只有进程内启动标记（领域仍为 Stopped）：也必须阻断。
    let guard = backend.begin_ubuntu_starting(id);
    let readiness = backend.snapshot_readiness(id).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness
            .blockers
            .iter()
            .any(|blocker| blocker.message.contains("Ubuntu 正在启动")),
        "{:?}",
        readiness.blockers
    );
    let error = backend
        .snapshot_create(
            taovm_application::SnapshotCreateRequest::new(id),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu 正在启动"), "{error}");
    let error = backend
        .snapshot_restore(
            ubuntu_snapshot_restore_probe(id, revision),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu 正在启动"), "{error}");
    let error = backend
        .snapshot_delete(
            ubuntu_snapshot_delete_probe(id, revision),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu 正在启动"), "{error}");
    let plan = backend.prepare_machine_deletion(id).unwrap();
    assert!(!plan.can_delete);
    assert!(
        plan.blockers.iter().any(|blocker| {
            blocker.code == taovm_application::MachineManagementBlockerCode::ActiveWrite
                && blocker.message.contains("Ubuntu 正在启动")
        }),
        "{:?}",
        plan.blockers
    );
    let error = backend.remove_machine_from_list(id, revision).unwrap_err();
    assert_eq!(
        error.code(),
        ServiceErrorCode::MachineRemovalBlocked,
        "{error}"
    );
    drop(guard);

    // 2) 领域进入运行中：即使没有进程内启动标记，也必须阻断。
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(id).unwrap();
    let started = backend
        .service
        .begin_ubuntu_session_with_snapshot(id, fresh.revision(), holder)
        .unwrap();
    let running = backend
        .service
        .confirm_ubuntu_session_running(
            id,
            started.generation,
            &started.pending_snapshot,
            Some("运行中".to_owned()),
        )
        .unwrap()
        .unwrap();
    assert_eq!(running.state(), LifecycleState::Running);
    let readiness = backend.snapshot_readiness(id).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness.blockers.iter().any(|blocker| {
            blocker.code == taovm_application::SnapshotBlockerCode::MachineActive
                && blocker.message.contains("Ubuntu 当前状态为「运行中」")
        }),
        "{:?}",
        readiness.blockers
    );
    let error = backend
        .snapshot_create(
            taovm_application::SnapshotCreateRequest::new(id),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu"), "{error}");
    let error = backend
        .snapshot_restore(
            ubuntu_snapshot_restore_probe(id, running.revision()),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu"), "{error}");
    let plan = backend.prepare_machine_deletion(id).unwrap();
    assert!(!plan.can_delete);
    let error = backend
        .remove_machine_from_list(id, running.revision())
        .unwrap_err();
    assert_eq!(
        error.code(),
        ServiceErrorCode::MachineRemovalBlocked,
        "{error}"
    );

    // 3) 停机领域但磁盘上仍有未结算的持久 Ubuntu 许可：同样阻断。
    let second = backend
        .create_machine(spec(GuestFamily::Linux, "Ubuntu 持久许可闸门"))
        .unwrap();
    let second_dir = backend.store.data_root().machine_dir(second.id()).unwrap();
    let mut record = ubuntu_run_record(second.id());
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Running;
    taovm_install::ubuntu::write_session_record(&second_dir, &record).unwrap();
    let readiness = backend.snapshot_readiness(second.id()).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness.blockers.iter().any(|blocker| {
            matches!(
                blocker.code,
                taovm_application::SnapshotBlockerCode::MachineActive
                    | taovm_application::SnapshotBlockerCode::MachineUnconfirmed
            ) && blocker.message.contains("Ubuntu")
        }),
        "{:?}",
        readiness.blockers
    );
    let error = backend
        .snapshot_restore(
            ubuntu_snapshot_restore_probe(second.id(), second.revision()),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu"), "{error}");
    let error = backend
        .snapshot_delete(
            ubuntu_snapshot_delete_probe(second.id(), second.revision()),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu"), "{error}");
}

/// 重开后未确认（领域 Unknown）的 Ubuntu 机器必须给出未确认阻断并拒绝恢复/快照。
///
/// 为什么用真实重开：进程内会话表清空后仍可能留下未知领域状态与持久许可，
/// 这正是“未确认”最危险的窗口；测试只合成临时根与伪造进程身份，不启动 VM。
#[test]
fn ubuntu_unconfirmed_machine_blocks_snapshot_restore_and_management() {
    let root = TempRoot::new("ubuntu-unconfirmed-snapshot-gate");
    let data_root = root.0.join("data");
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    let machine = backend
        .create_machine(
            MachineSpec::new(MachineName::parse("Ubuntu 未确认快照闸门").unwrap(), guest)
                .with_memory_mib(4_096)
                .with_guest_tools(true)
                .with_ubuntu_tools_network(true),
        )
        .unwrap();
    bind_test_runtime(&backend, &machine);
    let id = machine.id();
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
    let fresh = backend.service.get_machine(id).unwrap();
    let (generation, _) = backend
        .service
        .begin_ubuntu_session(id, fresh.revision(), holder)
        .unwrap();
    backend
        .service
        .record_ubuntu_session(
            id,
            generation,
            taovm_domain::EngineState::Running,
            Some("运行".to_owned()),
        )
        .unwrap();
    let dir = backend.store.data_root().machine_dir(id).unwrap();
    let mut record = ubuntu_run_record(id);
    record.phase = taovm_install::ubuntu::UbuntuRunPhase::Running;
    record.spawn_intent = true;
    record.pid = Some(u32::MAX - 1);
    record.process_start_time = Some(1);
    record.guest_started = Some(true);
    taovm_install::ubuntu::write_session_record(&dir, &record).unwrap();
    drop(backend);
    drop(manager);

    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let unknown = backend.service.get_machine(id).unwrap();
    assert_eq!(unknown.state(), LifecycleState::Unknown);
    let readiness = backend.snapshot_readiness(id).unwrap();
    assert!(!readiness.ready);
    assert!(
        readiness.blockers.iter().any(|blocker| {
            blocker.code == taovm_application::SnapshotBlockerCode::MachineUnconfirmed
                && blocker.message.contains("Ubuntu 当前状态")
        }),
        "{:?}",
        readiness.blockers
    );
    let error = backend
        .snapshot_create(
            taovm_application::SnapshotCreateRequest::new(id),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu"), "{error}");
    let error = backend
        .snapshot_restore(
            ubuntu_snapshot_restore_probe(id, unknown.revision()),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu"), "{error}");
    let error = backend
        .snapshot_delete(
            ubuntu_snapshot_delete_probe(id, unknown.revision()),
            &CancelToken::new(),
            Arc::new(taovm_application::NoopSnapshotObserver),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked, "{error}");
    assert!(error.message().contains("Ubuntu"), "{error}");
    let plan = backend.prepare_machine_deletion(id).unwrap();
    assert!(!plan.can_delete);
    assert!(
        plan.blockers.iter().any(|blocker| {
            blocker.code == taovm_application::MachineManagementBlockerCode::NotStopped
                || (blocker.code == taovm_application::MachineManagementBlockerCode::ActiveWrite
                    && blocker.message.contains("Ubuntu"))
        }),
        "{:?}",
        plan.blockers
    );
    let error = backend
        .remove_machine_from_list(id, unknown.revision())
        .unwrap_err();
    assert_eq!(
        error.code(),
        ServiceErrorCode::MachineRemovalBlocked,
        "{error}"
    );
}
