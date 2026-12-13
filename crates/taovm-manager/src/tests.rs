// @author kongweiguang

//! P05 assembly tests.
//!
//! These are headless and use a fresh temporary data root per test. They exercise
//! the real `MachineService`, SQLite store, projections and preferences file, not
//! a mocked view: create, save, switch selection, reopen, invalid input, the
//! no-engine start path, and projection recovery.

use super::*;
use std::{fs, path::PathBuf, time::SystemTime};
use taovm_application::{AppearanceMode, BindRuntimeRequest, ServiceErrorCode};
use taovm_domain::{
    FirmwareDigests, FirmwareSelection, GuestArch, GuestFamily, GuestProfile, MachineName,
    MachineSpec, RuntimeApiVersion, RuntimeChannel, RuntimeDescriptor, RuntimeId, RuntimeKind,
    RuntimeVersion, Sha256Hex, Timestamp,
};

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
fn bind_test_runtime(backend: &ManagerBackend, machine: &Machine) {
    let descriptor = RuntimeDescriptor {
        id: RuntimeId::new_v4(),
        kind: RuntimeKind::Stambha,
        version: RuntimeVersion::parse("preview.3").unwrap(),
        build: "c3f40085".to_owned(),
        api: RuntimeApiVersion::parse("0.1.0").unwrap(),
        channel: RuntimeChannel::Alpha,
        manifest_sha256: digest("manifest"),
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

/// With `NoEngine`, start must return a capability error and leave the persisted
/// state at Stopped. This is the regression against a simulated running machine.
#[test]
fn no_engine_blocks_start_and_never_reports_running() {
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
    assert!(error.message().contains("引擎"));

    let after = backend.list_machines().unwrap().machines;
    assert_eq!(after[0].state(), taovm_domain::LifecycleState::Stopped);
    assert!(after[0].session().is_none());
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
