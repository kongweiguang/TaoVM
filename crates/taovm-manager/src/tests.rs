// @author kongweiguang

//! P05 assembly tests.
//!
//! These are headless and use a fresh temporary data root per test. They exercise
//! the real `MachineService`, SQLite store, projections and preferences file, not
//! a mocked view: create, save, switch selection, reopen, invalid input, the
//! no-engine start path, and projection recovery.

use super::*;
use std::{fs, path::PathBuf, sync::Arc, time::SystemTime};
use taovm_application::install::{
    InstallConsent, NoopRestoreInstallObserver, RestoreInstallRequest, RestoreInstallStatus,
};
use taovm_application::{AppearanceMode, BindRuntimeRequest, ServiceErrorCode};
use taovm_domain::{
    ConfigChange, FirmwareDigests, FirmwareSelection, GuestArch, GuestFamily, GuestProfile,
    ImageTrust, MachineName, MachineSpec, RuntimeApiVersion, RuntimeChannel, RuntimeDescriptor,
    RuntimeId, RuntimeKind, RuntimeVersion, Sha256Hex, Timestamp,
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
            return Ok(serde_json::json!({
                "mice": [{"name": "test-tablet", "index": 0, "current": true, "absolute": true}]
            }));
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

// ---------------------------------------------------------------------------
// P07b image library and machine-image binding
// ---------------------------------------------------------------------------

/// Build a tiny but structurally valid IPSW for adapter tests.
///
/// The real catalog reads only the root BuildManifest.plist; every version/build
/// value below is placed in the manifest, never in the file name. The helper is
/// intentionally local to tests so no synthetic image ships with the product.
fn synthetic_ipsw(path: &PathBuf, version: &str, build: &str, models: &[&str]) {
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
    writer.write_all(&vec![0_u8; 64 * 1024]).unwrap();
    writer.finish().unwrap();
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

// Create + remove across two managers must be serialized by the catalog write
// lock: either the machine exists and the reference exists, or neither does.
#[test]
fn create_and_remove_across_managers_have_no_toctou_window() {
    let root = TempRoot::new("image-toctou");
    let data_root = root.0.join("data");
    let source = root.0.join("source").join("image.ipsw");
    synthetic_ipsw(&source, "27.2.1", "26B131", &["Mac14,2"]);
    let manager_a = Manager::open(data_root.clone()).unwrap();
    let manager_b = Manager::open(data_root.clone()).unwrap();
    let backend_a = manager_a.backend();
    let backend_b = manager_b.backend();
    let imported = import_image(backend_a.as_ref(), &source);
    let binding = imported.record.binding.clone().unwrap();
    let reference_id = binding.reference_id;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

    let (create_ok, remove_ok) = std::thread::scope(|scope| {
        let create_backend = backend_a.clone();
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
        let remove_backend = backend_b.clone();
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

    let machines = backend_a.list_machines().unwrap().machines;
    let images = backend_a.image_library().unwrap().images;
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
