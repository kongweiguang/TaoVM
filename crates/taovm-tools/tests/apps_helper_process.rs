// @author kongweiguang

//! Real subprocess regression for the P17/P18 host-side helper protocol loop.
//!
//! Why this lives in `taovm-tools/tests`: the integration test binary includes
//! the product `src/main.rs` module as `tools_product`, copies itself into an
//! isolated temp directory as `taovm-tools` and re-enters an ignored child test
//! function. That child reads the config and the host-generated one-time pairing
//! code only through its private stdin pipe (never args/env/files/logs), invokes
//! the real `--apps` argument path and product `run_with_pairing_code`, which
//! then starts the fixed sibling helper via production `current_exe` resolution
//! and talks to a real loopback TLS paired host session. The test-only mock
//! helper implements the Swift `Wire.swift` envelope and v2 messages with
//! synthetic data only; it never starts an app, captures a screen, touches a
//! clipboard, or requests OS permissions. It proves the Rust Tools process
//! supervision/protocol loop, not Swift compilation or macOS TCC.
//!
//! There is no hidden test switch or pairing source in the product: the shipped
//! `taovm-tools` main path still reads the pairing code only from the TTY.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use guest_protocol::secure_store::{MemorySecureStore, SecureStore, StoreError};
use taovm_apps_host::{AppsRelayHub, AppsRelaySession, HelperState, Readiness, RelayErrorCode};
use taovm_apps_protocol::{
    BundleId, FrameBudget, Generation, HelperRequest, HelperResponse, InputEvent, InputModifiers,
    MAX_CHUNK_BYTES, MAX_LIST_APPS, RequestId, StreamId, WindowRef,
};
use taovm_guest_host::{
    GuestChannelService, GuestChannelSettings, ListenerState, RunBinding, SecretStoreFactory,
};
use tempfile::TempDir;
use uuid::Uuid;

/// Include the real product Tools module in the integration test binary so the
/// ignored child fixture can execute the exact `--apps`/pair/relay path without
/// exposing any entry in the product binary or release build.
#[path = "../src/main.rs"]
#[allow(dead_code)]
mod tools_product;

// `src/agent.rs` uses crate-root paths; in this integration crate the product
// source is included as `tools_product`, so alias the same private items at the
// test crate root for the included module graph. These aliases are test-only
// and never part of the shipped product binary.
#[allow(unused_imports)]
pub(crate) use tools_product::{
    AgentConfig, AppsConfig, CommandConfig, ExecConfig, FilesConfig, HOST_ACTION_SLICE,
    TRANSFER_SLICE_CHUNKS, TextAdapter, TextSyncConfig, ToolError, TransferOp, add_mount, apps,
    attach_apps_relay, build_clipboard_sync, build_exec_host, build_store, channel_policy,
    configured_image_adapter_ready, emit, ensure_private_directory, exit_code, parse_peer,
    pump_apps_round, pump_exec_round, pump_file_round, validate_guest_root_directory,
};

/// Synthetic privacy sentinels shared with the fixture helper.
const SENTINEL_TITLE: &str = "CONFIDENTIAL_TITLE_9f3a";
const SENTINEL_PATH: &str = "PrivatePath_7c2e/Document.txt";
const BUNDLE_NORMAL: &str = "com.example.FixtureApp";
const BUNDLE_SLOW: &str = "com.taovm.fixture.slow";
const BUNDLE_CRASH: &str = "com.taovm.fixture.crash";
const BUNDLE_BAD_ENVELOPE: &str = "com.taovm.fixture.bad-envelope";
const BUNDLE_OVERSIZED: &str = "com.taovm.fixture.oversized";
const BUNDLE_OVERBUDGET: &str = "com.taovm.fixture.overbudget";

/// Lock helper for test-only shared buffers; poison is not expected.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// In-process memory store factory for the loopback host service; it touches no
/// platform key store and no user data, matching the guest-host test pattern.
#[derive(Clone, Default)]
struct MemoryStores {
    inner: Arc<Mutex<BTreeMap<Uuid, Arc<Mutex<MemorySecureStore>>>>>,
}

/// One per-machine in-memory secure-store handle.
struct MemoryStoreHandle {
    inner: Arc<Mutex<MemorySecureStore>>,
}

impl SecureStore for MemoryStoreHandle {
    /// Delegate reads to the shared memory store.
    fn get(&mut self, slot: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, StoreError> {
        lock(&self.inner).get(slot)
    }

    /// Delegate writes to the shared memory store.
    fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
        lock(&self.inner).put(slot, value)
    }

    /// Delegate slot removal to the shared memory store.
    fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
        lock(&self.inner).remove(slot)
    }
}

impl SecretStoreFactory for MemoryStores {
    /// Open (or lazily create) the per-machine store; UUID keys keep tests
    /// isolated without writing any file under the host root for secrets.
    fn open(&self, machine: Uuid) -> Result<Box<dyn SecureStore>, StoreError> {
        let handle = lock(&self.inner)
            .entry(machine)
            .or_insert_with(|| Arc::new(Mutex::new(MemorySecureStore::new())))
            .clone();
        Ok(Box::new(MemoryStoreHandle { inner: handle }))
    }
}

/// Test-only child entry re-entered from the copied integration test binary.
///
/// Why an ignored libtest function rather than a product hook: the parent writes
/// `config-json\npairing-code\n` to this process's private stdin pipe and closes
/// it; the child parses the same `CommandConfig`, runs `parse_arguments` on the
/// real `--apps` argument, and calls the product `run_with_pairing_code` seam
/// with a closure returning the in-memory code. Nothing secret enters argv,
/// environment variables, temporary files or logs; the normalized product
/// binary has no such source and only reads the TTY.
#[test]
#[ignore = "test-only tools child fixture"]
fn tools_child_entry() {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .expect("read private tools fixture pipe");
    let input = zeroize::Zeroizing::new(input);
    let (config_json, pairing_code) = input
        .split_once('\n')
        .expect("fixture pipe must contain config and pairing code");
    let config: tools_product::CommandConfig =
        serde_json::from_str(config_json).expect("fixture config JSON");
    let code = zeroize::Zeroizing::new(pairing_code.trim().to_owned());
    let force_apps = matches!(
        tools_product::parse_arguments(["--apps".to_owned()]),
        Ok(tools_product::ToolMode::Apps)
    );
    assert!(force_apps, "fixture child must enter the real --apps mode");
    if let Err(error) = tools_product::run_with_pairing_code(config, force_apps, || Ok(code)) {
        tools_product::emit_error(error.code(), &error.to_string(), error.user_action());
        std::process::exit(i32::from(error.exit_code()));
    }
}

/// Locate the test-only mock helper example built by `cargo test` in the same
/// target directory as this integration test binary.
fn helper_fixture_exe() -> PathBuf {
    let current = std::env::current_exe().expect("current test executable path");
    // .../target/<profile>/deps/apps_helper_process-<hash>[.exe]
    let profile_dir = current
        .parent()
        .and_then(std::path::Path::parent)
        .expect("target profile directory");
    let name = if cfg!(windows) {
        "taovm-apps-helper-fixture.exe"
    } else {
        "taovm-apps-helper-fixture"
    };
    let candidate = profile_dir.join("examples").join(name);
    assert!(
        candidate.is_file(),
        "missing Cargo-built helper fixture at {}; run `cargo test --workspace` or \
         `cargo test -p taovm-tools` (cargo test builds package examples), not a bare \
         `cargo test --test ...`",
        candidate.display()
    );
    candidate
}

/// Captured child output after the harness stops the session.
struct Captured {
    stdout: String,
    stderr: String,
}

/// Owns the real temp directory, real `taovm-tools --apps` child, paired
/// loopback TLS host service and relay hub. Drop kills only this test's child
/// and closes the test service.
struct Harness {
    temp: TempDir,
    hub: AppsRelayHub,
    service: GuestChannelService,
    machine: Uuid,
    generation: u64,
    child: Child,
    stdout: Arc<Mutex<Vec<u8>>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    readers: Vec<JoinHandle<()>>,
    finished: bool,
}

impl Harness {
    /// Copy the integration test binary (real product Tools module included) as
    /// the fixed `taovm-tools` sibling and the Cargo-built helper example as
    /// `taovm-apps-helper`, start a real loopback TLS host pairing window, and
    /// launch the child entry with config + pairing code over its private stdin
    /// pipe.
    fn start(label: &str) -> Self {
        let temp = tempfile::Builder::new()
            .prefix(&format!("taovm-p17wire-{label}-"))
            .tempdir()
            .expect("temp dir for subprocess test");
        let tools_src = std::env::current_exe().expect("current test executable");
        let fixture_src = helper_fixture_exe();
        let tools_name = if cfg!(windows) {
            "taovm-tools.exe"
        } else {
            "taovm-tools"
        };
        let helper_name = if cfg!(windows) {
            "taovm-apps-helper.exe"
        } else {
            "taovm-apps-helper"
        };
        let tools_path = temp.path().join(tools_name);
        let helper_path = temp.path().join(helper_name);
        std::fs::copy(tools_src, &tools_path).expect("copy test tools entry binary");
        std::fs::copy(fixture_src, &helper_path).expect("copy mock helper binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&tools_path, &helper_path] {
                let mut permissions = std::fs::metadata(path)
                    .expect("copied binary metadata")
                    .permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(path, permissions).expect("set executable bit");
            }
        }

        let hub = AppsRelayHub::new();
        let settings = GuestChannelSettings::in_data_root(temp.path().join("host-root"));
        let service = GuestChannelService::new(settings, Arc::new(MemoryStores::default()))
            .expect("host service")
            .with_apps_relay(hub.clone());
        let machine = Uuid::new_v4();
        let generation = 1_u64;
        let binding = RunBinding::new(generation, [0x5a; 32]).expect("run binding");
        let status = service.start(machine, binding).expect("start host channel");
        let addr = match status.listener {
            ListenerState::Listening(addr) => addr,
            other => panic!("expected loopback listener, got {other:?}"),
        };
        let offer = service.begin_pairing(machine).expect("begin pairing");

        let config = serde_json::json!({
            "peer": addr.to_string(),
            "machine_uuid": machine.to_string(),
            "heartbeat_interval_ms": 5000,
            "heartbeat_timeout_ms": 15000,
            "heartbeat_count": 1,
            "idle_ms": 0,
            "reconnect_attempts": 0,
            "store": { "kind": "memory" }
        });
        let mut child = Command::new(&tools_path)
            .args(["--exact", "tools_child_entry", "--ignored", "--nocapture"])
            .current_dir(temp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn test-only tools child entry");
        {
            let mut stdin = child.stdin.take().expect("child stdin");
            let payload = format!("{}\n{}\n", config, offer.code_hex);
            stdin
                .write_all(payload.as_bytes())
                .expect("write config and pairing code over private pipe");
            // Dropping stdin sends EOF and closes this test-only private pipe;
            // the pairing code never exists in argv, environment, files or logs.
        }
        let stdout = Arc::new(Mutex::new(Vec::new()));
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let stdout_reader =
            drain_output(child.stdout.take().expect("child stdout"), stdout.clone());
        let stderr_reader =
            drain_output(child.stderr.take().expect("child stderr"), stderr.clone());
        Self {
            temp,
            hub,
            service,
            machine,
            generation,
            child,
            stdout,
            stderr,
            readers: vec![stdout_reader, stderr_reader],
            finished: false,
        }
    }

    /// Wait until the real paired Tools session registers the relay and the
    /// mock helper completes hello/welcome/permissions over real TLS.
    fn wait_ready(&mut self) -> Arc<AppsRelaySession> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(session) = self.hub.session(self.machine, self.generation) {
                let report = session.report().report;
                // Require both the welcome and the permission report; helper
                // readiness alone is set by welcome while the relay handshake
                // remains Welcomed until permissions arrive.
                if report.helper.is_ready()
                    && report.permissions.screen_recording.is_granted()
                    && report.permissions.accessibility.is_granted()
                {
                    return session;
                }
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!(
                    "tools exited before relay became ready: {status}; stdout={} stderr={}",
                    self.output_snapshot(&self.stdout),
                    self.output_snapshot(&self.stderr)
                );
            }
            assert!(
                Instant::now() < deadline,
                "tools/helper handshake timed out; stdout={} stderr={}",
                self.output_snapshot(&self.stdout),
                self.output_snapshot(&self.stderr)
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Snapshot one drained stream without consuming it.
    fn output_snapshot(&self, sink: &Arc<Mutex<Vec<u8>>>) -> String {
        String::from_utf8_lossy(&lock(sink)).into_owned()
    }

    /// Wait until the helper process state is reported as disconnected/exited.
    fn wait_helper_disconnected(&self, session: &AppsRelaySession) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if matches!(session.report().report.helper, HelperState::Disconnected) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "helper exit state was not reported; report={:?}",
                session.report()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Forbidden strings checked against every captured child/host diagnostic.
    fn forbidden(&self) -> Vec<String> {
        vec![
            self.temp.path().to_string_lossy().into_owned(),
            SENTINEL_TITLE.to_owned(),
            SENTINEL_PATH.to_owned(),
        ]
    }

    /// Stop the host session so the tools child exits, collect both streams,
    /// and clean up the test process before returning captured diagnostics.
    fn finish(mut self) -> Captured {
        self.finished = true;
        let _ = self.service.stop(self.machine);
        self.service.shutdown();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
        Captured {
            stdout: self.output_snapshot(&self.stdout),
            stderr: self.output_snapshot(&self.stderr),
        }
    }
}

impl Drop for Harness {
    /// Ensure a panicking assertion never leaves the spawned test child or host
    /// session running. Only this harness's own child and service are touched.
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let _ = self.service.stop(self.machine);
        self.service.shutdown();
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}

/// Spawn a thread draining one child pipe into a shared buffer so a large
/// response or diagnostic cannot block the child on a full pipe.
fn drain_output(
    mut reader: impl Read + Send + 'static,
    sink: Arc<Mutex<Vec<u8>>>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => lock(&sink).extend_from_slice(&buffer[..count]),
            }
        }
    })
}

/// Allocate a host request id from the live relay session.
fn next_id(session: &AppsRelaySession) -> RequestId {
    session.next_request_id().expect("request id")
}

/// Issue `list_windows` through the real relay/TLS/Tools/helper path and return
/// all identity rows for the synthetic bundle.
fn list_windows(session: &AppsRelaySession, bundle: &str) -> Vec<WindowRef> {
    let response = session
        .issue(
            HelperRequest::ListWindows {
                request_id: next_id(session),
                bundle_id: BundleId::parse(bundle).expect("bundle id"),
            },
            Duration::from_secs(5),
        )
        .expect("list_windows response");
    match response {
        HelperResponse::Windows { windows, .. } => windows,
        other => panic!("expected windows response, got {other:?}"),
    }
}

/// Default synthetic capture budget; every field is inside protocol limits.
fn default_budget() -> FrameBudget {
    FrameBudget::single_app()
}

/// Assert none of the forbidden path/title sentinels appear in any captured
/// child stream, relay error, or serialized host response/report.
fn assert_no_leak(label: &str, forbidden: &[String], captured: &Captured, extra: &[String]) {
    let mut corpus = vec![captured.stdout.clone(), captured.stderr.clone()];
    corpus.extend(extra.iter().cloned());
    for value in forbidden {
        if value.is_empty() {
            continue;
        }
        for text in &corpus {
            assert!(
                !text.contains(value),
                "{label}: leaked {value:?} into diagnostics: {text}"
            );
        }
    }
}

/// Assert one JSON-ish text has no sentinel and return it for corpus checks.
fn safe_debug<T: std::fmt::Debug>(value: &T) -> String {
    format!("{value:?}")
}

/// Full host-side v2 protocol flow over a real loopback TLS paired session and
/// real `taovm-tools --apps` child/stdio helper: chunked catalog, icon, capture
/// frame chunks, focus/input/release, stop and shutdown; also checks redaction.
#[test]
fn real_tools_subprocess_completes_v2_flow_and_redacts_private_fields() {
    let mut harness = Harness::start("flow");
    let forbidden = harness.forbidden();
    let session = harness.wait_ready();
    let generation = Generation::new(1).expect("generation");
    let mut diagnostics = Vec::new();

    // list_apps: 512 rows are far larger than one 32 KiB relay payload, so the
    // real Tools relay must chunk them into apps_control_chunk frames.
    let apps_response = session
        .issue(
            HelperRequest::ListApps {
                request_id: next_id(&session),
                limit: MAX_LIST_APPS,
            },
            Duration::from_secs(5),
        )
        .expect("list_apps response");
    match &apps_response {
        HelperResponse::Apps {
            apps, truncated, ..
        } => {
            assert_eq!(apps.len(), usize::from(MAX_LIST_APPS));
            assert!(!truncated);
        }
        other => panic!("expected apps response, got {other:?}"),
    }
    let encoded_catalog = serde_json::to_vec(&apps_response).expect("encode catalog response");
    assert!(
        encoded_catalog.len() > MAX_CHUNK_BYTES,
        "512-row catalog must exercise control-response chunking"
    );
    diagnostics.push(safe_debug(&apps_response));
    assert!(session.report().report.evidence.catalog_loaded);

    let windows = list_windows(&session, BUNDLE_NORMAL);
    assert_eq!(windows.len(), 2, "fixture exposes main + dialog windows");
    let window = windows[0].clone();
    assert_eq!(window.window_id, 42);
    assert_eq!(window.owner_pid, 900);
    diagnostics.push(safe_debug(&windows));

    let icon_response = session
        .issue(
            HelperRequest::Icon {
                request_id: next_id(&session),
                bundle_id: window.bundle_id.clone(),
                size: 64,
            },
            Duration::from_secs(5),
        )
        .expect("icon response");
    match &icon_response {
        HelperResponse::Icon {
            width, height, png, ..
        } => {
            assert_eq!((*width, *height), (64, 64));
            assert_eq!(png.png_size(), (64, 64));
        }
        other => panic!("expected icon response, got {other:?}"),
    }
    diagnostics.push(safe_debug(&icon_response));
    assert!(session.report().report.evidence.icon_loaded);

    let stream = StreamId::new(1).expect("stream id");
    let start_response = session
        .issue(
            HelperRequest::StartCapture {
                request_id: next_id(&session),
                stream_id: stream,
                generation,
                window: window.clone(),
                budget: default_budget(),
            },
            Duration::from_secs(5),
        )
        .expect("start_capture response");
    match &start_response {
        HelperResponse::CaptureStarted {
            stream_id,
            generation: reply_generation,
            window: reply_window,
            width,
            height,
            ..
        } => {
            assert_eq!(*stream_id, stream);
            assert_eq!(*reply_generation, generation);
            assert!(reply_window.same_window(&window));
            assert_eq!((*width, *height), (320, 200));
        }
        other => panic!("expected capture_started, got {other:?}"),
    }
    diagnostics.push(safe_debug(&start_response));

    let frame = session
        .next_frame(stream, 0, Duration::from_secs(5))
        .expect("frame wait")
        .expect("chunked frame assembled over real TLS");
    assert_eq!(frame.header.generation, generation);
    assert_eq!(frame.header.stream_id, stream);
    assert!(frame.header.window_id == window.window_id);
    assert!(frame.header.owner_pid == window.owner_pid);
    assert_eq!((frame.header.width, frame.header.height), (320, 200));
    assert_eq!(frame.header.stride, 320 * 4);
    assert_eq!(frame.pixels.len(), 320 * 200 * 4);
    assert!(
        frame
            .pixels
            .iter()
            .enumerate()
            .all(|(index, byte)| *byte == (index % 251) as u8),
        "chunk reassembly must preserve the exact binary frame"
    );
    let report = session.report().report;
    assert!(report.evidence.capture_started);
    assert!(report.evidence.frames >= 1);
    assert_eq!(report.readiness, Readiness::AvailableVerified);
    diagnostics.push(safe_debug(&session.report()));

    let focus_response = session
        .issue(
            HelperRequest::FocusWindow {
                request_id: next_id(&session),
                stream_id: stream,
                window: window.clone(),
            },
            Duration::from_secs(5),
        )
        .expect("focus response");
    match &focus_response {
        HelperResponse::FocusResult {
            focused,
            window: returned,
            ..
        } => {
            assert!(*focused);
            assert!(returned.same_window(&window));
        }
        other => panic!("expected focus_result, got {other:?}"),
    }
    diagnostics.push(safe_debug(&focus_response));
    assert!(session.report().report.evidence.focus_confirmed);

    let key = InputEvent::Key {
        key: "s".to_owned(),
        modifiers: InputModifiers {
            platform: true,
            ..InputModifiers::none()
        },
        pressed: true,
    };
    let input_response = session
        .issue(
            HelperRequest::Input {
                request_id: next_id(&session),
                session_generation: generation,
                stream_id: stream,
                window: window.clone(),
                event: key,
            },
            Duration::from_secs(5),
        )
        .expect("input response");
    match &input_response {
        HelperResponse::InputResult { accepted, .. } => assert!(*accepted),
        other => panic!("expected input_result, got {other:?}"),
    }
    diagnostics.push(safe_debug(&input_response));
    assert!(session.report().report.evidence.input_accepted);

    let release_response = session
        .issue(
            HelperRequest::ReleaseInput {
                request_id: next_id(&session),
                session_generation: generation,
                stream_id: stream,
                window: window.clone(),
            },
            Duration::from_secs(5),
        )
        .expect("release_input response");
    match &release_response {
        HelperResponse::InputResult { accepted, .. } => assert!(*accepted),
        other => panic!("expected release input_result, got {other:?}"),
    }
    diagnostics.push(safe_debug(&release_response));

    let stop_response = session
        .issue(
            HelperRequest::StopCapture {
                request_id: next_id(&session),
                stream_id: stream,
            },
            Duration::from_secs(5),
        )
        .expect("stop_capture response");
    match &stop_response {
        HelperResponse::CaptureStopped { stream_id, .. } => assert_eq!(*stream_id, stream),
        other => panic!("expected capture_stopped, got {other:?}"),
    }
    diagnostics.push(safe_debug(&stop_response));
    assert!(!session.report().report.evidence.capture_started);
    assert_eq!(session.report().report.evidence.frames, 0);

    let shutdown_response = session
        .issue(
            HelperRequest::Shutdown {
                request_id: next_id(&session),
            },
            Duration::from_secs(5),
        )
        .expect("shutdown should receive bye before exited state");
    assert!(matches!(shutdown_response, HelperResponse::Bye { .. }));
    diagnostics.push(safe_debug(&shutdown_response));
    harness.wait_helper_disconnected(&session);

    let captured = harness.finish();
    assert_no_leak("happy path", &forbidden, &captured, &diagnostics);
    let events: Vec<serde_json::Value> = captured
        .stdout
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let paired = events
        .iter()
        .find(|event| event.get("event").and_then(|value| value.as_str()) == Some("paired"))
        .expect("tools must emit paired event");
    assert!(
        paired
            .get("capabilities")
            .and_then(|value| value.as_array())
            .is_some_and(|capabilities| capabilities
                .iter()
                .any(|value| value.as_str() == Some("apps"))),
        "paired event must report the negotiated apps capability: {paired}"
    );
    let started = events
        .iter()
        .find(|event| {
            event.get("event").and_then(|value| value.as_str()) == Some("apps_relay_started")
        })
        .expect("tools must emit apps_relay_started");
    assert_eq!(
        started
            .get("shared_session")
            .and_then(|value| value.as_bool()),
        Some(true)
    );
}

/// Supervisor recovery: an abnormal helper exit, unknown envelope kind and
/// oversized declared length must fail the pending request without killing the
/// Tools session; each must recover only after explicit `restart_helper`.
#[test]
fn real_helper_exit_bad_envelopes_and_restart_recover_without_leaking() {
    let mut harness = Harness::start("supervision");
    let forbidden = harness.forbidden();
    let session = harness.wait_ready();
    let mut diagnostics = Vec::new();

    let crash = session
        .issue(
            HelperRequest::ListWindows {
                request_id: next_id(&session),
                bundle_id: BundleId::parse(BUNDLE_CRASH).expect("bundle"),
            },
            Duration::from_secs(5),
        )
        .expect_err("helper crash must fail the pending request");
    assert!(matches!(
        crash.code(),
        RelayErrorCode::NotReady | RelayErrorCode::Disconnected
    ));
    diagnostics.push(safe_debug(&crash));
    harness.wait_helper_disconnected(&session);
    session
        .restart(Duration::from_secs(5))
        .expect("restart_helper after abnormal exit");
    assert!(session.report().report.helper.is_ready());
    assert!(!session.report().report.evidence.catalog_loaded);

    for (bundle, label) in [
        (BUNDLE_BAD_ENVELOPE, "unknown envelope kind"),
        (BUNDLE_OVERSIZED, "oversized envelope length"),
    ] {
        let error = session
            .issue(
                HelperRequest::ListWindows {
                    request_id: next_id(&session),
                    bundle_id: BundleId::parse(bundle).expect("bundle"),
                },
                Duration::from_secs(5),
            )
            .expect_err("malformed helper output must fail the pending request");
        assert!(
            matches!(
                error.code(),
                RelayErrorCode::NotReady | RelayErrorCode::Disconnected
            ),
            "{label}: unexpected error {error:?}"
        );
        diagnostics.push(format!("{label}: {}", safe_debug(&error)));
        harness.wait_helper_disconnected(&session);
        session
            .restart(Duration::from_secs(5))
            .expect("restart_helper after malformed helper output");
        assert!(session.report().report.helper.is_ready());
    }

    let pong = session
        .issue(
            HelperRequest::Ping {
                request_id: next_id(&session),
            },
            Duration::from_secs(5),
        )
        .expect("helper alive after restart");
    assert!(matches!(pong, HelperResponse::Pong { .. }));
    diagnostics.push(safe_debug(&pong));

    let captured = harness.finish();
    assert_no_leak("supervision", &forbidden, &captured, &diagnostics);
}

/// Timeout cleanup: late capture_started/frame, focus_result and input_result
/// callbacks must not restore streams or evidence, while stop_capture stays
/// deliverable and release success never counts as input evidence.
#[test]
fn real_helper_late_callbacks_after_timeout_do_not_write_results() {
    let mut harness = Harness::start("late");
    let forbidden = harness.forbidden();
    let session = harness.wait_ready();
    let generation = Generation::new(1).expect("generation");
    let slow_window = list_windows(&session, BUNDLE_SLOW)
        .into_iter()
        .next()
        .expect("slow fixture window");
    let slow_stream = StreamId::new(9).expect("stream id");
    let timeout = Duration::from_millis(400);
    let late_wait = Duration::from_millis(1000);
    let mut diagnostics = Vec::new();

    let start = session
        .issue(
            HelperRequest::StartCapture {
                request_id: next_id(&session),
                stream_id: slow_stream,
                generation,
                window: slow_window.clone(),
                budget: default_budget(),
            },
            timeout,
        )
        .expect_err("slow capture must time out");
    assert_eq!(start.code(), RelayErrorCode::Timeout);
    diagnostics.push(safe_debug(&start));
    thread::sleep(late_wait);
    assert!(!session.report().report.evidence.capture_started);
    assert_eq!(session.report().report.evidence.frames, 0);
    assert_eq!(
        session
            .next_frame(slow_stream, 0, Duration::from_millis(10))
            .expect_err("timed-out stream expectation was removed")
            .code(),
        RelayErrorCode::NotStreaming
    );
    let stop = session
        .issue(
            HelperRequest::StopCapture {
                request_id: next_id(&session),
                stream_id: slow_stream,
            },
            Duration::from_secs(5),
        )
        .expect("stop after late start still reaches helper");
    assert!(matches!(stop, HelperResponse::CaptureStopped { .. }));
    diagnostics.push(safe_debug(&stop));

    let focus = session
        .issue(
            HelperRequest::FocusWindow {
                request_id: next_id(&session),
                stream_id: slow_stream,
                window: slow_window.clone(),
            },
            timeout,
        )
        .expect_err("slow focus must time out");
    assert_eq!(focus.code(), RelayErrorCode::Timeout);
    diagnostics.push(safe_debug(&focus));
    thread::sleep(late_wait);
    assert!(!session.report().report.evidence.focus_confirmed);

    let input = session
        .issue(
            HelperRequest::Input {
                request_id: next_id(&session),
                session_generation: generation,
                stream_id: slow_stream,
                window: slow_window.clone(),
                event: InputEvent::PointerMove { x: 0.5, y: 0.5 },
            },
            timeout,
        )
        .expect_err("slow input must time out");
    assert_eq!(input.code(), RelayErrorCode::Timeout);
    diagnostics.push(safe_debug(&input));
    thread::sleep(late_wait);
    assert!(
        !session.report().report.evidence.input_accepted,
        "late accepted InputResult must not write input evidence"
    );

    let release = session
        .issue(
            HelperRequest::ReleaseInput {
                request_id: next_id(&session),
                session_generation: generation,
                stream_id: slow_stream,
                window: slow_window,
            },
            Duration::from_secs(5),
        )
        .expect("release_input response");
    assert!(matches!(
        release,
        HelperResponse::InputResult { accepted: true, .. }
    ));
    assert!(
        !session.report().report.evidence.input_accepted,
        "release success is cleanup, not injection evidence"
    );
    diagnostics.push(safe_debug(&release));

    let captured = harness.finish();
    assert_no_leak("late callbacks", &forbidden, &captured, &diagnostics);
}

/// Host-side bounds over the real pipeline: a fifth active stream is rejected
/// before it reaches the helper, and a frame exceeding the negotiated budget is
/// dropped without advancing frame evidence.
#[test]
fn real_host_relay_bounds_streams_and_rejects_over_budget_frame() {
    let mut harness = Harness::start("limits");
    let forbidden = harness.forbidden();
    let session = harness.wait_ready();
    let generation = Generation::new(1).expect("generation");
    let window = list_windows(&session, BUNDLE_NORMAL)
        .into_iter()
        .next()
        .expect("normal fixture window");
    let mut diagnostics = Vec::new();

    for index in 1..=4_u64 {
        let stream = StreamId::new(index).expect("stream id");
        let response = session
            .issue(
                HelperRequest::StartCapture {
                    request_id: next_id(&session),
                    stream_id: stream,
                    generation,
                    window: window.clone(),
                    budget: default_budget(),
                },
                Duration::from_secs(5),
            )
            .expect("start one of four allowed streams");
        assert!(matches!(response, HelperResponse::CaptureStarted { .. }));
    }
    let overflow = session
        .issue(
            HelperRequest::StartCapture {
                request_id: next_id(&session),
                stream_id: StreamId::new(5).expect("stream id"),
                generation,
                window: window.clone(),
                budget: default_budget(),
            },
            Duration::from_millis(100),
        )
        .expect_err("fifth active stream must be rejected by host relay");
    assert_eq!(overflow.code(), RelayErrorCode::Busy);
    diagnostics.push(safe_debug(&overflow));

    for index in 1..=4_u64 {
        let stream = StreamId::new(index).expect("stream id");
        let response = session
            .issue(
                HelperRequest::StopCapture {
                    request_id: next_id(&session),
                    stream_id: stream,
                },
                Duration::from_secs(5),
            )
            .expect("stop allowed stream");
        assert!(matches!(response, HelperResponse::CaptureStopped { .. }));
    }
    assert!(!session.report().report.evidence.capture_started);
    assert_eq!(session.report().report.evidence.frames, 0);

    let over_window = list_windows(&session, BUNDLE_OVERBUDGET)
        .into_iter()
        .next()
        .expect("overbudget fixture window");
    let tiny_budget = FrameBudget {
        max_width: 200,
        max_height: 200,
        max_fps: 30,
        max_bytes_per_frame: 64 * 1024,
        max_bytes_per_second: 64 * 1024,
    };
    let over_stream = StreamId::new(6).expect("stream id");
    let over_start = session
        .issue(
            HelperRequest::StartCapture {
                request_id: next_id(&session),
                stream_id: over_stream,
                generation,
                window: over_window,
                budget: tiny_budget,
            },
            Duration::from_secs(5),
        )
        .expect("overbudget stream start response");
    assert!(matches!(over_start, HelperResponse::CaptureStarted { .. }));
    let frame = session
        .next_frame(over_stream, 0, Duration::from_millis(500))
        .expect("wait for over-budget frame");
    assert!(frame.is_none(), "over-budget frame must be dropped");
    assert_eq!(
        session.report().report.evidence.frames,
        0,
        "rejected over-budget frame must not advance evidence"
    );
    assert!(session.report().report.evidence.capture_started);

    let stop = session
        .issue(
            HelperRequest::StopCapture {
                request_id: next_id(&session),
                stream_id: over_stream,
            },
            Duration::from_secs(5),
        )
        .expect("stop overbudget stream");
    assert!(matches!(stop, HelperResponse::CaptureStopped { .. }));
    diagnostics.push(safe_debug(&session.report()));

    let captured = harness.finish();
    assert_no_leak("stream/frame limits", &forbidden, &captured, &diagnostics);
}
