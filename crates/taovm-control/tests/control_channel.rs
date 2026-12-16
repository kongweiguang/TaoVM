// @author kongweiguang

//! End-to-end tests for the local control channel.
//!
//! These tests use the real manager assembly, the real SQLite store inside a
//! temporary data root, the real Windows named pipe and the real dispatch path.
//! Only two things are substituted: the console is driven through
//! [`HostConsole`] instead of a terminal, and the output sink collects lines
//! instead of printing them. That is the same code path a user's `taovm-cli host`
//! window runs.
//!
//! Nothing here touches `%LOCALAPPDATA%`, an existing virtual machine or any
//! system setting: every path is created under the process temp directory and
//! removed at the end.

use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use taovm_application::{
    ActivityKind, ActivityRecord, CancelToken, ControlResult, GuestBlocker, GuestBlockerCode,
    GuestBootstrap, GuestBootstrapStep, GuestChannelStatus, GuestConnection, GuestExecFailure,
    GuestExecPhase, GuestExecRequest, GuestExecStatus, GuestExecTerminal, GuestFileCompletion,
    GuestFileFailure, GuestFileListing, GuestFilePending, GuestFilePendingContext, GuestFileRead,
    GuestFileStatus, GuestImageStatus, GuestInteropReadOnly, GuestInteropSnapshot,
    GuestPairingWindow, GuestRefreshRequest, GuestStepState, GuestTextStatus, MachineList,
    MachineRuntimeStatus, ObservationResult, OperationResult, PortForwardReportView,
    PortForwardRuleView, PortForwardStateView, RuntimeRegistration, ServiceError, ServiceErrorCode,
    SnapshotCreateRequest, SnapshotEntry, SnapshotLibrary, SnapshotObservation, SnapshotObserver,
    SnapshotOrigin, SnapshotPhase, SnapshotReadiness, SnapshotRunOutcome, SnapshotTaskStatus,
    SnapshotVerifyReport, StartResult, StoreError, UpdateResult, WorkbenchBackend,
    WorkbenchPreferences, WorkspaceDiagnostics,
    host::{HostProbeRequest, HostReport},
};
use taovm_control::{
    self, ClientIdentity, ControlClient, ControlError, ControlOp, HostConsole, HostOptions,
    IdentityOptions, ManagerHost, codes, identity, pipe, wire,
};
use taovm_domain::{
    ClientHolder, ClientKind, GuestArch, GuestFamily, GuestProfile, HostPlatform, Machine,
    MachineId, MachineName, MachineSpec, NetworkMode, RuntimeId, SharedFolder, SnapshotId,
    Timestamp,
};
use taovm_manager::Manager;

/// Temporary root for one test. Only this directory tree is removed on drop.
struct TempRoot(PathBuf);

impl TempRoot {
    /// Unique path under the process temp directory.
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "taovm-p15-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).expect("create temp root");
        Self(path)
    }

    /// Draw directory for the host to own; the test never writes outside it.
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    /// Per-identity directory. Separate names keep identities apart without
    /// sharing one mutable home between test cases.
    fn home(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempRoot {
    /// Test cleanup only; never called by product code.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Collected host output, so assertions can look for the pairing notice.
type Lines = Arc<Mutex<Vec<String>>>;

/// Sink that stores the host's console output for assertions.
///
/// Shared by every in-process host so tests can look for the exact lines a user
/// would see (pairing notices, cancellation, revocation failures).
fn output_sink(lines: Lines) -> taovm_control::server::Output {
    Arc::new(move |line: &str| {
        lines.lock().expect("output sink").push(line.to_owned());
    })
}

/// Host handles plus the task running the accept loop.
struct Hosted {
    manager: Manager,
    console: HostConsole,
    task: tokio::task::JoinHandle<Result<(), ControlError>>,
}

/// Open a manager and start the host in the background, then enable the entry.
///
/// The host claims the pipe in `open` but only accepts connections once `run`
/// starts, so this waits for one refused/authorized round trip before returning.
async fn start_host(root: &TempRoot) -> Hosted {
    start_host_inner(root, true).await
}

/// Same as [`start_host`] but leaves the AI entry closed, which is the state
/// every host starts in.
async fn start_host_closed(root: &TempRoot) -> Hosted {
    start_host_inner(root, false).await
}

/// Start the host with the isolated app fixture on a private data root.
///
/// Why this mode exists in the test: a production manager reports the app
/// channel as unavailable (no macOS helper), so the “window was presented” half
/// of the P19d contract can only be exercised with the synthetic adapter. The
/// integration test uses the manager as a dependency, so the fixture variant
/// requires debug assertions. The private root isolates synthetic guest state.
#[cfg(debug_assertions)]
async fn start_host_with_apps(root: &TempRoot) -> Hosted {
    start_host_with_mode(
        root,
        true,
        Some(taovm_manager::apps::AppsChannelMode::Fixture),
    )
    .await
}

/// Start the host with the entry in the requested state.
///
/// `enable` is a parameter (not a follow-up assignment) so a test cannot forget
/// it, and the closed-entry test gets the same startup path as every other test.
async fn start_host_inner(root: &TempRoot, enable: bool) -> Hosted {
    start_host_with_mode(root, enable, None).await
}

/// Shared startup path: `apps` is `None` for the production manager.
async fn start_host_with_mode(
    root: &TempRoot,
    enable: bool,
    apps: Option<taovm_manager::apps::AppsChannelMode>,
) -> Hosted {
    let manager = match apps {
        Some(mode) => Manager::open_with_apps(root.data(), mode).expect("open manager"),
        None => Manager::open(root.data()).expect("open manager"),
    };
    let options = HostOptions {
        data_root: root.data(),
        notices: manager.startup_notices(),
        output: output_sink(Arc::new(Mutex::new(Vec::new()))),
    };
    let host = ManagerHost::open(options, manager.backend()).expect("open host");
    let console = host.console();
    let task = tokio::spawn(host.run());
    wait_until_listening(root).await;
    if enable {
        console.enable();
    }
    Hosted {
        manager,
        console,
        task,
    }
}

/// Wait for the accept loop by sending one request and accepting every answer
/// that proves the channel is up (authorized, unpaired or entry closed).
async fn wait_until_listening(root: &TempRoot) {
    let probe = client_for(root, "ready-probe", identity::KIND_MCP).expect("probe client");
    for _ in 0..80 {
        match probe
            .call(ControlOp::VmList, Value::Null, CancelToken::new())
            .await
        {
            Ok(_) => return,
            Err(error)
                if matches!(
                    error.code(),
                    codes::PAIRING_REQUIRED | codes::AI_CONTROL_STOPPED
                ) =>
            {
                return;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
}

/// Load or create an identity without opening a client (used by raw-frame tests).
fn create_identity(
    root: &TempRoot,
    name: &str,
    kind: &str,
) -> Result<ClientIdentity, ControlError> {
    ClientIdentity::load_or_create(&IdentityOptions::new(
        root.home(name),
        kind,
        // The fixture name is also the display label, mirroring the product rule
        // that each client is configured with a distinguishable name.
        name,
    ))
}

/// Build a client for a named identity home under the test root.
fn client_for(root: &TempRoot, name: &str, kind: &str) -> Result<ControlClient, ControlError> {
    let identity = create_identity(root, name, kind)?;
    ControlClient::new(&root.data(), identity, Duration::from_secs(20))
}

/// Pair one identity, driving the user's approval through the console API.
async fn pair_identity(
    root: &TempRoot,
    console: &HostConsole,
    name: &str,
    kind: &str,
) -> Result<ControlClient, ControlError> {
    let client = client_for(root, name, kind)?;
    let pairing_client = client_for(root, name, kind)?;
    let (code_tx, mut code_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let pairing = tokio::spawn(async move {
        pairing_client
            .pair(|code| {
                let _ = code_tx.send(code.to_owned());
            })
            .await
    });
    let code = tokio::time::timeout(Duration::from_secs(10), code_rx.recv())
        .await
        .expect("pairing code arrives")
        .expect("pairing code");
    let report = console.approve(&code);
    assert!(report.contains("已批准"), "approval report: {report}");
    let outcome = tokio::time::timeout(Duration::from_secs(10), pairing)
        .await
        .expect("pair future finishes")
        .expect("pair task")?;
    assert_eq!(outcome, taovm_control::PairOutcome::Paired);
    Ok(client)
}

/// Stop the host and wait for its loop to finish.
async fn stop_host(host: Hosted) {
    let Hosted {
        manager,
        console,
        task,
    } = host;
    let _ = console.request_shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    drop(manager);
}

/// Nobody paired: reads and the capability probe must be refused before the
/// manager touches any machine data or starts a system query.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpaired_client_is_refused_before_any_data_is_read() {
    let root = TempRoot::new("unpaired");
    let host = start_host(&root).await;

    let client = client_for(&root, "stranger", identity::KIND_MCP).expect("client");
    let error = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::PAIRING_REQUIRED);
    assert!(
        error
            .hint()
            .is_some_and(|hint| hint.contains("taovm-cli pair"))
    );
    assert!(error.is_authorization());

    // A probe would take seconds and read the host; it must be refused before
    // reaching the manager, not merely hidden by the caller.
    let started = Instant::now();
    let error = client
        .call(ControlOp::HostCapabilities, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::PAIRING_REQUIRED);
    assert!(started.elapsed() < Duration::from_secs(2));

    stop_host(host).await;
}

/// The real client must survive multiple poll round trips while a user reads
/// and types the code. Immediate approval never exercises the pending reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_waits_for_human_approval_across_multiple_polls() {
    let root = TempRoot::new("pairing-human-delay");
    let host = start_host(&root).await;
    let client = client_for(&root, "mcp-delayed", identity::KIND_MCP).expect("client");
    let (code_tx, mut code_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut pairing = tokio::spawn(async move {
        client
            .pair(|code| {
                let _ = code_tx.send(code.to_owned());
            })
            .await
    });
    let code = tokio::time::timeout(Duration::from_secs(10), code_rx.recv())
        .await
        .expect("pairing code arrives")
        .expect("pairing code");

    let delay = Duration::from_millis(3_250).max(wire::PAIRING_POLL * 7);
    let early = tokio::time::timeout(delay, &mut pairing).await;
    assert!(
        early.is_err(),
        "pairing finished before approval: {early:?}"
    );
    let report = host.console.approve(&code);
    assert!(report.contains("已批准"), "approval report: {report}");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), pairing)
            .await
            .expect("pair future finishes")
            .expect("pair task")
            .expect("pairing succeeds after the delay"),
        taovm_control::PairOutcome::Paired
    );
    stop_host(host).await;
}

/// A proactively sent terminal reply can already be queued when the next poll
/// starts. Hold the callback until the pipe closes to reproduce that ordering.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_reads_terminal_reply_after_the_server_closes() {
    let root = TempRoot::new("pairing-terminal-race");
    let host = start_host(&root).await;
    let client = client_for(&root, "mcp-denied", identity::KIND_MCP).expect("client");
    let (code_ready, mut code_received) = tokio::sync::mpsc::unbounded_channel();
    let (resume, wait_for_resume) = std::sync::mpsc::channel();
    let pairing = tokio::spawn(async move {
        client
            .pair(move |_| {
                code_ready.send(()).expect("code receiver");
                tokio::task::block_in_place(|| {
                    wait_for_resume
                        .recv_timeout(Duration::from_secs(10))
                        .expect("resume client");
                });
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), code_received.recv())
        .await
        .expect("pairing code arrives")
        .expect("code callback entered");
    assert!(host.console.deny_feedback().ok);
    tokio::time::timeout(Duration::from_secs(3), async {
        while host.console.snapshot().connections > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the server sends the verdict and closes");
    resume.send(()).expect("resume the polling client");
    let error = tokio::time::timeout(Duration::from_secs(5), pairing)
        .await
        .expect("client receives terminal verdict")
        .expect("pair task")
        .expect_err("the user declined");
    assert_eq!(error.code(), codes::PAIRING_DENIED, "{error}");
    stop_host(host).await;
}

/// One approval must survive a host restart, and re-running `pair` must be a
/// no-op rather than a second grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_time_pairing_persists_across_a_host_restart() {
    let root = TempRoot::new("pairing");
    let host = start_host(&root).await;
    let client = pair_identity(&root, &host.console, "mcp-a", identity::KIND_MCP)
        .await
        .expect("pairing");

    // Re-running `pair` with an authorized identity is a no-op, not a second grant.
    assert_eq!(
        client
            .pair(|_| panic!("an already paired client must not receive a new code"))
            .await
            .expect("already paired"),
        taovm_control::PairOutcome::AlreadyPaired
    );

    let listed = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .expect("paired client can list");
    assert_eq!(listed["count"], json!(0));

    stop_host(host).await;

    // Restart on the same data root: the DPAPI-protected grant must still work.
    let host = start_host(&root).await;
    let listed = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .expect("grant survives a host restart");
    assert_eq!(listed["count"], json!(0));

    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("status");
    assert_eq!(status["authorization"]["scope"], json!("all_machines"));
    assert_eq!(status["clients"].as_array().map(Vec::len), Some(1));

    stop_host(host).await;
}

/// Creation, editing and listing go through the real use cases; start/pause/stop
/// must refuse truthfully for a machine that has no runtime, and must leave the
/// record stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machine_management_uses_the_real_use_cases() {
    let root = TempRoot::new("machines");
    let host = start_host(&root).await;
    let client = pair_identity(&root, &host.console, "mcp-b", identity::KIND_MCP)
        .await
        .expect("pairing");

    let created = client
        .call(
            ControlOp::VmCreate,
            json!({
                "name": "Ubuntu 开发",
                "guest_family": "linux",
                "cpu_count": 4,
                "memory_mib": 4096,
                "disk_gib": 64,
            }),
            CancelToken::new(),
        )
        .await
        .expect("create");
    let vm_id = created["id"].as_str().expect("machine id").to_owned();
    assert_eq!(created["spec"]["name"], json!("Ubuntu 开发"));
    assert_eq!(created["observed"]["state"], json!("STOPPED"));

    // Duplicate names are refused by the application use case, not by the CLI.
    let duplicate = client
        .call(
            ControlOp::VmCreate,
            json!({"name": "ubuntu 开发", "guest_family": "linux"}),
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(duplicate.code(), "TAOVM_APP_NAME_CONFLICT");

    let detail = client
        .call(
            ControlOp::VmGet,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("get");
    assert_eq!(detail["id"], json!(vm_id));

    let updated = client
        .call(
            ControlOp::VmUpdate,
            json!({"vm_id": vm_id, "memory_mib": 6144, "description": "用于构建"}),
            CancelToken::new(),
        )
        .await
        .expect("update");
    assert_eq!(updated["machine"]["spec"]["memory_mib"], json!(6144));
    assert_eq!(updated["machine"]["spec"]["description"], json!("用于构建"));
    assert!(
        updated["outcomes"]
            .as_array()
            .is_some_and(|items| items.iter().all(|item| item["applied"] == json!(true)))
    );

    // A fresh machine has no runtime bound, so the use case refuses before any
    // engine call. What the hint says about the engine must match the engine that is
    // actually wired: since P10d the Windows x64 build has the real adapter, and a
    // refusal must then come from the machine's own prerequisites instead of
    // claiming "运行引擎不可用". On a host without an adapter the gap is appended.
    let engine_available = client
        .call(ControlOp::HostInfo, json!({}), CancelToken::new())
        .await
        .expect("host info")["engine"]["available"]
        == json!(true);
    let start_error = client
        .call(
            ControlOp::VmStart,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            start_error.code(),
            "TAOVM_APP_RUNTIME_UNAVAILABLE" | "TAOVM_APP_ENGINE_UNAVAILABLE"
        ),
        "unexpected start refusal: {start_error}"
    );
    let hint = start_error.hint().unwrap_or_default();
    if engine_available {
        assert!(
            !hint.contains("运行引擎不可用"),
            "the refusal must not blame a missing engine when one is wired: {start_error}"
        );
    } else {
        assert!(
            hint.contains("运行引擎不可用"),
            "the refusal must name the missing engine: {start_error}"
        );
    }
    let after = client
        .call(
            ControlOp::VmGet,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("get after start");
    assert_eq!(after["observed"]["state"], json!("STOPPED"));

    // Pause and stop require a live session; this machine was never started.
    for op in [ControlOp::VmPause, ControlOp::VmStop] {
        let error = client
            .call(op, json!({"vm_id": vm_id}), CancelToken::new())
            .await
            .unwrap_err();
        assert_eq!(
            error.code(),
            "TAOVM_APP_INVALID_STATE",
            "{op:?} must refuse without a session"
        );
    }

    let tasks = client
        .call(ControlOp::TaskList, Value::Null, CancelToken::new())
        .await
        .expect("task list");
    assert_eq!(tasks["count"], json!(0));

    let missing = client
        .call(
            ControlOp::VmGet,
            json!({"vm_id": uuid::Uuid::new_v4().hyphenated().to_string()}),
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code(), "TAOVM_APP_NOT_FOUND");

    // Unknown argument fields are rejected instead of ignored.
    let bad_args = client
        .call(
            ControlOp::VmCreate,
            json!({"name": "x", "guest_family": "linux", "shares": []}),
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_args.code(), codes::INVALID_REQUEST);

    stop_host(host).await;
}

/// Revoking one identity must not disable another, and a revoked identity must be
/// able to come back through a fresh user approval.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn takeover_and_revocation_are_enforced_per_client() {
    let root = TempRoot::new("authorization");
    let host = start_host(&root).await;
    let mcp = pair_identity(&root, &host.console, "mcp-c", identity::KIND_MCP)
        .await
        .expect("pair mcp");
    let cli = pair_identity(&root, &host.console, "cli-c", identity::KIND_CLI)
        .await
        .expect("pair cli");

    // The user takes over: reads still work, writes are refused.
    let report = host.console.takeover();
    assert!(report.contains("已接管"));
    let error = mcp
        .call(
            ControlOp::VmCreate,
            json!({"name": "暂停期间", "guest_family": "windows"}),
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::AI_CONTROL_STOPPED);
    assert!(
        mcp.call(ControlOp::VmList, Value::Null, CancelToken::new())
            .await
            .is_ok(),
        "reads stay available while the user holds control"
    );
    host.console.resume_control();
    let created = mcp
        .call(
            ControlOp::VmCreate,
            json!({"name": "恢复后", "guest_family": "windows"}),
            CancelToken::new(),
        )
        .await
        .expect("write after resume");
    assert_eq!(created["spec"]["guest"]["family"], json!("windows"));

    // Revoking the MCP identity leaves the CLI identity authorized.
    let clients = host.console.clients_text();
    assert!(clients.contains("已配对客户端（2）"), "clients: {clients}");
    let mcp_id = mcp.identity().client_id().to_owned();
    let report = host.console.revoke(&mcp_id);
    assert!(report.contains("已撤销"), "revoke: {report}");

    let error = mcp
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::AUTHORIZATION_REVOKED);
    assert!(
        cli.call(ControlOp::VmList, Value::Null, CancelToken::new())
            .await
            .is_ok(),
        "another paired client keeps its own grant"
    );

    // A revoked identity can ask for pairing again; only a new user approval
    // clears the marker. Before that, a plain call keeps saying "revoked".
    let (code_tx, mut code_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let pairing = {
        let client = client_for(&root, "mcp-c", identity::KIND_MCP).expect("client");
        tokio::spawn(async move {
            client
                .pair(|code| {
                    let _ = code_tx.send(code.to_owned());
                })
                .await
        })
    };
    let code = tokio::time::timeout(Duration::from_secs(10), code_rx.recv())
        .await
        .expect("re-pairing code arrives")
        .expect("re-pairing code");
    let report = host.console.approve(&code);
    assert!(report.contains("已批准"), "{report}");
    let outcome = tokio::time::timeout(Duration::from_secs(10), pairing)
        .await
        .expect("re-pairing finishes")
        .expect("re-pairing task")
        .expect("re-pairing succeeds");
    assert_eq!(outcome, taovm_control::PairOutcome::Paired);
    assert!(
        mcp.call(ControlOp::VmList, Value::Null, CancelToken::new())
            .await
            .is_ok(),
        "an approved re-pairing restores access"
    );
    assert!(
        host.console.clients_text().contains(&mcp_id),
        "the revocation marker was cleared: {}",
        host.console.clients_text()
    );

    stop_host(host).await;
}

/// A self-reported label is display-only: calls are attributed to the label the
/// user approved, not to whatever the client claims on a new connection.
///
/// Why this is a security regression: "authorize by the name the client reports"
/// would let any same-user process present itself as an already-approved client.
/// The registry record (secret plus approved label) is the only source here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_self_reported_label_does_not_change_authorization() {
    let root = TempRoot::new("label-authenticity");
    let host = start_host(&root).await;
    pair_identity(&root, &host.console, "mcp-label", identity::KIND_MCP)
        .await
        .expect("pairing");
    let identity = ClientIdentity::load(&root.home("mcp-label"))
        .expect("load identity")
        .expect("identity");

    // `RawConnection::hello` presents the label "raw", which the user never
    // approved. Authentication still succeeds through the secret, and the
    // manager must keep using the approved label.
    let mut raw = RawConnection::connect(&root).await;
    let (nonce, answer) = raw.hello(&identity).await;
    let server_nonce = match answer {
        wire::ServerFrame::Challenge { server_nonce, .. } => server_nonce,
        other => panic!("unexpected handshake: {other:?}"),
    };
    raw.authenticate(&identity, &nonce, &server_nonce).await;
    raw.send(&wire::ClientFrame::Request {
        n: 1,
        op: "control_status".to_owned(),
        args: serde_json::Value::Null,
    })
    .await;
    let answer = raw.recv().await.expect("status response");
    match answer {
        wire::ServerFrame::Response {
            n: 1,
            ok: true,
            data,
            ..
        } => {
            assert_eq!(
                data["caller"]["label"],
                serde_json::json!("mcp-label"),
                "the approved label must be used, not the hello label"
            );
        }
        other => panic!("unexpected status answer: {other:?}"),
    }
    drop(raw);
    stop_host(host).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_capability_probe_is_cancellable_and_leaves_the_host_usable() {
    let root = TempRoot::new("cancel");
    let host = start_host(&root).await;
    let client = pair_identity(&root, &host.console, "mcp-d", identity::KIND_MCP)
        .await
        .expect("pairing");

    let cancel = CancelToken::new();
    let trigger = cancel.clone();
    // Fire after the probe has certainly started (the real probe runs two
    // PowerShell scripts and takes seconds on this host).
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        trigger.cancel();
    });
    let started = Instant::now();
    let error = client
        .call(ControlOp::HostCapabilities, Value::Null, cancel)
        .await
        .expect_err("a cancelled probe must not report success");
    let elapsed = started.elapsed();
    assert_eq!(error.code(), codes::CANCELLED);
    assert!(
        elapsed < Duration::from_secs(5),
        "cancellation must not wait for the probe to finish: {elapsed:?}"
    );

    // The connection and the host survive a cancellation.
    let listed = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .expect("host still serves requests");
    assert_eq!(listed["count"], json!(0));

    stop_host(host).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_manager_on_the_same_root_is_refused() {
    let root = TempRoot::new("instance");
    let host = start_host(&root).await;
    let error = match Manager::open(root.data()) {
        Ok(_) => panic!("a second manager must not open the same data root"),
        Err(error) => error,
    };
    assert!(error.message().contains("已有 TaoVM 管理器"), "{error}");
    stop_host(host).await;
}

/// One raw, already-connected pipe session used to exercise protocol edges that
/// the typed client cannot produce (unknown operations, replayed sequences,
/// oversized frames, replayed pairing messages).
struct RawConnection {
    reader: tokio::io::BufReader<tokio::io::ReadHalf<pipe::PipeClient>>,
    writer: tokio::io::WriteHalf<pipe::PipeClient>,
    /// The user-scoped token for this data root, used to build the channel proof
    /// exactly like the product client does.
    channel_token: Vec<u8>,
}

impl RawConnection {
    /// Connect to the host for this data root. The identity is presented in
    /// [`Self::hello`], not here.
    async fn connect(root: &TempRoot) -> Self {
        let control_dir = pipe::control_dir(&root.data());
        let token = pipe::read_channel_token(&control_dir).expect("channel token");
        let name = pipe::pipe_name(&root.data(), &token).expect("pipe name");
        let stream = pipe::connect_client_pipe(&name).await.expect("connect");
        let (read_half, write_half) = tokio::io::split(stream);
        Self {
            reader: tokio::io::BufReader::new(read_half),
            writer: write_half,
            channel_token: token.to_vec(),
        }
    }

    /// Send one greeting for `identity` and return the server's answer.
    async fn hello(&mut self, identity: &ClientIdentity) -> (String, wire::ServerFrame) {
        let nonce = wire::fresh_nonce().expect("nonce");
        let channel_proof = pipe::channel_proof(&self.channel_token, identity.client_id(), &nonce)
            .expect("channel proof");
        wire::write_frame(
            &mut self.writer,
            &wire::ClientFrame::Hello {
                v: wire::PROTOCOL_VERSION,
                client_id: identity.client_id().to_owned(),
                client_nonce: nonce.clone(),
                label: "raw".to_owned(),
                kind: identity.kind().to_owned(),
                channel_proof,
            },
        )
        .await
        .expect("hello");
        let answer = self.recv().await.expect("handshake answer");
        (nonce, answer)
    }

    /// Complete the challenge/auth exchange.
    async fn authenticate(&mut self, identity: &ClientIdentity, nonce: &str, server_nonce: &str) {
        let secret = identity.secret_bytes().expect("secret");
        let proof =
            wire::auth_proof(&secret, identity.client_id(), nonce, server_nonce).expect("proof");
        wire::write_frame(&mut self.writer, &wire::ClientFrame::Auth { proof })
            .await
            .expect("auth");
        assert!(matches!(
            self.recv().await.expect("ready"),
            wire::ServerFrame::Ready { .. }
        ));
    }

    /// Submit a real pairing request on this connection and return its code.
    async fn begin_pairing(&mut self, identity: &ClientIdentity) -> String {
        let (_, answer) = self.hello(identity).await;
        let wire::ServerFrame::Unpaired { server_nonce, .. } = answer else {
            panic!("expected an unpaired identity");
        };
        self.send(&wire::ClientFrame::Pair {
            server_nonce,
            client_id: identity.client_id().to_owned(),
            secret: identity.secret_hex().to_owned(),
            label: identity.label().to_owned(),
            kind: identity.kind().to_owned(),
        })
        .await;
        let Some(wire::ServerFrame::PairPending {
            code,
            expires_in_ms,
        }) = self.recv().await
        else {
            panic!("expected a pairing code");
        };
        assert_eq!(expires_in_ms, wire::PAIRING_TTL.as_millis() as u64);
        code
    }

    /// Read one response within the same per-poll budget as the real client.
    async fn assert_pairing_pending(&mut self) {
        self.send(&wire::ClientFrame::PairPoll).await;
        assert!(matches!(
            tokio::time::timeout(wire::PAIRING_POLL * 4, self.recv()).await,
            Ok(Some(wire::ServerFrame::PairState {
                state: taovm_control::PairState::Pending
            }))
        ));
    }

    /// Send a frame.
    async fn send(&mut self, frame: &wire::ClientFrame) {
        wire::write_frame(&mut self.writer, frame)
            .await
            .expect("send frame");
    }

    /// Write raw bytes without framing.
    ///
    /// Used to split one frame across the moment a running request finishes, so
    /// the server's read future is dropped after it consumed part of the frame.
    async fn write_raw(&mut self, bytes: &[u8]) {
        use tokio::io::AsyncWriteExt as _;
        self.writer.write_all(bytes).await.expect("raw write");
        self.writer.flush().await.expect("raw flush");
    }

    /// Receive one frame; `None` means the manager closed the connection.
    async fn recv(&mut self) -> Option<wire::ServerFrame> {
        wire::read_frame::<_, _>(&mut self.reader)
            .await
            .expect("read frame")
    }
}

/// Wire-level edges: unknown operations, replayed sequences, oversized frames and
/// a replayed pairing message. Each of these must be refused without taking the
/// manager down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raw_protocol_edges_are_refused_without_taking_the_host_down() {
    let root = TempRoot::new("wire-edges");
    let host = start_host(&root).await;
    pair_identity(&root, &host.console, "mcp-f", identity::KIND_MCP)
        .await
        .expect("pairing");
    let paired = ClientIdentity::load(&root.home("mcp-f"))
        .expect("load identity")
        .expect("identity");

    // 1. A destructive operation is not in the catalogue, so it cannot be routed.
    let mut raw = RawConnection::connect(&root).await;
    let (nonce, answer) = raw.hello(&paired).await;
    let server_nonce = match answer {
        wire::ServerFrame::Challenge { server_nonce, .. } => server_nonce,
        other => panic!("unexpected handshake: {other:?}"),
    };
    raw.authenticate(&paired, &nonce, &server_nonce).await;
    raw.send(&wire::ClientFrame::Request {
        n: 1,
        op: "vm_delete".to_owned(),
        args: json!({ "vm_id": uuid::Uuid::new_v4().hyphenated().to_string() }),
    })
    .await;
    match raw.recv().await.expect("response") {
        wire::ServerFrame::Response { ok, error, .. } => {
            assert!(!ok);
            assert_eq!(
                error.expect("unknown operation error").code(),
                codes::UNKNOWN_OPERATION
            );
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // 2. Sequence numbers must increase, so a captured request cannot be replayed.
    raw.send(&wire::ClientFrame::Request {
        n: 1,
        op: "vm_list".to_owned(),
        args: Value::Null,
    })
    .await;
    match raw.recv().await.expect("bye") {
        wire::ServerFrame::Bye { error } => assert_eq!(error.code(), codes::BAD_FRAME),
        other => panic!("a replayed sequence must close the connection: {other:?}"),
    }

    // 3. An oversized frame is refused before parsing; the connection closes and
    //    the manager keeps serving other clients.
    let mut oversized = RawConnection::connect(&root).await;
    let (nonce, answer) = oversized.hello(&paired).await;
    let server_nonce = match answer {
        wire::ServerFrame::Challenge { server_nonce, .. } => server_nonce,
        other => panic!("unexpected handshake: {other:?}"),
    };
    oversized.authenticate(&paired, &nonce, &server_nonce).await;
    {
        use tokio::io::AsyncWriteExt as _;
        let mut huge = vec![b'x'; wire::MAX_FRAME_BYTES + 1024];
        huge.push(b'\n');
        oversized
            .writer
            .write_all(&huge)
            .await
            .expect("write oversized frame");
        oversized.writer.flush().await.expect("flush");
    }
    match oversized.recv().await.expect("refusal frame") {
        wire::ServerFrame::Bye { error } => assert_eq!(error.code(), codes::FRAME_TOO_LARGE),
        other => panic!("an oversized frame must be refused: {other:?}"),
    }
    let client = client_for(&root, "mcp-f", identity::KIND_MCP).expect("client");
    assert!(
        client
            .call(ControlOp::VmList, Value::Null, CancelToken::new())
            .await
            .is_ok(),
        "the manager must keep serving after a refused frame"
    );

    // 4. A pairing message bound to another connection (stale server nonce) is
    //    refused, so a captured pairing cannot be replayed later.
    let stranger_identity =
        create_identity(&root, "stranger", identity::KIND_CLI).expect("identity");
    let mut fresh = RawConnection::connect(&root).await;
    let (_nonce, answer) = fresh.hello(&stranger_identity).await;
    assert!(matches!(answer, wire::ServerFrame::Unpaired { .. }));
    fresh
        .send(&wire::ClientFrame::Pair {
            server_nonce: "00".repeat(32),
            client_id: stranger_identity.client_id().to_owned(),
            secret: stranger_identity.secret_hex().to_owned(),
            label: "replay".to_owned(),
            kind: "cli".to_owned(),
        })
        .await;
    match fresh.recv().await.expect("bye") {
        wire::ServerFrame::Bye { error } => assert_eq!(error.code(), codes::BAD_FRAME),
        other => panic!("a stale pairing message must be refused: {other:?}"),
    }

    stop_host(host).await;
}

/// Only one pairing request may wait for the user; the second is refused so the
/// console prompt and the code space stay unambiguous.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_pending_pairing_is_refused() {
    let root = TempRoot::new("pairing-busy");
    let host = start_host(&root).await;

    let first = create_identity(&root, "first", identity::KIND_MCP).expect("first identity");
    let mut first_raw = RawConnection::connect(&root).await;
    let (_nonce, answer) = first_raw.hello(&first).await;
    let first_server_nonce = match answer {
        wire::ServerFrame::Unpaired { server_nonce, .. } => server_nonce,
        other => panic!("unexpected handshake: {other:?}"),
    };
    first_raw
        .send(&wire::ClientFrame::Pair {
            server_nonce: first_server_nonce,
            client_id: first.client_id().to_owned(),
            secret: first.secret_hex().to_owned(),
            label: "first".to_owned(),
            kind: "mcp".to_owned(),
        })
        .await;
    match first_raw.recv().await.expect("pending") {
        wire::ServerFrame::PairPending { code, .. } => assert_eq!(code.len(), 9),
        other => panic!("unexpected pairing answer: {other:?}"),
    }

    // A second client cannot open a second pending request: one user decision at
    // a time keeps the console unambiguous and the code space bounded.
    let second_identity =
        create_identity(&root, "second", identity::KIND_MCP).expect("second identity");
    let mut second_raw = RawConnection::connect(&root).await;
    let (_nonce, answer) = second_raw.hello(&second_identity).await;
    let second_server_nonce = match answer {
        wire::ServerFrame::Unpaired { server_nonce, .. } => server_nonce,
        other => panic!("unexpected handshake: {other:?}"),
    };
    second_raw
        .send(&wire::ClientFrame::Pair {
            server_nonce: second_server_nonce,
            client_id: second_identity.client_id().to_owned(),
            secret: second_identity.secret_hex().to_owned(),
            label: "second".to_owned(),
            kind: "mcp".to_owned(),
        })
        .await;
    match second_raw.recv().await.expect("busy") {
        wire::ServerFrame::Bye { error } => assert_eq!(error.code(), codes::PAIRING_BUSY),
        other => panic!("a second pending pairing must be refused: {other:?}"),
    }

    // The user declines the first request; the waiting client learns the verdict.
    let report = host.console.deny();
    assert!(report.contains("已拒绝"), "{report}");
    match first_raw.recv().await.expect("verdict") {
        wire::ServerFrame::PairState {
            state: taovm_control::PairState::Denied,
        } => {}
        other => panic!("unexpected verdict: {other:?}"),
    }

    stop_host(host).await;
}

/// Every poll has a reply. Disabling keeps its terminal reason across a
/// re-enable, and a disconnected retry releases the slot and invalidates its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_poll_reports_disable_and_discards_disconnected_requests() {
    let root = TempRoot::new("pairing-poll-terminal");
    let host = start_host(&root).await;
    let identity = create_identity(&root, "mcp-poller", identity::KIND_MCP).expect("identity");
    let mut first = RawConnection::connect(&root).await;
    let first_code = first.begin_pairing(&identity).await;
    first.assert_pairing_pending().await;
    first.assert_pairing_pending().await;
    host.console.disable();
    host.console.enable();
    assert!(!host.console.approve_feedback(&first_code).ok);
    match first.recv().await {
        Some(wire::ServerFrame::Bye { error }) => {
            assert_eq!(error.code(), codes::AI_CONTROL_STOPPED)
        }
        _ => panic!("disabled pairing must end with AI_CONTROL_STOPPED"),
    }

    let mut retry = RawConnection::connect(&root).await;
    let retry_code = retry.begin_pairing(&identity).await;
    retry.assert_pairing_pending().await;
    drop(retry);
    tokio::time::timeout(Duration::from_secs(3), async {
        while host.console.snapshot().pending_pairing.is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("disconnect releases the pending slot");
    assert!(!host.console.approve_feedback(&retry_code).ok);
    assert_eq!(host.console.snapshot().paired_clients, 0);

    stop_host(host).await;
}

/// Wrong codes are counted; three of them invalidate the request and the waiting
/// client learns why (PAIRING_FAILED), not just "denied".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_code_attempts_are_limited() {
    let root = TempRoot::new("pairing-attempts");
    let host = start_host(&root).await;

    let identity = create_identity(&root, "limited", identity::KIND_CLI).expect("identity");
    let mut raw = RawConnection::connect(&root).await;
    let (_nonce, answer) = raw.hello(&identity).await;
    let server_nonce = match answer {
        wire::ServerFrame::Unpaired { server_nonce, .. } => server_nonce,
        other => panic!("unexpected handshake: {other:?}"),
    };
    raw.send(&wire::ClientFrame::Pair {
        server_nonce,
        client_id: identity.client_id().to_owned(),
        secret: identity.secret_hex().to_owned(),
        label: "limited".to_owned(),
        kind: "cli".to_owned(),
    })
    .await;
    let code = match raw.recv().await.expect("pending") {
        wire::ServerFrame::PairPending { code, .. } => code,
        other => panic!("unexpected pairing answer: {other:?}"),
    };
    assert_eq!(code.len(), 9);

    // Three wrong codes invalidate the request. The manager keeps working: the
    // pending slot is released and a later approval has nothing to approve.
    for attempt in 1..=3 {
        let report = host.console.approve("AAAA-AAAA");
        if attempt < 3 {
            assert!(report.contains("配对码不正确"), "{report}");
        } else {
            assert!(report.contains("请求已作废"), "{report}");
        }
    }
    assert!(host.console.approve(&code).contains("没有等待批准"));

    match raw.recv().await.expect("verdict") {
        wire::ServerFrame::PairState {
            state: taovm_control::PairState::Denied,
        } => {}
        other => panic!("unexpected verdict: {other:?}"),
    }
    match raw.recv().await.expect("bye") {
        wire::ServerFrame::Bye { error } => assert_eq!(error.code(), codes::PAIRING_FAILED),
        other => panic!("unexpected close: {other:?}"),
    }

    stop_host(host).await;
}

/// Backend used to test cancellation of a write without an engine.
///
/// It performs exactly the sequence the real use case performs: enter the work,
/// check the caller's token, and only then commit. Two signals remove every timing
/// assumption from the tests:
///
/// * `started` fires once the request is inside the backend (so the test can act
///   while the request is provably in flight, instead of sleeping);
/// * the backend then blocks until the test releases it, so the in-flight entry
///   cannot disappear before the test observes it, and the commit decision stays
///   deterministic.
///
/// A bounded wait replaces an unbounded one so a panicking test cannot leave a
/// blocking thread behind and hang the runtime shutdown.
struct SlowWriteBackend {
    committed: Arc<Mutex<bool>>,
    started: tokio::sync::mpsc::UnboundedSender<()>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
    /// 快照相关的可观测状态（受理、终态、策略停止与取消的记录）。
    snap: Arc<SnapshotProbe>,
}

/// 快照取消请求来自哪个入口。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CancelKind {
    Task,
    Run,
}

/// 快照探针：用例用它准备“正在复制”的事实，并断言哪个策略事件停了几条运行。
#[derive(Default)]
struct SnapshotProbe {
    /// 每次 `snapshot_stop_control_runs` 收到的客户端过滤条件（`None` = 全部）。
    stops: Mutex<Vec<Option<String>>>,
    /// 每次取消走的是哪个入口（控制 vs 工作台）。
    cancels: Mutex<Vec<CancelKind>>,
    running: Mutex<Option<SnapshotTaskStatus>>,
    last: Mutex<Option<SnapshotRunOutcome>>,
    readiness: Mutex<Option<SnapshotReadiness>>,
    library: Mutex<Option<SnapshotLibrary>>,
    /// 伪后端的机器列表：`snapshot_list` 先按 id 找机器，空列表会变成 NOT_FOUND。
    machines: Mutex<Vec<Machine>>,
    /// 每次受理收到的客户端标识（`None` = 无声明）。
    started_clients: Mutex<Vec<Option<String>>>,
    /// 文件操作收到的（操作名, 调用方标识）；验证读操作也保留真实 owner。
    file_callers: Mutex<Vec<(String, String)>>,
    /// 克隆受理收到的请求，用于确认控制入口没有改写来源/确认字段。
    clone_requests: Mutex<Vec<taovm_application::SnapshotCloneRequest>>,
    /// 本进程内的运行序号（与真登记表一样接受时分配）。
    next_task: std::sync::atomic::AtomicU64,
    /// 受理时记录的客户端（模拟登记表的归属；`running` 本身不带客户端）。
    running_client: Mutex<Option<String>>,
    /// 下一次控制取消前是否先把当前运行换成一个新 `task_id`（模拟“观察后换代”）。
    swap_on_cancel: std::sync::atomic::AtomicBool,
    /// P16：伪执行面的“用户接管”状态（模拟 HostExecPlane 的 taken_over）。
    /// 只有 `guest_exec_takeover` 会置位，`guest_exec_stop_client` 不得置位。
    guest_taken_over: std::sync::atomic::AtomicBool,
    /// 每次 `guest_exec_stop_client` 收到的过滤条件（`None` = 全部）。
    guest_stops: Mutex<Vec<Option<String>>>,
    /// `guest_exec_takeover` 被调用的次数。
    guest_takeovers: std::sync::atomic::AtomicU64,
    /// `guest_exec_resume_all` 被调用的次数。
    guest_resumes: std::sync::atomic::AtomicU64,
    /// P16 策略竞态回归：伪执行面的终端表（最新在后）。
    guest_terminals: Mutex<Vec<taovm_application::GuestExecTerminal>>,
    /// 伪执行面调用事件顺序日志，给确定性互斥测试核对“扫描在后/提交在前”。
    guest_events: Mutex<Vec<String>>,
    /// `guest_exec_submit` 进入后端次数（含被闸门挡住的调用）。
    guest_submit_calls: std::sync::atomic::AtomicU64,
    /// `guest_exec_write` 进入后端次数。
    guest_write_calls: std::sync::atomic::AtomicU64,
    /// 伪执行面终端标识分配器。
    guest_next_terminal: std::sync::atomic::AtomicU64,
    /// 可控阻塞闸：分别用于让提交/写入停在后端临界区内。
    guest_submit_gate: Mutex<Option<ProbeGate>>,
    guest_write_gate: Mutex<Option<ProbeGate>>,
    /// 文件写入闸门与事件序列：验证慢来宾轮询下策略变更不再等待文件等待阶段。
    file_write_gate: Mutex<Option<ProbeGate>>,
    file_events: Mutex<Vec<String>>,
    file_write_calls: std::sync::atomic::AtomicU64,
    /// 模拟策略事件已将已派发的文件操作标为终态（结果不确定）。
    file_stopped: std::sync::atomic::AtomicBool,
    /// 发现清单回归：伪执行面是否断连（默认连接，保持旧用例语义）。
    guest_disconnected: std::sync::atomic::AtomicBool,
    /// 发现清单回归：伪执行面是否演示“来宾未协商 guest_exec”。
    guest_capability_missing: std::sync::atomic::AtomicBool,
    /// `snapshot_observation` 的调用次数。`snapshot_list` 必须只读一次：两次读取会
    /// 在“上一条结束、下一条受理”的窗口里把两次不同的运行拼在同一个响应里。
    observation_calls: std::sync::atomic::AtomicU64,
    /// 发现清单回归：伪文件面是否断连（默认连接，共享同一 Tools 会话语义）。
    guest_file_disconnected: std::sync::atomic::AtomicBool,
    /// 发现清单回归：伪文件面是否演示“来宾未协商 guest_files”。
    guest_file_capability_missing: std::sync::atomic::AtomicBool,
    /// `vm_restart` 进入伪后端的次数与收到的持有人标签。
    restart_calls: std::sync::atomic::AtomicU64,
    restart_holder: Mutex<Option<String>>,
    /// 可配置的重启结果；未设置时返回 fake_unused，避免未覆盖用例误以为成功。
    restart_result: Mutex<Option<ControlResult>>,
    /// `runtime_list` 的元数据夹具；可包含宿主路径以验证响应不会回传。
    runtime_registrations: Mutex<Vec<RuntimeRegistration>>,
    /// `vm_logs` / `vm_diagnose` 的活动记录夹具。
    activity: Mutex<Vec<ActivityRecord>>,
    /// `tools_status` 的互通快照夹具；可包含敏感字段以验证裁剪。
    guest_interop: Mutex<Option<GuestInteropSnapshot>>,
    /// 记录控制面是否误用带收敛副作用的旧互通入口。
    guest_interop_calls: std::sync::atomic::AtomicU64,
    guest_interop_read_only_calls: std::sync::atomic::AtomicU64,
    /// `network_get` 的转发报告夹具；可包含宿主路径以验证脱敏。
    port_report: Mutex<Option<PortForwardReportView>>,
    /// `vm_diagnose` 的运行时状态夹具。
    machine_runtime: Mutex<Option<MachineRuntimeStatus>>,
}

/// 伪后端可控阻塞闸：进入后通知测试并等待释放。
///
/// 释放等待有 10 秒兜底上界：测试 panic 时不会把后台线程永久钉住而阻止运行时
/// 退出；测试正常路径在收到 entered 后才释放，因此不靠 sleep 猜测时序。
struct ProbeGate {
    entered: tokio::sync::mpsc::UnboundedSender<()>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

/// 测试侧闸门句柄。
struct GateHandle {
    entered: tokio::sync::mpsc::UnboundedReceiver<()>,
    release: std::sync::mpsc::Sender<()>,
}

impl GateHandle {
    /// 等到后端确实进入被闸门覆盖的临界区。
    async fn wait_entered(&mut self) {
        tokio::time::timeout(Duration::from_secs(10), self.entered.recv())
            .await
            .expect("the gated backend call must enter")
            .expect("entered channel is open");
    }

    /// 放行被阻塞的后端调用。
    fn release(&self) {
        let _ = self.release.send(());
    }
}

/// 构造一对闸门与测试句柄。
fn probe_gate() -> (ProbeGate, GateHandle) {
    let (entered_tx, entered_rx) = tokio::sync::mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    (
        ProbeGate {
            entered: entered_tx,
            release: Mutex::new(release_rx),
        },
        GateHandle {
            entered: entered_rx,
            release: release_tx,
        },
    )
}

impl ProbeGate {
    /// 通知测试进入临界区，然后阻塞到测试释放。
    fn pass(&self) {
        let _ = self.entered.send(());
        if let Ok(release) = self.release.lock() {
            let _ = release.recv_timeout(Duration::from_secs(10));
        }
    }
}

impl SnapshotProbe {
    /// 记录一条伪执行面事件。
    fn guest_event(&self, event: &str) {
        self.guest_events
            .lock()
            .expect("guest events")
            .push(event.to_owned());
    }

    /// 设置伪执行面是否已连接；连接恢复时同时清除未协商标记，模拟重新握手成功。
    fn set_guest_connected(&self, connected: bool) {
        self.guest_disconnected
            .store(!connected, std::sync::atomic::Ordering::SeqCst);
        self.guest_file_disconnected
            .store(!connected, std::sync::atomic::Ordering::SeqCst);
        if connected {
            self.guest_capability_missing
                .store(false, std::sync::atomic::Ordering::SeqCst);
            self.guest_file_capability_missing
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// 模拟来宾未协商 `guest_exec`：会话在但执行面未绑定，状态应带
    /// `exec_capability_missing` 且 `connected=false`。
    fn set_guest_capability_missing(&self) {
        self.guest_disconnected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.guest_capability_missing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.guest_file_disconnected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.guest_file_capability_missing
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// 只改变文件面的协商结果，用于证明 `available_now` 分别看各自的协商能力。
    fn set_guest_file_capability_missing(&self) {
        self.guest_file_disconnected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.guest_file_capability_missing
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// 恢复文件面已连接状态，供测试在同一条机器上交替核对。
    fn set_guest_file_connected(&self) {
        self.guest_file_disconnected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.guest_file_capability_missing
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// 当前伪执行面事件序列。
    fn guest_events(&self) -> Vec<String> {
        self.guest_events.lock().expect("guest events").clone()
    }

    /// 当前伪执行面终端表。
    fn guest_terminals(&self) -> Vec<taovm_application::GuestExecTerminal> {
        self.guest_terminals
            .lock()
            .expect("guest terminals")
            .clone()
    }

    /// 安装提交闸门；下一次提交在后端内部阻塞到释放。
    fn arm_guest_submit_gate(&self) -> GateHandle {
        let (gate, handle) = probe_gate();
        *self.guest_submit_gate.lock().expect("submit gate") = Some(gate);
        handle
    }

    /// 安装 stdin 写入闸门。
    fn arm_guest_write_gate(&self) -> GateHandle {
        let (gate, handle) = probe_gate();
        *self.guest_write_gate.lock().expect("write gate") = Some(gate);
        handle
    }

    /// 安装文件写入闸门；下一次写入在后端内部阻塞到释放。
    fn arm_file_write_gate(&self) -> GateHandle {
        let (gate, handle) = probe_gate();
        *self.file_write_gate.lock().expect("file write gate") = Some(gate);
        handle
    }

    /// 取出并进入已安装的文件写入闸门（一次性）。
    fn pass_file_write_gate(&self) {
        let gate = self.file_write_gate.lock().expect("file write gate").take();
        if let Some(gate) = gate {
            gate.pass();
        }
    }

    /// 记录一条伪文件面事件。
    fn file_event(&self, event: &str) {
        self.file_events
            .lock()
            .expect("file events")
            .push(event.to_owned());
    }

    /// 当前伪文件面事件序列。
    fn file_events(&self) -> Vec<String> {
        self.file_events.lock().expect("file events").clone()
    }

    /// 取出并进入已安装的提交闸门（一次性）。
    fn pass_guest_submit_gate(&self) {
        let gate = self.guest_submit_gate.lock().expect("submit gate").take();
        if let Some(gate) = gate {
            gate.pass();
        }
    }

    /// 取出并进入已安装的写入闸门（一次性）。
    fn pass_guest_write_gate(&self) {
        let gate = self.guest_write_gate.lock().expect("write gate").take();
        if let Some(gate) = gate {
            gate.pass();
        }
    }

    /// 把一个终端从 Queued 变为 Running（写入测试前模拟来宾已确认开始）。
    fn mark_guest_running(&self, terminal: &str) {
        if let Some(view) = self
            .guest_terminals
            .lock()
            .expect("guest terminals")
            .iter_mut()
            .find(|view| view.terminal == terminal)
        {
            view.phase = taovm_application::GuestExecPhase::Running;
        }
    }

    /// 把仍存活（Queued/Running）的终端收敛到指定终态；返回受影响数量。
    fn finish_live_guest_terminals(&self, phase: taovm_application::GuestExecPhase) -> usize {
        let mut count = 0;
        for view in self
            .guest_terminals
            .lock()
            .expect("guest terminals")
            .iter_mut()
        {
            if !view.phase.is_terminal() {
                view.phase = phase;
                view.code = Some(
                    match phase {
                        taovm_application::GuestExecPhase::Cancelled => "exec_cancelled",
                        taovm_application::GuestExecPhase::TakenOver => "exec_user_takeover",
                        _ => "exec_cancelled",
                    }
                    .to_owned(),
                );
                count += 1;
            }
        }
        count
    }

    /// 策略停时登记过的客户端过滤条件。
    fn stops(&self) -> Vec<Option<String>> {
        self.stops.lock().expect("stops").clone()
    }

    /// 取消走过的入口。
    fn cancels(&self) -> Vec<CancelKind> {
        self.cancels.lock().expect("cancels").clone()
    }

    /// 当前“正在复制”的事实（`None` 表示没在跑）。
    fn running(&self) -> Option<SnapshotTaskStatus> {
        self.running.lock().expect("running").clone()
    }

    /// 一次成对读取：与真实登记表一样由同一次调用返回 running 与 last。
    ///
    /// 伪后端不证明登记表本身的原子性（那由管理器的登记表用例覆盖），它只证明
    /// **调用方只调用了一次**：如果 `snapshot_list` 拆成两次查询，计数会变成 2。
    fn observation(&self) -> SnapshotObservation {
        self.observation_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        SnapshotObservation {
            running: self.running.lock().expect("running").clone(),
            last: self.last.lock().expect("last").clone(),
        }
    }

    /// `snapshot_observation` 被调用了几次。
    fn observation_calls(&self) -> u64 {
        self.observation_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// 当前运行归属的客户端。
    fn running_client(&self) -> Option<String> {
        self.running_client.lock().expect("running client").clone()
    }

    /// 下一次控制取消前把当前运行换成一个新 `task_id`。
    fn swap_task_before_next_cancel(&self, enabled: bool) {
        self.swap_on_cancel
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
    }

    /// 受理时收到的客户端标识。
    fn started_clients(&self) -> Vec<Option<String>> {
        self.started_clients
            .lock()
            .expect("started clients")
            .clone()
    }

    /// 克隆受理收到的请求。
    fn clone_requests(&self) -> Vec<taovm_application::SnapshotCloneRequest> {
        self.clone_requests.lock().expect("clone requests").clone()
    }

    /// 文件操作收到的调用方记录。
    fn file_callers(&self) -> Vec<(String, String)> {
        self.file_callers.lock().expect("file callers").clone()
    }

    /// 分配一个运行序号。
    fn next_task_id(&self) -> taovm_application::SnapshotRunId {
        taovm_application::SnapshotRunId::from_counter(
            self.next_task
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1,
        )
    }
}

/// Test-side handles for one [`SlowWriteBackend`].
struct SlowWriteControl {
    committed: Arc<Mutex<bool>>,
    started: tokio::sync::mpsc::UnboundedReceiver<()>,
    release: std::sync::mpsc::Sender<()>,
}

impl SlowWriteControl {
    /// Wait until the write has entered the backend.
    ///
    /// This is the synchronization point the disconnect test needs: only after
    /// it returns is the request certainly dispatched and registered, so closing
    /// the connection cannot race with the handshake or the request read.
    async fn wait_started(&mut self) {
        tokio::time::timeout(Duration::from_secs(10), self.started.recv())
            .await
            .expect("the write must reach the backend")
            .expect("started signal channel is open");
    }

    /// Let the backend continue to its token check.
    fn release(&self) {
        let _ = self.release.send(());
    }
}

/// Build a backend plus the control handles for one test.
///
/// The release channel is bounded by a timeout inside the backend. A test that
/// panics before releasing therefore delays cleanup by at most that timeout
/// instead of blocking the tokio runtime forever.
fn slow_write_backend() -> (Arc<SlowWriteBackend>, SlowWriteControl) {
    let (backend, _probe, control) = snapshot_backend();
    (backend, control)
}

/// 与 [`slow_write_backend`] 相同，但把快照探针交给用例。
///
/// 两个构造函数共用一份装配：快照用例不应该为了多一个句柄而复制一遍假后端。
fn snapshot_backend() -> (Arc<SlowWriteBackend>, Arc<SnapshotProbe>, SlowWriteControl) {
    let committed = Arc::new(Mutex::new(false));
    let (started_tx, started_rx) = tokio::sync::mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let probe = Arc::new(SnapshotProbe::default());
    (
        Arc::new(SlowWriteBackend {
            committed: committed.clone(),
            started: started_tx,
            release: Mutex::new(release_rx),
            snap: probe.clone(),
        }),
        probe,
        SlowWriteControl {
            committed,
            started: started_rx,
            release: release_tx,
        },
    )
}

impl SlowWriteBackend {
    /// 生成/返回互通快照夹具；两个入口共用，避免夹具行为分叉。
    fn guest_interop_fixture(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        if let Some(snapshot) = self
            .snap
            .guest_interop
            .lock()
            .expect("guest interop")
            .clone()
        {
            return Ok(snapshot);
        }
        let machine = self
            .snap
            .machines
            .lock()
            .expect("machines")
            .iter()
            .find(|machine| machine.id() == id)
            .cloned()
            .ok_or_else(|| {
                ServiceError::new(ServiceErrorCode::NotFound, format!("找不到虚拟机 {id}"))
            })?;
        Ok(GuestInteropSnapshot {
            machine_id: id,
            machine_name: machine.name().as_str().to_owned(),
            lifecycle: machine.state(),
            observation_confirmed: machine
                .session()
                .is_some_and(taovm_domain::RunSession::is_verified),
            channel: GuestChannelStatus::default(),
            blockers: Vec::new(),
            text: GuestTextStatus::default(),
            image: GuestImageStatus::default(),
            bootstrap: GuestBootstrap {
                family: machine.spec().guest.family,
                steps: Vec::new(),
            },
            notes: Vec::new(),
            can_begin_pairing: false,
        })
    }

    /// 取消回执：基于当前登记的任务生成，绝不伪造“已取消完成”。
    fn cancel_status(&self, id: MachineId, origin: SnapshotOrigin) -> SnapshotTaskStatus {
        let mut status = self.snap.running().unwrap_or_else(|| {
            SnapshotTaskStatus::accepted(
                self.snap.next_task_id(),
                id,
                origin,
                None,
                Timestamp::from_millis(7),
            )
        });
        status.cancel_requested = true;
        status
    }

    /// Announce the entry, wait for the test to act, then honour the token before
    /// committing. The wait is a real use-case pause (not a sleep used as
    /// synchronization): the test decides when the backend may proceed, and the
    /// token decides whether it may commit.
    fn finish_write(&self, cancel: &CancelToken) -> Result<(), ServiceError> {
        let _ = self.started.send(());
        if let Ok(release) = self.release.lock() {
            // The sender is dropped when the test ends; either outcome is fine, the
            // token check below is what matters. The timeout only prevents an
            // abandoned blocking thread from hanging runtime shutdown.
            let _ = release.recv_timeout(Duration::from_secs(10));
        }
        cancel.check()?;
        *self.committed.lock().expect("committed flag") = true;
        Ok(())
    }
}

/// Error returned by fake methods this test does not exercise.
///
/// Returning an explicit "not used" error keeps a wrong call visible instead of
/// silently pretending to succeed.
fn fake_unused(method: &str) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::Internal,
        format!("fake backend: {method} is not used by this test"),
    )
}

impl WorkbenchBackend for SlowWriteBackend {
    /// The fake backend reports platform facts the channel echoes back; no machine
    /// state is involved.
    fn host_platform(&self) -> HostPlatform {
        HostPlatform::WindowsX64
    }

    /// Not displayed by these tests; a fixed label is enough.
    fn data_root_display(&self) -> String {
        "[fake]".to_owned()
    }

    /// No recovery findings in a fake host.
    fn startup_notices(&self) -> Vec<String> {
        Vec::new()
    }

    /// 快照库/终态/机器都来自探针；默认空列表，其他用例行为不变。
    fn list_machines(&self) -> Result<MachineList, ServiceError> {
        Ok(MachineList {
            machines: self.snap.machines.lock().expect("machines").clone(),
            issues: Vec::new(),
        })
    }

    /// 伪活动记录：只返回显式夹具，最对最新顺序不反向处理（真实管理器新到旧）。
    fn machine_activity(&self, id: MachineId) -> Result<Vec<ActivityRecord>, ServiceError> {
        Ok(self
            .snap
            .activity
            .lock()
            .expect("activity")
            .iter()
            .filter(|record| record.machine_id == Some(id))
            .cloned()
            .collect())
    }

    /// 发现清单需要稳定的引擎可用事实；Windows x64 仿真后端声明已接入。
    fn engine_availability(&self) -> taovm_application::EngineAvailability {
        taovm_application::EngineAvailability {
            available: true,
            message: "测试后端已接入引擎".to_owned(),
            hint: None,
        }
    }

    /// The write under test: enter, wait for the test, check the token, commit.
    fn create_machine_cancellable(
        &self,
        spec: MachineSpec,
        cancel: &CancelToken,
    ) -> Result<Machine, ServiceError> {
        self.finish_write(cancel)?;
        Machine::create(
            MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .map_err(ServiceError::from)
    }

    fn rename_machine(
        &self,
        _id: MachineId,
        _expected_revision: u64,
        _name: MachineName,
    ) -> Result<UpdateResult, ServiceError> {
        Err(fake_unused("rename_machine"))
    }

    fn update_config_cancellable(
        &self,
        _id: MachineId,
        _expected_revision: u64,
        _changes: Vec<taovm_domain::ConfigChange>,
        _cancel: &CancelToken,
    ) -> Result<UpdateResult, ServiceError> {
        Err(fake_unused("update_config_cancellable"))
    }

    /// 放弃待应用更改不在这些用例范围：显式返回“未使用”，而不是假装成功，
    /// 以免以后有人在假后端上误以为该路径已被覆盖。
    fn discard_pending(
        &self,
        _id: MachineId,
        _expected_revision: u64,
    ) -> Result<UpdateResult, ServiceError> {
        Err(fake_unused("discard_pending"))
    }

    fn start_machine_cancellable(
        &self,
        _id: MachineId,
        _expected_revision: u64,
        _holder: taovm_domain::ClientHolder,
        _cancel: &CancelToken,
    ) -> Result<StartResult, ServiceError> {
        Err(fake_unused("start_machine_cancellable"))
    }

    fn stop_machine_cancellable(
        &self,
        _id: MachineId,
        _expected_generation: u64,
        _holder: taovm_domain::ClientHolder,
        _cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        Err(fake_unused("stop_machine_cancellable"))
    }

    fn pause_machine_cancellable(
        &self,
        _id: MachineId,
        _holder: taovm_domain::ClientHolder,
        _cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        Err(fake_unused("pause_machine_cancellable"))
    }

    fn resume_machine_cancellable(
        &self,
        _id: MachineId,
        _holder: taovm_domain::ClientHolder,
        _cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        Err(fake_unused("resume_machine_cancellable"))
    }

    fn observe_machine(&self, _id: MachineId) -> Result<ObservationResult, ServiceError> {
        Err(fake_unused("observe_machine"))
    }

    /// 资源采样不在该假后端的用例范围：显式返回“未使用”，而不是空缓存
    /// （空缓存会让 `vm_metrics` 看起来像“没有会话”，掩盖接线遗漏）。
    fn refresh_machine_metrics(&self, _foreground: bool) -> Result<(), ServiceError> {
        Err(fake_unused("refresh_machine_metrics"))
    }

    fn machine_metrics(
        &self,
        _id: MachineId,
    ) -> Result<Option<taovm_application::MachineMetrics>, ServiceError> {
        Err(fake_unused("machine_metrics"))
    }

    fn request_cancel_operation_cancellable(
        &self,
        _id: MachineId,
        _expected_revision: u64,
        _operation: taovm_domain::OperationId,
        _cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        Err(fake_unused("request_cancel_operation_cancellable"))
    }

    fn load_preferences(&self) -> Result<WorkbenchPreferences, StoreError> {
        Ok(WorkbenchPreferences::default())
    }

    fn save_preferences(&self, _preferences: &WorkbenchPreferences) -> Result<(), StoreError> {
        Ok(())
    }

    fn diagnostics(&self) -> Result<WorkspaceDiagnostics, StoreError> {
        Ok(WorkspaceDiagnostics {
            schema_version: 1,
            journal_mode: "wal".to_owned(),
            machine_count: 0,
            runtime_count: 0,
            quick_check: "ok".to_owned(),
        })
    }

    fn probe_host_environment(
        &self,
        _request: HostProbeRequest,
        _cancel: &CancelToken,
    ) -> Result<HostReport, ServiceError> {
        Err(fake_unused("probe_host_environment"))
    }

    // P08/P09/P07 surfaces are not exercised by this fake. They are explicit
    // refusals instead of plausible answers, so a future test cannot mistake a
    // default for a real capability.
    fn inspect_runtime_source(
        &self,
        _source_dir: &str,
    ) -> Result<taovm_application::RuntimeInspection, ServiceError> {
        Err(fake_unused("inspect_runtime_source"))
    }

    fn import_runtime(
        &self,
        _request: taovm_application::RuntimeImportRequest,
        _cancel: &CancelToken,
    ) -> Result<taovm_application::RuntimeRegistration, ServiceError> {
        Err(fake_unused("import_runtime"))
    }

    fn registered_runtimes(
        &self,
    ) -> Result<Vec<taovm_application::RuntimeRegistration>, ServiceError> {
        Ok(self
            .snap
            .runtime_registrations
            .lock()
            .expect("runtime registrations")
            .clone())
    }

    fn machine_runtime_status(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::MachineRuntimeStatus, ServiceError> {
        if let Some(status) = self
            .snap
            .machine_runtime
            .lock()
            .expect("machine runtime")
            .clone()
        {
            return Ok(status);
        }
        Ok(taovm_application::MachineRuntimeStatus {
            bound: false,
            runtime_id: None,
            runtime_label: None,
            manifest_sha256: None,
            install_rel: None,
            runtime_present: false,
            manifest_matches: false,
            engine_hash_matches: false,
            firmware_matches: false,
            firmware_label: "未绑定".to_owned(),
            ready: false,
            blockers: vec![format!("虚拟机 {id} 尚未绑定运行时")],
            notes: Vec::new(),
        })
    }

    fn bind_machine_runtime(
        &self,
        _id: MachineId,
        _expected_revision: u64,
        _runtime_id: taovm_domain::RuntimeId,
        _user_firmware_path: Option<String>,
        _allow_rebind: bool,
    ) -> Result<Machine, ServiceError> {
        Err(fake_unused("bind_machine_runtime"))
    }

    fn run_diskless_qmp_check(
        &self,
        _id: MachineId,
        _cancel: &CancelToken,
    ) -> Result<taovm_application::DisklessCheckResult, ServiceError> {
        Err(fake_unused("run_diskless_qmp_check"))
    }

    fn restore_preflight(
        &self,
        _request: taovm_application::RestorePreflightRequest,
        _cancel: &CancelToken,
    ) -> Result<taovm_application::RestorePreflightResult, ServiceError> {
        Err(fake_unused("restore_preflight"))
    }

    fn prepare_restore(
        &self,
        _request: taovm_application::RestorePreflightRequest,
        _cancel: &CancelToken,
        _observer: Arc<dyn taovm_application::RestorePrepareObserver>,
    ) -> Result<taovm_application::RestorePrepareResult, ServiceError> {
        Err(fake_unused("prepare_restore"))
    }

    fn restore_preparation(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::RestorePreparationStatus, ServiceError> {
        Err(fake_unused("restore_preparation"))
    }

    fn restore_install_status(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::RestoreInstallStatus, ServiceError> {
        Err(fake_unused("restore_install_status"))
    }

    fn run_restore_install(
        &self,
        _request: taovm_application::RestoreInstallRequest,
        _cancel: &CancelToken,
        _observer: Arc<dyn taovm_application::RestoreInstallObserver>,
    ) -> Result<taovm_application::RestoreInstallResult, ServiceError> {
        Err(fake_unused("run_restore_install"))
    }

    fn abandon_restore_launch(
        &self,
        _request: taovm_application::RestoreLaunchAbandonRequest,
        _cancel: &CancelToken,
    ) -> Result<taovm_application::RestoreInstallStatus, ServiceError> {
        Err(fake_unused("abandon_restore_launch"))
    }

    fn image_library(&self) -> Result<taovm_application::ImageLibraryView, ServiceError> {
        Err(fake_unused("image_library"))
    }

    fn image_usage(&self) -> Result<Vec<taovm_application::ImageUsage>, ServiceError> {
        Err(fake_unused("image_usage"))
    }

    fn import_image(
        &self,
        _request: taovm_application::ImageImportRequest,
        _cancel: &CancelToken,
        _observer: Arc<dyn taovm_application::ImageImportObserver>,
    ) -> Result<taovm_application::ImageImportResult, ServiceError> {
        Err(fake_unused("import_image"))
    }

    fn scan_image_directory(
        &self,
        _directory: &str,
    ) -> Result<taovm_application::ImageScanResult, ServiceError> {
        Err(fake_unused("scan_image_directory"))
    }

    fn relocate_image(
        &self,
        _reference_id: i64,
        _new_path: &str,
    ) -> Result<taovm_application::ImageRecord, ServiceError> {
        Err(fake_unused("relocate_image"))
    }

    fn verify_image(
        &self,
        _reference_id: i64,
        _expected_sha256: Option<String>,
        _cancel: &CancelToken,
        _observer: Arc<dyn taovm_application::ImageImportObserver>,
    ) -> Result<taovm_application::ImageRecord, ServiceError> {
        Err(fake_unused("verify_image"))
    }

    fn remove_image(&self, _reference_id: i64) -> Result<(), ServiceError> {
        Err(fake_unused("remove_image"))
    }

    /// P10d/P12/P13/P14 surfaces. This fake predates them and is only used for
    /// cancellation and handshake tests, so every one is an explicit refusal. They
    /// are implemented rather than defaulted so a future test cannot mistake a
    /// default for a real capability, and so adding a required method to the trait
    /// breaks this fake at compile time instead of silently changing behaviour.
    fn network_scope(&self) -> taovm_application::NetworkScope {
        taovm_application::NetworkScope::nat_only()
    }

    fn restart_machine(&self, id: MachineId) -> Result<ControlResult, ServiceError> {
        let holder =
            ClientHolder::new(ClientKind::Desktop, "测试工作台").map_err(ServiceError::from)?;
        self.restart_machine_cancellable(id, holder, &CancelToken::new())
    }

    /// 记录控制通道传入的持有人与调用次数；只有测试显式放置结果时才成功。
    fn restart_machine_cancellable(
        &self,
        _id: MachineId,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        cancel.check()?;
        self.snap
            .restart_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.snap.restart_holder.lock().expect("restart holder") = Some(holder.label);
        match self
            .snap
            .restart_result
            .lock()
            .expect("restart result")
            .clone()
        {
            Some(result) => Ok(result),
            None => Err(fake_unused("restart_machine")),
        }
    }

    fn recover_machine(&self, _id: MachineId) -> Result<Machine, ServiceError> {
        Err(fake_unused("recover_machine"))
    }

    fn abandon_unconfirmed_run(
        &self,
        _id: MachineId,
        _confirmed: bool,
    ) -> Result<Machine, ServiceError> {
        Err(fake_unused("abandon_unconfirmed_run"))
    }

    /// 这套控制通道写入夹具没有本地控制台会话。
    fn has_live_console(&self, _id: MachineId) -> bool {
        false
    }

    fn console_status(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::ConsoleSessionStatus, ServiceError> {
        Err(fake_unused("console_status"))
    }

    fn console_frame(
        &self,
        _id: MachineId,
        _expected_session: u64,
        _after_seq: u64,
        _timeout_ms: u64,
    ) -> Result<Option<taovm_application::ConsoleFrame>, ServiceError> {
        Err(fake_unused("console_frame"))
    }

    fn console_control(
        &self,
        _id: MachineId,
        _expected_session: u64,
        _control: taovm_application::ConsoleControl,
    ) -> Result<taovm_application::ConsoleControlResult, ServiceError> {
        Err(fake_unused("console_control"))
    }

    fn console_request_stop(
        &self,
        _id: MachineId,
        _expected_session: u64,
    ) -> Result<taovm_application::ConsoleSessionStatus, ServiceError> {
        Err(fake_unused("console_request_stop"))
    }

    fn image_download_partial(
        &self,
        _request: &taovm_application::ImageDownloadRequest,
    ) -> Result<Option<u64>, ServiceError> {
        Err(fake_unused("image_download_partial"))
    }

    fn image_download_status(
        &self,
        _request: &taovm_application::ImageDownloadRequest,
    ) -> Result<Option<taovm_application::ImageDownloadStatus>, ServiceError> {
        Err(fake_unused("image_download_status"))
    }

    fn download_image(
        &self,
        _request: &taovm_application::ImageDownloadRequest,
        _pause: &CancelToken,
        _cancel: &CancelToken,
        _observer: Arc<dyn taovm_application::ImageDownloadObserver>,
    ) -> Result<taovm_application::ImageDownloadOutcome, ServiceError> {
        Err(fake_unused("download_image"))
    }

    fn discard_image_download(
        &self,
        _request: &taovm_application::ImageDownloadRequest,
    ) -> Result<(), ServiceError> {
        Err(fake_unused("discard_image_download"))
    }

    fn preserve_image_download(
        &self,
        _request: &taovm_application::ImageDownloadRequest,
    ) -> Result<Option<taovm_application::PreservedDownload>, ServiceError> {
        Err(fake_unused("preserve_image_download"))
    }

    fn guest_interop(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        self.snap
            .guest_interop_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.guest_interop_fixture(id)
    }

    /// 纯读取入口：与旧入口共用夹具，但单独计数，测试可证明只读诊断不触达旧路径。
    fn guest_interop_read_only(&self, id: MachineId) -> Result<GuestInteropReadOnly, ServiceError> {
        self.snap
            .guest_interop_read_only_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let snapshot = self.guest_interop_fixture(id)?;
        let binding_stale = snapshot
            .blockers
            .iter()
            .any(|blocker| blocker.code == GuestBlockerCode::ChannelBindingStale);
        let raw_exec = self.guest_exec_status(id)?;
        let raw_files = self.guest_file_status(id)?;
        let exec = if binding_stale {
            GuestExecStatus {
                enabled: raw_exec.enabled,
                connected: false,
                session_id: None,
                host_generation: None,
                taken_over: raw_exec.taken_over,
                live: 0,
                queued: 0,
                terminals: Vec::new(),
                last_error: raw_exec.last_error,
            }
        } else {
            raw_exec
        };
        let files = if binding_stale {
            GuestFileStatus {
                enabled: raw_files.enabled,
                connected: false,
                session_id: None,
                host_generation: None,
                queued: 0,
                live: 0,
                last_error: raw_files.last_error,
            }
        } else {
            raw_files
        };
        Ok(GuestInteropReadOnly {
            snapshot,
            exec,
            files,
            binding_stale,
        })
    }

    fn guest_begin_pairing(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::GuestPairingStarted, ServiceError> {
        Err(fake_unused("guest_begin_pairing"))
    }

    fn guest_cancel_pairing(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        Err(fake_unused("guest_cancel_pairing"))
    }

    fn guest_revoke(
        &self,
        _id: MachineId,
        _fingerprint: &str,
    ) -> Result<taovm_application::GuestRevokeResult, ServiceError> {
        Err(fake_unused("guest_revoke"))
    }

    fn guest_reconnect(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        Err(fake_unused("guest_reconnect"))
    }

    fn guest_reset_identity(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        Err(fake_unused("guest_reset_identity"))
    }

    /// Not used by the control-channel tests.
    fn guest_reset_channel_port(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        Err(fake_unused("guest_reset_channel_port"))
    }

    /// Not used by the control-channel tests.
    fn guest_approve_refresh(
        &self,
        _id: MachineId,
        _request_id: &str,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        Err(fake_unused("guest_approve_refresh"))
    }

    /// Not used by the control-channel tests.
    fn guest_reject_refresh(
        &self,
        _id: MachineId,
        _request_id: &str,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        Err(fake_unused("guest_reject_refresh"))
    }

    /// Not used by the control-channel tests.
    fn guest_restart_refresh(
        &self,
        _id: MachineId,
        _request_id: &str,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        Err(fake_unused("guest_restart_refresh"))
    }

    fn guest_stop(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::GuestInteropSnapshot, ServiceError> {
        Err(fake_unused("guest_stop"))
    }

    /// P11c/P14c 的转发报告与连接区域。未设置夹具时返回无运行证据的只读报告，
    /// 使 network_get/vm_diagnose 可测试且不伪造“已确认监听”。
    fn port_forward_report(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::PortForwardReportView, ServiceError> {
        if let Some(report) = self.snap.port_report.lock().expect("port report").clone() {
            return Ok(report);
        }
        let generation = self
            .snap
            .machines
            .lock()
            .expect("machines")
            .iter()
            .find(|machine| machine.id() == id)
            .and_then(|machine| machine.session_generation())
            .unwrap_or(0);
        Ok(PortForwardReportView {
            machine_id: id,
            generation,
            source: None,
            pid: None,
            process_start_time: None,
            rules: Vec::new(),
            facts: Vec::new(),
            missing: vec!["没有受控运行证据；不把当前配置当作已监听".to_owned()],
            state: PortForwardStateView::Unconfirmed,
            detail: "尚未观察本次启动的转发证据".to_owned(),
            checked_at: Timestamp::from_millis(1),
        })
    }

    fn ssh_connection(
        &self,
        _id: MachineId,
    ) -> Result<taovm_application::SshConnectionView, ServiceError> {
        Err(fake_unused("ssh_connection"))
    }

    fn save_ssh_connection(
        &self,
        _id: MachineId,
        _draft: taovm_application::ConnectionDraft,
    ) -> Result<taovm_application::SshConnectionView, ServiceError> {
        Err(fake_unused("save_ssh_connection"))
    }

    fn probe_ssh_connection(
        &self,
        _id: MachineId,
        _draft: taovm_application::ConnectionDraft,
        _cancel: &CancelToken,
    ) -> Result<taovm_application::SshConnectionView, ServiceError> {
        Err(fake_unused("probe_ssh_connection"))
    }

    fn confirm_ssh_connection(
        &self,
        _id: MachineId,
        _draft: taovm_application::ConnectionDraft,
        _confirmation: taovm_application::SshConfirmation,
    ) -> Result<taovm_application::SshConnectionView, ServiceError> {
        Err(fake_unused("confirm_ssh_connection"))
    }

    /// 伪后端提供一份可控的快照事实；默认全空，因此其他用例不受影响。
    fn snapshot_readiness(&self, _id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
        Ok(self
            .snap
            .readiness
            .lock()
            .expect("readiness")
            .clone()
            .unwrap_or_default())
    }

    fn snapshot_library(&self, _id: MachineId) -> Result<SnapshotLibrary, ServiceError> {
        Ok(self
            .snap
            .library
            .lock()
            .expect("library")
            .clone()
            .unwrap_or_default())
    }

    /// 工作台发起的复制不在这几个用例的路径上：显式拒绝，避免“假成功”掩盖接线。
    fn snapshot_create(
        &self,
        _request: SnapshotCreateRequest,
        _cancel: &CancelToken,
        _observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotEntry, ServiceError> {
        Err(fake_unused("snapshot_create"))
    }

    /// 一次原子读取：当前运行与上一条终态必须来自同一次调用。
    fn snapshot_observation(&self, _id: MachineId) -> Result<SnapshotObservation, ServiceError> {
        Ok(self.snap.observation())
    }

    /// 受理即返回“已受理”，并把它登记为“正在复制”。
    fn snapshot_start_task(
        &self,
        request: SnapshotCreateRequest,
        client: Option<String>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        let mut status = SnapshotTaskStatus::accepted(
            self.snap.next_task_id(),
            request.machine_id,
            SnapshotOrigin::Control,
            request.label.clone(),
            Timestamp::from_millis(7),
        );
        *self.snap.running.lock().expect("running") = Some(status.clone());
        *self.snap.running_client.lock().expect("running client") = client.clone();
        self.snap
            .started_clients
            .lock()
            .expect("started clients")
            .push(client);
        // 受理不写盘；阶段停在“核对来源”，字节数为零。
        status.cancel_requested = false;
        Ok(status)
    }

    /// 控制入口受理克隆：记录原样请求并返回一个 clone 任务。
    fn snapshot_start_clone(
        &self,
        request: taovm_application::SnapshotCloneRequest,
        client: Option<String>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        self.snap
            .clone_requests
            .lock()
            .expect("clone requests")
            .push(request.clone());
        let status = SnapshotTaskStatus::accepted_with_kind(
            self.snap.next_task_id(),
            request.source_machine_id,
            taovm_application::SnapshotTaskKind::Clone,
            SnapshotOrigin::Control,
            request.name.clone(),
            Timestamp::from_millis(7),
        );
        *self.snap.running.lock().expect("running") = Some(status.clone());
        *self.snap.running_client.lock().expect("running client") = client;
        Ok(status)
    }

    /// 控制入口取消：模拟真实登记表的三重核对（来源、客户端、同一次运行）。
    ///
    /// 伪后端不证明登记表锁本身（管理器用例覆盖），它证明**控制通道把客户端与
    /// 观察到的 task_id 都传下来了**：B 取消 A 的运行会被拒；观察后换代（旧 id）
    /// 也会被拒，绝不会落到新任务上。
    fn snapshot_cancel_task(
        &self,
        id: MachineId,
        expected: Option<taovm_application::SnapshotRunId>,
        client: &str,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        if self
            .snap
            .swap_on_cancel
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            // 模拟“观察之后旧运行结束、新运行已受理”：id 换了，归属仍是同一客户端。
            let mut next = self.snap.running().expect("a running task to swap");
            next.task_id = self.snap.next_task_id();
            *self.snap.running.lock().expect("running") = Some(next);
        }
        let Some(running) = self.snap.running() else {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "这台机器没有正在进行的快照任务",
            ));
        };
        if running.origin == SnapshotOrigin::Desktop {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotNotOwned,
                "这个快照任务由工作台发起",
            ));
        }
        if self.snap.running_client().as_deref() != Some(client) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotNotOwned,
                "这个快照任务由另一个客户端受理",
            ));
        }
        if expected != Some(running.task_id) {
            return Err(
                ServiceError::new(ServiceErrorCode::InvalidState, "快照任务已经变化")
                    .retryable(true),
            );
        }
        self.snap
            .cancels
            .lock()
            .expect("cancels")
            .push(CancelKind::Task);
        Ok(self.cancel_status(id, SnapshotOrigin::Control))
    }

    /// 工作台取消：允许停止任何来源。
    fn snapshot_cancel_run(&self, id: MachineId) -> Result<SnapshotTaskStatus, ServiceError> {
        self.snap
            .cancels
            .lock()
            .expect("cancels")
            .push(CancelKind::Run);
        Ok(self.cancel_status(id, SnapshotOrigin::Desktop))
    }

    /// 策略级停止：记录客户端过滤条件并报告命中一条。
    fn snapshot_stop_control_runs(&self, client: Option<&str>) -> usize {
        self.snap
            .stops
            .lock()
            .expect("stops")
            .push(client.map(str::to_owned));
        if self.snap.running().is_some() { 1 } else { 0 }
    }

    fn snapshot_verify(
        &self,
        _id: MachineId,
        _snapshot: SnapshotId,
        _cancel: &CancelToken,
        _observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotVerifyReport, ServiceError> {
        Err(fake_unused("snapshot_verify"))
    }

    /// 伪执行面受理：闸门、事件日志与终端表用于确定性竞态回归；伪状态为
    /// “用户接管”时拒绝（与真实执行面同形）。
    fn guest_exec_submit(
        &self,
        _id: MachineId,
        request: GuestExecRequest,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.snap
            .guest_submit_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.snap.guest_event("submit_enter");
        self.snap.pass_guest_submit_gate();
        if self
            .snap
            .guest_capability_missing
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.snap.guest_event("submit_rejected");
            return Err(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                "来宾命令被拒绝：exec_capability_missing",
            ));
        }
        if self
            .snap
            .guest_disconnected
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.snap.guest_event("submit_rejected");
            return Err(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                "来宾命令被拒绝：exec_not_connected",
            ));
        }
        if self
            .snap
            .guest_taken_over
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.snap.guest_event("submit_rejected");
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾命令被拒绝：exec_user_takeover",
            ));
        }
        let next = self
            .snap
            .guest_next_terminal
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let view = GuestExecTerminal {
            terminal: format!("00000000-0000-4000-8000-{next:012x}"),
            session_id: "5e550000-1111-4222-8333-444455556666".to_owned(),
            host_generation: 1,
            owner: Some(owner.to_owned()),
            program: request.program,
            args: request.args,
            cwd: request.cwd,
            label: request.label,
            mode: request.mode,
            phase: GuestExecPhase::Queued,
            code: None,
            exit_code: None,
            created_at: Timestamp::from_millis(1),
            started_at: None,
            ended_at: None,
            deadline_at: None,
            stdout_bytes: 0,
            stderr_bytes: 0,
            truncated: false,
            encoding_recovered: false,
        };
        self.snap
            .guest_terminals
            .lock()
            .expect("guest terminals")
            .push(view.clone());
        self.snap.guest_event("submit_created");
        self.snap.guest_event("submit_exit");
        Ok(view)
    }

    /// 伪执行面 stdin 写入：可被测试闸门阻塞，用于验证策略变更不会越过在途写入。
    fn guest_exec_write(
        &self,
        _id: MachineId,
        terminal: &str,
        _data: String,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.snap
            .guest_write_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.snap.guest_event("write_enter");
        self.snap.pass_guest_write_gate();
        let mut terminals = self.snap.guest_terminals.lock().expect("guest terminals");
        let Some(view) = terminals.iter_mut().find(|view| view.terminal == terminal) else {
            self.snap.guest_event("write_failed");
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾命令被拒绝：exec_unknown_terminal",
            ));
        };
        if view.owner.as_deref() != Some(owner) {
            self.snap.guest_event("write_failed");
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾命令被拒绝：exec_not_owner",
            ));
        }
        if view.phase.is_terminal() {
            self.snap.guest_event("write_failed");
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾命令被拒绝：exec_terminal_finished",
            ));
        }
        let view = view.clone();
        drop(terminals);
        self.snap.guest_event("write_exit");
        Ok(view)
    }

    /// 伪执行面取消/关闭：只接受创建者，并把仍存活的终端收敛为 cancelled。
    fn guest_exec_cancel(
        &self,
        _id: MachineId,
        terminal: &str,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        let mut terminals = self.snap.guest_terminals.lock().expect("guest terminals");
        let Some(view) = terminals.iter_mut().find(|view| view.terminal == terminal) else {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾命令被拒绝：exec_unknown_terminal",
            ));
        };
        if view.owner.as_deref() != Some(owner) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾命令被拒绝：exec_not_owner",
            ));
        }
        if !view.phase.is_terminal() {
            view.phase = GuestExecPhase::Cancelled;
            view.code = Some("exec_cancelled".to_owned());
        }
        Ok(view.clone())
    }

    /// 伪执行面状态：从伪终端表汇总并与控制面发现/终端读取保持一致。
    fn guest_exec_status(&self, _id: MachineId) -> Result<GuestExecStatus, ServiceError> {
        let capability_missing = self
            .snap
            .guest_capability_missing
            .load(std::sync::atomic::Ordering::SeqCst);
        let connected = !self
            .snap
            .guest_disconnected
            .load(std::sync::atomic::Ordering::SeqCst)
            && !capability_missing;
        let terminals = self.snap.guest_terminals();
        let live = terminals
            .iter()
            .filter(|view| !view.phase.is_terminal())
            .count();
        let queued = terminals
            .iter()
            .filter(|view| view.phase == GuestExecPhase::Queued)
            .count();
        Ok(GuestExecStatus {
            enabled: true,
            connected,
            session_id: Some("5e550000-1111-4222-8333-444455556666".to_owned()),
            host_generation: Some(1),
            taken_over: self
                .snap
                .guest_taken_over
                .load(std::sync::atomic::Ordering::SeqCst),
            live,
            queued,
            terminals,
            last_error: capability_missing.then(|| GuestExecFailure {
                code: "exec_capability_missing".to_owned(),
                action: "在 Tools 启用命令数据面并重新连接".to_owned(),
                at: Timestamp::from_millis(1),
            }),
        })
    }

    /// 伪文件面状态：单独模拟 `guest_files` 的协商/断开，供 available_now 与 tools_status 核对。
    fn guest_file_status(&self, _id: MachineId) -> Result<GuestFileStatus, ServiceError> {
        let capability_missing = self
            .snap
            .guest_file_capability_missing
            .load(std::sync::atomic::Ordering::SeqCst);
        let connected = !self
            .snap
            .guest_file_disconnected
            .load(std::sync::atomic::Ordering::SeqCst)
            && !capability_missing;
        Ok(GuestFileStatus {
            enabled: true,
            connected,
            session_id: Some("5e550000-1111-4222-8333-444455556666".to_owned()),
            host_generation: Some(1),
            queued: 0,
            live: 0,
            last_error: capability_missing.then(|| GuestFileFailure {
                code: "file_capability_missing".to_owned(),
                action: "在 Tools 启用文件数据面并重新连接".to_owned(),
                at: Timestamp::from_millis(1),
            }),
        })
    }

    /// 伪执行面：停止终端只记录过滤条件并收敛终端，**不**置“用户接管”态。
    fn guest_exec_stop_client(&self, owner: Option<&str>) -> usize {
        self.snap
            .guest_stops
            .lock()
            .expect("guest stops")
            .push(owner.map(str::to_owned));
        self.snap.guest_event("stop_enter");
        let stopped = {
            let mut terminals = self.snap.guest_terminals.lock().expect("guest terminals");
            let mut count = 0;
            for view in terminals.iter_mut() {
                if !view.phase.is_terminal() && (owner.is_none() || view.owner.as_deref() == owner)
                {
                    view.phase = GuestExecPhase::Cancelled;
                    view.code = Some("exec_cancelled".to_owned());
                    count += 1;
                }
            }
            count
        };
        self.snap.guest_event("stop_exit");
        stopped
    }

    /// 伪执行面：真正的用户接管才置位、收敛终端并计数。
    fn guest_exec_takeover(&self) -> usize {
        self.snap
            .guest_takeovers
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.snap.guest_event("takeover_enter");
        self.snap
            .guest_taken_over
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let count = self
            .snap
            .finish_live_guest_terminals(GuestExecPhase::TakenOver);
        self.snap.guest_event("takeover_exit");
        count
    }

    /// 伪文件面：列举记录真实 owner 并返回空目录。
    fn guest_file_list(
        &self,
        _id: MachineId,
        root: &str,
        path: Option<&str>,
        _timeout_ms: Option<u64>,
        owner: &str,
        cancel: &CancelToken,
    ) -> Result<GuestFileListing, ServiceError> {
        cancel.check()?;
        self.snap
            .file_callers
            .lock()
            .expect("file callers")
            .push(("file_list".to_owned(), owner.to_owned()));
        Ok(GuestFileListing {
            root: root.to_owned(),
            path: path.map(str::to_owned),
            entries: Vec::new(),
            truncated: false,
            skipped: 0,
        })
    }

    /// 伪文件面：读取阻塞到测试释放，再检查取消令牌并返回分块。
    fn guest_file_read(
        &self,
        _id: MachineId,
        root: &str,
        path: &str,
        _offset: u64,
        _max_bytes: u32,
        _timeout_ms: Option<u64>,
        owner: &str,
        cancel: &CancelToken,
    ) -> Result<GuestFileRead, ServiceError> {
        self.snap
            .file_callers
            .lock()
            .expect("file callers")
            .push(("file_read".to_owned(), owner.to_owned()));
        self.finish_write(cancel)?;
        Ok(GuestFileRead {
            root: root.to_owned(),
            path: path.to_owned(),
            offset: 0,
            next_offset: 1,
            eof: true,
            size: 1,
            chunk_sha256: "dummy".to_owned(),
            // 合法 base64 且以 `/` 开头，验证响应出口不会把它当路径改写。
            data_base64: "/w==".to_owned(),
        })
    }

    /// 伪文件面：短提交立即返回票面，不在此阶段等待来宾轮询。
    fn guest_file_write_submit(
        &self,
        _id: MachineId,
        root: &str,
        path: &str,
        _data: Vec<u8>,
        _overwrite: bool,
        _sha256: Option<String>,
        _owner: &str,
        timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        let calls = self
            .snap
            .file_write_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        self.snap.file_event("file_submit");
        Ok(GuestFilePending::new(
            format!("slow-file-{calls}"),
            timeout_ms,
            GuestFilePendingContext::Write {
                root: root.to_owned(),
                path: path.to_owned(),
            },
        ))
    }

    /// 伪文件面：等待阶段在策略闸门之外阻塞，模拟慢来宾轮询；
    /// 策略停止把已派发写入收敛为结果不确定，等待方随后返回 file_outcome_unknown。
    fn guest_file_wait(
        &self,
        _id: MachineId,
        pending: GuestFilePending,
        cancel: &CancelToken,
    ) -> Result<GuestFileCompletion, ServiceError> {
        let (root, path) = match pending.context() {
            GuestFilePendingContext::Write { root, path } => (root.clone(), path.clone()),
            _ => {
                return Err(ServiceError::new(
                    ServiceErrorCode::Internal,
                    "unexpected pending file operation kind",
                ));
            }
        };
        self.snap.file_event("file_wait_enter");
        self.snap.pass_file_write_gate();
        let stopped = self
            .snap
            .file_stopped
            .load(std::sync::atomic::Ordering::SeqCst);
        if cancel.is_cancelled() {
            self.snap.file_event("file_wait_cancelled");
        }
        if stopped || cancel.is_cancelled() {
            self.snap.file_event("file_wait_outcome_unknown");
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "file_outcome_unknown: dispatched write may have committed before policy stop",
            ));
        }
        self.snap.file_event("file_wait_complete");
        Ok(GuestFileCompletion::Written(
            taovm_application::GuestFileWriteResult {
                root,
                path,
                bytes: 1,
                sha256: "0".repeat(64),
                overwritten: false,
            },
        ))
    }

    /// 伪文件面：策略停止记录扫描事件并把已派发操作标为终态，但不等待等待线程。
    fn guest_file_stop_client(&self, _owner: Option<&str>) -> usize {
        self.snap.file_event("file_stop_enter");
        self.snap
            .file_stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        0
    }

    /// 伪执行面：恢复控制时解除接管态。
    fn guest_exec_resume_all(&self) -> usize {
        self.snap
            .guest_resumes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self
            .snap
            .guest_taken_over
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            1
        } else {
            0
        }
    }
}

/// Start a host on a fake backend (no manager, no SQLite) and enable the entry.
///
/// Returns the collected console lines as well: the disconnect test waits for the
/// "request is still running after the client left" line, which is the
/// deterministic proof that the server already cancelled the token before the
/// fake backend is released.
async fn start_backend_host(
    root: &TempRoot,
    backend: Arc<dyn WorkbenchBackend>,
) -> (
    HostConsole,
    tokio::task::JoinHandle<Result<(), ControlError>>,
    Lines,
) {
    std::fs::create_dir_all(root.data()).expect("create data root");
    let lines: Lines = Arc::new(Mutex::new(Vec::new()));
    let options = HostOptions {
        data_root: root.data(),
        notices: Vec::new(),
        output: output_sink(lines.clone()),
    };
    let host = ManagerHost::open(options, backend).expect("open host");
    let console = host.console();
    let task = tokio::spawn(host.run());
    wait_until_listening(root).await;
    console.enable();
    (console, task, lines)
}

/// Stop a fake-backend host and wait for its accept loop to finish.
async fn stop_backend_host(
    task: tokio::task::JoinHandle<Result<(), ControlError>>,
    console: &HostConsole,
) {
    let _ = console.request_shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
}

/// Wait until the console printed a line containing `needle`.
///
/// Used instead of a sleep where the test needs a *fact* (the server cancelled the
/// token) rather than an elapsed duration. The timeout is only a failure bound.
async fn wait_for_line(lines: &Lines, needle: &str, limit: Duration) {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if lines
            .lock()
            .expect("console lines")
            .iter()
            .any(|line| line.contains(needle))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "console never printed {needle:?}: {:?}",
        lines.lock().expect("console lines")
    );
}

/// Arguments for the fake write; the fake ignores the contents, the request must
/// only decode as a valid `vm_create`.
fn create_args(name: &str) -> serde_json::Value {
    taovm_control::encode(&taovm_control::CreateVmArgs {
        name: name.to_owned(),
        guest_family: "linux".to_owned(),
        guest_arch: None,
        description: None,
        cpu_count: None,
        memory_mib: None,
        disk_gib: None,
    })
}

/// 通过真实管理器用例显式构造“Tools 已启用、虚拟机未运行”的 Linux 机器。
///
/// 为什么不能依赖控制面 `vm_create` 的 Linux 默认值：Ubuntu 新机按产品契约
/// 默认 `guest_tools=false` 且保持断网，控制接口也故意不提供自动开启 Tools 的
/// 字段。这里只设置用户配置里显式启用的 Tools 位（受限网络仍关闭），不启动任何
/// 进程，用来分别验证“Tools 未启用”和“Tools 已启用且未运行”两种前置条件，
/// 避免把未启用误报成未运行。
fn seed_linux_machine_with_tools(host: &Hosted, name: &str) -> MachineId {
    let spec = MachineSpec::new(
        MachineName::parse(name).expect("machine name"),
        GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
    )
    .with_network(NetworkMode::Disconnected)
    .with_guest_tools(true)
    .with_ubuntu_tools_network(false);
    host.manager
        .backend()
        .create_machine(spec)
        .expect("create Tools-enabled Linux machine")
        .id()
}

/// Poll the in-flight counter instead of asserting on a fixed sleep: a slow CI
/// machine must not turn a correct behaviour into a flaky failure.
async fn wait_for_inflight(console: &HostConsole, expected: usize, limit: Duration) {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if console.inflight_count() == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        console.inflight_count(),
        expected,
        "in-flight requests did not reach the expected count"
    );
}

/// The AI entry must start closed and only open on the user's command.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entry_is_closed_until_the_user_enables_it() {
    let root = TempRoot::new("closed-entry");
    let host = start_host_closed(&root).await;
    let client = client_for(&root, "mcp-closed", identity::KIND_MCP).expect("client");

    let error = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::AI_CONTROL_STOPPED);
    assert!(error.hint().is_some_and(|hint| hint.contains("enable")));

    // Pairing is refused too: a closed entry cannot be talked into a grant.
    let error = client
        .pair(|_| panic!("a closed entry must not issue a pairing code"))
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::AI_CONTROL_STOPPED);

    host.console.enable();
    // Still unpaired, but now the answer is about pairing rather than the entry.
    let error = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::PAIRING_REQUIRED);

    let paired = pair_identity(&root, &host.console, "mcp-closed", identity::KIND_MCP)
        .await
        .expect("pairing");
    assert!(
        paired
            .call(ControlOp::VmList, Value::Null, CancelToken::new())
            .await
            .is_ok()
    );

    // Closing the entry cuts off even an already authorized client, and enabling
    // again restores it: the grant itself is unchanged.
    assert!(host.console.disable().contains("已关闭"));
    let error = paired
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::AI_CONTROL_STOPPED);
    host.console.enable();
    assert!(
        paired
            .call(ControlOp::VmList, Value::Null, CancelToken::new())
            .await
            .is_ok()
    );

    stop_host(host).await;
}

/// Revoking must reach an in-flight write and stop it before the commit.
///
/// Synchronization is by fact, not by duration: the backend reports that the
/// write entered, the test revokes, and only then lets the backend reach its
/// token check. If the token did not arrive, the fake would commit and the
/// assertion would fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_cancels_a_write_before_it_commits() {
    let root = TempRoot::new("write-revoke");
    let (backend, mut control) = slow_write_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "cli-write", identity::KIND_CLI)
        .await
        .expect("pairing");
    let client_id = client.identity().client_id().to_owned();

    let call = tokio::spawn(async move {
        client
            .call(
                ControlOp::VmCreate,
                create_args("取消测试"),
                CancelToken::new(),
            )
            .await
    });
    // The write is inside the backend and blocked there: the entry exists now.
    control.wait_started().await;
    assert_eq!(console.inflight_count(), 1, "the write must be tracked");

    let report = console.revoke(&client_id);
    assert!(report.contains("已撤销"), "{report}");
    // `revoke` cancels the token before it returns, so releasing now provably
    // exercises "cancelled before commit".
    control.release();

    let outcome = tokio::time::timeout(Duration::from_secs(10), call)
        .await
        .expect("the call finishes after the cancel")
        .expect("call task");
    assert_eq!(outcome.unwrap_err().code(), codes::CANCELLED);
    assert!(
        !*control.committed.lock().expect("committed flag"),
        "a revoked write must not commit"
    );
    wait_for_inflight(&console, 0, Duration::from_secs(2)).await;

    stop_backend_host(task, &console).await;
}

/// A connection that disappears during a write leaves the request tracked until
/// the use case finishes, and the write cannot commit afterwards.
///
/// The previous version dropped the connection and then asserted an in-flight
/// count, but the request could already have observed the cancellation at its
/// dispatch entry and left the tracking set before the first poll — the window was
/// unobservable, not the behaviour wrong. The fix is to synchronize on the facts:
/// the backend announces its entry, the console announces the cancel, and only
/// then is the backend released. No sleeps and no weaker assertion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disconnect_during_a_write_keeps_it_tracked_and_does_not_commit() {
    let root = TempRoot::new("write-indoubt");
    let (backend, mut control) = slow_write_backend();
    let (console, task, lines) = start_backend_host(&root, backend).await;
    pair_identity(&root, &console, "raw-write", identity::KIND_CLI)
        .await
        .expect("pairing");
    let identity = ClientIdentity::load(&root.home("raw-write"))
        .expect("load identity")
        .expect("identity");

    let mut raw = RawConnection::connect(&root).await;
    let (nonce, answer) = raw.hello(&identity).await;
    let server_nonce = match answer {
        wire::ServerFrame::Challenge { server_nonce, .. } => server_nonce,
        other => panic!("unexpected handshake: {other:?}"),
    };
    raw.authenticate(&identity, &nonce, &server_nonce).await;
    raw.send(&wire::ClientFrame::Request {
        n: 1,
        op: "vm_create".to_owned(),
        args: create_args("断开测试"),
    })
    .await;

    // The request is dispatched and blocked inside the backend: closing the
    // connection now cannot race with the request read or the handshake.
    control.wait_started().await;
    assert_eq!(console.inflight_count(), 1, "the write must be tracked");
    drop(raw);

    // The server records the disconnect *and* cancels the token before printing
    // this line, so waiting for it is the deterministic proof that the release
    // below exercises a real cancellation.
    wait_for_line(
        &lines,
        "客户端断开时 vm_create 仍在执行",
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(
        console.inflight_count(),
        1,
        "the request must stay tracked after its connection closed"
    );
    control.release();

    wait_for_inflight(&console, 0, Duration::from_secs(10)).await;
    assert!(
        !*control.committed.lock().expect("committed flag"),
        "a disconnected write must not commit"
    );

    stop_backend_host(task, &console).await;
}

/// A frame that is partially read when a request finishes must not lose bytes.
///
/// Why: the request loop races the next-frame read with the running request, and
/// `tokio::select!` drops the losing future. `read_until` leaves already-read
/// bytes only in the buffer it was given; with a local buffer the rest of the
/// frame would be parsed on its own and close the connection as `BAD_FRAME`.
///
/// The partial frame is deliberately large: writing it must be drained by the
/// server (a named pipe buffer is much smaller), so the read future provably holds
/// a prefix when the request completes. This is the integration-level guard; the
/// frame-level invariant is asserted deterministically in `src/tests.rs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_frame_survives_a_finished_request() {
    let root = TempRoot::new("partial-frame");
    let (backend, mut control) = slow_write_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    pair_identity(&root, &console, "raw-partial", identity::KIND_CLI)
        .await
        .expect("pairing");
    let identity = ClientIdentity::load(&root.home("raw-partial"))
        .expect("load identity")
        .expect("identity");

    let mut raw = RawConnection::connect(&root).await;
    let (nonce, answer) = raw.hello(&identity).await;
    let server_nonce = match answer {
        wire::ServerFrame::Challenge { server_nonce, .. } => server_nonce,
        other => panic!("unexpected handshake: {other:?}"),
    };
    raw.authenticate(&identity, &nonce, &server_nonce).await;
    raw.send(&wire::ClientFrame::Request {
        n: 1,
        op: "vm_create".to_owned(),
        args: create_args("半帧"),
    })
    .await;
    control.wait_started().await;

    let pad = "x".repeat(96 * 1024);
    let frame = format!("{{\"t\":\"cancel\",\"n\":1,\"pad\":\"{pad}\"}}");
    let split = frame.len() - 1;
    raw.write_raw(frame.as_bytes().get(..split).expect("prefix"))
        .await;

    control.release();
    let response = raw.recv().await.expect("response for request 1");
    assert!(
        matches!(response, wire::ServerFrame::Response { n: 1, .. }),
        "unexpected response: {response:?}"
    );

    // Completing the frame must be parsed as the cancel, not as a truncated line.
    raw.write_raw(frame.as_bytes().get(split..).expect("suffix"))
        .await;
    raw.write_raw(b"\n").await;

    raw.send(&wire::ClientFrame::Request {
        n: 2,
        op: "control_status".to_owned(),
        args: serde_json::Value::Null,
    })
    .await;
    let answer = raw.recv().await.expect("response for request 2");
    match answer {
        wire::ServerFrame::Response { n: 2, ok, .. } => {
            assert!(ok, "the connection must stay usable")
        }
        other => panic!("a lost frame prefix closed the connection: {other:?}"),
    }

    drop(raw);
    stop_backend_host(task, &console).await;
}

/// Host paths and share paths must not reach the AI channel, even though the
/// workbench stores them. The machine is created with the workbench path (the
/// control channel cannot express a share), and a bridged adapter is refused at
/// save time on a host whose engine only supports NAT — which is the stronger
/// version of the same rule. The view-level redaction of a stored bridge is
/// covered by `machine_view_hides_a_bridged_adapter_and_share_paths` in the
/// library tests, where a legacy record can be built directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machine_views_hide_host_paths_and_adapter_names() {
    let root = TempRoot::new("redaction");
    let host = start_host(&root).await;
    let client = pair_identity(&root, &host.console, "mcp-redact", identity::KIND_MCP)
        .await
        .expect("pairing");

    // Seed through the real manager API (the workbench path), not the control
    // channel: the control channel cannot even express a share.
    let name = MachineName::parse("共享").expect("name");
    let spec = MachineSpec::new(
        name,
        GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64),
    )
    .with_shares(vec![
        SharedFolder::new("docs", r"C:\Users\secret\dropbox", false).expect("share"),
    ]);
    let machine = host
        .manager
        .backend()
        .create_machine(spec)
        .expect("seed machine");

    let detail = client
        .call(
            ControlOp::VmGet,
            json!({"vm_id": machine.id().canonical()}),
            CancelToken::new(),
        )
        .await
        .expect("vm_get");
    let text = serde_json::to_string(&detail).expect("serialize view");
    assert!(!text.contains("secret"), "share path leaked: {text}");
    assert_eq!(detail["spec"]["shares"][0]["guest_name"], json!("docs"));
    assert_eq!(detail["spec"]["shares"][0]["host_path_hidden"], json!(true));
    assert_eq!(detail["spec"]["shares"][0]["host_path"], Value::Null);

    // The list view never contained them either.
    let listed = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .expect("vm_list");
    let listed_text = serde_json::to_string(&listed).expect("serialize list");
    assert!(!listed_text.contains("secret"));

    // A bridged adapter cannot be stored while the wired engine only supports NAT:
    // the refusal happens in the application layer, before any host string is
    // persisted.
    let bridge = MachineSpec::new(
        MachineName::parse("桥接").expect("name"),
        GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64),
    )
    .with_network(NetworkMode::bridged(r"\Device\NPF_{SENSITIVE-GUID}").expect("bridge"));
    let refused = host.manager.backend().create_machine(bridge).unwrap_err();
    assert_eq!(
        refused.code(),
        taovm_application::ServiceErrorCode::NetworkUnsupported
    );
    assert!(!refused.message().contains("SENSITIVE-GUID"));

    stop_host(host).await;
}

/// Shrinking a disk needs a separate user confirmation, so the control channel
/// refuses it; growing stays available.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disk_shrink_is_refused_but_growth_is_allowed() {
    let root = TempRoot::new("disk");
    let host = start_host(&root).await;
    let client = pair_identity(&root, &host.console, "mcp-disk", identity::KIND_MCP)
        .await
        .expect("pairing");

    let created = client
        .call(
            ControlOp::VmCreate,
            json!({"name": "磁盘测试", "guest_family": "linux", "disk_gib": 64}),
            CancelToken::new(),
        )
        .await
        .expect("create");
    let vm_id = created["id"].as_str().expect("id").to_owned();

    let error = client
        .call(
            ControlOp::VmUpdate,
            json!({"vm_id": vm_id, "disk_gib": 32}),
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::NOT_PERMITTED);
    assert!(error.hint().is_some_and(|hint| hint.contains("缩小")));
    let unchanged = client
        .call(
            ControlOp::VmGet,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("get");
    assert_eq!(unchanged["spec"]["disk_gib"], json!(64));

    let grown = client
        .call(
            ControlOp::VmUpdate,
            json!({"vm_id": vm_id, "disk_gib": 128}),
            CancelToken::new(),
        )
        .await
        .expect("growth");
    assert_eq!(grown["machine"]["spec"]["disk_gib"], json!(128));

    stop_host(host).await;
}

/// Pipe naming is stable for one data root and token, distinct between roots and
/// distinct between tokens.
#[test]
fn pipe_name_is_derived_from_the_data_root_and_token() {
    let root = TempRoot::new("pipe");
    std::fs::create_dir_all(root.data()).unwrap();
    let token = pipe::ensure_channel_token(&pipe::control_dir(&root.data())).expect("token");
    let first = pipe::pipe_name(&root.data(), &token).expect("pipe name");
    let second = pipe::pipe_name(&root.data(), &token).expect("pipe name");
    assert_eq!(first, second);
    assert!(first.starts_with(r"\\.\pipe\taovm-control-"));
    let other = TempRoot::new("pipe-other");
    std::fs::create_dir_all(other.data()).unwrap();
    assert_ne!(first, pipe::pipe_name(&other.data(), &token).unwrap());
    // A different token (another Windows user / regenerated token) must never
    // produce the same name for the same root.
    let rotated = [7u8; pipe::CHANNEL_TOKEN_BYTES];
    assert_ne!(first, pipe::pipe_name(&root.data(), &rotated).unwrap());
}

/// The desktop embeds the host on its own thread. This test proves the embedded
/// service reports the closed entry, flips it on request and stops cleanly,
/// without a second process or a terminal.
#[tokio::test]
async fn desktop_control_service_reports_entry_and_stops_cleanly() {
    use taovm_application::LocalControlHost as _;
    use taovm_control::ControlService;

    let root = TempRoot::new("service");
    std::fs::create_dir_all(root.data()).expect("create data root");
    let (backend, _control) = slow_write_backend();
    let lines: Lines = Arc::new(Mutex::new(Vec::new()));
    let service = ControlService::start(
        HostOptions {
            data_root: root.data(),
            notices: Vec::new(),
            output: output_sink(lines.clone()),
        },
        backend,
    )
    .expect("start service");

    let snapshot = service.snapshot();
    assert!(snapshot.is_running(), "{snapshot:?}");
    assert!(!snapshot.enabled);
    assert_eq!(snapshot.status_label(), "已关闭");

    let feedback = service.enable();
    assert!(feedback.ok, "{}", feedback.message);
    assert!(service.snapshot().enabled);
    assert_eq!(service.snapshot().status_label(), "已启用");
    assert!(
        lines
            .lock()
            .expect("lines")
            .iter()
            .any(|line| line.contains("已启用 AI 控制入口"))
    );

    service.shutdown();
    assert!(!service.is_running());
    let stopped = service.snapshot();
    assert!(!stopped.is_running());
    assert!(stopped.status_label().contains("未启动"), "{stopped:?}");
}

/// Shutdown must not depend on an unfinished accept loop or pipe I/O.
///
/// Regression for the hang where `shutdown()` joined a host thread that never
/// observed the request: the test calls it immediately after start (before the
/// host thread could have subscribed to the shutdown signal) and requires it to
/// return quickly. A second call is a no-op.
#[tokio::test]
async fn desktop_service_shutdown_is_bounded_when_called_immediately() {
    use taovm_control::ControlService;

    let root = TempRoot::new("service-immediate");
    std::fs::create_dir_all(root.data()).expect("create data root");
    let (backend, _control) = slow_write_backend();
    let service = ControlService::start(
        HostOptions {
            data_root: root.data(),
            notices: Vec::new(),
            output: Arc::new(|_line: &str| {}),
        },
        backend,
    )
    .expect("start service");

    let service = Arc::new(service);
    let worker_service = service.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let started = std::time::Instant::now();
    let worker = std::thread::spawn(move || {
        worker_service.shutdown();
        let _ = done_tx.send(());
    });
    // Do not call `shutdown` directly on the test thread: if the regression comes
    // back, an unbounded join would hang the whole test binary again. The helper
    // thread plus timeout makes the failure fast and observable.
    let first = match done_rx.recv_timeout(std::time::Duration::from_secs(3)) {
        Ok(()) => started.elapsed(),
        Err(_) => panic!("shutdown did not return within 3 s"),
    };
    worker.join().expect("shutdown thread");
    assert!(
        first < std::time::Duration::from_secs(2),
        "shutdown took {first:?}; it must not wait for accept/pipe I/O"
    );
    assert!(!service.is_running());
    // Calling it again is a no-op, not a second wait.
    service.shutdown();
}

/// End of the user channel must stop the host: grants stay on disk, but keeping
/// the entry enabled would leave clients authorized with no place to revoke them.
#[tokio::test]
async fn console_eof_stops_the_host_and_closes_the_pipe() {
    let root = TempRoot::new("console-eof");
    let host = start_host(&root).await;
    assert!(host.console.status_text().contains("AI 控制入口：已启用"));

    let mut lines: Vec<String> = Vec::new();
    host.console
        .serve_user_channel(tokio::io::BufReader::new(&b""[..]), |line| {
            lines.push(line.to_owned())
        })
        .await;
    assert!(
        lines.iter().any(|line| line.contains("输入已结束")),
        "EOF notice missing: {lines:?}"
    );

    // The host must stop on its own; no join is performed by the test before this
    // timeout, so an unfixed signal path fails fast instead of hanging the suite.
    let stopped = tokio::time::timeout(Duration::from_secs(2), host.task).await;
    let stopped = stopped.expect("host must stop after the user channel ends");
    stopped.expect("host task").expect("host result");

    // The pipe is gone: a fresh client can no longer reach an enabled entry.
    let client = client_for(&root, "after-eof", identity::KIND_CLI).expect("client");
    let error = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::MANAGER_UNAVAILABLE);
    drop(host.manager);
}

/// The settings page builds its MCP snippet from the running binary's directory
/// and the **canonical absolute** data root the host serves. A non-default root
/// (including spaces and Chinese characters) must appear in the copied config;
/// otherwise the client would target the default pipe and every call would fail
/// with `MANAGER_UNAVAILABLE`. The pairing hint must quote the same root.
#[tokio::test]
async fn client_config_from_a_non_default_root_contains_that_root() {
    let root = TempRoot::new("中文 空格 数据根");
    let host = start_host(&root).await;
    let canonical = pipe::canonical_root(&root.data()).expect("canonical root");
    let config = host.console.client_config(Some("codex"));
    assert_eq!(config.data_root, canonical.display().to_string());
    let parsed: serde_json::Value = serde_json::from_str(&config.json).expect("valid json");
    let entry = &parsed["mcpServers"]["taovm-codex"];
    let args = entry["args"].as_array().expect("args array");
    assert!(
        args.iter()
            .any(|arg| arg == &serde_json::json!("--data-root")),
        "missing --data-root: {args:?}"
    );
    assert!(
        args.iter()
            .any(|arg| arg == &serde_json::json!(config.data_root)),
        "data root not in args: {args:?}"
    );
    // The name is the identity selector: it must be in the snippet so two MCP
    // clients configured from this page cannot end up with one grant.
    assert!(
        args.iter().any(|arg| arg == &serde_json::json!("codex")),
        "client label not in args: {args:?}"
    );

    // Without a name the snippet is a template that the MCP server refuses.
    let template = host.console.client_config(None);
    let template_json: serde_json::Value =
        serde_json::from_str(&template.json).expect("valid json");
    assert!(
        template_json["mcpServers"]["taovm-<客户端名称>"]["args"]
            .as_array()
            .expect("args")
            .iter()
            .any(|arg| arg == &serde_json::json!("<客户端名称>")),
        "template must keep the placeholder: {template_json}"
    );

    let pair_hint = host.console.pair_hint();
    assert_eq!(pair_hint, pipe::cli_pair_hint(&canonical));
    assert!(
        pair_hint.contains(&format!("\"{}\"", canonical.display())),
        "pair hint must quote the canonical root: {pair_hint}"
    );
    stop_host(host).await;
}

/// Install status is read-only and must not smuggle host paths into an AI
/// transcript. A machine without a prepared recovery is a normal state.
#[tokio::test]
async fn install_status_is_read_only_and_hides_host_paths() {
    let root = TempRoot::new("install-status");
    let host = start_host(&root).await;
    let client = pair_identity(&root, &host.console, "mcp-install", identity::KIND_MCP)
        .await
        .expect("pairing");
    let created = client
        .call(
            ControlOp::VmCreate,
            json!({"name": "安装状态机", "guest_family": "macos", "memory_mib": 12288}),
            CancelToken::new(),
        )
        .await
        .expect("create");
    let vm_id = created["id"].as_str().expect("machine id").to_owned();

    let status = client
        .call(
            ControlOp::InstallStatus,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("install status");
    assert_eq!(status["vm_id"], json!(vm_id));
    assert_eq!(status["status"]["recovery_exists"], json!(false));
    assert_eq!(status["status"]["stage_label"], json!("尚未准备"));
    assert_eq!(status["status"]["active"], json!(false));
    let text = status.to_string();
    assert!(!text.contains("path"), "status leaked a path field: {text}");
    assert!(
        !text.contains(&root.data().display().to_string()),
        "status leaked the data root: {text}"
    );

    // A missing machine is a normal not-found error, not a status for another id.
    let missing = client
        .call(
            ControlOp::InstallStatus,
            json!({"vm_id": taovm_domain::MachineId::new_v4().canonical()}),
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code(), "TAOVM_APP_NOT_FOUND");

    stop_host(host).await;
}

/// A caller that cannot prove the user's DPAPI channel token is refused before any
/// challenge, and the refusal does not disclose whether AI control is enabled. It is
/// the protocol-level identity constraint: another Windows account cannot produce
/// this proof even if it reaches the pipe.
#[tokio::test]
async fn wrong_user_channel_proof_is_refused_before_the_entry_state() {
    let root = TempRoot::new("channel-proof");
    let host = start_host(&root).await;
    let identity = create_identity(&root, "foreign-user", identity::KIND_CLI).expect("identity");
    let mut raw = RawConnection::connect(&root).await;
    let nonce = wire::fresh_nonce().expect("nonce");
    raw.send(&wire::ClientFrame::Hello {
        v: wire::PROTOCOL_VERSION,
        client_id: identity.client_id().to_owned(),
        client_nonce: nonce,
        label: "其他账户".to_owned(),
        kind: identity.kind().to_owned(),
        // A proof that is well-formed but computed without the token.
        channel_proof: "00".repeat(32),
    })
    .await;
    match raw.recv().await.expect("bye") {
        wire::ServerFrame::Bye { error } => {
            assert_eq!(error.code(), codes::CHANNEL_USER_MISMATCH);
            // Must not leak "enabled" (or pairing state) to an unproven caller.
            let text = error.render();
            assert!(!text.contains("已启用"), "{text}");
        }
        other => panic!("expected bye, got {other:?}"),
    }

    // The host keeps serving callers that can prove the same user.
    let client = client_for(&root, "same-user", identity::KIND_CLI).expect("client");
    let error = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::PAIRING_REQUIRED);
    stop_host(host).await;
}

/// A version-1 hello is refused with the documented protocol error (the added
/// `channel_proof` field is defaulted so the version check runs first), and the
/// host keeps serving clients that speak the current version.
#[tokio::test]
async fn old_protocol_version_is_refused_with_protocol_mismatch() {
    let root = TempRoot::new("protocol-v1");
    let host = start_host(&root).await;
    let identity = create_identity(&root, "v1-client", identity::KIND_CLI).expect("identity");
    let mut raw = RawConnection::connect(&root).await;
    raw.send(&wire::ClientFrame::Hello {
        v: 1,
        client_id: identity.client_id().to_owned(),
        client_nonce: wire::fresh_nonce().expect("nonce"),
        label: "旧客户端".to_owned(),
        kind: identity.kind().to_owned(),
        channel_proof: String::new(),
    })
    .await;
    match raw.recv().await.expect("bye") {
        wire::ServerFrame::Bye { error } => {
            assert_eq!(error.code(), codes::PROTOCOL_MISMATCH);
        }
        other => panic!("expected bye, got {other:?}"),
    }
    let client = client_for(&root, "current-client", identity::KIND_CLI).expect("client");
    let error = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::PAIRING_REQUIRED);
    stop_host(host).await;
}

/// Pairing hints must name the canonical root with quoting: the user copies the
/// command into another shell/cwd, and a bare or relative path would select the
/// wrong manager (or split on spaces/Chinese characters).
#[tokio::test]
async fn pairing_hint_carries_the_canonical_root() {
    let root = TempRoot::new("配对 提示 数据根");
    let host = start_host(&root).await;
    let canonical = pipe::canonical_root(&root.data()).expect("canonical");
    let client = client_for(&root, "hint-client", identity::KIND_CLI).expect("client");
    // The hint names the exact identity as well as the root: with one identity per
    // client, a root-only hint would pair a different directory.
    let pair_hint = client.pair_hint();
    assert!(
        pair_hint.starts_with("taovm-cli pair --kind cli --client-home "),
        "{pair_hint}"
    );
    assert!(
        pair_hint.contains(&format!("\"{}\"", canonical.display())),
        "{pair_hint}"
    );

    let error = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::PAIRING_REQUIRED);
    let hint = error.hint().expect("pairing hint");
    assert!(
        hint.contains(&format!("\"{}\"", canonical.display())),
        "hint must quote the canonical root: {hint}"
    );
    assert!(hint.starts_with("由用户确认一次"));
    stop_host(host).await;
}

/// A relative `--data-root` must be canonicalized before it is written into the
/// client config or a pairing hint. Otherwise a client started from another cwd
/// reads a different root and cannot reach this manager.
#[tokio::test]
async fn relative_root_is_canonicalized_for_config_and_pairing_hint() {
    let root = TempRoot::new("相对 数据根");
    std::fs::create_dir_all(root.data()).expect("data dir");
    let cwd = std::env::current_dir().expect("cwd");
    let Some(relative) = relative_to(&cwd, &root.data()) else {
        // Different volumes cannot be expressed relative on Windows; the product
        // case is a same-volume relative root, which this test covers.
        eprintln!("skip: test root is on another volume");
        return;
    };
    assert!(relative.is_relative(), "{relative:?}");
    let canonical = pipe::canonical_root(&root.data()).expect("canonical");

    let (backend, _control) = slow_write_backend();
    let host = ManagerHost::open(
        HostOptions {
            data_root: relative,
            notices: Vec::new(),
            output: Arc::new(|_line: &str| {}),
        },
        backend,
    )
    .expect("open host with a relative root");
    let config = host.console().client_config(Some("codex"));
    assert_eq!(config.data_root, canonical.display().to_string());
    let parsed: serde_json::Value = serde_json::from_str(&config.json).expect("valid json");
    let args = parsed["mcpServers"]["taovm-codex"]["args"]
        .as_array()
        .expect("args array");
    assert!(
        args.iter()
            .any(|arg| arg == &serde_json::json!(config.data_root)),
        "config must contain the canonical root: {args:?}"
    );
    let pair_hint = host.console().pair_hint();
    assert!(
        pair_hint.contains(&format!("\"{}\"", canonical.display())),
        "pair hint must quote the canonical root: {pair_hint}"
    );
    let _ = host.console().request_shutdown();
    drop(host);
}

/// Relative path from `cwd` to `target`, both absolute and on one volume.
fn relative_to(cwd: &std::path::Path, target: &std::path::Path) -> Option<std::path::PathBuf> {
    let cwd_components: Vec<_> = cwd.components().collect();
    let target_components: Vec<_> = target.components().collect();
    if cwd_components.first() != target_components.first() {
        return None;
    }
    let common = cwd_components
        .iter()
        .zip(&target_components)
        .take_while(|(a, b)| a == b)
        .count();
    let mut out = std::path::PathBuf::new();
    for _ in common..cwd_components.len() {
        out.push("..");
    }
    for component in &target_components[common..] {
        out.push(component.as_os_str());
    }
    Some(out)
}

/// When the manager is gone, the hint must name this client's canonical root
/// (quoted) so the user can restart the exact manager, not the default one.
#[tokio::test]
async fn manager_unavailable_hint_names_the_canonical_root() {
    let root = TempRoot::new("管理器 提示 中文 空格");
    let host = start_host(&root).await;
    let canonical = pipe::canonical_root(&root.data()).expect("canonical");
    let client = client_for(&root, "manager-hint", identity::KIND_CLI).expect("client");
    stop_host(host).await;

    let error = client
        .call(ControlOp::VmList, Value::Null, CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), codes::MANAGER_UNAVAILABLE);
    let hint = error.hint().expect("manager hint");
    assert!(
        hint.contains(&format!("\"{}\"", canonical.display())),
        "hint must quote the canonical root: {hint}"
    );
}

/// 快照用例的机器规格：与领域规则一致的 macOS ARM64 配置。
fn snapshot_spec(name: &str) -> MachineSpec {
    let mut spec = MachineSpec::new(
        MachineName::parse(name).unwrap(),
        GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
    );
    spec.memory_mib = 16_384;
    spec
}

/// 伪后端里的一台机器（只用于 `snapshot_list` 先按 id 查找）。
fn snapshot_machine(name: &str) -> Machine {
    Machine::create(
        MachineId::new_v4(),
        snapshot_spec(name),
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .expect("machine")
}

/// 造一台经真实领域状态机确认运行（或再暂停）的机器，供多机发现前置条件回归。
fn verified_state_machine(name: &str, paused: bool) -> Machine {
    use taovm_domain::{
        CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
        EngineObservation, EngineState, FirmwareDigests, FirmwareSelection, RebindPolicy,
        RuntimeApiVersion, RuntimeChannel, RuntimeDescriptor, RuntimeKind, RuntimeVersion,
        Sha256Hex,
    };
    let spec = MachineSpec::new(
        MachineName::parse(name).expect("name"),
        GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
    );
    let mut machine = Machine::create(
        MachineId::new_v4(),
        spec,
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .expect("machine");
    let digest = |seed: &str| {
        let byte = seed.bytes().fold(0u8, |acc, value| acc.wrapping_add(value));
        Sha256Hex::parse(&format!("{byte:02x}").repeat(32)).expect("digest")
    };
    let descriptor = RuntimeDescriptor {
        id: RuntimeId::new_v4(),
        kind: RuntimeKind::Stambha,
        version: RuntimeVersion::parse("preview.3").expect("version"),
        build: "c3f40085".to_owned(),
        api: RuntimeApiVersion::parse("0.1.0").expect("api"),
        channel: RuntimeChannel::Alpha,
        manifest_sha256: digest("manifest"),
        install_rel: "stambha/preview.3".to_owned(),
        verified: true,
        registered_at: Timestamp::from_millis(1),
    };
    let digests = FirmwareDigests {
        edk2_code: digest("edk2"),
        edk2_vars: Some(digest("vars")),
        boot_efi: Some(digest("efi")),
    };
    let report = CapabilityReport::from_engine(
        CapabilitySource::new("stub-engine", "0.0.0").expect("source"),
        vec![CapabilityEntry {
            id: CapabilityId::MachineStart,
            status: CapabilityStatus::available("stub engine start verified in test")
                .expect("status"),
        }],
    )
    .expect("report");
    machine
        .bind_runtime(
            &descriptor,
            FirmwareSelection::RuntimeDefault,
            digests,
            RebindPolicy::refuse(),
            Timestamp::from_millis(2),
        )
        .expect("bind runtime");
    machine
        .set_capabilities(report, Timestamp::from_millis(3))
        .expect("capabilities");
    let holder = ClientHolder::new(ClientKind::Desktop, "测试").expect("holder");
    let plan = machine
        .begin_start(holder, machine.revision(), Timestamp::from_millis(4))
        .expect("begin start");
    machine
        .confirm_running(
            &EngineObservation::from_engine(
                EngineState::Running,
                plan.generation,
                "stub-engine 0.0.0",
            ),
            Timestamp::from_millis(5),
        )
        .expect("confirm running");
    if paused {
        machine
            .begin_pause(plan.lease.id(), Timestamp::from_millis(6))
            .expect("begin pause");
        machine
            .confirm_paused(
                &EngineObservation::from_engine(
                    EngineState::Paused,
                    plan.generation,
                    "stub-engine 0.0.0",
                ),
                Timestamp::from_millis(7),
            )
            .expect("confirm paused");
    }
    machine
}

/// `snapshot_list` 的请求参数。
fn snapshot_list_args(machine_id: MachineId) -> serde_json::Value {
    taovm_control::encode(&taovm_control::VmRefArgs {
        vm_id: machine_id.canonical(),
    })
}

/// `snapshot_create` 的请求参数（只带机器）。
fn snapshot_create_args(machine_id: MachineId) -> serde_json::Value {
    taovm_control::encode(&taovm_control::SnapshotCreateArgs {
        vm_id: machine_id.canonical(),
        label: None,
        retry_of: None,
    })
}

/// 阻断项、证据、条目问题与终态文案都可能带着宿主路径（P09 读取器会拼
/// `path.display()`，磁盘上的进度记录是**不可信**内容）。响应出口必须统一脱敏。
///
/// 这条用例伪造的是“最坏情况”：三类文本全部带绝对路径，任何人都能在本机手改
/// 一个 `attempts/*.json` 造出来。断言只有一条：控制通道回来的文本不含数据根。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_list_redacts_host_paths_from_untrusted_text() {
    use taovm_application::{
        SnapshotBlocker, SnapshotBlockerCode, SnapshotEntry, SnapshotIssue, SnapshotPhase,
        SnapshotRunOutcome, SnapshotState,
    };

    let root = TempRoot::new("snap-redact");
    let (backend, probe, _control) = snapshot_backend();
    let machine = snapshot_machine("脱敏机");
    let machine_id = machine.id();
    let data_root = root.data().to_string_lossy().to_string();
    let state_path = format!(
        "{data_root}\\machines\\{}\\recovery\\restore-state.json",
        machine_id.canonical()
    );
    *probe.machines.lock().expect("machines") = vec![machine];
    *probe.readiness.lock().expect("readiness") = Some(SnapshotReadiness {
        ready: false,
        blockers: vec![SnapshotBlocker::new(
            SnapshotBlockerCode::NotInstalled,
            format!("安装记录无法核对（restore state missing: {state_path}）"),
            format!("先修复 {data_root}\\machines"),
        )],
        evidence: vec![format!("已读取 {data_root}\\machines")],
    });
    *probe.library.lock().expect("library") = Some(SnapshotLibrary {
        entries: vec![SnapshotEntry {
            id: SnapshotId::new_v4(),
            machine_id,
            label: "基线".to_owned(),
            state: SnapshotState::Cancelled,
            attempt: 1,
            schema_version: 1,
            created_at: Timestamp::from_millis(1),
            updated_at: Timestamp::from_millis(2),
            disk_bytes: 0,
            stored_bytes: 0,
            checksum_sha256: None,
            disk_name: Some("system.raw".to_owned()),
            verified_at: None,
            verify_ok: None,
            boot_volume_bytes: 0,
            clone_ready: false,
            clone_blocker: Some("未完成的快照不能克隆".to_owned()),
            issue_kind: Some(taovm_application::SnapshotEntryIssue::AttemptCancelled),
            // 中文紧贴盘符：审查复现的形态，旧规则会漏掉。
            issue: Some(format!("复制{data_root}\\snapshots\\a 不可读")),
            warnings: Vec::new(),
        }],
        issues: vec![SnapshotIssue::new(
            "bad",
            "TAOVM_SNAPSHOT_UNREADABLE",
            format!("{data_root}\\snapshots\\bad 损坏"),
        )],
    });
    *probe.last.lock().expect("last") = Some(SnapshotRunOutcome::failed(
        taovm_application::SnapshotRunId::from_counter(99),
        machine_id,
        SnapshotOrigin::Control,
        taovm_application::SnapshotTaskKind::Create,
        None,
        SnapshotPhase::Preparing,
        &ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("读不到 {state_path}"),
        ),
        Timestamp::from_millis(1),
        Timestamp::from_millis(2),
    ));

    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "snap-redact", identity::KIND_CLI)
        .await
        .expect("pairing");
    let data = client
        .call(
            ControlOp::SnapshotList,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("snapshot_list");
    let text = data.to_string();
    assert!(!text.contains(&data_root), "数据根不得外传：{text}");
    assert!(
        !text.contains("restore-state.json"),
        "路径片段不得外传：{text}"
    );
    assert!(!text.contains("snapshots\\\\bad"), "{text}");
    assert!(text.contains("<路径>"), "被替换的片段应留下占位符：{text}");
    // 结构化类别优先：即使文本被脱敏，调用方仍然拿得到可分支的码。
    assert_eq!(
        data["entries"][0]["issue_kind"],
        "TAOVM_SNAPSHOT_ATTEMPT_CANCELLED"
    );
    // 脱敏不能改字段语义：码、状态与“不跨重启”的标记仍然在。
    assert_eq!(data["ready"], serde_json::json!(false));
    assert_eq!(data["blockers"][0]["code"], "TAOVM_SNAPSHOT_NOT_INSTALLED");
    assert_eq!(data["last_run"]["state"], "failed");
    assert_eq!(data["last_run"]["persisted"], serde_json::json!(false));

    stop_backend_host(task, &console).await;
}

/// `vm_clone` 控制入口：没确认必须拒绝，确认后只受理并原样传下来源与目标名。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_clone_requires_confirmation_and_accepts_a_background_task() {
    let root = TempRoot::new("clone-control");
    let (backend, probe, _control) = snapshot_backend();
    let machine = snapshot_machine("克隆源");
    let machine_id = machine.id();
    *probe.machines.lock().expect("machines") = vec![machine];
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "clone-client", identity::KIND_CLI)
        .await
        .expect("pairing");
    let snapshot = SnapshotId::new_v4();

    let refused = client
        .call(
            ControlOp::VmClone,
            json!({
                "vm_id": machine_id.canonical(),
                "snapshot_id": snapshot.canonical(),
                "confirm": false,
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("confirm=false must be refused");
    assert_eq!(refused.code(), codes::INVALID_REQUEST);
    assert!(probe.clone_requests().is_empty());

    let accepted = client
        .call(
            ControlOp::VmClone,
            json!({
                "vm_id": machine_id.canonical(),
                "snapshot_id": snapshot.canonical(),
                "name": "副本",
                "confirm": true,
            }),
            CancelToken::new(),
        )
        .await
        .expect("vm_clone");
    assert_eq!(accepted["accepted"], json!(true));
    assert_eq!(accepted["completed"], json!(false));
    assert_eq!(accepted["task"]["task_kind"], json!("clone"));
    let requests = probe.clone_requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].confirmed);
    assert_eq!(requests[0].source_machine_id, machine_id);
    assert_eq!(requests[0].snapshot_id, snapshot);
    assert_eq!(requests[0].name.as_deref(), Some("副本"));

    stop_backend_host(task, &console).await;
}

/// `snapshot_list` 必须一次读取 running 与 last_run。
///
/// 两次读取会在“上一条结束、下一条受理”的窗口里把两次不同的运行拼进同一个响应，
/// 而客户端靠 `task_id` 对齐受理与终态。确定性来自伪后端的计数：预置“运行中的第
/// 2 次 + 已结束的第 1 次”，断言两个 `task_id` 都来自**同一次** observation 调用，
/// 且调用次数恰好为 1；实现若退回两次查询，计数会变成 2。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_list_reads_running_and_last_in_one_observation() {
    let root = TempRoot::new("snap-atomic");
    let (backend, probe, _control) = snapshot_backend();
    let machine = snapshot_machine("原子读取机");
    let machine_id = machine.id();
    *probe.machines.lock().expect("machines") = vec![machine];

    let running_id = taovm_application::SnapshotRunId::from_counter(21);
    *probe.running.lock().expect("running") = Some(SnapshotTaskStatus::accepted(
        running_id,
        machine_id,
        SnapshotOrigin::Control,
        None,
        Timestamp::from_millis(3),
    ));
    *probe.last.lock().expect("last") = Some(SnapshotRunOutcome::failed(
        taovm_application::SnapshotRunId::from_counter(20),
        machine_id,
        SnapshotOrigin::Control,
        taovm_application::SnapshotTaskKind::Create,
        None,
        SnapshotPhase::Preparing,
        &ServiceError::new(ServiceErrorCode::SnapshotBlocked, "上一条被阻断"),
        Timestamp::from_millis(1),
        Timestamp::from_millis(2),
    ));

    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "snap-atomic", identity::KIND_CLI)
        .await
        .expect("pairing");
    let data = client
        .call(
            ControlOp::SnapshotList,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("snapshot_list");

    assert_eq!(
        probe.observation_calls(),
        1,
        "snapshot_list 只能读取一次运行登记，否则可能混搭两次运行"
    );
    assert_eq!(
        data["running"]["task_id"],
        serde_json::json!(running_id.get())
    );
    assert_eq!(data["last_run"]["task_id"], serde_json::json!(20));

    stop_backend_host(task, &console).await;
}

/// 接管、撤销与禁用都必须停掉已受理的后台快照；撤销一个客户端只停它自己的。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn takeover_disable_and_revoke_stop_accepted_snapshots() {
    let root = TempRoot::new("snap-policy");
    let (backend, probe, _control) = snapshot_backend();
    let machine = snapshot_machine("策略停止机");
    let machine_id = machine.id();
    *probe.machines.lock().expect("machines") = vec![machine];

    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let first = pair_identity(&root, &console, "snap-a", identity::KIND_CLI)
        .await
        .expect("pairing a");
    let first_id = first.identity().client_id().to_owned();
    let second = pair_identity(&root, &console, "snap-b", identity::KIND_CLI)
        .await
        .expect("pairing b");
    let second_id = second.identity().client_id().to_owned();

    first
        .call(
            ControlOp::SnapshotCreate,
            snapshot_create_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("accepted a");
    second
        .call(
            ControlOp::SnapshotCreate,
            snapshot_create_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("accepted b");
    assert_eq!(
        probe.started_clients(),
        vec![Some(first_id.clone()), Some(second_id)],
        "受理必须记录是哪个客户端发起的"
    );

    let report = console.takeover();
    assert!(report.contains("后台快照"), "{report}");
    assert_eq!(probe.stops(), vec![None], "接管停掉所有控制来源的运行");

    console.resume_control();
    let report = console.revoke(&first_id);
    assert!(report.contains("已撤销"), "{report}");
    assert_eq!(
        probe.stops(),
        vec![None, Some(first_id.clone())],
        "撤销一个客户端只停它自己的运行"
    );

    let report = console.disable();
    assert!(report.contains("已关闭"), "{report}");
    assert_eq!(
        probe.stops().last(),
        Some(&None),
        "禁用入口停掉全部后台复制"
    );

    stop_backend_host(task, &console).await;
}

/// 接管期间：查询与“停止自己受理的任务”仍然可用，新的复制请求被拒。
///
/// 这是计划 7.4 的“一键停止 AI 控制”与 7.5 的“受理/完成/终态区分”同时成立的形态：
/// 停止入口不能因为接管而关闭，否则用户只能等一次整盘复制自己结束。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paused_entry_still_allows_snapshot_query_and_stop() {
    let root = TempRoot::new("snap-paused");
    let (backend, probe, _control) = snapshot_backend();
    let machine = snapshot_machine("接管机");
    let machine_id = machine.id();
    *probe.machines.lock().expect("machines") = vec![machine];

    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "snap-paused", identity::KIND_CLI)
        .await
        .expect("pairing");
    client
        .call(
            ControlOp::SnapshotCreate,
            snapshot_create_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("accepted");

    console.takeover();

    let data = client
        .call(
            ControlOp::SnapshotList,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("读取在接管期间仍可用");
    assert_eq!(data["running"]["origin"], "control");
    assert_eq!(
        probe.observation_calls(),
        1,
        "查询只读取一次运行登记，取消不重读"
    );

    let cancelled = client
        .call(
            ControlOp::SnapshotCancel,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("停止自己受理的任务在接管期间仍可用");
    assert_eq!(cancelled["cancel_requested"], serde_json::json!(true));
    assert_eq!(probe.cancels(), vec![CancelKind::Task]);

    let refused = client
        .call(
            ControlOp::SnapshotCreate,
            snapshot_create_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect_err("接管期间不能受理新的复制");
    assert_eq!(refused.code(), codes::AI_CONTROL_STOPPED);

    stop_backend_host(task, &console).await;
}

/// 控制取消必须属于受理它的客户端：B 不能取消 A 的复制。
///
/// 这是审查复现的跨客户端边界：在旧实现里，只要运行来源是 `control`，任何
/// 已配对客户端都能取消它。用两个真实配对身份走同一条控制通道，断言 B 得到
/// `NOT_PERMITTED` 且没有任何取消被记录，A 自己仍能取消。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_cancel_is_limited_to_the_accepting_client() {
    let root = TempRoot::new("snap-cancel-owner");
    let (backend, probe, _control) = snapshot_backend();
    let machine = snapshot_machine("取消归属机");
    let machine_id = machine.id();
    *probe.machines.lock().expect("machines") = vec![machine];

    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let first = pair_identity(&root, &console, "snap-owner-a", identity::KIND_CLI)
        .await
        .expect("pairing a");
    let second = pair_identity(&root, &console, "snap-owner-b", identity::KIND_CLI)
        .await
        .expect("pairing b");

    first
        .call(
            ControlOp::SnapshotCreate,
            snapshot_create_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("accepted by a");

    let refused = second
        .call(
            ControlOp::SnapshotCancel,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect_err("B 不得取消 A 的复制");
    assert_eq!(refused.code(), codes::NOT_PERMITTED);
    assert!(probe.cancels().is_empty(), "拒绝时不得置位任何取消令牌");

    let accepted = first
        .call(
            ControlOp::SnapshotCancel,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("A 取消自己受理的复制");
    assert_eq!(accepted["cancel_requested"], serde_json::json!(true));
    assert_eq!(probe.cancels(), vec![CancelKind::Task]);

    stop_backend_host(task, &console).await;
}

/// “观察 → 取消”之间旧运行结束、新运行受理时，旧 `task_id` 绝不能取消新任务。
///
/// 伪后端在取消前把当前运行换成一个新 `task_id`（同一客户端），模拟那个交错；
/// 通道必须把观察到的旧 id 传给管理器，得到 `INVALID_STATE` 并保持新任务不变。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_cancel_never_targets_the_next_task() {
    let root = TempRoot::new("snap-cancel-stale");
    let (backend, probe, _control) = snapshot_backend();
    let machine = snapshot_machine("取消换代机");
    let machine_id = machine.id();
    *probe.machines.lock().expect("machines") = vec![machine];

    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "snap-stale", identity::KIND_CLI)
        .await
        .expect("pairing");
    client
        .call(
            ControlOp::SnapshotCreate,
            snapshot_create_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("accepted");

    // 下一次取消会先把运行“换代”：观察到的 id 已不再是当前任务。
    probe.swap_task_before_next_cancel(true);
    let refused = client
        .call(
            ControlOp::SnapshotCancel,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect_err("旧 task_id 不得取消新任务");
    assert_eq!(refused.code(), "TAOVM_APP_INVALID_STATE");
    assert!(probe.cancels().is_empty(), "换代后的取消不得命中下一次任务");

    // 重新观察后再取消：这一次命中的是新任务，且由同一客户端发起。
    let accepted = client
        .call(
            ControlOp::SnapshotCancel,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("重新观察后可以取消当前任务");
    assert_eq!(accepted["cancel_requested"], serde_json::json!(true));
    assert_eq!(probe.cancels(), vec![CancelKind::Task]);

    stop_backend_host(task, &console).await;
}

/// 受理之后断开连接**不**收回任务：请求已完成，长任务继续并可被重新查询。
///
/// 这条语义是计划 7.5 的要求（受理、执行成功与最终状态分开）。如果断开就取消，
/// 一次网络抖动会白白毁掉几十分钟的复制。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disconnect_after_acceptance_leaves_the_snapshot_running() {
    let root = TempRoot::new("snap-disconnect");
    let (backend, probe, _control) = snapshot_backend();
    let machine = snapshot_machine("断连机");
    let machine_id = machine.id();
    *probe.machines.lock().expect("machines") = vec![machine];

    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "snap-gone", identity::KIND_CLI)
        .await
        .expect("pairing");
    client
        .call(
            ControlOp::SnapshotCreate,
            snapshot_create_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("accepted");

    drop(client);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        probe.stops().is_empty(),
        "断开连接不得停掉已受理的长任务：{:?}",
        probe.stops()
    );
    assert!(
        probe.running().is_some(),
        "任务必须仍在复制，而不是被连接生命周期带走"
    );

    let viewer = pair_identity(&root, &console, "snap-viewer", identity::KIND_CLI)
        .await
        .expect("pairing viewer");
    let data = viewer
        .call(
            ControlOp::SnapshotList,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("重新连上仍能查询");
    assert_eq!(data["running"]["origin"], "control");

    stop_backend_host(task, &console).await;
}

/// 真实管理器上的同一条规则：损坏的安装记录会让应用层文案带上数据根，
/// 而控制通道回来的文本里不能出现它。
///
/// 这是独立审查复现的第一条缺陷（`snapshot_list` 把 `restore-state.json` 的绝对路径
/// 发给了 AI）。用例先在管理器侧确认“本地事实确实带路径”，再证明出口已把它换掉，
/// 避免变成一条永远通过的空断言。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broken_install_record_never_leaks_the_data_root_over_the_channel() {
    let root = TempRoot::new("snap-real-redact");
    let hosted = start_host(&root).await;
    let data_root = root.data().to_string_lossy().to_string();
    let backend = hosted.manager.backend();
    let machine = backend
        .create_machine(snapshot_spec("损坏记录机"))
        .expect("create machine");
    let machine_id = machine.id();

    // 造出“安装记录损坏/缺失”的现场：P09 的读取器会把绝对路径拼进错误文本。
    let recovery = root
        .data()
        .join("machines")
        .join(machine_id.canonical())
        .join("recovery");
    std::fs::create_dir_all(&recovery).expect("recovery dir");
    std::fs::write(recovery.join("restore-state.json"), b"{not json").expect("corrupt state");

    let readiness = backend.snapshot_readiness(machine_id).expect("readiness");
    assert!(!readiness.ready);
    assert_eq!(readiness.blockers.len(), 1, "{:?}", readiness.blockers);
    let blocker = &readiness.blockers[0];
    assert_eq!(
        blocker.code,
        taovm_application::SnapshotBlockerCode::InstallUnreadable
    );
    assert!(blocker.message.contains("损坏"), "{}", blocker.message);
    // 本轮修根：管理器侧文案本身就不带数据根/stat/os error，而不是只在出口抹。
    let local_text = format!(
        "{} {} {:?}",
        blocker.message, blocker.hint, readiness.evidence
    );
    for forbidden in [data_root.as_str(), "os error", "stat"] {
        assert!(
            !local_text.contains(forbidden),
            "{forbidden} 不得出现在管理器侧：{local_text}"
        );
    }

    let client = pair_identity(&root, &hosted.console, "snap-real", identity::KIND_CLI)
        .await
        .expect("pairing");
    let data = client
        .call(
            ControlOp::SnapshotList,
            snapshot_list_args(machine_id),
            CancelToken::new(),
        )
        .await
        .expect("snapshot_list");
    let text = data.to_string();
    assert!(!text.contains(&data_root), "控制通道不得返回数据根：{text}");
    assert!(!text.contains("os error"), "{text}");
    assert_eq!(data["ready"], serde_json::json!(false));
    assert_eq!(
        data["blockers"][0]["code"],
        "TAOVM_SNAPSHOT_INSTALL_UNREADABLE"
    );

    stop_host(hosted).await;
}

/// P19b：同一数据根第二次启动的交接，共享同一个控制通道与同一份用户证明。
///
/// 这里的五个用例共同证明“交接只排队、不授权、不越权”：
///
/// 1. 正确证明 + 合法描述文件 → `HandoffAccepted { queued: true }`，且请求被排队；
/// 2. 错误证明（另一个 Windows 用户的令牌）→ `CHANNEL_USER_MISMATCH`；
/// 3. 相对路径 → `BAD_FRAME`；
/// 4. 控制操作目录里没有交接帧能触发的能力（它不是 `ControlOp`）；
/// 5. 交接在 AI 控制入口**关闭**时仍然可用，而且不产生客户端身份或配对记录。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handoff_queues_a_shortcut_for_the_closed_entry_without_pairing() {
    let root = TempRoot::new("handoff-queue");
    // Closed entry on purpose: a host shortcut belongs to the user, not to AI control.
    let host = start_host_closed(&root).await;
    let descriptor = write_handoff_descriptor(&root);

    // The client never has an identity file, is never paired and never registers.
    let control_dir = pipe::control_dir(&root.data());
    let token = pipe::read_channel_token(&control_dir).expect("channel token");
    let name = pipe::pipe_name(&root.data(), &token).expect("pipe name");
    let stream = pipe::connect_client_pipe(&name).await.expect("connect");
    let (read_half, mut writer) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::new(read_half);
    let nonce = wire::fresh_nonce().expect("nonce");
    let proof = pipe::channel_proof(&token, pipe::HANDOFF_PROOF_ID, &nonce).expect("handoff proof");
    wire::write_frame(
        &mut writer,
        &wire::ClientFrame::Handoff {
            v: wire::PROTOCOL_VERSION,
            client_nonce: nonce,
            channel_proof: proof,
            path: descriptor.display().to_string(),
        },
    )
    .await
    .expect("handoff frame");
    match wire::read_frame::<_, _>(&mut reader)
        .await
        .expect("answer")
        .expect("server answered")
    {
        wire::ServerFrame::HandoffAccepted { queued, message } => {
            assert!(queued, "handoff must be queued: {message}");
            // The answer never claims the app opened.
            assert!(message.contains("等待用户确认"), "{message}");
        }
        other => panic!("unexpected handoff answer: {other:?}"),
    }

    // The request is waiting for the user; nothing was launched and no client exists.
    let pending = host
        .manager
        .backend()
        .apps_take_pending_shortcut()
        .expect("take pending")
        .expect("one queued request");
    assert_eq!(pending.bundle().as_str(), "com.apple.Safari");
    assert!(
        host.manager
            .backend()
            .apps_take_pending_shortcut()
            .expect("take pending again")
            .is_none(),
        "taking must consume the request exactly once"
    );
    let status = host.console.snapshot();
    assert_eq!(status.paired_clients, 0, "handoff must not create a client");
    assert!(
        status.clients.is_empty(),
        "handoff must not register a connection"
    );
    stop_host(host).await;
}

/// A caller that cannot decrypt this user's DPAPI channel token is refused before
/// the manager looks at the path at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handoff_from_another_user_token_is_refused() {
    let root = TempRoot::new("handoff-foreign");
    let host = start_host_closed(&root).await;
    let descriptor = write_handoff_descriptor(&root);
    let control_dir = pipe::control_dir(&root.data());
    let token = pipe::read_channel_token(&control_dir).expect("channel token");
    let name = pipe::pipe_name(&root.data(), &token).expect("pipe name");
    let stream = pipe::connect_client_pipe(&name).await.expect("connect");
    let (read_half, mut writer) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::new(read_half);
    let nonce = wire::fresh_nonce().expect("nonce");
    // Same shape, different key: this is what another Windows account looks like
    // from the manager's side.
    let foreign = vec![7u8; token.len()];
    let proof = pipe::channel_proof(&foreign, pipe::HANDOFF_PROOF_ID, &nonce).expect("proof");
    wire::write_frame(
        &mut writer,
        &wire::ClientFrame::Handoff {
            v: wire::PROTOCOL_VERSION,
            client_nonce: nonce,
            channel_proof: proof,
            path: descriptor.display().to_string(),
        },
    )
    .await
    .expect("handoff frame");
    match wire::read_frame::<_, _>(&mut reader)
        .await
        .expect("answer")
        .expect("server answered")
    {
        wire::ServerFrame::Bye { error } => {
            assert_eq!(error.code(), codes::CHANNEL_USER_MISMATCH)
        }
        other => panic!("foreign proof must be refused, got {other:?}"),
    }
    assert!(
        host.manager
            .backend()
            .apps_take_pending_shortcut()
            .expect("take pending")
            .is_none(),
        "a refused handoff must not queue anything"
    );
    stop_host(host).await;
}

/// Only one absolute path is accepted; a relative path cannot be resolved
/// against the manager's working directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handoff_refuses_a_relative_path() {
    let root = TempRoot::new("handoff-relative");
    let host = start_host_closed(&root).await;
    let control_dir = pipe::control_dir(&root.data());
    let token = pipe::read_channel_token(&control_dir).expect("channel token");
    let name = pipe::pipe_name(&root.data(), &token).expect("pipe name");
    let stream = pipe::connect_client_pipe(&name).await.expect("connect");
    let (read_half, mut writer) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::new(read_half);
    let nonce = wire::fresh_nonce().expect("nonce");
    let proof = pipe::channel_proof(&token, pipe::HANDOFF_PROOF_ID, &nonce).expect("proof");
    wire::write_frame(
        &mut writer,
        &wire::ClientFrame::Handoff {
            v: wire::PROTOCOL_VERSION,
            client_nonce: nonce,
            channel_proof: proof,
            path: "shortcuts/relative.taovm-shortcut.json".to_owned(),
        },
    )
    .await
    .expect("handoff frame");
    match wire::read_frame::<_, _>(&mut reader)
        .await
        .expect("answer")
        .expect("server answered")
    {
        wire::ServerFrame::Bye { error } => assert_eq!(error.code(), codes::BAD_FRAME),
        other => panic!("relative path must be refused, got {other:?}"),
    }
    stop_host(host).await;
}

/// Write one real descriptor through the manager's own store so the fixture cannot
/// drift from the shipped document format.
fn write_handoff_descriptor(root: &TempRoot) -> std::path::PathBuf {
    let shortcut = taovm_application::HostShortcut::new(
        taovm_domain::MachineId::new_v4(),
        taovm_application::apps::BundleId::parse("com.apple.Safari").expect("bundle"),
        taovm_application::apps::OpenMode::DetachedWindow,
        "Safari",
    )
    .expect("shortcut");
    let export = taovm_manager::apps::ShortcutStore::in_root(&root.data())
        .export(&shortcut)
        .expect("export descriptor");
    std::path::PathBuf::from(export.path)
}

/// The desktop entry calls the blocking helper from a thread with no runtime.
/// It must build its own short-lived runtime, report "queued" (never "opened"),
/// and stay usable for a repeated double-click.
#[test]
fn blocking_handoff_helper_queues_without_a_client_identity() {
    let root = TempRoot::new("handoff-helper");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("host runtime");
    let hosted = runtime.block_on(start_host_closed(&root));
    let descriptor = write_handoff_descriptor(&root);

    // No ambient runtime on this thread: the helper owns its own.
    let outcome = taovm_control::deliver_shortcut_handoff(&root.data(), &descriptor)
        .expect("handoff accepted");
    assert!(outcome.queued, "{}", outcome.message);
    assert!(
        outcome.message.contains("等待用户确认"),
        "the helper must not claim the app opened: {}",
        outcome.message
    );

    // A repeated double-click is accepted again but de-duplicated in the queue.
    let again = taovm_control::deliver_shortcut_handoff(&root.data(), &descriptor)
        .expect("second handoff accepted");
    assert!(again.queued, "{}", again.message);
    let backend = hosted.manager.backend();
    assert!(
        backend
            .apps_take_pending_shortcut()
            .expect("take")
            .is_some()
    );
    assert!(
        backend
            .apps_take_pending_shortcut()
            .expect("take again")
            .is_none(),
        "the same route must be queued once"
    );
    runtime.block_on(stop_host(hosted));
}

// ---------------------------------------------------------------------------
// P19d/P19e：应用启动/复用在 MCP、CLI、工作台与宿主快捷方式之间打通。
//
// 下面的测试全部经真实命名管道与真实管理器装配；唯一替代是应用适配器
// （`AppsChannelMode::Fixture`，依赖库启用调试断言时存在）。控制通道看到的
// “已展示/已聚焦”必须来自工作台侧对同一条请求的回报，测试用
// `WorkbenchBackend` 的同一组方法模拟那个回报，因此不需要启动 GPUI。
// ---------------------------------------------------------------------------

/// Create one machine through the real control channel and return its id.
#[cfg(debug_assertions)]
async fn create_machine(client: &ControlClient, name: &str) -> String {
    let created = client
        .call(ControlOp::VmCreate, create_args(name), CancelToken::new())
        .await
        .expect("create machine");
    created["id"].as_str().expect("machine id").to_owned()
}

/// Take the next host-window request the way the GPUI main thread would.
///
/// Polling (instead of sleeping once) keeps the test independent of scheduler
/// timing; the call itself is one in-memory queue pop followed by the manager’s
/// authoritative hand-off check.
#[cfg(debug_assertions)]
async fn next_host_request(
    backend: &Arc<dyn WorkbenchBackend>,
) -> taovm_application::AppWindowRequest {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut taken = backend
            .apps_take_host_window_requests()
            .expect("take host window requests")
            .requests;
        if let Some(request) = taken.pop() {
            assert!(
                taken.is_empty(),
                "these tests expect one request at a time, got {taken:?}"
            );
            return request;
        }
        assert!(
            Instant::now() < deadline,
            "no host window request reached the workbench within 5 s"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Read `window_list` for one machine.
#[cfg(debug_assertions)]
async fn window_list(client: &ControlClient, vm_id: &str) -> Value {
    client
        .call(
            ControlOp::WindowList,
            taovm_control::encode(&taovm_control::args::WindowListArgs {
                vm_id: vm_id.to_owned(),
            }),
            CancelToken::new(),
        )
        .await
        .expect("window_list")
}

/// Launch (or reuse) one app through the channel.
#[cfg(debug_assertions)]
async fn launch_app(
    client: &ControlClient,
    vm_id: &str,
    bundle: &str,
    wait_ms: u64,
) -> Result<Value, ControlError> {
    client
        .call(
            ControlOp::AppLaunch,
            taovm_control::encode(&taovm_control::args::AppLaunchArgs {
                vm_id: vm_id.to_owned(),
                bundle: bundle.to_owned(),
                mode: Some("detached_window".to_owned()),
                expect_generation: None,
                wait_ms: Some(wait_ms),
            }),
            CancelToken::new(),
        )
        .await
}

/// 一次启动只产生一个窗口；重复激活复用同一窗口；附着不会启动；代次过期被拒。
#[cfg(debug_assertions)]
#[tokio::test]
async fn app_control_launches_presents_and_reuses_one_window() {
    let root = TempRoot::new("app-control");
    let host = start_host_with_apps(&root).await;
    let client = pair_identity(&root, &host.console, "app-codex", identity::KIND_MCP)
        .await
        .expect("pair app client");
    let vm_id = create_machine(&client, "应用通道").await;
    let data_root_text = root.data().display().to_string();
    let backend = host.manager.backend();

    // 1. 目录是只读的，明确标为夹具且未实机验证，不出现宿主路径。
    let list = client
        .call(
            ControlOp::AppList,
            taovm_control::encode(&taovm_control::args::AppListArgs {
                vm_id: vm_id.clone(),
                refresh: Some(true),
            }),
            CancelToken::new(),
        )
        .await
        .expect("app_list");
    assert_eq!(list["adapter"], json!("fixture"));
    assert_eq!(list["adapter_label"], json!("隔离夹具"));
    assert_eq!(list["verified"], json!(false));
    assert_eq!(list["entries"].as_array().map(Vec::len), Some(4));
    assert_eq!(list["groups"].as_array().map(Vec::len), Some(2));
    assert!(
        !list.to_string().contains(&data_root_text),
        "app_list leaked the data root"
    );

    // 2. 单独打开：请求被受理，但窗口还没交给工作台，状态只能是 accepted。
    let launch = launch_app(&client, &vm_id, "com.apple.Safari", 0)
        .await
        .expect("app_launch");
    assert_eq!(launch["status"], json!("accepted"), "{launch}");
    assert_eq!(launch["pending"], json!(true), "{launch}");
    assert_eq!(launch["step"], json!("launch_in_guest"), "{launch}");
    assert_eq!(launch["launched"], json!(true), "{launch}");
    assert_eq!(
        launch["presentation"]["status"],
        json!("queued"),
        "{launch}"
    );
    let key = launch["window"]["key"].as_u64().expect("window key");

    // 3. window_list 读到同一条排队请求，仍未变成 presented。
    let windows = window_list(&client, &vm_id).await;
    assert_eq!(windows["windows"].as_array().map(Vec::len), Some(1));
    assert_eq!(windows["windows"][0]["key"], json!(key));
    assert_eq!(
        windows["windows"][0]["presentation"]["status"],
        json!("queued")
    );

    // 4. 工作台取走并回报：交接点已经合并权威身份，取走后记录是 dispatching。
    let request = next_host_request(&backend).await;
    assert_eq!(request.key(), key);
    assert_eq!(request.requested_by, "app-codex");
    assert_eq!(request.identity.bundle_id.as_str(), "com.apple.Safari");
    let records = backend
        .apps_host_window_records(vm_id.parse().expect("machine id"))
        .expect("records");
    assert_eq!(
        records.iter().next_back().map(|record| record.status),
        Some(taovm_application::AppWindowRecordStatus::Dispatching)
    );
    backend
        .apps_report_host_window(request.id, taovm_application::AppWindowOutcome::Presented)
        .expect("report presented");
    let windows = window_list(&client, &vm_id).await;
    assert_eq!(
        windows["windows"][0]["presentation"]["status"],
        json!("presented")
    );

    // 5. 重复激活复用同一窗口，不启动第二个进程。
    let again = launch_app(&client, &vm_id, "com.apple.Safari", 0)
        .await
        .expect("second launch");
    assert_eq!(again["step"], json!("focus_open_proxy"), "{again}");
    assert_eq!(again["launched"], json!(false), "{again}");
    assert_eq!(again["reused"], json!(true), "{again}");
    let windows = window_list(&client, &vm_id).await;
    assert_eq!(
        windows["windows"].as_array().map(Vec::len),
        Some(1),
        "重复激活不得创建第二个窗口"
    );
    assert_eq!(windows["windows"][0]["key"], json!(key));

    // 6. 附着未运行的应用必须拒绝，并指向 app_launch。
    let attach = client
        .call(
            ControlOp::AppAttach,
            taovm_control::encode(&taovm_control::args::AppAttachArgs {
                vm_id: vm_id.clone(),
                bundle: "com.apple.TextEdit".to_owned(),
                expect_generation: None,
                wait_ms: Some(0),
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("attach must refuse a missing app");
    assert_eq!(attach.code(), "TAOVM_APP_NOT_FOUND", "{attach}");
    assert!(
        attach.message().contains("未在来宾中运行"),
        "attach must explain that nothing is running: {attach}"
    );

    // 7. 代次守卫：旧代次在触达适配器前就被拒绝。
    let stale = client
        .call(
            ControlOp::AppLaunch,
            taovm_control::encode(&taovm_control::args::AppLaunchArgs {
                vm_id: vm_id.clone(),
                bundle: "com.apple.Safari".to_owned(),
                mode: None,
                expect_generation: Some(99),
                wait_ms: Some(0),
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("stale generation must be refused");
    assert_eq!(stale.code(), "TAOVM_APP_STALE_GENERATION", "{stale}");

    stop_host(host).await;
}

/// 聚焦必须在工作台确认之后：首帧前只报“已展示”，首帧后才交接输入焦点。
#[cfg(debug_assertions)]
#[tokio::test]
async fn window_focus_waits_for_the_workbench_and_the_first_frame() {
    let root = TempRoot::new("app-focus");
    let host = start_host_with_apps(&root).await;
    let client = pair_identity(&root, &host.console, "app-focus", identity::KIND_MCP)
        .await
        .expect("pair app client");
    let vm_id = create_machine(&client, "应用聚焦").await;
    let backend = host.manager.backend();

    let launch = launch_app(&client, &vm_id, "com.apple.TextEdit", 0)
        .await
        .expect("app_launch");
    let key = launch["window"]["key"].as_u64().expect("window key");
    let request = next_host_request(&backend).await;
    backend
        .apps_report_host_window(request.id, taovm_application::AppWindowOutcome::Presented)
        .expect("report presented");

    // 没有首帧：宿主窗口置前不等于交接输入焦点。
    let focus_client = client_for(&root, "app-focus", identity::KIND_MCP).expect("focus client");
    let focus_args = taovm_control::args::WindowFocusArgs {
        vm_id: vm_id.clone(),
        window_key: key,
        expect_generation: None,
        wait_ms: Some(2_000),
    };
    let pending = tokio::spawn(async move {
        focus_client
            .call(
                ControlOp::WindowFocus,
                taovm_control::encode(&focus_args),
                CancelToken::new(),
            )
            .await
    });
    let request = next_host_request(&backend).await;
    assert_eq!(request.kind, taovm_application::AppWindowRequestKind::Focus);
    backend
        .apps_report_host_window(request.id, taovm_application::AppWindowOutcome::Focused)
        .expect("report raised");
    let focus = pending.await.expect("focus task").expect("window_focus");
    assert_eq!(focus["status"], json!("presented"), "{focus}");
    assert_eq!(
        focus["notice"],
        json!("宿主窗口已置前；尚未收到首帧，输入焦点暂未交接"),
        "{focus}"
    );
    assert_eq!(window_list(&client, &vm_id).await["focused"], Value::Null);

    // 首帧到达后同一窗口才真正聚焦并交接输入。
    let frame = backend
        .apps_next_frame(vm_id.parse().expect("machine id"), key, 0, 200)
        .expect("frame poll");
    assert!(
        matches!(&frame, taovm_application::apps::AppsFramePoll::Frame(_)),
        "the fixture must answer a frame: {frame:?}"
    );
    let focus_client = client_for(&root, "app-focus", identity::KIND_MCP).expect("focus client");
    let focus_args = taovm_control::args::WindowFocusArgs {
        vm_id: vm_id.clone(),
        window_key: key,
        expect_generation: None,
        wait_ms: Some(2_000),
    };
    let focused = tokio::spawn(async move {
        focus_client
            .call(
                ControlOp::WindowFocus,
                taovm_control::encode(&focus_args),
                CancelToken::new(),
            )
            .await
    });
    let request = next_host_request(&backend).await;
    backend
        .apps_report_host_window(request.id, taovm_application::AppWindowOutcome::Focused)
        .expect("report focused");
    let focused = focused.await.expect("focus task").expect("window_focus");
    assert_eq!(focused["status"], json!("focused"), "{focused}");
    let windows = window_list(&client, &vm_id).await;
    assert_eq!(windows["focused"], json!(key));
    assert_eq!(windows["windows"][0]["focused"], json!(true));

    // 用户接管后聚焦被拒，读取仍可用；排队中的窗口请求被停止。
    host.console.takeover();
    let client_read = client_for(&root, "app-focus", identity::KIND_MCP).expect("reader");
    let read = client_read
        .call(
            ControlOp::WindowList,
            taovm_control::encode(&taovm_control::args::WindowListArgs {
                vm_id: vm_id.clone(),
            }),
            CancelToken::new(),
        )
        .await
        .expect("reads stay available during takeover");
    assert_eq!(read["windows"].as_array().map(Vec::len), Some(1));
    let refused = launch_app(&client, &vm_id, "com.apple.Safari", 0)
        .await
        .expect_err("takeover must stop writes");
    assert_eq!(refused.code(), codes::AI_CONTROL_STOPPED, "{refused}");
    host.console.resume_control();

    stop_host(host).await;
}

/// 两个已配对客户端同时启动同一应用：只产生一个窗口、一条请求。
#[cfg(debug_assertions)]
#[tokio::test]
async fn two_clients_share_one_activation_and_one_window() {
    let root = TempRoot::new("app-concurrent");
    let host = start_host_with_apps(&root).await;
    let first = pair_identity(&root, &host.console, "app-one", identity::KIND_MCP)
        .await
        .expect("pair first");
    let second = pair_identity(&root, &host.console, "app-two", identity::KIND_MCP)
        .await
        .expect("pair second");
    let vm_id = create_machine(&first, "并发应用").await;
    let backend = host.manager.backend();

    let vm_a = vm_id.clone();
    let vm_b = vm_id.clone();
    let left = tokio::spawn(async move { launch_app(&first, &vm_a, "com.apple.Safari", 0).await });
    let right =
        tokio::spawn(async move { launch_app(&second, &vm_b, "com.apple.Safari", 0).await });
    let left = left.await.expect("left join").expect("left launch");
    let right = right.await.expect("right join").expect("right launch");
    assert_eq!(left["window"]["key"], right["window"]["key"]);
    assert!(
        left["step"] == json!("launch_in_guest") || right["step"] == json!("launch_in_guest"),
        "至少一个请求真正启动应用：{left} / {right}"
    );
    let windows = window_list(
        &client_for(&root, "app-one", identity::KIND_MCP).expect("reader"),
        &vm_id,
    )
    .await;
    assert_eq!(
        windows["windows"].as_array().map(Vec::len),
        Some(1),
        "两个客户端只能共享一个窗口"
    );

    // 两条启动请求合并成一条宿主窗口请求。
    let requests = backend
        .apps_take_host_window_requests()
        .expect("take")
        .requests;
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(
        requests[0].key(),
        left["window"]["key"].as_u64().expect("key")
    );

    stop_host(host).await;
}

/// 撤销授权必须撤回尚未被工作台消费的窗口请求。
#[cfg(debug_assertions)]
#[tokio::test]
async fn revoking_a_client_withdraws_its_pending_window_request() {
    let root = TempRoot::new("app-revoke");
    let host = start_host_with_apps(&root).await;
    let identity_value =
        create_identity(&root, "app-revoked", identity::KIND_MCP).expect("identity");
    let client_id = identity_value.client_id().to_owned();
    let client = pair_identity(&root, &host.console, "app-revoked", identity::KIND_MCP)
        .await
        .expect("pair");
    let vm_id = create_machine(&client, "撤销应用").await;
    let backend = host.manager.backend();

    let vm = vm_id.clone();
    let waiting =
        tokio::spawn(async move { launch_app(&client, &vm, "com.apple.Safari", 5_000).await });
    // 等到请求真的入队后再撤销，否则测到的是另一条分支。
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let records = backend
            .apps_host_window_records(vm_id.parse().expect("machine id"))
            .expect("records");
        if !records.is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "no queued request before revoke");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let feedback = host.console.revoke_feedback(&client_id);
    assert!(feedback.ok, "{}", feedback.message);

    // 传输可能先关闭再送出取消应答；无论客户端看到哪个错误，排队的窗口请求
    // 都必须被撤回，否则撤销后仍可能弹出一个窗口。
    let outcome = tokio::time::timeout(Duration::from_secs(8), waiting)
        .await
        .expect("launch finishes after revoke")
        .expect("join");
    assert!(
        outcome.is_err(),
        "revoked launch must not succeed: {outcome:?}"
    );
    let taken = backend
        .apps_take_host_window_requests()
        .expect("take")
        .requests;
    assert!(
        taken.is_empty(),
        "a revoked request must not reach the workbench: {taken:?}"
    );
    let records = backend
        .apps_host_window_records(vm_id.parse().expect("machine id"))
        .expect("records");
    assert_eq!(
        records.iter().next_back().map(|record| record.status),
        Some(taovm_application::AppWindowRecordStatus::Cancelled)
    );

    stop_host(host).await;
}

/// 共同等待者：撤销 A 只能清掉 A 自己的等待，不能撤掉 B 正在等的请求。
#[cfg(debug_assertions)]
#[tokio::test]
async fn revoking_one_client_keeps_the_other_clients_shared_request() {
    let root = TempRoot::new("app-revoke-shared");
    let host = start_host_with_apps(&root).await;
    let identity_a = create_identity(&root, "app-a", identity::KIND_MCP).expect("identity a");
    let client_id_a = identity_a.client_id().to_owned();
    let a = pair_identity(&root, &host.console, "app-a", identity::KIND_MCP)
        .await
        .expect("pair a");
    let b = pair_identity(&root, &host.console, "app-b", identity::KIND_MCP)
        .await
        .expect("pair b");
    let vm_id = create_machine(&a, "共享窗口").await;
    let backend = host.manager.backend();

    let vm_a = vm_id.clone();
    let task_a =
        tokio::spawn(async move { launch_app(&a, &vm_a, "com.apple.Safari", 5_000).await });
    // 等 A 的请求入队后，再启动 B，让两者落到同一条去重后的请求上。
    let deadline = Instant::now() + Duration::from_secs(5);
    while backend
        .apps_host_window_records(vm_id.parse().expect("machine id"))
        .expect("records")
        .is_empty()
    {
        assert!(Instant::now() < deadline, "A's request did not queue");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let vm_b = vm_id.clone();
    let task_b =
        tokio::spawn(async move { launch_app(&b, &vm_b, "com.apple.Safari", 5_000).await });
    // 给 B 一点时间登记为第二个等待者（管理器按请求计数，不按连接）。
    tokio::time::sleep(Duration::from_millis(100)).await;

    let feedback = host.console.revoke_feedback(&client_id_a);
    assert!(feedback.ok, "{}", feedback.message);
    let first = task_a.await.expect("join a");
    assert!(
        first.is_err(),
        "the revoked client's own launch must fail: {first:?}"
    );

    // B 的请求仍在队列里：取走并回报后它必须得到 presented。
    let requests = backend
        .apps_take_host_window_requests()
        .expect("take")
        .requests;
    assert!(
        !requests.is_empty(),
        "B's shared request must survive A's revoke"
    );
    for request in &requests {
        backend
            .apps_report_host_window(request.id, taovm_application::AppWindowOutcome::Presented)
            .expect("report presented");
    }
    let second = tokio::time::timeout(Duration::from_secs(5), task_b)
        .await
        .expect("B finishes")
        .expect("join b");
    let second = second.expect("B's launch must still succeed");
    assert_eq!(second["status"], json!("presented"), "{second}");

    stop_host(host).await;
}

/// 撤销单个客户端时，它已经受理（调用方不再等待）的窗口请求也必须停止。
#[cfg(debug_assertions)]
#[tokio::test]
async fn revoking_a_client_stops_its_accepted_window_request() {
    let root = TempRoot::new("app-revoke-accepted");
    let host = start_host_with_apps(&root).await;
    let identity_value =
        create_identity(&root, "app-accepted", identity::KIND_MCP).expect("identity");
    let client_id = identity_value.client_id().to_owned();
    let client = pair_identity(&root, &host.console, "app-accepted", identity::KIND_MCP)
        .await
        .expect("pair");
    let vm_id = create_machine(&client, "已受理撤销").await;
    let backend = host.manager.backend();

    // wait=0：调用方拿到 accepted 就返回，没有在途等待可供撤销取消。
    let launch = launch_app(&client, &vm_id, "com.apple.Safari", 0)
        .await
        .expect("app_launch");
    assert_eq!(launch["presentation"]["status"], json!("queued"));

    let feedback = host.console.revoke_feedback(&client_id);
    assert!(feedback.ok, "{}", feedback.message);
    let taken = backend
        .apps_take_host_window_requests()
        .expect("take")
        .requests;
    assert!(
        taken.is_empty(),
        "a revoked client's accepted request must not reach the workbench: {taken:?}"
    );
    let records = backend
        .apps_host_window_records(vm_id.parse().expect("machine id"))
        .expect("records");
    assert_eq!(
        records.iter().next_back().map(|record| record.status),
        Some(taovm_application::AppWindowRecordStatus::Cancelled)
    );

    stop_host(host).await;
}

/// 用户接管停止尚未执行的窗口请求（排队中与已取走都不能再弹窗）。
#[cfg(debug_assertions)]
#[tokio::test]
async fn takeover_stops_pending_window_requests() {
    let root = TempRoot::new("app-takeover");
    let host = start_host_with_apps(&root).await;
    let client = pair_identity(&root, &host.console, "app-takeover", identity::KIND_MCP)
        .await
        .expect("pair");
    let vm_id = create_machine(&client, "接管应用").await;
    let backend = host.manager.backend();

    let launch = launch_app(&client, &vm_id, "com.apple.Safari", 0)
        .await
        .expect("app_launch");
    assert_eq!(launch["presentation"]["status"], json!("queued"));

    host.console.takeover();
    let taken = backend
        .apps_take_host_window_requests()
        .expect("take")
        .requests;
    assert!(
        taken.is_empty(),
        "takeover must stop queued window requests: {taken:?}"
    );
    let records = backend
        .apps_host_window_records(vm_id.parse().expect("machine id"))
        .expect("records");
    assert_eq!(
        records.iter().next_back().map(|record| record.status),
        Some(taovm_application::AppWindowRecordStatus::Cancelled)
    );
    let windows = window_list(&client, &vm_id).await;
    assert_eq!(
        windows["windows"][0]["presentation"]["status"],
        json!("cancelled")
    );
    host.console.resume_control();

    stop_host(host).await;
}

/// P16：命令与终端操作经受控通道到达应用用例，而不是停在“未提供”。
///
/// 这里不启动任何虚拟机，也不运行任何来宾命令：只验证发现清单、参数形状、
/// 未运行机器的生命周期门槛、只读终端查询、以及用户接管后的写拒绝/读允许。
/// “accepted 与执行结果分开”由 dispatch 的应答形状与规则层测试覆盖；端到端
/// 的真实来宾执行不在离线测试范围内。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guest_exec_is_reachable_over_the_control_channel() {
    let root = TempRoot::new("guest-exec");
    let host = start_host(&root).await;
    let client = pair_identity(&root, &host.console, "mcp-exec", identity::KIND_MCP)
        .await
        .expect("pairing");

    // 1) 发现清单：五个操作都在 capabilities 里，不再是 withheld。
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    let capabilities = status["capabilities"].as_array().expect("capabilities");
    let ops: Vec<&str> = capabilities
        .iter()
        .filter_map(|entry| entry["op"].as_str())
        .collect();
    for expected in [
        "guest_exec",
        "terminal_create",
        "terminal_write",
        "terminal_read",
        "terminal_close",
    ] {
        assert!(
            ops.contains(&expected),
            "{expected} missing from discovery: {ops:?}"
        );
    }
    let withheld = status["withheld"].as_array().expect("withheld");
    assert!(
        !withheld
            .iter()
            .any(|entry| entry["op"] == json!("guest_exec")),
        "guest_exec must no longer be withheld"
    );
    assert!(
        withheld
            .iter()
            .any(|entry| entry["op"] == json!("host_command")),
        "arbitrary host commands stay withheld forever"
    );

    // 2) 控制面新建 Ubuntu：默认保持断网且 Tools 未启用，必须明确报通道不可用，
    //    不能误报为“未运行”，更不能隐式开启 Tools 或建立连接。
    let created = client
        .call(
            ControlOp::VmCreate,
            json!({ "name": "Exec 默认断网", "guest_family": "linux" }),
            CancelToken::new(),
        )
        .await
        .expect("create machine");
    let disabled_id = created["id"].as_str().expect("machine id").to_owned();
    assert_eq!(created["spec"]["guest_tools"], json!(false));
    assert_eq!(created["spec"]["ubuntu_tools_network"], json!(false));
    assert_eq!(created["spec"]["network"]["mode"], json!("disconnected"));
    assert_eq!(created["observed"]["state"], json!("STOPPED"));
    let disabled_exec = client
        .call(
            ControlOp::GuestExec,
            json!({ "vm_id": disabled_id, "program": "uname", "args": ["-a"] }),
            CancelToken::new(),
        )
        .await
        .expect_err("Tools-disabled Ubuntu must refuse guest commands");
    assert_eq!(
        disabled_exec.code(),
        "TAOVM_APP_GUEST_CHANNEL_UNAVAILABLE",
        "{disabled_exec:?}"
    );
    assert!(disabled_exec.message().contains("没有启用 TaoVM Tools"));
    assert!(
        disabled_exec
            .hint()
            .is_some_and(|hint| hint.contains("打开 Tools"))
    );
    let disabled_read = client
        .call(
            ControlOp::TerminalRead,
            json!({ "vm_id": disabled_id }),
            CancelToken::new(),
        )
        .await
        .expect_err("Tools-disabled Ubuntu must not expose an execution plane");
    assert_eq!(
        disabled_read.code(),
        "TAOVM_APP_GUEST_CHANNEL_UNAVAILABLE",
        "{disabled_read:?}"
    );

    // 3) 显式构造“Tools 已启用、虚拟机未运行”的前提：应用层运行态门槛返回
    //    NOT_RUNNING；不依赖 Linux 默认值，也不启动任何虚拟机。
    let vm_id = seed_linux_machine_with_tools(&host, "Exec 验证")
        .canonical()
        .to_owned();
    let configured = client
        .call(
            ControlOp::VmGet,
            json!({ "vm_id": vm_id }),
            CancelToken::new(),
        )
        .await
        .expect("get Tools-enabled machine");
    assert_eq!(configured["spec"]["guest_tools"], json!(true));
    assert_eq!(configured["spec"]["ubuntu_tools_network"], json!(false));
    assert_eq!(configured["spec"]["network"]["mode"], json!("disconnected"));
    assert_eq!(configured["observed"]["state"], json!("STOPPED"));
    let refused = client
        .call(
            ControlOp::GuestExec,
            json!({ "vm_id": vm_id, "program": "uname", "args": ["-a"] }),
            CancelToken::new(),
        )
        .await
        .expect_err("a stopped Tools-enabled machine must refuse guest commands");
    assert_eq!(refused.code(), "TAOVM_APP_GUEST_NOT_RUNNING", "{refused:?}");

    // 4) 参数是结构化的：整行命令字段被拒绝，而不是被忽略或当成程序名。
    let invalid = client
        .call(
            ControlOp::GuestExec,
            json!({ "vm_id": vm_id, "command": "uname -a" }),
            CancelToken::new(),
        )
        .await
        .expect_err("a raw command wrapper must be rejected");
    assert_eq!(invalid.code(), codes::INVALID_REQUEST);

    // 5) 只读查询：不带 terminal 的 terminal_read 返回执行面状态与空终端列表。
    //    `enabled=true` 说明产品装配层已显式配置执行面（未配置时不会声明能力）；
    //    机器未运行、没有 Tools 会话，所以 `connected=false`。
    let listing = client
        .call(
            ControlOp::TerminalRead,
            json!({ "vm_id": vm_id }),
            CancelToken::new(),
        )
        .await
        .expect("terminal_read list");
    assert_eq!(listing["exec"]["enabled"], json!(true));
    assert_eq!(listing["exec"]["connected"], json!(false));
    assert_eq!(listing["terminals"], json!([]));

    // 6) 用户接管后写类操作被拒，只读查询仍可用；恢复后写类操作重新可达。
    assert!(host.console.takeover().contains("已接管"));
    let paused = client
        .call(
            ControlOp::GuestExec,
            json!({ "vm_id": vm_id, "program": "uname" }),
            CancelToken::new(),
        )
        .await
        .expect_err("takeover must stop guest command submissions");
    assert_eq!(paused.code(), codes::AI_CONTROL_STOPPED, "{paused:?}");
    let still_read = client
        .call(
            ControlOp::TerminalRead,
            json!({ "vm_id": vm_id }),
            CancelToken::new(),
        )
        .await;
    assert!(still_read.is_ok(), "{still_read:?}");
    host.console.resume_control();
    let after_resume = client
        .call(
            ControlOp::GuestExec,
            json!({ "vm_id": vm_id, "program": "uname" }),
            CancelToken::new(),
        )
        .await
        .expect_err("still stopped, but no longer blocked by takeover");
    assert_eq!(after_resume.code(), "TAOVM_APP_GUEST_NOT_RUNNING");

    drop(client);
    host.task.abort();
}

/// P16 回归：disable / revoke all 只是停止终端，不得留下“用户已接管”阻断。
///
/// 反例：enable → 配对 → disable → enable（或 revoke all 后重新配对）之后，
/// 执行面若被遗留在 `taken_over=true`，`guest_exec` 恒得 `exec_user_takeover`，
/// 而 `control_status` 仍报 `enabled=true、paused=false、available_now=true`，
/// 用户没有理由去调用恢复。真正的用户接管（`takeover`）才置位，`resume-control`
/// 必须解除。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disable_and_revoke_all_do_not_leave_guest_exec_taken_over() {
    let root = TempRoot::new("guest-exec-hooks");
    let (backend, probe, _control) = snapshot_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "exec-hooks", identity::KIND_MCP)
        .await
        .expect("pairing");
    let vm = "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d";
    let exec = |wait_ms: u64| {
        json!({
            "vm_id": vm,
            "program": "uname",
            "args": ["-a"],
            "wait_ms": wait_ms,
        })
    };

    // 1) 初始受理：accepted 只是受理，result 仍为空，状态为 queued。
    let data = client
        .call(ControlOp::GuestExec, exec(0), CancelToken::new())
        .await
        .expect("accepted");
    assert_eq!(data["accepted"], json!(true));
    assert_eq!(data["result"], Value::Null);
    assert_eq!(data["terminal"]["state"], json!("queued"));
    assert_eq!(data["terminal"]["succeeded"], json!(false));

    // 2) disable → enable：停止在跑终端，但不得调用用户接管、不得置位。
    assert!(console.disable().contains("已关闭"));
    assert!(console.enable().contains("已启用"));
    assert_eq!(
        probe
            .guest_takeovers
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "disable must not invoke guest_exec_takeover"
    );
    assert!(
        !probe
            .guest_taken_over
            .load(std::sync::atomic::Ordering::SeqCst),
        "disable must not leave the execution plane taken over"
    );
    let again = client
        .call(ControlOp::GuestExec, exec(0), CancelToken::new())
        .await
        .expect("disable then enable must not block guest commands");
    assert_eq!(again["accepted"], json!(true));

    // 3) revoke all → 重新配对：同样不得留下“已接管”阻断。
    assert!(console.revoke("all").contains("已撤销"));
    assert_eq!(
        probe
            .guest_takeovers
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "revoking all grants is not a user takeover"
    );
    let client = pair_identity(&root, &console, "exec-hooks-2", identity::KIND_MCP)
        .await
        .expect("re-pairing");
    let after_revoke = client
        .call(ControlOp::GuestExec, exec(0), CancelToken::new())
        .await
        .expect("re-pairing after revoke all must not inherit a takeover block");
    assert_eq!(after_revoke["accepted"], json!(true));

    // 4) 真正的用户接管：显式置位（只调用一次 takeover 钩子），只读状态能看到。
    assert!(console.takeover().contains("已接管"));
    assert_eq!(
        probe
            .guest_takeovers
            .load(std::sync::atomic::Ordering::SeqCst),
        1,
        "user takeover must invoke guest_exec_takeover exactly once"
    );
    let paused_read = client
        .call(
            ControlOp::TerminalRead,
            json!({ "vm_id": vm }),
            CancelToken::new(),
        )
        .await
        .expect("terminal_read is allowed while paused");
    assert_eq!(paused_read["exec"]["taken_over"], json!(true));
    // 接管期间写类操作由控制面直接拒绝（不触达执行面）。
    let refused = client
        .call(ControlOp::GuestExec, exec(0), CancelToken::new())
        .await
        .expect_err("user takeover must refuse new commands");
    assert_eq!(refused.code(), codes::AI_CONTROL_STOPPED, "{refused:?}");

    // 5) resume-control：解除控制面暂停与执行面接管态，命令重新可达。
    assert!(console.resume_control().contains("已恢复"));
    assert_eq!(
        probe
            .guest_resumes
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let resumed_read = client
        .call(
            ControlOp::TerminalRead,
            json!({ "vm_id": vm }),
            CancelToken::new(),
        )
        .await
        .expect("terminal_read after resume");
    assert_eq!(resumed_read["exec"]["taken_over"], json!(false));
    let resumed = client
        .call(ControlOp::GuestExec, exec(0), CancelToken::new())
        .await
        .expect("guest_exec after resume-control");
    assert_eq!(resumed["accepted"], json!(true));

    // 停止全部终端的钩子确实被 disable / revoke all 使用（只停不置位）。
    let stops = probe.guest_stops.lock().expect("guest stops").clone();
    assert!(
        stops.iter().any(|entry| entry.is_none()),
        "disable / revoke all must stop all running terminals: {stops:?}"
    );

    drop(client);
    stop_backend_host(task, &console).await;
}

/// P16 发现清单回归：`guest_exec`/`terminal_*` 的 `available_now` 不能只看入口
/// 开关与 `paused`。没有机器、没有已连接 Tools 会话或来宾未协商 `guest_exec` 时
/// 必须为 false；只有至少一台机器执行面 `enabled && connected && !taken_over`
/// 时写类操作才为 true，只读 `terminal_read` 在接管期间仍可用。伪后端只模拟
/// 协商/连接事实，不启动真实虚拟机，也不运行任何命令。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guest_exec_available_now_requires_connected_negotiated_session() {
    let root = TempRoot::new("exec-available");
    let (backend, probe, _control) = snapshot_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "exec-discovery", identity::KIND_MCP)
        .await
        .expect("pairing");
    let ops = [
        "guest_exec",
        "terminal_create",
        "terminal_write",
        "terminal_read",
        "terminal_close",
    ];
    let available = |status: &Value, op: &str| -> bool {
        status["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .find(|entry| entry["op"] == json!(op))
            .unwrap_or_else(|| panic!("missing {op} in discovery"))["available_now"]
            .as_bool()
            .expect("available_now must be a boolean")
    };

    // 1) 没有任何机器：不能虚报执行面可用。
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in ops {
        assert!(
            !available(&status, op),
            "{op} must not be available_now without any machine: {status}"
        );
    }

    // 2) 有机器且伪执行面已连接/已协商：五个操作均可用。
    let machine = snapshot_machine("exec-discovery");
    let vm_id = machine.id().canonical();
    probe.machines.lock().expect("machines").push(machine);
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in ops {
        assert!(
            available(&status, op),
            "{op} must be available with a connected negotiated session: {status}"
        );
    }

    // 3) 没有已连接 Tools 会话：不能报可用，实际调用得到 exec_not_connected。
    probe.set_guest_connected(false);
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in ops {
        assert!(
            !available(&status, op),
            "{op} must not be available_now while Tools is disconnected: {status}"
        );
    }
    let refused = client
        .call(
            ControlOp::GuestExec,
            json!({"vm_id": vm_id, "program": "uname", "wait_ms": 0}),
            CancelToken::new(),
        )
        .await
        .expect_err("disconnected exec plane must refuse submission");
    assert!(
        refused.message().contains("exec_not_connected"),
        "disconnected error must name exec_not_connected: {refused:?}"
    );

    // 4) 来宾未协商 guest_exec：同样不能报可用，实际调用得到 capability_missing。
    probe.set_guest_capability_missing();
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in ops {
        assert!(
            !available(&status, op),
            "{op} must not be available_now without negotiated capability: {status}"
        );
    }
    let refused = client
        .call(
            ControlOp::GuestExec,
            json!({"vm_id": vm_id, "program": "uname", "wait_ms": 0}),
            CancelToken::new(),
        )
        .await
        .expect_err("missing capability must refuse submission");
    assert!(
        refused.message().contains("exec_capability_missing"),
        "missing capability error must name exec_capability_missing: {refused:?}"
    );

    // 5) 恢复连接后写类重新可用；用户接管只允许只读 terminal_read。
    probe.set_guest_connected(true);
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in ops {
        assert!(
            available(&status, op),
            "{op} must become available again after renegotiation: {status}"
        );
    }
    assert!(console.takeover().contains("已接管"));
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in [
        "guest_exec",
        "terminal_create",
        "terminal_write",
        "terminal_close",
    ] {
        assert!(
            !available(&status, op),
            "{op} must be unavailable while user holds control: {status}"
        );
    }
    assert!(
        available(&status, "terminal_read"),
        "terminal_read remains available while paused with a connected session: {status}"
    );

    drop(client);
    stop_backend_host(task, &console).await;
}

/// P16 策略变更类型，用于确定性竞态回归。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecPolicyEvent {
    Revoke,
    Disable,
    Takeover,
}

/// P16 执行面写操作类型，用于确定性竞态回归。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecWriteKind {
    Submit,
    TerminalWrite,
}

/// 确定性竞态回归：策略变更与在途提交/写入必须在同一闸门下有序。
///
/// 为什么用后端闸门而不是 sleep 碰运气：先用 `GateHandle` 证明在途操作已经
/// 进入后端、尚未返回（旧实现此时仍可被撤销/禁用/接管扫描越过），再发起策略
/// 变更；修复后策略变更必须阻塞到闸门释放。释放后核对事件序列：在途后端操作
/// 先完成，策略停止/接管扫描随后才发生；所有终端都被收敛为对应终态；策略完成后
/// 的新提交/写入在触达后端前被拒绝，不会在扫描后投递新提交/写入，也不会留下
/// 控制面仍视为存活的终端（已随轮询应答发到网关的 Start 仍有一个 RTT 启动窗口，
/// 见业务文档）。
///
/// 同一辅助函数在 3 种策略事件 × 2 种写操作上逐一实跑，所有同步点都是通道或
/// 有界等待，不依赖真实虚拟机、真实命令或真实来宾。
async fn run_exec_policy_race(event: ExecPolicyEvent, kind: ExecWriteKind) {
    let root = TempRoot::new("exec-policy-race");
    let (backend, probe, _control) = snapshot_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = Arc::new(
        pair_identity(&root, &console, "exec-race", identity::KIND_MCP)
            .await
            .expect("pairing"),
    );
    let client_id = client.identity().client_id().to_owned();
    let vm = "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d";
    let submit_args = json!({
        "vm_id": vm,
        "program": "uname",
        "args": ["-a"],
        "wait_ms": 0,
    });

    // 写入场景先建一个已有终端并模拟来宾确认开始；提交场景直接竞争提交。
    let existing_terminal = match kind {
        ExecWriteKind::Submit => None,
        ExecWriteKind::TerminalWrite => {
            let data = client
                .call(
                    ControlOp::GuestExec,
                    submit_args.clone(),
                    CancelToken::new(),
                )
                .await
                .expect("setup terminal");
            let terminal = data["terminal"]["terminal"]
                .as_str()
                .expect("terminal id")
                .to_owned();
            probe.mark_guest_running(&terminal);
            Some(terminal)
        }
    };

    let mut gate = match kind {
        ExecWriteKind::Submit => probe.arm_guest_submit_gate(),
        ExecWriteKind::TerminalWrite => probe.arm_guest_write_gate(),
    };
    let caller = Arc::clone(&client);
    let target_terminal = existing_terminal.clone();
    let in_flight_args = submit_args.clone();
    let in_flight = tokio::spawn(async move {
        match kind {
            ExecWriteKind::Submit => {
                caller
                    .call(ControlOp::GuestExec, in_flight_args, CancelToken::new())
                    .await
            }
            ExecWriteKind::TerminalWrite => {
                caller
                    .call(
                        ControlOp::TerminalWrite,
                        json!({
                            "vm_id": vm,
                            "terminal": target_terminal.expect("existing terminal id"),
                            "data": "x",
                        }),
                        CancelToken::new(),
                    )
                    .await
            }
        }
    });
    gate.wait_entered().await;
    let submit_calls_before = probe
        .guest_submit_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    let write_calls_before = probe
        .guest_write_calls
        .load(std::sync::atomic::Ordering::SeqCst);

    let transition_console = console.clone();
    let transition = tokio::task::spawn_blocking(move || match event {
        ExecPolicyEvent::Revoke => transition_console.revoke(&client_id),
        ExecPolicyEvent::Disable => transition_console.disable(),
        ExecPolicyEvent::Takeover => transition_console.takeover(),
    });
    let mut transition = transition;
    // 在途操作仍被闸门阻塞时，策略变更不得越过它完成扫描（旧实现会立即返回）。
    let early = tokio::time::timeout(Duration::from_millis(120), &mut transition).await;
    assert!(
        early.is_err(),
        "{event:?} must wait for in-flight {kind:?} before scanning; finished early: {:?}",
        early.ok()
    );
    match event {
        ExecPolicyEvent::Takeover => assert_eq!(
            probe
                .guest_takeovers
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "takeover hook must not run while {kind:?} is in flight"
        ),
        ExecPolicyEvent::Revoke | ExecPolicyEvent::Disable => assert!(
            probe.guest_stops.lock().expect("guest stops").is_empty(),
            "stop scan must not run while {kind:?} is in flight"
        ),
    }

    gate.release();
    let outcome = tokio::time::timeout(Duration::from_secs(10), in_flight)
        .await
        .expect("in-flight call finishes after release")
        .expect("in-flight task joined");
    assert!(
        outcome.is_ok(),
        "in-flight {kind:?} must complete before transition scan: {outcome:?}"
    );
    let report = tokio::time::timeout(Duration::from_secs(10), transition)
        .await
        .expect("transition finishes after in-flight call")
        .expect("transition task joined");
    match event {
        ExecPolicyEvent::Revoke => assert!(report.contains("已撤销"), "{report}"),
        ExecPolicyEvent::Disable => assert!(report.contains("已关闭"), "{report}"),
        ExecPolicyEvent::Takeover => assert!(report.contains("已接管"), "{report}"),
    }

    let terminals = probe.guest_terminals();
    assert!(
        !terminals.is_empty(),
        "the race must leave observable terminal evidence"
    );
    let expected_phase = match event {
        ExecPolicyEvent::Revoke | ExecPolicyEvent::Disable => GuestExecPhase::Cancelled,
        ExecPolicyEvent::Takeover => GuestExecPhase::TakenOver,
    };
    for terminal in &terminals {
        assert_eq!(
            terminal.phase, expected_phase,
            "{event:?}/{kind:?} left a non-terminal or wrongly stopped terminal: {terminal:?}"
        );
    }

    // 事件序列必须证明策略扫描在后、在途写入在前，且扫描后没有新的提交进入后端。
    let events = probe.guest_events();
    let scan_event = match event {
        ExecPolicyEvent::Takeover => "takeover_enter",
        ExecPolicyEvent::Revoke | ExecPolicyEvent::Disable => "stop_enter",
    };
    let scan_index = events
        .iter()
        .position(|entry| entry == scan_event)
        .unwrap_or_else(|| panic!("{event:?}/{kind:?} missing {scan_event}: {events:?}"));
    let completed_event = match kind {
        ExecWriteKind::Submit => "submit_exit",
        ExecWriteKind::TerminalWrite => "write_exit",
    };
    let completed_index = events
        .iter()
        .position(|entry| entry == completed_event)
        .unwrap_or_else(|| panic!("{event:?}/{kind:?} missing {completed_event}: {events:?}"));
    assert!(
        completed_index < scan_index,
        "{event:?}/{kind:?} scanned before in-flight operation completed: {events:?}"
    );
    let created_count = events
        .iter()
        .filter(|entry| entry.as_str() == "submit_created")
        .count();
    // 两种场景都恰好只建了一个终端：写入场景是 setup，提交场景是在途提交；
    // 扫描之后没有任何新终端进入后端。
    assert_eq!(
        created_count, 1,
        "{event:?}/{kind:?} must not create a terminal after the scan: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|entry| entry.as_str() == "write_exit")
            .count(),
        match kind {
            ExecWriteKind::Submit => 0,
            ExecWriteKind::TerminalWrite => 1,
        },
        "{event:?}/{kind:?} in-flight write count: {events:?}"
    );

    // 策略完成后的新提交/写入不得触达后端。
    let expected_error = match event {
        ExecPolicyEvent::Revoke => codes::AUTHORIZATION_REVOKED,
        ExecPolicyEvent::Disable | ExecPolicyEvent::Takeover => codes::AI_CONTROL_STOPPED,
    };
    let late_submit = client
        .call(ControlOp::GuestExec, submit_args, CancelToken::new())
        .await
        .expect_err("post-policy submission must be refused");
    assert_eq!(
        late_submit.code(),
        expected_error,
        "{event:?}/{kind:?} late submit: {late_submit:?}"
    );
    assert_eq!(
        probe
            .guest_submit_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        submit_calls_before,
        "{event:?}/{kind:?} late submit must not reach the backend"
    );
    let target_terminal = terminals
        .last()
        .map(|terminal| terminal.terminal.clone())
        .expect("a terminal to address");
    let late_write = client
        .call(
            ControlOp::TerminalWrite,
            json!({
                "vm_id": vm,
                "terminal": target_terminal,
                "data": "late",
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("post-policy stdin write must be refused");
    assert_eq!(
        late_write.code(),
        expected_error,
        "{event:?}/{kind:?} late write: {late_write:?}"
    );
    assert_eq!(
        probe
            .guest_write_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        write_calls_before,
        "{event:?}/{kind:?} late write must not reach the backend"
    );

    drop(client);
    stop_backend_host(task, &console).await;
}

/// 撤销与禁用必须与在途提交、stdin 写入线性化，并在扫描前收走所有终端。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_and_disable_wait_for_inflight_exec_submit_and_write() {
    for event in [ExecPolicyEvent::Revoke, ExecPolicyEvent::Disable] {
        for kind in [ExecWriteKind::Submit, ExecWriteKind::TerminalWrite] {
            run_exec_policy_race(event, kind).await;
        }
    }
}

/// 用户接管必须与在途提交、stdin 写入线性化，并把所有终端收敛为 taken_over。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn takeover_waits_for_inflight_exec_submit_and_write() {
    for kind in [ExecWriteKind::Submit, ExecWriteKind::TerminalWrite] {
        run_exec_policy_race(ExecPolicyEvent::Takeover, kind).await;
    }
}

/// P16 来宾文件接口：操作目录可达真实控制链路，参数拒绝任意宿主路径，
/// 用户接管期间写类文件操作被拒而只读列举仍可达（链路不会伪造成功）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guest_files_are_reachable_over_the_control_channel() {
    let root = TempRoot::new("guest-files");
    let host = start_host(&root).await;
    let client = pair_identity(&root, &host.console, "mcp-files", identity::KIND_MCP)
        .await
        .expect("pairing");

    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    let capabilities = status["capabilities"].as_array().expect("capabilities");
    let ops: Vec<&str> = capabilities
        .iter()
        .filter_map(|entry| entry["op"].as_str())
        .collect();
    for expected in [
        "file_list",
        "file_read",
        "file_write",
        "file_upload",
        "file_download",
        "file_move",
    ] {
        assert!(ops.contains(&expected), "{expected} missing: {ops:?}");
    }
    let withheld = status["withheld"].as_array().expect("withheld");
    for blocked in ["file_read", "share_mount", "host_command"] {
        if blocked == "file_read" {
            assert!(!withheld.iter().any(|entry| entry["op"] == json!(blocked)));
        } else {
            assert!(withheld.iter().any(|entry| entry["op"] == json!(blocked)));
        }
    }

    // 默认控制面新建 Ubuntu 保持断网且 Tools 未启用：文件操作明确报通道不可用，
    // 不误报未运行，也不隐式开启 Tools/连接。
    let created = client
        .call(
            ControlOp::VmCreate,
            json!({"name": "Files 默认断网", "guest_family": "linux"}),
            CancelToken::new(),
        )
        .await
        .expect("create machine");
    let disabled_id = created["id"].as_str().expect("machine id").to_owned();
    assert_eq!(created["spec"]["guest_tools"], json!(false));
    assert_eq!(created["spec"]["ubuntu_tools_network"], json!(false));
    assert_eq!(created["spec"]["network"]["mode"], json!("disconnected"));
    assert_eq!(created["observed"]["state"], json!("STOPPED"));
    let disabled_list = client
        .call(
            ControlOp::FileList,
            json!({"vm_id": disabled_id, "root": "work"}),
            CancelToken::new(),
        )
        .await
        .expect_err("Tools-disabled Ubuntu must refuse guest files");
    assert_eq!(
        disabled_list.code(),
        "TAOVM_APP_GUEST_CHANNEL_UNAVAILABLE",
        "{disabled_list:?}"
    );
    assert!(disabled_list.message().contains("没有启用 TaoVM Tools"));
    assert!(
        disabled_list
            .hint()
            .is_some_and(|hint| hint.contains("打开 Tools"))
    );
    let disabled_write = client
        .call(
            ControlOp::FileWrite,
            json!({
                "vm_id": disabled_id,
                "root": "work",
                "path": "a.txt",
                "data_base64": "YQ=="
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("Tools-disabled Ubuntu must refuse guest file writes");
    assert_eq!(
        disabled_write.code(),
        "TAOVM_APP_GUEST_CHANNEL_UNAVAILABLE",
        "{disabled_write:?}"
    );

    // 显式构造“Tools 已启用、虚拟机未运行”：显式用户配置，不自动启用受限网络。
    let vm_id = seed_linux_machine_with_tools(&host, "Files 验证")
        .canonical()
        .to_owned();
    let configured = client
        .call(
            ControlOp::VmGet,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("get Tools-enabled machine");
    assert_eq!(configured["spec"]["guest_tools"], json!(true));
    assert_eq!(configured["spec"]["ubuntu_tools_network"], json!(false));
    assert_eq!(configured["spec"]["network"]["mode"], json!("disconnected"));
    assert_eq!(configured["observed"]["state"], json!("STOPPED"));
    let refused = client
        .call(
            ControlOp::FileList,
            json!({"vm_id": vm_id, "root": "work"}),
            CancelToken::new(),
        )
        .await
        .expect_err("stopped Tools-enabled machine must refuse guest files");
    assert_eq!(refused.code(), "TAOVM_APP_GUEST_NOT_RUNNING", "{refused:?}");

    // 任意宿主路径与越界路径在控制面即被拒绝。
    for (op, args) in [
        (
            ControlOp::FileWrite,
            json!({
                "vm_id": vm_id,
                "root": "work",
                "path": "a.txt",
                "data_base64": "YQ==",
                "host_path": "/etc/passwd"
            }),
        ),
        (
            ControlOp::FileUpload,
            json!({
                "vm_id": vm_id,
                "root": "work",
                "path": "a.bin",
                "data_base64": "YQ==",
                "source_path": "C:/secret.bin"
            }),
        ),
        (
            ControlOp::FileRead,
            json!({
                "vm_id": vm_id,
                "root": "work",
                "path": "../escape.txt"
            }),
        ),
        (
            ControlOp::FileWrite,
            json!({
                "vm_id": vm_id,
                "root": "work",
                "path": "a.txt",
                "data_base64": "YQ=="
            }),
        ),
    ] {
        let error = client
            .call(op, args, CancelToken::new())
            .await
            .expect_err("invalid shape or path must be refused");
        if error.code() == codes::INVALID_REQUEST {
            continue;
        }
        assert_eq!(error.code(), "TAOVM_APP_GUEST_NOT_RUNNING", "{error:?}");
    }

    // 用户接管：写类文件操作被控制面拒绝，只读列举仍可达应用层。
    assert!(host.console.takeover().contains("已接管"));
    let paused_write = client
        .call(
            ControlOp::FileWrite,
            json!({
                "vm_id": vm_id,
                "root": "work",
                "path": "a.txt",
                "data_base64": "YQ=="
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("takeover must refuse file writes");
    assert_eq!(
        paused_write.code(),
        codes::AI_CONTROL_STOPPED,
        "{paused_write:?}"
    );
    let paused_read = client
        .call(
            ControlOp::FileList,
            json!({"vm_id": vm_id, "root": "work"}),
            CancelToken::new(),
        )
        .await
        .expect_err("read-only listing is still rejected by stopped machine");
    assert_eq!(
        paused_read.code(),
        "TAOVM_APP_GUEST_NOT_RUNNING",
        "{paused_read:?}"
    );
    assert!(host.console.resume_control().contains("已恢复"));

    stop_host(host).await;
}

/// 读类文件操作保留真实调用方归属；请求级 Cancel 中断文件读取并返回 CANCELLED。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_read_keeps_owner_and_request_cancel_interrupts_it() {
    let root = TempRoot::new("file-cancel");
    let (backend, mut control) = slow_write_backend();
    let (console, task, lines) = start_backend_host(&root, backend.clone()).await;
    let client = pair_identity(&root, &console, "file-cancel", identity::KIND_MCP)
        .await
        .expect("pairing");
    let client_id = client.identity().client_id().to_owned();
    let vm_id = uuid::Uuid::new_v4().to_string();

    let listed = client
        .call(
            ControlOp::FileList,
            json!({"vm_id": vm_id, "root": "work"}),
            CancelToken::new(),
        )
        .await
        .expect("file_list");
    assert_eq!(listed["entries"], json!([]));
    assert!(
        backend
            .snap
            .file_callers()
            .iter()
            .any(|(op, owner)| op == "file_list" && owner == &client_id),
        "file_list must carry the paired client id as owner"
    );

    let paired = ClientIdentity::load(&root.home("file-cancel"))
        .expect("load identity")
        .expect("identity");
    let mut raw = RawConnection::connect(&root).await;
    let (nonce, answer) = raw.hello(&paired).await;
    let server_nonce = match answer {
        wire::ServerFrame::Challenge { server_nonce, .. } => server_nonce,
        other => panic!("unexpected handshake: {other:?}"),
    };
    raw.authenticate(&paired, &nonce, &server_nonce).await;
    raw.send(&wire::ClientFrame::Request {
        n: 1,
        op: "file_read".to_owned(),
        args: json!({
            "vm_id": vm_id,
            "root": "work",
            "path": "a.bin"
        }),
    })
    .await;
    control.wait_started().await;
    raw.send(&wire::ClientFrame::Cancel { n: 1 }).await;
    wait_for_line(&lines, "已收到取消请求：file_read", Duration::from_secs(10)).await;
    control.release();
    match raw.recv().await.expect("cancel response") {
        wire::ServerFrame::Response { ok, error, .. } => {
            assert!(!ok, "cancelled read must not report success");
            assert_eq!(error.expect("cancelled error").code(), codes::CANCELLED);
        }
        other => panic!("unexpected cancel response: {other:?}"),
    }
    assert!(
        backend
            .snap
            .file_callers()
            .iter()
            .any(|(op, owner)| op == "file_read" && owner == &client_id),
        "file_read must carry the paired client id as owner"
    );

    // 成功的 file_read 响应经统一脱敏出口后，base64 分块必须逐字节保持。
    raw.send(&wire::ClientFrame::Request {
        n: 2,
        op: "file_read".to_owned(),
        args: json!({
            "vm_id": vm_id,
            "root": "work",
            "path": "a.bin"
        }),
    })
    .await;
    control.wait_started().await;
    control.release();
    match raw.recv().await.expect("read response") {
        wire::ServerFrame::Response {
            ok, data, error, ..
        } => {
            assert!(ok, "unexpected error: {error:?}");
            assert_eq!(data["data_base64"], json!("/w=="));
        }
        other => panic!("unexpected read response: {other:?}"),
    }

    stop_backend_host(task, &console).await;
}

/// 真实本地控制通道慢轮询回归：文件写入提交入队后，等待来宾完成在策略闸门之外；
/// 撤销/禁用/接管必须及时完成并取消请求，而不是等待慢轮询或可手动释放的假闸门。
/// 已派发目标变更被策略事件停止时，调用方得到结果不确定语义，不能伪装成可重试失败。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_channel_slow_file_poll_policy_is_timely_and_reports_outcome_unknown() {
    for event in 0..3 {
        let root = TempRoot::new("file-policy-slow-poll");
        let (backend, probe, _control) = snapshot_backend();
        let (console, task, _lines) = start_backend_host(&root, backend).await;
        let client = Arc::new(
            pair_identity(&root, &console, "file-race", identity::KIND_MCP)
                .await
                .expect("pairing"),
        );
        let client_id = client.identity().client_id().to_owned();
        let vm = "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d";
        let args = json!({
            "vm_id": vm,
            "root": "work",
            "path": "race.txt",
            "data_base64": "YQ=="
        });
        let mut wait_gate = probe.arm_file_write_gate();
        let caller = Arc::clone(&client);
        let in_flight_args = args.clone();
        let in_flight = tokio::spawn(async move {
            caller
                .call(ControlOp::FileWrite, in_flight_args, CancelToken::new())
                .await
        });
        // 进入等待闸门即证明短提交已返回、ticket 已交给等待阶段；此时不释放闸门，
        // 模拟来宾轮询很慢、写入已派发但尚未返回结果。
        wait_gate.wait_entered().await;
        let calls_after_submit = probe
            .file_write_calls
            .load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(calls_after_submit, 1, "submit must happen exactly once");

        let transition_console = console.clone();
        let transition = tokio::task::spawn_blocking(move || match event {
            0 => transition_console.revoke(&client_id),
            1 => transition_console.disable(),
            _ => transition_console.takeover(),
        });
        // 不释放 wait_gate：策略事件必须在等待阶段仍被阻塞时完成。若闸门仍跨等待
        // 持有，这里会超时失败，而不是靠放松断言或硬等掩盖。
        let report = tokio::time::timeout(Duration::from_secs(2), transition)
            .await
            .expect("policy transition must complete while slow file wait is in progress")
            .expect("transition task joined");
        match event {
            0 => assert!(report.contains("已撤销"), "{report}"),
            1 => assert!(report.contains("已关闭"), "{report}"),
            _ => assert!(report.contains("已接管"), "{report}"),
        }
        let events_before_release = probe.file_events();
        assert!(
            events_before_release
                .iter()
                .any(|entry| entry == "file_stop_enter"),
            "policy scan must have run while wait was still blocked: {events_before_release:?}"
        );
        assert!(
            !events_before_release
                .iter()
                .any(|entry| entry == "file_wait_outcome_unknown"),
            "wait must still be blocked until the test releases the slow-poll gate: {events_before_release:?}"
        );

        let late = client
            .call(ControlOp::FileWrite, args, CancelToken::new())
            .await
            .expect_err("post-policy file write must be refused before reaching backend");
        let expected = if event == 0 {
            codes::AUTHORIZATION_REVOKED
        } else {
            codes::AI_CONTROL_STOPPED
        };
        assert_eq!(late.code(), expected, "late write: {late:?}");
        assert_eq!(
            probe
                .file_write_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            calls_after_submit,
            "late write must not submit another backend operation"
        );

        wait_gate.release();
        let outcome = tokio::time::timeout(Duration::from_secs(5), in_flight)
            .await
            .expect("in-flight write wait returns after release")
            .expect("in-flight task joined");
        let error =
            outcome.expect_err("dispatched write must not report success after policy stop");
        assert_eq!(error.code(), "TAOVM_APP_INVALID_STATE", "{error:?}");
        assert!(
            error.message().contains("file_outcome_unknown"),
            "dispatched mutation must keep outcome-unknown semantics: {error:?}"
        );
        let events = probe.file_events();
        let position = |name: &str| {
            events
                .iter()
                .position(|entry| entry == name)
                .unwrap_or_else(|| panic!("missing event {name}: {events:?}"))
        };
        assert!(
            position("file_submit") < position("file_wait_enter")
                && position("file_wait_enter") < position("file_stop_enter")
                && position("file_stop_enter") < position("file_wait_cancelled")
                && position("file_wait_cancelled") < position("file_wait_outcome_unknown"),
            "unexpected policy/wait event order: {events:?}"
        );
        drop(client);
        stop_backend_host(task, &console).await;
    }
}

/// 计划 7.2 的硬编码工具清单：每个工具必须且只能归入“可调用 / withheld /
/// 未实现稳定原因”之一。这个测试不依赖目录生成器，避免两边同时漏掉同一工具时
/// 仍然互相通过。
#[test]
fn plan_7_2_tool_matrix_is_fully_classified() {
    const PLAN: [(&str, &str); 73] = [
        ("host_info", "callable"),
        ("host_capabilities", "callable"),
        ("host_diagnostics", "unimplemented"),
        ("vm_list", "callable"),
        ("vm_get", "callable"),
        ("vm_create", "callable"),
        ("vm_update", "callable"),
        ("vm_delete", "withheld"),
        ("vm_start", "callable"),
        ("vm_stop", "callable"),
        ("vm_restart", "callable"),
        ("vm_pause", "callable"),
        ("vm_resume", "callable"),
        ("install_start", "withheld"),
        ("task_get", "callable"),
        ("task_cancel", "callable"),
        ("task_retry", "withheld"),
        ("image_list", "callable"),
        ("image_inspect", "unimplemented"),
        ("image_import", "unimplemented"),
        ("image_verify", "unimplemented"),
        ("runtime_list", "callable"),
        ("runtime_check", "unimplemented"),
        ("runtime_install", "unimplemented"),
        ("runtime_switch", "unimplemented"),
        ("snapshot_list", "callable"),
        ("snapshot_create", "callable"),
        ("snapshot_restore", "withheld"),
        ("vm_clone", "callable"),
        ("network_get", "callable"),
        ("network_update", "unimplemented"),
        ("port_forward_manage", "unimplemented"),
        ("screen_capture", "callable"),
        ("screen_region", "callable"),
        ("screen_state", "callable"),
        ("mouse_click", "callable"),
        ("mouse_move", "callable"),
        ("mouse_drag", "callable"),
        ("scroll", "callable"),
        ("key_press", "callable"),
        ("hotkey", "callable"),
        ("text_send", "unimplemented"),
        ("text_type", "withheld"),
        ("clipboard_read", "unimplemented"),
        ("clipboard_write", "unimplemented"),
        ("guest_exec", "callable"),
        ("terminal_create", "callable"),
        ("terminal_write", "callable"),
        ("terminal_read", "callable"),
        ("terminal_close", "callable"),
        ("file_list", "callable"),
        ("file_read", "callable"),
        ("file_write", "callable"),
        ("file_upload", "callable"),
        ("file_download", "callable"),
        ("file_move", "callable"),
        ("share_list", "unimplemented"),
        ("share_mount", "withheld"),
        ("share_unmount", "withheld"),
        ("app_list", "callable"),
        ("app_launch", "callable"),
        ("app_attach", "callable"),
        ("app_close", "withheld"),
        ("window_list", "callable"),
        ("window_capture", "withheld"),
        ("window_focus", "callable"),
        ("window_resize", "withheld"),
        ("tools_status", "callable"),
        ("tools_install_guide", "unimplemented"),
        ("tools_reconnect", "unimplemented"),
        ("vm_logs", "callable"),
        ("vm_metrics", "callable"),
        ("vm_diagnose", "callable"),
    ];
    assert_eq!(PLAN.len(), 73);
    let mut seen = std::collections::BTreeSet::new();
    for (name, expected) in PLAN {
        assert!(
            seen.insert(name),
            "hard-coded plan list has duplicate {name}"
        );
        let callable = ControlOp::parse(name).is_some();
        let withheld = wire::WITHHELD_OPS.iter().any(|(op, _)| *op == name);
        let unimplemented = wire::UNIMPLEMENTED_OPS.iter().any(|(op, _)| *op == name);
        let classifications =
            usize::from(callable) + usize::from(withheld) + usize::from(unimplemented);
        assert_eq!(
            classifications, 1,
            "{name} must be classified exactly once (callable={callable}, withheld={withheld}, unimplemented={unimplemented})"
        );
        match expected {
            "callable" => assert!(callable, "{name} must be callable"),
            "withheld" => assert!(withheld, "{name} must be explicitly withheld"),
            "unimplemented" => assert!(
                unimplemented,
                "{name} must have a stable not-implemented reason"
            ),
            other => panic!("unknown expected classification {other} for {name}"),
        }
    }
    for op in ControlOp::ALL {
        assert!(
            !wire::WITHHELD_OPS
                .iter()
                .any(|(name, _)| *name == op.wire()),
            "{} cannot be both callable and withheld",
            op.wire()
        );
        assert!(
            !wire::UNIMPLEMENTED_OPS
                .iter()
                .any(|(name, _)| *name == op.wire()),
            "{} cannot be both callable and unimplemented",
            op.wire()
        );
    }
    for (name, reason) in wire::UNIMPLEMENTED_OPS {
        assert!(!reason.is_empty(), "{name} needs a stable reason");
        assert!(
            ControlOp::parse(name).is_none(),
            "{name} must not be callable"
        );
        assert!(
            !wire::WITHHELD_OPS.iter().any(|(op, _)| *op == name),
            "{name} cannot be both withheld and unimplemented"
        );
    }
}

/// 发现清单的 `available_now` 必须反映真实前置条件：无机器、无 Tools 连接或
/// 未协商对应能力时，依赖它们的操作不得报 true；只读诊断在接管期间仍可用。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn capability_available_now_reflects_machine_tools_and_negotiation() {
    let root = TempRoot::new("matrix-available");
    let (backend, probe, _control) = snapshot_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "matrix-available", identity::KIND_MCP)
        .await
        .expect("pairing");
    let available = |status: &Value, op: &str| -> bool {
        status["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .find(|entry| entry["op"] == json!(op))
            .unwrap_or_else(|| panic!("missing {op} in discovery"))["available_now"]
            .as_bool()
            .expect("available_now must be a boolean")
    };

    // 1) 无机器：主机级操作可用，机器级/诊断/重启都不可用。
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in [
        "host_info",
        "host_capabilities",
        "control_status",
        "vm_list",
        "vm_create",
        "task_list",
        "image_list",
        "runtime_list",
    ] {
        assert!(available(&status, op), "{op} must be host-level available");
    }
    for op in [
        "vm_get",
        "vm_restart",
        "network_get",
        "tools_status",
        "vm_logs",
        "vm_diagnose",
        "snapshot_list",
        "screen_state",
        "guest_exec",
        "terminal_read",
        "file_list",
        "file_write",
    ] {
        assert!(
            !available(&status, op),
            "{op} must not be available_now without any machine: {status}"
        );
    }

    // 2) 有机器但已关机：只读诊断可用；重启/停/暂停仍不可用（没有运行证明）。
    let machine = snapshot_machine("矩阵机");
    let vm_id = machine.id().canonical();
    probe.machines.lock().expect("machines").push(machine);
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in [
        "vm_get",
        "network_get",
        "tools_status",
        "vm_logs",
        "vm_diagnose",
        "snapshot_list",
        "screen_state",
        "vm_start",
    ] {
        assert!(
            available(&status, op),
            "{op} must be available with a machine"
        );
    }
    for op in [
        "vm_restart",
        "vm_stop",
        "vm_pause",
        "vm_resume",
        "screen_capture",
    ] {
        assert!(
            !available(&status, op),
            "{op} must be false without a running verified session: {status}"
        );
    }
    assert!(available(&status, "guest_exec"));
    assert!(available(&status, "terminal_read"));
    assert!(available(&status, "file_list"));

    // 3) 两个能力分别核对：文件未协商不影响已协商的执行面，反之亦然。
    probe.set_guest_file_capability_missing();
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    assert!(available(&status, "guest_exec"));
    assert!(available(&status, "terminal_read"));
    assert!(!available(&status, "file_list"));
    assert!(!available(&status, "file_write"));
    probe.set_guest_capability_missing();
    probe.set_guest_file_connected();
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    assert!(!available(&status, "guest_exec"));
    assert!(!available(&status, "terminal_read"));
    assert!(available(&status, "file_list"));
    assert!(available(&status, "file_write"));
    probe.set_guest_connected(false);
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in ["guest_exec", "terminal_read", "file_list", "file_write"] {
        assert!(
            !available(&status, op),
            "{op} must be false while disconnected"
        );
    }
    probe.set_guest_connected(true);

    // 4) 用户接管：只读与诊断仍可用，写操作（含 vm_restart）不可用。
    assert!(console.takeover().contains("已接管"));
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    for op in [
        "runtime_list",
        "network_get",
        "tools_status",
        "vm_logs",
        "vm_diagnose",
        "file_list",
        "terminal_read",
    ] {
        assert!(
            available(&status, op),
            "{op} must remain readable while paused"
        );
    }
    for op in [
        "vm_restart",
        "vm_create",
        "guest_exec",
        "terminal_create",
        "terminal_write",
        "terminal_close",
        "file_write",
        "file_upload",
        "file_move",
    ] {
        assert!(!available(&status, op), "{op} must be false while paused");
    }

    // 接管期间实际写调用仍被拒绝，诊断读取仍成功。
    let refused = client
        .call(
            ControlOp::VmRestart,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect_err("vm_restart must be refused while paused");
    assert_eq!(refused.code(), codes::AI_CONTROL_STOPPED, "{refused:?}");
    for op in [
        ControlOp::RuntimeList,
        ControlOp::NetworkGet,
        ControlOp::ToolsStatus,
        ControlOp::VmLogs,
        ControlOp::VmDiagnose,
    ] {
        let args = if matches!(op, ControlOp::RuntimeList) {
            Value::Null
        } else {
            json!({"vm_id": vm_id})
        };
        let result = client
            .call(op, args, CancelToken::new())
            .await
            .unwrap_or_else(|error| {
                panic!("{} must stay available while paused: {error:?}", op.wire())
            });
        assert!(!result.to_string().contains("SENSITIVE"), "{result}");
    }

    drop(client);
    stop_backend_host(task, &console).await;
}

/// 只读诊断与重启的隔离回归：敏感快照/路径/指纹/确认码不进入控制响应，
/// `vm_restart` 调用共享重启用例并携带配对持有人，接管后拒绝且不触达后端。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_only_diagnostics_and_restart_redact_sensitive_facts() {
    let root = TempRoot::new("matrix-diag");
    let (backend, probe, _control) = snapshot_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "matrix", identity::KIND_MCP)
        .await
        .expect("pairing");
    let machine = snapshot_machine("诊断目标");
    let machine_id = machine.id();
    let vm_id = machine_id.canonical();
    let data_root = root.data().to_string_lossy().to_string();
    probe
        .machines
        .lock()
        .expect("machines")
        .push(machine.clone());

    // 运行时元数据带绝对目标路径与相对目录名：响应只能保留身份/哈希/验证事实。
    *probe
        .runtime_registrations
        .lock()
        .expect("runtime registrations") = vec![RuntimeRegistration {
        runtime_id: RuntimeId::new_v4(),
        kind: "stambha".to_owned(),
        version: "preview.3".to_owned(),
        build: "abc123".to_owned(),
        api: "0.1.0".to_owned(),
        commit: "preview.3".to_owned(),
        manifest_sha256: "a".repeat(64),
        install_rel: "secret-runtime-dir".to_owned(),
        destination: format!("{data_root}\\runtimes\\secret-runtime-dir"),
        verified: true,
        already_registered: true,
        user_firmware: None,
    }];

    // 转发报告与互通快照故意携带路径、指纹、会话标识与一次性确认码。
    *probe.port_report.lock().expect("port report") = Some(PortForwardReportView {
        machine_id,
        generation: 0,
        source: Some("受控会话".to_owned()),
        pid: Some(424242),
        process_start_time: Some(987654),
        rules: vec![PortForwardRuleView {
            host_port: 2222,
            guest_port: 22,
            listener_present: false,
            qemu_reported: false,
        }],
        facts: vec![format!(
            "QEMU 进程仍存活：pid 424242（启动时间 987654）；日志位于 {data_root}\\net.log"
        )],
        missing: vec![format!(
            "pid 424242 进程启动时间 987654 的证据文件 {data_root}\\forward.json 不可读"
        )],
        state: PortForwardStateView::Unconfirmed,
        detail: format!("pid 424242 启动时间 987654 读取 {data_root}\\forward.json 未完成"),
        checked_at: Timestamp::from_millis(11),
    });
    let mut channel = GuestChannelStatus {
        listening: true,
        address: Some("127.0.0.1:51234".to_owned()),
        host_uuid: Some("SENSITIVE-HOST-UUID".to_owned()),
        host_fingerprint: Some("SENSITIVE-HOST-FP".to_owned()),
        run_generation: Some(1),
        pairing: Some(GuestPairingWindow {
            expires_in_ms: 30_000,
            attempts_left: 2,
        }),
        pending_refresh: Some(GuestRefreshRequest {
            request_id: "SENSITIVE-REQUEST".to_owned(),
            guest_machine_uuid: "SENSITIVE-MACHINE".to_owned(),
            guest_fingerprint: "SENSITIVE-GUEST-FP".to_owned(),
            host_generation: 1,
            requested_at: Timestamp::from_millis(1),
            expires_at: Timestamp::from_millis(2),
            approved: false,
            confirmed: true,
            capabilities: vec!["guest_exec".to_owned(), "guest_files".to_owned()],
            confirmation_code: "SENSITIVE-CODE".to_owned(),
        }),
        session: Some(GuestConnection {
            session_id: "SENSITIVE-SESSION".to_owned(),
            peer_machine_uuid: "SENSITIVE-PEER-MACHINE".to_owned(),
            peer_fingerprint: "SENSITIVE-PEER-FP".to_owned(),
            protocol: "3.3".to_owned(),
            capabilities: vec!["guest_exec".to_owned(), "guest_files".to_owned()],
            host_generation: 1,
            opened_at: Timestamp::from_millis(3),
            closed_at: None,
            close_reason: None,
            heartbeats: 4,
        }),
        ..GuestChannelStatus::default()
    };
    channel.last_failure = Some(taovm_application::GuestChannelFailure {
        code: "probe".to_owned(),
        action: format!("检查 {data_root}\\probe 后重试"),
        at: Timestamp::from_millis(5),
    });
    *probe.guest_interop.lock().expect("guest interop") = Some(GuestInteropSnapshot {
        machine_id,
        machine_name: "诊断目标".to_owned(),
        lifecycle: machine.state(),
        observation_confirmed: false,
        channel,
        blockers: vec![GuestBlocker::new(
            GuestBlockerCode::ListenerFailed,
            format!("监听诊断 {data_root}\\channel.log"),
            format!("检查 {data_root}\\channel.log 后重试"),
        )],
        text: GuestTextStatus::default(),
        image: GuestImageStatus::default(),
        bootstrap: GuestBootstrap {
            family: GuestFamily::Linux,
            steps: vec![GuestBootstrapStep {
                title: "检查通道".to_owned(),
                detail: format!("路径 {data_root}\\bootstrap"),
                state: GuestStepState::NeedsUser,
            }],
        },
        notes: vec![format!("诊断包不读取 {data_root}\\secret")],
        can_begin_pairing: false,
    });
    *probe.activity.lock().expect("activity") = vec![ActivityRecord {
        id: 7,
        at: Timestamp::from_millis(123),
        machine_id: Some(machine_id),
        kind: ActivityKind::MachineCreated,
        detail_code: Some("TAOVM_APP_OK".to_owned()),
    }];
    *probe.restart_result.lock().expect("restart result") = Some(ControlResult {
        machine: machine.clone(),
    });

    // runtime_list：元数据可见，路径/目录名不可见。
    let runtimes = client
        .call(ControlOp::RuntimeList, Value::Null, CancelToken::new())
        .await
        .expect("runtime_list");
    assert_eq!(runtimes["count"], json!(1));
    assert_eq!(runtimes["runtimes"][0]["verified"], json!(true));
    assert_eq!(runtimes["runtimes"][0]["host_path_hidden"], json!(true));
    let runtime_text = runtimes.to_string();
    assert!(!runtime_text.contains(&data_root), "{runtime_text}");
    assert!(
        !runtime_text.contains("secret-runtime-dir"),
        "{runtime_text}"
    );
    assert!(!runtime_text.contains("destination"), "{runtime_text}");

    // network_get：配置与转发事实可读，结构化白名单不转发原始报告文本。
    let network = client
        .call(
            ControlOp::NetworkGet,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("network_get");
    assert_eq!(network["network"]["mode"], json!("nat"));
    assert_eq!(network["forwarding"]["state"], json!("unconfirmed"));
    assert_eq!(network["forwarding"]["confirmed"], json!(false));
    assert_eq!(network["forwarding"]["rules"][0]["host_port"], json!(2222));
    assert_eq!(
        network["forwarding"]["missing"][0]["code"],
        json!("forwarding_evidence_incomplete")
    );
    let network_text = network.to_string();
    assert!(!network_text.contains(&data_root), "{network_text}");
    assert!(!network_text.contains("424242"), "{network_text}");
    assert!(!network_text.contains("987654"), "{network_text}");
    assert!(!network_text.contains("进程启动时间"), "{network_text}");
    assert!(!network_text.contains("pid"), "{network_text}");

    // tools_status：只交付协商能力与安全状态，不交付指纹/确认码/会话标识/路径。
    let tools = client
        .call(
            ControlOp::ToolsStatus,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("tools_status");
    assert_eq!(tools["connected"], json!(true));
    assert_eq!(tools["tools_enabled"], json!(true));
    assert_eq!(
        tools["channel"]["session"]["capabilities"],
        json!(["guest_exec", "guest_files"])
    );
    assert_eq!(tools["channel"]["pairing_window_open"], json!(true));
    assert_eq!(tools["channel"]["pending_refresh"], json!(true));
    assert_eq!(tools["exec"]["connected"], json!(true));
    assert_eq!(tools["files"]["connected"], json!(true));
    let tools_text = tools.to_string();
    for sensitive in [
        data_root.as_str(),
        "SENSITIVE-HOST-UUID",
        "SENSITIVE-HOST-FP",
        "SENSITIVE-REQUEST",
        "SENSITIVE-GUEST-FP",
        "SENSITIVE-CODE",
        "SENSITIVE-SESSION",
        "SENSITIVE-PEER-MACHINE",
        "SENSITIVE-PEER-FP",
        "confirmation_code",
        "host_fingerprint",
        "peer_fingerprint",
    ] {
        assert!(
            !tools_text.contains(sensitive),
            "tools_status leaked {sensitive}: {tools_text}"
        );
    }
    assert!(tools_text.contains("<路径>"), "{tools_text}");
    assert_eq!(
        probe
            .guest_interop_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "tools_status must use the pure read-only interop interface"
    );
    assert!(
        probe
            .guest_interop_read_only_calls
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 1,
        "tools_status must use the pure read-only interop interface"
    );

    // vm_logs：只有封闭事件类型/标签/结果码与时间。
    let logs = client
        .call(
            ControlOp::VmLogs,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("vm_logs");
    assert_eq!(logs["count"], json!(1));
    assert_eq!(logs["entries"][0]["kind"], json!("machine_created"));
    assert_eq!(logs["entries"][0]["detail_code"], json!("TAOVM_APP_OK"));
    assert_eq!(logs["entries"][0]["at_ms"], json!(123));
    assert!(!logs.to_string().contains(&data_root));

    // vm_diagnose：聚合状态可读、只读标记为真、路径同样脱敏。
    let diagnose = client
        .call(
            ControlOp::VmDiagnose,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("vm_diagnose");
    assert_eq!(diagnose["read_only"], json!(true));
    assert_eq!(diagnose["vm_id"], json!(vm_id));
    assert_eq!(diagnose["machine"]["id"], json!(vm_id));
    assert_eq!(diagnose["storage"]["quick_check"], json!("ok"));
    assert_eq!(diagnose["tools"]["connected"], json!(true));
    assert_eq!(diagnose["network"]["network"]["mode"], json!("nat"));
    assert_eq!(diagnose["logs"]["count"], json!(1));
    let diagnose_text = diagnose.to_string();
    assert!(!diagnose_text.contains(&data_root), "{diagnose_text}");
    assert!(diagnose_text.contains("<路径>"), "{diagnose_text}");
    assert!(!diagnose_text.contains("SENSITIVE-"), "{diagnose_text}");
    assert_eq!(
        probe
            .guest_interop_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "vm_diagnose must not use the reconciling interop snapshot path"
    );

    // vm_restart：走共享重启用例，配对持有人传入后端；错误代次在触达后端前拒绝。
    let restarted = client
        .call(
            ControlOp::VmRestart,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("vm_restart");
    assert_eq!(restarted["machine"]["id"], json!(vm_id));
    assert_eq!(
        probe
            .restart_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        probe
            .restart_holder
            .lock()
            .expect("restart holder")
            .as_deref(),
        Some("matrix")
    );
    let stale = client
        .call(
            ControlOp::VmRestart,
            json!({"vm_id": vm_id, "expected_generation": 99}),
            CancelToken::new(),
        )
        .await
        .expect_err("mismatched generation must be refused before backend");
    assert_eq!(stale.code(), "TAOVM_APP_INVALID_STATE", "{stale:?}");
    assert_eq!(
        probe
            .restart_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    // 接管期间写操作拒绝，重启不触达后端；只读诊断仍成功。
    assert!(console.takeover().contains("已接管"));
    let refused = client
        .call(
            ControlOp::VmRestart,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect_err("vm_restart must be rejected during takeover");
    assert_eq!(refused.code(), codes::AI_CONTROL_STOPPED, "{refused:?}");
    assert_eq!(
        probe
            .restart_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    for op in [
        ControlOp::RuntimeList,
        ControlOp::NetworkGet,
        ControlOp::ToolsStatus,
        ControlOp::VmLogs,
        ControlOp::VmDiagnose,
    ] {
        let args = if matches!(op, ControlOp::RuntimeList) {
            Value::Null
        } else {
            json!({"vm_id": vm_id})
        };
        client
            .call(op, args, CancelToken::new())
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "{} must remain available during takeover: {error:?}",
                    op.wire()
                )
            });
    }

    drop(client);
    stop_backend_host(task, &console).await;
}

/// 真实管理器路径的只读诊断与重启拒绝：不启动虚拟机、不触达用户数据根，
/// 只验证控制面到管理器/应用层的可达性与真实拒绝分支。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_only_diagnostics_work_against_real_manager_and_restart_rejects_stopped() {
    let root = TempRoot::new("matrix-real-manager");
    let host = start_host(&root).await;
    let client = pair_identity(&root, &host.console, "matrix-real", identity::KIND_MCP)
        .await
        .expect("pairing");
    let created = client
        .call(
            ControlOp::VmCreate,
            json!({"name": "诊断真实机", "guest_family": "linux"}),
            CancelToken::new(),
        )
        .await
        .expect("create machine");
    let vm_id = created["id"].as_str().expect("machine id").to_owned();
    let data_root = root.data().to_string_lossy().to_string();

    let runtimes = client
        .call(ControlOp::RuntimeList, Value::Null, CancelToken::new())
        .await
        .expect("runtime_list");
    assert_eq!(runtimes["count"], json!(0));

    let network = client
        .call(
            ControlOp::NetworkGet,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("network_get");
    assert_eq!(network["network"]["mode"], json!("disconnected"));
    assert_eq!(network["port_forwards"], json!([]));
    assert!(!network.to_string().contains(&data_root));

    let tools = client
        .call(
            ControlOp::ToolsStatus,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("tools_status");
    assert_eq!(tools["tools_enabled"], json!(false));
    assert_eq!(tools["connected"], json!(false));
    assert!(!tools.to_string().contains(&data_root));

    let logs = client
        .call(
            ControlOp::VmLogs,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("vm_logs");
    assert!(logs["count"].as_u64().is_some());
    assert!(!logs.to_string().contains(&data_root));

    let diagnose = client
        .call(
            ControlOp::VmDiagnose,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("vm_diagnose");
    assert_eq!(diagnose["read_only"], json!(true));
    assert_eq!(diagnose["vm_id"], json!(vm_id));
    assert!(!diagnose.to_string().contains(&data_root));

    // 关机的机器不能重启：必须由共享用例拒绝，且不会被改成 stop+start 或其他状态。
    let refused = client
        .call(
            ControlOp::VmRestart,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect_err("stopped machine must refuse restart");
    assert_eq!(refused.code(), "TAOVM_APP_INVALID_STATE", "{refused:?}");
    let after = client
        .call(
            ControlOp::VmGet,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("vm_get");
    assert_eq!(after["state"], json!("STOPPED"));

    // 接管期间：读取仍可用，重启由控制守卫拒绝。
    assert!(host.console.takeover().contains("已接管"));
    let paused = client
        .call(
            ControlOp::VmRestart,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect_err("takeover must reject restart");
    assert_eq!(paused.code(), codes::AI_CONTROL_STOPPED, "{paused:?}");
    for op in [
        ControlOp::RuntimeList,
        ControlOp::NetworkGet,
        ControlOp::ToolsStatus,
        ControlOp::VmLogs,
        ControlOp::VmDiagnose,
    ] {
        let args = if matches!(op, ControlOp::RuntimeList) {
            Value::Null
        } else {
            json!({"vm_id": vm_id})
        };
        client
            .call(op, args, CancelToken::new())
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "{} must stay readable during takeover: {error:?}",
                    op.wire()
                )
            });
    }

    stop_host(host).await;
}

/// 发现清单回归：多台机器时，已确认暂停的机器不能因前面运行中机器满足
/// 其它条件而被提前退出条件漏记，导致 `vm_resume.available_now` 误报 false。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_resume_available_now_keeps_paused_fact_across_multiple_machines() {
    let root = TempRoot::new("resume-available-multi");
    let (backend, probe, _control) = snapshot_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "resume-discovery", identity::KIND_MCP)
        .await
        .expect("pairing");
    let running = verified_state_machine("运行机", false);
    let paused = verified_state_machine("暂停机", true);
    {
        let mut machines = probe.machines.lock().expect("machines");
        // 先放运行中机器（且执行面/文件面默认已连接）；旧提前退出条件会在
        // 第一台机器处 break，漏掉后面的暂停事实。
        machines.push(running);
        machines.push(paused);
    }
    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    let available = |op: &str| -> bool {
        status["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .find(|entry| entry["op"] == json!(op))
            .unwrap_or_else(|| panic!("missing {op}"))["available_now"]
            .as_bool()
            .expect("boolean")
    };
    assert!(
        available("vm_resume"),
        "paused verified machine must make vm_resume available: {status}"
    );
    assert!(available("vm_pause"));
    assert!(available("vm_stop"));
    assert!(available("vm_restart"));

    drop(client);
    stop_backend_host(task, &console).await;
}

/// 失效通道绑定必须同时抑制互通、执行面与文件面：只读 `tools_status` /
/// `vm_diagnose` 不得从旧平面报 connected=true，发现清单也不得误报可用。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_binding_suppresses_read_only_planes_and_discovery() {
    let root = TempRoot::new("stale-read-only-planes");
    let (backend, probe, _control) = snapshot_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "stale-discovery", identity::KIND_MCP)
        .await
        .expect("pairing");
    let machine = snapshot_machine("失效绑定机");
    let vm_id = machine.id().canonical();
    probe
        .machines
        .lock()
        .expect("machines")
        .push(machine.clone());
    *probe.guest_interop.lock().expect("guest interop") = Some(GuestInteropSnapshot {
        machine_id: machine.id(),
        machine_name: machine.name().as_str().to_owned(),
        lifecycle: machine.state(),
        observation_confirmed: false,
        channel: GuestChannelStatus::default(),
        blockers: vec![GuestBlocker::new(
            GuestBlockerCode::ChannelBindingStale,
            "来宾通道绑定已失效（只读检查未关闭它）",
            "在互通页或生命周期操作中收敛旧通道",
        )],
        text: GuestTextStatus::unavailable("channel_binding_stale"),
        image: GuestImageStatus::unavailable("channel_binding_stale"),
        bootstrap: GuestBootstrap {
            family: GuestFamily::Linux,
            steps: Vec::new(),
        },
        notes: Vec::new(),
        can_begin_pairing: false,
    });

    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    let available = |op: &str| -> bool {
        status["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .find(|entry| entry["op"] == json!(op))
            .unwrap_or_else(|| panic!("missing {op}"))["available_now"]
            .as_bool()
            .expect("boolean")
    };
    for op in [
        "guest_exec",
        "terminal_create",
        "terminal_write",
        "terminal_read",
        "terminal_close",
        "file_list",
        "file_read",
        "file_write",
        "file_upload",
        "file_download",
        "file_move",
    ] {
        assert!(
            !available(op),
            "{op} must be unavailable while the binding is stale: {status}"
        );
    }

    let tools = client
        .call(
            ControlOp::ToolsStatus,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("tools_status");
    assert_eq!(tools["binding_stale"], json!(true));
    assert_eq!(tools["connected"], json!(false));
    assert_eq!(tools["exec"]["available"], json!(false));
    assert_eq!(tools["exec"]["connected"], json!(false));
    assert_eq!(tools["exec"]["live"], json!(0));
    assert_eq!(tools["files"]["available"], json!(false));
    assert_eq!(tools["files"]["connected"], json!(false));
    assert_eq!(tools["files"]["live"], json!(0));

    let diagnose = client
        .call(
            ControlOp::VmDiagnose,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("vm_diagnose");
    assert_eq!(diagnose["tools"]["binding_stale"], json!(true));
    assert_eq!(diagnose["tools"]["exec"]["connected"], json!(false));
    assert_eq!(diagnose["tools"]["files"]["connected"], json!(false));
    assert_eq!(
        probe
            .guest_interop_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "stale read-only diagnostics must use the pure interop interface"
    );

    drop(client);
    stop_backend_host(task, &console).await;
}

/// 关闭 Tools 的 Linux 机器：控制面顶层、exec/files 与发现清单必须统一按
/// 同一机器配置/状态判定，不能因旧后端仍返回 enabled+connected 就误报可用；
/// 只读诊断不得走带收敛副作用旧入口。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_tools_suppresses_read_only_planes_and_discovery() {
    let root = TempRoot::new("disabled-tools-read-only-planes");
    let (backend, probe, _control) = snapshot_backend();
    let (console, task, _lines) = start_backend_host(&root, backend).await;
    let client = pair_identity(&root, &console, "disabled-discovery", identity::KIND_MCP)
        .await
        .expect("pairing");
    let spec = MachineSpec::new(
        MachineName::parse("关闭 Tools 的 Linux 机").expect("name"),
        GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
    );
    assert!(!spec.guest_tools, "Linux x64 Tools must default to closed");
    let machine = Machine::create(
        MachineId::new_v4(),
        spec,
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .expect("machine");
    let vm_id = machine.id().canonical();
    probe
        .machines
        .lock()
        .expect("machines")
        .push(machine.clone());
    *probe.guest_interop.lock().expect("guest interop") = Some(GuestInteropSnapshot {
        machine_id: machine.id(),
        machine_name: machine.name().as_str().to_owned(),
        lifecycle: machine.state(),
        observation_confirmed: false,
        channel: GuestChannelStatus {
            listening: true,
            address: Some("127.0.0.1:51234".to_owned()),
            listener_port: Some(50_000),
            guest_endpoint: Some("10.0.2.2:50000".to_owned()),
            guest_endpoint_verified: true,
            pending_refresh: Some(GuestRefreshRequest {
                request_id: "SENSITIVE-REQUEST".to_owned(),
                guest_machine_uuid: machine.id().canonical(),
                guest_fingerprint: "SENSITIVE-FP".to_owned(),
                host_generation: 1,
                requested_at: Timestamp::from_millis(1),
                expires_at: Timestamp::from_millis(2),
                approved: false,
                confirmed: false,
                capabilities: vec!["guest_exec".to_owned()],
                confirmation_code: "SENSITIVE-CODE".to_owned(),
            }),
            run_generation: Some(1),
            session: Some(GuestConnection {
                session_id: "SENSITIVE-SESSION".to_owned(),
                peer_machine_uuid: "SENSITIVE-PEER".to_owned(),
                peer_fingerprint: "SENSITIVE-FP".to_owned(),
                protocol: "3.3".to_owned(),
                capabilities: vec!["guest_exec".to_owned(), "guest_files".to_owned()],
                host_generation: 1,
                opened_at: Timestamp::from_millis(3),
                closed_at: None,
                close_reason: None,
                heartbeats: 1,
            }),
            ..GuestChannelStatus::default()
        },
        blockers: Vec::new(),
        text: GuestTextStatus {
            ready: true,
            direction: "both".to_owned(),
            ..GuestTextStatus::default()
        },
        image: GuestImageStatus::default(),
        bootstrap: GuestBootstrap {
            family: GuestFamily::Linux,
            steps: Vec::new(),
        },
        notes: Vec::new(),
        can_begin_pairing: true,
    });

    let status = client
        .call(ControlOp::ControlStatus, Value::Null, CancelToken::new())
        .await
        .expect("control status");
    let available = |op: &str| -> bool {
        status["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .find(|entry| entry["op"] == json!(op))
            .unwrap_or_else(|| panic!("missing {op}"))["available_now"]
            .as_bool()
            .expect("boolean")
    };
    for op in [
        "guest_exec",
        "terminal_create",
        "terminal_write",
        "terminal_read",
        "terminal_close",
        "file_list",
        "file_read",
        "file_write",
        "file_upload",
        "file_download",
        "file_move",
    ] {
        assert!(
            !available(op),
            "{op} must be unavailable while Tools is disabled: {status}"
        );
    }

    let tools = client
        .call(
            ControlOp::ToolsStatus,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("tools_status");
    assert_eq!(tools["tools_enabled"], json!(false));
    assert_eq!(tools["connected"], json!(false));
    assert_eq!(tools["binding_stale"], json!(false));
    assert_eq!(tools["can_begin_pairing"], json!(false));
    assert_eq!(tools["channel"]["listening"], json!(false));
    assert_eq!(tools["channel"]["address"], Value::Null);
    assert_eq!(tools["channel"]["guest_endpoint"], Value::Null);
    assert_eq!(tools["channel"]["guest_endpoint_verified"], json!(false));
    assert_eq!(tools["channel"]["pending_refresh"], json!(false));
    assert_eq!(tools["channel"]["session"], Value::Null);
    assert_eq!(tools["text"]["ready"], json!(false));
    assert_eq!(tools["text"]["blocker"], json!("guest_tools_disabled"));
    assert_eq!(tools["image"]["ready"], json!(false));
    assert_eq!(tools["image"]["blocker"], json!("guest_tools_disabled"));
    for plane in ["exec", "files"] {
        assert_eq!(tools[plane]["enabled"], json!(false), "{plane}: {tools}");
        assert_eq!(tools[plane]["available"], json!(false), "{plane}: {tools}");
        assert_eq!(tools[plane]["connected"], json!(false), "{plane}: {tools}");
        assert_eq!(tools[plane]["live"], json!(0), "{plane}: {tools}");
    }
    assert!(
        tools["blockers"]
            .as_array()
            .expect("blockers")
            .iter()
            .any(|blocker| blocker["code"] == json!("guest_tools_disabled")),
        "disabled Tools blocker must be present: {tools}"
    );
    assert!(!tools.to_string().contains("SENSITIVE-"), "{tools}");

    let diagnose = client
        .call(
            ControlOp::VmDiagnose,
            json!({"vm_id": vm_id}),
            CancelToken::new(),
        )
        .await
        .expect("vm_diagnose");
    assert_eq!(diagnose["tools"]["tools_enabled"], json!(false));
    assert_eq!(diagnose["tools"]["connected"], json!(false));
    for plane in ["exec", "files"] {
        assert_eq!(
            diagnose["tools"][plane]["enabled"],
            json!(false),
            "diagnose {plane}: {diagnose}"
        );
        assert_eq!(
            diagnose["tools"][plane]["available"],
            json!(false),
            "diagnose {plane}: {diagnose}"
        );
        assert_eq!(
            diagnose["tools"][plane]["connected"],
            json!(false),
            "diagnose {plane}: {diagnose}"
        );
    }
    assert_eq!(
        probe
            .guest_interop_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "disabled Tools diagnostics must use the pure interop interface"
    );
    assert!(
        probe
            .guest_interop_read_only_calls
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 1
    );

    drop(client);
    stop_backend_host(task, &console).await;
}
