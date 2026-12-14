// @author kongweiguang

//! Desktop startup-path regression.
//!
//! The GPUI main thread has no Tokio reactor. `ControlService::start` used to
//! bind the Tokio named pipe on the caller's thread, so opening the desktop with
//! a fresh data directory panicked with "there is no reactor running" before any
//! window appeared. This test calls the real service from a plain `#[test]`
//! thread (which has no runtime), proves local IPC works while the entry is
//! closed, pairs a client through the console, shuts down, and starts a second
//! service on the same data root.
//!
//! It uses a test-created temp root, a test-created client identity and the real
//! named pipe; nothing touches the user's data root, grants or client homes.

#![cfg(windows)]

use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use taovm_application::{CancelToken, LocalControlHost as _};
use taovm_control::{
    ClientIdentity, ControlClient, ControlOp, ControlService, HostOptions, IdentityOptions,
    PairOutcome, codes, identity,
};
use taovm_manager::Manager;

/// A temporary root owned by this test.
struct TempRoot(PathBuf);

impl TempRoot {
    /// Fresh directory under the process temp directory; never a user path.
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "taovm-p15c-desktop-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).expect("create temp root");
        Self(path)
    }

    /// Data root used by the manager and the control host.
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    /// Per-identity directory.
    fn home(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempRoot {
    /// Remove only this test's directory.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Host options that keep console output off the test transcript.
fn host_options(root: &TempRoot) -> HostOptions {
    HostOptions {
        data_root: root.data(),
        notices: Vec::new(),
        output: Arc::new(|_line: &str| {}),
    }
}

/// The desktop calls `ControlService::start` from the GPUI main thread. That
/// thread has no Tokio runtime, so the service must create and use its own
/// runtime on the host thread. After a bounded shutdown the same data root must
/// accept a new host (pipe released, grants and instance lock released).
#[test]
fn desktop_control_service_starts_without_a_reactor_and_reopens() {
    let root = TempRoot::new("startup");
    let manager = Manager::open(root.data()).expect("open manager");

    // No runtime exists on this thread yet: this is the GPUI main-thread shape.
    // Before the fix this call panicked inside tokio's named_pipe.rs. Match instead
    // of expect/expect_err so neither the live service nor its error needs a
    // `Debug` impl just to state the assertion.
    let service = match ControlService::start(host_options(&root), manager.backend()) {
        Ok(service) => service,
        Err(error) => panic!("start control host: {}", error.render()),
    };
    assert!(
        service.is_running(),
        "the host must report running after start"
    );
    let snapshot = service.snapshot();
    assert!(
        !snapshot.enabled,
        "AI control must start closed: {snapshot:?}"
    );
    assert_eq!(snapshot.status_label(), "已关闭");

    // Real local IPC: an unpaired client reaches the manager and is refused by
    // the closed entry, not by a missing pipe. The client runtime only drives the
    // client future; the host thread owns its own runtime.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("client runtime");
    let identity = ClientIdentity::load_or_create(&IdentityOptions::new(
        root.home("client"),
        identity::KIND_MCP,
        "desktop-regression",
    ))
    .expect("client identity");
    let client = ControlClient::new(&root.data(), identity, Duration::from_secs(10))
        .expect("control client");
    // Match instead of `expect_err`: the success type is a live client that must
    // not need `Debug` just to state the negative assertion.
    let closed =
        match runtime.block_on(client.call(ControlOp::VmList, Value::Null, CancelToken::new())) {
            Ok(_) => panic!("a closed entry must refuse the call"),
            Err(error) => error,
        };
    assert_eq!(closed.code(), codes::AI_CONTROL_STOPPED, "{closed}");

    // The user enables the entry and approves the one-time code through the same
    // console the settings page uses.
    let enabled = service.enable();
    assert!(enabled.ok, "{enabled:?}");
    let console = service.console();
    let outcome = runtime
        .block_on(client.pair(|code| {
            let report = console.approve(code);
            assert!(report.contains("已批准"), "{report}");
        }))
        .expect("pairing");
    assert_eq!(outcome, PairOutcome::Paired);
    let listed = runtime
        .block_on(client.call(ControlOp::VmList, Value::Null, CancelToken::new()))
        .expect("an authorized call must work");
    assert_eq!(listed["count"], Value::from(0));

    // Shutdown is bounded and releases the pipe; dropping the manager releases
    // the data-root instance lock.
    service.shutdown();
    assert!(!service.is_running(), "shutdown must stop the host");
    drop(service);
    drop(manager);

    // Reopen the same data root. The new host must bind the same pipe from a
    // non-Tokio thread, start closed again, and honour the persisted grant once
    // the user enables the entry.
    let manager = Manager::open(root.data()).expect("reopen manager");
    let service = match ControlService::start(host_options(&root), manager.backend()) {
        Ok(service) => service,
        Err(error) => panic!("restart control host: {}", error.render()),
    };
    assert!(
        service.is_running(),
        "the restarted host must report running"
    );
    assert!(
        !service.snapshot().enabled,
        "a restarted host must start closed again"
    );
    let closed =
        match runtime.block_on(client.call(ControlOp::VmList, Value::Null, CancelToken::new())) {
            Ok(_) => panic!("the restarted host starts closed"),
            Err(error) => error,
        };
    assert_eq!(closed.code(), codes::AI_CONTROL_STOPPED, "{closed}");
    assert!(service.enable().ok);
    let listed = runtime
        .block_on(client.call(ControlOp::VmList, Value::Null, CancelToken::new()))
        .expect("the approved grant must survive a host restart");
    assert_eq!(listed["count"], Value::from(0));

    service.shutdown();
    assert!(!service.is_running());
}

/// The control client must reject a path that has no channel token yet instead
/// of creating a Tokio resource or panicking; this is the first-run diagnostic
/// the desktop shows when the host failed to start.
#[test]
fn a_missing_channel_token_is_a_diagnosable_error() {
    let root = TempRoot::new("missing-token");
    std::fs::create_dir_all(root.data()).expect("create data root");
    let identity = ClientIdentity::load_or_create(&IdentityOptions::new(
        root.home("client"),
        identity::KIND_MCP,
        "missing-token",
    ))
    .expect("client identity");
    // Match instead of `expect_err`: deriving `Debug` for a client handle just to
    // print a refusal is not worth widening a type that owns secrets/paths.
    let error = match ControlClient::new(&root.data(), identity, Duration::from_secs(5)) {
        Ok(_) => panic!("a data root without a channel token must not produce a client"),
        Err(error) => error,
    };
    assert_eq!(error.code(), codes::MANAGER_UNAVAILABLE);
    assert!(error.hint().is_some(), "{error}");
}
