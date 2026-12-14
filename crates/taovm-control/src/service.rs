// @author kongweiguang

//! Desktop-owned control host.
//!
//! The workbench process is the manager, so it is also the process that serves
//! the local control channel. The desktop cannot await a Tokio future inside its
//! GPUI loop, and the channel must keep serving while a window is busy, so the
//! host runs on its own OS thread with a current-thread runtime. This module is
//! the only place that owns that thread; everything above it talks to
//! [`HostConsole`] and to the plain [`LocalControlHost`] contract used by the
//! settings page.
//!
//! Constraints:
//!
//! * The pipe is claimed synchronously in [`ControlService::start`], before the
//!   thread exists, so a second host for the same data root fails at a point the
//!   caller can still report instead of losing a race silently.
//! * A failed host start does not stop the workbench: the page shows the reason
//!   and the manager keeps working with AI control off.
//! * Shutdown is explicit and bounded (`shutdown`): stop accepting, cancel
//!   in-flight work, do not wait for the accept future or for pipe I/O, and join
//!   the thread for at most [`SHUTDOWN_JOIN_TIMEOUT`]. Dropping the handle without
//!   calling it only requests shutdown so a panic cannot hang the UI thread.

use crate::server::{HostConsole, HostOptions, ManagerHost};
use crate::wire::ControlError;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use taovm_application::{
    ControlChannelState, ControlClientConfig, ControlFeedback, ControlHostSnapshot,
    LocalControlHost, WorkbenchBackend,
};

/// Upper bound on how long the quit path waits for the host thread.
///
/// The server itself returns as soon as it stops accepting; the bound exists so a
/// blocked thread or a panicked teardown cannot keep the UI waiting. On timeout the
/// handle is detached and process exit closes the pipe.
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

/// A running control host and its user-channel handle.
pub struct ControlService {
    console: HostConsole,
    running: Arc<AtomicBool>,
    /// First failure from the host thread. Kept as text: the channel is gone by
    /// the time a page reads it, so the original error must survive.
    failure: Arc<Mutex<Option<String>>>,
    /// Signals that the host thread has finished its own teardown. Receiving
    /// `Disconnected` also means the thread ended (or panicked).
    done: Mutex<Option<mpsc::Receiver<()>>>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl ControlService {
    /// Claim the pipe and start the serving thread for this data root.
    ///
    /// The backend must be the manager's own `WorkbenchBackend`: every client
    /// request is routed into the same use cases the desktop uses. A startup
    /// failure (busy pipe, unreadable authorization file) is returned unchanged so
    /// the settings page can name it.
    pub fn start(
        options: HostOptions,
        backend: Arc<dyn WorkbenchBackend>,
    ) -> Result<Self, ControlError> {
        let host = ManagerHost::open(options, backend)?;
        let console = host.console();
        let running = Arc::new(AtomicBool::new(true));
        let failure = Arc::new(Mutex::new(None));
        let thread_running = running.clone();
        let thread_failure = failure.clone();
        // A done channel (not a bare join) lets `shutdown` bound the wait. If the
        // thread panics, the sender drops and the receiver sees `Disconnected`.
        let (done_tx, done_rx) = mpsc::channel();
        let join = thread::Builder::new()
            // Named so a debugging tool can tell the control thread from a worker.
            .name("taovm-control-host".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        record_failure(
                            &thread_failure,
                            &thread_running,
                            format!("无法启动控制通道运行时：{error}"),
                        );
                        let _ = done_tx.send(());
                        return;
                    }
                };
                match runtime.block_on(host.run_until_shutdown()) {
                    Ok(()) => {}
                    Err(error) => record_failure(&thread_failure, &thread_running, error.render()),
                }
                // Never wait for `spawn_blocking` dispatch (a host probe or a use
                // case still returning): quit must not depend on it.
                runtime.shutdown_background();
                thread_running.store(false, Ordering::SeqCst);
                let _ = done_tx.send(());
            })
            .map_err(|error| {
                ControlError::new(
                    crate::codes::INTERNAL,
                    format!("无法启动控制通道后台线程：{error}"),
                )
            })?;
        Ok(Self {
            console,
            running,
            failure,
            done: Mutex::new(Some(done_rx)),
            join: Mutex::new(Some(join)),
        })
    }

    /// User-channel handle (approve, revoke, takeover, status).
    pub fn console(&self) -> &HostConsole {
        &self.console
    }

    /// Whether the host thread is still serving. False after a fatal pipe error
    /// or after shutdown; the page must not show "已启用" in that state.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Request shutdown and wait for the serving thread, bounded.
    ///
    /// Called from the desktop quit path. The server stops accepting and cancels
    /// in-flight work without awaiting the accept future or connection I/O; this
    /// method waits at most [`SHUTDOWN_JOIN_TIMEOUT`] for the thread and otherwise
    /// detaches it, so a stuck pipe cannot hang the UI. Calling it twice is safe.
    pub fn shutdown(&self) {
        let _ = self.console.request_shutdown();
        let done = self
            .done
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let join = self
            .join
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(done) = done else {
            // Already shut down (or a concurrent call owns the wait).
            return;
        };
        match done.recv_timeout(SHUTDOWN_JOIN_TIMEOUT) {
            // The thread finished (Ok) or panicked/dropped the sender. Joining is
            // then immediate and safe.
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(handle) = join {
                    let _ = handle.join();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Detach deliberately; process exit closes the pipe. Blocking here
                // is exactly the hang this bound exists to prevent.
            }
        }
    }

    /// Snapshot that reflects a dead host instead of the last known console state.
    fn live_snapshot(&self) -> ControlHostSnapshot {
        if self.running.load(Ordering::SeqCst) {
            return self.console.snapshot();
        }
        let failure = self
            .failure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let message = failure.unwrap_or_else(|| "本地控制通道已停止".to_owned());
        let mut snapshot = ControlHostSnapshot::unavailable(
            message,
            "关闭并重新打开工作台可重新启动控制通道；授权记录仍然保留",
        );
        // Channel state is dead, but the device-side grants still exist; showing
        // them lets the user revoke a client without a working pipe.
        let healthy = self.console.snapshot();
        snapshot.clients = healthy.clients;
        snapshot.paired_clients = healthy.paired_clients;
        snapshot
    }
}

/// Record the first thread failure and mark the channel dead.
fn record_failure(
    failure: &Arc<Mutex<Option<String>>>,
    running: &Arc<AtomicBool>,
    message: String,
) {
    let mut guard = failure
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_none() {
        *guard = Some(message);
    }
    running.store(false, Ordering::SeqCst);
}

impl Drop for ControlService {
    /// Dropping the handle must not leave the pipe listening forever, but joining
    /// here could block whatever thread drops it. Request only; the explicit
    /// `shutdown` path joins.
    fn drop(&mut self) {
        let _ = self.console.request_shutdown();
    }
}

impl LocalControlHost for ControlService {
    /// Read-only state for the settings page and the status bar.
    fn snapshot(&self) -> ControlHostSnapshot {
        self.live_snapshot()
    }

    /// Open the AI entry. Closing the window and reopening starts closed again.
    fn enable(&self) -> ControlFeedback {
        self.console.enable_feedback()
    }

    /// Close the entry and cancel in-flight requests (grants are kept).
    fn disable(&self) -> ControlFeedback {
        self.console.disable_feedback()
    }

    /// Approve the pending pairing with the code the user typed.
    fn approve_pairing(&self, code: &str) -> ControlFeedback {
        self.console.approve_feedback(code)
    }

    /// Decline the pending pairing.
    fn deny_pairing(&self) -> ControlFeedback {
        self.console.deny_feedback()
    }

    /// Revoke one client.
    fn revoke_client(&self, client_id: &str) -> ControlFeedback {
        self.console.revoke_feedback(client_id)
    }

    /// Revoke every client. The page asks for confirmation before calling this.
    fn revoke_all(&self) -> ControlFeedback {
        self.console.revoke_feedback("all")
    }

    /// One-click stop: pause writes and cancel in-flight requests.
    fn takeover(&self) -> ControlFeedback {
        self.console.takeover_feedback()
    }

    /// Resume writes after a takeover.
    fn resume_control(&self) -> ControlFeedback {
        self.console.resume_feedback()
    }

    /// MCP client snippet for this build.
    fn client_config(&self) -> ControlClientConfig {
        self.console.client_config()
    }
}

/// A host that never started, used by the desktop when the channel failed.
///
/// Keeping this in the library (instead of an `Option` in the view) means the
/// settings page always has a real object to call and always gets the recorded
/// reason, never a silent no-op.
pub struct UnavailableControlHost {
    snapshot: ControlHostSnapshot,
    config: ControlClientConfig,
}

impl UnavailableControlHost {
    /// Wrap a startup failure with the fields the page still needs.
    pub fn new(
        message: impl Into<String>,
        hint: impl Into<String>,
        data_root: &std::path::Path,
    ) -> Self {
        Self {
            snapshot: ControlHostSnapshot::unavailable(message, hint),
            config: crate::server::client_config_for_executable(
                std::env::current_exe().ok(),
                data_root,
            ),
        }
    }
}

impl LocalControlHost for UnavailableControlHost {
    /// The same unavailable snapshot on every read.
    fn snapshot(&self) -> ControlHostSnapshot {
        self.snapshot.clone()
    }

    /// No channel exists, so opening the entry is impossible. Reported as refused
    /// instead of pretending the switch flipped.
    fn enable(&self) -> ControlFeedback {
        ControlFeedback::refused(self.unavailable_message())
    }

    /// See [`Self::enable`].
    fn disable(&self) -> ControlFeedback {
        ControlFeedback::refused(self.unavailable_message())
    }

    /// See [`Self::enable`].
    fn approve_pairing(&self, _code: &str) -> ControlFeedback {
        ControlFeedback::refused(self.unavailable_message())
    }

    /// See [`Self::enable`].
    fn deny_pairing(&self) -> ControlFeedback {
        ControlFeedback::refused(self.unavailable_message())
    }

    /// See [`Self::enable`].
    fn revoke_client(&self, _client_id: &str) -> ControlFeedback {
        ControlFeedback::refused(self.unavailable_message())
    }

    /// See [`Self::enable`].
    fn revoke_all(&self) -> ControlFeedback {
        ControlFeedback::refused(self.unavailable_message())
    }

    /// See [`Self::enable`].
    fn takeover(&self) -> ControlFeedback {
        ControlFeedback::refused(self.unavailable_message())
    }

    /// See [`Self::enable`].
    fn resume_control(&self) -> ControlFeedback {
        ControlFeedback::refused(self.unavailable_message())
    }

    /// The snippet still helps a user whose channel failed to start: the MCP
    /// process would report the same startup problem.
    fn client_config(&self) -> ControlClientConfig {
        self.config.clone()
    }
}

impl UnavailableControlHost {
    /// Refusal text with the recorded reason.
    fn unavailable_message(&self) -> String {
        match &self.snapshot.channel {
            ControlChannelState::Unavailable { message, hint } => {
                format!("控制通道未启动：{message}（{hint}）")
            }
            ControlChannelState::Running => "控制通道状态不一致".to_owned(),
        }
    }
}
