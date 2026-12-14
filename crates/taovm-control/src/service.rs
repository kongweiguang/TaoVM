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
//! * The host thread owns the Tokio runtime and claims the pipe **inside** that
//!   runtime. The desktop main thread has no reactor, so creating a Tokio named
//!   pipe there used to panic with "there is no reactor running" on every fresh
//!   data root. `start` now waits (bounded) for the thread to report the bound
//!   host, preserving fail-fast errors without entering a runtime on the UI
//!   thread. The thread only starts serving after `start` acknowledges, so a
//!   timed-out caller cannot leave an orphan host holding the pipe.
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

/// Upper bound on how long [`ControlService::start`] waits for the host thread to
/// bind the pipe and report back.
///
/// The work is local (canonicalize, read the protected authorization file, create
/// the named pipe). The bound exists so a stuck filesystem or a hung DPAPI call
/// becomes a diagnosable startup failure instead of a frozen desktop; on timeout
/// the thread is told to release the pipe and exit. The desktop calls `start`
/// before opening the window, so it must not wait indefinitely.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Marks the host as stopped on every thread exit, including a panic.
///
/// Why a guard instead of explicit stores: a panic in the host loop would skip a
/// trailing store, leaving the settings page and status bar showing a live
/// channel. The guard makes the flag truthful on the normal path, startup errors
/// and unwinds alike; the `done` receiver still reports the exit separately.
struct HostThreadState(Arc<AtomicBool>);

impl Drop for HostThreadState {
    /// The host is no longer serving once this thread is gone.
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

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
    /// Start the host thread and wait (bounded) for it to claim the pipe.
    ///
    /// The backend must be the manager's own `WorkbenchBackend`: every client
    /// request is routed into the same use cases the desktop uses. Binding the
    /// Tokio named pipe happens on the host thread, inside its runtime, because
    /// the GPUI main thread has no reactor. A startup failure (busy pipe,
    /// unreadable authorization file, runtime failure) is reported by the thread
    /// and returned unchanged so the settings page can name it.
    ///
    /// Handshake: the thread sends the console, then waits for an acknowledgement
    /// before serving. If the caller times out or drops the channels, the thread
    /// drops the bound host and releases the pipe instead of leaving a host nobody
    /// can enable, revoke or stop.
    pub fn start(
        options: HostOptions,
        backend: Arc<dyn WorkbenchBackend>,
    ) -> Result<Self, ControlError> {
        let running = Arc::new(AtomicBool::new(true));
        let failure = Arc::new(Mutex::new(None));
        let thread_running = running.clone();
        let thread_failure = failure.clone();
        let (started_tx, started_rx) = mpsc::channel::<Result<HostConsole, ControlError>>();
        let (accepted_tx, accepted_rx) = mpsc::channel::<()>();
        // A done channel (not a bare join) lets `shutdown` bound the wait. If the
        // thread panics, the sender drops and the receiver sees `Disconnected`.
        let (done_tx, done_rx) = mpsc::channel();
        let join = thread::Builder::new()
            // Named so a debugging tool can tell the control thread from a worker.
            .name("taovm-control-host".to_owned())
            .spawn(move || {
                // Sets `running` false on every exit path, including a panic.
                let _host_state = HostThreadState(thread_running.clone());
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let error = ControlError::new(
                            crate::codes::INTERNAL,
                            format!("无法启动控制通道运行时：{error}"),
                        );
                        let _ = started_tx.send(Err(error.clone()));
                        record_failure(&thread_failure, &thread_running, error.render());
                        let _ = done_tx.send(());
                        return;
                    }
                };
                // The named pipe is a Tokio resource and needs a reactor. Enter
                // the host runtime for this synchronous open; the desktop caller
                // has no runtime and must not be required to create one.
                let host = {
                    let _entered = runtime.enter();
                    ManagerHost::open(options, backend)
                };
                let host = match host {
                    Ok(host) => host,
                    Err(error) => {
                        let _ = started_tx.send(Err(error.clone()));
                        record_failure(&thread_failure, &thread_running, error.render());
                        let _ = done_tx.send(());
                        return;
                    }
                };
                let console = host.console();
                if started_tx.send(Ok(console)).is_err() {
                    // The caller returned before receiving the console (timeout
                    // or a panic). Release the pipe rather than serving a host
                    // nobody can control.
                    drop(host);
                    runtime.shutdown_background();
                    let _ = done_tx.send(());
                    return;
                }
                if accepted_rx.recv_timeout(STARTUP_TIMEOUT).is_err() {
                    // No acknowledgement: the caller gave up. Dropping the host
                    // closes the listener so a later start can claim the same
                    // pipe.
                    drop(host);
                    runtime.shutdown_background();
                    let _ = done_tx.send(());
                    return;
                }
                match runtime.block_on(host.run_until_shutdown()) {
                    Ok(()) => {}
                    Err(error) => record_failure(&thread_failure, &thread_running, error.render()),
                }
                // Never wait for `spawn_blocking` dispatch (a host probe or a use
                // case still returning): quit must not depend on it.
                runtime.shutdown_background();
                let _ = done_tx.send(());
            })
            .map_err(|error| {
                ControlError::new(
                    crate::codes::INTERNAL,
                    format!("无法启动控制通道后台线程：{error}"),
                )
            })?;
        // Kept optional so failure paths can join without moving the handle out of
        // the success path's ownership.
        let mut join = Some(join);
        let console = match started_rx.recv_timeout(STARTUP_TIMEOUT) {
            Ok(Ok(console)) => console,
            Ok(Err(error)) => {
                // The thread reports the failure and exits; join it so the
                // handle cannot outlive this call.
                if let Some(handle) = join.take() {
                    let _ = handle.join();
                }
                return Err(error);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Dropping `accepted_tx` (and `started_rx`) unblocks the thread's
                // acknowledgement wait; it drops the bound host and releases the
                // pipe, so a later start can retry the same data root.
                return Err(ControlError::new(
                    crate::codes::TIMEOUT,
                    "控制通道宿主在启动时限内未报告就绪",
                )
                .with_hint("关闭占用同名通道的程序或检查数据目录是否可写后重新打开工作台"));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(handle) = join.take() {
                    let _ = handle.join();
                }
                return Err(ControlError::new(
                    crate::codes::INTERNAL,
                    "控制通道宿主线程在报告就绪前退出",
                )
                .with_hint("查看启动提示；数据目录或同名管道可能不可用"));
            }
        };
        if accepted_tx.send(()).is_err() {
            // The thread exited between reporting the host and acknowledging.
            if let Some(handle) = join.take() {
                let _ = handle.join();
            }
            return Err(
                ControlError::new(crate::codes::INTERNAL, "控制通道宿主在启动确认前退出")
                    .with_hint("重新打开工作台；若仍失败，检查数据目录与同名管道"),
            );
        }
        Ok(Self {
            console,
            running,
            failure,
            done: Mutex::new(Some(done_rx)),
            join: Mutex::new(join),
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

    /// MCP client snippet for this build, for one named client.
    fn client_config(&self, client_label: Option<&str>) -> ControlClientConfig {
        self.console.client_config(client_label)
    }
}

/// A host that never started, used by the desktop when the channel failed.
///
/// Keeping this in the library (instead of an `Option` in the view) means the
/// settings page always has a real object to call and always gets the recorded
/// reason, never a silent no-op.
pub struct UnavailableControlHost {
    snapshot: ControlHostSnapshot,
    /// The served root and this binary's directory, kept so a snippet can still be
    /// generated for whatever client name the page is showing. Only display data:
    /// no pipe or secret is touched.
    data_root: std::path::PathBuf,
    current_exe: Option<std::path::PathBuf>,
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
            data_root: data_root.to_path_buf(),
            current_exe: std::env::current_exe().ok(),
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
    fn client_config(&self, client_label: Option<&str>) -> ControlClientConfig {
        crate::server::client_config_for_executable(
            self.current_exe.clone(),
            &self.data_root,
            client_label,
        )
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
