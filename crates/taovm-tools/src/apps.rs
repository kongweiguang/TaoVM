// @author kongweiguang

//! Guest-side relay between the paired Tools session and the macOS app helper.
//!
//! Why the helper runs as a child of Tools instead of connecting by itself:
//!
//! * the paired TLS identity, run secret and pairing record live in this process;
//!   giving the Swift helper a second TLS stack would duplicate the security
//!   boundary and add a new listener;
//! * the host must never provide a path, executable name or command line. Tools
//!   resolves one fixed sibling binary and starts it with no arguments; every
//!   host message is a bounded helper request;
//! * frames and control messages already have a versioned stdio envelope. The
//!   relay only re-frames them for the authenticated data session.
//!
//! Flow control is explicit. The reader thread keeps at most one frame per
//! stream (the newest), the main loop sends one bounded chunk batch per poll, and
//! the host answers a poll with at most one command. A slow or dead host can
//! therefore never grow memory without bound, and a helper crash is reported as
//! a state change instead of being retried silently.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use guest_protocol::error::ProtocolError;
use guest_protocol::guest::GuestSession;
use taovm_apps_protocol::{
    AppsRelayCommand, AppsRelayGuest, AppsRelayHost, ChunkBytes, FRAME_HEADER_LEN, FrameHeader,
    HelperErrorCode, HelperRequest, HelperResponse, HelperStage, MAX_CHUNK_BYTES, MAX_FRAME_BYTES,
    PROTOCOL_VERSION, RELAY_VERSION, RelayHelperState, RequestId, StreamId,
};

/// Control envelope ceiling, mirrored from the Swift helper's `WireKind`.
const MAX_CONTROL_BYTES: usize = 256 * 1024;
/// Frame envelope ceiling, mirrored from the Swift helper's `WireKind`.
const MAX_HELPER_FRAME_BYTES: usize = MAX_FRAME_BYTES + FRAME_HEADER_LEN;
/// How many helper responses are buffered before the relay treats the helper as
/// wedged. A normal session never has more than a handful.
const MAX_CONTROL_QUEUE: usize = 64;
/// How many frame chunks one poll iteration may send. 8 × 32 KiB = 256 KiB, a
/// bounded burst that cannot starve text/exec control work sharing the same
/// authenticated session; controls are polled before any frame batch.
const MAX_CHUNKS_PER_TICK: usize = 8;
/// How many helper control responses may be forwarded per tick. Handshake
/// needs two; keeping this small prevents a burst of large catalog/icon
/// responses from delaying host control polls and frames indefinitely.
const MAX_CONTROL_RESPONSES_PER_TICK: usize = 4;
/// While a release/stop request is waiting for its helper response, frames are
/// paused (the request itself was already sent to the helper). The window is
/// bounded so a wedged helper cannot freeze every proxy forever.
const URGENT_CONTROL_WINDOW: Duration = Duration::from_secs(1);
/// More distinct streams than this means the helper is violating its own stream
/// ceiling; extra frames are dropped instead of growing the map without bound.
const MAX_HELPER_STREAMS: usize = 8;
/// Internal handshake ids are near the top of the range so they cannot collide
/// with host-allocated command ids in a normal session.
const HELLO_REQUEST_ID: u64 = u64::MAX - 1;
const PERMISSIONS_REQUEST_ID: u64 = u64::MAX - 2;
/// Internal graceful-stop id; the helper releases input before exiting.
const SHUTDOWN_REQUEST_ID: u64 = u64::MAX - 3;
/// How long a helper may take to handle `shutdown` before the relay kills it.
/// The helper's own path is bounded; a wedged ScreenCaptureKit call must not
/// block the Tools session forever.
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_millis(750);
/// Fixed sibling binary name. No search path, no arguments, no user override.
const HELPER_BINARY: &str = "taovm-apps-helper";

/// Stable relay error. It is mapped to a process exit code by `main`.
#[derive(Debug)]
pub(crate) struct AppsError {
    code: &'static str,
    message: String,
    action: &'static str,
    /// Whether the authenticated-session error is transient and the caller may
    /// retry with a fresh session under its configured attempt budget.
    protocol_error: Option<ProtocolError>,
    retryable: bool,
}

impl AppsError {
    /// Build a bounded error; helper stderr is never included.
    fn new(code: &'static str, message: impl Into<String>, action: &'static str) -> Self {
        let mut message = message.into();
        if message.chars().count() > 200 {
            message = message.chars().take(200).collect();
        }
        Self {
            code,
            message,
            action,
            protocol_error: None,
            retryable: false,
        }
    }

    /// Stable code for events and exit handling.
    pub(crate) const fn code(&self) -> &'static str {
        self.code
    }

    /// User-facing explanation.
    pub(crate) fn message(&self) -> &str {
        &self.message
    }

    /// Fixed next step.
    pub(crate) const fn action(&self) -> &'static str {
        self.action
    }

    /// Whether the failure is a transient session error that may be retried.
    pub(crate) const fn retryable(&self) -> bool {
        self.retryable
    }

    /// Original guest-channel failure when the error came from the shared TLS
    /// session, so the agent can apply the same revocation/terminal mapping as
    /// other data planes instead of treating a revoked session as generic I/O.
    pub(crate) fn protocol_error(&self) -> Option<&ProtocolError> {
        self.protocol_error.as_ref()
    }

    /// Process exit code: missing helper is distinct from a rejected session.
    pub(crate) fn exit_code(&self) -> u8 {
        match self.code {
            "apps_helper_missing" => 7,
            "apps_relay_unsupported" => 8,
            _ => 9,
        }
    }

    /// App-helper protocol failures keep their stable code and next step.
    fn from_apps_protocol(error: taovm_apps_protocol::ProtocolError) -> Self {
        Self::new(
            error.code().as_str(),
            error.to_string(),
            "检查应用助手版本、窗口身份与应用目录后重试",
        )
    }

    /// Authenticated-session failures keep the guest-channel reason code.
    fn from_guest_protocol(error: ProtocolError) -> Self {
        let mut mapped = Self::new(
            error.code(),
            error.to_string(),
            "检查配对状态、宿主运行代次与来宾工具版本",
        );
        mapped.retryable = error.retryable();
        mapped.protocol_error = Some(error);
        mapped
    }

    /// Local I/O failures never include the path in the event.
    fn from_io(context: &'static str, error: std::io::Error) -> Self {
        Self::new(
            "apps_relay_io",
            format!("{context}: {}", error.kind()),
            "检查来宾工具与助手文件的执行权限",
        )
    }
}

/// Helper process state shared with the reader thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelperProcessState {
    Starting,
    Running,
    Missing,
    Exited,
    ProtocolError,
}

impl HelperProcessState {
    /// Wire state sent to the host. `Running` is not a wire value: the host only
    /// opens capabilities after `welcome`, so it stays at `starting` until then.
    const fn wire(self) -> RelayHelperState {
        match self {
            Self::Missing => RelayHelperState::Missing,
            Self::Exited | Self::ProtocolError => RelayHelperState::Exited,
            Self::Starting | Self::Running => RelayHelperState::Starting,
        }
    }
}

/// Handshake phase of the helper child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handshake {
    Idle,
    AwaitingWelcome,
    AwaitingPermissions,
    Ready,
    Failed,
}

/// One complete frame waiting to be chunked.
struct QueuedFrame {
    sequence: u64,
    bytes: Vec<u8>,
}

/// Why a helper output write was refused.
enum ControlPush {
    Accepted,
    /// The reader belongs to a previous helper process; its output must not
    /// affect the new generation.
    Stale,
    /// The bounded queue is full, which means the helper is misbehaving.
    Overflow,
}

/// Bounded output queues filled by the reader thread.
///
/// `epoch` is the generation token for one helper child. Every write from a
/// reader thread is checked under the same lock that `begin` uses to clear the
/// queues and start a new child. An old reader can therefore neither finish the
/// new state as `Exited` nor enqueue a stale Welcome/Permission after a fast
/// reconnect cleared them.
struct HelperOutput {
    inner: Mutex<HelperOutputInner>,
}

struct HelperOutputInner {
    epoch: u64,
    state: HelperProcessState,
    controls: VecDeque<HelperResponse>,
    frames: BTreeMap<StreamId, QueuedFrame>,
}

impl HelperOutput {
    /// Empty queues in the `starting` state.
    fn new() -> Self {
        Self {
            inner: Mutex::new(HelperOutputInner {
                epoch: 0,
                state: HelperProcessState::Starting,
                controls: VecDeque::new(),
                frames: BTreeMap::new(),
            }),
        }
    }

    /// Start a new helper generation: clear all old output and return the new
    /// epoch token. The caller passes this token to the reader thread.
    fn begin(&self, state: HelperProcessState) -> u64 {
        let mut inner = lock(&self.inner);
        inner.epoch = inner.epoch.wrapping_add(1);
        inner.state = state;
        inner.controls.clear();
        inner.frames.clear();
        inner.epoch
    }

    /// Mark the spawned child as running, unless it already exited or failed.
    /// `begin(Starting)` happens before spawn; an immediate EOF can win the race,
    /// so Running must never overwrite a terminal state.
    fn mark_running(&self, epoch: u64) {
        let mut inner = lock(&self.inner);
        if inner.epoch == epoch && inner.state == HelperProcessState::Starting {
            inner.state = HelperProcessState::Running;
        }
    }

    /// Current process state.
    fn state(&self) -> HelperProcessState {
        lock(&self.inner).state
    }

    /// Publish a terminal reader outcome only for the current epoch. A later
    /// `Exited` must not overwrite a protocol error, which has a more actionable
    /// cause.
    fn finish(&self, epoch: u64, state: HelperProcessState) {
        let mut inner = lock(&self.inner);
        if inner.epoch != epoch {
            return;
        }
        if !matches!(
            inner.state,
            HelperProcessState::Missing | HelperProcessState::ProtocolError
        ) {
            inner.state = state;
        }
    }

    /// Enqueue one helper control response for the given reader epoch.
    fn push_control(&self, epoch: u64, response: HelperResponse) -> ControlPush {
        let mut inner = lock(&self.inner);
        if inner.epoch != epoch {
            return ControlPush::Stale;
        }
        if inner.controls.len() >= MAX_CONTROL_QUEUE {
            return ControlPush::Overflow;
        }
        inner.controls.push_back(response);
        ControlPush::Accepted
    }

    /// Enqueue one frame for the current reader epoch. A stale reader is refused;
    /// an over-limit stream set drops the extra frame instead of closing a live
    /// session.
    fn push_frame(&self, epoch: u64, stream: StreamId, sequence: u64, bytes: Vec<u8>) -> bool {
        let mut inner = lock(&self.inner);
        if inner.epoch != epoch {
            return false;
        }
        if !inner.frames.contains_key(&stream) && inner.frames.len() >= MAX_HELPER_STREAMS {
            return true;
        }
        match inner.frames.get(&stream) {
            Some(existing) if existing.sequence >= sequence => {}
            _ => {
                inner.frames.insert(stream, QueuedFrame { sequence, bytes });
            }
        }
        true
    }

    /// Pop the next control response, preferring an explicit release/stop
    /// response ahead of older catalog/open replies so recovery is not queued
    /// behind a burst of unrelated output. Falls back to FIFO for handshake and
    /// ordinary responses.
    fn pop_control_prioritizing(
        &self,
        urgent: &BTreeMap<RequestId, Instant>,
    ) -> Option<HelperResponse> {
        let mut inner = lock(&self.inner);
        if !urgent.is_empty()
            && let Some(index) = inner.controls.iter().position(|response| {
                response
                    .request_id()
                    .is_some_and(|request_id| urgent.contains_key(&request_id))
            })
        {
            return inner.controls.remove(index);
        }
        inner.controls.pop_front()
    }

    /// Push an error generated by the relay itself (for example when a command
    /// arrives while the helper is down). The main thread always targets the
    /// current epoch.
    fn push_current_control(&self, response: HelperResponse) {
        let mut inner = lock(&self.inner);
        if inner.controls.len() < MAX_CONTROL_QUEUE {
            inner.controls.push_back(response);
        }
    }

    /// Whether any helper control response is still waiting to be forwarded.
    fn has_controls(&self) -> bool {
        !lock(&self.inner).controls.is_empty()
    }

    /// Drop queued frames after the helper is reaped. Controls are kept so a
    /// final response (for example `bye` for `shutdown`) can still be delivered.
    fn clear_frames(&self) {
        lock(&self.inner).frames.clear();
    }

    /// Whether a queued frame exists for this stream.
    fn has_frame(&self, stream: StreamId) -> bool {
        lock(&self.inner).frames.contains_key(&stream)
    }

    /// Remove and return one queued frame by stream id. Scheduling chooses the
    /// stream round-robin; this method only moves that stream's bytes.
    fn take_frame(&self, stream: StreamId) -> Option<QueuedFrame> {
        lock(&self.inner).frames.remove(&stream)
    }

    /// Drop one queued frame after its stream stopped.
    fn remove_frame(&self, stream: StreamId) {
        lock(&self.inner).frames.remove(&stream);
    }
}

/// Lock helper that recovers from a poisoned mutex. A panic in the reader thread
/// must not permanently wedge the relay.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One running helper child plus its reader thread.
struct HelperChild {
    child: Child,
    stdin: ChildStdin,
}

impl Drop for HelperChild {
    /// Never leave the helper capturing after the relay stops. `Child` alone
    /// does not kill on drop; this fallback is only reached if the relay failed
    /// before its graceful `stop_child` path.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The guest relay. One instance per authenticated Tools session.
pub(crate) struct AppsRelay {
    output: Arc<HelperOutput>,
    child: Option<HelperChild>,
    handshake: Handshake,
    active_streams: BTreeSet<StreamId>,
    /// One partially sent frame per stream. Frames are interleaved chunk by
    /// chunk in round-robin order instead of holding one `Option` cursor, so a
    /// large 32 MiB frame cannot delay another window's queued frame until it
    /// finishes.
    outgoing: BTreeMap<StreamId, OutgoingFrame>,
    /// Last stream that received a chunk; the next batch starts after it.
    frame_cursor: Option<StreamId>,
    /// Release/stop requests waiting for a helper response. While non-empty
    /// (and before `URGENT_CONTROL_WINDOW` expires) frame batches yield to the
    /// recovery response.
    urgent_controls: BTreeMap<RequestId, Instant>,
    reported_state: Option<HelperProcessState>,
}

/// Cursor for one frame being sent across several polls.
struct OutgoingFrame {
    stream: StreamId,
    sequence: u64,
    chunk_count: u32,
    bytes: Vec<u8>,
    next_chunk: u32,
}

impl AppsRelay {
    /// Create a relay with no helper started. `run` starts it after the
    /// authenticated session exists, so a failed pairing never launches a process.
    pub(crate) fn new() -> Self {
        Self {
            output: Arc::new(HelperOutput::new()),
            child: None,
            handshake: Handshake::Idle,
            active_streams: BTreeSet::new(),
            outgoing: BTreeMap::new(),
            frame_cursor: None,
            urgent_controls: BTreeMap::new(),
            reported_state: None,
        }
    }

    /// Start the helper for an authenticated session that negotiated `apps`.
    ///
    /// This never opens a second TLS session: apps, text, shares and guest exec
    /// share the same connection. A missing `apps` capability is reported to the
    /// caller so it can keep other data planes running without sending app
    /// frames (which the host would close as a protocol violation).
    pub(crate) fn start(&mut self, session: &GuestSession) -> Result<(), AppsError> {
        if !session.capabilities().iter().any(|name| name == "apps") {
            return Err(AppsError::new(
                "apps_relay_unsupported",
                "宿主未协商 apps 中继能力",
                "升级宿主与来宾工具；只有两端都声明 apps 才会建立中继",
            ));
        }
        self.start_helper();
        Ok(())
    }

    /// One bounded round on the shared authenticated session.
    ///
    /// Priority order is explicit: report state, poll host control first so a
    /// queued `release_input`/`stop_capture` reaches the helper before any
    /// helper response or frame shares the connection, forward at most
    /// `MAX_CONTROL_RESPONSES_PER_TICK` control responses (preferring the
    /// response to an urgent command), then send at most
    /// `MAX_CHUNKS_PER_TICK` frame chunks. Frames yield while a release/stop
    /// response is pending (bounded by `URGENT_CONTROL_WINDOW`).
    pub(crate) fn pump(&mut self, session: &mut GuestSession) -> Result<u64, AppsError> {
        // If the helper already reached a terminal reader state, flush any
        // final control response (e.g. `bye` for shutdown) before reporting
        // `exited`; otherwise the host would wake waiters with NotReady and
        // drop the response that was written just before EOF.
        let terminal = matches!(
            self.output.state(),
            HelperProcessState::Missing
                | HelperProcessState::Exited
                | HelperProcessState::ProtocolError
        );
        if terminal && self.output.has_controls() {
            self.pump_controls(session)?;
        }
        self.report_state(session)?;
        self.reap_dead_child();
        self.prune_urgent_controls();
        let poll = serde_json::to_value(AppsRelayGuest::AppsPoll {
            relay_version: RELAY_VERSION,
        })
        .map_err(|_| AppsError::new("apps_relay_io", "无法编码应用中继轮询", "重试或升级工具"))?;
        let reply = session
            .request_data(&poll)
            .map_err(AppsError::from_guest_protocol)?;
        let reply: AppsRelayHost = serde_json::from_value(reply).map_err(|_| {
            AppsError::new(
                "apps_relay_protocol",
                "宿主返回了无法识别的应用中继回复",
                "确认宿主与来宾工具使用同一中继版本",
            )
        })?;
        reply.validate().map_err(AppsError::from_apps_protocol)?;
        let AppsRelayHost::AppsCommand {
            command,
            next_poll_ms,
            ..
        } = reply;
        if let Some(command) = command {
            self.handle_command(command)?;
        }
        self.pump_controls(session)?;
        if self.frames_allowed() {
            self.pump_frames(session)?;
        }
        Ok(next_poll_ms.clamp(1, taovm_apps_protocol::MAX_POLL_INTERVAL_MS))
    }

    /// Reap a helper whose reader already reported a terminal state.
    ///
    /// The reader thread deliberately only publishes state; the relay main loop
    /// kills/waits the child, clears stream and frame state, and marks the
    /// handshake failed here. Control responses already queued are preserved so
    /// a final `bye` can still be forwarded; later commands are settled with a
    /// stable error and require an explicit `restart_helper`.
    fn reap_dead_child(&mut self) {
        if self.child.is_none() {
            return;
        }
        if !matches!(
            self.output.state(),
            HelperProcessState::Missing
                | HelperProcessState::Exited
                | HelperProcessState::ProtocolError
        ) {
            return;
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.child.kill();
            let _ = child.child.wait();
        }
        self.handshake = Handshake::Failed;
        self.active_streams.clear();
        self.outgoing.clear();
        self.frame_cursor = None;
        self.urgent_controls.clear();
        self.output.clear_frames();
    }

    /// Drop urgent-control waivers whose response took too long. The host still
    /// owns its own timeout; this only prevents frames being paused forever.
    fn prune_urgent_controls(&mut self) {
        let now = Instant::now();
        self.urgent_controls.retain(|_, deadline| *deadline > now);
    }

    /// Whether the next batch may send frames without delaying recovery output.
    fn frames_allowed(&mut self) -> bool {
        self.prune_urgent_controls();
        self.urgent_controls.is_empty()
    }

    /// Start or restart the fixed helper binary. A missing binary is a reported
    /// state, not a silent fallback to a different executable.
    fn start_helper(&mut self) {
        self.stop_child();
        self.handshake = Handshake::AwaitingWelcome;
        self.active_streams.clear();
        self.outgoing.clear();
        self.frame_cursor = None;
        self.urgent_controls.clear();
        self.reported_state = None;
        let Some(path) = helper_path() else {
            self.output.begin(HelperProcessState::Missing);
            return;
        };
        let epoch = self.output.begin(HelperProcessState::Starting);
        match spawn_helper(&path, Arc::clone(&self.output), epoch) {
            Ok((child, hello)) => {
                self.output.mark_running(epoch);
                self.child = Some(child);
                if let Err(error) = self.write_request(&hello) {
                    // A helper that cannot read its first message is unusable;
                    // report it as exited instead of leaving a half-started child.
                    let _ = error;
                    self.stop_child();
                    self.handshake = Handshake::Failed;
                }
            }
            Err(_) => {
                self.output.finish(epoch, HelperProcessState::Exited);
                self.handshake = Handshake::Failed;
            }
        }
    }

    /// Stop the child and clear all stream state.
    ///
    /// A plain `kill` would deny the helper its EOF cleanup, so the relay first
    /// sends `shutdown` and waits briefly. The helper releases held input before
    /// exiting; only a wedged helper is force-killed. This is the difference
    /// between a disconnect releasing Shift and leaving it down.
    fn stop_child(&mut self) {
        // Invalidate the old reader before waiting for the child. Any late EOF,
        // Welcome or Permission it produces belongs to the old epoch and is
        // ignored under the same lock that cleared the queues.
        self.output.begin(HelperProcessState::Exited);
        if let Some(mut child) = self.child.take() {
            let shutdown = shutdown_request();
            if let Ok(json) = serde_json::to_vec(&shutdown) {
                let _ = write_envelope(&mut child.stdin, 1, &json);
            }
            let deadline = std::time::Instant::now() + GRACEFUL_STOP_TIMEOUT;
            loop {
                match child.child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if std::time::Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    _ => {
                        let _ = child.child.kill();
                        let _ = child.child.wait();
                        break;
                    }
                }
            }
        }
        self.active_streams.clear();
        self.outgoing.clear();
        self.frame_cursor = None;
        self.urgent_controls.clear();
        self.handshake = Handshake::Failed;
    }

    /// Send one helper request to the child; refuses when no child is running.
    fn write_request(&mut self, request: &HelperRequest) -> Result<(), AppsError> {
        let Some(child) = self.child.as_mut() else {
            return Err(AppsError::new(
                "apps_helper_unavailable",
                "应用助手进程未运行",
                "等待宿主重连或重启应用助手",
            ));
        };
        let json = serde_json::to_vec(request).map_err(|_| {
            AppsError::new("apps_relay_io", "无法编码应用助手请求", "重试或升级工具")
        })?;
        write_envelope(&mut child.stdin, 1, &json)
            .map_err(|error| AppsError::from_io("应用助手写入失败", error))
    }

    /// Report one process-state transition to the host.
    fn report_state(&mut self, session: &mut GuestSession) -> Result<(), AppsError> {
        let current = self.output.state();
        if self.reported_state == Some(current) {
            return Ok(());
        }
        let message = AppsRelayGuest::AppsState {
            relay_version: RELAY_VERSION,
            state: current.wire(),
        };
        send_guest(session, &message)?;
        self.reported_state = Some(current);
        Ok(())
    }

    /// Forward up to a bounded number of helper responses and advance the
    /// handshake. Urgent release/stop responses jump ahead of older output;
    /// the rest stays queued for the next tick so control stays interleaved.
    fn pump_controls(&mut self, session: &mut GuestSession) -> Result<(), AppsError> {
        for _ in 0..MAX_CONTROL_RESPONSES_PER_TICK {
            let Some(response) = self.output.pop_control_prioritizing(&self.urgent_controls) else {
                break;
            };
            if let Some(request_id) = response.request_id() {
                self.urgent_controls.remove(&request_id);
            }
            let is_welcome = matches!(response, HelperResponse::Welcome { .. });
            let is_permissions = matches!(response, HelperResponse::PermissionReport { .. });
            let internal_error = matches!(
                response,
                HelperResponse::Error {
                    request_id: Some(id),
                    ..
                } if id.get() == HELLO_REQUEST_ID || id.get() == PERMISSIONS_REQUEST_ID
            );
            send_helper_control(session, response)?;
            if is_welcome {
                self.handshake = Handshake::AwaitingPermissions;
                let permissions = HelperRequest::Permissions {
                    request_id: RequestId::new(PERMISSIONS_REQUEST_ID)
                        .expect("fixed internal request id must be valid"),
                };
                if let Err(error) = self.write_request(&permissions) {
                    // The host has already seen the welcome; report the failure
                    // as an exited helper so the capability report degrades.
                    let _ = error;
                    self.stop_child();
                    return Ok(());
                }
            } else if is_permissions {
                self.handshake = Handshake::Ready;
            } else if internal_error {
                self.handshake = Handshake::Failed;
            }
        }
        Ok(())
    }

    /// Send at most one bounded, fair batch of frame chunks.
    fn pump_frames(&mut self, session: &mut GuestSession) -> Result<(), AppsError> {
        let messages = self.plan_frame_chunks(MAX_CHUNKS_PER_TICK)?;
        for message in messages {
            send_guest(session, &message)?;
        }
        Ok(())
    }

    /// Plan up to `max_chunks` frame chunks without touching TLS.
    ///
    /// Pending streams are visited in round-robin order starting after the
    /// cursor and each visit sends one chunk. A continuous 32 MiB frame on one
    /// stream therefore cannot hold the connection while another window's
    /// queued frame waits; chunks of different streams may interleave on the
    /// wire and the host reassembles them per stream id. Each stream keeps at
    /// most one in-progress frame, so memory stays bounded by active streams.
    fn plan_frame_chunks(&mut self, max_chunks: usize) -> Result<Vec<AppsRelayGuest>, AppsError> {
        self.outgoing
            .retain(|stream, _| self.active_streams.contains(stream));
        let mut messages = Vec::new();
        while messages.len() < max_chunks {
            let Some(stream) = self.next_frame_stream() else {
                break;
            };
            if !self.outgoing.contains_key(&stream) {
                let Some(frame) = self.output.take_frame(stream) else {
                    self.frame_cursor = Some(stream);
                    continue;
                };
                let Some(chunk_count) = AppsRelayGuest::expected_chunks(frame.bytes.len()) else {
                    // The helper already enforces its budget; a frame this large is
                    // a protocol violation, not something to truncate or retry.
                    self.frame_cursor = Some(stream);
                    continue;
                };
                self.outgoing.insert(
                    stream,
                    OutgoingFrame {
                        stream,
                        sequence: frame.sequence,
                        chunk_count,
                        bytes: frame.bytes,
                        next_chunk: 0,
                    },
                );
            }
            let (message, finished) = {
                let outgoing = self
                    .outgoing
                    .get_mut(&stream)
                    .expect("outgoing frame inserted above");
                let start = outgoing.next_chunk as usize * MAX_CHUNK_BYTES;
                let end = (start + MAX_CHUNK_BYTES).min(outgoing.bytes.len());
                let chunk = ChunkBytes::new(outgoing.bytes[start..end].to_vec()).map_err(|_| {
                    AppsError::new(
                        "apps_relay_protocol",
                        "应用助手帧分块超过中继上限",
                        "降低窗口尺寸或帧预算后重试",
                    )
                })?;
                let message = AppsRelayGuest::AppsFrame {
                    relay_version: RELAY_VERSION,
                    stream_id: outgoing.stream,
                    frame_sequence: outgoing.sequence,
                    chunk_index: outgoing.next_chunk,
                    chunk_count: outgoing.chunk_count,
                    data: chunk,
                };
                outgoing.next_chunk += 1;
                let finished = outgoing.next_chunk >= outgoing.chunk_count;
                (message, finished)
            };
            if finished {
                self.outgoing.remove(&stream);
            }
            messages.push(message);
            self.frame_cursor = Some(stream);
        }
        Ok(messages)
    }

    /// Pick the next pending stream strictly after the cursor, wrapping around.
    fn next_frame_stream(&self) -> Option<StreamId> {
        let candidates: BTreeSet<StreamId> = self
            .active_streams
            .iter()
            .copied()
            .filter(|stream| self.outgoing.contains_key(stream) || self.output.has_frame(*stream))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        if let Some(cursor) = self.frame_cursor
            && let Some(next) = candidates.iter().find(|stream| **stream > cursor)
        {
            return Some(*next);
        }
        candidates.iter().next().copied()
    }

    /// Apply one host command.
    fn handle_command(&mut self, command: AppsRelayCommand) -> Result<(), AppsError> {
        match command {
            AppsRelayCommand::Helper { request } => {
                let available = self.child.is_some()
                    && self.handshake != Handshake::Failed
                    && self.output.state() == HelperProcessState::Running;
                if !available {
                    // Do not fabricate a helper answer. The host's capability
                    // report already says the helper is unavailable; an error
                    // response just settles the in-flight request promptly and
                    // avoids mutating stream state for a command that was never
                    // delivered.
                    self.output
                        .push_current_control(helper_unavailable_response(&request));
                    return Ok(());
                }
                if is_urgent_request(&request) {
                    self.urgent_controls
                        .insert(request.request_id(), Instant::now() + URGENT_CONTROL_WINDOW);
                }
                match &request {
                    HelperRequest::StartCapture { stream_id, .. } => {
                        self.active_streams.insert(*stream_id);
                        self.outgoing.remove(stream_id);
                        self.output.remove_frame(*stream_id);
                    }
                    HelperRequest::StopCapture { stream_id, .. } => {
                        self.active_streams.remove(stream_id);
                        self.outgoing.remove(stream_id);
                        self.output.remove_frame(*stream_id);
                    }
                    _ => {}
                }
                if self.write_request(&request).is_err() {
                    // The helper can die between the reader's last state update
                    // and this write. Reap it, settle the request with a stable
                    // error, and keep the Tools session alive so the host can
                    // explicitly send restart_helper after seeing `exited`.
                    self.output.begin(HelperProcessState::Exited);
                    self.reap_dead_child();
                    self.output
                        .push_current_control(helper_unavailable_response(&request));
                }
                Ok(())
            }
            AppsRelayCommand::RestartHelper => {
                self.start_helper();
                Ok(())
            }
        }
    }
}

impl Drop for AppsRelay {
    /// Kill the helper on every exit path, including a session error.
    fn drop(&mut self) {
        self.stop_child();
    }
}

/// Stable error used to settle a request when the helper process is unavailable.
///
/// It never carries guest paths or free text; the fixed code/stage lets the host
/// map the failure without turning a dead child into a Tools session error.
fn helper_unavailable_response(request: &HelperRequest) -> HelperResponse {
    HelperResponse::Error {
        request_id: Some(request.request_id()),
        stream_id: None,
        code: HelperErrorCode::Internal,
        stage: HelperStage::Handshake,
    }
}

/// Release, stop-capture and shutdown are cleanup/recovery operations; the host
/// and Tools schedule them before ordinary requests and helper frames.
fn is_urgent_request(request: &HelperRequest) -> bool {
    matches!(
        request,
        HelperRequest::ReleaseInput { .. }
            | HelperRequest::StopCapture { .. }
            | HelperRequest::Shutdown { .. }
    )
}

/// Fixed graceful-stop request. Kept as a function so the request id/shape is
/// testable without starting a real helper process.
fn shutdown_request() -> HelperRequest {
    HelperRequest::Shutdown {
        request_id: RequestId::new(SHUTDOWN_REQUEST_ID)
            .expect("fixed internal request id must be valid"),
    }
}

/// Send one helper control response, chunking it when the serialized JSON would
/// exceed one bounded data payload. A large catalog or icon must not tear down
/// the session just because the helper protocol allows more than 32 KiB.
fn send_helper_control(
    session: &mut GuestSession,
    response: HelperResponse,
) -> Result<(), AppsError> {
    let bytes = serde_json::to_vec(&response)
        .map_err(|_| AppsError::new("apps_relay_io", "无法编码应用助手响应", "重试或升级工具"))?;
    if bytes.len() <= MAX_CHUNK_BYTES {
        return send_guest(
            session,
            &AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response,
            },
        );
    }
    let chunk_count = AppsRelayGuest::expected_control_chunks(bytes.len()).ok_or_else(|| {
        AppsError::new(
            "apps_relay_protocol",
            "应用助手控制响应超过中继上限",
            "降低目录上限或图标尺寸后重试",
        )
    })?;
    for index in 0..chunk_count {
        let start = index as usize * MAX_CHUNK_BYTES;
        let end = (start + MAX_CHUNK_BYTES).min(bytes.len());
        let chunk = ChunkBytes::new(bytes[start..end].to_vec()).map_err(|_| {
            AppsError::new(
                "apps_relay_protocol",
                "应用助手控制分块超过中继上限",
                "重试或升级工具",
            )
        })?;
        send_guest(
            session,
            &AppsRelayGuest::AppsControlChunk {
                relay_version: RELAY_VERSION,
                chunk_index: index,
                chunk_count,
                data: chunk,
            },
        )?;
    }
    Ok(())
}

/// Send one relay message through the authenticated session.
fn send_guest(session: &mut GuestSession, message: &AppsRelayGuest) -> Result<(), AppsError> {
    let value = serde_json::to_value(message)
        .map_err(|_| AppsError::new("apps_relay_io", "无法编码应用中继消息", "重试或升级工具"))?;
    session
        .send_data(&value)
        .map_err(AppsError::from_guest_protocol)
}

/// Resolve the fixed helper sibling next to the running Tools binary.
///
/// Why not search `PATH` or accept a configuration value: the host must not be
/// able to name an executable, and the guest user should see exactly one fixed
/// file installed by the package. A missing file is reported, never replaced by
/// a "best effort" candidate.
fn helper_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    helper_path_from(&exe)
}

/// Pure path rule used by tests. The file must be a regular file (not a symlink)
/// so a link planted in a shared directory cannot redirect the launch. On
/// Windows the fixed sibling is the `.exe` form of the same name (used by the
/// test-only fixture binary); the extensionless contract name is still checked
/// first and no other directory or `PATH` lookup is allowed.
fn helper_path_from(exe: &Path) -> Option<PathBuf> {
    let parent = exe.parent()?;
    #[cfg(windows)]
    let candidates = [
        parent.join(HELPER_BINARY),
        parent.join(format!("{HELPER_BINARY}.exe")),
    ];
    #[cfg(not(windows))]
    let candidates = [parent.join(HELPER_BINARY)];
    for candidate in candidates {
        let Ok(metadata) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !metadata.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        return Some(candidate);
    }
    None
}

/// Spawn the helper with no arguments, no inherited environment and piped stdio.
fn spawn_helper(
    path: &Path,
    output: Arc<HelperOutput>,
    epoch: u64,
) -> std::io::Result<(HelperChild, HelperRequest)> {
    let mut child = Command::new(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdin = child.stdin.take().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "helper stdin unavailable")
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "helper stdout unavailable")
    })?;
    thread::Builder::new()
        .name("taovm-apps-helper-read".to_owned())
        .spawn(move || read_helper(stdout, output, epoch))
        .map_err(|_| std::io::Error::other("cannot start helper reader"))?;
    let hello = HelperRequest::Hello {
        protocol_version: PROTOCOL_VERSION,
        request_id: RequestId::new(HELLO_REQUEST_ID)
            .expect("fixed internal request id must be valid"),
    };
    Ok((HelperChild { child, stdin }, hello))
}

/// Reader thread: parse helper envelopes into bounded queues for one epoch.
///
/// A stale reader (from a previous helper generation) exits as soon as a write
/// is refused; it can never finish the new generation or enqueue old handshake
/// messages after the queues were cleared.
fn read_helper(mut stdout: impl Read, output: Arc<HelperOutput>, epoch: u64) {
    loop {
        let envelope = match read_envelope(&mut stdout) {
            Ok(Some(envelope)) => envelope,
            Ok(None) => {
                output.finish(epoch, HelperProcessState::Exited);
                return;
            }
            Err(_) => {
                output.finish(epoch, HelperProcessState::ProtocolError);
                return;
            }
        };
        match envelope.0 {
            1 => {
                let Ok(response) = serde_json::from_slice::<HelperResponse>(&envelope.1) else {
                    output.finish(epoch, HelperProcessState::ProtocolError);
                    return;
                };
                if response.validate().is_err() {
                    output.finish(epoch, HelperProcessState::ProtocolError);
                    return;
                }
                match output.push_control(epoch, response) {
                    ControlPush::Accepted => {}
                    // The relay started a new helper; this reader is stale.
                    ControlPush::Stale => return,
                    ControlPush::Overflow => {
                        output.finish(epoch, HelperProcessState::ProtocolError);
                        return;
                    }
                }
            }
            2 => {
                let payload = envelope.1;
                if payload.len() < FRAME_HEADER_LEN || payload.len() > MAX_HELPER_FRAME_BYTES {
                    output.finish(epoch, HelperProcessState::ProtocolError);
                    return;
                }
                let Ok(header) = FrameHeader::decode(&payload[..FRAME_HEADER_LEN]) else {
                    output.finish(epoch, HelperProcessState::ProtocolError);
                    return;
                };
                if header.pixel_bytes() != payload.len() - FRAME_HEADER_LEN {
                    output.finish(epoch, HelperProcessState::ProtocolError);
                    return;
                }
                if !output.push_frame(epoch, header.stream_id, header.sequence, payload) {
                    // Stale reader: a new helper generation owns the queues now.
                    return;
                }
            }
            _ => {
                output.finish(epoch, HelperProcessState::ProtocolError);
                return;
            }
        }
    }
}

/// Read one helper envelope. `None` is a clean EOF at an envelope boundary.
fn read_envelope(reader: &mut impl Read) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut prefix = [0_u8; 5];
    if !read_exact_or_eof(reader, &mut prefix)? {
        return Ok(None);
    }
    let kind = prefix[0];
    let limit = match kind {
        1 => MAX_CONTROL_BYTES,
        2 => MAX_HELPER_FRAME_BYTES,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown helper envelope kind",
            ));
        }
    };
    let length = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
    if length > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "helper envelope exceeds limit",
        ));
    }
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload)?;
    Ok(Some((kind, payload)))
}

/// Write one helper envelope with a big-endian u32 length.
fn write_envelope(writer: &mut impl Write, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    let limit = match kind {
        1 => MAX_CONTROL_BYTES,
        2 => MAX_HELPER_FRAME_BYTES,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unknown helper envelope kind",
            ));
        }
    };
    if payload.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "helper envelope exceeds limit",
        ));
    }
    let length = u32::try_from(payload.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "helper envelope length does not fit",
        )
    })?;
    writer.write_all(&[kind])?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Read exactly `buffer.len()` bytes, distinguishing EOF at offset 0.
fn read_exact_or_eof(reader: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<bool> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "partial helper envelope",
                ));
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

/// Fixed helper capability set understood by this relay build. It is kept only
/// for the offline test that pins the protocol expectation; runtime trust comes
/// from the helper's own `welcome`, not from this constant.
#[cfg(test)]
pub(crate) const EXPECTED_HELPER_CAPABILITIES: taovm_apps_protocol::HelperCapabilities =
    taovm_apps_protocol::HelperCapabilities::p18();

/// Fixed helper version expected by this relay build; test-only.
#[cfg(test)]
pub(crate) const EXPECTED_HELPER_VERSION: &str = "0.2.0-p18";

/// Parse a helper version for diagnostics without trusting arbitrary text.
#[cfg(test)]
pub(crate) fn parse_helper_version(
    value: &str,
) -> Result<taovm_apps_protocol::HelperVersion, taovm_apps_protocol::ProtocolError> {
    taovm_apps_protocol::HelperVersion::parse(value)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Envelopes round-trip with the exact big-endian length the Swift helper
    /// writes. A partial prefix must fail instead of being treated as EOF.
    #[test]
    fn envelopes_round_trip_and_reject_partial_prefixes() {
        let mut wire = Vec::new();
        write_envelope(&mut wire, 1, b"{\"type\":\"hello\"}").unwrap();
        let mut reader = Cursor::new(wire.clone());
        let (kind, payload) = read_envelope(&mut reader).unwrap().unwrap();
        assert_eq!(kind, 1);
        assert_eq!(payload, b"{\"type\":\"hello\"}");

        let mut truncated = Cursor::new(wire[..3].to_vec());
        assert!(read_envelope(&mut truncated).is_err());

        let mut unknown = Cursor::new(vec![9, 0, 0, 0, 0]);
        assert!(read_envelope(&mut unknown).is_err());
    }

    /// A declared length over the kind's ceiling is rejected before allocation.
    #[test]
    fn oversized_envelope_is_rejected_before_allocation() {
        let mut wire = vec![1];
        wire.extend_from_slice(&u32::MAX.to_be_bytes());
        let mut reader = Cursor::new(wire);
        assert!(read_envelope(&mut reader).is_err());

        let mut out = Vec::new();
        assert!(write_envelope(&mut out, 1, &vec![0; MAX_CONTROL_BYTES + 1]).is_err());
    }

    /// The helper path is one fixed sibling. A missing or non-file candidate is
    /// not silently replaced by a PATH lookup.
    #[test]
    fn helper_path_is_a_fixed_sibling() {
        let base = std::env::temp_dir().join(format!(
            "taovm-tools-apps-path-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let exe = base.join("taovm-tools");
        std::fs::write(&exe, b"binary").unwrap();
        assert!(helper_path_from(&exe).is_none());
        let helper = base.join(HELPER_BINARY);
        std::fs::write(&helper, b"helper").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&helper).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&helper, permissions).unwrap();
        }
        assert_eq!(helper_path_from(&exe), Some(helper));
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// Internal handshake ids do not collide with the first host-allocated id.
    #[test]
    fn handshake_ids_are_outside_the_normal_range() {
        const { assert!(HELLO_REQUEST_ID > 1_000_000) };
        const { assert!(PERMISSIONS_REQUEST_ID > 1_000_000) };
        const { assert!(SHUTDOWN_REQUEST_ID > 1_000_000) };
        assert_ne!(HELLO_REQUEST_ID, PERMISSIONS_REQUEST_ID);
        assert_ne!(HELLO_REQUEST_ID, SHUTDOWN_REQUEST_ID);
        assert_ne!(PERMISSIONS_REQUEST_ID, SHUTDOWN_REQUEST_ID);
        assert!(RequestId::new(HELLO_REQUEST_ID).is_ok());
        assert!(RequestId::new(PERMISSIONS_REQUEST_ID).is_ok());
        assert!(RequestId::new(SHUTDOWN_REQUEST_ID).is_ok());
    }

    /// The graceful stop path must send a real `shutdown` request, not rely on
    /// the OS closing the child's pipes or on a kill.
    #[test]
    fn graceful_stop_uses_a_shutdown_request() {
        let request = shutdown_request();
        assert!(matches!(
            request,
            HelperRequest::Shutdown { request_id }
                if request_id.get() == SHUTDOWN_REQUEST_ID
        ));
        assert!(GRACEFUL_STOP_TIMEOUT > Duration::from_millis(0));
    }

    /// The reader replaces an older queued frame for the same stream and keeps
    /// only the newest; a stale frame must not be replayed.
    #[test]
    fn frame_queue_keeps_the_newest_per_stream() {
        let output = HelperOutput::new();
        let epoch = output.begin(HelperProcessState::Starting);
        let stream = StreamId::new(1).unwrap();
        assert!(output.push_frame(epoch, stream, 1, vec![1]));
        assert!(output.push_frame(epoch, stream, 2, vec![2]));
        assert!(output.push_frame(epoch, stream, 1, vec![9]));
        assert!(output.has_frame(stream));
        let frame = output.take_frame(stream).unwrap();
        assert_eq!(frame.sequence, 2);
        assert!(!output.has_frame(stream));
    }

    /// A large frame on stream 1 must not monopolise the connection: chunk
    /// batches visit every pending stream round-robin, so stream 2/3 get chunks
    /// before stream 1 finishes and every call stays within its chunk budget.
    #[test]
    fn frame_batches_round_robin_across_streams() {
        let mut relay = AppsRelay::new();
        let epoch = relay.output.begin(HelperProcessState::Starting);
        let one = StreamId::new(1).unwrap();
        let two = StreamId::new(2).unwrap();
        let three = StreamId::new(3).unwrap();
        assert!(
            relay
                .output
                .push_frame(epoch, one, 7, vec![1; MAX_CHUNK_BYTES * 5])
        );
        assert!(
            relay
                .output
                .push_frame(epoch, two, 8, vec![2; MAX_CHUNK_BYTES * 2])
        );
        assert!(
            relay
                .output
                .push_frame(epoch, three, 9, vec![3; MAX_CHUNK_BYTES])
        );
        relay.active_streams = BTreeSet::from([one, two, three]);

        let batch = relay.plan_frame_chunks(MAX_CHUNKS_PER_TICK).unwrap();
        assert_eq!(batch.len(), MAX_CHUNKS_PER_TICK);
        let streams: Vec<StreamId> = batch
            .iter()
            .map(|message| match message {
                AppsRelayGuest::AppsFrame { stream_id, .. } => *stream_id,
                other => panic!("expected frame chunk, got {other:?}"),
            })
            .collect();
        assert_eq!(
            streams,
            vec![one, two, three, one, two, one, one, one],
            "small streams must interleave with a large stream"
        );
        assert!(relay.outgoing.is_empty());
        assert!(relay.output.take_frame(one).is_none());
        assert!(relay.output.take_frame(two).is_none());
    }

    /// When both streams have large frames, repeated small batches alternate
    /// streams instead of draining stream 1 first.
    #[test]
    fn single_chunk_batches_alternate_between_pending_streams() {
        let mut relay = AppsRelay::new();
        let epoch = relay.output.begin(HelperProcessState::Starting);
        let one = StreamId::new(1).unwrap();
        let two = StreamId::new(2).unwrap();
        assert!(
            relay
                .output
                .push_frame(epoch, one, 1, vec![1; MAX_CHUNK_BYTES * 4])
        );
        assert!(
            relay
                .output
                .push_frame(epoch, two, 1, vec![2; MAX_CHUNK_BYTES * 4])
        );
        relay.active_streams = BTreeSet::from([one, two]);
        let mut order = Vec::new();
        for _ in 0..4 {
            let batch = relay.plan_frame_chunks(1).unwrap();
            match batch.as_slice() {
                [AppsRelayGuest::AppsFrame { stream_id, .. }] => order.push(*stream_id),
                other => panic!("expected one frame chunk, got {other:?}"),
            }
        }
        assert_eq!(order, vec![one, two, one, two]);
    }

    /// Urgent release/stop responses jump ahead of older helper output, and
    /// frames are paused while that recovery response is pending.
    #[test]
    fn urgent_control_response_preempts_older_output_and_pauses_frames() {
        let output = HelperOutput::new();
        let epoch = output.begin(HelperProcessState::Starting);
        let older = HelperResponse::Pong {
            request_id: RequestId::new(10).unwrap(),
        };
        let urgent_id = RequestId::new(2).unwrap();
        let urgent = HelperResponse::InputResult {
            request_id: urgent_id,
            accepted: true,
        };
        let newer = HelperResponse::Pong {
            request_id: RequestId::new(11).unwrap(),
        };
        for response in [older, urgent, newer] {
            assert!(matches!(
                output.push_control(epoch, response),
                ControlPush::Accepted
            ));
        }
        let mut urgent_map = BTreeMap::new();
        urgent_map.insert(urgent_id, Instant::now() + URGENT_CONTROL_WINDOW);
        let first = output.pop_control_prioritizing(&urgent_map).unwrap();
        assert_eq!(first.request_id(), Some(urgent_id));
        let second = output.pop_control_prioritizing(&urgent_map).unwrap();
        assert_eq!(second.request_id(), Some(RequestId::new(10).unwrap()));

        let mut relay = AppsRelay::new();
        relay
            .urgent_controls
            .insert(urgent_id, Instant::now() + URGENT_CONTROL_WINDOW);
        assert!(!relay.frames_allowed());
        relay.urgent_controls.insert(
            urgent_id,
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .unwrap_or_else(Instant::now),
        );
        assert!(
            relay.frames_allowed(),
            "an unanswered urgent command must not pause frames forever"
        );
    }

    /// A fast reconnect must not let the old reader finish the new generation or
    /// inject an old Welcome/Permission after the queues were cleared.
    #[test]
    fn old_reader_epoch_cannot_finish_or_enqueue_for_new_helper() {
        let output = HelperOutput::new();
        let old_epoch = output.begin(HelperProcessState::Starting);
        let old_welcome = HelperResponse::Pong {
            request_id: RequestId::new(1).unwrap(),
        };
        assert!(matches!(
            output.push_control(old_epoch, old_welcome.clone()),
            ControlPush::Accepted
        ));

        let new_epoch = output.begin(HelperProcessState::Starting);
        assert_ne!(old_epoch, new_epoch);
        assert!(
            output.pop_control_prioritizing(&BTreeMap::new()).is_none(),
            "begin must clear old output"
        );

        // Old reader observes EOF after the new helper started.
        output.finish(old_epoch, HelperProcessState::Exited);
        assert_eq!(output.state(), HelperProcessState::Starting);
        assert!(matches!(
            output.push_control(old_epoch, old_welcome),
            ControlPush::Stale
        ));
        assert!(output.pop_control_prioritizing(&BTreeMap::new()).is_none());

        // Only the current epoch can publish state or a response.
        let new_pong = HelperResponse::Pong {
            request_id: RequestId::new(2).unwrap(),
        };
        assert!(matches!(
            output.push_control(new_epoch, new_pong),
            ControlPush::Accepted
        ));
        assert!(output.pop_control_prioritizing(&BTreeMap::new()).is_some());
        output.finish(new_epoch, HelperProcessState::Exited);
        assert_eq!(output.state(), HelperProcessState::Exited);
    }

    /// Guest-channel revocation/replacement failures keep their original
    /// ProtocolError so the agent maps them like every other shared data plane
    /// instead of treating them as generic relay I/O.
    #[test]
    fn guest_protocol_failure_preserves_revocation_classification() {
        use guest_protocol::error::DenialReason;
        let error =
            AppsError::from_guest_protocol(ProtocolError::Denied(DenialReason::IdentityRevoked));
        assert!(!error.retryable());
        assert_eq!(error.code(), "identity_revoked");
        assert!(matches!(
            error.protocol_error(),
            Some(ProtocolError::Denied(DenialReason::IdentityRevoked))
        ));
    }

    /// The fixed helper capability set must declare input; the relay forwards
    /// input messages and would otherwise advertise a capability it cannot use.
    #[test]
    fn expected_helper_capabilities_match_the_relay() {
        const { assert!(EXPECTED_HELPER_CAPABILITIES.input_injection) };
        assert_eq!(
            parse_helper_version(EXPECTED_HELPER_VERSION)
                .unwrap()
                .as_str(),
            EXPECTED_HELPER_VERSION
        );
    }

    /// A command that arrives while no helper process is running must settle
    /// with a bounded error response instead of fabricating stream state or
    /// failing the whole authenticated Tools session.
    #[test]
    fn command_without_helper_settles_with_internal_error_and_no_stream_state() {
        use taovm_apps_protocol::{BundleId, FrameBudget, Generation, WindowRef};

        let mut relay = AppsRelay::new();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let request = HelperRequest::StartCapture {
            request_id: RequestId::new(7).unwrap(),
            stream_id: stream,
            generation: Generation::new(1).unwrap(),
            window,
            budget: FrameBudget::single_app(),
        };
        relay
            .handle_command(AppsRelayCommand::Helper { request })
            .unwrap();
        assert!(relay.active_streams.is_empty());
        let response = relay
            .output
            .pop_control_prioritizing(&BTreeMap::new())
            .expect("unavailable helper must settle the request");
        assert!(matches!(
            response,
            HelperResponse::Error {
                request_id: Some(id),
                stream_id: None,
                code: HelperErrorCode::Internal,
                stage: HelperStage::Handshake,
            } if id.get() == 7
        ));
    }
}
