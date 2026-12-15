// @author kongweiguang

//! Transport-independent host side of the app-helper relay.
//!
//! Why this lives in `taovm-apps-host` instead of the socket adapter:
//!
//! * the authenticated guest session already owns the transport. This module
//!   only turns bounded relay messages into commands, responses, evidence and
//!   at most one pending frame per stream, so the same state machine is testable
//!   without a listener or a real guest;
//! * `HostStatus` is the single capability gate. The relay updates it from
//!   actual helper messages, never from what the adapter wishes were true;
//! * waiting is explicit. A caller either gets a complete helper response, a
//!   complete validated frame, or a stable error. Timeouts and disconnects wake
//!   every waiter; there is no background retry that could launch an app twice.
//!
//! No I/O happens here. The guest-host adapter feeds `observe` and drains the
//! poll reply; the manager adapter feeds `issue`/`next_frame` from worker
//! threads. All shared state is guarded by one mutex and one condition variable,
//! so a slow frame poll cannot block focus or input for another window.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use taovm_apps_protocol::{
    AppsRelayCommand, AppsRelayGuest, AppsRelayHost, FRAME_HEADER_LEN, Frame, FrameBudget,
    FrameHeader, HelperErrorCode, HelperRequest, HelperResponse, MAX_PENDING_COMMANDS,
    POLL_INTERVAL_ACTIVE_MS, POLL_INTERVAL_BUSY_MS, POLL_INTERVAL_IDLE_MS, RequestId, StreamId,
    WindowRef,
};
use uuid::Uuid;

use crate::status::{CapabilityReport, HostPlatform, HostStatus};

/// Maximum simultaneously registered capture streams per authenticated session.
/// The UI opens at most a small number of native proxy windows; bounding this
/// table here keeps hostile or buggy guests from growing host memory without
/// relying only on the protocol's per-frame budgets.
pub const MAX_RELAY_STREAMS: usize = 4;

/// Extra queue slots reserved for release/stop/restart commands. Normal control
/// traffic is still capped at `MAX_PENDING_COMMANDS`; recovery may queue even
/// when ordinary commands filled their budget, so stuck held input is not
/// refused with `busy`. Total memory remains bounded by the sum of both caps.
pub const MAX_PRIORITY_COMMANDS: usize = 8;

/// Stable relay failure categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayErrorCode {
    /// No authenticated session is registered for this machine/generation.
    NotConnected,
    /// The session exists, but the helper has not completed `welcome` and the
    /// permission report yet. Capabilities stay unavailable until both arrive.
    NotReady,
    /// A command or frame was addressed to an older engine generation.
    StaleGeneration,
    /// The bounded command queue is full; the guest is not draining polls.
    Busy,
    /// The operation did not complete within its bound.
    Timeout,
    /// The authenticated session closed. Pending work is failed, never replayed.
    Disconnected,
    /// The relay or helper sent a message that violates the contract.
    Protocol,
    /// The helper returned a stable error; `helper` carries the exact code.
    Rejected,
    /// The stream is no longer registered (closed, stopped or rebound).
    NotStreaming,
    /// A newer session for the same machine replaced this one.
    Superseded,
}

impl RelayErrorCode {
    /// Stable diagnostic code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotConnected => "not_connected",
            Self::NotReady => "not_ready",
            Self::StaleGeneration => "stale_generation",
            Self::Busy => "busy",
            Self::Timeout => "timeout",
            Self::Disconnected => "disconnected",
            Self::Protocol => "protocol",
            Self::Rejected => "rejected",
            Self::NotStreaming => "not_streaming",
            Self::Superseded => "superseded",
        }
    }
}

/// One relay failure with a bounded message and an optional helper code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayError {
    code: RelayErrorCode,
    helper: Option<HelperErrorCode>,
    message: String,
}

impl RelayError {
    /// Build a bounded error. Messages are fixed product text, never helper
    /// free-form output.
    pub fn new(code: RelayErrorCode, message: impl Into<String>) -> Self {
        let mut message = message.into();
        if message.chars().count() > 160 {
            message = message.chars().take(160).collect();
        }
        Self {
            code,
            helper: None,
            message,
        }
    }

    /// Attach the helper's stable error code so the caller can distinguish a
    /// permission refusal from a transport failure.
    pub fn with_helper(mut self, code: HelperErrorCode) -> Self {
        self.helper = Some(code);
        self
    }

    /// Failure category.
    pub const fn code(&self) -> RelayErrorCode {
        self.code
    }

    /// Helper code when the failure originated from an `error` response.
    pub const fn helper(&self) -> Option<HelperErrorCode> {
        self.helper
    }

    /// Bounded user-facing text.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Convert a helper error response into a relay error.
    fn from_helper(code: HelperErrorCode, stage: &'static str) -> Self {
        Self::new(
            RelayErrorCode::Rejected,
            format!("应用助手拒绝了请求（{stage}）"),
        )
        .with_helper(code)
    }
}

/// One status observation for a machine.
#[derive(Debug, Clone)]
pub struct RelayReport {
    pub report: CapabilityReport,
    pub connected: bool,
}

/// Registry of live relay sessions, one per machine.
///
/// It is shared by the guest-channel adapter (which feeds messages) and the app
/// adapter (which issues commands). A session is created only after a paired
/// Tools connection negotiated the `apps` capability; the registry itself never
/// opens a socket or a process.
#[derive(Clone, Default)]
pub struct AppsRelayHub {
    inner: Arc<Mutex<HubState>>,
}

#[derive(Default)]
struct HubState {
    sessions: BTreeMap<Uuid, Arc<AppsRelaySession>>,
    /// Last engine generation observed per machine. Used only to distinguish
    /// \"the helper never connected\" from \"it connected and then dropped\".
    seen: BTreeMap<Uuid, u64>,
}

impl AppsRelayHub {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register the authenticated session for one machine/generation.
    ///
    /// Replacing an older session fails its pending calls with `Superseded`:
    /// the old TLS connection can no longer deliver a response, and pretending
    /// otherwise would let a stale command complete against a new guest process.
    pub fn open(
        &self,
        machine: Uuid,
        host_generation: u64,
        session_id: Uuid,
    ) -> Arc<AppsRelaySession> {
        let session = Arc::new(AppsRelaySession::new(machine, host_generation, session_id));
        let replaced = {
            let mut hub = lock(&self.inner);
            hub.seen.insert(machine, host_generation);
            hub.sessions.insert(machine, Arc::clone(&session))
        };
        if let Some(previous) = replaced
            && !Arc::ptr_eq(&previous, &session)
        {
            previous.disconnect(
                RelayErrorCode::Superseded,
                "同一虚拟机建立了新的应用助手会话",
            );
        }
        session
    }

    /// Remove the session only if it is still the one registered by this
    /// connection; a late close from an old session must not remove a newer one.
    pub fn close(&self, machine: Uuid, session_id: Uuid) {
        let removed = {
            let mut hub = lock(&self.inner);
            if hub
                .sessions
                .get(&machine)
                .is_some_and(|session| session.session_id() == session_id)
            {
                hub.sessions.remove(&machine)
            } else {
                None
            }
        };
        if let Some(session) = removed {
            session.disconnect(RelayErrorCode::Disconnected, "已配对的工具连接已关闭");
        }
    }

    /// Look up the live session for exactly this engine generation.
    pub fn session(&self, machine: Uuid, host_generation: u64) -> Option<Arc<AppsRelaySession>> {
        lock(&self.inner)
            .sessions
            .get(&machine)
            .filter(|session| session.host_generation() == host_generation)
            .cloned()
    }

    /// Cached capability report. This never performs I/O and is called for every
    /// workbench snapshot, so it must stay cheap even when nothing is connected.
    pub fn report(&self, machine: Uuid, host_generation: u64) -> RelayReport {
        if let Some(session) = self.session(machine, host_generation) {
            return session.report();
        }
        let seen = lock(&self.inner).seen.get(&machine).copied();
        let mut status = HostStatus::new(HostPlatform::MacOs);
        if seen.is_some_and(|seen| seen == host_generation) {
            status.set_helper_disconnected();
        } else {
            status.set_helper_missing();
        }
        RelayReport {
            report: status.report(),
            connected: false,
        }
    }
}

/// One live relay session.
///
/// The session outlives individual calls: the manager adapter holds an `Arc`
/// while waiting, and the guest-channel bridge holds another while forwarding
/// messages. `disconnect` is idempotent and wakes every waiter exactly once.
pub struct AppsRelaySession {
    machine: Uuid,
    host_generation: u64,
    session_id: Uuid,
    state: Mutex<SessionState>,
    changed: Condvar,
}

struct SessionState {
    connected: bool,
    status: HostStatus,
    handshake: Handshake,
    /// A permission report was observed for this helper session. Kept separate
    /// from the handshake enum so an out-of-order report cannot leave the
    /// session stuck in `Welcomed` forever.
    permissions_seen: bool,
    commands: VecDeque<AppsRelayCommand>,
    /// Release/stop/restart commands kept ahead of ordinary FIFO work.
    priority_commands: VecDeque<AppsRelayCommand>,
    /// Reassembly buffer for a chunked helper control response.
    control_assembly: Option<ControlAssembly>,
    pending: BTreeMap<RequestId, PendingKind>,
    responses: BTreeMap<RequestId, HelperResponse>,
    abandoned: BTreeSet<RequestId>,
    streams: BTreeMap<StreamId, StreamExpectation>,
    assemblies: BTreeMap<StreamId, Assembly>,
    frames: BTreeMap<StreamId, Frame>,
    stream_errors: BTreeMap<StreamId, HelperErrorCode>,
    /// Per-stream lifecycle order for queued StartCapture/StopCapture commands.
    /// A priority StopCapture must not overtake an older queued StartCapture
    /// for the same StreamId, otherwise reopening a stream could start after
    /// its own stop was already consumed.
    stream_commands: BTreeMap<RequestId, (StreamId, u64)>,
    next_stream_seq: u64,
    next_request_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handshake {
    Starting,
    /// Helper is running and has answered `welcome`; permission report pending.
    Welcomed,
    /// Welcome plus permission report; commands are allowed.
    Ready,
    Failed(RelayErrorCode),
}

/// Distinguishes an input event from a recovery release sharing `InputResult`.
///
/// Only a real input event may promote the input capability to "verified"; a
/// successful `release_input` proves cleanup worked, not that injection did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Control,
    Input,
}

struct StreamExpectation {
    window: WindowRef,
    budget: FrameBudget,
    /// Set only after the helper confirmed `capture_started`. Used so a failed
    /// start does not decrement the active-stream evidence of another window.
    started: bool,
}

struct Assembly {
    sequence: u64,
    chunk_count: u32,
    expected_total: usize,
    header: FrameHeader,
    bytes: Vec<u8>,
}

struct ControlAssembly {
    chunk_count: u32,
    bytes: Vec<u8>,
}

/// Recovery helper requests that must not wait behind ordinary work.
fn is_priority_helper_request(request: &HelperRequest) -> bool {
    matches!(
        request,
        HelperRequest::ReleaseInput { .. }
            | HelperRequest::StopCapture { .. }
            | HelperRequest::Shutdown { .. }
    )
}

/// Recovery commands that must not wait behind ordinary catalog/window/focus
/// commands or a full normal queue. Release and stop-capture are cleanup paths;
/// restart clears held input and streams.
fn is_priority_command(command: &AppsRelayCommand) -> bool {
    match command {
        AppsRelayCommand::Helper { request } => is_priority_helper_request(request),
        AppsRelayCommand::RestartHelper => true,
    }
}

impl SessionState {
    /// Queue one command with priority classification. Normal commands obey
    /// `MAX_PENDING_COMMANDS`; priority commands have a small reserved budget
    /// so a full ordinary queue cannot block input release.
    fn push_command(&mut self, command: AppsRelayCommand) -> Result<(), RelayError> {
        if is_priority_command(&command) {
            if self.priority_commands.len() >= MAX_PRIORITY_COMMANDS {
                return Err(RelayError::new(
                    RelayErrorCode::Busy,
                    "应用助手优先恢复命令队列已满；来宾未取走命令",
                ));
            }
            self.priority_commands.push_back(command);
        } else {
            if self.commands.len() >= MAX_PENDING_COMMANDS {
                return Err(RelayError::new(
                    RelayErrorCode::Busy,
                    "应用助手命令队列已满；来宾未取走命令",
                ));
            }
            self.commands.push_back(command);
        }
        Ok(())
    }

    /// Pop the next eligible command, serving the priority queue first unless
    /// its stream lifecycle predecessor is still queued ahead of it.
    fn pop_command(&mut self) -> Option<AppsRelayCommand> {
        let priority_index = self
            .priority_commands
            .iter()
            .position(|command| self.command_eligible(command));
        let command = if let Some(index) = priority_index {
            self.priority_commands.remove(index)?
        } else {
            let normal_index = self
                .commands
                .iter()
                .position(|command| self.command_eligible(command))?;
            self.commands.remove(normal_index)?
        };
        if let AppsRelayCommand::Helper { request } = &command {
            self.stream_commands.remove(&request.request_id());
        }
        Some(command)
    }

    /// Number of queued commands across both priorities.
    fn command_len(&self) -> usize {
        self.priority_commands.len() + self.commands.len()
    }

    /// Remove a pending command by request id during timeout withdrawal.
    /// Returns whether the command was still queued.
    fn remove_queued_request(&mut self, request_id: RequestId) -> bool {
        fn remove_from(queue: &mut VecDeque<AppsRelayCommand>, request_id: RequestId) -> bool {
            // Remove matching helper request from one bounded queue.
            if let Some(index) = queue.iter().position(|command| {
                matches!(command, AppsRelayCommand::Helper { request } if request.request_id() == request_id)
            }) {
                queue.remove(index).is_some()
            } else {
                false
            }
        }
        let removed = remove_from(&mut self.priority_commands, request_id)
            || remove_from(&mut self.commands, request_id);
        if removed {
            self.stream_commands.remove(&request_id);
        }
        removed
    }

    /// Allocate the next per-stream command sequence; sequence numbers order
    /// StartCapture/StopCapture pairs for one stream across normal and priority
    /// queues without letting unrelated streams block each other.
    fn next_stream_seq(&mut self) -> Result<u64, RelayError> {
        let value = self.next_stream_seq;
        self.next_stream_seq = self.next_stream_seq.checked_add(1).ok_or_else(|| {
            RelayError::new(
                RelayErrorCode::Protocol,
                "应用助手流命令序号已耗尽，请重连助手",
            )
        })?;
        Ok(value)
    }

    /// Whether a queued command may be delivered now. Priority recovery still
    /// wins globally, but a command never overtakes an older queued command for
    /// the same StreamId: e.g. StopCapture issued for a reopened stream waits
    /// until its StartCapture has been delivered, while a retained old stop is
    /// delivered before the new start.
    fn command_eligible(&self, command: &AppsRelayCommand) -> bool {
        let AppsRelayCommand::Helper { request } = command else {
            return true;
        };
        let Some(&(stream, seq)) = self.stream_commands.get(&request.request_id()) else {
            return true;
        };
        !self
            .priority_commands
            .iter()
            .chain(self.commands.iter())
            .any(|queued| {
                let AppsRelayCommand::Helper { request: other } = queued else {
                    return false;
                };
                if other.request_id() == request.request_id() {
                    return false;
                }
                self.stream_commands.get(&other.request_id()).is_some_and(
                    |(other_stream, other_seq)| *other_stream == stream && *other_seq < seq,
                )
            })
    }
}

impl AppsRelaySession {
    /// Build a session in the \"starting\" state. Nothing is usable until a
    /// `welcome` and a permission report are observed.
    fn new(machine: Uuid, host_generation: u64, session_id: Uuid) -> Self {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status.set_helper_starting();
        Self {
            machine,
            host_generation,
            session_id,
            state: Mutex::new(SessionState {
                connected: true,
                status,
                handshake: Handshake::Starting,
                permissions_seen: false,
                commands: VecDeque::new(),
                priority_commands: VecDeque::new(),
                control_assembly: None,
                pending: BTreeMap::new(),
                responses: BTreeMap::new(),
                abandoned: BTreeSet::new(),
                streams: BTreeMap::new(),
                assemblies: BTreeMap::new(),
                frames: BTreeMap::new(),
                stream_errors: BTreeMap::new(),
                stream_commands: BTreeMap::new(),
                next_stream_seq: 1,
                next_request_id: 1,
            }),
            changed: Condvar::new(),
        }
    }

    /// Machine UUID this session is bound to.
    pub const fn machine(&self) -> Uuid {
        self.machine
    }

    /// Engine generation this session is bound to.
    pub const fn host_generation(&self) -> u64 {
        self.host_generation
    }

    /// Authenticated guest-channel session id.
    pub const fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// Allocate a non-zero request id. The helper echoes it, so a late response
    /// can never be attributed to another request.
    pub fn next_request_id(&self) -> Result<RequestId, RelayError> {
        let mut state = lock(&self.state);
        let value = state.next_request_id;
        state.next_request_id = state.next_request_id.checked_add(1).ok_or_else(|| {
            RelayError::new(
                RelayErrorCode::Protocol,
                "应用助手请求标识已耗尽，请重连助手",
            )
        })?;
        RequestId::new(value)
            .map_err(|_| RelayError::new(RelayErrorCode::Protocol, "无法分配应用助手请求标识"))
    }

    /// Issue one helper request and wait for its response.
    ///
    /// A timeout normally removes the command if it has not been picked up and
    /// marks the id abandoned if it has. Exception: an unpolled StopCapture is
    /// retained in the bounded priority queue for eventual ordered delivery so
    /// the old helper capture cannot become an orphan after a paused guest
    /// resumes; its late response is still dropped as abandoned.
    pub fn issue(
        &self,
        request: HelperRequest,
        timeout: Duration,
    ) -> Result<HelperResponse, RelayError> {
        request
            .validate()
            .map_err(|_| RelayError::new(RelayErrorCode::Protocol, "应用助手请求参数无效"))?;
        let request_id = request.request_id();
        let mut state = lock(&self.state);
        if !state.connected {
            return Err(RelayError::new(
                RelayErrorCode::Disconnected,
                "已配对的工具连接已关闭；应用助手命令未发送",
            ));
        }
        if !matches!(state.handshake, Handshake::Ready) {
            return Err(RelayError::new(
                RelayErrorCode::NotReady,
                "应用助手尚未完成握手；命令未发送",
            ));
        }
        if is_priority_helper_request(&request) {
            if state.priority_commands.len() >= MAX_PRIORITY_COMMANDS {
                return Err(RelayError::new(
                    RelayErrorCode::Busy,
                    "应用助手优先恢复命令队列已满；来宾未取走命令",
                ));
            }
        } else if state.commands.len() >= MAX_PENDING_COMMANDS {
            return Err(RelayError::new(
                RelayErrorCode::Busy,
                "应用助手命令队列已满；来宾未取走命令",
            ));
        }
        // Register or retire the stream before the command is visible. A frame
        // that arrives while `start_capture` is still in flight must already
        // have an expectation, and a stop must stop accepting frames at once.
        let touched_stream = match &request {
            HelperRequest::StartCapture {
                stream_id,
                window,
                budget,
                ..
            } => {
                if !state.streams.contains_key(stream_id)
                    && state.streams.len() >= MAX_RELAY_STREAMS
                {
                    return Err(RelayError::new(
                        RelayErrorCode::Busy,
                        "同时采集的窗口已达到上限；请先关闭其他代理窗口",
                    ));
                }
                state.streams.insert(
                    *stream_id,
                    StreamExpectation {
                        window: window.clone(),
                        budget: *budget,
                        started: false,
                    },
                );
                state.assemblies.remove(stream_id);
                state.frames.remove(stream_id);
                state.stream_errors.remove(stream_id);
                Some(*stream_id)
            }
            HelperRequest::StopCapture { stream_id, .. } => {
                // Keep the expectation until the helper acknowledges the stop;
                // its `started` flag decides whether capture evidence is cleared.
                state.assemblies.remove(stream_id);
                state.frames.remove(stream_id);
                state.stream_errors.remove(stream_id);
                Some(*stream_id)
            }
            _ => None,
        };
        let retain_stop_on_timeout = matches!(&request, HelperRequest::StopCapture { .. });
        let stream_order = match &request {
            HelperRequest::StartCapture { stream_id, .. }
            | HelperRequest::StopCapture { stream_id, .. } => {
                let seq = state.next_stream_seq()?;
                Some((*stream_id, seq))
            }
            _ => None,
        };
        state.pending.insert(
            request_id,
            if matches!(request, HelperRequest::Input { .. }) {
                PendingKind::Input
            } else {
                PendingKind::Control
            },
        );
        if let Err(error) = state.push_command(AppsRelayCommand::Helper { request }) {
            state.pending.remove(&request_id);
            return Err(error);
        }
        if let Some((stream_id, seq)) = stream_order {
            state.stream_commands.insert(request_id, (stream_id, seq));
        }
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(response) = state.responses.remove(&request_id) {
                return Ok(response);
            }
            if !state.connected {
                state.pending.remove(&request_id);
                return Err(RelayError::new(
                    RelayErrorCode::Disconnected,
                    "等待应用助手响应时连接已断开",
                ));
            }
            if let Handshake::Failed(code) = state.handshake {
                state.pending.remove(&request_id);
                return Err(RelayError::new(code, "应用助手不可用；命令未完成"));
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (next, wait) = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
            if wait.timed_out() && state.responses.is_empty() {
                // The wake may have been a disconnect or a helper failure that
                // is checked at the top of the loop; a real timeout breaks.
                if Instant::now() >= deadline {
                    break;
                }
            }
        }
        state.pending.remove(&request_id);
        if let Some(stream_id) = touched_stream {
            // A timed-out StopCapture (or a timeout that retires a stream
            // expectation) must release the capture evidence bookkeeping now:
            // the late CaptureStopped/Error response will be ignored because the
            // request id is no longer pending, and active_streams has no other
            // decrement path. Only a started expectation owns one active slot.
            let was_started = state
                .streams
                .remove(&stream_id)
                .is_some_and(|expectation| expectation.started);
            state.assemblies.remove(&stream_id);
            state.frames.remove(&stream_id);
            state.stream_errors.remove(&stream_id);
            if was_started {
                state.status.record_capture_closed();
            }
        }
        let removed_queued = if retain_stop_on_timeout {
            // A StopCapture that was still waiting in the priority queue is
            // intentionally kept: deleting it would leave ScreenCaptureKit on
            // the helper running with no owner after a paused/recovering guest
            // resumes. Its request id is already removed from `pending`, so any
            // late CaptureStopped response is ignored. Delivery stays bounded by
            // the existing priority queue cap and per-stream lifecycle ordering
            // ensures it runs before a later StartCapture for the same id.
            false
        } else {
            state.remove_queued_request(request_id)
        };
        if !removed_queued {
            // The guest already took the command, or it is the retained stop;
            // drop the eventual response either way.
            state.abandoned.insert(request_id);
        }
        Err(RelayError::new(
            RelayErrorCode::Timeout,
            "应用助手未在期限内响应；命令已撤回、保留待送达或标记为丢弃",
        ))
    }

    /// Restart the helper and wait for a fresh welcome plus permission report.
    ///
    /// This is the only reconnect path. The adapter returns success only after
    /// both messages arrive, which is what lets the UI show "已重连" truthfully.
    pub fn restart(&self, timeout: Duration) -> Result<(), RelayError> {
        let mut state = lock(&self.state);
        if !state.connected {
            return Err(RelayError::new(
                RelayErrorCode::Disconnected,
                "已配对的工具连接已关闭；无法重启应用助手",
            ));
        }
        if state
            .priority_commands
            .iter()
            .chain(state.commands.iter())
            .any(|command| matches!(command, AppsRelayCommand::RestartHelper))
        {
            return Err(RelayError::new(
                RelayErrorCode::Busy,
                "应用助手重启请求已在等待",
            ));
        }
        if state.priority_commands.len() >= MAX_PRIORITY_COMMANDS {
            return Err(RelayError::new(
                RelayErrorCode::Busy,
                "应用助手优先恢复命令队列已满；来宾未取走命令",
            ));
        }
        state.handshake = Handshake::Starting;
        state.permissions_seen = false;
        state.control_assembly = None;
        // A restarted helper must earn every piece of evidence again; retaining
        // the old catalog/frame flags would make a new helper look verified
        // before it answered anything.
        state.status = HostStatus::new(HostPlatform::MacOs);
        state.status.set_helper_starting();
        clear_streams(&mut state);
        state.push_command(AppsRelayCommand::RestartHelper)?;
        let deadline = Instant::now() + timeout;
        loop {
            match state.handshake {
                Handshake::Ready => return Ok(()),
                Handshake::Failed(code) => return Err(RelayError::new(code, "应用助手重启未完成")),
                Handshake::Starting | Handshake::Welcomed => {}
            }
            if !state.connected {
                return Err(RelayError::new(
                    RelayErrorCode::Disconnected,
                    "重启应用助手时连接已断开",
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (next, _) = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
        // Withdraw the restart if it was never polled; if it was already taken,
        // keep the session unusable until a real handshake arrives.
        state
            .priority_commands
            .retain(|command| !matches!(command, AppsRelayCommand::RestartHelper));
        state
            .commands
            .retain(|command| !matches!(command, AppsRelayCommand::RestartHelper));
        Err(RelayError::new(
            RelayErrorCode::Timeout,
            "应用助手重启未在期限内完成握手",
        ))
    }

    /// Feed one guest relay message and return the poll reply when this was a
    /// poll. Non-poll messages never produce an immediate response, which keeps
    /// the authenticated data channel request/response model unchanged.
    pub fn observe(&self, message: AppsRelayGuest) -> Result<Option<AppsRelayHost>, RelayError> {
        message
            .validate()
            .map_err(|_| RelayError::new(RelayErrorCode::Protocol, "中继消息无效"))?;
        match message {
            AppsRelayGuest::AppsState {
                state: helper_state,
                ..
            } => {
                self.apply_state(helper_state);
                Ok(None)
            }
            AppsRelayGuest::AppsControl { response, .. } => {
                self.apply_control(response);
                Ok(None)
            }
            AppsRelayGuest::AppsControlChunk {
                chunk_index,
                chunk_count,
                data,
                ..
            } => {
                self.apply_control_chunk(chunk_index, chunk_count, data.as_slice())?;
                Ok(None)
            }
            AppsRelayGuest::AppsFrame {
                stream_id,
                frame_sequence,
                chunk_index,
                chunk_count,
                data,
                ..
            } => {
                self.apply_frame(
                    stream_id,
                    frame_sequence,
                    chunk_index,
                    chunk_count,
                    data.as_slice(),
                );
                Ok(None)
            }
            AppsRelayGuest::AppsPoll { .. } => Ok(Some(self.poll())),
        }
    }

    /// Wait for one complete frame newer than `after_sequence`.
    ///
    /// A timeout returns `Ok(None)` (no new frame, keep polling). A closed
    /// session returns an error so the caller marks the capture transport lost
    /// instead of leaving a window stuck on its last picture.
    pub fn next_frame(
        &self,
        stream: StreamId,
        after_sequence: u64,
        timeout: Duration,
    ) -> Result<Option<Frame>, RelayError> {
        let mut state = lock(&self.state);
        if !state.connected {
            return Err(RelayError::new(
                RelayErrorCode::Disconnected,
                "应用助手连接已断开；不再返回画面",
            ));
        }
        if !state.streams.contains_key(&stream) {
            return Err(RelayError::new(
                RelayErrorCode::NotStreaming,
                "该窗口没有活动的采集流",
            ));
        }
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(code) = state.stream_errors.get(&stream).copied() {
                return Err(RelayError::from_helper(code, "capture"));
            }
            if let Some(frame) = state.frames.remove(&stream) {
                if frame.header.sequence > after_sequence {
                    return Ok(Some(frame));
                }
                // A frame already consumed by an earlier poll is stale; keep
                // waiting instead of returning the same picture twice.
                continue;
            }
            if !state.streams.contains_key(&stream) {
                // The proxy was closed or rebound while this poll waited.
                return Ok(None);
            }
            if !state.connected {
                return Err(RelayError::new(
                    RelayErrorCode::Disconnected,
                    "等待画面时应用助手连接已断开",
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let (next, _) = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
    }

    /// Current capability report plus connection state.
    pub fn report(&self) -> RelayReport {
        let state = lock(&self.state);
        RelayReport {
            report: state.status.report(),
            connected: state.connected,
        }
    }

    /// Mark the session closed and wake every waiter. Idempotent.
    pub fn disconnect(&self, code: RelayErrorCode, _message: &'static str) {
        let mut state = lock(&self.state);
        if !state.connected {
            return;
        }
        state.connected = false;
        state.status.set_helper_disconnected();
        state.handshake = Handshake::Failed(code);
        clear_streams(&mut state);
        state.commands.clear();
        state.priority_commands.clear();
        state.stream_commands.clear();
        state.pending.clear();
        state.responses.clear();
        state.abandoned.clear();
        state.control_assembly = None;
        drop(state);
        self.changed.notify_all();
    }

    /// Record a relay-level helper state change.
    fn apply_state(&self, helper: taovm_apps_protocol::RelayHelperState) {
        let mut state = lock(&self.state);
        if !state.connected {
            return;
        }
        match helper {
            taovm_apps_protocol::RelayHelperState::Starting => {
                state.status = HostStatus::new(HostPlatform::MacOs);
                state.status.set_helper_starting();
                state.handshake = Handshake::Starting;
                state.permissions_seen = false;
                state.control_assembly = None;
                clear_streams(&mut state);
            }
            taovm_apps_protocol::RelayHelperState::Missing => {
                state.status.set_helper_missing();
                state.handshake = Handshake::Failed(RelayErrorCode::NotReady);
                state.control_assembly = None;
                clear_streams(&mut state);
            }
            taovm_apps_protocol::RelayHelperState::Exited => {
                state.status.set_helper_disconnected();
                state.handshake = Handshake::Failed(RelayErrorCode::NotReady);
                state.control_assembly = None;
                clear_streams(&mut state);
            }
        }
        drop(state);
        self.changed.notify_all();
    }

    /// Update evidence and complete the waiter matching the response id.
    fn apply_control(&self, response: HelperResponse) {
        let mut state = lock(&self.state);
        if !state.connected {
            return;
        }
        let request_id = response.request_id();
        // A response whose request already timed out or was withdrawn must not
        // update capability evidence or stream expectations. Welcome and
        // permission reports are internal handshake traffic without host-issued
        // pending ids, so only request/response evidence uses this guard.
        let live_request = request_id.is_some_and(|id| state.pending.contains_key(&id));
        let input_success = matches!(
            &response,
            HelperResponse::InputResult { accepted: true, .. }
        ) && request_id
            .and_then(|id| state.pending.get(&id))
            .is_some_and(|kind| *kind == PendingKind::Input);
        let stream_id = match &response {
            HelperResponse::CaptureStarted { stream_id, .. } => Some(*stream_id),
            HelperResponse::CaptureStopped { stream_id, .. } => Some(*stream_id),
            HelperResponse::Error {
                stream_id: Some(stream_id),
                ..
            } => Some(*stream_id),
            _ => None,
        };
        match &response {
            HelperResponse::Welcome { .. } => {
                let _ = state.status.apply_welcome(&response);
                state.handshake = if state.status.helper().is_ready() {
                    if state.permissions_seen {
                        Handshake::Ready
                    } else {
                        Handshake::Welcomed
                    }
                } else {
                    Handshake::Failed(RelayErrorCode::NotReady)
                };
            }
            HelperResponse::PermissionReport { .. } => {
                if state.status.apply_permissions(&response).is_ok() {
                    state.permissions_seen = true;
                    if matches!(state.handshake, Handshake::Welcomed | Handshake::Ready) {
                        state.handshake = Handshake::Ready;
                    }
                }
            }
            HelperResponse::Apps { .. } => {
                // Late catalog/icon/open replies after a timeout must not turn
                // an abandoned request into verified capability evidence.
                if live_request {
                    let _ = state.status.record_catalog_loaded(&response);
                }
            }
            HelperResponse::Icon { .. } => {
                if live_request {
                    let _ = state.status.record_icon_loaded(&response);
                }
            }
            HelperResponse::OpenResult { .. } => {
                if live_request {
                    let _ = state.status.record_open_result(&response);
                }
            }
            HelperResponse::FocusResult { .. } => {
                // A stale/timed-out focus callback must not resurrect focus
                // evidence after the caller already received a timeout/error.
                if live_request {
                    let _ = state.status.record_focus_result(&response);
                }
            }
            HelperResponse::CaptureStarted { .. } => {
                // Even if the same stream id was re-registered by a newer start,
                // a late CaptureStarted for an abandoned request id must not
                // mark that new expectation started or write capture evidence.
                let should_record = live_request
                    && stream_id
                        .and_then(|stream_id| state.streams.get(&stream_id))
                        .is_some_and(|expectation| !expectation.started);
                let window = stream_id
                    .and_then(|stream_id| state.streams.get(&stream_id))
                    .map(|expectation| expectation.window.clone());
                if should_record && let Some(window) = window {
                    let recorded = state.status.record_capture_started(window, &response);
                    if recorded.is_ok()
                        && let Some(stream_id) = stream_id
                        && let Some(expectation) = state.streams.get_mut(&stream_id)
                    {
                        expectation.started = true;
                    }
                }
            }
            HelperResponse::CaptureStopped { .. } => {
                if live_request && let Some(stream_id) = stream_id {
                    let started = state
                        .streams
                        .get(&stream_id)
                        .is_some_and(|expectation| expectation.started);
                    state.streams.remove(&stream_id);
                    state.assemblies.remove(&stream_id);
                    state.stream_errors.remove(&stream_id);
                    if started {
                        state.status.record_capture_closed();
                    }
                }
            }
            HelperResponse::InputResult { accepted: true, .. } => {
                if input_success {
                    state.status.record_input_accepted();
                }
            }
            HelperResponse::Error {
                code, stream_id, ..
            } => {
                // Errors tied to an abandoned request id are stale callbacks:
                // recording them could degrade permissions/evidence or close a
                // stream after the caller already timed out. Unsolicited async
                // errors without a request id still update state. A stream_id
                // scopes the close to exactly that stream and decrements its
                // active-stream accounting once; a request-scoped error without
                // stream_id never closes other active streams.
                let live_or_async = live_request
                    || (request_id.is_none()
                        && match stream_id {
                            Some(stream_id) => state.streams.contains_key(stream_id),
                            None => true,
                        });
                if live_or_async {
                    state.status.record_helper_error(*code);
                    if let Some(stream_id) = stream_id {
                        let started = state
                            .streams
                            .get(stream_id)
                            .is_some_and(|expectation| expectation.started);
                        state.streams.remove(stream_id);
                        state.assemblies.remove(stream_id);
                        state.frames.remove(stream_id);
                        state.stream_errors.insert(*stream_id, *code);
                        if started {
                            state.status.record_capture_closed();
                        }
                    }
                }
            }
            HelperResponse::Windows { .. }
            | HelperResponse::Pong { .. }
            | HelperResponse::Bye { .. }
            | HelperResponse::InputResult {
                accepted: false, ..
            } => {}
        }
        if let Some(request_id) = request_id
            && state.pending.remove(&request_id).is_some()
        {
            state.responses.insert(request_id, response);
        } else if let Some(request_id) = request_id {
            state.abandoned.remove(&request_id);
        }
        drop(state);
        self.changed.notify_all();
    }

    /// Assemble one frame chunk. Invalid framing drops the chunk (or the whole
    /// assembly) rather than returning pixels from a partial buffer.
    fn apply_frame(
        &self,
        stream_id: StreamId,
        frame_sequence: u64,
        chunk_index: u32,
        chunk_count: u32,
        data: &[u8],
    ) {
        let mut state = lock(&self.state);
        if !state.connected {
            return;
        }
        let Some(budget) = state
            .streams
            .get(&stream_id)
            .map(|expectation| expectation.budget)
        else {
            // Unknown stream: a frame from a closed/rebound proxy must not be
            // rendered or counted as evidence.
            return;
        };
        let expected_chunks =
            AppsRelayGuest::expected_chunks(budget.max_bytes_per_frame as usize + FRAME_HEADER_LEN);
        // The exact total depends on the frame header; the chunk count must at
        // least be representable by the negotiated budget and the relay limit.
        if expected_chunks.is_some_and(|max| chunk_count > max) {
            return;
        }
        if chunk_index == 0 {
            if data.len() < FRAME_HEADER_LEN {
                return;
            }
            let Ok(header) = FrameHeader::decode(&data[..FRAME_HEADER_LEN]) else {
                return;
            };
            if header.stream_id != stream_id || header.validate_within(&budget).is_err() {
                return;
            }
            let total = FRAME_HEADER_LEN.saturating_add(header.pixel_bytes());
            if data.len() > total {
                return;
            }
            if AppsRelayGuest::expected_chunks(total) != Some(chunk_count) {
                return;
            }
            let mut bytes = Vec::with_capacity(total);
            bytes.extend_from_slice(data);
            let assembly = Assembly {
                sequence: frame_sequence,
                chunk_count,
                expected_total: total,
                header,
                bytes,
            };
            if chunk_count == 1 {
                finish_assembly(&mut state, stream_id, assembly);
            } else {
                state.assemblies.insert(stream_id, assembly);
            }
        } else {
            let Some(assembly) = state.assemblies.get_mut(&stream_id) else {
                return;
            };
            if assembly.sequence != frame_sequence || assembly.chunk_count != chunk_count {
                return;
            }
            let expected_offset = chunk_index as usize * taovm_apps_protocol::MAX_CHUNK_BYTES;
            if assembly.bytes.len() != expected_offset
                || assembly.bytes.len().saturating_add(data.len()) > assembly.expected_total
            {
                state.assemblies.remove(&stream_id);
                return;
            }
            assembly.bytes.extend_from_slice(data);
            if assembly.bytes.len() == assembly.expected_total {
                let assembly = state
                    .assemblies
                    .remove(&stream_id)
                    .unwrap_or_else(|| unreachable!("assembly was just observed"));
                finish_assembly(&mut state, stream_id, assembly);
            }
        }
        drop(state);
        self.changed.notify_all();
    }

    /// Reassemble a chunked control response. Invalid framing fails the observe
    /// call instead of producing a partially parsed helper message.
    fn apply_control_chunk(
        &self,
        chunk_index: u32,
        chunk_count: u32,
        data: &[u8],
    ) -> Result<(), RelayError> {
        let completed = {
            let mut state = lock(&self.state);
            if !state.connected {
                return Ok(());
            }
            if chunk_index == 0 {
                if chunk_count == 1 {
                    state.control_assembly = None;
                    Some(data.to_vec())
                } else {
                    let mut bytes = Vec::new();
                    bytes.extend_from_slice(data);
                    if bytes.len() > taovm_apps_protocol::MAX_CONTROL_RELAY_BYTES {
                        return Err(RelayError::new(
                            RelayErrorCode::Protocol,
                            "控制响应超过中继上限",
                        ));
                    }
                    state.control_assembly = Some(ControlAssembly { chunk_count, bytes });
                    None
                }
            } else {
                let Some(assembly) = state.control_assembly.as_mut() else {
                    return Err(RelayError::new(
                        RelayErrorCode::Protocol,
                        "控制分块缺少起始块",
                    ));
                };
                if assembly.chunk_count != chunk_count {
                    return Err(RelayError::new(
                        RelayErrorCode::Protocol,
                        "控制分块计数不一致",
                    ));
                }
                let expected_offset = chunk_index as usize * taovm_apps_protocol::MAX_CHUNK_BYTES;
                if assembly.bytes.len() != expected_offset {
                    state.control_assembly = None;
                    return Err(RelayError::new(
                        RelayErrorCode::Protocol,
                        "控制分块顺序无效",
                    ));
                }
                if assembly.bytes.len().saturating_add(data.len())
                    > taovm_apps_protocol::MAX_CONTROL_RELAY_BYTES
                {
                    state.control_assembly = None;
                    return Err(RelayError::new(
                        RelayErrorCode::Protocol,
                        "控制响应超过中继上限",
                    ));
                }
                assembly.bytes.extend_from_slice(data);
                if chunk_index + 1 == chunk_count {
                    state.control_assembly.take().map(|assembly| assembly.bytes)
                } else {
                    None
                }
            }
        };
        let Some(bytes) = completed else {
            return Ok(());
        };
        let response: HelperResponse = serde_json::from_slice(&bytes)
            .map_err(|_| RelayError::new(RelayErrorCode::Protocol, "控制响应不是合法 JSON"))?;
        response
            .validate()
            .map_err(|_| RelayError::new(RelayErrorCode::Protocol, "控制响应校验失败"))?;
        self.apply_control(response);
        Ok(())
    }

    /// Pop at most one command and tell the guest how soon to poll again.
    fn poll(&self) -> AppsRelayHost {
        let mut state = lock(&self.state);
        let command = state.pop_command();
        let next_poll_ms = if state.command_len() > 0 {
            POLL_INTERVAL_BUSY_MS
        } else if !state.streams.is_empty() {
            POLL_INTERVAL_ACTIVE_MS
        } else {
            POLL_INTERVAL_IDLE_MS
        };
        AppsRelayHost::command(command, next_poll_ms)
    }
}

/// Validate and store a completed assembly.
fn finish_assembly(state: &mut SessionState, stream_id: StreamId, assembly: Assembly) {
    let Some(budget) = state
        .streams
        .get(&stream_id)
        .map(|expectation| expectation.budget)
    else {
        return;
    };
    let Ok(frame) = taovm_apps_protocol::parse_frame(&assembly.bytes, &budget) else {
        state.assemblies.remove(&stream_id);
        return;
    };
    if frame.header.stream_id != stream_id || frame.header.generation != assembly.header.generation
    {
        state.assemblies.remove(&stream_id);
        return;
    }
    if !state.status.record_frame_accepted() {
        // A helper that sends frames before `capture_started` must not create
        // evidence or a picture; the start gate is still the only way in.
        state.assemblies.remove(&stream_id);
        return;
    }
    state.stream_errors.remove(&stream_id);
    let frame = frame.to_owned();
    match state.frames.get(&stream_id) {
        Some(existing) if existing.header.sequence >= frame.header.sequence => {}
        _ => {
            state.frames.insert(stream_id, frame);
        }
    }
}

/// Drop every stream-scoped state after a disconnect or helper restart.
fn clear_streams(state: &mut SessionState) {
    state.streams.clear();
    state.assemblies.clear();
    state.frames.clear();
    state.stream_errors.clear();
}

/// Lock helper that recovers from a poisoned mutex. Poisoning can only come
/// from a test panic or a bug in a caller; treating it as fatal would turn one
/// panic into a permanently unusable app feature.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::status::HelperState;
    use taovm_apps_protocol::{
        AppDisplayName, AppListEntry, BundleId, FrameHeader, Generation, HelperCapabilities,
        HelperErrorCode, HelperStage, HelperVersion, IconBytes, OpenMode, OpenOutcome,
        PermissionStatus, RequestId, WindowRef,
    };

    /// Poll until one command is available. The caller may enqueue just after
    /// this thread starts, so an empty first poll is normal.
    fn poll_command(session: &AppsRelaySession) -> AppsRelayCommand {
        for _ in 0..200 {
            let reply = session
                .observe(AppsRelayGuest::AppsPoll {
                    relay_version: taovm_apps_protocol::RELAY_VERSION,
                })
                .unwrap()
                .unwrap();
            if let AppsRelayHost::AppsCommand {
                command: Some(command),
                ..
            } = reply
            {
                return command;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("relay command did not arrive");
    }

    /// Start one stream through the live issue/poll/response path so tests can
    /// exercise timeout and late-callback behavior against real stream state.
    fn start_stream_live(session: &Arc<AppsRelaySession>, window: &WindowRef, stream: StreamId) {
        let start = HelperRequest::StartCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            generation: Generation::new(1).unwrap(),
            window: window.clone(),
            budget: FrameBudget::single_app(),
        };
        let request_id = start.request_id();
        let waiter = {
            let session = Arc::clone(session);
            std::thread::spawn(move || session.issue(start, Duration::from_secs(1)))
        };
        assert!(matches!(
            poll_command(session),
            AppsRelayCommand::Helper {
                request: HelperRequest::StartCapture { .. }
            }
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStarted {
                    request_id,
                    stream_id: stream,
                    generation: Generation::new(1).unwrap(),
                    window: window.clone(),
                    width: 320,
                    height: 200,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
    }

    /// Feed one complete synthetic BGRA frame into the relay for a started
    /// stream; used to prove another stream's frames still pass after errors.
    fn observe_frame(
        session: &AppsRelaySession,
        window: &WindowRef,
        stream: StreamId,
        sequence: u64,
    ) {
        let header = FrameHeader {
            generation: Generation::new(1).unwrap(),
            stream_id: stream,
            sequence,
            window_id: window.window_id,
            owner_pid: window.owner_pid,
            width: 16,
            height: 16,
            stride: 16 * 4,
            timestamp_micros: sequence,
        };
        let mut payload = header.encode().to_vec();
        payload.resize(FRAME_HEADER_LEN + header.pixel_bytes(), sequence as u8);
        session
            .observe(AppsRelayGuest::AppsFrame {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                stream_id: stream,
                frame_sequence: sequence,
                chunk_index: 0,
                chunk_count: 1,
                data: taovm_apps_protocol::ChunkBytes::new(payload).unwrap(),
            })
            .unwrap();
    }

    /// Build a helper ready for commands without touching a real process.
    fn ready_session() -> (AppsRelayHub, Arc<AppsRelaySession>, Uuid, Uuid, u64) {
        let hub = AppsRelayHub::new();
        let machine = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let generation = 7;
        let session = hub.open(machine, generation, session_id);
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::Welcome {
                    request_id: RequestId::new(1).unwrap(),
                    protocol_version: taovm_apps_protocol::PROTOCOL_VERSION,
                    helper_version: HelperVersion::parse("0.2.0-p18").unwrap(),
                    capabilities: HelperCapabilities::p18(),
                },
            })
            .unwrap();
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::PermissionReport {
                    request_id: RequestId::new(2).unwrap(),
                    screen_recording: PermissionStatus::Granted,
                    accessibility: PermissionStatus::Granted,
                },
            })
            .unwrap();
        (hub, session, machine, session_id, generation)
    }

    /// A command is delivered exactly once, as the reply to one poll.
    #[test]
    fn command_is_delivered_on_the_next_poll() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let request = HelperRequest::ListApps {
            request_id: session.next_request_id().unwrap(),
            limit: 32,
        };
        let id = request.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(request, Duration::from_secs(1)))
        };
        // The guest polls after the command is queued; the host answers exactly
        // one command and no duplicate.
        std::thread::sleep(Duration::from_millis(20));
        let reply = session
            .observe(AppsRelayGuest::AppsPoll {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
            })
            .unwrap()
            .unwrap();
        let AppsRelayHost::AppsCommand { command, .. } = reply;
        assert!(matches!(
            command,
            Some(AppsRelayCommand::Helper {
                request: HelperRequest::ListApps { .. }
            })
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::Apps {
                    request_id: id,
                    apps: Vec::new(),
                    truncated: false,
                },
            })
            .unwrap();
        let response = waiter.join().unwrap().unwrap();
        assert!(matches!(response, HelperResponse::Apps { .. }));
        let reply = session
            .observe(AppsRelayGuest::AppsPoll {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
            })
            .unwrap()
            .unwrap();
        let AppsRelayHost::AppsCommand { command, .. } = reply;
        assert!(command.is_none());
    }

    /// A timeout must not leave a queued command that would later launch an app.
    #[test]
    fn timed_out_command_is_withdrawn() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let request = HelperRequest::ListApps {
            request_id: session.next_request_id().unwrap(),
            limit: 32,
        };
        let error = session
            .issue(request, Duration::from_millis(10))
            .unwrap_err();
        assert_eq!(error.code(), RelayErrorCode::Timeout);
        let reply = session
            .observe(AppsRelayGuest::AppsPoll {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
            })
            .unwrap()
            .unwrap();
        let AppsRelayHost::AppsCommand { command, .. } = reply;
        assert!(command.is_none(), "timed-out command must be withdrawn");
    }

    /// Disconnecting fails waiters and every later command immediately.
    #[test]
    fn disconnect_wakes_waiters_and_refuses_commands() {
        let (_hub, session, machine, session_id, _generation) = ready_session();
        let request = HelperRequest::ListApps {
            request_id: session.next_request_id().unwrap(),
            limit: 32,
        };
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(request, Duration::from_secs(2)))
        };
        std::thread::sleep(Duration::from_millis(20));
        session.disconnect(RelayErrorCode::Disconnected, "test");
        let error = waiter.join().unwrap().unwrap_err();
        assert_eq!(error.code(), RelayErrorCode::Disconnected);
        let request = HelperRequest::ListApps {
            request_id: session.next_request_id().unwrap(),
            limit: 32,
        };
        let error = session
            .issue(request, Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(error.code(), RelayErrorCode::Disconnected);
        assert!(!session.report().connected);
        assert_eq!(machine, session.machine());
        assert_eq!(session_id, session.session_id());
    }

    /// A new generation never reuses the previous session, and the cached report
    /// explains the difference between \"missing\" and \"disconnected\".
    #[test]
    fn generation_routing_and_reports_are_explicit() {
        let hub = AppsRelayHub::new();
        let machine = Uuid::new_v4();
        let first = hub.open(machine, 1, Uuid::new_v4());
        assert!(hub.session(machine, 2).is_none());
        assert!(hub.report(machine, 1).connected);
        assert_eq!(
            hub.report(machine, 1).report.helper.label(),
            HelperState::Starting.label()
        );
        first.disconnect(RelayErrorCode::Disconnected, "test");
        assert!(!hub.report(machine, 1).connected);
        assert_eq!(
            hub.report(machine, 1).report.helper.label(),
            HelperState::Disconnected.label()
        );
        assert_eq!(
            hub.report(machine, 2).report.helper.label(),
            HelperState::Missing.label()
        );
    }

    /// Restarting requires a fresh welcome and permission report. Until both
    /// arrive, `restart` must not report success.
    #[test]
    fn restart_waits_for_a_fresh_handshake() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.restart(Duration::from_secs(1)))
        };
        std::thread::sleep(Duration::from_millis(20));
        let reply = session
            .observe(AppsRelayGuest::AppsPoll {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
            })
            .unwrap()
            .unwrap();
        let AppsRelayHost::AppsCommand { command, .. } = reply;
        assert!(matches!(command, Some(AppsRelayCommand::RestartHelper)));
        // Still waiting: a welcome alone is not enough.
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::Welcome {
                    request_id: RequestId::new(10).unwrap(),
                    protocol_version: taovm_apps_protocol::PROTOCOL_VERSION,
                    helper_version: HelperVersion::parse("0.2.0-p18").unwrap(),
                    capabilities: HelperCapabilities::p18(),
                },
            })
            .unwrap();
        assert!(session.report().connected);
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::PermissionReport {
                    request_id: RequestId::new(11).unwrap(),
                    screen_recording: PermissionStatus::Granted,
                    accessibility: PermissionStatus::Granted,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
    }

    /// A large catalog response is chunked and reassembled before validation;
    /// one data payload must not kill the session just because the helper allows
    /// more entries than fit in 32 KiB of JSON.
    #[test]
    fn chunked_control_response_is_reassembled() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let request = HelperRequest::ListApps {
            request_id: session.next_request_id().unwrap(),
            limit: 512,
        };
        let request_id = request.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(request, Duration::from_secs(1)))
        };
        assert!(matches!(
            poll_command(&session),
            AppsRelayCommand::Helper {
                request: HelperRequest::ListApps { .. }
            }
        ));
        let apps = (0..512)
            .map(|index| {
                AppListEntry::new(
                    BundleId::parse(&format!("com.example.longapp{index}")).unwrap(),
                    AppDisplayName::parse(&"A".repeat(48)).unwrap(),
                    false,
                    0,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let response = HelperResponse::Apps {
            request_id,
            apps,
            truncated: false,
        };
        let bytes = serde_json::to_vec(&response).unwrap();
        assert!(bytes.len() > taovm_apps_protocol::MAX_CHUNK_BYTES);
        let chunk_count = AppsRelayGuest::expected_control_chunks(bytes.len()).unwrap();
        for index in 0..chunk_count {
            let start = index as usize * taovm_apps_protocol::MAX_CHUNK_BYTES;
            let end = (start + taovm_apps_protocol::MAX_CHUNK_BYTES).min(bytes.len());
            session
                .observe(AppsRelayGuest::AppsControlChunk {
                    relay_version: taovm_apps_protocol::RELAY_VERSION,
                    chunk_index: index,
                    chunk_count,
                    data: taovm_apps_protocol::ChunkBytes::new(bytes[start..end].to_vec()).unwrap(),
                })
                .unwrap();
        }
        waiter.join().unwrap().unwrap();
        assert!(session.report().report.evidence.catalog_loaded);
    }

    /// The relay retains at most `MAX_RELAY_STREAMS` capture expectations.
    #[test]
    fn relay_bounds_registered_capture_streams() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        for index in 1..=MAX_RELAY_STREAMS as u64 {
            let stream = StreamId::new(index).unwrap();
            let start = HelperRequest::StartCapture {
                request_id: session.next_request_id().unwrap(),
                stream_id: stream,
                generation: Generation::new(1).unwrap(),
                window: window.clone(),
                budget: FrameBudget::single_app(),
            };
            let start_id = start.request_id();
            let waiter = {
                let session = Arc::clone(&session);
                std::thread::spawn(move || session.issue(start, Duration::from_secs(1)))
            };
            let command = poll_command(&session);
            assert!(matches!(
                command,
                AppsRelayCommand::Helper {
                    request: HelperRequest::StartCapture { .. }
                }
            ));
            session
                .observe(AppsRelayGuest::AppsControl {
                    relay_version: taovm_apps_protocol::RELAY_VERSION,
                    response: HelperResponse::CaptureStarted {
                        request_id: start_id,
                        stream_id: stream,
                        generation: Generation::new(1).unwrap(),
                        window: window.clone(),
                        width: 320,
                        height: 200,
                    },
                })
                .unwrap();
            waiter.join().unwrap().unwrap();
        }
        let overflow = HelperRequest::StartCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: StreamId::new((MAX_RELAY_STREAMS + 1) as u64).unwrap(),
            generation: Generation::new(1).unwrap(),
            window,
            budget: FrameBudget::single_app(),
        };
        let error = session
            .issue(overflow, Duration::from_millis(50))
            .expect_err("fifth stream must be rejected");
        assert_eq!(error.code(), RelayErrorCode::Busy);
    }

    /// A successful release shares `InputResult` with real input but must never
    /// promote the input capability to verified.
    #[test]
    fn release_success_is_not_input_evidence() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();

        let release = HelperRequest::ReleaseInput {
            request_id: session.next_request_id().unwrap(),
            session_generation: Generation::new(1).unwrap(),
            stream_id: stream,
            window: window.clone(),
        };
        let release_id = release.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(release, Duration::from_secs(1)))
        };
        let command = poll_command(&session);
        assert!(matches!(
            command,
            AppsRelayCommand::Helper {
                request: HelperRequest::ReleaseInput { .. }
            }
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::InputResult {
                    request_id: release_id,
                    accepted: true,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
        assert!(
            !session.report().report.evidence.input_accepted,
            "release is cleanup, not injection evidence"
        );

        let input = HelperRequest::Input {
            request_id: session.next_request_id().unwrap(),
            session_generation: Generation::new(1).unwrap(),
            stream_id: stream,
            window,
            event: taovm_apps_protocol::InputEvent::PointerMove { x: 0.5, y: 0.5 },
        };
        let input_id = input.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(input, Duration::from_secs(1)))
        };
        let command = poll_command(&session);
        assert!(matches!(
            command,
            AppsRelayCommand::Helper {
                request: HelperRequest::Input { .. }
            }
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::InputResult {
                    request_id: input_id,
                    accepted: true,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
        assert!(session.report().report.evidence.input_accepted);
    }

    /// A late InputResult after timeout must not become input evidence; a live
    /// accepted InputResult still records it. This mirrors the helper dropping
    /// expired inputs after release/focus invalidation.
    #[test]
    fn late_input_result_after_timeout_is_ignored() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let input = HelperRequest::Input {
            request_id: session.next_request_id().unwrap(),
            session_generation: Generation::new(1).unwrap(),
            stream_id: stream,
            window: window.clone(),
            event: taovm_apps_protocol::InputEvent::PointerMove { x: 0.5, y: 0.5 },
        };
        let input_id = input.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(input, Duration::from_millis(30)))
        };
        let command = poll_command(&session);
        assert!(matches!(
            command,
            AppsRelayCommand::Helper {
                request: HelperRequest::Input { request_id, .. }
            } if request_id == input_id
        ));
        assert_eq!(
            waiter.join().unwrap().unwrap_err().code(),
            RelayErrorCode::Timeout
        );
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::InputResult {
                    request_id: input_id,
                    accepted: true,
                },
            })
            .unwrap();
        assert!(!session.report().report.evidence.input_accepted);

        let live = HelperRequest::Input {
            request_id: session.next_request_id().unwrap(),
            session_generation: Generation::new(1).unwrap(),
            stream_id: stream,
            window,
            event: taovm_apps_protocol::InputEvent::PointerMove { x: 0.5, y: 0.5 },
        };
        let live_id = live.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(live, Duration::from_secs(1)))
        };
        let command = poll_command(&session);
        assert!(matches!(
            command,
            AppsRelayCommand::Helper {
                request: HelperRequest::Input { request_id, .. }
            } if request_id == live_id
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::InputResult {
                    request_id: live_id,
                    accepted: true,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
        assert!(session.report().report.evidence.input_accepted);
    }

    /// Swift cannot be compiled on Windows; this source-structure regression
    /// guards the per-window bounded/cancellable input pipeline invariants that
    /// replaced the global serial queue. Runtime AX scheduling still requires
    /// macOS verification.
    #[test]
    fn swift_input_scheduler_is_per_window_bounded_and_cancellable() {
        let helper = include_str!("../../../swift/Sources/TaoVMAppsHelper/HelperRunner.swift");
        let controller =
            include_str!("../../../swift/Sources/TaoVMAppsHelper/InputController.swift");
        assert!(helper.contains("attributes: .concurrent"));
        assert!(helper.contains("maxPendingInputsPerWindow"));
        assert!(helper.contains("maxInFlightInputsPerWindow"));
        assert!(helper.contains("maxInputPipelines"));
        assert!(helper.contains("private var inputPipelines: [UInt64: InputPipeline]"));
        assert!(helper.contains("func dispatchNextInputJob"));
        assert!(helper.contains("func cancelQueuedInputs"));
        assert!(controller.contains("func matchesActiveTarget"));
        assert!(controller.contains("func currentEpoch"));
        assert!(controller.contains("invalidationEpoch &+= 1"));
        let start = helper
            .find("private func handleInput")
            .expect("handleInput exists");
        let tail = &helper[start..];
        let end = tail
            .find("private func dispatchNextInputJob")
            .expect("dispatchNextInputJob follows handleInput");
        assert!(
            !tail[..end].contains("input.apply("),
            "controlQueue handler must only enqueue input, never run AX queries"
        );
    }

    /// A late FocusResult after timeout must not set focus evidence; a live
    /// FocusResult still records confirmation.
    #[test]
    fn late_focus_result_after_timeout_is_ignored() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let focus = HelperRequest::FocusWindow {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            window: window.clone(),
        };
        let focus_id = focus.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(focus, Duration::from_millis(30)))
        };
        let command = poll_command(&session);
        assert!(matches!(
            command,
            AppsRelayCommand::Helper {
                request: HelperRequest::FocusWindow { request_id, .. }
            } if request_id == focus_id
        ));
        assert_eq!(
            waiter.join().unwrap().unwrap_err().code(),
            RelayErrorCode::Timeout
        );
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::FocusResult {
                    request_id: focus_id,
                    stream_id: stream,
                    window: window.clone(),
                    focused: true,
                },
            })
            .unwrap();
        assert!(!session.report().report.evidence.focus_confirmed);

        let live = HelperRequest::FocusWindow {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            window: window.clone(),
        };
        let live_id = live.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(live, Duration::from_secs(1)))
        };
        let command = poll_command(&session);
        assert!(matches!(
            command,
            AppsRelayCommand::Helper {
                request: HelperRequest::FocusWindow { request_id, .. }
            } if request_id == live_id
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::FocusResult {
                    request_id: live_id,
                    stream_id: stream,
                    window,
                    focused: true,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
        assert!(session.report().report.evidence.focus_confirmed);
    }

    /// A timed-out start drops the stream expectation; a late CaptureStarted
    /// response must not restore that stream/evidence, while a follow-up
    /// StopCapture for the same id is still delivered as a priority command.
    #[test]
    fn stop_after_start_timeout_cleans_up_and_late_start_is_ignored() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let start = HelperRequest::StartCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            generation: Generation::new(1).unwrap(),
            window: window.clone(),
            budget: FrameBudget::single_app(),
        };
        let start_id = start.request_id();
        let start_waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(start, Duration::from_millis(30)))
        };
        let command = poll_command(&session);
        assert!(matches!(
            command,
            AppsRelayCommand::Helper {
                request: HelperRequest::StartCapture { request_id, .. }
            } if request_id == start_id
        ));
        assert_eq!(
            start_waiter.join().unwrap().unwrap_err().code(),
            RelayErrorCode::Timeout
        );
        assert!(!lock(&session.state).streams.contains_key(&stream));
        // Late helper success arrives after the host abandoned the start.
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStarted {
                    request_id: start_id,
                    stream_id: stream,
                    generation: Generation::new(1).unwrap(),
                    window,
                    width: 320,
                    height: 200,
                },
            })
            .unwrap();
        assert!(!session.report().report.evidence.capture_started);
        assert!(!lock(&session.state).streams.contains_key(&stream));

        let stop = HelperRequest::StopCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
        };
        let stop_id = stop.request_id();
        let stop_waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(stop, Duration::from_secs(1)))
        };
        let command = poll_command(&session);
        assert!(matches!(
            command,
            AppsRelayCommand::Helper {
                request: HelperRequest::StopCapture { request_id, .. }
            } if request_id == stop_id
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStopped {
                    request_id: stop_id,
                    stream_id: stream,
                },
            })
            .unwrap();
        stop_waiter.join().unwrap().unwrap();
        assert!(!session.report().report.evidence.capture_started);
    }

    /// A late CaptureStarted from an abandoned request must not mark a newer
    /// request for the same stream id as started or write capture evidence.
    #[test]
    fn late_capture_started_for_reused_stream_is_ignored() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();

        let old = HelperRequest::StartCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            generation: Generation::new(1).unwrap(),
            window: window.clone(),
            budget: FrameBudget::single_app(),
        };
        let old_id = old.request_id();
        let old_waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(old, Duration::from_millis(30)))
        };
        let _ = poll_command(&session);
        assert_eq!(
            old_waiter.join().unwrap().unwrap_err().code(),
            RelayErrorCode::Timeout
        );
        assert!(!lock(&session.state).streams.contains_key(&stream));

        let fresh = HelperRequest::StartCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            generation: Generation::new(1).unwrap(),
            window: window.clone(),
            budget: FrameBudget::single_app(),
        };
        let fresh_id = fresh.request_id();
        let fresh_waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(fresh, Duration::from_secs(1)))
        };
        let _ = poll_command(&session);

        // Old request completes late while the new request for the same stream
        // id is still pending.
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStarted {
                    request_id: old_id,
                    stream_id: stream,
                    generation: Generation::new(1).unwrap(),
                    window: window.clone(),
                    width: 320,
                    height: 200,
                },
            })
            .unwrap();
        assert!(!session.report().report.evidence.capture_started);
        assert!(
            !lock(&session.state)
                .streams
                .get(&stream)
                .is_some_and(|expectation| expectation.started),
            "late response must not mark the new expectation started"
        );

        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStarted {
                    request_id: fresh_id,
                    stream_id: stream,
                    generation: Generation::new(1).unwrap(),
                    window,
                    width: 320,
                    height: 200,
                },
            })
            .unwrap();
        fresh_waiter.join().unwrap().unwrap();
        assert!(session.report().report.evidence.capture_started);
    }

    /// Late Apps/Icon/OpenResult/Error responses for an abandoned request id
    /// must not write capability evidence, degrade permissions or close an
    /// unrelated active capture stream.
    #[test]
    fn late_metadata_and_error_after_timeout_do_not_write_evidence_or_close_stream() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        start_stream_live(&session, &window, stream);

        let header = FrameHeader {
            generation: Generation::new(1).unwrap(),
            stream_id: stream,
            sequence: 1,
            window_id: window.window_id,
            owner_pid: window.owner_pid,
            width: 16,
            height: 16,
            stride: 16 * 4,
            timestamp_micros: 1,
        };
        let mut payload = header.encode().to_vec();
        payload.resize(FRAME_HEADER_LEN + header.pixel_bytes(), 7);
        session
            .observe(AppsRelayGuest::AppsFrame {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                stream_id: stream,
                frame_sequence: 1,
                chunk_index: 0,
                chunk_count: 1,
                data: taovm_apps_protocol::ChunkBytes::new(payload).unwrap(),
            })
            .unwrap();
        assert_eq!(session.report().report.evidence.frames, 1);

        let abandoned = HelperRequest::ListWindows {
            request_id: session.next_request_id().unwrap(),
            bundle_id: window.bundle_id.clone(),
        };
        let late_id = abandoned.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(abandoned, Duration::from_millis(30)))
        };
        let _ = poll_command(&session);
        assert_eq!(
            waiter.join().unwrap().unwrap_err().code(),
            RelayErrorCode::Timeout
        );

        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::Apps {
                    request_id: late_id,
                    apps: Vec::new(),
                    truncated: false,
                },
            })
            .unwrap();
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13_u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&16_u32.to_be_bytes());
        png.extend_from_slice(&16_u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend_from_slice(&[0, 0, 0, 0]);
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::Icon {
                    request_id: late_id,
                    bundle_id: window.bundle_id.clone(),
                    width: 16,
                    height: 16,
                    png: IconBytes::new(png).unwrap(),
                },
            })
            .unwrap();
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::OpenResult {
                    request_id: late_id,
                    bundle_id: window.bundle_id.clone(),
                    mode: OpenMode::QuickLaunch,
                    outcome: OpenOutcome::ActivatedExisting,
                    window: None,
                },
            })
            .unwrap();
        for code in [
            HelperErrorCode::CaptureFailed,
            HelperErrorCode::AccessibilityNotGranted,
        ] {
            session
                .observe(AppsRelayGuest::AppsControl {
                    relay_version: taovm_apps_protocol::RELAY_VERSION,
                    response: HelperResponse::Error {
                        request_id: Some(late_id),
                        stream_id: Some(stream),
                        code,
                        stage: HelperStage::Capture,
                    },
                })
                .unwrap();
        }

        let report = session.report().report;
        assert!(!report.evidence.catalog_loaded);
        assert!(!report.evidence.icon_loaded);
        assert!(!report.evidence.launch_confirmed);
        assert!(report.evidence.capture_started);
        assert_eq!(report.evidence.frames, 1);
        assert_eq!(report.permissions.accessibility, PermissionStatus::Granted);
        assert!(lock(&session.state).streams.contains_key(&stream));
        let frame = session
            .next_frame(stream, 0, Duration::from_millis(20))
            .unwrap()
            .expect("active stream frame must remain readable");
        assert_eq!(frame.header.sequence, 1);
    }

    /// A timed-out StopCapture must decrement the active-stream ledger once;
    /// late CaptureStopped/Error responses for that request cannot close the
    /// remaining stream or clear its evidence.
    #[test]
    fn stop_timeout_releases_capture_accounting_once() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let first = StreamId::new(1).unwrap();
        let second = StreamId::new(2).unwrap();
        start_stream_live(&session, &window, first);
        start_stream_live(&session, &window, second);
        assert!(session.report().report.evidence.capture_started);

        let stop = HelperRequest::StopCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: first,
        };
        let stop_id = stop.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(stop, Duration::from_millis(30)))
        };
        let _ = poll_command(&session);
        assert_eq!(
            waiter.join().unwrap().unwrap_err().code(),
            RelayErrorCode::Timeout
        );
        assert!(!lock(&session.state).streams.contains_key(&first));
        assert!(lock(&session.state).streams.contains_key(&second));
        assert!(
            session.report().report.evidence.capture_started,
            "closing one of two streams must keep capture evidence"
        );

        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStopped {
                    request_id: stop_id,
                    stream_id: first,
                },
            })
            .unwrap();
        for request_id in [Some(stop_id), None] {
            session
                .observe(AppsRelayGuest::AppsControl {
                    relay_version: taovm_apps_protocol::RELAY_VERSION,
                    response: HelperResponse::Error {
                        request_id,
                        stream_id: Some(first),
                        code: HelperErrorCode::CaptureFailed,
                        stage: HelperStage::Capture,
                    },
                })
                .unwrap();
        }
        assert!(
            lock(&session.state).streams.contains_key(&second),
            "late stop callbacks must not close the remaining stream"
        );
        assert!(session.report().report.evidence.capture_started);

        let stop_second = HelperRequest::StopCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: second,
        };
        let stop_second_id = stop_second.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(stop_second, Duration::from_secs(1)))
        };
        let _ = poll_command(&session);
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStopped {
                    request_id: stop_second_id,
                    stream_id: second,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
        assert!(!session.report().report.evidence.capture_started);
        assert_eq!(session.report().report.evidence.frames, 0);

        // A single-stream StopCapture timeout must also clear evidence directly.
        let third = StreamId::new(3).unwrap();
        start_stream_live(&session, &window, third);
        assert!(session.report().report.evidence.capture_started);
        let stop_third = HelperRequest::StopCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: third,
        };
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(stop_third, Duration::from_millis(30)))
        };
        let _ = poll_command(&session);
        assert_eq!(
            waiter.join().unwrap().unwrap_err().code(),
            RelayErrorCode::Timeout
        );
        assert!(!session.report().report.evidence.capture_started);
        assert_eq!(session.report().report.evidence.frames, 0);
    }

    /// A live request-scoped window error must not clear capture evidence or
    /// freeze another window's frames; a stream-scoped error closes only that
    /// stream and decrements its own active-stream accounting once.
    #[test]
    fn live_window_error_only_affects_target_stream_and_keeps_other_frames_flowing() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window_a =
            WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let window_b =
            WindowRef::new(43, 901, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream_a = StreamId::new(1).unwrap();
        let stream_b = StreamId::new(2).unwrap();
        start_stream_live(&session, &window_a, stream_a);
        start_stream_live(&session, &window_b, stream_b);
        observe_frame(&session, &window_a, stream_a, 1);
        observe_frame(&session, &window_b, stream_b, 1);
        assert_eq!(session.report().report.evidence.frames, 2);

        // Real-time input/focus error with stream_id=None for window A: Swift
        // responds with the live request id and a window_not_found/failed code;
        // it must not clear B's stream or frame evidence.
        let focus_a = HelperRequest::FocusWindow {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream_a,
            window: window_a.clone(),
        };
        let focus_a_id = focus_a.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(focus_a, Duration::from_secs(1)))
        };
        let _ = poll_command(&session);
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::Error {
                    request_id: Some(focus_a_id),
                    stream_id: None,
                    code: HelperErrorCode::WindowNotFound,
                    stage: HelperStage::Focus,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
        assert!(lock(&session.state).streams.contains_key(&stream_a));
        assert!(lock(&session.state).streams.contains_key(&stream_b));
        assert!(session.report().report.evidence.capture_started);
        assert_eq!(session.report().report.evidence.frames, 2);
        observe_frame(&session, &window_b, stream_b, 2);
        let frame = session
            .next_frame(stream_b, 1, Duration::from_millis(50))
            .unwrap()
            .expect("window B frame must still be accepted");
        assert_eq!(frame.header.sequence, 2);
        assert_eq!(session.report().report.evidence.frames, 3);

        // Stream-scoped capture error for A closes only A; B keeps flowing.
        let focus_a_live = HelperRequest::FocusWindow {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream_a,
            window: window_a,
        };
        let focus_a_live_id = focus_a_live.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(focus_a_live, Duration::from_secs(1)))
        };
        let _ = poll_command(&session);
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::Error {
                    request_id: Some(focus_a_live_id),
                    stream_id: Some(stream_a),
                    code: HelperErrorCode::CaptureFailed,
                    stage: HelperStage::Capture,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
        assert!(!lock(&session.state).streams.contains_key(&stream_a));
        assert!(lock(&session.state).streams.contains_key(&stream_b));
        assert!(session.report().report.evidence.capture_started);
        observe_frame(&session, &window_b, stream_b, 3);
        let frame = session
            .next_frame(stream_b, 2, Duration::from_millis(50))
            .unwrap()
            .expect("window B frame must still be accepted after A closes");
        assert_eq!(frame.header.sequence, 3);
        assert_eq!(session.report().report.evidence.frames, 4);

        let stop_b = HelperRequest::StopCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream_b,
        };
        let stop_b_id = stop_b.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(stop_b, Duration::from_secs(1)))
        };
        let _ = poll_command(&session);
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStopped {
                    request_id: stop_b_id,
                    stream_id: stream_b,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
        assert!(!session.report().report.evidence.capture_started);
        assert_eq!(session.report().report.evidence.frames, 0);
    }

    /// A timed-out unpolled StopCapture stays in the bounded priority queue
    /// for eventual delivery; same-stream lifecycle order delivers the retained
    /// old stop before a reopened StartCapture, and a later stop for the new
    /// stream waits until that start is delivered (never stops the reopened
    /// stream out of order).
    #[test]
    fn stop_timeout_keeps_bounded_delivery_ordered_before_reopened_stream() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        start_stream_live(&session, &window, stream);

        let old_stop = HelperRequest::StopCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
        };
        let old_stop_id = old_stop.request_id();
        assert_eq!(
            session
                .issue(old_stop, Duration::from_millis(30))
                .unwrap_err()
                .code(),
            RelayErrorCode::Timeout,
            "command was never polled; timeout must retain it for delivery"
        );
        assert!(!lock(&session.state).streams.contains_key(&stream));
        assert!(!session.report().report.evidence.capture_started);
        assert!(
            lock(&session.state)
                .priority_commands
                .iter()
                .any(|command| {
                    matches!(
                        command,
                        AppsRelayCommand::Helper {
                            request: HelperRequest::StopCapture { request_id, stream_id }
                        } if *request_id == old_stop_id && *stream_id == stream
                    )
                })
        );

        let new_start = HelperRequest::StartCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            generation: Generation::new(1).unwrap(),
            window: window.clone(),
            budget: FrameBudget::single_app(),
        };
        let new_start_id = new_start.request_id();
        let start_waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(new_start, Duration::from_secs(2)))
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if lock(&session.state).commands.iter().any(|command| {
                matches!(
                    command,
                    AppsRelayCommand::Helper {
                        request: HelperRequest::StartCapture { request_id, .. }
                    } if *request_id == new_start_id
                )
            }) {
                break;
            }
            assert!(Instant::now() < deadline, "new start must be queued");
            std::thread::sleep(Duration::from_millis(1));
        }
        let new_stop = HelperRequest::StopCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
        };
        let new_stop_id = new_stop.request_id();
        let stop_waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(new_stop, Duration::from_secs(2)))
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if lock(&session.state)
                .priority_commands
                .iter()
                .any(|command| {
                    matches!(
                        command,
                        AppsRelayCommand::Helper {
                            request: HelperRequest::StopCapture { request_id, .. }
                        } if *request_id == new_stop_id
                    )
                })
            {
                break;
            }
            assert!(Instant::now() < deadline, "new stop must be queued");
            std::thread::sleep(Duration::from_millis(1));
        }

        // Delivery order: retained old stop -> new start -> new stop.
        assert!(matches!(
            poll_command(&session),
            AppsRelayCommand::Helper {
                request: HelperRequest::StopCapture { request_id, stream_id }
            } if request_id == old_stop_id && stream_id == stream
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStopped {
                    request_id: old_stop_id,
                    stream_id: stream,
                },
            })
            .unwrap();
        assert!(matches!(
            poll_command(&session),
            AppsRelayCommand::Helper {
                request: HelperRequest::StartCapture { request_id, stream_id, .. }
            } if request_id == new_start_id && stream_id == stream
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStarted {
                    request_id: new_start_id,
                    stream_id: stream,
                    generation: Generation::new(1).unwrap(),
                    window,
                    width: 320,
                    height: 200,
                },
            })
            .unwrap();
        start_waiter.join().unwrap().unwrap();
        assert!(lock(&session.state).streams.contains_key(&stream));
        assert!(session.report().report.evidence.capture_started);
        assert!(matches!(
            poll_command(&session),
            AppsRelayCommand::Helper {
                request: HelperRequest::StopCapture { request_id, .. }
            } if request_id == new_stop_id
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStopped {
                    request_id: new_stop_id,
                    stream_id: stream,
                },
            })
            .unwrap();
        stop_waiter.join().unwrap().unwrap();
        assert!(!lock(&session.state).streams.contains_key(&stream));
        assert!(!session.report().report.evidence.capture_started);
    }

    /// Recovery commands (release/stop) preempt ordinary queued work and are
    /// still accepted when the ordinary queue is full; a timed-out release
    /// command is withdrawn from its dedicated queue.
    #[test]
    fn priority_recovery_commands_preempt_full_normal_queue() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let mut normal_waiters = Vec::new();
        for _ in 0..MAX_PENDING_COMMANDS {
            let session = Arc::clone(&session);
            normal_waiters.push(std::thread::spawn(move || {
                let request = HelperRequest::ListApps {
                    request_id: session.next_request_id().unwrap(),
                    limit: 1,
                };
                session.issue(request, Duration::from_secs(5))
            }));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if lock(&session.state).commands.len() == MAX_PENDING_COMMANDS {
                break;
            }
            assert!(Instant::now() < deadline, "normal queue must fill");
            std::thread::sleep(Duration::from_millis(1));
        }
        let extra = HelperRequest::ListApps {
            request_id: session.next_request_id().unwrap(),
            limit: 1,
        };
        assert_eq!(
            session
                .issue(extra, Duration::from_millis(50))
                .unwrap_err()
                .code(),
            RelayErrorCode::Busy
        );

        let release = HelperRequest::ReleaseInput {
            request_id: session.next_request_id().unwrap(),
            session_generation: Generation::new(1).unwrap(),
            stream_id: stream,
            window: window.clone(),
        };
        let release_id = release.request_id();
        let release_waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(release, Duration::from_secs(5)))
        };
        loop {
            if lock(&session.state).priority_commands.len() == 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "release must enter priority queue"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let stop = HelperRequest::StopCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
        };
        let stop_id = stop.request_id();
        let stop_waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(stop, Duration::from_secs(5)))
        };
        loop {
            if lock(&session.state).priority_commands.len() == 2 {
                break;
            }
            assert!(Instant::now() < deadline, "priority queue must fill");
            std::thread::sleep(Duration::from_millis(1));
        }
        let first = poll_command(&session);
        assert!(matches!(
            first,
            AppsRelayCommand::Helper {
                request: HelperRequest::ReleaseInput { request_id, .. },
            } if request_id == release_id
        ));
        let second = poll_command(&session);
        assert!(matches!(
            second,
            AppsRelayCommand::Helper {
                request: HelperRequest::StopCapture { request_id, .. },
            } if request_id == stop_id
        ));

        let timed_out = HelperRequest::ReleaseInput {
            request_id: session.next_request_id().unwrap(),
            session_generation: Generation::new(1).unwrap(),
            stream_id: stream,
            window,
        };
        let timed_out_id = timed_out.request_id();
        let error = session
            .issue(timed_out, Duration::from_millis(30))
            .unwrap_err();
        assert_eq!(error.code(), RelayErrorCode::Timeout);
        assert!(!lock(&session.state).priority_commands.iter().any(|command| {
            matches!(command, AppsRelayCommand::Helper { request } if request.request_id() == timed_out_id)
        }));

        session.disconnect(RelayErrorCode::Disconnected, "test");
        assert_eq!(
            release_waiter.join().unwrap().unwrap_err().code(),
            RelayErrorCode::Disconnected
        );
        assert_eq!(
            stop_waiter.join().unwrap().unwrap_err().code(),
            RelayErrorCode::Disconnected
        );
        for waiter in normal_waiters {
            assert_eq!(
                waiter.join().unwrap().unwrap_err().code(),
                RelayErrorCode::Disconnected
            );
        }
    }

    /// A frame split across chunks becomes one validated BGRA frame; a partial
    /// frame is never surfaced.
    #[test]
    fn frame_chunks_assemble_into_one_valid_frame() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        // Register the stream by issuing StartCapture and answering it.
        let start = HelperRequest::StartCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            generation: Generation::new(1).unwrap(),
            window: window.clone(),
            budget: FrameBudget::single_app(),
        };
        let start_id = start.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(start, Duration::from_secs(1)))
        };
        std::thread::sleep(Duration::from_millis(20));
        let reply = session
            .observe(AppsRelayGuest::AppsPoll {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
            })
            .unwrap()
            .unwrap();
        assert!(matches!(
            reply,
            AppsRelayHost::AppsCommand {
                command: Some(AppsRelayCommand::Helper {
                    request: HelperRequest::StartCapture { .. }
                }),
                ..
            }
        ));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStarted {
                    request_id: start_id,
                    stream_id: stream,
                    generation: Generation::new(1).unwrap(),
                    window: window.clone(),
                    width: 320,
                    height: 200,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();

        let header = FrameHeader {
            generation: Generation::new(1).unwrap(),
            stream_id: stream,
            sequence: 1,
            window_id: window.window_id,
            owner_pid: window.owner_pid,
            width: 320,
            height: 200,
            stride: 320 * 4,
            timestamp_micros: 5,
        };
        let mut payload = header.encode().to_vec();
        payload.extend(std::iter::repeat_n(9_u8, header.pixel_bytes()));
        let chunk_count = AppsRelayGuest::expected_chunks(payload.len()).unwrap();
        assert!(chunk_count > 1, "test payload must span chunks");
        for index in 0..chunk_count {
            let start = index as usize * taovm_apps_protocol::MAX_CHUNK_BYTES;
            let end = (start + taovm_apps_protocol::MAX_CHUNK_BYTES).min(payload.len());
            session
                .observe(AppsRelayGuest::AppsFrame {
                    relay_version: taovm_apps_protocol::RELAY_VERSION,
                    stream_id: stream,
                    frame_sequence: 1,
                    chunk_index: index,
                    chunk_count,
                    data: taovm_apps_protocol::ChunkBytes::new(payload[start..end].to_vec())
                        .unwrap(),
                })
                .unwrap();
        }
        let frame = session
            .next_frame(stream, 0, Duration::from_millis(50))
            .unwrap()
            .unwrap();
        assert_eq!(frame.header.sequence, 1);
        assert_eq!(frame.pixels.len(), header.pixel_bytes());
        assert_eq!(frame.pixels[0], 9);
        assert!(
            session
                .next_frame(stream, 1, Duration::from_millis(10))
                .unwrap()
                .is_none()
        );
    }

    /// An identity mismatch inside the frame header (another stream id) must
    /// drop the frame instead of attaching it to the requested proxy.
    #[test]
    fn frame_with_wrong_stream_identity_is_dropped() {
        let (_hub, session, _machine, _session_id, _generation) = ready_session();
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let other = StreamId::new(2).unwrap();
        let start = HelperRequest::StartCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            generation: Generation::new(1).unwrap(),
            window: window.clone(),
            budget: FrameBudget::single_app(),
        };
        let start_id = start.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(start, Duration::from_secs(1)))
        };
        std::thread::sleep(Duration::from_millis(10));
        let _ = session.observe(AppsRelayGuest::AppsPoll {
            relay_version: taovm_apps_protocol::RELAY_VERSION,
        });
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: taovm_apps_protocol::RELAY_VERSION,
                response: HelperResponse::CaptureStarted {
                    request_id: start_id,
                    stream_id: stream,
                    generation: Generation::new(1).unwrap(),
                    window: window.clone(),
                    width: 320,
                    height: 200,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();

        let header = FrameHeader {
            generation: Generation::new(1).unwrap(),
            stream_id: other,
            sequence: 1,
            window_id: window.window_id,
            owner_pid: window.owner_pid,
            width: 320,
            height: 200,
            stride: 320 * 4,
            timestamp_micros: 5,
        };
        let mut payload = header.encode().to_vec();
        payload.extend(std::iter::repeat_n(1_u8, header.pixel_bytes()));
        let chunk_count = AppsRelayGuest::expected_chunks(payload.len()).unwrap();
        for index in 0..chunk_count {
            let start = index as usize * taovm_apps_protocol::MAX_CHUNK_BYTES;
            let end = (start + taovm_apps_protocol::MAX_CHUNK_BYTES).min(payload.len());
            session
                .observe(AppsRelayGuest::AppsFrame {
                    relay_version: taovm_apps_protocol::RELAY_VERSION,
                    stream_id: stream,
                    frame_sequence: 1,
                    chunk_index: index,
                    chunk_count,
                    data: taovm_apps_protocol::ChunkBytes::new(payload[start..end].to_vec())
                        .unwrap(),
                })
                .unwrap();
        }
        assert!(
            session
                .next_frame(stream, 0, Duration::from_millis(20))
                .unwrap()
                .is_none()
        );
    }
}
