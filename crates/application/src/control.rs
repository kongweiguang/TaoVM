// @author kongweiguang

//! Contract between the native settings page and the local AI control channel.
//!
//! The desktop owns the control host, the CLI and the MCP server connect to it,
//! and the settings page must be able to show and change the same state without
//! linking the pipe/DPAPI implementation into the view. This module is that
//! boundary: plain snapshots and feedback values only, no protocol types, no
//! secrets and no host paths beyond the display-only client command.
//!
//! Design constraints:
//!
//! * **No implicit permission.** `enable` and `approve_pairing` are separate
//!   actions; the snapshot reports both so the page cannot show "已授权" after
//!   only opening the channel.
//! * **No secrets in the UI.** A pending pairing exposes the client label and
//!   kind, never the one-time code: the code exists only in the client window and
//!   must be typed by the user.
//! * **Failure is a value.** Every action returns [`ControlFeedback`] so the page
//!   can render a refusal instead of assuming the call worked.

use serde::{Deserialize, Serialize};

/// One long-term paired client, display fields only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedClientInfo {
    pub client_id: String,
    pub label: String,
    /// `cli` or `mcp`. The manager stores the kind approved by the user.
    pub kind: String,
    pub paired_at_ms: i64,
}

/// A pairing request waiting for the local user.
///
/// The code is deliberately absent: it is shown in the requesting client's window
/// and typed by the user into the settings page. A page that could read the code
/// would make approval a click-through and defeat the "user confirms each client"
/// rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPairingInfo {
    pub label: String,
    pub kind: String,
    /// Remaining lifetime in seconds, refreshed by the host on each snapshot.
    pub expires_in_seconds: u64,
}

/// Whether the local channel is running for this process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ControlChannelState {
    /// The pipe is bound and the host thread is serving.
    Running,
    /// The channel could not start. The workbench stays usable; the page must
    /// show the reason and the exact next step instead of pretending it is off.
    Unavailable { message: String, hint: String },
}

/// Everything the settings page needs for one render.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlHostSnapshot {
    pub channel: ControlChannelState,
    /// Whether the user opened the AI entry. False on every process start.
    pub enabled: bool,
    /// Whether the user took over: writes pause, reads stay available.
    pub paused: bool,
    pub connections: usize,
    /// Requests still finishing; the "one-click stop" evidence.
    pub inflight: usize,
    pub paired_clients: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_pairing: Option<PendingPairingInfo>,
    pub clients: Vec<PairedClientInfo>,
}

impl ControlHostSnapshot {
    /// Snapshot for a process whose channel never started. Used by the desktop
    /// before the host thread reports, and by tests that do not run a pipe.
    pub fn unavailable(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            channel: ControlChannelState::Unavailable {
                message: message.into(),
                hint: hint.into(),
            },
            enabled: false,
            paused: false,
            connections: 0,
            inflight: 0,
            paired_clients: 0,
            pending_pairing: None,
            clients: Vec::new(),
        }
    }

    /// Whether the channel is actually serving connections.
    pub fn is_running(&self) -> bool {
        matches!(self.channel, ControlChannelState::Running)
    }

    /// Short status label for the settings card and the conditional titlebar pill.
    ///
    /// The three states are deliberately distinct: a stopped channel, an open
    /// channel with no authorization and a takeover are different user decisions
    /// and must not collapse into one "已连接".
    pub fn status_label(&self) -> &'static str {
        if !self.is_running() {
            return "控制通道未启动";
        }
        if self.paused {
            return "用户已接管（AI 写入已暂停）";
        }
        if self.enabled {
            "已启用"
        } else {
            "已关闭"
        }
    }
}

/// Result of one user action from the settings page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlFeedback {
    pub ok: bool,
    pub message: String,
}

impl ControlFeedback {
    /// Successful action with the text the page shows verbatim.
    pub fn ok(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            message: message.into(),
        }
    }

    /// Refused action. The message must name the reason, not only "失败".
    pub fn refused(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
        }
    }
}

/// Client configuration the page may show so a user can connect a local client.
///
/// `command` is the resolved executable path when this build can see it; the
/// snippet always contains a valid JSON document so "复制配置" never yields an
/// empty clipboard. `data_root` is the root the host actually serves: the pipe
/// name depends on it, so a snippet without it would only reach the default root.
///
/// `json` carries one `--client-label` value: each MCP client must be named so it
/// gets its own identity and can be approved and revoked on its own. The page
/// regenerates it for the name the user is editing; an unnamed snippet keeps a
/// `<客户端名称>` placeholder, which the MCP server refuses to run with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlClientConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub data_root: String,
    pub json: String,
}

/// The user channel of the local control host, as used by the settings window.
///
/// Implementations must be cheap enough to call from render (snapshot) and must
/// never block the UI thread on a client request. Pairing/approval writes a small
/// protected file; the settings page runs actions through the background executor
/// so the UI stays responsive.
pub trait LocalControlHost: Send + Sync {
    /// Current channel/authorization state. Read-only and side-effect free.
    fn snapshot(&self) -> ControlHostSnapshot;

    /// Open the AI entry. It stays closed on the next process start.
    fn enable(&self) -> ControlFeedback;

    /// Close the entry and request cancellation of in-flight work.
    fn disable(&self) -> ControlFeedback;

    /// Approve the pending pairing after the user typed the code shown in the
    /// client. The caller must not supply a code on the user's behalf.
    fn approve_pairing(&self, code: &str) -> ControlFeedback;

    /// Decline the pending pairing.
    fn deny_pairing(&self) -> ControlFeedback;

    /// Revoke one client's long-term grant immediately.
    fn revoke_client(&self, client_id: &str) -> ControlFeedback;

    /// Revoke every grant. Requires an explicit confirmation in the page because
    /// all clients lose access at once.
    fn revoke_all(&self) -> ControlFeedback;

    /// One-click stop: pause AI writes and cancel in-flight requests.
    fn takeover(&self) -> ControlFeedback;

    /// Resume AI writes after a takeover. The entry must still be enabled.
    fn resume_control(&self) -> ControlFeedback;

    /// Configuration snippet for one local MCP client.
    ///
    /// `client_label` is the name the user typed for this client. It becomes the
    /// identity selector (`--client-label`) and the snippet's server key, so two
    /// clients configured from this page can be approved and revoked separately.
    /// `None` renders the template with a `<客户端名称>` placeholder, which the MCP
    /// server rejects until the user replaces it.
    fn client_config(&self, client_label: Option<&str>) -> ControlClientConfig;
}
