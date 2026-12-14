// @author kongweiguang

//! TaoVM local control plane.
//!
//! The desktop workbench, the CLI and the local MCP server must share one
//! manager. This crate is the only path an external process takes to reach the
//! manager's [`taovm_application::WorkbenchBackend`]: a single-owner named pipe,
//! an authenticated handshake, bounded frames and a dispatch table that can only
//! call existing application use cases.
//!
//! Why a dedicated crate instead of a module in one binary: the desktop hosts the
//! channel (the settings page enables it), the CLI connects to it and the MCP
//! server adapts it. Putting the protocol in the CLI library would force the
//! desktop to depend on a command-line binary crate; keeping one implementation
//! here means the three entry points cannot drift into three authorization rules.
//!
//! Layout:
//!
//! * [`wire`] – frame types, operation catalogue, error codes;
//! * [`secret`] – OS-protected secret storage (DPAPI on Windows);
//! * [`identity`] – the client's own identity file;
//! * [`registry`] – the manager's paired-client records and revocation markers;
//! * [`pipe`] – deterministic pipe naming for one data root;
//! * [`dispatch`] – operation → use case mapping (shared by CLI and MCP);
//! * [`handoff`] – second-launch hand-off of one host shortcut to the running
//!   workbench (same pipe, same user proof, no client identity);
//! * [`screen`] – 控制台观察与唯一键鼠写入权（经 P10 的唯一 QMP 会话）;
//! * [`server`] – the manager host (accept, handshake, pairing, limits);
//! * [`console`] – the user channel: approve pairing, revoke, take over, quit;
//! * [`client`] – the CLI/MCP client side of the same protocol;
//! * [`redact`] – 统一脱敏层：任何外发文本里的宿主绝对路径都换成占位符；
//! * [`service`] – the desktop-owned host thread and the settings-page adapter.
//!
//! Boundaries that are deliberately *not* implemented here: arbitrary host
//! commands, arbitrary file reads/writes, destructive machine actions, share
//! changes and engine control beyond the existing use cases. Absence from
//! [`wire::ControlOp::ALL`] is the enforcement; unknown operations are refused.

#![forbid(unsafe_code)]

pub(crate) mod admission;
pub mod args;
pub mod client;
pub mod console;
pub mod dispatch;
pub mod handoff;
pub mod identity;
pub mod pipe;
pub mod redact;
pub mod registry;
pub mod screen;
pub mod secret;
pub mod server;
pub mod service;
pub mod wire;

#[cfg(test)]
mod tests;

pub use args::*;
pub use client::{ControlClient, HandshakeOutcome, LeaseHold, PairOutcome};
pub use console::ConsoleCommand;
pub use dispatch::DispatchContext;
pub use handoff::{HandoffOutcome, deliver_shortcut_handoff};
pub use identity::{
    ClientIdentity, IDENTITY_LOCK_FILE, INSTANCE_LOCK_FILE, IdentityOptions, InstanceLock,
    client_home_for_label, normalize_client_label, resolve_identity_home,
};
pub use registry::{ClientRegistry, PublicClient};
pub use screen::{
    CaptureOutcome, ClaimRequest, ConsolePort, InputRequest, MachineTarget, RegionCaptureOutcome,
    ScreenCaller, ScreenCommand, ScreenCoordinator, ScreenFrame, ScreenPort, ScreenRegion,
    ScreenSnapshot, WriterLeaseView,
};
pub use server::{HostConsole, HostOptions, HostReportSummary, ManagerHost};
pub use service::{ControlService, UnavailableControlHost};
pub use wire::{
    ControlError, ControlOp, DEFAULT_REQUEST_TIMEOUT, MAX_CAPTURE_FRAME_BYTES, MAX_FRAME_BYTES,
    PAIRING_TTL, PROTOCOL_VERSION, PairState, codes,
};
