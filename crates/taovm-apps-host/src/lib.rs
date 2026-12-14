// @author kongweiguang

//! Host status for TaoVM single-app windows (P17a).
//!
//! This crate turns the facts reported by the macOS helper into a capability
//! report the workbench can render: what is available, what is degraded and
//! what the user can do next. It performs no system calls, requests no
//! permission, launches no helper and captures no screen.
//!
//! The report distinguishes three questions that are often conflated:
//!
//! * **Is the platform supported?** Only a macOS host can run the helper.
//! * **Is the permission present?** Screen recording gates frames; accessibility
//!   gates input. P18 declares input only when the helper understands it; the
//!   permission still has to be granted before any event is forwarded.
//! * **Is there evidence?** A capability is `verified` only after this process
//!   observed a real event (catalog loaded, icon loaded, capture started, a
//!   frame accepted, input accepted). Without evidence it is `available,
//!   unverified`, never "supported".

#![forbid(unsafe_code)]

pub mod relay;
pub mod status;

pub use relay::{AppsRelayHub, AppsRelaySession, RelayError, RelayErrorCode, RelayReport};
pub use status::{
    AppCapability, CapabilityEntry, CapabilityReport, CapabilityStatus, Evidence, HelperState,
    HostPlatform, HostStatus, Limitation, Readiness, StatusError,
};
