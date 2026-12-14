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
//!   gates future input, which P17a does not implement.
//! * **Is there evidence?** A capability is `verified` only after this process
//!   observed a real event (catalog loaded, icon loaded, capture started, a
//!   frame accepted). Without evidence it is `available, unverified`, never
//!   "supported".

#![forbid(unsafe_code)]

pub mod status;

pub use status::{
    AppCapability, CapabilityEntry, CapabilityReport, CapabilityStatus, Evidence, HelperState,
    HostPlatform, HostStatus, Limitation, Readiness, StatusError,
};
