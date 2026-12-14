// @author kongweiguang

//! TaoVM infrastructure.
//!
//! SQLite (WAL) is the single authority for machine state; `machine.json` and
//! `runtime.lock` are derived projections. Engine adapters implement the
//! application ports. This crate keeps [`NoEngine`] for hosts (and tests) without
//! a reviewed backend: it reports every operation as unavailable instead of
//! simulating a virtual machine. The normal-run engine is wired by
//! `taovm-manager` on supported hosts.

#![forbid(unsafe_code)]

pub mod atomic;
pub mod engine;
pub mod lock;
pub mod machine_removal;
pub mod paths;
pub mod projection;
pub mod store;

#[cfg(test)]
mod tests;

pub use engine::{NoEngine, SystemClock};
pub use lock::FileOperationLock;
pub use paths::DataRoot;
pub use projection::{
    ProjectionFile, ProjectionRepair, ProjectionRepairReason, RecoveryIssue, RecoveryReport,
};
pub use store::{SCHEMA_VERSION, SqliteStore, StoreDiagnostics};
