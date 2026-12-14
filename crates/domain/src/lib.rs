// @author kongweiguang

//! TaoVM domain layer.
//!
//! Pure models and rules: no filesystem, process, network, database, UI or async
//! runtime. Adapters in `taovm-infrastructure` persist these values; the
//! application layer decides when to call the engine. Keeping the domain free of
//! those concerns is what lets the same use cases back the desktop, CLI and MCP
//! entry points without duplicating state rules.

#![forbid(unsafe_code)]

pub mod capability;
pub mod config;
pub mod error;
pub mod guest;
pub mod ids;
pub mod image;
pub mod machine;
pub mod operation;
pub mod runtime;
pub mod session;
pub mod state;
pub mod time;

pub use capability::{
    CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
};
pub use config::{
    ChangeEffect, ChangeOutcome, ClipboardPolicy, ConfigChange, ConfigField, ConfigValue,
    DisplayMode, LOOPBACK_FORWARD_HOST, MachineName, MachineSpec, NetworkMode, PendingChanges,
    PortForward, SharedFolder,
};
pub use error::{DomainError, DomainResult, ErrorCode};
pub use guest::{GuestArch, GuestFamily, GuestProfile, HostPlatform, SupportLevel};
pub use ids::{LeaseId, MachineId, OperationId, RuntimeId, SessionId, SnapshotId};
pub use image::{ImageArch, ImageBinding, ImageTrust};
pub use machine::{Machine, RuntimeBindOutcome};
pub use operation::{
    AdvanceOutcome, CancelDisposition, Operation, OperationKind, OperationStage, OperationStatus,
};
pub use runtime::{
    FirmwareDigests, FirmwareSelection, RuntimeApiVersion, RuntimeCatalog, RuntimeChannel,
    RuntimeDescriptor, RuntimeKind, RuntimeLock, RuntimeVersion, Sha256Hex,
};
pub use session::{
    ClientHolder, ClientKind, EngineObservation, EngineState, Lease, ObservationOutcome,
    ObservationSource, RebindPolicy, RecoveryOutcome, RunSession, StartConfirmation, StartPlan,
};
pub use state::{LifecycleState, ObservedState};
pub use time::Timestamp;
