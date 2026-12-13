// @author kongweiguang

//! TaoVM application layer.
//!
//! Use-case orchestration shared by the GPUI workbench, CLI and MCP. It depends
//! only on the domain and on port traits; concrete storage and engines live in
//! `taovm-infrastructure`.

#![forbid(unsafe_code)]

pub mod cancel;
pub mod console;
pub mod error;
pub mod host;
pub mod image;
pub mod install;
pub mod ports;
pub mod restore;
pub mod runtime;
pub mod service;
pub mod workbench;

#[cfg(test)]
mod tests;

pub use cancel::CancelToken;
pub use console::{
    CONSOLE_PIXEL_SOURCE_QMP_SCREENDUMP, ConsoleControl, ConsoleControlResult, ConsoleErrorInfo,
    ConsoleFrame, ConsoleFrameInfo, ConsoleModifier, ConsoleNamedKey, ConsolePointerButton,
    ConsoleScreenshot, ConsoleSessionStatus, ConsoleStrokeKey,
};
pub use error::{ServiceError, ServiceErrorCode};
pub use image::{
    ImageImportObserver, ImageImportPhase, ImageImportProgress, ImageImportRequest,
    ImageImportResult, ImageLibrary, ImageLibraryIssue, ImageLibraryView, ImageMachineUsage,
    ImagePresence, ImageRecord, ImageScanCandidate, ImageScanResult, ImageSourceReference,
    ImageUsage, NoopImageObserver, OFFICIAL_IMAGE_SOURCES, OfficialImageSource,
};
pub use install::{
    InstallConsent, NoopRestoreInstallObserver, RestoreInstallObserver, RestoreInstallPhase,
    RestoreInstallProgress, RestoreInstallRequest, RestoreInstallResult, RestoreInstallStatus,
    RestoreLaunchAbandonRequest, RestorePendingLaunch, RestorePhaseSummary,
    RestoreReconciliationKind, RestoreRetryConfirmation, RestoreRetryOffer,
};
pub use ports::{
    Clock, ControlRequest, EngineError, EngineErrorCode, EngineGateway, LoadIssue, LoadedMachines,
    MachineOperationLock, MachineRepository, ObserveRequest, OperationGuard, RuntimeRegistry,
    StartRequest, StoreError, StoreErrorCode,
};
pub use restore::{
    NoopRestorePrepareObserver, RestoreCheck, RestoreCheckStatus, RestoreMode,
    RestorePreflightRequest, RestorePreflightResult, RestorePreparationState,
    RestorePreparationStatus, RestorePrepareObserver, RestorePreparePhase, RestorePrepareResult,
};
pub use runtime::{
    DisklessCheckResult, MachineRuntimeStatus, RuntimeFirmware, RuntimeImportRequest,
    RuntimeInspection, RuntimeRegistration, RuntimeStage, UserFirmwareInfo,
};
pub use service::{
    AdvanceOperationRequest, BindRuntimeRequest, ControlResult, CreateMachineRequest, MachineList,
    MachineService, ObservationResult, OperationResult, RecoveryEntry, RecoverySummary,
    StartResult, UpdateResult,
};
pub use workbench::{
    AppearanceMode, DEFAULT_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH, MIN_SIDEBAR_WIDTH, MachineSort,
    RAIL_SIDEBAR_WIDTH, WindowGeometry, WorkbenchBackend, WorkbenchPreferences,
    WorkspaceDiagnostics,
};
