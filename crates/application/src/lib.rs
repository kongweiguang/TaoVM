// @author kongweiguang

//! TaoVM application layer.
//!
//! Use-case orchestration shared by the GPUI workbench, CLI and MCP. It depends
//! only on the domain and on port traits; concrete storage and engines live in
//! `taovm-infrastructure`.

#![forbid(unsafe_code)]

pub mod cancel;
pub mod console;
pub mod control;
pub mod error;
pub mod guest;
pub mod host;
pub mod image;
pub mod image_download;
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
pub use control::{
    ControlChannelState, ControlClientConfig, ControlFeedback, ControlHostSnapshot,
    LocalControlHost, PairedClientInfo, PendingPairingInfo,
};
pub use error::{ServiceError, ServiceErrorCode};
pub use guest::{
    GuestBlocker, GuestBlockerCode, GuestBootstrap, GuestBootstrapStep, GuestChannelError,
    GuestChannelFailure, GuestChannelHost, GuestChannelStatus, GuestConnection,
    GuestInteropService, GuestInteropSnapshot, GuestPairedIdentity, GuestPairingCode,
    GuestPairingStarted, GuestPairingWindow, GuestRevokeOutcome, GuestRevokeResult,
    GuestRunCredential, GuestRunCredentialState, GuestRunCredentials, GuestRunReconciliation,
    GuestStepState, RunSessionCredentialLedger, RunSessionCredentialQuery,
    RunSessionCredentialSink,
};
pub use image::{
    ImageImportObserver, ImageImportPhase, ImageImportProgress, ImageImportRequest,
    ImageImportResult, ImageLibrary, ImageLibraryIssue, ImageLibraryView, ImageMachineUsage,
    ImagePresence, ImageRecord, ImageScanCandidate, ImageScanResult, ImageSourceReference,
    ImageUsage, NoopImageObserver, OFFICIAL_IMAGE_SOURCES, OfficialImageSource,
};
pub use image_download::{
    CompletedImageDownload, DOWNLOAD_RATE_PRESETS, DownloadOnlyReason, DownloadRatePreset,
    DownloadReuseReason, IMAGE_DOWNLOAD_MAX_BYTES, ImageDownloadObserver, ImageDownloadOutcome,
    ImageDownloadPhase, ImageDownloadProgress, ImageDownloadRequest, ImageDownloadStatus,
    ImageDownloadSummary, MAX_DOWNLOAD_RATE, MIN_DOWNLOAD_RATE, NoopDownloadObserver,
    PausedDownload, PreservedDownload, redacted_source, suggested_file_name, unix_now,
};
pub use install::{
    InstallConsent, NoopRestoreInstallObserver, RestoreInstallObserver, RestoreInstallPhase,
    RestoreInstallProgress, RestoreInstallRequest, RestoreInstallResult, RestoreInstallStatus,
    RestoreLaunchAbandonRequest, RestorePendingLaunch, RestorePhaseSummary,
    RestoreReconciliationKind, RestoreRetryConfirmation, RestoreRetryOffer,
};
pub use ports::{
    Clock, ControlRequest, EngineError, EngineErrorCode, EngineGateway, LoadIssue, LoadedMachines,
    MachineOperationLock, MachineRepository, NetworkScope, ObserveRequest, OperationGuard,
    ProbeRequest, RuntimeRegistry, StartRequest, StoreError, StoreErrorCode,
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
    AppearanceMode, DEFAULT_SIDEBAR_WIDTH, EngineAvailability, MAX_SIDEBAR_WIDTH,
    MIN_SIDEBAR_WIDTH, MachineSort, RAIL_SIDEBAR_WIDTH, WindowGeometry, WorkbenchBackend,
    WorkbenchPreferences, WorkspaceDiagnostics,
};
