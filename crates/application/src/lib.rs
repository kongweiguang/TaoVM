// @author kongweiguang

//! TaoVM application layer.
//!
//! Use-case orchestration shared by the GPUI workbench, CLI and MCP. It depends
//! only on the domain and on port traits; concrete storage and engines live in
//! `taovm-infrastructure`.
//! Remote-login orchestration submits fixed guest commands through the same
//! authenticated Tools and control-policy boundaries as other guest operations.
//! A loopback refusal or SSH banner alone cannot prove global shutdown or login.

#![forbid(unsafe_code)]

pub mod activity;
pub mod app_control;
pub mod app_shortcuts;
pub mod apps;
pub mod cancel;
pub mod connection;
pub mod console;
pub mod control;
pub mod error;
pub mod guest;
pub mod host;
pub mod image;
pub mod image_download;
pub mod install;
pub mod management;
pub mod metrics;
pub mod ports;
pub mod remote_login;
pub mod restore;
pub mod runtime;
pub mod service;
pub mod shares;
pub mod snapshot;
// P20c：Ubuntu x64 安装/试用。只暴露用户可感知的动作与事实；没有“已安装”字段，
// 因为产品无法从镜像/退出码证明来宾安装完成。
pub mod ubuntu;
pub mod windows;
pub mod workbench;

#[cfg(test)]
mod tests;

pub use activity::{
    ActivityCategory, ActivityEvent, ActivityKind, ActivityLog, ActivityRecord, ActivitySeverity,
    MAX_ACTIVITY_DETAIL_CODE_CHARS, MAX_ACTIVITY_EVENTS_PER_MACHINE, MAX_ACTIVITY_EVENTS_TOTAL,
    bounded_activity_limit, ensure_activity_bounds, sanitize_activity_detail_code,
};
pub use app_control::{
    AppAttachCommand, AppControlOutcome, AppControlStatus, AppOpenCommand, AppOpenStepKind,
    AppWindowFocusCommand, AppWindowIdentity, AppWindowOutcome, AppWindowRecord,
    AppWindowRecordStatus, AppWindowRequest, AppWindowRequestKind, AppWindowRequestView,
    DEFAULT_HOST_WAIT_MILLIS, HOST_WINDOW_REPORT_TTL_MILLIS, HOST_WINDOW_RETRY_DELAYS_MILLIS,
    HOST_WINDOW_TTL_MILLIS, HostWindowObservation, HostWindowPull, MAX_HOST_WAIT_MILLIS,
    MAX_HOST_WINDOW_RECORDS, MAX_HOST_WINDOW_REQUESTS, MAX_HOST_WINDOW_RETRIES,
    bounded_requested_by, check_expected_generation, clamp_wait_millis,
};
pub use app_shortcuts::{
    HOST_SHORTCUT_SCHEMA, HOST_SHORTCUT_VERSION, HostShortcut, HostShortcutExport,
    HostShortcutLinkCallback, HostShortcutLinkExporter, HostShortcutLinkOutcome,
    MAX_HOST_SHORTCUT_BYTES, MAX_HOST_SHORTCUT_LABEL_CHARS, ShortcutDispatch,
};
pub use apps::{
    AppsAdapterKind, AppsChannelError, AppsChannelErrorCode, AppsChannelStatus, AppsFrame,
    AppsFramePoll, AppsFramePollRequest, AppsFrameRequest, AppsGroupView, AppsInputEvent,
    AppsInputHold, AppsInputRequest, AppsKeyModifiers, AppsLayout, AppsLayoutEntry, AppsMutation,
    AppsOpenReply, AppsOpenRequest, AppsOpenResult, AppsOpenStep, AppsPointerButton, AppsRawFrame,
    AppsReconnectRequest, AppsService, AppsSlot, AppsSnapshot, AppsSort, AppsWindowCommand,
    AppsWindowGuard, AppsWindowInfo, AppsWindowInstance, AppsWindowOwnerId, AppsWindowOwners,
    GuestAppsChannel, MAX_ICON_FETCHES, MAX_LAYOUT_ENTRIES, UnavailableAppsChannel,
    claim_window_owner_in,
};
pub use cancel::CancelToken;
pub use connection::{
    ConnectionDraft, KERMINAL_SSH_URL, KerminalSshLink, MAX_IDENTITY_PATH, MAX_SSH_USERNAME,
    SSH_LOOPBACK_HOST, SSH_RECORD_SCHEMA, SSH_STANDARD_PORT, SshAddressSource, SshAddressView,
    SshChecklistId, SshChecklistItem, SshChecklistState, SshConfirmation, SshConnectionContext,
    SshConnectionService, SshConnectionView, SshEndpoint, SshGuideStep, SshHostKey,
    SshProbeOutcome, SshProbeRecord, SshProbeView, SshRecord, SshReportedForward, SshSavedProbe,
    SshSavedProbeOutcome, SshServicePersistence, SshStatus, SshStatusView, sanitize_peer_text,
};
pub use console::{
    CONSOLE_PIXEL_SOURCE_QMP_SCREENDUMP, ConsoleAiInput, ConsoleControl, ConsoleControlResult,
    ConsoleErrorInfo, ConsoleFrame, ConsoleFrameInfo, ConsoleModifier, ConsoleNamedKey,
    ConsolePointerButton, ConsoleScreenshot, ConsoleSessionStatus, ConsoleStrokeKey,
};
pub use control::{
    ControlChannelState, ControlClientConfig, ControlFeedback, ControlHostSnapshot,
    LocalControlHost, PairedClientInfo, PendingPairingInfo,
};
pub use error::{ServiceError, ServiceErrorCode};
pub use guest::{
    GUEST_DROP_DIRECTORY_LABEL, GuestBlocker, GuestBlockerCode, GuestBootstrap, GuestBootstrapStep,
    GuestChannelError, GuestChannelFailure, GuestChannelHost, GuestChannelStatus, GuestConnection,
    GuestDropFile, GuestDropPhase, GuestDropPreview, GuestDropProgress, GuestDropRejected,
    GuestExecAuditEntry, GuestExecFailure, GuestExecMode, GuestExecOutput, GuestExecOutputChunk,
    GuestExecPhase, GuestExecRequest, GuestExecStatus, GuestExecTerminal, GuestFileCompletion,
    GuestFileEntry, GuestFileFailure, GuestFileListing, GuestFileMoveResult, GuestFilePending,
    GuestFilePendingContext, GuestFileRead, GuestFileStatus, GuestFileUploadResult,
    GuestFileWaitResource, GuestFileWriteResult, GuestImageStatus, GuestInteropReadOnly,
    GuestInteropService, GuestInteropSnapshot, GuestPairedIdentity, GuestPairingCode,
    GuestPairingStarted, GuestPairingWindow, GuestRefreshRequest, GuestRevokeOutcome,
    GuestRevokeResult, GuestRunCredential, GuestRunCredentialState, GuestRunCredentials,
    GuestRunReconciliation, GuestStepState, GuestTextStatus, RunSecretIssuer, RunSecretSource,
    RunSessionAuthority, guest_drop_message,
};
pub use image::{
    ImageBootModes, ImageContainer, ImageImportObserver, ImageImportPhase, ImageImportProgress,
    ImageImportRequest, ImageImportResult, ImageLibrary, ImageLibraryIssue, ImageLibraryView,
    ImageMachineUsage, ImagePresence, ImageRecord, ImageScanCandidate, ImageScanResult,
    ImageSourceReference, ImageUsage, ImageWindowsMedia, NoopImageObserver, OFFICIAL_IMAGE_SOURCES,
    OfficialImageSource,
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
    RestorePostInstallTarget, RestoreReconciliationKind, RestoreRetryConfirmation,
    RestoreRetryOffer,
};
pub use management::{
    MachineDeletionPlan, MachineDeletionReceipt, MachineDeletionRequest, MachineDirectoryOpen,
    MachineManagementBlocker, MachineManagementBlockerCode,
};
pub use metrics::{
    METRICS_BACKGROUND_INTERVAL_MS, METRICS_FOREGROUND_INTERVAL_MS, METRICS_HISTORY_LEN,
    MachineMetrics, MetricsCache, MetricsPlan, MetricsProbe, MetricsProbeOutcome, MetricsReading,
    MetricsSampler, MetricsTarget, MetricsTick, MetricsUnavailable, ProcessUsage,
};
pub use ports::{
    Clock, ControlRequest, EngineError, EngineErrorCode, EngineGateway, KerminalLinkOpener,
    LoadIssue, LoadedMachines, MachineOperationLock, MachineRepository, MacosToolsEndpoint,
    MacosToolsInput, NetworkScope, ObserveRequest, OperationGuard, ProbeRequest, RuntimeRegistry,
    SshRecordStore, SshServiceProbe, StartRequest, StoreError, StoreErrorCode,
};
pub use remote_login::{
    MacosVersionInfo, REMOTE_LOGIN_REQUIRED_PROGRAMS, RemoteLoginAdmission,
    RemoteLoginCapabilities, RemoteLoginCommand, RemoteLoginGuidanceStep, RemoteLoginPersistence,
    RemoteLoginSshProbe, RemoteLoginView, authorization_guidance, is_missing_program_error,
    is_permission_denied_output, is_taken_over_error, missing_program_guidance,
    parse_macos_version, parse_remote_login_switch, sanitize_command_detail,
};
pub use restore::{
    NoopRestorePrepareObserver, RestoreAcceleratorPolicy, RestoreCheck, RestoreCheckStatus,
    RestoreMode, RestorePreflightRequest, RestorePreflightResult, RestorePreparationState,
    RestorePreparationStatus, RestorePrepareObserver, RestorePreparePhase, RestorePrepareResult,
};
pub use runtime::{
    DisklessCheckResult, MachineRuntimeStatus, RuntimeFirmware, RuntimeImportRequest,
    RuntimeInspection, RuntimeRegistration, RuntimeStage, UserFirmwareInfo,
};
pub use service::{
    AdvanceOperationRequest, BindRuntimeRequest, ControlResult, CreateMachineRequest, MachineList,
    MachineService, MaintenanceGuard, ObservationResult, OperationResult, RecoveryEntry,
    RecoverySummary, StartResult, UbuntuLaunchPreview, UbuntuSessionStart, UpdateResult,
};
pub use shares::{
    ShareEvidenceStore, SharedFolderAccess, SharedFolderApprovalView, SharedFolderCandidateView,
    SharedFolderChange, SharedFolderDiagnostic, SharedFolderEntryState, SharedFolderEntryView,
    SharedFolderService, SharedFolderView,
};
pub use snapshot::{
    InstallProcessFact, InstallStateFact, InstallUnreadableReason, MAX_CONCURRENT_SNAPSHOT_TASKS,
    MAX_SNAPSHOTS_PER_MACHINE, NoopSnapshotCloneObserver, NoopSnapshotObserver, QuiescenceFacts,
    RecoveryLockFact, RunPermitFact, SNAPSHOT_ISSUE_TEXT_MAX_CHARS, SNAPSHOT_LABEL_MAX_CHARS,
    SNAPSHOT_MIN_CLONE_SCHEMA, SNAPSHOT_PORTABLE_EXTENSION, SNAPSHOT_SCHEMA_VERSION,
    SnapshotBlocker, SnapshotBlockerCode, SnapshotCloneObserver, SnapshotCloneProgress,
    SnapshotCloneReadiness, SnapshotCloneReport, SnapshotCloneRequest, SnapshotCloneState,
    SnapshotCloneStatus, SnapshotCreateRequest, SnapshotDeleteReport, SnapshotDeleteRequest,
    SnapshotEntry, SnapshotEntryIssue, SnapshotIssue, SnapshotLibrary, SnapshotObservation,
    SnapshotObserver, SnapshotOrigin, SnapshotPhase, SnapshotPortableExportReadiness,
    SnapshotPortableExportReport, SnapshotPortableExportRequest, SnapshotPortableImportReadiness,
    SnapshotPortableImportReport, SnapshotPortableImportRequest, SnapshotPortableImportStatus,
    SnapshotPortableState, SnapshotProgress, SnapshotReadiness, SnapshotRestoreReport,
    SnapshotRestoreRequest, SnapshotRestoreState, SnapshotRestoreStatus, SnapshotRunId,
    SnapshotRunOutcome, SnapshotRunState, SnapshotService, SnapshotState, SnapshotTaskKind,
    SnapshotTaskStatus, SnapshotVerifyReport, SnapshotWorkspace, default_clone_name,
    default_import_name, default_snapshot_label, evaluate_quiescence, normalize_snapshot_label,
};
/// Re-exported so callers that construct typed routing values (for example a
/// desktop test or a future CLI) do not need a direct domain dependency.
pub use taovm_domain::MachineId;
pub use ubuntu::{
    MAX_UBUNTU_DISK_GIB, MIN_UBUNTU_DISK_GIB, UbuntuInstallGateway, UbuntuInstallStatus,
    UbuntuMode, UbuntuSessionView, UbuntuStartRequest, UbuntuToolsMediaView,
};
pub use windows::{
    WINDOWS_11_MIN_CPU, WINDOWS_11_MIN_DISK_GIB, WINDOWS_11_MIN_MEMORY_MIB,
    WINDOWS_HOST_DISK_HEADROOM_GIB, WINDOWS_HOST_MEMORY_MARGIN_MIB, WindowsCheck,
    WindowsCheckStatus, WindowsComponentEvidence, WindowsGap, WindowsHostFacts,
    WindowsImageDigestState, WindowsImageEvidence, WindowsInstallAuthorization,
    WindowsInstallRequest, WindowsPreflightInput, WindowsPreflightResult,
    evaluate_windows_preflight, windows_digest_state, windows_digest_state_from_binding,
    windows_trust_label,
};
pub use workbench::{
    AppearanceMode, DEFAULT_SIDEBAR_WIDTH, EngineAvailability, MAX_SIDEBAR_WIDTH,
    MIN_SIDEBAR_WIDTH, MachineSort, NewMachineDefaults, PortForwardReportView, PortForwardRuleView,
    PortForwardStateView, RAIL_SIDEBAR_WIDTH, WindowGeometry, WorkbenchBackend,
    WorkbenchPreferences, WorkspaceDiagnostics,
};
