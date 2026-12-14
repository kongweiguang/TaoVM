// @author kongweiguang

//! Application errors.
//!
//! Three sources are kept distinguishable: a rule violation (domain), a storage
//! failure (repository/registry) and an engine failure. UI, CLI and MCP need to
//! know whether retrying helps and whether the machine state is still trustworthy,
//! so each variant maps to a stable code and a `retryable` flag instead of a
//! generic "operation failed".

use crate::ports::{EngineError, StoreError};
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};
use taovm_domain::{DomainError, ErrorCode as DomainCode, MachineId};

/// Stable service-level classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServiceErrorCode {
    InvalidRequest,
    NotFound,
    NameConflict,
    StaleRevision,
    StaleGeneration,
    InvalidState,
    LeaseConflict,
    CapabilityUnverified,
    RuntimeUnavailable,
    /// 当前运行引擎不支持该网络模式；应在保存阶段阻断，而不是等到启动。
    NetworkUnsupported,
    Storage,
    StorageCorrupt,
    StorageBusy,
    EngineUnavailable,
    EngineFailed,
    EngineProtocol,
    /// 引擎无法从证据证明当前事实（例如重开后找不到绑定进程）。它既不是“仍在
    /// 运行”也不是“已退出”，必须让状态保持待确认，不能自动收敛为已关机。
    EngineUnverified,
    ObservationRejected,
    OperationInProgress,
    Cancelled,
    /// The read-only host probe exceeded its own budget. Retrying is safe
    /// because nothing was modified; the message names the stage that ran long.
    HostProbeTimedOut,
    /// The probe could not complete for a non-cancellation reason (entry I/O).
    /// The machine facts in the report are not affected because no report is
    /// produced in this case.
    HostProbeFailed,
    /// The local image catalog could not be opened or read. The workbench stays
    /// usable; the image page must show the reason instead of an empty library.
    ImageLibraryUnavailable,
    /// The selected file is not a supported image, changed while read, failed the
    /// expected digest, or cannot be relocated. No catalog row is written.
    ImageRejected,
    /// A user-initiated HTTPS download failed before any catalog row was written.
    /// The message names the fixed failure category, never the URL; resumability
    /// is carried by `retryable` so the task card can offer "continue" for a
    /// transport failure and "start over" otherwise.
    ImageDownloadFailed,
    /// The partial file exists and belongs to this link, but its bytes no longer
    /// match the saved checkpoint (or its tail cannot be verified). Nothing is
    /// deleted, truncated or published; the UI offers an explicit preserve-aside
    /// action instead of a retry.
    ImagePartialUnusable,
    /// The image reference no longer exists; a machine-bound or UI-held id is stale.
    ImageNotFound,
    /// At least one machine binds the reference, so removing it would leave a
    /// stale install medium. The real file is never deleted by this failure.
    ImageInUse,
    /// A machine create request carried a binding that no longer matches the live
    /// catalog (removed, re-imported, or a different path). Nothing was created.
    ImageStaleBinding,
    /// The selected runtime directory is not the reviewed preview.3 package, or
    /// its manifest/engine/firmware hashes do not match. Nothing is copied.
    RuntimeSourceRejected,
    /// Staging or registering a verified runtime failed. The source is untouched.
    RuntimeImportFailed,
    /// The diskless QMP check failed, timed out, or was cancelled. No VM booted.
    DisklessCheckFailed,
    /// P09 preflight refused to prepare (P04/projection/image/runtime mismatch).
    RestorePreflightFailed,
    /// Creating the P09 recovery directory failed; P04 files were not modified.
    RestorePrepareFailed,
    /// The user did not confirm all three media items, or the live catalog source
    /// is not the reviewed Apple digest/URL pair. Nothing was executed.
    RestoreInstallAuthorizationRequired,
    /// The caller did not confirm all three Windows install authorization items.
    /// Nothing was read, probed or written before this refusal.
    WindowsInstallAuthorizationRequired,
    /// Windows install prerequisites are not met (verified components, host
    /// facts, resources or execution adapter). Nothing was executed or written.
    WindowsInstallBlocked,
    /// A persisted launch/unknown process must be reconciled, another install
    /// session owns the recovery, or the machine changed after preparation.
    RestoreInstallBlocked,
    /// Media creation, QEMU supervision or state write-back failed. The message
    /// carries the classified P09 reason; no automatic destructive retry happens.
    RestoreInstallFailed,
    /// 没有可用的 QMP 控制台会话：未启动、阶段已切换、已停止或调用方代次过期。
    ConsoleUnavailable,
    /// 控制台输入被闸门/引擎拒绝；调用方应重新截图或处理焦点，不要自动重放。
    ConsoleInputRejected,
    /// 控制台取帧/截图失败；通道可能仍在，允许用户显式重试。
    ConsoleCaptureFailed,
    /// 连接区域的输入被拒绝：地址、端口、用户、私钥路径或指纹不合法，或主机指纹
    /// 变化没有得到两个显式确认。没有写入记录。
    SshRequestRejected,
    /// 平台未能把已校验的 Kerminal 公开链接交给系统默认处理程序（例如当前平台
    /// 未接入、Shell 调用失败或处理器未注册）。这只说明系统未受理打开请求，不能
    /// 被报告成已打开、已连接或已登录；调用方应保留标准 SSH 命令复制回退。
    KerminalOpenFailed,
    /// 来宾配对需要已观测运行的虚拟机；非运行状态一律拒绝。
    GuestNotRunning,
    /// 来宾通道不可用：没有运行会话、后端未提供运行秘密、安全存储或监听失败。
    GuestChannelUnavailable,
    /// 来宾通道拒绝了请求（凭证错误、撤销、版本/能力不匹配等）。
    GuestPairingFailed,
    /// 共享目录请求被拒绝：路径是链接/重解析点、身份变化、确认请求失效，
    /// 或没有经过本地用户确认。没有写入或改变任何授权。
    SharedFolderRejected,
    /// P21b 停机一致性快照被阻断：机器未停机、安装未完成，或安装/运行进程事实
    /// 无法证明已退出。没有任何内容被写入。
    SnapshotBlocked,
    /// 快照复制/写入/发布失败（含空间不足、未完成时可重试）。未完成内容保留。
    SnapshotFailed,
    /// 快照副本与清单记录的摘要不一致，或副本不可读。快照不会被删除或覆盖。
    SnapshotVerifyFailed,
    /// 控制入口的取消请求与登记表里的运行不属于同一个客户端或同一次运行。
    /// 典型来源：A 受理的复制被 B 取消，或“观察”与“取消”之间运行已经结束并
    /// 开始了下一次。两者都不允许取消，且不会影响登记表里的当前运行。
    SnapshotNotOwned,
    /// 无损从列表移除/恢复被阻断：机器未停机、仍有活动会话/任务，或受管目录
    /// 身份/归属无法证明。没有改写任何文件。
    MachineRemovalBlocked,
    /// 永久删除预检或执行被阻断：路径归属、外部引用、任务/写入前提不成立，
    /// 或清理阶段未完成。已发生的可恢复状态保留在日志/现场中。
    MachineDeletionBlocked,
    /// 永久删除缺少本机用户对当前目标、修订与预检令牌的单独确认；没有删除
    /// 任何记录或文件。
    MachineDeletionConfirmationRequired,
    Internal,
}

impl ServiceErrorCode {
    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "TAOVM_APP_INVALID_REQUEST",
            Self::NotFound => "TAOVM_APP_NOT_FOUND",
            Self::NameConflict => "TAOVM_APP_NAME_CONFLICT",
            Self::StaleRevision => "TAOVM_APP_STALE_REVISION",
            Self::StaleGeneration => "TAOVM_APP_STALE_GENERATION",
            Self::InvalidState => "TAOVM_APP_INVALID_STATE",
            Self::LeaseConflict => "TAOVM_APP_LEASE_CONFLICT",
            Self::CapabilityUnverified => "TAOVM_APP_CAPABILITY_UNVERIFIED",
            Self::RuntimeUnavailable => "TAOVM_APP_RUNTIME_UNAVAILABLE",
            Self::NetworkUnsupported => "TAOVM_APP_NETWORK_UNSUPPORTED",
            Self::Storage => "TAOVM_APP_STORAGE",
            Self::StorageCorrupt => "TAOVM_APP_STORAGE_CORRUPT",
            Self::StorageBusy => "TAOVM_APP_STORAGE_BUSY",
            Self::EngineUnavailable => "TAOVM_APP_ENGINE_UNAVAILABLE",
            Self::EngineFailed => "TAOVM_APP_ENGINE_FAILED",
            Self::EngineProtocol => "TAOVM_APP_ENGINE_PROTOCOL",
            Self::EngineUnverified => "TAOVM_APP_ENGINE_UNVERIFIED",
            Self::ObservationRejected => "TAOVM_APP_OBSERVATION_REJECTED",
            Self::OperationInProgress => "TAOVM_APP_OPERATION_IN_PROGRESS",
            Self::Cancelled => "TAOVM_APP_CANCELLED",
            Self::HostProbeTimedOut => "TAOVM_APP_HOST_PROBE_TIMEOUT",
            Self::HostProbeFailed => "TAOVM_APP_HOST_PROBE_FAILED",
            Self::ImageLibraryUnavailable => "TAOVM_APP_IMAGE_UNAVAILABLE",
            Self::ImageRejected => "TAOVM_APP_IMAGE_REJECTED",
            Self::ImageDownloadFailed => "TAOVM_APP_IMAGE_DOWNLOAD_FAILED",
            Self::ImagePartialUnusable => "TAOVM_APP_IMAGE_PARTIAL_UNUSABLE",
            Self::ImageNotFound => "TAOVM_APP_IMAGE_NOT_FOUND",
            Self::ImageInUse => "TAOVM_APP_IMAGE_IN_USE",
            Self::ImageStaleBinding => "TAOVM_APP_IMAGE_STALE",
            Self::RuntimeSourceRejected => "TAOVM_APP_RUNTIME_SOURCE_REJECTED",
            Self::RuntimeImportFailed => "TAOVM_APP_RUNTIME_IMPORT_FAILED",
            Self::DisklessCheckFailed => "TAOVM_APP_DISKLESS_CHECK_FAILED",
            Self::RestorePreflightFailed => "TAOVM_APP_RESTORE_PREFLIGHT_FAILED",
            Self::RestorePrepareFailed => "TAOVM_APP_RESTORE_PREPARE_FAILED",
            Self::RestoreInstallAuthorizationRequired => {
                "TAOVM_APP_RESTORE_INSTALL_AUTHORIZATION_REQUIRED"
            }
            Self::WindowsInstallAuthorizationRequired => {
                "TAOVM_APP_WINDOWS_INSTALL_AUTHORIZATION_REQUIRED"
            }
            Self::WindowsInstallBlocked => "TAOVM_APP_WINDOWS_INSTALL_BLOCKED",
            Self::RestoreInstallBlocked => "TAOVM_APP_RESTORE_INSTALL_BLOCKED",
            Self::RestoreInstallFailed => "TAOVM_APP_RESTORE_INSTALL_FAILED",
            Self::ConsoleUnavailable => "TAOVM_APP_CONSOLE_UNAVAILABLE",
            Self::ConsoleInputRejected => "TAOVM_APP_CONSOLE_INPUT_REJECTED",
            Self::ConsoleCaptureFailed => "TAOVM_APP_CONSOLE_CAPTURE_FAILED",
            Self::SshRequestRejected => "TAOVM_APP_SSH_REQUEST_REJECTED",
            Self::KerminalOpenFailed => "TAOVM_APP_KERMINAL_OPEN_FAILED",
            Self::GuestNotRunning => "TAOVM_APP_GUEST_NOT_RUNNING",
            Self::GuestChannelUnavailable => "TAOVM_APP_GUEST_CHANNEL_UNAVAILABLE",
            Self::GuestPairingFailed => "TAOVM_APP_GUEST_PAIRING_FAILED",
            Self::SharedFolderRejected => "TAOVM_APP_SHARED_FOLDER_REJECTED",
            Self::SnapshotBlocked => "TAOVM_APP_SNAPSHOT_BLOCKED",
            Self::SnapshotFailed => "TAOVM_APP_SNAPSHOT_FAILED",
            Self::SnapshotVerifyFailed => "TAOVM_APP_SNAPSHOT_VERIFY_FAILED",
            Self::SnapshotNotOwned => "TAOVM_APP_SNAPSHOT_NOT_OWNED",
            Self::MachineRemovalBlocked => "TAOVM_APP_MACHINE_REMOVAL_BLOCKED",
            Self::MachineDeletionBlocked => "TAOVM_APP_MACHINE_DELETION_BLOCKED",
            Self::MachineDeletionConfirmationRequired => {
                "TAOVM_APP_MACHINE_DELETION_CONFIRMATION_REQUIRED"
            }
            Self::Internal => "TAOVM_APP_INTERNAL",
        }
    }
}

/// One failure as seen by the application API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceError {
    code: ServiceErrorCode,
    message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
    #[serde(default)]
    retryable: bool,
    /// 克隆在目标机器已建立后失败时，携带目标机器标识，供 UI/控制端定位
    /// 失败现场（不把它藏在只有磁盘才能读到的 journal 里）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_machine_id: Option<MachineId>,
}

impl ServiceError {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new(code: ServiceErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            retryable: false,
            target_machine_id: None,
        }
    }

    /// 附加可执行的下一步；错误消息本身不重复建议。
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// 标记是否可安全重试；不可逆失败不得标记为可重试。
    pub fn retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    /// 附加失败克隆已经创建出来的目标机器；调用方据此刷新并定位现场。
    pub fn with_target_machine(mut self, target: MachineId) -> Self {
        self.target_machine_id = Some(target);
        self
    }

    /// 失败克隆的目标机器；非克隆或尚未创建目标时为 `None`。
    pub fn target_machine(&self) -> Option<MachineId> {
        self.target_machine_id
    }

    /// 稳定错误码，调用方按码分支而不是解析消息。
    pub fn code(&self) -> ServiceErrorCode {
        self.code
    }

    /// 对外协议中的错误码，改名等同破坏兼容。
    pub fn wire_code(&self) -> &'static str {
        self.code.as_str()
    }

    /// 面向用户的中文说明；日志与 MCP 响应复用该文本。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 可执行的处理建议，没有建议时保持为空。
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// 告知调用方是否可安全重试，避免盲目重放不可逆操作。
    pub fn is_retryable(&self) -> bool {
        self.retryable
    }

    /// 取消错误统一构造，避免各层拼出不同分类。
    pub fn cancelled() -> Self {
        Self::new(ServiceErrorCode::Cancelled, "操作已取消")
            .with_hint("未写入任何更改；需要时重新发起")
    }

    /// 缺失记录统一错误；不返回空聚合让调用方误判。
    pub fn not_found(machine: impl fmt::Display) -> Self {
        Self::new(
            ServiceErrorCode::NotFound,
            format!("找不到虚拟机 {machine}"),
        )
        .with_hint("刷新列表；虚拟机可能已被移除，但磁盘与目录不会被自动删除")
    }

    /// 旧修订错误可重试，并提示先重新读取。
    pub fn stale_revision(current: u64) -> Self {
        Self::new(
            ServiceErrorCode::StaleRevision,
            format!("配置已被其他操作更新（当前修订 {current}）"),
        )
        .with_hint("重新读取虚拟机后再提交修改")
        .retryable(true)
    }
}

impl fmt::Display for ServiceError {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code.as_str(), self.message)?;
        if let Some(hint) = &self.hint {
            write!(formatter, "（{hint}）")?;
        }
        Ok(())
    }
}

impl Error for ServiceError {}

/// Map domain codes onto the service surface. Retryability is decided here so
/// every entry point gets the same answer.
impl From<DomainError> for ServiceError {
    /// 将底层错误映射为统一错误码，调用方只依赖稳定分类而不是消息文本。
    fn from(error: DomainError) -> Self {
        let code = match error.code() {
            DomainCode::StaleRevision => ServiceErrorCode::StaleRevision,
            DomainCode::StaleGeneration => ServiceErrorCode::StaleGeneration,
            DomainCode::LeaseConflict | DomainCode::LeaseMissing => ServiceErrorCode::LeaseConflict,
            DomainCode::InvalidTransition => ServiceErrorCode::InvalidState,
            DomainCode::ImmutableField | DomainCode::RequiresStopped => {
                ServiceErrorCode::InvalidState
            }
            DomainCode::ObservationRejected => ServiceErrorCode::ObservationRejected,
            DomainCode::CapabilityUnverified => ServiceErrorCode::CapabilityUnverified,
            DomainCode::RuntimeMissing
            | DomainCode::RuntimeUnknown
            | DomainCode::RuntimeNotVerified
            | DomainCode::RuntimeDuplicate
            | DomainCode::RuntimeLocked
            | DomainCode::RuntimeApiMismatch => ServiceErrorCode::RuntimeUnavailable,
            DomainCode::OperationMissing => ServiceErrorCode::NotFound,
            DomainCode::InvalidName | DomainCode::InvalidSpec | DomainCode::InvalidId => {
                ServiceErrorCode::InvalidRequest
            }
            DomainCode::UnsupportedGuest => ServiceErrorCode::InvalidRequest,
            DomainCode::InvalidResource
            | DomainCode::InvalidNetwork
            | DomainCode::InvalidShare
            | DomainCode::PendingInvalid => ServiceErrorCode::InvalidRequest,
            DomainCode::OperationTransition | DomainCode::OperationNotCancellable => {
                ServiceErrorCode::InvalidState
            }
            DomainCode::CorruptRecord => ServiceErrorCode::StorageCorrupt,
        };
        let retryable = matches!(
            code,
            ServiceErrorCode::StaleRevision | ServiceErrorCode::StaleGeneration
        );
        Self {
            code,
            message: error.message().to_owned(),
            hint: error.hint().map(str::to_owned),
            retryable,
            target_machine_id: None,
        }
    }
}

/// Storage failures are translated, never swallowed: a failed write must not look
/// like a completed one.
impl From<StoreError> for ServiceError {
    /// 将底层错误映射为统一错误码，调用方只依赖稳定分类而不是消息文本。
    fn from(error: StoreError) -> Self {
        let code = match error.code() {
            crate::ports::StoreErrorCode::Conflict => ServiceErrorCode::StaleRevision,
            crate::ports::StoreErrorCode::NotFound => ServiceErrorCode::NotFound,
            crate::ports::StoreErrorCode::DuplicateName => ServiceErrorCode::NameConflict,
            crate::ports::StoreErrorCode::DuplicateEntry
            | crate::ports::StoreErrorCode::InvalidValue => ServiceErrorCode::InvalidRequest,
            crate::ports::StoreErrorCode::Cancelled => ServiceErrorCode::Cancelled,
            crate::ports::StoreErrorCode::Busy => ServiceErrorCode::StorageBusy,
            crate::ports::StoreErrorCode::Corrupt => ServiceErrorCode::StorageCorrupt,
            crate::ports::StoreErrorCode::IncompatibleFormat => ServiceErrorCode::StorageCorrupt,
            crate::ports::StoreErrorCode::UnsafePath => ServiceErrorCode::Storage,
            crate::ports::StoreErrorCode::ForeignData => ServiceErrorCode::Storage,
            crate::ports::StoreErrorCode::Io => ServiceErrorCode::Storage,
            crate::ports::StoreErrorCode::Internal => ServiceErrorCode::Internal,
        };
        Self {
            code,
            message: error.message().to_owned(),
            hint: error.hint().map(str::to_owned),
            // A CAS conflict is not transient at the storage layer but is
            // retryable after re-reading the latest machine record.
            retryable: error.is_transient()
                || matches!(
                    code,
                    ServiceErrorCode::StaleRevision | ServiceErrorCode::StorageBusy
                ),
            target_machine_id: None,
        }
    }
}

impl From<EngineError> for ServiceError {
    /// 将底层错误映射为统一错误码，调用方只依赖稳定分类而不是消息文本。
    fn from(error: EngineError) -> Self {
        let code = match error.code() {
            crate::ports::EngineErrorCode::Unavailable => ServiceErrorCode::EngineUnavailable,
            crate::ports::EngineErrorCode::Failed => ServiceErrorCode::EngineFailed,
            crate::ports::EngineErrorCode::Protocol => ServiceErrorCode::EngineProtocol,
            crate::ports::EngineErrorCode::Rejected => ServiceErrorCode::ObservationRejected,
            // Not retryable on its own: repeating the query without new evidence
            // would return the same answer, so the caller must offer the explicit
            // recovery entry instead of a silent retry loop.
            crate::ports::EngineErrorCode::Unverified => ServiceErrorCode::EngineUnverified,
        };
        Self {
            code,
            message: error.message().to_owned(),
            hint: error.hint().map(str::to_owned),
            retryable: matches!(code, ServiceErrorCode::EngineUnavailable),
            target_machine_id: None,
        }
    }
}

/// Whether two errors describe the same failure category. Used by tests to
/// assert on classification without matching the rendered Chinese message.
pub fn same_code(error: &ServiceError, code: ServiceErrorCode) -> bool {
    error.code() == code
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_domain::{DomainError, ErrorCode};

    /// Stale revisions and generations are retryable; a lease conflict is not.
    #[test]
    fn domain_errors_map_to_stable_codes() {
        let stale = ServiceError::from(DomainError::new(ErrorCode::StaleRevision, "旧修订"));
        assert_eq!(stale.code(), ServiceErrorCode::StaleRevision);
        assert!(stale.is_retryable());

        let lease = ServiceError::from(DomainError::new(ErrorCode::LeaseConflict, "占用"));
        assert_eq!(lease.code(), ServiceErrorCode::LeaseConflict);
        assert!(!lease.is_retryable());

        let fake = ServiceError::from(DomainError::new(
            ErrorCode::ObservationRejected,
            "无引擎观测",
        ));
        assert_eq!(fake.code(), ServiceErrorCode::ObservationRejected);
    }

    /// Storage corruption is never retryable and never presented as a transient
    /// I/O hiccup; the user must be told data needs inspection.
    #[test]
    fn storage_errors_keep_their_category() {
        let corrupt = ServiceError::from(StoreError::new(
            crate::ports::StoreErrorCode::Corrupt,
            "记录损坏",
        ));
        assert_eq!(corrupt.code(), ServiceErrorCode::StorageCorrupt);
        assert!(!corrupt.is_retryable());

        let busy = ServiceError::from(
            StoreError::new(crate::ports::StoreErrorCode::Busy, "数据库忙").transient(),
        );
        assert_eq!(busy.code(), ServiceErrorCode::StorageBusy);
        assert!(busy.is_retryable());

        // A CAS conflict is retryable through re-read even though the store does
        // not mark it as a transient I/O condition.
        let conflict = ServiceError::from(StoreError::new(
            crate::ports::StoreErrorCode::Conflict,
            "修订冲突",
        ));
        assert_eq!(conflict.code(), ServiceErrorCode::StaleRevision);
        assert!(conflict.is_retryable());
    }
}
