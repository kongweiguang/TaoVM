// @author kongweiguang
//!
//! Error surface for the downloader.
//!
//! Two rules shape this module:
//!
//! 1. A failure that can be resumed must stay distinguishable from a failure
//!    that means the bytes on disk are unusable. The image library decides
//!    between "continue download" and "start over" from the error alone.
//! 2. No message may contain a URL, a query string, an `Authorization` value or
//!    any other header value. Signed image links carry their permission in the
//!    query string, so echoing an error the way `reqwest` formats one would
//!    write a credential into a log. Every detail string here is either a fixed
//!    phrase or a number produced by this crate.

use std::fmt;
use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Result alias used by the whole crate.
pub type Result<T> = std::result::Result<T, DownloadError>;

/// Phase of an HTTP exchange, used to report a transport failure.
///
/// The stages are separate because the caller's recovery differs: a connect
/// failure is usually retried later, while a body failure on a partial file is
/// resumed from the bytes that already arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpStage {
    /// Opening the TLS/TCP connection. Name resolution failures are reported
    /// here as well, because `reqwest` exposes them through the same category and
    /// a separate stage would not change the caller's recovery.
    Connect,
    /// Waiting for the response headers.
    Headers,
    /// Reading the response body.
    Body,
}

impl HttpStage {
    /// Stable lower-case name used in messages and by callers that log stages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Headers => "headers",
            Self::Body => "body",
        }
    }
}

impl fmt::Display for HttpStage {
    /// Uses the same lower-case word as [`HttpStage::as_str`] so a stage is
    /// spelled identically in a message, a log and the UI.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Every failure the downloader can report.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DownloadError {
    /// The source URL violates the transport or credential policy. The reason
    /// is a fixed phrase so a rejected URL is never echoed back.
    #[error("invalid download source: {reason}")]
    InvalidSource {
        /// Fixed explanation of the violated rule.
        reason: &'static str,
    },

    /// A redirect hop points at an address the policy refuses to dial.
    #[error("redirect refused: {reason}")]
    ForbiddenTarget {
        /// Fixed explanation of the violated rule.
        reason: &'static str,
    },

    /// The redirect chain exceeded the configured limit.
    #[error("redirect limit of {limit} hops exceeded")]
    TooManyRedirects {
        /// Configured hop limit.
        limit: u32,
    },

    /// The requested path cannot be used as a download target.
    #[error("unsafe download target {path}: {reason}")]
    UnsafeTarget {
        /// Rejected path.
        path: PathBuf,
        /// Fixed explanation of the violated rule.
        reason: &'static str,
    },

    /// The final file name is already taken. Nothing was written or replaced.
    #[error("target already exists and is never overwritten: {path}")]
    TargetExists {
        /// Existing target path.
        path: PathBuf,
    },

    /// The target directory is (or resolves inside) a reserved product directory.
    ///
    /// The image library reserves its own data root: a download there would mix
    /// temporary files with the catalog, machine directories and managed copies.
    /// The check runs before any network access and on the canonical path, so a
    /// link or short-name alias of the data root is refused as well.
    #[error("target directory is reserved by the product: {path}")]
    TargetReserved {
        /// Rejected target directory or the reserved root it resolves to.
        path: PathBuf,
    },

    /// A recovery copy could not be created without overwriting.
    #[error("cannot preserve the partial file without overwriting: {path}")]
    PreserveUnsupported {
        /// Path that was already taken.
        path: PathBuf,
    },

    /// The target filesystem does not support hard links, so the downloader
    /// cannot publish atomically without a replace-capable rename. The partial
    /// file is kept and nothing is published.
    #[error("target filesystem cannot publish without overwriting: {path}")]
    PublishUnsupported {
        /// Final path that could not be published.
        path: PathBuf,
    },

    /// Another process or task holds the partial file of this target.
    #[error("another download is already writing {path}")]
    Busy {
        /// Locked partial file.
        path: PathBuf,
    },

    /// A partial file exists but its sidecar is missing, unreadable or belongs to
    /// a different source. The bytes are left untouched because this request
    /// cannot prove they are its own; the caller must choose another name or
    /// supply the original source.
    #[error("partial file at {path} cannot be proven to belong to this source")]
    PartialForeign {
        /// Partial file that was left untouched.
        path: PathBuf,
    },

    /// The sidecar names this source, but the bytes on disk no longer match the
    /// saved prefix digest or length. The partial is kept, never published and
    /// never deleted: a local replacement must not be continued or erased.
    #[error("partial file at {path} changed since the saved prefix")]
    PartialChanged {
        /// Partial file whose bytes no longer match its checkpoint.
        path: PathBuf,
    },

    /// A filesystem operation failed.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying operating-system error.
        #[source]
        source: io::Error,
    },

    /// The server answered with an unusable status or framing.
    #[error("HTTP {stage} failure: {detail}")]
    Http {
        /// Stage in which the response was rejected.
        stage: HttpStage,
        /// Status code when one was received.
        status: Option<u16>,
        /// Fixed explanation; never a URL or a header value. The type is
        /// `&'static str` so no response text can be formatted into it by
        /// accident.
        detail: &'static str,
    },

    /// A connect or read deadline expired. The partial file is kept.
    #[error("{stage} timed out after {millis} ms")]
    Timeout {
        /// Stage that timed out.
        stage: HttpStage,
        /// Configured deadline in milliseconds.
        millis: u64,
    },

    /// The content is larger than the policy allows.
    #[error("content exceeds the {limit} byte limit")]
    TooLarge {
        /// Configured limit.
        limit: u64,
        /// Size observed from headers or from written bytes.
        observed: Option<u64>,
    },

    /// A `206` response could not be proven to continue the partial file.
    #[error("range response is not usable: {reason}")]
    RangeMismatch {
        /// Fixed explanation of the violated rule.
        reason: &'static str,
    },

    /// The body ended before the declared length. The partial file is kept.
    #[error("download ended after {received} bytes")]
    Incomplete {
        /// Bytes present in the partial file.
        received: u64,
        /// Expected total when it was known.
        expected: Option<u64>,
    },

    /// The volume has less free space than the transfer needs plus the reserve.
    #[error(
        "insufficient disk space: {required} bytes required, {available} available, {reserve} reserved"
    )]
    InsufficientDisk {
        /// Needed bytes including the reserve.
        required: u64,
        /// Free bytes reported by the volume.
        available: u64,
        /// Reserve the policy keeps free for the rest of the system.
        reserve: u64,
    },

    /// A caller-supplied SHA-256 is not 64 hexadecimal characters.
    #[error("the expected SHA-256 is not 64 hexadecimal characters")]
    DigestInvalid,

    /// The optional trusted digest did not match. The partial file was removed
    /// and nothing was published, because these bytes must not become a
    /// reference in the image library.
    #[error("SHA-256 mismatch: expected {expected}, got {actual}")]
    DigestMismatch {
        /// Digest supplied by the caller.
        expected: String,
        /// Digest computed from the received bytes.
        actual: String,
    },

    /// Cancellation was requested. The partial file and its metadata are kept.
    #[error("download cancelled; partial data is kept for resume")]
    Cancelled,

    /// The policy contains a value this implementation refuses to run with.
    #[error("invalid download policy: {reason}")]
    InvalidPolicy {
        /// Fixed explanation of the violated rule.
        reason: &'static str,
    },

    /// An invariant of this crate failed. Not caused by the network or the disk.
    #[error("internal download failure: {reason}")]
    Internal {
        /// Fixed explanation.
        reason: &'static str,
    },
}

impl DownloadError {
    /// Stable error code for the UI and the manager, following the
    /// `TAOVM_*` convention used by the rest of the product.
    ///
    /// Codes exist so the interface can show a recovery affordance without
    /// matching on message text.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidSource { .. } => "TAOVM_DOWNLOAD_INVALID_SOURCE",
            Self::ForbiddenTarget { .. } => "TAOVM_DOWNLOAD_FORBIDDEN_TARGET",
            Self::TooManyRedirects { .. } => "TAOVM_DOWNLOAD_TOO_MANY_REDIRECTS",
            Self::UnsafeTarget { .. } => "TAOVM_DOWNLOAD_UNSAFE_TARGET",
            Self::TargetExists { .. } => "TAOVM_DOWNLOAD_TARGET_EXISTS",
            Self::TargetReserved { .. } => "TAOVM_DOWNLOAD_TARGET_RESERVED",
            Self::PreserveUnsupported { .. } => "TAOVM_DOWNLOAD_PRESERVE_UNSUPPORTED",
            Self::PublishUnsupported { .. } => "TAOVM_DOWNLOAD_PUBLISH_UNSUPPORTED",
            Self::Busy { .. } => "TAOVM_DOWNLOAD_BUSY",
            Self::PartialForeign { .. } => "TAOVM_DOWNLOAD_PARTIAL_FOREIGN",
            Self::PartialChanged { .. } => "TAOVM_DOWNLOAD_PARTIAL_CHANGED",
            Self::Io { .. } => "TAOVM_DOWNLOAD_IO",
            Self::Http { .. } => "TAOVM_DOWNLOAD_HTTP",
            Self::Timeout { .. } => "TAOVM_DOWNLOAD_TIMEOUT",
            Self::TooLarge { .. } => "TAOVM_DOWNLOAD_TOO_LARGE",
            Self::RangeMismatch { .. } => "TAOVM_DOWNLOAD_RANGE_MISMATCH",
            Self::Incomplete { .. } => "TAOVM_DOWNLOAD_INCOMPLETE",
            Self::InsufficientDisk { .. } => "TAOVM_DOWNLOAD_INSUFFICIENT_DISK",
            Self::DigestInvalid => "TAOVM_DOWNLOAD_DIGEST_INVALID",
            Self::DigestMismatch { .. } => "TAOVM_DOWNLOAD_DIGEST_MISMATCH",
            Self::Cancelled => "TAOVM_DOWNLOAD_CANCELLED",
            Self::InvalidPolicy { .. } => "TAOVM_DOWNLOAD_INVALID_POLICY",
            Self::Internal { .. } => "TAOVM_DOWNLOAD_INTERNAL",
        }
    }

    /// Returns the HTTP status code when the failure came from a response.
    ///
    /// The message itself stays generic on purpose: it is built only from fixed
    /// phrases, while the numeric code is structured data the interface can show
    /// next to the error without the crate ever formatting request text.
    #[must_use]
    pub const fn http_status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } => *status,
            _ => None,
        }
    }

    /// Reports whether calling `download` again with the same request can make
    /// progress from the bytes already on disk.
    ///
    /// Only transport and cancellation failures qualify. A rejected target, a
    /// range violation or a digest mismatch means the partial state must not be
    /// trusted, so the UI must not offer "continue" for those.
    #[must_use]
    pub const fn is_resumable(&self) -> bool {
        match self {
            Self::Cancelled | Self::Incomplete { .. } | Self::Timeout { .. } => true,
            Self::Http { stage, .. } => matches!(stage, HttpStage::Body),
            _ => false,
        }
    }
}
