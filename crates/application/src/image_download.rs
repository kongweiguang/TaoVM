// @author kongweiguang

//! Image download read model and worker contract.
//!
//! This module keeps the download vocabulary in the application layer so the
//! view never links the HTTPS client and so a future CLI/MCP entry can drive the
//! same use case. Two product rules shape the types:
//!
//! * **The URL is user input, not a credential and not official evidence.** It is
//!   kept only in memory for the duration of a task. Nothing here is
//!   `Serialize`, so a request cannot be written to the catalog, preferences or a
//!   log by accident; every user-visible address goes through
//!   [`redacted_source`], which drops user information, the query string and the
//!   fragment. TaoVM never sends an `Authorization` header and never asks for an
//!   Apple ID or any other official credential.
//! * **A download is never a success by itself.** The outcome names the verified
//!   bytes and the catalog import separately. A paused or cancelled run carries
//!   no import result, so the table cannot show a half file as an image.
//!
//! The actual transfer, path validation and size limit live in the
//! `taovm-download` adapter; the manager maps its progress and failures onto
//! these plain values.

use crate::image::{ImageImportResult, ImageRecord};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

/// Hard upper bound for one image download (32 GiB).
///
/// It matches the downloader's default and is not user-raisable: a macOS IPSW or
/// a Windows ISO fits comfortably, while a hostile or mistaken response is
/// refused before it can fill the volume. The UI shows this number instead of
/// offering a field that could silently change it.
pub const IMAGE_DOWNLOAD_MAX_BYTES: u64 = 32 * 1024 * 1024 * 1024;

/// Smallest accepted speed limit (64 KiB/s).
///
/// Below this a system image would never finish; the value is a typo guard, not
/// a promise that the transfer finishes quickly.
pub const MIN_DOWNLOAD_RATE: u64 = 64 * 1024;

/// Largest accepted speed limit (1 GiB/s), effectively "faster than any link".
pub const MAX_DOWNLOAD_RATE: u64 = 1024 * 1024 * 1024;

/// One reviewed throughput choice. The UI renders these labels and never
/// invents its own numbers, so the displayed pace is the enforced pace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadRatePreset {
    /// Short Chinese label for the segmented control.
    pub label: &'static str,
    /// Bytes per second, or `None` for "no artificial limit".
    pub bytes_per_second: Option<u64>,
}

/// Available pacing presets. Unlimited is the default because a fixed default
/// would slow down every user who never asked for a cap.
pub const DOWNLOAD_RATE_PRESETS: [DownloadRatePreset; 4] = [
    DownloadRatePreset {
        label: "不限速",
        bytes_per_second: None,
    },
    DownloadRatePreset {
        label: "2 MB/s",
        bytes_per_second: Some(2_000_000),
    },
    DownloadRatePreset {
        label: "5 MB/s",
        bytes_per_second: Some(5_000_000),
    },
    DownloadRatePreset {
        label: "10 MB/s",
        bytes_per_second: Some(10_000_000),
    },
];

/// A user-initiated HTTPS download request.
///
/// `Debug` is implemented by hand because the default derive would print the
/// full URL, including a signed query string, into a panic message or a log.
#[derive(Clone, PartialEq, Eq)]
pub struct ImageDownloadRequest {
    /// HTTPS source typed or pasted by the user.
    pub url: String,
    /// Existing directory the user selected. The downloader refuses links,
    /// missing directories and parent traversal.
    pub directory: String,
    /// Final file name, one plain path component. Deriving it from the URL is a
    /// convenience only; the user can edit it and the adapter validates it again.
    pub file_name: String,
    /// Optional SHA-256 copied from the vendor. A mismatch publishes nothing and
    /// removes the partial file; it never upgrades the image to "official".
    pub expected_sha256: Option<String>,
    /// Optional throughput cap in bytes per second.
    pub speed_limit_bytes_per_second: Option<u64>,
    /// Whether a completed IPSW should be imported after the transfer. ISO and
    /// other formats are always download-only; the view disables the option and
    /// says so before the transfer starts.
    pub import_after_download: bool,
    /// Whether a verified IPSW is copied into the managed image directory before
    /// it is imported. Only meaningful together with `import_after_download`.
    pub managed_copy: bool,
}

impl ImageDownloadRequest {
    /// Builds a request with no expected digest and no speed limit.
    pub fn new(
        url: impl Into<String>,
        directory: impl Into<String>,
        file_name: impl Into<String>,
    ) -> Self {
        Self {
            url: url.into(),
            directory: directory.into(),
            file_name: file_name.into(),
            expected_sha256: None,
            speed_limit_bytes_per_second: None,
            import_after_download: true,
            managed_copy: false,
        }
    }

    /// Adds an optional expected digest (trimmed later by the adapter).
    #[must_use]
    pub fn with_expected_sha256(mut self, digest: Option<String>) -> Self {
        self.expected_sha256 = digest.filter(|value| !value.trim().is_empty());
        self
    }

    /// Adds an optional speed limit.
    #[must_use]
    pub fn with_speed_limit(mut self, bytes_per_second: Option<u64>) -> Self {
        self.speed_limit_bytes_per_second = bytes_per_second;
        self
    }

    /// Selects automatic import for a completed IPSW (default true).
    #[must_use]
    pub fn with_import_after_download(mut self, import: bool) -> Self {
        self.import_after_download = import;
        self
    }

    /// Selects an explicit managed copy before import (default false).
    #[must_use]
    pub fn with_managed_copy(mut self, managed: bool) -> Self {
        self.managed_copy = managed;
        self
    }

    /// Validates the fields the view can get wrong before any worker starts.
    ///
    /// These are pure checks only. The adapter repeats everything that needs the
    /// filesystem and the URL parser; doing the cheap part here means a typo is
    /// reported next to the field instead of after a network attempt. Messages
    /// are Chinese and never echo the URL.
    pub fn validate(&self) -> Result<(), String> {
        let url = self.url.trim();
        if url.is_empty() {
            return Err("下载地址为空".to_owned());
        }
        if url.chars().any(char::is_control) {
            return Err("下载地址包含控制字符".to_owned());
        }
        if !url
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        {
            return Err("只接受 HTTPS 地址；明文 HTTP 不会被下载".to_owned());
        }
        let directory = self.directory.trim();
        if directory.is_empty() {
            return Err("未选择保存文件夹".to_owned());
        }
        if !Path::new(directory).is_absolute() {
            return Err("保存路径必须是绝对路径".to_owned());
        }
        let file_name = self.file_name.trim();
        if file_name.is_empty() {
            return Err("文件名为空".to_owned());
        }
        if file_name.contains('/') || file_name.contains('\\') {
            return Err("文件名只能是一个文件名，不能包含路径分隔符".to_owned());
        }
        if file_name == "." || file_name == ".." {
            return Err("文件名不能是 . 或 ..".to_owned());
        }
        if file_name.chars().any(char::is_control) {
            return Err("文件名包含控制字符".to_owned());
        }
        if let Some(expected) = self
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let valid =
                expected.len() == 64 && expected.bytes().all(|byte| byte.is_ascii_hexdigit());
            if !valid {
                return Err("期望的 SHA-256 必须是 64 位十六进制".to_owned());
            }
        }
        if let Some(rate) = self.speed_limit_bytes_per_second
            && !(MIN_DOWNLOAD_RATE..=MAX_DOWNLOAD_RATE).contains(&rate)
        {
            return Err(format!(
                "限速需在 {} 到 {} 字节/秒之间，或选择不限速",
                MIN_DOWNLOAD_RATE, MAX_DOWNLOAD_RATE
            ));
        }
        if self.managed_copy && !self.import_after_download {
            return Err("托管复制只在自动入库时可用；取消自动入库时请同时取消托管复制".to_owned());
        }
        Ok(())
    }

    /// The source host with no user information, query or fragment, for a
    /// confirmation dialog. Returns a fixed placeholder when the input is not a
    /// URL, so a malformed paste cannot be echoed into the UI.
    pub fn redacted_source(&self) -> String {
        redacted_source(&self.url)
    }
}

impl fmt::Debug for ImageDownloadRequest {
    /// Prints a redacted source instead of the raw URL. A signed image link can
    /// carry its permission in the query string, so a debug print must never be
    /// able to leak it into a log or a bug report.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ImageDownloadRequest")
            .field("source", &redacted_source(&self.url))
            .field("directory", &self.directory)
            .field("file_name", &self.file_name)
            .field("expected_sha256", &self.expected_sha256)
            .field(
                "speed_limit_bytes_per_second",
                &self.speed_limit_bytes_per_second,
            )
            .field("import_after_download", &self.import_after_download)
            .field("managed_copy", &self.managed_copy)
            .finish()
    }
}

/// Renders a URL as `scheme://host/…`, dropping credentials, query and fragment.
///
/// The query string is where signed links keep their permission, so it is never
/// shown, logged or persisted. A value that does not look like an absolute URL,
/// or whose authority contains control characters, is replaced by a fixed
/// placeholder rather than partially echoed.
pub fn redacted_source(url: &str) -> String {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "（地址已隐藏）".to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // User information is everything before the last `@` in the authority; the
    // host is what remains. `rsplit_once` matches URL semantics for a password
    // that itself contains `@`.
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host.is_empty()
        || host.chars().count() > 120
        || host.chars().any(char::is_control)
        || host.chars().any(char::is_whitespace)
    {
        return "（地址已隐藏）".to_owned();
    }
    format!("{}://{host}/…", scheme.to_ascii_lowercase())
}

/// Suggests a file name from the URL path's last segment.
///
/// This is a convenience for the visible field, not a trust decision: the name is
/// validated again by the downloader (one plain component, no reserved device
/// names, no trailing dot/space), and the final file is still identified by its
/// content. `None` means the URL has no usable last segment, and the user must
/// type a name.
pub fn suggested_file_name(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (_, rest) = trimmed.split_once("://")?;
    let path_start = rest.find('/')?;
    let path = rest[path_start..]
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    let name = path.rsplit('/').next().unwrap_or_default();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    if name.chars().count() > 200
        || name.chars().any(char::is_control)
        || name.chars().any(|character| character.is_whitespace())
    {
        return None;
    }
    Some(name.to_owned())
}

/// Phase of a download or its follow-up import.
///
/// `Rehashing` is separate from `Transferring` because resuming a partial file
/// first re-reads that prefix, and showing it as network progress would misreport
/// activity. `Importing` covers the automatic catalog step, so the task card
/// cannot imply "finished" before the reference exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageDownloadPhase {
    Preparing,
    Rehashing,
    Connecting,
    Transferring,
    Finalizing,
    Publishing,
    CheckingExisting,
    Copying,
    CopyVerifying,
    CopyPublishing,
    Inspecting,
    Hashing,
    Committing,
    Verifying,
}

impl ImageDownloadPhase {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Preparing => "准备下载",
            Self::Rehashing => "核对已有临时文件",
            Self::Connecting => "连接服务器",
            Self::Transferring => "传输数据",
            Self::Finalizing => "校验摘要",
            Self::Publishing => "发布文件",
            Self::CheckingExisting => "核对已有文件",
            Self::Copying => "复制到托管目录",
            Self::CopyVerifying => "校验托管副本",
            Self::CopyPublishing => "发布托管副本",
            Self::Inspecting => "识别镜像内容",
            Self::Hashing => "计算 SHA-256",
            Self::Committing => "写入镜像库",
            Self::Verifying => "重新校验内容",
        }
    }
}

/// One bounded download observation.
///
/// `processed` is the byte position in the final file, so a resumed run starts at
/// the partial length. `total` is present only when the origin declared it; the UI
/// must show the phase instead of a fabricated percentage otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDownloadProgress {
    pub phase: ImageDownloadPhase,
    pub processed: u64,
    pub total: Option<u64>,
}

impl ImageDownloadProgress {
    /// Builds one observation with an explicit phase and byte counter.
    pub const fn new(phase: ImageDownloadPhase, processed: u64, total: Option<u64>) -> Self {
        Self {
            phase,
            processed,
            total,
        }
    }

    /// Percentage in 0..=100, or `None` when the phase has no known total.
    pub fn percent(self) -> Option<u8> {
        let total = self.total.filter(|total| *total > 0)?;
        let percent = self.processed.saturating_mul(100) / total;
        Some(u8::try_from(percent.min(100)).unwrap_or(100))
    }
}

/// Receives bounded progress from the download worker. Called on that worker, so
/// implementations must not block or touch a window.
pub trait ImageDownloadObserver: Send + Sync {
    /// Receives one bounded observation. Called on the worker thread, so it must
    /// not block, allocate an unbounded buffer or touch a window.
    fn observe(&self, progress: ImageDownloadProgress);
}

/// No-op observer for CLI/tests; progress is optional, success is not.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopDownloadObserver;

impl ImageDownloadObserver for NoopDownloadObserver {
    fn observe(&self, _progress: ImageDownloadProgress) {}
}

/// Published download facts. The URL is deliberately absent: the file path,
/// digest and size are what the library and the task card need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDownloadSummary {
    pub path: String,
    pub size_bytes: u64,
    /// Lower-case SHA-256 of the published bytes.
    pub sha256: String,
    /// Whether a caller-supplied digest was compared and matched.
    pub digest_verified: bool,
    /// Length of the partial file when the body started.
    pub resumed_from: u64,
    /// Complete length when the origin declared one.
    pub total: Option<u64>,
    /// Whether an explicit managed copy was requested for this transfer.
    #[serde(default)]
    pub managed_copy: bool,
    /// Verified managed path when the copy succeeded; `None` otherwise.
    #[serde(default)]
    pub managed_path: Option<String>,
}

/// Result of one download attempt.
///
/// `Completed` carries the catalog import result, so "downloaded" and "in the
/// library" are the same observation; a pause or cancellation never carries an
/// import, which keeps a partial file from appearing as an image. `DownloadOnly`
/// is the explicit answer for a non-IPSW or a user who turned automatic import
/// off: the bytes are published but no catalog row exists. `Reused` reports that
/// a known digest already had a usable local file or library row, so the transfer
/// was skipped. The large payloads are boxed because the outcome is moved once per
/// task while the other variants are tiny.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageDownloadOutcome {
    Completed(Box<CompletedImageDownload>),
    /// Published but deliberately not imported. The summary says where it is.
    DownloadOnly {
        summary: Box<ImageDownloadSummary>,
        reason: DownloadOnlyReason,
    },
    /// A known digest was found locally; nothing was transferred.
    Reused {
        record: Box<ImageRecord>,
        reason: DownloadReuseReason,
        /// User-facing explanation, possibly naming the retained download path.
        note: String,
    },
    /// The user paused. `partial_bytes` is what stays on disk for the next run.
    Paused {
        partial_bytes: u64,
    },
    /// The user cancelled and the partial files were confirmed removed.
    Cancelled,
}

/// Why a verified file was not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadOnlyReason {
    /// Automatic import supports Apple IPSW only; the file name says otherwise.
    NotIpsw,
    /// The user explicitly turned automatic import off.
    UserChosen,
    /// The target already existed with the known digest, so it was verified but
    /// not transferred. It is not imported when the format is unsupported or the
    /// user turned automatic import off.
    ExistingFileVerified,
}

/// Which local evidence let a known digest skip the transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadReuseReason {
    /// The library already had the content with a present file.
    LibraryContent,
    /// The chosen target already existed and its digest matched.
    ExistingFile,
    /// The transfer finished, but the library already had the content.
    DownloadedContent,
    /// The managed directory already had a verified copy.
    ManagedContent,
}

/// Stat-only state of a partial download, used by the pause/cancel entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDownloadStatus {
    pub partial_bytes: u64,
    /// True only when the sidecar proves the partial belongs to the pasted link.
    pub belongs_to_source: bool,
    /// True only when the bytes up to the checkpoint match the saved
    /// length/digest. A crash tail after the checkpoint does not clear it; a
    /// replaced prefix does, and then the bytes are never resumed or deleted.
    pub prefix_intact: bool,
    /// True when a validator exists and the prefix is intact, so continuing can
    /// use `Range`.
    pub resumable: bool,
    /// Bytes written after the last checkpoint. After a hard kill this is the
    /// bounded tail that the next attempt re-fetches from the checkpoint; it is
    /// never truncated, and the UI explains that those bytes are re-downloaded.
    #[serde(default)]
    pub tail_bytes: u64,
}

/// Files preserved under recovery names by the explicit "keep and save aside"
/// action. Paths are user-visible; no URL, query or credential is included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreservedDownload {
    /// New path of the partial file, when one existed.
    pub part_path: Option<String>,
    /// New path of the resume sidecar, when one existed.
    pub meta_path: Option<String>,
    /// Size of the preserved partial in bytes.
    pub bytes: u64,
}

/// A paused download remembered across a restart.
///
/// The URL, speed limit and every credential are deliberately absent: the user
/// must paste the same link again. The expected digest is persisted because it is
/// a user verification gate, not a credential; losing it would let a resumed
/// transfer bypass the check. The record only identifies the target and how to
/// restore the panel; deleting the partial still requires
/// [`ImageDownloadStatus::belongs_to_source`] from the pasted link and an intact
/// prefix from the sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PausedDownload {
    pub directory: String,
    pub file_name: String,
    pub partial_bytes: u64,
    /// Unix seconds; only used to order and deduplicate entries.
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default = "default_true")]
    pub import_after_download: bool,
    #[serde(default)]
    pub managed_copy: bool,
    /// Optional user expectation, persisted so a restart cannot silently drop the
    /// verification gate. It is a checksum, not a credential or URL.
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

impl PausedDownload {
    /// Builds the persisted record from the in-memory request.
    ///
    /// The URL is deliberately not copied. The optional expected digest is kept
    /// because it is a user verification gate: losing it on restart would let a
    /// resumed transfer import content the user had rejected. Only a syntactically
    /// complete lower-case/upper-case hex value is retained; callers already
    /// validated it before the download started.
    pub fn from_request(
        request: &ImageDownloadRequest,
        partial_bytes: u64,
        updated_at: i64,
    ) -> Self {
        let expected_sha256 = request
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .map(|value| value.to_ascii_lowercase());
        Self {
            directory: request.directory.trim().to_owned(),
            file_name: request.file_name.trim().to_owned(),
            partial_bytes,
            updated_at,
            import_after_download: request.import_after_download,
            managed_copy: request.managed_copy,
            expected_sha256,
        }
    }

    /// Whether two entries describe the same target file.
    pub fn same_target(&self, directory: &str, file_name: &str) -> bool {
        self.directory.eq_ignore_ascii_case(directory) && self.file_name == file_name
    }
}

/// Default for a remembered pause; older preference files had no field.
fn default_true() -> bool {
    true
}

/// Current Unix seconds for the pause record. Kept here so the view does not need
/// a second time source and the value stays presentation-only.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

/// Verified bytes plus the committed catalog reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletedImageDownload {
    pub summary: ImageDownloadSummary,
    pub import: ImageImportResult,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signed query string must never survive into a user-visible or logged
    /// form, and user information in the URL must not be echoed either.
    #[test]
    fn redaction_drops_query_credentials_and_fragment() {
        assert_eq!(
            redacted_source("https://updates.example.com/a/b.ipsw?token=secret#part"),
            "https://updates.example.com/…"
        );
        assert_eq!(
            redacted_source("https://user:secret@updates.example.com/a.ipsw"),
            "https://updates.example.com/…"
        );
        assert_eq!(
            redacted_source("https://updates.example.com"),
            "https://updates.example.com/…"
        );
        assert_eq!(redacted_source("not a url"), "（地址已隐藏）");
        assert_eq!(
            redacted_source("https://exa\u{0}mple.com/a"),
            "（地址已隐藏）"
        );
        assert!(!redacted_source("https://a.example/x?token=1").contains("token"));
    }

    /// The suggestion only reads the path's last segment; it must not be used to
    /// derive version information and must reject an empty or traversal tail.
    #[test]
    fn file_name_suggestion_reads_the_path_tail_only() {
        assert_eq!(
            suggested_file_name("https://example.com/ipsw/UniversalMac_27.2.1.ipsw?sig=1"),
            Some("UniversalMac_27.2.1.ipsw".to_owned())
        );
        assert_eq!(suggested_file_name("https://example.com/"), None);
        assert_eq!(suggested_file_name("https://example.com"), None);
        assert_eq!(suggested_file_name("https://example.com/a/.."), None);
        assert_eq!(
            suggested_file_name("https://example.com/a/%20.ipsw"),
            Some("%20.ipsw".to_owned())
        );
    }

    /// Validation is pure and must reject non-HTTPS, relative paths and bad
    /// digests before any worker thread or network socket exists.
    #[test]
    fn request_validation_rejects_unsafe_inputs() {
        let base = ImageDownloadRequest::new("https://example.com/a.ipsw", "D:\\images", "a.ipsw");
        assert!(base.validate().is_ok());

        for url in [
            "http://example.com/a.ipsw",
            "ftp://example.com/a.ipsw",
            "",
            "https://exa\u{0}mple.com/a.ipsw",
        ] {
            let request = ImageDownloadRequest {
                url: url.to_owned(),
                ..base.clone()
            };
            assert!(
                request.validate().is_err(),
                "expected rejection for {url:?}"
            );
        }
        let relative = ImageDownloadRequest {
            directory: "images".to_owned(),
            ..base.clone()
        };
        assert!(relative.validate().is_err());
        let traversal = ImageDownloadRequest {
            file_name: "..\\a.ipsw".to_owned(),
            ..base.clone()
        };
        assert!(traversal.validate().is_err());
        let bad_digest = base.clone().with_expected_sha256(Some("abc".to_owned()));
        assert!(bad_digest.validate().is_err());
        let zero_rate = base.clone().with_speed_limit(Some(0));
        assert!(zero_rate.validate().is_err());
        let ok_rate = base.clone().with_speed_limit(Some(5_000_000));
        assert!(ok_rate.validate().is_ok());
        let managed_without_import = base
            .clone()
            .with_managed_copy(true)
            .with_import_after_download(false);
        assert!(managed_without_import.validate().is_err());
        let managed_with_import = base
            .with_managed_copy(true)
            .with_import_after_download(true);
        assert!(managed_with_import.validate().is_ok());
    }

    /// A request's `Debug` is a redacted form; the derive would print the query
    /// string into any panic or log line that formats the request.
    #[test]
    fn debug_never_prints_the_query_string() {
        let request = ImageDownloadRequest::new(
            "https://example.com/a.ipsw?token=secret",
            "D:\\images",
            "a.ipsw",
        );
        let text = format!("{request:?}");
        assert!(!text.contains("token"));
        assert!(!text.contains("secret"));
        assert!(text.contains("https://example.com/…"));
    }

    /// Percentages must never exceed 100 or divide by zero, and a phase without
    /// a total must yield `None` so the UI cannot draw a fake bar.
    #[test]
    fn download_percentage_is_bounded() {
        let known = ImageDownloadProgress::new(ImageDownloadPhase::Transferring, 50, Some(200));
        assert_eq!(known.percent(), Some(25));
        let overshoot = ImageDownloadProgress {
            processed: 500,
            ..known
        };
        assert_eq!(overshoot.percent(), Some(100));
        let unknown = ImageDownloadProgress {
            total: None,
            ..known
        };
        assert_eq!(unknown.percent(), None);
    }

    /// The pause record must keep the user's expected digest so a restart cannot
    /// silently drop that verification gate, while never containing the URL or
    /// its query/credential text.
    #[test]
    fn paused_record_keeps_expected_digest_but_not_url() {
        let request = ImageDownloadRequest::new(
            "https://example.com/a.ipsw?token=secret",
            "D:\\downloads",
            "a.ipsw",
        )
        .with_expected_sha256(Some("A".repeat(64)))
        .with_import_after_download(true)
        .with_managed_copy(true);
        let entry = PausedDownload::from_request(&request, 4096, 7);
        assert_eq!(entry.expected_sha256, Some("a".repeat(64)));
        assert_eq!(entry.directory, "D:\\downloads");
        assert_eq!(entry.file_name, "a.ipsw");
        assert!(entry.import_after_download);
        assert!(entry.managed_copy);
        let json = serde_json::to_string(&entry).expect("serialize");
        assert!(!json.contains("https://"));
        assert!(!json.contains("token"));
        assert!(!json.contains("secret"));
        assert!(json.contains(&"a".repeat(64)));
    }
}
