// @author kongweiguang
//! 剪贴板内容、确认回执与本地落点端口。
//!
//! 纯文本内联在 offer 中，图片与文件只传引用：字节先经文件传输面进入会话
//! 暂存，再在 clipboard offer 中引用已提交的传输。这样文本走单帧，二进制
//! 走有界分块，不会把大对象塞进 JSON。
//!
//! 本模块不调用任何真实系统剪贴板。宿主/来宾适配器实现 [`ClipboardSink`]，
//! 测试使用 [`MemoryClipboard`]；因此在未接入 mac/Windows 剪贴板之前，无法
//! 也不会声称“已写入系统剪贴板”。

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::digest::{Digest, DigestHasher};
use crate::error::TransferError;
use crate::identity::EndpointIdentity;
use crate::limits::TransferLimits;
use crate::policy::ClipboardKind;

/// 剪贴板附件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentKind {
    /// 图片。
    Image,
    /// 文件。
    Files,
}

impl AttachmentKind {
    /// 映射到策略里的内容类型。
    pub fn clipboard_kind(self) -> ClipboardKind {
        match self {
            Self::Image => ClipboardKind::Image,
            Self::Files => ClipboardKind::Files,
        }
    }
}

/// 支持的图片编码。
///
/// 首版只接受 PNG：参考实现与 macOS 剪贴板都常用 PNG，先固定一种可校验的
/// 编码，避免在未验证环境里猜测 TIFF/JPEG 的转换行为。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageMime {
    /// `image/png`。
    Png,
}

impl ImageMime {
    /// 线上 MIME 字符串。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
        }
    }
}

/// 已提交附件的引用。
///
/// 引用只含展示名、大小与摘要；实际字节在接收端的暂存区，按 `transfer_id`
/// 查找。名称与摘要同时校验，防止引用被替换成另一份内容。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentRef {
    /// 已提交的附件传输标识。
    pub transfer_id: Uuid,
    /// 展示名；单段名称。
    pub name: crate::path::FileName,
    /// 字节数。
    pub byte_len: u64,
    /// SHA-256 摘要。
    pub digest: Digest,
}

impl std::fmt::Debug for AttachmentRef {
    /// 不输出用户文件名；诊断只需要传输标识、大小和摘要。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AttachmentRef")
            .field("transfer_id", &self.transfer_id)
            .field("byte_len", &self.byte_len)
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

/// 剪贴板内容。
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClipboardContent {
    /// 内联纯文本。
    Text {
        /// UTF-8 文本。
        text: String,
    },
    /// 单张图片。
    Image {
        /// 编码。
        mime: ImageMime,
        /// 已提交附件。
        attachment: AttachmentRef,
    },
    /// 一组文件。
    Files {
        /// 文件引用，顺序即展示顺序。
        entries: Vec<AttachmentRef>,
    },
}

/// 反序列化中间结构。
///
/// 内部标签枚举无法直接使用 `deny_unknown_fields`；这里把所有可能字段声明为
/// `Option`，由 `deny_unknown_fields` 拒绝未知键，再按 kind 要求“该有的字段
/// 恰好存在、其他字段不得出现”。这样既保持线格式不变，又不会静默忽略新字段。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClipboardContentWire {
    kind: ClipboardContentTag,
    text: Option<String>,
    mime: Option<ImageMime>,
    attachment: Option<AttachmentRef>,
    entries: Option<Vec<AttachmentRef>>,
}

/// 内容类型标签。
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClipboardContentTag {
    Text,
    Image,
    Files,
}

impl<'de> Deserialize<'de> for ClipboardContent {
    /// 严格按 kind 校验字段集合；未知字段由中间结构拒绝。
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ClipboardContentWire::deserialize(deserializer)?;
        match (
            wire.kind,
            wire.text,
            wire.mime,
            wire.attachment,
            wire.entries,
        ) {
            (ClipboardContentTag::Text, Some(text), None, None, None) => Ok(Self::Text { text }),
            (ClipboardContentTag::Image, None, Some(mime), Some(attachment), None) => {
                Ok(Self::Image { mime, attachment })
            }
            (ClipboardContentTag::Files, None, None, None, Some(entries)) => {
                Ok(Self::Files { entries })
            }
            _ => Err(serde::de::Error::custom(
                "clipboard content fields do not match its kind",
            )),
        }
    }
}

impl std::fmt::Debug for ClipboardContent {
    /// 不输出文本、文件名或附件内容；只保留类型与大小。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text { text } => formatter
                .debug_struct("ClipboardContent::Text")
                .field("bytes", &text.len())
                .finish(),
            Self::Image { mime, attachment } => formatter
                .debug_struct("ClipboardContent::Image")
                .field("mime", mime)
                .field("bytes", &attachment.byte_len)
                .finish(),
            Self::Files { entries } => formatter
                .debug_struct("ClipboardContent::Files")
                .field("entries", &entries.len())
                .field("bytes", &self.byte_len())
                .finish(),
        }
    }
}

impl ClipboardContent {
    /// 内容类型。
    pub fn kind(&self) -> ClipboardKind {
        match self {
            Self::Text { .. } => ClipboardKind::Text,
            Self::Image { .. } => ClipboardKind::Image,
            Self::Files { .. } => ClipboardKind::Files,
        }
    }

    /// 内容总字节数；文件为各条目大小之和。
    pub fn byte_len(&self) -> u64 {
        match self {
            Self::Text { text } => text.len() as u64,
            Self::Image { attachment, .. } => attachment.byte_len,
            Self::Files { entries } => entries
                .iter()
                .fold(0u64, |total, entry| total.saturating_add(entry.byte_len)),
        }
    }

    /// 内容摘要。
    ///
    /// 文本按 UTF-8 字节；图片直接使用附件摘要；文件按名称、大小、摘要生成
    /// 清单摘要。清单不包含传输 UUID，因此同一批文件换一次传输仍会被识别为
    /// 同一内容，用于阻断回环。
    pub fn content_digest(&self) -> Digest {
        match self {
            Self::Text { text } => Digest::of_bytes(text.as_bytes()),
            Self::Image { attachment, .. } => attachment.digest,
            Self::Files { entries } => {
                let mut hasher = DigestHasher::new();
                for entry in entries {
                    let name = entry.name.as_str().as_bytes();
                    hasher.update(&(name.len() as u64).to_le_bytes());
                    hasher.update(name);
                    hasher.update(&entry.byte_len.to_le_bytes());
                    hasher.update(entry.digest.as_bytes());
                }
                hasher.finish()
            }
        }
    }

    /// 校验形状与大小上限。
    ///
    /// 图片与文件引用必须非空、名称合法、总大小有界；文件条目去重防止同一
    /// 传输在一个 offer 中重复计数。
    pub fn validate_shape(&self, limits: &TransferLimits) -> Result<(), TransferError> {
        match self {
            Self::Text { text } => validate_text(text, limits.max_clipboard_text_bytes),
            Self::Image { attachment, .. } => {
                attachment.validate_shape(limits)?;
                if attachment.byte_len == 0 {
                    return Err(TransferError::InvalidInput {
                        reason: "image attachment must not be empty",
                    });
                }
                if attachment.byte_len > limits.max_clipboard_image_bytes {
                    return Err(TransferError::LimitExceeded {
                        limit: "clipboard_image_bytes",
                    });
                }
                Ok(())
            }
            Self::Files { entries } => {
                if entries.is_empty() {
                    return Err(TransferError::InvalidInput {
                        reason: "file clipboard must contain at least one entry",
                    });
                }
                if entries.len() > limits.max_clipboard_files {
                    return Err(TransferError::LimitExceeded {
                        limit: "clipboard_files",
                    });
                }
                let mut total = 0u64;
                let mut seen = HashSet::new();
                for entry in entries {
                    entry.validate_shape(limits)?;
                    if !seen.insert(entry.transfer_id) {
                        return Err(TransferError::InvalidInput {
                            reason: "duplicate attachment reference",
                        });
                    }
                    total =
                        total
                            .checked_add(entry.byte_len)
                            .ok_or(TransferError::LimitExceeded {
                                limit: "clipboard_files_bytes",
                            })?;
                }
                if total > limits.max_clipboard_files_bytes {
                    return Err(TransferError::LimitExceeded {
                        limit: "clipboard_files_bytes",
                    });
                }
                Ok(())
            }
        }
    }
}

impl AttachmentRef {
    /// 校验单个引用；UUID 为 nil 或名称超限都拒绝。
    fn validate_shape(&self, limits: &TransferLimits) -> Result<(), TransferError> {
        if self.transfer_id.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "attachment transfer id must not be nil",
            });
        }
        if self.name.as_str().len() > limits.max_name_bytes {
            return Err(TransferError::LimitExceeded {
                limit: "name_bytes",
            });
        }
        Ok(())
    }
}

/// 剪贴板 offer。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClipboardOffer {
    /// 会话标识。
    pub session_id: Uuid,
    /// 内容标识；同一份用户复制动作只生成一次。
    pub content_id: Uuid,
    /// 来源机器与代次。
    pub origin: EndpointIdentity,
    /// 目标机器与代次。
    pub target: EndpointIdentity,
    /// 内容。
    pub content: ClipboardContent,
}

impl std::fmt::Debug for ClipboardOffer {
    /// 不输出正文；保留会话/内容标识、类型与大小供诊断。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClipboardOffer")
            .field("session_id", &self.session_id)
            .field("content_id", &self.content_id)
            .field("origin", &self.origin)
            .field("target", &self.target)
            .field("kind", &self.content.kind())
            .field("bytes", &self.content.byte_len())
            .finish()
    }
}

impl ClipboardOffer {
    /// 校验会话、身份与内容的形状。
    pub fn validate_shape(&self, limits: &TransferLimits) -> Result<(), TransferError> {
        if self.session_id.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "session id must not be nil",
            });
        }
        if self.content_id.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "content id must not be nil",
            });
        }
        self.origin.validate()?;
        self.target.validate()?;
        if self.origin.machine == self.target.machine {
            return Err(TransferError::InvalidInput {
                reason: "origin and target machines must differ",
            });
        }
        self.content.validate_shape(limits)
    }

    /// 内容摘要，供回执核对与去重。
    pub fn content_digest(&self) -> Digest {
        self.content.content_digest()
    }
}

/// 校验纯文本。
///
/// 空文本不是“清空剪贴板”的合法同步语义；NUL 与不可见控制字符可能截断下游
/// 工具或污染粘贴内容，除换行、回车、制表符外一律拒绝。
pub(crate) fn validate_text(text: &str, limit: usize) -> Result<(), TransferError> {
    if text.is_empty() {
        return Err(TransferError::InvalidInput {
            reason: "clipboard text must not be empty",
        });
    }
    if text.len() > limit {
        return Err(TransferError::LimitExceeded {
            limit: "clipboard_text_bytes",
        });
    }
    for character in text.chars() {
        if character.is_control() && !matches!(character, '\n' | '\r' | '\t') {
            return Err(TransferError::InvalidInput {
                reason: "clipboard text contains a forbidden control character",
            });
        }
    }
    Ok(())
}

/// 拒绝原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// 能力未协商。
    UnsupportedCapability,
    /// 本地策略拒绝。
    PolicyDenied,
    /// 超过上限。
    LimitExceeded,
    /// 重复或回环内容。
    DuplicateContent,
    /// 焦点不在该会话。
    FocusLost,
    /// 引用的附件不存在。
    AttachmentMissing,
    /// 附件存在但读取失败。
    AttachmentUnavailable,
    /// 内容形状不合法。
    InvalidContent,
    /// 本地落点拒绝写入。
    SinkUnavailable,
    /// 机器不一致。
    MachineMismatch,
    /// 代次不一致。
    GenerationMismatch,
    /// 会话不一致。
    SessionMismatch,
}

impl RejectReason {
    /// 稳定原因码。
    pub fn code(self) -> &'static str {
        match self {
            Self::UnsupportedCapability => "unsupported_capability",
            Self::PolicyDenied => "policy_denied",
            Self::LimitExceeded => "limit_exceeded",
            Self::DuplicateContent => "duplicate_content",
            Self::FocusLost => "focus_lost",
            Self::AttachmentMissing => "attachment_missing",
            Self::AttachmentUnavailable => "attachment_unavailable",
            Self::InvalidContent => "invalid_content",
            Self::SinkUnavailable => "sink_unavailable",
            Self::MachineMismatch => "machine_mismatch",
            Self::GenerationMismatch => "generation_mismatch",
            Self::SessionMismatch => "session_mismatch",
        }
    }

    /// 把内部错误映射为回执原因；未知错误按内容非法处理。
    pub(crate) fn from_error(error: &TransferError) -> Self {
        match error {
            TransferError::LimitExceeded { .. } => Self::LimitExceeded,
            TransferError::DuplicateContent => Self::DuplicateContent,
            TransferError::FocusLost => Self::FocusLost,
            TransferError::UnsupportedCapability { .. } => Self::UnsupportedCapability,
            TransferError::PolicyDenied { .. } => Self::PolicyDenied,
            TransferError::MachineMismatch => Self::MachineMismatch,
            TransferError::GenerationMismatch => Self::GenerationMismatch,
            TransferError::SessionMismatch => Self::SessionMismatch,
            _ => Self::InvalidContent,
        }
    }
}

/// 回执状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStatus {
    /// 已写入本地落点。
    Applied,
    /// 被拒绝。
    Rejected {
        /// 原因。
        reason: RejectReason,
    },
    /// 被用户抢占。
    Preempted,
}

impl ReceiptStatus {
    /// 拒绝原因；非拒绝状态返回 `None`。
    pub fn reason(&self) -> Option<RejectReason> {
        match self {
            Self::Rejected { reason } => Some(*reason),
            _ => None,
        }
    }
}

/// 剪贴板发送结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    /// 对端确认已写入。
    Confirmed {
        /// 内容标识。
        content_id: Uuid,
        /// 已核对的内容摘要。
        digest: Digest,
    },
    /// 对端拒绝。
    Rejected {
        /// 内容标识。
        content_id: Uuid,
        /// 原因。
        reason: RejectReason,
    },
    /// 对端报告被抢占。
    Preempted {
        /// 内容标识。
        content_id: Uuid,
    },
    /// 本地取消。
    Cancelled {
        /// 内容标识。
        content_id: Uuid,
    },
    /// 已取消后收到迟到的对端回执；迟到的“已应用”不能复活发送状态。
    Discarded {
        /// 内容标识。
        content_id: Uuid,
        /// 对端回执状态，仅用于诊断。
        remote: ReceiptStatus,
    },
}

/// 确认回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClipboardReceipt {
    /// 会话标识。
    pub session_id: Uuid,
    /// 内容标识。
    pub content_id: Uuid,
    /// 原 offer 的来源，回执原样带回。
    pub origin: EndpointIdentity,
    /// 原 offer 的目标。
    pub target: EndpointIdentity,
    /// 状态。
    pub status: ReceiptStatus,
    /// 仅在成功写入时给出摘要，供发送端核对“写入的就是发送的”。
    pub content_digest: Option<Digest>,
}

impl ClipboardReceipt {
    /// 构造成功回执。
    pub(crate) fn applied(offer: &ClipboardOffer, digest: Digest) -> Self {
        Self {
            session_id: offer.session_id,
            content_id: offer.content_id,
            origin: offer.origin,
            target: offer.target,
            status: ReceiptStatus::Applied,
            content_digest: Some(digest),
        }
    }

    /// 构造拒绝回执。
    ///
    /// 公开给文本同步协调器：锁屏/失焦/方向关闭等本地策略拒绝仍需回执，
    /// 让发送端清理排队动作；回执只带稳定原因，不带正文。
    pub fn rejected(offer: &ClipboardOffer, reason: RejectReason) -> Self {
        Self {
            session_id: offer.session_id,
            content_id: offer.content_id,
            origin: offer.origin,
            target: offer.target,
            status: ReceiptStatus::Rejected { reason },
            content_digest: None,
        }
    }
}

/// 本地落点错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkError {
    reason: &'static str,
}

impl SinkError {
    /// 用稳定原因短语构造；不得放入路径或内容。
    pub fn new(reason: &'static str) -> Self {
        Self { reason }
    }

    /// 读取原因短语。
    pub fn reason(self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for SinkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason)
    }
}

impl std::error::Error for SinkError {}

/// 已应用图片。
#[derive(Clone, PartialEq, Eq)]
pub struct AppliedImage {
    /// 编码。
    pub mime: ImageMime,
    /// 展示名。
    pub name: crate::path::FileName,
    /// 字节。
    pub bytes: Vec<u8>,
}

impl fmt::Debug for AppliedImage {
    /// 不输出图片字节或文件名。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppliedImage")
            .field("mime", &self.mime)
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// 已应用文件。
#[derive(Clone, PartialEq, Eq)]
pub struct AppliedFile {
    /// 展示名。
    pub name: crate::path::FileName,
    /// 字节。
    pub bytes: Vec<u8>,
}

impl fmt::Debug for AppliedFile {
    /// 不输出文件内容或文件名。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppliedFile")
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// 交给本地落点的内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppliedClipboard {
    /// 文本。
    Text(String),
    /// 图片。
    Image(AppliedImage),
    /// 文件集合。
    Files(Vec<AppliedFile>),
}

/// 本地剪贴板落点端口。
///
/// 实现者负责真正写入系统剪贴板；返回错误时数据面会发送 `sink_unavailable`
/// 回执并保留暂存附件，允许用新的内容标识重试。实现不得在内部修改策略或
/// 再次广播内容，否则会绕过数据面的去重。
pub trait ClipboardSink {
    /// 应用一份已校验的内容。
    fn apply(&mut self, content: AppliedClipboard) -> Result<(), SinkError>;
}

/// 进程内剪贴板落点。
///
/// 仅用于测试与无界面验收，不模拟系统剪贴板“已占用”；可注入一次失败以验证
/// 回执与重试路径。内容按调用顺序保存在内存中。
#[derive(Default)]
pub struct MemoryClipboard {
    texts: Vec<String>,
    images: Vec<AppliedImage>,
    file_sets: Vec<Vec<AppliedFile>>,
    applied: usize,
    fail_next: bool,
}

impl MemoryClipboard {
    /// 让下一次写入失败一次，用于测试落点故障。
    pub fn fail_next(&mut self) {
        self.fail_next = true;
    }

    /// 已应用文本。
    pub fn texts(&self) -> &[String] {
        &self.texts
    }

    /// 最近一份文本。
    pub fn last_text(&self) -> Option<&str> {
        self.texts.last().map(String::as_str)
    }

    /// 已应用图片。
    pub fn images(&self) -> &[AppliedImage] {
        &self.images
    }

    /// 已应用文件集合。
    pub fn file_sets(&self) -> &[Vec<AppliedFile>] {
        &self.file_sets
    }

    /// 成功应用次数。
    pub fn applied_count(&self) -> usize {
        self.applied
    }
}

impl ClipboardSink for MemoryClipboard {
    /// 按内容类型追加到内存，并记录一次成功应用。
    fn apply(&mut self, content: AppliedClipboard) -> Result<(), SinkError> {
        if self.fail_next {
            self.fail_next = false;
            return Err(SinkError::new("injected clipboard failure"));
        }
        match content {
            AppliedClipboard::Text(text) => self.texts.push(text),
            AppliedClipboard::Image(image) => self.images.push(image),
            AppliedClipboard::Files(files) => self.file_sets.push(files),
        }
        self.applied = self.applied.saturating_add(1);
        Ok(())
    }
}

impl fmt::Debug for MemoryClipboard {
    /// 只输出计数，避免测试失败信息打印剪贴板正文。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryClipboard")
            .field("texts", &self.texts.len())
            .field("images", &self.images.len())
            .field("file_sets", &self.file_sets.len())
            .field("applied", &self.applied)
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn identity(machine: u128, generation: u64) -> EndpointIdentity {
        EndpointIdentity {
            machine: Uuid::from_u128(machine),
            generation: crate::identity::Generation::new(generation).unwrap(),
        }
    }

    /// 中文、多行与 emoji 必须按原字节计算摘要并保留内容。
    #[test]
    fn text_content_keeps_unicode() {
        let text = "第一行\n第二行 🚀\tend";
        let content = ClipboardContent::Text {
            text: text.to_owned(),
        };
        assert_eq!(content.kind(), ClipboardKind::Text);
        assert_eq!(content.byte_len() as usize, text.len());
        assert_eq!(content.content_digest(), Digest::of_bytes(text.as_bytes()));
        assert!(content.validate_shape(&TransferLimits::default()).is_ok());
    }

    /// 空文本、控制字符与超限文本都必须拒绝。
    #[test]
    fn text_shape_is_strict() {
        let limits = TransferLimits::default();
        assert!(
            ClipboardContent::Text {
                text: String::new()
            }
            .validate_shape(&limits)
            .is_err()
        );
        assert!(
            ClipboardContent::Text {
                text: "a\u{0}b".to_owned()
            }
            .validate_shape(&limits)
            .is_err()
        );
        assert!(
            ClipboardContent::Text {
                text: "x".repeat(limits.max_clipboard_text_bytes + 1)
            }
            .validate_shape(&limits)
            .is_err()
        );
    }

    /// 回执构造必须原样带回身份与内容标识，成功回执带摘要。
    #[test]
    fn receipt_echoes_identity() {
        let offer = ClipboardOffer {
            session_id: Uuid::from_u128(1),
            content_id: Uuid::from_u128(2),
            origin: identity(10, 1),
            target: identity(20, 1),
            content: ClipboardContent::Text {
                text: "hello".to_owned(),
            },
        };
        let receipt = ClipboardReceipt::applied(&offer, offer.content_digest());
        assert_eq!(receipt.session_id, offer.session_id);
        assert_eq!(receipt.origin, offer.origin);
        assert_eq!(receipt.target, offer.target);
        assert_eq!(receipt.content_digest, Some(offer.content_digest()));
        assert_eq!(receipt.status, ReceiptStatus::Applied);
    }
}
