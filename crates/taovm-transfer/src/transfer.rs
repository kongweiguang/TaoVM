// @author kongweiguang
//! 文件传输状态机。
//!
//! 发送端按固定块大小读取授权文件，边读边算 SHA-256；接收端写入会话暂存区，
//! 边收边算，完整收到并核对摘要后才提交。挂载目标使用排他提交，同名文件永不
//! 覆盖；剪贴板附件提交到会话私有目录，供后续 clipboard offer 引用。
//!
//! 取消会删除暂存；传输中断（transport suspend）保留暂存并返回续传点，重试
//! 从已接收偏移继续。共享挂载文件断线后按身份/配额进入恢复区；剪贴板附件与
//! 用户取消不保留半成品。

use std::fs::{File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::clipboard::AttachmentKind;
use crate::digest::{Digest, DigestHasher};
use crate::error::TransferError;
use crate::identity::EndpointIdentity;
use crate::limits::TransferLimits;
use crate::mount::MountId;
use crate::path::{FileName, PathIdentity, RelativePath, remove_tree_safely};
use crate::path::{ResolveMode, ResolvedPath, resolve_within, verify_directory_identity};

/// 允许的单块字节数下界。
///
/// 过小的块会放大帧与确认开销；下界不随配置改变。
pub const MIN_CHUNK_BYTES: usize = 4096;
/// 允许的单块字节数上界；Base64 后仍能放入通道单帧。
pub const MAX_CHUNK_BYTES: usize = 32 * 1024;

/// 传输目的地。
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Destination {
    /// 写入接收端已批准的挂载目录；必须读写权限。
    Mount {
        /// 接收端挂载标识。
        mount_id: MountId,
        /// 目标相对路径。
        path: RelativePath,
    },
    /// 写入接收端会话私有的剪贴板附件暂存区。
    Clipboard {
        /// 附件类型。
        attachment: AttachmentKind,
    },
}

/// 反序列化中间结构；未知字段在这里被拒绝。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationWire {
    #[serde(rename = "type")]
    kind: DestinationTag,
    mount_id: Option<MountId>,
    path: Option<RelativePath>,
    attachment: Option<AttachmentKind>,
}

/// 目的地标签。
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum DestinationTag {
    Mount,
    Clipboard,
}

impl<'de> Deserialize<'de> for Destination {
    /// 严格按 tag 校验字段集合；任何额外键都会被拒绝。
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = DestinationWire::deserialize(deserializer)?;
        match (wire.kind, wire.mount_id, wire.path, wire.attachment) {
            (DestinationTag::Mount, Some(mount_id), Some(path), None) => {
                Ok(Self::Mount { mount_id, path })
            }
            (DestinationTag::Clipboard, None, None, Some(attachment)) => {
                Ok(Self::Clipboard { attachment })
            }
            _ => Err(serde::de::Error::custom(
                "destination fields do not match its type",
            )),
        }
    }
}

impl std::fmt::Debug for Destination {
    /// 不输出用户路径或文件名；诊断只需要挂载标识或附件类型。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mount { mount_id, .. } => formatter
                .debug_struct("Destination::Mount")
                .field("mount_id", mount_id)
                .finish_non_exhaustive(),
            Self::Clipboard { attachment } => formatter
                .debug_struct("Destination::Clipboard")
                .field("attachment", attachment)
                .finish(),
        }
    }
}

/// 发送端创建的文件 offer。
///
/// 只描述元数据；实际字节通过 [`FileChunk`] 分块传输。接收端在接受前会再次
/// 校验来源、代次、目的地权限和同名冲突。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileOffer {
    /// 会话标识。
    pub session_id: Uuid,
    /// 传输标识。
    pub transfer_id: Uuid,
    /// 来源机器与代次。
    pub origin: EndpointIdentity,
    /// 目标机器与代次。
    pub target: EndpointIdentity,
    /// 目的地。
    pub destination: Destination,
    /// 展示名；也用于附件最终文件名。
    pub name: FileName,
    /// 字节数。
    pub byte_len: u64,
    /// 完整内容摘要。
    pub digest: Digest,
    /// 发送端选择的分块大小。
    pub chunk_bytes: usize,
    /// 断线后是否允许进入共享文件恢复区。
    ///
    /// 一次性拖放源没有持久共享授权，断开后必须在两端删除其半成品；缺省为
    /// `true` 让旧帧/共享挂载保持原有恢复语义，且为 `true` 时不写入线上字段，
    /// 避免改变既有 FileOffer 形状。
    #[serde(default = "default_recoverable", skip_serializing_if = "is_true")]
    pub recoverable: bool,
}

/// 旧帧缺省仍按共享传输处理，保持线格式向后兼容。
fn default_recoverable() -> bool {
    true
}

/// 仅当字段需要显式禁用恢复语义时才序列化。
fn is_true(value: &bool) -> bool {
    *value
}

impl std::fmt::Debug for FileOffer {
    /// 不输出用户文件名或目标路径，只保留身份、大小与摘要。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileOffer")
            .field("session_id", &self.session_id)
            .field("transfer_id", &self.transfer_id)
            .field("origin", &self.origin)
            .field("target", &self.target)
            .field("destination", &self.destination)
            .field("byte_len", &self.byte_len)
            .field("digest", &self.digest)
            .field("chunk_bytes", &self.chunk_bytes)
            .field("recoverable", &self.recoverable)
            .finish_non_exhaustive()
    }
}

impl FileOffer {
    /// 分块数量。
    ///
    /// 对畸形的手工构造值返回 0 而不是除零 panic；网络反序列化仍会先经过
    /// [`Self::validate_shape`]。
    pub fn chunk_count(&self) -> u64 {
        let chunk = self.chunk_bytes as u64;
        if chunk == 0 {
            0
        } else {
            self.byte_len.div_ceil(chunk)
        }
    }

    /// 校验形状与上限。
    ///
    /// 接收端在使用 offer 前必须调用；这里不检查挂载是否存在，因为那属于
    /// 接收端本地授权状态。
    pub fn validate_shape(&self, limits: &TransferLimits) -> Result<(), TransferError> {
        if self.session_id.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "session id must not be nil",
            });
        }
        if self.transfer_id.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "transfer id must not be nil",
            });
        }
        self.origin.validate()?;
        self.target.validate()?;
        if self.origin.machine == self.target.machine {
            return Err(TransferError::InvalidInput {
                reason: "origin and target machines must differ",
            });
        }
        if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&self.chunk_bytes) {
            return Err(TransferError::InvalidInput {
                reason: "chunk size is out of the supported range",
            });
        }
        if self.name.as_str().len() > limits.max_name_bytes {
            return Err(TransferError::LimitExceeded {
                limit: "name_bytes",
            });
        }
        if self.byte_len > limits.max_file_bytes {
            return Err(TransferError::LimitExceeded {
                limit: "file_bytes",
            });
        }
        Ok(())
    }
}

/// 接收端接受传输。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileAccept {
    /// 会话标识。
    pub session_id: Uuid,
    /// 传输标识。
    pub transfer_id: Uuid,
    /// 接收端接受的分块大小。
    pub chunk_bytes: usize,
    /// 期望的下一块序号。
    pub start_seq: u64,
    /// 已接收字节数；新传输为 0。
    pub received_bytes: u64,
}

/// 分块字节。
///
/// 使用 Base64 放进 JSON 帧；16 KiB 块编码后约 22 KiB，给帧头留足余量。
/// 不直接序列化成数字数组，避免 4 倍膨胀和不可控帧大小。
#[derive(Clone, PartialEq, Eq)]
pub struct ChunkData(Vec<u8>);

impl ChunkData {
    /// 从原始字节构造；长度校验由接收端完成。
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// 只读视图。
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// 字节数。
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for ChunkData {
    /// 不把文件内容打进日志。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "ChunkData({} bytes)", self.0.len())
    }
}

impl Serialize for ChunkData {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for ChunkData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        let bytes = STANDARD
            .decode(encoded.as_bytes())
            .map_err(serde::de::Error::custom)?;
        Ok(Self(bytes))
    }
}

/// 一个文件分块。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileChunk {
    /// 会话标识。
    pub session_id: Uuid,
    /// 传输标识。
    pub transfer_id: Uuid,
    /// 从 0 开始的严格递增序号。
    pub seq: u64,
    /// 分块数据。
    pub data: ChunkData,
}

/// 分块确认。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkAck {
    /// 会话标识。
    pub session_id: Uuid,
    /// 传输标识。
    pub transfer_id: Uuid,
    /// 已确认序号。
    pub seq: u64,
    /// 累计接收字节数。
    pub received_bytes: u64,
}

/// 续传点。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumePoint {
    /// 会话标识。
    pub session_id: Uuid,
    /// 传输标识。
    pub transfer_id: Uuid,
    /// 下一块序号。
    pub next_seq: u64,
    /// 已接收字节数。
    pub received_bytes: u64,
}

/// 提交回执。
///
/// 接收端在排他提交成功后返回；发送端收到后调用确认接口，传输才算完成。
/// 回执不含绝对路径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitReceipt {
    /// 会话标识。
    pub session_id: Uuid,
    /// 传输标识。
    pub transfer_id: Uuid,
    /// 来源机器与代次。
    pub origin: EndpointIdentity,
    /// 目标机器与代次。
    pub target: EndpointIdentity,
    /// 目的地（相对路径或附件类型）。
    pub destination: Destination,
    /// 字节数。
    pub byte_len: u64,
    /// 已核对摘要。
    pub digest: Digest,
}

/// 发送状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendState {
    /// 正在发送分块。
    Sending,
    /// 分块已全部发出，等待提交回执。
    Sent,
    /// 回执已核对。
    Confirmed,
    /// 已取消。
    Cancelled,
}

/// 取消结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransferCancelReport {
    /// 是否确实取消了传输。
    pub cancelled: bool,
    /// 删除的暂存文件数量。
    pub removed_staging: usize,
}

/// 发送端状态。
pub(crate) struct OutgoingTransfer {
    pub(crate) offer: FileOffer,
    source: Option<Source>,
    sent_bytes: u64,
    sent_seq: u64,
    pub(crate) state: SendState,
    source_mount: Option<MountId>,
    source_path: Option<RelativePath>,
}

impl OutgoingTransfer {
    /// 从授权挂载文件创建发送状态。
    pub(crate) fn from_file(
        offer: FileOffer,
        file: File,
        source_mount: MountId,
        source_path: RelativePath,
    ) -> Self {
        Self::new(
            offer,
            Source::File(file),
            Some(source_mount),
            Some(source_path),
        )
    }

    /// 从剪贴板附件内存字节创建发送状态。
    pub(crate) fn from_memory(offer: FileOffer, bytes: Vec<u8>) -> Self {
        Self::new(offer, Source::Memory(Cursor::new(bytes)), None, None)
    }

    /// 从一次性拖放源创建发送状态。
    ///
    /// 源挂载与相对路径都为空：发送源是用户刚刚授权的一次性文件，不是持久共享；
    /// 断开时不能进入恢复区，必须丢弃半成品并释放源句柄。
    pub(crate) fn from_drop(offer: FileOffer, file: File) -> Self {
        Self::new(offer, Source::File(file), None, None)
    }

    /// 创建发送状态；调用方已完成文件校验与摘要计算。
    fn new(
        offer: FileOffer,
        source: Source,
        source_mount: Option<MountId>,
        source_path: Option<RelativePath>,
    ) -> Self {
        Self {
            offer,
            source: Some(source),
            sent_bytes: 0,
            sent_seq: 0,
            state: SendState::Sending,
            source_mount,
            source_path,
        }
    }

    /// 从跨连接恢复记录重建发送状态。
    pub(crate) fn resume(
        offer: FileOffer,
        file: File,
        source_mount: MountId,
        source_path: RelativePath,
        sent_bytes: u64,
        sent_seq: u64,
    ) -> Self {
        Self {
            offer,
            source: Some(Source::File(file)),
            sent_bytes,
            sent_seq,
            state: SendState::Sending,
            source_mount: Some(source_mount),
            source_path: Some(source_path),
        }
    }

    /// 源挂载；撤销共享时据此取消在途发送。剪贴板附件返回 `None`。
    pub(crate) fn source_mount(&self) -> Option<MountId> {
        self.source_mount
    }

    /// 是否可以在连接断开后保留并恢复。
    ///
    /// 只保留共享挂载文件；剪贴板附件属于临时数据，断开即清理。
    pub(crate) fn is_recoverable(&self) -> bool {
        self.offer.recoverable
            && self.sent_bytes > 0
            && matches!(self.state, SendState::Sending | SendState::Sent)
            && matches!(self.offer.destination, Destination::Mount { .. })
            && self.source_mount.is_some()
            && self.source_path.is_some()
    }

    /// 消费发送状态，取出跨连接恢复所需的元数据。
    pub(crate) fn into_recovery(self) -> Option<(FileOffer, MountId, RelativePath, u64, u64)> {
        let source_mount = self.source_mount?;
        let source_path = self.source_path?;
        Some((
            self.offer,
            source_mount,
            source_path,
            self.sent_bytes,
            self.sent_seq,
        ))
    }

    /// 已发送字节与总字节数；宿主进度查询只返回计数，不暴露内容。
    pub(crate) fn sent_progress(&self) -> (u64, u64) {
        (self.sent_bytes, self.offer.byte_len)
    }

    /// 读取下一块。
    ///
    /// 返回 `None` 表示所有字节已读出，调用方应结束发送并等待提交回执。
    /// 读取失败会把状态置为取消，避免调用方在坏文件上重试空转。
    pub(crate) fn next_chunk(&mut self) -> Result<Option<FileChunk>, TransferError> {
        if self.state != SendState::Sending {
            return Err(TransferError::InvalidState {
                reason: "transfer is not sending",
            });
        }
        if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&self.offer.chunk_bytes) {
            self.state = SendState::Cancelled;
            return Err(TransferError::InvalidInput {
                reason: "chunk size is out of the supported range",
            });
        }
        let remaining = self.offer.byte_len.saturating_sub(self.sent_bytes);
        if remaining == 0 {
            return Ok(None);
        }
        let length = remaining.min(self.offer.chunk_bytes as u64);
        let length = usize::try_from(length).map_err(|_| TransferError::InvalidInput {
            reason: "chunk length does not fit memory",
        })?;
        let source = self.source.as_mut().ok_or(TransferError::InvalidState {
            reason: "send source is no longer available",
        })?;
        let read = source.read_exact(length);
        let data = match read {
            Ok(data) => data,
            Err(error) => {
                self.state = SendState::Cancelled;
                self.source = None;
                return Err(error);
            }
        };
        let chunk = FileChunk {
            session_id: self.offer.session_id,
            transfer_id: self.offer.transfer_id,
            seq: self.sent_seq,
            data: ChunkData::new(data),
        };
        self.sent_seq = self.sent_seq.saturating_add(1);
        self.sent_bytes = self.sent_bytes.saturating_add(length as u64);
        Ok(Some(chunk))
    }

    /// 标记分块已全部发出。
    pub(crate) fn mark_sent(&mut self) -> Result<(), TransferError> {
        match self.state {
            SendState::Sent | SendState::Confirmed => Ok(()),
            SendState::Cancelled => Err(TransferError::Cancelled),
            SendState::Sending => {
                if self.sent_bytes != self.offer.byte_len {
                    return Err(TransferError::InvalidState {
                        reason: "not all bytes have been sent",
                    });
                }
                self.state = SendState::Sent;
                Ok(())
            }
        }
    }

    /// 按接收端续传点回退并继续。
    ///
    /// 只允许回退到已发送范围内的整块边界；接收端已收到的字节比发送端多
    /// 说明双方状态不一致，必须重新建立传输而不是猜测。
    pub(crate) fn resume_to(&mut self, point: &ResumePoint) -> Result<(), TransferError> {
        if self.state != SendState::Sending {
            return Err(TransferError::InvalidState {
                reason: "only a sending transfer can resume",
            });
        }
        if point.session_id != self.offer.session_id || point.transfer_id != self.offer.transfer_id
        {
            return Err(TransferError::SessionMismatch);
        }
        if point.received_bytes > self.sent_bytes {
            return Err(TransferError::InvalidState {
                reason: "resume point is ahead of sent bytes",
            });
        }
        if point.received_bytes > self.offer.byte_len {
            return Err(TransferError::InvalidState {
                reason: "resume point is beyond the file length",
            });
        }
        let chunk = self.offer.chunk_bytes as u64;
        if chunk == 0 {
            return Err(TransferError::InvalidInput {
                reason: "chunk size must not be zero",
            });
        }
        if point.received_bytes < self.offer.byte_len && !point.received_bytes.is_multiple_of(chunk)
        {
            return Err(TransferError::InvalidState {
                reason: "resume point is not on a chunk boundary",
            });
        }
        if point.next_seq
            != if point.received_bytes == self.offer.byte_len {
                self.offer.chunk_count()
            } else {
                point.received_bytes / chunk
            }
        {
            return Err(TransferError::InvalidState {
                reason: "resume sequence does not match received bytes",
            });
        }
        let source = self.source.as_mut().ok_or(TransferError::InvalidState {
            reason: "send source is no longer available",
        })?;
        source.seek_to(point.received_bytes)?;
        self.sent_bytes = point.received_bytes;
        self.sent_seq = point.next_seq;
        Ok(())
    }

    /// 核对提交回执并标记完成。
    pub(crate) fn confirm(&mut self, receipt: &CommitReceipt) -> Result<(), TransferError> {
        if receipt.session_id != self.offer.session_id
            || receipt.transfer_id != self.offer.transfer_id
        {
            return Err(TransferError::SessionMismatch);
        }
        if receipt.origin != self.offer.origin || receipt.target != self.offer.target {
            return Err(TransferError::MachineMismatch);
        }
        if receipt.destination != self.offer.destination {
            return Err(TransferError::InvalidState {
                reason: "commit receipt destination does not match",
            });
        }
        if receipt.byte_len != self.offer.byte_len || receipt.digest != self.offer.digest {
            return Err(TransferError::DigestMismatch);
        }
        match self.state {
            SendState::Confirmed => Ok(()),
            SendState::Sent | SendState::Sending => {
                if self.sent_bytes != self.offer.byte_len {
                    return Err(TransferError::InvalidState {
                        reason: "commit receipt arrived before all bytes were sent",
                    });
                }
                self.state = SendState::Confirmed;
                // 回执到达后不需要再读源文件，尽早释放句柄。
                self.source = None;
                Ok(())
            }
            SendState::Cancelled => Err(TransferError::Cancelled),
        }
    }

    /// 取消发送；返回暂存数量（发送端没有暂存文件）。
    ///
    /// 已确认的传输不能再取消，否则调用方会误以为对端没收到。
    pub(crate) fn cancel(&mut self) -> Result<TransferCancelReport, TransferError> {
        if self.state == SendState::Confirmed {
            return Err(TransferError::InvalidState {
                reason: "transfer is already confirmed",
            });
        }
        self.state = SendState::Cancelled;
        self.source = None;
        Ok(TransferCancelReport {
            cancelled: true,
            removed_staging: 0,
        })
    }
}

/// 发送源。
enum Source {
    /// 授权挂载内的真实文件。
    File(File),
    /// 剪贴板附件的内存字节。
    Memory(Cursor<Vec<u8>>),
}

impl Source {
    /// 从当前偏移读取恰好 `length` 字节。
    fn read_exact(&mut self, length: usize) -> Result<Vec<u8>, TransferError> {
        let mut buffer = vec![0u8; length];
        match self {
            Self::File(file) => file.read_exact(&mut buffer),
            Self::Memory(cursor) => cursor.read_exact(&mut buffer),
        }
        .map_err(TransferError::io)?;
        Ok(buffer)
    }

    /// 跳到绝对偏移，用于续传回退。
    fn seek_to(&mut self, offset: u64) -> Result<(), TransferError> {
        let target = SeekFrom::Start(offset);
        match self {
            Self::File(file) => file.seek(target).map(|_| ()),
            Self::Memory(cursor) => cursor.seek(target).map(|_| ()),
        }
        .map_err(TransferError::io)
    }
}

/// 接收状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IncomingState {
    /// 正在接收。
    Receiving,
    /// 传输中断，保留暂存可续传。
    Suspended,
    /// 已提交。
    Committed,
    /// 已取消或失败。
    Cancelled,
    /// 校验失败。
    Failed,
}

/// 接收暂存与提交位置。
///
/// 把六个路径/选项收在一起，避免构造函数参数过多，也让挂载提交校验需要的
/// 根与相对路径始终和暂存位置一起传递。
pub(crate) struct IncomingLocation {
    pub(crate) staging_path: PathBuf,
    pub(crate) session_root: PathBuf,
    pub(crate) commit_target: Option<PathBuf>,
    pub(crate) commit_root: Option<PathBuf>,
    pub(crate) commit_relative: Option<RelativePath>,
    /// 批准挂载的真实目录身份；提交前复核，防止根目录被整体替换。
    pub(crate) commit_identity: Option<PathIdentity>,
    pub(crate) attachment_dir: Option<PathBuf>,
}

/// 从恢复记录重建接收状态所需的哈希与进度。
pub(crate) struct ResumeState {
    pub(crate) hasher: DigestHasher,
    pub(crate) received: u64,
    pub(crate) next_seq: u64,
}

/// 接收暂存中可恢复的元数据。
pub(crate) struct IncomingRecoveryParts {
    pub(crate) offer: FileOffer,
    pub(crate) staging_path: PathBuf,
    pub(crate) received: u64,
    pub(crate) next_seq: u64,
    pub(crate) partial_digest: Digest,
}

/// 接收端状态。
pub(crate) struct IncomingTransfer {
    pub(crate) offer: FileOffer,
    staging_path: PathBuf,
    session_root: PathBuf,
    file: Option<File>,
    hasher: DigestHasher,
    received: u64,
    next_seq: u64,
    pub(crate) state: IncomingState,
    commit_target: Option<PathBuf>,
    commit_root: Option<PathBuf>,
    commit_relative: Option<RelativePath>,
    commit_identity: Option<PathIdentity>,
    attachment_dir: Option<PathBuf>,
}

impl IncomingTransfer {
    /// 创建接收状态；暂存文件已排他创建。
    pub(crate) fn new(offer: FileOffer, location: IncomingLocation, file: File) -> Self {
        let IncomingLocation {
            staging_path,
            session_root,
            commit_target,
            commit_root,
            commit_relative,
            commit_identity,
            attachment_dir,
        } = location;
        Self {
            offer,
            staging_path,
            session_root,
            file: Some(file),
            hasher: DigestHasher::new(),
            received: 0,
            next_seq: 0,
            state: IncomingState::Receiving,
            commit_target,
            commit_root,
            commit_relative,
            commit_identity,
            attachment_dir,
        }
    }

    /// 是否可以在连接断开后保留并恢复。
    ///
    /// 只保留共享挂载文件的接收暂存；剪贴板附件是临时数据。零字节暂存没有
    /// 恢复价值，直接丢弃，避免占用恢复配额。
    pub(crate) fn is_recoverable(&self) -> bool {
        self.offer.recoverable
            && self.received > 0
            && matches!(
                self.state,
                IncomingState::Receiving | IncomingState::Suspended
            )
            && matches!(self.offer.destination, Destination::Mount { .. })
    }

    /// 已接收字节数。
    pub(crate) fn received(&self) -> u64 {
        self.received
    }

    /// 消费接收状态，取出跨连接恢复所需的元数据；文件句柄随之关闭。
    pub(crate) fn into_recovery(self) -> IncomingRecoveryParts {
        IncomingRecoveryParts {
            offer: self.offer,
            staging_path: self.staging_path,
            received: self.received,
            next_seq: self.next_seq,
            partial_digest: self.hasher.snapshot(),
        }
    }

    /// 丢弃暂存并返回删除的文件数量。
    pub(crate) fn discard(mut self) -> usize {
        self.state = IncomingState::Cancelled;
        self.cleanup_staging()
    }

    /// 从跨连接恢复记录重建接收状态。
    pub(crate) fn resumed(
        offer: FileOffer,
        location: IncomingLocation,
        file: File,
        state: ResumeState,
    ) -> Self {
        let IncomingLocation {
            staging_path,
            session_root,
            commit_target,
            commit_root,
            commit_relative,
            commit_identity,
            attachment_dir,
        } = location;
        let ResumeState {
            hasher,
            received,
            next_seq,
        } = state;
        Self {
            offer,
            staging_path,
            session_root,
            file: Some(file),
            hasher,
            received,
            next_seq,
            state: IncomingState::Receiving,
            commit_target,
            commit_root,
            commit_relative,
            commit_identity,
            attachment_dir,
        }
    }

    /// 接收一块并校验长度与序号。
    ///
    /// 任何乱序、超长或写入失败都会把传输置为失败，调用方随后清理暂存；不
    /// 尝试“跳过坏块”，否则摘要虽然能发现错误，但已写入的偏移不可信。
    pub(crate) fn receive(&mut self, seq: u64, data: &[u8]) -> Result<ChunkAck, TransferError> {
        if self.state != IncomingState::Receiving {
            return Err(TransferError::InvalidState {
                reason: "transfer is not receiving",
            });
        }
        if seq != self.next_seq {
            return Err(TransferError::InvalidState {
                reason: "chunk sequence is out of order",
            });
        }
        let remaining = self.offer.byte_len.saturating_sub(self.received);
        let expected = remaining.min(self.offer.chunk_bytes as u64);
        if data.is_empty() || data.len() as u64 != expected {
            return Err(TransferError::InvalidInput {
                reason: "chunk length does not match the transfer",
            });
        }
        let file = self.file.as_mut().ok_or(TransferError::InvalidState {
            reason: "staging file is not open",
        })?;
        file.write_all(data).map_err(TransferError::io)?;
        self.hasher.update(data);
        self.received = self.received.saturating_add(data.len() as u64);
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(ChunkAck {
            session_id: self.offer.session_id,
            transfer_id: self.offer.transfer_id,
            seq,
            received_bytes: self.received,
        })
    }

    /// 完成接收、核对摘要并排他提交。
    pub(crate) fn finish(&mut self) -> Result<FinishOutcome, TransferError> {
        if !matches!(
            self.state,
            IncomingState::Receiving | IncomingState::Suspended
        ) {
            return Err(TransferError::InvalidState {
                reason: "transfer cannot be finished in its current state",
            });
        }
        if self.received != self.offer.byte_len {
            self.fail();
            return Err(TransferError::InvalidState {
                reason: "received byte count does not match the offer",
            });
        }
        if self.next_seq != self.offer.chunk_count() {
            self.fail();
            return Err(TransferError::InvalidState {
                reason: "chunk count does not match the offer",
            });
        }
        if let Some(file) = self.file.as_ref()
            && let Err(error) = file.sync_all()
        {
            self.fail();
            return Err(TransferError::io(error));
        }
        let digest = std::mem::replace(&mut self.hasher, DigestHasher::new()).finish();
        if !digest.equals(&self.offer.digest) {
            self.fail();
            return Err(TransferError::DigestMismatch);
        }
        // 先关闭文件句柄，Windows 上才能删除或重命名暂存文件。
        self.file = None;

        let attachment = if self.commit_target.is_some() {
            // 提交前再次解析目标路径：接受 offer 与真正提交之间可能有人创建
            // 链接或占位文件。这里仍不是原子的 no-follow 打开，但把竞态窗口
            // 压缩到一次元数据检查，后续平台适配应改为句柄级校验。
            if let (Some(root), Some(relative)) = (&self.commit_root, &self.commit_relative) {
                if let Some(identity) = self.commit_identity
                    && let Err(error) = verify_directory_identity(root, identity)
                {
                    self.fail();
                    return Err(error);
                }
                match resolve_within(root, relative, ResolveMode::Create) {
                    Ok(ResolvedPath::Missing(refreshed)) => {
                        self.commit_target = Some(refreshed);
                    }
                    Ok(ResolvedPath::Existing(_, _)) => {
                        self.fail();
                        return Err(TransferError::AlreadyExists);
                    }
                    Err(error) => {
                        self.fail();
                        return Err(error);
                    }
                }
            }
            let Some(target) = self.commit_target.clone() else {
                self.fail();
                return Err(TransferError::InvalidState {
                    reason: "commit target disappeared",
                });
            };
            if let Err(error) = commit_exclusive(&self.staging_path, &target) {
                self.fail();
                return Err(error);
            }
            // 创建后再核对一次根身份：如果目录在检查与 create_new 之间被
            // 整体替换，文件可能落到了另一个目录；只删除刚创建的这一个目标，
            // 再按路径拒绝，不触碰其它文件。
            if let (Some(root), Some(identity)) = (&self.commit_root, self.commit_identity)
                && let Err(error) = verify_directory_identity(root, identity)
            {
                remove_file_quietly(&target);
                self.fail();
                return Err(error);
            }
            None
        } else if let Some(directory) = &self.attachment_dir {
            let final_path = directory.join(self.offer.name.as_str());
            if let Err(error) = std::fs::rename(&self.staging_path, &final_path) {
                self.fail();
                return Err(if error.kind() == std::io::ErrorKind::AlreadyExists {
                    TransferError::AlreadyExists
                } else {
                    TransferError::io(error)
                });
            }
            match &self.offer.destination {
                Destination::Clipboard { attachment } => Some(ReadyAttachment {
                    kind: *attachment,
                    name: self.offer.name.clone(),
                    byte_len: self.offer.byte_len,
                    digest,
                    path: final_path,
                    dir: directory.clone(),
                    session_root: self.session_root.clone(),
                }),
                Destination::Mount { .. } => None,
            }
        } else {
            self.fail();
            return Err(TransferError::InvalidState {
                reason: "transfer has no commit destination",
            });
        };

        self.state = IncomingState::Committed;
        Ok(FinishOutcome {
            receipt: CommitReceipt {
                session_id: self.offer.session_id,
                transfer_id: self.offer.transfer_id,
                origin: self.offer.origin,
                target: self.offer.target,
                destination: self.offer.destination.clone(),
                byte_len: self.offer.byte_len,
                digest,
            },
            attachment,
        })
    }

    /// 标记中断并返回续传点。
    pub(crate) fn suspend(&mut self) -> Result<ResumePoint, TransferError> {
        if self.state != IncomingState::Receiving {
            return Err(TransferError::InvalidState {
                reason: "only a receiving transfer can be suspended",
            });
        }
        if let Some(file) = self.file.as_ref() {
            file.sync_all().map_err(TransferError::io)?;
        }
        self.state = IncomingState::Suspended;
        Ok(self.resume_point())
    }

    /// 恢复接收并返回同一续传点，发送端据此回退。
    pub(crate) fn resume(&mut self) -> Result<ResumePoint, TransferError> {
        if self.state != IncomingState::Suspended {
            return Err(TransferError::InvalidState {
                reason: "transfer is not suspended",
            });
        }
        self.state = IncomingState::Receiving;
        Ok(self.resume_point())
    }

    /// 当前续传点。
    fn resume_point(&self) -> ResumePoint {
        ResumePoint {
            session_id: self.offer.session_id,
            transfer_id: self.offer.transfer_id,
            next_seq: self.next_seq,
            received_bytes: self.received,
        }
    }

    /// 取消并删除暂存。
    pub(crate) fn cancel(&mut self) -> Result<TransferCancelReport, TransferError> {
        if self.state == IncomingState::Committed {
            return Err(TransferError::InvalidState {
                reason: "transfer is already committed",
            });
        }
        self.state = IncomingState::Cancelled;
        Ok(TransferCancelReport {
            cancelled: true,
            removed_staging: self.cleanup_staging(),
        })
    }

    /// 失败后清理暂存。
    pub(crate) fn fail(&mut self) {
        self.state = IncomingState::Failed;
        self.cleanup_staging();
    }

    /// 删除暂存文件与附件目录；返回删除的文件数量。
    ///
    /// 只处理本会话创建的暂存路径，不触碰提交目标或任何用户目录。
    fn cleanup_staging(&mut self) -> usize {
        self.file = None;
        let mut removed: usize = 0;
        if remove_file_quietly(&self.staging_path) {
            removed = removed.saturating_add(1);
        }
        if let Some(directory) = &self.attachment_dir {
            // 只删除会话暂存区内的附件目录；即使内部字段被错误构造，也不能
            // 让清理逻辑递归删除用户目录。
            if remove_tree_safely(directory, &self.session_root) > 0 {
                removed = removed.saturating_add(1);
            }
        }
        removed
    }
}

/// 提交完成结果。
pub(crate) struct FinishOutcome {
    pub(crate) receipt: CommitReceipt,
    pub(crate) attachment: Option<ReadyAttachment>,
}

/// 已提交、可供剪贴板引用的附件。
pub(crate) struct ReadyAttachment {
    pub(crate) kind: AttachmentKind,
    pub(crate) name: FileName,
    pub(crate) byte_len: u64,
    pub(crate) digest: Digest,
    pub(crate) path: PathBuf,
    pub(crate) dir: PathBuf,
    session_root: PathBuf,
}

impl ReadyAttachment {
    /// 删除附件目录；返回是否删除了内容。
    ///
    /// 目录必须仍在会话暂存区内；递归删除会跳过链接/重解析点，避免清理路径
    /// 被替换后误删用户目录。
    pub(crate) fn remove(&self) -> bool {
        remove_tree_safely(&self.dir, &self.session_root) > 0
    }
}

/// 计算暂存文件当前长度、摘要与哈希器。
///
/// 恢复时先完整重读暂存文件，再与断开时记录的部分摘要比较；通过后把同一个
/// 哈希器交给接收状态，继续累积，最终仍按完整内容摘要校验。
pub(crate) fn hash_staged_file(path: &Path) -> Result<(u64, Digest, DigestHasher), TransferError> {
    let mut file = File::open(path).map_err(TransferError::io)?;
    let mut hasher = DigestHasher::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(TransferError::io)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total = total
            .checked_add(read as u64)
            .ok_or(TransferError::LimitExceeded {
                limit: "file_bytes",
            })?;
    }
    let digest = hasher.snapshot();
    Ok((total, digest, hasher))
}

/// 计算已打开文件的长度与摘要，并把偏移重置到开头。
///
/// 调用方已确认它是授权范围内的普通文件；这里只负责流式读取，不重新解析
/// 路径，避免检查对象与读取对象不一致。`cancelled` 在每块读取前检查，供
/// 拖放取消在后台哈希期间立即中止，而不是等整文件读完才生效。
pub(crate) fn hash_open_file_cancellable(
    file: &mut File,
    cancelled: impl Fn() -> bool,
) -> Result<(u64, Digest), TransferError> {
    file.seek(SeekFrom::Start(0)).map_err(TransferError::io)?;
    let mut hasher = DigestHasher::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        if cancelled() {
            return Err(TransferError::InvalidState {
                reason: "drop source hashing cancelled",
            });
        }
        let read = file.read(&mut buffer).map_err(TransferError::io)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total = total
            .checked_add(read as u64)
            .ok_or(TransferError::LimitExceeded {
                limit: "file_bytes",
            })?;
    }
    file.seek(SeekFrom::Start(0)).map_err(TransferError::io)?;
    Ok((total, hasher.finish()))
}

/// 计算已打开文件的长度与摘要，并把偏移重置到开头。
///
/// 不可取消的旧入口仍供共享文件发送等路径使用；拖放发送走可取消版本，
/// 在释放状态锁后计算摘要。
pub(crate) fn hash_open_file(file: &mut File) -> Result<(u64, Digest), TransferError> {
    hash_open_file_cancellable(file, || false)
}

/// 排他提交暂存文件到目标。
///
/// 优先硬链接：目标存在时硬链接失败，天然不覆盖；不支持硬链接的文件系统
/// 回退到 `create_new` 复制，仍保证不覆盖已有文件。复制路径在失败时删除
/// 半成品，避免留下可见的残缺文件。
pub(crate) fn commit_exclusive(staging: &Path, target: &Path) -> Result<(), TransferError> {
    match std::fs::hard_link(staging, target) {
        Ok(()) => {
            remove_file_quietly(staging);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(TransferError::AlreadyExists)
        }
        Err(_) => exclusive_copy(staging, target),
    }
}

/// 回退提交：排他创建目标后复制，任何失败都删除目标。
fn exclusive_copy(staging: &Path, target: &Path) -> Result<(), TransferError> {
    let mut source = File::open(staging).map_err(TransferError::io)?;
    let mut destination = match OpenOptions::new().write(true).create_new(true).open(target) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(TransferError::AlreadyExists);
        }
        Err(error) => return Err(TransferError::io(error)),
    };
    let copy = std::io::copy(&mut source, &mut destination).and_then(|_| destination.sync_all());
    if let Err(error) = copy {
        drop(destination);
        remove_file_quietly(target);
        return Err(TransferError::io(error));
    }
    drop(destination);
    remove_file_quietly(staging);
    Ok(())
}

/// 删除文件并忽略“不存在”；其他错误也按未删除处理，不阻断主流程。
fn remove_file_quietly(path: &Path) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => true,
        Err(_) => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::identity::Generation;

    /// 分块大小非法的手工 offer 不得触发除零或空块循环。
    #[test]
    fn chunk_count_is_defensive() {
        let offer = FileOffer {
            session_id: Uuid::from_u128(1),
            transfer_id: Uuid::from_u128(2),
            origin: EndpointIdentity {
                machine: Uuid::from_u128(3),
                generation: Generation::new(1).unwrap(),
            },
            target: EndpointIdentity {
                machine: Uuid::from_u128(4),
                generation: Generation::new(1).unwrap(),
            },
            destination: Destination::Clipboard {
                attachment: AttachmentKind::Files,
            },
            name: FileName::parse("a.txt").unwrap(),
            byte_len: 10,
            digest: Digest::of_bytes(b"1234567890"),
            chunk_bytes: 0,
            recoverable: true,
        };
        assert_eq!(offer.chunk_count(), 0);
    }

    /// Base64 线格式必须可逆，且 Debug 不泄露内容。
    #[test]
    fn chunk_serialization_roundtrip() {
        let chunk = ChunkData::new(vec![0, 1, 2, 250]);
        let encoded = serde_json::to_string(&chunk).unwrap();
        let decoded: ChunkData = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.as_slice(), chunk.as_slice());
        assert!(!format!("{chunk:?}").contains("250"));
    }

    /// 排他提交必须拒绝同名文件，且保留原内容。
    #[test]
    fn exclusive_commit_does_not_overwrite() {
        let base = tempfile::Builder::new()
            .prefix("taovm-commit-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let staging = base.path().join("staging.bin");
        let target = base.path().join("target.bin");
        std::fs::write(&staging, b"new").unwrap();
        std::fs::write(&target, b"old").unwrap();
        assert!(matches!(
            commit_exclusive(&staging, &target),
            Err(TransferError::AlreadyExists)
        ));
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
    }
}
