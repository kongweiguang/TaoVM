// @author kongweiguang
//! TaoVM P13a/P14a 共用的来宾互通数据面。
//!
//! 本 crate 只包含剪贴板与文件传输的领域逻辑，供 P12 认证通道的宿主侧和来宾侧
//! 共同调用：
//!
//! - 剪贴板：纯文本（中文、英文、多行、emoji）、可选图片与文件引用；
//! - 文件：授权挂载内的双向流式分块、SHA-256 摘要、排他提交、取消与续传；
//! - 隔离：会话 UUID、机器 UUID、运行代次、方向、焦点、去重与回环抑制；
//! - 安全：默认只读、一次性挂载批准、相对路径校验、链接/重解析点拒绝；
//! - 共享目录：显式用户确认、目录真实身份与授权版本绑定、只读默认、
//!   按挂载标识列举与传输，不向通道传宿主路径。
//!
//! 不包含：命令执行、SSH、终端、真实系统剪贴板、OS 挂载、虚拟机启动或 UI。
//! 来宾端受控根文件服务在独立 crate `taovm-guest-files` 中实现，仅复用这里的
//! 相对路径与文件身份/链接拒绝原语。
//! 也不实现网络传输：调用方把 [`TransferService`] 的公开 DTO 编成帧，经 P12
//! 已认证通道发送，再把对端帧交回对应方法。
//!
//! 公开 API 有意保持窄：调用方只需要 [`SessionGrant`]、[`TransferService`] 和
//! 少量 DTO。所有状态都在服务内部，按会话清理。
//!
//! # 安全边界
//!
//! - 入站帧必须与认证会话的机器 UUID、运行代次和目标一致；
//! - 路径只接受相对路径，逐段拒绝链接/Windows 重解析点，提交前再次校验；
//! - 挂载默认只读，读写需要用户显式、一次性批准；
//! - 文件同名不覆盖，提交使用硬链接或 `create_new` 排他创建；
//! - 失败、取消或断线只清理自己的会话/恢复暂存，不触碰用户目录或源文件；
//! - 共享挂载文件可跨连接恢复，剪贴板附件与系统剪贴板数据不跨会话保留。

// `deny` 而不是 `forbid`：共享目录身份需要 Windows 句柄级查询（卷序列号、文件
// 索引与硬链接数），std 的稳定 API 不提供。唯一例外是
// `win_file_identity.rs`，它自己写 `#![allow(unsafe_code)]`；
// `cargo xtask architecture` 会确认其它文件仍被拒绝，且该文件只做只读查询。
#![deny(unsafe_code)]

mod clipboard;
mod dedup;
mod digest;
mod error;
mod focus;
mod identity;
mod image;
mod limits;
pub mod machine_tree;
mod mount;
mod path;
mod policy;
mod recovery;
mod secure_fs;
mod session;
mod share;
mod transfer;
// 平台句柄适配同时包含 Windows 与 Unix 的窄 FFI；具体 `unsafe` 仍只在这个
// 架构门禁批准的单文件模块里。
mod win_file_identity;

/// 通道单帧上限；P12 传输层为 64 KiB，这里留 4 KiB 余量。
pub const MAX_FRAME_BYTES: usize = 60 * 1024;

pub use clipboard::{
    AppliedClipboard, AppliedFile, AppliedImage, AttachmentKind, AttachmentRef, ClipboardContent,
    ClipboardOffer, ClipboardReceipt, ClipboardSink, ImageMime, MemoryClipboard, ReceiptStatus,
    RejectReason, SendOutcome, SinkError,
};
pub use digest::{Digest, digest_file, digest_rgba_image};
pub use error::TransferError;
pub use identity::{
    CAPABILITY_CLIPBOARD_FILES, CAPABILITY_CLIPBOARD_IMAGE, CAPABILITY_CLIPBOARD_TEXT,
    CAPABILITY_FILE_TRANSFER, CAPABILITY_SHARED_FOLDERS, EndpointIdentity, Generation, Role,
    SUPPORTED_PROTOCOL_MAJOR, SessionGrant, SessionId,
};
pub use image::{
    DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES, MAX_PNG_DIMENSION, MAX_PNG_PIXELS, PNG_SIGNATURE, PngError,
    PngInfo, validate_png,
};
pub use limits::TransferLimits;
pub use mount::{
    ApprovalRequestId, DropFileGrant, DropFileId, DropSourceError, MountAccess, MountGrant,
    MountId, MountRequest, UserApproval, UserConfirmation,
};
pub use path::{
    FileName, PathIdentity, RelativePath, is_link_or_reparse, reject_hard_linked_file,
    validate_real_directory_chain,
};
pub use policy::{ClipboardDirection, ClipboardKind, ClipboardPolicy};
pub use recovery::{RecoverableSummary, RecoveryDirection};
pub use secure_fs::{SecureDir, SecureEntry, SecureEntryKind, SecureFsError};
pub use session::{
    CleanupReport, DropSendPreparation, ServiceConfig, SessionOptions, TransferService,
};
pub use share::{
    MAX_DIRECTORY_ENTRIES, RevokedShare, SHARE_SCHEMA_VERSION, ShareApprovalPreview,
    ShareConfirmation, ShareEntry, ShareEntryKind, ShareGrant, ShareId, ShareLedger,
    ShareLedgerSnapshot, ShareListing, ShareRecord, ShareStaleReason, ShareState, list_directory,
};
pub use transfer::{
    ChunkAck, ChunkData, CommitReceipt, Destination, FileAccept, FileChunk, FileOffer,
    MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, ResumePoint, SendState, TransferCancelReport,
};
