// @author kongweiguang
//! 来宾端显式授权根内的受控文件操作（`guest_files` 数据面）。
//!
//! 设计边界：
//! - 根由**来宾**本地配置显式授权，协议只传根标识与相对路径；宿主看不到
//!   来宾绝对路径，也不能指定宿主路径或新增宿主共享。
//! - 宿主侧只有 [`plane::FilePlane`] 排队面，不读写任何文件系统；真实文件 I/O
//!   只在来宾工具的 [`guest::GuestFileHost`] 中执行，且每一项操作都先复核根身份。
//! - 内容通过有界 base64 分块进入 `guest_file_*` 数据帧；默认不覆盖，显式覆盖
//!   也先在目标同目录写临时文件并校验摘要，再排他提交或安全替换。
//! - 所有协议类型 `deny_unknown_fields`；旧会话/旧代次的确认与事件被拒绝或忽略。

#![forbid(unsafe_code)]

pub mod error;
pub mod guest;
pub mod plane;
pub mod request;
pub mod root;

pub use error::{FileError, codes};
pub use guest::GuestFileHost;
pub use plane::{FilePlane, FilePlaneSnapshot};
pub use request::{
    DEFAULT_TIMEOUT_MS, FileAck, FileAction, FileActionKind, FileDirective, FileEntry,
    FileEntryKind, FileEvent, FileFence, FileOperationState, FileOperationView, FilePoll,
    FileRequest, FileResult, MAX_ACTIVE_UPLOADS, MAX_CHUNK_BYTES, MAX_FILE_BYTES, MAX_LIST_ENTRIES,
    MAX_QUEUED_OPERATIONS, MAX_READ_BYTES, MAX_TIMEOUT_MS, PAYLOAD_BUDGET_BYTES, POLL_TYPE,
    TYPE_PREFIX, UPLOAD_TTL_MS, decode_chunk, decode_poll, encode_base64, encode_poll,
    is_file_frame, normalize_sha256, sha256_hex, validate_root_shape,
};
pub use root::{FileRootAccess, GuestFileRoot, validate_root_id, validate_root_set};
