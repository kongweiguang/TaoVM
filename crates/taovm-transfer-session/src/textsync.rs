// @author kongweiguang
//! 纯文本剪贴板同步的准入、去环与生命周期协调。
//!
//! 这一层只处理“文本是否允许现在同步、是否会形成回环、会话失效后谁负责
//! 取消”三件事。真正的会话校验、长度上限、pending 记录与回执核对仍由
//! [`TransferService`] 负责；本模块不复制数据面状态机，也不打开真实系统
//! 剪贴板。
//!
//! 设计约束：
//! - 系统交互只能通过 [`TextClipboardIo`] 这一个窄端口；进程内实现只用于
//!   验收，产品路径在没有真实适配器时不得报告就绪；
//! - 焦点、锁屏、接管、撤销与代次变化都是“使旧排队失效”的事件，必须先取
//!   消已经构造但尚未确认的文本，不能等对端回执；
//! - 接收端先核对绑定身份再触碰落点，旧会话/别的机器的内容即使到达本层也
//!   不会写入系统剪贴板；
//! - **未证实解锁不碰剪贴板**：只有平台探测给出 `Unlocked`（或初始化时显式
//!   开启的调用方权威）才允许读/写；`Locked`/`Unknown`/无证据一律按锁屏；
//! - **历史不补发**：解锁、恢复焦点与恢复暂停后的第一份内容只当基线，哪怕
//!   取基线的那一刻读不到剪贴板，也不会把暂停期间复制的内容当成新事件；
//! - 所有状态与错误都不保存正文，`Debug` 只输出计数、标识与原因码。

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use taovm_transfer::{
    AppliedClipboard, ClipboardDirection, ClipboardOffer, ClipboardPolicy, ClipboardReceipt,
    ClipboardSink, Digest, EndpointIdentity, RejectReason, Role, SendOutcome, SessionGrant,
    SessionId, SinkError, TransferError, TransferLimits, TransferService,
};
use thiserror::Error;
use uuid::Uuid;

/// 系统文本剪贴板适配器的就绪状态。
///
/// 适配器每次查询都必须重新检查系统授权，不能缓存“曾经允许过”的结果：
/// 用户在系统设置里撤销权限后，本层必须立即停止写入并取消滞留文本。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardReadiness {
    /// 系统授权已确认，可以写入文本。
    Ready,
    /// 需要用户在系统中授予剪贴板/辅助功能权限。
    PermissionRequired,
    /// 系统剪贴板正被其他程序占用；可重试，不等同于权限撤销。
    Busy,
    /// 当前平台没有可用的文本剪贴板适配器。
    AdapterUnavailable,
}

impl ClipboardReadiness {
    /// 稳定状态码，供界面与诊断使用；不包含路径或授权细节。
    pub fn code(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::PermissionRequired => "permission_required",
            Self::Busy => "busy",
            Self::AdapterUnavailable => "adapter_unavailable",
        }
    }
}

/// 最窄的系统文本剪贴板适配层。
///
/// 只有写入和就绪查询：本阶段不做真实剪贴板读取、不监听用户复制事件，也
/// 不执行任何系统命令。实现者不得在 `write_text` 内再次广播内容，否则会
/// 绕过本层的回环抑制；也不得把正文写进日志或错误。
pub trait TextClipboardIo: Send {
    /// 写入一份已经通过准入与身份校验的文本。
    fn write_text(&mut self, text: &str) -> Result<(), SinkError>;

    /// 读取当前系统文本；没有文本或格式不匹配时返回 `None`。
    ///
    /// 默认实现表示适配器不支持读取（例如只写适配器）；调用方必须把
    /// `None` 当成“没有可同步内容”，不能据此认为剪贴板为空。
    fn read_text(&mut self) -> Result<Option<String>, SinkError> {
        Ok(None)
    }

    /// 写入一份已经过 PNG 校验与策略准入的图片字节。
    ///
    /// 默认实现明确拒绝：只实现文本的适配器/平台不能静默吞掉图片，也不能
    /// 被上层误认为“图片已同步”。支持图片的适配器（Windows 与测试替身）
    /// 必须自行再次校验尺寸/字节上限后再触碰系统剪贴板。
    fn write_image(&mut self, _png: &[u8]) -> Result<(), SinkError> {
        Err(SinkError::new("clipboard_image_unavailable"))
    }

    /// 读取当前系统剪贴板中的 PNG 图片；没有图片或类型不匹配返回 `None`。
    ///
    /// 与 `read_text` 一样，返回 `None` 不是权限/平台失败；平台不可用应返回
    /// 错误并由 `image_readiness` 报告原因。
    fn read_image(&mut self) -> Result<Option<Vec<u8>>, SinkError> {
        Err(SinkError::new("clipboard_image_unavailable"))
    }

    /// 计算图片的稳定内容摘要；默认按 PNG 字节。
    ///
    /// 平台适配器在系统剪贴板往返会重编码 PNG 时覆写为解码后的像素摘要，
    /// 让回环/重复抑制不依赖压缩字节一致；实现必须同样遵守有界尺寸限制。
    fn image_digest(&self, png: &[u8]) -> Result<Digest, SinkError> {
        Ok(Digest::of_bytes(png))
    }

    /// 无内容读取的剪贴板变化标记；有标记时上层可跳过未变化剪贴板的
    /// 重复读取/重编码与相同失败内容的无限重试。
    ///
    /// 默认返回 `None`：旧适配器无需修改即可工作，上层退化为有界退避
    /// 限流；平台适配器应返回单调变化且不暴露内容的值。
    fn image_change_marker(&self) -> Option<u64> {
        None
    }

    /// 当前是否具备写入能力；每次调用都应重新检查系统权限。
    fn readiness(&self) -> ClipboardReadiness;

    /// 图片剪贴板就绪状态；默认与文本分离，未实现图片的适配器为不可用。
    ///
    /// 为什么单独查询而不是复用 `readiness`：文本可用不代表平台图片格式与
    /// 会话已获验证（例如未验证的 macOS 图片路径），不能让上层误报就绪。
    fn image_readiness(&self) -> ClipboardReadiness {
        ClipboardReadiness::AdapterUnavailable
    }
}

/// 可共享的适配器句柄。
///
/// 宿主通道与验收代码需要同时持有同一个假适配器以观察写入计数；真实实现
/// 也应保持单实例，避免两个适配器各自维护一份系统状态。
pub type SharedTextClipboard = Arc<Mutex<Box<dyn TextClipboardIo>>>;

/// 系统会话锁屏状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLockState {
    /// 当前会话已锁屏。
    Locked,
    /// 当前会话已解锁。
    Unlocked,
    /// 查询失败或平台不支持；上层必须按锁屏处理。
    Unknown,
}

impl SessionLockState {
    /// 除明确 `Unlocked` 外一律停止同步（fail closed）。
    pub fn blocks_sync(self) -> bool {
        !matches!(self, Self::Unlocked)
    }
}

/// 系统会话锁屏查询端口。
///
/// 每次实际读写前调用，结果不能只由定时器缓存；平台适配器在这里集中
/// WTS/CGSession 查询，数据面不直接接触 OS。
pub trait SessionLockProbe: Send + Sync {
    /// 当前锁屏状态；失败必须返回 `Unknown`。
    fn state(&self) -> SessionLockState;
}

/// 把具体适配器包装成共享句柄。
pub fn shared_text_clipboard(io: impl TextClipboardIo + 'static) -> SharedTextClipboard {
    Arc::new(Mutex::new(Box::new(io)))
}

/// 进程内文本剪贴板：只用于单元测试与隔离验收。
///
/// 它不接触系统剪贴板、不读取用户数据，也不会在 Drop 时清理任何真实状态。
/// 正文只保存在内存中，`Debug` 只输出写入次数与就绪状态。
pub struct InMemoryTextClipboard {
    text: Option<String>,
    image: Option<Vec<u8>>,
    readiness: ClipboardReadiness,
    image_readiness: ClipboardReadiness,
    writes: usize,
    reads: usize,
    image_writes: usize,
    image_reads: usize,
    /// 图片因任何复制/写入/清空而发生变化的标记；只用于避免重复读取，
    /// 不含图片内容。
    image_revision: u64,
    /// 合成验收可让摘要与原始 PNG 字节摘要不同，模拟像素摘要适配器。
    distinct_pixel_digest: bool,
    /// 合成验收可关闭变化标记，覆盖返回 `None` 的旧/无标记适配器路径。
    marker_enabled: bool,
    /// 合成验收模拟延迟渲染：下一次图片读取期间推进变化标记。
    bump_marker_on_next_image_read: bool,
    fail_next: bool,
    fail_next_image: bool,
    fail_next_image_read: Option<&'static str>,
}

impl InMemoryTextClipboard {
    /// 用指定就绪状态创建空剪贴板。
    pub fn new(readiness: ClipboardReadiness) -> Self {
        Self {
            text: None,
            image: None,
            readiness,
            image_readiness: readiness,
            writes: 0,
            reads: 0,
            image_writes: 0,
            image_reads: 0,
            image_revision: 0,
            distinct_pixel_digest: false,
            marker_enabled: true,
            bump_marker_on_next_image_read: false,
            fail_next: false,
            fail_next_image: false,
            fail_next_image_read: None,
        }
    }

    /// 就绪状态的便捷构造。
    pub fn ready() -> Self {
        Self::new(ClipboardReadiness::Ready)
    }

    /// 模拟系统授权变化，用于验证“撤销权限后取消滞留消息”。
    ///
    /// 合成剪贴板把文本与图片的就绪默认绑定为同一次授权变化；需要分别验证
    /// 两种能力时使用 `set_image_readiness`。
    pub fn set_readiness(&mut self, readiness: ClipboardReadiness) {
        self.readiness = readiness;
        self.image_readiness = readiness;
    }

    /// 单独模拟图片剪贴板授权变化；用于证明文本与图片就绪互不冒充。
    pub fn set_image_readiness(&mut self, readiness: ClipboardReadiness) {
        self.image_readiness = readiness;
    }

    /// 让下一次写入失败一次，验证回执与重试路径。
    pub fn fail_next_write(&mut self) {
        self.fail_next = true;
    }

    /// 让下一次图片写入失败一次，验证图片落点错误回执。
    pub fn fail_next_image_write(&mut self) {
        self.fail_next_image = true;
    }

    /// 让下一次图片读取返回指定稳定原因码；用于合成验收读取失败、
    /// 宽限重试与上限拒绝，不触碰真实系统剪贴板。
    pub fn fail_next_image_read(&mut self, reason: &'static str) {
        self.fail_next_image_read = Some(reason);
    }

    /// 关闭变化标记，模拟只实现图片读写/摘要、不提供无内容标记的旧适配器。
    pub fn disable_image_change_marker(&mut self) {
        self.marker_enabled = false;
    }

    /// 让适配器摘要与原始 PNG 字节摘要不同，模拟 Windows 像素摘要；
    /// 同一 PNG 稳定、不同字节不同，覆盖基线与轮询必须共用摘要口径的回归。
    pub fn use_distinct_pixel_digest(&mut self) {
        self.distinct_pixel_digest = true;
    }

    /// 模拟 Windows 延迟渲染：下一次读取触发剪贴板序号变化（读取期间
    /// 标记推进），用于验证基线不会因标记漂移补发历史图片。
    pub fn bump_marker_on_next_image_read(&mut self) {
        self.bump_marker_on_next_image_read = true;
    }

    /// 最近一次写入的文本；仅用于测试断言，不进入产品诊断。
    pub fn last_text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    /// 成功写入次数。
    pub fn writes(&self) -> usize {
        self.writes
    }

    /// 成功读取次数。
    ///
    /// 为什么要单独计数：验收不仅看“有没有写错内容”，还要证明“锁屏/未证实
    /// 解锁时根本没有去读系统剪贴板”。读取本身就是对用户数据的一次访问。
    pub fn reads(&self) -> usize {
        self.reads
    }

    /// 最近一次写入的图片字节；仅用于测试断言，不进入产品诊断。
    pub fn last_image(&self) -> Option<&[u8]> {
        self.image.as_deref()
    }

    /// 图片成功写入次数。
    pub fn image_writes(&self) -> usize {
        self.image_writes
    }

    /// 图片成功读取次数。
    pub fn image_reads(&self) -> usize {
        self.image_reads
    }

    /// 清空内存内容与计数；不等同于系统剪贴板“清空”语义。
    pub fn clear(&mut self) {
        self.text = None;
        self.image = None;
        self.writes = 0;
        self.reads = 0;
        self.image_writes = 0;
        self.image_reads = 0;
        self.image_revision = self.image_revision.wrapping_add(1);
        self.bump_marker_on_next_image_read = false;
        self.fail_next_image_read = None;
    }

    /// 直接设置内存图片，模拟用户复制了一张合成 PNG；不计入写入次数。
    /// 每次设置都推进变化标记，即使字节相同也代表一次新的复制事件。
    pub fn set_image(&mut self, bytes: impl Into<Vec<u8>>) {
        self.image = Some(bytes.into());
        self.image_revision = self.image_revision.wrapping_add(1);
    }

    /// 直接设置内存文本，模拟用户在系统剪贴板里复制了内容。
    ///
    /// 只供单测/隔离验收使用；不会递增成功写入次数。
    pub fn set_text(&mut self, text: impl Into<String>) {
        self.text = Some(text.into());
    }
}

impl TextClipboardIo for InMemoryTextClipboard {
    /// 未就绪时拒绝写入；失败注入只影响一次调用。
    fn write_text(&mut self, text: &str) -> Result<(), SinkError> {
        if self.readiness != ClipboardReadiness::Ready {
            return Err(SinkError::new("clipboard_not_ready"));
        }
        if self.fail_next {
            self.fail_next = false;
            return Err(SinkError::new("injected clipboard failure"));
        }
        self.text = Some(text.to_owned());
        self.writes = self.writes.saturating_add(1);
        Ok(())
    }

    /// 读取内存中的当前文本；未就绪时拒绝读取，避免把“无权限”当成空剪贴板。
    fn read_text(&mut self) -> Result<Option<String>, SinkError> {
        if self.readiness != ClipboardReadiness::Ready {
            return Err(SinkError::new("clipboard_not_ready"));
        }
        self.reads = self.reads.saturating_add(1);
        Ok(self.text.clone())
    }

    /// 写入内存图片；未就绪时拒绝，失败注入只影响一次。
    fn write_image(&mut self, png: &[u8]) -> Result<(), SinkError> {
        if self.image_readiness != ClipboardReadiness::Ready {
            return Err(SinkError::new("clipboard_image_not_ready"));
        }
        if self.fail_next_image {
            self.fail_next_image = false;
            return Err(SinkError::new("injected clipboard failure"));
        }
        self.image = Some(png.to_vec());
        self.image_revision = self.image_revision.wrapping_add(1);
        self.image_writes = self.image_writes.saturating_add(1);
        Ok(())
    }

    /// 读取内存图片；未就绪时拒绝，避免把权限缺失当成空剪贴板。
    fn read_image(&mut self) -> Result<Option<Vec<u8>>, SinkError> {
        if self.image_readiness != ClipboardReadiness::Ready {
            return Err(SinkError::new("clipboard_image_not_ready"));
        }
        self.image_reads = self.image_reads.saturating_add(1);
        if let Some(reason) = self.fail_next_image_read.take() {
            return Err(SinkError::new(reason));
        }
        let image = self.image.clone();
        if self.bump_marker_on_next_image_read {
            self.bump_marker_on_next_image_read = false;
            self.image_revision = self.image_revision.wrapping_add(1);
        }
        Ok(image)
    }

    /// 合成像素摘要：与原始字节摘要不同，但同一图片跨读取稳定。
    fn image_digest(&self, png: &[u8]) -> Result<Digest, SinkError> {
        if self.distinct_pixel_digest {
            let mut canonical = Vec::with_capacity(6 + png.len());
            canonical.extend_from_slice(b"pixel:");
            canonical.extend_from_slice(png);
            Ok(Digest::of_bytes(&canonical))
        } else {
            Ok(Digest::of_bytes(png))
        }
    }

    /// 返回构造时或最近一次设置的就绪状态。
    fn readiness(&self) -> ClipboardReadiness {
        self.readiness
    }

    /// 返回构造时或最近一次设置的图片就绪状态。
    fn image_readiness(&self) -> ClipboardReadiness {
        self.image_readiness
    }

    /// 内存图片的变化标记：只暴露单调计数，不暴露图片字节；可显式关闭
    /// 以覆盖无标记适配器的基线/退避路径。
    fn image_change_marker(&self) -> Option<u64> {
        self.marker_enabled.then_some(self.image_revision)
    }
}

impl fmt::Debug for InMemoryTextClipboard {
    /// 不输出正文：测试失败信息与日志都不能带用户剪贴板内容。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InMemoryTextClipboard")
            .field("readiness", &self.readiness)
            .field("writes", &self.writes)
            .field("reads", &self.reads)
            .field("has_text", &self.text.is_some())
            .field("image_writes", &self.image_writes)
            .field("image_reads", &self.image_reads)
            .field("has_image", &self.image.is_some())
            .finish()
    }
}

/// 共享内存适配器也实现端口，便于宿主与验收代码同时持有一份实例。
impl TextClipboardIo for Arc<Mutex<InMemoryTextClipboard>> {
    /// 转发写入。
    fn write_text(&mut self, text: &str) -> Result<(), SinkError> {
        self.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_text(text)
    }

    /// 转发读取。
    fn read_text(&mut self) -> Result<Option<String>, SinkError> {
        self.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .read_text()
    }

    /// 转发图片写入。
    fn write_image(&mut self, png: &[u8]) -> Result<(), SinkError> {
        self.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_image(png)
    }

    /// 转发图片读取。
    fn read_image(&mut self) -> Result<Option<Vec<u8>>, SinkError> {
        self.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .read_image()
    }

    /// 转发就绪查询。
    fn readiness(&self) -> ClipboardReadiness {
        self.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .readiness()
    }

    /// 转发图片就绪查询。
    fn image_readiness(&self) -> ClipboardReadiness {
        self.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .image_readiness()
    }

    /// 转发图片摘要计算。
    fn image_digest(&self, png: &[u8]) -> Result<Digest, SinkError> {
        self.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .image_digest(png)
    }

    /// 转发无内容图片变化标记。
    fn image_change_marker(&self) -> Option<u64> {
        self.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .image_change_marker()
    }
}

/// 文本同步未就绪的稳定原因。
///
/// 顺序即状态报告优先级：先说明缺少绑定/能力，再说明系统权限，最后说明
/// 焦点与方向，便于界面给出可执行的下一步。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextSyncBlocker {
    /// 还没有认证后的数据会话。
    NotBound,
    /// 双方没有协商 `clipboard_text` 能力。
    CapabilityMissing,
    /// 系统剪贴板权限未授予。
    PermissionRequired,
    /// 当前平台没有文本剪贴板适配器。
    AdapterUnavailable,
    /// 系统锁屏或会话已锁定。
    Locked,
    /// 系统剪贴板正被其他程序占用。
    Busy,
    /// 虚拟机暂停或通道临时停止。
    Suspended,
    /// 虚拟机窗口不是当前焦点。
    Unfocused,
    /// 用户关闭了该方向。
    DirectionDisabled,
    /// 用户没有开启图片剪贴板（与文本独立，默认关闭）。
    ImagesDisabled,
    /// 只读快照没有执行平台剪贴板/权限探测；不能据此声称就绪。
    ReadOnlySnapshot,
}

impl TextSyncBlocker {
    /// 稳定原因码；与错误码、界面提示共用。
    pub fn code(self) -> &'static str {
        match self {
            Self::NotBound => "not_bound",
            Self::CapabilityMissing => "capability_missing",
            Self::PermissionRequired => "permission_required",
            Self::AdapterUnavailable => "adapter_unavailable",
            Self::Locked => "locked",
            Self::Busy => "busy",
            Self::Suspended => "suspended",
            Self::Unfocused => "unfocused",
            Self::DirectionDisabled => "direction_disabled",
            Self::ImagesDisabled => "images_disabled",
            Self::ReadOnlySnapshot => "read_only_snapshot",
        }
    }
}

impl fmt::Display for TextSyncBlocker {
    /// 只输出原因码，避免把系统授权细节或路径带进日志。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

/// 文本同步的可展示状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TextSyncStatus {
    /// 只有全部条件满足才为 true；任何权限/能力缺失都必须是 false。
    pub ready: bool,
    /// 未就绪原因；ready 时为 None。
    pub blocker: Option<TextSyncBlocker>,
    /// 当前方向。
    pub direction: ClipboardDirection,
    /// 绑定的 P12 会话标识。
    pub session_id: Option<Uuid>,
    /// 对端机器 UUID。
    pub peer_machine: Option<Uuid>,
    /// 权威宿主代次。
    pub generation: Option<u64>,
    /// 尚未确认的文本数量。
    pub pending: usize,
    /// 已写入本地落点的文本数量。
    pub applied: u64,
    /// 被抑制的重复/回环数量。
    pub suppressed: u64,
    /// 因生命周期事件取消的数量。
    pub cancelled: u64,
    /// 最近一次**自动轮询**被“内容本身”拒绝的稳定原因码。
    ///
    /// 为什么需要它：`limit_exceeded`/`duplicate_content` 这类拒绝不会被
    /// 重复重试，只会在首次发生时返回一次错误；界面需要有一个持久字段把
    /// 这件事说清楚，否则用户只看到“没反应”。字段只存原因码，不存正文、
    /// 摘要或路径；内容变化或成功发送后清空。
    pub last_error: Option<&'static str>,
}

impl TextSyncStatus {
    /// 未配置或不存在的通道使用的统一“不可用”状态。
    pub fn unavailable(blocker: TextSyncBlocker) -> Self {
        Self {
            ready: false,
            blocker: Some(blocker),
            direction: ClipboardDirection::Off,
            session_id: None,
            peer_machine: None,
            generation: None,
            pending: 0,
            applied: 0,
            suppressed: 0,
            cancelled: 0,
            last_error: None,
        }
    }
}

/// 本地回环/重复粘贴被抑制的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuppressionReason {
    /// 刚由对端写入本地剪贴板，原样回传会形成环路。
    Echo,
    /// 与最近一次本地发送内容相同，属于重复粘贴事件。
    Duplicate,
}

impl SuppressionReason {
    /// 稳定原因码。
    pub fn code(self) -> &'static str {
        match self {
            Self::Echo => "echo_suppressed",
            Self::Duplicate => "duplicate_suppressed",
        }
    }
}

impl fmt::Display for SuppressionReason {
    /// 只输出原因码。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

/// 文本同步准入/接收错误。
///
/// 不实现 `Clone`：内部可能包含 [`TransferError`] 的 I/O 分类；错误文本与
/// `code()` 都不带正文、路径或凭据。
#[derive(Debug, Error)]
pub enum TextSyncError {
    /// 当前不满足同步条件。
    #[error("text sync is not ready: {0}")]
    NotReady(TextSyncBlocker),
    /// 用户关闭了方向。
    #[error("text sync direction is disabled")]
    DirectionDisabled,
    /// 重复或回环内容被抑制。
    #[error("text content suppressed: {0}")]
    Suppressed(SuppressionReason),
    /// 对端拒绝。
    #[error("text content rejected: {reason:?}")]
    Rejected {
        /// 稳定拒绝原因。
        reason: RejectReason,
    },
    /// 超过内容上限（文本或图片共用同一稳定错误码）。
    #[error("content limit exceeded: {limit}")]
    LimitExceeded {
        /// 稳定上限名称。
        limit: &'static str,
    },
    /// 图片字节不是合法且有界的 PNG。
    #[error("clipboard image is invalid or exceeds dimensions")]
    InvalidImage,
    /// 对端在附件传输中途取消；发送端清理本地暂存且不自动重发同一份内容。
    #[error("content transfer was cancelled by the peer")]
    Cancelled,
    /// 绑定/身份不匹配，旧会话或别的机器不能写入本端。
    #[error("stale text session: {reason}")]
    StaleSession {
        /// 稳定原因短语。
        reason: &'static str,
    },
    /// 数据面错误。
    #[error(transparent)]
    Transfer(#[from] TransferError),
    /// 系统剪贴板适配器错误；只保留稳定原因短语。
    #[error("clipboard adapter error: {reason}")]
    Adapter {
        /// 稳定原因短语。
        reason: &'static str,
    },
}

impl TextSyncError {
    /// 稳定原因码；界面与验收都按此匹配。
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotReady(blocker) => blocker.code(),
            Self::DirectionDisabled => "direction_disabled",
            Self::Suppressed(reason) => reason.code(),
            Self::Rejected { reason } => reason.code(),
            Self::LimitExceeded { .. } => "limit_exceeded",
            Self::InvalidImage => "invalid_content",
            Self::Cancelled => "cancelled",
            Self::StaleSession { .. } => "stale_session",
            Self::Transfer(error) => error.code(),
            Self::Adapter { reason } => reason,
        }
    }

    /// 这次失败是否值得在下一个 tick 重试同一份内容。
    ///
    /// 为什么要分：`limit_exceeded`、`duplicate_content`、方向/策略/能力不符
    /// 都是“这份内容当前不被接受”，每次轮询重算只会反复报错；只有锁定/焦点
    /// 竞态、会话关闭与适配器忙这类时序问题，恢复后同一份内容应该能正常发出。
    /// 调用方对非临时错误保留摘要作为基线，对临时错误恢复旧基线。
    ///
    /// 只依赖稳定错误类型与原因码，不看正文、大小或摘要。
    pub fn is_transient(&self) -> bool {
        match self {
            // 持久配置/握手阻断不是时序问题：反复重试不会成功且会制造空转。
            Self::NotReady(
                TextSyncBlocker::ImagesDisabled
                | TextSyncBlocker::DirectionDisabled
                | TextSyncBlocker::CapabilityMissing,
            ) => false,
            // 时序/环境：重试可能成功。
            Self::NotReady(_) | Self::Adapter { .. } => true,
            Self::Transfer(error) => matches!(
                error,
                TransferError::FocusLost
                    | TransferError::SessionClosed
                    | TransferError::SessionMismatch
                    | TransferError::InvalidState { .. }
                    | TransferError::Cancelled
                    | TransferError::Preempted
                    | TransferError::Io { .. }
            ),
            // 内容级/策略级：同一份内容在当前状态下重试不会成功。
            Self::LimitExceeded { .. }
            | Self::InvalidImage
            | Self::Cancelled
            | Self::Rejected { .. }
            | Self::Suppressed(_)
            | Self::DirectionDisabled
            | Self::StaleSession { .. } => false,
        }
    }
}

/// 已通过准入并构造出的待发送文本。
///
/// 只带 offer 与显式标记；正文在 offer 内，`Debug` 由 offer 的脱敏实现保证
/// 不会打印出来。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedText {
    /// P13 剪贴板 offer。
    pub offer: ClipboardOffer,
    /// 是否由用户显式发送（显式发送允许 A→B→A 的重复内容）。
    pub explicit: bool,
}

/// 文本同步绑定：只接受认证会话事实。
///
/// 字段私有，外部只能通过 [`TextSync::bind`] 建立绑定，避免调用方手工拼出
/// 一个“看起来已认证”的机器/代次。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextSyncBinding {
    session_id: Uuid,
    local: EndpointIdentity,
    peer: EndpointIdentity,
    role: Role,
}

impl TextSyncBinding {
    /// 绑定的 P12 会话标识。
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// 本端身份。
    pub fn local(&self) -> EndpointIdentity {
        self.local
    }

    /// 对端身份。
    pub fn peer(&self) -> EndpointIdentity {
        self.peer
    }

    /// 本端角色。
    pub fn role(&self) -> Role {
        self.role
    }
}

/// 待确认文本的脱敏记录。
///
/// 只保存内容标识，不保存正文或摘要：取消与状态展示都只需要标识，少一份
/// 可被误写进日志的内容派生数据。
type PendingText = Uuid;

/// 文本同步协调器。
///
/// 它不拥有 [`TransferService`]：调用方在同一个 `&mut` 临界区内把服务传入，
/// 这样宿主、来宾工具和测试可以共用同一套数据面状态机，也避免本模块复制
/// 挂载、恢复区或文件传输逻辑。
pub struct TextSync {
    clipboard: SharedTextClipboard,
    policy: ClipboardPolicy,
    limits: TransferLimits,
    binding: Option<TextSyncBinding>,
    /// 宿主窗口是否聚焦；来宾没有多虚拟机焦点，本字段对 Guest 不参与判断。
    focused: bool,
    /// 系统会话是否锁定（锁屏、快速用户切换等）。
    locked: bool,
    /// 虚拟机暂停或通道临时停止；暂停期间不读不写。
    suspended: bool,
    pending: BTreeSet<PendingText>,
    /// 最近一次本端发送的摘要；用于抑制重复粘贴事件。
    last_sent_digest: Option<Digest>,
    /// 最近一次对端写入本地落点的摘要；用于抑制回环。
    last_applied_digest: Option<Digest>,
    /// 最近一次看到的系统剪贴板摘要；用于只发送真实变化。
    last_seen_local_digest: Option<Digest>,
    /// 是否还需要把“当前系统剪贴板”记为基线。
    ///
    /// 解锁/恢复焦点/恢复暂停后必须重新取基线：基线之前的内容属于历史，不
    /// 能当成新的复制事件发送。取基线失败（剪贴板被占用、权限抖动）时这个
    /// 标记保持 true，下一次轮询只把当时内容记为基线而不发送，因此“解锁瞬间
    /// 读不到”不会变成“锁屏期间的历史被补发”。
    baseline_pending: bool,
    /// 是否允许调用方在没有平台探测时自行声明解锁（合成适配器/离线验收）。
    ///
    /// 默认 false：没有 WTS/CGSession 证据就没有“已解锁”，`set_locked(false)`
    /// 会被拒绝且不读写剪贴板。只有把调用方当作会话权威的场景（来宾工具内部
    /// 会话服务、内存适配器验收）才显式打开。
    caller_lock_evidence: bool,
    /// 系统锁屏查询；每次读写前调用，不能用定时器缓存代替。
    lock_probe: Option<Arc<dyn SessionLockProbe>>,
    applied: u64,
    suppressed: u64,
    cancelled: u64,
    /// 最近一次自动轮询被内容级拒绝的原因码（见 `TextSyncStatus::last_error`）。
    ///
    /// 与 `last_seen_local_digest` 配合：内容级拒绝后保留摘要作为基线，
    /// 同一个摘要不再重新校验/报错；摘要变化时清空提示。
    last_rejection: Option<&'static str>,
}

impl TextSync {
    /// 创建协调器；默认未聚焦，宿主必须显式报告窗口焦点。
    ///
    /// 默认不聚焦是安全取舍：没有焦点事件时不应把内容送进后台虚拟机。
    pub fn new(
        clipboard: SharedTextClipboard,
        policy: ClipboardPolicy,
        limits: TransferLimits,
    ) -> Result<Self, TextSyncError> {
        limits.validate()?;
        Ok(Self {
            clipboard,
            policy,
            limits,
            binding: None,
            focused: false,
            // 未探测系统会话前按锁屏处理：首个 tick 之前不得读写剪贴板。
            locked: true,
            suspended: false,
            pending: BTreeSet::new(),
            last_sent_digest: None,
            last_applied_digest: None,
            last_seen_local_digest: None,
            baseline_pending: true,
            caller_lock_evidence: false,
            lock_probe: None,
            applied: 0,
            suppressed: 0,
            cancelled: 0,
            last_rejection: None,
        })
    }

    /// 读取当前方向。
    pub fn direction(&self) -> ClipboardDirection {
        self.policy.direction
    }

    /// 注入系统锁屏查询；每次实际读写前都会重新调用它。
    ///
    /// 注入后平台探测就是唯一证据：`set_locked(false)` 在探测不是
    /// `Unlocked` 时会被拒绝，不能靠调用方布尔值绕过。
    pub fn with_lock_probe(mut self, probe: Arc<dyn SessionLockProbe>) -> Self {
        self.lock_probe = Some(probe);
        self
    }

    /// 声明“调用方就是会话权威”，允许在没有平台探测时由 [`Self::set_locked`]
    /// 提供解锁证据。
    ///
    /// 为什么需要显式开关：没有平台探测时，“调用方说已解锁”和“没人能证明”
    /// 在代码里长得一模一样。默认拒绝解锁，可以保证一个忘记注入探测的装配
    /// 只会“永不同步”，而不是“静默读写锁屏后的剪贴板”。带真实系统剪贴板的
    /// 产品路径必须用平台探测，不能用这个开关绕过。
    pub fn with_caller_lock_evidence(mut self) -> Self {
        self.caller_lock_evidence = true;
        self
    }

    /// 当前是否有资格声明“已解锁”。
    ///
    /// 平台探测是唯一的产品证据；没有探测时只有显式开启的调用方权威可以
    /// 声明。`Locked` 与 `Unknown` 都返回 false（fail closed）。
    fn unlock_proven(&self) -> bool {
        match self.lock_probe.as_ref() {
            Some(probe) => probe.state() == SessionLockState::Unlocked,
            None => self.caller_lock_evidence,
        }
    }

    /// 当前绑定。
    pub fn binding(&self) -> Option<&TextSyncBinding> {
        self.binding.as_ref()
    }

    /// 锁定共享适配器；poisoning 只可能来自测试/外部 panic，恢复以避免死锁。
    fn clipboard(&self) -> MutexGuard<'_, Box<dyn TextClipboardIo>> {
        self.clipboard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 当前适配器就绪状态；每次查询都重新读取，不缓存系统授权。
    pub fn clipboard_readiness(&self) -> ClipboardReadiness {
        self.clipboard().readiness()
    }

    /// 绑定已认证会话。
    ///
    /// 只接受协商了 `clipboard_text` 的会话；换绑时丢弃旧 pending 跟踪（旧
    /// 会话的取消由调用方先通过 [`Self::takeover`] 或服务关闭完成），并清空
    /// 回环摘要，避免把上一会话的“刚应用”状态带到新会话。
    pub fn bind(&mut self, grant: &SessionGrant) -> Result<(), TextSyncError> {
        grant.validate()?;
        if !grant.has_capability(taovm_transfer::CAPABILITY_CLIPBOARD_TEXT) {
            return Err(TextSyncError::NotReady(TextSyncBlocker::CapabilityMissing));
        }
        if self
            .binding
            .as_ref()
            .is_some_and(|binding| binding.session_id == grant.session_id)
        {
            return Ok(());
        }
        self.binding = Some(TextSyncBinding {
            session_id: grant.session_id,
            local: grant.local,
            peer: grant.peer,
            role: grant.role,
        });
        self.pending.clear();
        self.last_sent_digest = None;
        self.last_applied_digest = None;
        self.last_rejection = None;
        // 新绑定没有基线：即使解锁状态下也先记当前剪贴板为基线，不能把
        // 上一会话（或会话建立前）复制的内容当成新事件。
        self.baseline_pending = true;
        // 只有在明确解锁状态才读取基线；未探测/锁屏时 bind 不得触碰剪贴板。
        if !self.locked {
            let _ = self.prime_local();
        }
        Ok(())
    }

    /// 解绑并清空跟踪；不调用数据面，因为会话通常已经由调用方关闭。
    pub fn unbind(&mut self) {
        self.binding = None;
        self.pending.clear();
        self.last_sent_digest = None;
        self.last_applied_digest = None;
        self.last_seen_local_digest = None;
        self.baseline_pending = true;
        self.last_rejection = None;
    }

    /// 报告宿主窗口焦点。
    ///
    /// 失去焦点立即取消待确认文本；焦点回来不会自动重发，用户需要重新复制
    /// 或显式发送。Guest 侧没有多虚拟机焦点，本事件只影响状态展示。
    pub fn set_focus(
        &mut self,
        service: &mut TransferService,
        focused: bool,
    ) -> Result<usize, TextSyncError> {
        let lost = self.focused && !focused && self.binding.as_ref().is_some_and(is_host);
        let gained = !self.focused && focused;
        self.focused = focused;
        if gained {
            // 重新聚焦后先记录当前剪贴板为基线：切换窗口前复制的内容属于
            // 历史，不应在重新聚焦时自动送进虚拟机。
            self.baseline_pending = true;
            if self.binding.is_some() && !self.locked {
                let _ = self.prime_local();
            }
        }
        if lost {
            self.cancel_all(service)
        } else {
            Ok(0)
        }
    }

    /// 报告暂停/恢复；暂停进入时取消全部滞留文本，恢复不自动重发。
    pub fn set_suspended(
        &mut self,
        service: &mut TransferService,
        suspended: bool,
    ) -> Result<usize, TextSyncError> {
        let entered = suspended && !self.suspended;
        let left = !suspended && self.suspended;
        self.suspended = suspended;
        if left {
            // 恢复后先记录当前剪贴板为基线；暂停期间复制的内容不自动重发。
            self.baseline_pending = true;
            if self.binding.is_some() && !self.locked {
                let _ = self.prime_local();
            }
        }
        if entered {
            self.cancel_all(service)
        } else {
            Ok(0)
        }
    }

    /// 把当前系统剪贴板记为基线，不产生发送。
    ///
    /// 用于新绑定、重新聚焦、解锁与首次启动：只有基线之后的变化才算用户的新
    /// 复制。读取前重新确认解锁证据：即使调用方刚报告解锁，也不在无证据时
    /// 触碰系统剪贴板。
    pub fn prime_local(&mut self) -> Result<(), TextSyncError> {
        if !self.unlock_proven() {
            return Err(TextSyncError::NotReady(TextSyncBlocker::Locked));
        }
        // 只接收方向（或方向关闭）时本端不会读取本地剪贴板；不取基线，
        // 避免一解锁就触碰从未获准发送的剪贴板内容。
        if self
            .binding
            .as_ref()
            .is_none_or(|binding| !self.policy.allows_send(binding.role))
        {
            return Ok(());
        }
        let current = self.clipboard().read_text();
        match current {
            Ok(Some(text)) => {
                let digest = Digest::of_bytes(text.as_bytes());
                // 只有内容真的变了才清掉拒绝提示；同一份被拒内容重取基线时
                // 提示仍然成立，不应因为一次生命周期事件就消失。
                if self.last_seen_local_digest != Some(digest) {
                    self.last_rejection = None;
                }
                self.last_seen_local_digest = Some(digest);
                self.baseline_pending = false;
                Ok(())
            }
            Ok(None) => {
                self.last_seen_local_digest = None;
                self.last_rejection = None;
                self.baseline_pending = false;
                Ok(())
            }
            Err(error) => Err(TextSyncError::Adapter {
                reason: error.reason(),
            }),
        }
    }

    /// 读取系统剪贴板并在内容真正变化时构造自动发送 offer。
    ///
    /// 只在已绑定、已聚焦、未锁屏/暂停、方向允许且适配器就绪时读取；否则
    /// 直接返回 `None`，不产生任何系统读取。抑制重复/回环时记录基线并返回
    /// `None`，避免同一内容每个 tick 反复尝试。
    pub fn poll_local(
        &mut self,
        service: &mut TransferService,
    ) -> Result<Option<ClipboardOffer>, TextSyncError> {
        let Some(binding) = self.binding.as_ref() else {
            return Ok(None);
        };
        // 方向不允许本端发送时直接跳过，不 refresh（解锁基线可能读剪贴板），
        // 更不把只读方向当成内容级错误终止上层轮询。
        if !self.policy.allows_send(binding.role) {
            return Ok(None);
        }
        self.refresh(service)?;
        if self.blocker().is_some() {
            return Ok(None);
        }
        // 在真正读取系统剪贴板前再取一次锁屏证据，缩短“刚检查完就锁屏”的窗口。
        let _ = self.refresh_lock(service)?;
        if self.locked {
            return Ok(None);
        }
        // 先把读取结果落到局部值：MutexGuard 是临时量，若直接写在 match 上
        // 会一直活到分支结束，分支里再改自身状态就会与它冲突。
        let current = self.clipboard().read_text();
        let text = match current {
            Ok(Some(text)) => text,
            Ok(None) => {
                // 剪贴板被清空：上一份内容的拒绝提示已不适用。
                self.last_rejection = None;
                return Ok(None);
            }
            Err(error) => {
                return Err(TextSyncError::Adapter {
                    reason: error.reason(),
                });
            }
        };
        let digest = Digest::of_bytes(text.as_bytes());
        let unchanged = self.last_seen_local_digest == Some(digest);
        // 先记基线：即使本轮被抑制或拒绝，也不要在下一个 tick 重复读取同一
        // 内容；临时失败会恢复旧基线并重试（见下）。
        let previous = self.last_seen_local_digest;
        self.last_seen_local_digest = Some(digest);
        if self.baseline_pending {
            // 解锁/聚焦/暂停恢复后的第一份内容只当基线。为什么不在切换时
            // 就清掉标记：那时可能因为剪贴板被占用而读不到，留着标记才能
            // 保证“历史永不补发”；代价仅是丢弃一次紧接着的复制。
            self.baseline_pending = false;
            self.last_rejection = None;
            return Ok(None);
        }
        if unchanged {
            // 同一份内容已经尝试过：不再重算/重报。内容级拒绝的提示保留在
            // `last_error`，直到用户复制别的文本。
            return Ok(None);
        }
        // 内容真的变了：上一份内容的拒绝提示作废，避免界面一直停旧原因。
        self.last_rejection = None;
        match self.queue_text(service, text, false) {
            Ok(offer) => Ok(Some(offer)),
            Err(TextSyncError::Suppressed(_)) => Ok(None),
            Err(error) => {
                if error.is_transient() {
                    // 时序失败（锁定竞态、焦点/会话丢失、适配器忙）不应把本次
                    // 变化当成已处理；恢复旧基线，下一个 tick 重新判断。
                    self.last_seen_local_digest = previous;
                } else {
                    // 内容级拒绝：保留摘要作为基线，同一份内容不再反复校验；
                    // 只用稳定原因码告知界面，不保存正文或摘要。
                    self.last_rejection = Some(error.code());
                }
                Err(error)
            }
        }
    }

    /// 报告系统锁屏状态；锁屏后所有滞留文本立即取消。
    ///
    /// `locked=false` 必须带证据：有平台探测时由探测当前值确认，没有探测时
    /// 只有显式开启的调用方权威才能声明。不满足时保持锁定并返回错误，绝不
    /// 顺手读取剪贴板——这是“未证实解锁不碰剪贴板”的唯一入口。
    pub fn set_locked(
        &mut self,
        service: &mut TransferService,
        locked: bool,
    ) -> Result<usize, TextSyncError> {
        if !locked && !self.unlock_proven() {
            self.locked = true;
            return Err(TextSyncError::NotReady(TextSyncBlocker::Locked));
        }
        let entered = locked && !self.locked;
        let left = !locked && self.locked;
        self.locked = locked;
        if left {
            // 解锁后先记录当前剪贴板为基线，避免锁屏期间复制的内容在解锁时
            // 被当成新的同步事件；没有绑定时不读取系统剪贴板。
            self.baseline_pending = true;
            if self.binding.is_some() && !self.locked {
                let _ = self.prime_local();
            }
        }
        if entered {
            self.cancel_all(service)
        } else {
            Ok(0)
        }
    }

    /// 用户修改方向/策略。
    ///
    /// 旧方向的待确认内容全部取消；调用方还应把同一策略写入数据面会话，
    /// 本方法不替调用方修改 `TransferService` 的会话策略。
    pub fn set_policy(
        &mut self,
        service: &mut TransferService,
        policy: ClipboardPolicy,
    ) -> Result<usize, TextSyncError> {
        if self.policy == policy {
            return Ok(0);
        }
        let cancelled = self.cancel_all(service)?;
        self.policy = policy;
        // 策略变化后旧摘要不能作为历史豁免：重新从下一份系统内容取基线。
        self.last_sent_digest = None;
        self.last_applied_digest = None;
        self.last_seen_local_digest = None;
        self.baseline_pending = true;
        // 方向/策略变化后旧提示失去意义（即使内容未变，下一次复制会重新判断）。
        self.last_rejection = None;
        Ok(cancelled)
    }

    /// 新会话接管当前通道。
    ///
    /// 即使新会话属于同一机器，旧绑定也不再可信：旧会话可能还持有已构造的
    /// offer，必须先取消并解绑。返回取消数量。
    pub fn takeover(
        &mut self,
        service: &mut TransferService,
        new_session: Uuid,
    ) -> Result<usize, TextSyncError> {
        if self
            .binding
            .as_ref()
            .is_none_or(|binding| binding.session_id == new_session)
        {
            return Ok(0);
        }
        let cancelled = self.cancel_all(service)?;
        self.binding = None;
        self.pending.clear();
        self.last_rejection = None;
        Ok(cancelled)
    }

    /// 授权撤销：绑定涉及该机器时取消并解绑。
    pub fn revoke(
        &mut self,
        service: &mut TransferService,
        machine: Uuid,
    ) -> Result<usize, TextSyncError> {
        let affected = self.binding.as_ref().is_some_and(|binding| {
            binding.local.machine == machine || binding.peer.machine == machine
        });
        if !affected {
            return Ok(0);
        }
        let cancelled = self.cancel_all(service)?;
        self.binding = None;
        self.pending.clear();
        self.last_rejection = None;
        Ok(cancelled)
    }

    /// 代次变化：绑定不在当前代次时取消并解绑。
    ///
    /// 代次是运行事实，不是客户端可抬高的计数；只比较绑定里的权威值。
    pub fn generation_changed(
        &mut self,
        service: &mut TransferService,
        generation: u64,
    ) -> Result<usize, TextSyncError> {
        let stale = self
            .binding
            .as_ref()
            .is_some_and(|binding| binding.local.generation.get() != generation);
        if !stale {
            return Ok(0);
        }
        let cancelled = self.cancel_all(service)?;
        self.binding = None;
        self.pending.clear();
        self.last_rejection = None;
        Ok(cancelled)
    }

    /// 根据当前系统就绪状态清理滞留文本。
    ///
    /// 权限可能在会话中途被撤销；状态查询与每次收发前都调用这里，确保
    /// “权限没了还在排队”的窗口不存在。返回本次取消数量。
    pub fn refresh(&mut self, service: &mut TransferService) -> Result<usize, TextSyncError> {
        let mut cancelled = self.refresh_lock(service)?;
        if self.binding.is_none() {
            return Ok(cancelled);
        }
        let readiness = self.clipboard().readiness();
        match readiness {
            ClipboardReadiness::PermissionRequired | ClipboardReadiness::AdapterUnavailable => {
                cancelled = cancelled.saturating_add(self.cancel_all(service)?);
            }
            // 被其他程序短暂占用不是权限撤销；保留 pending，等待下一次重试。
            ClipboardReadiness::Ready | ClipboardReadiness::Busy => {}
        }
        Ok(cancelled)
    }

    /// 每次读写前重查系统锁屏；Locked/Unknown 立即取消 pending，Unlocked 只重基线。
    fn refresh_lock(&mut self, service: &mut TransferService) -> Result<usize, TextSyncError> {
        let Some(probe) = self.lock_probe.as_ref() else {
            return Ok(0);
        };
        let locked = probe.state().blocks_sync();
        if locked == self.locked {
            return Ok(0);
        }
        let entered = locked;
        self.locked = locked;
        if entered {
            self.cancel_all(service)
        } else {
            // 平台证据刚变为 Unlocked：先重取基线，锁屏期间的内容不补发。
            self.baseline_pending = true;
            if self.binding.is_some() {
                let _ = self.prime_local();
            }
            Ok(0)
        }
    }

    /// 取消全部待确认文本；已关闭的会话按已取消处理，不把清理失败放大成
    /// 新的写入机会。
    pub fn cancel_all(&mut self, service: &mut TransferService) -> Result<usize, TextSyncError> {
        let Some(binding) = self.binding.as_ref() else {
            self.pending.clear();
            return Ok(0);
        };
        let session = SessionId::new(binding.session_id)?;
        let content_ids: Vec<Uuid> = self.pending.iter().copied().collect();
        let mut cancelled = 0usize;
        for content_id in content_ids {
            match service.cancel_clipboard(session, content_id) {
                Ok(_) => {
                    cancelled = cancelled.saturating_add(1);
                }
                Err(TransferError::SessionClosed | TransferError::InvalidState { .. }) => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.pending.clear();
        self.cancelled = self.cancelled.saturating_add(cancelled as u64);
        Ok(cancelled)
    }

    /// 取消单条待确认文本。
    pub fn cancel(
        &mut self,
        service: &mut TransferService,
        content_id: Uuid,
    ) -> Result<SendOutcome, TextSyncError> {
        let Some(binding) = self.binding.as_ref() else {
            return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound));
        };
        if !self.pending.contains(&content_id) {
            return Err(TransferError::InvalidState {
                reason: "text content is not pending",
            }
            .into());
        }
        let session = SessionId::new(binding.session_id)?;
        let outcome = service.cancel_clipboard(session, content_id)?;
        self.pending.remove(&content_id);
        self.cancelled = self.cancelled.saturating_add(1);
        Ok(outcome)
    }

    /// 本地发起一次文本同步。
    ///
    /// `explicit` 为 true 表示用户主动“发送文本”，允许把刚收到并粘贴过的
    /// 内容再发回去（A→B→A）；自动事件则抑制同摘要回环与连续重复粘贴。
    /// 准入不通过时不会创建 offer，也不会有任何系统写入。
    ///
    /// 顺序：先做纯本地校验（绑定/方向/长度），再 `refresh` 取锁屏与权限。
    /// 为什么不是先 `refresh`：解锁转换会读取一次剪贴板作基线；对一次注定被
    /// 拒绝的调用（未绑定/方向关闭/超限）不应触碰系统剪贴板。
    pub fn queue_text(
        &mut self,
        service: &mut TransferService,
        text: String,
        explicit: bool,
    ) -> Result<ClipboardOffer, TextSyncError> {
        let Some(binding) = self.binding.as_ref() else {
            return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound));
        };
        let role = binding.role;
        let session = SessionId::new(binding.session_id)?;
        if !self.policy.allows_send(role) {
            return Err(TextSyncError::DirectionDisabled);
        }
        if text.len() > self.limits.max_clipboard_text_bytes {
            return Err(TextSyncError::LimitExceeded {
                limit: "clipboard_text_bytes",
            });
        }
        self.refresh(service)?;
        if let Some(blocker) = self.blocker() {
            return Err(TextSyncError::NotReady(blocker));
        }
        let digest = Digest::of_bytes(text.as_bytes());
        if !explicit {
            if self
                .last_applied_digest
                .is_some_and(|applied| applied == digest)
            {
                self.suppressed = self.suppressed.saturating_add(1);
                return Err(TextSyncError::Suppressed(SuppressionReason::Echo));
            }
            if self.last_sent_digest.is_some_and(|sent| sent == digest) {
                self.suppressed = self.suppressed.saturating_add(1);
                return Err(TextSyncError::Suppressed(SuppressionReason::Duplicate));
            }
        }
        // 新的本端动作已经越过回环窗口：即使用户再次复制同一段旧内容，也应
        // 视为一次新的复制，而不是继续抑制。
        if self
            .last_applied_digest
            .is_some_and(|applied| applied != digest)
        {
            self.last_applied_digest = None;
        }
        let offer = if explicit {
            service.send_text_explicit(session, text)?
        } else {
            service.send_text(session, text)?
        };
        self.pending.insert(offer.content_id);
        self.last_sent_digest = Some(digest);
        self.last_seen_local_digest = Some(digest);
        Ok(offer)
    }

    /// 处理本端发送的回执，移除 pending 跟踪。
    ///
    /// 回执正文不进入本层；只按 `content_id` 匹配。迟到/已取消回执由
    /// [`TransferService`] 返回 `Discarded`，本方法不会复活发送状态。
    pub fn on_receipt(&mut self, outcome: &SendOutcome) {
        let content_id = match outcome {
            SendOutcome::Confirmed { content_id, .. }
            | SendOutcome::Rejected { content_id, .. }
            | SendOutcome::Preempted { content_id }
            | SendOutcome::Cancelled { content_id }
            | SendOutcome::Discarded { content_id, .. } => *content_id,
        };
        self.pending.remove(&content_id);
    }

    /// 接收对端文本并写入系统落点。
    ///
    /// 顺序是必须的：**先**核对绑定会话/机器/代次，**再**检查锁屏、权限与
    /// 方向，最后才让数据面写入。身份核对之前不做任何适配器动作（包括
    /// `refresh` 在解锁转换时的基线读），这样旧会话/别的机器的 offer 连一次
    /// 剪贴板读取都不会触发。
    pub fn receive(
        &mut self,
        service: &mut TransferService,
        session: SessionId,
        offer: ClipboardOffer,
    ) -> Result<ClipboardReceipt, TextSyncError> {
        let Some(binding) = self.binding.clone() else {
            return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound));
        };
        if binding.session_id != session.as_uuid() {
            return Err(TextSyncError::StaleSession {
                reason: "session does not match the text binding",
            });
        }
        if offer.session_id != binding.session_id
            || offer.origin != binding.peer
            || offer.target != binding.local
        {
            return Err(TextSyncError::StaleSession {
                reason: "offer does not belong to the bound peers",
            });
        }
        self.refresh(service)?;
        if self.locked {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::PolicyDenied,
            ));
        }
        if self.suspended {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::PolicyDenied,
            ));
        }
        match self.clipboard_readiness() {
            ClipboardReadiness::Ready => {}
            ClipboardReadiness::Busy => {
                // 短暂占用是可重试的本地状态，不是权限拒绝；回执让发送端
                // 按 sink_unavailable 处理，不取消本端 pending。
                return Ok(ClipboardReceipt::rejected(
                    &offer,
                    RejectReason::SinkUnavailable,
                ));
            }
            ClipboardReadiness::PermissionRequired | ClipboardReadiness::AdapterUnavailable => {
                // 系统授权/适配器不可用不是协议错误：返回拒绝回执，让发送端
                // 结束这条待确认内容，而不是留下永远等不到 ack 的队列。
                return Ok(ClipboardReceipt::rejected(
                    &offer,
                    RejectReason::PolicyDenied,
                ));
            }
        }
        if binding.role == Role::Host && !self.focused {
            return Ok(ClipboardReceipt::rejected(&offer, RejectReason::FocusLost));
        }
        if !self.policy.allows_receive(binding.role) {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::PolicyDenied,
            ));
        }
        // 文本协调器只接受文本；图片/文件即使因配置误入也拒绝，不交给
        // TextOnlySink 产生误导性的 sink_unavailable。
        if offer.content.kind() != taovm_transfer::ClipboardKind::Text {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::UnsupportedCapability,
            ));
        }
        let digest = offer.content_digest();
        // 写入本地落点前再取一次锁屏证据；任何非 Unlocked 都只回拒绝回执。
        // `unlock_proven` 单独再查一次：即使状态字段被误设成解锁，也不在没有
        // 证据时写入系统剪贴板。
        let _ = self.refresh_lock(service)?;
        if self.locked || self.suspended || !self.unlock_proven() {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::PolicyDenied,
            ));
        }
        let mut sink = TextOnlySink {
            clipboard: &self.clipboard,
        };
        let receipt = service.receive_clipboard(session, offer, &mut sink)?;
        if receipt.status == taovm_transfer::ReceiptStatus::Applied {
            self.last_applied_digest = Some(digest);
            // 系统落点现在就是这份内容；自动轮询不应再把它当成新的复制。
            self.last_seen_local_digest = Some(digest);
            // 本地内容已经更新，上一份内容的拒绝提示不再适用。
            self.last_rejection = None;
            self.applied = self.applied.saturating_add(1);
        }
        Ok(receipt)
    }

    /// 当前状态；会顺手清理权限撤销后的滞留文本。
    pub fn status(&mut self, service: &mut TransferService) -> TextSyncStatus {
        let _ = self.refresh(service);
        let blocker = self.blocker();
        Self::status_from(self, blocker)
    }

    /// 纯只读状态：不调用 `refresh`/`cancel_all`/`prime_local`，也不查询平台
    /// 剪贴板或锁屏探测；只从内存绑定、策略与已记录计数导出。
    ///
    /// 因为未做平台探测，所有条件看似满足时也以 `ReadOnlySnapshot` 保持
    /// `ready=false`，避免把未探测状态报告为可写。
    pub fn status_read_only(&self) -> TextSyncStatus {
        let blocker = self.blocker_read_only();
        Self::status_from(self, blocker)
    }

    /// 由协调器字段组装状态；两条路径共用，避免只读计数/阻塞字段漂移。
    fn status_from(&self, blocker: Option<TextSyncBlocker>) -> TextSyncStatus {
        TextSyncStatus {
            ready: blocker.is_none(),
            blocker,
            direction: self.policy.direction,
            session_id: self.binding.as_ref().map(|binding| binding.session_id),
            peer_machine: self.binding.as_ref().map(|binding| binding.peer.machine),
            generation: self
                .binding
                .as_ref()
                .map(|binding| binding.local.generation.get()),
            pending: self.pending.len(),
            applied: self.applied,
            suppressed: self.suppressed,
            cancelled: self.cancelled,
            last_error: self.last_rejection,
        }
    }

    /// 纯读取阻塞判断：只凭内存状态，不触碰平台剪贴板/锁屏探测。
    fn blocker_read_only(&self) -> Option<TextSyncBlocker> {
        let Some(binding) = &self.binding else {
            return Some(TextSyncBlocker::NotBound);
        };
        if self.locked {
            return Some(TextSyncBlocker::Locked);
        }
        if self.suspended {
            return Some(TextSyncBlocker::Suspended);
        }
        if binding.role == Role::Host && !self.focused {
            return Some(TextSyncBlocker::Unfocused);
        }
        if self.policy.direction == ClipboardDirection::Off {
            return Some(TextSyncBlocker::DirectionDisabled);
        }
        // 平台就绪/锁屏探测属于可能触发剪贴板打开或状态变更的路径，
        // 只读快照不执行它，也不默认报告 ready。
        Some(TextSyncBlocker::ReadOnlySnapshot)
    }

    /// 未就绪原因；不修改状态，供发送前快速判断。
    fn blocker(&self) -> Option<TextSyncBlocker> {
        let Some(binding) = &self.binding else {
            return Some(TextSyncBlocker::NotBound);
        };
        // 锁屏/暂停优先于就绪错误：界面先说明不能同步的生命周期原因。
        if self.locked {
            return Some(TextSyncBlocker::Locked);
        }
        // 防御性检查：状态字段被误设成解锁但没有证据时，仍按锁屏报告。
        if !self.unlock_proven() {
            return Some(TextSyncBlocker::Locked);
        }
        if self.suspended {
            return Some(TextSyncBlocker::Suspended);
        }
        match self.clipboard_readiness() {
            ClipboardReadiness::Ready => {}
            ClipboardReadiness::PermissionRequired => {
                return Some(TextSyncBlocker::PermissionRequired);
            }
            ClipboardReadiness::Busy => {
                return Some(TextSyncBlocker::Busy);
            }
            ClipboardReadiness::AdapterUnavailable => {
                return Some(TextSyncBlocker::AdapterUnavailable);
            }
        }
        if binding.role == Role::Host && !self.focused {
            return Some(TextSyncBlocker::Unfocused);
        }
        if self.policy.direction == ClipboardDirection::Off {
            return Some(TextSyncBlocker::DirectionDisabled);
        }
        None
    }

    /// 已抑制数量，供验收事件使用。
    pub fn suppressed(&self) -> u64 {
        self.suppressed
    }
}

impl fmt::Debug for TextSync {
    /// 不输出正文与摘要：只保留方向、绑定标识与计数。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TextSync")
            .field("direction", &self.policy.direction)
            .field("bound", &self.binding.is_some())
            .field("focused", &self.focused)
            .field("locked", &self.locked)
            .field("baseline_pending", &self.baseline_pending)
            .field("suspended", &self.suspended)
            .field("pending", &self.pending.len())
            .field("applied", &self.applied)
            .field("suppressed", &self.suppressed)
            .field("cancelled", &self.cancelled)
            .finish()
    }
}

/// 只接受文本的落点包装。
///
/// 本阶段只协商 `clipboard_text`；如果数据面仍送来图片/文件，直接拒绝而不是
/// 静默丢弃，避免发送端误以为已写入。
struct TextOnlySink<'a> {
    clipboard: &'a SharedTextClipboard,
}

impl ClipboardSink for TextOnlySink<'_> {
    /// 文本交给适配器；其他内容返回稳定错误。
    fn apply(&mut self, content: AppliedClipboard) -> Result<(), SinkError> {
        match content {
            AppliedClipboard::Text(text) => self
                .clipboard
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .write_text(&text),
            AppliedClipboard::Image(_) | AppliedClipboard::Files(_) => {
                Err(SinkError::new("text_sync_accepts_text_only"))
            }
        }
    }
}

/// 绑定角色是否为宿主。
fn is_host(binding: &TextSyncBinding) -> bool {
    binding.role == Role::Host
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
    use taovm_transfer::{
        ClipboardContent, ClipboardDirection, ClipboardPolicy, EndpointIdentity, Generation,
        ReceiptStatus, ServiceConfig, SessionGrant, TransferLimits, TransferService,
    };
    use tempfile::TempDir;

    /// 构造隔离数据面；暂存根必须真实存在，且不触碰用户目录。
    fn service(root: &Path) -> TransferService {
        TransferService::new(ServiceConfig {
            staging_root: root.to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap()
    }

    /// 认证事实只从“P12 绑定”进入；测试显式构造同机/代次。
    fn grant(role: Role) -> SessionGrant {
        SessionGrant {
            session_id: Uuid::from_u128(1),
            local: EndpointIdentity {
                machine: Uuid::from_u128(10),
                generation: Generation::new(1).unwrap(),
            },
            peer: EndpointIdentity {
                machine: Uuid::from_u128(20),
                generation: Generation::new(1).unwrap(),
            },
            role,
            protocol_major: taovm_transfer::SUPPORTED_PROTOCOL_MAJOR,
            capabilities: vec![taovm_transfer::CAPABILITY_CLIPBOARD_TEXT.to_owned()],
        }
    }

    /// 默认策略只开文本；方向由测试按需覆盖。
    fn policy(direction: ClipboardDirection) -> ClipboardPolicy {
        ClipboardPolicy {
            direction,
            allow_text: true,
            allow_images: false,
            allow_files: false,
        }
    }

    /// 适配器包装：TextSync 只持有 trait 对象，测试还需要读取具体计数。
    #[derive(Clone)]
    struct TestClipboard(Arc<Mutex<InMemoryTextClipboard>>);

    impl TextClipboardIo for TestClipboard {
        /// 把写入转给共享的内存实现。
        fn write_text(&mut self, text: &str) -> Result<(), SinkError> {
            self.0.lock().unwrap().write_text(text)
        }

        /// 把读取转给共享的内存实现。
        fn read_text(&mut self) -> Result<Option<String>, SinkError> {
            self.0.lock().unwrap().read_text()
        }

        /// 把就绪查询转给共享的内存实现。
        fn readiness(&self) -> ClipboardReadiness {
            self.0.lock().unwrap().readiness()
        }
    }

    /// 创建可同时观察写入计数的测试适配器。
    fn test_clipboard(
        readiness: ClipboardReadiness,
    ) -> (Arc<Mutex<InMemoryTextClipboard>>, SharedTextClipboard) {
        let inner = Arc::new(Mutex::new(InMemoryTextClipboard::new(readiness)));
        let shared = shared_text_clipboard(TestClipboard(Arc::clone(&inner)));
        (inner, shared)
    }

    /// 每读写前重新查询的合成锁屏端口；测试不触碰真实系统会话。
    struct TestLockProbe(Arc<AtomicU8>);

    impl SessionLockProbe for TestLockProbe {
        /// 0=Locked, 1=Unlocked, 其他=Unknown。
        fn state(&self) -> SessionLockState {
            match self.0.load(Ordering::Relaxed) {
                0 => SessionLockState::Locked,
                1 => SessionLockState::Unlocked,
                _ => SessionLockState::Unknown,
            }
        }
    }

    /// 创建宿主协调器并绑定；宿主默认需要显式聚焦。
    fn host_sync(
        root: &Path,
        direction: ClipboardDirection,
        readiness: ClipboardReadiness,
    ) -> (
        TransferService,
        TempDir,
        Arc<Mutex<InMemoryTextClipboard>>,
        TextSync,
        SessionId,
    ) {
        let dir = TempDir::new_in(root).unwrap();
        let mut service = service(dir.path());
        // 焦点必须在打开会话前设置：会话在 open 时记录焦点代次，延后设置会
        // 让“当前焦点”与“会话绑定代次”不一致，真实宿主也必须按此顺序。
        service.set_focus(Uuid::from_u128(20)).unwrap();
        let session = service
            .open_session(grant(Role::Host), Default::default())
            .unwrap();
        let (clipboard, shared) = test_clipboard(readiness);
        let mut sync = TextSync::new(shared, policy(direction), TransferLimits::default())
            .unwrap()
            // 合成适配器：没有平台探测，测试自己就是会话权威。
            .with_caller_lock_evidence();
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        // 未探测系统会话时默认 locked；单测显式给出“已解锁”的合成证据。
        sync.set_locked(&mut service, false).unwrap();
        (service, dir, clipboard, sync, session)
    }

    /// 从对端构造一份合法文本 offer，用于接收路径测试。
    fn remote_offer(session: SessionId, text: &str) -> ClipboardOffer {
        ClipboardOffer {
            session_id: session.as_uuid(),
            content_id: Uuid::new_v4(),
            origin: EndpointIdentity {
                machine: Uuid::from_u128(20),
                generation: Generation::new(1).unwrap(),
            },
            target: EndpointIdentity {
                machine: Uuid::from_u128(10),
                generation: Generation::new(1).unwrap(),
            },
            content: ClipboardContent::Text {
                text: text.to_owned(),
            },
        }
    }

    /// 未授权时状态必须明确未就绪，且发送不会创建 offer 或写入。
    #[test]
    fn permission_required_is_not_ready_and_blocks_send() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::PermissionRequired,
        );
        let status = sync.status(&mut service);
        assert!(!status.ready);
        assert_eq!(status.blocker, Some(TextSyncBlocker::PermissionRequired));
        assert_eq!(status.pending, 0);
        let error = sync
            .queue_text(&mut service, "不能写出".to_owned(), true)
            .unwrap_err();
        assert_eq!(error.code(), "permission_required");
        assert_eq!(
            clipboard.lock().unwrap().readiness(),
            ClipboardReadiness::PermissionRequired
        );
        let _ = session;
    }

    /// 纯只读状态不刷新权限/锁屏、不取消 pending、不读取平台剪贴板。
    #[test]
    fn status_read_only_never_touches_clipboard_or_refreshes() {
        struct CountingClipboard {
            reads: Arc<AtomicUsize>,
            writes: Arc<AtomicUsize>,
            readiness_calls: Arc<AtomicUsize>,
        }
        impl TextClipboardIo for CountingClipboard {
            fn write_text(&mut self, _text: &str) -> Result<(), SinkError> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn read_text(&mut self) -> Result<Option<String>, SinkError> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                Ok(Some("secret".to_owned()))
            }
            fn readiness(&self) -> ClipboardReadiness {
                self.readiness_calls.fetch_add(1, Ordering::SeqCst);
                ClipboardReadiness::Ready
            }
        }
        let root = TempDir::new().unwrap();
        let dir = TempDir::new_in(root.path()).unwrap();
        let mut service = service(dir.path());
        service.set_focus(Uuid::from_u128(20)).unwrap();
        let session = service
            .open_session(grant(Role::Host), Default::default())
            .unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let writes = Arc::new(AtomicUsize::new(0));
        let readiness_calls = Arc::new(AtomicUsize::new(0));
        let shared = shared_text_clipboard(CountingClipboard {
            reads: Arc::clone(&reads),
            writes: Arc::clone(&writes),
            readiness_calls: Arc::clone(&readiness_calls),
        });
        let mut sync = TextSync::new(
            shared,
            policy(ClipboardDirection::Both),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        sync.set_locked(&mut service, false).unwrap();
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        reads.store(0, Ordering::SeqCst);
        writes.store(0, Ordering::SeqCst);
        readiness_calls.store(0, Ordering::SeqCst);
        let status = sync.status_read_only();
        assert!(!status.ready);
        assert_eq!(status.blocker, Some(TextSyncBlocker::ReadOnlySnapshot));
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert_eq!(writes.load(Ordering::SeqCst), 0);
        assert_eq!(readiness_calls.load(Ordering::SeqCst), 0);
        let _ = session;
    }

    /// 四种方向必须按角色解释；Off 对收发都关闭。
    #[test]
    fn four_directions_are_role_relative() {
        let root = TempDir::new().unwrap();
        for (direction, host_can_send, guest_can_send) in [
            (ClipboardDirection::Off, false, false),
            (ClipboardDirection::HostToGuest, true, false),
            (ClipboardDirection::GuestToHost, false, true),
            (ClipboardDirection::Both, true, true),
        ] {
            for role in [Role::Host, Role::Guest] {
                let dir = TempDir::new_in(root.path()).unwrap();
                let mut service = service(dir.path());
                let fact = grant(role);
                if role == Role::Host {
                    service.set_focus(Uuid::from_u128(20)).unwrap();
                }
                let session = service
                    .open_session(fact.clone(), Default::default())
                    .unwrap();
                let (_clipboard, shared) = test_clipboard(ClipboardReadiness::Ready);
                let mut sync = TextSync::new(shared, policy(direction), TransferLimits::default())
                    .unwrap()
                    .with_caller_lock_evidence();
                sync.bind(&fact).unwrap();
                sync.set_focus(&mut service, true).unwrap();
                sync.set_locked(&mut service, false).unwrap();
                let result = sync.queue_text(&mut service, format!("{direction:?}-{role:?}"), true);
                let expected = if role == Role::Host {
                    host_can_send
                } else {
                    guest_can_send
                };
                assert_eq!(
                    result.is_ok(),
                    expected,
                    "direction {direction:?} role {role:?}"
                );
                if let Err(error) = result {
                    assert_eq!(error.code(), "direction_disabled");
                }
                let _ = service.close_session(session);
            }
        }
    }

    /// 超限文本在构造 offer 前拒绝；取消后迟到回执只能是 Discarded。
    #[test]
    fn limit_and_cancel_do_not_revive_text() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, _clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        let too_large = "x".repeat(24 * 1024 + 1);
        let error = sync.queue_text(&mut service, too_large, true).unwrap_err();
        assert_eq!(error.code(), "limit_exceeded");

        let offer = sync
            .queue_text(&mut service, "第一行\n第二行 🚀".to_owned(), true)
            .unwrap();
        let content_id = offer.content_id;
        let outcome = sync.cancel(&mut service, content_id).unwrap();
        assert!(matches!(outcome, SendOutcome::Cancelled { .. }));
        let digest = offer.content_digest();
        let receipt = ClipboardReceipt {
            session_id: session.as_uuid(),
            content_id,
            origin: offer.origin,
            target: offer.target,
            status: ReceiptStatus::Applied,
            content_digest: Some(digest),
        };
        let outcome = service.handle_receipt(session, receipt).unwrap();
        assert!(matches!(outcome, SendOutcome::Discarded { .. }));
    }

    /// 自动事件抑制连续重复与回环；显式发送允许 A→B→A。
    #[test]
    fn duplicate_and_echo_are_suppressed_but_explicit_round_trip_is_allowed() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        let text = "中文\nemoji 👋";
        let first = sync
            .queue_text(&mut service, text.to_owned(), false)
            .unwrap();
        let duplicate = sync
            .queue_text(&mut service, text.to_owned(), false)
            .unwrap_err();
        assert_eq!(duplicate.code(), "duplicate_suppressed");
        sync.on_receipt(&SendOutcome::Confirmed {
            content_id: first.content_id,
            digest: first.content_digest(),
        });

        // 模拟对端写入本地：接收后原样自动回传必须被抑制。
        let offer = remote_offer(session, text);
        let receipt = sync.receive(&mut service, session, offer.clone()).unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Applied);
        assert_eq!(clipboard.lock().unwrap().last_text(), Some(text));
        let echo = sync
            .queue_text(&mut service, text.to_owned(), false)
            .unwrap_err();
        assert_eq!(echo.code(), "echo_suppressed");
        assert_eq!(clipboard.lock().unwrap().writes(), 1);

        // 用户显式发送同一段内容：这是主动的 A→B→A，不应被抑制。
        let explicit = sync
            .queue_text(&mut service, text.to_owned(), true)
            .unwrap();
        assert_eq!(explicit.content.byte_len(), text.len() as u64);
    }

    /// 旧会话/别的机器/旧代次的 offer 必须在触碰适配器前拒绝。
    #[test]
    fn stale_or_foreign_offers_never_reach_the_clipboard() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        let foreign = ClipboardOffer {
            origin: EndpointIdentity {
                machine: Uuid::from_u128(99),
                generation: Generation::new(1).unwrap(),
            },
            ..remote_offer(session, "别人的内容")
        };
        let error = sync.receive(&mut service, session, foreign).unwrap_err();
        assert_eq!(error.code(), "stale_session");

        let old_generation = ClipboardOffer {
            origin: EndpointIdentity {
                machine: Uuid::from_u128(20),
                generation: Generation::new(2).unwrap(),
            },
            ..remote_offer(session, "旧代次")
        };
        let error = sync
            .receive(&mut service, session, old_generation)
            .unwrap_err();
        assert_eq!(error.code(), "stale_session");

        let other_session = SessionId::new(Uuid::from_u128(77)).unwrap();
        let error = sync
            .receive(&mut service, other_session, remote_offer(session, "旧会话"))
            .unwrap_err();
        assert_eq!(error.code(), "stale_session");
        assert_eq!(clipboard.lock().unwrap().writes(), 0);
    }

    /// 锁屏/失焦/接管/撤销/代次变化都必须取消已排队文本。
    #[test]
    fn lifecycle_events_cancel_pending_text() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, _clipboard, mut sync, _session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );

        let queue = |sync: &mut TextSync, service: &mut TransferService, text: &str| {
            sync.queue_text(service, text.to_owned(), true).unwrap();
            assert_eq!(sync.status(service).pending, 1);
        };

        queue(&mut sync, &mut service, "锁屏前");
        assert_eq!(sync.set_locked(&mut service, true).unwrap(), 1);
        assert_eq!(sync.status(&mut service).pending, 0);
        sync.set_locked(&mut service, false).unwrap();

        queue(&mut sync, &mut service, "失焦前");
        assert_eq!(sync.set_focus(&mut service, false).unwrap(), 1);
        assert_eq!(sync.status(&mut service).pending, 0);
        sync.set_focus(&mut service, true).unwrap();

        queue(&mut sync, &mut service, "接管前");
        assert_eq!(sync.takeover(&mut service, Uuid::from_u128(2)).unwrap(), 1);
        assert!(sync.binding().is_none());
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();

        queue(&mut sync, &mut service, "撤销前");
        assert_eq!(sync.revoke(&mut service, Uuid::from_u128(20)).unwrap(), 1);
        assert!(sync.binding().is_none());
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();

        queue(&mut sync, &mut service, "换代前");
        assert_eq!(sync.generation_changed(&mut service, 2).unwrap(), 1);
        assert!(sync.binding().is_none());
    }

    /// 本地剪贴板轮询只发送真正变化；新绑定/聚焦的历史内容先记为基线。
    #[test]
    fn local_poll_primes_history_and_sends_only_changes() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        clipboard.lock().unwrap().set_text("会话前的历史内容");
        sync.prime_local().unwrap();
        assert!(sync.poll_local(&mut service).unwrap().is_none());

        clipboard.lock().unwrap().set_text("新复制的内容 👋");
        let offer = sync.poll_local(&mut service).unwrap().expect("new text");
        assert_eq!(offer.content.byte_len(), "新复制的内容 👋".len() as u64);
        assert!(sync.poll_local(&mut service).unwrap().is_none());

        // 对端写入本地后，同一内容不得被自动回传。
        let receipt = sync
            .receive(
                &mut service,
                session,
                ClipboardOffer {
                    session_id: session.as_uuid(),
                    content_id: Uuid::new_v4(),
                    origin: EndpointIdentity {
                        machine: Uuid::from_u128(20),
                        generation: Generation::new(1).unwrap(),
                    },
                    target: EndpointIdentity {
                        machine: Uuid::from_u128(10),
                        generation: Generation::new(1).unwrap(),
                    },
                    content: ClipboardContent::Text {
                        text: "对端内容".to_owned(),
                    },
                },
            )
            .unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Applied);
        assert!(sync.poll_local(&mut service).unwrap().is_none());
    }

    /// 失焦后再聚焦只记当前剪贴板为基线，不补发失焦期间的历史内容。
    #[test]
    fn focus_regain_does_not_replay_history() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, _session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        clipboard.lock().unwrap().set_text("失焦前");
        assert!(sync.poll_local(&mut service).unwrap().is_some());

        sync.set_focus(&mut service, false).unwrap();
        clipboard.lock().unwrap().set_text("失焦期间复制");
        sync.set_focus(&mut service, true).unwrap();
        assert!(sync.poll_local(&mut service).unwrap().is_none());

        clipboard.lock().unwrap().set_text("重新聚焦后的新复制");
        assert!(sync.poll_local(&mut service).unwrap().is_some());

        // 连续切出→切回→切出：最终失焦，之后不得再读取/发送历史内容。
        sync.set_focus(&mut service, false).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        sync.set_focus(&mut service, false).unwrap();
        clipboard.lock().unwrap().set_text("最后一次失焦后的复制");
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(
            sync.status(&mut service).blocker,
            Some(TextSyncBlocker::Unfocused)
        );
    }

    /// 忙碌是可重试状态：不得取消 pending，也不得当成权限撤销。
    #[test]
    fn busy_keeps_pending_and_rejects_without_cancelling() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        let offer = sync
            .queue_text(&mut service, "忙碌期间保留".to_owned(), true)
            .unwrap();
        clipboard
            .lock()
            .unwrap()
            .set_readiness(ClipboardReadiness::Busy);
        assert_eq!(sync.refresh(&mut service).unwrap(), 0);
        let status = sync.status(&mut service);
        assert_eq!(status.blocker, Some(TextSyncBlocker::Busy));
        assert_eq!(status.pending, 1);
        assert!(sync.poll_local(&mut service).unwrap().is_none());

        let receipt = sync
            .receive(&mut service, session, remote_offer(session, "忙碌期间收到"))
            .unwrap();
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected {
                reason: RejectReason::SinkUnavailable
            }
        );
        clipboard
            .lock()
            .unwrap()
            .set_readiness(ClipboardReadiness::Ready);
        let outcome = sync.cancel(&mut service, offer.content_id).unwrap();
        assert!(matches!(outcome, SendOutcome::Cancelled { .. }));
    }

    /// 每次实际读写前必须重新查询锁屏；Unknown/Locked 不得触碰剪贴板。
    #[test]
    fn per_operation_lock_probe_gates_reads_and_writes() {
        let root = TempDir::new().unwrap();
        let dir = TempDir::new_in(root.path()).unwrap();
        let mut service = service(dir.path());
        service.set_focus(Uuid::from_u128(20)).unwrap();
        let session = service
            .open_session(grant(Role::Host), Default::default())
            .unwrap();
        let (_inner, shared) = test_clipboard(ClipboardReadiness::Ready);
        let state = Arc::new(AtomicU8::new(2)); // Unknown
        let mut sync = TextSync::new(
            shared,
            policy(ClipboardDirection::Both),
            TransferLimits::default(),
        )
        .unwrap()
        .with_lock_probe(Arc::new(TestLockProbe(Arc::clone(&state))));
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();

        assert_eq!(
            sync.status(&mut service).blocker,
            Some(TextSyncBlocker::Locked)
        );
        assert_eq!(
            sync.queue_text(&mut service, "Unknown 不得发送".to_owned(), true)
                .unwrap_err()
                .code(),
            "locked"
        );
        state.store(0, Ordering::Relaxed);
        assert_eq!(
            sync.queue_text(&mut service, "Locked 不得发送".to_owned(), true)
                .unwrap_err()
                .code(),
            "locked"
        );
        state.store(1, Ordering::Relaxed);
        assert!(
            sync.queue_text(&mut service, "解锁证据后才允许".to_owned(), true)
                .is_ok()
        );
        assert_eq!(sync.status(&mut service).blocker, None);
        let _ = session;
    }

    /// 未取得系统解锁证据前，新协调器必须默认 locked 且拒绝读写。
    #[test]
    fn new_session_starts_locked_until_explicit_unlock() {
        let root = TempDir::new().unwrap();
        let dir = TempDir::new_in(root.path()).unwrap();
        let mut service = service(dir.path());
        service.set_focus(Uuid::from_u128(20)).unwrap();
        let session = service
            .open_session(grant(Role::Host), Default::default())
            .unwrap();
        let clipboard = shared_text_clipboard(InMemoryTextClipboard::ready());
        let mut sync = TextSync::new(
            clipboard,
            policy(ClipboardDirection::Both),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        assert_eq!(
            sync.status(&mut service).blocker,
            Some(TextSyncBlocker::Locked)
        );
        let error = sync
            .queue_text(&mut service, "未解锁不得发送".to_owned(), true)
            .unwrap_err();
        assert_eq!(error.code(), "locked");
        sync.set_locked(&mut service, false).unwrap();
        assert!(
            sync.queue_text(&mut service, "解锁后可以发送".to_owned(), true)
                .is_ok()
        );
        let _ = session;
    }

    /// 锁屏取消 pending、拒绝接收；解锁只记基线，不回放锁屏期间内容。
    #[test]
    fn lock_cancels_rejects_and_unlock_primes_history() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        sync.queue_text(&mut service, "锁屏前的待发送".to_owned(), true)
            .unwrap();
        assert_eq!(sync.set_locked(&mut service, true).unwrap(), 1);
        assert_eq!(sync.status(&mut service).pending, 0);

        let receipt = sync
            .receive(&mut service, session, remote_offer(session, "锁屏期间收到"))
            .unwrap();
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected {
                reason: RejectReason::PolicyDenied
            }
        );
        assert_eq!(clipboard.lock().unwrap().writes(), 0);

        clipboard.lock().unwrap().set_text("锁屏期间复制");
        sync.set_locked(&mut service, false).unwrap();
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        clipboard.lock().unwrap().set_text("解锁后的新复制");
        assert!(sync.poll_local(&mut service).unwrap().is_some());
    }

    /// 暂停必须取消滞留文本且阻塞新的自动读取；恢复不自动重发。
    #[test]
    fn suspension_cancels_and_blocks_local_polling() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        sync.set_suspended(&mut service, true).unwrap();
        clipboard.lock().unwrap().set_text("暂停期间复制");
        let receipt = sync
            .receive(&mut service, session, remote_offer(session, "暂停期间收到"))
            .unwrap();
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected {
                reason: RejectReason::PolicyDenied
            }
        );
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        let error = sync
            .queue_text(&mut service, "暂停期间发送".to_owned(), true)
            .unwrap_err();
        assert_eq!(error.code(), "suspended");
        sync.set_suspended(&mut service, false).unwrap();
        // 暂停期间复制的内容在恢复时只作为基线，不自动发送。
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        clipboard.lock().unwrap().set_text("恢复后的新复制");
        assert!(sync.poll_local(&mut service).unwrap().is_some());
    }

    /// 运行中撤销系统权限必须立即取消滞留文本，而不是等下一条回执。
    #[test]
    fn permission_loss_cancels_pending() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, _session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        sync.queue_text(&mut service, "待发送".to_owned(), true)
            .unwrap();
        clipboard
            .lock()
            .unwrap()
            .set_readiness(ClipboardReadiness::PermissionRequired);
        assert_eq!(sync.refresh(&mut service).unwrap(), 1);
        assert_eq!(sync.status(&mut service).pending, 0);
        assert!(!sync.status(&mut service).ready);
    }

    /// Debug 与错误不能泄露正文；这是日志与诊断包的硬约束。
    #[test]
    fn debug_output_never_contains_text() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        let secret = "口令 should-not-appear-42";
        let offer = sync
            .queue_text(&mut service, secret.to_owned(), true)
            .unwrap();
        let rendered = format!("{:?} {:?} {:?}", sync, clipboard.lock().unwrap(), offer);
        assert!(!rendered.contains(secret));
        let receipt = sync
            .receive(&mut service, session, remote_offer(session, secret))
            .unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Applied);
        assert!(!format!("{:?} {:?}", receipt, clipboard.lock().unwrap()).contains(secret));
    }

    /// 用合成平台探测构造宿主协调器，供交错用例演练锁定/解锁。
    ///
    /// 为什么不复用 `host_sync`：那条路径用“调用方权威”直接解锁；交错用例
    /// 需要探针在运行中变值（Unknown→Locked→Unlocked），才能证明每次读写都
    /// 重新取证，而不是只信一次定时器结果。
    fn host_sync_with_probe(
        root: &Path,
        state: Arc<AtomicU8>,
    ) -> (
        TransferService,
        TempDir,
        Arc<Mutex<InMemoryTextClipboard>>,
        TextSync,
        SessionId,
    ) {
        let dir = TempDir::new_in(root).unwrap();
        let mut service = service(dir.path());
        service.set_focus(Uuid::from_u128(20)).unwrap();
        let session = service
            .open_session(grant(Role::Host), Default::default())
            .unwrap();
        let (clipboard, shared) = test_clipboard(ClipboardReadiness::Ready);
        let mut sync = TextSync::new(
            shared,
            policy(ClipboardDirection::Both),
            TransferLimits::default(),
        )
        .unwrap()
        .with_lock_probe(Arc::new(TestLockProbe(Arc::clone(&state))));
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        (service, dir, clipboard, sync, session)
    }

    /// 交错复验：初始锁定、锁屏、用户接管、焦点切换与暂停交替发生。
    ///
    /// 一次只测一个事件的用例无法发现“前一个事件留下的摘要/基线被后一个事件
    /// 错误复用”的问题。这里把它们交错在一起，并在每一步同时断言：
    /// - 锁定/未解锁时 `reads()/writes()` 都不增长（根本不去碰剪贴板）；
    /// - 接管/失焦/暂停先取消滞留，旧内容不会被新会话或新焦点补发。
    #[test]
    fn interleaved_lifecycle_events_never_expose_or_replay_clipboard() {
        let root = TempDir::new().unwrap();
        let state = Arc::new(AtomicU8::new(2)); // 初始 Unknown：未证实解锁
        let (mut service, _dir, clipboard, mut sync, session) =
            host_sync_with_probe(root.path(), Arc::clone(&state));

        // 1) 初始锁定：未探测到会话状态，启动前复制的内容不得被读取。
        clipboard.lock().unwrap().set_text("启动前的历史");
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(
            sync.status(&mut service).blocker,
            Some(TextSyncBlocker::Locked)
        );
        assert_eq!(clipboard.lock().unwrap().reads(), 0);
        assert_eq!(clipboard.lock().unwrap().writes(), 0);

        // 2) 平台证据变为 Locked：仍不得读取。
        state.store(0, Ordering::Relaxed);
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(clipboard.lock().unwrap().reads(), 0);

        // 3) 明确解锁：第一份内容只作基线，不发送。
        state.store(1, Ordering::Relaxed);
        sync.set_locked(&mut service, false).unwrap();
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(clipboard.lock().unwrap().reads(), 2);
        assert!(sync.status(&mut service).pending == 0);

        // 4) 锁屏前已排队文本被取消；锁屏期间不读不写。
        sync.queue_text(&mut service, "锁屏前待确认".to_owned(), true)
            .unwrap();
        assert_eq!(sync.status(&mut service).pending, 1);
        // 平台证据与调用方报告同时变锁：探测是权威，不能只靠布尔字段。
        state.store(0, Ordering::Relaxed);
        sync.set_locked(&mut service, true).unwrap();
        assert_eq!(sync.status(&mut service).pending, 0);
        let reads_before = clipboard.lock().unwrap().reads();
        clipboard.lock().unwrap().set_text("锁屏期间复制");
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(clipboard.lock().unwrap().reads(), reads_before);
        let rejected = sync
            .receive(&mut service, session, remote_offer(session, "锁屏期间对端"))
            .unwrap();
        assert_eq!(
            rejected.status,
            ReceiptStatus::Rejected {
                reason: RejectReason::PolicyDenied
            }
        );
        assert_eq!(clipboard.lock().unwrap().writes(), 0);

        // 5) 用户接管：旧会话的待确认被取消，旧 offer 到达也不能写入。
        state.store(1, Ordering::Relaxed);
        sync.set_locked(&mut service, false).unwrap();
        sync.queue_text(&mut service, "接管前的待确认".to_owned(), true)
            .unwrap();
        assert_eq!(sync.takeover(&mut service, Uuid::from_u128(2)).unwrap(), 1);
        assert!(sync.binding().is_none());
        let stale = sync.receive(&mut service, session, remote_offer(session, "旧会话内容"));
        assert!(stale.is_err(), "解绑后旧会话内容不得写入");
        assert_eq!(clipboard.lock().unwrap().writes(), 0);

        // 6) 重新绑定后失焦→聚焦：失焦期间复制的内容只作基线。
        // 先放好内容再绑定：bind 的基线读取应该把它记成历史，而不是第一封新事件。
        clipboard.lock().unwrap().set_text("重新绑定后第一份");
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        sync.set_focus(&mut service, false).unwrap();
        clipboard.lock().unwrap().set_text("失焦期间复制");
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        sync.set_focus(&mut service, true).unwrap();
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        clipboard.lock().unwrap().set_text("聚焦后的新复制");
        assert!(sync.poll_local(&mut service).unwrap().is_some());

        // 7) 暂停：滞留取消；暂停期间内容不补发；恢复后新内容才发送。
        sync.set_suspended(&mut service, true).unwrap();
        clipboard.lock().unwrap().set_text("暂停期间复制");
        let reads_paused = clipboard.lock().unwrap().reads();
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(clipboard.lock().unwrap().reads(), reads_paused);
        sync.set_suspended(&mut service, false).unwrap();
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        clipboard.lock().unwrap().set_text("恢复后的新复制");
        assert!(sync.poll_local(&mut service).unwrap().is_some());

        // 整场交错下来，系统落点只被对端内容写入过一次（本用例没有接收成功）。
        assert_eq!(clipboard.lock().unwrap().writes(), 0);
    }

    /// 旧会话/别的机器的 offer 不得触发任何剪贴板读取。
    ///
    /// 这是 P3 的回归：旧实现在身份核对之前调 `refresh`，而“锁定→解锁”的
    /// 转换会读一次剪贴板作基线——外来 offer 也能触发那次读取。现在身份核对
    /// 在任何适配器动作之前，`reads()/writes()` 必须保持 0。
    #[test]
    fn stale_offer_does_not_touch_the_clipboard() {
        let root = TempDir::new().unwrap();
        let state = Arc::new(AtomicU8::new(0)); // 初始 Locked
        let (mut service, _dir, clipboard, mut sync, session) =
            host_sync_with_probe(root.path(), Arc::clone(&state));
        // 先让协调器确认锁定（锁定不读取剪贴板）。
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(clipboard.lock().unwrap().reads(), 0);
        assert_eq!(clipboard.lock().unwrap().writes(), 0);

        // 平台证据变为解锁：下一次 refresh 将发生“锁定→解锁”的基线读取。
        state.store(1, Ordering::Relaxed);
        let foreign = ClipboardOffer {
            origin: EndpointIdentity {
                machine: Uuid::from_u128(99),
                generation: Generation::new(1).unwrap(),
            },
            ..remote_offer(session, "外来内容")
        };
        let error = sync.receive(&mut service, session, foreign).unwrap_err();
        assert_eq!(error.code(), "stale_session");
        assert_eq!(
            clipboard.lock().unwrap().reads(),
            0,
            "身份核对前不得读取剪贴板"
        );
        assert_eq!(clipboard.lock().unwrap().writes(), 0);
    }

    /// 注定被本地拒绝的发送不得触发基线读取。
    ///
    /// 超长文本在 `refresh` 之前就被拒绝（P3 的另一半）：方向/长度/绑定
    /// 是纯本地判断，不应为了拒绝一次调用而读系统剪贴板。
    #[test]
    fn rejected_local_send_does_not_read_the_clipboard() {
        let root = TempDir::new().unwrap();
        let state = Arc::new(AtomicU8::new(0));
        let (mut service, _dir, clipboard, mut sync, _session) =
            host_sync_with_probe(root.path(), Arc::clone(&state));
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(clipboard.lock().unwrap().reads(), 0);

        state.store(1, Ordering::Relaxed);
        let too_large = "x".repeat(24 * 1024 + 1);
        let error = sync.queue_text(&mut service, too_large, true).unwrap_err();
        assert_eq!(error.code(), "limit_exceeded");
        assert_eq!(
            clipboard.lock().unwrap().reads(),
            0,
            "超限拒绝不得读取剪贴板"
        );
    }

    /// 平台探测为 `Unknown` 时，调用方不得把“解锁”塞给协调器。
    ///
    /// 这是“未证实解锁不碰剪贴板”的直接用例：有探测键、但探测答不上来时
    /// `set_locked(false)` 必须失败并保持锁定，而不是退化成“调用方说了算”。
    #[test]
    fn unknown_probe_refuses_unlock_claim() {
        let root = TempDir::new().unwrap();
        let state = Arc::new(AtomicU8::new(2)); // Unknown
        let (mut service, _dir, clipboard, mut sync, _session) =
            host_sync_with_probe(root.path(), Arc::clone(&state));
        let error = sync.set_locked(&mut service, false).unwrap_err();
        assert_eq!(error.code(), "locked");
        assert_eq!(
            sync.status(&mut service).blocker,
            Some(TextSyncBlocker::Locked)
        );
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(clipboard.lock().unwrap().reads(), 0);
        assert_eq!(clipboard.lock().unwrap().writes(), 0);
    }

    /// 临时失败与内容级拒绝必须分开：前者重试，后者只提示一次。
    ///
    /// 这是 P13e 的回归：旧实现把任何错误都当临时失败恢复基线，导致超长/
    /// 重复内容每 500ms 重算重报。分类只看稳定错误类型与原因码，不看正文。
    #[test]
    fn transient_and_permanent_failures_are_classified() {
        assert!(
            !TextSyncError::LimitExceeded {
                limit: "clipboard_text_bytes"
            }
            .is_transient()
        );
        assert!(!TextSyncError::Transfer(TransferError::DuplicateContent).is_transient());
        assert!(
            !TextSyncError::Transfer(TransferError::LimitExceeded {
                limit: "clipboard_text_bytes"
            })
            .is_transient()
        );
        assert!(TextSyncError::NotReady(TextSyncBlocker::Locked).is_transient());
        assert!(TextSyncError::Transfer(TransferError::FocusLost).is_transient());
        assert!(TextSyncError::Transfer(TransferError::SessionClosed).is_transient());
        assert!(
            TextSyncError::Adapter {
                reason: "clipboard_busy"
            }
            .is_transient()
        );
        assert!(!TextSyncError::StaleSession { reason: "raced" }.is_transient());
        assert!(!TextSyncError::Suppressed(SuppressionReason::Echo).is_transient());
        // 策略/身份类不是时序问题：同一份内容在当前状态下重试不会成功。
        assert!(!TextSyncError::DirectionDisabled.is_transient());
        assert!(
            !TextSyncError::Transfer(TransferError::PolicyDenied {
                reason: "clipboard direction is disabled"
            })
            .is_transient()
        );
    }

    /// 超长内容只报一次，并把提示保留到剪贴板内容变化。
    ///
    /// 反例（旧行为）：第一个 tick `Err(limit_exceeded)`，第二个 tick 仍
    /// `Err(limit_exceeded)`，工作台 500ms 持续重复。现在第二个 tick 是
    /// `Ok(None)`，状态里保留 `last_error` 供界面展示。
    #[test]
    fn permanent_rejection_is_reported_once_and_clears_on_new_content() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, _session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        let too_large = "x".repeat(24 * 1024 + 2);
        clipboard.lock().unwrap().set_text(too_large.clone());

        let error = sync.poll_local(&mut service).unwrap_err();
        assert_eq!(error.code(), "limit_exceeded");
        assert_eq!(sync.status(&mut service).last_error, Some("limit_exceeded"));

        // 同一份内容不再重算/重报；提示仍然可见。
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(sync.status(&mut service).last_error, Some("limit_exceeded"));

        // 复制新内容：清掉旧提示，正常发送。
        clipboard.lock().unwrap().set_text("正常内容 👍");
        let offer = sync.poll_local(&mut service).unwrap().expect("new text");
        assert_eq!(offer.content.byte_len(), "正常内容 👍".len() as u64);
        assert_eq!(sync.status(&mut service).last_error, None);
    }

    /// 数据面的“刚应用摘要”拒绝同一份内容时，同样只报一次。
    ///
    /// 复现路径（全部由公开操作与一段未确认的排队文本构成）：
    /// 1. 显式发送 Y1 占满 pending（上限设为 1）；
    /// 2. 接收 X：数据面记住 X 为“刚应用”；
    /// 3. 复制 Y2 自动轮询：协调器先清掉自己的 applied 摘要，数据面因 pending
    ///    满而拒绝（内容级）；
    /// 4. 复制回 X：协调器已无 applied 摘要，数据面仍记得 X，于是以
    ///    `duplicate_content` 拒绝。
    #[test]
    fn duplicate_content_rejection_is_permanent_for_that_content() {
        let root = TempDir::new().unwrap();
        let dir = TempDir::new_in(root.path()).unwrap();
        let limits = TransferLimits {
            max_pending_clipboard_offers: 1,
            ..TransferLimits::default()
        };
        let mut service = TransferService::new(ServiceConfig {
            staging_root: dir.path().to_path_buf(),
            limits: limits.clone(),
        })
        .unwrap();
        service.set_focus(Uuid::from_u128(20)).unwrap();
        let session = service
            .open_session(grant(Role::Host), Default::default())
            .unwrap();
        let (clipboard, shared) = test_clipboard(ClipboardReadiness::Ready);
        let mut sync = TextSync::new(shared, policy(ClipboardDirection::Both), limits)
            .unwrap()
            .with_caller_lock_evidence();
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        sync.set_locked(&mut service, false).unwrap();

        // 1) 占满 pending。
        sync.queue_text(&mut service, "Y1 内容".to_owned(), true)
            .unwrap();
        // 2) 接收 X，数据面记住“刚应用”。
        let receipt = sync
            .receive(&mut service, session, remote_offer(session, "X 内容"))
            .unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Applied);

        // 3) 轮询 Y2 被 pending 上限拒绝（内容级），但协调器已清掉 applied 摘要。
        clipboard.lock().unwrap().set_text("Y2 内容");
        let error = sync.poll_local(&mut service).unwrap_err();
        assert_eq!(error.code(), "limit_exceeded");

        // 4) 复制回 X：数据面仍记得 X，以 duplicate_content 拒绝。
        clipboard.lock().unwrap().set_text("X 内容");
        let error = sync.poll_local(&mut service).unwrap_err();
        assert_eq!(error.code(), "duplicate_content");
        assert_eq!(
            sync.status(&mut service).last_error,
            Some("duplicate_content")
        );
        // 第二个 tick 不重复报错。
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(
            sync.status(&mut service).last_error,
            Some("duplicate_content")
        );

        // 复制新内容：清掉提示；新内容能否发出取决于当前 pending，但不应再报
        // duplicate_content。
        clipboard.lock().unwrap().set_text("Z 新内容");
        let outcome = sync.poll_local(&mut service);
        assert_ne!(
            outcome.as_ref().err().map(TextSyncError::code),
            Some("duplicate_content")
        );
    }

    /// 临时失败（数据面焦点丢失）仍恢复旧基线，下一个 tick 重试成功。
    ///
    /// 与内容级拒绝相反：焦点恢复后同一份内容应能发出，不需要用户再复制。
    #[test]
    fn transient_failure_is_retried_on_next_tick() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        // 制造“协调器聚焦、数据面不聚焦”的瞬时竞态。
        service.clear_focus();
        clipboard.lock().unwrap().set_text("瞬时失败的内容");
        let error = sync.poll_local(&mut service).unwrap_err();
        assert_eq!(error.code(), "focus_lost");
        assert_eq!(
            sync.status(&mut service).last_error,
            None,
            "临时失败不应留下内容级提示"
        );

        // 恢复数据面焦点：同一份内容在下一个 tick 重试成功。
        service.set_focus(Uuid::from_u128(20)).unwrap();
        service.bind_focus(session).unwrap();
        let offer = sync.poll_local(&mut service).unwrap().expect("retry");
        assert_eq!(offer.content.byte_len(), "瞬时失败的内容".len() as u64);
    }

    /// 没有探测也没有显式授权时，`set_locked(false)` 必须被拒绝且不读剪贴板。
    ///
    /// 这是 P13c 的硬约束：“未证实解锁”不能等于“调用方说解锁”。若以后有人
    /// 删掉探测注入，结果必须是文本同步长期不可用，而不是静默读写锁屏后的
    /// 剪贴板内容。
    #[test]
    fn unproven_unlock_never_touches_the_clipboard() {
        let root = TempDir::new().unwrap();
        let dir = TempDir::new_in(root.path()).unwrap();
        let mut service = service(dir.path());
        service.set_focus(Uuid::from_u128(20)).unwrap();
        let session = service
            .open_session(grant(Role::Host), Default::default())
            .unwrap();
        let (clipboard, shared) = test_clipboard(ClipboardReadiness::Ready);
        let mut sync = TextSync::new(
            shared,
            policy(ClipboardDirection::Both),
            TransferLimits::default(),
        )
        .unwrap();
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();

        clipboard.lock().unwrap().set_text("未经证实的解锁");
        let error = sync.set_locked(&mut service, false).unwrap_err();
        assert_eq!(error.code(), "locked");
        assert_eq!(
            sync.status(&mut service).blocker,
            Some(TextSyncBlocker::Locked)
        );
        assert_eq!(
            sync.queue_text(&mut service, "未解锁不得发送".to_owned(), true)
                .unwrap_err()
                .code(),
            "locked"
        );
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        let rejected = sync
            .receive(
                &mut service,
                session,
                remote_offer(session, "未解锁不得写入"),
            )
            .unwrap();
        assert_eq!(
            rejected.status,
            ReceiptStatus::Rejected {
                reason: RejectReason::PolicyDenied
            }
        );
        assert_eq!(clipboard.lock().unwrap().reads(), 0, "未证实解锁不得读取");
        assert_eq!(clipboard.lock().unwrap().writes(), 0, "未证实解锁不得写入");

        // 显式声明“调用方就是会话权威”后同一个实例才允许解锁。
        let (_clipboard, shared) = test_clipboard(ClipboardReadiness::Ready);
        let mut authoritative = TextSync::new(
            shared,
            policy(ClipboardDirection::Both),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        authoritative.bind(&grant(Role::Host)).unwrap();
        authoritative.set_focus(&mut service, true).unwrap();
        authoritative.set_locked(&mut service, false).unwrap();
        assert_eq!(authoritative.status(&mut service).blocker, None);
    }

    /// 解锁瞬间剪贴板被占用时，锁屏期间的内容仍只能当基线。
    ///
    /// 这是“历史消息隔离”的最难分支：切换事件发生时取不到基线，如果只靠
    /// “切换时读一次”的实现，下一次轮询就会把暂停期间复制的内容当成新事件。
    /// `baseline_pending` 保证下一次成功读取仍然只记基线。
    #[test]
    fn late_unlock_baseline_survives_a_busy_clipboard() {
        let root = TempDir::new().unwrap();
        let (mut service, _dir, clipboard, mut sync, _session) = host_sync(
            root.path(),
            ClipboardDirection::Both,
            ClipboardReadiness::Ready,
        );
        clipboard.lock().unwrap().set_text("解锁前的历史");
        // 把当前内容明确记为基线（模拟上一轮会话已经同步过它）。
        sync.prime_local().unwrap();
        assert!(sync.poll_local(&mut service).unwrap().is_none());

        sync.set_suspended(&mut service, true).unwrap();
        clipboard.lock().unwrap().set_text("暂停期间复制");
        // 恢复的那一刻剪贴板被别的程序占用：取基线失败。
        clipboard
            .lock()
            .unwrap()
            .set_readiness(ClipboardReadiness::Busy);
        sync.set_suspended(&mut service, false).unwrap();
        clipboard
            .lock()
            .unwrap()
            .set_readiness(ClipboardReadiness::Ready);

        // 第一次成功读取仍然只作基线，不发送暂停期间的内容。
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(sync.status(&mut service).pending, 0);
        clipboard.lock().unwrap().set_text("恢复后的新复制");
        assert!(sync.poll_local(&mut service).unwrap().is_some());
    }

    /// 焦点在虚拟机之间切换时，只有当前机器读剪贴板；旧机器不补发。
    ///
    /// 用两个共用一个适配器的协调器模拟同一宿主的两台虚拟机：切换前 A 有
    /// 滞留文本，切换后 A 既不能发送也不能读取，B 的第一份内容只作基线。
    #[test]
    fn focus_switch_routes_only_the_current_machine() {
        let root = TempDir::new().unwrap();
        let dir = TempDir::new_in(root.path()).unwrap();
        let mut service = service(dir.path());
        let (clipboard, shared) = test_clipboard(ClipboardReadiness::Ready);

        let grant_a = SessionGrant {
            peer: EndpointIdentity {
                machine: Uuid::from_u128(20),
                generation: Generation::new(1).unwrap(),
            },
            ..grant(Role::Host)
        };
        let grant_b = SessionGrant {
            session_id: Uuid::from_u128(3),
            peer: EndpointIdentity {
                machine: Uuid::from_u128(30),
                generation: Generation::new(1).unwrap(),
            },
            ..grant(Role::Host)
        };
        service.set_focus(Uuid::from_u128(20)).unwrap();
        let _session_a = service
            .open_session(grant_a.clone(), Default::default())
            .unwrap();

        let mut sync_a = TextSync::new(
            Arc::clone(&shared),
            policy(ClipboardDirection::Both),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        sync_a.bind(&grant_a).unwrap();
        sync_a.set_focus(&mut service, true).unwrap();
        sync_a.set_locked(&mut service, false).unwrap();

        // A 在前台：先把当前内容记为基线，然后才发送真正的新复制。
        clipboard.lock().unwrap().set_text("A 的前台内容");
        sync_a.prime_local().unwrap();
        assert!(sync_a.poll_local(&mut service).unwrap().is_none());
        clipboard.lock().unwrap().set_text("A 的新复制");
        assert!(sync_a.poll_local(&mut service).unwrap().is_some());
        sync_a
            .queue_text(&mut service, "A 的滞留".to_owned(), true)
            .unwrap();

        // A 失焦：滞留取消；失焦期间不读取剪贴板。
        sync_a.set_focus(&mut service, false).unwrap();
        assert_eq!(sync_a.status(&mut service).pending, 0);
        let reads_before = clipboard.lock().unwrap().reads();
        clipboard.lock().unwrap().set_text("A 失焦期间的内容");
        assert!(sync_a.poll_local(&mut service).unwrap().is_none());
        assert_eq!(
            clipboard.lock().unwrap().reads(),
            reads_before,
            "失焦的机器不得读取剪贴板"
        );

        // 切到 B：先转移通道焦点再打开会话，B 的第一份内容只作基线。
        service.set_focus(Uuid::from_u128(30)).unwrap();
        let _session_b = service
            .open_session(grant_b.clone(), Default::default())
            .unwrap();
        let mut sync_b = TextSync::new(
            Arc::clone(&shared),
            policy(ClipboardDirection::Both),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        sync_b.bind(&grant_b).unwrap();
        sync_b.set_focus(&mut service, true).unwrap();
        sync_b.set_locked(&mut service, false).unwrap();
        // 载入焦点时的绑定已把当前内容记为基线：同一内容不得再发。
        assert!(sync_b.poll_local(&mut service).unwrap().is_none());
        clipboard.lock().unwrap().set_text("B 的新复制");
        let offer = sync_b.poll_local(&mut service).unwrap().expect("B 发送");
        assert_eq!(offer.content.byte_len(), "B 的新复制".len() as u64);
    }

    /// 只接收方向：解锁与本地轮询不读取剪贴板，也不返回 direction_disabled 错误。
    #[test]
    fn receive_only_directions_do_not_read_local_clipboard_on_poll() {
        let root = TempDir::new().unwrap();
        for (role, direction) in [
            (Role::Guest, ClipboardDirection::HostToGuest),
            (Role::Host, ClipboardDirection::GuestToHost),
        ] {
            let dir = TempDir::new_in(root.path()).unwrap();
            let mut service = service(dir.path());
            let fact = grant(role);
            if role == Role::Host {
                service.set_focus(Uuid::from_u128(20)).unwrap();
            }
            let session = service
                .open_session(fact.clone(), Default::default())
                .unwrap();
            if role == Role::Host {
                service.bind_focus(session).unwrap();
            }
            let (clipboard, shared) = test_clipboard(ClipboardReadiness::Ready);
            clipboard.lock().unwrap().set_text("旧文本");
            let mut sync = TextSync::new(shared, policy(direction), TransferLimits::default())
                .unwrap()
                .with_caller_lock_evidence();
            sync.bind(&fact).unwrap();
            sync.set_focus(&mut service, true).unwrap();
            sync.set_locked(&mut service, false).unwrap();
            assert_eq!(clipboard.lock().unwrap().reads(), 0);
            assert!(sync.status(&mut service).ready);
            clipboard.lock().unwrap().set_text("新文本");
            assert!(sync.poll_local(&mut service).unwrap().is_none());
            assert_eq!(clipboard.lock().unwrap().reads(), 0);
            let error = sync
                .queue_text(&mut service, "显式发送".to_owned(), true)
                .unwrap_err();
            assert_eq!(error.code(), "direction_disabled");
            let _ = service.close_session(session);
        }
    }
}
