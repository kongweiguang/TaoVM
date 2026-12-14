// @author kongweiguang
//! Windows / macOS 的真实文本剪贴板适配。

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};

#[cfg(windows)]
use std::borrow::Cow;
use taovm_transfer_session::{ClipboardReadiness, Digest, SinkError, TextClipboardIo};
#[cfg(windows)]
use taovm_transfer_session::{
    DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES, MAX_PNG_DIMENSION, MAX_PNG_PIXELS, digest_rgba_image,
    validate_png,
};

/// 真实系统文本剪贴板。
///
/// 只做 UTF-8 纯文本的读写。构造失败或运行中遇到“不支持”错误时标记为不可用；
/// 临时占用（另一个程序正持有剪贴板）只返回可重试错误，不改变就绪状态。
pub struct PlatformTextClipboard {
    clipboard: Option<arboard::Clipboard>,
    readiness: AtomicU8,
    /// 图片适配器单独的就绪状态；未验证平台（macOS/其他）固定不可用，
    /// 不能因为文本剪贴板就绪就声称图片也可用。
    image_readiness: AtomicU8,
}

impl PlatformTextClipboard {
    /// 打开系统剪贴板；不读取、不写入手内容。
    ///
    /// macOS 在 LaunchAgent/无图形会话下可能拿不到 `NSPasteboard`，此时直接
    /// 返回未就绪，不会退化成文件或空操作。Windows 的 `Clipboard::new()` 只
    /// 建立句柄，实际打开失败会发生在第一次操作。
    pub fn new() -> Self {
        match arboard::Clipboard::new() {
            Ok(clipboard) => Self {
                clipboard: Some(clipboard),
                readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
                image_readiness: AtomicU8::new(readiness_code(platform_image_initial_readiness(
                    ClipboardReadiness::Ready,
                ))),
            },
            Err(error) => {
                let readiness = readiness_for_error(&error);
                Self {
                    clipboard: None,
                    readiness: AtomicU8::new(readiness_code(readiness)),
                    image_readiness: AtomicU8::new(readiness_code(
                        platform_image_initial_readiness(readiness),
                    )),
                }
            }
        }
    }

    /// 当前就绪状态；每次查询重新探测系统权限/会话，不缓存一次性的 Ready。
    ///
    /// 测试构建不执行真实探测，避免开发测试打开系统剪贴板；生产构建在
    /// Windows 上用 OpenClipboard/CloseClipboard 做无内容探测，在 macOS 上
    /// 重新构造 NSPasteboard 句柄。
    pub fn state(&self) -> ClipboardReadiness {
        let stored = readiness_from_code(self.readiness.load(Ordering::Relaxed));
        if stored != ClipboardReadiness::Ready {
            return stored;
        }
        #[cfg(test)]
        {
            stored
        }
        #[cfg(not(test))]
        {
            probe_readiness()
        }
    }

    /// 当前图片适配器就绪状态；未验证平台始终返回不可用。
    ///
    /// 测试构建只读取内存状态，不执行任何系统探测；产品 Windows 构建复用
    /// 无内容探测确认剪贴板仍可取得，macOS 等未验证图片平台不伪装就绪。
    pub fn image_state(&self) -> ClipboardReadiness {
        let stored = readiness_from_code(self.image_readiness.load(Ordering::Relaxed));
        if stored != ClipboardReadiness::Ready {
            return stored;
        }
        #[cfg(test)]
        {
            stored
        }
        #[cfg(all(not(test), windows))]
        {
            probe_readiness()
        }
        #[cfg(all(not(test), not(windows)))]
        {
            ClipboardReadiness::AdapterUnavailable
        }
    }

    /// 记录不可用；只由真实平台错误调用。
    fn mark(&self, readiness: ClipboardReadiness) {
        self.readiness
            .store(readiness_code(readiness), Ordering::Relaxed);
    }

    /// 记录图片适配器不可用；与文本状态分开，避免一种能力失败影响另一种。
    fn mark_image(&self, readiness: ClipboardReadiness) {
        self.image_readiness
            .store(readiness_code(readiness), Ordering::Relaxed);
    }

    /// 把 arboard 错误映射成稳定原因码；正文与系统消息都不进入错误。
    fn sink_error(&self, error: arboard::Error) -> SinkError {
        match error {
            arboard::Error::ClipboardOccupied => SinkError::new("clipboard_busy"),
            arboard::Error::ClipboardNotSupported => {
                self.mark(ClipboardReadiness::AdapterUnavailable);
                SinkError::new("clipboard_unavailable")
            }
            arboard::Error::ContentNotAvailable => SinkError::new("clipboard_empty"),
            arboard::Error::ConversionFailure => SinkError::new("clipboard_conversion_failed"),
            _ => {
                // 未知错误不能当成“已授权”；标成需要权限，避免继续读写。
                self.mark(ClipboardReadiness::PermissionRequired);
                SinkError::new("clipboard_permission_required")
            }
        }
    }

    /// 图片操作的错误映射；仅更新图片就绪状态，原因码不携带图片内容。
    fn image_sink_error(&self, error: arboard::Error) -> SinkError {
        match error {
            arboard::Error::ClipboardOccupied => SinkError::new("clipboard_busy"),
            arboard::Error::ClipboardNotSupported => {
                self.mark_image(ClipboardReadiness::AdapterUnavailable);
                SinkError::new("clipboard_image_unavailable")
            }
            arboard::Error::ContentNotAvailable => SinkError::new("clipboard_image_empty"),
            arboard::Error::ConversionFailure => {
                SinkError::new("clipboard_image_conversion_failed")
            }
            _ => {
                self.mark_image(ClipboardReadiness::PermissionRequired);
                SinkError::new("clipboard_permission_required")
            }
        }
    }
}

impl Default for PlatformTextClipboard {
    /// 默认打开系统剪贴板。
    fn default() -> Self {
        Self::new()
    }
}

impl TextClipboardIo for PlatformTextClipboard {
    /// 写入纯文本；未就绪时不尝试打开系统剪贴板。
    fn write_text(&mut self, text: &str) -> Result<(), SinkError> {
        if self.state() != ClipboardReadiness::Ready {
            return Err(SinkError::new(self.state().code()));
        }
        let Some(clipboard) = self.clipboard.as_mut() else {
            return Err(SinkError::new("clipboard_unavailable"));
        };
        clipboard
            .set_text(text)
            .map_err(|error| self.sink_error(error))
    }

    /// 读取纯文本；没有文本/类型不匹配返回 `None`，不把空剪贴板当错误。
    fn read_text(&mut self) -> Result<Option<String>, SinkError> {
        if self.state() != ClipboardReadiness::Ready {
            return Err(SinkError::new(self.state().code()));
        }
        let Some(clipboard) = self.clipboard.as_mut() else {
            return Err(SinkError::new("clipboard_unavailable"));
        };
        match clipboard.get_text() {
            Ok(text) => Ok(Some(text)),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(error) => Err(self.sink_error(error)),
        }
    }

    /// 返回构造时或最近一次错误更新后的就绪状态。
    fn readiness(&self) -> ClipboardReadiness {
        self.state()
    }

    /// 写入有界 PNG 图片；先把 PNG 解码成 RGBA 再交给系统剪贴板。
    ///
    /// 未验证平台（非 Windows）明确返回不可用，不把文本适配器的成功当成
    /// 图片能力。Windows 分支先在解码前校验 PNG 结构与尺寸/字节上限，再设置
    /// 图片解码器限制，避免远端小文件解码成巨大缓冲。
    fn write_image(&mut self, png: &[u8]) -> Result<(), SinkError> {
        if self.image_state() != ClipboardReadiness::Ready {
            return Err(SinkError::new(self.image_state().code()));
        }
        let Some(clipboard) = self.clipboard.as_mut() else {
            return Err(SinkError::new("clipboard_image_unavailable"));
        };
        #[cfg(windows)]
        {
            let (width, height, pixels) = decode_bounded_png(png)?;
            clipboard
                .set_image(arboard::ImageData {
                    width: width as usize,
                    height: height as usize,
                    bytes: Cow::Owned(pixels),
                })
                .map_err(|error| self.image_sink_error(error))
        }
        #[cfg(not(windows))]
        {
            let _ = clipboard;
            Err(SinkError::new("clipboard_image_unavailable"))
        }
    }

    /// 读取系统剪贴板图片并返回有界 PNG；无图片返回 `None`。
    ///
    /// Windows 在单次剪贴板打开内按格式头/全局大小先验上限再复制，读取与
    /// 校验使用同一数据快照；macOS 等未验证图片平台直接返回不可用。
    fn read_image(&mut self) -> Result<Option<Vec<u8>>, SinkError> {
        if self.image_state() != ClipboardReadiness::Ready {
            return Err(SinkError::new(self.image_state().code()));
        }
        let Some(clipboard) = self.clipboard.as_mut() else {
            return Err(SinkError::new("clipboard_image_unavailable"));
        };
        #[cfg(windows)]
        {
            let _ = clipboard;
            read_windows_clipboard_image()
        }
        #[cfg(not(windows))]
        {
            let _ = clipboard;
            Err(SinkError::new("clipboard_image_unavailable"))
        }
    }

    /// 图片适配器就绪状态；与文本分开探测。
    fn image_readiness(&self) -> ClipboardReadiness {
        self.image_state()
    }

    /// 计算图片的像素级稳定摘要；Windows 上解码为有界 RGBA 后摘要。
    ///
    /// 不按 PNG 文件字节摘要：系统剪贴板往返会重编码 PNG，压缩差异不应
    /// 触发回环/重复重发；像素不同的图片仍得到不同摘要。
    fn image_digest(&self, png: &[u8]) -> Result<Digest, SinkError> {
        if self.image_state() != ClipboardReadiness::Ready {
            return Err(SinkError::new(self.image_state().code()));
        }
        #[cfg(windows)]
        {
            canonical_png_digest(png)
        }
        #[cfg(not(windows))]
        {
            let _ = png;
            Err(SinkError::new("clipboard_image_unavailable"))
        }
    }

    /// 无内容读取的系统剪贴板变化序号；用于跳过未变化图片的重编码与
    /// 已拒绝内容的重复读取。序号不携带图片内容，读取失败时返回 None
    /// 让上层退化为有界退避。
    fn image_change_marker(&self) -> Option<u64> {
        #[cfg(windows)]
        {
            self.clipboard.as_ref()?;
            clipboard_win::seq_num().map(|sequence| u64::from(sequence.get()))
        }
        #[cfg(not(windows))]
        {
            None
        }
    }
}

impl fmt::Debug for PlatformTextClipboard {
    /// 不输出正文；只说明是否持有平台句柄与当前就绪状态。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PlatformTextClipboard")
            .field("opened", &self.clipboard.is_some())
            .field("readiness", &self.state())
            .field("image_readiness", &self.image_state())
            .finish()
    }
}

/// 无内容探测平台是否仍允许取得剪贴板。
///
/// Windows 只打开/关闭剪贴板，不读取正文；失败按权限/占用处理。macOS 重新
/// 构造 `NSPasteboard` 句柄，失败时按平台错误分类。
#[cfg(all(not(test), windows))]
fn probe_readiness() -> ClipboardReadiness {
    match clipboard_win::with_clipboard(|| {}) {
        Ok(()) => ClipboardReadiness::Ready,
        Err(_) => ClipboardReadiness::Busy,
    }
}

/// macOS 没有可查询的剪贴板 TCC 权限；重新构造句柄是当前能做的无内容探测。
#[cfg(all(not(test), target_os = "macos"))]
fn probe_readiness() -> ClipboardReadiness {
    match arboard::Clipboard::new() {
        Ok(_) => ClipboardReadiness::Ready,
        Err(error) => readiness_for_error(&error),
    }
}

/// 初始图片就绪状态：仅 Windows 跟随构造结果，其余平台明确不可用。
fn platform_image_initial_readiness(text_readiness: ClipboardReadiness) -> ClipboardReadiness {
    #[cfg(windows)]
    {
        text_readiness
    }
    #[cfg(not(windows))]
    {
        let _ = text_readiness;
        ClipboardReadiness::AdapterUnavailable
    }
}

/// 从 PNG 固定头解析 IHDR 宽高（仅 24 字节，不解码像素也不分配像素缓冲）。
///
/// 为什么在平台读取前做：`read_image` 的上限必须早于整幅位图分配，
/// 否则超大尺寸/像素或原始 PNG 字节超限会在检查前就占用大量内存。
#[cfg(any(windows, test))]
fn png_header_dimensions(header: &[u8]) -> Option<(u32, u32)> {
    const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    if header.len() < 24 || header[..8] != SIGNATURE {
        return None;
    }
    if header[8..12] != [0, 0, 0, 13] || &header[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(header[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(header[20..24].try_into().ok()?);
    Some((width, height))
}

/// 从 DIB/BITMAPINFOHEADER 头解析宽高；负高度表示自顶向下位图。
///
/// 只看固定 12 字节宽高字段，不读取也不复制像素区；后续仍由 arboard
/// 校验具体 DIB 格式。
#[cfg(any(windows, test))]
fn dib_header_dimensions(header: &[u8]) -> Option<(u32, u32)> {
    if header.len() < 12 {
        return None;
    }
    let width = i32::from_le_bytes(header[4..8].try_into().ok()?);
    let height = i32::from_le_bytes(header[8..12].try_into().ok()?);
    if width <= 0 || height == 0 || height == i32::MIN {
        return None;
    }
    Some((width as u32, height.unsigned_abs()))
}

/// 校验解码前尺寸/像素上限；稳定错误码与读取后的复核保持一致。
#[cfg(any(windows, test))]
fn validate_clipboard_dimensions(width: u32, height: u32) -> Result<(), SinkError> {
    if width == 0 || height == 0 || width > MAX_PNG_DIMENSION || height > MAX_PNG_DIMENSION {
        return Err(SinkError::new("clipboard_image_dimensions"));
    }
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or_else(|| SinkError::new("clipboard_image_dimensions"))?;
    if pixels > MAX_PNG_PIXELS {
        return Err(SinkError::new("clipboard_image_invalid"));
    }
    Ok(())
}

/// Windows 下在**同一次打开剪贴板**内完成有界读取，消除预检与读取之间
/// 的 TOCTOU 分配窗口；只使用 clipboard-win 的安全接口，不手写 unsafe FFI。
///
/// PNG 优先：先检查全局内存不超过字节上限再复制，校验结构与尺寸后直接
/// 返回原 PNG（像素摘要由上层统一计算）。DIBV5：先读头验证宽高/像素并
/// 检查全局块上界，再复制并交给带尺寸/分配限制的解码器。
#[cfg(windows)]
fn read_windows_clipboard_image() -> Result<Option<Vec<u8>>, SinkError> {
    let _clipboard =
        clipboard_win::Clipboard::new_attempts(10).map_err(|_| SinkError::new("clipboard_busy"))?;
    let png_format = clipboard_win::register_format("PNG").map(|format| format.get());
    if let Some(format) = png_format
        && clipboard_win::raw::is_format_avail(format)
    {
        let size =
            clipboard_win::raw::size(format).ok_or_else(|| SinkError::new("clipboard_busy"))?;
        if size.get() as u64 > DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES {
            return Err(SinkError::new("clipboard_image_limit_exceeded"));
        }
        let mut header = [0u8; 32];
        let read = clipboard_win::raw::get(format, &mut header)
            .map_err(|_| SinkError::new("clipboard_busy"))?;
        let (width, height) = png_header_dimensions(&header[..read])
            .ok_or_else(|| SinkError::new("clipboard_image_invalid"))?;
        validate_clipboard_dimensions(width, height)?;
        let mut bytes = Vec::new();
        clipboard_win::raw::get_vec(format, &mut bytes)
            .map_err(|_| SinkError::new("clipboard_busy"))?;
        if bytes.len() as u64 > DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES {
            return Err(SinkError::new("clipboard_image_limit_exceeded"));
        }
        validate_png(&bytes, DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES)
            .map_err(|error| SinkError::new(error.code()))?;
        return Ok(Some(bytes));
    }
    if !clipboard_win::raw::is_format_avail(clipboard_win::formats::CF_DIBV5) {
        return Ok(None);
    }
    let format = clipboard_win::formats::CF_DIBV5;
    let size = clipboard_win::raw::size(format).ok_or_else(|| SinkError::new("clipboard_busy"))?;
    let mut header = [0u8; 20];
    let read = clipboard_win::raw::get(format, &mut header)
        .map_err(|_| SinkError::new("clipboard_busy"))?;
    let (width, height) = dib_header_dimensions(&header[..read])
        .ok_or_else(|| SinkError::new("clipboard_image_invalid"))?;
    validate_clipboard_dimensions(width, height)?;
    let max_dib = MAX_PNG_PIXELS.saturating_mul(4).saturating_add(4096);
    if size.get() as u64 > max_dib {
        return Err(SinkError::new("clipboard_image_limit_exceeded"));
    }
    let mut data = Vec::new();
    clipboard_win::raw::get_vec(format, &mut data).map_err(|_| SinkError::new("clipboard_busy"))?;
    if data.len() as u64 > max_dib {
        return Err(SinkError::new("clipboard_image_limit_exceeded"));
    }
    let (width, height, pixels) = decode_bounded_dib(&mut data)?;
    Ok(Some(encode_bounded_png(width, height, &pixels)?))
}

/// 识别 Chromium/Electron/Office 常见的 32 位 BI_RGB + 透明 alpha 掩码 DIBV5。
///
/// 为什么返回布局而不是改头：`image` 0.25 对 32 位 BI_RGB 走 RGB32 分支，
/// 会丢弃每像素第 4 字节并把 alpha 固定为 0xFF；旧 arboard 读取路径改成
/// BI_BITFIELDS 触发该版本解码器对 V4/V5 位掩码数据偏移的错误（多跳 12
/// 字节）。这里保留 BI_RGB 让解码器正确还原 RGB 与行序，再从同一份已读取
/// 的 DIB 字节里按行序补回第 4 字节到 RGBA 的 alpha；不复制整幅图像，维持
/// 单次剪贴板读取、原有尺寸/像素/字节边界。仅在完整 V4/V5 头（至少 56 字节，
/// 包含 alpha 掩码字段）且长度足够时触发，避免误把 Info 头像素区当掩码。
/// 返回 `(pixel_offset, width, height, top_down)`。
#[cfg(windows)]
fn dibv5_rgb_alpha_layout(dib: &[u8]) -> Option<(usize, u32, u32, bool)> {
    const BI_RGB: u32 = 0;
    const ALPHA_MASK: u32 = 0xff00_0000;
    const HEADER_WITH_MASKS_BYTES: usize = 56;
    if dib.len() < HEADER_WITH_MASKS_BYTES {
        return None;
    }
    let header_size = u32::from_le_bytes(dib[0..4].try_into().ok()?) as usize;
    if header_size < HEADER_WITH_MASKS_BYTES || dib.len() < header_size {
        return None;
    }
    let bit_count = u16::from_le_bytes(dib[14..16].try_into().ok()?);
    let compression = u32::from_le_bytes(dib[16..20].try_into().ok()?);
    let alpha_mask = u32::from_le_bytes(dib[52..56].try_into().ok()?);
    if bit_count != 32 || compression != BI_RGB || alpha_mask != ALPHA_MASK {
        return None;
    }
    let raw_height = i32::from_le_bytes(dib[8..12].try_into().ok()?);
    let (width, height) = dib_header_dimensions(&dib[..20])?;
    Some((header_size, width, height, raw_height < 0))
}

/// DIBV5 有界解码为 RGBA8；尺寸/像素先校验，解码器再应用同样的限制。
#[cfg(windows)]
fn decode_bounded_dib(dib: &mut [u8]) -> Result<(u32, u32, Vec<u8>), SinkError> {
    use image::ImageDecoder as _;
    let alpha_layout = dibv5_rgb_alpha_layout(dib);
    let mut decoder =
        image::codecs::bmp::BmpDecoder::new_without_file_header(std::io::Cursor::new(&*dib))
            .map_err(|_| SinkError::new("clipboard_image_invalid"))?;
    let (width, height) = decoder.dimensions();
    validate_clipboard_dimensions(width, height)?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_PNG_DIMENSION);
    limits.max_image_height = Some(MAX_PNG_DIMENSION);
    limits.max_alloc = Some(MAX_PNG_PIXELS.saturating_mul(8));
    decoder
        .set_limits(limits)
        .map_err(|_| SinkError::new("clipboard_image_invalid"))?;
    let decoded = image::DynamicImage::from_decoder(decoder)
        .map_err(|_| SinkError::new("clipboard_image_invalid"))?;
    let rgba = decoded.into_rgba8();
    let (width, height) = rgba.dimensions();
    validate_clipboard_dimensions(width, height)?;
    let mut pixels = rgba.into_raw();
    if let Some((offset, layout_width, layout_height, top_down)) = alpha_layout {
        if layout_width != width || layout_height != height {
            return Err(SinkError::new("clipboard_image_invalid"));
        }
        let row_bytes = (width as usize)
            .checked_mul(4)
            .ok_or_else(|| SinkError::new("clipboard_image_dimensions"))?;
        let pixel_bytes = row_bytes
            .checked_mul(height as usize)
            .ok_or_else(|| SinkError::new("clipboard_image_dimensions"))?;
        let source_end = offset
            .checked_add(pixel_bytes)
            .ok_or_else(|| SinkError::new("clipboard_image_dimensions"))?;
        if pixels.len() != pixel_bytes || source_end > dib.len() {
            return Err(SinkError::new("clipboard_image_invalid"));
        }
        for y in 0..height as usize {
            let source_row = if top_down { y } else { height as usize - 1 - y };
            let source_start = offset + source_row * row_bytes;
            let target_start = y * row_bytes;
            for x in 0..width as usize {
                pixels[target_start + x * 4 + 3] = dib[source_start + x * 4 + 3];
            }
        }
    }
    Ok((width, height, pixels))
}

/// 把受限 RGBA 编码为不超过字节上限的 PNG；超限在发布前拒绝。
#[cfg(windows)]
fn encode_bounded_png(width: u32, height: u32, pixels: &[u8]) -> Result<Vec<u8>, SinkError> {
    use image::ImageEncoder as _;
    let mut out = Vec::new();
    let encoder = image::codecs::png::PngEncoder::new(&mut out);
    encoder
        .write_image(pixels, width, height, image::ExtendedColorType::Rgba8)
        .map_err(|_| SinkError::new("clipboard_image_encode_failed"))?;
    if out.len() as u64 > DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES {
        return Err(SinkError::new("clipboard_image_limit_exceeded"));
    }
    validate_png(&out, DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES)
        .map_err(|error| SinkError::new(error.code()))?;
    Ok(out)
}

/// Windows 下把已校验 PNG 有界解码为 RGBA8；写入与摘要共用同一限制。
#[cfg(windows)]
fn decode_bounded_png(png: &[u8]) -> Result<(u32, u32, Vec<u8>), SinkError> {
    validate_png(png, DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES)
        .map_err(|error| SinkError::new(error.code()))?;
    let mut reader =
        image::ImageReader::with_format(std::io::Cursor::new(png), image::ImageFormat::Png);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_PNG_DIMENSION);
    limits.max_image_height = Some(MAX_PNG_DIMENSION);
    limits.max_alloc = Some(MAX_PNG_PIXELS.saturating_mul(8));
    reader.limits(limits);
    let decoded = reader
        .decode()
        .map_err(|_| SinkError::new("clipboard_image_invalid"))?;
    let rgba = decoded.into_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0
        || height == 0
        || width > MAX_PNG_DIMENSION
        || height > MAX_PNG_DIMENSION
        || u64::from(width) * u64::from(height) > MAX_PNG_PIXELS
    {
        return Err(SinkError::new("clipboard_image_dimensions"));
    }
    Ok((width, height, rgba.into_raw()))
}

/// Windows 下按解码后的 RGBA 像素与尺寸计算稳定摘要。
#[cfg(windows)]
fn canonical_png_digest(png: &[u8]) -> Result<Digest, SinkError> {
    let (width, height, pixels) = decode_bounded_png(png)?;
    Ok(digest_rgba_image(width, height, &pixels))
}

/// 构造失败时的就绪分类。
fn readiness_for_error(error: &arboard::Error) -> ClipboardReadiness {
    match error {
        arboard::Error::ClipboardNotSupported => ClipboardReadiness::AdapterUnavailable,
        // 构造阶段被占用只说明暂时无法取得剪贴板，不是权限撤销；
        // 调用方按 busy 重试，不取消 pending。
        arboard::Error::ClipboardOccupied => ClipboardReadiness::Busy,
        _ => ClipboardReadiness::PermissionRequired,
    }
}

/// 就绪状态 → 原子存储值；只用于本文件的内部编码。
fn readiness_code(readiness: ClipboardReadiness) -> u8 {
    match readiness {
        ClipboardReadiness::Ready => 0,
        ClipboardReadiness::PermissionRequired => 1,
        ClipboardReadiness::AdapterUnavailable => 2,
        ClipboardReadiness::Busy => 3,
    }
}

/// 原子存储值 → 就绪状态。
fn readiness_from_code(code: u8) -> ClipboardReadiness {
    match code {
        0 => ClipboardReadiness::Ready,
        1 => ClipboardReadiness::PermissionRequired,
        2 => ClipboardReadiness::AdapterUnavailable,
        _ => ClipboardReadiness::Busy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 平台错误必须 fail closed：不支持→不可用，未知→需要权限，不报告就绪。
    #[test]
    fn platform_errors_are_never_reported_as_ready() {
        assert_eq!(
            readiness_for_error(&arboard::Error::ClipboardNotSupported),
            ClipboardReadiness::AdapterUnavailable
        );
        assert_eq!(
            readiness_for_error(&arboard::Error::ClipboardOccupied),
            ClipboardReadiness::Busy
        );
        assert_eq!(
            readiness_for_error(&arboard::Error::ConversionFailure),
            ClipboardReadiness::PermissionRequired
        );
    }

    /// 没有平台句柄时读写都必须失败，不能退化成内存或空操作。
    #[test]
    fn missing_platform_handle_fails_closed() {
        let mut adapter = PlatformTextClipboard {
            clipboard: None,
            readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
            image_readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
        };
        assert!(adapter.write_text("不会写入").is_err());
        assert!(adapter.read_text().is_err());
        assert!(adapter.write_image(b"not an image").is_err());
        assert!(adapter.read_image().is_err());
        assert!(adapter.image_digest(b"not an image").is_err());
    }

    /// 同一 RGBA 像素用不同 PNG 压缩/过滤编码后必须得到相同摘要；像素变化
    /// 必须得到不同摘要。只用合成像素，不触碰真实系统剪贴板。
    #[cfg(windows)]
    #[test]
    fn canonical_digest_is_stable_across_png_reencoding() {
        use image::ImageEncoder as _;
        let pixels = vec![
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 128, 255, 255, 255, 0,
        ];
        let mut first = Vec::new();
        image::codecs::png::PngEncoder::new_with_quality(
            &mut first,
            image::codecs::png::CompressionType::Uncompressed,
            image::codecs::png::FilterType::NoFilter,
        )
        .write_image(&pixels, 2, 2, image::ExtendedColorType::Rgba8)
        .unwrap();
        let mut second = Vec::new();
        image::codecs::png::PngEncoder::new_with_quality(
            &mut second,
            image::codecs::png::CompressionType::Best,
            image::codecs::png::FilterType::Adaptive,
        )
        .write_image(&pixels, 2, 2, image::ExtendedColorType::Rgba8)
        .unwrap();
        assert_ne!(first, second, "test must exercise re-encoding");
        assert_eq!(
            canonical_png_digest(&first).unwrap(),
            canonical_png_digest(&second).unwrap()
        );
        let mut changed = pixels.clone();
        changed[0] ^= 1;
        let mut third = Vec::new();
        image::codecs::png::PngEncoder::new(&mut third)
            .write_image(&changed, 2, 2, image::ExtendedColorType::Rgba8)
            .unwrap();
        assert_ne!(
            canonical_png_digest(&first).unwrap(),
            canonical_png_digest(&third).unwrap()
        );
        assert!(canonical_png_digest(b"not-png").is_err());
    }

    /// 运行中未知错误会把状态降为需要权限，后续读写被拒绝。
    #[test]
    fn unknown_runtime_error_stops_future_access() {
        let adapter = PlatformTextClipboard {
            clipboard: None,
            readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
            image_readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
        };
        let error = adapter.sink_error(arboard::Error::Unknown {
            description: "test".into(),
        });
        assert_eq!(error.reason(), "clipboard_permission_required");
        assert_eq!(adapter.readiness(), ClipboardReadiness::PermissionRequired);
    }

    /// 图片错误映射必须独立更新图片就绪状态，且未验证平台的初始图片状态不可用。
    #[test]
    fn image_errors_fail_closed_without_claiming_text_readiness() {
        let adapter = PlatformTextClipboard {
            clipboard: None,
            readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
            image_readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
        };
        let error = adapter.image_sink_error(arboard::Error::ClipboardNotSupported);
        assert_eq!(error.reason(), "clipboard_image_unavailable");
        assert_eq!(
            adapter.image_readiness(),
            ClipboardReadiness::AdapterUnavailable
        );
        assert_eq!(adapter.readiness(), ClipboardReadiness::Ready);
        #[cfg(not(windows))]
        assert_eq!(
            platform_image_initial_readiness(ClipboardReadiness::Ready),
            ClipboardReadiness::AdapterUnavailable
        );
    }

    /// 合成 PNG/DIB 头必须在分配像素前拒绝过大尺寸/像素；只用内存字节，
    /// 不访问真实系统剪贴板。
    #[cfg(any(windows, test))]
    #[test]
    fn header_preflight_rejects_oversized_images_before_pixel_allocation() {
        let mut png = [0u8; 24];
        png[..8].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        png[8..12].copy_from_slice(&[0, 0, 0, 13]);
        png[12..16].copy_from_slice(b"IHDR");
        png[16..20].copy_from_slice(&3840u32.to_be_bytes());
        png[20..24].copy_from_slice(&2160u32.to_be_bytes());
        assert_eq!(png_header_dimensions(&png), Some((3840, 2160)));
        assert!(validate_clipboard_dimensions(3840, 2160).is_ok());
        // 最大允许的单边与像素组合（8192×2048 = 16,777,216）通过；仅加一像素超限。
        png[16..20].copy_from_slice(&8192u32.to_be_bytes());
        png[20..24].copy_from_slice(&2048u32.to_be_bytes());
        assert!(validate_clipboard_dimensions(8192, 2048).is_ok());
        png[20..24].copy_from_slice(&2049u32.to_be_bytes());
        let (width, height) = png_header_dimensions(&png).unwrap();
        assert_eq!(
            validate_clipboard_dimensions(width, height)
                .unwrap_err()
                .reason(),
            "clipboard_image_invalid"
        );

        png[16..20].copy_from_slice(&8193u32.to_be_bytes());
        let (width, height) = png_header_dimensions(&png).unwrap();
        assert_eq!(
            validate_clipboard_dimensions(width, height)
                .unwrap_err()
                .reason(),
            "clipboard_image_dimensions"
        );
        png[16..20].copy_from_slice(&4096u32.to_be_bytes());
        png[20..24].copy_from_slice(&4097u32.to_be_bytes());
        let (width, height) = png_header_dimensions(&png).unwrap();
        assert_eq!(
            validate_clipboard_dimensions(width, height)
                .unwrap_err()
                .reason(),
            "clipboard_image_invalid"
        );
        png[0] = 0;
        assert!(png_header_dimensions(&png).is_none());

        let mut dib = [0u8; 20];
        dib[4..8].copy_from_slice(&8193i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        assert_eq!(dib_header_dimensions(&dib), Some((8193, 1)));
        dib[4..8].copy_from_slice(&640i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-480i32).to_le_bytes());
        assert_eq!(dib_header_dimensions(&dib), Some((640, 480)));
        dib[8..12].copy_from_slice(&i32::MIN.to_le_bytes());
        assert!(dib_header_dimensions(&dib).is_none());
    }

    /// 构造 32 位 V5 DIB 合成字节：头部 124 字节 + 紧接 BGRA8 像素；
    /// 仅用于单测内存解码，不触碰系统剪贴板。
    #[cfg(windows)]
    fn synthetic_dibv5_32bit(
        width: u32,
        height: u32,
        compression: u32,
        rgb_masks: (u32, u32, u32),
        alpha_mask: u32,
        pixels_bgra: &[u8],
    ) -> Vec<u8> {
        let mut dib = vec![0u8; 124];
        dib[0..4].copy_from_slice(&124u32.to_le_bytes());
        dib[4..8].copy_from_slice(&(width as i32).to_le_bytes());
        dib[8..12].copy_from_slice(&(height as i32).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[16..20].copy_from_slice(&compression.to_le_bytes());
        dib[20..24].copy_from_slice(&(width * height * 4).to_le_bytes());
        dib[40..44].copy_from_slice(&rgb_masks.0.to_le_bytes());
        dib[44..48].copy_from_slice(&rgb_masks.1.to_le_bytes());
        dib[48..52].copy_from_slice(&rgb_masks.2.to_le_bytes());
        dib[52..56].copy_from_slice(&alpha_mask.to_le_bytes());
        dib.extend_from_slice(pixels_bgra);
        dib
    }

    /// 32 位 BI_RGB + alphaMask=0xFF000000 的 DIBV5 必须保留透明像素；
    /// 同时验证已有显式 RGB 掩码不被覆盖，以及经有界 PNG 编码往返一致。
    #[cfg(windows)]
    #[test]
    fn dibv5_32bit_bi_rgb_preserves_transparent_pixels() {
        let pixels_bgra = [
            0u8, 0, 255, 255, // 不透明红
            0, 255, 0, 128, // 半透明绿
            255, 0, 0, 0, // 全透明蓝
            255, 255, 255, 64, // 低透明度白
        ];
        let expected = [
            255u8, 0, 0, 255, // RGBA
            0, 255, 0, 128, 0, 0, 255, 0, 255, 255, 255, 64,
        ];
        for masks in [(0, 0, 0), (0x00ff_0000, 0x0000_ff00, 0x0000_00ff)] {
            let mut dib = synthetic_dibv5_32bit(
                4,
                1,
                0, // BI_RGB
                masks,
                0xff00_0000,
                &pixels_bgra,
            );
            let (width, height, pixels) = decode_bounded_dib(&mut dib).unwrap();
            assert_eq!((width, height), (4, 1));
            assert_eq!(pixels, expected);
            assert_eq!(
                u32::from_le_bytes(dib[16..20].try_into().unwrap()),
                0,
                "decoding must not rewrite the caller's BI_RGB header"
            );
            assert_eq!(u32::from_le_bytes(dib[40..44].try_into().unwrap()), masks.0);
            assert_eq!(u32::from_le_bytes(dib[44..48].try_into().unwrap()), masks.1);
            assert_eq!(u32::from_le_bytes(dib[48..52].try_into().unwrap()), masks.2);
            let png = encode_bounded_png(width, height, &pixels).unwrap();
            let (_, _, roundtrip) = decode_bounded_png(&png).unwrap();
            assert_eq!(roundtrip, expected);
        }
    }

    /// 普通 32 位 BI_RGB DIB（无 alpha 掩码）保持不透明解码：第 4 字节被
    /// 忽略、alpha 固定 255，且不会误改头的压缩格式或掩码。
    #[cfg(windows)]
    #[test]
    fn dibv5_plain_32bit_bi_rgb_stays_opaque_and_unmodified() {
        let pixels_bgra = [
            10u8, 20, 30, 0, // 高字节为 0 但 BI_RGB 中未使用
            1, 2, 3, 0x7f, // 高字节任意值也不得变成 alpha
        ];
        let mut dib = synthetic_dibv5_32bit(2, 1, 0, (0, 0, 0), 0, &pixels_bgra);
        let (width, height, pixels) = decode_bounded_dib(&mut dib).unwrap();
        assert_eq!((width, height), (2, 1));
        assert_eq!(
            pixels,
            [30u8, 20, 10, 255, 3, 2, 1, 255],
            "plain 32-bit BI_RGB must decode opaque with BGR->RGB order"
        );
        assert_eq!(
            u32::from_le_bytes(dib[16..20].try_into().unwrap()),
            0,
            "normal 32-bit BI_RGB header must stay BI_RGB"
        );
        assert!(dib[40..52].iter().all(|byte| *byte == 0));
    }
}
