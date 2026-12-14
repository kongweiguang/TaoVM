// @author kongweiguang
//! 有界 PNG 形状校验。
//!
//! 剪贴板图片在协议与平台适配器边界都按同一套规则校验：只接受 PNG，字节数、
//! 尺寸、像素总数与块结构都有硬上界。为什么不直接信任图片头或交给解码器：
//! 压缩数据可以声明极大的画布或塞入任意扩展块，解码前若不设上限，就会把
//! 远端或剪贴板里的一个小文件放大成巨大的内存分配。这里不分配像素缓冲，
//! 只验证 PNG 签名、关键块、CRC 与尺寸/像素上限；真正的像素解码仍由平台
//! 适配器在同样的限制内完成。

/// PNG 单边最大像素数。8K 屏幕截图（7680 宽）仍可容纳，同时限制解码缓冲。
pub const MAX_PNG_DIMENSION: u32 = 8192;
/// 单张图片最大像素总数（约 4096×4096）。与 4 字节 RGBA 相乘后约 64 MiB，
/// 是适配器解码前可接受的最坏输出规模。
pub const MAX_PNG_PIXELS: u64 = 16 * 1024 * 1024;
/// 默认单张剪贴板图片字节上限（16 MiB）；策略上限只能收紧。
pub const DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
/// PNG 文件签名。
pub const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
/// 单个 PNG 允许的最大块数量；合法图片不会接近这个值，防止大量空块消耗 CPU。
const MAX_PNG_CHUNKS: usize = 4096;

/// 已通过校验的 PNG 元数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PngInfo {
    /// 画布宽度。
    pub width: u32,
    /// 画布高度。
    pub height: u32,
    /// 原始文件字节数。
    pub byte_len: usize,
}

/// PNG 校验失败分类；只暴露稳定原因，不带像素或内容。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PngError {
    /// 超过字节上限。
    TooLarge,
    /// 尺寸或像素总数超过上限，或宽高为 0。
    Dimensions,
    /// 签名、块结构、CRC 或颜色组合不合法。
    Invalid,
}

impl PngError {
    /// 稳定原因码，供平台适配器与拒绝回执使用。
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "clipboard_image_limit_exceeded",
            Self::Dimensions => "clipboard_image_dimensions",
            Self::Invalid => "clipboard_image_invalid",
        }
    }
}

/// 校验一份 PNG 字节并返回有界元数据。
///
/// 只做结构校验，不做解压；调用方若需要 RGBA 像素，仍应按 [`PngInfo`] 与
/// [`MAX_PNG_PIXELS`] 再次限制解码器。`max_bytes` 由调用方传入，始终不得超过
/// 通道/策略配置的单张图片上限。
pub fn validate_png(bytes: &[u8], max_bytes: u64) -> Result<PngInfo, PngError> {
    if bytes.len() as u64 > max_bytes {
        return Err(PngError::TooLarge);
    }
    if bytes.len() < PNG_SIGNATURE.len() || bytes[..8] != PNG_SIGNATURE {
        return Err(PngError::Invalid);
    }
    let mut cursor = PNG_SIGNATURE.len();
    let mut chunks = 0usize;
    let mut seen_ihdr = false;
    let mut seen_plte = false;
    let mut seen_idat = false;
    let mut seen_iend = false;
    let mut idat_finished = false;
    let mut zlib_header = [0u8; 2];
    let mut zlib_header_len = 0usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut color_type = 0u8;

    while cursor < bytes.len() {
        if seen_iend {
            return Err(PngError::Invalid);
        }
        chunks = chunks.checked_add(1).ok_or(PngError::Invalid)?;
        if chunks > MAX_PNG_CHUNKS {
            return Err(PngError::Invalid);
        }
        let header_end = cursor.checked_add(8).ok_or(PngError::Invalid)?;
        if header_end > bytes.len() {
            return Err(PngError::Invalid);
        }
        let length = u32::from_be_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]) as usize;
        if length > 0x7fff_ffff {
            return Err(PngError::Invalid);
        }
        let data_start = header_end;
        let data_end = data_start.checked_add(length).ok_or(PngError::Invalid)?;
        let chunk_end = data_end.checked_add(4).ok_or(PngError::Invalid)?;
        if chunk_end > bytes.len() {
            return Err(PngError::Invalid);
        }
        let kind = [
            bytes[cursor + 4],
            bytes[cursor + 5],
            bytes[cursor + 6],
            bytes[cursor + 7],
        ];
        if !kind.iter().all(u8::is_ascii_alphabetic) || !kind[2].is_ascii_uppercase() {
            return Err(PngError::Invalid);
        }
        let expected_crc = u32::from_be_bytes([
            bytes[data_end],
            bytes[data_end + 1],
            bytes[data_end + 2],
            bytes[data_end + 3],
        ]);
        if crc32(&bytes[cursor + 4..data_end]) != expected_crc {
            return Err(PngError::Invalid);
        }
        let data = &bytes[data_start..data_end];
        match &kind {
            b"IHDR" => {
                if seen_ihdr || chunks != 1 || length != 13 {
                    return Err(PngError::Invalid);
                }
                width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                let bit_depth = data[8];
                color_type = data[9];
                let compression = data[10];
                let filter = data[11];
                let interlace = data[12];
                if width == 0
                    || height == 0
                    || width > MAX_PNG_DIMENSION
                    || height > MAX_PNG_DIMENSION
                    || u64::from(width) * u64::from(height) > MAX_PNG_PIXELS
                {
                    return Err(PngError::Dimensions);
                }
                let depth_ok = match color_type {
                    0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
                    2 => matches!(bit_depth, 8 | 16),
                    3 => matches!(bit_depth, 1 | 2 | 4 | 8),
                    4 => matches!(bit_depth, 8 | 16),
                    6 => matches!(bit_depth, 8 | 16),
                    _ => false,
                };
                if !depth_ok || compression != 0 || filter != 0 || interlace > 1 {
                    return Err(PngError::Invalid);
                }
                seen_ihdr = true;
            }
            b"PLTE" => {
                if !seen_ihdr
                    || seen_idat
                    || length == 0
                    || !length.is_multiple_of(3)
                    || length > 768
                {
                    return Err(PngError::Invalid);
                }
                seen_plte = true;
            }
            b"IDAT" => {
                if !seen_ihdr || idat_finished {
                    return Err(PngError::Invalid);
                }
                if color_type == 3 && !seen_plte {
                    return Err(PngError::Invalid);
                }
                for byte in data {
                    if zlib_header_len < 2 {
                        zlib_header[zlib_header_len] = *byte;
                        zlib_header_len += 1;
                    }
                }
                seen_idat = true;
            }
            b"IEND" => {
                if length != 0 || !seen_ihdr || !seen_idat {
                    return Err(PngError::Invalid);
                }
                seen_iend = true;
            }
            _ => {
                if kind[0].is_ascii_uppercase() {
                    // 未知关键块无法安全忽略，按不支持/非法图片拒绝。
                    return Err(PngError::Invalid);
                }
            }
        }
        // IDAT 块必须连续；见到其它块后不能再次出现 IDAT。
        if kind != *b"IDAT" && seen_idat {
            idat_finished = true;
        }
        cursor = chunk_end;
    }
    if !seen_iend || !seen_idat || zlib_header_len < 2 {
        return Err(PngError::Invalid);
    }
    // zlib 头最低要求：CM=8（deflate）且头校验和成立。这里只检查首部，
    // 不做解压；能挡住明显不是 PNG 压缩流的伪造块。
    let cmf = zlib_header[0];
    let flg = zlib_header[1];
    if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 || ((u16::from(cmf) << 8 | u16::from(flg)) % 31) != 0 {
        return Err(PngError::Invalid);
    }
    Ok(PngInfo {
        width,
        height,
        byte_len: bytes.len(),
    })
}

/// 按 PNG 规范计算块 CRC32（多项式 0xEDB88320）。
fn crc32(bytes: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let mut value = index as u32;
        for _ in 0..8 {
            value = if value & 1 != 0 {
                0xedb8_8320 ^ (value >> 1)
            } else {
                value >> 1
            };
        }
        *slot = value;
    }
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc = table[((crc ^ u32::from(*byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 构造只用于校验器的结构完整 PNG；IDAT 仅含合法 zlib 头与空存储块。
    pub(crate) fn synthetic_png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&PNG_SIGNATURE);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(&mut bytes, b"IHDR", &ihdr);
        // zlib: CMF/FLG 合法的最小 deflate 空数据流。
        push_chunk(
            &mut bytes,
            b"IDAT",
            &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
        push_chunk(&mut bytes, b"IEND", &[]);
        bytes
    }

    fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc_input = Vec::with_capacity(4 + data.len());
        crc_input.extend_from_slice(kind);
        crc_input.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    }

    /// 合法小图应通过并返回有界元数据；签名损坏/截断/CRC 错误必须拒绝。
    #[test]
    fn png_validation_accepts_only_well_formed_bounded_images() {
        let png = synthetic_png(2, 3);
        let info = validate_png(&png, 1024 * 1024).unwrap();
        assert_eq!((info.width, info.height), (2, 3));

        let mut bad_signature = png.clone();
        bad_signature[0] = 0;
        assert_eq!(
            validate_png(&bad_signature, 1024 * 1024),
            Err(PngError::Invalid)
        );
        assert_eq!(
            validate_png(&png[..png.len() - 1], 1024 * 1024),
            Err(PngError::Invalid)
        );
        let mut bad_crc = png.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0xff;
        assert_eq!(validate_png(&bad_crc, 1024 * 1024), Err(PngError::Invalid));
    }

    /// 尺寸、像素与字节上限必须在分配前拒绝，不能只依赖压缩后大小。
    #[test]
    fn png_validation_enforces_size_and_dimension_limits() {
        let tiny = synthetic_png(1, 1);
        assert_eq!(
            validate_png(&tiny, tiny.len() as u64 - 1),
            Err(PngError::TooLarge)
        );
        assert!(validate_png(&tiny, tiny.len() as u64).is_ok());
        // 最大允许像素（8192×2048）通过与再加一像素超限必须成对覆盖。
        assert!(
            validate_png(
                &synthetic_png(
                    MAX_PNG_DIMENSION,
                    (MAX_PNG_PIXELS / u64::from(MAX_PNG_DIMENSION)) as u32
                ),
                1024 * 1024
            )
            .is_ok()
        );
        assert_eq!(
            validate_png(&synthetic_png(MAX_PNG_DIMENSION, 2049), 1024 * 1024),
            Err(PngError::Dimensions)
        );
        assert_eq!(
            validate_png(&synthetic_png(0, 1), 1024 * 1024),
            Err(PngError::Dimensions)
        );
        assert_eq!(
            validate_png(&synthetic_png(MAX_PNG_DIMENSION + 1, 1), 1024 * 1024),
            Err(PngError::Dimensions)
        );
        assert_eq!(
            validate_png(
                &synthetic_png(MAX_PNG_DIMENSION, MAX_PNG_DIMENSION),
                1024 * 1024
            ),
            Err(PngError::Dimensions)
        );
    }

    /// 连续 IDAT 之外再出现 IDAT、或缺少 IEND 都不是合法 PNG。
    #[test]
    fn png_validation_rejects_non_consecutive_or_missing_chunks() {
        let png = synthetic_png(1, 1);
        // 去掉 IEND 后必须拒绝。
        let without_iend = &png[..png.len() - 12];
        assert_eq!(
            validate_png(without_iend, 1024 * 1024),
            Err(PngError::Invalid)
        );
        // 把 IDAT 后的 IEND 替换为第二个 IDAT（不连续前已有 IEND 缺失）应拒绝。
        let mut broken = Vec::new();
        broken.extend_from_slice(&PNG_SIGNATURE);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(&mut broken, b"IHDR", &ihdr);
        push_chunk(
            &mut broken,
            b"IDAT",
            &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
        push_chunk(&mut broken, b"tEXt", b"a\0b");
        push_chunk(&mut broken, b"IDAT", &[0x00]);
        push_chunk(&mut broken, b"IEND", &[]);
        assert_eq!(validate_png(&broken, 1024 * 1024), Err(PngError::Invalid));
    }
}
