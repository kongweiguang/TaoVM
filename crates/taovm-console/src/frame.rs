// @author kongweiguang
//! 单帧截图：有界 PPM 解析、版本化帧/会话标记、只保留最新一帧的帧预算、落盘路径守卫。
//!
//! 为什么锁定 PPM（P6）而不是 PNG：参考实现的注释记录 2880×1620 下 PPM 约 35 ms、
//! PNG 约 820 ms，编码在 QEMU 主循环里会卡住来宾。控制台只需要"一帧像素"，不需要
//! 压缩，因此始终对引擎发 `format=ppm`，并在本地做全部解析与上限检查。
//!
//! 三条原则：
//! 1. 任何来自引擎的尺寸/长度都先对照上限，再分配内存；
//! 2. 一帧只在内存里存在一份；新帧到达时旧帧直接丢弃（不排队、不推流）；
//! 3. 帧身份带 schema 版本、会话代次与序号，旧帧不能冒充新帧参与输入。

use crate::error::{ConsoleError, FrameFail, Result};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// 帧标记的 schema 版本。字段含义变化时递增，旧标记按版本拒绝，不做"尽力兼容"。
pub const FRAME_MARKER_SCHEMA: u32 = 1;

/// 默认可接受的最大截图文件体积（32 MiB）。2880×1620×3 ≈ 14 MB，留出高 DPI 余量；
/// 超过它说明引擎给了异常分辨率，直接拒绝比读进内存安全。
pub const DEFAULT_MAX_FRAME_BYTES: u64 = 32 * 1024 * 1024;
/// 默认最大宽/高。QEMU 控制台常见上限是 4K，超出的声明一律按异常处理。
pub const DEFAULT_MAX_FRAME_SIDE: u32 = 4096;
/// PPM 头（magic + 三个字段 + 注释）允许的字节数。头不该有几十 KB。
pub const MAX_PPM_HEADER_BYTES: usize = 1024;

/// 截图解析上限。由调用方显式给出，避免"解析器自己决定能吃多少内存"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreendumpLimits {
    /// 允许读取的最大文件体积。先看元数据再读，避免"检查后被追写"。
    pub max_bytes: u64,
    /// 允许的最大宽度（像素）。超出说明引擎给了异常分辨率。
    pub max_width: u32,
    /// 允许的最大高度（像素）。
    pub max_height: u32,
    /// PPM 头允许占用的字节数；头不该有几十 KB。
    pub header_bytes: usize,
}

impl Default for ScreendumpLimits {
    /// 默认值只覆盖 4K 控制台，不做"机器大就放开"的猜测。
    fn default() -> Self {
        ScreendumpLimits {
            max_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_width: DEFAULT_MAX_FRAME_SIDE,
            max_height: DEFAULT_MAX_FRAME_SIDE,
            header_bytes: MAX_PPM_HEADER_BYTES,
        }
    }
}

/// 解析后的原始帧（RGB24，行优先，无 padding）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPpm {
    /// 声明的像素宽度。
    pub width: u32,
    /// 声明的像素高度。
    pub height: u32,
    /// RGB24 像素，行优先、无 padding（长度必须是 `width * height * 3`）。
    pub rgb: Vec<u8>,
}

/// 帧身份：会话代次 + 序号。重绑后会话代次变化，旧身份立即失效。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameId {
    /// 会话代次：每次成功重绑递增，旧会话的帧永不匹配。
    pub session: u64,
    /// 会话内的帧序号，从 1 开始单调递增。
    pub seq: u64,
}

/// 版本化帧标记。既用于输入闸门的身份校验，也用于诊断/证据 JSON（体积只有几百字节，
/// 不是视频通道）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMarker {
    /// 标记 schema 版本；字段含义变化时递增，旧版本按不兼容处理。
    pub schema: u32,
    /// 产生该帧的会话代次。
    pub session: u64,
    /// 会话内的帧序号。
    pub seq: u64,
    /// 来宾画面宽度（像素）。
    pub width: u32,
    /// 来宾画面高度（像素）。
    pub height: u32,
    /// 本机采集时刻（Unix 毫秒），仅用于诊断；过期判断用单调时钟。
    pub captured_unix_ms: u64,
    /// 像素字节数（`width * height * 3`）。
    pub bytes: u64,
    /// 像素的 FNV-1a 校验和，用于判断"两帧是否同一画面"。
    pub checksum: u64,
}

impl FrameMarker {
    /// 帧身份。输入方法都要求传入它，避免"用 A 帧的坐标点 B 帧的画面"。
    pub fn id(&self) -> FrameId {
        FrameId {
            session: self.session,
            seq: self.seq,
        }
    }

    /// 序列化成证据 JSON。字段名固定，接入方按 schema 版本解析。
    pub fn to_json(&self) -> Value {
        json!({
            "schema": self.schema,
            "session": self.session,
            "seq": self.seq,
            "width": self.width,
            "height": self.height,
            "captured_unix_ms": self.captured_unix_ms,
            "bytes": self.bytes,
            "checksum": self.checksum,
        })
    }
}

/// 一帧：标记 + 像素。像素只保留 RGB24，不额外保存 PPM 原文，避免内存翻倍。
///
/// `pixels` 使用 `Arc<[u8]>`：同一帧要同时给帧预算、门面和界面持有。若用 `Vec`，
/// 每次发布都要复制几 MB；`Arc` 让“只保留最新一帧”也只有一个像素缓冲的生命周期。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// 版本化帧标记；输入方法只接受它的 `id()`。
    pub marker: FrameMarker,
    /// RGB24 像素；进程内只有这一份，界面应直接引用而不是复制。
    pub pixels: Arc<[u8]>,
}

impl Frame {
    /// 从解析结果与元数据构造帧。checksum 用 FNV-1a 覆盖像素，目的是"同一画面同一标记"，
    /// 不是安全摘要；引入 sha2 只为标记会让控制台多一个依赖，收益不成立。
    pub fn new(session: u64, seq: u64, raw: RawPpm, captured_unix_ms: u64) -> Result<Frame> {
        let expected = expected_payload_len(raw.width, raw.height)?;
        if raw.rgb.len() != expected {
            return Err(ConsoleError::frame(
                FrameFail::SizeMismatch,
                format!(
                    "pixel buffer is {} bytes, expected {expected} for {}x{}",
                    raw.rgb.len(),
                    raw.width,
                    raw.height
                ),
            ));
        }
        let marker = FrameMarker {
            schema: FRAME_MARKER_SCHEMA,
            session,
            seq,
            width: raw.width,
            height: raw.height,
            captured_unix_ms,
            bytes: raw.rgb.len() as u64,
            checksum: fnv1a64(&raw.rgb),
        };
        Ok(Frame {
            marker,
            pixels: Arc::from(raw.rgb),
        })
    }
}

/// 帧预算：容量恒为 1，新帧直接替换旧帧。
///
/// 为什么固定 1：需求明确"帧预算只保留最新"，且禁止用 JSON 连续推视频。允许排队会
/// 在慢消费者场景下把延迟越堆越大，画面越看越旧，还会让内存随堆积量增长。
#[derive(Debug, Default)]
pub struct FrameBudget {
    latest: Option<Frame>,
    replaced: u64,
}

impl FrameBudget {
    /// 新建空预算。空时 `latest()` 为 `None`，输入闸门也会因为没有绑定帧而拒绝输入。
    pub fn new() -> Self {
        FrameBudget {
            latest: None,
            replaced: 0,
        }
    }

    /// 放入新帧，返回被替换掉的旧帧（调用方用于计数或丢弃）。
    pub fn push(&mut self, frame: Frame) -> Option<Frame> {
        let previous = self.latest.replace(frame);
        if previous.is_some() {
            self.replaced += 1;
        }
        previous
    }

    /// 最近一帧。容量为 1，因此它要么是最新帧、要么为空。
    pub fn latest(&self) -> Option<&Frame> {
        self.latest.as_ref()
    }

    /// 已替换掉的旧帧数量。证据里用它证明"没有堆积"。
    pub fn replaced(&self) -> u64 {
        self.replaced
    }

    /// 当前占用字节数。容量为 1 时它最多等于一帧，可作为"没有线性增长"的断言依据。
    pub fn bytes(&self) -> usize {
        self.latest.as_ref().map_or(0, |frame| frame.pixels.len())
    }

    /// 丢弃当前帧（重绑或会话失效时使用），已替换计数保留以便诊断。
    pub fn clear(&mut self) -> Option<Frame> {
        self.latest.take()
    }
}

/// 截图落盘目录守卫。
///
/// 为什么由后端生成文件名：`screendump` 的 `filename` 是引擎会去写的路径，如果允许外部
/// 传入，就等于把任意写路径交给了引擎。这里固定为 `<root>/frame-<session>-<seq>.ppm`，
/// 外部只能提供 root，不能提供文件名。
#[derive(Debug, Clone)]
pub struct ScreendumpDir {
    root: PathBuf,
}

impl ScreendumpDir {
    /// 创建（或复用）落盘目录并记录其规范化路径。后续所有路径都必须落在它下面。
    pub fn create(root: &Path) -> Result<Self> {
        fs::create_dir_all(root).map_err(|err| ConsoleError::io("create screendump dir", &err))?;
        let root = fs::canonicalize(root)
            .map_err(|err| ConsoleError::io("canonicalize screendump dir", &err))?;
        Ok(ScreendumpDir { root })
    }

    /// 本次截图的落盘路径。名字由会话与序号决定，不含任何外部输入。
    pub fn frame_path(&self, session: u64, seq: u64) -> Result<PathBuf> {
        if session == 0 || seq == 0 {
            return Err(ConsoleError::frame(
                FrameFail::PathUnsafe,
                "session and sequence numbers start at 1",
            ));
        }
        Ok(self.root.join(format!("frame-{session}-{seq}.ppm")))
    }

    /// 目录根（绝对路径），供证据记录。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 判断路径是否真的在本目录内。用于删除临时文件前复核，避免删到用户文件。
    pub fn contains(&self, path: &Path) -> bool {
        match path.parent() {
            Some(parent) => match fs::canonicalize(parent) {
                Ok(parent) => parent == self.root,
                Err(_) => false,
            },
            None => false,
        }
    }

    /// 删除本次截图产生的临时文件。只有"我们的命名 + 在根目录内"才允许删除。
    pub fn remove_transient(&self, path: &Path) -> Result<()> {
        let name_ok = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("frame-") && name.ends_with(".ppm"));
        if !name_ok || !self.contains(path) {
            return Err(ConsoleError::frame(
                FrameFail::PathUnsafe,
                format!("refusing to delete {}", path.display()),
            ));
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(ConsoleError::io("remove screendump file", &err)),
        }
    }
}

/// 启动侧提供的固定显示选择器。需要来宾画面的会话必须明确区分独立显示设备与默认 VGA。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScreendumpDevice {
    /// 兼容以 VGA 为主的会话，允许引擎拒绝设备参数时改用默认控制台。
    Preferred(String),
    /// 只接收指定设备及显示头的画面，适用于同时存在固件 VGA 和来宾画面的会话。
    Required { id: &'static str, head: u32 },
}

/// 固定使用 PPM 以缩短 QEMU 主循环的编码时间。精确选择时显式发送 head，避免套用默认输出。
pub fn screendump_arguments(path: &Path, device: Option<&ScreendumpDevice>) -> Value {
    let filename = path.to_string_lossy().into_owned();
    match device {
        Some(ScreendumpDevice::Preferred(id)) => {
            json!({ "filename": filename, "format": "ppm", "device": id })
        }
        Some(ScreendumpDevice::Required { id, head }) => {
            json!({ "filename": filename, "format": "ppm", "device": id, "head": head })
        }
        None => json!({ "filename": filename, "format": "ppm" }),
    }
}

/// 把一帧写成 PPM（P6）截图。
///
/// 为什么在控制台侧写而不是交给界面：界面不应接触文件系统；而截图是用户明确
/// 点击的动作，只需要把当前已校验的像素原样落盘。文件名由固定前缀、会话代次、
/// 帧序号与本机毫秒组成，`create_new` 保证不覆盖任何既有文件；任何失败都返回
/// 明确错误，不留下半截“看起来成功”的截图。
pub fn write_screenshot(
    root: &Path,
    marker: &FrameMarker,
    pixels: &[u8],
    uniquifier: u64,
) -> Result<PathBuf> {
    if !root.is_absolute() {
        return Err(ConsoleError::frame(
            FrameFail::PathUnsafe,
            "screenshot root must be absolute",
        ));
    }
    fs::create_dir_all(root).map_err(|err| ConsoleError::io("create screenshot dir", &err))?;
    let root = fs::canonicalize(root)
        .map_err(|err| ConsoleError::io("canonicalize screenshot dir", &err))?;
    let expected = expected_payload_len(marker.width, marker.height)?;
    if pixels.len() != expected {
        return Err(ConsoleError::frame(
            FrameFail::SizeMismatch,
            format!(
                "screenshot pixels are {} bytes, expected {expected}",
                pixels.len()
            ),
        ));
    }
    let path = root.join(format!(
        "taovm-frame-{}-{}-{uniquifier}.ppm",
        marker.session, marker.seq
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|err| ConsoleError::io("create screenshot file", &err))?;
    let header = format!("P6\n{} {}\n255\n", marker.width, marker.height);
    file.write_all(header.as_bytes())
        .and_then(|_| file.write_all(pixels))
        .and_then(|_| file.sync_all())
        .map_err(|err| ConsoleError::io("write screenshot file", &err))?;
    Ok(path)
}

/// 有界读取截图文件：先看元数据，再用 `take` 限制实际读取量，
/// 避免"检查后被追加写入"造成的 TOCTOU 撑爆内存。
pub fn read_screendump(path: &Path, limits: &ScreendumpLimits) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ConsoleError::frame(FrameFail::Missing, format!("{} is missing", path.display()))
        } else {
            ConsoleError::io("stat screendump file", &err)
        }
    })?;
    if metadata.len() > limits.max_bytes {
        return Err(ConsoleError::frame(
            FrameFail::TooLarge,
            format!(
                "{} is {} bytes, limit is {}",
                path.display(),
                metadata.len(),
                limits.max_bytes
            ),
        ));
    }
    let file =
        fs::File::open(path).map_err(|err| ConsoleError::io("open screendump file", &err))?;
    let mut buffer = Vec::new();
    file.take(limits.max_bytes.saturating_add(1))
        .read_to_end(&mut buffer)
        .map_err(|err| ConsoleError::io("read screendump file", &err))?;
    if buffer.len() as u64 > limits.max_bytes {
        return Err(ConsoleError::frame(
            FrameFail::TooLarge,
            format!(
                "{} grew past the {} byte limit while reading",
                path.display(),
                limits.max_bytes
            ),
        ));
    }
    Ok(buffer)
}

/// 解析 P6 PPM。
///
/// 为什么严格校验 payload 长度：截断的帧看起来"能解析"，但会把半屏灰块当成画面交给
/// AI 判断；多余字节通常意味着引擎/路径有问题。两种情况都必须失败而不是猜。
pub fn parse_ppm(bytes: &[u8], limits: &ScreendumpLimits) -> Result<RawPpm> {
    let header_limit = limits.header_bytes.min(bytes.len());
    let header = &bytes[..header_limit];
    let mut cursor = TokenCursor::new(header);

    let magic = cursor
        .token()
        .ok_or_else(|| ConsoleError::frame(FrameFail::HeaderInvalid, "missing PPM magic number"))?;
    if magic != b"P6" {
        return Err(ConsoleError::frame(
            FrameFail::HeaderInvalid,
            format!(
                "PPM magic must be P6 (binary RGB), got {}",
                String::from_utf8_lossy(magic)
            ),
        ));
    }
    let width = cursor.u32_field("width")?;
    let height = cursor.u32_field("height")?;
    let maxval = cursor.u32_field("maxval")?;
    if maxval != 255 {
        return Err(ConsoleError::frame(
            FrameFail::HeaderInvalid,
            format!("PPM maxval must be 255, got {maxval}"),
        ));
    }
    if width == 0 || height == 0 {
        return Err(ConsoleError::frame(
            FrameFail::HeaderInvalid,
            format!("PPM declares {width}x{height}"),
        ));
    }
    if width > limits.max_width || height > limits.max_height {
        return Err(ConsoleError::frame(
            FrameFail::TooLarge,
            format!(
                "PPM declares {width}x{height}, limit is {}x{}",
                limits.max_width, limits.max_height
            ),
        ));
    }
    let payload_offset = cursor.payload_offset();
    // 头必须在上限窗口内结束：`>=` 而不是 `>`，因为恰好填满窗口时无法区分
    // "头刚好到此"与"头还要继续"，宁可报头过长也不要把半个头当像素。
    if payload_offset >= limits.header_bytes {
        return Err(ConsoleError::frame(
            FrameFail::HeaderInvalid,
            format!("PPM header exceeds {} bytes", limits.header_bytes),
        ));
    }
    let expected = expected_payload_len(width, height)?;
    let payload = &bytes[payload_offset..];
    if payload.len() != expected {
        return Err(ConsoleError::frame(
            FrameFail::SizeMismatch,
            format!(
                "PPM payload is {} bytes, expected {expected} for {width}x{height}",
                payload.len()
            ),
        ));
    }
    Ok(RawPpm {
        width,
        height,
        rgb: payload.to_vec(),
    })
}

/// 像素字节数。用 `checked_mul` 保证超大声明不会溢出成"小数字"。
pub fn expected_payload_len(width: u32, height: u32) -> Result<usize> {
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(3))
        .ok_or_else(|| {
            ConsoleError::frame(
                FrameFail::TooLarge,
                format!("{width}x{height} overflows the pixel byte count"),
            )
        })
}

/// FNV-1a 64：只用于帧身份比对，不用于安全目的的摘要。
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// PPM 头的最小 token 扫描器：跳过空白与 `#` 注释，逐个取 ASCII token。
///
/// 为什么不用通用分词库：PPM 头只有 4 个 token，且必须在 `header_bytes` 内完成扫描；
/// 手写 30 行比引入解析依赖更容易在评审时核对边界。
struct TokenCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TokenCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        TokenCursor { bytes, pos: 0 }
    }

    fn skip_separators(&mut self) {
        while let Some(byte) = self.bytes.get(self.pos) {
            match byte {
                b' ' | b'\t' | b'\r' | b'\n' | b'\x0b' | b'\x0c' => self.pos += 1,
                b'#' => {
                    // 注释到行尾（不含行尾），是 PPM 规范允许的唯一注释形式。
                    while let Some(byte) = self.bytes.get(self.pos) {
                        self.pos += 1;
                        if matches!(byte, b'\r' | b'\n') {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn token(&mut self) -> Option<&'a [u8]> {
        self.skip_separators();
        let start = self.pos;
        while let Some(byte) = self.bytes.get(self.pos) {
            if byte.is_ascii_whitespace() || *byte == b'#' {
                break;
            }
            self.pos += 1;
        }
        if start == self.pos {
            None
        } else {
            Some(&self.bytes[start..self.pos])
        }
    }

    fn u32_field(&mut self, name: &str) -> Result<u32> {
        let token = self.token().ok_or_else(|| {
            ConsoleError::frame(FrameFail::HeaderInvalid, format!("PPM is missing {name}"))
        })?;
        if token.len() > 10 || !token.iter().all(u8::is_ascii_digit) {
            return Err(ConsoleError::frame(
                FrameFail::HeaderInvalid,
                format!("PPM {name} is not a decimal number"),
            ));
        }
        let text = std::str::from_utf8(token).map_err(|_| {
            ConsoleError::frame(FrameFail::HeaderInvalid, format!("PPM {name} is not ASCII"))
        })?;
        text.parse::<u32>().map_err(|_| {
            ConsoleError::frame(
                FrameFail::HeaderInvalid,
                format!("PPM {name} is out of range"),
            )
        })
    }

    /// 像素起点：跳过 maxval 后的唯一一个空白字符（P6 规定其后紧跟数据）。
    fn payload_offset(&mut self) -> usize {
        if self
            .bytes
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
        self.pos
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ppm(width: u32, height: u32) -> Vec<u8> {
        let mut out = format!("P6\n{width} {height}\n255\n").into_bytes();
        out.extend(std::iter::repeat_n(7u8, (width * height * 3) as usize));
        out
    }

    /// 正常帧必须能按声明的宽高解析出恰好一份像素。
    #[test]
    fn parses_valid_ppm() {
        let bytes = ppm(3, 2);
        let raw = parse_ppm(&bytes, &ScreendumpLimits::default()).expect("parse");
        assert_eq!(raw.width, 3);
        assert_eq!(raw.height, 2);
        assert_eq!(raw.rgb.len(), 18);
    }

    /// PPM 允许关键字之间带注释；真实引擎偶尔会写 `P6 # comment`，不能让解析器崩掉。
    #[test]
    fn tolerates_comments_in_header() {
        let mut bytes = b"P6\n# tao console fixture\n2 1\n255\n".to_vec();
        bytes.extend([1u8, 2, 3, 4, 5, 6]);
        let raw = parse_ppm(&bytes, &ScreendumpLimits::default()).expect("parse");
        assert_eq!((raw.width, raw.height), (2, 1));
        assert_eq!(raw.rgb, vec![1, 2, 3, 4, 5, 6]);
    }

    /// 非 P6 magic 必须拒绝：P5 是灰度，按 3 字节/像素解读会把画面解释成噪声。
    #[test]
    fn rejects_non_p6_magic() {
        let bytes = b"P5\n1 1\n255\n\x01".to_vec();
        let err = parse_ppm(&bytes, &ScreendumpLimits::default()).expect_err("must fail");
        assert_eq!(err.code(), "frame_header_invalid");
    }

    /// 截断的像素数据必须拒绝，不能把半屏当成完整画面。
    #[test]
    fn rejects_truncated_payload() {
        let mut bytes = ppm(4, 4);
        bytes.truncate(bytes.len() - 7);
        let err = parse_ppm(&bytes, &ScreendumpLimits::default()).expect_err("must fail");
        assert_eq!(err.code(), "frame_size_mismatch");
    }

    /// 多余字节同样拒绝：通常是写入路径或长度计算有问题，静默忽略会掩盖缺陷。
    #[test]
    fn rejects_trailing_payload() {
        let mut bytes = ppm(2, 2);
        bytes.push(0);
        let err = parse_ppm(&bytes, &ScreendumpLimits::default()).expect_err("must fail");
        assert_eq!(err.code(), "frame_size_mismatch");
    }

    /// 声明尺寸超限时必须在分配内存前失败。
    #[test]
    fn rejects_oversized_dimensions() {
        let limits = ScreendumpLimits {
            max_width: 16,
            max_height: 16,
            ..ScreendumpLimits::default()
        };
        let bytes = ppm(32, 32);
        let err = parse_ppm(&bytes, &limits).expect_err("must fail");
        assert_eq!(err.code(), "frame_too_large");
    }

    /// 头超出窗口必须拒绝：否则会把尾部空白当成像素数据长度不符。
    #[test]
    fn rejects_oversized_header() {
        let mut bytes = b"P6\n".to_vec();
        bytes.extend(vec![b' '; 2048]);
        bytes.extend(b"1 1\n255\n");
        bytes.extend([0u8, 0, 0]);
        let limits = ScreendumpLimits {
            header_bytes: 256,
            ..ScreendumpLimits::default()
        };
        let err = parse_ppm(&bytes, &limits).expect_err("must fail");
        assert_eq!(err.code(), "frame_header_invalid");
    }

    /// maxval 不是 255 时像素宽度不是 3 字节，继续按 3 解读会整体错位。
    #[test]
    fn rejects_unexpected_maxval() {
        let bytes = b"P6\n1 1\n65535\n\x00\x00\x00\x00\x00\x00".to_vec();
        let err = parse_ppm(&bytes, &ScreendumpLimits::default()).expect_err("must fail");
        assert_eq!(err.code(), "frame_header_invalid");
    }

    /// 帧标记必须把会话与序号固定下来，且 checksum 对同一像素稳定。
    #[test]
    fn frame_marker_is_stable_and_versioned() {
        let raw = parse_ppm(&ppm(2, 2), &ScreendumpLimits::default()).expect("parse");
        let frame = Frame::new(3, 9, raw.clone(), 1_700_000_000_000).expect("frame");
        assert_eq!(frame.marker.schema, FRAME_MARKER_SCHEMA);
        assert_eq!(frame.marker.id(), FrameId { session: 3, seq: 9 });
        assert_eq!(frame.marker.bytes, 12);
        let same = Frame::new(3, 9, raw, 1_700_000_000_000).expect("frame");
        assert_eq!(frame.marker.checksum, same.marker.checksum);
        let json = frame.marker.to_json();
        assert_eq!(json["schema"], 1);
        assert_eq!(json["session"], 3);
        assert_eq!(json["seq"], 9);
    }

    /// 帧预算只保留最新一帧：推入三帧后只剩第三帧，且字节数等于单帧。
    #[test]
    fn budget_keeps_only_the_latest_frame() {
        let limits = ScreendumpLimits::default();
        let mut budget = FrameBudget::new();
        for seq in 1..=3 {
            let raw = parse_ppm(&ppm(4, 4), &limits).expect("parse");
            let frame = Frame::new(1, seq, raw, 0).expect("frame");
            budget.push(frame);
        }
        assert_eq!(budget.latest().expect("latest").marker.seq, 3);
        assert_eq!(budget.replaced(), 2);
        assert_eq!(budget.bytes(), 48);
        budget.clear();
        assert!(budget.latest().is_none());
    }

    /// 落盘路径必须由后端生成，且删除前要复核"命名 + 目录"两项。
    #[test]
    fn screendump_dir_guards_paths() {
        let root = std::env::temp_dir().join(format!("taovm-console-guard-{}", std::process::id()));
        let dir = ScreendumpDir::create(&root).expect("create");
        let path = dir.frame_path(2, 5).expect("path");
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some("frame-2-5.ppm")
        );
        assert!(dir.contains(&path));
        fs::write(&path, b"x").expect("write");
        dir.remove_transient(&path).expect("remove");
        assert!(!path.exists());
        assert!(dir.frame_path(0, 1).is_err());

        let outside = root.join("..").join("escaped.ppm");
        assert!(!dir.contains(&outside));
        assert!(dir.remove_transient(&outside).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    /// 有界读取必须在文件超限时立刻失败，而不是先把文件读进内存。
    #[test]
    fn read_screendump_rejects_oversized_file() {
        let root = std::env::temp_dir().join(format!("taovm-console-read-{}", std::process::id()));
        fs::create_dir_all(&root).expect("mkdir");
        let path = root.join("frame-1-1.ppm");
        fs::write(&path, vec![b'a'; 64]).expect("write");
        let limits = ScreendumpLimits {
            max_bytes: 16,
            ..ScreendumpLimits::default()
        };
        let err = read_screendump(&path, &limits).expect_err("must fail");
        assert_eq!(err.code(), "frame_too_large");
        fs::remove_file(&path).expect("cleanup");
        let err = read_screendump(&path, &limits).expect_err("missing");
        assert_eq!(err.code(), "frame_missing");
        let _ = fs::remove_dir_all(&root);
    }

    /// 截图必须是固定命名、不覆盖既有文件，且内容为完整 P6。
    #[test]
    fn screenshot_writes_complete_ppm_without_overwrite() {
        let root = std::env::temp_dir().join(format!("taovm-console-shot-{}", std::process::id()));
        fs::create_dir_all(&root).expect("mkdir");
        let raw = parse_ppm(&ppm(2, 2), &ScreendumpLimits::default()).expect("parse");
        let frame = Frame::new(1, 3, raw, 0).expect("frame");
        let path = write_screenshot(&root, &frame.marker, &frame.pixels, 99).expect("write");
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some("taovm-frame-1-3-99.ppm")
        );
        let bytes = fs::read(&path).expect("read");
        assert!(bytes.starts_with(b"P6\n2 2\n255\n"));
        assert_eq!(bytes.len(), 11 + 12);
        let err = write_screenshot(&root, &frame.marker, &frame.pixels, 99)
            .expect_err("must not overwrite");
        assert_eq!(err.code(), "io");
        let _ = fs::remove_dir_all(&root);
    }
}
