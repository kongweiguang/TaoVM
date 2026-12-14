// @author kongweiguang

//! Control messages for the macOS app helper.
//!
//! The catalog exposes apps only by bundle identifier and bounded display name;
//! icons are fetched per app instead of embedding megabytes in the list. Every
//! request carries a non-zero `request_id` so a response can be matched without
//! ordering assumptions, and every limit that a peer controls is validated on
//! receipt rather than trusted.

use crate::base64;
use crate::budget::FrameBudget;
use crate::bundle::{AppDisplayName, BundleId};
use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};
use crate::ids::{Generation, RequestId, StreamId};
use crate::input::InputEvent;
use crate::permission::{PermissionReport, PermissionStatus};
use crate::window::WindowRef;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Control protocol version. The frame envelope version advances with it.
///
/// Version 2 adds bounded input events and the explicit release request. The
/// frame header stays at version 1: pixels did not change shape, only the
/// control surface grew. The helper reports its own version in `welcome`, so an
/// old helper is reported as incompatible instead of being fed version 2 work.
pub const PROTOCOL_VERSION: u16 = 2;
/// Upper bound on one catalog response; keeps a hostile helper from flooding.
pub const MAX_LIST_APPS: u16 = 512;
/// Upper bound on one window list for a single app.
pub const MAX_LIST_WINDOWS: u16 = 32;
/// Upper bound on one icon PNG.
pub const MAX_ICON_BYTES: usize = 48 * 1024;
/// Smallest icon edge the host may request.
pub const MIN_ICON_SIZE: u16 = 16;
/// Largest icon edge the host may request; larger icons are wasted bytes.
pub const MAX_ICON_SIZE: u16 = 256;

/// Helper build version. Restricted to printable ASCII without separators so it
/// cannot carry a path, a newline or terminal escape into diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HelperVersion(String);

impl HelperVersion {
    /// 版本字符串只用于展示与兼容判断，因此限制为 1 至 64 个安全字符。
    pub fn parse(value: &str) -> ProtocolResult<Self> {
        if value.is_empty() || value.len() > 64 || !value.is_ascii() {
            return Err(invalid(
                ProtocolErrorCode::InvalidIdentifier,
                "助手版本必须为 1 至 64 个 ASCII 字符",
            ));
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-'))
        {
            return Err(invalid(
                ProtocolErrorCode::InvalidIdentifier,
                "助手版本只允许字母、数字、点号、加号和连字符",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// 只读版本文本。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HelperVersion {
    /// 直接输出已校验版本。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for HelperVersion {
    /// 线上为普通字符串。
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HelperVersion {
    /// 反序列化复用同一校验，拒绝任何非安全字符。
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// PNG icon bytes. Only PNG is accepted so the host renderer never has to sniff
/// or decode an arbitrary image format chosen by the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconBytes(Vec<u8>);

impl IconBytes {
    /// 校验 PNG 签名与 IHDR 尺寸。仅校验签名不足以限定解码后的位图：
    /// 一个几十 KB 的压缩 PNG 可以表达超大画布，宿主解码时会按图像尺寸分配。
    /// 因此要求 IHDR 宽高在 1 至 256 之间，并由调用方与声明尺寸比对。
    pub fn new(bytes: Vec<u8>) -> ProtocolResult<Self> {
        const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        // 8 字节签名 + 4 字节块长 + "IHDR" + 宽高 + 5 个格式字节。
        const MIN_PNG_LEN: usize = 33;
        if bytes.len() < MIN_PNG_LEN || bytes.len() > MAX_ICON_BYTES {
            return Err(invalid(
                ProtocolErrorCode::InvalidIcon,
                format!("图标字节必须在 {MIN_PNG_LEN} 至 {MAX_ICON_BYTES} 之间"),
            ));
        }
        if bytes[..PNG_SIGNATURE.len()] != PNG_SIGNATURE {
            return Err(invalid(ProtocolErrorCode::InvalidIcon, "图标必须是 PNG"));
        }
        if bytes[12..16] != *b"IHDR" {
            return Err(invalid(
                ProtocolErrorCode::InvalidIcon,
                "PNG 首个块必须是 IHDR",
            ));
        }
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if width == 0
            || height == 0
            || width > u32::from(MAX_ICON_SIZE)
            || height > u32::from(MAX_ICON_SIZE)
        {
            return Err(invalid(
                ProtocolErrorCode::InvalidIcon,
                "PNG 宽高必须在 1 至 256 之间",
            ));
        }
        Ok(Self(bytes))
    }

    /// 已校验的 PNG 宽高；调用方必须与声明尺寸一致。
    pub fn png_size(&self) -> (u16, u16) {
        let width = u32::from_be_bytes([self.0[16], self.0[17], self.0[18], self.0[19]]);
        let height = u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]]);
        // `new` 已保证两者不超过 256，转换不会截断。
        (width as u16, height as u16)
    }

    /// 只读字节视图，供渲染线程解码。
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// 字节长度，用于界面容量提示。
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 空图标不可能通过构造校验；保留方法以满足长度成对约定。
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for IconBytes {
    /// 线上使用标准 base64，避免 JSON 数组把图标放大约四倍。
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for IconBytes {
    /// 解码后重新校验 PNG 与上限，不能绕过构造函数。
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let bytes = base64::decode(&raw, MAX_ICON_BYTES).map_err(serde::de::Error::custom)?;
        Self::new(bytes).map_err(serde::de::Error::custom)
    }
}

/// How the user asked to reach the app. Both modes launch in the guest; only
/// the detached mode is followed by a proxy capture request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenMode {
    QuickLaunch,
    DetachedWindow,
}

impl OpenMode {
    /// 界面分段控件用固定文案。
    pub const fn label(self) -> &'static str {
        match self {
            Self::QuickLaunch => "快速启动",
            Self::DetachedWindow => "单独打开",
        }
    }
}

/// What actually happened, as opposed to what was requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenOutcome {
    /// The app was started by this request.
    Launched,
    /// An already-running instance was brought to front.
    ActivatedExisting,
    /// The app was already frontmost; no extra activation was needed.
    AlreadyRunning,
    /// The app was running and an existing window is available to attach.
    AttachedWindow,
}

impl OpenOutcome {
    /// 供界面显示“复用了已有实例”的稳定文案。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Launched => "已启动",
            Self::ActivatedExisting => "已聚焦现有实例",
            Self::AlreadyRunning => "已在运行",
            Self::AttachedWindow => "已附着现有窗口",
        }
    }
}

/// One catalog row. No path, icon or window title is ever carried here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppListEntry {
    pub bundle_id: BundleId,
    pub display_name: AppDisplayName,
    pub is_running: bool,
    pub window_count: u16,
}

impl AppListEntry {
    /// 构造目录行；窗口数上限防止对端用一个巨大计数撑坏摘要宽度。
    pub fn new(
        bundle_id: BundleId,
        display_name: AppDisplayName,
        is_running: bool,
        window_count: u16,
    ) -> ProtocolResult<Self> {
        if window_count > 64 {
            return Err(invalid(
                ProtocolErrorCode::InvalidWindow,
                "单应用窗口数不得超过 64",
            ));
        }
        Ok(Self {
            bundle_id,
            display_name,
            is_running,
            window_count,
        })
    }
}

/// Helper feature flags from the handshake. A false flag is a hard stop, not a
/// hint to retry: P17a truthfully reports `input_injection: false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperCapabilities {
    pub app_catalog: bool,
    pub icons: bool,
    pub window_capture: bool,
    pub window_focus: bool,
    pub input_injection: bool,
}

impl HelperCapabilities {
    /// P17a 助手实际提供的静态能力：目录、图标、单窗采集、窗口聚焦。
    /// 输入注入属于 P18，必须显式声明为 false，不能靠“实现了再改”留真值。
    pub const fn p17a() -> Self {
        Self {
            app_catalog: true,
            icons: true,
            window_capture: true,
            window_focus: true,
            input_injection: false,
        }
    }

    /// P18 helper: the same control surface plus bounded input injection.
    ///
    /// Declaration is not permission. The host still requires the accessibility
    /// grant and focus/first-frame gates before sending an event; this flag only
    /// says the helper understands the input messages.
    pub const fn p18() -> Self {
        Self {
            app_catalog: true,
            icons: true,
            window_capture: true,
            window_focus: true,
            input_injection: true,
        }
    }

    /// 只有握手声明的能力才可以被上层使用。
    pub const fn supports_capture(self) -> bool {
        self.window_capture
    }
}

impl Default for HelperCapabilities {
    /// 默认全部关闭；未握手前不能假定任何能力可用。
    fn default() -> Self {
        Self {
            app_catalog: false,
            icons: false,
            window_capture: false,
            window_focus: false,
            input_injection: false,
        }
    }
}

/// Stable error codes the helper may return. Deliberately an enum: the helper
/// cannot attach free-form guest text to an error, so no path or window title
/// can leak through the error channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperErrorCode {
    UnsupportedVersion,
    BadRequest,
    AppNotFound,
    LaunchFailed,
    WindowNotFound,
    WindowIdentityMismatch,
    ScreenRecordingNotGranted,
    AccessibilityNotGranted,
    CaptureFailed,
    StreamLimit,
    FrameBudgetUnsupported,
    FrameTooLarge,
    UnsupportedRequest,
    /// The target app/window is no longer frontmost. Input is refused instead of
    /// posting a key into whatever window happens to be under the cursor.
    InputNotFocused,
    Internal,
    ShuttingDown,
}

impl HelperErrorCode {
    /// 稳定代码用于日志、验收记录和界面映射。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedVersion => "unsupported_version",
            Self::BadRequest => "bad_request",
            Self::AppNotFound => "app_not_found",
            Self::LaunchFailed => "launch_failed",
            Self::WindowNotFound => "window_not_found",
            Self::WindowIdentityMismatch => "window_identity_mismatch",
            Self::ScreenRecordingNotGranted => "screen_recording_not_granted",
            Self::AccessibilityNotGranted => "accessibility_not_granted",
            Self::CaptureFailed => "capture_failed",
            Self::StreamLimit => "stream_limit",
            Self::FrameBudgetUnsupported => "frame_budget_unsupported",
            Self::FrameTooLarge => "frame_too_large",
            Self::UnsupportedRequest => "unsupported_request",
            Self::InputNotFocused => "input_not_focused",
            Self::Internal => "internal",
            Self::ShuttingDown => "shutting_down",
        }
    }
}

/// Which helper subsystem rejected the request; used for diagnostics only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperStage {
    Handshake,
    Catalog,
    Icon,
    Permissions,
    Launch,
    Capture,
    Focus,
    Input,
    Shutdown,
}

/// Host → helper request.
///
/// `Eq` is deliberately not derived: pointer and wheel values are `f64`, and
/// comparing them for total equality would suggest exact float semantics the
/// protocol does not promise. `PartialEq` is enough for tests and diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperRequest {
    /// Must be the first message. The helper echoes its own protocol version so
    /// a mismatch is reported instead of being papered over.
    Hello {
        protocol_version: u16,
        request_id: RequestId,
    },
    ListApps {
        request_id: RequestId,
        limit: u16,
    },
    /// Identity-only window list for one app. Titles are never returned, so the
    /// host can offer an attach choice without ingesting document names.
    ListWindows {
        request_id: RequestId,
        bundle_id: BundleId,
    },
    Icon {
        request_id: RequestId,
        bundle_id: BundleId,
        size: u16,
    },
    Permissions {
        request_id: RequestId,
    },
    OpenApp {
        request_id: RequestId,
        bundle_id: BundleId,
        mode: OpenMode,
        focus_existing: bool,
    },
    StartCapture {
        request_id: RequestId,
        stream_id: StreamId,
        generation: Generation,
        window: WindowRef,
        budget: FrameBudget,
    },
    StopCapture {
        request_id: RequestId,
        stream_id: StreamId,
    },
    FocusWindow {
        request_id: RequestId,
        /// Stream whose window should become the active input target. Input for
        /// another stream is refused by the helper even in the same app.
        stream_id: StreamId,
        window: WindowRef,
    },
    /// One bounded input event for a strictly identified window. The session
    /// generation is the helper-session identity, not the engine generation.
    Input {
        request_id: RequestId,
        session_generation: Generation,
        stream_id: StreamId,
        window: WindowRef,
        event: InputEvent,
    },
    /// Release every key/button this helper currently holds. Used when the
    /// proxy closes, loses focus or the host is about to restart the helper;
    /// the helper also clears state on its own EOF.
    ReleaseInput {
        request_id: RequestId,
        session_generation: Generation,
        stream_id: StreamId,
        window: WindowRef,
    },
    Ping {
        request_id: RequestId,
    },
    Shutdown {
        request_id: RequestId,
    },
}

impl HelperRequest {
    /// 每个请求都必须能关联到响应；握手中的 request_id 也不允许为 0。
    pub const fn request_id(&self) -> RequestId {
        match self {
            Self::Hello { request_id, .. }
            | Self::ListApps { request_id, .. }
            | Self::ListWindows { request_id, .. }
            | Self::Icon { request_id, .. }
            | Self::Permissions { request_id }
            | Self::OpenApp { request_id, .. }
            | Self::StartCapture { request_id, .. }
            | Self::StopCapture { request_id, .. }
            | Self::FocusWindow { request_id, .. }
            | Self::Input { request_id, .. }
            | Self::ReleaseInput { request_id, .. }
            | Self::Ping { request_id }
            | Self::Shutdown { request_id } => *request_id,
        }
    }

    /// 边界校验。JSON 类型正确不代表数值合理，所有对端可控范围都在这里收口。
    pub fn validate(&self) -> ProtocolResult<()> {
        match self {
            Self::Hello {
                protocol_version, ..
            } => {
                if *protocol_version == 0 {
                    return Err(invalid(
                        ProtocolErrorCode::UnsupportedVersion,
                        "协议版本不得为 0",
                    ));
                }
            }
            Self::ListApps { limit, .. } => {
                if !(1..=MAX_LIST_APPS).contains(limit) {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidIdentifier,
                        format!("目录上限必须在 1 至 {MAX_LIST_APPS} 之间"),
                    ));
                }
            }
            Self::Icon { size, .. } => {
                if !(MIN_ICON_SIZE..=MAX_ICON_SIZE).contains(size) {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidIcon,
                        "图标边长必须在 16 至 256 之间",
                    ));
                }
            }
            Self::StartCapture { budget, window, .. } => {
                window.validate()?;
                budget.validate()?;
            }
            Self::FocusWindow { window, .. } => window.validate()?,
            Self::Input {
                session_generation,
                window,
                event,
                ..
            } => {
                window.validate()?;
                if session_generation.get() == 0 {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidIdentifier,
                        "输入会话代次必须大于 0",
                    ));
                }
                event.validate()?;
            }
            Self::ReleaseInput {
                session_generation,
                window,
                ..
            } => {
                window.validate()?;
                if session_generation.get() == 0 {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidIdentifier,
                        "输入会话代次必须大于 0",
                    ));
                }
            }
            Self::Permissions { .. }
            | Self::ListWindows { .. }
            | Self::OpenApp { .. }
            | Self::StopCapture { .. }
            | Self::Ping { .. }
            | Self::Shutdown { .. } => {}
        }
        Ok(())
    }
}

/// Helper → host response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperResponse {
    Welcome {
        request_id: RequestId,
        protocol_version: u16,
        helper_version: HelperVersion,
        capabilities: HelperCapabilities,
    },
    Apps {
        request_id: RequestId,
        apps: Vec<AppListEntry>,
        truncated: bool,
    },
    Windows {
        request_id: RequestId,
        bundle_id: BundleId,
        windows: Vec<WindowRef>,
    },
    Icon {
        request_id: RequestId,
        bundle_id: BundleId,
        width: u16,
        height: u16,
        png: IconBytes,
    },
    PermissionReport {
        request_id: RequestId,
        screen_recording: PermissionStatus,
        accessibility: PermissionStatus,
    },
    OpenResult {
        request_id: RequestId,
        bundle_id: BundleId,
        mode: OpenMode,
        outcome: OpenOutcome,
        window: Option<WindowRef>,
    },
    CaptureStarted {
        request_id: RequestId,
        stream_id: StreamId,
        generation: Generation,
        window: WindowRef,
        width: u32,
        height: u32,
    },
    CaptureStopped {
        request_id: RequestId,
        stream_id: StreamId,
    },
    FocusResult {
        request_id: RequestId,
        stream_id: StreamId,
        window: WindowRef,
        focused: bool,
    },
    /// The helper posted the event (or released state) for the identified
    /// window. A false value is never reported as success; the helper returns a
    /// stable error instead.
    InputResult {
        request_id: RequestId,
        accepted: bool,
    },
    Pong {
        request_id: RequestId,
    },
    Bye {
        request_id: RequestId,
    },
    Error {
        request_id: Option<RequestId>,
        /// Present for asynchronous failures (a capture stream that stopped on
        /// its own), so the host can close the right proxy instead of guessing.
        stream_id: Option<StreamId>,
        code: HelperErrorCode,
        stage: HelperStage,
    },
}

impl HelperResponse {
    /// 关联请求；错误响应可能无法关联（例如无法解析请求时）因而返回 `None`。
    pub const fn request_id(&self) -> Option<RequestId> {
        match self {
            Self::Welcome { request_id, .. }
            | Self::Apps { request_id, .. }
            | Self::Windows { request_id, .. }
            | Self::Icon { request_id, .. }
            | Self::PermissionReport { request_id, .. }
            | Self::OpenResult { request_id, .. }
            | Self::CaptureStarted { request_id, .. }
            | Self::CaptureStopped { request_id, .. }
            | Self::FocusResult { request_id, .. }
            | Self::InputResult { request_id, .. }
            | Self::Pong { request_id }
            | Self::Bye { request_id } => Some(*request_id),
            Self::Error { request_id, .. } => *request_id,
        }
    }

    /// 响应侧同样要限界：列表长度、图标尺寸、采集尺寸都不能由助手随意放大。
    pub fn validate(&self) -> ProtocolResult<()> {
        match self {
            Self::Apps { apps, .. } => {
                if apps.len() > MAX_LIST_APPS as usize {
                    return Err(invalid(
                        ProtocolErrorCode::PayloadTooLarge,
                        "目录条目超过协议上限",
                    ));
                }
                if apps.iter().any(|entry| entry.window_count > 64) {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidWindow,
                        "目录窗口数超过上限",
                    ));
                }
            }
            Self::Icon {
                width, height, png, ..
            } => {
                if !(MIN_ICON_SIZE..=MAX_ICON_SIZE).contains(width)
                    || !(MIN_ICON_SIZE..=MAX_ICON_SIZE).contains(height)
                {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidIcon,
                        "图标尺寸超出协议范围",
                    ));
                }
                if png.is_empty() {
                    return Err(invalid(ProtocolErrorCode::InvalidIcon, "图标不能为空"));
                }
                if png.png_size() != (*width, *height) {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidIcon,
                        "PNG 尺寸与声明的图标尺寸不一致",
                    ));
                }
            }
            Self::Windows {
                bundle_id, windows, ..
            } => {
                if windows.len() > MAX_LIST_WINDOWS as usize {
                    return Err(invalid(
                        ProtocolErrorCode::PayloadTooLarge,
                        "窗口列表超过协议上限",
                    ));
                }
                if windows
                    .iter()
                    .any(|window| !window.bundle_id.matches(bundle_id))
                {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidWindow,
                        "窗口列表包含其他应用",
                    ));
                }
                if windows.iter().any(|window| !window.is_well_formed()) {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidWindow,
                        "窗口列表包含零值身份",
                    ));
                }
            }
            Self::CaptureStarted {
                width,
                height,
                window,
                ..
            } => {
                window.validate()?;
                if *width == 0
                    || *height == 0
                    || *width > crate::budget::MAX_EDGE
                    || *height > crate::budget::MAX_EDGE
                    || u64::from(*width) * u64::from(*height) > u64::from(crate::budget::MAX_PIXELS)
                {
                    return Err(invalid(
                        ProtocolErrorCode::FrameTooLarge,
                        "采集尺寸超出协议范围",
                    ));
                }
            }
            Self::OpenResult { window, .. } => {
                if let Some(window) = window {
                    window.validate()?;
                }
            }
            Self::FocusResult { window, .. } => window.validate()?,
            Self::InputResult { .. } => {}
            Self::Welcome { .. }
            | Self::PermissionReport { .. }
            | Self::CaptureStopped { .. }
            | Self::Pong { .. }
            | Self::Bye { .. }
            | Self::Error { .. } => {}
        }
        Ok(())
    }

    /// Convenience for building the permission response without leaking the
    /// two fields into every call site.
    pub fn permission_report(request_id: RequestId, report: PermissionReport) -> Self {
        Self::PermissionReport {
            request_id,
            screen_recording: report.screen_recording,
            accessibility: report.accessibility,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The start-capture shape is the most failure-prone part of the contract:
    /// nested window identity plus five budget fields. Pinning it here catches
    /// a rename that would silently break the Swift decoder.
    #[test]
    fn start_capture_wire_shape_matches_the_contract() {
        let window =
            WindowRef::new(42, 900, BundleId::parse("com.apple.TextEdit").unwrap()).unwrap();
        let request = HelperRequest::StartCapture {
            request_id: RequestId::new(7).unwrap(),
            stream_id: StreamId::new(1).unwrap(),
            generation: Generation::new(1).unwrap(),
            window,
            budget: FrameBudget::single_app(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["type"], "start_capture");
        assert_eq!(json["request_id"], 7);
        assert_eq!(json["stream_id"], 1);
        assert_eq!(json["generation"], 1);
        assert_eq!(json["window"]["window_id"], 42);
        assert_eq!(json["window"]["owner_pid"], 900);
        assert_eq!(json["window"]["bundle_id"], "com.apple.TextEdit");
        assert_eq!(json["budget"]["max_width"], 2560);
        assert_eq!(json["budget"]["max_fps"], 30);
        assert_eq!(json["budget"]["max_bytes_per_frame"], 8 * 1024 * 1024);
        assert_eq!(json["budget"]["max_bytes_per_second"], 64 * 1024 * 1024);
    }

    /// Window-list responses are identity-only; a title or path field would be
    /// a privacy regression, so the shape is pinned explicitly.
    #[test]
    fn window_list_shape_has_no_private_fields() {
        let bundle = BundleId::parse("com.apple.Safari").unwrap();
        let response = HelperResponse::Windows {
            request_id: RequestId::new(2).unwrap(),
            bundle_id: bundle.clone(),
            windows: vec![WindowRef::new(42, 900, bundle).unwrap()],
        };
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["type"], "windows");
        assert_eq!(json["windows"][0]["window_id"], 42);
        assert!(json["windows"][0].get("title").is_none());
        assert!(json["windows"][0].get("path").is_none());
    }

    /// A helper-built welcome must declare exactly the P17a capability set. If
    /// input injection were reported true, the host would route keystrokes into
    /// a channel that does not exist.
    #[test]
    fn p17a_capabilities_are_truthful() {
        let capabilities = HelperCapabilities::p17a();
        assert!(capabilities.app_catalog);
        assert!(capabilities.icons);
        assert!(capabilities.window_capture);
        assert!(capabilities.window_focus);
        assert!(!capabilities.input_injection);
        assert!(!HelperCapabilities::default().window_capture);
    }

    /// P18 adds input as an explicit declaration, not as an implied permission.
    /// The host still gates it on accessibility and focus; the flag only says
    /// the helper understands the messages.
    #[test]
    fn p18_capabilities_declare_input_without_implying_permission() {
        let capabilities = HelperCapabilities::p18();
        assert!(capabilities.input_injection);
        assert!(capabilities.supports_capture());
        assert!(!HelperCapabilities::default().input_injection);
    }

    /// Input and release requests carry window identity plus the helper-session
    /// generation. The wire shape is pinned because the Swift decoder mirrors it
    /// and a rename would turn a keystroke into an unknown request.
    #[test]
    fn input_request_shape_is_stable() {
        let window =
            WindowRef::new(42, 900, BundleId::parse("com.apple.TextEdit").unwrap()).unwrap();
        let request = HelperRequest::Input {
            request_id: RequestId::new(8).unwrap(),
            session_generation: Generation::new(3).unwrap(),
            stream_id: StreamId::new(1).unwrap(),
            window: window.clone(),
            event: crate::input::InputEvent::Key {
                key: "s".to_owned(),
                modifiers: crate::input::InputModifiers {
                    platform: true,
                    ..crate::input::InputModifiers::none()
                },
                pressed: true,
            },
        };
        assert!(request.validate().is_ok());
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["type"], "input");
        assert_eq!(json["session_generation"], 3);
        assert_eq!(json["stream_id"], 1);
        assert_eq!(json["window"]["window_id"], 42);
        assert_eq!(json["event"]["type"], "key");
        assert_eq!(json["event"]["modifiers"]["platform"], true);

        let release = HelperRequest::ReleaseInput {
            request_id: RequestId::new(9).unwrap(),
            session_generation: Generation::new(3).unwrap(),
            stream_id: StreamId::new(1).unwrap(),
            window,
        };
        assert!(release.validate().is_ok());
        let json = serde_json::to_value(&release).unwrap();
        assert_eq!(json["type"], "release_input");
    }

    /// JSON tags are the integration contract with Swift; a rename here without
    /// a protocol bump would break the helper silently.
    #[test]
    fn request_tags_match_the_documented_wire_names() {
        let request = HelperRequest::ListApps {
            request_id: RequestId::new(3).unwrap(),
            limit: 32,
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["type"], "list_apps");
        assert_eq!(json["request_id"], 3);
        assert_eq!(json["limit"], 32);
    }

    /// Every peer-controlled numeric range is validated before use; the JSON
    /// decoder accepts the types, so validation is the only guard.
    #[test]
    fn request_validation_rejects_out_of_range_values() {
        let id = RequestId::new(1).unwrap();
        assert!(
            HelperRequest::ListApps {
                request_id: id,
                limit: 0
            }
            .validate()
            .is_err()
        );
        assert!(
            HelperRequest::ListApps {
                request_id: id,
                limit: MAX_LIST_APPS + 1
            }
            .validate()
            .is_err()
        );
        assert!(
            HelperRequest::Icon {
                request_id: id,
                bundle_id: BundleId::parse("com.apple.finder").unwrap(),
                size: 8
            }
            .validate()
            .is_err()
        );
        assert!(
            HelperRequest::Hello {
                protocol_version: 0,
                request_id: id
            }
            .validate()
            .is_err()
        );
    }

    /// An invalid budget is rejected as a request, not repaired to the default;
    /// the helper must not run with limits the host did not agree to.
    #[test]
    fn start_capture_requires_a_valid_budget() {
        let mut budget = FrameBudget::single_app();
        budget.max_fps = 120;
        let request = HelperRequest::StartCapture {
            request_id: RequestId::new(1).unwrap(),
            stream_id: StreamId::new(2).unwrap(),
            generation: Generation::new(1).unwrap(),
            window: WindowRef::new(5, 6, BundleId::parse("com.apple.Safari").unwrap()).unwrap(),
            budget,
        };
        assert!(request.validate().is_err());
    }

    /// A catalog response cannot exceed the documented cap, even if all rows
    /// are individually valid; this bounds the list the host must render.
    #[test]
    fn apps_response_is_bounded() {
        let mut apps = Vec::new();
        for index in 0..=MAX_LIST_APPS {
            apps.push(
                AppListEntry::new(
                    BundleId::parse(&format!("com.example.app{index}")).unwrap(),
                    AppDisplayName::parse("Example").unwrap(),
                    false,
                    1,
                )
                .unwrap(),
            );
        }
        let response = HelperResponse::Apps {
            request_id: RequestId::new(1).unwrap(),
            apps,
            truncated: false,
        };
        assert!(response.validate().is_err());
    }

    /// Window lists are identity-only and bounded. A result that names another
    /// bundle would let the host attach a proxy to the wrong app's window.
    #[test]
    fn window_list_is_bounded_and_single_app() {
        let id = RequestId::new(1).unwrap();
        let safari = BundleId::parse("com.apple.Safari").unwrap();
        let window = WindowRef::new(5, 6, safari.clone()).unwrap();
        let mut windows: Vec<WindowRef> = (0..MAX_LIST_WINDOWS)
            .map(|index| WindowRef::new(100 + u64::from(index), 6, safari.clone()).unwrap())
            .collect();
        assert!(
            HelperResponse::Windows {
                request_id: id,
                bundle_id: safari.clone(),
                windows: windows.clone(),
            }
            .validate()
            .is_ok()
        );
        windows.push(window);
        assert!(
            HelperResponse::Windows {
                request_id: id,
                bundle_id: safari.clone(),
                windows,
            }
            .validate()
            .is_err()
        );
        assert!(
            HelperResponse::Windows {
                request_id: id,
                bundle_id: safari,
                windows: vec![
                    WindowRef::new(1, 2, BundleId::parse("com.apple.Terminal").unwrap()).unwrap()
                ],
            }
            .validate()
            .is_err()
        );
    }

    /// Builds a syntactically valid PNG header with the requested IHDR size.
    /// Only the signature and IHDR dimensions are inspected by the protocol.
    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        bytes.extend_from_slice(&13_u32.to_be_bytes());
        bytes.extend_from_slice(b"IHDR");
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 6, 0, 0, 0]);
        bytes.extend_from_slice(&[0, 0, 0, 0]); // CRC placeholder
        bytes
    }

    /// Serde fills public fields directly, so a zero window id or pid can bypass
    /// the constructors. Every message that carries an identity must re-check it.
    #[test]
    fn zero_window_identity_is_rejected_in_messages() {
        let id = RequestId::new(1).unwrap();
        let bundle_id = BundleId::parse("com.apple.Safari").unwrap();
        let zero = WindowRef {
            window_id: 0,
            owner_pid: 1,
            bundle_id: bundle_id.clone(),
        };
        assert!(
            HelperRequest::FocusWindow {
                request_id: id,
                stream_id: StreamId::new(1).unwrap(),
                window: zero.clone(),
            }
            .validate()
            .is_err()
        );
        assert!(
            HelperRequest::StartCapture {
                request_id: id,
                stream_id: StreamId::new(1).unwrap(),
                generation: Generation::new(1).unwrap(),
                window: zero.clone(),
                budget: FrameBudget::single_app(),
            }
            .validate()
            .is_err()
        );
        assert!(
            HelperResponse::FocusResult {
                request_id: id,
                stream_id: StreamId::new(1).unwrap(),
                window: zero,
                focused: true,
            }
            .validate()
            .is_err()
        );
    }

    /// Window counts and list sizes are re-checked on responses, because a
    /// deserialized entry does not pass through `AppListEntry::new`.
    #[test]
    fn deserialized_catalog_rows_are_rechecked() {
        let id = RequestId::new(1).unwrap();
        let row = AppListEntry {
            bundle_id: BundleId::parse("com.apple.finder").unwrap(),
            display_name: AppDisplayName::parse("Finder").unwrap(),
            is_running: false,
            window_count: 65,
        };
        assert!(
            HelperResponse::Apps {
                request_id: id,
                apps: vec![row],
                truncated: false,
            }
            .validate()
            .is_err()
        );
    }

    /// Icons are PNG-only and bounded. Accepting arbitrary bytes would make the
    /// host renderer an image decoder for guest-chosen input.
    #[test]
    fn icon_bytes_require_png_and_a_ceiling() {
        let bytes = png(32, 32);
        let icon = IconBytes::new(bytes.clone()).unwrap();
        assert_eq!(icon.as_slice(), bytes.as_slice());
        assert_eq!(icon.png_size(), (32, 32));

        assert!(IconBytes::new(vec![0xFF; 32]).is_err());
        assert!(IconBytes::new(vec![0x89, b'P', b'N', b'G']).is_err());
        let mut too_big = png(32, 32);
        too_big.resize(MAX_ICON_BYTES + 1, 0);
        assert!(IconBytes::new(too_big).is_err());
        // A huge canvas compresses into a tiny PNG; rejecting it here bounds
        // the bitmap allocation the host renderer would otherwise perform.
        assert!(IconBytes::new(png(4096, 4096)).is_err());
    }

    /// The declared icon size must equal the PNG's own IHDR size, otherwise a
    /// tiny payload could claim a 16 px box while decoding into a huge image.
    #[test]
    fn icon_size_must_match_png_header() {
        let response = HelperResponse::Icon {
            request_id: RequestId::new(1).unwrap(),
            bundle_id: BundleId::parse("com.apple.finder").unwrap(),
            width: 32,
            height: 32,
            png: IconBytes::new(png(64, 64)).unwrap(),
        };
        assert!(response.validate().is_err());
    }

    /// Icon JSON round-trips through base64 and still enforces the PNG check on
    /// decode, so a hand-written payload cannot inject another format.
    #[test]
    fn icon_json_round_trips_and_revalidates() {
        let png = IconBytes::new(png(32, 32)).unwrap();
        let response = HelperResponse::Icon {
            request_id: RequestId::new(9).unwrap(),
            bundle_id: BundleId::parse("com.apple.finder").unwrap(),
            width: 32,
            height: 32,
            png: png.clone(),
        };
        let json = serde_json::to_string(&response).unwrap();
        let decoded: HelperResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, response);

        let forged = json.replace("\"png\":\"", "\"png\":\"AAAA");
        assert!(serde_json::from_str::<HelperResponse>(&forged).is_err());
    }

    /// Helper versions are displayed in diagnostics; separators, whitespace and
    /// newlines are rejected so a version cannot forge a log entry or a path.
    #[test]
    fn helper_version_rejects_unsafe_text() {
        assert!(HelperVersion::parse("0.1.0-p17a").is_ok());
        assert!(HelperVersion::parse("0.2.0-p18").is_ok());
        for value in ["", "0.1/2", "0.1 2", "0.1\n2", "版本"] {
            assert!(HelperVersion::parse(value).is_err(), "{value:?}");
        }
    }

    /// The error channel carries an enum and a stage only. This test pins the
    /// wire shape so a future field cannot reintroduce free-form detail.
    #[test]
    fn error_wire_shape_has_no_free_form_detail() {
        let response = HelperResponse::Error {
            request_id: Some(RequestId::new(4).unwrap()),
            stream_id: None,
            code: HelperErrorCode::ScreenRecordingNotGranted,
            stage: HelperStage::Capture,
        };
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["type"], "error");
        assert_eq!(json["code"], "screen_recording_not_granted");
        assert_eq!(json["stage"], "capture");
        assert!(json.get("detail").is_none());
        assert!(json.get("message").is_none());
        assert!(json["stream_id"].is_null());
    }

    /// Permission responses are assembled from the validated report, keeping
    /// the two gates explicit in the wire shape.
    #[test]
    fn permission_response_matches_report() {
        let report =
            PermissionReport::new(PermissionStatus::Granted, PermissionStatus::NotDetermined);
        let response = HelperResponse::permission_report(RequestId::new(2).unwrap(), report);
        assert_eq!(
            response,
            HelperResponse::PermissionReport {
                request_id: RequestId::new(2).unwrap(),
                screen_recording: PermissionStatus::Granted,
                accessibility: PermissionStatus::NotDetermined,
            }
        );
    }
}
