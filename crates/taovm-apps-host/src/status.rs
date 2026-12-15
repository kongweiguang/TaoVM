// @author kongweiguang

//! Host readiness for single-app windows: platform, helper, permissions,
//! capability matrix and evidence.
//!
//! The single most important rule here is that **availability is not evidence**.
//! A capability can be structurally available (the helper reports it, the
//! permission is granted) while still being unverified, because P17a never ran
//! on a real macOS guest. Every entry therefore carries `verified`, which flips
//! only after this process observed the corresponding event.
//!
//! Degradation is explicit: losing screen recording blocks the detached window
//! but leaves catalog, icons, quick launch and focus usable. The report never
//! reports a capture capability as available, and never asks for or resets a
//! TCC permission itself; it only reads what the helper reported and points the
//! user at the relevant System Settings pane.

use taovm_apps_protocol::{
    HelperCapabilities, HelperErrorCode, HelperResponse, HelperVersion, OpenOutcome,
    PermissionReport, PermissionStatus, WindowRef,
};

/// Platform family as far as this feature is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPlatform {
    MacOs,
    Windows,
    Linux,
    Other,
}

impl HostPlatform {
    /// 编译期识别宿主；P17a 只在 macOS 上提供窗口能力，其他平台显式阻断，
    /// 不做“先假装可用再报错”的探测。
    pub const fn detect() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            Self::Other
        }
    }

    /// 是否具备本阶段实现的宿主条件。
    pub const fn supports_app_windows(self) -> bool {
        matches!(self, Self::MacOs)
    }

    /// 固定展示名。
    pub const fn label(self) -> &'static str {
        match self {
            Self::MacOs => "macOS",
            Self::Windows => "Windows",
            Self::Linux => "Linux",
            Self::Other => "其他平台",
        }
    }
}

/// Helper handshake state. `Unverified` means the helper exists but no welcome
/// has been processed; availability must not be inferred from a file on disk.
///
/// `Starting` and `Disconnected` describe the guest relay boundary rather than
/// the helper's own answer. They exist so a missing link is not mislabeled as
/// "not installed": the difference is what the user has to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperState {
    Missing,
    Starting,
    Incompatible {
        reported: u16,
    },
    Unverified {
        version: HelperVersion,
    },
    Ready {
        version: HelperVersion,
        capabilities: HelperCapabilities,
    },
    Disconnected,
}

impl HelperState {
    /// 是否完成版本一致的握手。
    pub const fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }

    /// 固定状态文本，避免把助手自述版本拼进诊断。
    pub fn label(&self) -> String {
        match self {
            Self::Missing => "助手未安装".to_owned(),
            Self::Starting => "助手正在启动".to_owned(),
            Self::Disconnected => "助手连接已断开".to_owned(),
            Self::Incompatible { reported } => {
                format!("助手协议版本不匹配（{reported}）")
            }
            Self::Unverified { version } => format!("助手待握手（{version}）"),
            Self::Ready { version, .. } => format!("助手已就绪（{version}）"),
        }
    }
}

impl Default for HelperState {
    /// 未检测即“未安装”，不能默认“待握手”让调用方误以为找到了助手。
    fn default() -> Self {
        Self::Missing
    }
}

/// Observed events used to promote a capability from available to verified.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Evidence {
    pub catalog_loaded: bool,
    pub icon_loaded: bool,
    pub launch_confirmed: bool,
    pub focus_confirmed: bool,
    pub capture_started: bool,
    pub frames: u64,
    /// At least one input event was accepted by a real helper. Declaration plus
    /// permission is not evidence; this bit is what makes the input row
    /// "可用，已验证" instead of "可用，未实机验证".
    pub input_accepted: bool,
}

/// One feature and whether it can be offered right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppCapability {
    AppCatalog,
    Icons,
    QuickLaunch,
    WindowFocus,
    DetachedWindowCapture,
    DialogWindows,
    InputInjection,
}

impl AppCapability {
    /// 报告行的固定名称。
    pub const fn label(self) -> &'static str {
        match self {
            Self::AppCatalog => "应用目录",
            Self::Icons => "应用图标",
            Self::QuickLaunch => "快速启动",
            Self::WindowFocus => "聚焦现有窗口",
            Self::DetachedWindowCapture => "单独窗口采集",
            Self::DialogWindows => "弹窗归属",
            Self::InputInjection => "输入注入",
        }
    }

    /// 稳定代码用于日志与验收记录。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppCatalog => "app_catalog",
            Self::Icons => "icons",
            Self::QuickLaunch => "quick_launch",
            Self::WindowFocus => "window_focus",
            Self::DetachedWindowCapture => "detached_window_capture",
            Self::DialogWindows => "dialog_windows",
            Self::InputInjection => "input_injection",
        }
    }
}

/// Why a capability is degraded or unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limitation {
    UnsupportedHost,
    HelperMissing,
    HelperStarting,
    HelperIncompatible,
    HelperUnverified,
    HelperDisconnected,
    ScreenRecordingNotGranted,
    ScreenRecordingRestricted,
    ScreenRecordingUnknown,
    AccessibilityNotGranted,
    PlannedForP18,
    CaptureFailed,
    /// The handshake did not declare this capability; permission alone is not
    /// enough to offer it.
    CapabilityNotDeclared,
}

impl Limitation {
    /// 固定下一步；不拼接系统返回值，也不包含任何路径。
    pub const fn action(self) -> &'static str {
        match self {
            Self::UnsupportedHost => "单应用窗口目前只在 macOS 来宾上验证，其他平台不提供此能力",
            Self::HelperMissing => "安装 macOS 应用助手后重新检测",
            Self::HelperStarting => "等待来宾应用助手完成启动与握手",
            Self::HelperIncompatible => "把助手升级到与本版本相同的协议版本",
            Self::HelperUnverified => "启动助手并完成握手后再试",
            Self::HelperDisconnected => {
                "在来宾终端运行 TaoVM Tools 应用助手（taovm-tools --apps），或检查应用助手进程后重连"
            }
            Self::ScreenRecordingNotGranted => {
                "打开 系统设置 → 隐私与安全性 → 屏幕录制，为 TaoVM 助手授权后重试"
            }
            Self::ScreenRecordingRestricted => "屏幕录制受管理策略限制，请联系设备管理员",
            Self::ScreenRecordingUnknown => "重新读取权限状态；无法确认前不会启动采集",
            Self::AccessibilityNotGranted => {
                "输入注入需要辅助功能授权；未授权时只显示画面，不发送按键"
            }
            Self::PlannedForP18 => "输入注入在 P18 实现，当前版本不会向窗口发送按键",
            Self::CaptureFailed => "查看助手错误码并重试；持续失败时保留完整桌面作为降级",
            Self::CapabilityNotDeclared => "助手未在握手声明该能力；升级或更换助手后重新握手",
        }
    }

    /// 稳定代码。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedHost => "unsupported_host",
            Self::HelperMissing => "helper_missing",
            Self::HelperStarting => "helper_starting",
            Self::HelperIncompatible => "helper_incompatible",
            Self::HelperUnverified => "helper_unverified",
            Self::HelperDisconnected => "helper_disconnected",
            Self::ScreenRecordingNotGranted => "screen_recording_not_granted",
            Self::ScreenRecordingRestricted => "screen_recording_restricted",
            Self::ScreenRecordingUnknown => "screen_recording_unknown",
            Self::AccessibilityNotGranted => "accessibility_not_granted",
            Self::PlannedForP18 => "planned_for_p18",
            Self::CaptureFailed => "capture_failed",
            Self::CapabilityNotDeclared => "capability_not_declared",
        }
    }
}

/// Availability of one capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityStatus {
    /// Structurally offered. `verified` is true only after an observed event.
    Ready { verified: bool },
    /// Partially usable with an explicit limitation (e.g. frames yes, input no).
    Degraded(Limitation),
    /// Not usable; the reason is actionable.
    Unavailable(Limitation),
}

impl CapabilityStatus {
    /// 是否可以在界面上提供入口（未验证也算可用，但必须标注）。
    pub const fn is_usable(self) -> bool {
        !matches!(self, Self::Unavailable(_))
    }

    /// 是否有本机真实证据。
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Ready { verified: true })
    }

    /// 当前限制；可用且已验证时返回 `None`。
    pub const fn limitation(self) -> Option<Limitation> {
        match self {
            Self::Ready { .. } => None,
            Self::Degraded(reason) | Self::Unavailable(reason) => Some(reason),
        }
    }
}

/// One rendered capability row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityEntry {
    pub capability: AppCapability,
    pub status: CapabilityStatus,
    /// Present for degraded/unavailable rows; always fixed text.
    pub action: Option<&'static str>,
}

impl CapabilityEntry {
    /// 从状态推导固定建议，保证报告中的“下一步”不由调用方自由拼接。
    fn new(capability: AppCapability, status: CapabilityStatus) -> Self {
        let action = status.limitation().map(Limitation::action);
        Self {
            capability,
            status,
            action,
        }
    }
}

/// Whole-feature readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    Unavailable,
    Degraded,
    /// Every gate is open, but no real capture has been observed.
    AvailableUnverified,
    /// A real capture produced at least one frame.
    AvailableVerified,
}

impl Readiness {
    /// 固定展示文本。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "不可用",
            Self::Degraded => "部分可用",
            Self::AvailableUnverified => "可用，未实机验证",
            Self::AvailableVerified => "可用，已验证",
        }
    }
}

/// Complete status snapshot for the overview page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityReport {
    pub platform: HostPlatform,
    pub helper: HelperState,
    pub permissions: PermissionReport,
    pub evidence: Evidence,
    pub readiness: Readiness,
    pub entries: Vec<CapabilityEntry>,
}

impl CapabilityReport {
    /// 按能力查询报告行，UI 不需要遍历数组。
    pub fn entry(&self, capability: AppCapability) -> Option<&CapabilityEntry> {
        self.entries
            .iter()
            .find(|entry| entry.capability == capability)
    }
}

/// Failures when feeding observations into the status component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusError {
    UnexpectedResponse,
    WindowMismatch,
    UnsupportedPlatform,
    HelperNotReady,
    CapabilityNotDeclared,
    PermissionNotGranted,
    CaptureNotStarted,
}

impl StatusError {
    /// 稳定代码。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnexpectedResponse => "unexpected_response",
            Self::WindowMismatch => "window_mismatch",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::HelperNotReady => "helper_not_ready",
            Self::CapabilityNotDeclared => "capability_not_declared",
            Self::PermissionNotGranted => "permission_not_granted",
            Self::CaptureNotStarted => "capture_not_started",
        }
    }
}

/// Mutable status accumulator; one per connection attempt.
#[derive(Debug, Clone)]
pub struct HostStatus {
    platform: HostPlatform,
    helper: HelperState,
    permissions: PermissionReport,
    evidence: Evidence,
    attempts: u32,
    active_streams: u32,
    last_error: Option<HelperErrorCode>,
    last_window: Option<WindowRef>,
}

impl HostStatus {
    /// 以平台和“助手未安装”的保守状态开始。权限默认未知，
    /// 任何能力都不会在收到事实前显示为可用。
    pub fn new(platform: HostPlatform) -> Self {
        Self {
            platform,
            helper: HelperState::Missing,
            permissions: PermissionReport::default(),
            evidence: Evidence::default(),
            attempts: 0,
            active_streams: 0,
            last_error: None,
            last_window: None,
        }
    }

    /// 当前平台。
    pub const fn platform(&self) -> HostPlatform {
        self.platform
    }

    /// 当前助手状态。
    pub fn helper(&self) -> &HelperState {
        &self.helper
    }

    /// 当前权限快照。
    pub const fn permissions(&self) -> PermissionReport {
        self.permissions
    }

    /// 当前证据。
    pub const fn evidence(&self) -> Evidence {
        self.evidence
    }

    /// 采集尝试次数；用于区分“从未尝试”与“尝试后失败”。
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    /// 助手最近一次错误码；不含自由文本。
    pub const fn last_error(&self) -> Option<HelperErrorCode> {
        self.last_error
    }

    /// 最近一次开始采集的窗口身份，用于诊断串窗。
    pub fn last_window(&self) -> Option<&WindowRef> {
        self.last_window.as_ref()
    }

    /// 标记助手正在启动：能力仍不可用，但原因不是“未安装”。
    pub fn set_helper_starting(&mut self) {
        self.helper = HelperState::Starting;
    }

    /// 标记已经完成过握手、但传输已断开。目录/窗口不得继续从缓存提供，
    /// 因为旧代次的窗口身份在重连后可能已失效。
    pub fn set_helper_disconnected(&mut self) {
        self.helper = HelperState::Disconnected;
    }

    /// Record that a helper accepted one input event. Only a real helper answer
    /// calls this; the host gate alone never promotes the capability.
    pub fn record_input_accepted(&mut self) {
        self.evidence.input_accepted = true;
    }

    /// 标记助手文件不存在；同时清掉能力声明，避免上一轮握手残留。
    pub fn set_helper_missing(&mut self) {
        self.helper = HelperState::Missing;
    }

    /// 标记助手存在但尚未握手。版本字符串已由协议层校验。
    pub fn set_helper_unverified(&mut self, version: HelperVersion) {
        self.helper = HelperState::Unverified { version };
    }

    /// 处理握手响应。只有 `welcome` 可以改变助手状态；版本不一致时记录
    /// 对端版本并阻断，而不是按本端布局解释后续消息。
    pub fn apply_welcome(&mut self, response: &HelperResponse) -> Result<(), StatusError> {
        let HelperResponse::Welcome {
            protocol_version,
            helper_version,
            capabilities,
            ..
        } = response
        else {
            return Err(StatusError::UnexpectedResponse);
        };
        if *protocol_version != taovm_apps_protocol::PROTOCOL_VERSION {
            self.helper = HelperState::Incompatible {
                reported: *protocol_version,
            };
            return Ok(());
        }
        self.helper = HelperState::Ready {
            version: helper_version.clone(),
            capabilities: *capabilities,
        };
        Ok(())
    }

    /// 记录权限报告。权限状态只能由助手读取，宿主不推断、不请求。
    pub fn apply_permissions(&mut self, response: &HelperResponse) -> Result<(), StatusError> {
        let HelperResponse::PermissionReport {
            screen_recording,
            accessibility,
            ..
        } = response
        else {
            return Err(StatusError::UnexpectedResponse);
        };
        self.permissions = PermissionReport::new(*screen_recording, *accessibility);
        Ok(())
    }

    /// 握手声明的能力位；未就绪时返回 `None`。所有能力门禁都必须经过这里，
    /// 不能只看权限或“助手已就绪”。
    fn ready_capabilities(&self) -> Option<HelperCapabilities> {
        match &self.helper {
            HelperState::Ready { capabilities, .. } => Some(*capabilities),
            _ => None,
        }
    }

    /// 记录能力使用所需的握手前置条件。
    fn require_ready(&self) -> Result<HelperCapabilities, StatusError> {
        if !self.platform.supports_app_windows() {
            return Err(StatusError::UnsupportedPlatform);
        }
        self.ready_capabilities().ok_or(StatusError::HelperNotReady)
    }

    /// 要求握手显式声明某项能力；未声明一律拒绝，不能以权限放行。
    fn require_capability(
        &self,
        declared: fn(&HelperCapabilities) -> bool,
    ) -> Result<HelperCapabilities, StatusError> {
        let capabilities = self.require_ready()?;
        if !declared(&capabilities) {
            return Err(StatusError::CapabilityNotDeclared);
        }
        Ok(capabilities)
    }

    /// 记录目录已加载；用于把“应用目录”从可用提升为已验证。
    pub fn record_catalog_loaded(&mut self, response: &HelperResponse) -> Result<(), StatusError> {
        let HelperResponse::Apps { .. } = response else {
            return Err(StatusError::UnexpectedResponse);
        };
        self.require_capability(|capabilities| capabilities.app_catalog)?;
        self.evidence.catalog_loaded = true;
        Ok(())
    }

    /// 记录一次图标读取成功。
    pub fn record_icon_loaded(&mut self, response: &HelperResponse) -> Result<(), StatusError> {
        let HelperResponse::Icon { .. } = response else {
            return Err(StatusError::UnexpectedResponse);
        };
        self.require_capability(|capabilities| capabilities.icons)?;
        self.evidence.icon_loaded = true;
        Ok(())
    }

    /// 记录启动结果；只有助手确认启动/聚焦后才标记证据。
    pub fn record_open_result(&mut self, response: &HelperResponse) -> Result<(), StatusError> {
        let HelperResponse::OpenResult { outcome, .. } = response else {
            return Err(StatusError::UnexpectedResponse);
        };
        self.require_ready()?;
        self.evidence.launch_confirmed = matches!(
            outcome,
            OpenOutcome::Launched
                | OpenOutcome::ActivatedExisting
                | OpenOutcome::AlreadyRunning
                | OpenOutcome::AttachedWindow
        );
        Ok(())
    }

    /// 记录窗口聚焦结果。
    pub fn record_focus_result(&mut self, response: &HelperResponse) -> Result<(), StatusError> {
        let HelperResponse::FocusResult { focused, .. } = response else {
            return Err(StatusError::UnexpectedResponse);
        };
        self.require_capability(|capabilities| capabilities.window_focus)?;
        self.evidence.focus_confirmed = *focused;
        Ok(())
    }

    /// Record that a capture stream started.
    ///
    /// This is a second authorization gate, not a formality: the helper must be
    /// ready, must have declared `window_capture`, the screen recording
    /// permission must be explicitly granted, and the response window must match
    /// the recorded one. Permission alone never opens this gate.
    pub fn record_capture_started(
        &mut self,
        window: WindowRef,
        response: &HelperResponse,
    ) -> Result<(), StatusError> {
        let HelperResponse::CaptureStarted {
            window: response_window,
            ..
        } = response
        else {
            return Err(StatusError::UnexpectedResponse);
        };
        if !response_window.same_window(&window) {
            return Err(StatusError::WindowMismatch);
        }
        self.require_capability(|capabilities| capabilities.supports_capture())?;
        if !self.permissions.capture_allowed() {
            return Err(StatusError::PermissionNotGranted);
        }
        if self.active_streams == 0 {
            self.evidence.frames = 0;
        }
        self.active_streams = self.active_streams.saturating_add(1);
        self.evidence.capture_started = true;
        self.attempts = self.attempts.saturating_add(1);
        self.last_error = None;
        self.last_window = Some(window);
        Ok(())
    }

    /// 记录一帧被会话接受。未开始采集时返回 `false`，防止陈旧帧伪造证据。
    pub fn record_frame_accepted(&mut self) -> bool {
        if !self.evidence.capture_started {
            return false;
        }
        self.evidence.frames = self.evidence.frames.saturating_add(1);
        true
    }

    /// 记录一个代理关闭。只有全部流关闭后才清空采集证据，避免多窗时
    /// 关闭其中一个就让整个能力退回“未验证”。
    pub fn record_capture_closed(&mut self) {
        self.active_streams = self.active_streams.saturating_sub(1);
        if self.active_streams == 0 {
            self.evidence.capture_started = false;
            self.evidence.frames = 0;
        }
    }

    /// 记录助手错误。权限错误不会把未知权限改写成“已授权”；
    /// 错误只保存枚举，界面使用固定映射。
    ///
    /// 约束：采集流计数只能由 `record_capture_started` 与 `record_capture_closed`
    /// 配对维护。单窗口的 `window_not_found`/`window_identity_mismatch`/`capture_failed`
    /// 只由中继关闭对应流并调用一次 `record_capture_closed`，这里不得把全局
    /// `active_streams` 清零；否则其他窗口的新帧会被 `record_frame_accepted` 永久拒绝。
    /// 只有权限类错误才是全局事实，会降级对应权限与输入证据。
    pub fn record_helper_error(&mut self, code: HelperErrorCode) {
        self.last_error = Some(code);
        if code == HelperErrorCode::ScreenRecordingNotGranted {
            self.permissions.screen_recording = PermissionStatus::NotDetermined;
        }
        if code == HelperErrorCode::AccessibilityNotGranted {
            // The helper only reports a preflight failure; it cannot distinguish
            // "never granted" from "revoked". Downgrade conservatively and drop
            // old input evidence so a later regrant must be re-verified.
            self.permissions.accessibility = PermissionStatus::NotDetermined;
            self.evidence.input_accepted = false;
        }
    }

    /// 采集前的单一判定：平台、助手、握手声明、屏幕录制四项全部满足。
    /// 调用方在发 `start_capture` 前应使用它；权限不能替代能力位。
    pub fn capture_allowed(&self) -> bool {
        self.platform.supports_app_windows()
            && self
                .ready_capabilities()
                .is_some_and(|caps| caps.supports_capture())
            && self.permissions.capture_allowed()
    }

    /// 生成完整能力报告。所有分支只读状态，不触发任何系统调用。
    pub fn report(&self) -> CapabilityReport {
        let entries = self.build_entries();
        let readiness = self.readiness(&entries);
        CapabilityReport {
            platform: self.platform,
            helper: self.helper.clone(),
            permissions: self.permissions,
            evidence: self.evidence,
            readiness,
            entries,
        }
    }

    /// 能力矩阵。平台与握手是总闸门；屏幕录制只影响采集类能力，
    /// 因而“目录/图标/快速启动可用、单独窗口不可用”是明确降级而非整体失败。
    fn build_entries(&self) -> Vec<CapabilityEntry> {
        let base = if !self.platform.supports_app_windows() {
            Some(CapabilityStatus::Unavailable(Limitation::UnsupportedHost))
        } else {
            match &self.helper {
                HelperState::Missing => {
                    Some(CapabilityStatus::Unavailable(Limitation::HelperMissing))
                }
                HelperState::Starting => {
                    Some(CapabilityStatus::Unavailable(Limitation::HelperStarting))
                }
                HelperState::Disconnected => Some(CapabilityStatus::Unavailable(
                    Limitation::HelperDisconnected,
                )),
                HelperState::Incompatible { .. } => Some(CapabilityStatus::Unavailable(
                    Limitation::HelperIncompatible,
                )),
                HelperState::Unverified { .. } => {
                    Some(CapabilityStatus::Unavailable(Limitation::HelperUnverified))
                }
                HelperState::Ready { .. } => None,
            }
        };
        let capabilities = self.ready_capabilities();
        // A capability that was not declared in the handshake is closed even
        // when the permission happens to be granted. `None` means the helper is
        // not ready, where `base` already carries the stronger reason.
        let declared_gate = |declared: bool| -> Option<CapabilityStatus> {
            if capabilities.is_some() && !declared {
                Some(CapabilityStatus::Unavailable(
                    Limitation::CapabilityNotDeclared,
                ))
            } else {
                None
            }
        };
        let catalog_gate =
            base.or_else(|| declared_gate(capabilities.is_some_and(|caps| caps.app_catalog)));
        let icons_gate =
            base.or_else(|| declared_gate(capabilities.is_some_and(|caps| caps.icons)));
        let focus_gate =
            base.or_else(|| declared_gate(capabilities.is_some_and(|caps| caps.window_focus)));
        let capture_capability_gate = base
            .or_else(|| declared_gate(capabilities.is_some_and(|caps| caps.supports_capture())));
        let capture_gate = capture_capability_gate
            .or_else(|| self.capture_limitation().map(CapabilityStatus::Unavailable));

        vec![
            CapabilityEntry::new(
                AppCapability::AppCatalog,
                catalog_gate.unwrap_or(CapabilityStatus::Ready {
                    verified: self.evidence.catalog_loaded,
                }),
            ),
            CapabilityEntry::new(
                AppCapability::Icons,
                icons_gate.unwrap_or(CapabilityStatus::Ready {
                    verified: self.evidence.icon_loaded,
                }),
            ),
            CapabilityEntry::new(
                AppCapability::QuickLaunch,
                base.unwrap_or(CapabilityStatus::Ready {
                    verified: self.evidence.launch_confirmed,
                }),
            ),
            CapabilityEntry::new(
                AppCapability::WindowFocus,
                focus_gate.unwrap_or(CapabilityStatus::Ready {
                    verified: self.evidence.focus_confirmed,
                }),
            ),
            CapabilityEntry::new(
                AppCapability::DetachedWindowCapture,
                capture_gate.unwrap_or(CapabilityStatus::Ready {
                    verified: self.evidence.capture_started && self.evidence.frames > 0,
                }),
            ),
            CapabilityEntry::new(
                AppCapability::DialogWindows,
                capture_gate.unwrap_or(CapabilityStatus::Ready { verified: false }),
            ),
            CapabilityEntry::new(
                AppCapability::InputInjection,
                // P18: input is offered only when the helper explicitly declares
                // it and accessibility is granted. A declaration without the
                // permission is a degraded, explained state; an undeclared
                // capability stays closed even if the permission exists.
                base.unwrap_or_else(|| match capabilities {
                    Some(capabilities) if capabilities.input_injection => {
                        if self.permissions.accessibility.is_granted() {
                            CapabilityStatus::Ready {
                                verified: self.evidence.input_accepted,
                            }
                        } else {
                            // Input is binary: without accessibility no key or
                            // pointer event may be sent, so the row is unavailable
                            // rather than "partially usable".
                            CapabilityStatus::Unavailable(Limitation::AccessibilityNotGranted)
                        }
                    }
                    Some(_) => CapabilityStatus::Unavailable(Limitation::CapabilityNotDeclared),
                    None => CapabilityStatus::Unavailable(Limitation::PlannedForP18),
                }),
            ),
        ]
    }

    /// 采集类能力的权限限制；返回 `None` 表示权限门已开。
    fn capture_limitation(&self) -> Option<Limitation> {
        match self.permissions.screen_recording {
            PermissionStatus::Granted => {
                if self.evidence.capture_started {
                    None
                } else if self.last_error == Some(HelperErrorCode::CaptureFailed) {
                    Some(Limitation::CaptureFailed)
                } else {
                    None
                }
            }
            PermissionStatus::Denied | PermissionStatus::NotDetermined => {
                Some(Limitation::ScreenRecordingNotGranted)
            }
            PermissionStatus::Restricted => Some(Limitation::ScreenRecordingRestricted),
            PermissionStatus::Unknown => Some(Limitation::ScreenRecordingUnknown),
        }
    }

    /// 整体就绪级别。只有在真实采集出帧后才允许 `AvailableVerified`；
    /// 握手漏声明核心能力时即使采集可用也只能是 `Degraded`。
    fn readiness(&self, entries: &[CapabilityEntry]) -> Readiness {
        if !self.platform.supports_app_windows() || !self.helper.is_ready() {
            return Readiness::Unavailable;
        }
        // Input is an adjunct capability: a helper may implement windows and
        // capture without input injection. Its own row still reports the missing
        // declaration, but its absence must not downgrade the whole window
        // feature from "available" to "degraded".
        let declared_missing = entries.iter().any(|entry| {
            entry.capability != AppCapability::InputInjection
                && entry.status == CapabilityStatus::Unavailable(Limitation::CapabilityNotDeclared)
        });
        let capture = entries
            .iter()
            .find(|entry| entry.capability == AppCapability::DetachedWindowCapture)
            .map(|entry| entry.status);
        match capture {
            Some(CapabilityStatus::Ready { verified: true }) if !declared_missing => {
                Readiness::AvailableVerified
            }
            Some(CapabilityStatus::Ready { verified: false }) if !declared_missing => {
                Readiness::AvailableUnverified
            }
            Some(CapabilityStatus::Ready { .. }) | Some(CapabilityStatus::Degraded(_)) => {
                Readiness::Degraded
            }
            Some(CapabilityStatus::Unavailable(_)) | None => {
                if entries.iter().any(|entry| entry.status.is_usable()) {
                    Readiness::Degraded
                } else {
                    Readiness::Unavailable
                }
            }
        }
    }
}

impl Default for HostStatus {
    /// 默认使用编译期平台；测试通过 `new` 注入明确平台。
    fn default() -> Self {
        Self::new(HostPlatform::detect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_apps_protocol::{
        BundleId, Generation, HelperCapabilities, HelperResponse, IconBytes, OpenMode,
        PROTOCOL_VERSION, PermissionStatus, RequestId, StreamId, WindowRef,
    };

    /// Builds the strict window identity used by the status tests.
    fn window() -> WindowRef {
        WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap()
    }

    /// Builds a welcome for a specific protocol version so mismatch is testable.
    fn welcome(version: u16) -> HelperResponse {
        welcome_with(version, HelperCapabilities::p17a())
    }

    /// Builds a welcome with explicit capability flags; used by the fail-closed
    /// gate tests so a declaration can be removed one flag at a time.
    fn welcome_with(version: u16, capabilities: HelperCapabilities) -> HelperResponse {
        HelperResponse::Welcome {
            request_id: RequestId::new(1).unwrap(),
            protocol_version: version,
            helper_version: HelperVersion::parse("0.1.0-p17a").unwrap(),
            capabilities,
        }
    }

    /// Builds a permission response without touching TCC.
    fn permissions(screen: PermissionStatus, accessibility: PermissionStatus) -> HelperResponse {
        HelperResponse::PermissionReport {
            request_id: RequestId::new(2).unwrap(),
            screen_recording: screen,
            accessibility,
        }
    }

    /// Builds a capture-started response for a synthetic stream.
    fn capture_started_stream(stream: u64, window: WindowRef) -> HelperResponse {
        HelperResponse::CaptureStarted {
            request_id: RequestId::new(3).unwrap(),
            stream_id: StreamId::new(stream).unwrap(),
            generation: Generation::new(1).unwrap(),
            window,
            width: 800,
            height: 600,
        }
    }

    /// Builds the default capture-started response for one synthetic stream.
    fn capture_started() -> HelperResponse {
        capture_started_stream(1, window())
    }

    /// Builds a macOS host that completed the handshake and granted screen
    /// recording, without any real permission call.
    fn ready_status() -> HostStatus {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status.apply_welcome(&welcome(PROTOCOL_VERSION)).unwrap();
        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::NotDetermined,
            ))
            .unwrap();
        status
    }

    /// Evidence recording is gated too: a helper that did not declare focus
    /// cannot promote the focus row by sending a result.
    #[test]
    fn undeclared_focus_evidence_is_rejected() {
        let capabilities = HelperCapabilities {
            window_focus: false,
            ..HelperCapabilities::p17a()
        };
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status
            .apply_welcome(&welcome_with(PROTOCOL_VERSION, capabilities))
            .unwrap();
        let response = HelperResponse::FocusResult {
            request_id: RequestId::new(5).unwrap(),
            stream_id: StreamId::new(1).unwrap(),
            window: window(),
            focused: true,
        };
        assert_eq!(
            status.record_focus_result(&response).unwrap_err(),
            StatusError::CapabilityNotDeclared
        );
        assert!(!status.evidence().focus_confirmed);
    }

    /// A non-macOS status must not accumulate evidence even if a synthetic
    /// helper handshake and permission are supplied; the platform gate is ahead
    /// of capability/permission checks.
    #[test]
    fn non_macos_cannot_record_capture_evidence() {
        let mut status = HostStatus::new(HostPlatform::Windows);
        status.apply_welcome(&welcome(PROTOCOL_VERSION)).unwrap();
        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        assert_eq!(
            status
                .record_capture_started(window(), &capture_started())
                .unwrap_err(),
            StatusError::UnsupportedPlatform
        );
        assert!(!status.evidence().capture_started);
        assert!(!status.capture_allowed());
    }

    /// The pre-flight predicate must be false when the capability is missing,
    /// even with screen recording granted; it is the caller's single gate before
    /// sending `start_capture`.
    #[test]
    fn capture_allowed_requires_declaration_and_permission() {
        let capabilities = HelperCapabilities {
            window_capture: false,
            ..HelperCapabilities::p17a()
        };
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status
            .apply_welcome(&welcome_with(PROTOCOL_VERSION, capabilities))
            .unwrap();
        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        assert!(!status.capture_allowed());

        let mut declared = HostStatus::new(HostPlatform::MacOs);
        declared.apply_welcome(&welcome(PROTOCOL_VERSION)).unwrap();
        assert!(!declared.capture_allowed(), "permission still required");
        declared
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        assert!(declared.capture_allowed());
    }

    /// A declared input capability is still gated by accessibility: the row is
    /// offered only when the permission is granted, otherwise it is degraded
    /// with a fixed next step.
    #[test]
    fn declared_input_injection_needs_accessibility() {
        let capabilities = HelperCapabilities {
            input_injection: true,
            ..HelperCapabilities::p17a()
        };
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status
            .apply_welcome(&welcome_with(PROTOCOL_VERSION, capabilities))
            .unwrap();
        // Accessibility not determined yet: structurally declared, not usable.
        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::NotDetermined,
            ))
            .unwrap();
        assert_eq!(
            status
                .report()
                .entry(AppCapability::InputInjection)
                .unwrap()
                .status,
            CapabilityStatus::Unavailable(Limitation::AccessibilityNotGranted)
        );
        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        assert_eq!(
            status
                .report()
                .entry(AppCapability::InputInjection)
                .unwrap()
                .status,
            CapabilityStatus::Ready { verified: false }
        );
        // Only a helper acknowledgement promotes the row; the permission alone
        // stays "available, unverified".
        status.record_input_accepted();
        assert_eq!(
            status
                .report()
                .entry(AppCapability::InputInjection)
                .unwrap()
                .status,
            CapabilityStatus::Ready { verified: true }
        );
    }

    /// Revoking Accessibility at runtime must downgrade the permission row and
    /// clear old input evidence. Regranting later must not resurrect "verified".
    #[test]
    fn accessibility_revocation_degrades_input_and_clears_evidence() {
        let capabilities = HelperCapabilities {
            input_injection: true,
            ..HelperCapabilities::p17a()
        };
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status
            .apply_welcome(&welcome_with(PROTOCOL_VERSION, capabilities))
            .unwrap();
        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        status.record_input_accepted();
        assert_eq!(
            status
                .report()
                .entry(AppCapability::InputInjection)
                .unwrap()
                .status,
            CapabilityStatus::Ready { verified: true }
        );

        status.record_helper_error(HelperErrorCode::AccessibilityNotGranted);
        assert_eq!(
            status.permissions().accessibility,
            PermissionStatus::NotDetermined
        );
        assert!(!status.evidence().input_accepted);
        assert_eq!(
            status
                .report()
                .entry(AppCapability::InputInjection)
                .unwrap()
                .status,
            CapabilityStatus::Unavailable(Limitation::AccessibilityNotGranted)
        );

        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        assert_eq!(
            status
                .report()
                .entry(AppCapability::InputInjection)
                .unwrap()
                .status,
            CapabilityStatus::Ready { verified: false },
            "old evidence must not survive a revocation"
        );
    }

    /// Screen recording permission alone must not enable capture when the
    /// handshake did not declare `window_capture`. This is the fail-closed gate
    /// for both the report row and the evidence recorder.
    #[test]
    fn undeclared_window_capture_blocks_capture_even_when_granted() {
        let capabilities = HelperCapabilities {
            window_capture: false,
            ..HelperCapabilities::p17a()
        };
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status
            .apply_welcome(&welcome_with(PROTOCOL_VERSION, capabilities))
            .unwrap();
        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        let report = status.report();
        assert_eq!(
            report
                .entry(AppCapability::DetachedWindowCapture)
                .unwrap()
                .status,
            CapabilityStatus::Unavailable(Limitation::CapabilityNotDeclared)
        );
        assert_eq!(
            report.entry(AppCapability::DialogWindows).unwrap().status,
            CapabilityStatus::Unavailable(Limitation::CapabilityNotDeclared)
        );
        assert_eq!(report.readiness, Readiness::Degraded);
        assert!(
            report
                .entry(AppCapability::AppCatalog)
                .unwrap()
                .status
                .is_usable()
        );
        assert_eq!(
            status
                .record_capture_started(window(), &capture_started())
                .unwrap_err(),
            StatusError::CapabilityNotDeclared
        );
        assert!(!status.evidence().capture_started);
    }

    /// Catalog, icons and focus have their own flags; a false flag closes only
    /// that row, while capture with a granted permission stays available.
    #[test]
    fn undeclared_catalog_icons_and_focus_are_closed_individually() {
        let capabilities = HelperCapabilities {
            app_catalog: false,
            icons: false,
            window_focus: false,
            ..HelperCapabilities::p17a()
        };
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status
            .apply_welcome(&welcome_with(PROTOCOL_VERSION, capabilities))
            .unwrap();
        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        let report = status.report();
        for capability in [
            AppCapability::AppCatalog,
            AppCapability::Icons,
            AppCapability::WindowFocus,
        ] {
            assert_eq!(
                report.entry(capability).unwrap().status,
                CapabilityStatus::Unavailable(Limitation::CapabilityNotDeclared),
                "{capability:?}"
            );
        }
        assert_eq!(
            report
                .entry(AppCapability::DetachedWindowCapture)
                .unwrap()
                .status,
            CapabilityStatus::Ready { verified: false }
        );
        assert_eq!(report.readiness, Readiness::Degraded);
        assert_eq!(
            status
                .record_catalog_loaded(&HelperResponse::Apps {
                    request_id: RequestId::new(2).unwrap(),
                    apps: Vec::new(),
                    truncated: false,
                })
                .unwrap_err(),
            StatusError::CapabilityNotDeclared
        );
    }

    /// A helper that declares nothing must leave every declared capability
    /// closed; only quick launch (no capability bit) remains structurally usable.
    #[test]
    fn empty_capabilities_close_every_declared_row() {
        let capabilities = HelperCapabilities {
            app_catalog: false,
            icons: false,
            window_capture: false,
            window_focus: false,
            input_injection: false,
        };
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status
            .apply_welcome(&welcome_with(PROTOCOL_VERSION, capabilities))
            .unwrap();
        status
            .apply_permissions(&permissions(
                PermissionStatus::Granted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        let report = status.report();
        for capability in [
            AppCapability::AppCatalog,
            AppCapability::Icons,
            AppCapability::WindowFocus,
            AppCapability::DetachedWindowCapture,
            AppCapability::DialogWindows,
        ] {
            assert_eq!(
                report.entry(capability).unwrap().status,
                CapabilityStatus::Unavailable(Limitation::CapabilityNotDeclared),
                "{capability:?}"
            );
        }
        assert_eq!(
            report.entry(AppCapability::QuickLaunch).unwrap().status,
            CapabilityStatus::Ready { verified: false }
        );
        assert_eq!(
            report.entry(AppCapability::InputInjection).unwrap().status,
            CapabilityStatus::Unavailable(Limitation::CapabilityNotDeclared)
        );
        assert_eq!(report.readiness, Readiness::Degraded);
    }

    /// Declared capture still needs the permission; capability and permission
    /// are independent gates, both required.
    #[test]
    fn declared_capture_still_requires_permission() {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status.apply_welcome(&welcome(PROTOCOL_VERSION)).unwrap();
        status
            .apply_permissions(&permissions(
                PermissionStatus::Denied,
                PermissionStatus::Granted,
            ))
            .unwrap();
        assert_eq!(
            status
                .record_capture_started(window(), &capture_started())
                .unwrap_err(),
            StatusError::PermissionNotGranted
        );
        assert_eq!(status.report().readiness, Readiness::Degraded);
    }

    /// A declared capture with granted permission is still unverified until a
    /// frame arrives; the capability bit must not be used as evidence.
    #[test]
    fn declared_and_granted_is_still_unverified_before_frames() {
        let status = ready_status();
        assert_eq!(status.report().readiness, Readiness::AvailableUnverified);
    }

    /// A non-macOS host must never present a single-window capability. This is
    /// the guard against reading this P17a work as cross-platform support.
    #[test]
    fn non_macos_host_blocks_every_capability() {
        for platform in [
            HostPlatform::Windows,
            HostPlatform::Linux,
            HostPlatform::Other,
        ] {
            let report = HostStatus::new(platform).report();
            assert_eq!(report.readiness, Readiness::Unavailable);
            assert!(report.entries.iter().all(|entry| matches!(
                entry.status,
                CapabilityStatus::Unavailable(Limitation::UnsupportedHost)
            )));
            assert!(report.entries.iter().all(|entry| entry.action.is_some()));
        }
    }

    /// Without a helper nothing is usable, including catalog and quick launch;
    /// an empty status page must not look like a working feature.
    #[test]
    fn missing_helper_blocks_the_whole_feature() {
        let report = HostStatus::new(HostPlatform::MacOs).report();
        assert_eq!(report.readiness, Readiness::Unavailable);
        assert!(report.entries.iter().all(|entry| {
            entry.status == CapabilityStatus::Unavailable(Limitation::HelperMissing)
        }));
    }

    /// A version mismatch is recorded and blocks the feature; the helper's
    /// newer protocol is not interpreted with v1 assumptions.
    #[test]
    fn protocol_mismatch_is_reported_not_tolerated() {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status
            .apply_welcome(&welcome(PROTOCOL_VERSION + 1))
            .unwrap();
        assert_eq!(
            status.helper(),
            &HelperState::Incompatible {
                reported: PROTOCOL_VERSION + 1
            }
        );
        let report = status.report();
        assert_eq!(report.readiness, Readiness::Unavailable);
        assert!(report.entries.iter().all(|entry| {
            entry.status == CapabilityStatus::Unavailable(Limitation::HelperIncompatible)
        }));
    }

    /// A welcome alone opens the gates but does not verify anything: no capture
    /// has happened yet, so the overall state stays "available, unverified".
    #[test]
    fn handshake_alone_is_unverified() {
        let report = ready_status().report();
        assert_eq!(report.readiness, Readiness::AvailableUnverified);
        assert_eq!(
            report
                .entry(AppCapability::DetachedWindowCapture)
                .unwrap()
                .status,
            CapabilityStatus::Ready { verified: false }
        );
    }

    /// Screen recording denial must degrade only capture; catalog, icons,
    /// quick launch and focus remain offered.
    #[test]
    fn permission_denial_degrades_capture_only() {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status.apply_welcome(&welcome(PROTOCOL_VERSION)).unwrap();
        status
            .apply_permissions(&permissions(
                PermissionStatus::NotDetermined,
                PermissionStatus::Denied,
            ))
            .unwrap();
        let report = status.report();
        assert_eq!(report.readiness, Readiness::Degraded);
        for capability in [
            AppCapability::AppCatalog,
            AppCapability::Icons,
            AppCapability::QuickLaunch,
            AppCapability::WindowFocus,
        ] {
            assert!(
                report.entry(capability).unwrap().status.is_usable(),
                "{capability:?}"
            );
        }
        assert_eq!(
            report
                .entry(AppCapability::DetachedWindowCapture)
                .unwrap()
                .status,
            CapabilityStatus::Unavailable(Limitation::ScreenRecordingNotGranted)
        );
        assert!(
            report
                .entry(AppCapability::DetachedWindowCapture)
                .unwrap()
                .action
                .unwrap()
                .contains("屏幕录制")
        );
    }

    /// Restricted permission has a distinct, honest action (contact the
    /// administrator) instead of telling the user to grant something they
    /// cannot grant.
    #[test]
    fn restricted_permission_has_its_own_message() {
        let mut status = ready_status();
        status
            .apply_permissions(&permissions(
                PermissionStatus::Restricted,
                PermissionStatus::Granted,
            ))
            .unwrap();
        let report = status.report();
        let capture = report.entry(AppCapability::DetachedWindowCapture).unwrap();
        assert_eq!(
            capture.status,
            CapabilityStatus::Unavailable(Limitation::ScreenRecordingRestricted)
        );
        assert!(capture.action.unwrap().contains("管理员"));
    }

    /// Capture cannot be marked verified without the explicit permission, even
    /// if an adapter tries to record a start. This is the anti-optimism gate.
    #[test]
    fn capture_start_requires_ready_helper_and_granted_permission() {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        assert_eq!(
            status
                .record_capture_started(window(), &capture_started())
                .unwrap_err(),
            StatusError::HelperNotReady
        );
        status.apply_welcome(&welcome(PROTOCOL_VERSION)).unwrap();
        assert_eq!(
            status
                .record_capture_started(window(), &capture_started())
                .unwrap_err(),
            StatusError::PermissionNotGranted
        );
        assert!(!status.evidence().capture_started);
        assert_eq!(status.attempts(), 0);
    }

    /// Frames count only after a real start; a stray frame cannot promote the
    /// report to verified.
    #[test]
    fn frames_require_a_started_capture() {
        let mut status = ready_status();
        assert!(!status.record_frame_accepted());
        status
            .record_capture_started(window(), &capture_started())
            .unwrap();
        assert!(status.record_frame_accepted());
        assert_eq!(status.evidence().frames, 1);
        assert_eq!(status.report().readiness, Readiness::AvailableVerified);
    }

    /// A capture failure is recorded as a limitation even though permission
    /// remains granted; the UI then says "capture failed", not "permission".
    #[test]
    fn capture_failure_is_reported_separately_from_permission() {
        let mut status = ready_status();
        status.record_helper_error(HelperErrorCode::CaptureFailed);
        let report = status.report();
        assert_eq!(
            report
                .entry(AppCapability::DetachedWindowCapture)
                .unwrap()
                .status,
            CapabilityStatus::Unavailable(Limitation::CaptureFailed)
        );
        assert_eq!(
            status.permissions().screen_recording,
            PermissionStatus::Granted
        );
    }

    /// A screen-recording error downgrades the permission to "not confirmed"
    /// rather than leaving an optimistic "granted" from an earlier response.
    #[test]
    fn screen_recording_error_downgrades_permission() {
        let mut status = ready_status();
        status.record_helper_error(HelperErrorCode::ScreenRecordingNotGranted);
        assert_eq!(
            status.permissions().screen_recording,
            PermissionStatus::NotDetermined
        );
        assert_eq!(status.report().readiness, Readiness::Degraded);
    }

    /// The recorded window and the response window must be the same identity;
    /// otherwise the status would claim evidence for a different proxy.
    #[test]
    fn capture_start_requires_matching_window_identity() {
        let mut status = ready_status();
        let other = WindowRef::new(43, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        assert_eq!(
            status
                .record_capture_started(other, &capture_started())
                .unwrap_err(),
            StatusError::WindowMismatch
        );
        assert!(!status.evidence().capture_started);
    }

    /// With two active streams, closing one must not erase the evidence earned
    /// by the other; only the last close returns the feature to unverified.
    #[test]
    fn closing_one_of_two_streams_keeps_capture_evidence() {
        let mut status = ready_status();
        status
            .record_capture_started(window(), &capture_started())
            .unwrap();
        assert!(status.record_frame_accepted());
        let second_window =
            WindowRef::new(43, 901, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let second_response = HelperResponse::CaptureStarted {
            request_id: RequestId::new(4).unwrap(),
            stream_id: StreamId::new(2).unwrap(),
            generation: Generation::new(1).unwrap(),
            window: second_window.clone(),
            width: 800,
            height: 600,
        };
        status
            .record_capture_started(second_window, &second_response)
            .unwrap();
        assert!(status.record_frame_accepted());
        status.record_capture_closed();
        assert!(status.evidence().capture_started);
        assert_eq!(status.evidence().frames, 2);
        assert_eq!(status.report().readiness, Readiness::AvailableVerified);
        status.record_capture_closed();
        assert!(!status.evidence().capture_started);
        assert_eq!(status.report().readiness, Readiness::AvailableUnverified);
    }

    /// Single-window errors must not reset the global active-stream ledger or
    /// reject frames from another still-active stream; only the relay closes
    /// the affected stream with record_capture_closed.
    #[test]
    fn single_stream_error_does_not_clear_other_active_stream_evidence() {
        let mut status = ready_status();
        status
            .record_capture_started(window(), &capture_started())
            .unwrap();
        let second_window =
            WindowRef::new(43, 901, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let second_response = HelperResponse::CaptureStarted {
            request_id: RequestId::new(4).unwrap(),
            stream_id: StreamId::new(2).unwrap(),
            generation: Generation::new(1).unwrap(),
            window: second_window.clone(),
            width: 800,
            height: 600,
        };
        status
            .record_capture_started(second_window, &second_response)
            .unwrap();
        assert!(status.record_frame_accepted());
        for (offset, code) in [
            HelperErrorCode::WindowNotFound,
            HelperErrorCode::WindowIdentityMismatch,
            HelperErrorCode::CaptureFailed,
        ]
        .into_iter()
        .enumerate()
        {
            status.record_helper_error(code);
            assert!(status.evidence().capture_started, "{code:?}");
            assert_eq!(status.evidence().frames, 1 + offset as u64, "{code:?}");
            assert!(status.record_frame_accepted(), "{code:?}");
        }
        assert_eq!(status.report().readiness, Readiness::AvailableVerified);

        // Global permission errors still downgrade their permission and input
        // evidence, but do not erase the active capture ledger on their own.
        status.record_helper_error(HelperErrorCode::AccessibilityNotGranted);
        assert_eq!(
            status.permissions().accessibility,
            PermissionStatus::NotDetermined
        );
        assert!(status.evidence().capture_started);
        assert_eq!(status.evidence().frames, 4);
        status.record_capture_closed();
        assert!(status.evidence().capture_started);
        status.record_capture_closed();
        assert!(!status.evidence().capture_started);
        assert_eq!(status.evidence().frames, 0);
    }

    /// Closing the proxy clears capture evidence while keeping attempt history;
    /// reopening must earn a new first frame.
    #[test]
    fn closing_capture_clears_evidence_but_keeps_attempts() {
        let mut status = ready_status();
        status
            .record_capture_started(window(), &capture_started())
            .unwrap();
        assert!(status.record_frame_accepted());
        status.record_capture_closed();
        assert!(!status.evidence().capture_started);
        assert_eq!(status.evidence().frames, 0);
        assert_eq!(status.attempts(), 1);
        assert_eq!(status.report().readiness, Readiness::AvailableUnverified);
        assert!(status.last_window().is_some());
    }

    /// A helper that does not declare input keeps the row closed; a permission
    /// can never open an undeclared capability.
    #[test]
    fn undeclared_input_is_unavailable() {
        let report = ready_status().report();
        let input = report.entry(AppCapability::InputInjection).unwrap();
        assert_eq!(
            input.status,
            CapabilityStatus::Unavailable(Limitation::CapabilityNotDeclared)
        );
        assert!(input.action.unwrap().contains("未在握手声明"));
    }

    /// Every fixed action is path-free and free of separators, so a future edit
    /// cannot leak a filesystem location through the status text.
    #[test]
    fn actions_do_not_contain_paths() {
        for limitation in [
            Limitation::UnsupportedHost,
            Limitation::HelperMissing,
            Limitation::HelperStarting,
            Limitation::HelperIncompatible,
            Limitation::HelperUnverified,
            Limitation::HelperDisconnected,
            Limitation::ScreenRecordingNotGranted,
            Limitation::ScreenRecordingRestricted,
            Limitation::ScreenRecordingUnknown,
            Limitation::AccessibilityNotGranted,
            Limitation::PlannedForP18,
            Limitation::CaptureFailed,
            Limitation::CapabilityNotDeclared,
        ] {
            let action = limitation.action();
            assert!(!action.is_empty());
            assert!(!action.contains('/'), "{action}");
            assert!(!action.contains('\\'), "{action}");
            assert!(!action.contains(':'), "{action}");
            assert!(!action.contains('\n'), "{action}");
        }
    }

    /// Wrong response types are rejected rather than mutating status, so a
    /// response mismatched by a request-id bug cannot corrupt the report.
    #[test]
    fn mismatched_response_types_are_rejected() {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        let pong = HelperResponse::Pong {
            request_id: RequestId::new(9).unwrap(),
        };
        assert_eq!(
            status.apply_welcome(&pong).unwrap_err(),
            StatusError::UnexpectedResponse
        );
        assert_eq!(
            status.record_capture_started(window(), &pong).unwrap_err(),
            StatusError::UnexpectedResponse
        );
        assert_eq!(status.helper(), &HelperState::Missing);
    }

    /// Icon responses must be PNG; the status layer delegates that validation
    /// to the protocol type, and only a valid response marks icons verified.
    #[test]
    fn valid_icon_response_marks_icons_verified() {
        let mut status = ready_status();
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13_u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&32_u32.to_be_bytes());
        png.extend_from_slice(&32_u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend_from_slice(&[0, 0, 0, 0]);
        let response = HelperResponse::Icon {
            request_id: RequestId::new(5).unwrap(),
            bundle_id: BundleId::parse("com.apple.Safari").unwrap(),
            width: 32,
            height: 32,
            png: IconBytes::new(png).unwrap(),
        };
        status.record_icon_loaded(&response).unwrap();
        assert_eq!(
            status.report().entry(AppCapability::Icons).unwrap().status,
            CapabilityStatus::Ready { verified: true }
        );
    }

    /// Confirmed launch and focus are separate evidence; one does not imply the
    /// other, so the two rows stay independent.
    #[test]
    fn launch_and_focus_evidence_are_independent() {
        let mut status = ready_status();
        let open = HelperResponse::OpenResult {
            request_id: RequestId::new(6).unwrap(),
            bundle_id: BundleId::parse("com.apple.Safari").unwrap(),
            mode: OpenMode::DetachedWindow,
            outcome: OpenOutcome::ActivatedExisting,
            window: Some(window()),
        };
        status.record_open_result(&open).unwrap();
        let report = status.report();
        assert_eq!(
            report.entry(AppCapability::QuickLaunch).unwrap().status,
            CapabilityStatus::Ready { verified: true }
        );
        assert_eq!(
            report.entry(AppCapability::WindowFocus).unwrap().status,
            CapabilityStatus::Ready { verified: false }
        );
    }
}
