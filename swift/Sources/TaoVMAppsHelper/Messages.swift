// @author kongweiguang

// Control message shapes. Property names are the wire names from the Rust
// contract (`snake_case`), intentionally not Swift style: the protocol is the
// source of truth and a rename must be a protocol change, not a cosmetic one.
//
// No message carries a filesystem path, a window title or free-form text. Errors
// use fixed codes, so helper output cannot leak guest content into host logs.

import Foundation

// MARK: - Inbound

struct InboundEnvelope: Decodable {
    let type: String
}

struct RequestIdOnly: Decodable {
    let request_id: UInt64?
}

struct HelloRequest: Decodable {
    let protocol_version: UInt16
    let request_id: UInt64
}

struct ListAppsRequest: Decodable {
    let request_id: UInt64
    let limit: UInt16
}

struct ListWindowsRequest: Decodable {
    let request_id: UInt64
    let bundle_id: String
}

struct IconRequest: Decodable {
    let request_id: UInt64
    let bundle_id: String
    let size: UInt16
}

struct PermissionsRequest: Decodable {
    let request_id: UInt64
}

struct OpenAppRequest: Decodable {
    let request_id: UInt64
    let bundle_id: String
    let mode: String
    let focus_existing: Bool
}

struct StartCaptureRequest: Decodable {
    let request_id: UInt64
    let stream_id: UInt64
    let generation: UInt64
    let window: WindowRefWire
    let budget: BudgetWire
}

struct StopCaptureRequest: Decodable {
    let request_id: UInt64
    let stream_id: UInt64
}

struct FocusWindowRequest: Decodable {
    let request_id: UInt64
    let stream_id: UInt64
    let window: WindowRefWire
}

struct InputRequest: Decodable {
    let request_id: UInt64
    let session_generation: UInt64
    let stream_id: UInt64
    let window: WindowRefWire
    let event: InputEventWire
}

struct ReleaseInputRequest: Decodable {
    let request_id: UInt64
    let session_generation: UInt64
    let stream_id: UInt64
    let window: WindowRefWire
}

struct PingRequest: Decodable {
    let request_id: UInt64
}

struct ShutdownRequest: Decodable {
    let request_id: UInt64
}

// MARK: - Shared value types

struct WindowRefWire: Codable, Equatable {
    let window_id: UInt64
    let owner_pid: UInt32
    let bundle_id: String
}

struct BudgetWire: Decodable {
    let max_width: UInt32
    let max_height: UInt32
    let max_fps: UInt32
    let max_bytes_per_frame: UInt32
    let max_bytes_per_second: UInt32
}

/// One decoded input event. The fields are optional because Rust emits only the
/// fields for the selected `type`; the controller validates the combination
/// instead of treating missing values as zero.
struct InputEventWire: Decodable {
    let type: String
    let x: Double?
    let y: Double?
    let button: String?
    let pressed: Bool?
    let delta_x: Double?
    let delta_y: Double?
    let key: String?
    let modifiers: ModifiersWire?
    let text: String?
}

/// Modifier flags attached to one key event.
struct ModifiersWire: Decodable {
    let control: Bool
    let alt: Bool
    let shift: Bool
    let platform: Bool
    let `function`: Bool
}

struct HelperCapabilitiesWire: Encodable {
    let app_catalog: Bool
    let icons: Bool
    let window_capture: Bool
    let window_focus: Bool
    let input_injection: Bool

    /// P17a implements catalog, icons, single-window capture and focus only.
    /// Input injection is false so the host cannot route keystrokes here.
    static let p17a = HelperCapabilitiesWire(
        app_catalog: true,
        icons: true,
        window_capture: true,
        window_focus: true,
        input_injection: false
    )

    /// P18 declares bounded input. The declaration is not a permission: the
    /// controller still requires Accessibility, a frontmost target window and a
    /// frame/焦点 hand-off from the host before posting anything.
    static let p18 = HelperCapabilitiesWire(
        app_catalog: true,
        icons: true,
        window_capture: true,
        window_focus: true,
        input_injection: true
    )
}

// MARK: - Outbound

struct AppRow: Encodable {
    let bundle_id: String
    let display_name: String
    let is_running: Bool
    let window_count: UInt16
}

struct WelcomeMessage: Encodable {
    let type = "welcome"
    let request_id: UInt64
    let protocol_version: UInt16
    let helper_version: String
    let capabilities: HelperCapabilitiesWire
}

struct AppsMessage: Encodable {
    let type = "apps"
    let request_id: UInt64
    let apps: [AppRow]
    let truncated: Bool
}

struct WindowsMessage: Encodable {
    let type = "windows"
    let request_id: UInt64
    let bundle_id: String
    let windows: [WindowRefWire]
}

struct IconMessage: Encodable {
    let type = "icon"
    let request_id: UInt64
    let bundle_id: String
    let width: UInt16
    let height: UInt16
    let png: String
}

struct PermissionMessage: Encodable {
    let type = "permission_report"
    let request_id: UInt64
    let screen_recording: String
    let accessibility: String
}

struct OpenResultMessage: Encodable {
    let type = "open_result"
    let request_id: UInt64
    let bundle_id: String
    let mode: String
    let outcome: String
    let window: WindowRefWire?
}

struct CaptureStartedMessage: Encodable {
    let type = "capture_started"
    let request_id: UInt64
    let stream_id: UInt64
    let generation: UInt64
    let window: WindowRefWire
    let width: UInt32
    let height: UInt32
}

struct CaptureStoppedMessage: Encodable {
    let type = "capture_stopped"
    let request_id: UInt64
    let stream_id: UInt64
}

struct FocusResultMessage: Encodable {
    let type = "focus_result"
    let request_id: UInt64
    let stream_id: UInt64
    let window: WindowRefWire
    let focused: Bool
}

struct InputResultMessage: Encodable {
    let type = "input_result"
    let request_id: UInt64
    let accepted: Bool
}

struct PongMessage: Encodable {
    let type = "pong"
    let request_id: UInt64
}

struct ByeMessage: Encodable {
    let type = "bye"
    let request_id: UInt64
}

struct ErrorMessage: Encodable {
    let type = "error"
    let request_id: UInt64?
    let stream_id: UInt64?
    let code: String
    let stage: String
}

// MARK: - Fixed codes

/// Stable codes mirrored by `HelperErrorCode` in Rust.
enum HelperErrorCode {
    static let unsupportedVersion = "unsupported_version"
    static let badRequest = "bad_request"
    static let appNotFound = "app_not_found"
    static let launchFailed = "launch_failed"
    static let windowNotFound = "window_not_found"
    static let windowIdentityMismatch = "window_identity_mismatch"
    static let screenRecordingNotGranted = "screen_recording_not_granted"
    static let accessibilityNotGranted = "accessibility_not_granted"
    static let captureFailed = "capture_failed"
    static let streamLimit = "stream_limit"
    static let frameBudgetUnsupported = "frame_budget_unsupported"
    static let frameTooLarge = "frame_too_large"
    static let unsupportedRequest = "unsupported_request"
    static let inputNotFocused = "input_not_focused"
    static let internalFailure = "internal"
    static let shuttingDown = "shutting_down"
}

/// Stable stage names mirrored by `HelperStage` in Rust.
enum HelperStage {
    static let handshake = "handshake"
    static let catalog = "catalog"
    static let icon = "icon"
    static let permissions = "permissions"
    static let launch = "launch"
    static let capture = "capture"
    static let focus = "focus"
    static let input = "input"
    static let shutdown = "shutdown"
}

/// Permission wire names mirrored by `PermissionStatus` in Rust.
enum PermissionWire {
    static let granted = "granted"
    static let denied = "denied"
    static let notDetermined = "not_determined"
    static let restricted = "restricted"
    static let unknown = "unknown"
}

/// Open modes and outcomes mirrored by the Rust enums.
enum OpenWire {
    static let quickLaunch = "quick_launch"
    static let detachedWindow = "detached_window"
    static let launched = "launched"
    static let activatedExisting = "activated_existing"
    static let alreadyRunning = "already_running"
    static let attachedWindow = "attached_window"
}
