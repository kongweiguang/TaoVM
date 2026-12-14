// @author kongweiguang

// Read-only permission state.
//
// The helper never calls `CGRequestScreenCaptureAccess` or
// `AXIsProcessTrustedWithOptions`: requesting, prompting or resetting TCC is the
// user's action in System Settings, not something this process may do on their
// behalf. `CGPreflightScreenCaptureAccess` cannot distinguish "never asked" from
// "denied", so a false result is reported as `not_determined`, which is the
// honest answer and still blocks capture.

import ApplicationServices
import CoreGraphics
import Foundation

enum PermissionState: String {
    case granted
    case denied
    case notDetermined = "not_determined"
    case restricted
    case unknown
}

struct PermissionSnapshot {
    let screenRecording: PermissionState
    let accessibility: PermissionState

    /// Read the current state without prompting.
    static func read() -> PermissionSnapshot {
        let screen = CGPreflightScreenCaptureAccess()
            ? PermissionState.granted
            : PermissionState.notDetermined
        let accessibility = AXIsProcessTrusted()
            ? PermissionState.granted
            : PermissionState.notDetermined
        return PermissionSnapshot(screenRecording: screen, accessibility: accessibility)
    }
}
