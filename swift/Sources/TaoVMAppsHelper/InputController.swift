// @author kongweiguang

// Bounded input injection for a strictly identified guest window.
//
// Why this is a separate controller:
// - The helper only posts OS events after checking Accessibility, the current
//   session generation, the window identity and that the owning app is actually
//   frontmost. A stale coordinate or a background window must become a stable
//   error, not a click into whatever happens to be under the cursor.
// - Held keys/buttons are tracked so blur, close, release and EOF can synthesize
//   the matching releases. A guest left with Shift down is a real defect.
// - Text is inserted as already-composed UTF-16 text, never replayed as a key
//   sequence. The host IME owns composition; sending letters would produce the
//   pinyin that was never typed.
//
// No path, command or window title is accepted. The key map is a fixed table;
// an unknown key name is rejected instead of guessed.

import AppKit
import ApplicationServices
import CoreGraphics
import Foundation

/// Stable input failure. Codes mirror `HelperErrorCode` in the Rust protocol.
enum InputError: Error {
    case accessibilityNotGranted
    case windowNotFound
    case windowIdentityMismatch
    case notFocused
    case invalidEvent
    case staleGeneration
    case staleInput
    case unsupportedKey

    /// Wire code for this failure.
    var code: String {
        switch self {
        case .accessibilityNotGranted:
            return HelperErrorCode.accessibilityNotGranted
        case .windowNotFound:
            return HelperErrorCode.windowNotFound
        case .windowIdentityMismatch:
            return HelperErrorCode.windowIdentityMismatch
        case .notFocused:
            return HelperErrorCode.inputNotFocused
        case .invalidEvent, .staleGeneration:
            return HelperErrorCode.badRequest
        case .staleInput:
            return HelperErrorCode.inputNotFocused
        case .unsupportedKey:
            return HelperErrorCode.unsupportedRequest
        }
    }
}

/// One held key remembers the flags of its press so a synthetic release
/// describes the same chord the guest observed.
private struct HeldKey {
    let code: CGKeyCode
    let flags: CGEventFlags
}

/// Input state for one helper process.
///
/// Input AX queries run on the bounded input worker queue, never on controlQueue;
/// `releaseAll`/`invalidate` advance `invalidationEpoch` under `lock` and post
/// releases while holding it, while `apply` re-checks the epoch and active
/// target under the same lock immediately before any CGEvent post. A release or
/// focus invalidation therefore either happens before an input commits (which
/// then drops as stale) or after it (which then releases its held state).
final class InputController: @unchecked Sendable {
    private let lock = NSLock()
    private let source = CGEventSource(stateID: .hidSystemState)
    private var invalidationEpoch: UInt64 = 0
    private var generation: UInt64 = 0
    private var heldKeys: [CGKeyCode: HeldKey] = [:]
    private var heldButtons: [String: CGPoint] = [:]
    private var lastPoint: CGPoint = .zero
    /// Exact stream/window pair the host explicitly focused. Input for any other
    /// stream (including a background window of the same app) is refused.
    private var activeStream: UInt64?
    private var activeWindow: WindowRefWire?

    /// Snapshot the invalidation epoch when an input job is enqueued. A later
    /// release/stop/focus invalidation advances it so that job becomes stale.
    func currentEpoch() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return invalidationEpoch
    }

    /// Advance the input epoch without synthesizing releases. Called when a new
    /// focus request starts so queued events for the previous target are dropped.
    func invalidate() {
        lock.lock()
        invalidationEpoch &+= 1
        lock.unlock()
    }

    /// Whether an input job captured at `token` may still run/post.
    func isEpochCurrent(_ token: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return token == invalidationEpoch
    }

    /// Throw a stable stale error unless this job still owns the current epoch.
    private func requireCurrent(_ token: UInt64) throws {
        guard isEpochCurrent(token) else {
            throw InputError.staleInput
        }
    }

    /// Check the active stream/window target under lock (caller holds `lock`).
    private func targetMatchesLocked(window: WindowRefWire, streamID: UInt64) -> Bool {
        guard activeStream == streamID, let activeWindow else {
            return false
        }
        return activeWindow.window_id == window.window_id
            && activeWindow.owner_pid == window.owner_pid
            && activeWindow.bundle_id.caseInsensitiveCompare(window.bundle_id) == .orderedSame
    }

    /// Quick controlQueue check whether input for this stream/window could be
    /// accepted right now. Unfocused/background targets are rejected before a
    /// pipeline is created, so one hung window cannot accumulate jobs for other
    /// windows or for arbitrary stream ids.
    func matchesActiveTarget(window: WindowRefWire, streamID: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return targetMatchesLocked(window: window, streamID: streamID)
    }

    /// Apply one event after identity, permission and focus checks.
    ///
    /// All AX/TCC queries happen outside `lock` and on the input worker queue;
    /// the epoch and active target are re-checked under `lock` immediately before
    /// posting so a release/focus invalidation cannot race the side effect. A
    /// rejected/stale event never mutates held state.
    func apply(
        event: InputEventWire,
        window: WindowRefWire,
        streamID: UInt64,
        generation: UInt64,
        token: UInt64
    ) throws -> Bool {
        try requireCurrent(token)
        guard AXIsProcessTrusted() else {
            throw InputError.accessibilityNotGranted
        }
        try requireCurrent(token)
        guard generation > 0, streamID > 0 else {
            throw InputError.invalidEvent
        }
        lock.lock()
        if token != invalidationEpoch {
            lock.unlock()
            throw InputError.staleInput
        }
        if generation < self.generation {
            lock.unlock()
            throw InputError.staleGeneration
        }
        self.generation = generation
        let matchesTarget = targetMatchesLocked(window: window, streamID: streamID)
        lock.unlock()
        guard matchesTarget else {
            throw InputError.notFocused
        }

        guard let info = WindowLookup.find(
            windowID: window.window_id,
            bundleID: window.bundle_id,
            ownerPID: window.owner_pid
        ) else {
            throw InputError.windowNotFound
        }
        try requireCurrent(token)
        guard info.ref.window_id == window.window_id,
              info.ref.owner_pid == window.owner_pid,
              info.ref.bundle_id.caseInsensitiveCompare(window.bundle_id) == .orderedSame
        else {
            throw InputError.windowIdentityMismatch
        }
        guard isFrontmost(pid: window.owner_pid, bundleID: window.bundle_id) else {
            // Do not post into a background app. The host will release focus and
            // the user can click the proxy again after activation.
            throw InputError.notFocused
        }
        try requireCurrent(token)
        guard WindowLookup.isKeyWindow(
            windowID: window.window_id,
            bundleID: window.bundle_id,
            ownerPID: window.owner_pid
        ) else {
            // Same app, different window: W2 must not receive W1's input.
            throw InputError.notFocused
        }
        try requireCurrent(token)

        lock.lock()
        defer { lock.unlock() }
        guard token == invalidationEpoch else {
            throw InputError.staleInput
        }
        guard targetMatchesLocked(window: window, streamID: streamID) else {
            throw InputError.notFocused
        }

        switch event.type {
        case "pointer_move":
            guard let x = event.x, let y = event.y else {
                throw InputError.invalidEvent
            }
            let point = self.pointLocked(x: x, y: y, window: info)
            postMouse(type: .mouseMoved, point: point, button: .left, buttonNumber: 0)
        case "pointer_button":
            guard let button = event.button, let pressed = event.pressed else {
                throw InputError.invalidEvent
            }
            let point = lastPoint == .zero
                ? CGPoint(x: info.x + info.width / 2, y: info.y + info.height / 2)
                : lastPoint
            switch button {
            case "left":
                postMouse(
                    type: pressed ? .leftMouseDown : .leftMouseUp,
                    point: point,
                    button: .left,
                    buttonNumber: 0
                )
            case "right":
                postMouse(
                    type: pressed ? .rightMouseDown : .rightMouseUp,
                    point: point,
                    button: .right,
                    buttonNumber: 1
                )
            case "middle":
                postMouse(
                    type: pressed ? .otherMouseDown : .otherMouseUp,
                    point: point,
                    button: .center,
                    buttonNumber: 2
                )
            default:
                throw InputError.invalidEvent
            }
            if pressed {
                heldButtons[button] = point
            } else {
                heldButtons.removeValue(forKey: button)
            }
        case "wheel":
            guard let deltaX = event.delta_x, let deltaY = event.delta_y else {
                throw InputError.invalidEvent
            }
            guard let wheel = CGEvent(
                scrollWheelEvent2Source: source,
                units: .pixel,
                wheelCount: 2,
                wheel1: clampWheel(deltaY),
                wheel2: clampWheel(-deltaX),
                wheel3: 0
            ) else {
                throw InputError.invalidEvent
            }
            wheel.location = lastPoint
            wheel.post(tap: .cghidEventTap)
        case "key":
            guard let key = event.key, let pressed = event.pressed else {
                throw InputError.invalidEvent
            }
            guard let code = InputKeymap.keyCode(for: key) else {
                throw InputError.unsupportedKey
            }
            let flags = flags(from: event.modifiers)
            let keyEvent = CGEvent(
                keyboardEventSource: source,
                virtualKey: code,
                keyDown: pressed
            )
            keyEvent?.flags = flags
            keyEvent?.post(tap: .cghidEventTap)
            if pressed {
                heldKeys[code] = HeldKey(code: code, flags: flags)
            } else {
                heldKeys.removeValue(forKey: code)
            }
        case "text":
            guard let text = event.text,
                  !text.isEmpty,
                  text.count <= 1024,
                  !text.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
            else {
                throw InputError.invalidEvent
            }
            try postTextLocked(text)
        default:
            throw InputError.invalidEvent
        }
        return true
    }

    /// Release every held key/button and invalidate all older input jobs.
    /// Called on stop, release, blur, restart and EOF; idempotent and safe when
    /// Accessibility was revoked mid-session. Epoch update and release posts
    /// happen under `lock`, so an input commit cannot interleave between them.
    func releaseAll() {
        lock.lock()
        defer { lock.unlock() }
        invalidationEpoch &+= 1
        let keys = heldKeys
        let buttons = heldButtons
        heldKeys.removeAll()
        heldButtons.removeAll()

        for held in keys.values {
            let event = CGEvent(
                keyboardEventSource: source,
                virtualKey: held.code,
                keyDown: false
            )
            event?.flags = held.flags
            event?.post(tap: .cghidEventTap)
        }
        for (button, buttonPoint) in buttons {
            switch button {
            case "left":
                postMouse(type: .leftMouseUp, point: buttonPoint, button: .left, buttonNumber: 0)
            case "right":
                postMouse(type: .rightMouseUp, point: buttonPoint, button: .right, buttonNumber: 1)
            case "middle":
                postMouse(type: .otherMouseUp, point: buttonPoint, button: .center, buttonNumber: 2)
            default:
                break
            }
        }
    }

    /// Bind one stream/window as the only input target. Called only after the
    /// helper actually raised that window and confirmed it is key.
    func activate(window: WindowRefWire, streamID: UInt64) {
        lock.lock()
        activeStream = streamID
        activeWindow = window
        lock.unlock()
    }

    /// Drop the active target when its stream stops. Returns whether this stream
    /// was the active target, so stopping a background window does not release
    /// keys held by the foreground one.
    @discardableResult
    func deactivate(streamID: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard activeStream == streamID else {
            return false
        }
        activeStream = nil
        activeWindow = nil
        return true
    }

    /// Reset the remembered generation when the helper is about to restart. The
    /// next host session must present a fresh generation; stale events are refused.
    func reset() {
        releaseAll()
        lock.lock()
        generation = 0
        lastPoint = .zero
        activeStream = nil
        activeWindow = nil
        lock.unlock()
    }

    /// Map normalized coordinates into the window's global frame. Caller holds
    /// `lock`, so `lastPoint` stays consistent with the post/release ordering.
    private func pointLocked(x: Double, y: Double, window: WindowInfo) -> CGPoint {
        let clampedX = min(max(x, 0.0), 1.0)
        let clampedY = min(max(y, 0.0), 1.0)
        let point = CGPoint(
            x: window.x + CGFloat(clampedX) * window.width,
            y: window.y + CGFloat(clampedY) * window.height
        )
        lastPoint = point
        return point
    }

    /// Post one mouse event at a global point.
    private func postMouse(
        type: CGEventType,
        point: CGPoint,
        button: CGMouseButton,
        buttonNumber: Int64
    ) {
        guard let event = CGEvent(
            mouseEventSource: source,
            mouseType: type,
            mouseCursorPosition: point,
            mouseButton: button
        ) else {
            return
        }
        event.setIntegerValueField(.mouseEventButtonNumber, value: buttonNumber)
        event.post(tap: .cghidEventTap)
    }

    /// Insert already-composed text as unicode keyboard events. Chunks of 20
    /// UTF-16 units are the documented-safe size for `CGEventKeyboardSetUnicodeString`;
    /// a longer string is not a second key sequence, just more chunks of one commit.
    /// Caller holds `lock` and has already validated epoch/target, so the whole
    /// commit is atomic with respect to release/focus invalidation.
    private func postTextLocked(_ text: String) throws {
        let units = Array(text.utf16)
        var index = 0
        while index < units.count {
            let end = min(index + 20, units.count)
            let chunk = Array(units[index..<end])
            try chunk.withUnsafeBufferPointer { buffer in
                guard let base = buffer.baseAddress else {
                    throw InputError.invalidEvent
                }
                for pressed in [true, false] {
                    guard let event = CGEvent(
                        keyboardEventSource: source,
                        virtualKey: 0,
                        keyDown: pressed
                    ) else {
                        throw InputError.invalidEvent
                    }
                    event.keyboardSetUnicodeString(
                        stringLength: chunk.count,
                        unicodeString: base
                    )
                    event.flags = []
                    event.post(tap: .cghidEventTap)
                }
            }
            index = end
        }
    }

    /// Convert protocol modifiers to CoreGraphics flags. Platform is Command and
    /// is never folded into control.
    private func flags(from modifiers: ModifiersWire?) -> CGEventFlags {
        guard let modifiers else {
            return []
        }
        var flags: CGEventFlags = []
        if modifiers.control {
            flags.insert(.maskControl)
        }
        if modifiers.alt {
            flags.insert(.maskAlternate)
        }
        if modifiers.shift {
            flags.insert(.maskShift)
        }
        if modifiers.platform {
            flags.insert(.maskCommand)
        }
        if modifiers.function {
            flags.insert(.maskSecondaryFn)
        }
        return flags
    }

    /// Whether the target PID currently owns the frontmost application.
    private func isFrontmost(pid: UInt32, bundleID: String) -> Bool {
        guard let app = NSRunningApplication(processIdentifier: pid_t(pid)),
              app.bundleIdentifier?.caseInsensitiveCompare(bundleID) == .orderedSame
        else {
            return false
        }
        return NSWorkspace.shared.frontmostApplication?.processIdentifier == app.processIdentifier
    }

    /// Clamp a wheel delta to the 32-bit field without wrapping.
    private func clampWheel(_ value: Double) -> Int32 {
        let rounded = value.rounded()
        if rounded > 32_767 {
            return 32_767
        }
        if rounded < -32_768 {
            return -32_768
        }
        return Int32(rounded)
    }
}

/// Fixed key-name → macOS virtual keycode table.
///
/// Only normalized names the host can actually send are present. `cmd`/`command`
/// and `platform` map to the Command key; unknown names are rejected by the
/// caller. This is intentionally not a layout-aware translator: the guest
/// keyboard layout decides what a keycode produces, as it does for a real
/// keyboard.
enum InputKeymap {
    /// Map one normalized key name to a virtual keycode.
    static func keyCode(for key: String) -> CGKeyCode? {
        let normalized = key.lowercased()
        if let letter = letterCodes[normalized] {
            return letter
        }
        if let digit = digitCodes[normalized] {
            return digit
        }
        if let function = functionCodes[normalized] {
            return function
        }
        return namedCodes[normalized]
    }

    private static let letterCodes: [String: CGKeyCode] = [
        "a": 0, "b": 11, "c": 8, "d": 2, "e": 14, "f": 3, "g": 5, "h": 4,
        "i": 34, "j": 38, "k": 40, "l": 37, "m": 46, "n": 45, "o": 31, "p": 35,
        "q": 12, "r": 15, "s": 1, "t": 17, "u": 32, "v": 9, "w": 13, "x": 7,
        "y": 16, "z": 6,
    ]

    private static let digitCodes: [String: CGKeyCode] = [
        "0": 29, "1": 18, "2": 19, "3": 20, "4": 21,
        "5": 23, "6": 22, "7": 26, "8": 28, "9": 25,
    ]

    private static let functionCodes: [String: CGKeyCode] = [
        "f1": 122, "f2": 120, "f3": 99, "f4": 118, "f5": 96, "f6": 97,
        "f7": 98, "f8": 100, "f9": 101, "f10": 109, "f11": 103, "f12": 111,
    ]

    private static let namedCodes: [String: CGKeyCode] = [
        "return": 36,
        "enter": 36,
        "tab": 48,
        "space": 49,
        "backspace": 51,
        "delete": 51,
        "forward_delete": 117,
        "escape": 53,
        "esc": 53,
        "home": 115,
        "end": 119,
        "pageup": 116,
        "page_up": 116,
        "pagedown": 121,
        "page_down": 121,
        "left": 123,
        "right": 124,
        "down": 125,
        "up": 126,
        "minus": 27,
        "equal": 24,
        "left_bracket": 33,
        "right_bracket": 30,
        "backslash": 42,
        "semicolon": 41,
        "quote": 39,
        "comma": 43,
        "period": 47,
        "slash": 44,
        "grave": 50,
        "ctrl": 59,
        "control": 59,
        "alt": 58,
        "option": 58,
        "shift": 56,
        "cmd": 55,
        "command": 55,
        "platform": 55,
        "fn": 63,
        "function": 63,
    ]
}
