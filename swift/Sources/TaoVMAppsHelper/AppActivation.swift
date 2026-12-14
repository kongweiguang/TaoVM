// @author kongweiguang

// Launch, activate and focus.
//
// Two user intents share one path: quick launch puts the app in the guest
// desktop, detached window will be followed by a capture request from the host.
// The helper never decides to capture; it only reports what happened and which
// window is available.
//
// A running app is always activated instead of being launched again. This is the
// P19 "do not create a duplicate process" rule, implemented at the helper
// boundary as well as in the Rust launch plan.

import AppKit
import Dispatch

enum AppActivationError: Error {
    case notFound
    case failed
}

struct ActivationResult {
    let outcome: String
    let window: WindowRefWire?
}

enum AppActivationService {
    /// Launch or activate an app by bundle id.
    ///
    /// `focus_existing` only affects whether a running instance is brought to
    /// the front; it never causes a second launch. Window discovery is repeated
    /// after activation because the window server may need a moment to expose a
    /// newly created window; a nil window is a valid "launched, not yet visible"
    /// result, not an error.
    static func open(bundleID: String, mode: String, focusExisting: Bool) throws -> ActivationResult {
        guard BundleIdentifier.isValid(bundleID) else {
            throw AppActivationError.notFound
        }
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) else {
            throw AppActivationError.notFound
        }

        let running = NSRunningApplication
            .runningApplications(withBundleIdentifier: bundleID)
            .filter { !$0.isTerminated }
        if let app = running.first {
            let activated = focusExisting ? activate(app) : false
            let outcome = activated ? OpenWire.activatedExisting : OpenWire.alreadyRunning
            return ActivationResult(
                outcome: outcome,
                window: AppCatalogService.mainWindow(bundleID: bundleID)
            )
        }

        let box = LaunchErrorBox()
        let semaphore = DispatchSemaphore(value: 0)
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = true
        NSWorkspace.shared.openApplication(
            at: url,
            configuration: configuration
        ) { _, error in
            box.record(error)
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 5) == .success else {
            throw AppActivationError.failed
        }
        if box.failure() != nil {
            throw AppActivationError.failed
        }
        return ActivationResult(
            outcome: OpenWire.launched,
            window: AppCatalogService.mainWindow(bundleID: bundleID)
        )
    }

    /// Bring a strictly identified window's app to the front.
    ///
    /// The window lookup validates window id + pid + bundle id first; only then
    /// is the owning process activated. `shouldProceed` is checked immediately
    /// before activation so a focus token invalidated during the synchronous
    /// lookup cannot still cause an activation side effect by this request.
    static func focus(_ ref: WindowRefWire, shouldProceed: () -> Bool = { true }) -> Bool {
        guard shouldProceed() else {
            return false
        }
        guard BundleIdentifier.isValid(ref.bundle_id),
              WindowLookup.find(
                  windowID: ref.window_id,
                  bundleID: ref.bundle_id,
                  ownerPID: ref.owner_pid
              ) != nil
        else {
            return false
        }
        guard shouldProceed() else {
            return false
        }
        guard let app = NSRunningApplication(processIdentifier: pid_t(ref.owner_pid)),
              app.bundleIdentifier?.caseInsensitiveCompare(ref.bundle_id) == .orderedSame
        else {
            return false
        }
        guard shouldProceed() else {
            return false
        }
        return activate(app)
    }

    /// Activate without launching. macOS 14 uses cooperative activation from the
    /// current process; the deprecated options-based call is kept as a fallback
    /// for hosts configured below the package's deployment target.
    private static func activate(_ app: NSRunningApplication) -> Bool {
        if #available(macOS 14.0, *) {
            return app.activate(from: NSRunningApplication.current, options: [.activateAllWindows])
        }
        return app.activate(options: [.activateAllWindows])
    }
}

/// Small thread-safe box for the single launch error, so the escaping
/// completion handler does not race a captured local variable.
final class LaunchErrorBox: @unchecked Sendable {
    private let lock = NSLock()
    private var error: Error?

    /// Store the completion error; the latest completion wins.
    func record(_ error: Error?) {
        lock.lock()
        self.error = error
        lock.unlock()
    }

    /// Read the recorded error, if any.
    func failure() -> Error? {
        lock.lock()
        defer { lock.unlock() }
        return error
    }
}
