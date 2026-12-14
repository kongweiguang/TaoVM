// @author kongweiguang

// Single-window capture with ScreenCaptureKit.
//
// This is the only path allowed to produce a "single app window" proxy. If the
// window filter is unavailable, the identity does not match, or screen recording
// is not granted, the request fails with an explicit code. There is deliberately
// no fallback that crops the full desktop and calls it a single window: that
// would mix other apps' content into the proxy.
//
// Frames carry the window number, owning pid and generation in every header. The
// host re-checks those fields against its own session, so a recycled window
// number or a restarted helper cannot silently attach content to the wrong app.

import CoreMedia
import CoreVideo
import Dispatch
import Foundation
import ScreenCaptureKit

/// Why a capture request failed. Codes map one-to-one to the Rust error enum.
enum CaptureError: Error {
    case windowNotFound
    case identityMismatch
    case screenRecordingNotGranted
    case streamLimit
    case budgetUnsupported
    case failed

    /// Stable wire code for this failure.
    var code: String {
        switch self {
        case .windowNotFound:
            return HelperErrorCode.windowNotFound
        case .identityMismatch:
            return HelperErrorCode.windowIdentityMismatch
        case .screenRecordingNotGranted:
            return HelperErrorCode.screenRecordingNotGranted
        case .streamLimit:
            return HelperErrorCode.streamLimit
        case .budgetUnsupported:
            return HelperErrorCode.frameBudgetUnsupported
        case .failed:
            return HelperErrorCode.captureFailed
        }
    }
}

/// Validated geometry and rate ceiling for one stream.
struct CaptureBudget {
    let maxWidth: Int
    let maxHeight: Int
    let maxFPS: Int
    let maxFrameBytes: Int

    /// Convert the wire budget after rejecting every out-of-range field. The
    /// helper refuses the whole request instead of clamping, so host and helper
    /// cannot disagree about the real limits.
    static func from(_ wire: BudgetWire) -> CaptureBudget? {
        let width = Int(wire.max_width)
        let height = Int(wire.max_height)
        let fps = Int(wire.max_fps)
        let frameBytes = Int(wire.max_bytes_per_frame)
        let perSecond = Int(wire.max_bytes_per_second)
        guard (160...8192).contains(width),
              (160...8192).contains(height),
              (1...60).contains(fps),
              (64 * 1024...(32 * 1024 * 1024)).contains(frameBytes),
              perSecond >= frameBytes,
              perSecond <= 128 * 1024 * 1024
        else {
            return nil
        }
        return CaptureBudget(
            maxWidth: width,
            maxHeight: height,
            maxFPS: fps,
            maxFrameBytes: frameBytes
        )
    }
}

/// One active ScreenCaptureKit stream for one window.
///
/// The class is `@unchecked Sendable` because the control queue reads state such
/// as `active` while the capture queue writes frames; all mutable frame state is
/// guarded by `lock`, and the SCStream itself is only touched from its own
/// start/stop calls.
final class CaptureSession: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    private let streamID: UInt64
    private let generation: UInt64
    private let window: WindowRefWire
    private let budget: CaptureBudget
    private let channel: WireChannel
    private let frameQueue = DispatchQueue(label: "taovm.apps.frames", qos: .userInitiated)
    private let lock = NSLock()

    private var stream: SCStream?
    private var active = false
    /// True only after the runner has written `capture_started`. Frames that
    /// arrive before the response are dropped, so the host never sees a stream
    /// frame for a request it has not yet acknowledged.
    private var announced = false
    private var cancelled = false
    private var lastSendNanos: UInt64 = 0
    private var sequence: UInt64 = 0

    /// Store identity and channel; no capture starts until `start` succeeds.
    init(
        streamID: UInt64,
        generation: UInt64,
        window: WindowRefWire,
        budget: CaptureBudget,
        channel: WireChannel
    ) {
        self.streamID = streamID
        self.generation = generation
        self.window = window
        self.budget = budget
        self.channel = channel
    }

    /// Resolve the window, verify identity and screen-recording access, then
    /// start a desktop-independent window stream.
    ///
    /// The permission is re-checked here even though the host already asked for
    /// it: TCC can change between messages, and starting without the grant would
    /// produce an opaque failure later.
    func start() async throws -> (width: Int, height: Int) {
        guard CGPreflightScreenCaptureAccess() else {
            throw CaptureError.screenRecordingNotGranted
        }
        let content: SCShareableContent
        do {
            content = try await SCShareableContent.excludingDesktopWindows(
                false,
                onScreenWindowsOnly: true
            )
        } catch {
            throw Self.map(error)
        }
        guard let scWindow = content.windows.first(where: {
            UInt64($0.windowID) == window.window_id
        }) else {
            throw CaptureError.windowNotFound
        }
        guard let owning = scWindow.owningApplication,
              owning.bundleIdentifier?.caseInsensitiveCompare(window.bundle_id) == .orderedSame,
              UInt32(owning.processID) == window.owner_pid
        else {
            throw CaptureError.identityMismatch
        }
        guard let geometry = Self.geometry(for: scWindow, budget: budget) else {
            throw CaptureError.budgetUnsupported
        }
        let filter = SCContentFilter(desktopIndependentWindow: scWindow)
        let configuration = SCStreamConfiguration()
        configuration.width = geometry.width
        configuration.height = geometry.height
        configuration.minimumFrameInterval = CMTime(
            value: 1,
            timescale: CMTimeScale(budget.maxFPS)
        )
        configuration.pixelFormat = kCVPixelFormatType_32BGRA
        configuration.queueDepth = 2
        configuration.showsCursor = false

        let stream = SCStream(filter: filter, configuration: configuration, delegate: self)
        try stream.addStreamOutput(self, type: .screen, sampleHandlerQueue: frameQueue)
        // Enable before startCapture so a frame delivered immediately on the
        // sample queue is not dropped by a not-yet-flipped flag.
        lock.lock()
        active = true
        lastSendNanos = 0
        sequence = 0
        lock.unlock()
        do {
            try await stream.startCapture()
        } catch {
            lock.lock()
            active = false
            lock.unlock()
            throw Self.map(error)
        }
        lock.lock()
        let wasCancelled = cancelled
        lock.unlock()
        if wasCancelled {
            // The manager timed out while ScreenCaptureKit was still starting;
            // stop the late stream instead of leaking frames for an untracked id.
            try? await stream.stopCapture()
            try? stream.removeStreamOutput(self, type: .screen)
            lock.lock()
            active = false
            lock.unlock()
            throw CaptureError.failed
        }
        lock.lock()
        self.stream = stream
        let lateCancel = cancelled
        lock.unlock()
        if lateCancel {
            await stop()
            throw CaptureError.failed
        }
        return (geometry.width, geometry.height)
    }

    /// Stop capture and release the ScreenCaptureKit stream.
    ///
    /// This must stop whenever a stream exists, even if `active` is already
    /// false. The manager can time out before `start` assigns `self.stream`;
    /// that earlier `stop` sees nil and returns, then `start` assigns the late
    /// stream and calls `stop` again through its `cancelled` check. An
    /// `active`-based early return here would leak that late stream forever.
    func stop() async {
        lock.lock()
        cancelled = true
        active = false
        announced = false
        let stream = self.stream
        self.stream = nil
        lock.unlock()
        guard let stream else {
            return
        }
        try? await stream.stopCapture()
        try? stream.removeStreamOutput(self, type: .screen)
    }

    /// Enable frame output after `capture_started` has been written.
    func markAnnounced() {
        lock.lock()
        announced = true
        lock.unlock()
    }

    /// Mark a start that outlived the manager's timeout. `start` checks this
    /// after ScreenCaptureKit returns and stops the late stream itself, so a
    /// timed-out request can never leave an untracked stream capturing.
    func cancelIfPending() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }

    /// Marks the session inactive and notifies the host with the stream id, so
    /// the correct proxy can degrade instead of every window failing silently.
    func stream(_ stream: SCStream, didStopWithError error: Error) {
        lock.lock()
        let wasActive = active
        active = false
        lock.unlock()
        // An intentional stop clears `active` first; do not report that as a
        // spontaneous capture failure.
        guard wasActive else {
            return
        }
        let code = Self.map(error).code
        let message = ErrorMessage(
            request_id: nil,
            stream_id: streamID,
            code: code,
            stage: HelperStage.capture
        )
        try? channel.send(message)
    }

    /// Copy one BGRA frame, throttle it, and send it with the 64-byte header.
    ///
    /// Dropping a frame is normal (rate limit, wrong type, oversized buffer) and
    /// must not tear down the stream or spam the host. Only a write failure stops
    /// this session, because the protocol stream is then desynchronized.
    func stream(
        _ stream: SCStream,
        didOutputSampleBuffer sampleBuffer: CMSampleBuffer,
        of outputType: SCStreamOutputType
    ) {
        lock.lock()
        let isActive = active
        let isAnnounced = announced
        lock.unlock()
        guard isActive, isAnnounced, outputType == .screen else {
            return
        }
        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else {
            return
        }
        let width = CVPixelBufferGetWidth(pixelBuffer)
        let height = CVPixelBufferGetHeight(pixelBuffer)
        let sourceStride = CVPixelBufferGetBytesPerRow(pixelBuffer)
        let targetStride = width * 4
        guard width >= 2, height >= 2,
              width <= budget.maxWidth, height <= budget.maxHeight,
              targetStride * height <= budget.maxFrameBytes
        else {
            return
        }

        let now = DispatchTime.now().uptimeNanoseconds
        let minimumInterval = 1_000_000_000 / UInt64(max(budget.maxFPS, 1))
        lock.lock()
        if now &- lastSendNanos < minimumInterval {
            lock.unlock()
            return
        }
        lastSendNanos = now
        let frameSequence = sequence
        sequence &+= 1
        lock.unlock()

        guard CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly) == kCVReturnSuccess else {
            return
        }
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }
        guard let base = CVPixelBufferGetBaseAddress(pixelBuffer) else {
            return
        }

        var pixels = Data(count: targetStride * height)
        let copied = pixels.withUnsafeMutableBytes { raw -> Bool in
            guard let destination = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return false
            }
            let source = base.assumingMemoryBound(to: UInt8.self)
            if sourceStride == targetStride {
                destination.update(from: source, count: targetStride * height)
            } else {
                for row in 0..<height {
                    (destination + row * targetStride).update(
                        from: source + row * sourceStride,
                        count: targetStride
                    )
                }
            }
            return true
        }
        guard copied else {
            return
        }

        var header = Data(capacity: 64)
        header.appendUInt16BE(1) // frame version
        header.append(1) // BGRA8
        header.append(0) // flags reserved
        header.appendUInt64BE(generation)
        header.appendUInt64BE(streamID)
        header.appendUInt64BE(frameSequence)
        header.appendUInt64BE(window.window_id)
        header.appendUInt32BE(window.owner_pid)
        header.appendUInt32BE(UInt32(width))
        header.appendUInt32BE(UInt32(height))
        header.appendUInt32BE(UInt32(targetStride))
        header.appendUInt32BE(0) // reserved
        header.appendUInt64BE(now / 1_000)

        var payload = Data(capacity: header.count + pixels.count)
        payload.append(header)
        payload.append(pixels)
        do {
            try channel.write(kind: .frame, payload: payload)
        } catch {
            lock.lock()
            active = false
            lock.unlock()
        }
    }

    /// Compute pixel geometry within the budget.
    ///
    /// macOS Retina windows are rendered at 2× point size; the candidate is then
    /// scaled down uniformly to the width/height/byte ceilings, preserving the
    /// aspect ratio. Real per-display DPI handling remains a P18 acceptance item;
    /// this cap keeps memory bounded regardless of the DPI.
    private static func geometry(
        for window: SCWindow,
        budget: CaptureBudget
    ) -> (width: Int, height: Int)? {
        let frame = window.frame
        guard frame.width >= 1, frame.height >= 1 else {
            return nil
        }
        var width = max(2, Int((Double(frame.width) * 2.0).rounded()))
        var height = max(2, Int((Double(frame.height) * 2.0).rounded()))
        let widthScale = Double(budget.maxWidth) / Double(width)
        let heightScale = Double(budget.maxHeight) / Double(height)
        let byteScale = sqrt(Double(budget.maxFrameBytes) / Double(width * height * 4))
        let scale = min(1.0, min(widthScale, min(heightScale, byteScale)))
        width = max(2, Int(Double(width) * scale))
        height = max(2, Int(Double(height) * scale))
        // Even edges avoid odd-row padding/alignment surprises in consumers.
        width = (width / 2) * 2
        height = (height / 2) * 2
        guard width >= 2, height >= 2, width * height * 4 <= budget.maxFrameBytes else {
            return nil
        }
        return (width, height)
    }

    /// Map ScreenCaptureKit failures to the fixed helper codes.
    ///
    /// -3801 is `SCStreamError.userDeclined`, the documented TCC denial. It is
    /// mapped to a permission code so the host shows the System Settings action
    /// instead of a generic capture error.
    private static func map(_ error: Error) -> CaptureError {
        if let capture = error as? CaptureError {
            return capture
        }
        let nsError = error as NSError
        if nsError.domain == SCStreamErrorDomain, nsError.code == -3801 {
            return .screenRecordingNotGranted
        }
        return .failed
    }
}

/// Owns up to four streams. The control queue is serial, so the count check and
/// insertion do not need a reservation table; the lock still protects reads from
/// other queues.
final class CaptureManager: @unchecked Sendable {
    static let maxStreams = 4

    private let channel: WireChannel
    private let lock = NSLock()
    private var sessions: [UInt64: CaptureSession] = [:]

    /// Create a manager bound to the control channel used for frame output.
    init(channel: WireChannel) {
        self.channel = channel
    }

    /// Start one stream and wait for the async setup to finish.
    ///
    /// Blocking the control queue is acceptable: control messages are serial and
    /// frames are written by a separate queue. A timeout guarantees a wedged
    /// ScreenCaptureKit call cannot hang the helper forever. A timed-out session
    /// is deliberately not inserted into `sessions`; `cancelIfPending` plus the
    /// cancelled check inside `CaptureSession.start` stops a late stream, so it
    /// cannot keep capturing untracked.
    func start(
        streamID: UInt64,
        generation: UInt64,
        window: WindowRefWire,
        budget: CaptureBudget
    ) throws -> (width: Int, height: Int) {
        lock.lock()
        let existingCount = sessions.count
        let duplicate = sessions[streamID] != nil
        lock.unlock()
        if duplicate {
            throw CaptureError.failed
        }
        if existingCount >= Self.maxStreams {
            throw CaptureError.streamLimit
        }
        guard CGPreflightScreenCaptureAccess() else {
            throw CaptureError.screenRecordingNotGranted
        }

        let session = CaptureSession(
            streamID: streamID,
            generation: generation,
            window: window,
            budget: budget,
            channel: channel
        )
        let box = CaptureResultBox()
        let semaphore = DispatchSemaphore(value: 0)
        Task {
            do {
                let size = try await session.start()
                box.record(.success(size))
            } catch {
                box.record(.failure(error))
            }
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 8) == .success else {
            session.cancelIfPending()
            Task { await session.stop() }
            throw CaptureError.failed
        }
        switch box.result() {
        case .some(.success(let size)):
            lock.lock()
            sessions[streamID] = session
            lock.unlock()
            return size
        case .some(.failure(let error)):
            session.cancelIfPending()
            Task { await session.stop() }
            throw CaptureSessionError.map(error)
        case .none:
            session.cancelIfPending()
            throw CaptureError.failed
        }
    }

    /// Called by the runner after it has sent `capture_started`; only then may
    /// frames flow. Unknown ids are ignored because the stream may have stopped.
    func announce(streamID: UInt64) {
        lock.lock()
        let session = sessions[streamID]
        lock.unlock()
        session?.markAnnounced()
    }

    /// Stop one stream. Unknown ids are treated as already stopped so a retried
    /// close after a helper restart is idempotent.
    func stop(streamID: UInt64) {
        lock.lock()
        let session = sessions.removeValue(forKey: streamID)
        lock.unlock()
        guard let session else {
            return
        }
        let semaphore = DispatchSemaphore(value: 0)
        Task {
            await session.stop()
            semaphore.signal()
        }
        _ = semaphore.wait(timeout: .now() + 3)
    }

    /// Stop every stream during shutdown.
    func stopAll() {
        lock.lock()
        let all = sessions
        sessions.removeAll()
        lock.unlock()
        for session in all.values {
            let semaphore = DispatchSemaphore(value: 0)
            Task {
                await session.stop()
                semaphore.signal()
            }
            _ = semaphore.wait(timeout: .now() + 2)
        }
    }
}

/// Thread-safe result slot for the async capture start.
final class CaptureResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<(width: Int, height: Int), Error>?

    /// Store the completed start result.
    func record(_ result: Result<(width: Int, height: Int), Error>) {
        lock.lock()
        value = result
        lock.unlock()
    }

    /// Read the start result; nil means the task never completed.
    func result() -> Result<(width: Int, height: Int), Error>? {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

/// Bridges the UI/task error type into a capture error without losing the
/// permission mapping.
enum CaptureSessionError {
    /// Convert any thrown error into the helper's capture error class.
    static func map(_ error: Error) -> CaptureError {
        if let capture = error as? CaptureError {
            return capture
        }
        let nsError = error as NSError
        if nsError.domain == SCStreamErrorDomain, nsError.code == -3801 {
            return .screenRecordingNotGranted
        }
        return .failed
    }
}
