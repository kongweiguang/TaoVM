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

    /// Read cancellation under the same state lock used by requestCancel/stop.
    private func isCancelled() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    /// Resolve the window, verify identity and screen-recording access, then
    /// start a desktop-independent window stream.
    ///
    /// The permission is re-checked here even though the host already asked for
    /// it: TCC can change between messages, and starting without the grant would
    /// produce an opaque failure later.
    ///
    /// ScreenCaptureKit awaits cannot be cancelled once entered; check the
    /// cancellation flag at every return boundary so a timed-out/stopped start
    /// creates no new stream and stops a late one before announcing frames.
    func start() async throws -> (width: Int, height: Int) {
        guard !isCancelled() else {
            throw CaptureError.failed
        }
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
        guard !isCancelled() else {
            throw CaptureError.failed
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
        guard !isCancelled() else {
            throw CaptureError.failed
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
        if cancelled {
            lock.unlock()
            throw CaptureError.failed
        }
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
        announced = active && !cancelled
        lock.unlock()
    }

    /// Mark this stream cancelled immediately without waiting on ScreenCaptureKit.
    /// `stop()` then releases the SCStream asynchronously; calling this first
    /// keeps stop_capture/shutdown responsive even if stopCapture() is slow.
    func requestCancel() {
        lock.lock()
        cancelled = true
        active = false
        announced = false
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

/// Owns up to four streams. Reservation and completion both take `lock`; slow
/// ScreenCaptureKit setup runs in detached tasks and reports back on
/// `callbackQueue`. The control queue therefore never waits up to eight seconds
/// for `SCShareableContent`/`startCapture`, so release_input, stop_capture and
/// shutdown are handled while a capture is starting.
final class CaptureManager: @unchecked Sendable {
    static let maxStreams = 4
    /// Helper-side deadline for one start, shorter than the host's 10-second
    /// timeout. Expiry frees the pending slot and reports a deterministic error
    /// before the host gives up; a late ScreenCaptureKit completion is cancelled
    /// and can never be inserted or announced afterwards.
    private static let startTimeout: DispatchTimeInterval = .milliseconds(8000)

    private let channel: WireChannel
    private let callbackQueue: DispatchQueue
    private let lock = NSLock()
    private var sessions: [UInt64: CaptureSession] = [:]
    private var pending: [UInt64: PendingCapture] = [:]
    /// Tokens of underlying `CaptureSession.start()` tasks that have not yet
    /// returned. A timed-out or stopped start stays counted here because
    /// ScreenCaptureKit awaits cannot be cancelled; saturation therefore rejects
    /// new starts with `stream_limit` instead of accumulating hung tasks.
    private var runningStarts: Set<UInt64> = []
    private var nextToken: UInt64 = 0

    /// A capture start that has reserved its stream id but has not completed.
    /// It owns the one-shot completion so timeout/stop can fail the host request
    /// exactly once while a late `start()` result is ignored and stopped.
    private struct PendingCapture {
        let token: UInt64
        let session: CaptureSession
        let completion: (Result<(width: Int, height: Int), CaptureError>) -> Void
    }

    /// Create a manager bound to the control channel used for frame output.
    init(channel: WireChannel, callbackQueue: DispatchQueue) {
        self.channel = channel
        self.callbackQueue = callbackQueue
    }

    /// Reserve one stream and start ScreenCaptureKit without blocking the control
    /// queue. Validation errors return synchronously; async setup completion is
    /// delivered on `callbackQueue` (the serialized control queue). Active
    /// streams plus underlying start tasks (including timed-out/stale ones that
    /// cannot be cancelled) share the `maxStreams` bound, so sustained hangs
    /// degrade to `streamLimit` instead of growing tasks and sessions forever.
    func start(
        streamID: UInt64,
        generation: UInt64,
        window: WindowRefWire,
        budget: CaptureBudget,
        completion: @escaping (Result<(width: Int, height: Int), CaptureError>) -> Void
    ) -> CaptureError? {
        lock.lock()
        if sessions[streamID] != nil || pending[streamID] != nil {
            lock.unlock()
            return .failed
        }
        if sessions.count + runningStarts.count >= Self.maxStreams {
            lock.unlock()
            return .streamLimit
        }
        // Permission preflight (`CGPreflightScreenCaptureAccess`) is a TCC
        // system call of unknown duration; leave it to CaptureSession.start on
        // the background start task, never on controlQueue.
        let session = CaptureSession(
            streamID: streamID,
            generation: generation,
            window: window,
            budget: budget,
            channel: channel
        )
        nextToken &+= 1
        let token = nextToken
        runningStarts.insert(token)
        pending[streamID] = PendingCapture(
            token: token,
            session: session,
            completion: completion
        )
        lock.unlock()

        callbackQueue.asyncAfter(deadline: DispatchTime.now() + Self.startTimeout) { [weak self] in
            self?.expireStart(streamID: streamID, token: token)
        }
        Task { [weak self] in
            let result: Result<(width: Int, height: Int), CaptureError>
            do {
                let size = try await session.start()
                result = .success(size)
            } catch let error as CaptureError {
                result = .failure(error)
            } catch {
                result = .failure(CaptureSessionError.map(error))
            }
            guard let self else { return }
            self.callbackQueue.async {
                self.finishStart(
                    streamID: streamID,
                    token: token,
                    session: session,
                    result: result
                )
            }
        }
        return nil
    }

    /// Finalize a start on `callbackQueue`, serialized with stop/shutdown. It
    /// removes the reservation and calls its completion at most once; a late
    /// result whose reservation was already cancelled/timed out only stops the
    /// session and never enters `sessions` or announces frames.
    private func finishStart(
        streamID: UInt64,
        token: UInt64,
        session: CaptureSession,
        result: Result<(width: Int, height: Int), CaptureError>
    ) {
        var completion: ((Result<(width: Int, height: Int), CaptureError>) -> Void)?
        lock.lock()
        runningStarts.remove(token)
        if let entry = pending[streamID], entry.token == token {
            pending.removeValue(forKey: streamID)
            completion = entry.completion
            if case .success(_) = result {
                sessions[streamID] = session
            }
        }
        lock.unlock()
        guard let completion else {
            session.requestCancel()
            Task { await session.stop() }
            return
        }
        if case .failure(_) = result {
            session.requestCancel()
            Task { await session.stop() }
        }
        completion(result)
    }

    /// Fail one pending start on its deadline and release its stream slot.
    /// `requestCancel()` makes the eventual ScreenCaptureKit completion stop the
    /// late stream instead of starting an unmanaged capture.
    private func expireStart(streamID: UInt64, token: UInt64) {
        lock.lock()
        guard let entry = pending[streamID], entry.token == token else {
            lock.unlock()
            return
        }
        pending.removeValue(forKey: streamID)
        lock.unlock()
        entry.session.requestCancel()
        Task { await entry.session.stop() }
        entry.completion(.failure(.failed))
    }

    /// Called by the runner after it has sent `capture_started`; only then may
    /// frames flow. Unknown ids are ignored because the stream may have stopped.
    func announce(streamID: UInt64) {
        lock.lock()
        let session = sessions[streamID]
        lock.unlock()
        session?.markAnnounced()
    }

    /// Stop one stream without blocking the control queue. State is removed and
    /// cancelled synchronously; `stopCapture()` runs asynchronously.
    func stop(streamID: UInt64) {
        lock.lock()
        let session = sessions.removeValue(forKey: streamID)
        let pendingStart = pending.removeValue(forKey: streamID)
        lock.unlock()
        if let pendingStart {
            pendingStart.session.requestCancel()
            Task { await pendingStart.session.stop() }
            // The host may already be waiting on start_capture; fail it once
            // so a later ScreenCaptureKit completion cannot revive the stream.
            pendingStart.completion(.failure(.failed))
        }
        if let session {
            session.requestCancel()
            Task { await session.stop() }
        }
    }

    /// Cancel every pending and active stream without waiting. Shutdown/EOF
    /// releases input first and exits immediately; late ScreenCaptureKit start
    /// completions observe `cancelled` and stop their stream themselves.
    func stopAll() {
        lock.lock()
        let all = Array(sessions.values)
        let starts = Array(pending.values)
        sessions.removeAll()
        pending.removeAll()
        lock.unlock()
        for entry in starts {
            entry.session.requestCancel()
            Task { await entry.session.stop() }
        }
        for session in all {
            session.requestCancel()
            Task { await session.stop() }
        }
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
