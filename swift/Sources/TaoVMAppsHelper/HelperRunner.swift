// @author kongweiguang

// Control loop for the TaoVM macOS app helper.
//
// stdin/stdout carry the framed protocol; stderr carries fixed diagnostic lines
// only. The helper accepts no command-line arguments and no paths: all input is
// a validated control message, and every action is one of the bounded
// operations defined by the Rust contract.
//
// Handshake is mandatory. Any request before `hello` is rejected, and a protocol
// version mismatch stops the helper after reporting its own version, so the host
// can show "update the helper" instead of misreading later bytes.

import Darwin
import Dispatch
import Foundation

final class HelperRunner {
    private let channel = WireChannel()
    private let controlQueue = DispatchQueue(
        label: "taovm.apps.control",
        qos: .userInitiated
    )
    private let workQueue = DispatchQueue(
        label: "taovm.apps.work",
        qos: .userInitiated
    )
    private let focusQueue = DispatchQueue(
        label: "taovm.apps.focus",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let stateLock = NSLock()
    private let capture: CaptureManager
    private let input = InputController()
    private var handshakeComplete = false
    private var shuttingDown = false
    /// Bound for number of in-flight AX focus calls. AX calls cannot be
    /// cancelled once entered, so saturated capacity degrades new FocusWindow
    /// requests to focused:false instead of accumulating hung tasks.
    private static let maxFocusOperations = 2
    /// Helper-side focus deadline, shorter than the host's 5-second control
    /// timeout. A timed-out job is answered focused:false and its token is
    /// invalidated, while the underlying AX call remains counted until it returns.
    private static let focusTimeout: DispatchTimeInterval = .milliseconds(4000)
    /// Protects token/capacity state shared by controlQueue and concurrent
    /// focusQueue workers. `focusJobs` itself is only touched on controlQueue.
    private let focusLock = NSLock()
    private var focusSerial: UInt64 = 0
    private var pendingFocus: (token: UInt64, streamID: UInt64)?
    private var activeFocusOperations = 0
    /// One request awaiting AX completion or timeout; removed on whichever
    /// happens first so a late AX return can never bind or answer twice.
    private struct FocusJob {
        let token: UInt64
        let streamID: UInt64
        let requestID: UInt64
        let window: WindowRefWire
    }
    private var focusJobs: [UInt64: FocusJob] = [:]
    /// Input jobs run on a concurrent worker pool, but each stream/window has a
    /// controlQueue-owned pipeline that dispatches at most one active job in
    /// order. Timed-out/cancelled in-flight AX calls become detached orphans and
    /// remain counted in the window's inFlight until they return; a window may
    /// have at most `maxInFlightInputsPerWindow` (one active + one orphan) and at
    /// most `maxPendingInputsPerWindow` queued jobs. Release/focus invalidation
    /// immediately clears queued jobs and detaches the active job, so a new
    /// epoch can proceed on the same window without waiting for a hung AX call;
    /// other windows have independent pipelines and are never blocked.
    private let inputQueue = DispatchQueue(
        label: "taovm.apps.input",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private static let maxPendingInputsPerWindow = 8
    private static let maxInFlightInputsPerWindow = 2
    /// Bound distinct stream pipelines (including stale ones whose AX call never
    /// returned). Once saturated, new streams degrade with accepted:false until
    /// an in-flight call returns or the helper restarts.
    private static let maxInputPipelines = 8
    private struct InputJob {
        let token: UInt64
        let requestID: UInt64
        let event: InputEventWire
        let window: WindowRefWire
        let streamID: UInt64
        let generation: UInt64
    }
    /// ControlQueue-owned per-window input scheduler. `pending` preserves order
    /// within one window; only one non-invalidated job is dispatched at a time.
    private struct InputPipeline {
        var pending: [InputJob] = []
        var inFlight: Int = 0
        var activeRequestID: UInt64?
    }
    private var inputPipelines: [UInt64: InputPipeline] = [:]
    private enum InputProcessingResult {
        case accepted
        case dropped
        case refused(InputError)
        case internalFailure
    }

    /// Bind the capture manager to the same channel used for control messages
    /// and to the serialized control queue for async start completion.
    init() {
        capture = CaptureManager(channel: channel, callbackQueue: controlQueue)
    }

    /// Start the control loop on a background queue and keep the process alive
    /// for ScreenCaptureKit callbacks on the main run loop.
    func run() {
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            loop()
        }
        dispatchMain()
    }

    /// Read and handle envelopes until EOF, shutdown or a broken wire.
    ///
    /// The reader thread only parses envelopes and dispatches each handler on
    /// the serialized control queue. Handlers that can wait on macOS APIs are
    /// moved to `workQueue`, and capture setup completes asynchronously, so this
    /// reader is never blocked behind an 8-second capture start: EOF/shutdown
    /// and release_input/stop_capture are still serviced promptly.
    ///
    /// A wire error is fatal: after a partial envelope the stream cannot be
    /// resynchronized, and guessing would risk interpreting frame bytes as JSON.
    private func loop() {
        while !isShuttingDown() {
            let envelope: (WireKind, Data)?
            do {
                envelope = try channel.readEnvelope()
            } catch {
                log("wire error")
                break
            }
            guard let (kind, payload) = envelope else {
                break
            }
            guard kind == .control else {
                controlQueue.sync {
                    self.sendError(
                        requestID: nil,
                        streamID: nil,
                        code: HelperErrorCode.badRequest,
                        stage: HelperStage.handshake
                    )
                }
                continue
            }
            controlQueue.sync {
                self.handle(payload)
            }
        }
        capture.stopAll()
        input.releaseAll()
        exit(0)
    }

    /// Read the shutdown flag under the lock; the reader thread and control
    /// queue both observe it during EOF/shutdown transitions.
    private func isShuttingDown() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return shuttingDown
    }

    /// Publish shutdown once; the reader loop exits on its next check and the
    /// process releases held input without waiting for in-flight work.
    private func setShuttingDown() {
        stateLock.lock()
        shuttingDown = true
        stateLock.unlock()
    }

    /// Decode the envelope type and dispatch to one fixed handler.
    private func handle(_ payload: Data) {
        let decoder = JSONDecoder()
        guard let envelope = try? decoder.decode(InboundEnvelope.self, from: payload) else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.handshake
            )
            return
        }
        switch envelope.type {
        case "hello":
            handleHello(payload, decoder: decoder)
        case "list_apps":
            handleListApps(payload, decoder: decoder)
        case "list_windows":
            handleListWindows(payload, decoder: decoder)
        case "icon":
            handleIcon(payload, decoder: decoder)
        case "permissions":
            handlePermissions(payload, decoder: decoder)
        case "open_app":
            handleOpenApp(payload, decoder: decoder)
        case "start_capture":
            handleStartCapture(payload, decoder: decoder)
        case "stop_capture":
            handleStopCapture(payload, decoder: decoder)
        case "focus_window":
            handleFocusWindow(payload, decoder: decoder)
        case "input":
            handleInput(payload, decoder: decoder)
        case "release_input":
            handleReleaseInput(payload, decoder: decoder)
        case "ping":
            handlePing(payload, decoder: decoder)
        case "shutdown":
            handleShutdown(payload, decoder: decoder)
        default:
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.unsupportedRequest,
                stage: HelperStage.handshake
            )
        }
    }

    /// Complete the version handshake. The welcome always reports this helper's
    /// own version; a mismatch is then visible to the host before it sends work.
    private func handleHello(_ payload: Data, decoder: JSONDecoder) {
        guard let request = try? decoder.decode(HelloRequest.self, from: payload) else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.handshake
            )
            return
        }
        send(
            WelcomeMessage(
                request_id: request.request_id,
                protocol_version: 2,
                helper_version: "0.2.0-p18",
                capabilities: .p18
            )
        )
        if request.protocol_version != 2 {
            log("protocol mismatch")
            setShuttingDown()
            return
        }
        handshakeComplete = true
        log("handshake ok")
    }

    /// Return the bounded catalog snapshot.
    private func handleListApps(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(ListAppsRequest.self, from: payload) else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.catalog
            )
            return
        }
        guard (1...512).contains(request.limit) else {
            sendError(
                requestID: request.request_id,
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.catalog
            )
            return
        }
        let request = request
        // LaunchServices enumeration can be slow; keep the control queue free
        // for release_input/stop_capture/shutdown while it runs.
        workQueue.async { [weak self] in
            guard let self else { return }
            let (apps, truncated) = AppCatalogService.list(limit: Int(request.limit))
            let rows = apps.map { app in
                AppRow(
                    bundle_id: app.bundleID,
                    display_name: app.displayName,
                    is_running: app.isRunning,
                    window_count: UInt16(min(max(app.windowCount, 0), 64))
                )
            }
            self.controlQueue.async {
                guard !self.isShuttingDown() else { return }
                self.send(
                    AppsMessage(
                        request_id: request.request_id,
                        apps: rows,
                        truncated: truncated
                    )
                )
                self.log("apps: \(rows.count)")
            }
        }
    }

    /// Return identity-only windows for one running app, bounded to 32 and
    /// ordered by window number. No window title is read or returned.
    private func handleListWindows(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(ListWindowsRequest.self, from: payload),
              BundleIdentifier.isValid(request.bundle_id)
        else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.catalog
            )
            return
        }
        let requestID = request.request_id
        let bundleID = request.bundle_id
        workQueue.async { [weak self] in
            guard let self else { return }
            let windows = WindowLookup.windows(forBundleID: bundleID)
                .sorted { $0.ref.window_id < $1.ref.window_id }
                .prefix(32)
                .map(\.ref)
            self.controlQueue.async {
                guard !self.isShuttingDown() else { return }
                self.send(
                    WindowsMessage(
                        request_id: requestID,
                        bundle_id: bundleID,
                        windows: Array(windows)
                    )
                )
                self.log("windows: \(windows.count)")
            }
        }
    }

    /// Return one PNG icon for a validated bundle id.
    private func handleIcon(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(IconRequest.self, from: payload) else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.icon
            )
            return
        }
        guard BundleIdentifier.isValid(request.bundle_id),
              (16...256).contains(request.size)
        else {
            sendError(
                requestID: request.request_id,
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.icon
            )
            return
        }
        let requestID = request.request_id
        let bundleID = request.bundle_id
        let size = request.size
        workQueue.async { [weak self] in
            guard let self else { return }
            let png = AppCatalogService.iconPNG(bundleID: bundleID, size: Int(size))
            self.controlQueue.async {
                guard !self.isShuttingDown() else { return }
                guard let png else {
                    self.sendError(
                        requestID: requestID,
                        streamID: nil,
                        code: HelperErrorCode.appNotFound,
                        stage: HelperStage.icon
                    )
                    return
                }
                self.send(
                    IconMessage(
                        request_id: requestID,
                        bundle_id: bundleID,
                        width: size,
                        height: size,
                        png: png.base64EncodedString()
                    )
                )
            }
        }
    }

    /// Read-only permission report; never prompts.
    private func handlePermissions(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(PermissionsRequest.self, from: payload) else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.permissions
            )
            return
        }
        let request = request
        // TCC preflight can block on system privacy services; never run it on
        // controlQueue so release_input/stop_capture/shutdown stay responsive.
        workQueue.async { [weak self] in
            guard let self else { return }
            let snapshot = PermissionSnapshot.read()
            self.controlQueue.async {
                guard !self.isShuttingDown() else { return }
                self.send(
                    PermissionMessage(
                        request_id: request.request_id,
                        screen_recording: snapshot.screenRecording.rawValue,
                        accessibility: snapshot.accessibility.rawValue
                    )
                )
                self.log("permissions: screen=\(snapshot.screenRecording.rawValue) ax=\(snapshot.accessibility.rawValue)")
            }
        }
    }

    /// Launch or activate the app; the response states what actually happened.
    private func handleOpenApp(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(OpenAppRequest.self, from: payload) else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.launch
            )
            return
        }
        guard BundleIdentifier.isValid(request.bundle_id),
              request.mode == OpenWire.quickLaunch || request.mode == OpenWire.detachedWindow
        else {
            sendError(
                requestID: request.request_id,
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.launch
            )
            return
        }
        let requestID = request.request_id
        let bundleID = request.bundle_id
        let mode = request.mode
        let focusExisting = request.focus_existing
        workQueue.async { [weak self] in
            guard let self else { return }
            do {
                let result = try AppActivationService.open(
                    bundleID: bundleID,
                    mode: mode,
                    focusExisting: focusExisting
                )
                self.controlQueue.async {
                    guard !self.isShuttingDown() else { return }
                    self.send(
                        OpenResultMessage(
                            request_id: requestID,
                            bundle_id: bundleID,
                            mode: mode,
                            outcome: result.outcome,
                            window: result.window
                        )
                    )
                    self.log("open: \(result.outcome)")
                }
            } catch AppActivationError.notFound {
                self.controlQueue.async {
                    guard !self.isShuttingDown() else { return }
                    self.sendError(
                        requestID: requestID,
                        streamID: nil,
                        code: HelperErrorCode.appNotFound,
                        stage: HelperStage.launch
                    )
                }
            } catch {
                self.controlQueue.async {
                    guard !self.isShuttingDown() else { return }
                    self.sendError(
                        requestID: requestID,
                        streamID: nil,
                        code: HelperErrorCode.launchFailed,
                        stage: HelperStage.launch
                    )
                }
            }
        }
    }

    /// Start single-window capture after validating identity, budget and TCC.
    private func handleStartCapture(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(StartCaptureRequest.self, from: payload) else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.capture
            )
            return
        }
        guard request.stream_id > 0,
              request.generation > 0,
              BundleIdentifier.isValid(request.window.bundle_id),
              request.window.window_id > 0,
              request.window.owner_pid > 0,
              request.window.owner_pid <= UInt32(Int32.max)
        else {
            sendError(
                requestID: request.request_id,
                streamID: request.stream_id,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.capture
            )
            return
        }
        guard let budget = CaptureBudget.from(request.budget) else {
            sendError(
                requestID: request.request_id,
                streamID: request.stream_id,
                code: HelperErrorCode.frameBudgetUnsupported,
                stage: HelperStage.capture
            )
            return
        }
        let request = request
        let immediate = capture.start(
            streamID: request.stream_id,
            generation: request.generation,
            window: request.window,
            budget: budget
        ) { [weak self] result in
            guard let self, !self.isShuttingDown() else { return }
            switch result {
            case .success(let size):
                self.send(
                    CaptureStartedMessage(
                        request_id: request.request_id,
                        stream_id: request.stream_id,
                        generation: request.generation,
                        window: request.window,
                        width: UInt32(size.width),
                        height: UInt32(size.height)
                    )
                )
                // Frames are released only after the response is on the wire, so
                // the host observes `capture_started` before any frame from this
                // stream.
                self.capture.announce(streamID: request.stream_id)
                self.log("capture started: stream=\(request.stream_id)")
            case .failure(let error):
                self.sendError(
                    requestID: request.request_id,
                    streamID: request.stream_id,
                    code: error.code,
                    stage: HelperStage.capture
                )
                self.log("capture refused: \(error.code)")
            }
        }
        if let error = immediate {
            sendError(
                requestID: request.request_id,
                streamID: request.stream_id,
                code: error.code,
                stage: HelperStage.capture
            )
            log("capture refused: \(error.code)")
        }
    }

    /// Stop one stream idempotently.
    private func handleStopCapture(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(StopCaptureRequest.self, from: payload),
              request.stream_id > 0
        else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.capture
            )
            return
        }
        // A closed active proxy must not leave a modifier or mouse button down.
        // Release input before capture teardown (which is now non-blocking) so
        // held keys are cleared first even if the stream stop is slow. If a
        // pending focus for this stream is cancelled, expire queued input too.
        var epochInvalidated = false
        if invalidatePendingFocusIfStream(request.stream_id) {
            input.invalidate()
            epochInvalidated = true
        }
        if input.deactivate(streamID: request.stream_id) {
            input.releaseAll()
            epochInvalidated = true
        }
        if epochInvalidated {
            cancelQueuedInputs()
        } else {
            cancelQueuedInputs(streamID: request.stream_id)
        }
        capture.stop(streamID: request.stream_id)
        send(
            CaptureStoppedMessage(
                request_id: request.request_id,
                stream_id: request.stream_id
            )
        )
        log("capture stopped: stream=\(request.stream_id)")
    }

    /// Activate the app that owns a strictly verified window.
    private func handleFocusWindow(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(FocusWindowRequest.self, from: payload),
              BundleIdentifier.isValid(request.window.bundle_id),
              request.stream_id > 0,
              request.window.window_id > 0,
              request.window.owner_pid > 0,
              request.window.owner_pid <= UInt32(Int32.max)
        else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.focus
            )
            return
        }
        // AX activation/raise can block indefinitely when the target app is
        // unresponsive. Run it on a bounded concurrent queue, never on
        // controlQueue, so release_input/stop_capture/shutdown stay responsive.
        // Capacity is bounded by maxFocusOperations; saturation degrades this
        // request to focused:false without creating another hanging task.
        guard let token = beginFocus(streamID: request.stream_id) else {
            send(
                FocusResultMessage(
                    request_id: request.request_id,
                    stream_id: request.stream_id,
                    window: request.window,
                    focused: false
                )
            )
            log("focus: false")
            return
        }
        focusJobs[token] = FocusJob(
            token: token,
            streamID: request.stream_id,
            requestID: request.request_id,
            window: request.window
        )
        // A new focus intent expires input already queued for the previous
        // target and detaches a hung active job; fresh inputs capture the new
        // epoch after this handler returns.
        input.invalidate()
        cancelQueuedInputs()
        controlQueue.asyncAfter(deadline: DispatchTime.now() + Self.focusTimeout) { [weak self] in
            self?.expireFocus(token: token)
        }
        focusQueue.async { [weak self] in
            guard let self else { return }
            var focused = false
            // Check the token immediately before each uncancellable AX side
            // effect. Once a native call has started it cannot be rolled back,
            // so a stale/timed-out result reports focused:false and never binds
            // input; capacity is released only when the call really returns.
            if self.isFocusCurrent(token: token) {
                let activated = AppActivationService.focus(request.window) {
                    self.isFocusCurrent(token: token)
                }
                if self.isFocusCurrent(token: token) {
                    focused = activated
                        && WindowLookup.raise(
                            windowID: request.window.window_id,
                            bundleID: request.window.bundle_id,
                            ownerPID: request.window.owner_pid,
                            shouldProceed: { self.isFocusCurrent(token: token) }
                        )
                }
            }
            self.controlQueue.async {
                self.finishFocus(token: token, focused: focused)
            }
        }
    }

    /// Reserve a bounded focus operation and mint its token. Returns nil when
    /// the in-flight AX cap is saturated or the caller must degrade immediately.
    private func beginFocus(streamID: UInt64) -> UInt64? {
        focusLock.lock()
        defer { focusLock.unlock() }
        guard activeFocusOperations < Self.maxFocusOperations else {
            return nil
        }
        activeFocusOperations += 1
        focusSerial &+= 1
        let token = focusSerial
        pendingFocus = (token: token, streamID: streamID)
        return token
    }

    /// Check whether a focus token is still the current pending target; called
    /// from focusQueue before each AX side effect.
    private func isFocusCurrent(token: UInt64) -> Bool {
        focusLock.lock()
        defer { focusLock.unlock() }
        return pendingFocus?.token == token
    }

    /// Complete one focus operation on controlQueue: decrement capacity (even
    /// if the token was invalidated/timed out), bind input only when the token
    /// is still current and AX reported success, and answer at most once.
    private func finishFocus(token: UInt64, focused: Bool) {
        focusLock.lock()
        if activeFocusOperations > 0 {
            activeFocusOperations -= 1
        }
        let stillCurrent = pendingFocus?.token == token
        if stillCurrent {
            focusSerial &+= 1
            pendingFocus = nil
        }
        focusLock.unlock()
        guard let job = focusJobs.removeValue(forKey: token) else {
            return
        }
        guard !isShuttingDown() else { return }
        let reported = focused && stillCurrent
        if reported {
            input.activate(window: job.window, streamID: job.streamID)
        }
        send(
            FocusResultMessage(
                request_id: job.requestID,
                stream_id: job.streamID,
                window: job.window,
                focused: reported
            )
        )
        log("focus: \(reported)")
    }

    /// Bound wait expiry on controlQueue: answer focused:false and invalidate
    /// the target token, but keep the in-flight AX count occupied until the
    /// native call actually returns (it cannot be cancelled).
    private func expireFocus(token: UInt64) {
        guard let job = focusJobs.removeValue(forKey: token) else {
            return
        }
        focusLock.lock()
        if pendingFocus?.token == token {
            focusSerial &+= 1
            pendingFocus = nil
        }
        focusLock.unlock()
        guard !isShuttingDown() else { return }
        send(
            FocusResultMessage(
                request_id: job.requestID,
                stream_id: job.streamID,
                window: job.window,
                focused: false
            )
        )
        log("focus: false")
    }

    /// Invalidate any in-flight focus target so a late AX result cannot bind
    /// input after release/stop/shutdown or for a superseded request. Capacity
    /// is intentionally not released here; it returns only when AX unwinds.
    private func invalidatePendingFocus() {
        focusLock.lock()
        focusSerial &+= 1
        pendingFocus = nil
        focusLock.unlock()
    }

    /// Invalidate only when the pending target belongs to the stopped stream,
    /// so stopping a background window does not cancel another stream's focus.
    /// Returns whether a pending focus was cleared.
    @discardableResult
    private func invalidatePendingFocusIfStream(_ streamID: UInt64) -> Bool {
        focusLock.lock()
        defer { focusLock.unlock() }
        guard pendingFocus?.streamID == streamID else {
            return false
        }
        focusSerial &+= 1
        pendingFocus = nil
        return true
    }

    /// Liveness probe used by the host handshake and reconnect. Like every
    /// non-hello request it is refused before the handshake completes.
    private func handlePing(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(PingRequest.self, from: payload) else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.handshake
            )
            return
        }
        send(PongMessage(request_id: request.request_id))
    }

    /// Acknowledge, stop all streams and leave the loop. Only valid after the
    /// handshake, matching the "hello first" contract.
    private func handleShutdown(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(ShutdownRequest.self, from: payload) else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.shutdown
            )
            return
        }
        send(ByeMessage(request_id: request.request_id))
        invalidatePendingFocus()
        input.releaseAll()
        setShuttingDown()
        cancelQueuedInputs()
        log("shutdown")
    }

    /// Queue one bounded input event after structural validation. All AX/TCC,
    /// WindowLookup and key-window queries run on a per-window input pipeline,
    /// never on controlQueue. Each pipeline preserves same-window order (one
    /// active job at a time), allows one detached orphan while a previous AX
    /// call hangs, and caps queued + in-flight work per window. Release/focus
    /// cancellation clears queued jobs immediately and detaches the active job
    /// so a fresh epoch can proceed without waiting for the hung AX call; other
    /// windows run on independent pipelines and are never blocked.
    private func handleInput(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(InputRequest.self, from: payload),
              BundleIdentifier.isValid(request.window.bundle_id),
              request.stream_id > 0,
              request.window.window_id > 0,
              request.window.owner_pid > 0,
              request.window.owner_pid <= UInt32(Int32.max),
              request.session_generation > 0
        else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.input
            )
            return
        }
        guard input.matchesActiveTarget(window: request.window, streamID: request.stream_id) else {
            sendError(
                requestID: request.request_id,
                streamID: nil,
                code: HelperErrorCode.inputNotFocused,
                stage: HelperStage.input
            )
            log("input refused: \(HelperErrorCode.inputNotFocused)")
            return
        }
        let job = InputJob(
            token: input.currentEpoch(),
            requestID: request.request_id,
            event: request.event,
            window: request.window,
            streamID: request.stream_id,
            generation: request.session_generation
        )
        var pipeline = inputPipelines[job.streamID] ?? InputPipeline()
        if pipeline.activeRequestID == nil
            && pipeline.inFlight >= Self.maxInFlightInputsPerWindow
        {
            // Both per-window in-flight slots are uncancellable orphans; this
            // window degrades until one returns or the helper restarts. Other
            // windows remain usable on their own pipelines.
            sendInputDropped(job.requestID)
            return
        }
        if pipeline.pending.count >= Self.maxPendingInputsPerWindow {
            sendInputDropped(job.requestID)
            return
        }
        if inputPipelines[job.streamID] == nil
            && inputPipelines.count >= Self.maxInputPipelines
        {
            // Stale hung-stream entries are bounded globally; new streams
            // degrade until an old call returns/restarts instead of growing maps.
            sendInputDropped(job.requestID)
            return
        }
        pipeline.pending.append(job)
        inputPipelines[job.streamID] = pipeline
        dispatchNextInputJob(for: job.streamID)
    }

    /// Dispatch the next queued job for one window if no non-invalidated job is
    /// active and the per-window in-flight cap has room. Caller is controlQueue.
    private func dispatchNextInputJob(for streamID: UInt64) {
        guard !isShuttingDown() else { return }
        guard var pipeline = inputPipelines[streamID] else { return }
        guard pipeline.activeRequestID == nil, !pipeline.pending.isEmpty else { return }
        guard pipeline.inFlight < Self.maxInFlightInputsPerWindow else { return }
        let job = pipeline.pending.removeFirst()
        pipeline.inFlight += 1
        pipeline.activeRequestID = job.requestID
        inputPipelines[streamID] = pipeline
        inputQueue.async { [weak self] in
            guard let self else { return }
            let result = self.processInput(job)
            self.controlQueue.async {
                self.finishInputJob(job, result: result)
            }
        }
    }

    /// Run one input job on the concurrent worker pool; every AX/TCC/window
    /// query happens here and epoch/target are rechecked atomically in apply.
    private func processInput(_ job: InputJob) -> InputProcessingResult {
        if !input.isEpochCurrent(job.token) {
            return .dropped
        }
        do {
            _ = try input.apply(
                event: job.event,
                window: job.window,
                streamID: job.streamID,
                generation: job.generation,
                token: job.token
            )
            return .accepted
        } catch let error as InputError {
            switch error {
            case .staleInput:
                return .dropped
            default:
                return .refused(error)
            }
        } catch {
            return .internalFailure
        }
    }

    /// Retire one dispatched input job on controlQueue. Even a detached orphan
    /// still decrements its window's inFlight count and answers once; no other
    /// queued job for that window is promoted until this controlQueue turn.
    private func finishInputJob(_ job: InputJob, result: InputProcessingResult) {
        if var pipeline = inputPipelines[job.streamID] {
            if pipeline.inFlight > 0 {
                pipeline.inFlight -= 1
            }
            if pipeline.activeRequestID == job.requestID {
                pipeline.activeRequestID = nil
            }
            inputPipelines[job.streamID] = pipeline
        }
        respondInput(job, result: result)
        dispatchNextInputJob(for: job.streamID)
        cleanupInputPipeline(job.streamID)
    }

    /// Remove an idle pipeline once no queued/in-flight/active work remains.
    private func cleanupInputPipeline(_ streamID: UInt64) {
        guard let pipeline = inputPipelines[streamID] else { return }
        if pipeline.inFlight == 0
            && pipeline.pending.isEmpty
            && pipeline.activeRequestID == nil
        {
            inputPipelines.removeValue(forKey: streamID)
        }
    }

    /// Answer one input job exactly once using the stable protocol result shape.
    private func respondInput(_ job: InputJob, result: InputProcessingResult) {
        guard !isShuttingDown() else { return }
        switch result {
        case .accepted:
            send(
                InputResultMessage(
                    request_id: job.requestID,
                    accepted: true
                )
            )
            log("input: \(job.event.type)")
        case .dropped:
            sendInputDropped(job.requestID)
        case .refused(let error):
            sendError(
                requestID: job.requestID,
                streamID: nil,
                code: error.code,
                stage: HelperStage.input
            )
            log("input refused: \(error.code)")
        case .internalFailure:
            sendError(
                requestID: job.requestID,
                streamID: nil,
                code: HelperErrorCode.internalFailure,
                stage: HelperStage.input
            )
        }
    }

    /// Reply accepted:false to a dropped/expired input without creating work.
    private func sendInputDropped(_ requestID: UInt64) {
        guard !isShuttingDown() else { return }
        send(
            InputResultMessage(
                request_id: requestID,
                accepted: false
            )
        )
        log("input: dropped")
    }

    /// Clear queued input jobs on controlQueue and detach active jobs from their
    /// pipeline ordering. Detached in-flight calls remain counted in inFlight
    /// until they really return, but no longer block a fresh epoch on the same
    /// window; when `streamID` is nil all windows are invalidated (release/focus
    /// epoch change), otherwise only the stopped stream's queue is dropped.
    private func cancelQueuedInputs(streamID: UInt64? = nil) {
        let keys: [UInt64]
        if let streamID {
            keys = inputPipelines[streamID] == nil ? [] : [streamID]
        } else {
            keys = Array(inputPipelines.keys).sorted()
        }
        for key in keys {
            guard var pipeline = inputPipelines[key] else { continue }
            let dropped = pipeline.pending
            pipeline.pending.removeAll()
            pipeline.activeRequestID = nil
            if pipeline.inFlight == 0 {
                inputPipelines.removeValue(forKey: key)
            } else {
                inputPipelines[key] = pipeline
            }
            for job in dropped {
                sendInputDropped(job.requestID)
            }
        }
    }

    /// Release every held key/button without requiring focus or identity. This is
    /// the recovery path for close, reconnect and lost focus; refusing it would
    /// leave the guest with stuck input.
    private func handleReleaseInput(_ payload: Data, decoder: JSONDecoder) {
        guard requireHandshake(requestID(from: payload)) else {
            return
        }
        guard let request = try? decoder.decode(ReleaseInputRequest.self, from: payload),
              BundleIdentifier.isValid(request.window.bundle_id),
              request.stream_id > 0,
              request.window.window_id > 0,
              request.window.owner_pid > 0,
              request.session_generation > 0
        else {
            sendError(
                requestID: requestID(from: payload),
                streamID: nil,
                code: HelperErrorCode.badRequest,
                stage: HelperStage.input
            )
            return
        }
        invalidatePendingFocus()
        input.releaseAll()
        send(
            InputResultMessage(
                request_id: request.request_id,
                accepted: true
            )
        )
        cancelQueuedInputs()
        log("input: released")
    }

    /// Refuse any work before a successful handshake.
    private func requireHandshake(_ requestID: UInt64?) -> Bool {
        guard handshakeComplete else {
            sendError(
                requestID: requestID,
                streamID: nil,
                code: HelperErrorCode.unsupportedRequest,
                stage: HelperStage.handshake
            )
            return false
        }
        return true
    }

    /// Extract a request id even when the full message failed to decode, so the
    /// host can surface the failure on the right dialog.
    private func requestID(from payload: Data) -> UInt64? {
        guard let decoded = try? JSONDecoder().decode(RequestIdOnly.self, from: payload) else {
            return nil
        }
        return decoded.request_id
    }

    /// Encode and write one control message; failures are logged and the loop
    /// continues so a transient write error does not hide a later shutdown.
    private func send<T: Encodable>(_ message: T) {
        do {
            try channel.send(message)
        } catch {
            log("write failed")
        }
    }

    /// Send a fixed-code error; never includes free-form guest text.
    private func sendError(
        requestID: UInt64?,
        streamID: UInt64?,
        code: String,
        stage: String
    ) {
        send(
            ErrorMessage(
                request_id: requestID,
                stream_id: streamID,
                code: code,
                stage: stage
            )
        )
    }

    /// Fixed diagnostic line on stderr. stdout stays protocol-only.
    private func log(_ message: String) {
        guard let data = ("taovm-apps-helper: \(message)\n").data(using: .utf8) else {
            return
        }
        try? FileHandle.standardError.write(contentsOf: data)
    }
}
