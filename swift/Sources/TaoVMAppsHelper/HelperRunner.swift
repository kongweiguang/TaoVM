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
    private let capture: CaptureManager
    private var handshakeComplete = false
    private var shuttingDown = false

    /// Bind the capture manager to the same channel used for control messages.
    init() {
        capture = CaptureManager(channel: channel)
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
    /// A wire error is fatal: after a partial envelope the stream cannot be
    /// resynchronized, and guessing would risk interpreting frame bytes as JSON.
    private func loop() {
        while !shuttingDown {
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
                sendError(
                    requestID: nil,
                    streamID: nil,
                    code: HelperErrorCode.badRequest,
                    stage: HelperStage.handshake
                )
                continue
            }
            handle(payload)
        }
        capture.stopAll()
        exit(0)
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
                protocol_version: 1,
                helper_version: "0.1.0-p17a",
                capabilities: .p17a
            )
        )
        if request.protocol_version != 1 {
            log("protocol mismatch")
            shuttingDown = true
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
        let (apps, truncated) = AppCatalogService.list(limit: Int(request.limit))
        let rows = apps.map { app in
            AppRow(
                bundle_id: app.bundleID,
                display_name: app.displayName,
                is_running: app.isRunning,
                window_count: UInt16(min(max(app.windowCount, 0), 64))
            )
        }
        send(
            AppsMessage(
                request_id: request.request_id,
                apps: rows,
                truncated: truncated
            )
        )
        log("apps: \(rows.count)")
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
        let windows = WindowLookup.windows(forBundleID: request.bundle_id)
            .sorted { $0.ref.window_id < $1.ref.window_id }
            .prefix(32)
            .map(\.ref)
        send(
            WindowsMessage(
                request_id: request.request_id,
                bundle_id: request.bundle_id,
                windows: Array(windows)
            )
        )
        log("windows: \(windows.count)")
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
        guard let png = AppCatalogService.iconPNG(
            bundleID: request.bundle_id,
            size: Int(request.size)
        ) else {
            sendError(
                requestID: request.request_id,
                streamID: nil,
                code: HelperErrorCode.appNotFound,
                stage: HelperStage.icon
            )
            return
        }
        send(
            IconMessage(
                request_id: request.request_id,
                bundle_id: request.bundle_id,
                width: request.size,
                height: request.size,
                png: png.base64EncodedString()
            )
        )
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
        let snapshot = PermissionSnapshot.read()
        send(
            PermissionMessage(
                request_id: request.request_id,
                screen_recording: snapshot.screenRecording.rawValue,
                accessibility: snapshot.accessibility.rawValue
            )
        )
        log("permissions: screen=\(snapshot.screenRecording.rawValue) ax=\(snapshot.accessibility.rawValue)")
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
        do {
            let result = try AppActivationService.open(
                bundleID: request.bundle_id,
                mode: request.mode,
                focusExisting: request.focus_existing
            )
            send(
                OpenResultMessage(
                    request_id: request.request_id,
                    bundle_id: request.bundle_id,
                    mode: request.mode,
                    outcome: result.outcome,
                    window: result.window
                )
            )
            log("open: \(result.outcome)")
        } catch AppActivationError.notFound {
            sendError(
                requestID: request.request_id,
                streamID: nil,
                code: HelperErrorCode.appNotFound,
                stage: HelperStage.launch
            )
        } catch {
            sendError(
                requestID: request.request_id,
                streamID: nil,
                code: HelperErrorCode.launchFailed,
                stage: HelperStage.launch
            )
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
        do {
            let size = try capture.start(
                streamID: request.stream_id,
                generation: request.generation,
                window: request.window,
                budget: budget
            )
            send(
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
            capture.announce(streamID: request.stream_id)
            log("capture started: stream=\(request.stream_id)")
        } catch let error as CaptureError {
            sendError(
                requestID: request.request_id,
                streamID: request.stream_id,
                code: error.code,
                stage: HelperStage.capture
            )
            log("capture refused: \(error.code)")
        } catch {
            sendError(
                requestID: request.request_id,
                streamID: request.stream_id,
                code: HelperErrorCode.captureFailed,
                stage: HelperStage.capture
            )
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
        let focused = AppActivationService.focus(request.window)
        send(
            FocusResultMessage(
                request_id: request.request_id,
                window: request.window,
                focused: focused
            )
        )
        log("focus: \(focused)")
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
        log("shutdown")
        shuttingDown = true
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
