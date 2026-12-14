// @author kongweiguang

//! Production adapter: the paired Tools session ↔ guest helper relay.
//!
//! This layer is deliberately thin. It translates the application port into
//! bounded `HelperRequest`s and maps the relay's stable failures back. It does
//! not open a socket, spawn a process or read a file:
//!
//! * the relay registry is owned by `taovm-guest-host`, which only creates a
//!   session after the paired TLS handshake negotiated the `apps` capability;
//! * every request is queued for a guest poll, so the host never writes an
//!   unsolicited frame into the authenticated session;
//! * frames, windows and inputs all carry the helper-session generation. A
//!   response that names another stream/window is rejected by the relay before
//!   it reaches this adapter.
//!
//! When no relay is connected, `status` still returns a complete capability
//! report (helper disconnected/missing), so the UI has an actionable reason and
//! no call can fall through to synthetic data.

use std::sync::Arc;
use std::time::Duration;

use taovm_application::apps::{
    AppsAdapterKind, AppsCaptureRequest, AppsChannelError, AppsChannelErrorCode, AppsChannelStatus,
    AppsFocusRequest, AppsFrameRequest, AppsInputEvent, AppsInputRequest, AppsKeyModifiers,
    AppsOpenReply, AppsOpenRequest, AppsRawFrame, AppsReconnectRequest, AppsReleaseInputRequest,
    AppsStopCaptureRequest, AppsWindowKey, GuestAppsChannel, IconImage,
};
use taovm_apps_host::{AppsRelayHub, AppsRelaySession, RelayError, RelayErrorCode};
use taovm_apps_protocol::{
    AppListEntry, BundleId, Generation, HelperErrorCode, HelperRequest, HelperResponse,
    MAX_LIST_APPS, PROTOCOL_VERSION, RequestId, WindowRef,
};
use taovm_domain::MachineId;

/// Control operations (catalog, windows, launch, icon, capture start/stop) use
/// this bound. A real LaunchServices query can be slow, but a minute-long wait
/// would freeze a proxy window's retry button.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// Starting ScreenCaptureKit can take several seconds on a cold helper.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(10);
/// Input is acknowledged through the next poll; one second is generous and
/// keeps a stuck selection from holding a modifier indefinitely.
const INPUT_TIMEOUT: Duration = Duration::from_secs(1);
/// Restarting the helper includes terminating the old child and a fresh
/// welcome/permission round trip.
const RESTART_TIMEOUT: Duration = Duration::from_secs(10);
/// Icon edge requested from the helper. The host renders at 32–64 px; 128 keeps
/// Retina tiles crisp without asking for a 256 px payload.
const ICON_SIZE: u16 = 128;

/// Adapter over the shared relay registry.
pub struct HostHelperAppsChannel {
    hub: Option<AppsRelayHub>,
}

impl HostHelperAppsChannel {
    /// Build the production adapter. `None` means this binary/assembly has no
    /// guest relay configured; it is not a fallback to fixture data.
    pub fn new(hub: Option<AppsRelayHub>) -> Self {
        Self { hub }
    }

    /// Look up the live session for exactly this machine generation.
    fn session(
        &self,
        machine: MachineId,
        generation: u64,
    ) -> Result<Arc<AppsRelaySession>, AppsChannelError> {
        let Some(hub) = &self.hub else {
            return Err(AppsChannelError::new(
                AppsChannelErrorCode::NotReady,
                "应用助手中继未装配；本版本不会回退到模拟目录",
            ));
        };
        hub.session(machine.as_uuid(), generation).ok_or_else(|| {
            AppsChannelError::new(
                AppsChannelErrorCode::NotReady,
                "已配对的 TaoVM Tools 没有运行应用助手；请先在来宾终端运行 taovm-tools --apps",
            )
        })
    }

    /// Allocate a request id and issue one helper request.
    fn request(
        &self,
        machine: MachineId,
        generation: u64,
        request: impl FnOnce(RequestId) -> HelperRequest,
        timeout: Duration,
    ) -> Result<HelperResponse, AppsChannelError> {
        let session = self.session(machine, generation)?;
        let request_id = session.next_request_id().map_err(relay_error)?;
        let request = request(request_id);
        session.issue(request, timeout).map_err(relay_error)
    }

    /// Current report without I/O. The adapter identity is always HostHelper,
    /// even when the relay is absent, so the UI never mislabels production state
    /// as a fixture or as \"no adapter in this build\".
    fn report(
        &self,
        machine: MachineId,
        generation: u64,
    ) -> (taovm_apps_host::RelayReport, String) {
        let Some(hub) = &self.hub else {
            let mut status = taovm_apps_host::HostStatus::new(taovm_apps_host::HostPlatform::MacOs);
            status.set_helper_missing();
            return (
                taovm_apps_host::RelayReport {
                    report: status.report(),
                    connected: false,
                },
                "应用助手中继未装配；检查来宾工具版本与产品安装".to_owned(),
            );
        };
        let report = hub.report(machine.as_uuid(), generation);
        let detail = if report.connected {
            format!("已配对工具连接：{}", report.report.helper.label())
        } else {
            format!(
                "已配对工具连接未运行应用助手（{}）；在来宾终端运行 taovm-tools --apps",
                report.report.helper.label()
            )
        };
        (report, detail)
    }
}

impl GuestAppsChannel for HostHelperAppsChannel {
    /// Cached capability report; never performs I/O and never fabricates a row.
    fn status(&self, machine: MachineId, generation: u64) -> AppsChannelStatus {
        let (report, detail) = self.report(machine, generation);
        AppsChannelStatus {
            report: report.report,
            adapter: AppsAdapterKind::HostHelper,
            detail: Some(detail),
        }
    }

    /// One bounded catalog snapshot.
    fn list_apps(
        &self,
        machine: MachineId,
        machine_generation: u64,
    ) -> Result<Vec<AppListEntry>, AppsChannelError> {
        let response = self.request(
            machine,
            machine_generation,
            |request_id| HelperRequest::ListApps {
                request_id,
                limit: MAX_LIST_APPS,
            },
            CONTROL_TIMEOUT,
        )?;
        match response {
            HelperResponse::Apps { apps, .. } => Ok(apps),
            other => Err(unexpected("应用目录", &other)),
        }
    }

    /// Identity-only window list for one app.
    fn list_windows(
        &self,
        machine: MachineId,
        machine_generation: u64,
        bundle: &BundleId,
    ) -> Result<Vec<WindowRef>, AppsChannelError> {
        let response = self.request(
            machine,
            machine_generation,
            |request_id| HelperRequest::ListWindows {
                request_id,
                bundle_id: bundle.clone(),
            },
            CONTROL_TIMEOUT,
        )?;
        match response {
            HelperResponse::Windows {
                bundle_id, windows, ..
            } if bundle_id.matches(bundle) => Ok(windows),
            HelperResponse::Windows { .. } => Err(AppsChannelError::new(
                AppsChannelErrorCode::Protocol,
                "应用助手返回了其他应用的窗口列表",
            )),
            other => Err(unexpected("窗口列表", &other)),
        }
    }

    /// Launch or activate one app; the helper resolves the bundle itself.
    fn open(&self, request: &AppsOpenRequest<'_>) -> Result<AppsOpenReply, AppsChannelError> {
        let response = self.request(
            request.machine,
            request.machine_generation,
            |request_id| HelperRequest::OpenApp {
                request_id,
                bundle_id: request.bundle.clone(),
                mode: request.mode,
                focus_existing: true,
            },
            CONTROL_TIMEOUT,
        )?;
        match response {
            HelperResponse::OpenResult {
                bundle_id,
                outcome,
                window,
                ..
            } if bundle_id.matches(request.bundle) => Ok(AppsOpenReply { outcome, window }),
            HelperResponse::OpenResult { .. } => Err(AppsChannelError::new(
                AppsChannelErrorCode::Protocol,
                "应用助手返回了其他应用的启动结果",
            )),
            other => Err(unexpected("应用启动", &other)),
        }
    }

    /// One PNG icon, already validated by the protocol type.
    fn icon(
        &self,
        machine: MachineId,
        machine_generation: u64,
        bundle: &BundleId,
    ) -> Result<IconImage, AppsChannelError> {
        let response = self.request(
            machine,
            machine_generation,
            |request_id| HelperRequest::Icon {
                request_id,
                bundle_id: bundle.clone(),
                size: ICON_SIZE,
            },
            CONTROL_TIMEOUT,
        )?;
        match response {
            HelperResponse::Icon {
                bundle_id,
                width,
                height,
                png,
                ..
            } if bundle_id.matches(bundle) => IconImage::new(bundle_id, width, height, png)
                .map_err(|_| {
                    AppsChannelError::new(AppsChannelErrorCode::Protocol, "应用图标尺寸或图片无效")
                }),
            HelperResponse::Icon { .. } => Err(AppsChannelError::new(
                AppsChannelErrorCode::Protocol,
                "应用助手返回了其他应用的图标",
            )),
            other => Err(unexpected("应用图标", &other)),
        }
    }

    /// Make the guest app/window frontmost and bind the exact stream as the
    /// input target. A `focused:false` answer is a rejection, not success.
    fn focus_window(&self, request: &AppsFocusRequest<'_>) -> Result<(), AppsChannelError> {
        let response = self.request(
            request.machine,
            request.machine_generation,
            |request_id| HelperRequest::FocusWindow {
                request_id,
                stream_id: request.stream_id,
                window: request.window.clone(),
            },
            CONTROL_TIMEOUT,
        )?;
        match response {
            HelperResponse::FocusResult {
                stream_id,
                window,
                focused,
                ..
            } if stream_id == request.stream_id && window.same_window(request.window) => {
                if focused {
                    Ok(())
                } else {
                    Err(AppsChannelError::new(
                        AppsChannelErrorCode::Rejected,
                        "来宾应用没有确认窗口焦点",
                    )
                    .with_helper(HelperErrorCode::InputNotFocused))
                }
            }
            HelperResponse::FocusResult { .. } => Err(AppsChannelError::new(
                AppsChannelErrorCode::Protocol,
                "应用助手确认了不同的聚焦窗口",
            )),
            other => Err(unexpected("聚焦窗口", &other)),
        }
    }

    /// Release held guest input through the recovery request. It deliberately
    /// does not consult host focus or the stream phase; that is the whole point
    /// of a release after failure/close.
    fn release_input(&self, request: &AppsReleaseInputRequest<'_>) -> Result<(), AppsChannelError> {
        let generation = Generation::new(request.session_generation).map_err(|_| {
            AppsChannelError::new(
                AppsChannelErrorCode::Protocol,
                "应用会话代次无效，无法释放输入",
            )
        })?;
        let response = self.request(
            request.machine,
            request.machine_generation,
            move |request_id| HelperRequest::ReleaseInput {
                request_id,
                session_generation: generation,
                stream_id: request.stream_id,
                window: request.window.clone(),
            },
            INPUT_TIMEOUT,
        )?;
        match response {
            HelperResponse::InputResult { accepted: true, .. } => Ok(()),
            HelperResponse::InputResult {
                accepted: false, ..
            } => Err(AppsChannelError::new(
                AppsChannelErrorCode::Rejected,
                "应用助手没有接受输入释放",
            )),
            other => Err(unexpected("释放输入", &other)),
        }
    }

    /// Start capture for a bound stream and verify the echoed identity.
    fn start_capture(&self, request: &AppsCaptureRequest<'_>) -> Result<(), AppsChannelError> {
        let generation = Generation::new(request.session_generation).map_err(|_| {
            AppsChannelError::new(
                AppsChannelErrorCode::Protocol,
                "应用会话代次无效，无法开始采集",
            )
        })?;
        let response = self.request(
            request.machine,
            request.machine_generation,
            move |request_id| HelperRequest::StartCapture {
                request_id,
                stream_id: request.stream_id,
                generation,
                window: request.window.clone(),
                budget: *request.budget,
            },
            CAPTURE_TIMEOUT,
        )?;
        match response {
            HelperResponse::CaptureStarted {
                stream_id,
                generation,
                window,
                ..
            } if stream_id == request.stream_id
                && generation.get() == request.session_generation
                && window.same_window(request.window) =>
            {
                Ok(())
            }
            HelperResponse::CaptureStarted { .. } => Err(AppsChannelError::new(
                AppsChannelErrorCode::Protocol,
                "应用助手确认了不同的采集流或窗口",
            )),
            other => Err(unexpected("开始采集", &other)),
        }
    }

    /// Stop one stream. The helper treats an unknown id as already stopped.
    fn stop_capture(&self, request: &AppsStopCaptureRequest<'_>) -> Result<(), AppsChannelError> {
        let response = self.request(
            request.machine,
            request.machine_generation,
            |request_id| HelperRequest::StopCapture {
                request_id,
                stream_id: request.stream_id,
            },
            CONTROL_TIMEOUT,
        )?;
        match response {
            HelperResponse::CaptureStopped { stream_id, .. } if stream_id == request.stream_id => {
                Ok(())
            }
            HelperResponse::CaptureStopped { .. } => Err(AppsChannelError::new(
                AppsChannelErrorCode::Protocol,
                "应用助手停止采集时返回了不同的流标识",
            )),
            // The helper may have already lost the stream when the app/window
            // disappeared; a stop is idempotent from the host's perspective.
            HelperResponse::Error {
                code: HelperErrorCode::WindowNotFound,
                ..
            } => Ok(()),
            other => Err(unexpected("停止采集", &other)),
        }
    }

    /// Wait for one complete frame from the relay. A closed stream returns
    /// `None` so a proxy that is being closed does not mark a capture failure.
    fn next_frame(
        &self,
        request: &AppsFrameRequest<'_>,
    ) -> Result<Option<AppsRawFrame>, AppsChannelError> {
        let session = self.session(request.machine, request.machine_generation)?;
        match session.next_frame(
            request.stream_id,
            request.after_sequence,
            Duration::from_millis(request.timeout_millis),
        ) {
            Ok(Some(frame)) => Ok(Some(AppsRawFrame {
                header: frame.header,
                pixels: frame.pixels,
            })),
            Ok(None) => Ok(None),
            Err(error) if error.code() == RelayErrorCode::NotStreaming => Ok(None),
            Err(error) => Err(relay_error(error)),
        }
    }

    /// Forward one bounded input event and wait for the helper's acknowledgement.
    fn input(&self, request: &AppsInputRequest<'_>) -> Result<(), AppsChannelError> {
        let event = map_input(request.event);
        let generation = Generation::new(request.session_generation).map_err(|_| {
            AppsChannelError::new(
                AppsChannelErrorCode::Protocol,
                "应用会话代次无效，无法发送输入",
            )
        })?;
        let response = self.request(
            request.machine,
            request.machine_generation,
            move |request_id| HelperRequest::Input {
                request_id,
                session_generation: generation,
                stream_id: request.stream_id,
                window: request.window.clone(),
                event,
            },
            INPUT_TIMEOUT,
        )?;
        match response {
            HelperResponse::InputResult { accepted: true, .. } => Ok(()),
            HelperResponse::InputResult {
                accepted: false, ..
            } => Err(AppsChannelError::new(
                AppsChannelErrorCode::Rejected,
                "应用助手没有接受本次输入",
            )),
            HelperResponse::Error { code, .. } if code == HelperErrorCode::InputNotFocused => Err(
                AppsChannelError::new(AppsChannelErrorCode::Rejected, "目标窗口未获得焦点")
                    .with_helper(code),
            ),
            other => Err(unexpected("输入", &other)),
        }
    }

    /// Restart the helper and wait for a fresh welcome plus permission report.
    fn reconnect(&self, request: &AppsReconnectRequest<'_>) -> Result<(), AppsChannelError> {
        let session = self.session(request.machine, request.machine_generation)?;
        session.restart(RESTART_TIMEOUT).map_err(relay_error)
    }

    /// Never serve a synthetic session. The fixture is a separate adapter.
    fn allows_offline_session(&self) -> bool {
        false
    }
}

/// Map one application input event onto the wire value. No keycode is guessed
/// here; the helper maps the normalized key name or rejects it.
fn map_input(event: &AppsInputEvent) -> taovm_apps_protocol::InputEvent {
    match event {
        AppsInputEvent::PointerMove { x, y } => {
            taovm_apps_protocol::InputEvent::PointerMove { x: *x, y: *y }
        }
        AppsInputEvent::PointerButton { button, pressed } => {
            taovm_apps_protocol::InputEvent::PointerButton {
                button: match button {
                    taovm_application::apps::AppsPointerButton::Left => {
                        taovm_apps_protocol::InputButton::Left
                    }
                    taovm_application::apps::AppsPointerButton::Right => {
                        taovm_apps_protocol::InputButton::Right
                    }
                    taovm_application::apps::AppsPointerButton::Middle => {
                        taovm_apps_protocol::InputButton::Middle
                    }
                },
                pressed: *pressed,
            }
        }
        AppsInputEvent::Wheel { delta_x, delta_y } => taovm_apps_protocol::InputEvent::Wheel {
            delta_x: *delta_x,
            delta_y: *delta_y,
        },
        AppsInputEvent::Key {
            key,
            modifiers,
            pressed,
        } => taovm_apps_protocol::InputEvent::Key {
            key: key.clone(),
            modifiers: map_modifiers(*modifiers),
            pressed: *pressed,
        },
        AppsInputEvent::Text { text } => {
            taovm_apps_protocol::InputEvent::Text { text: text.clone() }
        }
    }
}

/// Map the application's modifier set one-to-one. `platform` stays Command and
/// is never merged into control.
fn map_modifiers(modifiers: AppsKeyModifiers) -> taovm_apps_protocol::InputModifiers {
    taovm_apps_protocol::InputModifiers {
        control: modifiers.control,
        alt: modifiers.alt,
        shift: modifiers.shift,
        platform: modifiers.platform,
        function: modifiers.function,
    }
}

/// Map a relay failure to the application's stable channel errors.
fn relay_error(error: RelayError) -> AppsChannelError {
    let code = match error.code() {
        RelayErrorCode::NotConnected | RelayErrorCode::NotReady => AppsChannelErrorCode::NotReady,
        RelayErrorCode::StaleGeneration | RelayErrorCode::Superseded => {
            AppsChannelErrorCode::StaleGeneration
        }
        RelayErrorCode::Disconnected => AppsChannelErrorCode::Failed,
        RelayErrorCode::Protocol => AppsChannelErrorCode::Protocol,
        RelayErrorCode::Busy | RelayErrorCode::Timeout => AppsChannelErrorCode::Failed,
        RelayErrorCode::Rejected | RelayErrorCode::NotStreaming => AppsChannelErrorCode::Failed,
    };
    let mut mapped = AppsChannelError::new(code, error.message());
    if let Some(helper) = error.helper() {
        mapped = mapped.with_helper(helper);
    }
    mapped
}

/// A response of the wrong shape is a protocol failure; a helper `error` is a
/// rejected operation with a stable code, not a framing bug. Keeping the two
/// apart lets the application choose the right next step without parsing text.
fn unexpected(operation: &str, response: &HelperResponse) -> AppsChannelError {
    if let HelperResponse::Error { code, .. } = response {
        return AppsChannelError::new(
            AppsChannelErrorCode::Failed,
            format!("应用助手拒绝了{operation}（{}）", code.as_str()),
        )
        .with_helper(*code);
    }
    AppsChannelError::new(
        AppsChannelErrorCode::Protocol,
        format!("应用助手对{operation}返回了意外响应"),
    )
}

/// Keep the protocol version visible to diagnostics without exposing a second
/// source of truth; the helper's welcome is still checked by `HostStatus`.
pub const EXPECTED_PROTOCOL_VERSION: u16 = PROTOCOL_VERSION;

/// Window key used by the application layer. Re-exported here so callers of the
/// adapter do not need to depend on the rule crate for a single alias.
pub type AdapterWindowKey = AppsWindowKey;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use taovm_apps_protocol::{
        AppsRelayGuest, AppsRelayHost, ChunkBytes, FrameBudget, FrameHeader, HelperCapabilities,
        HelperVersion, PermissionStatus, RELAY_VERSION, StreamId, WindowRef,
    };

    /// Poll until the adapter's command is queued. The adapter waits on the
    /// relay, so the command may not be visible on the first poll.
    fn poll_command(session: &AppsRelaySession) -> taovm_apps_protocol::AppsRelayCommand {
        for _ in 0..200 {
            let reply = session
                .observe(AppsRelayGuest::AppsPoll {
                    relay_version: RELAY_VERSION,
                })
                .unwrap()
                .unwrap();
            if let AppsRelayHost::AppsCommand {
                command: Some(command),
                ..
            } = reply
            {
                return command;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("relay command did not arrive");
    }

    /// A hub with one ready relay session, without any socket or process.
    fn ready_hub(machine: MachineId, generation: u64) -> (AppsRelayHub, Arc<AppsRelaySession>) {
        let hub = AppsRelayHub::new();
        let session = hub.open(machine.as_uuid(), generation, uuid::Uuid::new_v4());
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::Welcome {
                    request_id: RequestId::new(1).unwrap(),
                    protocol_version: PROTOCOL_VERSION,
                    helper_version: HelperVersion::parse("0.2.0-p18").unwrap(),
                    capabilities: HelperCapabilities::p18(),
                },
            })
            .unwrap();
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::PermissionReport {
                    request_id: RequestId::new(2).unwrap(),
                    screen_recording: PermissionStatus::Granted,
                    accessibility: PermissionStatus::Granted,
                },
            })
            .unwrap();
        (hub, session)
    }

    /// Without a relay the adapter still reports a complete, unavailable matrix
    /// and never falls back to an empty catalog that could look like \"no apps\".
    #[test]
    fn no_relay_reports_unavailable_without_fixture_data() {
        let adapter = HostHelperAppsChannel::new(None);
        let machine = MachineId::new_v4();
        let status = adapter.status(machine, 7);
        assert_eq!(status.adapter, AppsAdapterKind::HostHelper);
        assert!(status.detail.unwrap().contains("未装配"));
        let error = adapter.list_apps(machine, 7).unwrap_err();
        assert_eq!(error.code(), AppsChannelErrorCode::NotReady);
    }

    /// A connected but not-yet-handshaken session is NotReady, not an empty
    /// catalog; the capability report explains the state.
    #[test]
    fn connected_without_handshake_is_not_ready() {
        let machine = MachineId::new_v4();
        let hub = AppsRelayHub::new();
        hub.open(machine.as_uuid(), 7, uuid::Uuid::new_v4());
        let adapter = HostHelperAppsChannel::new(Some(hub));
        let status = adapter.status(machine, 7);
        assert_eq!(status.adapter, AppsAdapterKind::HostHelper);
        assert!(status.detail.unwrap().contains("正在启动"));
        let error = adapter.list_apps(machine, 7).unwrap_err();
        assert_eq!(error.code(), AppsChannelErrorCode::NotReady);
    }

    /// A host command is translated one-to-one and the response is returned.
    #[test]
    fn list_apps_translates_the_relay_response() {
        let machine = MachineId::new_v4();
        let (hub, session) = ready_hub(machine, 7);
        let adapter = HostHelperAppsChannel::new(Some(hub));
        let waiter = std::thread::spawn(move || adapter.list_apps(machine, 7));
        // Answer the queued ListApps command.
        let command = poll_command(&session);
        let taovm_apps_protocol::AppsRelayCommand::Helper {
            request: HelperRequest::ListApps { request_id, .. },
        } = command
        else {
            panic!("expected list_apps command");
        };
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::Apps {
                    request_id,
                    apps: Vec::new(),
                    truncated: false,
                },
            })
            .unwrap();
        assert!(waiter.join().unwrap().unwrap().is_empty());
    }

    /// A permission refusal on capture start becomes a precise helper code, not
    /// a generic \"no picture\".
    #[test]
    fn capture_refusal_keeps_the_helper_code() {
        let machine = MachineId::new_v4();
        let (hub, session) = ready_hub(machine, 7);
        let adapter = HostHelperAppsChannel::new(Some(hub));
        let window =
            WindowRef::new(42, 900, BundleId::parse("com.apple.TextEdit").unwrap()).unwrap();
        let budget = FrameBudget::single_app();
        let waiter = std::thread::spawn(move || {
            let request = AppsCaptureRequest {
                machine,
                machine_generation: 7,
                session_generation: 3,
                window: &window,
                stream_id: StreamId::new(1).unwrap(),
                budget: &budget,
            };
            adapter.start_capture(&request)
        });
        let command = poll_command(&session);
        let taovm_apps_protocol::AppsRelayCommand::Helper {
            request: HelperRequest::StartCapture { request_id, .. },
        } = command
        else {
            panic!("expected start_capture command");
        };
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::Error {
                    request_id: Some(request_id),
                    stream_id: None,
                    code: HelperErrorCode::ScreenRecordingNotGranted,
                    stage: taovm_apps_protocol::HelperStage::Capture,
                },
            })
            .unwrap();
        let error = waiter.join().unwrap().unwrap_err();
        assert_eq!(error.code(), AppsChannelErrorCode::Failed);
        assert_eq!(
            error.helper(),
            Some(HelperErrorCode::ScreenRecordingNotGranted)
        );
    }

    /// Focus goes all the way to the helper with the exact stream and window;
    /// `focused:false` is a rejection, not a successful host focus.
    #[test]
    fn focus_translates_stream_and_rejects_unconfirmed_focus() {
        let machine = MachineId::new_v4();
        let (hub, session) = ready_hub(machine, 7);
        let window =
            WindowRef::new(42, 900, BundleId::parse("com.apple.TextEdit").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let waiter = {
            let adapter = HostHelperAppsChannel::new(Some(hub.clone()));
            let window = window.clone();
            std::thread::spawn(move || {
                let request = AppsFocusRequest {
                    machine,
                    machine_generation: 7,
                    session_generation: 3,
                    stream_id: stream,
                    window: &window,
                };
                adapter.focus_window(&request)
            })
        };
        let command = poll_command(&session);
        let taovm_apps_protocol::AppsRelayCommand::Helper {
            request:
                HelperRequest::FocusWindow {
                    request_id,
                    stream_id,
                    window: echoed,
                },
        } = command
        else {
            panic!("expected focus_window command");
        };
        assert_eq!(stream_id, stream);
        assert!(echoed.same_window(&window));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::FocusResult {
                    request_id,
                    stream_id,
                    window: echoed,
                    focused: true,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();

        // A helper that cannot confirm the key window is a rejection.
        let waiter = {
            let adapter = HostHelperAppsChannel::new(Some(hub));
            let window = window.clone();
            std::thread::spawn(move || {
                let request = AppsFocusRequest {
                    machine,
                    machine_generation: 7,
                    session_generation: 3,
                    stream_id: stream,
                    window: &window,
                };
                adapter.focus_window(&request)
            })
        };
        let command = poll_command(&session);
        let taovm_apps_protocol::AppsRelayCommand::Helper {
            request:
                HelperRequest::FocusWindow {
                    request_id,
                    stream_id,
                    window: echoed,
                },
        } = command
        else {
            panic!("expected second focus_window command");
        };
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::FocusResult {
                    request_id,
                    stream_id,
                    window: echoed,
                    focused: false,
                },
            })
            .unwrap();
        let error = waiter.join().unwrap().unwrap_err();
        assert_eq!(error.code(), AppsChannelErrorCode::Rejected);
        assert_eq!(error.helper(), Some(HelperErrorCode::InputNotFocused));
    }

    /// Release is a separate helper request and does not consult host focus.
    #[test]
    fn release_translates_the_recovery_request() {
        let machine = MachineId::new_v4();
        let (hub, session) = ready_hub(machine, 7);
        let window =
            WindowRef::new(42, 900, BundleId::parse("com.apple.TextEdit").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let waiter = {
            let adapter = HostHelperAppsChannel::new(Some(hub));
            let window = window.clone();
            std::thread::spawn(move || {
                let request = AppsReleaseInputRequest {
                    machine,
                    machine_generation: 7,
                    session_generation: 3,
                    stream_id: stream,
                    window: &window,
                };
                adapter.release_input(&request)
            })
        };
        let command = poll_command(&session);
        let taovm_apps_protocol::AppsRelayCommand::Helper {
            request:
                HelperRequest::ReleaseInput {
                    request_id,
                    stream_id,
                    window: echoed,
                    ..
                },
        } = command
        else {
            panic!("expected release_input command");
        };
        assert_eq!(stream_id, stream);
        assert!(echoed.same_window(&window));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::InputResult {
                    request_id,
                    accepted: true,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
    }

    /// Input carries the exact stream/window so the helper can bind it to the
    /// focused target and reject a background sibling window.
    #[test]
    fn input_carries_stream_identity() {
        let machine = MachineId::new_v4();
        let (hub, session) = ready_hub(machine, 7);
        let window =
            WindowRef::new(42, 900, BundleId::parse("com.apple.TextEdit").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let waiter = {
            let adapter = HostHelperAppsChannel::new(Some(hub));
            let window = window.clone();
            std::thread::spawn(move || {
                let event = AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                };
                let request = AppsInputRequest {
                    machine,
                    machine_generation: 7,
                    session_generation: 3,
                    stream_id: stream,
                    window: &window,
                    event: &event,
                };
                adapter.input(&request)
            })
        };
        let command = poll_command(&session);
        let taovm_apps_protocol::AppsRelayCommand::Helper {
            request:
                HelperRequest::Input {
                    request_id,
                    stream_id,
                    window: echoed,
                    ..
                },
        } = command
        else {
            panic!("expected input command");
        };
        assert_eq!(stream_id, stream);
        assert!(echoed.same_window(&window));
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::InputResult {
                    request_id,
                    accepted: true,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();
    }

    /// A frame delivered by the relay is exposed with its header unchanged.
    #[test]
    fn next_frame_exposes_the_relay_frame() {
        let machine = MachineId::new_v4();
        let (hub, session) = ready_hub(machine, 7);
        let window =
            WindowRef::new(42, 900, BundleId::parse("com.apple.TextEdit").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let budget = FrameBudget::single_app();
        let start = HelperRequest::StartCapture {
            request_id: session.next_request_id().unwrap(),
            stream_id: stream,
            generation: Generation::new(3).unwrap(),
            window: window.clone(),
            budget,
        };
        let start_id = start.request_id();
        let waiter = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.issue(start, Duration::from_secs(1)))
        };
        let command = poll_command(&session);
        let taovm_apps_protocol::AppsRelayCommand::Helper {
            request: HelperRequest::StartCapture { .. },
        } = command
        else {
            panic!("expected start_capture");
        };
        session
            .observe(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::CaptureStarted {
                    request_id: start_id,
                    stream_id: stream,
                    generation: Generation::new(3).unwrap(),
                    window: window.clone(),
                    width: 320,
                    height: 200,
                },
            })
            .unwrap();
        waiter.join().unwrap().unwrap();

        let header = FrameHeader {
            generation: Generation::new(3).unwrap(),
            stream_id: stream,
            sequence: 1,
            window_id: window.window_id,
            owner_pid: window.owner_pid,
            width: 320,
            height: 200,
            stride: 320 * 4,
            timestamp_micros: 9,
        };
        let mut payload = header.encode().to_vec();
        payload.extend(std::iter::repeat_n(4_u8, header.pixel_bytes()));
        let chunk_count = AppsRelayGuest::expected_chunks(payload.len()).unwrap();
        for index in 0..chunk_count {
            let start = index as usize * taovm_apps_protocol::MAX_CHUNK_BYTES;
            let end = (start + taovm_apps_protocol::MAX_CHUNK_BYTES).min(payload.len());
            session
                .observe(AppsRelayGuest::AppsFrame {
                    relay_version: RELAY_VERSION,
                    stream_id: stream,
                    frame_sequence: 1,
                    chunk_index: index,
                    chunk_count,
                    data: ChunkBytes::new(payload[start..end].to_vec()).unwrap(),
                })
                .unwrap();
        }
        let adapter = HostHelperAppsChannel::new(Some(hub));
        let request = AppsFrameRequest {
            machine,
            machine_generation: 7,
            session_generation: 3,
            window: &window,
            stream_id: stream,
            after_sequence: 0,
            timeout_millis: 100,
        };
        let frame = adapter.next_frame(&request).unwrap().unwrap();
        assert_eq!(frame.header.sequence, 1);
        assert_eq!(frame.pixels.len(), 320 * 200 * 4);
    }
}
