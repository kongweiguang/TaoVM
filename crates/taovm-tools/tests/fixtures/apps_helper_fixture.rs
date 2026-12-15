// @author kongweiguang

//! Test-only mock of `swift/Sources/TaoVMAppsHelper`'s stdio wire contract.
//!
//! Why this exists: Windows cannot compile Swift or exercise macOS TCC, but the
//! Rust Tools host-side process supervision and helper protocol still need a
//! real child process speaking the same length-prefixed envelopes and v2 JSON
//! messages. This fixture implements only synthetic data and never starts an
//! app, reads a screen or clipboard, or requests/forges an OS permission. The
//! integration test copies it next to the isolated Tools test subprocess under
//! the fixed sibling name; Tools starts it with no arguments, exactly like the
//! macOS helper. It is a Cargo test-only example, never a release binary.

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::time::Duration;

/// Envelope kinds mirror `Wire.swift`: one byte kind, BE u32 length, payload.
const KIND_CONTROL: u8 = 1;
const KIND_FRAME: u8 = 2;
const MAX_CONTROL: usize = 256 * 1024;
const MAX_FRAME: usize = 32 * 1024 * 1024 + 64;
const MAX_STREAMS: usize = 4;
const FRAME_WIDTH: u32 = 320;
const FRAME_HEIGHT: u32 = 200;
/// Deliberately longer than the host's late-callback timeout in the test.
const SLOW_DELAY: Duration = Duration::from_millis(800);
const RAW_SLEEP: Duration = Duration::from_millis(1_500);
/// Synthetic privacy sentinels: they exist in helper stderr / extra response
/// fields and must never reach Tools stdout events or host errors/reports.
const SENTINEL_TITLE: &str = "CONFIDENTIAL_TITLE_9f3a";
const SENTINEL_PATH: &str = "PrivatePath_7c2e/Document.txt";

const BUNDLE_SLOW: &str = "com.taovm.fixture.slow";
const BUNDLE_CRASH: &str = "com.taovm.fixture.crash";
const BUNDLE_BAD_ENVELOPE: &str = "com.taovm.fixture.bad-envelope";
const BUNDLE_OVERSIZED: &str = "com.taovm.fixture.oversized";
const BUNDLE_OVERBUDGET: &str = "com.taovm.fixture.overbudget";

#[derive(Clone)]
struct Window {
    window_id: u64,
    owner_pid: u32,
    bundle_id: String,
}

impl Window {
    /// Serialize the exact three-field identity shape Swift emits; no title or
    /// path is part of the protocol identity.
    fn to_value(&self) -> Value {
        json!({
            "window_id": self.window_id,
            "owner_pid": self.owner_pid,
            "bundle_id": self.bundle_id,
        })
    }

    /// Window matching follows the protocol's case-insensitive bundle compare
    /// while keeping window id and pid strict.
    fn matches(&self, other: &Window) -> bool {
        self.window_id == other.window_id
            && self.owner_pid == other.owner_pid
            && self.bundle_id.eq_ignore_ascii_case(&other.bundle_id)
    }
}

struct Budget {
    max_width: u32,
    max_height: u32,
    max_fps: u32,
    max_bytes_per_frame: u32,
    max_bytes_per_second: u32,
}

struct Capture {
    stream_id: u64,
    generation: u64,
    window: Window,
    sequence: u64,
}

struct Helper {
    handshake: bool,
    captures: BTreeMap<u64, Capture>,
    focus: Option<(u64, Window)>,
}

/// Entry point: stderr is discarded by Tools by design, so the sentinel line
/// verifies the real child boundary does not relay diagnostics to the host.
fn main() {
    eprintln!("taovm-apps-helper fixture stderr path={SENTINEL_PATH} title={SENTINEL_TITLE}");
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut helper = Helper {
        handshake: false,
        captures: BTreeMap::new(),
        focus: None,
    };
    if let Err(error) = helper.run(&mut reader, &mut writer) {
        let _ = writeln!(io::stderr(), "fixture wire error: {error}");
        std::process::exit(2);
    }
}

impl Helper {
    /// Read control envelopes until EOF/shutdown or a scripted protocol break.
    fn run(&mut self, reader: &mut impl Read, writer: &mut impl Write) -> io::Result<()> {
        loop {
            let Some((kind, payload)) = read_envelope(reader)? else {
                return Ok(());
            };
            if kind != KIND_CONTROL {
                let _ = send_error(writer, None, None, "bad_request", "handshake");
                continue;
            }
            let keep_running = self.handle(writer, &payload)?;
            if !keep_running {
                return Ok(());
            }
        }
    }

    /// Dispatch one JSON request using the wire tags and bounds from
    /// `Messages.swift`; malformed requests get a fixed-code error.
    fn handle(&mut self, writer: &mut impl Write, payload: &[u8]) -> io::Result<bool> {
        let value: Value = match serde_json::from_slice(payload) {
            Ok(value) => value,
            Err(_) => {
                send_error(writer, None, None, "bad_request", "handshake")?;
                return Ok(true);
            }
        };
        let request_type = value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let request_id = value.get("request_id").and_then(Value::as_u64);
        if request_type != "hello" && !self.handshake {
            send_error(writer, request_id, None, "unsupported_request", "handshake")?;
            return Ok(true);
        }
        match request_type.as_str() {
            "hello" => {
                let protocol_version = value
                    .get("protocol_version")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let welcome = json!({
                    "type": "welcome",
                    "request_id": request_id.unwrap_or(0),
                    "protocol_version": 2,
                    "helper_version": "0.2.0-p18",
                    "capabilities": {
                        "app_catalog": true,
                        "icons": true,
                        "window_capture": true,
                        "window_focus": true,
                        "input_injection": true,
                    },
                });
                send_control(writer, welcome)?;
                if protocol_version != 2 {
                    return Ok(false);
                }
                self.handshake = true;
            }
            "permissions" => {
                send_control(
                    writer,
                    json!({
                        "type": "permission_report",
                        "request_id": request_id.unwrap_or(0),
                        "screen_recording": "granted",
                        "accessibility": "granted",
                    }),
                )?;
            }
            "list_apps" => {
                let limit = value.get("limit").and_then(Value::as_u64).unwrap_or(0);
                if !(1..=512).contains(&limit) {
                    send_error(writer, request_id, None, "bad_request", "catalog")?;
                    return Ok(true);
                }
                let apps: Vec<Value> = (0..limit)
                    .map(|index| {
                        json!({
                            "bundle_id": format!("com.taovm.fixture.longapp{index:03}"),
                            "display_name": format!(
                                "Fixture Application {index:03} {}",
                                "A".repeat(24)
                            ),
                            "is_running": index % 2 == 0,
                            "window_count": if index == 0 { 1 } else { 0 },
                        })
                    })
                    .collect();
                send_control(
                    writer,
                    json!({
                        "type": "apps",
                        "request_id": request_id.unwrap_or(0),
                        "apps": apps,
                        "truncated": false,
                    }),
                )?;
            }
            "list_windows" => {
                let bundle_id = value
                    .get("bundle_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if let Some(result) = self.scripted_failure(writer, &bundle_id)? {
                    return Ok(result);
                }
                let windows = fixture_windows(&bundle_id);
                send_control(
                    writer,
                    json!({
                        "type": "windows",
                        "request_id": request_id.unwrap_or(0),
                        "bundle_id": bundle_id,
                        "windows": windows.iter().map(Window::to_value).collect::<Vec<_>>(),
                    }),
                )?;
            }
            "icon" => {
                let bundle_id = value
                    .get("bundle_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let size = value.get("size").and_then(Value::as_u64).unwrap_or(0);
                if !(16..=256).contains(&size) {
                    send_error(writer, request_id, None, "bad_request", "icon")?;
                    return Ok(true);
                }
                let png = synthetic_png(size as u16);
                send_control(
                    writer,
                    json!({
                        "type": "icon",
                        "request_id": request_id.unwrap_or(0),
                        "bundle_id": bundle_id,
                        "width": size,
                        "height": size,
                        "png": base64_encode(&png),
                    }),
                )?;
            }
            "open_app" => {
                let bundle_id = value
                    .get("bundle_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let mode = value
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("quick_launch")
                    .to_owned();
                send_control(
                    writer,
                    json!({
                        "type": "open_result",
                        "request_id": request_id.unwrap_or(0),
                        "bundle_id": bundle_id,
                        "mode": mode,
                        "outcome": "activated_existing",
                        "window": null,
                    }),
                )?;
            }
            "start_capture" => {
                self.start_capture(writer, &value, request_id)?;
            }
            "stop_capture" => {
                let stream_id = value.get("stream_id").and_then(Value::as_u64).unwrap_or(0);
                if stream_id == 0 {
                    send_error(writer, request_id, None, "bad_request", "capture")?;
                    return Ok(true);
                }
                self.captures.remove(&stream_id);
                if self
                    .focus
                    .as_ref()
                    .is_some_and(|(focused_stream, _)| *focused_stream == stream_id)
                {
                    self.focus = None;
                }
                send_control(
                    writer,
                    json!({
                        "type": "capture_stopped",
                        "request_id": request_id.unwrap_or(0),
                        "stream_id": stream_id,
                    }),
                )?;
            }
            "focus_window" => {
                self.focus_window(writer, &value, request_id)?;
            }
            "input" => {
                self.input(writer, &value, request_id)?;
            }
            "release_input" => {
                let stream_id = value.get("stream_id").and_then(Value::as_u64).unwrap_or(0);
                let generation = value
                    .get("session_generation")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let window = value.get("window").and_then(parse_window);
                if stream_id == 0 || generation == 0 || window.is_none() {
                    send_error(writer, request_id, None, "bad_request", "input")?;
                    return Ok(true);
                }
                send_control(
                    writer,
                    json!({
                        "type": "input_result",
                        "request_id": request_id.unwrap_or(0),
                        "accepted": true,
                    }),
                )?;
            }
            "ping" => {
                send_control(
                    writer,
                    json!({
                        "type": "pong",
                        "request_id": request_id.unwrap_or(0),
                    }),
                )?;
            }
            "shutdown" => {
                send_control(
                    writer,
                    json!({
                        "type": "bye",
                        "request_id": request_id.unwrap_or(0),
                    }),
                )?;
                return Ok(false);
            }
            _ => {
                send_error(writer, request_id, None, "unsupported_request", "handshake")?;
            }
        }
        Ok(true)
    }

    /// Scripted per-bundle failure modes keep negative tests driven by real
    /// protocol requests instead of an out-of-band test channel.
    fn scripted_failure(
        &self,
        writer: &mut impl Write,
        bundle_id: &str,
    ) -> io::Result<Option<bool>> {
        match bundle_id {
            BUNDLE_CRASH => std::process::exit(7),
            BUNDLE_BAD_ENVELOPE => {
                writer.write_all(&[9, 0, 0, 0, 0])?;
                writer.flush()?;
                std::thread::sleep(RAW_SLEEP);
                Ok(Some(false))
            }
            BUNDLE_OVERSIZED => {
                // Declared 2 MiB control length exceeds the 256 KiB ceiling;
                // the reader must reject before allocating payload storage.
                writer.write_all(&[KIND_CONTROL, 0x00, 0x20, 0x00, 0x00])?;
                writer.flush()?;
                std::thread::sleep(RAW_SLEEP);
                Ok(Some(false))
            }
            _ => Ok(None),
        }
    }

    /// Validate the start request, reserve one of four streams, and emit the
    /// response followed by one chunked binary frame. Slow/over-budget bundles
    /// are deliberate mock deviations used to test host-side late-frame and
    /// budget rejection paths; they are never real capture behavior.
    fn start_capture(
        &mut self,
        writer: &mut impl Write,
        value: &Value,
        request_id: Option<u64>,
    ) -> io::Result<()> {
        let request_id = request_id.unwrap_or(0);
        let stream_id = value.get("stream_id").and_then(Value::as_u64).unwrap_or(0);
        let generation = value.get("generation").and_then(Value::as_u64).unwrap_or(0);
        let Some(window) = value.get("window").and_then(parse_window) else {
            send_error(
                writer,
                Some(request_id),
                (stream_id > 0).then_some(stream_id),
                "bad_request",
                "capture",
            )?;
            return Ok(());
        };
        let Some(_budget) = value.get("budget").and_then(parse_budget) else {
            send_error(
                writer,
                Some(request_id),
                Some(stream_id),
                "frame_budget_unsupported",
                "capture",
            )?;
            return Ok(());
        };
        if stream_id == 0 || generation == 0 {
            send_error(writer, Some(request_id), None, "bad_request", "capture")?;
            return Ok(());
        }
        if window.bundle_id == BUNDLE_CRASH {
            std::process::exit(7);
        }
        if self.captures.len() >= MAX_STREAMS {
            send_error(
                writer,
                Some(request_id),
                Some(stream_id),
                "stream_limit",
                "capture",
            )?;
            return Ok(());
        }
        let is_slow = window.bundle_id == BUNDLE_SLOW;
        // Frames always use the fixed synthetic size. The over-budget test
        // intentionally negotiates a smaller budget so this frame must be
        // rejected by the host rather than trusting helper-side clipping.
        let (width, height) = (FRAME_WIDTH, FRAME_HEIGHT);
        self.captures.insert(
            stream_id,
            Capture {
                stream_id,
                generation,
                window: window.clone(),
                sequence: 0,
            },
        );
        if is_slow {
            std::thread::sleep(SLOW_DELAY);
        }
        send_control(
            writer,
            json!({
                "type": "capture_started",
                "request_id": request_id,
                "stream_id": stream_id,
                "generation": generation,
                "window": window.to_value(),
                "width": width,
                "height": height,
            }),
        )?;
        if let Some(capture) = self.captures.get_mut(&stream_id) {
            capture.sequence = capture.sequence.saturating_add(1);
            let sequence = capture.sequence;
            let payload = frame_payload(capture, sequence, width, height);
            write_envelope(writer, KIND_FRAME, &payload)?;
        }
        Ok(())
    }

    /// Emit a deterministic focus result. Normal mode requires an active stream
    /// matching the window; the slow bundle delays the reply so the host timeout
    /// exercises stale-result suppression.
    fn focus_window(
        &mut self,
        writer: &mut impl Write,
        value: &Value,
        request_id: Option<u64>,
    ) -> io::Result<()> {
        let request_id = request_id.unwrap_or(0);
        let stream_id = value.get("stream_id").and_then(Value::as_u64).unwrap_or(0);
        let Some(window) = value.get("window").and_then(parse_window) else {
            send_error(writer, Some(request_id), None, "bad_request", "focus")?;
            return Ok(());
        };
        if stream_id == 0 {
            send_error(writer, Some(request_id), None, "bad_request", "focus")?;
            return Ok(());
        }
        let slow = window.bundle_id == BUNDLE_SLOW;
        let matches_capture = self
            .captures
            .get(&stream_id)
            .is_some_and(|capture| capture.window.matches(&window));
        if !slow && !matches_capture {
            send_error(writer, Some(request_id), None, "window_not_found", "focus")?;
            return Ok(());
        }
        if slow {
            std::thread::sleep(SLOW_DELAY);
        }
        self.focus = Some((stream_id, window.clone()));
        send_control(
            writer,
            json!({
                "type": "focus_result",
                "request_id": request_id,
                "stream_id": stream_id,
                "window": window.to_value(),
                "focused": true,
            }),
        )?;
        Ok(())
    }

    /// Validate input against the bound focus target and return the v2
    /// `input_result` shape. The slow bundle delays the accepted reply to test
    /// that the host does not record late input evidence.
    fn input(
        &mut self,
        writer: &mut impl Write,
        value: &Value,
        request_id: Option<u64>,
    ) -> io::Result<()> {
        let request_id = request_id.unwrap_or(0);
        let stream_id = value.get("stream_id").and_then(Value::as_u64).unwrap_or(0);
        let generation = value
            .get("session_generation")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let Some(window) = value.get("window").and_then(parse_window) else {
            send_error(writer, Some(request_id), None, "bad_request", "input")?;
            return Ok(());
        };
        let event_type = value
            .get("event")
            .and_then(Value::as_object)
            .and_then(|event| event.get("type"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let known_event = matches!(
            event_type,
            "pointer_move" | "pointer_button" | "wheel" | "key" | "text"
        );
        if stream_id == 0 || generation == 0 || !known_event {
            send_error(writer, Some(request_id), None, "bad_request", "input")?;
            return Ok(());
        }
        let focused = self
            .focus
            .as_ref()
            .is_some_and(|(focused_stream, focused_window)| {
                *focused_stream == stream_id && focused_window.matches(&window)
            });
        if !focused {
            send_error(writer, Some(request_id), None, "input_not_focused", "input")?;
            return Ok(());
        }
        if window.bundle_id == BUNDLE_SLOW {
            std::thread::sleep(SLOW_DELAY);
        }
        send_control(
            writer,
            json!({
                "type": "input_result",
                "request_id": request_id,
                "accepted": true,
            }),
        )?;
        Ok(())
    }
}

/// The fixture's synthetic window identities; slow/overbudget use their own
/// nonzero ids so late-response tests never reuse the main-flow window.
fn fixture_windows(bundle_id: &str) -> Vec<Window> {
    match bundle_id {
        BUNDLE_SLOW | BUNDLE_OVERBUDGET => vec![Window {
            window_id: 77,
            owner_pid: 700,
            bundle_id: bundle_id.to_owned(),
        }],
        _ => vec![
            Window {
                window_id: 42,
                owner_pid: 900,
                bundle_id: bundle_id.to_owned(),
            },
            Window {
                window_id: 43,
                owner_pid: 900,
                bundle_id: bundle_id.to_owned(),
            },
        ],
    }
}

/// Parse `WindowRefWire` and enforce the nonzero identity required by v2.
fn parse_window(value: &Value) -> Option<Window> {
    let window_id = value.get("window_id")?.as_u64()?;
    let owner_pid = value.get("owner_pid")?.as_u64()?;
    let bundle_id = value.get("bundle_id")?.as_str()?.to_owned();
    if window_id == 0 || owner_pid == 0 || owner_pid > u64::from(i32::MAX as u32) {
        return None;
    }
    Some(Window {
        window_id,
        owner_pid: u32::try_from(owner_pid).ok()?,
        bundle_id,
    })
}

/// Mirror `CaptureBudget.from` validation: reject out-of-range budgets instead
/// of clamping so the test fixture never silently changes helper semantics.
fn parse_budget(value: &Value) -> Option<Budget> {
    let budget = Budget {
        max_width: u32::try_from(value.get("max_width")?.as_u64()?).ok()?,
        max_height: u32::try_from(value.get("max_height")?.as_u64()?).ok()?,
        max_fps: u32::try_from(value.get("max_fps")?.as_u64()?).ok()?,
        max_bytes_per_frame: u32::try_from(value.get("max_bytes_per_frame")?.as_u64()?).ok()?,
        max_bytes_per_second: u32::try_from(value.get("max_bytes_per_second")?.as_u64()?).ok()?,
    };
    let valid = (160..=8192).contains(&budget.max_width)
        && (160..=8192).contains(&budget.max_height)
        && (1..=60).contains(&budget.max_fps)
        && (64 * 1024..=32 * 1024 * 1024).contains(&budget.max_bytes_per_frame)
        && budget.max_bytes_per_second >= budget.max_bytes_per_frame
        && budget.max_bytes_per_second <= 128 * 1024 * 1024;
    valid.then_some(budget)
}

/// Build the 64-byte BGRA8 frame header matching `WindowCapture.swift` and
/// `taovm-apps-protocol/src/frame.rs`: version u16, format u8, flags u8,
/// generation/stream/sequence/window u64s, pid/width/height/stride u32s,
/// reserved u32, timestamp u64. Pixels use a deterministic pattern so chunk
/// reassembly can be checked byte-for-byte.
fn frame_payload(capture: &Capture, sequence: u64, width: u32, height: u32) -> Vec<u8> {
    let stride = width * 4;
    let pixel_bytes = stride as usize * height as usize;
    let mut payload = Vec::with_capacity(64 + pixel_bytes);
    payload.extend_from_slice(&1_u16.to_be_bytes());
    payload.push(1);
    payload.push(0);
    payload.extend_from_slice(&capture.generation.to_be_bytes());
    payload.extend_from_slice(&capture.stream_id.to_be_bytes());
    payload.extend_from_slice(&sequence.to_be_bytes());
    payload.extend_from_slice(&capture.window.window_id.to_be_bytes());
    payload.extend_from_slice(&capture.window.owner_pid.to_be_bytes());
    payload.extend_from_slice(&width.to_be_bytes());
    payload.extend_from_slice(&height.to_be_bytes());
    payload.extend_from_slice(&stride.to_be_bytes());
    payload.extend_from_slice(&0_u32.to_be_bytes());
    payload.extend_from_slice(&(1_000_u64 + sequence).to_be_bytes());
    debug_assert_eq!(payload.len(), 64);
    payload.extend((0..pixel_bytes).map(|index| (index % 251) as u8));
    payload
}

/// Append a control response while deliberately adding path/title-looking
/// extra JSON fields. Rust's typed parser must strip unknown fields before the
/// host sees anything, proving those private fields never enter events/errors.
fn send_control(writer: &mut impl Write, mut message: Value) -> io::Result<()> {
    if let Some(object) = message.as_object_mut() {
        object.insert("title".to_owned(), Value::String(SENTINEL_TITLE.to_owned()));
        object.insert("path".to_owned(), Value::String(SENTINEL_PATH.to_owned()));
    }
    let bytes = serde_json::to_vec(&message).map_err(io::Error::other)?;
    write_envelope(writer, KIND_CONTROL, &bytes)
}

/// Emit the fixed helper error shape; `stage`/`code` are always static strings
/// so no guest content enters diagnostics.
fn send_error(
    writer: &mut impl Write,
    request_id: Option<u64>,
    stream_id: Option<u64>,
    code: &str,
    stage: &str,
) -> io::Result<()> {
    let mut object = Map::new();
    object.insert("type".to_owned(), Value::String("error".to_owned()));
    object.insert(
        "request_id".to_owned(),
        request_id.map(Value::from).unwrap_or(Value::Null),
    );
    object.insert(
        "stream_id".to_owned(),
        stream_id.map(Value::from).unwrap_or(Value::Null),
    );
    object.insert("code".to_owned(), Value::String(code.to_owned()));
    object.insert("stage".to_owned(), Value::String(stage.to_owned()));
    send_control(writer, Value::Object(object))
}

/// Read exactly `buffer.len()` bytes, distinguishing clean EOF at offset zero.
fn read_exact_or_eof(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "partial helper envelope",
                ));
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

/// Read one length-prefixed envelope with the own kind ceiling checked before
/// allocation, mirroring `Wire.swift`'s `readEnvelope`.
fn read_envelope(reader: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut prefix = [0_u8; 5];
    if !read_exact_or_eof(reader, &mut prefix)? {
        return Ok(None);
    }
    let kind = prefix[0];
    let limit = match kind {
        KIND_CONTROL => MAX_CONTROL,
        KIND_FRAME => MAX_FRAME,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown helper envelope kind",
            ));
        }
    };
    let length = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
    if length > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper envelope exceeds limit",
        ));
    }
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload)?;
    Ok(Some((kind, payload)))
}

/// Write one envelope: kind, big-endian length, payload, flush. Partial writes
/// would desynchronize the stream, so any error ends the helper.
fn write_envelope(writer: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    let limit = match kind {
        KIND_CONTROL => MAX_CONTROL,
        KIND_FRAME => MAX_FRAME,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown helper envelope kind",
            ));
        }
    };
    if payload.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "helper envelope exceeds limit",
        ));
    }
    let length = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
    writer.write_all(&[kind])?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Minimal 33-byte PNG-shaped blob with the requested IHDR dimensions; the
/// protocol layer validates only signature/IHDR size, never real pixels here.
fn synthetic_png(size: u16) -> Vec<u8> {
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png.extend_from_slice(&13_u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&u32::from(size).to_be_bytes());
    png.extend_from_slice(&u32::from(size).to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0]);
    png.extend_from_slice(&[0, 0, 0, 0]);
    png
}

/// Standard base64 encoder for the synthetic icon response (no extra crate is
/// needed in the fixture, keeping its wire implementation self-contained).
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let third = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let combined = (first << 16) | (second << 8) | third;
        out.push(ALPHABET[((combined >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((combined >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((combined >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(combined & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
