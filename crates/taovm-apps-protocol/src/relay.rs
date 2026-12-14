// @author kongweiguang

//! Relay envelope carried inside the paired Tools data session.
//!
//! The macOS app helper still speaks its own stdio protocol. On a Windows/Linux
//! host there is no direct transport to a guest process, so the relay reuses the
//! **already authenticated** guest channel: the guest-side Tools process owns the
//! helper child and forwards bounded messages over `Data` frames. This adds no
//! listener, no socket and no host-side command execution.
//!
//! Why a separate envelope instead of passing helper JSON directly:
//!
//! * the data channel is request/response, while captures are a stream. A frame
//!   is split into bounded chunks and acknowledged by the next poll, so one
//!   32 MiB frame cannot allocate or block without limit;
//! * the relay carries its own version, so a helper protocol bump cannot be
//!   mistaken for a relay framing change;
//! * commands are delivered as the reply to a guest poll. The guest never accepts
//!   an unsolicited host frame, which keeps the existing authenticated session
//!   semantics unchanged.
//!
//! Every binary chunk is strictly decoded and bounded before allocation. A
//! malformed relay message is rejected as a protocol error; it is never repaired.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

use crate::base64;
use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};
use crate::ids::StreamId;
use crate::message::HelperRequest;
use crate::message::HelperResponse;

/// Relay framing version. Independent from the helper control version: a relay
/// implementation can be upgraded without redefining helper messages.
pub const RELAY_VERSION: u16 = 1;
/// Raw bytes per chunk. Base64 expands this to ~43.7 KiB, below the 48 KiB data
/// plane payload ceiling even after JSON field names and the outer frame.
pub const MAX_CHUNK_BYTES: usize = 32 * 1024;
/// A 32 MiB frame at `MAX_CHUNK_BYTES` needs 1024 chunks; larger counts mean a
/// peer is trying to make the host allocate an unbounded assembly.
pub const MAX_CHUNK_COUNT: u32 = 1024;
/// Commands waiting for a poll. The adapter never queues work faster than the
/// guest can drain it; the bound turns a wedged helper into a clear error.
pub const MAX_PENDING_COMMANDS: usize = 32;
/// Largest helper control payload; mirrors the stdio control envelope ceiling.
pub const MAX_CONTROL_RELAY_BYTES: usize = 256 * 1024;
/// 256 KiB / 32 KiB = 8 chunks. A larger count means a peer is trying to make the
/// host allocate a control assembly beyond the helper protocol ceiling.
pub const MAX_CONTROL_CHUNKS: u32 = 8;
/// Fixed first-choice poll delay while commands are waiting.
pub const POLL_INTERVAL_BUSY_MS: u64 = 10;
/// Poll delay while a capture stream is active. 25 ms keeps pointer/keyboard
/// latency reasonable without turning an idle window into a busy loop.
pub const POLL_INTERVAL_ACTIVE_MS: u64 = 25;
/// Poll delay when no command and no stream exist.
pub const POLL_INTERVAL_IDLE_MS: u64 = 100;
/// Largest accepted poll hint; a peer cannot ask the guest to stop polling for a
/// minute and hide a dead helper.
pub const MAX_POLL_INTERVAL_MS: u64 = 1_000;

/// Base64 payload with a hard decoded ceiling.
///
/// The ceiling is enforced on decode before the encoded string can become a
/// large allocation. The type exists so frame chunks cannot accidentally reuse
/// the icon decoder's limits or its error code.
#[derive(Clone, PartialEq, Eq)]
pub struct ChunkBytes(Vec<u8>);

impl ChunkBytes {
    /// Wrap raw bytes after checking the relay chunk ceiling.
    pub fn new(bytes: Vec<u8>) -> ProtocolResult<Self> {
        if bytes.is_empty() {
            return Err(invalid(
                ProtocolErrorCode::InvalidInputEvent,
                "帧分块不能为空",
            ));
        }
        if bytes.len() > MAX_CHUNK_BYTES {
            return Err(invalid(
                ProtocolErrorCode::PayloadTooLarge,
                "帧分块超过中继上限",
            ));
        }
        Ok(Self(bytes))
    }

    /// Borrow the decoded bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Byte length.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Empty chunks are rejected by construction; kept for lint symmetry.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for ChunkBytes {
    /// Do not print pixel bytes in a log or assertion message.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ChunkBytes")
            .field("len", &self.0.len())
            .finish()
    }
}

impl Serialize for ChunkBytes {
    /// Standard base64, matching the icon and TLS-adjacent encoders.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for ChunkBytes {
    /// Decode with the relay ceiling, then rerun the constructor checks.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let bytes = base64::decode(&raw, MAX_CHUNK_BYTES).map_err(serde::de::Error::custom)?;
        Self::new(bytes).map_err(serde::de::Error::custom)
    }
}

/// Helper process state observed by the guest relay.
///
/// This is not a helper response: it describes the child process boundary, not
/// an app operation. The host uses it to keep capability rows honest while the
/// helper is missing, starting or has exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayHelperState {
    /// The guest relay is starting the helper. No capability is usable yet.
    Starting,
    /// The helper binary is not installed at the fixed guest-side location.
    Missing,
    /// The helper exited or its stdio closed.
    Exited,
}

impl RelayHelperState {
    /// Stable diagnostic name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Missing => "missing",
            Self::Exited => "exited",
        }
    }
}

/// Guest → host relay message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppsRelayGuest {
    /// Helper process state changed. Sent before the first poll.
    AppsState {
        relay_version: u16,
        state: RelayHelperState,
    },
    /// One helper control response, including asynchronous stream errors.
    AppsControl {
        relay_version: u16,
        response: HelperResponse,
    },
    /// A large helper response split into bounded JSON chunks. Used when a
    /// catalog or icon exceeds one data-plane payload even after base64; the host
    /// reassembles the exact JSON bytes before validating the response.
    AppsControlChunk {
        relay_version: u16,
        chunk_index: u32,
        chunk_count: u32,
        data: ChunkBytes,
    },
    /// One chunk of a frame. Chunk 0 starts with the 64-byte frame header; later
    /// chunks are pixels only. Chunks of different frames for the same stream
    /// never interleave.
    AppsFrame {
        relay_version: u16,
        stream_id: StreamId,
        frame_sequence: u64,
        chunk_index: u32,
        chunk_count: u32,
        data: ChunkBytes,
    },
    /// Ask for the next command. This is the only message that receives a reply.
    AppsPoll { relay_version: u16 },
}

impl AppsRelayGuest {
    /// Relay version carried by this message.
    pub const fn version(&self) -> u16 {
        match self {
            Self::AppsState { relay_version, .. }
            | Self::AppsControl { relay_version, .. }
            | Self::AppsControlChunk { relay_version, .. }
            | Self::AppsFrame { relay_version, .. }
            | Self::AppsPoll { relay_version } => *relay_version,
        }
    }

    /// Validate relay framing before the payload reaches shared state.
    pub fn validate(&self) -> ProtocolResult<()> {
        if self.version() != RELAY_VERSION {
            return Err(invalid(
                ProtocolErrorCode::UnsupportedVersion,
                format!("中继版本 {} 不受支持", self.version()),
            ));
        }
        match self {
            Self::AppsControl { response, .. } => response.validate(),
            Self::AppsControlChunk {
                chunk_index,
                chunk_count,
                data,
                ..
            } => {
                if *chunk_count == 0 || *chunk_count > MAX_CONTROL_CHUNKS {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidInputEvent,
                        "控制分块计数超出范围",
                    ));
                }
                if chunk_index >= chunk_count {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidInputEvent,
                        "控制分块序号越界",
                    ));
                }
                if data.is_empty() {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidInputEvent,
                        "控制分块不能为空",
                    ));
                }
                Ok(())
            }
            Self::AppsFrame {
                chunk_index,
                chunk_count,
                data,
                ..
            } => {
                if *chunk_count == 0 || *chunk_count > MAX_CHUNK_COUNT {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidInputEvent,
                        "帧分块计数超出范围",
                    ));
                }
                if chunk_index >= chunk_count {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidInputEvent,
                        "帧分块序号越界",
                    ));
                }
                if data.is_empty() {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidInputEvent,
                        "帧分块不能为空",
                    ));
                }
                Ok(())
            }
            Self::AppsState { .. } | Self::AppsPoll { .. } => Ok(()),
        }
    }

    /// Expected chunk count for a complete frame payload. `None` when the total
    /// cannot be represented by the relay ceiling.
    pub fn expected_chunks(total_bytes: usize) -> Option<u32> {
        let count = total_bytes.div_ceil(MAX_CHUNK_BYTES);
        if count == 0 || count > MAX_CHUNK_COUNT as usize {
            None
        } else {
            u32::try_from(count).ok()
        }
    }

    /// Expected chunk count for a serialized control response. `None` when the
    /// serialized response exceeds the helper control ceiling.
    pub fn expected_control_chunks(total_bytes: usize) -> Option<u32> {
        if total_bytes == 0 || total_bytes > MAX_CONTROL_RELAY_BYTES {
            return None;
        }
        let count = total_bytes.div_ceil(MAX_CHUNK_BYTES);
        if count == 1 {
            return None;
        }
        u32::try_from(count)
            .ok()
            .filter(|count| *count <= MAX_CONTROL_CHUNKS)
    }
}

/// Host → guest command delivered as a poll reply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppsRelayCommand {
    /// Forward one helper request.
    Helper { request: HelperRequest },
    /// Stop the helper child, release its input and start a fresh handshake.
    /// Used by the explicit reconnect action: a transport loss does not restart
    /// the app, and a helper restart must not inherit old stream identities.
    RestartHelper,
}

impl AppsRelayCommand {
    /// Validate the embedded helper request. `RestartHelper` has no extra data.
    pub fn validate(&self) -> ProtocolResult<()> {
        match self {
            Self::Helper { request } => request.validate(),
            Self::RestartHelper => Ok(()),
        }
    }
}

/// Host → guest poll reply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppsRelayHost {
    AppsCommand {
        relay_version: u16,
        command: Option<AppsRelayCommand>,
        next_poll_ms: u64,
    },
}

impl AppsRelayHost {
    /// Build a bounded poll reply.
    pub fn command(command: Option<AppsRelayCommand>, next_poll_ms: u64) -> Self {
        Self::AppsCommand {
            relay_version: RELAY_VERSION,
            command,
            // A peer cannot be told to sleep past the cap; clamping here keeps
            // a dead relay from looking idle for an unbounded time.
            next_poll_ms: next_poll_ms.clamp(POLL_INTERVAL_BUSY_MS, MAX_POLL_INTERVAL_MS),
        }
    }

    /// Validate the reply before the guest acts on it.
    pub fn validate(&self) -> ProtocolResult<()> {
        let Self::AppsCommand {
            relay_version,
            command,
            next_poll_ms,
        } = self;
        if *relay_version != RELAY_VERSION {
            return Err(invalid(
                ProtocolErrorCode::UnsupportedVersion,
                "中继回复版本不受支持",
            ));
        }
        if *next_poll_ms == 0 || *next_poll_ms > MAX_POLL_INTERVAL_MS {
            return Err(invalid(
                ProtocolErrorCode::InvalidInputEvent,
                "轮询间隔超出范围",
            ));
        }
        if let Some(command) = command {
            command.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::BundleId;
    use crate::ids::RequestId;
    use crate::input::InputEvent;
    use crate::message::{HelperRequest, HelperStage};
    use crate::window::WindowRef;

    /// Relay tags are the integration contract with the Rust guest relay; a
    /// rename without a version bump would silently drop frames.
    #[test]
    fn guest_and_host_shapes_are_stable() {
        let poll = AppsRelayGuest::AppsPoll {
            relay_version: RELAY_VERSION,
        };
        let json = serde_json::to_value(&poll).unwrap();
        assert_eq!(json["type"], "apps_poll");
        assert_eq!(json["relay_version"], 1);

        let reply = AppsRelayHost::command(None, POLL_INTERVAL_IDLE_MS);
        let json = serde_json::to_value(&reply).unwrap();
        assert_eq!(json["type"], "apps_command");
        assert_eq!(json["command"], serde_json::Value::Null);
        assert_eq!(json["next_poll_ms"], POLL_INTERVAL_IDLE_MS);
    }

    /// Frame chunks round-trip through base64 and keep their length; a truncated
    /// chunk must be rejected before assembly.
    #[test]
    fn chunks_round_trip_and_are_bounded() {
        let bytes = vec![7_u8; MAX_CHUNK_BYTES];
        let chunk = ChunkBytes::new(bytes.clone()).unwrap();
        let json = serde_json::to_value(&chunk).unwrap();
        let decoded: ChunkBytes = serde_json::from_value(json).unwrap();
        assert_eq!(decoded.as_slice(), bytes.as_slice());

        assert!(ChunkBytes::new(Vec::new()).is_err());
        assert!(ChunkBytes::new(vec![0; MAX_CHUNK_BYTES + 1]).is_err());
    }

    /// Every message length and index is checked on receipt; a peer cannot make
    /// the host assemble a frame with an impossible chunk count.
    #[test]
    fn invalid_frame_framing_is_rejected() {
        let stream = StreamId::new(1).unwrap();
        for (index, count) in [(0, 0), (2, 2), (0, MAX_CHUNK_COUNT + 1)] {
            let message = AppsRelayGuest::AppsFrame {
                relay_version: RELAY_VERSION,
                stream_id: stream,
                frame_sequence: 1,
                chunk_index: index,
                chunk_count: count,
                data: ChunkBytes::new(vec![1]).unwrap(),
            };
            assert!(message.validate().is_err(), "{index}/{count}");
        }
        let wrong_version = AppsRelayGuest::AppsPoll { relay_version: 2 };
        assert!(wrong_version.validate().is_err());
    }

    /// The chunk count is derived from the exact payload length, so a sender and
    /// receiver that agree on the header also agree on the last chunk.
    #[test]
    fn expected_chunks_cover_the_payload() {
        assert_eq!(AppsRelayGuest::expected_chunks(1), Some(1));
        assert_eq!(AppsRelayGuest::expected_chunks(MAX_CHUNK_BYTES), Some(1));
        assert_eq!(
            AppsRelayGuest::expected_chunks(MAX_CHUNK_BYTES + 1),
            Some(2)
        );
        assert_eq!(AppsRelayGuest::expected_chunks(0), None);
        assert_eq!(
            AppsRelayGuest::expected_chunks(MAX_CHUNK_BYTES * (MAX_CHUNK_COUNT as usize + 1)),
            None
        );
    }

    /// Control chunks use bounded JSON pieces; the host reassembles before
    /// parsing, so a large catalog or icon never exceeds one data payload.
    #[test]
    fn control_chunks_are_bounded_and_versioned() {
        let chunk = ChunkBytes::new(vec![1, 2, 3]).unwrap();
        let message = AppsRelayGuest::AppsControlChunk {
            relay_version: RELAY_VERSION,
            chunk_index: 0,
            chunk_count: 2,
            data: chunk,
        };
        assert!(message.validate().is_ok());
        assert_eq!(AppsRelayGuest::expected_control_chunks(1), None);
        assert_eq!(
            AppsRelayGuest::expected_control_chunks(MAX_CHUNK_BYTES + 1),
            Some(2)
        );
        assert_eq!(
            AppsRelayGuest::expected_control_chunks(MAX_CONTROL_RELAY_BYTES),
            Some(MAX_CONTROL_CHUNKS)
        );
        assert_eq!(
            AppsRelayGuest::expected_control_chunks(MAX_CONTROL_RELAY_BYTES + 1),
            None
        );
        let invalid = AppsRelayGuest::AppsControlChunk {
            relay_version: RELAY_VERSION,
            chunk_index: 2,
            chunk_count: 2,
            data: ChunkBytes::new(vec![1]).unwrap(),
        };
        assert!(invalid.validate().is_err());
    }

    /// Helper requests travel unchanged inside the relay; the embedded request
    /// still validates window identity and input bounds.
    #[test]
    fn helper_commands_keep_their_validation() {
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let request = HelperRequest::Input {
            request_id: RequestId::new(1).unwrap(),
            session_generation: crate::ids::Generation::new(1).unwrap(),
            stream_id: crate::ids::StreamId::new(1).unwrap(),
            window,
            event: InputEvent::Text {
                text: "中文".to_owned(),
            },
        };
        let command = AppsRelayCommand::Helper { request };
        assert!(command.validate().is_ok());
        let json = serde_json::to_value(&command).unwrap();
        assert_eq!(json["kind"], "helper");
        assert_eq!(json["request"]["type"], "input");
    }

    /// The poll hint is clamped instead of rejected so a buggy host cannot make
    /// the guest sleep for minutes; the clamp is visible in the stored value.
    #[test]
    fn poll_hint_is_clamped() {
        let AppsRelayHost::AppsCommand { next_poll_ms, .. } =
            AppsRelayHost::command(None, u64::MAX);
        assert_eq!(next_poll_ms, MAX_POLL_INTERVAL_MS);
        let AppsRelayHost::AppsCommand { next_poll_ms, .. } = AppsRelayHost::command(None, 0);
        assert_eq!(next_poll_ms, POLL_INTERVAL_BUSY_MS);
    }

    /// A helper error still has a fixed stage/code and no free-form detail.
    #[test]
    fn control_errors_are_validated() {
        let response = HelperResponse::Error {
            request_id: None,
            stream_id: None,
            code: crate::message::HelperErrorCode::InputNotFocused,
            stage: HelperStage::Input,
        };
        let message = AppsRelayGuest::AppsControl {
            relay_version: RELAY_VERSION,
            response,
        };
        assert!(message.validate().is_ok());
    }
}
