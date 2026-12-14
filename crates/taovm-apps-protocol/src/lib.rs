// @author kongweiguang

//! Bounded wire protocol for the TaoVM macOS app helper (P17a).
//!
//! This crate is pure: no filesystem, process, network, UI or async runtime.
//! It defines how the host and the signed macOS helper exchange app catalog
//! facts, permission state, window identity, single-window frames and budgets.
//!
//! Three properties are structural rather than conventional:
//!
//! * **No paths.** Apps are addressed by validated bundle identifiers; icons
//!   are PNG bytes and frames are pixels. No message accepts or returns a
//!   filesystem location, so the helper cannot be used as a file API.
//! * **No unbounded input.** Every length, count and numeric range is checked
//!   before allocation or use. A peer cannot grow host memory per message.
//! * **No guessed authorization.** Frames require an explicit `granted` screen
//!   recording status; an unknown or absent status degrades the feature.
//!
//! The protocol does not implement input injection, TCC requests or code
//! signing. Those are separate concerns and are reported as unavailable rather
//! than emulated.

#![forbid(unsafe_code)]

pub mod base64;
pub mod budget;
pub mod bundle;
pub mod codec;
pub mod error;
pub mod frame;
pub mod ids;
pub mod input;
pub mod message;
pub mod permission;
pub mod relay;
pub mod window;

pub use budget::{
    BudgetLedger, FrameAdmission, FrameBudget, MAX_FPS, MAX_FRAME_BYTES, ThrottleReason,
};
pub use bundle::{AppDisplayName, BundleId};
pub use codec::{
    Envelope, EnvelopeKind, MAX_CONTROL_PAYLOAD, MAX_FRAME_PAYLOAD, RawEnvelope, ReadLimits,
    decode_frame, decode_request, decode_response, encode_frame, encode_request, encode_response,
    parse_envelope, read_envelope,
};
pub use error::{ProtocolError, ProtocolErrorCode, ProtocolResult};
pub use frame::{
    FRAME_HEADER_LEN, FRAME_VERSION, Frame, FrameHeader, FrameRef, PixelFormat, parse_frame,
};
pub use ids::{Generation, RequestId, StreamId};
pub use input::{
    InputButton, InputEvent, InputModifiers, MAX_INPUT_KEY_CHARS, MAX_INPUT_TEXT_CHARS,
    MAX_WHEEL_DELTA,
};
pub use message::{
    AppListEntry, HelperCapabilities, HelperErrorCode, HelperRequest, HelperResponse, HelperStage,
    HelperVersion, IconBytes, MAX_ICON_BYTES, MAX_LIST_APPS, MAX_LIST_WINDOWS, OpenMode,
    OpenOutcome, PROTOCOL_VERSION,
};
pub use permission::{PermissionReport, PermissionStatus};
pub use relay::{
    AppsRelayCommand, AppsRelayGuest, AppsRelayHost, ChunkBytes, MAX_CHUNK_BYTES, MAX_CHUNK_COUNT,
    MAX_CONTROL_CHUNKS, MAX_CONTROL_RELAY_BYTES, MAX_PENDING_COMMANDS, MAX_POLL_INTERVAL_MS,
    POLL_INTERVAL_ACTIVE_MS, POLL_INTERVAL_BUSY_MS, POLL_INTERVAL_IDLE_MS, RELAY_VERSION,
    RelayHelperState,
};
pub use window::{WindowRef, WindowRole};
