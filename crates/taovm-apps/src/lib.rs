// @author kongweiguang

//! Guest app catalog, launcher groups and multi-window proxy session rules.
//!
//! This crate is pure: no filesystem, process, network or UI. It answers the
//! product questions that must not live in a GPUI callback:
//!
//! * which apps exist and what the user pinned to which launcher group;
//! * how a multi-select "add apps" dialog constrains and orders its result;
//! * whether an open gesture must focus, reopen, activate or launch;
//! * which frames, focus changes and sizes are still current;
//! * what closing a proxy and reconnecting mean for guest state.
//!
//! It does not execute commands, open paths or touch a real macOS screen. The
//! catalog snapshot and session events are supplied by an adapter; the tests
//! use synthetic entries and synthetic frame headers only.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod entry;
pub mod error;
pub mod failure;
pub mod launch;
pub mod layout;
pub mod picker;
pub mod session;

pub use catalog::{
    AppCatalog, CatalogBuild, EXTENDED_BUNDLES, FIRST_ACCEPTANCE_BUNDLES, MAX_CATALOG_ENTRIES,
    named_entry,
};
pub use entry::{AppEntry, IconImage, MAX_ICON_EDGE, MIN_ICON_EDGE};
pub use error::{AppError, AppErrorCode, AppResult};
pub use failure::CaptureFailure;
pub use launch::{LaunchPlan, plan_launch};
pub use layout::{
    AddOutcome, AddReport, AppGroup, AppGroups, GroupEntry, GroupKind, GroupSort, MAX_GROUP_ENTRIES,
};
pub use picker::{AppPicker, DEFAULT_MAX_SELECTION, ToggleOutcome};
pub use session::{
    FailedStream, FocusOutcome, FrameAccepted, FrameDecision, FrameRejection, GuestAppSession,
    InputDecision, InputRejection, MAX_ACTIVE_STREAMS, ProxyClose, ReconnectPlan, SessionState,
    Size, SizeLedger, StreamFailure, StreamPhase, StreamTicket, WindowKey, WindowStream,
};
