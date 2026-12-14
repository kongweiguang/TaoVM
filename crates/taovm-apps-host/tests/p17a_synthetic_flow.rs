// @author kongweiguang

//! Synthetic end-to-end flow for P17a.
//!
//! The three crates are designed to compose: a catalog snapshot feeds the two
//! launcher groups, a launch plan decides whether to reuse a window, the session
//! validates a frame, and the status component only reports "verified" after
//! those observations. This test exercises that whole chain with synthetic
//! identities and a synthetic capture start; it does not touch macOS, a helper
//! process, a screen or a real application.

use taovm_apps::{
    AppCatalog, AppGroups, CaptureFailure, GroupKind, GuestAppSession, LaunchPlan, plan_launch,
};
use taovm_apps_host::{
    AppCapability, CapabilityStatus, HostPlatform, HostStatus, Limitation, Readiness,
};
use taovm_apps_protocol::{
    BundleId, FrameBudget, FrameHeader, Generation, HelperCapabilities, HelperResponse,
    HelperVersion, OpenMode, OpenOutcome, PROTOCOL_VERSION, PermissionReport, PermissionStatus,
    RequestId, StreamId, WindowRef,
};

/// Fixed first-acceptance entries; no icon and no real application lookup.
fn catalog() -> AppCatalog {
    let entries = [
        ("com.apple.finder", "Finder"),
        ("com.apple.TextEdit", "文本编辑"),
        ("com.apple.Terminal", "终端"),
        ("com.apple.Safari", "Safari"),
    ]
    .iter()
    .map(|(bundle, name)| taovm_apps::named_entry(bundle, name).expect("valid fixture"))
    .collect();
    AppCatalog::build(entries).catalog
}

/// Builds the welcome a real helper would send after a successful handshake.
fn welcome() -> HelperResponse {
    HelperResponse::Welcome {
        request_id: RequestId::new(1).unwrap(),
        protocol_version: PROTOCOL_VERSION,
        helper_version: HelperVersion::parse("0.1.0-p17a").unwrap(),
        capabilities: HelperCapabilities::p17a(),
    }
}

/// Builds a capture-started response for the same synthetic window.
fn capture_started(window: &WindowRef) -> HelperResponse {
    HelperResponse::CaptureStarted {
        request_id: RequestId::new(2).unwrap(),
        stream_id: StreamId::new(1).unwrap(),
        generation: Generation::new(1).unwrap(),
        window: window.clone(),
        width: 800,
        height: 500,
    }
}

/// A 800×500 header is within the default 8 MiB per-frame budget.
fn header(window: &WindowRef) -> FrameHeader {
    FrameHeader {
        generation: Generation::new(1).unwrap(),
        stream_id: StreamId::new(1).unwrap(),
        sequence: 0,
        window_id: window.window_id,
        owner_pid: window.owner_pid,
        width: 800,
        height: 500,
        stride: 800 * 4,
        timestamp_micros: 0,
    }
}

/// Proves the intended P17a chain: default launcher entries, a bound window, a
/// first frame, a verified capability report, and a proxy close that retains the
/// guest window instead of relaunching it.
#[test]
fn catalog_to_verified_status_without_macos() {
    let catalog = catalog();
    let groups = AppGroups::with_first_acceptance(&catalog);
    let quick: Vec<&str> = groups
        .group(GroupKind::QuickLaunch)
        .entries()
        .iter()
        .map(|entry| entry.bundle_id().as_str())
        .collect();
    assert_eq!(
        quick,
        [
            "com.apple.finder",
            "com.apple.TextEdit",
            "com.apple.Terminal",
            "com.apple.Safari"
        ]
    );

    let bundle = BundleId::parse("com.apple.TextEdit").unwrap();
    let window = WindowRef::new(42, 900, bundle.clone()).unwrap();
    let mut session = GuestAppSession::new(FrameBudget::single_app()).unwrap();
    let key = session
        .bind_main_window(window.clone(), StreamId::new(1).unwrap())
        .unwrap();
    assert!(session.accept_frame(&header(&window), 0).is_accepted());
    assert!(session.focus(key).is_ok());

    let plan = plan_launch(
        &session,
        &bundle,
        OpenMode::DetachedWindow,
        std::slice::from_ref(&window),
    );
    assert_eq!(plan, LaunchPlan::FocusOpenProxy(key));
    assert!(plan.reuses_existing());

    let mut status = HostStatus::new(HostPlatform::MacOs);
    status.apply_welcome(&welcome()).unwrap();
    status
        .apply_permissions(&HelperResponse::permission_report(
            RequestId::new(3).unwrap(),
            PermissionReport::new(PermissionStatus::Granted, PermissionStatus::NotDetermined),
        ))
        .unwrap();
    status
        .record_capture_started(window.clone(), &capture_started(&window))
        .unwrap();
    assert!(status.record_frame_accepted());
    let report = status.report();
    assert_eq!(report.readiness, Readiness::AvailableVerified);
    assert_eq!(
        report
            .entry(AppCapability::DetachedWindowCapture)
            .unwrap()
            .status,
        CapabilityStatus::Ready { verified: true }
    );
    assert_eq!(
        report.entry(AppCapability::InputInjection).unwrap().status,
        CapabilityStatus::Unavailable(Limitation::CapabilityNotDeclared)
    );
    assert_eq!(
        report.entry(AppCapability::QuickLaunch).unwrap().status,
        CapabilityStatus::Ready { verified: false }
    );

    let close = session.close_proxy(key).unwrap();
    assert!(close.retained);
    assert!(
        session
            .windows()
            .all(|(_, stream)| stream.phase() == taovm_apps::StreamPhase::ProxyClosed)
    );
    let reopened = plan_launch(&session, &bundle, OpenMode::QuickLaunch, &[window]);
    assert_eq!(reopened, LaunchPlan::ReopenClosedProxy(key));
    status.record_capture_closed();
    assert_eq!(status.report().readiness, Readiness::AvailableUnverified);

    // An open-result outcome is part of the same evidence chain; it does not
    // imply a capture, so quick launch stays independent from the proxy path.
    status
        .record_open_result(&HelperResponse::OpenResult {
            request_id: RequestId::new(4).unwrap(),
            bundle_id: bundle,
            mode: OpenMode::QuickLaunch,
            outcome: OpenOutcome::ActivatedExisting,
            window: None,
        })
        .unwrap();
    assert_eq!(
        status
            .report()
            .entry(AppCapability::QuickLaunch)
            .unwrap()
            .status,
        CapabilityStatus::Ready { verified: true }
    );
}

/// A failed capture must remain visible and be retried with a new stream, not
/// silently treated as an open window or a reason to launch a second instance.
#[test]
fn failed_capture_is_retried_not_relaunched() {
    let bundle = BundleId::parse("com.apple.TextEdit").unwrap();
    let window = WindowRef::new(77, 700, bundle.clone()).unwrap();
    let mut session = GuestAppSession::new(FrameBudget::single_app()).unwrap();
    let key = session
        .bind_main_window(window.clone(), StreamId::new(1).unwrap())
        .unwrap();
    session
        .note_capture_failure(key, CaptureFailure::PermissionDenied)
        .unwrap();

    let plan = plan_launch(
        &session,
        &bundle,
        OpenMode::DetachedWindow,
        std::slice::from_ref(&window),
    );
    assert_eq!(plan, LaunchPlan::RetryFailedProxy(key));

    let ticket = session
        .retry_capture(key, StreamId::new(2).unwrap())
        .unwrap();
    assert_eq!(
        ticket.previous_failure,
        Some(CaptureFailure::PermissionDenied)
    );
    let frame = FrameHeader {
        generation: Generation::new(1).unwrap(),
        stream_id: StreamId::new(2).unwrap(),
        sequence: 0,
        window_id: window.window_id,
        owner_pid: window.owner_pid,
        width: 640,
        height: 400,
        stride: 640 * 4,
        timestamp_micros: 0,
    };
    assert!(session.accept_frame(&frame, 0).is_accepted());

    let mut status = HostStatus::new(HostPlatform::MacOs);
    status.apply_welcome(&welcome()).unwrap();
    status
        .apply_permissions(&HelperResponse::permission_report(
            RequestId::new(5).unwrap(),
            PermissionReport::new(PermissionStatus::Granted, PermissionStatus::NotDetermined),
        ))
        .unwrap();
    status
        .record_capture_started(
            window.clone(),
            &HelperResponse::CaptureStarted {
                request_id: RequestId::new(6).unwrap(),
                stream_id: StreamId::new(2).unwrap(),
                generation: Generation::new(1).unwrap(),
                window,
                width: 640,
                height: 400,
            },
        )
        .unwrap();
    assert!(status.record_frame_accepted());
    assert_eq!(status.report().readiness, Readiness::AvailableVerified);
}
