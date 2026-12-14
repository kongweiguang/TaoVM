// @author kongweiguang
//!
//! End-to-end download behaviour against a real HTTP server on a random
//! loopback port.
//!
//! Every test here is a statement about a product rule, not about this crate's
//! internals: the file is published exactly once and only after verification, a
//! resume appends only when the server proves continuity, a changed
//! representation is never spliced, cancellation leaves resumable data, and no
//! credential or intranet address can be reached by following a link.
//!
//! The server is the small std-only one in `support`; nothing here contacts a
//! real origin, and the only sockets used are loopback sockets bound to port 0.

mod support;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use support::{HoldGate, HoldRelease};
use support::{
    RecordedRequest, TempDir, TestResponse, TestServer, payload, serve_range, sha256_hex,
};
use taovm_download::{
    CancelToken, DownloadError, DownloadPolicy, DownloadRequest, Downloader, FnProgress,
    NoopProgress, Phase, Progress,
};

/// Builds a downloader that may speak plain HTTP to a loopback literal. Every
/// other rule stays at its production value.
fn downloader() -> Downloader {
    Downloader::new(DownloadPolicy::for_loopback_tests()).expect("policy is valid")
}

/// Builds a request for `image.ipsw` in `dir` against the test server.
fn request_for(server: &TestServer, dir: &TempDir) -> DownloadRequest {
    DownloadRequest::new(
        server.url("/image.ipsw"),
        dir.path().to_path_buf(),
        "image.ipsw".to_owned(),
    )
}

/// Reads a `Range: bytes=N-` offset from a recorded request, mirroring what a
/// real origin would parse.
fn range_offset(request: &RecordedRequest) -> Option<usize> {
    request
        .header("range")?
        .strip_prefix("bytes=")?
        .strip_suffix('-')?
        .parse::<usize>()
        .ok()
}

/// A normal download must produce the exact bytes, a digest, and no partial
/// state; the request must also declare that no content encoding is acceptable,
/// because a compressed body would invalidate every byte count.
#[test]
fn fresh_download_publishes_a_verified_file() {
    let body = payload(512 * 1024, 7);
    let expected = sha256_hex(&body);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("fresh");
    let request = request_for(&server, &dir).with_expected_sha256(expected.clone());

    let report = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect("download succeeds");

    assert_eq!(report.size, body.len() as u64);
    assert_eq!(report.sha256, expected);
    assert!(report.verified);
    assert_eq!(report.resumed_from, 0);
    assert_eq!(report.total, Some(body.len() as u64));
    assert_eq!(fs::read(dir.join("image.ipsw")).expect("published"), body);
    assert!(!dir.join("image.ipsw.part").exists());
    assert!(!dir.join("image.ipsw.part.json").exists());

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "GET");
    assert!(requests[0].header("range").is_none());
    assert_eq!(requests[0].header("accept-encoding"), Some("identity"));
    assert!(requests[0].header("authorization").is_none());
}

/// An existing file is never replaced and the network is never used: the caller
/// has to choose another name, which keeps a finished image from being destroyed
/// by a retry.
#[test]
fn an_existing_target_is_never_overwritten() {
    let sentinel = b"existing content".to_vec();
    let dir = TempDir::new("exists");
    fs::write(dir.join("image.ipsw"), &sentinel).expect("sentinel");

    let body = payload(4096, 8);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));

    let error = downloader()
        .download(
            &request_for(&server, &dir),
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .expect_err("target exists");

    assert!(matches!(error, DownloadError::TargetExists { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_TARGET_EXISTS");
    assert_eq!(server.request_count(), 0, "no request may be made");
    assert_eq!(
        fs::read(dir.join("image.ipsw")).expect("sentinel kept"),
        sentinel
    );
}

/// Cancelling must keep exactly the bytes that were written plus the metadata
/// needed to continue, and the resumed request must carry both `Range` and
/// `If-Range`. This is the concrete evidence behind "stop and resume".
#[test]
fn cancel_keeps_partial_and_resume_sends_if_range() {
    let body = payload(4 * 1024 * 1024, 9);
    let expected = sha256_hex(&body);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("resume");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 512 * 1024 {
            from_sink.cancel();
        }
    });
    let error = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("cancelled");
    assert!(matches!(error, DownloadError::Cancelled));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_CANCELLED");
    assert!(error.is_resumable());

    let part = dir.join("image.ipsw.part");
    let part_len = fs::metadata(&part).expect("partial file").len();
    assert!(part_len >= 512 * 1024, "kept at least the written prefix");
    assert!(part_len < body.len() as u64, "did not finish");
    assert!(dir.join("image.ipsw.part.json").exists());
    assert!(!dir.join("image.ipsw").exists());

    let report = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect("resume succeeds");

    assert_eq!(report.resumed_from, part_len);
    assert_eq!(report.sha256, expected);
    assert_eq!(fs::read(dir.join("image.ipsw")).expect("published"), body);

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].header("range").is_none());
    assert_eq!(
        requests[1].header("range"),
        Some(format!("bytes={part_len}-").as_str())
    );
    assert_eq!(requests[1].header("if-range"), Some("\"v1\""));
}

/// When the origin stops honouring the range (because the file changed), the
/// download must be rebuilt from zero. The test proves the published file equals
/// the new representation and contains no byte of the old one.
#[test]
fn a_server_that_ignores_range_cannot_splice_content() {
    let old_body = payload(2 * 1024 * 1024, 11);
    let new_body = payload(3 * 1024 * 1024, 12);
    let new_digest = sha256_hex(&new_body);
    let calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::clone(&calls);
    let served_old = old_body.clone();
    let served_new = new_body.clone();
    let server = TestServer::start(Box::new(move |request| {
        if handler_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            serve_range(request, &served_old, Some("\"v1\""), true)
        } else {
            // The representation changed and the origin no longer answers 206.
            TestResponse::with_body(&served_new).etag("\"v2\"")
        }
    }));
    let dir = TempDir::new("ignore-range");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 512 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("cancelled");
    assert!(fs::metadata(dir.join("image.ipsw.part")).is_ok());

    let report = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect("restart succeeds");

    assert_eq!(report.resumed_from, 0, "the partial data was dropped");
    assert_eq!(report.size, new_body.len() as u64);
    assert_eq!(report.sha256, new_digest);
    assert_eq!(
        fs::read(dir.join("image.ipsw")).expect("published"),
        new_body
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[1].header("range").is_some(),
        "the second request did ask for a range; the response forced the restart"
    );
}

/// A `206` that stops before the end of the representation would leave a hole,
/// so it is refused and the partial file is left untouched instead of being
/// extended with bytes that cannot be placed correctly.
#[test]
fn a_partial_response_that_stops_early_is_refused() {
    let body = payload(2 * 1024 * 1024, 13);
    let calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::clone(&calls);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        if handler_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return serve_range(request, &served, Some("\"v1\""), true);
        }
        let total = served.len();
        let offset = range_offset(request).unwrap_or(0);
        let end = (offset + 10).min(total - 1);
        TestResponse::new(206, "Partial Content")
            .header("content-range", format!("bytes {offset}-{end}/{total}"))
            .header("content-length", (end - offset + 1).to_string())
            .header("etag", "\"v1\"")
            .set_body(&served[offset..=end])
    }));
    let dir = TempDir::new("short-range");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 512 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("cancelled");

    let part = dir.join("image.ipsw.part");
    let before = fs::metadata(&part).expect("partial file").len();
    let error = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect_err("range refused");

    assert!(matches!(error, DownloadError::RangeMismatch { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_RANGE_MISMATCH");
    assert_eq!(
        fs::metadata(&part).expect("partial file kept").len(),
        before,
        "no bytes were appended"
    );
    assert!(!dir.join("image.ipsw").exists());
}

/// A declared length above the policy limit must be rejected from the headers,
/// before the volume starts filling up.
#[test]
fn a_declared_oversize_body_is_refused() {
    let server = TestServer::start(Box::new(|_| {
        TestResponse::with_body(b"x").header("content-length", "1048576")
    }));
    let dir = TempDir::new("declared-oversize");
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.max_bytes = 1024 * 1024 - 1;
    let downloader = Downloader::new(policy).expect("policy");

    let error = downloader
        .download(
            &request_for(&server, &dir),
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .expect_err("too large");

    assert!(matches!(error, DownloadError::TooLarge { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_TOO_LARGE");
    assert!(!dir.join("image.ipsw").exists());
}

/// A body with no declared length is still bounded while it streams, so a
/// server cannot fill the disk by omitting `Content-Length`.
#[test]
fn an_unbounded_stream_is_cut_at_the_limit() {
    let body = payload(256 * 1024, 21);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |_| {
        TestResponse::with_body(&served).omitted_length()
    }));
    let dir = TempDir::new("unbounded");
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.max_bytes = 64 * 1024;
    let downloader = Downloader::new(policy).expect("policy");

    let error = downloader
        .download(
            &request_for(&server, &dir),
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .expect_err("bounded");

    assert!(matches!(error, DownloadError::TooLarge { .. }));
    assert!(!dir.join("image.ipsw").exists());
}

/// A redirect that points into a private network must be refused before the
/// socket is opened, so a public page cannot turn TaoVM into a probe of the
/// user's intranet.
#[test]
fn a_redirect_into_a_private_network_is_refused() {
    let server = TestServer::start(Box::new(|_| {
        TestResponse::redirect("https://10.1.2.3/image.ipsw")
    }));
    let dir = TempDir::new("private-redirect");

    let error = downloader()
        .download(
            &request_for(&server, &dir),
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .expect_err("refused");

    assert!(matches!(error, DownloadError::ForbiddenTarget { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_FORBIDDEN_TARGET");
    assert_eq!(server.request_count(), 1);
    assert!(!dir.join("image.ipsw").exists());
}

/// The hop limit must stop a redirect cycle instead of retrying forever.
#[test]
fn a_redirect_chain_is_limited() {
    let server = TestServer::start(Box::new(|_| TestResponse::redirect("/loop")));
    let dir = TempDir::new("redirect-limit");
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.max_redirects = 3;
    let downloader = Downloader::new(policy).expect("policy");

    let error = downloader
        .download(
            &request_for(&server, &dir),
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .expect_err("limited");

    assert!(matches!(error, DownloadError::TooManyRedirects { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_TOO_MANY_REDIRECTS");
    assert_eq!(server.request_count(), 4, "initial request plus three hops");
}

/// A stalled body must hit the read deadline, keep what arrived and be reported
/// as resumable, because that is what the task card offers "continue" for.
#[test]
fn a_stalled_body_times_out_and_keeps_the_partial_file() {
    let body = payload(512 * 1024, 31);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
            .stalling(1000, Duration::from_millis(900))
    }));
    let dir = TempDir::new("stall");
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.read_timeout = Duration::from_millis(200);
    let downloader = Downloader::new(policy).expect("policy");

    let error = downloader
        .download(
            &request_for(&server, &dir),
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .expect_err("timed out");

    assert!(matches!(error, DownloadError::Timeout { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_TIMEOUT");
    assert!(error.is_resumable());
    let part_len = fs::metadata(dir.join("image.ipsw.part"))
        .expect("partial file kept")
        .len();
    assert!(part_len > 0 && part_len < body.len() as u64);
    assert!(!dir.join("image.ipsw").exists());
}

/// A body that ends before its declared length is reported as incomplete, and
/// the next call resumes from the exact byte count that arrived.
#[test]
fn a_truncated_body_is_completed_by_the_next_call() {
    let body = payload(1024 * 1024, 41);
    let expected = sha256_hex(&body);
    let half = body.len() / 2;
    let calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::clone(&calls);
    let served = body.clone();
    let resumed_body = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        if handler_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            TestResponse::with_body(&served)
                .etag("\"v1\"")
                .truncated(half)
        } else {
            serve_range(request, &resumed_body, Some("\"v1\""), true)
        }
    }));
    let dir = TempDir::new("truncated");
    let request = request_for(&server, &dir).with_expected_sha256(expected.clone());

    let error = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect_err("truncated");
    assert!(matches!(error, DownloadError::Incomplete { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_INCOMPLETE");
    assert!(error.is_resumable());
    let part_len = fs::metadata(dir.join("image.ipsw.part"))
        .expect("partial file")
        .len();
    assert!(part_len > 0);

    let report = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect("resume succeeds");
    assert_eq!(report.resumed_from, part_len);
    assert_eq!(report.sha256, expected);
    assert!(report.verified);
    assert_eq!(fs::read(dir.join("image.ipsw")).expect("published"), body);
}

/// Without a validator a server cannot prove that appended bytes belong to the
/// same representation, so the partial file must be discarded and the file
/// fetched again from zero.
#[test]
fn a_resume_without_a_validator_starts_over() {
    let body = payload(2 * 1024 * 1024, 51);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, None, true)
    }));
    let dir = TempDir::new("no-validator");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 512 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("cancelled");
    assert!(dir.join("image.ipsw.part.json").exists());

    let report = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect("restarted");

    assert_eq!(report.resumed_from, 0);
    assert_eq!(fs::read(dir.join("image.ipsw")).expect("published"), body);
    let requests = server.requests();
    assert!(requests[1].header("range").is_none());
    assert!(requests[1].header("if-range").is_none());
}

/// A mismatch against the trusted digest must publish nothing and leave no
/// partial data behind, so the next attempt cannot resume into a bad file.
#[test]
fn a_digest_mismatch_publishes_nothing() {
    let body = payload(4096, 61);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("digest");
    let request = request_for(&server, &dir).with_expected_sha256(sha256_hex(b"another file"));

    let error = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect_err("mismatch");

    assert!(matches!(error, DownloadError::DigestMismatch { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_DIGEST_MISMATCH");
    assert!(!dir.join("image.ipsw").exists());
    assert!(!dir.join("image.ipsw.part").exists());
    assert!(!dir.join("image.ipsw.part.json").exists());
}

/// The volume must keep the configured reserve free, and the check has to happen
/// before the body is written rather than when the disk is already full.
#[test]
fn an_insufficient_disk_reserve_is_refused() {
    let body = payload(4096, 71);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("disk");
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.disk_reserve_bytes = u64::MAX;
    let downloader = Downloader::new(policy).expect("policy");

    let error = downloader
        .download(
            &request_for(&server, &dir),
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .expect_err("no headroom");

    assert!(matches!(error, DownloadError::InsufficientDisk { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_INSUFFICIENT_DISK");
    assert!(!dir.join("image.ipsw").exists());
    let part_len = fs::metadata(dir.join("image.ipsw.part"))
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    assert_eq!(part_len, 0, "nothing was written");
}

/// The production policy must refuse a plain HTTP source before any connection
/// is attempted, even when the host is loopback.
#[test]
fn the_production_policy_refuses_plain_http() {
    let body = payload(4096, 81);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("production-http");
    let downloader = Downloader::new(DownloadPolicy::new()).expect("policy");

    let error = downloader
        .download(
            &request_for(&server, &dir),
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .expect_err("refused");

    assert!(matches!(error, DownloadError::InvalidSource { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_INVALID_SOURCE");
    assert_eq!(server.request_count(), 0);
}

/// Credentials embedded in a URL must be refused, and the refusal must not echo
/// them: a signed link or a pasted secret cannot end up in a task card or log.
#[test]
fn credentials_in_a_url_are_refused_and_never_echoed() {
    let dir = TempDir::new("credentials");
    let secrets = [
        "http://user:secret@127.0.0.1:9/image.ipsw",
        "https://user:secret@downloads.example.com/image.ipsw",
    ];
    for url in secrets {
        let request = DownloadRequest::new(
            url.to_owned(),
            dir.path().to_path_buf(),
            "image.ipsw".to_owned(),
        );
        let error = downloader()
            .download(&request, &mut NoopProgress, &CancelToken::new())
            .expect_err("credentials refused");
        assert!(matches!(error, DownloadError::InvalidSource { .. }));
        let message = error.to_string();
        assert!(!message.contains("secret"), "message leaked the password");
        assert!(!message.contains("user:"), "message leaked the user name");
        assert!(!message.contains("127.0.0.1"), "message leaked the URL");
    }
}

/// The P07 adapter needs to know whether a previous attempt left data and must
/// be able to discard it explicitly; cancelling alone keeps it on purpose so the
/// user can continue later.
#[test]
fn partial_state_can_be_inspected_and_discarded() {
    let body = payload(2 * 1024 * 1024, 101);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("partial-state");
    let request = request_for(&server, &dir);
    let downloader = downloader();

    assert_eq!(downloader.partial_len(&request).expect("probe"), None);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 256 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader
        .download(&request, &mut sink, &token)
        .expect_err("cancelled");

    let kept = downloader
        .partial_len(&request)
        .expect("probe")
        .expect("partial data kept");
    assert!(kept > 0 && kept < body.len() as u64);

    downloader.discard_partial(&request).expect("discard");
    assert_eq!(downloader.partial_len(&request).expect("probe"), None);
    assert!(!dir.join("image.ipsw.part").exists());
    assert!(!dir.join("image.ipsw.part.json").exists());
}

/// A file name that leaves the chosen directory must be rejected before the
/// request, so nothing is created anywhere else on the volume.
#[test]
fn a_traversing_file_name_is_refused() {
    let dir = TempDir::new("traversal");
    let escaped = dir.path().parent().expect("parent").join("escape.iso");
    let _ = fs::remove_file(&escaped);

    let body = payload(4096, 91);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));

    for name in ["../escape.iso", "..\\escape.iso", "sub/escape.iso", "CON"] {
        let request = DownloadRequest::new(
            server.url("/image.ipsw"),
            dir.path().to_path_buf(),
            name.to_owned(),
        );
        let error = downloader()
            .download(&request, &mut NoopProgress, &CancelToken::new())
            .expect_err("unsafe name");
        assert!(
            matches!(error, DownloadError::UnsafeTarget { .. }),
            "expected refusal for {name}"
        );
    }

    assert_eq!(server.request_count(), 0);
    assert!(!escaped.exists());
    assert_eq!(
        fs::read_dir(dir.path()).expect("dir").count(),
        0,
        "nothing was created in the target directory"
    );
}

/// A directory reached through a junction must be refused, because writing into
/// it would place the image somewhere the user did not select. Junctions are used
/// instead of symlinks because Windows only lets administrators create symlinks,
/// while a junction is available to every user and is the reparse point that is
/// actually found in the wild on Windows 11.
#[cfg(windows)]
#[test]
fn a_junction_in_the_target_path_is_refused() {
    use std::os::windows::fs::MetadataExt;
    use std::process::{Command, Stdio};

    let base = TempDir::new("junction");
    let real = base.path().join("real");
    fs::create_dir(&real).expect("real directory");
    let link = base.path().join("link");
    let output = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&real)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run mklink");
    assert!(
        output.status.success(),
        "could not create the junction the test needs: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let metadata = fs::symlink_metadata(&link).expect("junction metadata");
    assert!(
        metadata.file_attributes() & 0x400 != 0,
        "the created link is not a reparse point"
    );

    let body = payload(4096, 111);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let request = DownloadRequest::new(
        server.url("/image.ipsw"),
        link.clone(),
        "image.ipsw".to_owned(),
    );

    let error = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect_err("junction refused");

    assert!(matches!(error, DownloadError::UnsafeTarget { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_UNSAFE_TARGET");
    assert_eq!(server.request_count(), 0);
    assert!(!real.join("image.ipsw").exists());
}

/// Stop must react while the body is stalled, not only between arriving chunks;
/// otherwise a frozen origin would keep the task card uninterruptible for the
/// whole read deadline.
#[test]
fn cancelling_during_a_stall_stops_promptly() {
    let body = payload(256 * 1024, 121);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true).stalling(1000, Duration::from_secs(3))
    }));
    let dir = TempDir::new("cancel-stall");
    let request = request_for(&server, &dir);
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.read_timeout = Duration::from_secs(30);
    let downloader = Downloader::new(policy).expect("policy");

    let token = CancelToken::new();
    let from_ui = token.clone();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        from_ui.cancel();
    });

    let started = std::time::Instant::now();
    let error = downloader
        .download(&request, &mut NoopProgress, &token)
        .expect_err("cancelled");
    let elapsed = started.elapsed();
    let _ = canceller.join();

    assert!(matches!(error, DownloadError::Cancelled));
    assert!(
        elapsed < Duration::from_secs(2),
        "cancellation took {elapsed:?} while the body was stalled"
    );
    assert!(fs::metadata(dir.join("image.ipsw.part")).is_ok());
}

/// The optional throughput ceiling must actually pace the body rather than only
/// being stored in the policy. Half a mebibyte at one mebibyte per second cannot
/// finish in under ~350 ms, while the published bytes and digest must stay exact.
#[test]
fn a_rate_limit_paces_the_body_without_changing_bytes() {
    let body = payload(512 * 1024, 131);
    let expected = sha256_hex(&body);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("rate-limit");
    let request = request_for(&server, &dir).with_expected_sha256(expected.clone());
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.max_bytes_per_second = Some(1024 * 1024);
    let downloader = Downloader::new(policy).expect("policy");

    let started = std::time::Instant::now();
    let report = downloader
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect("paced download succeeds");
    let elapsed = started.elapsed();

    assert!(
        elapsed >= Duration::from_millis(350),
        "the configured limit was not applied: {elapsed:?}"
    );
    assert_eq!(report.sha256, expected);
    assert_eq!(fs::read(dir.join("image.ipsw")).expect("published"), body);
}

/// A pause requested while the throttle is waiting must stop promptly and keep
/// the bytes already written. The pacing sleep is interruptible on purpose; a
/// plain sleep would make a limited 25 GB download unresponsive for a whole
/// scheduling window.
#[test]
fn pausing_while_throttled_stops_promptly() {
    let body = payload(2 * 1024 * 1024, 141);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("rate-limit-pause");
    let request = request_for(&server, &dir);
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.max_bytes_per_second = Some(64 * 1024);
    let downloader = Downloader::new(policy).expect("policy");

    let token = CancelToken::new();
    let from_ui = token.clone();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        from_ui.cancel();
    });
    let started = std::time::Instant::now();
    let error = downloader
        .download(&request, &mut NoopProgress, &token)
        .expect_err("paused");
    let elapsed = started.elapsed();
    let _ = canceller.join();

    assert!(matches!(error, DownloadError::Cancelled));
    assert!(
        elapsed < Duration::from_secs(2),
        "pause took {elapsed:?} while the throttle was waiting"
    );
    let kept = fs::metadata(dir.join("image.ipsw.part"))
        .expect("partial file kept")
        .len();
    assert!(kept > 0 && kept < body.len() as u64);
    assert!(!dir.join("image.ipsw").exists());
}

/// A zero rate would mean "sleep forever before the first byte"; it is refused
/// when the downloader is built instead of being interpreted as unlimited.
#[test]
fn a_zero_rate_is_refused_at_construction() {
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.max_bytes_per_second = Some(0);
    let error = match Downloader::new(policy) {
        Ok(_) => panic!("a zero rate must be refused"),
        Err(error) => error,
    };
    assert!(matches!(error, DownloadError::InvalidPolicy { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_INVALID_POLICY");
}

/// A partial file whose sidecar is missing or names another source must be
/// refused and left byte-for-byte intact. Deleting it would destroy data this
/// request cannot prove it owns, which is exactly the failure the P07e review
/// called out for paused downloads after a restart.
#[test]
fn a_foreign_partial_is_refused_and_left_untouched() {
    let body = payload(4096, 151);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("foreign-partial");
    let original = b"bytes written by another download".to_vec();
    fs::write(dir.join("image.ipsw.part"), &original).expect("partial file");
    let request = request_for(&server, &dir);

    let error = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect_err("foreign partial refused");
    assert!(matches!(error, DownloadError::PartialForeign { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_PARTIAL_FOREIGN");
    assert!(!error.is_resumable());
    assert_eq!(
        fs::read(dir.join("image.ipsw.part")).expect("partial kept"),
        original
    );
    assert!(!dir.join("image.ipsw").exists());
    assert_eq!(server.request_count(), 0, "no socket may be opened");

    // Discard is also ownership-checked: the request URL cannot match the
    // missing sidecar, so the file stays.
    let discard = downloader()
        .discard_partial(&request)
        .expect_err("discard refuses an unowned partial");
    assert!(matches!(discard, DownloadError::PartialForeign { .. }));
    assert_eq!(
        fs::read(dir.join("image.ipsw.part")).expect("partial still kept"),
        original
    );
}

/// The probe must separate "bytes exist" from "these bytes are mine". The UI
/// only offers continue/delete after the sidecar source matches, and a different
/// link at the same target path must not be allowed to delete the partial.
#[test]
fn partial_state_proves_ownership_before_continue_or_delete() {
    let body = payload(2 * 1024 * 1024, 161);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("partial-ownership");
    let request = DownloadRequest::new(
        format!("{}?token=secret", server.url("/image.ipsw")),
        dir.path().to_path_buf(),
        "image.ipsw".to_owned(),
    );

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 256 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("paused");

    let state = downloader()
        .partial_state(&request)
        .expect("probe")
        .expect("partial exists");
    assert!(state.bytes > 0);
    assert!(state.belongs_to_source);
    assert!(state.prefix_intact);
    assert!(state.resumable);
    assert_eq!(
        downloader().partial_len(&request).unwrap(),
        Some(state.bytes)
    );
    let sidecar = fs::read_to_string(dir.join("image.ipsw.part.json")).expect("sidecar");
    assert!(!sidecar.contains("http"), "sidecar leaked a URL");
    assert!(!sidecar.contains("token"), "sidecar leaked a query");
    assert!(!sidecar.contains("secret"), "sidecar leaked a query");

    // Same path, different query: the full source fingerprint must treat this as
    // a different download, otherwise its "confirm delete" could remove the
    // first link's partial and its resume could reset the same bytes.
    let other = DownloadRequest::new(
        format!("{}?v=2", server.url("/image.ipsw")),
        dir.path().to_path_buf(),
        "image.ipsw".to_owned(),
    );
    let foreign = downloader()
        .partial_state(&other)
        .expect("probe")
        .expect("partial exists");
    assert_eq!(foreign.bytes, state.bytes);
    assert!(!foreign.belongs_to_source);
    assert!(!foreign.prefix_intact);
    assert!(!foreign.resumable);
    assert!(matches!(
        downloader().discard_partial(&other),
        Err(DownloadError::PartialForeign { .. })
    ));
    assert!(dir.join("image.ipsw.part").exists());

    downloader()
        .discard_partial(&request)
        .expect("matching source may delete");
    assert!(!dir.join("image.ipsw.part").exists());
    assert!(!dir.join("image.ipsw.part.json").exists());
}

/// Replacing the partial with equal-length different bytes must be detected by
/// the saved prefix digest. It must not append, reset, publish or delete; the
/// replacement stays on disk for the user to inspect.
#[test]
fn a_replaced_partial_is_refused_and_kept() {
    let body = payload(2 * 1024 * 1024, 181);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("replaced-partial");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 256 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("paused");
    let part = dir.join("image.ipsw.part");
    let kept = fs::metadata(&part).expect("partial file").len();
    assert!(kept > 0);
    let requests_before = server.request_count();

    let replacement = vec![0xa5_u8; kept as usize];
    fs::write(&part, &replacement).expect("replace partial");

    let state = downloader()
        .partial_state(&request)
        .expect("probe")
        .expect("partial exists");
    assert!(state.belongs_to_source);
    assert!(!state.prefix_intact);
    assert!(!state.resumable);
    assert!(matches!(
        downloader().discard_partial(&request),
        Err(DownloadError::PartialChanged { .. })
    ));

    let error = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect_err("replaced partial refused");
    assert!(matches!(error, DownloadError::PartialChanged { .. }));
    assert_eq!(error.code(), "TAOVM_DOWNLOAD_PARTIAL_CHANGED");
    assert_eq!(
        server.request_count(),
        requests_before,
        "the prefix is checked before any new request"
    );
    assert_eq!(fs::read(&part).expect("partial kept"), replacement);
    assert!(!dir.join("image.ipsw").exists());
}

/// `Range` and `If-Range` must survive every redirect hop. A signed image link
/// commonly redirects to a CDN; a resume that loses the range on the second hop
/// would re-download the whole file and report a misleading progress jump.
#[test]
fn a_redirected_resume_still_carries_range_and_if_range() {
    let body = payload(2 * 1024 * 1024, 171);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        if request.path == "/image.ipsw" {
            TestResponse::redirect("/final.ipsw")
        } else {
            serve_range(request, &served, Some("\"v1\""), true)
        }
    }));
    let dir = TempDir::new("redirect-range");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 256 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("paused before the redirect test");
    let kept = fs::metadata(dir.join("image.ipsw.part"))
        .expect("partial file")
        .len();
    assert!(kept > 0);

    let report = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect("redirected resume succeeds");
    assert_eq!(report.resumed_from, kept);
    assert_eq!(fs::read(dir.join("image.ipsw")).expect("published"), body);

    let requests = server.requests();
    assert_eq!(requests.len(), 4, "two downloads, each with one redirect");
    let resume_final = &requests[3];
    assert_eq!(resume_final.path, "/final.ipsw");
    assert_eq!(
        resume_final.header("range"),
        Some(format!("bytes={kept}-").as_str())
    );
    assert_eq!(resume_final.header("if-range"), Some("\"v1\""));
}

/// A request's `Debug` must never print the source URL or signed query; a future
/// caller formatting it for a log must not leak the permission.
#[test]
fn request_debug_redacts_the_source_url() {
    let request = DownloadRequest::new(
        "https://downloads.example.invalid/image.ipsw?token=secret".to_owned(),
        std::path::PathBuf::from("D:\\images"),
        "image.ipsw".to_owned(),
    );
    let text = format!("{request:?}");
    assert!(!text.contains("https://"));
    assert!(!text.contains("token"));
    assert!(!text.contains("secret"));
    assert!(text.contains("<source>"));
}

/// A hard kill can leave bytes after the last checkpoint. The next attempt must
/// recognise that tail as its own, re-fetch from the checkpoint (never from the
/// physical end and never truncating), and still publish the exact bytes. The
/// tail is overwritten by the range response, so no unverified byte survives.
#[test]
fn a_crash_tail_is_refetched_from_the_checkpoint_without_truncation() {
    let body = payload(4 * 1024 * 1024, 21);
    let expected = sha256_hex(&body);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("crash-tail");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 512 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("paused");
    let part = dir.join("image.ipsw.part");
    let checkpoint = fs::metadata(&part).expect("partial file").len();
    assert!(checkpoint > 0);

    // Simulate the bytes the process wrote after its last durable checkpoint.
    let tail = payload(256 * 1024, 22);
    {
        use std::io::Write as _;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&part)
            .expect("open partial");
        file.write_all(&tail).expect("append tail");
    }
    assert_eq!(
        fs::metadata(&part).expect("tail on disk").len(),
        checkpoint + tail.len() as u64
    );

    let state = downloader()
        .partial_state(&request)
        .expect("state")
        .expect("partial");
    assert!(state.belongs_to_source);
    assert!(state.prefix_intact, "the checkpoint prefix still matches");
    assert_eq!(state.tail_bytes, tail.len() as u64);
    assert!(state.resumable);

    let report = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect("resume succeeds");

    assert_eq!(report.resumed_from, checkpoint);
    assert_eq!(report.sha256, expected);
    assert_eq!(fs::read(dir.join("image.ipsw")).expect("published"), body);
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].header("range"),
        Some(format!("bytes={checkpoint}-").as_str()),
        "the range starts at the checkpoint, not at the physical end"
    );
    assert_eq!(requests[1].header("if-range"), Some("\"v1\""));
}

/// Without a declared complete length the physical end cannot be proven to be a
/// serveable offset, so a tail is reported but never resumed or truncated. The
/// bytes stay exactly as they were for the explicit preserve action.
#[test]
fn a_tail_without_a_declared_total_is_kept_and_refused() {
    let body = payload(2 * 1024 * 1024, 23);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |_request| {
        TestResponse::with_body(&served)
            .etag("\"v1\"")
            .omitted_length()
    }));
    let dir = TempDir::new("no-total-tail");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 256 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("paused");
    let part = dir.join("image.ipsw.part");
    let checkpoint = fs::metadata(&part).expect("partial file").len();
    let tail = b"unbounded tail".to_vec();
    {
        use std::io::Write as _;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&part)
            .expect("open partial");
        file.write_all(&tail).expect("append tail");
    }
    let before = fs::read(&part).expect("partial bytes");

    let error = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect_err("tail without total is refused");
    assert!(matches!(error, DownloadError::PartialChanged { .. }));
    assert_eq!(fs::read(&part).expect("kept"), before);
    assert_eq!(
        fs::metadata(&part).expect("length").len(),
        checkpoint + tail.len() as u64,
        "nothing was truncated"
    );
    assert_eq!(
        server.request_count(),
        1,
        "no second request was made for an unbounded tail"
    );
}

/// A crash tail still belongs to this source and its prefix is proven, so the
/// explicit delete action must remove both files. Refusing here would leave the
/// exact orphan the cancel action exists to remove.
#[test]
fn discard_removes_a_verified_prefix_with_a_crash_tail() {
    let body = payload(2 * 1024 * 1024, 24);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("discard-tail");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 256 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("paused");
    let part = dir.join("image.ipsw.part");
    {
        use std::io::Write as _;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&part)
            .expect("open partial");
        file.write_all(&payload(64 * 1024, 25))
            .expect("append tail");
    }

    downloader()
        .discard_partial(&request)
        .expect("discard succeeds");
    assert!(!part.exists());
    assert!(!dir.join("image.ipsw.part.json").exists());
    assert!(!dir.join("image.ipsw").exists());
}

/// The explicit recovery action keeps an unverifiable partial under a new name
/// and frees the target name. A partial with no sidecar is not touched: moving
/// it could break a transfer that does own it.
#[test]
fn preserve_moves_an_unverifiable_partial_aside_and_never_touches_a_foreign_one() {
    let body = payload(2 * 1024 * 1024, 26);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("preserve");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 256 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("paused");
    let part = dir.join("image.ipsw.part");
    // Replace the prefix so the checkpoint no longer matches: this is the case
    // where the user must be offered "keep it and save it aside".
    fs::write(&part, b"replaced bytes").expect("replace partial");
    let preserved = downloader()
        .preserve_partial(&request)
        .expect("preserve succeeds")
        .expect("something to preserve");
    let kept = preserved.part.expect("kept path");
    assert!(kept.to_string_lossy().ends_with(".part.recovered"));
    assert_eq!(fs::read(&kept).expect("kept bytes"), b"replaced bytes");
    assert!(!part.exists());
    assert!(!dir.join("image.ipsw.part.json").exists());

    // No sidecar at all means ownership is unknown; nothing may be moved.
    let foreign = dir.join("image.ipsw.part");
    fs::write(&foreign, b"someone else's bytes").expect("foreign partial");
    let error = downloader()
        .preserve_partial(&request)
        .expect_err("foreign partial refused");
    assert!(matches!(error, DownloadError::PartialForeign { .. }));
    assert_eq!(
        fs::read(&foreign).expect("foreign kept"),
        b"someone else's bytes"
    );
    assert!(!dir.join("image.ipsw").exists());
}

/// A sidecar written by the previous build (version 2) still proves its prefix
/// and must resume instead of being reported as a foreign file.
#[test]
fn a_previous_layout_sidecar_still_resumes() {
    let body = payload(2 * 1024 * 1024, 27);
    let expected = sha256_hex(&body);
    let served = body.clone();
    let server = TestServer::start(Box::new(move |request| {
        serve_range(request, &served, Some("\"v1\""), true)
    }));
    let dir = TempDir::new("v2-resume");
    let request = request_for(&server, &dir);

    let token = CancelToken::new();
    let from_sink = token.clone();
    let mut sink = FnProgress(move |progress: Progress| {
        if progress.phase == Phase::Transferring && progress.processed >= 256 * 1024 {
            from_sink.cancel();
        }
    });
    let _ = downloader()
        .download(&request, &mut sink, &token)
        .expect_err("paused");
    let part = dir.join("image.ipsw.part");
    let checkpoint = fs::metadata(&part).expect("partial file").len();

    // Downgrade the sidecar to the previous layout: no `segment_bytes` field.
    let meta_path = dir.join("image.ipsw.part.json");
    let text = fs::read_to_string(&meta_path).expect("sidecar");
    let mut value: serde_json::Value = serde_json::from_str(&text).expect("json");
    let object = value.as_object_mut().expect("object");
    object.insert("version".to_owned(), serde_json::Value::from(2));
    object.remove("segment_bytes");
    fs::write(&meta_path, serde_json::to_vec(&value).expect("encode")).expect("downgrade");

    let report = downloader()
        .download(&request, &mut NoopProgress, &CancelToken::new())
        .expect("resume from a previous layout");
    assert_eq!(report.resumed_from, checkpoint);
    assert_eq!(report.sha256, expected);
    assert_eq!(fs::read(dir.join("image.ipsw")).expect("published"), body);
    assert_eq!(
        server.requests()[1].header("range"),
        Some(format!("bytes={checkpoint}-").as_str())
    );
}

/// A directory reserved by the product (the image library's data root) must be
/// refused before a socket or a file exists, including a child such as
/// `images/managed/<sha>`. A sibling directory is not inside the root.
#[test]
fn a_reserved_product_directory_is_refused_before_any_request() {
    let dir = TempDir::new("reserved");
    let root = dir.join("TaoVM");
    fs::create_dir_all(root.join("images").join("managed")).expect("root");
    fs::create_dir_all(dir.join("TaoVM-downloads")).expect("sibling");
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.reserved_roots = vec![root.clone()];
    let downloader = Downloader::new(policy).expect("policy");
    let url = "http://127.0.0.1:9/image.ipsw".to_owned();

    for target in [root.clone(), root.join("images").join("managed")] {
        let request = DownloadRequest::new(url.clone(), target, "image.ipsw".to_owned());
        let error = downloader
            .partial_len(&request)
            .expect_err("reserved target refused");
        assert!(matches!(error, DownloadError::TargetReserved { .. }));
        assert_eq!(error.code(), "TAOVM_DOWNLOAD_TARGET_RESERVED");
    }

    let allowed = DownloadRequest::new(url, dir.join("TaoVM-downloads"), "image.ipsw".to_owned());
    assert!(
        downloader
            .partial_len(&allowed)
            .expect("sibling allowed")
            .is_none()
    );
}

/// A checkpoint must be written while the body is still streaming, and it must
/// stay within one segment of the file. Without that, a hard kill would leave a
/// sidecar far behind the partial and the whole tail would be unverifiable.
///
/// The server sends 4 MiB and then holds the connection until the test releases
/// it. The hold is a handshake, not a sleep: the test waits until the client has
/// consumed every byte the server sent and a checkpoint covers the written
/// prefix, so the result cannot depend on how fast this machine writes 4 MiB and
/// the observation cannot be the body-start checkpoint.
#[test]
fn checkpoints_bound_the_crash_tail_during_a_transfer() {
    const HELD_BYTES: usize = 4 * 1024 * 1024;
    let body = payload(8 * 1024 * 1024, 31);
    let served = body.clone();
    let gate = HoldGate::new();
    let server_gate = gate.clone();
    let server = TestServer::start(Box::new(move |_request| {
        TestResponse::with_body(&served)
            .etag("\"v1\"")
            .held(HELD_BYTES, server_gate.clone())
    }));
    // Declared after the server so the gate opens before the server is dropped;
    // a panic in the assertions below also releases the hold.
    let _release = HoldRelease::new(gate.clone());
    let dir = TempDir::new("checkpoint-cadence");
    let request = request_for(&server, &dir);
    let mut policy = DownloadPolicy::for_loopback_tests();
    policy.checkpoint_bytes = 1024 * 1024;
    let downloader = Downloader::new(policy).expect("policy");

    let cancel = CancelToken::new();
    let worker_cancel = cancel.clone();
    let worker_request = request.clone();
    let worker = std::thread::spawn(move || {
        downloader.download(&worker_request, &mut NoopProgress, &worker_cancel)
    });

    let part = dir.join("image.ipsw.part");
    let meta = dir.join("image.ipsw.part.json");
    // Wait until the client consumed every byte the held response will send and
    // a checkpoint covers part of that written prefix. The body-start checkpoint
    // deliberately has prefix 0, and the file can be ahead of the sidecar by the
    // current write batch; requiring both conditions means the observation is of
    // a live transfer that has already checkpointed, not of the initial state.
    // The sidecar is read before the file length so the length is at or after the
    // checkpoint that names it. The server is held open for the whole wait.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let (part_len, prefix) = loop {
        if std::time::Instant::now() >= deadline {
            let entries = fs::read_dir(dir.path())
                .map(|dir| {
                    dir.filter_map(|entry| entry.ok())
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let len = fs::metadata(&part).map(|meta| meta.len()).unwrap_or(0);
            panic!("no checkpoint while the response was held: part={len} files={entries:?}");
        }
        if let (Ok(sidecar), Ok(part_meta)) = (fs::read(&meta), fs::metadata(&part))
            && part_meta.len() >= HELD_BYTES as u64
        {
            let value: serde_json::Value = serde_json::from_slice(&sidecar).expect("json");
            let prefix = value["prefix_bytes"].as_u64().expect("prefix");
            if prefix > 0 {
                break (part_meta.len(), prefix);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(prefix > 0, "a checkpoint was written during the transfer");
    assert!(part_len >= prefix);
    assert!(
        part_len - prefix <= 2 * 1024 * 1024,
        "tail {} is bounded by the checkpoint interval",
        part_len - prefix
    );
    // The hold is still closed here, so the file cannot have been published;
    // the observation really is of a live transfer.
    assert!(!dir.join("image.ipsw").exists());

    cancel.cancel();
    let result = worker.join().expect("worker thread");
    assert!(matches!(result, Err(DownloadError::Cancelled)));
    // The paused bytes stay; nothing was published.
    assert!(part.exists());
    assert!(!dir.join("image.ipsw").exists());
}
