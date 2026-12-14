// @author kongweiguang
//! 真 TLS 端到端集成：P12 配对/认证/能力协商 + P13 剪贴板/文件数据面。
//!
//! 只在进程内回环随机端口运行，不启动外部进程、不读真实剪贴板、不访问用户
//! 目录；所有文件都在 `tempfile` 隔离目录内，剪贴板落点为 `MemoryClipboard`。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use guest_protocol::capability::{Capability, CapabilityOffer};
use guest_protocol::crypto::RunSecret;
use guest_protocol::error::{DenialReason, ProtocolError};
use guest_protocol::guest::{GuestClient, StoredRunCredentialState};
use guest_protocol::host::HostAuthority;
use guest_protocol::identity::{Identity, IdentityRole, load_or_create_identity};
use guest_protocol::pairing::{PairingPolicy, PairingToken};
use guest_protocol::secure_store::{MemorySecureStore, SecureStore, StoreError};
use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
use guest_protocol::wire::MAX_APPLICATION_BYTES;
use serde_json::json;
use taovm_transfer::{
    AttachmentKind, ChunkData, ClipboardDirection, ClipboardPolicy, Destination, FileChunk,
    FileName, MemoryClipboard, MountAccess, MountId, MountRequest, RecoveryDirection, RelativePath,
    SendOutcome, ServiceConfig, ShareConfirmation, ShareLedger, TransferError, TransferLimits,
    TransferService, UserConfirmation,
};
use taovm_transfer_session::{
    ClipboardReadiness, GuestAck, GuestRequest, GuestTransferSession, HostAction, HostDataHandler,
    HostReply, HostTransferState, IntegrationError, SinkError, TextClipboardIo, TextSync,
    shared_text_clipboard,
};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

fn p12_policy() -> ChannelPolicy {
    ChannelPolicy {
        heartbeat: HeartbeatPolicy::from_millis(500, 30_000).unwrap(),
        handshake_timeout: Duration::from_secs(5),
        frame_timeout: Duration::from_secs(10),
        pairing: PairingPolicy::default(),
        max_concurrent_connections: 4,
    }
}

/// 直接发送一次 Poll，便于模拟迟到/乱序确认；正常路径用 `receive_host_actions`。
fn poll(session: &mut GuestTransferSession, ack: Option<GuestAck>) -> HostReply {
    let value = serde_json::to_value(GuestRequest::Poll { ack }).unwrap();
    let reply = session.p12_mut().request_data(&value).unwrap();
    serde_json::from_value(reply).unwrap()
}

/// 从 Poll 应答取动作，非动作应答直接失败。
fn action(reply: HostReply) -> HostAction {
    match reply {
        HostReply::Action { action } => action,
        other => panic!("expected host action, got {other:?}"),
    }
}

fn transfer_caps() -> CapabilityOffer {
    CapabilityOffer::implemented().with_optional(&[
        Capability::ClipboardText,
        Capability::ClipboardImage,
        Capability::ClipboardFiles,
        Capability::FileTransfer,
        Capability::SharedFolders,
    ])
}

fn text_caps() -> CapabilityOffer {
    CapabilityOffer::implemented().with_optional(&[Capability::ClipboardText])
}

struct HostHarness {
    addr: SocketAddr,
    authority: Arc<HostAuthority>,
    state: Arc<Mutex<HostTransferState>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl HostHarness {
    fn start(
        host_machine: Uuid,
        target: Uuid,
        secret: RunSecret,
        caps: CapabilityOffer,
        service: TransferService,
        token: PairingToken,
    ) -> Self {
        let authority = Arc::new(
            HostAuthority::open(
                host_machine,
                target,
                1,
                secret,
                Box::new(MemorySecureStore::new()),
                p12_policy(),
            )
            .unwrap()
            .with_capabilities(caps)
            .unwrap(),
        );
        authority.arm_pairing(token).unwrap();
        let state = Arc::new(Mutex::new(
            HostTransferState::new(service).with_clipboard_policy(ClipboardPolicy {
                direction: ClipboardDirection::Both,
                allow_text: true,
                allow_images: true,
                allow_files: true,
            }),
        ));
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_authority = Arc::clone(&authority);
        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let workers = Arc::new(Mutex::new(Vec::new()));
        let thread_workers = Arc::clone(&workers);
        let join = thread::spawn(move || {
            let mut first = true;
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _peer)) => {
                        if first {
                            first = false;
                            let _ = thread_authority.serve(tcp, Arc::clone(&thread_stop));
                        } else {
                            // 每条数据连接独立线程，允许旧连接未断时新会话并发到达。
                            let authority = Arc::clone(&thread_authority);
                            let state = Arc::clone(&thread_state);
                            let stop = Arc::clone(&thread_stop);
                            let worker = thread::spawn(move || {
                                let mut handler = HostDataHandler::new(state);
                                let _ = authority.serve_with_data(tcp, stop, &mut handler);
                            });
                            thread_workers.lock().unwrap().push(worker);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            authority,
            state,
            stop,
            join: Some(join),
            workers,
        }
    }

    fn state(&self) -> Arc<Mutex<HostTransferState>> {
        Arc::clone(&self.state)
    }
}

impl Drop for HostHarness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        let workers = std::mem::take(&mut *self.workers.lock().unwrap());
        for worker in workers {
            let _ = worker.join();
        }
    }
}

struct GuestFixture {
    client: GuestClient,
    service: TransferService,
}

impl GuestFixture {
    fn pair(
        addr: SocketAddr,
        _host_machine: Uuid,
        target: Uuid,
        secret: RunSecret,
        caps: CapabilityOffer,
        service: TransferService,
        token: &PairingToken,
    ) -> Self {
        let identity = Identity::generate(IdentityRole::Guest, target).unwrap();
        let mut client = GuestClient::new(
            identity,
            Box::new(MemorySecureStore::new()),
            addr,
            p12_policy(),
        )
        .unwrap()
        .with_run_secret(secret);
        client.set_capabilities(caps).unwrap();
        client.pair(token).unwrap();
        Self { client, service }
    }

    fn open_data(&mut self) -> GuestTransferSession {
        let p12 = self.client.open_session().unwrap();
        GuestTransferSession::open(p12, &mut self.service).unwrap()
    }
}

fn add_mount(
    service: &mut TransferService,
    root: &Path,
    remote: Uuid,
    access: MountAccess,
) -> MountId {
    let request = MountRequest::new(root.to_path_buf(), remote).with_access(access);
    let request_id = service.request_mount(request).unwrap();
    let approval = service
        .confirm_mount(request_id, UserConfirmation::approve(request_id))
        .unwrap();
    service.add_mount(approval).unwrap()
}

fn text_service(root: &Path, limits: TransferLimits) -> TransferService {
    TransferService::new(ServiceConfig {
        staging_root: root.to_path_buf(),
        limits,
    })
    .unwrap()
}

/// 集成测试显式打开图片/文件剪贴板；产品默认仍只开文本。
fn enable_image_clipboard(
    harness: &HostHarness,
    guest_service: &mut TransferService,
    session: &GuestTransferSession,
) {
    let policy = ClipboardPolicy {
        direction: ClipboardDirection::Both,
        allow_text: true,
        allow_images: true,
        allow_files: true,
    };
    guest_service
        .set_clipboard_policy(session.transfer_session(), policy.clone())
        .unwrap();
    let state = harness.state();
    let host_session = {
        let state = state.lock().unwrap();
        state.latest_session().unwrap()
    };
    state
        .lock()
        .unwrap()
        .service_mut()
        .set_clipboard_policy(host_session, policy)
        .unwrap();
}

/// 文本与图片剪贴板经过真实 TLS 会话与内存落点。
#[test]
fn tls_text_and_image_clipboard_reach_memory_sink() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let host_service = text_service(host_staging.path(), TransferLimits::default());
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    enable_image_clipboard(&harness, &mut guest.service, &session);

    let outcome = session
        .send_text(&mut guest.service, "你好 👋\nsecond line\tend".to_owned())
        .unwrap();
    assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
    {
        let state = harness.state();
        let state = state.lock().unwrap();
        assert_eq!(
            state.clipboard().last_text(),
            Some("你好 👋\nsecond line\tend")
        );
    }

    let image = vec![
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, b'I', b'H', b'D',
        b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89,
    ];
    let outcome = session
        .send_image(&mut guest.service, "pixel.png", image.clone())
        .unwrap();
    assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
    {
        let state = harness.state();
        let state = state.lock().unwrap();
        assert_eq!(state.clipboard().images().len(), 1);
        assert_eq!(state.clipboard().images()[0].bytes, image);
    }

    session.close(&mut guest.service).unwrap();
}

/// 两个部分共享文件在断线后受续传配额限制；新 TLS 会话恢复同一条并提交。
#[test]
fn tls_file_transfer_resumes_after_disconnect_with_quota() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let source_root = TempDir::new().unwrap();
    let destination_root = TempDir::new().unwrap();
    let limits = TransferLimits {
        max_recoverable_transfers: 1,
        ..TransferLimits::default()
    };
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let mut host_service = text_service(host_staging.path(), limits.clone());
    let host_mount = add_mount(
        &mut host_service,
        destination_root.path(),
        target,
        MountAccess::ReadWrite,
    );
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let mut guest_service = text_service(guest_staging.path(), limits);
    let guest_mount = add_mount(
        &mut guest_service,
        source_root.path(),
        host_machine,
        MountAccess::ReadOnly,
    );
    let data_a: Vec<u8> = (0..41_000).map(|index| (index % 251) as u8).collect();
    let data_b: Vec<u8> = (0..39_000).map(|index| ((index * 7) % 239) as u8).collect();
    fs::write(source_root.path().join("a.bin"), &data_a).unwrap();
    fs::write(source_root.path().join("b.bin"), &data_b).unwrap();

    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    let old_transfer_session = session.transfer_session().as_uuid();
    let mut transfers = Vec::new();
    for name in ["a.bin", "b.bin"] {
        let offer = session
            .begin_file(
                &mut guest.service,
                guest_mount,
                RelativePath::parse(name).unwrap(),
                Destination::Mount {
                    mount_id: host_mount,
                    path: RelativePath::parse(name).unwrap(),
                },
                FileName::parse(name).unwrap(),
            )
            .unwrap();
        session.offer_file(offer.clone()).unwrap();
        let sent = session
            .send_chunks(&mut guest.service, offer.transfer_id, Some(1))
            .unwrap();
        assert_eq!(sent, 1);
        transfers.push(offer.transfer_id);
    }
    session.close(&mut guest.service).unwrap();

    // 新 TLS 会话/新 P13 会话；只有一条恢复记录符合配额。
    let mut resumed = guest.open_data();
    // 旧 P13 会话标识的帧不得在新连接上复用。
    let replay = GuestRequest::FileChunk {
        chunk: FileChunk {
            session_id: old_transfer_session,
            transfer_id: transfers[0],
            seq: 0,
            data: ChunkData::new(Vec::new()),
        },
    };
    let replay_reply = resumed
        .p12_mut()
        .request_data(&serde_json::to_value(replay).unwrap())
        .unwrap();
    let replay_reply: HostReply = serde_json::from_value(replay_reply).unwrap();
    match replay_reply {
        HostReply::Error { code } => assert_eq!(code, "session_mismatch"),
        other => panic!("old session replay was accepted: {other:?}"),
    }
    let recoverable = resumed.recoverable(&guest.service).unwrap();
    assert_eq!(recoverable.len(), 1, "recovery quota must retain one");
    assert!(recoverable[0].direction == RecoveryDirection::Send);
    let transfer_id = recoverable[0].transfer_id;
    assert!(transfers.contains(&transfer_id));
    {
        let state = harness.state();
        let state = state.lock().unwrap();
        assert_eq!(state.recoverable_count(), 1);
    }
    resumed
        .resume_file(&mut guest.service, transfer_id)
        .unwrap();
    let entries: Vec<_> = fs::read_dir(destination_root.path())
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 1, "exactly one retained transfer commits");
    let committed = fs::read(entries[0].path()).unwrap();
    assert!(
        committed == data_a || committed == data_b,
        "committed bytes must match one source file"
    );
    resumed.close(&mut guest.service).unwrap();
}

/// 能力由两端协商：宿主只开放文本时，图片附件在本地数据面即被拒绝；
/// 超过 P12 应用负载上限的帧在发送前拒绝。
#[test]
fn tls_capability_gating_and_application_frame_limit() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let host_service = text_service(host_staging.path(), TransferLimits::default());
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        text_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    let transfer_session = session.transfer_session();
    assert!(
        !session
            .capabilities()
            .iter()
            .any(|name| name == "file_transfer"),
        "host text-only negotiation leaked capabilities: {:?}",
        session.capabilities()
    );
    let error = guest
        .service
        .begin_attachment_send(
            transfer_session,
            taovm_transfer::AttachmentKind::Image,
            FileName::parse("blocked.png").unwrap(),
            vec![1, 2, 3],
        )
        .unwrap_err();
    assert!(
        matches!(error, TransferError::UnsupportedCapability { .. }),
        "unexpected capability error: {error:?}"
    );

    let oversized = "x".repeat(MAX_APPLICATION_BYTES);
    let error = session
        .p12_mut()
        .send_data(&json!({ "blob": oversized }))
        .unwrap_err();
    match error {
        ProtocolError::FrameTooLarge { size, limit } => {
            assert_eq!(limit, MAX_APPLICATION_BYTES);
            assert!(size > MAX_APPLICATION_BYTES);
        }
        other => panic!("unexpected frame error: {other}"),
    }

    let outcome = session
        .send_text(&mut guest.service, "still text".to_owned())
        .unwrap();
    assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
    session.close(&mut guest.service).unwrap();
}

/// 取消共享文件传输：不再产生目标文件，也不留下恢复记录。
#[test]
fn tls_cancel_file_removes_staging_and_destination() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let source_root = TempDir::new().unwrap();
    let destination_root = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let mut host_service = text_service(host_staging.path(), TransferLimits::default());
    let host_mount = add_mount(
        &mut host_service,
        destination_root.path(),
        target,
        MountAccess::ReadWrite,
    );
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let mut guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let guest_mount = add_mount(
        &mut guest_service,
        source_root.path(),
        host_machine,
        MountAccess::ReadOnly,
    );
    fs::write(source_root.path().join("cancel.bin"), vec![7u8; 40_000]).unwrap();
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    let offer = session
        .begin_file(
            &mut guest.service,
            guest_mount,
            RelativePath::parse("cancel.bin").unwrap(),
            Destination::Mount {
                mount_id: host_mount,
                path: RelativePath::parse("cancel.bin").unwrap(),
            },
            FileName::parse("cancel.bin").unwrap(),
        )
        .unwrap();
    session.offer_file(offer.clone()).unwrap();
    session
        .send_chunks(&mut guest.service, offer.transfer_id, Some(1))
        .unwrap();
    session
        .cancel_file(&mut guest.service, offer.transfer_id)
        .unwrap();
    assert!(!destination_root.path().join("cancel.bin").exists());
    {
        let state = harness.state();
        let state = state.lock().unwrap();
        assert_eq!(state.recoverable_count(), 0);
    }
    session.close(&mut guest.service).unwrap();
}

/// P12 撤销关闭数据会话；P13 撤销清理会话/恢复区，旧连接不可再建会话。
#[test]
fn tls_revocation_closes_data_session_and_cleans_transfer_state() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let host_service = text_service(host_staging.path(), TransferLimits::default());
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    session
        .send_text(&mut guest.service, "before revoke".to_owned())
        .unwrap();

    let fingerprint = harness.authority.paired_guests()[0].fingerprint.clone();
    harness.authority.revoke(&fingerprint).unwrap();
    let error = session
        .send_text(&mut guest.service, "after revoke".to_owned())
        .unwrap_err();
    match error {
        IntegrationError::Protocol(ProtocolError::Denied(DenialReason::IdentityRevoked)) => {}
        other => panic!("unexpected revocation error: {other}"),
    }
    harness
        .state()
        .lock()
        .unwrap()
        .revoke_guest(target)
        .unwrap();
    let state = harness.state();
    let state = state.lock().unwrap();
    assert!(state.latest_session().is_none());
    assert!(state.sessions().next().is_none());
    assert_eq!(state.recoverable_count(), 0);
    drop(state);

    let error = guest.client.open_session().unwrap_err();
    assert_eq!(error.code(), "identity_revoked");
}

/// 旧 TCP 尚未关闭时新会话立即 Resume：新会话打开前同步退掉旧 P13 会话，
/// 恢复区必须已经存在，不能返回 `transfer_not_found`。
#[test]
fn tls_resume_immediately_after_reconnect_without_old_close() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let source_root = TempDir::new().unwrap();
    let destination_root = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let mut host_service = text_service(host_staging.path(), TransferLimits::default());
    let host_mount = add_mount(
        &mut host_service,
        destination_root.path(),
        target,
        MountAccess::ReadWrite,
    );
    fs::write(source_root.path().join("race.bin"), vec![4u8; 40_000]).unwrap();
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let mut guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let guest_mount = add_mount(
        &mut guest_service,
        source_root.path(),
        host_machine,
        MountAccess::ReadOnly,
    );
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut old_session = guest.open_data();
    let old_transfer = old_session.transfer_session();
    let offer = old_session
        .begin_file(
            &mut guest.service,
            guest_mount,
            RelativePath::parse("race.bin").unwrap(),
            Destination::Mount {
                mount_id: host_mount,
                path: RelativePath::parse("race.bin").unwrap(),
            },
            FileName::parse("race.bin").unwrap(),
        )
        .unwrap();
    old_session.offer_file(offer.clone()).unwrap();
    old_session
        .send_chunks(&mut guest.service, offer.transfer_id, Some(1))
        .unwrap();
    // 故意不关闭旧会话，模拟旧 TCP 仍存活但已被新连接取代。
    let mut resumed = guest.open_data();
    let recoverable = resumed.recoverable(&guest.service).unwrap();
    assert_eq!(recoverable.len(), 1, "old session must be retired first");
    resumed
        .resume_file(&mut guest.service, recoverable[0].transfer_id)
        .unwrap();
    assert_eq!(
        fs::read(destination_root.path().join("race.bin")).unwrap(),
        vec![4u8; 40_000]
    );
    drop(old_session);
    let _ = guest.service.close_session(old_transfer);
    resumed.close(&mut guest.service).unwrap();
}

/// 旧 TCP 尚未关闭时新会话立即 Cancel 恢复记录：不能因恢复区未生成而失败。
#[test]
fn tls_cancel_immediately_after_reconnect_without_old_close() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let source_root = TempDir::new().unwrap();
    let destination_root = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let mut host_service = text_service(host_staging.path(), TransferLimits::default());
    let host_mount = add_mount(
        &mut host_service,
        destination_root.path(),
        target,
        MountAccess::ReadWrite,
    );
    fs::write(
        source_root.path().join("cancel-race.bin"),
        vec![5u8; 40_000],
    )
    .unwrap();
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let mut guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let guest_mount = add_mount(
        &mut guest_service,
        source_root.path(),
        host_machine,
        MountAccess::ReadOnly,
    );
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut old_session = guest.open_data();
    let old_transfer = old_session.transfer_session();
    let offer = old_session
        .begin_file(
            &mut guest.service,
            guest_mount,
            RelativePath::parse("cancel-race.bin").unwrap(),
            Destination::Mount {
                mount_id: host_mount,
                path: RelativePath::parse("cancel-race.bin").unwrap(),
            },
            FileName::parse("cancel-race.bin").unwrap(),
        )
        .unwrap();
    old_session.offer_file(offer.clone()).unwrap();
    old_session
        .send_chunks(&mut guest.service, offer.transfer_id, Some(1))
        .unwrap();
    let mut resumed = guest.open_data();
    let recoverable = resumed.recoverable(&guest.service).unwrap();
    assert_eq!(recoverable.len(), 1, "old session must be retired first");
    resumed
        .cancel_file(&mut guest.service, recoverable[0].transfer_id)
        .unwrap();
    assert!(resumed.recoverable(&guest.service).unwrap().is_empty());
    assert!(!destination_root.path().join("cancel-race.bin").exists());
    assert_eq!(harness.state().lock().unwrap().recoverable_count(), 0);
    drop(old_session);
    let _ = guest.service.close_session(old_transfer);
    resumed.close(&mut guest.service).unwrap();
}

/// 并发重连：旧连接的 on_close 只能关闭自己的 P13 会话，不能误关新会话。
#[test]
fn tls_concurrent_reconnect_keeps_new_session_alive() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let host_service = text_service(host_staging.path(), TransferLimits::default());
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut old_session = guest.open_data();
    let old_transfer_session = old_session.transfer_session();
    enable_image_clipboard(&harness, &mut guest.service, &old_session);
    old_session
        .send_text(&mut guest.service, "old session".to_owned())
        .unwrap();
    let old_image = vec![
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, b'I', b'H', b'D',
        b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89,
    ];
    old_session
        .send_image(&mut guest.service, "old.png", old_image)
        .unwrap();
    let host_old_staging = host_staging
        .path()
        .join("sessions")
        .join(old_transfer_session.to_string());
    let guest_old_staging = guest_staging
        .path()
        .join("sessions")
        .join(old_transfer_session.to_string());
    assert!(host_old_staging.exists(), "old host staging must exist");
    assert!(guest_old_staging.exists(), "old guest staging must exist");

    // 旧 TCP 尚未主动关闭时打开新 P12 会话；宿主会取代旧连接。
    let mut new_session = guest.open_data();
    let outcome = new_session
        .send_text(&mut guest.service, "new session must survive".to_owned())
        .unwrap();
    assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
    // 旧连接在下一次心跳切片被取代；等待它关闭，但不允许它影响新会话。
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let count = harness.state().lock().unwrap().sessions().count();
        if count == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "old session was not superseded; sessions={count}"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !host_old_staging.exists(),
        "old host staging must be removed with its own session"
    );
    let outcome = new_session
        .send_text(&mut guest.service, "new session still survives".to_owned())
        .unwrap();
    assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
    {
        let state = harness.state();
        let state = state.lock().unwrap();
        assert_eq!(state.sessions().count(), 1, "old session must be closed");
        assert_eq!(state.latest_session(), Some(new_session.transfer_session()));
        assert_eq!(
            state.clipboard().last_text(),
            Some("new session still survives")
        );
    }
    drop(old_session);
    let _ = guest.service.close_session(old_transfer_session);
    assert!(
        !guest_old_staging.exists(),
        "old guest staging must be removed"
    );
    new_session.close(&mut guest.service).unwrap();
    thread::sleep(Duration::from_millis(50));
    assert_eq!(harness.state().lock().unwrap().sessions().count(), 0);
}

/// 断线后取消恢复：两端删除暂存并释放配额，随后新的恢复记录可保留。
#[test]
fn tls_cancel_recoverable_transfer_frees_both_sides_and_quota() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let source_root = TempDir::new().unwrap();
    let destination_root = TempDir::new().unwrap();
    let limits = TransferLimits {
        max_recoverable_transfers: 1,
        ..TransferLimits::default()
    };
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let mut host_service = text_service(host_staging.path(), limits.clone());
    let host_mount = add_mount(
        &mut host_service,
        destination_root.path(),
        target,
        MountAccess::ReadWrite,
    );
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let mut guest_service = text_service(guest_staging.path(), limits);
    let guest_mount = add_mount(
        &mut guest_service,
        source_root.path(),
        host_machine,
        MountAccess::ReadOnly,
    );
    fs::write(source_root.path().join("a.bin"), vec![3u8; 41_000]).unwrap();
    fs::write(source_root.path().join("b.bin"), vec![5u8; 41_000]).unwrap();
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );

    let mut session = guest.open_data();
    let offer = session
        .begin_file(
            &mut guest.service,
            guest_mount,
            RelativePath::parse("a.bin").unwrap(),
            Destination::Mount {
                mount_id: host_mount,
                path: RelativePath::parse("a.bin").unwrap(),
            },
            FileName::parse("a.bin").unwrap(),
        )
        .unwrap();
    session.offer_file(offer.clone()).unwrap();
    session
        .send_chunks(&mut guest.service, offer.transfer_id, Some(1))
        .unwrap();
    session.close(&mut guest.service).unwrap();

    let mut resumed = guest.open_data();
    let recoverable = resumed.recoverable(&guest.service).unwrap();
    assert_eq!(recoverable.len(), 1);
    let cancelled_id = recoverable[0].transfer_id;
    resumed
        .cancel_file(&mut guest.service, cancelled_id)
        .unwrap();
    assert!(resumed.recoverable(&guest.service).unwrap().is_empty());
    {
        let state = harness.state();
        let state = state.lock().unwrap();
        assert_eq!(state.recoverable_count(), 0);
    }
    assert!(!destination_root.path().join("a.bin").exists());

    // 配额已释放：同一 P13 会话内再发起第二条部分传输，断线后仍可保留。
    let second = resumed
        .begin_file(
            &mut guest.service,
            guest_mount,
            RelativePath::parse("b.bin").unwrap(),
            Destination::Mount {
                mount_id: host_mount,
                path: RelativePath::parse("b.bin").unwrap(),
            },
            FileName::parse("b.bin").unwrap(),
        )
        .unwrap();
    resumed.offer_file(second.clone()).unwrap();
    resumed
        .send_chunks(&mut guest.service, second.transfer_id, Some(1))
        .unwrap();
    resumed.close(&mut guest.service).unwrap();

    let mut final_session = guest.open_data();
    let recoverable = final_session.recoverable(&guest.service).unwrap();
    assert_eq!(recoverable.len(), 1, "quota must be released by cancel");
    final_session
        .resume_file(&mut guest.service, recoverable[0].transfer_id)
        .unwrap();
    assert!(destination_root.path().join("b.bin").exists());
    final_session.close(&mut guest.service).unwrap();
}

/// 宿主动作按 FIFO 排队；迟到的剪贴板回执不能删除后续内容。
#[test]
fn tls_host_queue_survives_stale_receipt_and_preserves_order() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        text_service(host_staging.path(), TransferLimits::default()),
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        text_service(guest_staging.path(), TransferLimits::default()),
        &token,
    );
    let mut session = guest.open_data();
    let host_session = harness.state().lock().unwrap().latest_session().unwrap();
    let (first_id, second_id) = {
        let state = harness.state();
        let mut state = state.lock().unwrap();
        let first = state
            .queue_host_text(host_session, "first queued".to_owned())
            .unwrap();
        let second = state
            .queue_host_text(host_session, "second queued".to_owned())
            .unwrap();
        (first, second)
    };
    assert_ne!(first_id, second_id);
    let mut sink = MemoryClipboard::default();
    let first_offer = match action(poll(&mut session, None)) {
        HostAction::ClipboardOffer { offer } => offer,
        other => panic!("expected first text offer, got {other:?}"),
    };
    let first_receipt = guest
        .service
        .receive_clipboard(session.transfer_session(), first_offer, &mut sink)
        .unwrap();
    assert_eq!(first_receipt.content_id, first_id);
    let second_offer = match action(poll(
        &mut session,
        Some(GuestAck::ClipboardReceipt {
            receipt: first_receipt.clone(),
        }),
    )) {
        HostAction::ClipboardOffer { offer } => offer,
        other => panic!("expected second text offer, got {other:?}"),
    };
    let second_receipt = guest
        .service
        .receive_clipboard(session.transfer_session(), second_offer, &mut sink)
        .unwrap();
    assert_eq!(second_receipt.content_id, second_id);
    // 第一条已完成后重复回执：只能忽略，不能弹出仍在等待确认的第二条。
    match action(poll(
        &mut session,
        Some(GuestAck::ClipboardReceipt {
            receipt: first_receipt,
        }),
    )) {
        HostAction::Idle => {}
        other => panic!("stale receipt advanced host queue: {other:?}"),
    }
    match action(poll(
        &mut session,
        Some(GuestAck::ClipboardReceipt {
            receipt: second_receipt,
        }),
    )) {
        HostAction::Idle | HostAction::Mounts { .. } => {}
        other => panic!("second text was not acknowledged: {other:?}"),
    }
    assert_eq!(sink.texts(), ["first queued", "second queued"]);
    session.close(&mut guest.service).unwrap();
}

/// 双向：宿主主动发起长文本、图片分块与文件，来宾接收并确认。
#[test]
fn tls_host_initiated_text_image_and_file_reach_guest() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_source_root = TempDir::new().unwrap();
    let guest_destination_root = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let mut host_service = text_service(host_staging.path(), TransferLimits::default());
    let host_source_mount = add_mount(
        &mut host_service,
        host_source_root.path(),
        target,
        MountAccess::ReadOnly,
    );
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let mut guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let guest_destination_mount = add_mount(
        &mut guest_service,
        guest_destination_root.path(),
        host_machine,
        MountAccess::ReadWrite,
    );
    fs::write(
        host_source_root.path().join("from-host.bin"),
        vec![9u8; 40_000],
    )
    .unwrap();
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    enable_image_clipboard(&harness, &mut guest.service, &session);
    let host_session = harness.state().lock().unwrap().latest_session().unwrap();
    let host_state = harness.state();

    // 长文本（小于 24 KiB 文本上限，但跨多个 TCP 帧）。
    let long_text = "长文本🙂".repeat(1500);
    host_state
        .lock()
        .unwrap()
        .queue_host_text(host_session, long_text.clone())
        .unwrap();
    let mut sink = MemoryClipboard::default();
    assert!(
        session
            .receive_host_actions(&mut guest.service, &mut sink)
            .unwrap()
            > 0
    );
    assert_eq!(sink.last_text(), Some(long_text.as_str()));
    let discovered_guest_mounts = host_state
        .lock()
        .unwrap()
        .guest_mounts(host_session)
        .to_vec();
    assert!(
        discovered_guest_mounts.contains(&guest_destination_mount.as_uuid()),
        "host must discover guest-approved mounts: {discovered_guest_mounts:?}"
    );

    // 图片分块（40 KiB，跨多个文件块）。
    let image: Vec<u8> = (0..40_000).map(|index| (index % 251) as u8).collect();
    host_state
        .lock()
        .unwrap()
        .queue_host_image(host_session, "host.png", image.clone())
        .unwrap();
    let mut sink = MemoryClipboard::default();
    session
        .receive_host_actions(&mut guest.service, &mut sink)
        .unwrap();
    assert_eq!(sink.images().len(), 1);
    assert_eq!(sink.images()[0].bytes, image);

    // 宿主→来宾共享文件：目的地使用来宾通过 Mounts ack 上报的授权标识。
    host_state
        .lock()
        .unwrap()
        .queue_host_file_to_guest(
            host_session,
            guest_destination_mount.as_uuid(),
            host_source_mount,
            RelativePath::parse("from-host.bin").unwrap(),
            FileName::parse("from-host.bin").unwrap(),
        )
        .unwrap();
    let mut sink = MemoryClipboard::default();
    session
        .receive_host_actions(&mut guest.service, &mut sink)
        .unwrap();
    assert_eq!(
        fs::read(guest_destination_root.path().join("from-host.bin")).unwrap(),
        vec![9u8; 40_000]
    );

    // 宿主→来宾文件剪贴板：提交后必须再发 ClipboardOffer，而不是只落暂存。
    host_state
        .lock()
        .unwrap()
        .queue_host_file(
            host_session,
            host_source_mount,
            RelativePath::parse("from-host.bin").unwrap(),
            Destination::Clipboard {
                attachment: AttachmentKind::Files,
            },
            FileName::parse("clip-file.bin").unwrap(),
        )
        .unwrap();
    let mut sink = MemoryClipboard::default();
    session
        .receive_host_actions(&mut guest.service, &mut sink)
        .unwrap();
    assert_eq!(sink.file_sets().len(), 1);
    assert_eq!(sink.file_sets()[0][0].bytes.len(), 40_000);
    // 文件发送完成后用有界切片继续：确认跨切片不会丢失，后续宿主动作仍
    // 能推进；撤销在下一片请求中立即暴露，不会等整份接收结束。
    session.close(&mut guest.service).unwrap();
}

/// 有界接收切片在返回时保留未发出的确认，下一次 Poll 先送出；撤销与
/// 后续动作都在单片上限内被观察到，不被大文件接收拖延。
#[test]
fn tls_bounded_host_actions_preserve_ack_and_surface_revocation() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_source_root = TempDir::new().unwrap();
    let guest_destination_root = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let mut host_service = text_service(host_staging.path(), TransferLimits::default());
    let host_source_mount = add_mount(
        &mut host_service,
        host_source_root.path(),
        target,
        MountAccess::ReadOnly,
    );
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let mut guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let guest_destination_mount = add_mount(
        &mut guest_service,
        guest_destination_root.path(),
        host_machine,
        MountAccess::ReadWrite,
    );
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    enable_image_clipboard(&harness, &mut guest.service, &session);
    let host_session = harness.state().lock().unwrap().latest_session().unwrap();
    let host_state = harness.state();
    let mut sink = MemoryClipboard::default();
    // 先完成 Mounts 交互，使后续动作序列固定为 Offer/Chunk/Finish。
    assert_eq!(
        session
            .receive_host_actions(&mut guest.service, &mut sink)
            .unwrap(),
        1
    );
    assert_eq!(
        session
            .receive_host_actions_limited(&mut guest.service, &mut sink, 4)
            .unwrap(),
        0
    );

    fs::write(
        host_source_root.path().join("bounded.bin"),
        vec![7u8; 10_000],
    )
    .unwrap();
    host_state
        .lock()
        .unwrap()
        .queue_host_file_to_guest(
            host_session,
            guest_destination_mount.as_uuid(),
            host_source_mount,
            RelativePath::parse("bounded.bin").unwrap(),
            FileName::parse("bounded.bin").unwrap(),
        )
        .unwrap();
    // 第一片只处理 Offer + 单块 Chunk，不提交文件；ChunkAck 留在会话内。
    assert_eq!(
        session
            .receive_host_actions_limited(&mut guest.service, &mut sink, 2)
            .unwrap(),
        2
    );
    assert!(
        !guest_destination_root.path().join("bounded.bin").exists(),
        "bounded slice must not run Finish before its own chunk"
    );
    // 第二片先送上一片遗留的 ChunkAck，正好处理 FileFinish 后按上限返回；
    // 此时 Commit 确认仍挂起。
    assert_eq!(
        session
            .receive_host_actions_limited(&mut guest.service, &mut sink, 1)
            .unwrap(),
        1
    );
    assert_eq!(
        fs::read(guest_destination_root.path().join("bounded.bin")).unwrap(),
        vec![7u8; 10_000]
    );
    host_state
        .lock()
        .unwrap()
        .queue_host_text(host_session, "after file".to_owned())
        .unwrap();
    // 下一片必须先把 Commit 确认送出，宿主的文件任务才会出队并让后面的
    // 文本动作到达；若切片丢确认，这里只能看到 Idle 而收不到文本。
    assert_eq!(
        session
            .receive_host_actions_limited(&mut guest.service, &mut sink, 4)
            .unwrap(),
        1
    );
    assert_eq!(sink.last_text(), Some("after file"));
    assert_eq!(
        session
            .receive_host_actions_limited(&mut guest.service, &mut sink, 4)
            .unwrap(),
        0
    );

    host_state
        .lock()
        .unwrap()
        .queue_host_file_to_guest(
            host_session,
            guest_destination_mount.as_uuid(),
            host_source_mount,
            RelativePath::parse("bounded.bin").unwrap(),
            FileName::parse("bounded2.bin").unwrap(),
        )
        .unwrap();
    assert_eq!(
        session
            .receive_host_actions_limited(&mut guest.service, &mut sink, 1)
            .unwrap(),
        1
    );
    let fingerprint = harness.authority.paired_guests()[0].fingerprint.clone();
    harness.authority.revoke(&fingerprint).unwrap();
    let error = session
        .receive_host_actions_limited(&mut guest.service, &mut sink, 1)
        .unwrap_err();
    match error {
        IntegrationError::Protocol(ProtocolError::Denied(DenialReason::IdentityRevoked)) => {}
        other => panic!("bounded slice must surface revocation immediately: {other}"),
    }
    harness
        .state()
        .lock()
        .unwrap()
        .revoke_guest(target)
        .unwrap();
}

/// 受限共享目录的真实 TLS 闭环：列举、宿主→来宾取回、来宾→宿主写入、
/// 只读拒绝、同名不覆盖与运行中撤销。
#[test]
fn tls_shared_folders_list_fetch_upload_and_revoke() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_share = TempDir::new().unwrap();
    let readonly_share = TempDir::new().unwrap();
    let guest_drop = TempDir::new().unwrap();
    let guest_source = TempDir::new().unwrap();
    fs::write(host_share.path().join("from-host.txt"), b"host bytes").unwrap();
    fs::write(host_share.path().join("keep.txt"), b"original").unwrap();
    fs::write(
        readonly_share.path().join("readonly.txt"),
        b"read only bytes",
    )
    .unwrap();
    fs::write(guest_source.path().join("upload.txt"), b"guest bytes").unwrap();
    fs::write(guest_source.path().join("keep.txt"), b"replacement").unwrap();

    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let mut host_service = text_service(host_staging.path(), TransferLimits::default());

    // 两条共享：一条显式读写，一条保持默认只读。
    let mut ledger = ShareLedger::new(target, host_staging.path().to_path_buf()).unwrap();
    let preview = ledger.request(host_share.path(), "可写").unwrap();
    let write_record = ledger
        .confirm(ShareConfirmation::approve(preview.request_id(), true))
        .unwrap();
    let preview = ledger.request(readonly_share.path(), "只读").unwrap();
    let readonly_record = ledger
        .confirm(ShareConfirmation::approve(preview.request_id(), false))
        .unwrap();
    let write_mount = host_service.install_share(&write_record).unwrap();
    let readonly_mount = host_service.install_share(&readonly_record).unwrap();

    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();

    let mut guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let guest_mount = add_mount(
        &mut guest_service,
        guest_drop.path(),
        host_machine,
        MountAccess::ReadWrite,
    );
    let source_mount = add_mount(
        &mut guest_service,
        guest_source.path(),
        host_machine,
        MountAccess::ReadOnly,
    );
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    let mut sink = MemoryClipboard::default();
    session
        .receive_host_actions(&mut guest.service, &mut sink)
        .unwrap();
    assert!(session.host_mounts().contains(&write_mount.as_uuid()));
    assert!(session.host_mounts().contains(&readonly_mount.as_uuid()));

    // 列举：只含名称，不含宿主路径。
    let listing = session.list_share(write_mount.as_uuid(), None).unwrap();
    assert!(
        listing
            .entries
            .iter()
            .any(|entry| entry.name == "from-host.txt")
    );
    assert!(
        !serde_json::to_string(&listing)
            .unwrap()
            .contains(host_share.path().to_str().unwrap())
    );

    // 宿主→来宾取回：请求受理后必须继续接收 offer/分块/提交。
    let transfer_id = session
        .fetch_share(
            write_mount.as_uuid(),
            "from-host.txt",
            guest_mount.as_uuid(),
        )
        .unwrap();
    assert!(!transfer_id.is_nil());
    session
        .receive_host_actions(&mut guest.service, &mut sink)
        .unwrap();
    assert_eq!(
        fs::read(guest_drop.path().join("from-host.txt")).unwrap(),
        b"host bytes"
    );

    // 来宾→宿主写入。
    session
        .send_file(
            &mut guest.service,
            source_mount,
            RelativePath::parse("upload.txt").unwrap(),
            Destination::Mount {
                mount_id: write_mount,
                path: RelativePath::parse("upload.txt").unwrap(),
            },
            FileName::parse("upload.txt").unwrap(),
        )
        .unwrap();
    assert_eq!(
        fs::read(host_share.path().join("upload.txt")).unwrap(),
        b"guest bytes"
    );

    // 同名目标不覆盖；宿主返回稳定原因码。
    let error = session
        .send_file(
            &mut guest.service,
            source_mount,
            RelativePath::parse("keep.txt").unwrap(),
            Destination::Mount {
                mount_id: write_mount,
                path: RelativePath::parse("keep.txt").unwrap(),
            },
            FileName::parse("keep.txt").unwrap(),
        )
        .unwrap_err();
    assert_eq!(error.code(), "remote_error");
    assert!(matches!(error, IntegrationError::Remote(code) if code == "already_exists"));
    assert_eq!(
        fs::read(host_share.path().join("keep.txt")).unwrap(),
        b"original"
    );

    // 只读共享可列举，但上传被拒绝。
    let listing = session.list_share(readonly_mount.as_uuid(), None).unwrap();
    assert!(
        listing
            .entries
            .iter()
            .any(|entry| entry.name == "readonly.txt")
    );
    let error = session
        .send_file(
            &mut guest.service,
            source_mount,
            RelativePath::parse("upload.txt").unwrap(),
            Destination::Mount {
                mount_id: readonly_mount,
                path: RelativePath::parse("blocked.txt").unwrap(),
            },
            FileName::parse("blocked.txt").unwrap(),
        )
        .unwrap_err();
    assert!(matches!(error, IntegrationError::Remote(code) if code == "access_denied"));
    assert!(!readonly_share.path().join("blocked.txt").exists());

    // 运行中撤销：下一次列举直接得到稳定拒绝，而不是空目录。
    let state = harness.state();
    state.lock().unwrap().install_share_records(&[]).unwrap();
    let error = session.list_share(write_mount.as_uuid(), None).unwrap_err();
    assert!(matches!(error, IntegrationError::Remote(code) if code == "access_denied"));

    session.close(&mut guest.service).unwrap();
}

/// 共享目录操作必须先协商 `shared_folders`；只有 `file_transfer` 时
/// 取回请求得到 `unsupported_capability`，不会因为挂载 UUID 存在就放行。
#[test]
fn share_fetch_requires_shared_folders_capability() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let host_service = text_service(host_staging.path(), TransferLimits::default());
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    let guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        CapabilityOffer::implemented().with_optional(&[Capability::FileTransfer]),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    let error = session
        .fetch_share(Uuid::new_v4(), "from-host.txt", Uuid::new_v4())
        .unwrap_err();
    assert!(matches!(
        error,
        IntegrationError::Remote(code) if code == "unsupported_capability"
    ));
    session.close(&mut guest.service).unwrap();
}

/// 宿主→来宾取回方向断线后可续传：接收方恢复本地暂存，宿主按来宾续传点
/// 恢复发送，最终文件存在且摘要匹配。
#[test]
fn tls_share_fetch_resumes_after_disconnect() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_share = TempDir::new().unwrap();
    let guest_drop = TempDir::new().unwrap();
    let payload = (0..80_000u32)
        .map(|value| (value % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(host_share.path().join("large.bin"), &payload).unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let mut host_service = text_service(host_staging.path(), TransferLimits::default());
    let mut ledger = ShareLedger::new(target, host_staging.path().to_path_buf()).unwrap();
    let preview = ledger.request(host_share.path(), "docs").unwrap();
    let record = ledger
        .confirm(ShareConfirmation::approve(preview.request_id(), false))
        .unwrap();
    let host_mount = host_service.install_share(&record).unwrap();
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        transfer_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();
    let mut guest_service = text_service(guest_staging.path(), TransferLimits::default());
    let guest_mount = add_mount(
        &mut guest_service,
        guest_drop.path(),
        host_machine,
        MountAccess::ReadWrite,
    );
    let mut guest = GuestFixture::pair(
        harness.addr,
        host_machine,
        target,
        secret,
        transfer_caps(),
        guest_service,
        &token,
    );
    let mut session = guest.open_data();
    let mut sink = MemoryClipboard::default();
    session
        .receive_host_actions(&mut guest.service, &mut sink)
        .unwrap();
    let _transfer_id = session
        .fetch_share(host_mount.as_uuid(), "large.bin", guest_mount.as_uuid())
        .unwrap();

    let HostAction::FileOffer { offer } = action(poll(&mut session, None)) else {
        panic!("expected file offer");
    };
    let accept = guest
        .service
        .accept_file(session.transfer_session(), offer)
        .unwrap();
    let mut ack = Some(GuestAck::FileAccept {
        accept: accept.clone(),
    });
    for _ in 0..2 {
        let HostAction::FileChunk { chunk } = action(poll(&mut session, ack.take())) else {
            panic!("expected file chunk");
        };
        let chunk_ack = guest
            .service
            .receive_chunk(session.transfer_session(), chunk)
            .unwrap();
        ack = Some(GuestAck::ChunkAck { ack: chunk_ack });
    }
    session.close(&mut guest.service).unwrap();

    // 重新连接并恢复取回方向。
    let mut session = guest.open_data();
    let summaries = session.recoverable(&guest.service).unwrap();
    let summary = summaries
        .iter()
        .find(|summary| summary.direction == RecoveryDirection::Receive)
        .expect("guest must have a receive recovery");
    let receipt = session
        .resume_fetch(&mut guest.service, summary.transfer_id)
        .unwrap();
    let target = guest_drop.path().join("large.bin");
    let (length, digest) = taovm_transfer::digest_file(&target).unwrap();
    assert_eq!(length, payload.len() as u64);
    assert!(digest.equals(&receipt.digest));
    assert_eq!(digest, taovm_transfer::Digest::of_bytes(&payload));
    session.close(&mut guest.service).unwrap();
}

// ---------------------------------------------------------------------------
// P12h：后台代理从持久凭据恢复文本互通
// ---------------------------------------------------------------------------

/// 共享的来宾安全存储：模拟“同一台机器、同一个用户，重启进程后仍能读到
/// 平台保护保存的槽位”。
///
/// 这里用内存实现而不是明文文件：测试只需要验证“凭据经 `SecureStore` 端口
/// 持久化并可重新加载”，密封性由 `guest-protocol` 的受保护存储替身用例和
/// `taovm-secure-store` 的真实 DPAPI 用例负责。
#[derive(Clone, Default)]
struct SharedGuestStore {
    inner: Arc<Mutex<MemorySecureStore>>,
}

impl SharedGuestStore {
    fn new() -> Self {
        Self::default()
    }

    /// 槽位是否存在；用于断言持久凭据确实经过存储端口，而不是内存旁路。
    fn has_slot(&self, slot: &str) -> bool {
        self.inner.lock().unwrap().get(slot).unwrap().is_some()
    }
}

impl SecureStore for SharedGuestStore {
    fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.inner.lock().unwrap().get(slot)
    }

    fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
        self.inner.lock().unwrap().put(slot, value)
    }

    fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
        self.inner.lock().unwrap().remove(slot)
    }
}

/// 与协调器共享状态的文本剪贴板替身。
///
/// 与 `InMemoryTextClipboard` 等价（不触碰系统剪贴板），区别只是正文放在
/// `Arc<Mutex<..>>` 里，测试可以在代理运行期间模拟“用户在来宾里复制了文本”。
struct SharedClipboard {
    text: Arc<Mutex<Option<String>>>,
    writes: Arc<std::sync::atomic::AtomicUsize>,
}

impl TextClipboardIo for SharedClipboard {
    fn write_text(&mut self, text: &str) -> Result<(), SinkError> {
        *self.text.lock().unwrap() = Some(text.to_owned());
        self.writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn read_text(&mut self) -> Result<Option<String>, SinkError> {
        Ok(self.text.lock().unwrap().clone())
    }

    fn readiness(&self) -> ClipboardReadiness {
        ClipboardReadiness::Ready
    }
}

/// 用共享存储构造来宾客户端；不注入运行秘密（代理只能用持久凭据）。
fn guest_from_shared_store(
    store: &SharedGuestStore,
    machine_uuid: Uuid,
    addr: SocketAddr,
    caps: CapabilityOffer,
    policy: ChannelPolicy,
) -> GuestClient {
    let mut loader = store.clone();
    let identity = load_or_create_identity(&mut loader, IdentityRole::Guest, machine_uuid).unwrap();
    let mut client = GuestClient::new(identity, Box::new(store.clone()), addr, policy).unwrap();
    client.set_capabilities(caps).unwrap();
    client
}

/// 首次配对持久化凭据 → “进程重启” → 用持久凭据恢复 P12 会话与 P13 文本
/// 数据面，并与宿主双向交换文本。
///
/// 为什么在数据面测试里再验一次：`guest-protocol` 的持久凭据用例只证明
/// “能认证”；产品恢复时还必须把现有文本互通服务真的接回来，否则界面会
/// 显示已连接却没有任何互通能力。
#[test]
fn tls_agent_recovers_text_sync_from_a_persisted_credential() {
    let host_staging = TempDir::new().unwrap();
    let guest_staging = TempDir::new().unwrap();
    let host_machine = Uuid::new_v4();
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let host_service = text_service(host_staging.path(), TransferLimits::default());
    let harness = HostHarness::start(
        host_machine,
        target,
        secret,
        text_caps(),
        host_service,
        token.clone(),
    );
    harness
        .state()
        .lock()
        .unwrap()
        .service_mut()
        .set_focus(target)
        .unwrap();

    // 交互式首次配对：来宾没有注入运行秘密，凭据只能来自配对通道。
    let store = SharedGuestStore::new();
    let mut interactive =
        guest_from_shared_store(&store, target, harness.addr, text_caps(), p12_policy());
    assert!(!interactive.has_run_credential());
    interactive.pair(&token).unwrap();
    interactive.persist_run_credential().unwrap();
    assert!(store.has_slot("credential.guest.v1"));
    drop(interactive);

    // “进程重启”：同一份持久存储，新客户端，只用已持久化的凭据。
    let mut agent =
        guest_from_shared_store(&store, target, harness.addr, text_caps(), p12_policy());
    assert!(!agent.has_run_credential());
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { host_generation: 1 }
    );

    let mut service = text_service(guest_staging.path(), TransferLimits::default());
    let p12 = agent.open_session().unwrap();
    let mut session = GuestTransferSession::open(p12, &mut service).unwrap();
    service.set_focus(session.host_machine()).unwrap();
    let shared_text = Arc::new(Mutex::new(None));
    let shared_writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let clipboard = shared_text_clipboard(SharedClipboard {
        text: Arc::clone(&shared_text),
        writes: Arc::clone(&shared_writes),
    });
    let mut sync = TextSync::new(
        clipboard,
        ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: false,
            allow_files: false,
        },
        TransferLimits::default(),
    )
    .unwrap()
    .with_caller_lock_evidence();
    // 能力未协商时必须明确 blocker，而不是静默“就绪”。
    sync.bind(&session.grant().unwrap()).unwrap();
    sync.set_locked(&mut service, false).unwrap();
    // 聚焦前就在剪贴板里的内容属于历史：聚焦时记录为基线，不得补发到宿主。
    *shared_text.lock().unwrap() = Some("历史内容".to_owned());
    sync.set_focus(&mut service, true).unwrap();
    assert!(sync.status(&mut service).ready);

    // 宿主 → 来宾：宿主动作经 P13 轮询写入来宾适配器。
    let host_session = {
        let state = harness.state();
        let state = state.lock().unwrap();
        state.latest_session().unwrap()
    };
    harness
        .state()
        .lock()
        .unwrap()
        .queue_host_text(host_session, "从宿主来".to_owned())
        .unwrap();
    let handled = session
        .receive_host_actions_synced(&mut service, &mut sync)
        .unwrap();
    assert!(handled >= 1);
    assert_eq!(shared_text.lock().unwrap().as_deref(), Some("从宿主来"));
    assert_eq!(
        shared_writes.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "host text must be written exactly once"
    );

    // 来宾 → 宿主：历史内容不补发；随后复制的新文本由轮询发送并取得回执。
    assert!(
        session
            .poll_local_text(&mut service, &mut sync)
            .unwrap()
            .is_none(),
        "pre-focus clipboard content must stay a baseline"
    );
    *shared_text.lock().unwrap() = Some("从来宾去".to_owned());
    let outcome = session.poll_local_text(&mut service, &mut sync).unwrap();
    assert!(matches!(outcome, Some(SendOutcome::Confirmed { .. })));
    assert_eq!(
        harness.state().lock().unwrap().clipboard().last_text(),
        Some("从来宾去")
    );

    session.close(&mut service).unwrap();

    // 撤销后同一份持久凭据不能再恢复连接（代理会在此处要求重新配对）。
    let fingerprint = agent.identity().fingerprint().clone();
    assert!(harness.authority.revoke(&fingerprint).unwrap().was_paired);
    let mut next = guest_from_shared_store(&store, target, harness.addr, text_caps(), p12_policy());
    assert!(matches!(
        next.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { .. }
    ));
    assert_eq!(next.open_session().unwrap_err().code(), "identity_revoked");
    next.forget_run_credential().unwrap();
    assert!(!store.has_slot("credential.guest.v1"));
    assert_eq!(
        next.open_session().unwrap_err().code(),
        "run_credential_missing"
    );
}
