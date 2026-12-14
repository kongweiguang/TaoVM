// @author kongweiguang
//! P14e 返工端到端：从界面后端批准共享目录开始，经真实回环 TLS 让来宾
//! 列举/取回文件，验证断线续传、落点摘要，以及撤销后不能再写入。
//!
//! 只使用合成临时目录、进程内回环套接字与内存安全存储；不访问真实共享、
//! 用户目录、系统剪贴板或虚拟机。测试进程退出时只由 `TempDir` 删除自己的根。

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
use guest_protocol::guest::GuestClient;
use guest_protocol::host::HostAuthority;
use guest_protocol::identity::{Identity, IdentityRole};
use guest_protocol::pairing::{PairingPolicy, PairingToken};
use guest_protocol::secure_store::MemorySecureStore;
use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
use taovm_application::WorkbenchBackend;
use taovm_domain::{GuestArch, GuestFamily, GuestProfile, MachineName, MachineSpec};
use taovm_manager::Manager;
use taovm_transfer::{
    ClipboardDirection, ClipboardPolicy, CommitReceipt, Destination, Digest, FileName, MountAccess,
    MountId, MountRequest, RelativePath, ServiceConfig, ShareLedgerSnapshot, TransferLimits,
    TransferService, UserConfirmation,
};
use taovm_transfer_session::{
    GuestAck, GuestTransferSession, HostAction, HostDataHandler, HostTransferState,
};
use uuid::Uuid;

fn p12_policy() -> ChannelPolicy {
    ChannelPolicy {
        heartbeat: HeartbeatPolicy::from_millis(500, 30_000).unwrap(),
        handshake_timeout: Duration::from_secs(5),
        frame_timeout: Duration::from_secs(10),
        pairing: PairingPolicy::default(),
        max_concurrent_connections: 4,
    }
}

fn caps() -> CapabilityOffer {
    CapabilityOffer::implemented()
        .with_optional(&[Capability::FileTransfer, Capability::SharedFolders])
}

fn text_service(root: &Path) -> TransferService {
    TransferService::new(ServiceConfig {
        staging_root: root.to_path_buf(),
        limits: TransferLimits::default(),
    })
    .unwrap()
}

struct HostHarness {
    addr: SocketAddr,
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
            .with_capabilities(caps())
            .unwrap(),
        );
        authority.arm_pairing(token).unwrap();
        let state = Arc::new(Mutex::new(
            HostTransferState::new(service).with_clipboard_policy(ClipboardPolicy {
                direction: ClipboardDirection::Off,
                allow_text: false,
                allow_images: false,
                allow_files: false,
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
            state,
            stop,
            join: Some(join),
            workers,
        }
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

fn add_mount(
    service: &mut TransferService,
    root: &Path,
    remote: Uuid,
    access: MountAccess,
) -> MountId {
    let request = MountRequest::new(root.to_path_buf(), remote).with_access(access);
    let id = service.request_mount(request).unwrap();
    let approval = service
        .confirm_mount(id, UserConfirmation::approve(id))
        .unwrap();
    service.add_mount(approval).unwrap()
}

fn poll(
    session: &mut GuestTransferSession,
    ack: Option<GuestAck>,
) -> taovm_transfer_session::HostReply {
    let value = serde_json::to_value(taovm_transfer_session::GuestRequest::Poll { ack }).unwrap();
    let reply = session.p12_mut().request_data(&value).unwrap();
    serde_json::from_value(reply).unwrap()
}

fn action(reply: taovm_transfer_session::HostReply) -> HostAction {
    match reply {
        taovm_transfer_session::HostReply::Action { action } => action,
        other => panic!("expected host action, got {other:?}"),
    }
}

#[test]
fn ui_approval_to_guest_fetch_resume_and_revoke_blocks_write() {
    let base = tempfile::Builder::new()
        .prefix("taovm-share-e2e-")
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .unwrap();
    let data_root = base.path().join("data");
    let host_share = base.path().join("host-share");
    let guest_staging = base.path().join("guest-staging");
    let guest_drop = base.path().join("guest-drop");
    let guest_source = base.path().join("guest-source");
    for path in [&host_share, &guest_staging, &guest_drop, &guest_source] {
        fs::create_dir_all(path).unwrap();
    }
    let payload = (0..96_000u32)
        .map(|value| (value % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(host_share.join("large.bin"), &payload).unwrap();
    fs::write(host_share.join("keep.txt"), b"original").unwrap();
    fs::write(guest_source.join("upload.txt"), b"copied").unwrap();
    fs::write(guest_source.join("blocked.txt"), b"must not land").unwrap();

    // 1) 界面后端的真实批准路径：prepare -> confirm（写权限显式勾选）。
    let manager = Manager::open(data_root.clone()).unwrap();
    let backend = manager.backend_handle();
    let spec = MachineSpec::new(
        MachineName::parse("共享端到端").unwrap(),
        GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64),
    );
    let machine = backend.create_machine(spec).unwrap();
    let target = machine.id().as_uuid();
    let preview = backend
        .share_prepare(machine.id(), host_share.to_str().unwrap(), "docs")
        .unwrap();
    let view = backend
        .share_confirm(machine.id(), &preview.request_id, true)
        .unwrap();
    assert!(
        view.folders.iter().any(|entry| entry.label == "docs"
            && entry.access == taovm_application::SharedFolderAccess::ReadWrite),
        "UI approval must produce an active read-write share"
    );
    let ledger_path = data_root
        .join("share-ledgers")
        .join(format!("{}.json", machine.id().canonical()));
    let snapshot: ShareLedgerSnapshot =
        serde_json::from_slice(&fs::read(&ledger_path).unwrap()).unwrap();
    let record = snapshot
        .shares
        .first()
        .expect("approved share record")
        .clone();
    assert_eq!(record.machine, target);
    // 保留 manager/backend 到撤销步骤；测试结束时才释放数据根。

    // 2) 宿主数据面安装同一记录；来宾经真实回环 TLS 连接。
    let host_staging = base.path().join("host-staging");
    fs::create_dir(&host_staging).unwrap();
    let mut host_service = text_service(&host_staging);
    let host_mount = host_service.install_share(&record).unwrap();
    let host_machine = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let token = PairingToken::generate().unwrap();
    let harness = HostHarness::start(
        host_machine,
        target,
        secret.clone(),
        host_service,
        token.clone(),
    );

    let mut guest_service = text_service(&guest_staging);
    let guest_mount = add_mount(
        &mut guest_service,
        &guest_drop,
        host_machine,
        MountAccess::ReadWrite,
    );
    let source_mount = add_mount(
        &mut guest_service,
        &guest_source,
        host_machine,
        MountAccess::ReadOnly,
    );
    let identity = Identity::generate(IdentityRole::Guest, target).unwrap();
    let mut client = GuestClient::new(
        identity,
        Box::new(MemorySecureStore::new()),
        harness.addr,
        p12_policy(),
    )
    .unwrap()
    .with_run_secret(secret);
    client.set_capabilities(caps()).unwrap();
    client.pair(&token).unwrap();

    let mut session =
        GuestTransferSession::open(client.open_session().unwrap(), &mut guest_service).unwrap();
    let mut sink = taovm_transfer::MemoryClipboard::default();
    session
        .receive_host_actions(&mut guest_service, &mut sink)
        .unwrap();
    assert!(session.host_mounts().contains(&host_mount.as_uuid()));
    let listing = session.list_share(host_mount.as_uuid(), None).unwrap();
    assert!(
        listing
            .entries
            .iter()
            .any(|entry| entry.name == "large.bin")
    );

    // 3) 取回大文件：只接收前两块后断线，再续传并核对落点摘要。
    let transfer_id = session
        .fetch_share(host_mount.as_uuid(), "large.bin", guest_mount.as_uuid())
        .unwrap();
    let HostAction::FileOffer { offer } = action(poll(&mut session, None)) else {
        panic!("expected file offer");
    };
    let accept = guest_service
        .accept_file(session.transfer_session(), offer)
        .unwrap();
    let mut ack = Some(GuestAck::FileAccept { accept });
    for index in 0..2 {
        let HostAction::FileChunk { chunk } = action(poll(&mut session, ack.take())) else {
            panic!("expected file chunk");
        };
        let chunk_ack = guest_service
            .receive_chunk(session.transfer_session(), chunk)
            .unwrap();
        ack = Some(GuestAck::ChunkAck { ack: chunk_ack });
        if index == 0 {
            // 另一条共享/同一集合同步不得丢弃仍在进行的取回；D1 回归。
            Arc::clone(&harness.state)
                .lock()
                .unwrap()
                .install_share_records(std::slice::from_ref(&record))
                .unwrap();
        }
    }
    session.close(&mut guest_service).unwrap();

    let mut session =
        GuestTransferSession::open(client.open_session().unwrap(), &mut guest_service).unwrap();
    let summaries = session.recoverable(&guest_service).unwrap();
    let summary = summaries
        .iter()
        .find(|summary| summary.direction == taovm_transfer::RecoveryDirection::Receive)
        .expect("guest receive recovery");
    let receipt: CommitReceipt = session
        .resume_fetch(&mut guest_service, summary.transfer_id)
        .unwrap();
    let target_file = guest_drop.join("large.bin");
    let (length, digest) = taovm_transfer::digest_file(&target_file).unwrap();
    assert_eq!(length, payload.len() as u64);
    assert!(digest.equals(&receipt.digest));
    assert_eq!(digest, Digest::of_bytes(&payload));
    assert!(transfer_id == summary.transfer_id);

    // 3.1) 请求式 Cancel 必须清掉宿主动作队列，不能阻塞后续文件。
    let host_session = {
        let state = harness.state.lock().unwrap();
        state.latest_session().expect("host data session")
    };
    harness
        .state
        .lock()
        .unwrap()
        .queue_host_file(
            host_session,
            host_mount,
            RelativePath::parse("keep.txt").unwrap(),
            Destination::Mount {
                mount_id: guest_mount,
                path: RelativePath::parse("cancelled.txt").unwrap(),
            },
            FileName::parse("cancelled.txt").unwrap(),
        )
        .unwrap();
    let HostAction::FileOffer { offer } = action(poll(&mut session, None)) else {
        panic!("expected cancellable file offer");
    };
    let cancel_id = offer.transfer_id;
    let _accept = guest_service
        .accept_file(session.transfer_session(), offer)
        .unwrap();
    session.cancel_file(&mut guest_service, cancel_id).unwrap();
    assert!(!guest_drop.join("cancelled.txt").exists());

    harness
        .state
        .lock()
        .unwrap()
        .queue_host_file(
            host_session,
            host_mount,
            RelativePath::parse("keep.txt").unwrap(),
            Destination::Mount {
                mount_id: guest_mount,
                path: RelativePath::parse("after-cancel.txt").unwrap(),
            },
            FileName::parse("after-cancel.txt").unwrap(),
        )
        .unwrap();
    let mut sink = taovm_transfer::MemoryClipboard::default();
    session
        .receive_host_actions(&mut guest_service, &mut sink)
        .unwrap();
    assert_eq!(
        fs::read(guest_drop.join("after-cancel.txt")).unwrap(),
        b"original"
    );

    // 4) 撤销前上传成功；撤销后同一挂载不能再写入，目标不存在。
    session
        .send_file(
            &mut guest_service,
            source_mount,
            RelativePath::parse("upload.txt").unwrap(),
            Destination::Mount {
                mount_id: host_mount,
                path: RelativePath::parse("upload.txt").unwrap(),
            },
            FileName::parse("upload.txt").unwrap(),
        )
        .unwrap();
    assert_eq!(fs::read(host_share.join("upload.txt")).unwrap(), b"copied");

    let revoked = backend
        .share_revoke(machine.id(), &record.share_id.as_uuid().to_string())
        .unwrap();
    assert!(revoked.folders.is_empty());
    let state = Arc::clone(&harness.state);
    state.lock().unwrap().install_share_records(&[]).unwrap();
    let error = session.list_share(host_mount.as_uuid(), None).unwrap_err();
    assert!(matches!(
        error,
        taovm_transfer_session::IntegrationError::Remote(code) if code == "access_denied"
    ));
    let error = session
        .send_file(
            &mut guest_service,
            source_mount,
            RelativePath::parse("blocked.txt").unwrap(),
            Destination::Mount {
                mount_id: host_mount,
                path: RelativePath::parse("blocked.txt").unwrap(),
            },
            FileName::parse("blocked.txt").unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        error,
        taovm_transfer_session::IntegrationError::Remote(code) if code == "access_denied"
    ));
    assert!(!host_share.join("blocked.txt").exists());

    session.close(&mut guest_service).unwrap();
}
