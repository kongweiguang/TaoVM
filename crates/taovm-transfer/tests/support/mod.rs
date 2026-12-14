// @author kongweiguang
//! 集成测试共用夹具。
//!
//! 只在当前 crate 目录下创建临时目录，使用两个独立 staging 根和两个独立
//! 挂载根模拟宿主/来宾两侧；不访问用户目录、不调用系统剪贴板、不启动进程。
//! 每个夹具在 `TempDir` 析构时删除自己创建的文件。

#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use taovm_transfer::{
    CAPABILITY_CLIPBOARD_FILES, CAPABILITY_CLIPBOARD_IMAGE, CAPABILITY_CLIPBOARD_TEXT,
    CAPABILITY_FILE_TRANSFER, ClipboardPolicy, CommitReceipt, EndpointIdentity, Generation,
    MountAccess, MountId, MountRequest, Role, SUPPORTED_PROTOCOL_MAJOR, ServiceConfig,
    SessionGrant, SessionId, SessionOptions, TransferLimits, TransferService, UserConfirmation,
};
use tempfile::TempDir;
use uuid::Uuid;

/// 宿主与来宾两台服务及其认证会话。
pub struct Pair {
    pub host: TransferService,
    pub guest: TransferService,
    pub host_session: SessionId,
    pub guest_session: SessionId,
    pub host_machine: Uuid,
    pub guest_machine: Uuid,
    pub session_uuid: Uuid,
    pub host_staging: PathBuf,
    pub guest_staging: PathBuf,
    /// 最后析构，确保服务先关闭文件句柄再删除目录。
    pub base: TempDir,
}

impl Pair {
    /// 默认文本策略、默认上限、四项能力齐备。
    pub fn new() -> Self {
        Self::build(
            SessionOptions::default(),
            SessionOptions::default(),
            TransferLimits::default(),
            all_capabilities(),
            all_capabilities(),
        )
    }

    /// 指定双方策略与共享上限。
    pub fn with_options(host: SessionOptions, guest: SessionOptions) -> Self {
        Self::build(
            host,
            guest,
            TransferLimits::default(),
            all_capabilities(),
            all_capabilities(),
        )
    }

    /// 指定双方策略、上限与能力。
    pub fn build(
        host_options: SessionOptions,
        guest_options: SessionOptions,
        limits: TransferLimits,
        host_capabilities: Vec<&'static str>,
        guest_capabilities: Vec<&'static str>,
    ) -> Self {
        let base = tempfile::Builder::new()
            .prefix("taovm-transfer-it-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .expect("create isolated test directory");
        let host_staging = base.path().join("host-staging");
        let guest_staging = base.path().join("guest-staging");
        std::fs::create_dir(&host_staging).unwrap();
        std::fs::create_dir(&guest_staging).unwrap();
        let mut host = TransferService::new(ServiceConfig {
            staging_root: host_staging.clone(),
            limits: limits.clone(),
        })
        .unwrap();
        let mut guest = TransferService::new(ServiceConfig {
            staging_root: guest_staging.clone(),
            limits,
        })
        .unwrap();
        let host_machine = Uuid::from_u128(0x1111_1111);
        let guest_machine = Uuid::from_u128(0x2222_2222);
        let session_uuid = Uuid::from_u128(0x3333_3333);
        host.set_focus(guest_machine).unwrap();
        let host_grant = grant(
            session_uuid,
            host_machine,
            guest_machine,
            Role::Host,
            host_capabilities,
        );
        let guest_grant = grant(
            session_uuid,
            guest_machine,
            host_machine,
            Role::Guest,
            guest_capabilities,
        );
        let host_session = host.open_session(host_grant, host_options).unwrap();
        let guest_session = guest.open_session(guest_grant, guest_options).unwrap();
        host.bind_focus(host_session).unwrap();
        Self {
            host,
            guest,
            host_session,
            guest_session,
            host_machine,
            guest_machine,
            session_uuid,
            host_staging,
            guest_staging,
            base,
        }
    }
}

/// 四项数据面能力。
pub fn all_capabilities() -> Vec<&'static str> {
    vec![
        CAPABILITY_CLIPBOARD_TEXT,
        CAPABILITY_CLIPBOARD_IMAGE,
        CAPABILITY_CLIPBOARD_FILES,
        CAPABILITY_FILE_TRANSFER,
    ]
}

/// 构造认证会话事实。
pub fn grant(
    session_uuid: Uuid,
    local_machine: Uuid,
    peer_machine: Uuid,
    role: Role,
    capabilities: Vec<&'static str>,
) -> SessionGrant {
    SessionGrant {
        session_id: session_uuid,
        local: EndpointIdentity {
            machine: local_machine,
            generation: Generation::new(1).unwrap(),
        },
        peer: EndpointIdentity {
            machine: peer_machine,
            generation: Generation::new(1).unwrap(),
        },
        role,
        protocol_major: SUPPORTED_PROTOCOL_MAJOR,
        capabilities: capabilities.into_iter().map(str::to_owned).collect(),
    }
}

/// 通过显式用户确认添加挂载。
pub fn add_mount(
    service: &mut TransferService,
    root: &Path,
    peer: Uuid,
    access: MountAccess,
) -> MountId {
    let request = service
        .request_mount(MountRequest::new(root, peer).with_access(access))
        .unwrap();
    let approval = service
        .confirm_mount(request, UserConfirmation::approve(request))
        .unwrap();
    service.add_mount(approval).unwrap()
}

/// 写入测试文件并创建父目录。
pub fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

/// 把一次文件传输完整驱动到提交并确认。
pub fn drive_transfer(
    sender: &mut TransferService,
    sender_session: SessionId,
    receiver: &mut TransferService,
    receiver_session: SessionId,
    transfer_id: Uuid,
) -> CommitReceipt {
    loop {
        let chunk = sender.next_chunk(sender_session, transfer_id).unwrap();
        let Some(chunk) = chunk else {
            break;
        };
        receiver.receive_chunk(receiver_session, chunk).unwrap();
    }
    sender.finish_send(sender_session, transfer_id).unwrap();
    let receipt = receiver.finish_file(receiver_session, transfer_id).unwrap();
    sender
        .confirm_commit(sender_session, receipt.clone())
        .unwrap();
    receipt
}

/// 统计目录下普通文件数量，用于确认清理。
pub fn count_files(path: &Path) -> usize {
    let mut count = 0;
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            count += count_files(&entry.path());
        } else if file_type.is_file() {
            count += 1;
        }
    }
    count
}

/// 图片能力开启的文本+图片策略。
pub fn images_policy() -> SessionOptions {
    SessionOptions {
        clipboard: ClipboardPolicy {
            direction: taovm_transfer::ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        },
    }
}

/// 开启图片与文件。
pub fn attachments_policy() -> SessionOptions {
    SessionOptions {
        clipboard: ClipboardPolicy {
            direction: taovm_transfer::ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: true,
        },
    }
}
