// @author kongweiguang
//! P12 认证通道上的剪贴板与文件传输集成层。
//!
//! 本 crate 只做接线：把 [`taovm_transfer`] 的数据面 DTO 编成 JSON 请求/响应，
//! 经 P12 已认证、已协商能力的 TLS 会话发送；不自行认证、不读真实剪贴板、
//! 不执行命令。会话的机器 UUID、角色、宿主代次、会话标识与能力全部来自
//! P12 的 [`SessionDataContext`] / [`GuestSession`]，数据面不得接受对端
//! 自报的替代值。
//!
//! 数据面请求按单次请求-响应交换；文件分块、提交、取消与跨连接续传由
//! [`taovm_transfer::TransferService`] 的状态机负责。

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use guest_protocol::application::{DataHandler, SessionDataContext};
use guest_protocol::error::{ProtocolError, ProtocolResult};
use guest_protocol::guest::GuestSession;
use guest_protocol::identity::PeerIdentity;
use serde::{Deserialize, Serialize};
use taovm_transfer::{
    AttachmentKind, ChunkAck, ClipboardOffer, ClipboardPolicy, ClipboardReceipt, ClipboardSink,
    CommitReceipt, Destination, FileAccept, FileChunk, FileName, FileOffer, Generation,
    MemoryClipboard, MountId, RecoverableSummary, RelativePath, ResumePoint, Role, SendOutcome,
    ServiceConfig, SessionGrant, SessionId, SessionOptions, TransferError, TransferLimits,
    TransferService,
};
use thiserror::Error;
use uuid::Uuid;

/// 数据面集成错误。
#[derive(Debug, Error)]
pub enum IntegrationError {
    /// P12 通道错误。
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    /// P13 数据面错误。
    #[error("transfer error: {0}")]
    Transfer(#[from] TransferError),
    /// JSON 编解码错误。
    #[error("wire encoding error: {0}")]
    Json(#[from] serde_json::Error),
    /// 对端返回固定原因码。
    #[error("peer transfer error: {0}")]
    Remote(String),
}

/// 来宾发起的单次数据面请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestRequest {
    /// 剪贴板 offer。
    Clipboard {
        /// P13 内容描述。
        offer: ClipboardOffer,
    },
    /// 文件 offer。
    FileOffer {
        /// P13 文件描述。
        offer: FileOffer,
    },
    /// 文件分块。
    FileChunk {
        /// P13 分块。
        chunk: FileChunk,
    },
    /// 文件发送完成，请求提交。
    FileFinish {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 请求跨连接续传点。
    Resume {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 取消传输。
    Cancel {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 取回宿主发起的动作，并携带对上一动作的确认。
    Poll {
        /// 对上一宿主动作的确认；没有则为空。
        ack: Option<GuestAck>,
    },
}

/// 来宾对宿主发起动作的确认。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestAck {
    /// 宿主发起的剪贴板已处理。
    ClipboardReceipt {
        /// P13 回执。
        receipt: ClipboardReceipt,
    },
    /// 接受宿主发起的文件。
    FileAccept {
        /// P13 接受信息。
        accept: FileAccept,
    },
    /// 宿主文件分块确认。
    ChunkAck {
        /// P13 确认。
        ack: ChunkAck,
    },
    /// 宿主文件提交回执。
    Commit {
        /// P13 提交回执。
        receipt: CommitReceipt,
    },
    /// 取消宿主发起的传输。
    Cancel {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 来宾已批准的挂载标识，用于宿主→来宾文件目的地。
    Mounts {
        /// 来宾挂载 UUID（不含路径）。
        mounts: Vec<Uuid>,
    },
}

/// 宿主主动发给来宾的动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostAction {
    /// 剪贴板内容。
    ClipboardOffer {
        /// P13 内容。
        offer: ClipboardOffer,
    },
    /// 文件 offer。
    FileOffer {
        /// P13 文件描述。
        offer: FileOffer,
    },
    /// 文件分块。
    FileChunk {
        /// P13 分块。
        chunk: FileChunk,
    },
    /// 文件发送完成，等待来宾提交。
    FileFinish {
        /// 传输标识。
        transfer_id: Uuid,
    },
    /// 当前无动作。
    Idle,
    /// 宿主已批准的挂载标识（仅标识，不含路径）。
    Mounts {
        /// 宿主挂载 UUID，来宾可用于文件目标。
        mounts: Vec<Uuid>,
    },
}

/// 宿主响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostReply {
    /// 剪贴板处理回执。
    ClipboardReceipt {
        /// P13 回执。
        receipt: ClipboardReceipt,
    },
    /// 文件接收接受。
    FileAccept {
        /// P13 接受信息。
        accept: FileAccept,
    },
    /// 分块确认。
    ChunkAck {
        /// P13 确认。
        ack: ChunkAck,
    },
    /// 提交回执。
    Commit {
        /// P13 提交回执。
        receipt: CommitReceipt,
    },
    /// 续传点。
    ResumePoint {
        /// P13 续传点。
        point: ResumePoint,
    },
    /// 取消结果。
    Cancelled {
        /// 是否确实取消。
        cancelled: bool,
        /// 删除的暂存文件数。
        removed_staging: usize,
    },
    /// 数据面拒绝。
    Error {
        /// 稳定原因码。
        code: String,
    },
    /// 宿主主动发起的动作。
    Action {
        /// 动作内容。
        action: HostAction,
    },
}

/// 宿主持久数据面状态（跨多个 P12 数据连接复用恢复区）。
pub struct HostTransferState {
    service: TransferService,
    clipboard: MemoryClipboard,
    /// 当前仍打开的数据面会话；每条 P12 连接拥有一个独立 P13 会话。
    sessions: BTreeSet<SessionId>,
    /// 宿主主动发起、按到达顺序等待来宾轮询取走的动作队列。
    host_tasks: BTreeMap<SessionId, VecDeque<HostTask>>,
    /// 各数据会话对应的来宾机器，用于新连接同步退掉同一对端的旧会话。
    session_peers: BTreeMap<SessionId, Uuid>,
    /// 来宾已批准的挂载标识，宿主据此构造文件目的地。
    guest_mounts: BTreeMap<SessionId, Vec<Uuid>>,
    /// 已向各会话发送过挂载标识，避免重复。
    mounts_sent: BTreeSet<SessionId>,
    /// 新数据会话的剪贴板策略；默认仅文本。
    clipboard_policy: ClipboardPolicy,
}

/// 宿主主动发起的单个任务状态。
#[derive(Clone)]
enum HostTask {
    /// 发送一条剪贴板内容。
    Text { offer: ClipboardOffer, sent: bool },
    /// 发送文件/图片附件；图片或文件提交后再发对应剪贴板引用。
    File {
        transfer_id: Uuid,
        offer: FileOffer,
        sent_offer: bool,
        sent_finish: bool,
        clipboard_after: Option<AttachmentKind>,
    },
}

impl HostTransferState {
    /// 用已配置的 P13 服务创建状态。
    pub fn new(service: TransferService) -> Self {
        Self {
            service,
            clipboard: MemoryClipboard::default(),
            sessions: BTreeSet::new(),
            host_tasks: BTreeMap::new(),
            session_peers: BTreeMap::new(),
            guest_mounts: BTreeMap::new(),
            mounts_sent: BTreeSet::new(),
            clipboard_policy: ClipboardPolicy::default(),
        }
    }

    /// 显式启用图片/文件剪贴板时由宿主配置调用；未调用则保持仅文本。
    pub fn with_clipboard_policy(mut self, policy: ClipboardPolicy) -> Self {
        self.clipboard_policy = policy;
        self
    }

    /// 读取服务，供测试或宿主界面设置挂载/焦点。
    pub fn service_mut(&mut self) -> &mut TransferService {
        &mut self.service
    }

    /// 进程内剪贴板落点，供验收读取。
    pub fn clipboard(&self) -> &MemoryClipboard {
        &self.clipboard
    }

    /// 当前仍打开的数据面会话，按标识排序。
    pub fn sessions(&self) -> impl Iterator<Item = SessionId> + '_ {
        self.sessions.iter().copied()
    }

    /// 最近打开的数据面会话；仅用于测试/诊断查询，不用于关闭。
    pub fn latest_session(&self) -> Option<SessionId> {
        self.sessions.iter().next_back().copied()
    }

    /// 指定会话可恢复的共享文件数量。
    pub fn recoverable_count_for(&self, session: SessionId) -> usize {
        self.service
            .recoverable_for_session(session)
            .map(|summaries| summaries.len())
            .unwrap_or(0)
    }

    /// 全部恢复记录数量，包含已关闭会话保留的跨连接恢复；供验收观察。
    pub fn recoverable_count(&self) -> usize {
        self.service.recoverable_total()
    }

    /// 撤销某台机器：关闭会话并清除恢复暂存。
    pub fn revoke_guest(&mut self, machine: Uuid) -> Result<(), TransferError> {
        self.service.revoke_machine(machine)?;
        self.sessions.clear();
        self.host_tasks.clear();
        self.session_peers.clear();
        self.guest_mounts.clear();
        self.mounts_sent.clear();
        Ok(())
    }

    /// 打开新的 P13 会话；不关闭其它仍活跃的会话。
    ///
    /// P12 的新连接会取代旧连接，但旧 TCP 的 `on_close` 可能晚于新会话到达。
    /// 因此这里按会话分别登记，关闭必须携带自己的 session，不能使用“当前会话”
    /// 指针，否则旧连接的清理会误关新会话并留下旧暂存。
    fn open(&mut self, context: &SessionDataContext) -> Result<SessionId, IntegrationError> {
        // 新 P12 连接取代同一来宾的旧连接；旧 TCP 的 on_close 可能晚到。
        // 先同步关闭旧 P13 会话，让随后的 Resume/Cancel 能立即看到恢复区。
        let peer_machine = context.peer.machine_uuid;
        let stale: Vec<SessionId> = self
            .session_peers
            .iter()
            .filter(|(_, peer)| **peer == peer_machine)
            .map(|(session_id, _)| *session_id)
            .collect();
        for session_id in stale {
            self.close(session_id);
        }
        let grant = SessionGrant {
            session_id: context.session_id,
            local: context_identity(context.local_machine_uuid, context.host_generation)?,
            peer: context_identity(context.peer.machine_uuid, context.host_generation)?,
            role: Role::Host,
            protocol_major: taovm_transfer::SUPPORTED_PROTOCOL_MAJOR,
            capabilities: context.capabilities.clone(),
        };
        let session = self
            .service
            .open_session(grant, SessionOptions::default())?;
        if let Err(error) = self
            .service
            .set_clipboard_policy(session, self.clipboard_policy.clone())
        {
            let _ = self.service.close_session(session);
            return Err(error.into());
        }
        self.sessions.insert(session);
        self.session_peers.insert(session, peer_machine);
        Ok(session)
    }

    /// 关闭指定 P13 会话；只影响该连接自己的暂存。
    fn close(&mut self, session: SessionId) {
        self.sessions.remove(&session);
        self.host_tasks.remove(&session);
        self.session_peers.remove(&session);
        self.guest_mounts.remove(&session);
        self.mounts_sent.remove(&session);
        let _ = self.service.close_session(session);
    }

    /// 宿主发起文本；返回内容标识供迟到 ack 回归核对。
    pub fn queue_host_text(
        &mut self,
        session: SessionId,
        text: String,
    ) -> Result<Uuid, TransferError> {
        let offer = self.service.send_text(session, text)?;
        let content_id = offer.content_id;
        self.push_host_task(session, HostTask::Text { offer, sent: false });
        Ok(content_id)
    }

    /// 追加宿主动作，不覆盖已排队内容；由 Poll 按 FIFO 依次交付。
    fn push_host_task(&mut self, session: SessionId, task: HostTask) {
        self.host_tasks.entry(session).or_default().push_back(task);
    }

    /// 宿主发起文件；源挂载需在当前宿主服务内授权。
    pub fn queue_host_file(
        &mut self,
        session: SessionId,
        source_mount: MountId,
        source_path: RelativePath,
        destination: Destination,
        name: FileName,
    ) -> Result<(), TransferError> {
        let clipboard_after = match &destination {
            Destination::Clipboard { attachment } => Some(*attachment),
            Destination::Mount { .. } => None,
        };
        let offer =
            self.service
                .begin_send(session, source_mount, source_path, destination, name)?;
        let transfer_id = offer.transfer_id;
        self.push_host_task(
            session,
            HostTask::File {
                transfer_id,
                offer,
                sent_offer: false,
                sent_finish: false,
                clipboard_after,
            },
        );
        Ok(())
    }

    /// 宿主发起到来宾已批准挂载；来宾挂载标识来自 `guest_mounts` 的握手发现。
    pub fn queue_host_file_to_guest(
        &mut self,
        session: SessionId,
        guest_mount: Uuid,
        source_mount: MountId,
        source_path: RelativePath,
        name: FileName,
    ) -> Result<(), TransferError> {
        if !self
            .guest_mounts
            .get(&session)
            .is_some_and(|mounts| mounts.contains(&guest_mount))
        {
            return Err(TransferError::AccessDenied {
                reason: "guest mount was not advertised for this session",
            });
        }
        let destination_path = RelativePath::parse(name.as_str())?;
        let destination = Destination::Mount {
            mount_id: MountId::try_from(guest_mount)?,
            path: destination_path,
        };
        self.queue_host_file(session, source_mount, source_path, destination, name)
    }

    /// 来宾通过 `Mounts` 确认上报的挂载标识；只含 UUID，不含路径。
    pub fn guest_mounts(&self, session: SessionId) -> &[Uuid] {
        self.guest_mounts
            .get(&session)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// 宿主发起图片剪贴板；先传附件，再发引用。
    pub fn queue_host_image(
        &mut self,
        session: SessionId,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<(), TransferError> {
        let name = FileName::parse(name)?;
        let offer =
            self.service
                .begin_attachment_send(session, AttachmentKind::Image, name, bytes)?;
        let transfer_id = offer.transfer_id;
        self.push_host_task(
            session,
            HostTask::File {
                transfer_id,
                offer,
                sent_offer: false,
                sent_finish: false,
                clipboard_after: Some(AttachmentKind::Image),
            },
        );
        Ok(())
    }

    /// 处理来宾对上一宿主动作的确认，并产出下一动作。
    fn host_poll(
        &mut self,
        session: SessionId,
        ack: Option<GuestAck>,
    ) -> Result<HostAction, TransferError> {
        if let Some(ack) = ack {
            self.apply_host_ack(session, ack)?;
        }
        // 队列为空时先下发宿主挂载标识；来宾用 Mounts 确认回报自己的挂载。
        let queue_empty = self
            .host_tasks
            .get(&session)
            .is_none_or(|queue| queue.is_empty());
        if !self.mounts_sent.contains(&session) && queue_empty {
            let mounts = self
                .service
                .mounts()
                .filter(|mount| {
                    self.session_peers
                        .get(&session)
                        .is_some_and(|peer| mount.remote_machine() == *peer)
                })
                .map(|mount| mount.id().as_uuid())
                .collect::<Vec<_>>();
            self.mounts_sent.insert(session);
            return Ok(HostAction::Mounts { mounts });
        }
        let Some(task) = self
            .host_tasks
            .get(&session)
            .and_then(|queue| queue.front())
            .cloned()
        else {
            return Ok(HostAction::Idle);
        };
        match task {
            HostTask::Text { offer, sent } => {
                if sent {
                    return Ok(HostAction::Idle);
                }
                if let Some(HostTask::Text { sent, .. }) = self
                    .host_tasks
                    .get_mut(&session)
                    .and_then(|queue| queue.front_mut())
                {
                    *sent = true;
                }
                Ok(HostAction::ClipboardOffer { offer })
            }
            HostTask::File {
                transfer_id,
                offer,
                sent_offer,
                sent_finish,
                clipboard_after: _,
            } => {
                if !sent_offer {
                    if let Some(HostTask::File { sent_offer, .. }) = self
                        .host_tasks
                        .get_mut(&session)
                        .and_then(|queue| queue.front_mut())
                    {
                        *sent_offer = true;
                    }
                    return Ok(HostAction::FileOffer { offer });
                }
                if sent_finish {
                    return Ok(HostAction::Idle);
                }
                if let Some(chunk) = self.service.next_chunk(session, transfer_id)? {
                    return Ok(HostAction::FileChunk { chunk });
                }
                self.service.finish_send(session, transfer_id)?;
                if let Some(HostTask::File { sent_finish, .. }) = self
                    .host_tasks
                    .get_mut(&session)
                    .and_then(|queue| queue.front_mut())
                {
                    *sent_finish = true;
                }
                Ok(HostAction::FileFinish { transfer_id })
            }
        }
    }

    /// 处理来宾确认；按内容/传输标识匹配，迟到确认不得删除其它排队内容。
    fn apply_host_ack(&mut self, session: SessionId, ack: GuestAck) -> Result<(), TransferError> {
        match ack {
            GuestAck::ClipboardReceipt { receipt } => {
                if receipt.session_id != session.as_uuid() {
                    return Err(TransferError::SessionMismatch);
                }
                let position = self.host_tasks.get(&session).and_then(|queue| {
                    queue.iter().position(|task| {
                        matches!(task, HostTask::Text { offer, sent: true } if offer.content_id == receipt.content_id)
                    })
                });
                // 已完成后迟到的回执直接忽略，不能误删队首的新内容。
                let Some(position) = position else {
                    return Ok(());
                };
                self.service.handle_receipt(session, receipt)?;
                let now_empty = {
                    let queue = self.host_tasks.get_mut(&session).ok_or(
                        TransferError::TransferNotFound {
                            transfer: Uuid::nil(),
                        },
                    )?;
                    queue.remove(position);
                    queue.is_empty()
                };
                if now_empty {
                    self.host_tasks.remove(&session);
                }
            }
            GuestAck::FileAccept { accept } => {
                if accept.session_id != session.as_uuid() {
                    return Err(TransferError::SessionMismatch);
                }
                let current = self.host_tasks.get(&session).and_then(|queue| {
                    queue.front().and_then(|task| match task {
                        HostTask::File { transfer_id, .. } => Some(*transfer_id),
                        HostTask::Text { .. } => None,
                    })
                });
                if current != Some(accept.transfer_id) {
                    // 迟到/未知接受不推进队列，也不删除其它文件任务。
                    return Ok(());
                }
            }
            GuestAck::ChunkAck { ack } => {
                if ack.session_id != session.as_uuid() {
                    return Err(TransferError::SessionMismatch);
                }
                // 分块确认不推进宿主任务；迟到确认不能删除后续文件任务。
            }
            GuestAck::Commit { receipt } => {
                if receipt.session_id != session.as_uuid() {
                    return Err(TransferError::SessionMismatch);
                }
                let task = self.host_tasks.get(&session).and_then(|queue| {
                    queue.front().and_then(|task| match task {
                        HostTask::File {
                            transfer_id,
                            clipboard_after,
                            ..
                        } if *transfer_id == receipt.transfer_id => Some(*clipboard_after),
                        _ => None,
                    })
                });
                // 已提交后的迟到确认忽略。
                let Some(clipboard_after) = task else {
                    return Ok(());
                };
                self.service.confirm_commit(session, receipt.clone())?;
                let offer = match clipboard_after {
                    Some(AttachmentKind::Image) => {
                        Some(self.service.send_image(session, receipt.transfer_id)?)
                    }
                    Some(AttachmentKind::Files) => {
                        Some(self.service.send_files(session, &[receipt.transfer_id])?)
                    }
                    None => None,
                };
                let now_empty = {
                    let queue = self.host_tasks.get_mut(&session).ok_or(
                        TransferError::TransferNotFound {
                            transfer: receipt.transfer_id,
                        },
                    )?;
                    queue.pop_front();
                    if let Some(offer) = offer {
                        queue.push_front(HostTask::Text { offer, sent: false });
                    }
                    queue.is_empty()
                };
                if now_empty {
                    self.host_tasks.remove(&session);
                }
            }
            GuestAck::Cancel { transfer_id } => {
                let position = self.host_tasks.get(&session).and_then(|queue| {
                    queue.iter().position(|task| {
                        matches!(task, HostTask::File { transfer_id: id, .. } if *id == transfer_id)
                    })
                });
                // 已完成或未知的迟到取消忽略，不影响其它排队动作。
                let Some(position) = position else {
                    return Ok(());
                };
                let is_recoverable = self
                    .service
                    .recoverable_for_session(session)?
                    .iter()
                    .any(|summary| summary.transfer_id == transfer_id);
                match self.service.cancel_file(session, transfer_id) {
                    Ok(_) => {}
                    Err(TransferError::TransferNotFound { .. }) if is_recoverable => {
                        self.service.cancel_recoverable(transfer_id)?;
                    }
                    Err(error) => return Err(error),
                }
                let now_empty = {
                    let queue = self.host_tasks.get_mut(&session).ok_or(
                        TransferError::TransferNotFound {
                            transfer: transfer_id,
                        },
                    )?;
                    queue.remove(position);
                    queue.is_empty()
                };
                if now_empty {
                    self.host_tasks.remove(&session);
                }
            }
            GuestAck::Mounts { mounts } => {
                self.guest_mounts.insert(session, mounts);
            }
        }
        Ok(())
    }

    /// 分发一个请求；P13 错误转成固定原因码回执。
    fn dispatch(
        &mut self,
        session: SessionId,
        request: GuestRequest,
    ) -> Result<HostReply, TransferError> {
        match request {
            GuestRequest::Clipboard { offer } => {
                let receipt =
                    self.service
                        .receive_clipboard(session, offer, &mut self.clipboard)?;
                Ok(HostReply::ClipboardReceipt { receipt })
            }
            GuestRequest::FileOffer { offer } => {
                let accept = self.service.accept_file(session, offer)?;
                Ok(HostReply::FileAccept { accept })
            }
            GuestRequest::FileChunk { chunk } => {
                let ack = self.service.receive_chunk(session, chunk)?;
                Ok(HostReply::ChunkAck { ack })
            }
            GuestRequest::FileFinish { transfer_id } => {
                let receipt = self.service.finish_file(session, transfer_id)?;
                Ok(HostReply::Commit { receipt })
            }
            GuestRequest::Resume { transfer_id } => {
                let summaries = self.service.recoverable_for_session(session)?;
                if !summaries
                    .iter()
                    .any(|summary| summary.transfer_id == transfer_id)
                {
                    return Err(TransferError::TransferNotFound {
                        transfer: transfer_id,
                    });
                }
                let point = self
                    .service
                    .resume_recoverable_receive(session, transfer_id)?;
                Ok(HostReply::ResumePoint { point })
            }
            GuestRequest::Cancel { transfer_id } => {
                let is_recoverable = self
                    .service
                    .recoverable_for_session(session)?
                    .iter()
                    .any(|summary| summary.transfer_id == transfer_id);
                let report = match self.service.cancel_file(session, transfer_id) {
                    Ok(report) => report,
                    Err(TransferError::TransferNotFound { .. }) if is_recoverable => {
                        self.service.cancel_recoverable(transfer_id)?
                    }
                    Err(error) => return Err(error),
                };
                Ok(HostReply::Cancelled {
                    cancelled: report.cancelled,
                    removed_staging: report.removed_staging,
                })
            }
            GuestRequest::Poll { ack } => {
                let action = self.host_poll(session, ack)?;
                Ok(HostReply::Action { action })
            }
        }
    }
}

/// 宿主数据面处理器；每条 P12 数据连接一个实例，共享恢复状态。
pub struct HostDataHandler {
    state: Arc<Mutex<HostTransferState>>,
    session: Option<SessionId>,
}

impl HostDataHandler {
    /// 用共享数据面状态创建处理器。
    pub fn new(state: Arc<Mutex<HostTransferState>>) -> Self {
        Self {
            state,
            session: None,
        }
    }

    /// 锁定共享状态；poisoning 只可能来自测试/外部 panic，恢复以避免死锁。
    fn lock(&self) -> MutexGuard<'_, HostTransferState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl DataHandler for HostDataHandler {
    /// 认证完成后打开对应 P13 会话。
    fn on_open(&mut self, context: &SessionDataContext) -> ProtocolResult<()> {
        let session = {
            let mut state = self.lock();
            state
                .open(context)
                .map_err(|_| ProtocolError::ProtocolViolation {
                    reason: "transfer session open failed",
                })?
        };
        self.session = Some(session);
        Ok(())
    }

    /// 分发请求并返回响应；数据面错误以固定码返回，不关闭整条 TLS。
    fn on_data(
        &mut self,
        payload: &serde_json::Value,
    ) -> ProtocolResult<Option<serde_json::Value>> {
        let request: GuestRequest = match serde_json::from_value(payload.clone()) {
            Ok(request) => request,
            Err(_) => {
                return serde_json::to_value(HostReply::Error {
                    code: "bad_request".to_owned(),
                })
                .map(Some)
                .map_err(|_| ProtocolError::FrameInvalid {
                    reason: "transfer reply serialization failed",
                });
            }
        };
        let mut state = self.lock();
        let Some(session) = self.session else {
            return serde_json::to_value(HostReply::Error {
                code: "session_mismatch".to_owned(),
            })
            .map(Some)
            .map_err(|_| ProtocolError::FrameInvalid {
                reason: "transfer reply serialization failed",
            });
        };
        let reply = match state.dispatch(session, request) {
            Ok(reply) => reply,
            Err(error) => HostReply::Error {
                code: error.code().to_owned(),
            },
        };
        serde_json::to_value(reply)
            .map(Some)
            .map_err(|_| ProtocolError::FrameInvalid {
                reason: "transfer reply serialization failed",
            })
    }

    /// 会话结束，关闭 P13 会话并保留可恢复共享文件。
    fn on_close(&mut self) {
        if let Some(session) = self.session.take() {
            self.lock().close(session);
        }
    }
}

/// 来宾侧数据面会话：持有一条 P12 数据连接和一个 P13 会话。
pub struct GuestTransferSession {
    p12: GuestSession,
    session: SessionId,
    host_machine: Uuid,
    guest_machine: Uuid,
    host_generation: u64,
    capabilities: Vec<String>,
    host_mounts: Vec<Uuid>,
}

impl GuestTransferSession {
    /// 用已认证的 P12 会话打开 P13 会话。
    pub fn open(
        p12: GuestSession,
        service: &mut TransferService,
    ) -> Result<Self, IntegrationError> {
        let session_id = p12.session_id();
        let host_machine = p12.peer().machine_uuid;
        let guest_machine = p12.local_machine_uuid();
        let host_generation = p12.host_generation();
        let capabilities = p12.capabilities().to_vec();
        // 新 P12 连接取代旧连接；先同步关闭旧 P13 会话以生成恢复区。
        service.retire_peer_sessions(host_machine)?;
        let grant = SessionGrant {
            session_id,
            local: context_identity(guest_machine, host_generation)?,
            peer: context_identity(host_machine, host_generation)?,
            role: Role::Guest,
            protocol_major: taovm_transfer::SUPPORTED_PROTOCOL_MAJOR,
            capabilities: capabilities.clone(),
        };
        let session = service.open_session(grant, SessionOptions::default())?;
        Ok(Self {
            p12,
            session,
            host_machine,
            guest_machine,
            host_generation,
            capabilities,
            host_mounts: Vec::new(),
        })
    }

    /// P12 会话标识。
    pub fn session_id(&self) -> Uuid {
        self.p12.session_id()
    }

    /// P13 会话标识。
    pub fn transfer_session(&self) -> SessionId {
        self.session
    }

    /// 宿主机 UUID。
    pub fn host_machine(&self) -> Uuid {
        self.host_machine
    }

    /// 来宾机器 UUID。
    pub fn guest_machine(&self) -> Uuid {
        self.guest_machine
    }

    /// 宿主运行代次（P12 权威值）。
    pub fn host_generation(&self) -> u64 {
        self.host_generation
    }

    /// 协商能力。
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// 宿主通过第一个 Poll 公布的挂载标识（不含路径）。
    pub fn host_mounts(&self) -> &[Uuid] {
        &self.host_mounts
    }

    /// 借出 P12 会话，用于帧上限/撤销等回归。
    pub fn p12_mut(&mut self) -> &mut GuestSession {
        &mut self.p12
    }

    fn request(&mut self, request: GuestRequest) -> Result<HostReply, IntegrationError> {
        let value = serde_json::to_value(request)?;
        let reply = self.p12.request_data(&value)?;
        let reply: HostReply = serde_json::from_value(reply)?;
        match reply {
            HostReply::Error { code } => Err(IntegrationError::Remote(code)),
            other => Ok(other),
        }
    }

    /// 发送纯文本并等待确认回执。
    pub fn send_text(
        &mut self,
        service: &mut TransferService,
        text: String,
    ) -> Result<SendOutcome, IntegrationError> {
        let offer = service.send_text(self.session, text)?;
        let reply = self.request(GuestRequest::Clipboard { offer })?;
        let receipt = match reply {
            HostReply::ClipboardReceipt { receipt } => receipt,
            _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        };
        Ok(service.handle_receipt(self.session, receipt)?)
    }

    /// 发送图片剪贴板：先传附件，再发引用 offer，最后核对回执。
    pub fn send_image(
        &mut self,
        service: &mut TransferService,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<SendOutcome, IntegrationError> {
        let name = FileName::parse(name)?;
        let offer =
            service.begin_attachment_send(self.session, AttachmentKind::Image, name, bytes)?;
        let transfer_id = offer.transfer_id;
        self.transfer_out(service, offer)?;
        let clipboard = service.send_image(self.session, transfer_id)?;
        let reply = self.request(GuestRequest::Clipboard { offer: clipboard })?;
        let receipt = match reply {
            HostReply::ClipboardReceipt { receipt } => receipt,
            _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        };
        Ok(service.handle_receipt(self.session, receipt)?)
    }

    /// 接收宿主主动发起的动作直到 Idle；返回处理的动作数。
    ///
    /// 每个动作在下一个 Poll 中携带确认，宿主据此推进文件分块/提交或剪贴板
    /// 回执；这使宿主→来宾方向复用同一请求-响应通道，不需要额外双向帧通道。
    pub fn receive_host_actions(
        &mut self,
        service: &mut TransferService,
        sink: &mut dyn ClipboardSink,
    ) -> Result<usize, IntegrationError> {
        let mut ack: Option<GuestAck> = None;
        let mut handled = 0usize;
        loop {
            let reply = self.request(GuestRequest::Poll { ack: ack.take() })?;
            let action = match reply {
                HostReply::Action { action } => action,
                _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
            };
            match action {
                HostAction::Idle => return Ok(handled),
                HostAction::ClipboardOffer { offer } => {
                    let receipt = service.receive_clipboard(self.session, offer, sink)?;
                    ack = Some(GuestAck::ClipboardReceipt { receipt });
                }
                HostAction::FileOffer { offer } => {
                    let accept = service.accept_file(self.session, offer)?;
                    ack = Some(GuestAck::FileAccept { accept });
                }
                HostAction::FileChunk { chunk } => {
                    let ack_value = service.receive_chunk(self.session, chunk)?;
                    ack = Some(GuestAck::ChunkAck { ack: ack_value });
                }
                HostAction::FileFinish { transfer_id } => {
                    let receipt = service.finish_file(self.session, transfer_id)?;
                    ack = Some(GuestAck::Commit { receipt });
                }
                HostAction::Mounts { mounts } => {
                    self.host_mounts = mounts;
                    // 回报来宾已批准挂载，仅 UUID；宿主据此构造文件目的地。
                    let guest_mounts = service
                        .mounts()
                        .filter(|mount| mount.remote_machine() == self.host_machine)
                        .map(|mount| mount.id().as_uuid())
                        .collect::<Vec<_>>();
                    ack = Some(GuestAck::Mounts {
                        mounts: guest_mounts,
                    });
                }
            }
            handled = handled.saturating_add(1);
        }
    }

    /// 从授权源挂载创建文件发送任务，但不进入传输循环。
    pub fn begin_file(
        &mut self,
        service: &mut TransferService,
        source_mount: MountId,
        source_path: RelativePath,
        destination: Destination,
        name: FileName,
    ) -> Result<FileOffer, IntegrationError> {
        Ok(service.begin_send(self.session, source_mount, source_path, destination, name)?)
    }

    /// 发送文件 offer 并等待宿主接受。
    pub fn offer_file(&mut self, offer: FileOffer) -> Result<FileAccept, IntegrationError> {
        let transfer_id = offer.transfer_id;
        let reply = self.request(GuestRequest::FileOffer { offer })?;
        match reply {
            HostReply::FileAccept { accept } => {
                if accept.transfer_id != transfer_id || accept.start_seq != 0 {
                    return Err(IntegrationError::Remote("bad_accept".to_owned()));
                }
                Ok(accept)
            }
            _ => Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        }
    }

    /// 发送最多 `limit` 个分块；`None` 表示发完。
    ///
    /// 用于断线续传验收：只发送部分块后关闭会话，剩下由恢复流程继续。
    pub fn send_chunks(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
        limit: Option<usize>,
    ) -> Result<usize, IntegrationError> {
        let mut sent = 0usize;
        loop {
            if limit.is_some_and(|limit| sent >= limit) {
                break;
            }
            let Some(chunk) = service.next_chunk(self.session, transfer_id)? else {
                break;
            };
            let expected_seq = chunk.seq;
            let reply = self.request(GuestRequest::FileChunk { chunk })?;
            let ack = match reply {
                HostReply::ChunkAck { ack } => ack,
                _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
            };
            if ack.transfer_id != transfer_id || ack.seq != expected_seq {
                return Err(IntegrationError::Remote("bad_ack".to_owned()));
            }
            sent = sent.saturating_add(1);
        }
        Ok(sent)
    }

    /// 标记分块发送完成并等待宿主提交回执。
    pub fn finish_file(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<CommitReceipt, IntegrationError> {
        service.finish_send(self.session, transfer_id)?;
        let reply = self.request(GuestRequest::FileFinish { transfer_id })?;
        let receipt = match reply {
            HostReply::Commit { receipt } => receipt,
            _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        };
        service.confirm_commit(self.session, receipt.clone())?;
        Ok(receipt)
    }

    /// 从授权源挂载发送文件到宿主目标挂载。
    pub fn send_file(
        &mut self,
        service: &mut TransferService,
        source_mount: MountId,
        source_path: RelativePath,
        destination: Destination,
        name: FileName,
    ) -> Result<CommitReceipt, IntegrationError> {
        let offer = self.begin_file(service, source_mount, source_path, destination, name)?;
        self.transfer_out(service, offer)
    }

    /// 继续一条已恢复的发送；调用方先用 [`Self::recoverable`] 找到传输。
    pub fn resume_file(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<CommitReceipt, IntegrationError> {
        let reply = self.request(GuestRequest::Resume { transfer_id })?;
        let point = match reply {
            HostReply::ResumePoint { point } => point,
            _ => return Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        };
        service.resume_recoverable_send(self.session, transfer_id, point)?;
        self.transfer_out_by_id(service, transfer_id)
    }

    /// 列出本端可恢复的共享文件传输。
    pub fn recoverable(
        &self,
        service: &TransferService,
    ) -> Result<Vec<RecoverableSummary>, TransferError> {
        service.recoverable_for_session(self.session)
    }

    /// 取消传输，并通知宿主取消对应接收。
    pub fn cancel_file(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<(), IntegrationError> {
        let recoverable = self
            .recoverable(service)?
            .iter()
            .any(|summary| summary.transfer_id == transfer_id);
        let active = match service.cancel_file(self.session, transfer_id) {
            Ok(_) => true,
            Err(TransferError::TransferNotFound { .. }) => false,
            Err(error) => return Err(error.into()),
        };
        if !active && !recoverable {
            return Err(TransferError::TransferNotFound {
                transfer: transfer_id,
            }
            .into());
        }
        let reply = self.request(GuestRequest::Cancel { transfer_id })?;
        match reply {
            HostReply::Cancelled { .. } => {
                if recoverable && !active {
                    service.cancel_recoverable(transfer_id)?;
                }
                Ok(())
            }
            _ => Err(IntegrationError::Remote("unexpected_reply".to_owned())),
        }
    }

    /// 关闭 P12 会话并关闭 P13 会话（保留可恢复共享文件）。
    pub fn close(mut self, service: &mut TransferService) -> Result<(), IntegrationError> {
        self.p12.close()?;
        let _ = service.close_session(self.session);
        Ok(())
    }

    /// 发送 offer、所有分块、完成并确认提交。
    fn transfer_out(
        &mut self,
        service: &mut TransferService,
        offer: FileOffer,
    ) -> Result<CommitReceipt, IntegrationError> {
        let transfer_id = offer.transfer_id;
        self.offer_file(offer)?;
        self.send_chunks(service, transfer_id, None)?;
        self.finish_file(service, transfer_id)
    }

    /// 从当前/恢复的发送状态继续发送。
    fn transfer_out_by_id(
        &mut self,
        service: &mut TransferService,
        transfer_id: Uuid,
    ) -> Result<CommitReceipt, IntegrationError> {
        self.send_chunks(service, transfer_id, None)?;
        self.finish_file(service, transfer_id)
    }
}

/// 由 P12 认证事实构造 P13 端点身份。
fn context_identity(
    machine: Uuid,
    host_generation: u64,
) -> Result<taovm_transfer::EndpointIdentity, IntegrationError> {
    Ok(taovm_transfer::EndpointIdentity {
        machine,
        generation: Generation::new(host_generation)?,
    })
}

/// 创建宿主数据面所需的 P13 服务配置；暂存根由调用方提供。
pub fn service_config(staging_root: std::path::PathBuf, limits: TransferLimits) -> ServiceConfig {
    ServiceConfig {
        staging_root,
        limits,
    }
}

/// 便捷构造一条不包含可选能力的默认 P13 服务。
pub fn default_service(staging_root: std::path::PathBuf) -> Result<TransferService, TransferError> {
    TransferService::new(service_config(staging_root, TransferLimits::default()))
}

/// 让宿主侧只接受 P12 已协商的传输能力：P13 能力列表直接来自 P12 会话。
pub fn peer_identity(context: &SessionDataContext) -> PeerIdentity {
    context.peer.clone()
}
