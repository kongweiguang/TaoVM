// @author kongweiguang
//! 宿主侧文件操作面：只排队、转发有界动作、收敛状态与超时，不读写任何文件。
//!
//! 与执行面一样由来宾轮询驱动：宿主不能主动往认证连接里写帧，只能把动作挂进
//! 队列等下一次 `guest_file_poll` 取走。一次只派发一个未确认动作，事件/确认按
//! 操作标识与动作序号核对；旧代次或新会话会取代旧操作，迟到结果不会覆盖终态。

use std::collections::{BTreeMap, VecDeque};

use taovm_transfer::RelativePath;
use uuid::Uuid;

use crate::error::{FileError, codes};
use crate::request::{
    FileAck, FileAction, FileActionKind, FileDirective, FileEvent, FileFence, FileOperationState,
    FileOperationView, FilePoll, FileRequest, FileResult, MAX_CHUNK_BYTES, MAX_FILE_BYTES,
    MAX_QUEUED_OPERATIONS, MAX_READ_BYTES, MAX_TIMEOUT_MS, encode_base64, normalize_sha256,
    validate_root_shape,
};
use crate::root::validate_root_id;

/// 完成操作历史保留时间；防止长期会话内操作表无界增长。
const HISTORY_TTL_MS: u64 = 60_000;
/// 内部 `AbortUpload` 动作使用的超时。
const ABORT_TIMEOUT_MS: u64 = 5_000;

/// 操作面只读快照（诊断与回归）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePlaneSnapshot {
    /// 当前绑定围栏。
    pub fence: Option<FileFence>,
    /// 排队中的操作数。
    pub queued: usize,
    /// 尚未进入终态的操作数。
    pub live: usize,
}

/// 宿主侧文件操作面。
#[derive(Debug)]
pub struct FilePlane {
    fence: Option<FileFence>,
    ops: BTreeMap<Uuid, OperationRecord>,
    queue: VecDeque<Uuid>,
    pending: Option<EmittedAction>,
    aborts: VecDeque<Uuid>,
    upload_owners: BTreeMap<Uuid, String>,
    next_action_seq: u64,
}

/// 已派发但尚未收到确认的动作。
#[derive(Debug, Clone)]
struct EmittedAction {
    operation: Uuid,
    action_seq: u64,
}

/// 单个操作记录。动作在提交时就完成形状与大小校验，派发时只分配序号。
#[derive(Debug)]
struct OperationRecord {
    owner: Option<String>,
    state: FileOperationState,
    kind: Option<FileActionKind>,
    upload_id: Option<Uuid>,
    result: Option<FileResult>,
    code: Option<String>,
    timeout_ms: u64,
    deadline_ms: u64,
    created_at_ms: u64,
    updated_at_ms: u64,
    action_seq: Option<u64>,
}

impl OperationRecord {
    /// 转成对外只读视图；不包含动作内容或绝对路径。
    fn view(&self, operation: Uuid) -> FileOperationView {
        FileOperationView {
            operation,
            owner: self.owner.clone(),
            state: self.state.clone(),
            result: self.result.clone(),
            code: self.code.clone(),
            timeout_ms: self.timeout_ms,
            created_at_ms: self.created_at_ms,
            updated_at_ms: self.updated_at_ms,
        }
    }

    /// 是否仍在排队/已派发。
    fn is_active(&self) -> bool {
        !self.state.is_terminal()
    }

    /// 已派发动作是否会改变目标文件（写入/移动/上传结束提交）。
    ///
    /// 这类动作一旦发出，超时或撤销时不能断言“没有发生”：来宾可能已提交，
    /// 必须向调用方报告结果不确定，而不是可重试的普通取消。
    fn mutates_target(&self) -> bool {
        matches!(
            &self.kind,
            Some(FileActionKind::Write { .. })
                | Some(FileActionKind::Move { .. })
                | Some(FileActionKind::UploadChunk { finish: true, .. })
        )
    }
}

impl FilePlane {
    /// 创建空操作面。
    pub fn new() -> Self {
        Self {
            fence: None,
            ops: BTreeMap::new(),
            queue: VecDeque::new(),
            pending: None,
            aborts: VecDeque::new(),
            upload_owners: BTreeMap::new(),
            next_action_seq: 0,
        }
    }

    /// 当前绑定围栏。
    pub fn fence(&self) -> Option<FileFence> {
        self.fence
    }

    /// 只读快照。
    pub fn snapshot(&self) -> FilePlaneSnapshot {
        FilePlaneSnapshot {
            fence: self.fence,
            queued: self.queue.len(),
            live: self.ops.values().filter(|op| op.is_active()).count(),
        }
    }

    /// 绑定已认证会话；更低代次拒绝，同代新会话取代旧操作。
    pub fn bind(&mut self, fence: FileFence, now_ms: u64) -> Result<usize, FileError> {
        if let Some(current) = self.fence {
            if fence.host_generation < current.host_generation {
                return Err(FileError::StaleGeneration);
            }
            if fence == current {
                return Ok(0);
            }
        }
        let superseded = self.supersede_all(now_ms);
        self.fence = Some(fence);
        Ok(superseded)
    }

    /// 会话结束：取代所有未完成操作并解绑围栏。
    pub fn unbind(&mut self, now_ms: u64) -> usize {
        let superseded = self.supersede_all(now_ms);
        self.fence = None;
        superseded
    }

    /// 把所有活跃操作收敛为终态，清空待办与上传归属。
    ///
    /// 已派发的目标变更动作可能已在来宾提交；断线/换代不能把它报告为可重试的
    /// `Superseded`，必须与超时/撤销一致返回 `Uncertain/file_outcome_unknown`。
    fn supersede_all(&mut self, now_ms: u64) -> usize {
        let mut count = 0usize;
        for op in self.ops.values_mut() {
            if op.is_active() {
                if op.state == FileOperationState::Dispatched && op.mutates_target() {
                    op.state = FileOperationState::Uncertain;
                    op.code = Some(codes::OUTCOME_UNKNOWN.to_owned());
                } else {
                    op.state = FileOperationState::Superseded;
                    op.code = Some(codes::SESSION_SUPERSEDED.to_owned());
                }
                op.updated_at_ms = now_ms;
                count += 1;
            }
        }
        self.queue.clear();
        self.pending = None;
        self.aborts.clear();
        self.upload_owners.clear();
        count
    }

    /// 收敛超时：超过截止时间的活跃操作进入终态；已派发的目标变更返回不确定。
    pub fn tick(&mut self, now_ms: u64) {
        let expired: Vec<Uuid> = self
            .ops
            .iter()
            .filter(|(_, op)| op.is_active() && now_ms >= op.deadline_ms)
            .map(|(id, _)| *id)
            .collect();
        let mut aborts = Vec::new();
        for id in expired {
            if let Some(op) = self.ops.get_mut(&id) {
                if op.state == FileOperationState::Dispatched && op.mutates_target() {
                    op.state = FileOperationState::Uncertain;
                    op.code = Some(codes::OUTCOME_UNKNOWN.to_owned());
                } else {
                    op.state = FileOperationState::TimedOut;
                    op.code = Some(codes::TIMEOUT.to_owned());
                }
                op.updated_at_ms = now_ms;
                if let Some(upload_id) = op.upload_id {
                    self.upload_owners.remove(&upload_id);
                    aborts.push(upload_id);
                }
            }
        }
        for upload_id in aborts {
            self.enqueue_abort(upload_id);
        }
        self.prune(now_ms);
    }

    /// 清理过期终态记录，避免长时间会话无限增长。
    fn prune(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(HISTORY_TTL_MS);
        self.ops
            .retain(|_, op| op.is_active() || op.updated_at_ms >= cutoff);
    }

    /// 排队一个 AbortUpload 动作；去重避免撤销重复排队。
    fn enqueue_abort(&mut self, upload_id: Uuid) {
        if !self.aborts.contains(&upload_id) {
            self.aborts.push_back(upload_id);
        }
    }

    /// 提交一个文件操作；只校验形状并入队，真正执行在来宾下一次轮询。
    pub fn submit(
        &mut self,
        owner: &str,
        request: FileRequest,
        timeout_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<FileOperationView, FileError> {
        if self.fence.is_none() {
            return Err(FileError::NotConnected);
        }
        if owner.trim().is_empty() {
            return Err(FileError::InvalidRequest {
                reason: "operation owner must not be empty",
            });
        }
        self.tick(now_ms);
        let timeout_ms = timeout_ms.unwrap_or(crate::request::DEFAULT_TIMEOUT_MS);
        if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
            return Err(FileError::InvalidRequest {
                reason: "timeout_ms must be between 1 and the policy maximum",
            });
        }
        let live = self.ops.values().filter(|op| op.is_active()).count();
        if live >= MAX_QUEUED_OPERATIONS {
            return Err(FileError::TooManyOperations);
        }

        let mut upload_id = None;
        let kind = match request {
            FileRequest::List { root, path } => {
                validate_root_id(&root)?;
                if let Some(path) = path.as_deref() {
                    RelativePath::parse(path).map_err(crate::error::path_error)?;
                }
                FileActionKind::List { root, path }
            }
            FileRequest::Read {
                root,
                path,
                offset,
                max_bytes,
            } => {
                validate_root_shape(&root)?;
                RelativePath::parse(&path).map_err(crate::error::path_error)?;
                if max_bytes == 0 || max_bytes as usize > MAX_READ_BYTES {
                    return Err(FileError::ChunkLimitExceeded);
                }
                if offset > MAX_FILE_BYTES {
                    return Err(FileError::InvalidRequest {
                        reason: "read offset exceeds the maximum file size",
                    });
                }
                FileActionKind::Read {
                    root,
                    path,
                    offset,
                    max_bytes,
                }
            }
            FileRequest::Write {
                root,
                path,
                data,
                overwrite,
                sha256,
            } => {
                validate_root_shape(&root)?;
                RelativePath::parse(&path).map_err(crate::error::path_error)?;
                if data.len() > MAX_CHUNK_BYTES {
                    return Err(FileError::ChunkLimitExceeded);
                }
                let expected_sha256 = sha256.as_deref().map(normalize_sha256).transpose()?;
                FileActionKind::Write {
                    root,
                    path,
                    data_base64: encode_base64(&data),
                    overwrite,
                    expected_sha256,
                }
            }
            FileRequest::Upload {
                upload_id: id,
                root,
                path,
                offset,
                data,
                finish,
                overwrite,
                sha256,
            } => {
                if id.is_nil() {
                    return Err(FileError::InvalidRequest {
                        reason: "upload_id must not be nil",
                    });
                }
                validate_root_shape(&root)?;
                RelativePath::parse(&path).map_err(crate::error::path_error)?;
                if data.len() > MAX_CHUNK_BYTES {
                    return Err(FileError::ChunkLimitExceeded);
                }
                if offset > MAX_FILE_BYTES {
                    return Err(FileError::InvalidRequest {
                        reason: "upload offset exceeds the maximum file size",
                    });
                }
                if let Some(existing) = self.upload_owners.get(&id)
                    && existing != owner
                {
                    return Err(FileError::NotOwner);
                }
                if offset == 0 && !self.upload_owners.contains_key(&id) {
                    self.upload_owners.insert(id, owner.to_owned());
                }
                upload_id = Some(id);
                let expected_sha256 = sha256.as_deref().map(normalize_sha256).transpose()?;
                FileActionKind::UploadChunk {
                    upload_id: id,
                    root,
                    path,
                    offset,
                    data_base64: encode_base64(&data),
                    finish,
                    overwrite,
                    expected_sha256,
                }
            }
            FileRequest::Move {
                root,
                from,
                to,
                overwrite,
            } => {
                validate_root_shape(&root)?;
                RelativePath::parse(&from).map_err(crate::error::path_error)?;
                RelativePath::parse(&to).map_err(crate::error::path_error)?;
                FileActionKind::Move {
                    root,
                    from,
                    to,
                    overwrite,
                }
            }
        };
        let operation = Uuid::new_v4();
        let deadline_ms = now_ms.saturating_add(timeout_ms);
        self.ops.insert(
            operation,
            OperationRecord {
                owner: Some(owner.to_owned()),
                state: FileOperationState::Queued,
                kind: Some(kind),
                upload_id,
                result: None,
                code: None,
                timeout_ms,
                deadline_ms,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
                action_seq: None,
            },
        );
        self.queue.push_back(operation);
        self.ops
            .get(&operation)
            .map(|op| op.view(operation))
            .ok_or(FileError::InvalidState {
                reason: "queued operation disappeared",
            })
    }

    /// 读取单个操作视图；不存在返回 `None`。
    pub fn operation(&self, operation: Uuid) -> Option<FileOperationView> {
        self.ops.get(&operation).map(|op| op.view(operation))
    }

    /// 来宾轮询：核对围栏，消化确认与事件，返回下一个动作。
    pub fn poll(&mut self, poll: &FilePoll, now_ms: u64) -> Result<FileDirective, FileError> {
        self.tick(now_ms);
        let Some(bound) = self.fence else {
            return Err(FileError::SessionSuperseded);
        };
        if poll.fence != bound {
            return if poll.fence.host_generation < bound.host_generation {
                Err(FileError::StaleGeneration)
            } else {
                Err(FileError::SessionSuperseded)
            };
        }
        if let Some(ack) = &poll.ack {
            self.apply_ack(ack, now_ms)?;
        }
        if let Some(event) = &poll.event {
            self.apply_event(event, now_ms);
        }
        self.next_directive(now_ms)
    }

    /// 处理确认：只有匹配当前待确认动作的序号才推进；拒绝直接标记失败。
    fn apply_ack(&mut self, ack: &FileAck, now_ms: u64) -> Result<(), FileError> {
        match ack {
            FileAck::Applied {
                operation,
                action_seq,
            } => {
                let Some(pending) = self.pending.as_ref() else {
                    return Ok(());
                };
                if pending.operation != *operation || pending.action_seq != *action_seq {
                    return Err(FileError::InvalidState {
                        reason: "action acknowledgement does not match the pending action",
                    });
                }
                self.pending = None;
                Ok(())
            }
            FileAck::Rejected {
                operation,
                action_seq,
                code,
            } => {
                let Some(pending) = self.pending.as_ref() else {
                    return Ok(());
                };
                if pending.operation != *operation || pending.action_seq != *action_seq {
                    return Err(FileError::InvalidState {
                        reason: "action rejection does not match the pending action",
                    });
                }
                self.pending = None;
                if let Some(op) = self.ops.get_mut(operation)
                    && (op.is_active() || op.state == FileOperationState::Uncertain)
                {
                    // 来宾明确拒绝确认动作已执行：即使宿主先前因超时报告
                    // 结果不确定，历史状态也应收敛为确定失败。
                    op.state = FileOperationState::Failed;
                    op.code = Some(code.clone());
                    op.updated_at_ms = now_ms;
                    if let Some(upload_id) = op.upload_id {
                        self.upload_owners.remove(&upload_id);
                    }
                }
                Ok(())
            }
        }
    }

    /// 处理结果/失败事件；终态之后迟到的事件被忽略。
    fn apply_event(&mut self, event: &FileEvent, now_ms: u64) {
        match event {
            FileEvent::Result { operation, result } => {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.operation == *operation)
                {
                    self.pending = None;
                }
                let remove_upload = self.ops.get(operation).and_then(|op| {
                    if !op.is_active() {
                        return None;
                    }
                    match result {
                        FileResult::Uploaded {
                            upload_id,
                            committed,
                            ..
                        } if *committed => Some(*upload_id),
                        FileResult::Aborted { upload_id } => Some(*upload_id),
                        _ => None,
                    }
                });
                if let Some(op) = self.ops.get_mut(operation)
                    && op.is_active()
                {
                    op.state = FileOperationState::Completed;
                    op.result = Some(result.clone());
                    op.updated_at_ms = now_ms;
                }
                if let Some(upload_id) = remove_upload {
                    self.upload_owners.remove(&upload_id);
                }
            }
            FileEvent::Failed { operation, code } => {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.operation == *operation)
                {
                    self.pending = None;
                }
                let upload = self
                    .ops
                    .get(operation)
                    .and_then(|op| if op.is_active() { op.upload_id } else { None });
                if let Some(op) = self.ops.get_mut(operation)
                    && op.is_active()
                {
                    op.state = FileOperationState::Failed;
                    op.code = Some(code.clone());
                    op.updated_at_ms = now_ms;
                }
                if let Some(upload_id) = upload {
                    self.upload_owners.remove(&upload_id);
                }
            }
        }
    }

    /// 选下一个动作：待确认未回时保持空闲；内部 abort 优先于业务操作。
    fn next_directive(&mut self, now_ms: u64) -> Result<FileDirective, FileError> {
        if self.pending.is_some() {
            return Ok(FileDirective::FileIdle);
        }
        if let Some(upload_id) = self.aborts.pop_front() {
            let operation = Uuid::new_v4();
            let action_seq = self.alloc_seq();
            self.pending = Some(EmittedAction {
                operation,
                action_seq,
            });
            return Ok(FileDirective::FileAction {
                action: FileAction {
                    seq: action_seq,
                    operation,
                    timeout_ms: ABORT_TIMEOUT_MS,
                    kind: FileActionKind::AbortUpload { upload_id },
                },
            });
        }
        while let Some(operation) = self.queue.pop_front() {
            let Some(op) = self.ops.get(&operation) else {
                continue;
            };
            if !op.is_active() || op.state != FileOperationState::Queued {
                continue;
            }
            let Some(kind) = op.kind.clone() else {
                if let Some(op) = self.ops.get_mut(&operation) {
                    op.state = FileOperationState::Failed;
                    op.code = Some(codes::INVALID_STATE.to_owned());
                    op.updated_at_ms = now_ms;
                }
                continue;
            };
            let remaining = op.deadline_ms.saturating_sub(now_ms);
            if remaining == 0 {
                let upload_id = op.upload_id;
                if let Some(op) = self.ops.get_mut(&operation) {
                    op.state = FileOperationState::TimedOut;
                    op.code = Some(codes::TIMEOUT.to_owned());
                    op.updated_at_ms = now_ms;
                }
                if let Some(upload_id) = upload_id {
                    self.enqueue_abort(upload_id);
                }
                continue;
            }
            let action_seq = self.alloc_seq();
            if let Some(op) = self.ops.get_mut(&operation) {
                op.state = FileOperationState::Dispatched;
                op.action_seq = Some(action_seq);
                op.updated_at_ms = now_ms;
            }
            self.pending = Some(EmittedAction {
                operation,
                action_seq,
            });
            return Ok(FileDirective::FileAction {
                action: FileAction {
                    seq: action_seq,
                    operation,
                    timeout_ms: remaining,
                    kind,
                },
            });
        }
        Ok(FileDirective::FileIdle)
    }

    /// 分配单调动作序号。
    fn alloc_seq(&mut self) -> u64 {
        self.next_action_seq = self.next_action_seq.saturating_add(1);
        self.next_action_seq
    }

    /// 停止某个客户端（或全部）的活跃操作；返回被停止数量。
    ///
    /// 不置“用户接管”态：撤销/禁用只取消对应操作，之后重新配对仍可提交。
    pub fn stop_client(&mut self, client: Option<&str>, now_ms: u64) -> usize {
        self.tick(now_ms);
        let targets: Vec<Uuid> = self
            .ops
            .iter()
            .filter(|(_, op)| op.is_active() && (client.is_none() || op.owner.as_deref() == client))
            .map(|(id, _)| *id)
            .collect();
        let mut count = 0usize;
        for id in &targets {
            if let Some(op) = self.ops.get_mut(id) {
                if op.state == FileOperationState::Dispatched && op.mutates_target() {
                    // 动作已经交给来宾，撤销不能承诺“没有写入”；报告结果不确定。
                    op.state = FileOperationState::Uncertain;
                    op.code = Some(codes::OUTCOME_UNKNOWN.to_owned());
                } else {
                    op.state = FileOperationState::Cancelled;
                    op.code = Some(codes::CANCELLED.to_owned());
                }
                op.updated_at_ms = now_ms;
                if let Some(upload_id) = op.upload_id {
                    self.upload_owners.remove(&upload_id);
                    self.enqueue_abort(upload_id);
                }
                count += 1;
            }
        }
        self.queue
            .retain(|id| self.ops.get(id).is_some_and(|op| op.is_active()));
        let orphan_uploads: Vec<Uuid> = self
            .upload_owners
            .iter()
            .filter(|(_, owner)| client.is_none() || Some(owner.as_str()) == client)
            .map(|(id, _)| *id)
            .collect();
        for upload_id in orphan_uploads {
            self.upload_owners.remove(&upload_id);
            self.enqueue_abort(upload_id);
        }
        count
    }

    /// 超时或等待失败时取消一个操作；已终态幂等返回当前视图。
    pub fn cancel(&mut self, operation: Uuid, now_ms: u64) -> Option<FileOperationView> {
        self.tick(now_ms);
        if let Some(op) = self.ops.get_mut(&operation) {
            if op.is_active() {
                if op.state == FileOperationState::Dispatched && op.mutates_target() {
                    op.state = FileOperationState::Uncertain;
                    op.code = Some(codes::OUTCOME_UNKNOWN.to_owned());
                } else {
                    op.state = FileOperationState::Cancelled;
                    op.code = Some(codes::CANCELLED.to_owned());
                }
                op.updated_at_ms = now_ms;
                if let Some(upload_id) = op.upload_id {
                    self.upload_owners.remove(&upload_id);
                    self.enqueue_abort(upload_id);
                }
            }
            self.queue.retain(|id| *id != operation);
        }
        self.ops.get(&operation).map(|op| op.view(operation))
    }
}

impl Default for FilePlane {
    /// 空操作面。
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn fence(session: u128, generation: u64) -> FileFence {
        FileFence::new(Uuid::from_u128(session), generation).unwrap()
    }

    fn poll_for(
        plane: &mut FilePlane,
        fence: FileFence,
        ack: Option<FileAck>,
        event: Option<FileEvent>,
        now: u64,
    ) -> FileDirective {
        plane.poll(&FilePoll { fence, ack, event }, now).unwrap()
    }

    /// 完整动作确认/结果链路；未确认前不派发下一个动作。
    #[test]
    fn action_result_and_queue_are_ordered() {
        let f = fence(1, 1);
        let mut plane = FilePlane::new();
        assert_eq!(
            plane
                .submit(
                    "a",
                    FileRequest::List {
                        root: "work".to_owned(),
                        path: None,
                    },
                    Some(5_000),
                    1_000,
                )
                .unwrap_err(),
            FileError::NotConnected
        );
        plane.bind(f, 1_000).unwrap();
        let first = plane
            .submit(
                "a",
                FileRequest::Write {
                    root: "work".to_owned(),
                    path: "a.txt".to_owned(),
                    data: b"abc".to_vec(),
                    overwrite: false,
                    sha256: None,
                },
                Some(5_000),
                1_000,
            )
            .unwrap();
        let second = plane
            .submit(
                "b",
                FileRequest::List {
                    root: "work".to_owned(),
                    path: None,
                },
                Some(5_000),
                1_001,
            )
            .unwrap();
        let FileDirective::FileAction { action } = poll_for(&mut plane, f, None, None, 1_002)
        else {
            panic!("expected first action");
        };
        assert_eq!(action.operation, first.operation);
        assert!(matches!(action.kind, FileActionKind::Write { .. }));
        // 未确认前不派发第二个动作。
        assert_eq!(
            poll_for(&mut plane, f, None, None, 1_003),
            FileDirective::FileIdle
        );
        let seq = action.seq;
        let directive = poll_for(
            &mut plane,
            f,
            Some(FileAck::Applied {
                operation: first.operation,
                action_seq: seq,
            }),
            Some(FileEvent::Result {
                operation: first.operation,
                result: FileResult::Written {
                    bytes: 3,
                    sha256: crate::request::sha256_hex(b"abc"),
                    overwritten: false,
                },
            }),
            1_004,
        );
        let FileDirective::FileAction { action: next } = directive else {
            panic!("expected second action");
        };
        assert_eq!(next.operation, second.operation);
        assert!(matches!(next.kind, FileActionKind::List { .. }));
    }

    /// 旧代次被拒绝，同代新会话取代旧操作；超时后进入 TimedOut。
    #[test]
    fn fence_timeout_and_supersede_are_enforced() {
        let mut plane = FilePlane::new();
        let first = fence(2, 2);
        plane.bind(first, 1_000).unwrap();
        let op = plane
            .submit(
                "a",
                FileRequest::List {
                    root: "work".to_owned(),
                    path: None,
                },
                Some(100),
                1_000,
            )
            .unwrap();
        assert_eq!(
            plane
                .poll(
                    &FilePoll {
                        fence: fence(9, 1),
                        ack: None,
                        event: None,
                    },
                    1_001,
                )
                .unwrap_err(),
            FileError::StaleGeneration
        );
        let _ = poll_for(&mut plane, first, None, None, 1_101);
        let expired = plane.operation(op.operation).unwrap();
        assert_eq!(expired.state, FileOperationState::TimedOut);
        assert_eq!(expired.code.as_deref(), Some(codes::TIMEOUT));

        // 同代新会话取代旧操作。
        let f2 = fence(3, 2);
        let op2 = plane
            .submit(
                "a",
                FileRequest::List {
                    root: "work".to_owned(),
                    path: None,
                },
                Some(5_000),
                1_002,
            )
            .unwrap();
        plane.bind(f2, 1_003).unwrap();
        assert_eq!(
            plane.operation(op2.operation).unwrap().state,
            FileOperationState::Superseded
        );
        // 更低宿主代次被拒绝。
        assert_eq!(
            plane.bind(fence(4, 1), 1_004).unwrap_err(),
            FileError::StaleGeneration
        );
    }

    /// 上传会话按调用方归属；撤销会取消对应操作并排队 AbortUpload。
    #[test]
    fn upload_owner_and_stop_client_queue_abort() {
        let f = fence(5, 1);
        let mut plane = FilePlane::new();
        plane.bind(f, 1_000).unwrap();
        let upload_id = Uuid::from_u128(0xAA);
        let op = plane
            .submit(
                "client-a",
                FileRequest::Upload {
                    upload_id,
                    root: "work".to_owned(),
                    path: "a.bin".to_owned(),
                    offset: 0,
                    data: b"abc".to_vec(),
                    finish: false,
                    overwrite: false,
                    sha256: None,
                },
                Some(5_000),
                1_000,
            )
            .unwrap();
        // 另一客户端不能复用上传会话。
        assert_eq!(
            plane
                .submit(
                    "client-b",
                    FileRequest::Upload {
                        upload_id,
                        root: "work".to_owned(),
                        path: "a.bin".to_owned(),
                        offset: 3,
                        data: b"d".to_vec(),
                        finish: true,
                        overwrite: false,
                        sha256: None,
                    },
                    Some(5_000),
                    1_001,
                )
                .unwrap_err(),
            FileError::NotOwner
        );
        let first_action = poll_for(&mut plane, f, None, None, 1_002);
        assert!(matches!(first_action, FileDirective::FileAction { .. }));
        assert_eq!(plane.stop_client(Some("client-b"), 1_003), 0);
        assert_eq!(plane.stop_client(Some("client-a"), 1_004), 1);
        assert_eq!(
            plane.operation(op.operation).unwrap().state,
            FileOperationState::Cancelled
        );
        // 确认被撤销的动作后，AbortUpload 作为内部动作派发（状态由登记表内操作收敛）。
        let seq = match first_action {
            FileDirective::FileAction { action } => action.seq,
            _ => unreachable!(),
        };
        let directive = poll_for(
            &mut plane,
            f,
            Some(FileAck::Applied {
                operation: op.operation,
                action_seq: seq,
            }),
            None,
            1_005,
        );
        match directive {
            FileDirective::FileAction { action } => {
                assert!(matches!(
                    action.kind,
                    FileActionKind::AbortUpload { upload_id: id } if id == upload_id
                ));
            }
            other => panic!("expected abort action, got {other:?}"),
        }
    }

    /// 拒绝确认把操作标记为失败并保留稳定码。
    #[test]
    fn rejected_ack_marks_failed_with_code() {
        let f = fence(6, 1);
        let mut plane = FilePlane::new();
        plane.bind(f, 1_000).unwrap();
        let op = plane
            .submit(
                "a",
                FileRequest::List {
                    root: "work".to_owned(),
                    path: None,
                },
                None,
                1_000,
            )
            .unwrap();
        let FileDirective::FileAction { action } = poll_for(&mut plane, f, None, None, 1_001)
        else {
            panic!("expected action");
        };
        let _ = poll_for(
            &mut plane,
            f,
            Some(FileAck::Rejected {
                operation: op.operation,
                action_seq: action.seq,
                code: codes::ROOT_DENIED.to_owned(),
            }),
            None,
            1_002,
        );
        let view = plane.operation(op.operation).unwrap();
        assert_eq!(view.state, FileOperationState::Failed);
        assert_eq!(view.code.as_deref(), Some(codes::ROOT_DENIED));
    }

    /// 越界/超限请求在提交阶段拒绝，不进入队列。
    #[test]
    fn submit_validates_shapes_and_limits() {
        let mut plane = FilePlane::new();
        plane.bind(fence(7, 1), 1_000).unwrap();
        for request in [
            FileRequest::List {
                root: "bad/id".to_owned(),
                path: None,
            },
            FileRequest::Read {
                root: "work".to_owned(),
                path: "../escape".to_owned(),
                offset: 0,
                max_bytes: 8,
            },
            FileRequest::Write {
                root: "work".to_owned(),
                path: "a.txt".to_owned(),
                data: vec![0u8; MAX_CHUNK_BYTES + 1],
                overwrite: false,
                sha256: None,
            },
            FileRequest::Move {
                root: "work".to_owned(),
                from: "a".to_owned(),
                to: "../b".to_owned(),
                overwrite: false,
            },
        ] {
            assert!(plane.submit("a", request, None, 1_001).is_err());
        }
        assert!(plane.operation(Uuid::new_v4()).is_none());
    }

    /// 已派发的写入/移动/上传结束超时或撤销：结果不确定，不能报告为可重试取消。
    #[test]
    fn dispatched_mutations_report_outcome_unknown_on_timeout_or_stop() {
        let f = fence(8, 1);
        let mut plane = FilePlane::new();
        plane.bind(f, 1_000).unwrap();
        let write = plane
            .submit(
                "client-a",
                FileRequest::Write {
                    root: "work".to_owned(),
                    path: "a.txt".to_owned(),
                    data: b"abc".to_vec(),
                    overwrite: false,
                    sha256: None,
                },
                Some(100),
                1_000,
            )
            .unwrap();
        assert!(matches!(
            poll_for(&mut plane, f, None, None, 1_001),
            FileDirective::FileAction { .. }
        ));
        // 超时发生在已派发之后：状态 Uncertain + file_outcome_unknown。
        plane.tick(1_101);
        let view = plane.operation(write.operation).unwrap();
        assert_eq!(view.state, FileOperationState::Uncertain);
        assert_eq!(view.code.as_deref(), Some(codes::OUTCOME_UNKNOWN));

        // 已派发读取被撤销仍是确定取消，因为读不改变目标。
        let read = plane
            .submit(
                "client-a",
                FileRequest::Read {
                    root: "work".to_owned(),
                    path: "a.txt".to_owned(),
                    offset: 0,
                    max_bytes: 8,
                },
                Some(5_000),
                1_200,
            )
            .unwrap();
        // write 的 pending 尚未确认时无法派发 read；先确认它的未完成动作
        //（第一个动作序号固定为 1）腾出槽位。
        assert_eq!(
            poll_for(&mut plane, f, None, None, 1_201),
            FileDirective::FileIdle
        );
        let _ = poll_for(
            &mut plane,
            f,
            Some(FileAck::Applied {
                operation: write.operation,
                action_seq: 1,
            }),
            None,
            1_202,
        );
        // read 现在被派发，再停止 client-a：确定性取消。
        let _ = poll_for(&mut plane, f, None, None, 1_203);
        assert_eq!(plane.stop_client(Some("client-a"), 1_204), 1);
        assert_eq!(
            plane.operation(read.operation).unwrap().state,
            FileOperationState::Cancelled
        );
        // 确认已派发的读取动作，清空 pending 槽位后再测试下一个操作。
        let _ = poll_for(
            &mut plane,
            f,
            Some(FileAck::Applied {
                operation: read.operation,
                action_seq: 2,
            }),
            None,
            1_205,
        );

        // 已派发写入在撤销时报告结果不确定。
        let second = plane
            .submit(
                "client-b",
                FileRequest::Write {
                    root: "work".to_owned(),
                    path: "b.txt".to_owned(),
                    data: b"x".to_vec(),
                    overwrite: true,
                    sha256: None,
                },
                Some(5_000),
                1_300,
            )
            .unwrap();
        assert!(matches!(
            poll_for(&mut plane, f, None, None, 1_301),
            FileDirective::FileAction { .. }
        ));
        assert_eq!(plane.stop_client(Some("client-b"), 1_302), 1);
        let stopped = plane.operation(second.operation).unwrap();
        assert_eq!(stopped.state, FileOperationState::Uncertain);
        assert_eq!(stopped.code.as_deref(), Some(codes::OUTCOME_UNKNOWN));
    }

    /// 断线/会话换代同样不能把已派发变更报成确定未发生。
    #[test]
    fn disconnect_and_new_session_mark_dispatched_mutations_uncertain() {
        let f = fence(11, 1);
        let mut plane = FilePlane::new();
        plane.bind(f, 1_000).unwrap();
        let write = plane
            .submit(
                "client-a",
                FileRequest::Write {
                    root: "work".to_owned(),
                    path: "a.txt".to_owned(),
                    data: b"x".to_vec(),
                    overwrite: false,
                    sha256: None,
                },
                Some(5_000),
                1_000,
            )
            .unwrap();
        assert!(matches!(
            poll_for(&mut plane, f, None, None, 1_001),
            FileDirective::FileAction { .. }
        ));
        assert_eq!(plane.unbind(1_002), 1);
        let disconnected = plane.operation(write.operation).unwrap();
        assert_eq!(disconnected.state, FileOperationState::Uncertain);
        assert_eq!(disconnected.code.as_deref(), Some(codes::OUTCOME_UNKNOWN));

        let first = fence(12, 1);
        let next = fence(13, 1);
        plane.bind(first, 2_000).unwrap();
        let moved = plane
            .submit(
                "client-a",
                FileRequest::Move {
                    root: "work".to_owned(),
                    from: "a".to_owned(),
                    to: "b".to_owned(),
                    overwrite: false,
                },
                Some(5_000),
                2_000,
            )
            .unwrap();
        assert!(matches!(
            poll_for(&mut plane, first, None, None, 2_001),
            FileDirective::FileAction { .. }
        ));
        assert_eq!(plane.bind(next, 2_002).unwrap(), 1);
        let superseded = plane.operation(moved.operation).unwrap();
        assert_eq!(superseded.state, FileOperationState::Uncertain);
        assert_eq!(superseded.code.as_deref(), Some(codes::OUTCOME_UNKNOWN));

        // 仅排队未派发的变更仍为确定 Superseded。
        let queued = plane
            .submit(
                "client-a",
                FileRequest::Write {
                    root: "work".to_owned(),
                    path: "q.txt".to_owned(),
                    data: b"q".to_vec(),
                    overwrite: false,
                    sha256: None,
                },
                Some(5_000),
                2_100,
            )
            .unwrap();
        plane.bind(fence(14, 1), 2_101).unwrap();
        assert_eq!(
            plane.operation(queued.operation).unwrap().state,
            FileOperationState::Superseded
        );
    }

    /// 未派发（仅排队）的变更超时仍是确定的 TimedOut，可以安全重试。
    #[test]
    fn queued_mutation_timeout_is_definite() {
        let mut plane = FilePlane::new();
        plane.bind(fence(9, 1), 1_000).unwrap();
        let op = plane
            .submit(
                "client-a",
                FileRequest::Move {
                    root: "work".to_owned(),
                    from: "a".to_owned(),
                    to: "b".to_owned(),
                    overwrite: false,
                },
                Some(50),
                1_000,
            )
            .unwrap();
        plane.tick(1_051);
        let view = plane.operation(op.operation).unwrap();
        assert_eq!(view.state, FileOperationState::TimedOut);
        assert_eq!(view.code.as_deref(), Some(codes::TIMEOUT));
    }

    /// 上传非结束块超时只清理临时会话；结束块（可能提交目标）为结果不确定。
    #[test]
    fn upload_finish_and_chunk_timeouts_are_distinguished() {
        let f = fence(10, 1);
        let mut plane = FilePlane::new();
        plane.bind(f, 1_000).unwrap();
        let chunk = plane
            .submit(
                "client-a",
                FileRequest::Upload {
                    upload_id: Uuid::from_u128(0xB1),
                    root: "work".to_owned(),
                    path: "a.bin".to_owned(),
                    offset: 0,
                    data: b"a".to_vec(),
                    finish: false,
                    overwrite: false,
                    sha256: None,
                },
                Some(100),
                1_000,
            )
            .unwrap();
        assert!(matches!(
            poll_for(&mut plane, f, None, None, 1_001),
            FileDirective::FileAction { .. }
        ));
        plane.tick(1_101);
        assert_eq!(
            plane.operation(chunk.operation).unwrap().state,
            FileOperationState::TimedOut
        );
        // 确认旧动作后宿主会先派发内部 AbortUpload 清理临时会话；确认它
        // 后再派发结束块，超时 -> Uncertain。
        let abort = match poll_for(
            &mut plane,
            f,
            Some(FileAck::Applied {
                operation: chunk.operation,
                action_seq: 1,
            }),
            None,
            1_102,
        ) {
            FileDirective::FileAction { action } => action,
            other => panic!("expected abort action, got {other:?}"),
        };
        assert!(matches!(abort.kind, FileActionKind::AbortUpload { .. }));
        let _ = poll_for(
            &mut plane,
            f,
            Some(FileAck::Applied {
                operation: abort.operation,
                action_seq: abort.seq,
            }),
            None,
            1_103,
        );
        let finish = plane
            .submit(
                "client-a",
                FileRequest::Upload {
                    upload_id: Uuid::from_u128(0xB1),
                    root: "work".to_owned(),
                    path: "a.bin".to_owned(),
                    offset: 1,
                    data: b"b".to_vec(),
                    finish: true,
                    overwrite: false,
                    sha256: None,
                },
                Some(100),
                1_200,
            )
            .unwrap();
        assert!(matches!(
            poll_for(&mut plane, f, None, None, 1_201),
            FileDirective::FileAction { .. }
        ));
        plane.tick(1_301);
        let done = plane.operation(finish.operation).unwrap();
        assert_eq!(done.state, FileOperationState::Uncertain);
        assert_eq!(done.code.as_deref(), Some(codes::OUTCOME_UNKNOWN));
    }
}
