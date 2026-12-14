// @author kongweiguang
//! 来宾侧文件宿主：只访问来宾显式授权的根，按有界分块执行列举/读取/写入/
//! 上传/移动，并在超时、断开、取代与析构时清理临时上传文件。
//!
//! 所有路径访问都通过 `SecureDir` 的目录句柄完成：父目录在操作开始时打开并核对
//! 身份，提交前重新解析路径并核对父目录身份，防止并发替换中间目录或重解析点把
//! 写入移到授权根外。未提交临时文件使用保留前缀，并在所有公开路径操作中拒绝。
//! 每个动作在本地截止时间前检查超时；重复/倒退的动作序号直接拒绝，避免重放提交。

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use taovm_transfer::{PathIdentity, RelativePath, SecureDir, reject_hard_linked_file};

use crate::error::{FileError, codes};
use crate::request::{
    FileAck, FileAction, FileActionKind, FileEntry, FileEntryKind, FileEvent, FileFence, FilePoll,
    FileResult, MAX_ACTIVE_UPLOADS, MAX_CHUNK_BYTES, MAX_FILE_BYTES, MAX_LIST_ENTRIES,
    MAX_READ_BYTES, UPLOAD_TTL_MS, decode_chunk, encode_base64, normalize_sha256, sha256_hex,
};
use crate::root::{
    FileRootAccess, GuestFileRoot, TEMP_UPLOAD_PREFIX, hard_link_error, io_error,
    is_reserved_component, open_checked_file_in, open_directory, open_parent_dir, secure_error,
    validate_root_set,
};

/// 一个活跃的来宾上传会话；父目录句柄保持到提交/取消，临时文件只在保留前缀内。
struct UploadState {
    upload_id: uuid::Uuid,
    root_id: String,
    relative: RelativePath,
    parent_dir: SecureDir,
    parent_identity: PathIdentity,
    target_name: String,
    temp_name: String,
    temp_identity: PathIdentity,
    overwrite: bool,
    initial_existing: Option<PathIdentity>,
    received: u64,
    expires_at_ms: u64,
}

/// 来宾侧文件宿主。`Drop` 与 `shutdown` 会删除所有未提交临时文件。
pub struct GuestFileHost {
    fence: FileFence,
    roots: Vec<GuestFileRoot>,
    uploads: BTreeMap<uuid::Uuid, UploadState>,
    acks: VecDeque<FileAck>,
    events: VecDeque<FileEvent>,
    last_action_seq: u64,
}

impl GuestFileHost {
    /// 用已认证围栏与来宾显式授权根创建；重复/非法根在构造时拒绝。
    pub fn new(fence: FileFence, roots: Vec<GuestFileRoot>) -> Result<Self, FileError> {
        validate_root_set(&roots)?;
        Ok(Self {
            fence,
            roots,
            uploads: BTreeMap::new(),
            acks: VecDeque::new(),
            events: VecDeque::new(),
            last_action_seq: 0,
        })
    }

    /// 当前围栏。
    pub fn fence(&self) -> FileFence {
        self.fence
    }

    /// 来宾侧活跃上传数（诊断与回归）。
    pub fn active_uploads(&self) -> usize {
        self.uploads.len()
    }

    /// 当前根标识与权限（诊断；不含本地路径）。
    pub fn root_summaries(&self) -> Vec<(String, FileRootAccess)> {
        self.roots
            .iter()
            .map(|root| (root.id().to_owned(), root.access()))
            .collect()
    }

    /// 是否有待发送的确认或事件。
    pub fn has_pending(&self) -> bool {
        !self.acks.is_empty() || !self.events.is_empty()
    }

    /// 换代/重连：旧会话的临时文件全部删除，队列清空，动作序号随地栏复位。
    ///
    /// 新宿主连接（FilePlane 重建）的动作序号从 1 重新开始；若不在这里复位，
    /// 新会话的合法动作会持续被当作旧序号重放拒绝。
    pub fn rebind(&mut self, fence: FileFence) {
        if fence == self.fence {
            return;
        }
        self.shutdown();
        self.fence = fence;
        self.last_action_seq = 0;
    }

    /// 清理所有未提交上传临时文件与待上报队列。
    pub fn shutdown(&mut self) {
        for (_, upload) in std::mem::take(&mut self.uploads) {
            let _ = upload.parent_dir.remove_entry(&upload.temp_name);
        }
        self.acks.clear();
        self.events.clear();
    }

    /// 取一次轮询：一条确认 + 一条事件；同时清理过期的上传会话。
    pub fn poll(&mut self, now_ms: u64) -> FilePoll {
        self.expire_uploads(now_ms);
        FilePoll {
            fence: self.fence,
            ack: self.acks.pop_front(),
            event: self.events.pop_front(),
        }
    }

    /// 执行一个宿主动作；错误经确认返回，不关闭会话。
    ///
    /// 动作序号必须严格递增：宿主不重发动作，但一旦未来传输层补投或重放，
    /// 旧序号写入/移动不能再次落地。超时从收到动作起按单调时钟计算，写入/
    /// 上传提交与移动在提交前都会再次检查截止时间。
    pub fn apply(&mut self, action: &FileAction, now_ms: u64) {
        self.expire_uploads(now_ms);
        if action.seq == 0 || action.seq <= self.last_action_seq {
            self.acks.push_back(FileAck::Rejected {
                operation: action.operation,
                action_seq: action.seq,
                code: codes::INVALID_STATE.to_owned(),
            });
            return;
        }
        self.last_action_seq = action.seq;
        let deadline = Instant::now() + Duration::from_millis(action.timeout_ms);
        let outcome = if action.timeout_ms == 0 {
            Err(FileError::Timeout)
        } else {
            self.apply_inner(action, now_ms, deadline)
        };
        match outcome {
            Ok(result) => {
                self.acks.push_back(FileAck::Applied {
                    operation: action.operation,
                    action_seq: action.seq,
                });
                self.events.push_back(FileEvent::Result {
                    operation: action.operation,
                    result,
                });
            }
            Err(error) => {
                // 上传动作任一失败都放弃对应会话（如果有），避免留下半成品。
                if let FileActionKind::UploadChunk { upload_id, .. } = &action.kind {
                    self.drop_upload(*upload_id);
                }
                self.acks.push_back(FileAck::Rejected {
                    operation: action.operation,
                    action_seq: action.seq,
                    code: error.code().to_owned(),
                });
            }
        }
    }

    /// 动作分派；每个分支只做有界工作。
    fn apply_inner(
        &mut self,
        action: &FileAction,
        now_ms: u64,
        deadline: Instant,
    ) -> Result<FileResult, FileError> {
        check_deadline(deadline)?;
        match &action.kind {
            FileActionKind::List { root, path } => {
                let result = self.list(root, path.as_deref())?;
                check_deadline(deadline)?;
                Ok(result)
            }
            FileActionKind::Read {
                root,
                path,
                offset,
                max_bytes,
            } => {
                let result = self.read(root, path, *offset, *max_bytes)?;
                check_deadline(deadline)?;
                Ok(result)
            }
            FileActionKind::Write {
                root,
                path,
                data_base64,
                overwrite,
                expected_sha256,
            } => self.write(
                root,
                path,
                data_base64,
                *overwrite,
                expected_sha256.as_deref(),
                action.operation,
                deadline,
            ),
            FileActionKind::UploadChunk {
                upload_id,
                root,
                path,
                offset,
                data_base64,
                finish,
                overwrite,
                expected_sha256,
            } => self.upload_chunk(
                *upload_id,
                root,
                path,
                *offset,
                data_base64,
                *finish,
                *overwrite,
                expected_sha256.as_deref(),
                now_ms,
                deadline,
            ),
            FileActionKind::AbortUpload { upload_id } => {
                self.drop_upload(*upload_id);
                Ok(FileResult::Aborted {
                    upload_id: *upload_id,
                })
            }
            FileActionKind::Move {
                root,
                from,
                to,
                overwrite,
            } => self.move_file(root, from, to, *overwrite, deadline),
        }
    }

    /// 当前活跃上传临时文件的身份集合命中判断。
    ///
    /// 即使路径校验因平台大小写/短名别名漏过，打开句柄后的真实身份等于
    /// 某个未提交临时文件时也拒绝公开读取/移动/覆盖。
    fn is_active_temp_identity(&self, identity: PathIdentity) -> bool {
        self.uploads
            .values()
            .any(|upload| upload.temp_identity == identity)
    }

    /// 拒绝指向活跃临时文件身份的公开文件操作。
    fn reject_reserved_identity(&self, identity: Option<PathIdentity>) -> Result<(), FileError> {
        if identity.is_some_and(|identity| self.is_active_temp_identity(identity)) {
            return Err(FileError::PathRejected {
                reason: "reserved temporary name is not accessible",
            });
        }
        Ok(())
    }

    /// 取一个根并检查权限；未知/失效根统一返回 `file_root_denied`，不泄露路径。
    fn authorized_root(&self, id: &str, write: bool) -> Result<GuestFileRoot, FileError> {
        let root = self
            .roots
            .iter()
            .find(|root| root.id() == id)
            .cloned()
            .ok_or(FileError::RootDenied {
                reason: "root id is not authorized by the guest",
            })?;
        root.verify()?;
        if write && !root.access().allows_write() {
            return Err(FileError::RootReadOnly);
        }
        if !write && !root.access().allows_read() {
            return Err(FileError::RootDenied {
                reason: "root does not allow read access",
            });
        }
        Ok(root)
    }

    /// 列举目录一层；目录在前、名称排序，超限截断；保留临时项不返回。
    fn list(&self, root_id: &str, path: Option<&str>) -> Result<FileResult, FileError> {
        let root = self.authorized_root(root_id, false)?;
        let root = &root;
        let relative = match path {
            Some(path) => Some(RelativePath::parse(path).map_err(crate::error::path_error)?),
            None => None,
        };
        let (directory, identity) = open_directory(root, relative.as_ref())?;
        let raw_entries = directory.list_entries().map_err(secure_error)?;
        let mut entries = Vec::new();
        let mut skipped = 0usize;
        for raw in raw_entries {
            let Ok(name) = raw.name.into_string() else {
                skipped = skipped.saturating_add(1);
                continue;
            };
            if is_reserved_component(&name) {
                // 未提交上传/替换备份不属于协议可见文件集合。
                continue;
            }
            if taovm_transfer::FileName::parse(&name).is_err() {
                skipped = skipped.saturating_add(1);
                continue;
            }
            let kind = match raw.kind {
                taovm_transfer::SecureEntryKind::File => FileEntryKind::File,
                taovm_transfer::SecureEntryKind::Directory => FileEntryKind::Directory,
                taovm_transfer::SecureEntryKind::Link => FileEntryKind::Link,
                taovm_transfer::SecureEntryKind::Other => FileEntryKind::Other,
            };
            let size = if kind == FileEntryKind::File {
                raw.size
            } else {
                0
            };
            entries.push(FileEntry { name, kind, size });
        }
        entries.sort_by(|left, right| {
            let left_dir = left.kind == FileEntryKind::Directory;
            let right_dir = right.kind == FileEntryKind::Directory;
            right_dir
                .cmp(&left_dir)
                .then_with(|| left.name.cmp(&right.name))
        });
        let truncated = entries.len() > MAX_LIST_ENTRIES;
        entries.truncate(MAX_LIST_ENTRIES);
        directory.verify_identity(identity).map_err(secure_error)?;
        root.verify()?;
        Ok(FileResult::Listing {
            entries,
            truncated,
            skipped,
        })
    }

    /// 读取文件有界区间；打开后核对句柄身份与硬链接数。
    fn read(
        &self,
        root_id: &str,
        path: &str,
        offset: u64,
        max_bytes: u32,
    ) -> Result<FileResult, FileError> {
        if max_bytes == 0 || max_bytes as usize > MAX_READ_BYTES {
            return Err(FileError::ChunkLimitExceeded);
        }
        let root = self.authorized_root(root_id, false)?;
        let root = &root;
        let relative = RelativePath::parse(path).map_err(crate::error::path_error)?;
        let (parent, parent_identity, name) = open_parent_dir(root, &relative)?;
        let (mut file, identity) = open_checked_file_in(&parent, &name)?;
        self.reject_reserved_identity(Some(identity))?;
        let size = file.metadata().map_err(io_error)?.len();
        if offset > size {
            return Err(FileError::OffsetMismatch);
        }
        let remaining = size.saturating_sub(offset);
        let to_read = remaining.min(u64::from(max_bytes)) as usize;
        file.seek(SeekFrom::Start(offset)).map_err(io_error)?;
        let mut data = vec![0u8; to_read];
        let mut filled = 0usize;
        while filled < to_read {
            let read = file.read(&mut data[filled..]).map_err(io_error)?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        data.truncate(filled);
        let next_offset = offset.saturating_add(filled as u64);
        let eof = next_offset >= size;
        let chunk_sha256 = sha256_hex(&data);
        parent
            .verify_identity(parent_identity)
            .map_err(secure_error)?;
        root.verify()?;
        Ok(FileResult::Read {
            offset,
            next_offset,
            eof,
            size,
            chunk_sha256,
            data_base64: encode_base64(&data),
        })
    }

    /// 原子写入一个有界完整内容；默认不覆盖，覆盖时替换前再次校验目标与父目录。
    #[allow(clippy::too_many_arguments)]
    fn write(
        &self,
        root_id: &str,
        path: &str,
        data_base64: &str,
        overwrite: bool,
        expected_sha256: Option<&str>,
        operation: uuid::Uuid,
        deadline: Instant,
    ) -> Result<FileResult, FileError> {
        let root = self.authorized_root(root_id, true)?;
        let root = &root;
        let relative = RelativePath::parse(path).map_err(crate::error::path_error)?;
        let data = decode_chunk(data_base64, MAX_CHUNK_BYTES)?;
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(FileError::TooLarge);
        }
        let expected = expected_sha256.map(normalize_sha256).transpose()?;
        check_deadline(deadline)?;
        let (parent, parent_identity, target_name) = open_parent_dir(root, &relative)?;
        let existing = target_snapshot(&parent, &target_name)?;
        self.reject_reserved_identity(existing)?;
        if existing.is_some() && !overwrite {
            return Err(FileError::AlreadyExists);
        }
        let temp_name = format!("{TEMP_UPLOAD_PREFIX}{operation}.tmp");
        let (mut temp, temp_identity) = parent.create_file_new(&temp_name).map_err(secure_error)?;
        let mut guard = TempEntryGuard::new(&parent, temp_name.clone());
        // 临时文件创建后、写入内容前再次确认父目录路径仍指向同一目录对象，
        // 即使解析到创建之间目录被移出根外，也不会把内容写进外部目录。
        verify_parent_again(root, &relative, &parent, parent_identity, &target_name)?;
        temp.write_all(&data).map_err(io_error)?;
        temp.sync_all().map_err(io_error)?;
        drop(temp);
        let digest = sha256_hex(&data);
        if let Some(expected) = expected.as_deref()
            && digest != expected
        {
            return Err(FileError::DigestMismatch);
        }
        check_deadline(deadline)?;
        verify_parent_again(root, &relative, &parent, parent_identity, &target_name)?;
        verify_temp_entry(&parent, &temp_name, temp_identity)?;
        let fresh_existing = target_snapshot(&parent, &target_name)?;
        self.reject_reserved_identity(fresh_existing)?;
        if fresh_existing != existing {
            if !overwrite && existing.is_none() && fresh_existing.is_some() {
                return Err(FileError::AlreadyExists);
            }
            return Err(FileError::IdentityChanged);
        }
        check_deadline(deadline)?;
        // 覆盖既有文件前创建保留备份；提交后重新解析路径发现父目录已移出
        // 授权根时，用备份/删除回滚，绝不把结果留在根外。
        let backup = match existing {
            Some(_) => Some(parent.backup_entry(&target_name).map_err(secure_error)?),
            None => None,
        };
        let overwritten = existing.is_some();
        let commit_result = match existing {
            None => parent.commit_exclusive(&temp_name, &target_name),
            Some(identity) => parent.commit_replace(&temp_name, &target_name, Some(identity)),
        };
        if let Err(error) = commit_result {
            if let Some(backup) = backup.as_deref() {
                let _ = parent.remove_entry(backup);
            }
            return Err(secure_error(error));
        }
        guard.disarm();
        if let Err(error) =
            verify_parent_again(root, &relative, &parent, parent_identity, &target_name)
        {
            match backup.as_deref() {
                Some(backup) => {
                    let _ = parent.restore_backup(backup, &target_name);
                }
                None => {
                    let _ = parent.remove_entry(&target_name);
                }
            }
            return Err(error);
        }
        if let Some(backup) = backup.as_deref() {
            let _ = parent.remove_entry(backup);
        }
        parent
            .verify_identity(parent_identity)
            .map_err(secure_error)?;
        Ok(FileResult::Written {
            bytes: data.len() as u64,
            sha256: digest,
            overwritten,
        })
    }

    /// 上传分块：首块建临时文件、后续按偏移追加，结束块校验摘要并原子提交。
    #[allow(clippy::too_many_arguments)]
    fn upload_chunk(
        &mut self,
        upload_id: uuid::Uuid,
        root_id: &str,
        path: &str,
        offset: u64,
        data_base64: &str,
        finish: bool,
        overwrite: bool,
        expected_sha256: Option<&str>,
        now_ms: u64,
        deadline: Instant,
    ) -> Result<FileResult, FileError> {
        let root = self.authorized_root(root_id, true)?;
        let root = &root;
        let relative = RelativePath::parse(path).map_err(crate::error::path_error)?;
        let data = decode_chunk(data_base64, MAX_CHUNK_BYTES)?;
        let expected = expected_sha256.map(normalize_sha256).transpose()?;
        let normalized_path = relative.as_str().to_owned();
        check_deadline(deadline)?;

        if self.uploads.contains_key(&upload_id) {
            let mut state = self
                .uploads
                .remove(&upload_id)
                .ok_or(FileError::InvalidState {
                    reason: "upload session disappeared",
                })?;
            if state.root_id != root_id
                || state.relative.as_str() != normalized_path
                || state.overwrite != overwrite
            {
                let _ = state.parent_dir.remove_entry(&state.temp_name);
                return Err(FileError::InvalidState {
                    reason: "upload session metadata does not match",
                });
            }
            let outcome = self.upload_existing(
                &mut state,
                root,
                &relative,
                offset,
                &data,
                finish,
                expected.as_deref(),
                now_ms,
                deadline,
            );
            match outcome {
                Ok((result, committed)) => {
                    if !committed {
                        self.uploads.insert(upload_id, state);
                    }
                    Ok(result)
                }
                Err(error) => {
                    let _ = state.parent_dir.remove_entry(&state.temp_name);
                    Err(error)
                }
            }
        } else {
            if offset != 0 {
                return Err(FileError::OffsetMismatch);
            }
            if data.len() as u64 > MAX_FILE_BYTES {
                return Err(FileError::TooLarge);
            }
            if self.uploads.len() >= MAX_ACTIVE_UPLOADS {
                return Err(FileError::TooManyUploads);
            }
            let (parent, parent_identity, target_name) = open_parent_dir(root, &relative)?;
            let initial_existing = target_snapshot(&parent, &target_name)?;
            self.reject_reserved_identity(initial_existing)?;
            if initial_existing.is_some() && !overwrite {
                return Err(FileError::AlreadyExists);
            }
            let temp_name = format!("{TEMP_UPLOAD_PREFIX}{upload_id}.tmp");
            let (mut temp, temp_identity) =
                parent.create_file_new(&temp_name).map_err(secure_error)?;
            let mut guard = TempEntryGuard::new(&parent, temp_name.clone());
            verify_parent_again(root, &relative, &parent, parent_identity, &target_name)?;
            if !data.is_empty() {
                temp.write_all(&data).map_err(io_error)?;
            }
            temp.sync_all().map_err(io_error)?;
            drop(temp);
            let new_received = data.len() as u64;
            if !finish {
                guard.disarm();
                drop(guard);
                self.uploads.insert(
                    upload_id,
                    UploadState {
                        upload_id,
                        root_id: root_id.to_owned(),
                        relative,
                        parent_dir: parent,
                        parent_identity,
                        target_name,
                        temp_name,
                        temp_identity,
                        overwrite,
                        initial_existing,
                        received: new_received,
                        expires_at_ms: now_ms.saturating_add(UPLOAD_TTL_MS),
                    },
                );
                return Ok(FileResult::Uploaded {
                    upload_id,
                    next_offset: new_received,
                    committed: false,
                    bytes: new_received,
                    sha256: None,
                    overwritten: false,
                });
            }
            let digest = sha256_hex(&data);
            if let Some(expected) = expected.as_deref()
                && digest != expected
            {
                return Err(FileError::DigestMismatch);
            }
            check_deadline(deadline)?;
            verify_parent_again(root, &relative, &parent, parent_identity, &target_name)?;
            verify_temp_entry(&parent, &temp_name, temp_identity)?;
            let fresh_existing = target_snapshot(&parent, &target_name)?;
            self.reject_reserved_identity(fresh_existing)?;
            if fresh_existing != initial_existing {
                if !overwrite && initial_existing.is_none() && fresh_existing.is_some() {
                    return Err(FileError::AlreadyExists);
                }
                return Err(FileError::IdentityChanged);
            }
            check_deadline(deadline)?;
            let backup = match initial_existing {
                Some(_) => Some(parent.backup_entry(&target_name).map_err(secure_error)?),
                None => None,
            };
            let overwritten = initial_existing.is_some();
            let commit_result = match initial_existing {
                None => parent.commit_exclusive(&temp_name, &target_name),
                Some(identity) => parent.commit_replace(&temp_name, &target_name, Some(identity)),
            };
            if let Err(error) = commit_result {
                if let Some(backup) = backup.as_deref() {
                    let _ = parent.remove_entry(backup);
                }
                return Err(secure_error(error));
            }
            guard.disarm();
            if let Err(error) =
                verify_parent_again(root, &relative, &parent, parent_identity, &target_name)
            {
                match backup.as_deref() {
                    Some(backup) => {
                        let _ = parent.restore_backup(backup, &target_name);
                    }
                    None => {
                        let _ = parent.remove_entry(&target_name);
                    }
                }
                return Err(error);
            }
            if let Some(backup) = backup.as_deref() {
                let _ = parent.remove_entry(backup);
            }
            Ok(FileResult::Uploaded {
                upload_id,
                next_offset: new_received,
                committed: true,
                bytes: new_received,
                sha256: Some(digest),
                overwritten,
            })
        }
    }

    /// 继续已有上传会话：校验父目录/临时文件身份，追加分块，结束块原子提交。
    #[allow(clippy::too_many_arguments)]
    fn upload_existing(
        &self,
        state: &mut UploadState,
        root: &GuestFileRoot,
        relative: &RelativePath,
        offset: u64,
        data: &[u8],
        finish: bool,
        expected: Option<&str>,
        now_ms: u64,
        deadline: Instant,
    ) -> Result<(FileResult, bool), FileError> {
        if offset != state.received {
            return Err(FileError::OffsetMismatch);
        }
        if state.received.saturating_add(data.len() as u64) > MAX_FILE_BYTES {
            return Err(FileError::TooLarge);
        }
        check_deadline(deadline)?;
        verify_parent_again(
            root,
            relative,
            &state.parent_dir,
            state.parent_identity,
            &state.target_name,
        )?;
        state
            .parent_dir
            .verify_identity(state.parent_identity)
            .map_err(secure_error)?;
        verify_temp_entry(&state.parent_dir, &state.temp_name, state.temp_identity)?;
        if !data.is_empty() {
            let (mut file, observed) = state
                .parent_dir
                .open_file_append(&state.temp_name)
                .map_err(secure_error)?;
            if observed != state.temp_identity {
                return Err(FileError::IdentityChanged);
            }
            reject_hard_linked_file(&file).map_err(hard_link_error)?;
            file.write_all(data).map_err(io_error)?;
            file.sync_all().map_err(io_error)?;
        }
        let new_received = state.received.saturating_add(data.len() as u64);
        state.received = new_received;
        state.expires_at_ms = now_ms.saturating_add(UPLOAD_TTL_MS);
        if !finish {
            return Ok((
                FileResult::Uploaded {
                    upload_id: state.upload_id,
                    next_offset: new_received,
                    committed: false,
                    bytes: new_received,
                    sha256: None,
                    overwritten: false,
                },
                false,
            ));
        }
        check_deadline(deadline)?;
        verify_temp_entry(&state.parent_dir, &state.temp_name, state.temp_identity)?;
        let (file, observed) = state
            .parent_dir
            .open_file_read(&state.temp_name)
            .map_err(secure_error)?;
        if observed != state.temp_identity {
            return Err(FileError::IdentityChanged);
        }
        reject_hard_linked_file(&file).map_err(hard_link_error)?;
        let (bytes, digest) = hash_file_handle(&file)?;
        drop(file);
        if bytes != new_received {
            return Err(FileError::InvalidState {
                reason: "upload temporary file length mismatch",
            });
        }
        if let Some(expected) = expected
            && digest != expected
        {
            return Err(FileError::DigestMismatch);
        }
        check_deadline(deadline)?;
        verify_parent_again(
            root,
            relative,
            &state.parent_dir,
            state.parent_identity,
            &state.target_name,
        )?;
        let fresh_existing = target_snapshot(&state.parent_dir, &state.target_name)?;
        // 即使路径经大小写/短名别名漏过，目标身份等于活跃临时文件也要拒绝。
        if fresh_existing == Some(state.temp_identity)
            || fresh_existing.is_some_and(|id| self.is_active_temp_identity(id))
        {
            return Err(FileError::PathRejected {
                reason: "reserved temporary name is not accessible",
            });
        }
        if fresh_existing != state.initial_existing {
            if !state.overwrite && state.initial_existing.is_none() && fresh_existing.is_some() {
                return Err(FileError::AlreadyExists);
            }
            return Err(FileError::IdentityChanged);
        }
        check_deadline(deadline)?;
        let backup = match state.initial_existing {
            Some(_) => Some(
                state
                    .parent_dir
                    .backup_entry(&state.target_name)
                    .map_err(secure_error)?,
            ),
            None => None,
        };
        let overwritten = state.initial_existing.is_some();
        let commit_result = match state.initial_existing {
            None => state
                .parent_dir
                .commit_exclusive(&state.temp_name, &state.target_name),
            Some(identity) => state.parent_dir.commit_replace(
                &state.temp_name,
                &state.target_name,
                Some(identity),
            ),
        };
        if let Err(error) = commit_result {
            if let Some(backup) = backup.as_deref() {
                let _ = state.parent_dir.remove_entry(backup);
            }
            return Err(secure_error(error));
        }
        if let Err(error) = verify_parent_again(
            root,
            relative,
            &state.parent_dir,
            state.parent_identity,
            &state.target_name,
        ) {
            match backup.as_deref() {
                Some(backup) => {
                    let _ = state.parent_dir.restore_backup(backup, &state.target_name);
                }
                None => {
                    let _ = state.parent_dir.remove_entry(&state.target_name);
                }
            }
            return Err(error);
        }
        if let Some(backup) = backup.as_deref() {
            let _ = state.parent_dir.remove_entry(backup);
        }
        Ok((
            FileResult::Uploaded {
                upload_id: state.upload_id,
                next_offset: new_received,
                committed: true,
                bytes: new_received,
                sha256: Some(digest),
                overwritten,
            },
            true,
        ))
    }

    /// 删除上传会话与临时文件；幂等。
    fn drop_upload(&mut self, upload_id: uuid::Uuid) {
        if let Some(upload) = self.uploads.remove(&upload_id) {
            let _ = upload.parent_dir.remove_entry(&upload.temp_name);
        }
    }

    /// 清理超过空闲期限的上传会话，保证撤销/断线后不长期保留临时内容。
    fn expire_uploads(&mut self, now_ms: u64) {
        let expired: Vec<uuid::Uuid> = self
            .uploads
            .iter()
            .filter(|(_, upload)| now_ms >= upload.expires_at_ms)
            .map(|(id, _)| *id)
            .collect();
        for upload_id in expired {
            self.drop_upload(upload_id);
        }
    }

    /// 同一授权根内移动普通文件；不跨根、不跟随链接、拒绝硬链接、默认不覆盖。
    fn move_file(
        &self,
        root_id: &str,
        from: &str,
        to: &str,
        overwrite: bool,
        deadline: Instant,
    ) -> Result<FileResult, FileError> {
        let root = self.authorized_root(root_id, true)?;
        let root = &root;
        let from = RelativePath::parse(from).map_err(crate::error::path_error)?;
        let to = RelativePath::parse(to).map_err(crate::error::path_error)?;
        if from == to {
            return Err(FileError::InvalidRequest {
                reason: "source and destination are the same path",
            });
        }
        check_deadline(deadline)?;
        let (source_parent, source_parent_identity, source_name) = open_parent_dir(root, &from)?;
        let (source_file, source_identity) = open_checked_file_in(&source_parent, &source_name)?;
        drop(source_file);
        self.reject_reserved_identity(Some(source_identity))?;
        let (target_parent, target_parent_identity, target_name) = open_parent_dir(root, &to)?;
        let existing = target_snapshot(&target_parent, &target_name)?;
        self.reject_reserved_identity(existing)?;
        if let Some(identity) = existing {
            if !overwrite {
                return Err(FileError::AlreadyExists);
            }
            if identity == source_identity {
                return Err(FileError::InvalidRequest {
                    reason: "source and destination are the same file",
                });
            }
        }
        check_deadline(deadline)?;
        verify_parent_again(
            root,
            &from,
            &source_parent,
            source_parent_identity,
            &source_name,
        )?;
        verify_parent_again(
            root,
            &to,
            &target_parent,
            target_parent_identity,
            &target_name,
        )?;
        let (fresh_source, fresh_source_identity) =
            open_checked_file_in(&source_parent, &source_name)?;
        if fresh_source_identity != source_identity {
            return Err(FileError::IdentityChanged);
        }
        drop(fresh_source);
        let fresh_existing = target_snapshot(&target_parent, &target_name)?;
        self.reject_reserved_identity(fresh_existing)?;
        if fresh_existing != existing {
            if !overwrite && existing.is_none() && fresh_existing.is_some() {
                return Err(FileError::AlreadyExists);
            }
            return Err(FileError::IdentityChanged);
        }
        check_deadline(deadline)?;
        let backup = match existing {
            Some(_) => Some(
                target_parent
                    .backup_entry(&target_name)
                    .map_err(secure_error)?,
            ),
            None => None,
        };
        if let Err(error) = target_parent.move_from(
            &source_parent,
            &source_name,
            &target_name,
            overwrite,
            source_identity,
            existing,
        ) {
            if let Some(backup) = backup.as_deref() {
                let _ = target_parent.remove_entry(backup);
            }
            return Err(secure_error(error));
        }
        // 提交后复核源/目标父目录仍属于授权根；若并发改名导致父目录移出
        // 根外，回滚文件到原位置并恢复目标旧内容。
        let post_check = verify_parent_again(
            root,
            &from,
            &source_parent,
            source_parent_identity,
            &source_name,
        )
        .and_then(|_| {
            verify_parent_again(
                root,
                &to,
                &target_parent,
                target_parent_identity,
                &target_name,
            )
        });
        if let Err(error) = post_check {
            // 把已移动的文件送回来源目录，再恢复目标旧文件（若有）。
            let _ = source_parent.move_from(
                &target_parent,
                &target_name,
                &source_name,
                false,
                source_identity,
                None,
            );
            if let Some(backup) = backup.as_deref() {
                let _ = target_parent.restore_backup(backup, &target_name);
            }
            return Err(error);
        }
        if let Some(backup) = backup.as_deref() {
            let _ = target_parent.remove_entry(backup);
        }
        root.verify()?;
        Ok(FileResult::Moved {
            overwritten: existing.is_some(),
        })
    }
}

impl Drop for GuestFileHost {
    /// 析构兜底：轮询循环的任何提前返回都不应留下未提交的临时文件。
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 检查局部操作的截止时间（单调时钟，不受宿主/来宾墙上时钟偏差影响）。
fn check_deadline(deadline: Instant) -> Result<(), FileError> {
    if Instant::now() >= deadline {
        Err(FileError::Timeout)
    } else {
        Ok(())
    }
}

/// 在父目录句柄内读取目标现状：普通文件身份或不存在；链接/硬链接拒绝。
fn target_snapshot(dir: &SecureDir, name: &str) -> Result<Option<PathIdentity>, FileError> {
    match open_checked_file_in(dir, name) {
        Ok((file, identity)) => {
            drop(file);
            Ok(Some(identity))
        }
        Err(FileError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// 提交前重新解析协议路径，确认父目录仍是打开时那个目录且最终名称未变。
fn verify_parent_again(
    root: &GuestFileRoot,
    relative: &RelativePath,
    held: &SecureDir,
    expected_identity: PathIdentity,
    target_name: &str,
) -> Result<(), FileError> {
    let (fresh, fresh_identity, fresh_name) = open_parent_dir(root, relative)?;
    if fresh_name != target_name || fresh_identity != expected_identity {
        return Err(FileError::IdentityChanged);
    }
    drop(fresh);
    held.verify_identity(expected_identity)
        .map_err(secure_error)?;
    Ok(())
}

/// 核对临时文件句柄身份与硬链接数。
fn verify_temp_entry(
    dir: &SecureDir,
    temp_name: &str,
    expected: PathIdentity,
) -> Result<(), FileError> {
    let (file, identity) = dir.open_file_read(temp_name).map_err(secure_error)?;
    if identity != expected {
        return Err(FileError::IdentityChanged);
    }
    reject_hard_linked_file(&file).map_err(hard_link_error)?;
    Ok(())
}

/// 未提交临时条目清理守卫；仅在提交成功后解除。
struct TempEntryGuard<'a> {
    dir: &'a SecureDir,
    name: Option<String>,
}

impl<'a> TempEntryGuard<'a> {
    /// 记录待清理的父目录句柄与单段名称。
    fn new(dir: &'a SecureDir, name: String) -> Self {
        Self {
            dir,
            name: Some(name),
        }
    }

    /// 提交成功后取消清理。
    fn disarm(&mut self) {
        self.name = None;
    }
}

impl Drop for TempEntryGuard<'_> {
    /// 失败路径删除自己创建的临时文件。
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            let _ = self.dir.remove_entry(&name);
        }
    }
}

/// 从句柄流式计算文件 SHA-256 与字节数；不加载整个文件到内存。
fn hash_file_handle(mut file: &File) -> Result<(u64, String), FileError> {
    let mut buffer = [0u8; 16 * 1024];
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    loop {
        let read = file.read(&mut buffer).map_err(io_error)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_FILE_BYTES {
            return Err(FileError::TooLarge);
        }
        hasher.update(&buffer[..read]);
    }
    Ok((total, crate::request::to_hex(&hasher.finalize())))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::request::FileActionKind;

    fn action(seq: u64, kind: FileActionKind) -> FileAction {
        FileAction {
            seq,
            operation: uuid::Uuid::new_v4(),
            timeout_ms: 5_000,
            kind,
        }
    }

    fn host_with_roots() -> (tempfile::TempDir, GuestFileHost) {
        let base = tempfile::Builder::new()
            .prefix("taovm-guest-files-")
            .tempdir()
            .unwrap();
        let root_dir = base.path().join("root");
        std::fs::create_dir(&root_dir).unwrap();
        let fence = FileFence::new(uuid::Uuid::from_u128(1), 1).unwrap();
        let roots =
            vec![GuestFileRoot::authorize("work", &root_dir, FileRootAccess::ReadWrite).unwrap()];
        (base, GuestFileHost::new(fence, roots).unwrap())
    }

    fn result_of(host: &mut GuestFileHost, action: &FileAction) -> Result<FileResult, String> {
        host.apply(action, 1_000);
        let poll = host.poll(1_001);
        match poll.ack {
            Some(FileAck::Rejected { code, .. }) => return Err(code),
            Some(FileAck::Applied { .. }) => {}
            None => return Err("missing ack".to_owned()),
        }
        match poll.event {
            Some(FileEvent::Result { result, .. }) => Ok(result),
            Some(FileEvent::Failed { code, .. }) => Err(code),
            None => Err("missing event".to_owned()),
        }
    }

    /// 写入/列举/读取/移动整条合成根路径可用，且读取摘要与内容一致。
    #[test]
    fn synthetic_root_list_write_read_move_round_trip() {
        // 合成根里先验证缺父目录拒绝，再建父目录走完整路径。
        let (_base, mut empty_host) = host_with_roots();
        let missing_parent = action(
            1,
            FileActionKind::Write {
                root: "work".to_owned(),
                path: "docs/note.txt".to_owned(),
                data_base64: encode_base64(b"hello guest"),
                overwrite: false,
                expected_sha256: Some(sha256_hex(b"hello guest")),
            },
        );
        assert_eq!(
            result_of(&mut empty_host, &missing_parent).unwrap_err(),
            codes::NOT_FOUND
        );
        let list_root = action(
            2,
            FileActionKind::List {
                root: "work".to_owned(),
                path: None,
            },
        );
        assert!(matches!(
            result_of(&mut empty_host, &list_root).unwrap(),
            FileResult::Listing { .. }
        ));
        let base = tempfile::Builder::new()
            .prefix("taovm-guest-files-flow-")
            .tempdir()
            .unwrap();
        let root_dir = base.path().join("root");
        std::fs::create_dir_all(root_dir.join("docs")).unwrap();
        let fence = FileFence::new(uuid::Uuid::from_u128(2), 1).unwrap();
        let mut host = GuestFileHost::new(
            fence,
            vec![GuestFileRoot::authorize("work", &root_dir, FileRootAccess::ReadWrite).unwrap()],
        )
        .unwrap();
        let write = action(
            1,
            FileActionKind::Write {
                root: "work".to_owned(),
                path: "docs/note.txt".to_owned(),
                data_base64: encode_base64(b"hello guest"),
                overwrite: false,
                expected_sha256: Some(sha256_hex(b"hello guest")),
            },
        );
        assert_eq!(
            result_of(&mut host, &write).unwrap(),
            FileResult::Written {
                bytes: 11,
                sha256: sha256_hex(b"hello guest"),
                overwritten: false,
            }
        );
        // 默认不覆盖。
        let conflict = action(
            2,
            FileActionKind::Write {
                root: "work".to_owned(),
                path: "docs/note.txt".to_owned(),
                data_base64: encode_base64(b"other"),
                overwrite: false,
                expected_sha256: None,
            },
        );
        assert_eq!(
            result_of(&mut host, &conflict).unwrap_err(),
            codes::ALREADY_EXISTS
        );
        // 显式覆盖成功。
        let overwrite = action(
            3,
            FileActionKind::Write {
                root: "work".to_owned(),
                path: "docs/note.txt".to_owned(),
                data_base64: encode_base64(b"new"),
                overwrite: true,
                expected_sha256: None,
            },
        );
        assert_eq!(
            result_of(&mut host, &overwrite).unwrap(),
            FileResult::Written {
                bytes: 3,
                sha256: sha256_hex(b"new"),
                overwritten: true,
            }
        );
        let read = action(
            4,
            FileActionKind::Read {
                root: "work".to_owned(),
                path: "docs/note.txt".to_owned(),
                offset: 0,
                max_bytes: 16,
            },
        );
        match result_of(&mut host, &read).unwrap() {
            FileResult::Read {
                next_offset,
                eof,
                size,
                chunk_sha256,
                data_base64,
                ..
            } => {
                assert_eq!(next_offset, 3);
                assert!(eof);
                assert_eq!(size, 3);
                assert_eq!(decode_chunk(&data_base64, 16).unwrap(), b"new");
                assert_eq!(chunk_sha256, sha256_hex(b"new"));
            }
            other => panic!("unexpected result: {other:?}"),
        }
        let moved = action(
            5,
            FileActionKind::Move {
                root: "work".to_owned(),
                from: "docs/note.txt".to_owned(),
                to: "docs/moved.txt".to_owned(),
                overwrite: false,
            },
        );
        assert_eq!(
            result_of(&mut host, &moved).unwrap(),
            FileResult::Moved { overwritten: false }
        );
        assert_eq!(
            std::fs::read(root_dir.join("docs/moved.txt")).unwrap(),
            b"new"
        );
        assert!(!root_dir.join("docs/note.txt").exists());
        let list = action(
            6,
            FileActionKind::List {
                root: "work".to_owned(),
                path: Some("docs".to_owned()),
            },
        );
        match result_of(&mut host, &list).unwrap() {
            FileResult::Listing { entries, .. } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].name, "moved.txt");
                assert_eq!(entries[0].kind, FileEntryKind::File);
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    /// 分块上传、摘要不符回滚、超时/断线清理临时文件。
    #[test]
    fn upload_chunks_are_atomic_and_cleanup_on_failure_and_shutdown() {
        let base = tempfile::Builder::new()
            .prefix("taovm-guest-files-upload-")
            .tempdir()
            .unwrap();
        let root_dir = base.path().join("root");
        std::fs::create_dir(&root_dir).unwrap();
        let fence = FileFence::new(uuid::Uuid::from_u128(3), 1).unwrap();
        let mut host = GuestFileHost::new(
            fence,
            vec![GuestFileRoot::authorize("work", &root_dir, FileRootAccess::ReadWrite).unwrap()],
        )
        .unwrap();
        let upload_id = uuid::Uuid::from_u128(0x55);
        let chunk1 = action(
            1,
            FileActionKind::UploadChunk {
                upload_id,
                root: "work".to_owned(),
                path: "big.bin".to_owned(),
                offset: 0,
                data_base64: encode_base64(b"abc"),
                finish: false,
                overwrite: false,
                expected_sha256: None,
            },
        );
        match result_of(&mut host, &chunk1).unwrap() {
            FileResult::Uploaded {
                next_offset,
                committed,
                ..
            } => {
                assert_eq!(next_offset, 3);
                assert!(!committed);
            }
            other => panic!("unexpected result: {other:?}"),
        }
        assert_eq!(host.active_uploads(), 1);
        assert!(
            !root_dir.join("big.bin").exists(),
            "partial upload is hidden"
        );
        let chunk2 = action(
            2,
            FileActionKind::UploadChunk {
                upload_id,
                root: "work".to_owned(),
                path: "big.bin".to_owned(),
                offset: 3,
                data_base64: encode_base64(b"def"),
                finish: true,
                overwrite: false,
                expected_sha256: Some(sha256_hex(b"abcdef")),
            },
        );
        match result_of(&mut host, &chunk2).unwrap() {
            FileResult::Uploaded {
                committed,
                bytes,
                sha256,
                ..
            } => {
                assert!(committed);
                assert_eq!(bytes, 6);
                assert_eq!(sha256.as_deref(), Some(sha256_hex(b"abcdef").as_str()));
            }
            other => panic!("unexpected result: {other:?}"),
        }
        assert_eq!(std::fs::read(root_dir.join("big.bin")).unwrap(), b"abcdef");
        assert_eq!(host.active_uploads(), 0);

        // 摘要不符：拒绝提交并删除临时文件。
        let bad_id = uuid::Uuid::from_u128(0x56);
        let start = action(
            3,
            FileActionKind::UploadChunk {
                upload_id: bad_id,
                root: "work".to_owned(),
                path: "bad.bin".to_owned(),
                offset: 0,
                data_base64: encode_base64(b"xyz"),
                finish: true,
                overwrite: false,
                expected_sha256: Some(sha256_hex(b"not-xyz")),
            },
        );
        assert_eq!(
            result_of(&mut host, &start).unwrap_err(),
            codes::DIGEST_MISMATCH
        );
        assert!(!root_dir.join("bad.bin").exists());
        assert_eq!(host.active_uploads(), 0);

        // 断线/析构清理未提交临时文件。
        let pending = action(
            4,
            FileActionKind::UploadChunk {
                upload_id: uuid::Uuid::from_u128(0x57),
                root: "work".to_owned(),
                path: "pending.bin".to_owned(),
                offset: 0,
                data_base64: encode_base64(b"part"),
                finish: false,
                overwrite: false,
                expected_sha256: None,
            },
        );
        result_of(&mut host, &pending).unwrap();
        assert_eq!(host.active_uploads(), 1);
        let before: Vec<std::path::PathBuf> = std::fs::read_dir(&root_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains(TEMP_UPLOAD_PREFIX))
            .collect();
        assert_eq!(before.len(), 1);
        host.rebind(FileFence::new(uuid::Uuid::from_u128(4), 1).unwrap());
        assert_eq!(host.active_uploads(), 0);
        assert!(
            !before[0].exists(),
            "rebind must remove uncommitted upload temp files"
        );
    }

    /// 越界、符号链接、硬链接与只读根都被拒绝，且不会写出根外内容。
    #[test]
    fn traversal_links_hardlinks_and_readonly_are_rejected() {
        let base = tempfile::Builder::new()
            .prefix("taovm-guest-files-safe-")
            .tempdir()
            .unwrap();
        let root_dir = base.path().join("root");
        std::fs::create_dir(&root_dir).unwrap();
        std::fs::write(root_dir.join("plain.txt"), b"ok").unwrap();
        let outside = base.path().join("outside.txt");
        std::fs::write(&outside, b"secret").unwrap();
        let link = root_dir.join("link.txt");
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_file(&outside, &link);
        #[cfg(not(windows))]
        let created = std::os::unix::fs::symlink(&outside, &link);
        let fence = FileFence::new(uuid::Uuid::from_u128(5), 1).unwrap();
        let root = GuestFileRoot::authorize("work", &root_dir, FileRootAccess::ReadWrite).unwrap();
        let read_only =
            GuestFileRoot::authorize("ro", &root_dir, FileRootAccess::ReadOnly).unwrap();
        let mut host = GuestFileHost::new(fence, vec![root, read_only]).unwrap();

        let traversal = action(
            1,
            FileActionKind::Read {
                root: "work".to_owned(),
                path: "../outside.txt".to_owned(),
                offset: 0,
                max_bytes: 16,
            },
        );
        assert_eq!(
            result_of(&mut host, &traversal).unwrap_err(),
            codes::PATH_REJECTED
        );
        if created.is_ok() {
            let read_link = action(
                2,
                FileActionKind::Read {
                    root: "work".to_owned(),
                    path: "link.txt".to_owned(),
                    offset: 0,
                    max_bytes: 16,
                },
            );
            assert_eq!(
                result_of(&mut host, &read_link).unwrap_err(),
                codes::LINK_REJECTED
            );
        }
        let read_only_write = action(
            3,
            FileActionKind::Write {
                root: "ro".to_owned(),
                path: "new.txt".to_owned(),
                data_base64: encode_base64(b"x"),
                overwrite: false,
                expected_sha256: None,
            },
        );
        assert_eq!(
            result_of(&mut host, &read_only_write).unwrap_err(),
            codes::ROOT_READ_ONLY
        );
        // 硬链接夹具：存在时访问必须拒绝。
        let hard = root_dir.join("hard.txt");
        if std::fs::hard_link(root_dir.join("plain.txt"), &hard).is_ok() {
            let read_hard = action(
                4,
                FileActionKind::Read {
                    root: "work".to_owned(),
                    path: "hard.txt".to_owned(),
                    offset: 0,
                    max_bytes: 16,
                },
            );
            assert_eq!(
                result_of(&mut host, &read_hard).unwrap_err(),
                codes::HARD_LINK_REJECTED
            );
        }
        let unknown_root = action(
            5,
            FileActionKind::List {
                root: "missing".to_owned(),
                path: None,
            },
        );
        assert_eq!(
            result_of(&mut host, &unknown_root).unwrap_err(),
            codes::ROOT_DENIED
        );
    }

    /// 未提交临时文件对公开列举/读取/移动不可见且路径拒绝；父目录被替换后提交拒绝。
    #[test]
    fn temporary_prefix_hidden_and_parent_replacement_rejected() {
        let base = tempfile::Builder::new()
            .prefix("taovm-guest-files-hidden-")
            .tempdir()
            .unwrap();
        let root_dir = base.path().join("root");
        std::fs::create_dir_all(root_dir.join("docs")).unwrap();
        let fence = FileFence::new(uuid::Uuid::from_u128(6), 1).unwrap();
        let mut host = GuestFileHost::new(
            fence,
            vec![GuestFileRoot::authorize("work", &root_dir, FileRootAccess::ReadWrite).unwrap()],
        )
        .unwrap();
        let upload_id = uuid::Uuid::from_u128(0x66);
        let start = action(
            1,
            FileActionKind::UploadChunk {
                upload_id,
                root: "work".to_owned(),
                path: "docs/after.txt".to_owned(),
                offset: 0,
                data_base64: encode_base64(b"secret-part"),
                finish: false,
                overwrite: false,
                expected_sha256: None,
            },
        );
        result_of(&mut host, &start).unwrap();
        let list = action(
            2,
            FileActionKind::List {
                root: "work".to_owned(),
                path: Some("docs".to_owned()),
            },
        );
        match result_of(&mut host, &list).unwrap() {
            FileResult::Listing { entries, .. } => {
                assert!(
                    entries
                        .iter()
                        .all(|entry| !entry.name.starts_with(TEMP_UPLOAD_PREFIX))
                );
            }
            other => panic!("unexpected list: {other:?}"),
        }
        let temp_name = format!("{TEMP_UPLOAD_PREFIX}{upload_id}.tmp");
        // 大小写不敏感卷上的大写别名及 Windows 8.3 短名形状都必须拒绝。
        let alias_temp_name = temp_name.to_ascii_uppercase();
        for (seq, kind) in [
            (
                3,
                FileActionKind::Read {
                    root: "work".to_owned(),
                    path: format!("docs/{temp_name}"),
                    offset: 0,
                    max_bytes: 16,
                },
            ),
            (
                4,
                FileActionKind::Move {
                    root: "work".to_owned(),
                    from: format!("docs/{temp_name}"),
                    to: "docs/published.txt".to_owned(),
                    overwrite: false,
                },
            ),
            (
                5,
                FileActionKind::Read {
                    root: "work".to_owned(),
                    path: format!("docs/{alias_temp_name}"),
                    offset: 0,
                    max_bytes: 16,
                },
            ),
            (
                6,
                FileActionKind::Move {
                    root: "work".to_owned(),
                    from: "docs/TAOVM-~1.TMP".to_owned(),
                    to: "docs/published.txt".to_owned(),
                    overwrite: false,
                },
            ),
        ] {
            let denied = action(seq, kind);
            assert_eq!(
                result_of(&mut host, &denied).unwrap_err(),
                codes::PATH_REJECTED
            );
        }
        // 列举也隐藏大小写别名的保留临时项（直接放一个同规则名称的普通项）。
        std::fs::write(root_dir.join("docs/.TAOVM-UPLOAD-ALIAS.TMP"), b"x").unwrap();
        let list = action(
            7,
            FileActionKind::List {
                root: "work".to_owned(),
                path: Some("docs".to_owned()),
            },
        );
        match result_of(&mut host, &list).unwrap() {
            FileResult::Listing { entries, .. } => assert!(entries.iter().all(|entry| {
                !entry
                    .name
                    .to_ascii_lowercase()
                    .starts_with(TEMP_UPLOAD_PREFIX)
            })),
            other => panic!("unexpected list: {other:?}"),
        }
        let _ = std::fs::remove_file(root_dir.join("docs/.TAOVM-UPLOAD-ALIAS.TMP"));

        // 父目录在解析后被替换成根外目录：提交前的路径复核必须拒绝。
        let root = GuestFileRoot::authorize("work", &root_dir, FileRootAccess::ReadWrite).unwrap();
        let relative = RelativePath::parse("docs/after.txt").unwrap();
        let (parent, parent_identity, target_name) = open_parent_dir(&root, &relative).unwrap();
        let moved = base.path().join("moved-docs");
        std::fs::rename(root_dir.join("docs"), &moved).unwrap();
        let outside = base.path().join("outside-docs");
        std::fs::create_dir(&outside).unwrap();
        #[cfg(windows)]
        let link_created = std::os::windows::fs::symlink_dir(&outside, root_dir.join("docs"));
        #[cfg(not(windows))]
        let link_created = std::os::unix::fs::symlink(&outside, root_dir.join("docs"));
        if link_created.is_ok() {
            let error =
                verify_parent_again(&root, &relative, &parent, parent_identity, &target_name)
                    .unwrap_err();
            assert!(
                matches!(
                    error,
                    FileError::LinkRejected
                        | FileError::IdentityChanged
                        | FileError::RootDenied { .. }
                ),
                "unexpected error: {error:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// 重连换围栏后动作序号复位：新宿主从 1 开始的合法动作必须被接受。
    #[test]
    fn rebind_resets_action_sequence_for_new_fence() {
        let (base, mut host) = host_with_roots();
        let root_dir = base.path().join("root");
        let first = action(
            1,
            FileActionKind::Write {
                root: "work".to_owned(),
                path: "first.txt".to_owned(),
                data_base64: encode_base64(b"one"),
                overwrite: false,
                expected_sha256: None,
            },
        );
        result_of(&mut host, &first).unwrap();
        host.rebind(FileFence::new(uuid::Uuid::from_u128(99), 1).unwrap());
        let next = action(
            1,
            FileActionKind::Write {
                root: "work".to_owned(),
                path: "second.txt".to_owned(),
                data_base64: encode_base64(b"two"),
                overwrite: false,
                expected_sha256: None,
            },
        );
        result_of(&mut host, &next).unwrap();
        assert_eq!(std::fs::read(root_dir.join("second.txt")).unwrap(), b"two");
    }

    /// 重复动作序号被拒绝，不能再次写入；超时为 0 也不落地。
    #[test]
    fn replay_and_expired_actions_are_rejected() {
        let (base, mut host) = host_with_roots();
        let root_dir = base.path().join("root");
        std::fs::create_dir_all(root_dir.join("docs")).unwrap();
        let write = action(
            1,
            FileActionKind::Write {
                root: "work".to_owned(),
                path: "docs/replay.txt".to_owned(),
                data_base64: encode_base64(b"one"),
                overwrite: true,
                expected_sha256: None,
            },
        );
        result_of(&mut host, &write).unwrap();
        // 同一动作序号重放必须拒绝，不覆盖内容。
        let mut replay = write.clone();
        replay.kind = FileActionKind::Write {
            root: "work".to_owned(),
            path: "docs/replay.txt".to_owned(),
            data_base64: encode_base64(b"two"),
            overwrite: true,
            expected_sha256: None,
        };
        assert_eq!(
            result_of(&mut host, &replay).unwrap_err(),
            codes::INVALID_STATE
        );
        assert_eq!(
            std::fs::read(root_dir.join("docs/replay.txt")).unwrap(),
            b"one"
        );
        // 动作超时为 0：拒绝且不创建目标。
        let expired = FileAction {
            seq: 2,
            operation: uuid::Uuid::new_v4(),
            timeout_ms: 0,
            kind: FileActionKind::Write {
                root: "work".to_owned(),
                path: "docs/expired.txt".to_owned(),
                data_base64: encode_base64(b"x"),
                overwrite: false,
                expected_sha256: None,
            },
        };
        assert_eq!(result_of(&mut host, &expired).unwrap_err(), codes::TIMEOUT);
        assert!(!root_dir.join("docs/expired.txt").exists());
    }
}
