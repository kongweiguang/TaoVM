// @author kongweiguang
//! 宿主侧来宾文件适配器：把 P12 已认证会话接到文件规则层。
//!
//! **它不读写文件系统。** 宿主只做三件事：在 `on_open` 绑定围栏、把
//! `guest_file_poll` 交给 [`FilePlane`] 并把动作写回、给应用层提供同步的
//! 受理/等待/撤销入口。真实文件 I/O 只存在于来宾工具的 `GuestFileHost`；
//! 本模块源码断言测试固定这条约束。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use guest_protocol::application::{DataHandler, SessionDataContext};
use guest_protocol::error::ProtocolError;
use guest_protocol::wire::unix_ms_now;
use serde_json::Value;
use taovm_guest_files::{
    FileDirective, FileError, FileFence, FileOperationState, FileOperationView, FilePlane,
    FilePlaneSnapshot, FilePoll, FileRequest, FileResult, MAX_TIMEOUT_MS, decode_poll,
    is_file_frame,
};
use uuid::Uuid;

use crate::{GuestHostError, lock};

/// 文件面配置。只要配置了这个结构，宿主就在能力协商里声明 `guest_files`；
/// 它不包含也不接受任何来宾根路径，根由来宾本地配置显式授权。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileSettings;

impl FileSettings {
    /// 使用默认限额与超时。
    pub fn new() -> Self {
        Self
    }
}

/// 最近一次文件面失败（供状态与诊断；不进入协议帧）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFailureView {
    /// 稳定原因码。
    pub code: String,
    /// 面向用户的下一步动作。
    pub action: String,
    /// 发生时间。
    pub at_unix_ms: u64,
}

/// 文件面状态快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStatusView {
    /// 是否配置了文件面。
    pub enabled: bool,
    /// 是否已绑定已认证会话。
    pub connected: bool,
    /// 当前绑定围栏。
    pub fence: Option<FileFence>,
    /// 排队操作数。
    pub queued: usize,
    /// 未终局操作数。
    pub live: usize,
    /// 最近一次失败。
    pub last_error: Option<FileFailureView>,
}

/// 宿主侧文件操作面句柄；可在通道处理器、连接线程与服务层之间共享。
#[derive(Clone)]
pub struct HostFilePlane {
    state: Arc<Mutex<FilePlane>>,
    failure: Arc<Mutex<Option<FileFailureView>>>,
}

impl HostFilePlane {
    /// 创建空文件面；不读写文件系统。
    pub fn new(_settings: FileSettings) -> Self {
        Self {
            state: Arc::new(Mutex::new(FilePlane::new())),
            failure: Arc::new(Mutex::new(None)),
        }
    }

    /// 纯只读状态快照；与 `status` 相同字段，但不调用 `tick`，不推进操作超时/终止状态。
    pub fn status_read_only(&self) -> FileStatusView {
        let state = lock(&self.state);
        let snapshot: FilePlaneSnapshot = state.snapshot();
        FileStatusView {
            enabled: true,
            connected: snapshot.fence.is_some(),
            fence: snapshot.fence,
            queued: snapshot.queued,
            live: snapshot.live,
            last_error: lock(&self.failure).clone(),
        }
    }

    /// 状态快照；读取前先收敛超时。
    pub fn status(&self) -> FileStatusView {
        let now = unix_ms_now();
        let mut state = lock(&self.state);
        state.tick(now);
        let snapshot: FilePlaneSnapshot = state.snapshot();
        FileStatusView {
            enabled: true,
            connected: snapshot.fence.is_some(),
            fence: snapshot.fence,
            queued: snapshot.queued,
            live: snapshot.live,
            last_error: lock(&self.failure).clone(),
        }
    }

    /// 提交一个操作；只受理入队，不等待执行。
    pub fn submit(
        &self,
        owner: &str,
        request: FileRequest,
        timeout_ms: Option<u64>,
    ) -> Result<FileOperationView, GuestHostError> {
        let now = unix_ms_now();
        let mut state = lock(&self.state);
        state
            .submit(owner, request, timeout_ms, now)
            .map_err(|error| self.reject(&error))
    }

    /// 读取单个操作视图。
    pub fn operation(&self, operation: Uuid) -> Option<FileOperationView> {
        let now = unix_ms_now();
        let mut state = lock(&self.state);
        state.tick(now);
        state.operation(operation)
    }

    /// 同步执行一个操作：等待来宾轮询完成，超时/撤销返回稳定错误。
    ///
    /// 只阻塞调用线程（控制请求线程），不阻塞通道轮询；每个等待切片重新检查
    /// 操作终态，超时由规则层统一收敛，避免调用方拿半成品当结果。
    pub fn execute(
        &self,
        owner: &str,
        request: FileRequest,
        timeout_ms: Option<u64>,
    ) -> Result<FileResult, GuestHostError> {
        self.execute_with_cancel(owner, request, timeout_ms, None)
    }

    /// 带请求/撤销取消标志的同步执行。
    ///
    /// 等价于 [`Self::submit_with_cancel`] 后调用 [`Self::wait_for_cancel`]；保留给
    /// 只需一次调用的调用方，内部同样把短提交与阻塞等待分开。
    pub fn execute_with_cancel(
        &self,
        owner: &str,
        request: FileRequest,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<FileResult, GuestHostError> {
        let view = self.submit_with_cancel(owner, request, timeout_ms, cancel)?;
        self.wait_for_cancel(view.operation, timeout_ms, cancel)
    }

    /// 校验超时并按协议队列入队；只做短提交，不等待来宾轮询。
    ///
    /// 控制面策略闸门需要在复核后迅速释放，因此把这一阶段独立出来；取消标志
    /// 在入队前预检，避免策略事件已经发生后仍创建新操作。
    pub fn submit_with_cancel(
        &self,
        owner: &str,
        request: FileRequest,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<FileOperationView, GuestHostError> {
        let timeout = normalize_timeout(timeout_ms)?;
        if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(GuestHostError::file_rejected(
                taovm_guest_files::codes::CANCELLED,
            ));
        }
        self.submit(owner, request, Some(timeout))
    }

    /// 在锁外等待一个已提交操作完成；可被请求取消、撤销/禁用/接管或超时收敛。
    ///
    /// 为什么把等待独立：单次等待上限是请求超时 + 2 秒，默认 15 秒、最大 60 秒；
    /// 策略闸门只能在提交前复核与短提交期间持有，不能跨这段阻塞等待，否则
    /// disable/revoke/takeover 会被慢来宾轮询拖住。等待阶段每 10ms 检查取消标志，
    /// 已派发目标变更被取消时保留规则层的 `file_outcome_unknown`，不伪装成未发生。
    pub fn wait_for_cancel(
        &self,
        operation: Uuid,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<FileResult, GuestHostError> {
        let timeout = normalize_timeout(timeout_ms)?;
        let wait_limit = timeout.saturating_add(2_000);
        let started = unix_ms_now();
        loop {
            let now = unix_ms_now();
            let mut state = lock(&self.state);
            state.tick(now);
            let Some(current) = state.operation(operation) else {
                return Err(GuestHostError::file_rejected(
                    taovm_guest_files::codes::INVALID_STATE,
                ));
            };
            if current.state.is_terminal() {
                drop(state);
                return match current.state {
                    FileOperationState::Completed => current.result.ok_or_else(|| {
                        GuestHostError::file_rejected(taovm_guest_files::codes::INVALID_STATE)
                    }),
                    _ => Err(GuestHostError::file_rejected(
                        current
                            .code
                            .as_deref()
                            .unwrap_or(taovm_guest_files::codes::INVALID_STATE),
                    )),
                };
            }
            if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                let cancelled = state.cancel(operation, now);
                let code = cancelled
                    .and_then(|view| view.code)
                    .unwrap_or_else(|| taovm_guest_files::codes::CANCELLED.to_owned());
                drop(state);
                return Err(GuestHostError::file_rejected(&code));
            }
            if now.saturating_sub(started) >= wait_limit {
                let cancelled = state.cancel(operation, now);
                let code = cancelled.and_then(|view| view.code);
                drop(state);
                return Err(GuestHostError::file_rejected(
                    code.as_deref().unwrap_or(taovm_guest_files::codes::TIMEOUT),
                ));
            }
            drop(state);
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// 停止指定客户端（`None` 全部）的活跃操作；不置“已接管”阻断态。
    pub fn stop_client(&self, client: Option<&str>) -> usize {
        lock(&self.state).stop_client(client, unix_ms_now())
    }

    /// 来宾轮询：由连接处理器调用；错误映射为 `file_rejected`。
    fn poll(&self, poll: &FilePoll) -> Result<FileDirective, FileError> {
        lock(&self.state).poll(poll, unix_ms_now())
    }

    /// 绑定已认证围栏。
    fn bind(&self, fence: FileFence) -> Result<(), FileError> {
        lock(&self.state).bind(fence, unix_ms_now()).map(|_| ())
    }

    /// 解绑本连接绑定过的围栏。
    fn unbind(&self, fence: FileFence) {
        let mut state = lock(&self.state);
        if state.fence() == Some(fence) {
            state.unbind(unix_ms_now());
        }
    }

    /// 把规则层错误映射成服务错误，并只把真正的失败记为最近错误。
    fn reject(&self, error: &FileError) -> GuestHostError {
        if !error.is_stale_rejection() {
            *lock(&self.failure) = Some(FileFailureView {
                code: error.code().to_owned(),
                action: error.user_action().to_owned(),
                at_unix_ms: unix_ms_now(),
            });
        }
        if matches!(error, FileError::NotConnected) {
            GuestHostError::file_not_connected()
        } else {
            GuestHostError::file_rejected(error.code()).with_hint(error.user_action())
        }
    }

    /// 记录协议层失败（例如非法轮询帧）。
    fn record_failure(&self, error: &FileError) {
        *lock(&self.failure) = Some(FileFailureView {
            code: error.code().to_owned(),
            action: error.user_action().to_owned(),
            at_unix_ms: unix_ms_now(),
        });
    }

    /// 记录“来宾未协商文件能力”，不关闭会话。
    fn record_missing_capability(&self) {
        *lock(&self.failure) = Some(FileFailureView {
            code: taovm_guest_files::codes::CAPABILITY_MISSING.to_owned(),
            action: "在来宾 Tools 配置 files 节并重新连接；未协商时不接受文件帧".to_owned(),
            at_unix_ms: unix_ms_now(),
        });
    }
}

/// 短提交返回的等待票面：实际持有原文件面、原操作 id 与所属机器。
///
/// 为什么不只用 `(machine, operation)` 重新查当前通道：短提交与等待之间通道可能
/// 停止或重建；重新查找会落到新通道的文件面而丢失旧操作，或误报未连接。把
/// 原文件面直接放进票面，等待与提交天然使用同一会话隔离的对象，也不需要在每次
/// 提交时维护/清理全局表；机器 id 用于等待时拒绝跨机混用。
#[derive(Clone)]
pub struct FileWaitTicket {
    pub(crate) machine: Uuid,
    pub(crate) operation: Uuid,
    pub(crate) plane: HostFilePlane,
}

impl std::fmt::Debug for FileWaitTicket {
    /// 只展示机器与操作标识，不暴露内部文件面状态。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileWaitTicket")
            .field("machine", &self.machine)
            .field("operation", &self.operation)
            .finish_non_exhaustive()
    }
}

/// 规范化文件操作超时；与规则层同一范围，非法值在提交/等待前明确拒绝。
fn normalize_timeout(timeout_ms: Option<u64>) -> Result<u64, GuestHostError> {
    let timeout = timeout_ms.unwrap_or(taovm_guest_files::DEFAULT_TIMEOUT_MS);
    if timeout == 0 || timeout > MAX_TIMEOUT_MS {
        return Err(GuestHostError::file_rejected(
            taovm_guest_files::codes::INVALID_REQUEST,
        ));
    }
    Ok(timeout)
}

/// 判断应用数据载荷是否属于来宾文件面（按 `guest_file_` 前缀）。
pub fn is_file_payload(payload: &Value) -> bool {
    is_file_frame(payload)
}

/// 单条连接上的文件面处理器；只处理 `guest_file_*` 帧。
pub struct HostFileHandler {
    plane: HostFilePlane,
    bound: Option<FileFence>,
    capability_missing: bool,
}

impl HostFileHandler {
    /// 用共享操作面创建。
    pub fn new(plane: HostFilePlane) -> Self {
        Self {
            plane,
            bound: None,
            capability_missing: false,
        }
    }
}

impl DataHandler for HostFileHandler {
    /// 对端未协商 `guest_files` 时不绑定也不关闭会话，文本/共享/命令继续可用。
    fn on_open(&mut self, context: &SessionDataContext) -> Result<(), ProtocolError> {
        if !context
            .capabilities
            .iter()
            .any(|name| name == guest_protocol::capability::Capability::GuestFiles.as_str())
        {
            self.capability_missing = true;
            self.plane.record_missing_capability();
            return Ok(());
        }
        let fence = FileFence::new(context.session_id, context.host_generation).map_err(|_| {
            ProtocolError::ProtocolViolation {
                reason: "guest file session fence is not usable",
            }
        })?;
        if self.plane.bind(fence).is_err() {
            return Err(ProtocolError::ProtocolViolation {
                reason: "guest file session binding rejected",
            });
        }
        self.bound = Some(fence);
        Ok(())
    }

    /// 分发轮询；拒绝以应答稳定码返回，不关闭整条 TLS 会话。
    fn on_data(&mut self, payload: &Value) -> Result<Option<Value>, ProtocolError> {
        let Some(request) = decode_poll(payload) else {
            return reply(FileDirective::FileError {
                code: taovm_guest_files::codes::INVALID_REQUEST.to_owned(),
            });
        };
        if self.capability_missing {
            return reply(FileDirective::FileError {
                code: taovm_guest_files::codes::CAPABILITY_MISSING.to_owned(),
            });
        }
        if self.bound.is_none() {
            return reply(FileDirective::FileError {
                code: taovm_guest_files::codes::NOT_CONNECTED.to_owned(),
            });
        }
        let directive = match self.plane.poll(&request) {
            Ok(directive) => directive,
            Err(error) => {
                self.plane.record_failure(&error);
                FileDirective::FileError {
                    code: error.code().to_owned(),
                }
            }
        };
        reply(directive)
    }

    /// 只解绑本连接绑定过的围栏；辅助连接关闭不影响当前会话。
    fn on_close(&mut self) {
        if let Some(bound) = self.bound.take() {
            self.plane.unbind(bound);
        }
    }
}

/// 把应答序列化成帧；序列化失败按协议错误关闭（内部不一致）。
fn reply(directive: FileDirective) -> Result<Option<Value>, ProtocolError> {
    serde_json::to_value(directive)
        .map(Some)
        .map_err(|_| ProtocolError::FrameInvalid {
            reason: "guest file reply serialization failed",
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    /// 只认 `guest_file_` 前缀；既有 `file_offer`、`exec_` 与文本帧不受影响。
    #[test]
    fn routing_only_claims_guest_file_frames() {
        assert!(is_file_payload(&json!({"type": "guest_file_poll"})));
        assert!(!is_file_payload(&json!({"type": "exec_poll"})));
        assert!(!is_file_payload(&json!({"type": "file_offer"})));
        assert!(!is_file_payload(&json!({"type": "poll"})));
        assert!(!is_file_payload(&json!("guest_file_poll")));
    }

    /// 未绑定时提交返回明确的未连接错误，不产生假队列。
    #[test]
    fn submit_requires_an_authenticated_session() {
        let plane = HostFilePlane::new(FileSettings::new());
        let error = plane
            .submit(
                "client-a",
                FileRequest::List {
                    root: "work".to_owned(),
                    path: None,
                },
                None,
            )
            .unwrap_err();
        assert_eq!(error.code(), "file_not_connected");
        assert!(!plane.status().connected);
    }

    /// 宿主适配器源码里不能出现文件读写入口：它只排队，不碰来宾文件系统。
    #[test]
    fn host_file_adapter_never_reads_or_writes_files() {
        let source = include_str!("files.rs");
        // 运行期拼接探测词，避免测试自己的字面量让断言永远为真。
        let fs = format!("std::{}", "fs");
        let host_type = format!("taovm_guest_files::{}", "GuestFileHost");
        for forbidden in [
            format!("{fs}::read"),
            format!("{fs}::write"),
            format!("{fs}::File"),
            format!("{}{}", "Open", "Options"),
            host_type,
        ] {
            assert!(
                !source.contains(&forbidden),
                "host file adapter must not contain {forbidden}"
            );
        }
    }

    /// 未绑定处理器关闭时不能解绑当前会话。
    #[test]
    fn closing_unbound_handler_keeps_current_session() {
        let plane = HostFilePlane::new(FileSettings::new());
        let fence = FileFence::new(Uuid::from_u128(7), 2).unwrap();
        plane.bind(fence).unwrap();
        let mut handler = HostFileHandler::new(plane.clone());
        handler.on_close();
        assert_eq!(lock(&plane.state).fence(), Some(fence));
    }

    /// 请求取消会中断等待中的文件读取，并返回可区分的取消错误。
    #[test]
    fn execute_with_cancel_stops_queued_read_promptly() {
        let plane = HostFilePlane::new(FileSettings::new());
        let fence = FileFence::new(Uuid::from_u128(8), 1).unwrap();
        lock(&plane.state).bind(fence, unix_ms_now()).unwrap();
        let flag = Arc::new(AtomicBool::new(false));
        let worker_plane = plane.clone();
        let worker_flag = Arc::clone(&flag);
        let handle = thread::spawn(move || {
            worker_plane.execute_with_cancel(
                "client-a",
                FileRequest::Read {
                    root: "work".to_owned(),
                    path: "a.bin".to_owned(),
                    offset: 0,
                    max_bytes: 8,
                },
                Some(5_000),
                Some(worker_flag.as_ref()),
            )
        });
        for _ in 0..100 {
            if lock(&plane.state).snapshot().live > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        flag.store(true, Ordering::SeqCst);
        let error = handle.join().unwrap().unwrap_err();
        assert!(
            error.message().contains("file_cancelled"),
            "{}",
            error.message()
        );
        assert_eq!(lock(&plane.state).snapshot().live, 0);
    }

    /// 连接关闭/会话换代时已派发写入仍可能已提交，必须返回结果不确定。
    #[test]
    fn closing_connection_reports_dispatched_write_as_outcome_unknown() {
        let plane = HostFilePlane::new(FileSettings::new());
        let fence = FileFence::new(Uuid::from_u128(19), 1).unwrap();
        let now = unix_ms_now();
        lock(&plane.state).bind(fence, now).unwrap();
        let mut handler = HostFileHandler::new(plane.clone());
        handler.bound = Some(fence);
        let view = plane
            .submit(
                "client-a",
                FileRequest::Write {
                    root: "work".to_owned(),
                    path: "disconnect.txt".to_owned(),
                    data: b"x".to_vec(),
                    overwrite: false,
                    sha256: None,
                },
                Some(5_000),
            )
            .unwrap();
        let directive = lock(&plane.state)
            .poll(
                &FilePoll {
                    fence,
                    ack: None,
                    event: None,
                },
                now + 1,
            )
            .unwrap();
        assert!(matches!(directive, FileDirective::FileAction { .. }));
        handler.on_close();
        let view = plane.operation(view.operation).unwrap();
        assert_eq!(view.state, FileOperationState::Uncertain);
        assert_eq!(
            view.code.as_deref(),
            Some(taovm_guest_files::codes::OUTCOME_UNKNOWN)
        );
    }

    /// 已派发的目标变更超时返回结果不确定，而不是可重试的 file_timeout。
    #[test]
    fn dispatched_write_timeout_is_reported_as_outcome_unknown() {
        let plane = HostFilePlane::new(FileSettings::new());
        let fence = FileFence::new(Uuid::from_u128(9), 1).unwrap();
        let now = unix_ms_now();
        lock(&plane.state).bind(fence, now).unwrap();
        let view = plane
            .submit(
                "client-a",
                FileRequest::Write {
                    root: "work".to_owned(),
                    path: "a.txt".to_owned(),
                    data: b"x".to_vec(),
                    overwrite: false,
                    sha256: None,
                },
                Some(20),
            )
            .unwrap();
        let directive = lock(&plane.state)
            .poll(
                &FilePoll {
                    fence,
                    ack: None,
                    event: None,
                },
                now + 1,
            )
            .unwrap();
        assert!(matches!(directive, FileDirective::FileAction { .. }));
        thread::sleep(Duration::from_millis(30));
        let view = plane.operation(view.operation).unwrap();
        assert_eq!(view.state, FileOperationState::Uncertain);
        assert_eq!(
            view.code.as_deref(),
            Some(taovm_guest_files::codes::OUTCOME_UNKNOWN)
        );
    }
}
