// @author kongweiguang

//! 纯内存 Tools 夹具：不启动进程、不访问网络，也不操作系统服务。
use super::*;

#[derive(Default)]
pub(super) struct State {
    running: bool,
    configured: bool,
    switch_unreadable: bool,
    keep_config: bool,
    denied: bool,
    failed: bool,
    missing: bool,
    takeover: bool,
    unknown_probe: bool,
    after_change: Option<&'static str>,
    external_listener: bool,
    commands: Vec<RemoteLoginCommand>,
    file_data: Vec<u8>,
    outputs: BTreeMap<String, Vec<GuestExecOutputChunk>>,
}

/// 生成有实际终态的模拟终端，避免把已受理误判为执行成功。
fn terminal(
    command: RemoteLoginCommand,
    phase: GuestExecPhase,
    exit: Option<i32>,
    code: Option<&str>,
    n: usize,
) -> GuestExecTerminal {
    GuestExecTerminal {
        terminal: n.to_string(),
        session_id: "simulated".into(),
        host_generation: 1,
        owner: Some("client".into()),
        program: command.program().into(),
        args: command.args().iter().map(|s| (*s).into()).collect(),
        cwd: None,
        label: None,
        mode: GuestExecMode::OneShot,
        phase,
        code: code.map(str::to_owned),
        exit_code: exit,
        created_at: Timestamp::from_millis(1),
        started_at: Some(Timestamp::from_millis(1)),
        ended_at: Some(Timestamp::from_millis(2)),
        deadline_at: None,
        stdout_bytes: 0,
        stderr_bytes: 0,
        truncated: false,
        encoding_recovered: false,
    }
}

/// 模拟配对会话的固定命令、拒绝和执行结果；不调用真实程序。
pub(super) fn submit(
    remote: &Mutex<Option<State>>,
    command: RemoteLoginCommand,
) -> Result<GuestExecTerminal, GuestChannelError> {
    let mut guard = remote.lock().unwrap();
    let state = guard.as_mut().ok_or_else(exec_port_unavailable)?;
    if state.takeover {
        return Err(GuestChannelError::new(
            "exec_rejected",
            "exec_user_takeover",
        ));
    }
    state.commands.push(command);
    let n = state.commands.len();
    let mut phase = GuestExecPhase::Exited;
    let mut code = None;
    let mut exit = Some(0);
    let mut stdout = "";
    let mut stderr = "";
    match command {
        RemoteLoginCommand::MacosVersion => {
            stdout = "ProductName:\tmacOS\nProductVersion:\t14.5\nBuildVersion:\t23F79\n"
        }
        RemoteLoginCommand::ProbePort if state.missing => {
            phase = GuestExecPhase::Failed;
            code = Some("exec_program_not_allowed");
            exit = None;
        }
        RemoteLoginCommand::ProbePort if state.unknown_probe => {
            exit = Some(1);
            stderr = "Network is unreachable";
        }
        RemoteLoginCommand::ProbePort if state.running => stdout = "SSH-2.0-OpenSSH_test\n",
        RemoteLoginCommand::ProbePort => {
            exit = Some(1);
            stderr = "Connection refused";
        }
        RemoteLoginCommand::ProbePersistence if state.switch_unreadable => {
            exit = Some(1);
            stderr = "You need administrator access";
        }
        RemoteLoginCommand::ProbePersistence => {
            stdout = if state.configured {
                "Remote Login: On\n"
            } else {
                "Remote Login: Off\n"
            }
        }
        _ if state.denied => {
            exit = Some(1);
            stderr = "You need administrator access";
        }
        _ if state.failed => {
            exit = Some(1);
            stderr = "unsupported option";
        }
        RemoteLoginCommand::EnablePersistent => {
            state.running = true;
            if !state.keep_config {
                state.configured = true;
            }
        }
        RemoteLoginCommand::DisablePersistent => {
            state.running = false;
            if !state.keep_config {
                state.configured = false;
            }
        }
        RemoteLoginCommand::EnableTemporary => state.running = true,
        RemoteLoginCommand::DisableTemporary => state.running = false,
    }
    if matches!(
        command,
        RemoteLoginCommand::EnablePersistent
            | RemoteLoginCommand::EnableTemporary
            | RemoteLoginCommand::DisablePersistent
            | RemoteLoginCommand::DisableTemporary
    ) {
        match state.after_change {
            Some("missing") => state.missing = true,
            Some("takeover") => state.takeover = true,
            Some("probe_error") => state.unknown_probe = true,
            Some("timed_out") => {
                phase = GuestExecPhase::TimedOut;
                exit = None;
            }
            _ => {}
        }
    }
    let view = terminal(command, phase, exit, code, n);
    let mut chunks = Vec::new();
    if !stdout.is_empty() {
        chunks.push(GuestExecOutputChunk {
            seq: 1,
            stream: "stdout".into(),
            data: stdout.into(),
        });
    }
    if !stderr.is_empty() {
        chunks.push(GuestExecOutputChunk {
            seq: (chunks.len() + 1) as u64,
            stream: "stderr".into(),
            data: stderr.into(),
        });
    }
    state.outputs.insert(view.terminal.clone(), chunks);
    Ok(view)
}

/// 按游标读取模拟输出，覆盖实际编排的增量读取路径。
pub(super) fn read(
    remote: &Mutex<Option<State>>,
    id: &str,
    after: u64,
) -> Result<GuestExecOutput, GuestChannelError> {
    let guard = remote.lock().unwrap();
    let state = guard.as_ref().ok_or_else(exec_port_unavailable)?;
    let chunks: Vec<_> = state
        .outputs
        .get(id)
        .unwrap()
        .iter()
        .filter(|c| c.seq > after)
        .cloned()
        .collect();
    let next_seq = chunks.last().map_or(after, |c| c.seq);
    Ok(GuestExecOutput {
        terminal: id.into(),
        chunks,
        next_seq,
        finished: true,
        truncated: false,
    })
}

/// 模拟普通执行面与 SSH 无关，未启用夹具时仍默认拒绝。
pub(super) fn ordinary(
    remote: &Mutex<Option<State>>,
) -> Result<GuestExecTerminal, GuestChannelError> {
    if remote.lock().unwrap().is_none() {
        return Err(exec_port_unavailable());
    }
    Ok(terminal(
        RemoteLoginCommand::MacosVersion,
        GuestExecPhase::Exited,
        Some(0),
        None,
        999,
    ))
}

/// 仅模拟显式授权的文件根，确保关闭 SSH 后仍执行权限检查。
pub(super) fn file_read(
    remote: &Mutex<Option<State>>,
    root: &str,
    path: &str,
    offset: u64,
) -> Result<GuestFileRead, GuestChannelError> {
    let guard = remote.lock().unwrap();
    let state = guard.as_ref().ok_or_else(file_port_unavailable)?;
    if root != "workspace" {
        return Err(GuestChannelError::new("file_rejected", "file_root_denied"));
    }
    assert_eq!(state.file_data, b"a");
    Ok(GuestFileRead {
        root: root.into(),
        path: path.into(),
        offset,
        next_offset: offset + 1,
        eof: true,
        size: 1,
        chunk_sha256: "fixture".into(),
        data_base64: "YQ==".into(),
    })
}

/// 只在模拟的读写根中保存一份内存内容，未授权根始终拒绝。
pub(super) fn file_write(
    remote: &Mutex<Option<State>>,
    root: &str,
    path: &str,
    data: &[u8],
) -> Result<GuestFileWriteResult, GuestChannelError> {
    let mut guard = remote.lock().unwrap();
    let state = guard.as_mut().ok_or_else(file_port_unavailable)?;
    if root != "workspace" {
        return Err(GuestChannelError::new("file_rejected", "file_root_denied"));
    }
    state.file_data = data.to_vec();
    Ok(GuestFileWriteResult {
        root: root.into(),
        path: path.into(),
        bytes: data.len() as u64,
        sha256: "fixture".into(),
        overwritten: false,
    })
}

struct Admission {
    remaining: AtomicUsize,
}

/// 在修改命令提交后立刻取消，模拟控制面撤销与来宾执行交错。
struct CancelAfterMutation {
    calls: AtomicUsize,
    cancel: CancelToken,
}

impl RemoteLoginAdmission for CancelAfterMutation {
    /// 前两次提交用于状态探测；第三次已接收后才触发取消。
    fn submit(
        &self,
        action: &mut dyn FnMut() -> Result<GuestExecTerminal, ServiceError>,
    ) -> Result<GuestExecTerminal, ServiceError> {
        let result = action();
        if self.calls.fetch_add(1, Ordering::SeqCst) == 2 {
            self.cancel.cancel();
        }
        result
    }
}
impl RemoteLoginAdmission for Admission {
    /// 限定可提交次数，确定性模拟探测与修改之间撤销授权。
    fn submit(
        &self,
        action: &mut dyn FnMut() -> Result<GuestExecTerminal, ServiceError>,
    ) -> Result<GuestExecTerminal, ServiceError> {
        if self
            .remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_err()
        {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "authorization_revoked",
            ));
        }
        action()
    }
}

/// 机器经既有领域用例确认运行；会话和所有执行结果都在内存中模拟。
fn fixture() -> (GuestInteropService, Arc<RecordingHost>, MachineId) {
    let mut mac = spec();
    mac.guest.family = GuestFamily::Macos;
    mac.guest_tools = true;
    mac.memory_mib = MachineSpec::MACOS_MIN_MEMORY_MIB;
    let machine = running_machine_with(mac);
    let id = machine.id();
    let (service, _, host, _) = service(
        machine,
        Preset::NoSession {
            reason: "fixture".into(),
        },
    );
    *host.remote.lock().unwrap() = Some(State::default());
    (service, host, id)
}

/// 覆盖 SSH 初始关闭、重复开关及关闭后普通命令和授权文件仍可访问。
#[test]
fn ssh_off_enable_repeat_disable_repeat_and_tools_survive() {
    let (service, host, id) = fixture();
    let admission = Admission {
        remaining: AtomicUsize::new(100),
    };
    let cancel = CancelToken::new();
    let status = service
        .remote_login_status(id, "client", &cancel, &admission)
        .unwrap();
    assert_eq!(status.service_running, None);
    assert_eq!(status.outcome, "loopback_refused");
    assert_eq!(status.ssh_connected, None);
    assert_eq!(status.capabilities.product_version.as_deref(), Some("14.5"));
    assert!(status.capabilities.guest_files_connected);
    let enabled = service
        .remote_login_enable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(enabled.outcome, "enabled");
    assert_eq!(enabled.changed, Some(true));
    let repeated = service
        .remote_login_enable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(repeated.outcome, "already_running");
    let disabled = service
        .remote_login_disable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(disabled.outcome, "managed_stop_unverified");
    assert_eq!(disabled.service_running, None);
    assert_eq!(disabled.changed, Some(true));
    let repeated = service
        .remote_login_disable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(repeated.outcome, "loopback_refused_global_unknown");
    {
        let guard = host.remote.lock().unwrap();
        let commands = &guard.as_ref().unwrap().commands;
        assert_eq!(
            commands
                .iter()
                .filter(|c| **c == RemoteLoginCommand::EnablePersistent)
                .count(),
            1
        );
        assert_eq!(
            commands
                .iter()
                .filter(|c| **c == RemoteLoginCommand::DisablePersistent)
                .count(),
            1
        );
    }
    assert!(
        service
            .exec_submit(id, RemoteLoginCommand::MacosVersion.request(), "client")
            .unwrap()
            .succeeded()
    );
    assert_eq!(
        service
            .file_write(
                id,
                "workspace",
                "a",
                b"a",
                false,
                None,
                "client",
                None,
                &cancel
            )
            .unwrap()
            .bytes,
        1
    );
    assert_eq!(
        service
            .file_read(id, "workspace", "a", 0, 1, None, "client", &cancel)
            .unwrap()
            .data_base64,
        "YQ=="
    );
    assert!(
        service
            .file_read(id, "unapproved", "a", 0, 1, None, "client", &cancel)
            .is_err()
    );
}

/// 只有系统明确拒绝时给一条授权指引；其他错误与状态未知不得伪装成成功。
#[test]
fn permission_missing_takeover_and_failure_remain_distinct() {
    let (service, host, id) = fixture();
    let admission = Admission {
        remaining: AtomicUsize::new(100),
    };
    let cancel = CancelToken::new();
    host.remote.lock().unwrap().as_mut().unwrap().denied = true;
    let denied = service
        .remote_login_enable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(denied.outcome, "needs_authorization");
    assert_eq!(denied.guidance.len(), 1);
    assert_eq!(denied.service_running, None);
    {
        let mut guard = host.remote.lock().unwrap();
        let s = guard.as_mut().unwrap();
        s.denied = false;
        s.failed = true;
    }
    let failed = service
        .remote_login_enable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(failed.outcome, "failed");
    assert!(failed.guidance.is_empty());
    {
        let mut guard = host.remote.lock().unwrap();
        let s = guard.as_mut().unwrap();
        s.failed = false;
        s.missing = true;
    }
    assert_eq!(
        service
            .remote_login_status(id, "client", &cancel, &admission)
            .unwrap()
            .outcome,
        "capability_missing"
    );
    {
        let mut guard = host.remote.lock().unwrap();
        let s = guard.as_mut().unwrap();
        s.missing = false;
        s.takeover = true;
    }
    assert_eq!(
        service
            .remote_login_status(id, "client", &cancel, &admission)
            .unwrap()
            .outcome,
        "blocked"
    );
    {
        let mut guard = host.remote.lock().unwrap();
        let s = guard.as_mut().unwrap();
        s.takeover = false;
        s.unknown_probe = true;
    }
    let unknown = service
        .remote_login_enable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(unknown.outcome, "unknown");
    assert_eq!(unknown.service_running, None);
}

/// 撤销发生在探测与写入之间时禁止提交修改；预先取消也不得触达 Tools。
#[test]
fn revoked_or_cancelled_requests_cannot_submit_the_change() {
    let (service, host, id) = fixture();
    let admission = Admission {
        remaining: AtomicUsize::new(2),
    };
    let cancel = CancelToken::new();
    assert!(
        service
            .remote_login_enable(
                id,
                RemoteLoginPersistence::Persistent,
                "client",
                &cancel,
                &admission
            )
            .is_err()
    );
    assert!(
        !host
            .remote
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .commands
            .contains(&RemoteLoginCommand::EnablePersistent)
    );
    let cancelled = CancelToken::new();
    cancelled.cancel();
    assert!(
        service
            .remote_login_status(id, "client", &cancelled, &admission)
            .is_err()
    );
    assert_eq!(
        host.remote.lock().unwrap().as_ref().unwrap().commands.len(),
        2
    );
}

/// 无法读取系统开关时保留未知，不重复写入或给无证据的授权指引。
#[test]
fn unknown_persistence_never_becomes_the_requested_setting() {
    let (service, host, id) = fixture();
    let admission = Admission {
        remaining: AtomicUsize::new(100),
    };
    let cancel = CancelToken::new();
    host.remote
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .switch_unreadable = true;
    let stopped = service
        .remote_login_disable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(stopped.outcome, "loopback_refused_global_unknown");
    assert!(stopped.guidance.is_empty());
    host.remote.lock().unwrap().as_mut().unwrap().running = true;
    let running = service
        .remote_login_enable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(running.outcome, "running_persistence_unknown");
    assert_eq!(running.persistence, "unknown");
    assert_eq!(running.changed, Some(false));
    assert!(running.guidance.is_empty());
    let guard = host.remote.lock().unwrap();
    let commands = &guard.as_ref().unwrap().commands;
    assert!(!commands.contains(&RemoteLoginCommand::EnablePersistent));
    assert!(!commands.contains(&RemoteLoginCommand::DisablePersistent));
}

/// 命令退出码为零仍需复测持久开关；只改变监听状态不能冒充持久设置成功。
#[test]
fn successful_command_does_not_hide_unchanged_persistent_setting() {
    let (service, host, id) = fixture();
    let admission = Admission {
        remaining: AtomicUsize::new(100),
    };
    let cancel = CancelToken::new();
    host.remote.lock().unwrap().as_mut().unwrap().keep_config = true;
    let enabled = service
        .remote_login_enable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(enabled.outcome, "failed");
    assert_eq!(
        enabled.reason_code.as_deref(),
        Some("persistent_setting_not_enabled")
    );
    {
        let mut guard = host.remote.lock().unwrap();
        let state = guard.as_mut().unwrap();
        state.running = true;
        state.configured = true;
    }
    let disabled = service
        .remote_login_disable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(disabled.outcome, "failed");
    assert_eq!(
        disabled.reason_code.as_deref(),
        Some("persistent_setting_still_enabled")
    );
    assert_eq!(disabled.persistence, "persistent");
}

/// 临时关闭不能遮住仍然开启的系统持久配置，重复查询也保留该事实。
#[test]
fn temporary_stop_keeps_persistent_setting_visible() {
    let (service, host, id) = fixture();
    {
        let mut guard = host.remote.lock().unwrap();
        let state = guard.as_mut().unwrap();
        state.running = true;
        state.configured = true;
    }
    let admission = Admission {
        remaining: AtomicUsize::new(100),
    };
    let cancel = CancelToken::new();
    let stopped = service
        .remote_login_disable(
            id,
            RemoteLoginPersistence::Temporary,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(stopped.outcome, "managed_stop_unverified");
    assert_eq!(stopped.persistence, "persistent");
    let repeated = service
        .remote_login_disable(
            id,
            RemoteLoginPersistence::Temporary,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert_eq!(repeated.outcome, "loopback_refused_global_unknown");
    assert_eq!(repeated.persistence, "persistent");
}

/// 其他地址可能仍有 SSH 时，回环拒绝不能证明全局关闭，也不能报告已关闭。
#[test]
fn loopback_refusal_never_proves_all_ssh_is_off() {
    let (service, host, id) = fixture();
    host.remote
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .external_listener = true;
    let admission = Admission {
        remaining: AtomicUsize::new(100),
    };
    let cancel = CancelToken::new();
    for persistence in [
        RemoteLoginPersistence::Temporary,
        RemoteLoginPersistence::Persistent,
    ] {
        let result = service
            .remote_login_disable(id, persistence, "client", &cancel, &admission)
            .unwrap();
        assert_eq!(result.outcome, "loopback_refused_global_unknown");
        assert_eq!(result.service_running, None);
        assert_ne!(result.outcome, "already_off");
    }
    let guard = host.remote.lock().unwrap();
    let state = guard.as_ref().unwrap();
    assert!(state.external_listener);
    assert!(
        !state
            .commands
            .contains(&RemoteLoginCommand::DisableTemporary)
    );
    assert!(
        !state
            .commands
            .contains(&RemoteLoginCommand::DisablePersistent)
    );
}

/// 持久设置开启或不可读时，不把临时请求当作已满足，也不擅自改持久设置。
#[test]
fn temporary_enable_requires_confirmed_nonpersistent_configuration() {
    for configured in [Some(true), None] {
        let (service, host, id) = fixture();
        {
            let mut guard = host.remote.lock().unwrap();
            let state = guard.as_mut().unwrap();
            state.running = true;
            state.configured = configured == Some(true);
            state.switch_unreadable = configured.is_none();
        }
        let admission = Admission {
            remaining: AtomicUsize::new(100),
        };
        let result = service
            .remote_login_enable(
                id,
                RemoteLoginPersistence::Temporary,
                "client",
                &CancelToken::new(),
                &admission,
            )
            .unwrap();
        assert!(!result.accepted);
        assert_eq!(result.changed, Some(false));
        assert_eq!(
            result.outcome,
            if configured.is_some() {
                "persistence_conflict"
            } else {
                "persistence_unverified"
            }
        );
        assert!(
            !host
                .remote
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .commands
                .contains(&RemoteLoginCommand::EnableTemporary)
        );
    }
}

/// 命令执行后复测被拒、接管或超时，仍可能已改变系统，必须保留受理和未知状态。
#[test]
fn submitted_change_followed_by_failure_is_outcome_unknown() {
    for enable in [true, false] {
        for failure in ["missing", "takeover", "timed_out", "probe_error"] {
            let (service, host, id) = fixture();
            {
                let mut guard = host.remote.lock().unwrap();
                let state = guard.as_mut().unwrap();
                state.running = !enable;
                state.configured = !enable;
                state.after_change = Some(failure);
            }
            let admission = Admission {
                remaining: AtomicUsize::new(100),
            };
            let cancel = CancelToken::new();
            let view = if enable {
                service.remote_login_enable(
                    id,
                    RemoteLoginPersistence::Persistent,
                    "client",
                    &cancel,
                    &admission,
                )
            } else {
                service.remote_login_disable(
                    id,
                    RemoteLoginPersistence::Persistent,
                    "client",
                    &cancel,
                    &admission,
                )
            }
            .unwrap();
            assert_eq!(view.outcome, "outcome_unknown", "{enable} {failure}");
            assert!(view.accepted);
            assert!(!view.completed);
            assert_eq!(view.changed, None);
            assert!(!view.next.contains("立即重试"));
            assert_eq!(
                host.remote.lock().unwrap().as_ref().unwrap().running,
                enable
            );
        }
    }
}

/// 修改已入队后撤销授权，复测不得再提交，也不得把在途效果报告为未发生。
#[test]
fn revoked_after_submit_preserves_unknown_outcome() {
    let (service, host, id) = fixture();
    let admission = Admission {
        remaining: AtomicUsize::new(3),
    };
    let view = service
        .remote_login_enable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &CancelToken::new(),
            &admission,
        )
        .unwrap();
    assert_eq!(view.outcome, "outcome_unknown");
    assert!(view.accepted);
    assert_eq!(view.changed, None);
    let guard = host.remote.lock().unwrap();
    let state = guard.as_ref().unwrap();
    assert!(state.running);
    assert_eq!(state.commands.len(), 3);
}

/// 取消令牌在修改已提交时触发，不能把可能已执行的操作描述为取消前未发生。
#[test]
fn cancellation_after_submit_preserves_unknown_outcome() {
    let (service, host, id) = fixture();
    let cancel = CancelToken::new();
    let admission = CancelAfterMutation {
        calls: AtomicUsize::new(0),
        cancel: cancel.clone(),
    };
    let view = service
        .remote_login_enable(
            id,
            RemoteLoginPersistence::Persistent,
            "client",
            &cancel,
            &admission,
        )
        .unwrap();
    assert!(cancel.is_cancelled());
    assert!(host.remote.lock().unwrap().as_ref().unwrap().running);
    assert!(view.accepted);
    assert!(!view.completed);
    assert_eq!(view.changed, None);
    assert_eq!(view.outcome, "outcome_unknown");
}
