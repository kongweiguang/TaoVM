// @author kongweiguang

//! 远程登录编排复用来宾通道，逐条提交并观察有界终态。

use super::*;

impl GuestInteropService {
    /// 读取远程登录能力摘要（只读）：不启动通道、不提交命令、不写任何状态。
    ///
    /// 供 `remote_login_verify` 在用户接管等场景下仍能报告系统与 Tools 平面事实；
    /// 非 macOS 机器仍返回 `supported=false`，不伪装成可用。
    pub fn remote_login_capabilities_read_only(
        &self,
        id: MachineId,
    ) -> Result<RemoteLoginCapabilities, ServiceError> {
        let machine = self.machine(id)?;
        let family = machine.spec().guest.family;
        if family != GuestFamily::Macos || !machine.spec().guest_tools {
            return Ok(RemoteLoginCapabilities::from_family(family, false, false));
        }
        let exec = self.channels.exec_status_read_only(id);
        let files = self.channels.file_status_read_only(id);
        Ok(RemoteLoginCapabilities::from_family(
            family,
            exec.enabled && exec.connected,
            files.enabled && files.connected,
        ))
    }

    /// 结构化查询 macOS 能力与远程登录服务状态（只读，经已配对 Tools 的固定命令）。
    ///
    /// 它先观察来宾回环 22 端口与 `sw_vers`，不依赖 SSH 已开启，也不在宿主侧
    /// 连接任何自定义地址；`ssh_connected` 在此保持未知，端点探测只由
    /// `remote_login_verify` 对已保存且来源确认的目标 VM 端点单独完成。
    pub fn remote_login_status(
        &self,
        id: MachineId,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        self.machine(id)?;
        let lock = self.remote_login_lock(id);
        let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let machine = self.machine(id)?;
        let family = machine.spec().guest.family;
        let family_caps = RemoteLoginCapabilities::from_family(family, false, false);
        if family != GuestFamily::Macos {
            return Ok(RemoteLoginView::unsupported(family_caps));
        }
        self.require_exec_machine(id)?;
        self.require_remote_login_owner(owner)?;
        let probe = self.probe_remote_login(id, &machine, owner, cancel, admission, true)?;
        if probe.taken_over {
            return Ok(RemoteLoginView::blocked_by_takeover(probe.capabilities));
        }
        if probe.missing_program {
            let mut view = RemoteLoginView::capability_missing(probe.capabilities);
            view.service_running = observed_ssh_service(probe.service_running);
            return Ok(view);
        }
        let outcome = match probe.service_running {
            Some(true) => "reported",
            Some(false) => "loopback_refused",
            None => "unknown",
        };
        let next = match probe.service_running {
            Some(true) => {
                "来宾回环端口返回 SSH 标识；remote_login_verify 只检测宿主目标端点首行，不验证登录"
                    .to_owned()
            }
            Some(false) => {
                "来宾回环 22 端口拒绝连接；不能据此判断其他地址或端口上的 SSH 是否关闭".to_owned()
            }
            None => "未能确认 SSH 服务状态；检查来宾 Tools 会话后重试状态查询".to_owned(),
        };
        Ok(RemoteLoginView {
            accepted: true,
            completed: true,
            changed: Some(false),
            outcome: outcome.to_owned(),
            service_running: observed_ssh_service(probe.service_running),
            persistence: probe.persistence,
            ssh_connected: None,
            capabilities: probe.capabilities,
            ssh_probe: None,
            reason_code: probe
                .detail
                .as_ref()
                .map(|_| "service_probe_incomplete".to_owned()),
            detail: probe.detail,
            guidance: Vec::new(),
            next,
        })
    }

    /// 按需开启 macOS 远程登录；重复调用先观察运行态，不重复提交修改命令。
    ///
    /// 系统确需管理员授权时返回结构化 `needs_authorization` 与唯一最小操作，
    /// 不尝试自动提权、不收集密码；只有固定命令正常结束且复测确认服务运行
    /// 才报告 enabled；SSH 认证连接仍需由用户在独立客户端验证。
    pub fn remote_login_enable(
        &self,
        id: MachineId,
        persistence: RemoteLoginPersistence,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        self.machine(id)?;
        let lock = self.remote_login_lock(id);
        let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let machine = self.machine(id)?;
        let family = machine.spec().guest.family;
        let family_caps = RemoteLoginCapabilities::from_family(family, false, false);
        if family != GuestFamily::Macos {
            return Ok(RemoteLoginView::unsupported(family_caps));
        }
        self.require_exec_machine(id)?;
        self.require_remote_login_owner(owner)?;
        let before = self.probe_remote_login(id, &machine, owner, cancel, admission, false)?;
        if before.taken_over {
            return Ok(RemoteLoginView::blocked_by_takeover(before.capabilities));
        }
        if before.missing_program {
            let mut view = RemoteLoginView::capability_missing(before.capabilities);
            view.service_running = observed_ssh_service(before.service_running);
            return Ok(view);
        }
        if persistence == RemoteLoginPersistence::Temporary && before.configured != Some(false) {
            let conflict = before.configured == Some(true);
            return Ok(RemoteLoginView {
                accepted: false,
                completed: true,
                changed: Some(false),
                outcome: if conflict {
                    "persistence_conflict"
                } else {
                    "persistence_unverified"
                }
                .to_owned(),
                service_running: observed_ssh_service(before.service_running),
                persistence: before.persistence,
                ssh_connected: None,
                capabilities: before.capabilities,
                ssh_probe: None,
                reason_code: Some(
                    if conflict {
                        "persistent_login_enabled"
                    } else {
                        "persistence_unverified"
                    }
                    .to_owned(),
                ),
                detail: Some("临时开启要求确认系统持久开关关闭；未更改现有设置".to_owned()),
                guidance: Vec::new(),
                next: "由本机用户确认或关闭持久远程登录后再请求临时开启".to_owned(),
            });
        }
        if before.service_running == Some(true) {
            if persistence == RemoteLoginPersistence::Persistent && before.configured.is_none() {
                return Ok(RemoteLoginView {
                    accepted: true,
                    completed: true,
                    changed: Some(false),
                    outcome: "running_persistence_unknown".to_owned(),
                    service_running: Some(true),
                    persistence: "unknown".to_owned(),
                    ssh_connected: None,
                    capabilities: before.capabilities,
                    ssh_probe: None,
                    reason_code: Some("persistence_unverified".to_owned()),
                    detail: Some("服务已应答，但无法读取系统远程登录开关；未重复修改".to_owned()),
                    guidance: Vec::new(),
                    next: "如需确认重启后状态，请由本机用户检查 macOS 远程登录设置".to_owned(),
                });
            }
            let must_set_persistent = persistence == RemoteLoginPersistence::Persistent
                && before.configured != Some(true);
            if !must_set_persistent {
                return Ok(RemoteLoginView {
                    accepted: true,
                    completed: true,
                    changed: Some(false),
                    outcome: if persistence == RemoteLoginPersistence::Temporary {
                        "running_scope_unverified"
                    } else {
                        "already_running"
                    }
                    .to_owned(),
                    service_running: Some(true),
                    persistence: before.persistence.clone(),
                    ssh_connected: None,
                    capabilities: before.capabilities,
                    ssh_probe: None,
                    reason_code: (persistence == RemoteLoginPersistence::Temporary)
                        .then(|| "temporary_scope_unverified".to_owned()),
                    detail: Some(
                        "来宾回环 SSH 已应答，本次调用没有重复修改；无法证明其他监听的来源"
                            .to_owned(),
                    ),
                    guidance: Vec::new(),
                    next: "来宾回环已应答；用 remote_login_verify 检测宿主端点首行，实际登录仍需另行验证".to_owned(),
                });
            }
        }
        if before.service_running.is_none() {
            return Ok(RemoteLoginView {
                accepted: false,
                completed: true,
                changed: Some(false),
                outcome: "unknown".to_owned(),
                service_running: None,
                persistence: before.persistence,
                ssh_connected: None,
                capabilities: before.capabilities,
                ssh_probe: None,
                reason_code: Some("service_state_unknown".to_owned()),
                detail: before.detail,
                guidance: Vec::new(),
                next: "未能确认当前服务状态，未提交修改；先重试 remote_login_status".to_owned(),
            });
        }
        let command = persistence.enable_command();
        let mut submitted = false;
        let result = match self.run_remote_login_command(
            id,
            command,
            owner,
            cancel,
            admission,
            &mut submitted,
        ) {
            Ok(result) => result,
            Err(_) if submitted => {
                return Ok(RemoteLoginView::outcome_unknown(
                    before.capabilities,
                    "开启命令已受理，但执行结果未能确认",
                ));
            }
            Err(error) if is_missing_program_error(&error) => {
                let mut view = RemoteLoginView::capability_missing(before.capabilities);
                view.service_running = observed_ssh_service(before.service_running);
                return Ok(view);
            }
            Err(error) if is_taken_over_error(&error) => {
                return Ok(RemoteLoginView::blocked_by_takeover(
                    before.capabilities.clone(),
                ));
            }
            Err(error) => return Err(error),
        };
        let after = match self.probe_remote_login(id, &machine, owner, cancel, admission, false) {
            Ok(after) => after,
            Err(_) => {
                return Ok(RemoteLoginView::outcome_unknown(
                    before.capabilities,
                    "开启命令已受理，但复测未完成",
                ));
            }
        };
        if after.taken_over {
            return Ok(RemoteLoginView::outcome_unknown(
                after.capabilities,
                "开启命令已受理，复测时用户接管",
            ));
        }
        if after.missing_program {
            return Ok(RemoteLoginView::outcome_unknown(
                after.capabilities,
                "开启命令已受理，但复测所需程序不可用",
            ));
        }
        if after.service_running.is_none() {
            return Ok(RemoteLoginView::outcome_unknown(
                after.capabilities,
                "开启命令已受理，但回环复测没有可靠结果",
            ));
        }
        let changed = before.observed_change(&after);
        let permission_denied = is_permission_denied_output(&result.stdout, &result.stderr);
        let detail = Some(sanitize_command_detail(&result.stdout, &result.stderr))
            .filter(|text| !text.is_empty());
        if after.service_running == Some(true) && result.view.succeeded() {
            let (outcome, reason_code, next) = match (persistence, after.configured) {
                (RemoteLoginPersistence::Persistent, Some(false)) => (
                    "failed",
                    Some("persistent_setting_not_enabled"),
                    "SSH 已应答，但系统持久开关仍关闭；请检查来宾设置",
                ),
                (RemoteLoginPersistence::Persistent, None) => (
                    "running_persistence_unknown",
                    Some("persistence_unverified"),
                    "SSH 已应答，但无法确认重启后状态；请由本机用户检查远程登录设置",
                ),
                _ => (
                    "enabled",
                    None,
                    "服务已应答；用 remote_login_verify 检查宿主端点，首行应答不代表已登录",
                ),
            };
            let persistence_out = after.persistence;
            return Ok(RemoteLoginView {
                accepted: true,
                completed: true,
                changed,
                outcome: outcome.to_owned(),
                service_running: Some(true),
                persistence: persistence_out,
                ssh_connected: None,
                capabilities: after.capabilities,
                ssh_probe: None,
                reason_code: reason_code.map(str::to_owned),
                detail: None,
                guidance: Vec::new(),
                next: next.to_owned(),
            });
        }
        if permission_denied {
            return Ok(RemoteLoginView {
                accepted: true,
                completed: true,
                changed,
                outcome: "needs_authorization".to_owned(),
                service_running: observed_ssh_service(after.service_running),
                persistence: after.persistence,
                ssh_connected: None,
                capabilities: after.capabilities,
                ssh_probe: None,
                reason_code: Some("macos_system_authorization_required".to_owned()),
                detail: Some("macOS 拒绝了普通用户修改远程登录，需要本机用户授权".to_owned()),
                guidance: authorization_guidance(persistence, true),
                next: "由你本人按 guidance 在来宾中完成一次授权后，再次调用同一工具确认；不要把密码发给 TaoVM 或 MCP"
                    .to_owned(),
            });
        }
        Ok(RemoteLoginView {
            accepted: true,
            completed: true,
            changed,
            outcome: "failed".to_owned(),
            service_running: observed_ssh_service(after.service_running),
            persistence: after.persistence,
            ssh_connected: None,
            capabilities: after.capabilities,
            ssh_probe: None,
            reason_code: Some("remote_login_command_failed".to_owned()),
            detail,
            guidance: Vec::new(),
            next:
                "开启命令未成功或服务复测未运行；检查来宾 Tools 与系统状态后重试，失败不代表已开启"
                    .to_owned(),
        })
    }

    /// 按需关闭 macOS 远程登录；重复调用先观察，已关闭时不重复修改。
    ///
    /// 关闭只操作远程登录服务，不关闭或重启 Tools 通道；因此关闭后结构化命令
    /// 与文件面仍可继续使用。系统确需授权时与开启一样只给一条最小用户操作。
    pub fn remote_login_disable(
        &self,
        id: MachineId,
        persistence: RemoteLoginPersistence,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        self.machine(id)?;
        let lock = self.remote_login_lock(id);
        let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let machine = self.machine(id)?;
        let family = machine.spec().guest.family;
        let family_caps = RemoteLoginCapabilities::from_family(family, false, false);
        if family != GuestFamily::Macos {
            return Ok(RemoteLoginView::unsupported(family_caps));
        }
        self.require_exec_machine(id)?;
        self.require_remote_login_owner(owner)?;
        let before = self.probe_remote_login(id, &machine, owner, cancel, admission, false)?;
        if before.taken_over {
            return Ok(RemoteLoginView::blocked_by_takeover(before.capabilities));
        }
        if before.missing_program {
            let mut view = RemoteLoginView::capability_missing(before.capabilities);
            view.service_running = observed_ssh_service(before.service_running);
            return Ok(view);
        }
        if before.service_running == Some(false)
            && (persistence == RemoteLoginPersistence::Temporary || before.configured != Some(true))
        {
            let uncertain =
                persistence == RemoteLoginPersistence::Persistent && before.configured.is_none();
            return Ok(RemoteLoginView {
                accepted: true,
                completed: true,
                changed: Some(false),
                outcome: "loopback_refused_global_unknown".to_owned(),
                service_running: None,
                persistence: before.persistence.clone(),
                ssh_connected: None,
                capabilities: before.capabilities,
                ssh_probe: None,
                reason_code: Some("global_ssh_state_unverified".to_owned()),
                detail: Some(
                    "来宾回环端口拒绝连接，其他地址或端口可能仍在提供 SSH；未提交关闭".to_owned(),
                ),
                guidance: Vec::new(),
                next: if uncertain {
                    "由本机用户检查其他 SSH 监听及系统远程登录设置，再决定如何关闭"
                } else {
                    "系统开关或回环状态不足以证明 SSH 全部关闭；由本机用户检查其他监听"
                }
                .to_owned(),
            });
        }
        if before.service_running.is_none() {
            return Ok(RemoteLoginView {
                accepted: false,
                completed: true,
                changed: Some(false),
                outcome: "unknown".to_owned(),
                service_running: None,
                persistence: before.persistence,
                ssh_connected: None,
                capabilities: before.capabilities,
                ssh_probe: None,
                reason_code: Some("service_state_unknown".to_owned()),
                detail: before.detail,
                guidance: Vec::new(),
                next: "未能确认当前服务状态，未提交修改；先重试 remote_login_status".to_owned(),
            });
        }
        let command = persistence.disable_command();
        let mut submitted = false;
        let result = match self.run_remote_login_command(
            id,
            command,
            owner,
            cancel,
            admission,
            &mut submitted,
        ) {
            Ok(result) => result,
            Err(_) if submitted => {
                return Ok(RemoteLoginView::outcome_unknown(
                    before.capabilities,
                    "关闭命令已受理，但执行结果未能确认",
                ));
            }
            Err(error) if is_missing_program_error(&error) => {
                let mut view = RemoteLoginView::capability_missing(before.capabilities);
                view.service_running = observed_ssh_service(before.service_running);
                return Ok(view);
            }
            Err(error) if is_taken_over_error(&error) => {
                return Ok(RemoteLoginView::blocked_by_takeover(
                    before.capabilities.clone(),
                ));
            }
            Err(error) => return Err(error),
        };
        let after = match self.probe_remote_login(id, &machine, owner, cancel, admission, false) {
            Ok(after) => after,
            Err(_) => {
                return Ok(RemoteLoginView::outcome_unknown(
                    before.capabilities,
                    "关闭命令已受理，但复测未完成",
                ));
            }
        };
        if after.taken_over {
            return Ok(RemoteLoginView::outcome_unknown(
                after.capabilities,
                "关闭命令已受理，复测时用户接管",
            ));
        }
        if after.missing_program {
            return Ok(RemoteLoginView::outcome_unknown(
                after.capabilities,
                "关闭命令已受理，但复测所需程序不可用",
            ));
        }
        if after.service_running.is_none() {
            return Ok(RemoteLoginView::outcome_unknown(
                after.capabilities,
                "关闭命令已受理，但回环复测没有可靠结果",
            ));
        }
        let changed = before.observed_change(&after);
        let permission_denied = is_permission_denied_output(&result.stdout, &result.stderr);
        let detail = Some(sanitize_command_detail(&result.stdout, &result.stderr))
            .filter(|text| !text.is_empty());
        if after.service_running == Some(false) && result.view.succeeded() {
            let (outcome, reason_code, next) = match (persistence, after.configured) {
                (RemoteLoginPersistence::Persistent, Some(true)) => (
                    "failed",
                    Some("persistent_setting_still_enabled"),
                    "来宾回环端口拒绝连接，但系统持久开关仍开启；请检查来宾设置",
                ),
                (RemoteLoginPersistence::Persistent, None) => (
                    "stopped_persistence_unknown",
                    Some("persistence_unverified"),
                    "来宾回环端口拒绝连接，但重启后状态未知；请由本机用户检查远程登录设置",
                ),
                _ => (
                    "managed_stop_unverified",
                    Some("global_ssh_state_unverified"),
                    "来宾回环端口拒绝连接；其他地址或端口的 SSH 状态仍需本机用户检查",
                ),
            };
            return Ok(RemoteLoginView {
                accepted: true,
                completed: true,
                changed,
                outcome: outcome.to_owned(),
                service_running: None,
                persistence: after.persistence,
                ssh_connected: None,
                capabilities: after.capabilities,
                ssh_probe: None,
                reason_code: reason_code.map(str::to_owned),
                detail: None,
                guidance: Vec::new(),
                next: next.to_owned(),
            });
        }
        if permission_denied {
            return Ok(RemoteLoginView {
                accepted: true,
                completed: true,
                changed,
                outcome: "needs_authorization".to_owned(),
                service_running: observed_ssh_service(after.service_running),
                persistence: after.persistence,
                ssh_connected: None,
                capabilities: after.capabilities,
                ssh_probe: None,
                reason_code: Some("macos_system_authorization_required".to_owned()),
                detail: Some("macOS 拒绝了普通用户修改远程登录，需要本机用户授权".to_owned()),
                guidance: authorization_guidance(persistence, false),
                next: "由你本人按 guidance 在来宾中完成一次授权后，再次调用同一工具确认；不要把密码发给 TaoVM 或 MCP"
                    .to_owned(),
            });
        }
        Ok(RemoteLoginView {
            accepted: true,
            completed: true,
            changed,
            outcome: "failed".to_owned(),
            service_running: observed_ssh_service(after.service_running),
            persistence: after.persistence,
            ssh_connected: None,
            capabilities: after.capabilities,
            ssh_probe: None,
            reason_code: Some("remote_login_command_failed".to_owned()),
            detail,
            guidance: Vec::new(),
            next: "关闭命令未成功或服务复测仍在运行；检查来宾 Tools 与系统状态后重试".to_owned(),
        })
    }

    /// 取得每台机器的远程登录操作串行锁；进程内有效，不持久化。
    fn remote_login_lock(&self, id: MachineId) -> Arc<Mutex<()>> {
        let mut locks = self
            .remote_login_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        locks
            .entry(id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// 校验远程登录结构化操作的调用方归属非空；匿名调用不能提交/观测固定命令。
    fn require_remote_login_owner(&self, owner: &str) -> Result<(), ServiceError> {
        if owner.trim().is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "远程登录操作需要已配对的调用方标识",
            )
            .with_hint("经受信控制通道调用；未配对客户端不能操作远程登录"));
        }
        Ok(())
    }

    /// 通过固定命令采集 macOS 版本、远程登录监听与持久性事实。
    ///
    /// 只提交 [`RemoteLoginCommand`] 中的常量程序/参数，不接触宿主网络；
    /// 任何缺失程序/接管控断都映射成结构化事实，只有取消或连接层错误上抛。
    fn probe_remote_login(
        &self,
        id: MachineId,
        machine: &Machine,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
        include_version: bool,
    ) -> Result<RemoteLoginProbe, ServiceError> {
        let exec = self.channels.exec_status_read_only(id);
        let files = self.channels.file_status_read_only(id);
        let mut capabilities = RemoteLoginCapabilities::from_family(
            machine.spec().guest.family,
            exec.enabled && exec.connected,
            files.enabled && files.connected,
        );
        let mut missing_program = false;
        let mut taken_over = false;
        let mut detail = None;
        let mut query_submitted = false;
        if include_version {
            match self.run_remote_login_command(
                id,
                RemoteLoginCommand::MacosVersion,
                owner,
                cancel,
                admission,
                &mut query_submitted,
            ) {
                Ok(output) => {
                    if output.view.succeeded() {
                        let version = parse_macos_version(&output.stdout);
                        capabilities.product_name = version.product_name;
                        capabilities.product_version = version.product_version;
                        capabilities.build_version = version.build_version;
                    }
                }
                Err(error) if is_missing_program_error(&error) => missing_program = true,
                Err(error) if is_taken_over_error(&error) => taken_over = true,
                Err(error) => return Err(error),
            }
        }
        if taken_over {
            return Ok(RemoteLoginProbe {
                service_running: None,
                persistence: "unknown".to_owned(),
                configured: None,
                capabilities,
                missing_program,
                taken_over,
                detail,
            });
        }
        let service_running =
            match self.run_remote_login_command(
                id,
                RemoteLoginCommand::ProbePort,
                owner,
                cancel,
                admission,
                &mut query_submitted,
            ) {
                Ok(output) => {
                    if output.view.phase == GuestExecPhase::Exited && !output.view.truncated {
                        if output.stdout.lines().any(|line| {
                            line.starts_with("SSH-2.0-") || line.starts_with("SSH-1.99-")
                        }) {
                            Some(true)
                        } else if output
                            .stderr
                            .to_ascii_lowercase()
                            .contains("connection refused")
                        {
                            Some(false)
                        } else {
                            detail = Some("回环探测没有得到 SSH 首行或明确的拒绝连接".to_owned());
                            None
                        }
                    } else {
                        detail = Some(format!(
                            "端口探测未正常结束：{}",
                            output.view.phase.as_str()
                        ));
                        None
                    }
                }
                Err(error) if is_missing_program_error(&error) => {
                    missing_program = true;
                    None
                }
                Err(error) if is_taken_over_error(&error) => {
                    taken_over = true;
                    None
                }
                Err(error) => return Err(error),
            };
        let mut configured = None;
        if !taken_over {
            match self.run_remote_login_command(
                id,
                RemoteLoginCommand::ProbePersistence,
                owner,
                cancel,
                admission,
                &mut query_submitted,
            ) {
                Ok(output) => {
                    if output.view.succeeded()
                        && let Some(on) = parse_remote_login_switch(&output.stdout)
                    {
                        configured = Some(on);
                    }
                }
                Err(error) if is_missing_program_error(&error) => missing_program = true,
                Err(error) if is_taken_over_error(&error) => taken_over = true,
                Err(error) => return Err(error),
            }
        }
        Ok(RemoteLoginProbe {
            service_running,
            persistence: if configured == Some(true) {
                "persistent"
            } else {
                "unknown"
            }
            .to_owned(),
            configured,
            capabilities,
            missing_program,
            taken_over,
            detail,
        })
    }

    /// 提交一条固定远程登录命令并等待其结束、读取全部有界输出。
    ///
    /// 复用既有执行面的终端状态机/取消/接管/撤销；等待有本地上限，取消时
    /// 尽力请求来宾取消该终端，超时则停止等待并返回明确错误，不把半成品当成功。
    #[allow(clippy::too_many_arguments)]
    fn run_remote_login_command(
        &self,
        id: MachineId,
        command: RemoteLoginCommand,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
        submitted: &mut bool,
    ) -> Result<FixedCommandOutput, ServiceError> {
        cancel.check()?;
        let mut submit = || {
            self.channels
                .exec_fixed_submit(id, command, owner)
                .map_err(map_channel_error)
        };
        let initial = admission.submit(&mut submit)?;
        *submitted = true;
        let terminal_id = initial.terminal.clone();
        let mut view = initial;
        if cancel.is_cancelled() {
            let _ = self.channels.exec_cancel(id, &terminal_id, owner);
            return Err(ServiceError::new(
                ServiceErrorCode::Cancelled,
                "远程登录命令已提交后收到取消",
            ));
        }
        let deadline = Instant::now() + Duration::from_millis(command.timeout_ms() + 2_000);
        while !view.finished() {
            if cancel.is_cancelled() {
                let _ = self.channels.exec_cancel(id, &terminal_id, owner);
                return Err(ServiceError::new(
                    ServiceErrorCode::Cancelled,
                    "远程登录操作已取消",
                ));
            }
            if Instant::now() >= deadline {
                let _ = self.channels.exec_cancel(id, &terminal_id, owner);
                return Err(ServiceError::new(
                    ServiceErrorCode::GuestChannelUnavailable,
                    "remote_login_command_timeout",
                )
                .with_hint("来宾未在限定时间内完成固定命令；重新查询状态后再决定是否重试"));
            }
            let status = self.channels.exec_status_read_only(id);
            if let Some(fresh) = status
                .terminals
                .into_iter()
                .find(|terminal| terminal.terminal == terminal_id)
            {
                view = fresh;
            } else {
                return Err(ServiceError::new(
                    ServiceErrorCode::GuestChannelUnavailable,
                    "remote_login_terminal_missing",
                )
                .with_hint("来宾终端已被取消或会话已更换；重新查询远程登录状态"));
            }
            if !view.finished() {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        if view.phase == GuestExecPhase::TakenOver {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "exec_user_takeover",
            ));
        }
        if matches!(
            view.phase,
            GuestExecPhase::Cancelled
                | GuestExecPhase::TimedOut
                | GuestExecPhase::Superseded
                | GuestExecPhase::Truncated
        ) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "remote_login_terminal_outcome_unknown",
            ));
        }
        if view.phase == GuestExecPhase::Failed
            && matches!(
                view.code.as_deref(),
                Some(
                    "exec_program_not_allowed"
                        | "exec_runner_not_allowed"
                        | "exec_capability_missing"
                )
            )
        {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                view.code.clone().unwrap_or_default(),
            ));
        }
        let mut after_seq = 0u64;
        let mut stdout = String::new();
        let mut stderr = String::new();
        for _ in 0..16 {
            let page = self
                .channels
                .exec_read(id, &terminal_id, after_seq, 8)
                .map_err(map_channel_error)?;
            if page.next_seq <= after_seq {
                break;
            }
            for chunk in page.chunks {
                if chunk.stream == "stderr" {
                    stderr.push_str(&chunk.data);
                } else {
                    stdout.push_str(&chunk.data);
                }
            }
            after_seq = page.next_seq;
        }
        Ok(FixedCommandOutput {
            view,
            stdout,
            stderr,
        })
    }
}

/// 回环 SSH 首行可以证明存在服务；连接拒绝不能排除其他地址或端口监听。
fn observed_ssh_service(loopback: Option<bool>) -> Option<bool> {
    if loopback == Some(true) {
        Some(true)
    } else {
        None
    }
}

/// 固定远程登录命令的终态视图与有界输出。
struct FixedCommandOutput {
    view: GuestExecTerminal,
    stdout: String,
    stderr: String,
}

/// 一次远程登录状态探测的中间事实。
struct RemoteLoginProbe {
    service_running: Option<bool>,
    persistence: String,
    configured: Option<bool>,
    capabilities: RemoteLoginCapabilities,
    missing_program: bool,
    taken_over: bool,
    detail: Option<String>,
}

impl RemoteLoginProbe {
    /// 两侧都有证据才报告未变；任何明确的状态差异可证明已变，其余保持未知。
    fn observed_change(&self, after: &Self) -> Option<bool> {
        let service = self
            .service_running
            .zip(after.service_running)
            .map(|(a, b)| a != b);
        let configured = self.configured.zip(after.configured).map(|(a, b)| a != b);
        if service == Some(true) || configured == Some(true) {
            Some(true)
        } else if service == Some(false) && configured == Some(false) {
            Some(false)
        } else {
            None
        }
    }
}
