// @author kongweiguang

//! 来宾互通装配：把宿主配对适配器与运行秘密发放器接到应用用例。
//!
//! 这一层做的是“证据换算”，不做授权判断：
//!
//! - 宿主适配器只接受运行凭据；它不生成、不缓存秘密。
//! - 运行秘密由 [`RunSecretIssuer`] 在用户主动开始配对时按“引擎确认的受控
//!   存活代次”用系统 CSPRNG 签发，只存内存。引擎适配器通过
//!   [`RunSessionAuthority::confirm_live`] / `terminate` 形成唯一存活事实；
//!   正式库的接线点是 `WorkbenchEngine::start/observe/stop`（见交付说明）。
//! - 仓储里的 `RunSession`/生命周期只做一致性检查与界面展示，**不能**代替
//!   存活证明；没有引擎确认时这里返回明确的阻断（fail closed）。
//! - 持久身份与配对注册表在适配器里经平台安全存储保存；本层不读写密钥文件。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use uuid::Uuid;

use taovm_application::{
    CancelToken, GUEST_DROP_DIRECTORY_LABEL, GuestChannelError, GuestChannelFailure,
    GuestChannelHost, GuestChannelStatus, GuestConnection, GuestDropFile, GuestDropPhase,
    GuestDropPreview, GuestDropProgress, GuestDropRejected, GuestExecAuditEntry, GuestExecMode,
    GuestExecOutput, GuestExecOutputChunk, GuestExecPhase, GuestExecRequest, GuestExecStatus,
    GuestExecTerminal, GuestFileCompletion, GuestFileEntry, GuestFileFailure, GuestFileListing,
    GuestFileMoveResult, GuestFilePending, GuestFilePendingContext, GuestFileRead, GuestFileStatus,
    GuestFileUploadResult, GuestFileWaitResource, GuestFileWriteResult, GuestImageStatus,
    GuestPairedIdentity, GuestPairingCode, GuestPairingWindow, GuestRefreshRequest,
    GuestRevokeOutcome, GuestRunCredential, GuestRunCredentialState, GuestRunCredentials,
    GuestTextStatus, MachineRepository, REMOTE_LOGIN_REQUIRED_PROGRAMS, RemoteLoginCommand,
    RunSecretIssuer, RunSecretSource, ServiceError, ServiceErrorCode, guest_drop_message,
};
use taovm_domain::{
    ClipboardPolicy as DomainClipboardPolicy, GuestFamily, LifecycleState, MachineId, Timestamp,
};
use taovm_guest_host::{
    AuditEntry, ExecMode, ExecPolicy, ExecRequest, ExecStatusView, FileOperationView, FileOutcome,
    FileRequest, FileStatusView, FileWaitTicket, GuestChannelService, GuestChannelTransport,
    GuestHostError, GuestHostStatus, ListenerState, OutputPage, OutputStream, PairingOffer,
    TerminalPhase, TerminalView, generate_run_secret,
};
use taovm_transfer::ClipboardDirection;
use taovm_transfer_session::{ImageSyncStatus, TextSyncStatus};

/// 系统 CSPRNG 适配器。
///
/// 只把协议库的 ring 随机源转发成应用端口；失败即返回错误，绝不用时间/PID
/// 或固定值兜底。应用层因此不需要依赖加密库（架构门禁也检查这一点）。
struct SystemRunSecretSource;

impl RunSecretSource for SystemRunSecretSource {
    /// 生成 32 字节高熵运行秘密；错误文本不含秘密本身。
    fn generate(&self) -> Result<[u8; 32], ServiceError> {
        generate_run_secret().map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                format!("无法生成运行秘密：{}", error.message()),
            )
            .with_hint("系统随机源不可用；TaoVM 不会退化为弱随机运行秘密")
        })
    }
}

/// 组装产品运行秘密发放器；构造本身不生成秘密。
pub(crate) fn system_run_credentials(
    machines: Arc<dyn MachineRepository>,
) -> (ManagerRunCredentials, Arc<RunSecretIssuer>) {
    let issuer = Arc::new(RunSecretIssuer::new(Arc::new(SystemRunSecretSource)));
    (
        ManagerRunCredentials::new(machines, Arc::clone(&issuer)),
        issuer,
    )
}

/// 运行凭据端口的产品实现。
///
/// 约束：只有“运行中、会话被引擎观测确认、且引擎通过 `RunSessionAuthority`
/// 确认过受控存活”的机器才可能拿到凭据。前两项来自仓储，是**一致性门槛**；
/// 第三项才是存活证明。任何一项不成立都给出明确分类，不生成替代秘密。
pub(crate) struct ManagerRunCredentials {
    machines: Arc<dyn MachineRepository>,
    /// 引擎确认的存活代次与已签发秘密（同一实例，只存内存）。
    issuer: Arc<RunSecretIssuer>,
}

impl ManagerRunCredentials {
    /// 使用与管理器同一个机器仓储与发放器。
    pub(crate) fn new(machines: Arc<dyn MachineRepository>, issuer: Arc<RunSecretIssuer>) -> Self {
        Self { machines, issuer }
    }

    /// 仓储侧一致性检查：只回答“当前会话代次是多少”，不是存活证明。
    ///
    /// 返回 `Err(state)` 表示界面应立即展示的阻断原因（机器不存在/未运行/
    /// 会话未确认）。
    fn session_generation(&self, id: MachineId) -> Result<u64, GuestRunCredentialState> {
        let machine = match self.machines.load(id) {
            Ok(Some(machine)) => machine,
            Ok(None) => {
                return Err(GuestRunCredentialState::NoSession {
                    reason: format!("找不到虚拟机 {id} 的记录"),
                });
            }
            Err(error) => {
                return Err(GuestRunCredentialState::NoSession {
                    reason: format!("读取虚拟机记录失败：{}", error.message()),
                });
            }
        };
        let running = matches!(
            machine.state(),
            LifecycleState::Running | LifecycleState::Paused
        );
        if !running {
            return Err(GuestRunCredentialState::NoSession {
                reason: format!("虚拟机当前是{}", machine.state().label()),
            });
        }
        let Some(session) = machine.session() else {
            return Err(GuestRunCredentialState::NoSession {
                reason: "虚拟机没有活动运行会话".to_owned(),
            });
        };
        if !session.is_verified() {
            return Err(GuestRunCredentialState::Unavailable {
                reason: "运行会话尚未被引擎观测确认".to_owned(),
                hint: "在概览页重新观察当前会话；未确认的会话不能作为配对依据".to_owned(),
            });
        }
        Ok(session.generation())
    }

    /// 把发放器状态与仓储会话代次对齐；跨代次的凭据一律拒绝。
    fn checked(
        &self,
        issued: GuestRunCredentialState,
        session_generation: u64,
    ) -> GuestRunCredentialState {
        let mismatch = || GuestRunCredentialState::Unavailable {
            reason: "引擎确认的运行代次与当前会话不一致".to_owned(),
            hint: "重新启动虚拟机并等待引擎确认；旧代次的秘密不能用于当前会话".to_owned(),
        };
        match issued {
            GuestRunCredentialState::Available(credential)
                if credential.generation() == session_generation =>
            {
                GuestRunCredentialState::Available(credential)
            }
            GuestRunCredentialState::ReadyToIssue { generation }
                if generation == session_generation =>
            {
                GuestRunCredentialState::ReadyToIssue { generation }
            }
            GuestRunCredentialState::Available(_)
            | GuestRunCredentialState::ReadyToIssue { .. } => mismatch(),
            other => other,
        }
    }
}

impl GuestRunCredentials for ManagerRunCredentials {
    /// 快照路径：只读；不得因为界面刷新而签发秘密。
    fn state(&self, id: MachineId) -> GuestRunCredentialState {
        let generation = match self.session_generation(id) {
            Ok(generation) => generation,
            Err(state) => return state,
        };
        self.checked(self.issuer.state(id), generation)
    }

    /// 用户主动开始配对/重连：引擎确认过存活时签发或复用本次运行秘密。
    fn issue_for_pairing(&self, id: MachineId) -> GuestRunCredentialState {
        let generation = match self.session_generation(id) {
            Ok(generation) => generation,
            Err(state) => return state,
        };
        self.checked(self.issuer.issue_for_pairing(id), generation)
    }
}

/// 当前进程已登记的受控 Ubuntu Continue+Tools 会话（机器 → 运行代次）。
///
/// 为什么与 `ManagerGuestHost` 共享而不是读取配置或上一次通道状态：停止通道
/// 后重连仍必须使用 guestfwd，但停机、启动失败、新代次、普通直连和其它机器
/// 又必须立即回退直连。只有真正完成受控登记且代次精确匹配的运行才有资格；
/// 每次启动/重连重新查表，锁只保护短临界区，不跨任何 I/O。
#[derive(Clone, Default)]
pub(crate) struct UbuntuToolsSessions {
    generations: Arc<Mutex<BTreeMap<MachineId, u64>>>,
}

impl UbuntuToolsSessions {
    /// 构造空登记表；管理器装配与测试夹具共用同一结构。
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 锁中毒恢复：单个持有者 panic 不能永久阻断其它机器的通道路由。
    fn lock(&self) -> MutexGuard<'_, BTreeMap<MachineId, u64>> {
        self.generations
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// 是否存在该机器任一登记代次（含启动/运行/收尾）。
    pub(crate) fn contains_machine(&self, id: MachineId) -> bool {
        self.lock().contains_key(&id)
    }

    /// 登记受控 Ubuntu Continue+Tools 会话；同机新代次替换旧登记，避免残留。
    pub(crate) fn register(&self, id: MachineId, generation: u64) {
        self.lock().insert(id, generation);
    }

    /// 精确代次查询；仅登记代次可用于暂停/继续等托管会话更新。
    pub(crate) fn is_registered(&self, id: MachineId, generation: u64) -> bool {
        self.lock().get(&id) == Some(&generation)
    }

    /// 仅当登记仍匹配该代次时移除并返回 true；迟到终态/失败不会误删新代次。
    pub(crate) fn take(&self, id: MachineId, generation: u64) -> bool {
        let mut sessions = self.lock();
        if sessions.get(&id) == Some(&generation) {
            sessions.remove(&id);
            true
        } else {
            false
        }
    }

    /// 根据当前受控登记返回本次请求的通道模式；未登记、旧代次、其它机器
    /// 或非法代次 0 一律 fail closed 为 `Direct`。
    pub(crate) fn channel_transport(
        &self,
        id: MachineId,
        generation: u64,
    ) -> GuestChannelTransport {
        if generation != 0 && self.is_registered(id, generation) {
            GuestChannelTransport::Guestfwd
        } else {
            GuestChannelTransport::Direct
        }
    }
}

/// 宿主通道端口的产品实现：只做类型换算与错误归类。
pub(crate) struct ManagerGuestHost {
    service: GuestChannelService,
    /// 共享目录授权台账；启动通道时读取已确认记录，运行中变更时同步。
    shares: Arc<taovm_application::SharedFolderService>,
    /// 与 `ManagerBackend` 共享的受控 Ubuntu Tools 登记；每次启动/重连据此
    /// 重新计算传输模式，避免停止通道后重连丢失 guestfwd 或把模式残留到直连。
    ubuntu_tools_sessions: UbuntuToolsSessions,
    /// 机器仓储；宿主要在受理命令前按来宾系统家族选择可信只读诊断策略。
    ///
    /// 通道服务使用跨家族只读诊断并集来创建执行面；真正的家族准入由本层在提交
    /// 前完成，避免 Windows 来宾接收 Unix 诊断名或反之。保留可选是为了让只做
    /// 通道生命周期测试的旧构造仍可编译；产品装配必须通过 [`Self::with_machines`]
    /// 注入仓储，未注入时仅走通道服务的基础策略复核。
    machines: Option<Arc<dyn MachineRepository>>,
}

impl ManagerGuestHost {
    /// 用适配器服务、共享台账与会话登记构造端口；构造时不绑定端口。
    pub(crate) fn new(
        service: GuestChannelService,
        shares: Arc<taovm_application::SharedFolderService>,
        ubuntu_tools_sessions: UbuntuToolsSessions,
    ) -> Self {
        Self {
            service,
            shares,
            ubuntu_tools_sessions,
            machines: None,
        }
    }

    /// 注入机器仓储，使受理前能按来宾系统家族选择产品诊断策略。
    ///
    /// 生产装配必须调用；缺少仓储时无法知道来宾家族，只能退回通道服务的并集
    /// 策略，不能用于产品授权判断。
    pub(crate) fn with_machines(mut self, machines: Arc<dyn MachineRepository>) -> Self {
        self.machines = Some(machines);
        self
    }

    /// 读取本机已确认的共享记录；台账错误必须阻止通道启动，不能退化成
    /// “没有共享”，否则用户会以为撤销已经落盘而数据面仍在使用旧授权。
    fn share_records(
        &self,
        id: MachineId,
    ) -> Result<Vec<taovm_transfer::ShareRecord>, GuestChannelError> {
        self.shares.active_records(id).map_err(|error| {
            channel_error(taovm_guest_host::GuestHostError::share_service_failed(
                error.wire_code(),
            ))
        })
    }
}

impl ManagerGuestHost {
    /// 把应用层取消令牌转成宿主等待循环可读的原子标志，并把错误换算为端口错误。
    fn file_execute_cancellable(
        &self,
        id: MachineId,
        request: FileRequest,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<FileOutcome, GuestChannelError> {
        let flag = cancel.shared_flag();
        self.service
            .file_execute_with_cancel(
                id.as_uuid(),
                request,
                owner,
                timeout_ms,
                Some(flag.as_ref()),
            )
            .map_err(channel_error)
    }

    /// 只把文件请求入队并返回持有原文件面的等待票面；不阻塞等待来宾轮询。
    ///
    /// 该函数在控制面策略闸门内被调用，必须只做校验与短暂加锁入队；等待/超时
    /// 轮询都留给 [`Self::file_wait_cancellable`] 在闸门外使用同一票面完成，不再
    /// 按机器查当前通道，因此通道停止/换代或同机后续提交都不会丢失原操作结果。
    fn file_submit_ticket_cancellable(
        &self,
        id: MachineId,
        request: FileRequest,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<(FileOperationView, FileWaitTicket), GuestChannelError> {
        let flag = cancel.shared_flag();
        self.service
            .file_submit_with_cancel_ticket(
                id.as_uuid(),
                request,
                owner,
                timeout_ms,
                Some(flag.as_ref()),
            )
            .map_err(channel_error)
    }

    /// 在策略闸门外等待已提交操作完成；规则层的已派发不确定语义原样返回。
    ///
    /// 优先使用票面携带的原文件面/操作资源并复核所属机器；只有未携带资源
    /// 的旧构造票面才回退到按机器查询的兼容入口。
    fn file_wait_cancellable(
        &self,
        id: MachineId,
        pending: &GuestFilePending,
        cancel: &CancelToken,
    ) -> Result<FileOutcome, GuestChannelError> {
        let flag = cancel.shared_flag();
        if let Some(resource) = pending.wait_resource() {
            let ticket = resource.get::<FileWaitTicket>().ok_or_else(|| {
                channel_error(GuestHostError::file_rejected("file_invalid_state"))
            })?;
            return self
                .service
                .file_wait_ticket(
                    id.as_uuid(),
                    ticket.clone(),
                    pending.timeout_ms(),
                    Some(flag.as_ref()),
                )
                .map_err(channel_error);
        }
        let operation = Uuid::parse_str(pending.operation())
            .map_err(|_| channel_error(GuestHostError::file_rejected("file_invalid_state")))?;
        self.service
            .file_wait(
                id.as_uuid(),
                operation,
                pending.timeout_ms(),
                Some(flag.as_ref()),
            )
            .map_err(channel_error)
    }
}

impl GuestChannelHost for ManagerGuestHost {
    /// 只读状态；通道未启动时适配器从安全存储读取离线注册表。
    fn status(&self, id: MachineId) -> GuestChannelStatus {
        channel_status(self.service.status(id.as_uuid()))
    }

    /// 启动通道；运行凭据由应用用例提供，适配器不持久化它。
    /// 传输模式每次按当前 `(machine, generation)` 受控登记重新计算，避免旧模式
    /// 残留到停机、失败、普通直连或其它机器。
    fn start(
        &self,
        id: MachineId,
        credential: &GuestRunCredential,
    ) -> Result<GuestChannelStatus, GuestChannelError> {
        let binding =
            taovm_guest_host::RunBinding::new(credential.generation(), credential.expose_secret())
                .map_err(channel_error)?;
        let records = self.share_records(id)?;
        let transport = self
            .ubuntu_tools_sessions
            .channel_transport(id, credential.generation());
        self.service
            .start_with_shares_and_transport(
                id.as_uuid(),
                binding,
                taovm_transfer::ClipboardPolicy::default(),
                &records,
                &[],
                transport,
            )
            .map(channel_status)
            .map_err(channel_error)
    }

    /// 把领域方向换算成数据面方向；关闭仍保留文本能力声明，但协调器拒绝
    /// 收发并由状态报告 `direction_disabled`。默认不启用图片，经选项入口启动。
    /// 首次启动与停止通道后的重连都走选项入口：按共享受控登记重算传输模式，
    /// 保证同一 Ubuntu Tools 运行代次重连仍为 guestfwd，登记清除后立即回退直连。
    fn start_with_clipboard(
        &self,
        id: MachineId,
        credential: &GuestRunCredential,
        clipboard: DomainClipboardPolicy,
        avoided_ports: &[u16],
    ) -> Result<GuestChannelStatus, GuestChannelError> {
        self.start_with_clipboard_options(id, credential, clipboard, false, avoided_ports)
    }

    /// 产品适配器把领域方向与独立的图片开关换算成数据面策略；图片默认关闭。
    /// 传输模式同样按当前 `(machine, generation)` 受控登记重算，与图片开关
    /// 独立：保留 P13 图片策略，同时确保停止通道后重连仍为 guestfwd、登记清除
    /// 后立即回退 Direct。
    fn start_with_clipboard_options(
        &self,
        id: MachineId,
        credential: &GuestRunCredential,
        clipboard: DomainClipboardPolicy,
        images: bool,
        avoided_ports: &[u16],
    ) -> Result<GuestChannelStatus, GuestChannelError> {
        let binding =
            taovm_guest_host::RunBinding::new(credential.generation(), credential.expose_secret())
                .map_err(channel_error)?;
        let records = self.share_records(id)?;
        let transport = self
            .ubuntu_tools_sessions
            .channel_transport(id, credential.generation());
        self.service
            .start_with_shares_and_transport(
                id.as_uuid(),
                binding,
                transfer_clipboard_policy(clipboard, images),
                &records,
                avoided_ports,
                transport,
            )
            .map(channel_status)
            .map_err(channel_error)
    }

    /// 运行中保存配置时同步策略；关闭图片/方向立即作用于活跃数据面。
    fn clipboard_policy_changed(
        &self,
        id: MachineId,
        clipboard: DomainClipboardPolicy,
        images: bool,
    ) -> Result<(), GuestChannelError> {
        self.service
            .update_clipboard_policy(id.as_uuid(), transfer_clipboard_policy(clipboard, images))
            .map(|_| ())
            .map_err(channel_error)
    }

    /// 把用户刚确认/撤销的共享集合同步到已认证数据面。
    ///
    /// 通道未启动时返回明确错误，由应用层按“下次连接生效”处理；已在运行的
    /// 通道若同步失败则上抛，不能把“界面已撤销、数据面仍可写”说成成功。
    fn share_grants_changed(
        &self,
        id: MachineId,
        records: &[taovm_transfer::ShareRecord],
    ) -> Result<(), GuestChannelError> {
        self.service
            .replace_share_grants(id.as_uuid(), records)
            .map_err(channel_error)
    }

    /// 重置本机固定回环端口；不删除身份与配对记录。
    fn reset_listener_port(&self, id: MachineId) -> Result<GuestChannelStatus, GuestChannelError> {
        self.service
            .reset_listener_port(id.as_uuid())
            .map(channel_status)
            .map_err(channel_error)
    }

    /// 批准当前续接请求；只接受页面上当前显示的那一条。
    fn approve_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestChannelStatus, GuestChannelError> {
        let request_id = Uuid::parse_str(request_id)
            .map_err(|_| GuestChannelError::new("invalid_request", "续接请求标识不是合法 UUID"))?;
        self.service
            .approve_refresh(id.as_uuid(), request_id)
            .map(channel_status)
            .map_err(channel_error)
    }

    /// 拒绝当前续接请求；对该请求终局。
    fn reject_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestChannelStatus, GuestChannelError> {
        let request_id = Uuid::parse_str(request_id)
            .map_err(|_| GuestChannelError::new("invalid_request", "续接请求标识不是合法 UUID"))?;
        self.service
            .reject_refresh(id.as_uuid(), request_id)
            .map(channel_status)
            .map_err(channel_error)
    }

    /// 清除未批准的续接请求，让设备重新发起（不批准、不拒绝）。
    fn restart_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestChannelStatus, GuestChannelError> {
        let request_id = Uuid::parse_str(request_id)
            .map_err(|_| GuestChannelError::new("invalid_request", "续接请求标识不是合法 UUID"))?;
        self.service
            .restart_refresh(id.as_uuid(), request_id)
            .map(channel_status)
            .map_err(channel_error)
    }

    /// 启动前预绑定固定回环端口；无授权、无配对窗口，仅给 QEMU chardev 目标。
    fn prepare_listener(
        &self,
        id: MachineId,
        avoided_ports: &[u16],
    ) -> Result<u16, GuestChannelError> {
        self.service
            .prepare_listener(id.as_uuid(), avoided_ports)
            .map_err(channel_error)
    }

    /// Reuse the host adapter's locked reservation and persistent identity;
    /// this step does not issue a run secret or a pairing code.
    fn prepare_macos_bootstrap(
        &self,
        id: MachineId,
        avoided_ports: &[u16],
    ) -> Result<(String, u16), GuestChannelError> {
        self.service
            .prepare_macos_bootstrap(id.as_uuid(), avoided_ports)
            .map_err(channel_error)
    }

    /// 释放未接管的预绑定监听；已启动会话的通道不受影响。
    fn release_prepared_listener(&self, id: MachineId) -> Result<(), GuestChannelError> {
        self.service.release_prepared_listener(id.as_uuid());
        Ok(())
    }

    /// 开启一次性配对窗口；配对码只返回给调用方显示一次。
    fn begin_pairing(&self, id: MachineId) -> Result<GuestPairingCode, GuestChannelError> {
        self.service
            .begin_pairing(id.as_uuid())
            .map(pairing_code)
            .map_err(channel_error)
    }

    /// 关闭窗口；未启动时适配器返回明确错误，由应用层当作空操作。
    fn cancel_pairing(&self, id: MachineId) -> Result<(), GuestChannelError> {
        self.service
            .cancel_pairing(id.as_uuid())
            .map_err(channel_error)
    }

    /// 撤销来宾；返回是否确实移除了配对记录。通道未启动时走离线注册表。
    /// 撤销来宾；适配器的 `false` 表示该指纹此前已撤销（没有任何更改）。
    fn revoke(
        &self,
        id: MachineId,
        fingerprint: &str,
    ) -> Result<GuestRevokeOutcome, GuestChannelError> {
        self.service
            .revoke(id.as_uuid(), fingerprint)
            .map(|was_paired| {
                if was_paired {
                    GuestRevokeOutcome::Revoked
                } else {
                    GuestRevokeOutcome::AlreadyRevoked
                }
            })
            .map_err(channel_error)
    }

    /// 重置本机通道身份与配对记录；通道运行中由适配器拒绝。
    fn reset_identity(&self, id: MachineId) -> Result<GuestChannelStatus, GuestChannelError> {
        self.service
            .reset_local_identity(id.as_uuid())
            .map(channel_status)
            .map_err(channel_error)
    }

    /// 停止通道；不删除持久身份，可再次启动。
    ///
    /// 适配器在第二个实例上会返回 `channel_busy`：这种情况必须原样上抛，
    /// 让界面区分“已停止”和“别人的通道仍在监听”。
    fn stop(&self, id: MachineId) -> Result<(), GuestChannelError> {
        self.service
            .stop(id.as_uuid())
            .map(|_status| ())
            .map_err(channel_error)
    }

    /// 只在通道仍绑定到 `expected_generation` 时停止；适配器在锁内比较后再移除。
    ///
    /// 应用用例用它清理“读到的旧代次”；读与停之间若已经建立新一代，这里返回
    /// `false` 且不改变任何状态，不会误关新通道。
    fn stop_if_generation(
        &self,
        id: MachineId,
        expected_generation: u64,
    ) -> Result<bool, GuestChannelError> {
        // 适配器在锁内比较代次后再移除；这里不做二次判断，避免在两层之间
        // 引入新的竞态窗口。
        Ok(self
            .service
            .stop_if_generation(id.as_uuid(), expected_generation))
    }

    /// 文本状态原样透传就绪与 blocker；界面不得自行推断“已就绪”。
    fn text_status(&self, id: MachineId) -> Result<GuestTextStatus, GuestChannelError> {
        Ok(guest_text_status(
            self.service.text_sync_status(id.as_uuid()),
        ))
    }

    /// 纯只读文本状态：不刷新/取消/取基线，也不探测平台剪贴板。
    fn text_status_read_only(&self, id: MachineId) -> Result<GuestTextStatus, GuestChannelError> {
        Ok(guest_text_status(
            self.service.text_sync_status_read_only(id.as_uuid()),
        ))
    }

    /// 图片状态原样透传；未启用/未就绪原因由协调器给出，界面不自行推断。
    fn image_status(&self, id: MachineId) -> Result<GuestImageStatus, GuestChannelError> {
        Ok(guest_image_status(
            self.service.image_sync_status(id.as_uuid()),
        ))
    }

    /// 纯只读图片状态：不刷新权限/锁屏、不取消 pending、不探测平台剪贴板。
    fn image_status_read_only(&self, id: MachineId) -> Result<GuestImageStatus, GuestChannelError> {
        Ok(guest_image_status(
            self.service.image_sync_status_read_only(id.as_uuid()),
        ))
    }

    /// 显式发送图片；PNG 与策略错误原样上抛，不包装成成功。
    fn image_send(
        &self,
        id: MachineId,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<(), GuestChannelError> {
        self.service
            .send_image(id.as_uuid(), name, bytes)
            .map(|_| ())
            .map_err(channel_error)
    }

    /// 显式发送文本；适配器的稳定错误码原样上抛。
    fn text_send(&self, id: MachineId, text: String) -> Result<(), GuestChannelError> {
        self.service
            .send_text(id.as_uuid(), text)
            .map(|_| ())
            .map_err(channel_error)
    }

    /// 焦点变化立即取消滞留文本；失败不能伪装成已停止。
    fn text_focus(&self, id: MachineId, focused: bool) -> Result<(), GuestChannelError> {
        self.service
            .set_text_focus(id.as_uuid(), focused)
            .map(|_| ())
            .map_err(channel_error)
    }

    /// 暂停/恢复；暂停取消滞留文本。
    fn text_suspend(&self, id: MachineId, suspended: bool) -> Result<(), GuestChannelError> {
        self.service
            .set_text_suspended(id.as_uuid(), suspended)
            .map(|_| ())
            .map_err(channel_error)
    }

    /// 轮询真实系统剪贴板；未聚焦/未 pause 时适配器不会读取。
    fn text_poll_local(&self, id: MachineId) -> Result<bool, GuestChannelError> {
        self.service
            .poll_local_text(id.as_uuid())
            .map_err(channel_error)
    }

    /// 系统锁屏/解锁：交给宿主适配器对所有通道生效。
    fn text_locked(&self, locked: bool) -> Result<(), GuestChannelError> {
        self.service
            .set_system_locked(locked)
            .map(|_| ())
            .map_err(channel_error)
    }

    /// 执行面状态：适配器未配置执行面时仍返回 `enabled=false` 的完整快照。
    fn exec_status(&self, id: MachineId) -> GuestExecStatus {
        guest_exec_status(self.service.exec_status(id.as_uuid()))
    }

    /// 执行面纯只读状态：不推进终端超时/状态机。
    fn exec_status_read_only(&self, id: MachineId) -> GuestExecStatus {
        guest_exec_status(self.service.exec_status_read_only(id.as_uuid()))
    }

    /// 文件面状态：只读，适配器未配置文件面时返回 `enabled=false`。
    fn file_status(&self, id: MachineId) -> GuestFileStatus {
        guest_file_status(self.service.file_status(id.as_uuid()))
    }

    /// 文件面纯只读状态：不推进操作超时/状态机。
    fn file_status_read_only(&self, id: MachineId) -> GuestFileStatus {
        guest_file_status(self.service.file_status_read_only(id.as_uuid()))
    }

    /// 受理命令：请求先换算成规则层 DTO，再按来宾系统家族做产品策略复核，
    /// 最后交给共享通道执行面排队；策略错码沿用规则层稳定码。
    fn exec_submit(
        &self,
        id: MachineId,
        request: GuestExecRequest,
        owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        let request = guest_exec_request(request)?;
        self.validate_product_exec(id, &request)?;
        self.service
            .exec_submit(id.as_uuid(), request, owner)
            .map(guest_exec_terminal)
            .map_err(channel_error)
    }

    /// 提交 macOS 远程登录固定命令：只接受宿主内部构造的 [`RemoteLoginCommand`]，
    /// 再次确认目标机器确实是 macOS 后才交给共享执行面。
    ///
    /// 这里刻意不复用通用 `guest_exec` 的产品允许列表：那套列表只允许只读诊断，
    /// 不能因为内部结构化能力而放宽给 AI 任意调用。固定参数枚举 + 通道策略并集 +
    /// Tools 端 `allowed_programs` 三道边界共同约束实际可执行的程序。
    fn exec_fixed_submit(
        &self,
        id: MachineId,
        command: RemoteLoginCommand,
        owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        {
            let machines = self.machines.as_ref().ok_or_else(|| {
                channel_error(GuestHostError::exec_rejected("exec_invalid_state"))
            })?;
            let machine = machines
                .load(id)
                .map_err(|_| channel_error(GuestHostError::exec_rejected("exec_invalid_state")))?;
            let Some(machine) = machine else {
                return Err(channel_error(GuestHostError::exec_not_connected()));
            };
            if machine.spec().guest.family != GuestFamily::Macos {
                return Err(channel_error(GuestHostError::exec_rejected(
                    "exec_invalid_request",
                )));
            }
        }
        let request = guest_exec_request(command.request())?;
        self.service
            .exec_submit(id.as_uuid(), request, owner)
            .map(guest_exec_terminal)
            .map_err(channel_error)
    }

    /// 写入 stdin 后返回刷新后的终端视图（表示“动作已受理”，不是执行结果）。
    fn exec_write(
        &self,
        id: MachineId,
        terminal: &str,
        data: String,
        owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        let terminal = parse_exec_terminal(terminal)?;
        self.service
            .exec_write(id.as_uuid(), terminal, data, owner)
            .map_err(channel_error)?;
        self.exec_terminal(id, terminal)
    }

    /// 关闭 stdin 后返回刷新后的终端视图。
    fn exec_close_input(
        &self,
        id: MachineId,
        terminal: &str,
        owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        let terminal = parse_exec_terminal(terminal)?;
        self.service
            .exec_close_input(id.as_uuid(), terminal, owner)
            .map_err(channel_error)?;
        self.exec_terminal(id, terminal)
    }

    /// 取消终端后返回刷新后的终端视图。
    fn exec_cancel(
        &self,
        id: MachineId,
        terminal: &str,
        owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        let terminal = parse_exec_terminal(terminal)?;
        self.service
            .exec_cancel(id.as_uuid(), terminal, Some(owner))
            .map_err(channel_error)?;
        self.exec_terminal(id, terminal)
    }

    /// 增量读取输出。
    fn exec_read(
        &self,
        id: MachineId,
        terminal: &str,
        after_seq: u64,
        max_chunks: usize,
    ) -> Result<GuestExecOutput, GuestChannelError> {
        let terminal = parse_exec_terminal(terminal)?;
        self.service
            .exec_output(id.as_uuid(), terminal, after_seq, max_chunks)
            .map(guest_exec_output)
            .map_err(channel_error)
    }

    /// 最近的执行审计（已脱敏）。
    fn exec_audit(&self, id: MachineId, limit: usize) -> Vec<GuestExecAuditEntry> {
        self.service
            .exec_audit(id.as_uuid(), limit)
            .into_iter()
            .map(guest_exec_audit)
            .collect()
    }

    /// 停掉某客户端的在跑终端（或 `None` 停全部）；只取消终端，不置“用户接管”态。
    fn exec_stop_client(&self, id: MachineId, client: Option<&str>) -> usize {
        self.service.exec_stop_client(id.as_uuid(), client)
    }

    /// 用户显式接管：置 `taken_over` 并阻止新提交，直到 `exec_resume`。
    fn exec_takeover(&self, id: MachineId) -> Result<usize, GuestChannelError> {
        self.service
            .exec_takeover(id.as_uuid())
            .map_err(channel_error)
    }

    /// 结束用户接管。
    fn exec_resume(&self, id: MachineId) -> bool {
        self.service.exec_resume(id.as_uuid()).unwrap_or(false)
    }

    /// 列举来宾授权根目录一层；读操作也记录真实调用方归属。
    #[allow(clippy::too_many_arguments)]
    fn file_list(
        &self,
        id: MachineId,
        root: &str,
        path: Option<&str>,
        timeout_ms: Option<u64>,
        owner: &str,
        cancel: &CancelToken,
    ) -> Result<GuestFileListing, GuestChannelError> {
        let outcome = self.file_execute_cancellable(
            id,
            FileRequest::List {
                root: root.to_owned(),
                path: path.map(str::to_owned),
            },
            owner,
            timeout_ms,
            cancel,
        )?;
        match outcome {
            FileOutcome::Listing {
                entries,
                truncated,
                skipped,
            } => Ok(GuestFileListing {
                root: root.to_owned(),
                path: path.map(str::to_owned),
                entries: entries
                    .into_iter()
                    .map(|entry| GuestFileEntry {
                        name: entry.name,
                        kind: entry.kind.as_str().to_owned(),
                        size: entry.size,
                    })
                    .collect(),
                truncated,
                skipped,
            }),
            _ => Err(channel_error(GuestHostError::file_rejected(
                "file_invalid_state",
            ))),
        }
    }

    /// 读取来宾受控文件分块；读操作也记录真实调用方归属。
    #[allow(clippy::too_many_arguments)]
    fn file_read(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        offset: u64,
        max_bytes: u32,
        timeout_ms: Option<u64>,
        owner: &str,
        cancel: &CancelToken,
    ) -> Result<GuestFileRead, GuestChannelError> {
        let outcome = self.file_execute_cancellable(
            id,
            FileRequest::Read {
                root: root.to_owned(),
                path: path.to_owned(),
                offset,
                max_bytes,
            },
            owner,
            timeout_ms,
            cancel,
        )?;
        match outcome {
            FileOutcome::Read {
                offset,
                next_offset,
                eof,
                size,
                chunk_sha256,
                data_base64,
            } => Ok(GuestFileRead {
                root: root.to_owned(),
                path: path.to_owned(),
                offset,
                next_offset,
                eof,
                size,
                chunk_sha256,
                data_base64,
            }),
            _ => Err(channel_error(GuestHostError::file_rejected(
                "file_invalid_state",
            ))),
        }
    }

    /// 原子写入来宾受控文件。
    #[allow(clippy::too_many_arguments)]
    fn file_write(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        data: &[u8],
        overwrite: bool,
        sha256: Option<&str>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFileWriteResult, GuestChannelError> {
        let outcome = self.file_execute_cancellable(
            id,
            FileRequest::Write {
                root: root.to_owned(),
                path: path.to_owned(),
                data: data.to_vec(),
                overwrite,
                sha256: sha256.map(str::to_owned),
            },
            owner,
            timeout_ms,
            cancel,
        )?;
        match outcome {
            FileOutcome::Written {
                bytes,
                sha256,
                overwritten,
            } => Ok(GuestFileWriteResult {
                root: root.to_owned(),
                path: path.to_owned(),
                bytes,
                sha256,
                overwritten,
            }),
            _ => Err(channel_error(GuestHostError::file_rejected(
                "file_invalid_state",
            ))),
        }
    }

    /// 上传一个分块；未提供标识时生成新会话 UUID。
    #[allow(clippy::too_many_arguments)]
    fn file_upload(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        upload_id: Option<&str>,
        offset: u64,
        data: &[u8],
        finish: bool,
        overwrite: bool,
        sha256: Option<&str>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFileUploadResult, GuestChannelError> {
        let upload_id = match upload_id {
            Some(raw) => Uuid::parse_str(raw.trim())
                .map_err(|_| GuestChannelError::new("invalid_input", "upload_id 必须是 UUID"))?,
            None => Uuid::new_v4(),
        };
        let outcome = self.file_execute_cancellable(
            id,
            FileRequest::Upload {
                upload_id,
                root: root.to_owned(),
                path: path.to_owned(),
                offset,
                data: data.to_vec(),
                finish,
                overwrite,
                sha256: sha256.map(str::to_owned),
            },
            owner,
            timeout_ms,
            cancel,
        )?;
        match outcome {
            FileOutcome::Uploaded {
                upload_id,
                next_offset,
                committed,
                bytes,
                sha256,
                overwritten,
            } => Ok(GuestFileUploadResult {
                root: root.to_owned(),
                path: path.to_owned(),
                upload_id: upload_id.to_string(),
                next_offset,
                committed,
                bytes,
                sha256,
                overwritten,
            }),
            _ => Err(channel_error(GuestHostError::file_rejected(
                "file_invalid_state",
            ))),
        }
    }

    /// 同一来宾授权根内移动文件。
    fn file_move(
        &self,
        id: MachineId,
        root: &str,
        from: &str,
        to: &str,
        overwrite: bool,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFileMoveResult, GuestChannelError> {
        let outcome = self.file_execute_cancellable(
            id,
            FileRequest::Move {
                root: root.to_owned(),
                from: from.to_owned(),
                to: to.to_owned(),
                overwrite,
            },
            owner,
            timeout_ms,
            cancel,
        )?;
        match outcome {
            FileOutcome::Moved { overwritten } => Ok(GuestFileMoveResult {
                root: root.to_owned(),
                from: from.to_owned(),
                to: to.to_owned(),
                overwritten,
            }),
            _ => Err(channel_error(GuestHostError::file_rejected(
                "file_invalid_state",
            ))),
        }
    }

    /// 短提交来宾文件写入，返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn file_write_submit(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        data: &[u8],
        overwrite: bool,
        sha256: Option<&str>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFilePending, GuestChannelError> {
        let (view, ticket) = self.file_submit_ticket_cancellable(
            id,
            FileRequest::Write {
                root: root.to_owned(),
                path: path.to_owned(),
                data: data.to_vec(),
                overwrite,
                sha256: sha256.map(str::to_owned),
            },
            owner,
            timeout_ms,
            cancel,
        )?;
        Ok(GuestFilePending::new(
            view.operation.to_string(),
            timeout_ms,
            GuestFilePendingContext::Write {
                root: root.to_owned(),
                path: path.to_owned(),
            },
        )
        .with_wait_resource(GuestFileWaitResource::new(ticket)))
    }

    /// 短提交来宾上传分块，返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn file_upload_submit(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        upload_id: Option<&str>,
        offset: u64,
        data: &[u8],
        finish: bool,
        overwrite: bool,
        sha256: Option<&str>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFilePending, GuestChannelError> {
        let upload_id = match upload_id {
            Some(raw) => Uuid::parse_str(raw.trim())
                .map_err(|_| GuestChannelError::new("invalid_input", "upload_id 必须是 UUID"))?,
            None => Uuid::new_v4(),
        };
        let (view, ticket) = self.file_submit_ticket_cancellable(
            id,
            FileRequest::Upload {
                upload_id,
                root: root.to_owned(),
                path: path.to_owned(),
                offset,
                data: data.to_vec(),
                finish,
                overwrite,
                sha256: sha256.map(str::to_owned),
            },
            owner,
            timeout_ms,
            cancel,
        )?;
        Ok(GuestFilePending::new(
            view.operation.to_string(),
            timeout_ms,
            GuestFilePendingContext::Upload {
                root: root.to_owned(),
                path: path.to_owned(),
            },
        )
        .with_wait_resource(GuestFileWaitResource::new(ticket)))
    }

    /// 短提交来宾文件移动，返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn file_move_submit(
        &self,
        id: MachineId,
        root: &str,
        from: &str,
        to: &str,
        overwrite: bool,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFilePending, GuestChannelError> {
        let (view, ticket) = self.file_submit_ticket_cancellable(
            id,
            FileRequest::Move {
                root: root.to_owned(),
                from: from.to_owned(),
                to: to.to_owned(),
                overwrite,
            },
            owner,
            timeout_ms,
            cancel,
        )?;
        Ok(GuestFilePending::new(
            view.operation.to_string(),
            timeout_ms,
            GuestFilePendingContext::Move {
                root: root.to_owned(),
                from: from.to_owned(),
                to: to.to_owned(),
            },
        )
        .with_wait_resource(GuestFileWaitResource::new(ticket)))
    }

    /// 在策略闸门外等待已提交文件操作完成并还原类型化结果。
    fn file_wait(
        &self,
        id: MachineId,
        pending: GuestFilePending,
        cancel: &CancelToken,
    ) -> Result<GuestFileCompletion, GuestChannelError> {
        let context = pending.context().clone();
        let outcome = self.file_wait_cancellable(id, &pending, cancel)?;
        match (context, outcome) {
            (
                GuestFilePendingContext::Write { root, path },
                FileOutcome::Written {
                    bytes,
                    sha256,
                    overwritten,
                },
            ) => Ok(GuestFileCompletion::Written(GuestFileWriteResult {
                root,
                path,
                bytes,
                sha256,
                overwritten,
            })),
            (
                GuestFilePendingContext::Upload { root, path },
                FileOutcome::Uploaded {
                    upload_id,
                    next_offset,
                    committed,
                    bytes,
                    sha256,
                    overwritten,
                },
            ) => Ok(GuestFileCompletion::Uploaded(GuestFileUploadResult {
                root,
                path,
                upload_id: upload_id.to_string(),
                next_offset,
                committed,
                bytes,
                sha256,
                overwritten,
            })),
            (
                GuestFilePendingContext::Move { root, from, to },
                FileOutcome::Moved { overwritten },
            ) => Ok(GuestFileCompletion::Moved(GuestFileMoveResult {
                root,
                from,
                to,
                overwritten,
            })),
            _ => Err(channel_error(GuestHostError::file_rejected(
                "file_invalid_state",
            ))),
        }
    }

    /// 停掉某客户端（或全部）的活跃文件操作；不置接管态。
    fn file_stop_client(&self, id: MachineId, client: Option<&str>) -> usize {
        self.service.file_stop_client(id.as_uuid(), client)
    }

    /// 预检用户拖放的宿主普通文件；应用层随后补上机器名与目标展示名。
    fn drop_prepare(
        &self,
        id: MachineId,
        paths: &[String],
    ) -> Result<GuestDropPreview, GuestChannelError> {
        let job_id = Uuid::new_v4();
        let parsed: Vec<std::path::PathBuf> = paths.iter().map(std::path::PathBuf::from).collect();
        let preview = self
            .service
            .drop_prepare(id.as_uuid(), job_id, &parsed)
            .map_err(channel_error)?;
        let total_bytes = preview
            .files
            .iter()
            .fold(0u64, |sum, file| sum.saturating_add(file.byte_len));
        Ok(GuestDropPreview {
            job_id: job_id.to_string(),
            machine_id: id,
            machine_name: String::new(),
            directory_label: GUEST_DROP_DIRECTORY_LABEL.to_owned(),
            files: preview
                .files
                .into_iter()
                .map(|file| GuestDropFile {
                    name: file.name,
                    byte_len: file.byte_len,
                })
                .collect(),
            rejected: preview
                .rejected
                .into_iter()
                .map(|rejected| GuestDropRejected {
                    message: guest_drop_message(&rejected.code),
                    name: rejected.name,
                    code: rejected.code,
                })
                .collect(),
            total_bytes,
        })
    }

    /// 确认开始时解析作业 UUID；非法标识在触达适配器前拒绝。
    fn drop_confirm(
        &self,
        id: MachineId,
        job_id: &str,
    ) -> Result<GuestDropProgress, GuestChannelError> {
        let job_id = parse_drop_job(job_id)?;
        let progress = self
            .service
            .drop_confirm(id.as_uuid(), job_id)
            .map_err(channel_error)?;
        Ok(guest_drop_progress(id, progress))
    }

    /// 读取拖放进度；终态由宿主服务保留直到界面关闭。
    fn drop_progress(
        &self,
        id: MachineId,
        job_id: &str,
    ) -> Result<GuestDropProgress, GuestChannelError> {
        let job_id = parse_drop_job(job_id)?;
        let progress = self
            .service
            .drop_progress(id.as_uuid(), job_id)
            .map_err(channel_error)?;
        Ok(guest_drop_progress(id, progress))
    }

    /// 取消拖放作业；返回取消后的终态进度。
    fn drop_cancel(
        &self,
        id: MachineId,
        job_id: &str,
    ) -> Result<GuestDropProgress, GuestChannelError> {
        let job_id = parse_drop_job(job_id)?;
        let progress = self
            .service
            .drop_cancel(id.as_uuid(), job_id)
            .map_err(channel_error)?;
        Ok(guest_drop_progress(id, progress))
    }

    /// 关闭终态进度条目；运行中作业由服务拒绝。
    fn drop_dismiss(&self, id: MachineId, job_id: &str) -> Result<(), GuestChannelError> {
        let job_id = parse_drop_job(job_id)?;
        self.service
            .drop_dismiss(id.as_uuid(), job_id)
            .map_err(channel_error)
    }
}

impl ManagerGuestHost {
    /// 受理前按来宾系统家族做产品策略复核。
    ///
    /// 为什么在这里而不是只靠通道服务：通道服务全局只保留跨家族只读诊断并集，
    /// 否则无法同时服务 Linux/macOS/Windows 通道；真正对单台机器生效的允许列表
    /// 必须由本层读取机器家族后选择，确保 Windows 不接受 Unix 诊断名、Unix 不
    /// 接受 Windows-only 诊断名，且仍然拒绝 shell/提权/脚本扩展。
    fn validate_product_exec(
        &self,
        id: MachineId,
        request: &ExecRequest,
    ) -> Result<(), GuestChannelError> {
        let Some(machines) = &self.machines else {
            // 仅旧测试构造未注入仓储；产品装配（build_guest_service）总会注入。
            return Ok(());
        };
        let machine = machines
            .load(id)
            .map_err(|_| channel_error(GuestHostError::exec_rejected("exec_invalid_state")))?;
        let Some(machine) = machine else {
            return Err(channel_error(GuestHostError::exec_not_connected()));
        };
        let policy = product_exec_policy(machine.spec().guest.family);
        policy
            .validate_request(request)
            .map(|_| ())
            .map_err(|error| {
                channel_error(
                    GuestHostError::exec_rejected(error.code()).with_hint(error.user_action()),
                )
            })
    }

    /// 受理/控制类动作成功后取回终端视图；终端必须仍然存在（按规则层，它
    /// 刚被操作过，不会在同一把锁内被淘汰）。
    fn exec_terminal(
        &self,
        id: MachineId,
        terminal: uuid::Uuid,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        self.service
            .exec_terminal(id.as_uuid(), terminal)
            .map(guest_exec_terminal)
            .map_err(channel_error)
    }
}

/// Linux 来宾的可信只读诊断程序；全部为裸名，协议输入不靠绝对路径。
///
/// 与 Linux 只读介质模板保持一致：`sw_vers` 只属于 macOS，不放进 Linux 名单；
/// 不含 shell、提权或可能修改系统状态的程序。
const LINUX_PRODUCT_EXEC_PROGRAMS: [&str; 7] =
    ["uname", "whoami", "id", "pwd", "echo", "df", "uptime"];

/// macOS 来宾的可信只读诊断程序；在 Unix 基础集合上增加 `sw_vers`。
const MACOS_PRODUCT_EXEC_PROGRAMS: [&str; 8] = [
    "uname", "sw_vers", "whoami", "id", "pwd", "echo", "df", "uptime",
];

/// Windows 来宾的产品允许程序：只保留可信本机 `whoami` 与 `hostname`。
///
/// 两者在 `product_exec_policy` 里额外要求空参数列表：任何 `/option`、远程查询
/// 或写主机名参数都拒绝。协议仍传裸名（Windows 执行器只在解析阶段补 `.exe`）；
/// 不引入 `systeminfo`/`tasklist`/`netstat` 等工具，不包含 `echo` 等 shell 内建，
/// 也不放开 `cmd`/`powershell`。
const WINDOWS_PRODUCT_EXEC_PROGRAMS: [&str; 2] = ["whoami", "hostname"];

/// 按来宾系统家族取固定只读诊断名单。
///
/// 每个家族只拿自己的裸程序名集合；返回静态切片避免调用方改写授权。策略
/// 构造器固定不开启 shell 解释器，也不提权。
fn product_exec_programs(family: GuestFamily) -> &'static [&'static str] {
    match family {
        GuestFamily::Linux => &LINUX_PRODUCT_EXEC_PROGRAMS,
        GuestFamily::Macos => &MACOS_PRODUCT_EXEC_PROGRAMS,
        GuestFamily::Windows => &WINDOWS_PRODUCT_EXEC_PROGRAMS,
    }
}

/// 产品执行策略：按来宾系统家族只放行可信只读诊断命令。
///
/// 为什么由装配层给出固定集合而不是“常用命令全放开”：允许哪些程序是授权
/// 决定，不能由默认配置悄悄决定。本阶段还没有面向用户的允许列表编辑界面，
/// 所以这里取一个最小可解释的只读诊断集合；其它程序一律拒绝，用户需要更多
/// 命令时由后续配置界面显式添加（见 P16 设计文档的待确认项）。名单维持裸名
/// 作为协议输入，Unix 不剥除 `.exe`；不含 shell、不含提权、不含文件写入。
pub(crate) fn product_exec_policy(family: GuestFamily) -> ExecPolicy {
    let programs = product_exec_programs(family);
    let policy = ExecPolicy::restricted(programs);
    if family == GuestFamily::Windows {
        // 只收窄 Windows 产品策略：whoami/hostname 只允许无参数本机查询；
        // Linux/macOS 保持既有允许列表与参数行为不变。
        policy.with_no_arguments(programs)
    } else {
        policy
    }
}

/// 通道服务使用的跨家族只读诊断并集策略。
///
/// 为什么需要并集：`GuestChannelService` 的通道设置在进程级共享，无法在创建时
/// 知道每台机器的来宾家族；`ManagerGuestHost::validate_product_exec` 会在提交时
/// 按机器家族再次校验。这里只合并各家族已有的只读诊断裸名和固定远程登录
/// 结构化操作使用的程序名，不加入 shell、提权或任意参数入口，也不改变限额。
pub(crate) fn product_exec_channel_policy() -> ExecPolicy {
    let mut programs: Vec<&'static str> = Vec::new();
    for family in [GuestFamily::Linux, GuestFamily::Macos, GuestFamily::Windows] {
        for program in product_exec_programs(family) {
            if !programs.iter().any(|existing| existing == program) {
                programs.push(*program);
            }
        }
    }
    for program in REMOTE_LOGIN_REQUIRED_PROGRAMS {
        if !programs.contains(&program) {
            programs.push(program);
        }
    }
    ExecPolicy::restricted(&programs)
}

/// 解析宿主进程内生成的拖放作业标识；非法字符串直接拒绝为输入错误。
fn parse_drop_job(job_id: &str) -> Result<Uuid, GuestChannelError> {
    Uuid::parse_str(job_id.trim())
        .map_err(|_| GuestChannelError::new("invalid_input", "拖放作业标识必须是 UUID"))
}

/// 把宿主适配器的拖放进度换算成应用/DTO 视图；不包含路径、正文或摘要。
fn guest_drop_progress(
    id: MachineId,
    progress: taovm_guest_host::HostDropProgress,
) -> GuestDropProgress {
    let message = progress.error.as_deref().map(guest_drop_message);
    GuestDropProgress {
        job_id: progress.job_id.to_string(),
        machine_id: id,
        machine_name: String::new(),
        directory_label: GUEST_DROP_DIRECTORY_LABEL.to_owned(),
        phase: match progress.phase {
            taovm_guest_host::HostDropPhase::Queued => GuestDropPhase::Queued,
            taovm_guest_host::HostDropPhase::Running => GuestDropPhase::Running,
            taovm_guest_host::HostDropPhase::Completed => GuestDropPhase::Completed,
            taovm_guest_host::HostDropPhase::Cancelled => GuestDropPhase::Cancelled,
            taovm_guest_host::HostDropPhase::Failed => GuestDropPhase::Failed,
        },
        total_files: progress.total_files,
        completed_files: progress.completed_files,
        current_file: progress.current_file,
        current_bytes_sent: progress.current_bytes_sent,
        current_bytes_total: progress.current_bytes_total,
        failed_file: progress.failed_file,
        error: progress.error,
        message,
        cancelled: progress.cancelled,
    }
}

/// 应用层请求 → 规则层请求；`request_id` 只接受 UUID（幂等键的线上形状）。
fn guest_exec_request(request: GuestExecRequest) -> Result<ExecRequest, GuestChannelError> {
    let request_id = match request.request_id {
        Some(raw) => Some(
            uuid::Uuid::parse_str(raw.trim())
                .map_err(|_| GuestChannelError::new("invalid_input", "request_id 必须是 UUID"))?,
        ),
        None => None,
    };
    Ok(ExecRequest {
        request_id,
        program: request.program,
        args: request.args,
        cwd: request.cwd,
        env: request.env,
        timeout_ms: request.timeout_ms,
        max_output_bytes: request.max_output_bytes,
        label: request.label,
        mode: match request.mode {
            GuestExecMode::OneShot => ExecMode::OneShot,
            GuestExecMode::Terminal => ExecMode::Terminal,
        },
    })
}

/// 终端标识只接受 UUID；其它形状在触达适配器前拒绝。
fn parse_exec_terminal(terminal: &str) -> Result<uuid::Uuid, GuestChannelError> {
    uuid::Uuid::parse_str(terminal.trim())
        .map_err(|_| GuestChannelError::new("invalid_input", "terminal 必须是 UUID"))
}

/// 规则层模式 → 应用视图。
fn guest_exec_mode_view(mode: ExecMode) -> GuestExecMode {
    match mode {
        ExecMode::OneShot => GuestExecMode::OneShot,
        ExecMode::Terminal => GuestExecMode::Terminal,
    }
}

/// 规则层相位 → 应用视图。
fn guest_exec_phase_view(phase: TerminalPhase) -> GuestExecPhase {
    match phase {
        TerminalPhase::Queued => GuestExecPhase::Queued,
        TerminalPhase::Running => GuestExecPhase::Running,
        TerminalPhase::Exited => GuestExecPhase::Exited,
        TerminalPhase::Failed => GuestExecPhase::Failed,
        TerminalPhase::Cancelled => GuestExecPhase::Cancelled,
        TerminalPhase::TimedOut => GuestExecPhase::TimedOut,
        TerminalPhase::Truncated => GuestExecPhase::Truncated,
        TerminalPhase::TakenOver => GuestExecPhase::TakenOver,
        TerminalPhase::Superseded => GuestExecPhase::Superseded,
    }
}

/// 终端视图换算；字段已在适配器/规则层脱敏。
fn guest_exec_terminal(view: TerminalView) -> GuestExecTerminal {
    GuestExecTerminal {
        terminal: view.terminal.to_string(),
        session_id: view.session_id.to_string(),
        host_generation: view.host_generation,
        owner: view.owner,
        program: view.program,
        args: view.args,
        cwd: view.cwd,
        label: view.label,
        mode: guest_exec_mode_view(view.mode),
        phase: guest_exec_phase_view(view.phase),
        code: view.code,
        exit_code: view.exit_code,
        created_at: unix_ms(view.created_at_ms),
        started_at: view.started_at_ms.map(unix_ms),
        ended_at: view.ended_at_ms.map(unix_ms),
        deadline_at: view.deadline_ms.map(unix_ms),
        stdout_bytes: view.stdout_bytes,
        stderr_bytes: view.stderr_bytes,
        truncated: view.truncated,
        encoding_recovered: view.encoding_recovered,
    }
}

/// 执行面状态换算。
fn guest_exec_status(status: ExecStatusView) -> GuestExecStatus {
    GuestExecStatus {
        enabled: status.enabled,
        connected: status.connected,
        session_id: status.session_id.map(|id| id.to_string()),
        host_generation: status.host_generation,
        taken_over: status.taken_over,
        live: status.live,
        queued: status.queued,
        terminals: status
            .terminals
            .into_iter()
            .map(guest_exec_terminal)
            .collect(),
        last_error: status
            .last_error
            .map(|failure| taovm_application::GuestExecFailure {
                code: failure.code,
                action: failure.action,
                at: unix_ms(failure.at_unix_ms),
            }),
    }
}

/// 文件面状态换算；只保留围栏代次、计数与稳定错误码，不携带任何路径。
fn guest_file_status(status: FileStatusView) -> GuestFileStatus {
    GuestFileStatus {
        enabled: status.enabled,
        connected: status.connected,
        session_id: status.fence.map(|fence| fence.session_id.to_string()),
        host_generation: status.fence.map(|fence| fence.host_generation),
        queued: status.queued,
        live: status.live,
        last_error: status.last_error.map(|failure| GuestFileFailure {
            code: failure.code,
            action: failure.action,
            at: unix_ms(failure.at_unix_ms),
        }),
    }
}

/// 输出页换算。
fn guest_exec_output(page: OutputPage) -> GuestExecOutput {
    GuestExecOutput {
        terminal: page.terminal.to_string(),
        chunks: page
            .chunks
            .into_iter()
            .map(|chunk| GuestExecOutputChunk {
                seq: chunk.seq,
                stream: match chunk.stream {
                    OutputStream::Stdout => "stdout".to_owned(),
                    OutputStream::Stderr => "stderr".to_owned(),
                },
                data: chunk.data,
            })
            .collect(),
        next_seq: page.next_seq,
        finished: page.finished,
        truncated: page.truncated,
    }
}

/// 审计条目换算；参数与标签已脱敏。
fn guest_exec_audit(entry: AuditEntry) -> GuestExecAuditEntry {
    GuestExecAuditEntry {
        audit_id: entry.audit_id,
        terminal: entry.terminal.to_string(),
        owner: entry.owner,
        program: entry.program,
        args: entry.args,
        cwd: entry.cwd,
        label: entry.label,
        mode: guest_exec_mode_view(entry.mode),
        phase: guest_exec_phase_view(entry.phase),
        code: entry.code,
        exit_code: entry.exit_code,
        created_at: unix_ms(entry.created_at_ms),
        updated_at: unix_ms(entry.updated_at_ms),
        stdout_bytes: entry.stdout_bytes,
        stderr_bytes: entry.stderr_bytes,
        truncated: entry.truncated,
    }
}

/// 文本协调器状态 → 应用视图。
fn guest_text_status(status: TextSyncStatus) -> GuestTextStatus {
    GuestTextStatus {
        ready: status.ready,
        blocker: status.blocker.map(|blocker| blocker.code().to_owned()),
        direction: match status.direction {
            ClipboardDirection::Off => "off",
            ClipboardDirection::HostToGuest => "host_to_guest",
            ClipboardDirection::GuestToHost => "guest_to_host",
            ClipboardDirection::Both => "both",
        }
        .to_owned(),
        pending: status.pending,
        applied: status.applied,
        suppressed: status.suppressed,
        cancelled: status.cancelled,
        last_error: status.last_error.map(str::to_owned),
    }
}

/// 图片协调器状态 → 应用视图；enabled 由应用层按机器配置覆写。
fn guest_image_status(status: ImageSyncStatus) -> GuestImageStatus {
    GuestImageStatus {
        enabled: false,
        ready: status.ready,
        blocker: status.blocker.map(|blocker| blocker.code().to_owned()),
        direction: match status.direction {
            ClipboardDirection::Off => "off",
            ClipboardDirection::HostToGuest => "host_to_guest",
            ClipboardDirection::GuestToHost => "guest_to_host",
            ClipboardDirection::Both => "both",
        }
        .to_owned(),
        pending: status.pending,
        applied: status.applied,
        suppressed: status.suppressed,
        cancelled: status.cancelled,
        last_error: status.last_error.map(str::to_owned),
    }
}

/// 适配器状态 → 应用视图。
///
/// 监听地址只透传回环地址；即使适配器未来出错，界面也不会把非回环地址
/// 描述成"已对局域网开放"。
fn channel_status(status: GuestHostStatus) -> GuestChannelStatus {
    let (listening, address, listener_error) = match &status.listener {
        ListenerState::Listening(addr) => (true, Some(addr.to_string()), None),
        ListenerState::Stopped => (false, None, None),
        ListenerState::Failed(error) => (false, None, Some(error.clone())),
    };
    GuestChannelStatus {
        listening,
        address,
        listener_error,
        host_uuid: status.host_uuid.map(|uuid| uuid.to_string()),
        host_fingerprint: status.host_fingerprint,
        run_generation: status.run_generation,
        listener_port: status.listener_port,
        guest_endpoint: status.guest_endpoint,
        guest_endpoint_verified: status.guest_endpoint_verified,
        pending_refresh: status.pending_refresh.map(|request| GuestRefreshRequest {
            request_id: request.request_id.to_string(),
            guest_machine_uuid: request.guest.machine_uuid.to_string(),
            guest_fingerprint: request.guest.fingerprint.as_str().to_owned(),
            host_generation: request.host_generation,
            requested_at: unix_ms(request.requested_at_unix_ms),
            expires_at: unix_ms(request.expires_at_unix_ms),
            approved: request.approved,
            confirmed: request.confirmed,
            capabilities: request.capabilities,
            confirmation_code: request.confirmation_code,
        }),
        pairing: status.pairing.map(|window| GuestPairingWindow {
            expires_in_ms: window.expires_in_ms,
            attempts_left: window.attempts_left,
        }),
        paired_guests: status
            .paired_guests
            .into_iter()
            .map(|guest| GuestPairedIdentity {
                machine_uuid: guest.machine_uuid.to_string(),
                fingerprint: guest.fingerprint,
                pairing_id: guest.pairing_id.to_string(),
                paired_at: unix_ms(guest.paired_at_unix_ms),
                protocol: format!("{}.{}", guest.protocol_major, guest.protocol_minor),
                capabilities: guest.capabilities,
            })
            .collect(),
        session: status.session.map(|session| GuestConnection {
            session_id: session.session_id.to_string(),
            peer_machine_uuid: session.peer_machine_uuid.to_string(),
            peer_fingerprint: session.peer_fingerprint,
            protocol: format!("{}.{}", session.protocol_major, session.protocol_minor),
            capabilities: session.capabilities,
            host_generation: session.host_generation,
            opened_at: unix_ms(session.opened_at_unix_ms),
            closed_at: session.closed_at_unix_ms.map(unix_ms),
            close_reason: session.close_reason.map(str::to_owned),
            heartbeats: session.heartbeats,
        }),
        last_failure: status.last_failure.map(|failure| GuestChannelFailure {
            code: failure.code.to_owned(),
            action: failure.action.to_owned(),
            at: unix_ms(failure.at_unix_ms),
        }),
        registry_error: status.registry_error,
    }
}

/// 配对码 → 应用视图；分组文本与规范十六进制都来自适配器，避免界面自己解析。
fn pairing_code(offer: PairingOffer) -> GuestPairingCode {
    // 先取分组文本再移动 `code_hex`：两者来自同一份凭证，不能重复解析。
    let grouped = offer.grouped();
    GuestPairingCode {
        hex: offer.code_hex,
        grouped,
        expires_in_ms: offer.expires_in_ms,
        attempts_left: offer.attempts_left,
    }
}

/// 虚拟机已停止、但来宾通道未能关闭时的错误。
///
/// 调用顺序是“先停机器、再停通道”，所以机器已经是停止状态：整次 stop 不能
/// 因此报成“停止失败”，否则用户会重复停止一台已停的机器。但也不能忽略
/// `channel_busy`：另一个进程可能仍在监听，而停机快照会抑制 listening，界面
/// 否则没有任何入口能发现这件事。这里保留原始错误分类与可重试性，只把上下文
/// 写清楚，让提示能落到“去另一个 TaoVM 进程停止通道”。
pub(crate) fn channel_stop_failed(error: ServiceError) -> ServiceError {
    let busy = error.message().contains("channel_busy");
    let mapped = ServiceError::new(
        error.code(),
        format!(
            "虚拟机已停止，但来宾互通仍需处理：通道未能关闭（{}）",
            error.message()
        ),
    );
    let mapped = if busy {
        mapped.with_hint(
            "另一个 TaoVM 进程仍在为这台虚拟机监听。请在那个进程里停止通道或关闭它，再回到这里确认；虚拟机的停止已经生效",
        )
    } else {
        mapped.with_hint("在互通页重试停止通道；虚拟机的停止已经生效")
    };
    mapped.retryable(error.is_retryable())
}

/// 领域方向/图片开关 → 数据面剪贴板策略；文本始终允许，文件开关保持关闭。
fn transfer_clipboard_policy(
    clipboard: DomainClipboardPolicy,
    images: bool,
) -> taovm_transfer::ClipboardPolicy {
    let direction = match clipboard {
        DomainClipboardPolicy::Disabled => taovm_transfer::ClipboardDirection::Off,
        DomainClipboardPolicy::HostToGuest => taovm_transfer::ClipboardDirection::HostToGuest,
        DomainClipboardPolicy::GuestToHost => taovm_transfer::ClipboardDirection::GuestToHost,
        DomainClipboardPolicy::Bidirectional => taovm_transfer::ClipboardDirection::Both,
    };
    taovm_transfer::ClipboardPolicy {
        direction,
        allow_text: true,
        allow_images: images,
        allow_files: false,
    }
}

/// 适配器错误 → 应用端口错误。
fn channel_error(error: GuestHostError) -> GuestChannelError {
    let mut mapped = GuestChannelError::new(error.code(), error.message());
    if let Some(hint) = error.hint() {
        mapped = mapped.with_hint(hint.to_owned());
    }
    mapped
}

/// Unix 毫秒 → 领域时间。
///
/// 适配器的时间来自协议（u64），领域用 i64；损坏值不得 panic，因此钳制到
/// i64 上限而不是 `as` 强转或 `unwrap`。
fn unix_ms(millis: u64) -> Timestamp {
    let clamped = millis.min(i64::MAX as u64);
    Timestamp::from_millis(clamped as i64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use taovm_application::{CancelToken, LoadedMachines, StoreError};
    use taovm_domain::{
        CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
        ClientHolder, ClientKind, EngineObservation, EngineState, FirmwareDigests,
        FirmwareSelection, GuestArch, GuestFamily, GuestProfile, HostPlatform, Machine,
        MachineName, MachineSpec, RebindPolicy, RuntimeApiVersion, RuntimeChannel,
        RuntimeDescriptor, RuntimeId, RuntimeKind, RuntimeVersion, Sha256Hex,
    };
    use taovm_guest_host::ChannelSessionView;

    /// 测试用 UUID 原值：复用领域标识，不额外引入 uuid crate。
    fn uuid_value() -> taovm_domain::MachineId {
        MachineId::new_v4()
    }

    /// 适配器视图必须原样保留协商能力、最后错误与注册表错误，界面不重新推断。
    #[test]
    fn channel_status_conversion_preserves_facts() {
        let status = GuestHostStatus {
            listener: ListenerState::Listening("127.0.0.1:51234".parse().unwrap()),
            host_uuid: Some(uuid_value().as_uuid()),
            host_fingerprint: Some("ab".repeat(32)),
            run_generation: Some(9),
            pending_refresh: None,
            listener_port: Some(51234),
            guest_endpoint: Some("10.0.2.2:51234".to_owned()),
            guest_endpoint_verified: false,
            pairing: Some(taovm_guest_host::PairingWindowView {
                expires_in_ms: 1_000,
                attempts_left: 2,
            }),
            paired_guests: Vec::new(),
            session: Some(ChannelSessionView {
                session_id: uuid_value().as_uuid(),
                peer_machine_uuid: uuid_value().as_uuid(),
                peer_fingerprint: "ab".repeat(32),
                protocol_major: 3,
                protocol_minor: 0,
                capabilities: vec!["pairing".to_owned(), "heartbeat".to_owned()],
                host_generation: 9,
                opened_at_unix_ms: 10,
                closed_at_unix_ms: None,
                close_reason: None,
                heartbeats: 0,
            }),
            last_failure: None,
            transport: Some(GuestChannelTransport::Direct),
            registry_error: None,
        };
        let converted = channel_status(status);
        assert!(converted.listening);
        assert_eq!(converted.address.as_deref(), Some("127.0.0.1:51234"));
        assert_eq!(converted.run_generation, Some(9));
        // 端口与候选端点原样透传；端点未验证的事实不能被界面重新推断成“可达”。
        assert_eq!(converted.listener_port, Some(51234));
        assert_eq!(converted.guest_endpoint.as_deref(), Some("10.0.2.2:51234"));
        assert!(!converted.guest_endpoint_verified);
        // 宿主指纹必须原样透传：它是用户交给来宾预固定的值，不能被截断或改写。
        let expected_fingerprint = "ab".repeat(32);
        assert_eq!(
            converted.host_fingerprint.as_deref(),
            Some(expected_fingerprint.as_str())
        );
        assert_eq!(
            converted.pairing,
            Some(GuestPairingWindow {
                expires_in_ms: 1_000,
                attempts_left: 2
            })
        );
        let session = converted.session.unwrap();
        assert!(session.is_open());
        assert_eq!(session.protocol, "3.0");
        assert_eq!(session.capabilities, vec!["pairing", "heartbeat"]);
        assert!(converted.registry_error.is_none());
    }

    /// 监听失败必须保留原因，不能退化成"未启动"。
    #[test]
    fn listener_failure_keeps_the_reason() {
        let status = GuestHostStatus {
            listener: ListenerState::Failed("监听失败：PermissionDenied".to_owned()),
            ..GuestHostStatus::stopped()
        };
        let converted = channel_status(status);
        assert!(!converted.listening);
        assert_eq!(
            converted.listener_error.as_deref(),
            Some("监听失败：PermissionDenied")
        );
    }

    /// 离线注册表错误必须透传到界面，不能显示成空列表。
    #[test]
    fn registry_error_is_preserved() {
        let status = GuestHostStatus {
            registry_error: Some("配对注册表不可用：secure_store_unavailable".to_owned()),
            ..GuestHostStatus::stopped()
        };
        assert_eq!(
            channel_status(status).registry_error.as_deref(),
            Some("配对注册表不可用：secure_store_unavailable")
        );
    }

    /// 构造使用真实 `GuestChannelService` 与共享受控登记表的端口夹具。
    fn manager_guest_host(
        label: &str,
    ) -> (tempfile::TempDir, ManagerGuestHost, UbuntuToolsSessions) {
        let dir = tempfile::Builder::new().prefix(label).tempdir().unwrap();
        let settings = taovm_guest_host::GuestChannelSettings::in_data_root(dir.path());
        let channel_root = settings.channel_root.clone();
        let service = GuestChannelService::new(
            settings,
            Arc::new(taovm_guest_host::PlatformStoreFactory::new(channel_root)),
        )
        .unwrap();
        let staging = dir.path().join("share-staging");
        std::fs::create_dir_all(&staging).unwrap();
        let shares = Arc::new(taovm_application::SharedFolderService::new(
            Arc::new(crate::shares::ShareRecordFile::in_root(dir.path())),
            staging,
        ));
        let sessions = UbuntuToolsSessions::new();
        (
            dir,
            ManagerGuestHost::new(service, shares, sessions.clone()),
            sessions,
        )
    }

    /// 回归：停止通道→重连必须从共享的受控 Ubuntu Tools 登记重算出 guestfwd，
    /// 不能因缺少预绑定监听而退化为单会话直连；新代次、失败清理、普通直连与
    /// 其它机器都必须只得到各自权威事实对应的模式，不能残留或串机。
    #[test]
    fn guestfwd_transport_reconnect_and_generation_follow_registered_run() {
        let (_dir, host, sessions) = manager_guest_host("guestfwd-reconnect-route");
        let machine = uuid_value();
        let other = uuid_value();
        let credential1 = || GuestRunCredential::new(1, [0x71u8; 32]).unwrap();
        let credential2 = || GuestRunCredential::new(2, [0x72u8; 32]).unwrap();
        sessions.register(machine, 1);
        sessions.register(other, 1);

        let first = GuestChannelHost::start_with_clipboard(
            &host,
            machine,
            &credential1(),
            DomainClipboardPolicy::Disabled,
            &[],
        )
        .unwrap();
        let port = first.listener_port.unwrap();
        assert_eq!(
            host.service.status(machine.as_uuid()).transport,
            Some(GuestChannelTransport::Guestfwd)
        );

        // 用户只停止通道（虚拟机仍受控运行）：登记保留，重连必须恢复 guestfwd。
        GuestChannelHost::stop(&host, machine).unwrap();
        assert_eq!(host.service.status(machine.as_uuid()).transport, None);
        let reconnected = GuestChannelHost::start_with_clipboard(
            &host,
            machine,
            &credential1(),
            DomainClipboardPolicy::Disabled,
            &[],
        )
        .unwrap();
        assert_eq!(reconnected.listener_port, Some(port));
        assert_eq!(
            host.service.status(machine.as_uuid()).transport,
            Some(GuestChannelTransport::Guestfwd),
            "reconnect after stop must keep guestfwd from the authoritative run fact"
        );
        GuestChannelHost::stop(&host, machine).unwrap();

        // 清理旧登记后的新代次：普通 start 必须回退 Direct。
        assert!(sessions.take(machine, 1));
        let _ = GuestChannelHost::start(&host, machine, &credential2()).unwrap();
        assert_eq!(
            host.service.status(machine.as_uuid()).transport,
            Some(GuestChannelTransport::Direct)
        );
        GuestChannelHost::stop(&host, machine).unwrap();

        // 新代次登记生效后显式标记为 guestfwd；同代次/同秘密替换 Direct 通道。
        sessions.register(machine, 2);
        let _ = GuestChannelHost::start_with_clipboard(
            &host,
            machine,
            &credential2(),
            DomainClipboardPolicy::Disabled,
            &[],
        )
        .unwrap();
        assert_eq!(
            host.service.status(machine.as_uuid()).transport,
            Some(GuestChannelTransport::Guestfwd)
        );
        GuestChannelHost::stop(&host, machine).unwrap();

        // 失败/终态清理移除登记后，即使同代次同秘密重连也只能回到 Direct。
        assert!(sessions.take(machine, 2));
        let _ = GuestChannelHost::start_with_clipboard(
            &host,
            machine,
            &credential2(),
            DomainClipboardPolicy::Disabled,
            &[],
        )
        .unwrap();
        assert_eq!(
            host.service.status(machine.as_uuid()).transport,
            Some(GuestChannelTransport::Direct)
        );
        GuestChannelHost::stop(&host, machine).unwrap();

        // 另一台机器自己的登记仍独立生效；未登记的这台机器保持 Direct。
        let other_credential = GuestRunCredential::new(1, [0x73u8; 32]).unwrap();
        let _ = GuestChannelHost::start(&host, other, &other_credential).unwrap();
        assert_eq!(
            host.service.status(other.as_uuid()).transport,
            Some(GuestChannelTransport::Guestfwd)
        );
        GuestChannelHost::stop(&host, other).unwrap();
        let _ = GuestChannelHost::start_with_clipboard(
            &host,
            machine,
            &credential1(),
            DomainClipboardPolicy::Disabled,
            &[],
        )
        .unwrap();
        assert_eq!(
            host.service.status(machine.as_uuid()).transport,
            Some(GuestChannelTransport::Direct)
        );
        GuestChannelHost::stop(&host, machine).unwrap();

        // P13 图片开关与传输模式相互独立：登记命中时带图片选项启动仍走 guestfwd。
        sessions.register(machine, 1);
        let image_credential = GuestRunCredential::new(1, [0x74u8; 32]).unwrap();
        let _ = GuestChannelHost::start_with_clipboard_options(
            &host,
            machine,
            &image_credential,
            DomainClipboardPolicy::Bidirectional,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(
            host.service.status(machine.as_uuid()).transport,
            Some(GuestChannelTransport::Guestfwd)
        );
        GuestChannelHost::stop(&host, machine).unwrap();
    }

    /// 单机仓储：只保存一台测试机器。
    struct OneMachine {
        machine: Mutex<Option<Machine>>,
    }

    impl MachineRepository for OneMachine {
        fn load_all(&self) -> Result<LoadedMachines, StoreError> {
            Ok(LoadedMachines {
                machines: self
                    .machine
                    .lock()
                    .unwrap()
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                issues: Vec::new(),
            })
        }

        fn load(&self, id: MachineId) -> Result<Option<Machine>, StoreError> {
            Ok(self
                .machine
                .lock()
                .unwrap()
                .as_ref()
                .filter(|machine| machine.id() == id)
                .cloned())
        }

        fn insert(&self, machine: &Machine, _cancel: &CancelToken) -> Result<(), StoreError> {
            *self.machine.lock().unwrap() = Some(machine.clone());
            Ok(())
        }

        fn save(
            &self,
            machine: &Machine,
            _expected_revision: u64,
            _cancel: &CancelToken,
        ) -> Result<u64, StoreError> {
            *self.machine.lock().unwrap() = Some(machine.clone());
            Ok(machine.revision())
        }
    }

    /// 测试用确定摘要，避免依赖真实固件。
    fn digest(seed: &str) -> Sha256Hex {
        let byte = seed.bytes().fold(0u8, |acc, value| acc.wrapping_add(value));
        Sha256Hex::parse(&format!("{byte:02x}").repeat(32)).unwrap()
    }

    /// 已校验的运行时描述。
    fn descriptor() -> RuntimeDescriptor {
        RuntimeDescriptor {
            id: RuntimeId::new_v4(),
            kind: RuntimeKind::Stambha,
            version: RuntimeVersion::parse("preview.3").unwrap(),
            build: "c3f40085".to_owned(),
            api: RuntimeApiVersion::parse("0.1.0").unwrap(),
            channel: RuntimeChannel::Alpha,
            manifest_sha256: digest("manifest"),
            install_rel: "stambha/preview.3".to_owned(),
            verified: true,
            registered_at: Timestamp::from_millis(1),
        }
    }

    /// 测试用固件摘要（合成值）。
    fn digests() -> FirmwareDigests {
        FirmwareDigests {
            edk2_code: digest("edk2"),
            edk2_vars: Some(digest("vars")),
            boot_efi: Some(digest("efi")),
        }
    }

    /// 带引擎来源的可用能力报告。
    fn capable_report() -> CapabilityReport {
        CapabilityReport::from_engine(
            CapabilitySource::new("stub-engine", "0.0.0").unwrap(),
            vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::available("stub engine start verified in test").unwrap(),
            }],
        )
        .unwrap()
    }

    /// 走真实领域用例造一台"已确认运行"的机器（与产品路径一致）。
    fn running_machine() -> Machine {
        let spec = MachineSpec::new(
            MachineName::parse("来宾互通").unwrap(),
            GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64),
        );
        let mut machine = Machine::create(
            MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap();
        machine
            .bind_runtime(
                &descriptor(),
                FirmwareSelection::RuntimeDefault,
                digests(),
                RebindPolicy::refuse(),
                Timestamp::from_millis(2),
            )
            .unwrap();
        machine
            .set_capabilities(capable_report(), Timestamp::from_millis(3))
            .unwrap();
        let holder = ClientHolder::new(ClientKind::Desktop, "测试").unwrap();
        let plan = machine
            .begin_start(holder, machine.revision(), Timestamp::from_millis(4))
            .unwrap();
        let observation = EngineObservation::from_engine(
            EngineState::Running,
            plan.generation,
            "stub-engine 0.0.0",
        );
        machine
            .confirm_running(&observation, Timestamp::from_millis(5))
            .unwrap();
        machine
    }

    /// 测试用随机源：计数并返回固定秘密，便于断言“只签发一次”。
    struct TestRunSecretSource {
        calls: AtomicUsize,
    }

    impl TestRunSecretSource {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
            })
        }
    }

    impl RunSecretSource for TestRunSecretSource {
        /// 返回固定秘密；真实实现由 guest-protocol 的 ring 随机源生成。
        fn generate(&self) -> Result<[u8; 32], ServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok([0x5au8; 32])
        }
    }

    /// 组装端口：一台机器 + 发放器。
    fn credentials_for(machine: Machine, issuer: Arc<RunSecretIssuer>) -> ManagerRunCredentials {
        ManagerRunCredentials::new(
            Arc::new(OneMachine {
                machine: Mutex::new(Some(machine)),
            }),
            issuer,
        )
    }

    fn issuer_for() -> (Arc<RunSecretIssuer>, Arc<TestRunSecretSource>) {
        let source = TestRunSecretSource::new();
        let issuer = Arc::new(RunSecretIssuer::new(source.clone()));
        (issuer, source)
    }

    /// 没有引擎存活事实时，即使会话已确认也必须保持不可用，且不生成秘密。
    #[test]
    fn verified_session_without_engine_liveness_stays_unavailable() {
        let machine = running_machine();
        let id = machine.id();
        let (issuer, source) = issuer_for();
        let port = credentials_for(machine, issuer);
        match port.state(id) {
            GuestRunCredentialState::Unavailable { reason, hint } => {
                assert!(reason.contains("引擎尚未确认"), "{reason}");
                assert!(hint.contains("confirm_live"), "{hint}");
            }
            other => panic!("expected unavailable, got {other:?}"),
        }
        assert!(matches!(
            port.issue_for_pairing(id),
            GuestRunCredentialState::Unavailable { .. }
        ));
        assert_eq!(source.calls.load(Ordering::SeqCst), 0);
    }

    /// 引擎确认存活后：快照只报“可签发”，用户动作才签发一次；终止后失效。
    #[test]
    fn engine_liveness_issues_one_stable_secret_and_terminate_invalidates_it() {
        use taovm_application::RunSessionAuthority;
        let machine = running_machine();
        let id = machine.id();
        let generation = machine.session().unwrap().generation();
        let (issuer, source) = issuer_for();
        let port = credentials_for(machine, issuer.clone());
        issuer
            .confirm_live(id, generation)
            .expect("engine liveness");

        // 快照路径只读：不生成秘密。
        assert!(matches!(
            port.state(id),
            GuestRunCredentialState::ReadyToIssue { generation: expected } if expected == generation
        ));
        assert_eq!(source.calls.load(Ordering::SeqCst), 0);

        match port.issue_for_pairing(id) {
            GuestRunCredentialState::Available(credential) => {
                assert_eq!(credential.generation(), generation);
                assert_eq!(credential.expose_secret(), [0x5au8; 32]);
            }
            other => panic!("expected available after issuance, got {other:?}"),
        }
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
        // 同代次复用同一秘密（重发配对码/同次重连）。
        match port.issue_for_pairing(id) {
            GuestRunCredentialState::Available(credential) => {
                assert_eq!(credential.expose_secret(), [0x5au8; 32]);
            }
            other => panic!("expected the same secret, got {other:?}"),
        }
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);

        // 会话终止：状态与签发都回到不可用。
        issuer.terminate(id, generation);
        assert!(matches!(
            port.state(id),
            GuestRunCredentialState::Unavailable { .. }
        ));
        assert!(matches!(
            port.issue_for_pairing(id),
            GuestRunCredentialState::Unavailable { .. }
        ));
    }

    /// 引擎确认的代次与仓储会话不一致时拒绝，不能拿错代次的秘密启动。
    #[test]
    fn engine_generation_must_match_the_observed_session() {
        use taovm_application::RunSessionAuthority;
        let machine = running_machine();
        let id = machine.id();
        let generation = machine.session().unwrap().generation();
        let (issuer, _source) = issuer_for();
        let port = credentials_for(machine, issuer.clone());
        issuer
            .confirm_live(id, generation + 1)
            .expect("engine liveness");

        match port.issue_for_pairing(id) {
            GuestRunCredentialState::Unavailable { reason, .. } => {
                assert!(reason.contains("代次"), "{reason}");
            }
            other => panic!("expected a generation mismatch, got {other:?}"),
        }
    }

    /// 没有活动会话时不产生凭据，也不触达发放器。
    #[test]
    fn stopped_machine_reports_no_session() {
        let spec = MachineSpec::new(
            MachineName::parse("未启动").unwrap(),
            GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64),
        );
        let machine = Machine::create(
            MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap();
        let id = machine.id();
        let (issuer, source) = issuer_for();
        let port = credentials_for(machine, issuer);
        match port.state(id) {
            GuestRunCredentialState::NoSession { reason } => {
                assert!(reason.contains("已关机"), "{reason}");
            }
            other => panic!("expected no session, got {other:?}"),
        }
        assert_eq!(source.calls.load(Ordering::SeqCst), 0);
    }
    /// 通道关不掉时，提示必须同时说清“虚拟机已停止”与“另一个进程还在监听”。
    ///
    /// 回归点：`stop_machine` 曾经直接丢弃 `guest.stop` 的错误（`let _ =`），
    /// B 停止虚拟机后报成功，而 A 的监听仍在，停机快照又隐掉了 listening。
    #[test]
    fn channel_stop_failure_keeps_the_vm_stopped_context() {
        use taovm_application::ServiceErrorCode;
        let busy = ServiceError::new(
            ServiceErrorCode::GuestChannelUnavailable,
            "这台虚拟机的通道或注册表正被另一个运行中的通道占用（channel_busy）",
        )
        .retryable(true);
        let mapped = channel_stop_failed(busy);
        assert_eq!(mapped.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(
            mapped.message().contains("虚拟机已停止"),
            "message must not read as a failed VM stop: {}",
            mapped.message()
        );
        assert!(
            mapped.message().contains("互通仍需处理"),
            "message must keep the guest-channel work visible: {}",
            mapped.message()
        );
        assert!(mapped.message().contains("channel_busy"));
        assert!(
            mapped
                .hint()
                .is_some_and(|hint| hint.contains("另一个 TaoVM 进程")),
            "hint must name the foreign listener: {:?}",
            mapped.hint()
        );
        assert!(mapped.is_retryable(), "busy stays retryable");

        // 非 busy 的关闭失败同样要保留“机器已停止”的事实与原始分类。
        let failed = ServiceError::new(
            ServiceErrorCode::GuestChannelUnavailable,
            "持久身份或配对记录无法读写（secure_store_failed）",
        );
        let mapped = channel_stop_failed(failed);
        assert!(mapped.message().contains("虚拟机已停止"));
        assert!(
            mapped
                .hint()
                .is_some_and(|hint| hint.contains("重试停止通道")),
            "hint must give the retry path: {:?}",
            mapped.hint()
        );
        assert!(!mapped.is_retryable());
    }

    /// 产品执行策略按来宾系统家族只放行可信只读诊断裸名；不开启 shell、不提权，
    /// Unix 不剥除 `.exe`，Windows 也不把裸名与显式 `.exe` 名单混为一谈。
    ///
    /// 允许列表是装配层的显式决定：改动这里等于放宽 AI 在来宾里的权限，
    /// 应同时更新文档与验收。
    #[test]
    fn product_exec_policy_selects_family_allowlist_without_shell() {
        let linux = product_exec_policy(GuestFamily::Linux);
        let macos = product_exec_policy(GuestFamily::Macos);
        let windows = product_exec_policy(GuestFamily::Windows);
        for policy in [&linux, &macos, &windows] {
            assert!(policy.validate().is_ok());
            assert!(!policy.allow_shell_interpreters);
        }
        for allowed in ["uname", "whoami", "id", "pwd", "echo", "df", "uptime"] {
            assert!(linux.program_allowed(allowed), "linux {allowed}");
            assert!(macos.program_allowed(allowed), "macos {allowed}");
        }
        assert!(macos.program_allowed("sw_vers"));
        assert!(!linux.program_allowed("sw_vers"));
        for allowed in ["whoami", "hostname"] {
            assert!(windows.program_allowed(allowed), "windows {allowed}");
        }
        for denied in [
            "uname",
            "sw_vers",
            "id",
            "pwd",
            "echo",
            "df",
            "uptime",
            "systeminfo",
            "tasklist",
            "netstat",
            "ipconfig",
            "powershell",
            "cmd",
            "reg",
            "sc",
        ] {
            assert!(!windows.program_allowed(denied), "windows {denied}");
        }
        for denied in [
            "whoami.exe",
            "whoami.cmd",
            "runas.exe",
            "bash.exe",
            "sh",
            "python3",
            "cat",
            "rm",
            "curl",
            "dd",
        ] {
            for policy in [&linux, &macos, &windows] {
                assert!(!policy.program_allowed(denied), "{denied}");
            }
        }
        let explicit_exe = ExecPolicy::restricted(&["whoami.exe"]);
        assert!(explicit_exe.program_allowed("whoami.exe"));
        assert!(!explicit_exe.program_allowed("whoami"));

        // 逐项验证拒绝原因：提权/shell 是专门的原因码，其余是“不在允许列表”。
        let request = |program: &str| taovm_guest_host::ExecRequest {
            request_id: None,
            program: program.to_owned(),
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            timeout_ms: None,
            max_output_bytes: None,
            label: None,
            mode: ExecMode::OneShot,
        };
        assert_eq!(
            windows
                .validate_request(&request("runas"))
                .unwrap_err()
                .code(),
            "exec_elevation_denied"
        );
        assert_eq!(
            windows
                .validate_request(&request("powershell"))
                .unwrap_err()
                .code(),
            "exec_shell_denied"
        );
        assert_eq!(
            windows
                .validate_request(&request("uname"))
                .unwrap_err()
                .code(),
            "exec_program_not_allowed"
        );
        assert!(windows.validate_request(&request("hostname")).is_ok());
        assert!(linux.validate_request(&request("uname")).is_ok());
        let with_args = |program: &str, args: &[&str]| taovm_guest_host::ExecRequest {
            request_id: None,
            program: program.to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            cwd: None,
            env: Vec::new(),
            timeout_ms: None,
            max_output_bytes: None,
            label: None,
            mode: ExecMode::OneShot,
        };
        for (program, args) in [
            ("whoami", vec!["/all"]),
            ("hostname", vec!["remote-host"]),
            ("whoami", vec!["--help"]),
        ] {
            assert_eq!(
                windows
                    .validate_request(&with_args(program, &args))
                    .unwrap_err()
                    .code(),
                "exec_invalid_request",
                "{program} {args:?}"
            );
        }
        // Linux/macOS 保持原有参数行为，不因 Windows 的无参数收窄而被连带改变。
        assert!(linux.validate_request(&with_args("uname", &["-a"])).is_ok());
        assert!(
            macos
                .validate_request(&with_args("sw_vers", &["-productVersion"]))
                .is_ok()
        );

        let channel = product_exec_channel_policy();
        for allowed in ["uname", "sw_vers", "whoami", "hostname"] {
            assert!(channel.program_allowed(allowed), "{allowed}");
        }
        for denied in ["systeminfo", "tasklist", "netstat", "cmd", "runas"] {
            assert!(!channel.program_allowed(denied), "{denied}");
        }
    }

    /// 宿主提交入口必须按机器记录的来宾家族选择策略：Windows 来宾拒绝 Unix
    /// 诊断名，正确的 Windows 裸名才进入通道执行面（未启动会话时得到
    /// `exec_not_connected`，证明未在家族准入阶段被误拒）。
    #[test]
    fn manager_guest_host_enforces_product_policy_by_guest_family() {
        use taovm_application::GuestChannelHost;

        let base = tempfile::Builder::new()
            .prefix("taovm-manager-family-")
            .tempdir()
            .unwrap();
        let mut settings = taovm_guest_host::GuestChannelSettings::in_data_root(base.path());
        settings = settings.with_exec(taovm_guest_host::ExecSettings::new(
            product_exec_channel_policy(),
        ));
        let channel_root = settings.channel_root.clone();
        let service = taovm_guest_host::GuestChannelService::new(
            settings,
            Arc::new(taovm_guest_host::PlatformStoreFactory::new(channel_root)),
        )
        .unwrap();
        let shares = Arc::new(taovm_application::SharedFolderService::new(
            Arc::new(crate::shares::ShareRecordFile::in_root(base.path())),
            base.path().join("share-staging"),
        ));
        let machine = Machine::create(
            MachineId::new_v4(),
            MachineSpec::new(
                MachineName::parse("Windows 家族策略").unwrap(),
                GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64),
            ),
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap();
        let id = machine.id();
        let host = ManagerGuestHost::new(service, shares, UbuntuToolsSessions::new())
            .with_machines(Arc::new(OneMachine {
                machine: Mutex::new(Some(machine)),
            }));
        let request = |program: &str| GuestExecRequest {
            request_id: None,
            program: program.to_owned(),
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            timeout_ms: None,
            max_output_bytes: None,
            label: None,
            mode: GuestExecMode::OneShot,
        };
        let error =
            GuestChannelHost::exec_submit(&host, id, request("uname"), "owner").unwrap_err();
        assert_eq!(error.code(), "exec_rejected");
        assert!(
            error.message().contains("exec_program_not_allowed"),
            "{}",
            error.message()
        );
        let mut with_args = request("whoami");
        with_args.args = vec!["/all".to_owned()];
        let error = GuestChannelHost::exec_submit(&host, id, with_args, "owner").unwrap_err();
        assert_eq!(error.code(), "exec_rejected");
        assert!(
            error.message().contains("exec_invalid_request"),
            "{}",
            error.message()
        );
        let error =
            GuestChannelHost::exec_submit(&host, id, request("whoami"), "owner").unwrap_err();
        assert_eq!(error.code(), "exec_not_connected");
    }
}
