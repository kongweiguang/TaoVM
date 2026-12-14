// @author kongweiguang

//! 来宾互通装配：把宿主配对适配器与运行凭据端口接到应用用例。
//!
//! 这一层做的是"证据换算"，不做授权判断：
//!
//! - 宿主适配器只接受运行凭据；它不生成秘密，也不缓存秘密。
//! - 运行凭据只能来自引擎通过 `RunSessionCredentialSink` 交付的同代次记录。
//!   P10d 把已安装到 `Ready` 的 macOS ARM64 机器接到正常运行引擎，但该引擎
//!   没有一条受保护的通道可以给真实来宾注入秘密，所以它**不交付**任何秘密；
//!   互通因此保持未就绪（`RunCredentialUnavailable`），也不会回退到明文 token
//!   或本地推算的秘密。接入受保护通道后，由启动流程调用
//!   `Manager::run_session_credential_sink()` 交付；这样“先有真实会话才可能
//!   配对”落在代码结构上，而不是靠调用方自觉。
//! - 持久身份与配对注册表在适配器里经平台安全存储（Windows DPAPI）保存；
//!   本层不读写任何密钥文件。

use std::sync::Arc;

use taovm_application::{
    GuestChannelError, GuestChannelFailure, GuestChannelHost, GuestChannelStatus, GuestConnection,
    GuestPairedIdentity, GuestPairingCode, GuestPairingWindow, GuestRevokeOutcome,
    GuestRunCredential, GuestRunCredentialState, GuestRunCredentials, MachineRepository,
    RunSessionCredentialLedger, RunSessionCredentialQuery, ServiceError,
};
use taovm_domain::{LifecycleState, MachineId, Timestamp};
use taovm_guest_host::{
    GuestChannelService, GuestHostError, GuestHostStatus, ListenerState, PairingOffer,
};

/// 运行凭据端口的产品实现。
///
/// 约束：只有"运行中且会话被引擎确认"的机器才可能拿到凭据；而且秘密必须来自
/// 引擎交付的同代次记录。**不**生成随机秘密来"让流程跑通"：那会让配对看似
/// 可用，实际无法与来宾对上。
pub(crate) struct ManagerRunCredentials {
    machines: Arc<dyn MachineRepository>,
    /// 引擎交付的运行秘密账本；与 `Manager::run_session_credential_sink()` 是同一实例。
    ledger: Arc<RunSessionCredentialLedger>,
}

impl ManagerRunCredentials {
    /// 使用与管理器同一个机器仓储与运行秘密账本。
    pub(crate) fn new(
        machines: Arc<dyn MachineRepository>,
        ledger: Arc<RunSessionCredentialLedger>,
    ) -> Self {
        Self { machines, ledger }
    }
}

impl GuestRunCredentials for ManagerRunCredentials {
    /// 按真实会话状态返回凭据或阻断原因。
    ///
    /// 运行秘密只能来自引擎交付的同代次记录；占位引擎从不交付，因此这里在
    /// "运行中且会话已确认"之后仍然返回不可用，而不是伪造一个绑定。
    fn credential(&self, id: MachineId) -> GuestRunCredentialState {
        let machine = match self.machines.load(id) {
            Ok(Some(machine)) => machine,
            Ok(None) => {
                return GuestRunCredentialState::NoSession {
                    reason: format!("找不到虚拟机 {id} 的记录"),
                };
            }
            Err(error) => {
                return GuestRunCredentialState::NoSession {
                    reason: format!("读取虚拟机记录失败：{}", error.message()),
                };
            }
        };
        let running = matches!(
            machine.state(),
            LifecycleState::Running | LifecycleState::Paused
        );
        if !running {
            return GuestRunCredentialState::NoSession {
                reason: format!("虚拟机当前是{}", machine.state().label()),
            };
        }
        let Some(session) = machine.session() else {
            return GuestRunCredentialState::NoSession {
                reason: "虚拟机没有活动运行会话".to_owned(),
            };
        };
        if !session.is_verified() {
            return GuestRunCredentialState::Unavailable {
                reason: "运行会话尚未被引擎观测确认".to_owned(),
                hint: "在概览页重新观察当前会话；未确认的会话不能作为配对依据".to_owned(),
            };
        }
        match self
            .ledger
            .credential(id, session.generation())
        {
            Some(credential) => GuestRunCredentialState::Available(credential),
            None => GuestRunCredentialState::Unavailable {
                reason: "运行引擎尚未通过受保护的通道交付本次运行秘密".to_owned(),
                hint: "没有受保护的注入通道时保持未就绪：不会使用明文 token 或本地推算的秘密；等引擎交付同代次秘密后再配对"
                    .to_owned(),
            },
        }
    }

    /// 只保留有效代次的秘密；旧代次在账本内按代次比较后删除。
    fn retain_generation(&self, id: MachineId, keep_generation: Option<u64>) {
        self.ledger.retain_generation(id, keep_generation);
    }
}

/// 宿主通道端口的产品实现：只做类型换算与错误归类。
pub(crate) struct ManagerGuestHost {
    service: GuestChannelService,
}

impl ManagerGuestHost {
    /// 用适配器服务构造端口；服务本身在构造时不绑定端口。
    pub(crate) fn new(service: GuestChannelService) -> Self {
        Self { service }
    }
}

impl GuestChannelHost for ManagerGuestHost {
    /// 只读状态；通道未启动时适配器从安全存储读取离线注册表。
    fn status(&self, id: MachineId) -> GuestChannelStatus {
        channel_status(self.service.status(id.as_uuid()))
    }

    /// 启动通道；运行凭据由应用用例提供，适配器不持久化它。
    fn start(
        &self,
        id: MachineId,
        credential: &GuestRunCredential,
    ) -> Result<GuestChannelStatus, GuestChannelError> {
        let binding =
            taovm_guest_host::RunBinding::new(credential.generation(), credential.expose_secret())
                .map_err(channel_error)?;
        self.service
            .start(id.as_uuid(), binding)
            .map(channel_status)
            .map_err(channel_error)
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
        run_generation: status.run_generation,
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
            run_generation: Some(9),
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
            registry_error: None,
        };
        let converted = channel_status(status);
        assert!(converted.listening);
        assert_eq!(converted.address.as_deref(), Some("127.0.0.1:51234"));
        assert_eq!(converted.run_generation, Some(9));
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

    /// 组装端口：一台机器 + 空账本。
    fn credentials_for(
        machine: Machine,
        ledger: Arc<RunSessionCredentialLedger>,
    ) -> ManagerRunCredentials {
        ManagerRunCredentials::new(
            Arc::new(OneMachine {
                machine: Mutex::new(Some(machine)),
            }),
            ledger,
        )
    }

    /// 引擎没有受保护的注入通道时，即使会话已确认也必须保持未就绪，且不得
    /// 退化成明文 token 或本地推算的秘密。
    #[test]
    fn verified_session_without_delivery_stays_unavailable() {
        let machine = running_machine();
        let id = machine.id();
        let ledger = Arc::new(RunSessionCredentialLedger::new());
        let port = credentials_for(machine, ledger);
        match port.credential(id) {
            GuestRunCredentialState::Unavailable { reason, hint } => {
                assert!(reason.contains("受保护的通道"), "{reason}");
                assert!(
                    hint.contains("保持未就绪"),
                    "the hint must state that pairing stays not ready: {hint}"
                );
                assert!(
                    hint.contains("明文 token"),
                    "the hint must refuse a plaintext token fallback: {hint}"
                );
            }
            other => panic!("expected unavailable, got {other:?}"),
        }
    }

    /// 引擎按同代次交付后，端口才返回可用凭据；关闭后立即失效。
    #[test]
    fn engine_delivery_unlocks_the_port_and_close_invalidates_it() {
        let machine = running_machine();
        let id = machine.id();
        let generation = machine.session().unwrap().generation();
        let ledger = Arc::new(RunSessionCredentialLedger::new());
        let port = credentials_for(machine, ledger.clone());

        // 账本未交付：不可用。
        assert!(matches!(
            port.credential(id),
            GuestRunCredentialState::Unavailable { .. }
        ));

        // 模拟引擎交付（真实引擎在此调用同一个 sink）。
        use taovm_application::RunSessionCredentialSink;
        ledger
            .begin(id, generation, [0x5au8; 32])
            .expect("engine delivery");
        match port.credential(id) {
            GuestRunCredentialState::Available(credential) => {
                assert_eq!(credential.generation(), generation);
                assert_eq!(credential.expose_secret(), [0x5au8; 32]);
            }
            other => panic!("expected available after delivery, got {other:?}"),
        }

        // 关闭只影响同代次；关闭后端口回到不可用。
        ledger.end(id, generation);
        assert!(matches!(
            port.credential(id),
            GuestRunCredentialState::Unavailable { .. }
        ));
    }

    /// 没有活动会话时不产生凭据，也不调用账本。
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
        let port = credentials_for(machine, Arc::new(RunSessionCredentialLedger::new()));
        match port.credential(id) {
            GuestRunCredentialState::NoSession { reason } => {
                assert!(reason.contains("已关机"), "{reason}");
            }
            other => panic!("expected no session, got {other:?}"),
        }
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
}
