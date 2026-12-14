// @author kongweiguang

//! 工作台运行引擎适配器：把 P04 的应用层 `EngineGateway` 接到 P10c 的
//! 正常运行引擎（`taovm-install::runtime`）。
//!
//! 为什么单独一层而不是让 `taovm-install` 实现应用端口：`taovm-install` 不得
//! 依赖 `taovm-application`（依赖方向由架构门禁锁定）。适配器只做三件事：
//! 1. 把领域值（spec / RuntimeLock）翻译成引擎的纯值请求；
//! 2. 把引擎的结构化错误映射成稳定的 `EngineErrorCode`，特别是把“无法证明”与
//!    “明确未执行”分开，避免服务层把仍在运行的机器回退成“已关机”；
//! 3. 生成机器级能力报告。能力必须写明实际核对过的运行时/介质证据，否则
//!    `Machine::begin_start` 会拒绝预留代次。
//!
//! 适配器不启动进程、不读磁盘：所有预检与执行都在引擎内完成。它也不保存会话，
//! 会话由 `WorkbenchEngine` 持有的 `RuntimeEngine` 管理。
//!
//! 为什么这里也不交付运行秘密：P12e 把“谁能签发运行秘密”与“引擎知道什么”
//! 分开了——引擎只提供受控存活事实（`RunSessionAuthority::confirm_live` /
//! `terminate`），宿主在用户主动开始配对时用系统 CSPRNG 签发。适配器不持有账本、
//! 不生成秘密，也不把秘密写进 QEMU argv 或环境变量。
//!
//! 授权失效必须覆盖“非 UI 操作”的退出：来宾自然关机、引擎崩溃、停止未确认回收
//! 都发生在引擎监督线程里，回调见 [`RunTerminationListener`]。这条路径不依赖界面
//! 刷新，也不依赖仓储里的持久会话属性。

use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use taovm_application::{
    CancelToken, ControlRequest, EngineAvailability, EngineError, EngineErrorCode, EngineGateway,
    NetworkScope, ObserveRequest, ProbeRequest, RunSessionAuthority, ServiceError,
    ServiceErrorCode, StartRequest,
};
use taovm_domain::{
    CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
    EngineObservation, EngineState, FirmwareSelection, GuestArch, GuestFamily, GuestProfile,
    HostPlatform, MachineId, MachineSpec, NetworkMode, RuntimeLock,
};
use taovm_install::runtime::{
    ControlHandle, RunObservation, RunRequest, RunStartFailure, RunState, RunTerminalObserver,
    RuntimeEngine,
};

/// 引擎版本标识；用于能力来源，缺失来源的“可用”会被领域拒绝。
const ENGINE_NAME: &str = "TaoVM Stambha 运行引擎";
const ENGINE_VERSION: &str = "preview.3";

/// 控制面事实（只影响能力文案，不影响执行门禁）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlState {
    InProcess,
    Adopted,
    Unconfirmed,
}

/// 引擎终态后需要应用层做的事（关闭绑定该代次的回环监听）。
///
/// 为什么与 `RunSessionAuthority` 分开：废止授权是引擎事实，必须由本适配器在
/// 终态时立即完成；关端口需要互通适配器，只能由装配层实现。两者都在引擎
/// 监督线程里被调用，UI/CLI/MCP 不持有它们。
pub trait RunTerminationListener: Send + Sync {
    /// 引擎确认某代次已结束（正常关机/崩溃/失控/被取代）。
    fn run_terminated(&self, machine: MachineId, generation: u64);
}

/// 终态桥：把监督线程的退出事实翻译成“废止授权 + 关闭旧监听”。
///
/// 顺序是刻意的：先废止秘密，再关端口。即使关端口失败（另一个进程持有），
/// 本次运行对已配对来宾的在途授权也已经不存在；反过来先关端口会留下一个
/// 仍能用旧秘密重配的窗口。
pub(crate) struct TerminalBridge {
    authority: Arc<dyn RunSessionAuthority>,
    /// 对装配层的**弱**引用。
    ///
    /// 为什么必须是 Weak：`ManagerBackend → WorkbenchEngine → RuntimeEngine →
    /// TerminalBridge → ManagerBackend` 会形成 Arc 环。环一旦形成，`Manager` 析构后
    /// 互通适配器永不析构，`Drop for GuestChannelService` 不执行 → 回环监听、监听
    /// 线程与 `channel.owner.lock` 一直被本进程占着，同根重开被判 `channel_busy`。
    ///
    /// 降级不影响安全：废止授权用的是强引用的 `authority`；只有“关端口”这一步
    /// 需要适配器，而适配器已经析构时端口也已随它释放。
    listener: Weak<dyn RunTerminationListener>,
}

impl TerminalBridge {
    /// 供装配层与回归构造：两个回调端口都必须由调用方提供。
    ///
    /// 监听者在这里立即被降为弱引用，调用方不靠“记得用 Weak”来避环。
    pub(crate) fn new(
        authority: Arc<dyn RunSessionAuthority>,
        listener: Arc<dyn RunTerminationListener>,
    ) -> Self {
        Self {
            authority,
            listener: Arc::downgrade(&listener),
        }
    }
}

impl RunTerminalObserver for TerminalBridge {
    /// 监督线程回调：只做两件短事，不等待、不写盘、不 panic 传播。
    ///
    /// 为什么不能声称“不读磁盘”：`terminate` 之后的 `run_terminated` 会走应用层的
    /// 互通用例，而产品实现的凭据端口（`ManagerRunCredentials::state`）会先做一次
    /// **只读**的仓储一致性检查，用来回答“这台机器当前会话代次是多少”。这次读盘
    /// 不能省：没有它，本方法只能信任调用方给的代次，无法识破已换代/已删除的机器。
    /// 它也不改变调用者的事实地位：该读只用于判新旧，不作为存活证明，也不写回
    /// 任何状态；真正的权威仍是引擎给出的终态与 `RunSessionAuthority::terminate`。
    /// 约束是“短且只读”：这里不得执行安装、扫描目录、等待界面或获取跨进程锁。
    fn session_terminated(&self, machine_id: uuid::Uuid, generation: u64) {
        let machine = MachineId::from_uuid(machine_id);
        self.authority.terminate(machine, generation);
        // 装配层还在就关端口；已经析构就不必：端口随适配器的析构释放。
        if let Some(listener) = self.listener.upgrade() {
            listener.run_terminated(machine, generation);
        }
    }
}

/// 启动/接管成功后一次“引擎已配置”的接线快照。
struct RunSessionWiring {
    /// 引擎唯一可写的存活事实端口。
    authority: Arc<dyn RunSessionAuthority>,
}

/// 工作台运行引擎。`runtime` 也暴露给 Manager 的控制台路由使用。
pub struct WorkbenchEngine {
    runtime: Arc<RuntimeEngine>,
    data_root: PathBuf,
    host: HostPlatform,
    /// 装配层注入的授权端口；未注入时任何代次都不被确认（fail closed）。
    run_session: Mutex<Option<RunSessionWiring>>,
}

impl WorkbenchEngine {
    /// 绑定一个数据根。不启动任何进程，也不创建目录。
    pub fn new(data_root: PathBuf, host: HostPlatform) -> Self {
        Self {
            runtime: Arc::new(RuntimeEngine::new(data_root.clone())),
            data_root,
            host,
            run_session: Mutex::new(None),
        }
    }

    /// 接线：引擎的唯一授权端口 + 终态后的应用层收敛。
    ///
    /// 只应由装配层在 `Manager::open` 里调用一次。为什么不是构造参数：引擎先于
    /// 互通适配器建立（控制台路由需要它），而终态回调要用适配器关端口。
    ///
    /// 桥里只存监听者的弱引用（见 [`TerminalBridge`]），因此本调用不会把装配层
    /// 与引擎绑成 Arc 环，`Manager` 仍可正常析构。
    pub fn attach_run_session(
        &self,
        authority: Arc<dyn RunSessionAuthority>,
        listener: Arc<dyn RunTerminationListener>,
    ) {
        self.runtime
            .set_terminal_observer(Arc::new(TerminalBridge::new(authority.clone(), listener)));
        *self
            .run_session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(RunSessionWiring { authority });
    }

    /// 当前授权端口（若有）。
    fn authority(&self) -> Option<Arc<dyn RunSessionAuthority>> {
        self.run_session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .as_ref()
            .map(|wiring| wiring.authority.clone())
    }

    /// 记录“该代次已被引擎确认受控存活”。
    ///
    /// 失败只可能是代次 0（引擎不会产生）；这里不回滚已经成功的启动事实，
    /// 而是保持“未确认”状态：下次观察会重新确认，配对在此之前仍然阻断。
    fn confirm_live(&self, machine: MachineId, generation: u64) {
        if let Some(authority) = self.authority() {
            let _ = authority.confirm_live(machine, generation);
        }
    }

    /// `start` 返回后的确认：被拒绝说明这段运行在确认前已经结束。
    ///
    /// 为什么不能忽略：监督线程可能在 `runtime.start` 向调用方返回之前就写出终态
    /// （来宾立刻关机/崩溃），发放器此时已记下终止水位；把启动报成 `Running` 会让
    /// 仓储写成运行中，并让一个已终止的代次重新获得配对授权。
    ///
    /// 返回 `Unverified` 而不是“失败”是准确的：进程可能已走，也可能仍在（停止未
    /// 确认回收），必须由观察结算，不能宣称成功，也不能假装从未启动。
    fn confirm_start_live(&self, machine: MachineId, generation: u64) -> Result<(), EngineError> {
        let Some(authority) = self.authority() else {
            return Ok(());
        };
        authority
            .confirm_live(machine, generation)
            .map_err(|error| {
                engine_error(
                    EngineErrorCode::Unverified,
                    format!("运行代次在启动返回前已结束：{}", error.message()),
                    Some("刷新状态让引擎观察后结算；不要用这个代次开始配对".to_owned()),
                )
            })
    }

    /// 废止某代次的授权；只清同代次，迟到的旧终态不会抹掉新会话。
    fn terminate(&self, machine: MachineId, generation: u64) {
        if let Some(authority) = self.authority() {
            authority.terminate(machine, generation);
        }
    }

    /// 观测结果是否仍能证明“受本进程控制”。
    ///
    /// 只有本进程持有 QMP 控制句柄，且引擎报告运行/暂停时才算；`Adopted`
    /// （重开后只能观察）、`Unconfirmed`（许可无法证明）与已退出都不能继续
    /// 持有配对授权。
    fn confirmed_survives(&self, machine: MachineId, state: &RunState) -> bool {
        matches!(state, RunState::Running | RunState::Paused)
            && matches!(
                self.runtime.control_handle(machine.as_uuid()),
                ControlHandle::InProcess
            )
    }

    /// 当前运行引擎的网络范围。与能力报告分开：能力是机器级，网络范围是引擎级，
    /// 用来在保存配置前阻断不支持的模式。
    pub fn supported_networks(&self) -> NetworkScope {
        NetworkScope::nat_only()
    }

    /// 运行时引擎句柄；Manager 用它复用同一路 QMP 控制台。
    pub fn runtime(&self) -> &Arc<RuntimeEngine> {
        &self.runtime
    }

    /// 当前宿主是否在本引擎的验收范围内。
    fn host_supported(&self) -> bool {
        self.host == HostPlatform::WindowsX64
    }

    /// 把领域值翻译成引擎请求。失败时返回 `None`，由调用方给出具体不可用原因。
    fn run_request(
        &self,
        machine_id: taovm_domain::MachineId,
        generation: u64,
        spec: &MachineSpec,
        runtime: &RuntimeLock,
        whpx_ready: bool,
    ) -> Option<RunRequest> {
        let FirmwareSelection::RuntimeDefault = runtime.firmware else {
            // 用户覆盖固件是另一条引导链；安装记录只描述默认链。让它进入启动
            // 需要重新准备与单独验收，不能靠“文件哈希对得上”就放行。
            return None;
        };
        Some(RunRequest {
            machine_id: machine_id.as_uuid(),
            generation,
            cpus: u32::from(spec.cpu_count),
            memory_mib: spec.memory_mib,
            runtime_manifest_sha256: runtime.manifest_sha256.as_str().to_owned(),
            firmware_edk2_code: runtime.firmware_digests.edk2_code.as_str().to_owned(),
            firmware_edk2_vars: runtime
                .firmware_digests
                .edk2_vars
                .as_ref()
                .map(|digest| digest.as_str().to_owned()),
            network_nat: spec.network == NetworkMode::Nat,
            whpx_ready,
        })
    }

    /// 能力报告：把“这台机器现在能不能启动”写成可复核的结论。
    ///
    /// 设计约束：只读、不取 recovery 锁、不启动进程、不创建临时分区。探测失败
    /// 也必须返回报告而不是 `Err`，否则界面只能看到“引擎不可用”，看不到真正的
    /// 阻断原因。
    fn capability_report(&self, request: &ProbeRequest) -> CapabilityReport {
        // 控制面证据是廉价的决定性事实：重开后只有观察权的进程、或未确认许可，
        // 不能被报成“可暂停/可关机”。先于任何哈希/宿主探测处理，避免慢探测的
        // 结果覆盖控制事实。
        match self.runtime.control_handle(request.machine_id.as_uuid()) {
            ControlHandle::InProcess => {
                return self.control_report(request, ControlState::InProcess);
            }
            ControlHandle::Adopted => return self.control_report(request, ControlState::Adopted),
            ControlHandle::Unconfirmed => {
                return self.control_report(request, ControlState::Unconfirmed);
            }
            ControlHandle::None => {}
        }
        let mut entries = Vec::new();
        let mut blockers = Vec::new();
        if !self.host_supported() {
            blockers.push(format!(
                "当前宿主（{}）尚未纳入运行引擎验收范围",
                self.host.label()
            ));
        }
        if request.spec.guest.family != GuestFamily::Macos
            || request.spec.guest.arch != GuestArch::Aarch64
        {
            blockers.push(format!(
                "当前运行引擎只支持 macOS ARM64，来宾为 {} {}",
                request.spec.guest.family,
                request.spec.guest.arch.label()
            ));
        }
        let mut evidence = None;
        if blockers.is_empty() {
            // 只读宿主事实：WHPX 的 API 与特性状态必须能读到；分区自检是执行前
            // 的事，不在能力探测里制造副作用。
            match crate::restore::probe_host_facts(&self.data_root, &CancelToken::new(), false) {
                Ok(facts) if facts.whpx_api_present == Some(true) => {}
                Ok(facts) => blockers.push(format!(
                    "WHPX 尚未确认可用：{}",
                    facts.note.clone().unwrap_or_else(|| {
                        "宿主探测未报告 Windows Hypervisor Platform".to_owned()
                    })
                )),
                Err(error) => blockers.push(format!("宿主探测未完成：{}", error.message())),
            }
        }
        if blockers.is_empty() {
            let run = self.run_request(
                request.machine_id,
                0,
                &request.spec,
                &request.runtime,
                // 预检不把 WHPX 当作已确认；每次启动前会重新确认。
                false,
            );
            match run {
                None => blockers.push(
                    "绑定的固件来源是用户覆盖；正常运行只接受与安装记录一致的默认固件链".to_owned(),
                ),
                Some(run) => match self.runtime.preflight(&run) {
                    Ok(summary) => evidence = Some(summary.evidence()),
                    Err(error) => {
                        let mut text = error.to_string();
                        if let Some(remedy) = error.diagnostic.remediation.as_deref() {
                            text.push('；');
                            text.push_str(remedy);
                        }
                        blockers.push(text);
                    }
                },
            }
        }

        let start_status = match (&evidence, blockers.is_empty()) {
            (Some(evidence), true) => CapabilityStatus::available(evidence.clone())
                .unwrap_or(CapabilityStatus::Unverified),
            _ => CapabilityStatus::unavailable(
                blockers.join("；"),
                Some("完成全新安装并保持运行时/固件绑定不变后再启动".to_owned()),
            ),
        };
        entries.push(CapabilityEntry {
            id: CapabilityId::MachineStart,
            status: start_status.clone(),
        });
        // 暂停/继续/关机与启动共用同一路 QMP 会话；启动闸门通过才可能控制。
        for id in [CapabilityId::MachinePause, CapabilityId::MachineStop] {
            let status = match &start_status {
                CapabilityStatus::Available { evidence } => {
                    CapabilityStatus::available(format!("同一 QMP 会话支持控制命令（{evidence}）"))
                        .unwrap_or(CapabilityStatus::Unverified)
                }
                CapabilityStatus::Unavailable { reason, remedy } => {
                    CapabilityStatus::unavailable(reason.clone(), remedy.clone())
                }
                CapabilityStatus::Unverified => CapabilityStatus::Unverified,
            };
            entries.push(CapabilityEntry { id, status });
        }
        let source = CapabilitySource::new(ENGINE_NAME, ENGINE_VERSION)
            .map(|source| source.with_runtime(request.runtime.runtime));
        match source {
            Ok(source) => CapabilityReport::from_engine(source, entries)
                .unwrap_or_else(|_| CapabilityReport::unverified()),
            Err(_) => CapabilityReport::unverified(),
        }
    }

    /// 基于控制面事实的报告：明确区分“本进程能控制”与“只能观察”。
    ///
    /// 为什么不用“启动证据”推导暂停/关机：启动能力描述的是引擎能力，而重开后
    /// 一个仍在运行的 QEMU 可能没有控制句柄；把两者绑在一起会让界面在关机必失败
    /// 时仍然放行按钮。
    fn control_report(&self, request: &ProbeRequest, state: ControlState) -> CapabilityReport {
        let (start, control) = match state {
            ControlState::InProcess => (
                CapabilityStatus::available(
                    "本进程持有这台机器的 QMP 会话；启动由状态机按状态拒绝",
                )
                .unwrap_or(CapabilityStatus::Unverified),
                CapabilityStatus::available(
                    "本进程持有同一路 QMP 会话，暂停/继续/重启/关机可以执行",
                )
                .unwrap_or(CapabilityStatus::Unverified),
            ),
            ControlState::Adopted => {
                let reason = "重开后没有控制句柄：一个绑定的 QEMU 仍在运行，只能观察";
                let remedy =
                    Some("在系统中关闭该 QEMU 后刷新状态；TaoVM 不会按 PID 终止进程".to_owned());
                (
                    CapabilityStatus::unavailable(
                        format!("{reason}；不能启动第二台"),
                        remedy.clone(),
                    ),
                    CapabilityStatus::unavailable(
                        format!("{reason}；不能暂停、继续、重启或关机"),
                        remedy,
                    ),
                )
            }
            ControlState::Unconfirmed => {
                let reason = "启动许可无法证明，无法确认这台机器当前是否在运行";
                let remedy = Some(
                    "确认系统进程表里没有该 QEMU 后，用机器右键菜单的「放弃未确认运行…」写回退出"
                        .to_owned(),
                );
                (
                    CapabilityStatus::unavailable(reason, remedy.clone()),
                    CapabilityStatus::unavailable(reason, remedy),
                )
            }
        };
        let mut entries = vec![CapabilityEntry {
            id: CapabilityId::MachineStart,
            status: start,
        }];
        for id in [CapabilityId::MachinePause, CapabilityId::MachineStop] {
            entries.push(CapabilityEntry {
                id,
                status: control.clone(),
            });
        }
        let source = CapabilitySource::new(ENGINE_NAME, ENGINE_VERSION)
            .map(|source| source.with_runtime(request.runtime.runtime));
        match source {
            Ok(source) => CapabilityReport::from_engine(source, entries)
                .unwrap_or_else(|_| CapabilityReport::unverified()),
            Err(_) => CapabilityReport::unverified(),
        }
    }
}

impl EngineGateway for WorkbenchEngine {
    /// 网络能力按引擎解释：preview.3 启动计划固定 `-netdev user`，所以只支持
    /// NAT；桥接/仅主机/断开在后续阶段实现前必须保存阶段就阻断。
    fn network_scope(&self) -> NetworkScope {
        self.supported_networks()
    }

    /// 同一引擎承载两条链路时的家族范围：
    /// - macOS ARM64：preview.3 固定用户态网络，只支持 NAT；
    /// - Linux x86_64：Ubuntu 路径固定 `-nic none`，只支持断开；
    /// - 其它家族：保持引擎级范围（当前为 NAT），不让不能启动的机器扩大选项。
    fn network_scope_for(&self, guest: GuestProfile) -> NetworkScope {
        if guest.family == GuestFamily::Linux && guest.arch == GuestArch::X86_64 {
            NetworkScope::disconnected_only()
        } else {
            self.supported_networks()
        }
    }

    /// 构建层面已接入真实引擎；但不等于“任何机器都能启动”。
    ///
    /// 把两者分开报给 CLI/MCP：能力发现说“引擎已接入（Windows x64 验收范围）”，
    /// 每台机器的运行时、介质与回复安装证据仍由 `probe`/`start` 逐项门禁，失败
    /// 时由用例给出具体原因。不适用的宿主仍报不可用，避免在 macOS/Linux 上把
    /// 引擎说成可用。
    fn availability(&self) -> EngineAvailability {
        if !self.host_supported() {
            return EngineAvailability::unavailable(
                "当前宿主不在已验收的运行引擎范围内",
                "运行引擎只在 Windows x64 上验收；其他宿主需要单独实现与验收",
            );
        }
        EngineAvailability {
            available: true,
            message: "运行引擎已接入（Windows x64）；每台机器仍需通过运行时、介质与安装证据检查"
                .to_owned(),
            hint: None,
        }
    }

    /// 机器级能力探测；失败也返回报告（见 [`Self::capability_report`]）。
    fn probe(&self, request: &ProbeRequest) -> Result<CapabilityReport, EngineError> {
        Ok(self.capability_report(request))
    }

    /// 启动已安装到 `Ready` 的机器。
    ///
    /// WHPX 在每次启动前重新确认：静态 API 存在不等于临时分区能建立，而后者是
    /// 真实 QEMU 能否使用 WHPX 的证据。确认失败会返回 `Rejected`（明确未执行），
    /// 服务回退到已关机并展示原因。
    fn start(&self, request: &StartRequest) -> Result<EngineObservation, EngineError> {
        let facts = crate::restore::probe_host_facts(&self.data_root, &CancelToken::new(), true)
            .map_err(|error| {
                engine_error(
                    EngineErrorCode::Rejected,
                    format!("启动前宿主确认未完成：{}", error.message()),
                    error.hint().map(str::to_owned),
                )
            })?;
        let whpx_ready = facts.whpx_api_present == Some(true)
            && facts.whpx_partition_passed == Some(true)
            && facts.whpx_partition_released;
        // 资源不足在启动之前就拒绝：QEMU 的共享内存后端会按全额预留，先碰磁盘/
        // 启动进程只会把一个可预见的失败变成“启动到一半”。
        if let Some(reason) = memory_blocker(facts.commit_available_mib, request.spec.memory_mib) {
            return Err(engine_error(
                EngineErrorCode::Rejected,
                reason,
                Some("关闭占用内存的程序或降低来宾内存后重试；没有写入或启动任何东西".to_owned()),
            ));
        }
        let Some(run) = self.run_request(
            request.machine_id,
            request.generation,
            &request.spec,
            &request.runtime,
            whpx_ready,
        ) else {
            return Err(EngineError::new(
                EngineErrorCode::Rejected,
                "绑定固件不是安装时使用的默认链，不能以正常运行方式启动",
            )
            .with_hint("恢复安装时的固件绑定，或重新准备这台机器"));
        };
        let report = self
            .runtime
            .start(&run, taovm_install::InstallCancelToken::new())
            .map_err(map_start_failure)?;
        // 启动成功 = 进程已 spawn、QMP 已握手、代次已固定，且控制句柄就在本进程里；
        // 这正是“受控且存活”的定义，因此在这里确认代次，配对此后才能签发秘密。
        // 但确认可能被拒绝（该代次在返回前已终止），那时不能把 Running 报给上层。
        self.confirm_start_live(request.machine_id, report.generation)?;
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            report.generation,
            engine_label(&report.engine_sha256),
        )
        .with_detail(format!(
            "pid {}；QEMU argv {}…；控制台设备 {}；WHPX 临时分区自检通过",
            report.pid,
            short_hash(&report.args_sha256),
            report.console_device.as_deref().unwrap_or("默认")
        )))
    }

    /// 停止并返回真实退出事实。正常退出映射为 `Stopped`，异常退出映射为
    /// `Crashed`；没有“停止中”这种引擎状态。
    fn stop(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        match self
            .runtime
            .stop(request.machine_id.as_uuid(), request.generation)
        {
            Ok(exit) => {
                let state = if exit.reason.is_normal_stop() {
                    EngineState::Stopped
                } else {
                    EngineState::Crashed
                };
                // 引擎确认的退出事实（正常关机或崩溃）：本次运行的授权到此结束。
                // 与异步终态回调重复调用也是幂等的：`terminate` 只清同代次。
                self.terminate(request.machine_id, request.generation);
                Ok(
                    EngineObservation::from_engine(state, request.generation, ENGINE_NAME)
                        .with_detail(format!(
                            "退出码 {}；原因 {}；按句柄回收 {}",
                            exit.code
                                .map(|code| code.to_string())
                                .unwrap_or_else(|| "未知".to_owned()),
                            exit.reason.as_str(),
                            if exit.terminated { "是" } else { "否" }
                        )),
                )
            }
            Err(error) => Err(map_control_failure(error)),
        }
    }

    /// 暂停；必须由引擎确认 `running=false`。
    fn pause(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        self.runtime
            .pause(request.machine_id.as_uuid(), request.generation)
            .map_err(map_control_failure)?;
        Ok(EngineObservation::from_engine(
            EngineState::Paused,
            request.generation,
            ENGINE_NAME,
        ))
    }

    /// 继续；必须由引擎确认 `running=true`。
    fn resume(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        self.runtime
            .resume(request.machine_id.as_uuid(), request.generation)
            .map_err(map_control_failure)?;
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            request.generation,
            ENGINE_NAME,
        ))
    }

    /// 来宾复位；同一进程、同一代次。
    fn restart(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        self.runtime
            .restart(request.machine_id.as_uuid(), request.generation)
            .map_err(map_control_failure)?;
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            request.generation,
            ENGINE_NAME,
        ))
    }

    /// 观测：本进程有会话时问 QMP/看退出记录；否则只按持久化许可与进程身份
    /// 对账。无法证明时返回 `Unverified`，绝不猜测。
    fn observe(&self, request: &ObserveRequest) -> Result<EngineObservation, EngineError> {
        let observed = self
            .runtime
            .observe(request.machine_id.as_uuid(), request.generation)
            .map_err(map_observe_failure)?;
        // 授权跟着“控制事实”走，而不是跟着仓储里的会话记录走：
        // - 只有本进程仍持有控制句柄、且引擎报告运行/暂停，代次才算受控存活；
        // - 重开后只能观察（`Adopted`）、许可无法证明（`Unconfirmed`）、已退出
        //   与停止未确认回收（`Unverified`）都必须废止授权，否则一条不再受控的
        //   运行会继续持有配对能力。
        if self.confirmed_survives(request.machine_id, &observed.state) {
            self.confirm_live(request.machine_id, observed.generation);
        } else if !matches!(observed.state, RunState::Starting) {
            self.terminate(request.machine_id, observed.generation);
        }
        observation_from(observed)
    }
}

/// 启动失败映射。
///
/// 关键规则：`may_have_started=false` 只说明“本次调用没有创建进程”，不等于
/// “这台机器现在没在运行”。许可无法证明时（`LaunchNotReconciled`）必须返回
/// `Unverified`，让服务保持启动意图并由观测决定真实状态。
fn map_start_failure(failure: RunStartFailure) -> EngineError {
    let message = failure.error.to_string();
    let hint = failure.error.diagnostic.remediation.clone();
    let code = if failure.may_have_started {
        EngineErrorCode::Failed
    } else {
        match failure.error.code() {
            taovm_restore::ErrorCode::LaunchNotReconciled
            | taovm_restore::ErrorCode::LaunchAlreadyPending => EngineErrorCode::Unverified,
            taovm_restore::ErrorCode::Cancelled => EngineErrorCode::Rejected,
            _ => EngineErrorCode::Rejected,
        }
    };
    engine_error(code, message, hint)
}

/// 控制失败映射。能证明“命令根本没执行”的归为 `Rejected`，其余归为 `Failed`
/// （后果未知，不能回退意图）。
fn map_control_failure(error: taovm_restore::Error) -> EngineError {
    let code = match error.code() {
        taovm_restore::ErrorCode::LaunchNotReconciled
        | taovm_restore::ErrorCode::StageTransitionInvalid
        | taovm_restore::ErrorCode::InvalidInput
        | taovm_restore::ErrorCode::LaunchAlreadyPending => EngineErrorCode::Rejected,
        _ => EngineErrorCode::Failed,
    };
    engine_error(
        code,
        error.to_string(),
        error.diagnostic.remediation.clone(),
    )
}

/// 观测失败映射：无法证明状态必须是 `Unverified`，不能伪装成“引擎不可用”而让
/// 上层重试成“已关机”。
fn map_observe_failure(error: taovm_restore::Error) -> EngineError {
    let code = match error.code() {
        taovm_restore::ErrorCode::LaunchNotReconciled => EngineErrorCode::Unverified,
        taovm_restore::ErrorCode::StageTransitionInvalid => EngineErrorCode::Rejected,
        _ => EngineErrorCode::Failed,
    };
    engine_error(
        code,
        error.to_string(),
        error.diagnostic.remediation.clone(),
    )
}

/// 宿主可提交内存不足以容纳来宾内存时的阻断原因。
///
/// 只比较已测得的 commit 可用量；未测得（None）时不假装足够，也不据此拒绝——
/// 真实分配会由 QEMU 的启动失败提供证据，且不能让 P06 探测缺口变成新的阻断。
fn memory_blocker(commit_available_mib: Option<u64>, requested_mib: u64) -> Option<String> {
    let available = commit_available_mib?;
    if requested_mib <= available {
        return None;
    }
    Some(format!(
        "宿主可提交内存不足：来宾需要 {requested_mib} MiB，当前可用约 {available} MiB"
    ))
}

/// 引擎错误 → 服务错误。用于 Manager 自己的入口（例如放弃未确认运行），
/// 而不是应用层的 `From<EngineError>` 映射。
pub(crate) fn map_run_error(error: taovm_restore::Error) -> ServiceError {
    let code = match error.code() {
        taovm_restore::ErrorCode::LaunchNotReconciled => ServiceErrorCode::EngineUnverified,
        taovm_restore::ErrorCode::RetryNotAllowed | taovm_restore::ErrorCode::InvalidInput => {
            ServiceErrorCode::InvalidRequest
        }
        taovm_restore::ErrorCode::MachineBusy => ServiceErrorCode::OperationInProgress,
        taovm_restore::ErrorCode::StateMissing => ServiceErrorCode::InvalidState,
        _ => ServiceErrorCode::EngineFailed,
    };
    let mapped = ServiceError::new(code, error.to_string());
    match error.diagnostic.remediation.clone() {
        Some(hint) => mapped.with_hint(hint),
        None => mapped,
    }
}

/// 统一构造带建议的引擎错误。
fn engine_error(
    code: EngineErrorCode,
    message: impl Into<String>,
    hint: Option<String>,
) -> EngineError {
    let error = EngineError::new(code, message);
    match hint {
        Some(hint) => error.with_hint(hint),
        None => error,
    }
}

/// 引擎观测 → 应用层观测。`Starting` 由适配器拒绝，不在这里猜。
fn observation_from(observed: RunObservation) -> Result<EngineObservation, EngineError> {
    let detail = observed.detail.clone();
    let state = match observed.state {
        RunState::Running => EngineState::Running,
        RunState::Paused => EngineState::Paused,
        RunState::Exited(exit) => {
            if exit.reason.is_normal_stop() {
                EngineState::Stopped
            } else {
                EngineState::Crashed
            }
        }
        RunState::Starting => {
            return Err(engine_error(
                EngineErrorCode::Unverified,
                "引擎仍在确认启动，没有可报告的权威状态",
                Some("稍后重新刷新状态；不要同时再启动一次".to_owned()),
            ));
        }
        RunState::Unverified => {
            // 停止/终止未确认回收：进程可能仍在运行，不能报 Stopped/Crashed。
            return Err(engine_error(
                EngineErrorCode::Unverified,
                "停止未确认回收，引擎没有可报告的权威状态",
                Some(
                    "在系统中确认该 QEMU 是否已退出后再刷新状态；不要启动第二台共用系统盘"
                        .to_owned(),
                ),
            ));
        }
    };
    let mut observation = EngineObservation::from_engine(state, observed.generation, ENGINE_NAME);
    if let Some(detail) = detail {
        observation = observation.with_detail(detail);
    }
    Ok(observation)
}

/// 引擎标签：引擎名 + 实际 QEMU 哈希前 12 位，证明报告来自哪个可执行文件。
fn engine_label(engine_sha256: &str) -> String {
    format!(
        "{ENGINE_NAME} {ENGINE_VERSION}（QEMU {}…）",
        short_hash(engine_sha256)
    )
}

/// 稳定短哈希。
fn short_hash(value: &str) -> &str {
    value.get(..12).unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use taovm_install::Error;

    /// 记录调用顺序的授权端口替身。
    #[derive(Default)]
    struct RecordingAuthority {
        terminated: Mutex<Vec<(MachineId, u64)>>,
        order: Arc<Mutex<Vec<&'static str>>>,
        /// true 表示发放器已记下该代次的终止水位：`confirm_live` 必须被拒绝。
        reject: bool,
    }

    impl RunSessionAuthority for RecordingAuthority {
        fn confirm_live(&self, _machine: MachineId, generation: u64) -> Result<(), ServiceError> {
            if self.reject {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    format!("运行代次 {generation} 已终止，不能再声明为受控存活"),
                )
                .with_hint("等待新的启动代次"));
            }
            Ok(())
        }

        fn terminate(&self, machine: MachineId, generation: u64) {
            self.terminated.lock().unwrap().push((machine, generation));
            self.order.lock().unwrap().push("authority");
        }
    }

    /// 记录调用顺序的应用层收敛替身。
    #[derive(Default)]
    struct RecordingListener {
        terminated: Mutex<Vec<(MachineId, u64)>>,
        order: Arc<Mutex<Vec<&'static str>>>,
    }

    impl RunTerminationListener for RecordingListener {
        fn run_terminated(&self, machine: MachineId, generation: u64) {
            self.terminated.lock().unwrap().push((machine, generation));
            self.order.lock().unwrap().push("listener");
        }
    }

    /// 终态桥只持弱引用：装配层被丢弃后必须真的析构，不能被桥的强引用吊住。
    ///
    /// 回归点：桥曾持有 `Arc<ManagerBackend>`，与
    /// `ManagerBackend → WorkbenchEngine → RuntimeEngine → TerminalBridge` 组成
    /// Arc 环，`Drop for GuestChannelService` 永不执行，端口与 owner 锁随进程存活
    /// 而永不释放。这里用析构标记证明弱引用确实不延长寿命，同时证明授权依然被
    /// 废止（安全动作不依赖适配器还活着）。
    #[test]
    fn terminal_bridge_does_not_keep_the_listener_alive() {
        struct DropFlagListener(Arc<AtomicBool>);

        impl RunTerminationListener for DropFlagListener {
            fn run_terminated(&self, _machine: MachineId, _generation: u64) {}
        }

        impl Drop for DropFlagListener {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let machine = MachineId::new_v4();
        let authority = Arc::new(RecordingAuthority::default());
        let dropped = Arc::new(AtomicBool::new(false));
        let listener = Arc::new(DropFlagListener(dropped.clone()));
        let bridge = TerminalBridge::new(authority.clone(), listener.clone());
        drop(listener);

        assert!(
            dropped.load(Ordering::SeqCst),
            "the bridge must not keep the application listener alive"
        );
        // 装配层已析构：仍必须废止授权，且不能 panic。
        RunTerminalObserver::session_terminated(&bridge, machine.as_uuid(), 9);
        assert_eq!(*authority.terminated.lock().unwrap(), vec![(machine, 9)]);
    }

    /// 启动确认被拒（该代次在返回前已终止）时，不能把启动报成 `Running`。
    ///
    /// 回归点：以前 `start` 忽略确认结果，于是一个已终止代次仍被报成运行中，
    /// 仓储写成 `Running`，配对被重新打开。现在改为如实返回 `Unverified`。
    #[test]
    fn a_start_confirmed_after_the_run_ended_is_unverified() {
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        let machine = MachineId::new_v4();
        let listener = Arc::new(RecordingListener::default());

        // 未接线（例如非 Windows 宿主装配 `NoEngine`）：不假装确认，也不阻断启动。
        assert!(engine.confirm_start_live(machine, 4).is_ok());

        engine.attach_run_session(
            Arc::new(RecordingAuthority {
                reject: true,
                ..RecordingAuthority::default()
            }),
            listener.clone(),
        );
        let error = engine
            .confirm_start_live(machine, 4)
            .expect_err("a terminated generation must not be reported as running");
        assert_eq!(error.code(), EngineErrorCode::Unverified);
        assert!(error.message().contains("已结束"), "{error:?}");
        assert!(
            error.hint().is_some_and(|hint| hint.contains("观察")),
            "the next step must be observation: {error:?}"
        );

        // 真正存活的代次仍然可以确认。
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        engine.attach_run_session(Arc::new(RecordingAuthority::default()), listener);
        assert!(engine.confirm_start_live(machine, 4).is_ok());
    }

    /// 终态桥必须原样传代次，并且先废止授权、再关端口。
    ///
    /// 顺序不能用“都一样有效”含糊：反过来先关端口时，旧秘密在两件事之间仍能
    /// 完成一次配对，而那正是必须废止的在途授权。
    #[test]
    fn terminal_bridge_revokes_before_closing_the_listener() {
        let machine = MachineId::new_v4();
        let order = Arc::new(Mutex::new(Vec::new()));
        let authority = Arc::new(RecordingAuthority {
            terminated: Mutex::new(Vec::new()),
            order: order.clone(),
            reject: false,
        });
        let listener = Arc::new(RecordingListener {
            terminated: Mutex::new(Vec::new()),
            order: order.clone(),
        });
        let bridge = TerminalBridge::new(authority.clone(), listener.clone());

        RunTerminalObserver::session_terminated(&bridge, machine.as_uuid(), 5);

        assert_eq!(
            *authority.terminated.lock().unwrap(),
            vec![(machine, 5)],
            "the engine generation must be passed through unchanged"
        );
        assert_eq!(*listener.terminated.lock().unwrap(), vec![(machine, 5)]);
        assert_eq!(
            *order.lock().unwrap(),
            vec!["authority", "listener"],
            "revoking the secret must happen before closing the listener"
        );
    }

    /// 没有控制句柄就不是“受控存活”：重开后的观察不能确认任何代次。
    ///
    /// 这条规则是“不依赖持久会话属性”的关键：仓库存着 `Running`，但本进程没有
    /// QMP 会话时，引擎不可确认存活，配对必须保持阻断。
    #[test]
    fn a_session_without_a_control_handle_is_never_confirmed() {
        let engine = WorkbenchEngine::new(PathBuf::from("."), HostPlatform::WindowsX64);
        let machine = MachineId::new_v4();
        assert!(!engine.confirmed_survives(machine, &RunState::Running));
        assert!(!engine.confirmed_survives(machine, &RunState::Paused));
    }

    /// 资源不足必须在启动前阻断；未测得的 commit 不能当成不足。
    #[test]
    fn memory_blocker_only_uses_measured_commit() {
        assert!(
            memory_blocker(Some(8_192), 16_384)
                .unwrap_or_default()
                .contains("不足")
        );
        assert!(memory_blocker(Some(32_768), 16_384).is_none());
        assert!(memory_blocker(Some(16_384), 16_384).is_none());
        assert!(
            memory_blocker(None, 64 * 1024).is_none(),
            "a missing commit measurement must not block a real start attempt"
        );
    }

    /// 可证明“没有进程”的启动失败必须是 Rejected，服务才能回退到已关机。
    #[test]
    fn prelaunch_failure_is_definite() {
        let failure = RunStartFailure {
            error: Error::new(taovm_restore::ErrorCode::RestoreIncomplete, "安装尚未完成"),
            may_have_started: false,
        };
        assert_eq!(map_start_failure(failure).code(), EngineErrorCode::Rejected);
    }

    /// 安装阶段仍占用系统盘是明确未执行：服务必须回退到已关机，而不是把
    /// 机器留在 `Starting` 强迫用户对一个从未开始的会话做对账。
    #[test]
    fn an_install_process_block_is_a_definite_refusal() {
        let failure = RunStartFailure {
            error: Error::new(
                taovm_restore::ErrorCode::MachineBusy,
                "设置助理阶段的安装进程仍被证明在运行",
            ),
            may_have_started: false,
        };
        assert_eq!(map_start_failure(failure).code(), EngineErrorCode::Rejected);
    }

    /// 无法证明启动许可时必须是 Unverified：不能把可能仍在运行的机器回退成已关机。
    #[test]
    fn unproven_launch_is_not_rolled_back() {
        let failure = RunStartFailure {
            error: Error::new(
                taovm_restore::ErrorCode::LaunchNotReconciled,
                "无法确认上次启动的进程",
            ),
            may_have_started: false,
        };
        let mapped = map_start_failure(failure);
        assert_eq!(mapped.code(), EngineErrorCode::Unverified);
        assert!(!matches!(
            mapped.code(),
            EngineErrorCode::Rejected | EngineErrorCode::Unavailable
        ));
    }

    /// 进程可能已经存在时，引擎失败是“未知”而不是“未执行”。
    #[test]
    fn spawned_failure_is_unknown() {
        let failure = RunStartFailure {
            error: Error::new(taovm_restore::ErrorCode::ProcessFailed, "QMP 握手失败"),
            may_have_started: true,
        };
        assert_eq!(map_start_failure(failure).code(), EngineErrorCode::Failed);
    }

    /// 同进程已有会话不是“可以回退为已关机”的证明；必须让上层先观测。
    #[test]
    fn duplicate_session_refusal_is_not_a_rollback_proof() {
        let failure = RunStartFailure {
            error: Error::new(
                taovm_restore::ErrorCode::LaunchAlreadyPending,
                "本进程已有运行会话",
            ),
            may_have_started: false,
        };
        assert_eq!(
            map_start_failure(failure).code(),
            EngineErrorCode::Unverified
        );
    }

    /// 没有控制句柄的会话不能被说成“已执行停止”。
    #[test]
    fn control_without_a_handle_is_rejected() {
        let error = map_control_failure(Error::new(
            taovm_restore::ErrorCode::LaunchNotReconciled,
            "没有运行会话",
        ));
        assert_eq!(error.code(), EngineErrorCode::Rejected);
    }

    /// 观测无法证明时的稳定分类。
    #[test]
    fn unproven_state_is_unverified() {
        let error = map_observe_failure(Error::new(
            taovm_restore::ErrorCode::LaunchNotReconciled,
            "没有运行记录",
        ));
        assert_eq!(error.code(), EngineErrorCode::Unverified);
    }

    /// 退出原因决定停机分类：正常关机 → Stopped，异常退出 → Crashed。
    #[test]
    fn exit_reason_selects_the_engine_state() {
        let normal = RunObservation {
            machine_id: taovm_domain::MachineId::new_v4().as_uuid(),
            generation: 3,
            state: RunState::Exited(taovm_install::RunExit {
                code: Some(0),
                success: true,
                terminated: false,
                reason: taovm_install::RunExitReason::GuestShutdown,
                waited_ms: 0,
                reclaimed: true,
            }),
            pid: None,
            detail: None,
        };
        assert_eq!(
            observation_from(normal).unwrap().state(),
            EngineState::Stopped
        );
        let crash = RunObservation {
            machine_id: taovm_domain::MachineId::new_v4().as_uuid(),
            generation: 3,
            state: RunState::Exited(taovm_install::RunExit {
                code: Some(3),
                success: false,
                terminated: false,
                reason: taovm_install::RunExitReason::EngineCrash,
                waited_ms: 0,
                reclaimed: true,
            }),
            pid: None,
            detail: None,
        };
        assert_eq!(
            observation_from(crash).unwrap().state(),
            EngineState::Crashed
        );
    }

    /// 启动尚未确认时必须拒绝给出状态，而不是猜 Running。
    #[test]
    fn starting_is_not_reported_as_running() {
        let starting = RunObservation {
            machine_id: taovm_domain::MachineId::new_v4().as_uuid(),
            generation: 1,
            state: RunState::Starting,
            pid: None,
            detail: None,
        };
        assert_eq!(
            observation_from(starting).unwrap_err().code(),
            EngineErrorCode::Unverified
        );
    }
}
