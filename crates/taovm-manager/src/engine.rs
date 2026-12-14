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
//! 为什么这里也不交付运行秘密：P12d 的来宾配对要求引擎通过
//! `RunSessionCredentialSink` 交付“同代次”秘密，而当前没有任何受保护的通道能
//! 把秘密送进真实来宾。适配器不持有账本、不生成秘密，也不把秘密写进 QEMU argv
//! 或环境变量；因此互通保持未就绪，而不是退化成明文 token。需要时由装配层在
//! 会话确认后接上受保护的注入通道，再调用同一窄接口。

use std::path::PathBuf;
use std::sync::Arc;
use taovm_application::{
    CancelToken, ControlRequest, EngineAvailability, EngineError, EngineErrorCode, EngineGateway,
    NetworkScope, ObserveRequest, ProbeRequest, ServiceError, ServiceErrorCode, StartRequest,
};
use taovm_domain::{
    CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
    EngineObservation, EngineState, FirmwareSelection, GuestArch, GuestFamily, HostPlatform,
    MachineSpec, NetworkMode, RuntimeLock,
};
use taovm_install::runtime::{
    ControlHandle, RunObservation, RunRequest, RunStartFailure, RunState, RuntimeEngine,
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

/// 工作台运行引擎。`runtime` 也暴露给 Manager 的控制台路由使用。
pub struct WorkbenchEngine {
    runtime: Arc<RuntimeEngine>,
    data_root: PathBuf,
    host: HostPlatform,
}

impl WorkbenchEngine {
    /// 绑定一个数据根。不启动任何进程，也不创建目录。
    pub fn new(data_root: PathBuf, host: HostPlatform) -> Self {
        Self {
            runtime: Arc::new(RuntimeEngine::new(data_root.clone())),
            data_root,
            host,
        }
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
    use taovm_install::Error;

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
