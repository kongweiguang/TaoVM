// @author kongweiguang
//!
//! P20c：把 Ubuntu x64 的安装/试用执行适配器接到工作台契约。
//!
//! 这一层只做四件事，且都不伪造事实：
//!
//! 1. 把机器记录翻译成执行请求：已绑定镜像的路径/摘要/大小、运行时锁里的
//!    清单与 EDK2 摘要、用户保存的 CPU/内存/磁盘；
//! 2. 在状态与启动前复核“可以开始”的每一项证据（镜像仍在且内容一致、镜像
//!    是 ISO 且有 UEFI 启动记录、运行时副本存在、机器没有活动会话）；
//! 3. 启动前做一次宿主确认（WHPX 临时空分区自检 + 内存余量），与 macOS 运行
//!    引擎使用同一实现；
//! 4. 把执行适配器的观测/错误翻译成应用层稳定码，特别是区分“明确未执行”和
//!    “无法证明”。
//!
//! 不在这里判断“Ubuntu 装好了”：产品没有这个证据。界面只显示“上次运行过安装器”
//! 与“从系统盘启动”的手动入口。

use crate::ManagerBackend;
use crate::restore::probe_host_facts;
use std::sync::{Arc, Mutex, Weak};
use taovm_application::{
    CancelToken, ImageContainer, MachineOperationLock, RunSessionAuthority, ServiceError,
    ServiceErrorCode, SnapshotBlocker, SnapshotBlockerCode, UbuntuInstallStatus, UbuntuMode,
    UbuntuSessionView, UbuntuStartRequest, UbuntuToolsMediaView,
};
use taovm_domain::EngineState;
use taovm_domain::{
    FirmwareSelection, GuestArch, GuestFamily, HostPlatform, LifecycleState, Machine, MachineId,
    RuntimeKind,
};
use taovm_install::ubuntu::{RunState, UbuntuTerminalObserver};
use taovm_install::ubuntu::{
    TOOLS_MEDIA_UNSIGNED_NOTE, UbuntuEngine, UbuntuIsoMedium, UbuntuRunPhase, UbuntuRuntimePin,
    UbuntuSnapshot, UbuntuStartRequest as EngineStartRequest, UbuntuToolsMediaSelection,
    clear_tools_media, lightweight_tools_media_problem, prepare_tools_media_selection,
    read_tools_media, tools_media_record_clearable, tools_media_storage_ready,
    verify_selected_tools_media, write_tools_media_selection,
};

/// 构造 Ubuntu 执行引擎。不启动进程、不创建目录。
pub(crate) fn build_engine(data_root: std::path::PathBuf) -> Arc<UbuntuEngine> {
    Arc::new(UbuntuEngine::new(data_root))
}

/// 标记本进程内一次 Ubuntu 启动正在进行；离开作用域（成功或任意失败返回）
/// 自动移除，防止状态刷新把领域 `Starting` 当作重开遗留而回滚或结算旧许可。
pub(crate) struct UbuntuStartMarker<'a> {
    backend: &'a ManagerBackend,
    id: MachineId,
}

impl Drop for UbuntuStartMarker<'_> {
    /// 只移除本次启动标记；重复移除安全，不影响其它机器。
    fn drop(&mut self) {
        self.backend
            .ubuntu_starting
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .remove(&self.id);
    }
}

/// Ubuntu 会话终态桥：先废止 RunSessionAuthority，再让管理器清理通道与领域。
///
/// 为什么对 backend 只持弱引用：backend → UbuntuEngine → 桥 → backend 若为
/// 强引用会形成 Arc 环，管理器析构后 UbuntuEngine 与观察者都不会释放。
struct UbuntuTerminalBridge {
    authority: Arc<dyn RunSessionAuthority>,
    backend: Weak<ManagerBackend>,
}

impl UbuntuTerminalObserver for UbuntuTerminalBridge {
    /// 监督线程进入终态时恰好调用一次；只有登记过的 Continue+Tools 会话才
    /// 可能被确认，试用/安装与未启用 Tools 的会话不触碰授权水位。
    fn session_terminated(&self, machine_id: uuid::Uuid, session: u64, state: &RunState) {
        let Some(backend) = self.backend.upgrade() else {
            // 管理器已析构：运行授权仍必须废止；通道与领域随进程退出自然清理。
            self.authority
                .terminate(MachineId::from_uuid(machine_id), session);
            return;
        };
        let machine = MachineId::from_uuid(machine_id);
        if !backend.take_ubuntu_tools_session(machine, session) {
            return;
        }
        self.authority.terminate(machine, session);
        backend.settle_ubuntu_tools_exit(machine, session, state);
    }
}

/// 安装终态桥；必须由 Manager::open 在 backend 建好后调用一次。
pub(crate) fn attach_terminal_observer(
    backend: &Arc<ManagerBackend>,
    authority: Arc<dyn RunSessionAuthority>,
) {
    let bridge = Arc::new(UbuntuTerminalBridge {
        authority,
        backend: Arc::downgrade(backend),
    });
    backend.ubuntu_engine().set_terminal_observer(bridge);
}

/// 来宾是否属于 Linux x86_64（Ubuntu）执行范围。与宿主无关：宿主限制在
/// `supports` 里单独判断，因为“能绑定运行环境”与“当前宿主能执行”是两件事。
pub(crate) fn supports_guest(machine: &Machine) -> bool {
    machine.spec().guest.family == GuestFamily::Linux
        && machine.spec().guest.arch == GuestArch::X86_64
}

/// 系统家族的静态支持范围。只有 Windows x64 宿主 + Linux x86_64 来宾进入该路径。
fn supports(host: HostPlatform, machine: &Machine) -> bool {
    host == HostPlatform::WindowsX64 && supports_guest(machine)
}

/// 不受支持时的原因文本，说明是哪一项不满足（家族、架构或宿主）。
fn unsupported_reason(host: HostPlatform, machine: &Machine) -> String {
    let spec = machine.spec();
    if host != HostPlatform::WindowsX64 {
        return "当前宿主机不支持这条执行路径；Ubuntu 安装只在 Windows x64 上接入".to_owned();
    }
    if spec.guest.family != GuestFamily::Linux {
        return format!(
            "{} 的安装执行尚未接入；这里只处理 Linux (Ubuntu) 镜像",
            spec.guest.family.label()
        );
    }
    format!(
        "Ubuntu 安装只支持 x86_64 镜像；当前选择的是 {}",
        spec.guest.arch.label()
    )
}

impl ManagerBackend {
    /// Ubuntu 执行引擎句柄。控制台路由与状态读取共用同一份会话表。
    pub(crate) fn ubuntu_engine(&self) -> &Arc<UbuntuEngine> {
        &self.ubuntu_engine
    }

    /// 登记 Ubuntu 会话的数据根写入（与下载/托管复制、macOS 安装互斥）。
    ///
    /// 先拒绝冲突、再登记自己，两步在同一把协调锁内完成，避免下载在检查与
    /// 登记之间开始。只与其他写入者互斥：两个 Ubuntu 会话可以并存（与 P09
    /// 的多机安装模型一致）。
    pub(crate) fn begin_ubuntu_lease(&self, id: MachineId) -> Result<(), ServiceError> {
        // 锁顺序固定为“协调锁 → 每机 OS 锁”：快照路径也是这个顺序，反过来会在
        // 两把锁之间与快照任务形成死锁窗口。协调锁只包住检查与登记，不跨 I/O。
        let _coordination = self
            .coordination
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        // 先拿每机 OS 锁：与快照复制、生命周期操作、另一个实例共用同一把锁。
        // 拿不到时不能区分具体持有者，消息里列出常见原因，避免用户把它当成随机失败。
        let Some(guard) = self
            .machine_locks
            .try_acquire(id)
            .map_err(ServiceError::from)?
        else {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                "这台机器正被另一个操作占用（可能是快照复制、安装或另一个 TaoVM 实例）",
            )
            .retryable(true)
            .with_hint("等当前操作结束或先停止它；TaoVM 不会并发写同一块系统盘"));
        };
        // 回收已结束的其它会话，避免旧登记阻塞新安装。
        self.prune_ubuntu_writers();
        // 同卷下载：安装会向数据根写系统盘与 NVRAM，不能让一个大下载同时抢空间。
        let volume = self.install_volume();
        {
            let downloads = self
                .active_downloads
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some(active) = downloads
                .iter()
                .find(|entry| entry.volumes.contains(&volume))
            {
                return Err(ServiceError::new(
                    ServiceErrorCode::OperationInProgress,
                    format!("{}正在写入同一块磁盘，不能开始 Ubuntu 安装", active.label),
                )
                .with_hint(
                    "先暂停或取消下载（临时文件会保留），或等下载完成后重试；其他任务不受影响",
                ));
            }
        }
        // macOS 安装（介质制作/恢复）与 Ubuntu 安装都写数据根：互斥。
        if !self
            .active_installs
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .is_empty()
        {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                "同一磁盘上正在制作安装介质或恢复系统，不能开始 Ubuntu 安装",
            )
            .with_hint("等待安装任务结束后重试；只读浏览不受影响"));
        }
        self.ubuntu_writers
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert(id);
        self.ubuntu_locks
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert(id, guard);
        Ok(())
    }

    /// 取得指定机器的 Tools 只读介质互斥锁（按机器隔离，不在哈希期间阻塞其它机器）。
    ///
    /// 表项有意保留到进程结束：若在还有等待者时删除表项，后来调用可能为同一
    /// 机器新建第二把锁，导致选择/移除去重失效。
    pub(crate) fn ubuntu_tools_media_lock_for(&self, id: MachineId) -> Arc<Mutex<()>> {
        self.ubuntu_tools_media_locks
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .entry(id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// 标记 Ubuntu 启动开始并返回 RAII 守卫；同一机器重复标记安全。
    pub(crate) fn begin_ubuntu_starting(&self, id: MachineId) -> UbuntuStartMarker<'_> {
        self.ubuntu_starting
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert(id);
        UbuntuStartMarker { backend: self, id }
    }

    /// 本进程是否正在执行该机器的 Ubuntu 启动。
    pub(crate) fn is_ubuntu_starting(&self, id: MachineId) -> bool {
        self.ubuntu_starting
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .contains(&id)
    }

    /// 启动进行中拒绍配置/待生效写入，避免并发变更与启动快照交错。
    pub(crate) fn ensure_not_ubuntu_starting(
        &self,
        id: MachineId,
        action: &str,
    ) -> Result<(), ServiceError> {
        if self.is_ubuntu_starting(id) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                format!("Ubuntu 正在启动，暂不能{action}"),
            )
            .retryable(true)
            .with_hint("等这次启动确认或失败返回后再修改配置；未改动的待生效项保持原样"));
        }
        Ok(())
    }

    /// 是否存在该机器任一已登记的 Continue+Tools 会话（启动/运行/收尾）。
    pub(crate) fn has_any_ubuntu_tools_session(&self, id: MachineId) -> bool {
        self.ubuntu_tools_sessions.contains_machine(id)
    }

    /// 登记一台已接入受限 Tools 与领域授权的 Ubuntu Continue 会话。
    ///
    /// 必须在引擎真正启动前登记，这样启动过程中立刻退出/失败触发终态回调
    /// 时不会漏掉授权废止。同一机器替换旧登记；该登记同时是 `ManagerGuestHost`
    /// 每次选择 guestfwd 传输模式的权威运行事实。
    pub(crate) fn register_ubuntu_tools_session(&self, id: MachineId, session: u64) {
        self.ubuntu_tools_sessions.register(id, session);
    }

    /// 会话是否仍登记为受限 Tools 路径；用于暂停/继续等只在托管会话上更新领域。
    pub(crate) fn has_ubuntu_tools_session(&self, id: MachineId, session: u64) -> bool {
        self.ubuntu_tools_sessions.is_registered(id, session)
    }

    /// 仅当登记仍匹配该代次时移除并返回 true；迟到/未登记的终态不会影响授权。
    /// 移除后宿主通道下一次重连只能回退 Direct，不会残留 guestfwd 模式。
    pub(crate) fn take_ubuntu_tools_session(&self, id: MachineId, session: u64) -> bool {
        self.ubuntu_tools_sessions.take(id, session)
    }

    /// 返回当前阻止安全快照/恢复/删除的 Ubuntu 事实；没有阻断时为 `None`。
    ///
    /// 为什么必须同时看启动标记、Tools 会话登记、领域状态、引擎观测与持久许可：
    /// 启动预留可能尚未落许可；运行/收尾中的 Tools 会话可能只存在内存登记；重开
    /// 后内存表为空但领域 `Unknown`/引擎 `Unverified` 或持久许可仍为 `Launching`/
    /// `Running`；任何单项放行都可能让复制、恢复或删除越过仍在写盘或无法证明已
    /// 停机的 Ubuntu。这里只做只读检查，不结束进程、不改记录；读不出状态时同样
    /// 返回阻断而非猜测静止。
    pub(crate) fn ubuntu_snapshot_blocker(
        &self,
        id: MachineId,
    ) -> Result<Option<SnapshotBlocker>, ServiceError> {
        let machine = self.service.get_machine(id)?;
        if self.is_ubuntu_starting(id) {
            return Ok(Some(SnapshotBlocker::new(
                SnapshotBlockerCode::MachineActive,
                "Ubuntu 正在启动，尚未确认系统盘静止，不能创建/恢复/删除快照",
                "等这次启动确认或失败返回后再操作快照；不会打断正在启动的会话",
            )));
        }
        let is_linux = machine.spec().guest.family == GuestFamily::Linux;
        if is_linux && self.has_any_ubuntu_tools_session(id) {
            return Ok(Some(SnapshotBlocker::new(
                SnapshotBlockerCode::MachineActive,
                "Ubuntu 受限 Tools 会话仍在运行或收尾，无法证明系统盘静止，不能创建/恢复/删除快照",
                "先停止会话并等待退出/收尾回调完成，再操作快照；TaoVM 不会替你结束进程",
            )));
        }
        if is_linux && !machine.state().is_settled() {
            let code = if matches!(machine.state(), LifecycleState::Unknown) {
                SnapshotBlockerCode::MachineUnconfirmed
            } else {
                SnapshotBlockerCode::MachineActive
            };
            return Ok(Some(SnapshotBlocker::new(
                code,
                format!(
                    "Ubuntu 当前状态为「{}」，尚未确认停机，不能创建/恢复/删除快照",
                    machine.state().label()
                ),
                "先确认 Ubuntu 会话已退出并刷新状态；启动中/运行中/未知状态不会被当作可快照",
            )));
        }
        if self.ubuntu_engine().has_active_session(id.as_uuid()) {
            return Ok(Some(SnapshotBlocker::new(
                SnapshotBlockerCode::MachineActive,
                "这台机器的 Ubuntu 安装/试用会话仍在运行，无法保证系统盘静止",
                "先停止 Ubuntu 会话并确认退出，再创建/恢复/删除快照",
            )));
        }
        if is_linux {
            match self.ubuntu_engine().observe(id.as_uuid()) {
                Ok(Some(observation)) => match observation.state {
                    RunState::Starting | RunState::Running | RunState::Paused => {
                        return Ok(Some(SnapshotBlocker::new(
                            SnapshotBlockerCode::MachineActive,
                            "Ubuntu 会话仍活动或正在启动，无法证明系统盘静止，不能创建/恢复/删除快照",
                            "先停止会话并确认退出后再操作快照；TaoVM 不会替你结束进程",
                        )));
                    }
                    RunState::Unverified => {
                        return Ok(Some(SnapshotBlocker::new(
                            SnapshotBlockerCode::MachineUnconfirmed,
                            "Ubuntu 会话状态未确认，无法证明系统盘静止，不能创建/恢复/删除快照",
                            "在 Ubuntu 卡片核对进程或结算会话后再操作快照；未确认前不会复制或覆盖系统盘",
                        )));
                    }
                    RunState::Exited(_) => {}
                },
                Ok(None) => {}
                Err(error) if error.code() == taovm_restore::ErrorCode::StateMissing => {}
                Err(error) => {
                    return Ok(Some(SnapshotBlocker::new(
                        SnapshotBlockerCode::MachineUnconfirmed,
                        format!("无法核对 Ubuntu 会话状态，不能证明系统盘静止：{error}"),
                        "检查 Ubuntu 状态记录/权限；状态不明时不会创建、恢复或删除快照",
                    )));
                }
            }
        }
        // 与候选基线的 Tools 只读介质安全变更一致：读取会话记录前核对真实
        // 机器目录与 marker，拒绝沿 junction/外来目录读取记录。
        let dir = self
            .store
            .data_root()
            .verify_machine_dir(id)
            .map_err(ServiceError::from)?;
        match taovm_install::ubuntu::read_session_record(&dir) {
            Ok(Some(record)) if record.phase != taovm_install::ubuntu::UbuntuRunPhase::Exited => {
                Ok(Some(SnapshotBlocker::new(
                    SnapshotBlockerCode::MachineActive,
                    format!(
                        "Ubuntu 运行许可尚未结算（{}），无法证明系统盘静止，不能创建/恢复/删除快照",
                        record.phase.as_str()
                    ),
                    "刷新 Ubuntu 安装卡片确认会话已结束，再操作快照",
                )))
            }
            Ok(_) => Ok(None),
            Err(error) => Ok(Some(SnapshotBlocker::new(
                SnapshotBlockerCode::MachineUnconfirmed,
                format!("无法读取 Ubuntu 运行许可：{error}"),
                "检查机器目录权限；不要手工删除 Ubuntu 运行许可",
            ))),
        }
    }

    /// 快照/恢复/删除入口的 Ubuntu 静止门禁：把阻断项映射为稳定的可重试失败。
    ///
    /// 为什么与只读就绪共用同一判定：创建、克隆、恢复、删除与页面展示必须对
    /// “Ubuntu 是否可以安全操作快照”给出一致结论，不能出现页面说阻断、某个
    /// 入口却绕过检查继续写盘的差异。
    pub(crate) fn ubuntu_snapshot_gate(&self, id: MachineId) -> Result<(), ServiceError> {
        match self.ubuntu_snapshot_blocker(id)? {
            Some(blocker) => Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                blocker.message,
            )
            .with_hint(blocker.hint)
            .retryable(true)),
            None => Ok(()),
        }
    }

    /// 终态回调的收尾：清理该代次通道、结算领域状态并释放写入租约。
    ///
    /// 顺序：通道停止排在授权废止之后（调用方已 `terminate`），领域结算排在
    /// 之后；即使任一收尾失败也不撤销引擎已经确认的退出事实。
    pub(crate) fn settle_ubuntu_tools_exit(&self, id: MachineId, session: u64, state: &RunState) {
        self.finish_ubuntu_tools_exit(id, session, state);
    }

    /// 授权已终止后的共同收尾：释放预绑定、按代次关通道并结算领域。
    ///
    /// 只有真实终态才会写 Stopped/Crashed；`Unverified` 只把领域标 Unknown，
    /// 绝不把未确认回收伪装成已关机。
    fn finish_ubuntu_tools_exit(&self, id: MachineId, session: u64, state: &RunState) {
        let _ = self.guest.release_prepared_listener(id);
        let _ = self.guest.run_terminated(id, session);
        match state {
            RunState::Exited(exit) => {
                let state = if exit.reason.is_normal_stop() {
                    EngineState::Stopped
                } else {
                    EngineState::Crashed
                };
                let _ = self.service.record_ubuntu_session(
                    id,
                    session,
                    state,
                    Some("Ubuntu 会话结束".to_owned()),
                );
            }
            RunState::Unverified => {
                let _ = self.service.mark_ubuntu_session_unknown(id, session);
            }
            _ => {}
        }
        self.reconcile_ubuntu_lease(id);
    }

    /// 从引擎的权威终态收尾登记过的工具会话；返回是否确实由本次消费。
    fn settle_tracked_ubuntu_terminal(
        &self,
        id: MachineId,
        generation: u64,
        state: &RunState,
    ) -> bool {
        if !self.take_ubuntu_tools_session(id, generation) {
            return false;
        }
        self.run_authority.terminate(id, generation);
        self.finish_ubuntu_tools_exit(id, generation, state);
        true
    }

    /// 启动返回错误后的统一处置：只按引擎实际会话状态收敛，不猜测终态。
    ///
    /// 启动前抢占/机锁/旧许可失败可能没有新会话，自然不会再有终态回调，
    /// 此时回滚领域 Starting；已有本代次内存会话（含超时）则保留授权登记，
    /// 等监督线程真正进入终态后由回调处理。
    fn handle_ubuntu_start_failure(
        &self,
        id: MachineId,
        generation: u64,
        may_have_started: bool,
        detail: &str,
    ) {
        match self.ubuntu_engine().observe(id.as_uuid()) {
            Ok(Some(observation)) if observation.generation == generation => {
                match &observation.state {
                    RunState::Exited(_) | RunState::Unverified => {
                        self.settle_tracked_ubuntu_terminal(id, generation, &observation.state);
                    }
                    RunState::Starting | RunState::Running | RunState::Paused => {
                        if !may_have_started
                            && !self.ubuntu_engine().has_active_session(id.as_uuid())
                            && self.take_ubuntu_tools_session(id, generation)
                        {
                            let _ = self.service.abort_ubuntu_session(id, generation, detail);
                        }
                    }
                }
            }
            _ => {
                // 没有本代次会话（明确失败/锁冲突/旧会话）：不会再有本次终态回调。
                if self.take_ubuntu_tools_session(id, generation) {
                    let _ = self.service.abort_ubuntu_session(id, generation, detail);
                }
            }
        }
        self.reconcile_ubuntu_lease(id);
    }

    /// 已真实启动但后续领域/通道接线失败的收尾：先终止授权并尝试停止；
    /// 只有拿到确认退出才写 Stopped/Crashed，否则标 Unknown 并保留终态登记。
    fn cleanup_failed_ubuntu_tools_start(&self, id: MachineId, generation: u64, session_id: u64) {
        self.run_authority.terminate(id, generation);
        let _ = self.guest.release_prepared_listener(id);
        match self.ubuntu_engine().stop(id.as_uuid(), session_id) {
            Ok(exit) => {
                let state = RunState::Exited(exit);
                self.settle_tracked_ubuntu_terminal(id, generation, &state);
            }
            Err(_) => {
                if self.has_ubuntu_tools_session(id, generation) {
                    match self.ubuntu_engine().observe(id.as_uuid()) {
                        Ok(Some(observation))
                            if observation.generation == generation
                                && matches!(observation.state, RunState::Exited(_)) =>
                        {
                            self.settle_tracked_ubuntu_terminal(id, generation, &observation.state);
                        }
                        _ => {
                            // 未确认回收：不伪造 Stopped/Crashed，领域转 Unknown，
                            // 且不删除登记，让后续监督线程终态回调继续收敛。
                            let _ = self.service.mark_ubuntu_session_unknown(id, generation);
                            let _ = self.guest.run_terminated(id, generation);
                        }
                    }
                }
            }
        }
        self.reconcile_ubuntu_lease(id);
    }

    /// 重开或进程消失后的领域对账：只看 Ubuntu 引擎持久化许可与真实进程事实。
    ///
    /// 已确认退出时写回 Stopped/Crashed 并清理授权/通道；无法确认时保持
    /// Unknown（不伪造已停止），等待用户确认进程不在后由放弃入口结算。
    pub(crate) fn reconcile_ubuntu_domain_session(
        &self,
        id: MachineId,
    ) -> Result<Option<Machine>, ServiceError> {
        let machine = self.service.get_machine(id)?;
        if !supports_guest(&machine) {
            return Ok(Some(machine));
        }
        let Some(generation) = machine.session_generation() else {
            return Ok(Some(machine));
        };
        let lifecycle = machine.state();
        if !matches!(
            lifecycle,
            LifecycleState::Unknown
                | LifecycleState::Starting
                | LifecycleState::Running
                | LifecycleState::Paused
        ) {
            return Ok(Some(machine));
        }
        // 本进程正在启动或仍持有该代次的工具会话登记时，领域 Starting/Running
        // 属于本进程的预留/收尾，不得按磁盘旧许可（甚至无许可）回滚或结算。
        if self.is_ubuntu_starting(id) || self.has_ubuntu_tools_session(id, generation) {
            return Ok(Some(machine));
        }
        if self.ubuntu_engine().has_active_session(id.as_uuid()) {
            return Ok(Some(machine));
        }
        let observation = match self.ubuntu_engine().observe(id.as_uuid()) {
            Ok(Some(observation)) => observation,
            Ok(None) => {
                // 引擎在 spawn/建盘前必先写 Launching 许可；没有任何许可的
                // Starting/Unknown 领域会话只能是预留后崩溃，未启动过进程。
                if matches!(
                    lifecycle,
                    LifecycleState::Unknown | LifecycleState::Starting
                ) {
                    self.run_authority.terminate(id, generation);
                    let _ = self.take_ubuntu_tools_session(id, generation);
                    let _ = self.guest.release_prepared_listener(id);
                    let _ = self.guest.run_terminated(id, generation);
                    let updated = self.service.record_ubuntu_session(
                        id,
                        generation,
                        EngineState::Stopped,
                        Some("重开对账：没有运行许可，回滚未启动会话".to_owned()),
                    )?;
                    self.reconcile_ubuntu_lease(id);
                    return Ok(updated.or(Some(self.service.get_machine(id)?)));
                }
                return Ok(Some(machine));
            }
            Err(error) => return Err(map_engine_error(error)),
        };
        match observation.state {
            RunState::Exited(exit) => {
                let _ = self.take_ubuntu_tools_session(id, generation);
                self.run_authority.terminate(id, generation);
                let _ = self.guest.release_prepared_listener(id);
                let _ = self.guest.run_terminated(id, generation);
                let state = if exit.reason.is_normal_stop() {
                    EngineState::Stopped
                } else {
                    EngineState::Crashed
                };
                let updated = self.service.record_ubuntu_session(
                    id,
                    generation,
                    state,
                    Some("重开对账：会话已结束".to_owned()),
                )?;
                self.reconcile_ubuntu_lease(id);
                Ok(updated.or(Some(self.service.get_machine(id)?)))
            }
            RunState::Unverified => {
                if lifecycle == LifecycleState::Unknown {
                    Ok(Some(machine))
                } else {
                    let updated = self.service.mark_ubuntu_session_unknown(id, generation)?;
                    Ok(updated.or(Some(self.service.get_machine(id)?)))
                }
            }
            RunState::Running | RunState::Paused => {
                if lifecycle == LifecycleState::Unknown {
                    let state = if matches!(observation.state, RunState::Paused) {
                        EngineState::Paused
                    } else {
                        EngineState::Running
                    };
                    let updated = self.service.record_ubuntu_session(
                        id,
                        generation,
                        state,
                        Some("重开对账：没有控制句柄，只能观察".to_owned()),
                    )?;
                    Ok(updated.or(Some(self.service.get_machine(id)?)))
                } else {
                    Ok(Some(machine))
                }
            }
            RunState::Starting => Ok(Some(machine)),
        }
    }

    /// 无领域会话的 Ubuntu 试用/安装/旧 Continue 仍由引擎运行时的保护。
    ///
    /// 这类会话不写领域 RunSession；通用观测不能因“没有领域会话”就返回领域
    /// `Stopped` 掩盖正在运行的 QEMU。只有引擎确认已退出/无许可时才允许继续，
    /// 运行/暂停/未确认都返回未确认错误并要求使用 Ubuntu 卡片处理。
    fn ensure_no_unmanaged_ubuntu_session(&self, id: MachineId) -> Result<(), ServiceError> {
        let machine = self.service.get_machine(id)?;
        if machine.session_generation().is_some() {
            return Ok(());
        }
        match self.ubuntu_engine().observe(id.as_uuid()) {
            Ok(Some(observation)) => match observation.state {
                RunState::Running | RunState::Paused | RunState::Starting => {
                    Err(ServiceError::new(
                        ServiceErrorCode::EngineUnverified,
                        "Ubuntu 试用/安装或旧会话正在运行，未纳入领域运行会话",
                    )
                    .with_hint(
                        "在 Ubuntu 卡片查看控制台或停止该会话；通用观测不能把它报告为已停止",
                    ))
                }
                RunState::Unverified => Err(ServiceError::new(
                    ServiceErrorCode::EngineUnverified,
                    "Ubuntu 会话状态无法确认，不能报告为已停止",
                )
                .with_hint("按 Ubuntu 卡片提示确认进程或标记结束后刷新")),
                RunState::Exited(_) => Ok(()),
            },
            Ok(None) => Ok(()),
            Err(error) if error.code() == taovm_restore::ErrorCode::StateMissing => Ok(()),
            Err(error) => Err(map_engine_error(error)),
        }
    }

    /// Ubuntu 机器权威观测：先把重开后的领域 Unknown 按许可对账，再返回状态。
    pub(crate) fn observe_ubuntu_machine(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::ObservationResult, ServiceError> {
        if self.is_ubuntu_starting(id) {
            return Err(ServiceError::new(
                ServiceErrorCode::EngineUnverified,
                "Ubuntu 会话正在启动，尚未有权威状态",
            )
            .with_hint("稍后刷新状态；不要同时再启动一次"));
        }
        self.ensure_no_unmanaged_ubuntu_session(id)?;
        let updated = self.reconcile_ubuntu_domain_session(id)?;
        let machine = updated.unwrap_or(self.service.get_machine(id)?);
        match machine.state() {
            LifecycleState::Unknown => Err(ServiceError::new(
                ServiceErrorCode::EngineUnverified,
                "Ubuntu 会话仍无法确认是否结束",
            )
            .with_hint("确认系统中该 QEMU 已退出后刷新，或使用“标记结束”结算")),
            LifecycleState::Starting => Err(ServiceError::new(
                ServiceErrorCode::EngineUnverified,
                "Ubuntu 会话正在启动，尚未有权威状态",
            )
            .with_hint("稍后刷新状态；不要同时再启动一次")),
            state => Ok(taovm_application::ObservationResult {
                machine,
                state,
                applied_pending: Vec::new(),
            }),
        }
    }

    /// Ubuntu 机器恢复入口：释放领域意图并按许可对账，不抢占仍在运行的会话。
    pub(crate) fn recover_ubuntu_machine(&self, id: MachineId) -> Result<Machine, ServiceError> {
        if self.is_ubuntu_starting(id) || self.has_any_ubuntu_tools_session(id) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "Ubuntu 正在启动或收紧会话终态，不能抢占恢复",
            )
            .with_hint("等当前启动确认、失败返回或终态回调完成后再刷新"));
        }
        if self.ubuntu_engine().has_active_session(id.as_uuid()) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "引擎仍在执行这台机器的操作，不能抢占恢复",
            )
            .with_hint("等当前操作确认或超时后再刷新；正在执行的会话不会因为恢复而被释放"));
        }
        self.ensure_no_unmanaged_ubuntu_session(id)?;
        // 本进程已结束会话可能还留着机锁登记；先释放再让领域恢复取同一把 OS 锁。
        self.release_ubuntu_lease(id);
        self.service.recover_machine(id, &CancelToken::new())?;
        let updated = self.reconcile_ubuntu_domain_session(id)?;
        let machine = updated.unwrap_or(self.service.get_machine(id)?);
        if machine.state() == LifecycleState::Unknown {
            return Err(ServiceError::new(
                ServiceErrorCode::EngineUnverified,
                "Ubuntu 会话仍未确认结束",
            )
            .with_hint("在系统中确认该 QEMU 已退出后刷新；可在卡片使用“标记结束”结算"));
        }
        Ok(machine)
    }

    /// 用户确认进程不在后的 Ubuntu 放弃入口：写引擎 ExplicitAbandon 并结算领域。
    pub(crate) fn abandon_ubuntu_unconfirmed_run(
        &self,
        id: MachineId,
        confirmed: bool,
    ) -> Result<Machine, ServiceError> {
        if !confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "放弃未确认运行需要用户显式确认",
            )
            .with_hint("先在任务管理器确认没有该运行时的 QEMU 进程，再勾选确认"));
        }
        if self.ubuntu_engine().has_active_session(id.as_uuid()) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "引擎仍在执行这台机器的操作，不能用放弃绕过",
            )
            .with_hint("先等待当前操作确认；有控制句柄时使用机器页的“关机”"));
        }
        let machine = self.service.get_machine(id)?;
        if !machine.state().is_active() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                format!("虚拟机{}，没有需要放弃的运行许可", machine.state().label()),
            )
            .with_hint("先刷新状态；已结算的机器不需要放弃"));
        }
        let generation = machine
            .session_generation()
            .unwrap_or_else(|| machine.generation());
        self.ubuntu_engine()
            .abandon_unconfirmed(id.as_uuid(), generation, true)
            .map_err(map_engine_error)?;
        if self.take_ubuntu_tools_session(id, generation) {
            self.run_authority.terminate(id, generation);
            let _ = self.guest.run_terminated(id, generation);
        } else {
            self.run_authority.terminate(id, generation);
        }
        let _ = self.guest.release_prepared_listener(id);
        let updated = self.service.record_ubuntu_session(
            id,
            generation,
            EngineState::Stopped,
            Some("用户确认进程不在并标记结束".to_owned()),
        )?;
        self.reconcile_ubuntu_lease(id);
        updated
            .or(Some(self.service.get_machine(id)?))
            .ok_or_else(|| ServiceError::not_found(id))
    }

    /// 释放这台机器的写入登记与每机 OS 锁；没有登记时是空操作。
    pub(crate) fn release_ubuntu_lease(&self, id: MachineId) {
        self.ubuntu_writers
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .remove(&id);
        self.ubuntu_locks
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .remove(&id);
    }

    /// 会话已结束时收敛租约。
    ///
    /// 本进程没有活动会话就释放；有会话（含刚结束还没被观测到的）就保留，
    /// 因为进程可能仍在写盘。它是“下一次状态读取/动作”的回收点，不会在监督
    /// 线程里跨线程取锁。
    fn reconcile_ubuntu_lease(&self, id: MachineId) {
        if !self.ubuntu_engine().has_active_session(id.as_uuid()) {
            self.release_ubuntu_lease(id);
        }
    }

    /// 自动回收所有已结束的 Ubuntu 写入登记与机锁。
    ///
    /// 为什么要全局回收：来宾自行关机后界面可能不再读状态；若只依赖“下次读该机
    /// 器”才释放，同卷下载与快照会被无谓拒绝。所有写入入口在检查前调用它。
    pub(crate) fn prune_ubuntu_writers(&self) {
        let engine = &self.ubuntu_engine;
        self.ubuntu_writers
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .retain(|id| engine.has_active_session(id.as_uuid()));
        self.ubuntu_locks
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .retain(|id, _| engine.has_active_session(id.as_uuid()));
    }
    /// 修改 Tools 只读介质前的前置门禁：启动中、活动或未确认会话均拒绝，
    /// 不影响正在运行的进程，也不删除/改写任何 ISO 或磁盘。
    fn ensure_ubuntu_tools_media_mutable(
        &self,
        id: MachineId,
        machine: &Machine,
    ) -> Result<(), ServiceError> {
        if self.is_ubuntu_starting(id) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "Ubuntu 正在启动，暂不能选择或移除 Tools 只读介质",
            )
            .retryable(true)
            .with_hint("等这次启动确认或失败返回后再修改；不会打断正在启动的会话"));
        }
        if machine.state().is_active() || self.ubuntu_engine().has_active_session(id.as_uuid()) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "Ubuntu 会话正在运行或暂停，暂不能更换或移除 Tools 只读介质",
            )
            .with_hint("先停止本次会话并等待退出确认；TaoVM 不会替你结束进程"));
        }
        match self.ubuntu_engine().observe(id.as_uuid()) {
            Ok(Some(observation))
                if matches!(
                    observation.state,
                    RunState::Running
                        | RunState::Paused
                        | RunState::Starting
                        | RunState::Unverified
                ) =>
            {
                Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    "Ubuntu 会话仍活动或状态未确认，暂不能修改 Tools 只读介质",
                )
                .with_hint("先停止会话或按 Ubuntu 卡片确认/结算后再选择或移除；不会终止其它进程"))
            }
            Ok(_) => Ok(()),
            Err(error) if error.code() == taovm_restore::ErrorCode::StateMissing => Ok(()),
            Err(error) => Err(map_engine_error(error)),
        }
    }

    /// 显式选择/更换本机 Tools 只读 ISO：完整校验后原子写入本机记录，失败/取消
    /// 保留旧选择；不执行介质、不挂载、不生成配对授权，不影响其它机器。
    pub(crate) fn select_ubuntu_tools_media(
        &self,
        id: MachineId,
        iso_path: String,
        cancel: &CancelToken,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        cancel.check()?;
        let machine = self.service.get_machine(id)?;
        if !supports(self.host, &machine) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                unsupported_reason(self.host, &machine),
            ));
        }
        let media_lock = self.ubuntu_tools_media_lock_for(id);
        let _guard = media_lock
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.ensure_ubuntu_tools_media_mutable(id, &machine)?;
        // 目录身份必须在读/写前按 DataRoot 的 marker 规则复核；不能只用拼接路径，
        // 否则替换成 junction/外来目录会顺着链接读到或写到数据根之外。
        let machine_dir = self
            .store
            .data_root()
            .verify_machine_dir(id)
            .map_err(ServiceError::from)?;
        let install_cancel =
            taovm_install::InstallCancelToken::from_shared_flag(cancel.shared_flag());
        let selection = prepare_tools_media_selection(
            &machine_dir,
            std::path::Path::new(&iso_path),
            &install_cancel,
        )
        .map_err(map_tools_media_error)?;
        // 完整哈希期间会话/目录可能变化：提交前重新核对活动权限、marker/目录
        // 身份、取消标志，再执行最终写入，确保检查覆盖到真正落盘。
        self.commit_ubuntu_tools_media_selection(id, &machine_dir, &selection, cancel)?;
        drop(_guard);
        self.ubuntu_status(id)
    }

    /// 提交已校验的 Tools 介质选择：在长哈希之后重新核对同机权限与目录身份。
    pub(crate) fn commit_ubuntu_tools_media_selection(
        &self,
        id: MachineId,
        machine_dir: &std::path::Path,
        selection: &UbuntuToolsMediaSelection,
        cancel: &CancelToken,
    ) -> Result<(), ServiceError> {
        cancel.check()?;
        let current = self.service.get_machine(id)?;
        self.ensure_ubuntu_tools_media_mutable(id, &current)?;
        let verified_dir = self
            .store
            .data_root()
            .verify_machine_dir(id)
            .map_err(ServiceError::from)?;
        if verified_dir != machine_dir {
            return Err(ServiceError::new(
                ServiceErrorCode::Storage,
                "机器目录在 Tools 只读介质写入前发生变化，已拒绝写入",
            )
            .with_hint("重新选择 Tools 只读 ISO；不会把记录写到其它目录"));
        }
        cancel.check()?;
        write_tools_media_selection(machine_dir, selection).map_err(map_tools_media_error)
    }

    /// 移除本机 Tools 只读介质选择；只删本机选择记录，不删除用户 ISO 或影响
    /// 运行中的会话/其它机器。
    pub(crate) fn clear_ubuntu_tools_media(
        &self,
        id: MachineId,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let machine = self.service.get_machine(id)?;
        if !supports(self.host, &machine) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                unsupported_reason(self.host, &machine),
            ));
        }
        let media_lock = self.ubuntu_tools_media_lock_for(id);
        let _guard = media_lock
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.ensure_ubuntu_tools_media_mutable(id, &machine)?;
        let machine_dir = self
            .store
            .data_root()
            .verify_machine_dir(id)
            .map_err(ServiceError::from)?;
        // 删除前再次核对活动权限与目录归属，避免检查后启动/目录替换。
        let current = self.service.get_machine(id)?;
        self.ensure_ubuntu_tools_media_mutable(id, &current)?;
        let verified_dir = self
            .store
            .data_root()
            .verify_machine_dir(id)
            .map_err(ServiceError::from)?;
        if verified_dir != machine_dir {
            return Err(ServiceError::new(
                ServiceErrorCode::Storage,
                "机器目录在移除 Tools 只读介质前发生变化，已拒绝操作",
            )
            .with_hint("重新读取状态；不会跟随变化后的目录删除"));
        }
        clear_tools_media(&verified_dir).map_err(map_tools_media_error)?;
        drop(_guard);
        self.ubuntu_status(id)
    }

    /// 只读状态：机器、镜像、运行时、磁盘与持久化运行许可。
    pub(crate) fn ubuntu_status(&self, id: MachineId) -> Result<UbuntuInstallStatus, ServiceError> {
        let existing = self.service.get_machine(id)?;
        // 状态读取同样必须验证机器目录本身是真实目录且 marker 属于本机；
        // 拒绝链接/junction 或外来目录，避免展示数据根之外的 Tools 记录。
        let _ = self
            .store
            .data_root()
            .verify_machine_dir(id)
            .map_err(ServiceError::from)?;
        // 重开/崩溃后的领域 Unknown 先按 Ubuntu 持久化许可与进程事实对账：
        // 已退出则结算 Stopped/Crashed 释放后续启动；无法确认则保留 Unknown。
        let machine = self
            .reconcile_ubuntu_domain_session(id)?
            .unwrap_or(existing);
        // 回收已经结束的会话租约；仍在跑的会话保留，直到停止/放弃或下一次观测。
        self.reconcile_ubuntu_lease(id);
        if !supports(self.host, &machine) {
            return Ok(UbuntuInstallStatus::unavailable(
                id,
                unsupported_reason(self.host, &machine),
            ));
        }

        let mut status = UbuntuInstallStatus {
            machine_id: id,
            supported: true,
            blocker: None,
            runtime_ready: false,
            runtime_evidence: None,
            image_name: None,
            image_version: None,
            image_verified: false,
            system_disk: None,
            system_disk_gib: None,
            system_disk_unused: false,
            system_disk_content_unknown: false,
            session: None,
            tools_media: None,
            tools_media_blocker: None,
            can_select_tools_media: false,
            can_clear_tools_media: false,
            last_mode: None,
            last_outcome: None,
            needs_reconciliation: false,
            can_trial: false,
            can_install: false,
            can_continue: false,
            can_stop: false,
            can_pause: false,
            can_resume: false,
            can_abandon: false,
            abandon_blocker: None,
            install_blocker: None,
        };

        // 运行时：机器锁 + 登记行 + 副本存在。完整执行前闸门在启动时重新跑，
        // 状态页只做能在一次点击内完成的轻量核对。
        match self.ubuntu_runtime_pin(&machine) {
            Ok((_pin, evidence)) => {
                status.runtime_ready = true;
                status.runtime_evidence = Some(evidence);
            }
            Err(blocker) => {
                status.blocker = Some(blocker);
            }
        }

        // 镜像：绑定必须仍在库中、内容一致、是 ISO，且证明过 UEFI 启动记录。
        match self.ubuntu_image(&machine) {
            Ok((medium, name, version, boot)) => {
                status.image_name = Some(name);
                status.image_version = Some(version);
                status.image_verified = medium.is_some();
                if medium.is_none() {
                    // 三种不可用原因分开说明：没有绑定 / 不是 ISO / 没有 UEFI
                    // 启动证据。模糊的“镜像不可用”会让用户不知道下一步。
                    status.blocker = Some(if machine.spec().image.is_none() {
                        "尚未选择安装镜像；先在概览里绑定一个已验证的 Ubuntu ISO".to_owned()
                    } else if boot.is_none() {
                        "镜像缺少可用的 UEFI 启动记录；换一个 Ubuntu 官方 ISO 再试".to_owned()
                    } else {
                        "绑定的镜像不是 ISO 或当前无法读取；在镜像库重新校验后重选".to_owned()
                    });
                }
            }
            Err(error) => {
                status.image_verified = false;
                status.blocker = status.blocker.or(Some(error.message().to_owned()));
            }
        }

        let snapshot = self.ubuntu_snapshot(id)?;
        let disk = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.disk.as_ref());
        status.system_disk = disk.map(|disk| disk.size_label());
        status.system_disk_gib = disk.and_then(|disk| {
            // 容量只报告我们创建的整 GiB 盘；手写/损坏的文件得 None，
            // 后续重试会因为容量不可比而被拒绝，而不是被当成可沿用的盘。
            const GIB: u64 = 1024 * 1024 * 1024;
            let gib = disk.size_bytes / GIB;
            (disk.size_bytes % GIB == 0 && gib > 0)
                .then(|| u32::try_from(gib).ok())
                .flatten()
        });
        let previous = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.record.as_ref());
        let provenance = disk.as_ref().map(|disk| {
            previous
                .map(|record| record.disk_provenance(&disk.rel_path))
                .unwrap_or(taovm_install::ubuntu::DiskProvenance::Unknown)
        });
        status.system_disk_unused =
            provenance == Some(taovm_install::ubuntu::DiskProvenance::Unused);
        status.system_disk_content_unknown = matches!(
            provenance,
            Some(
                taovm_install::ubuntu::DiskProvenance::PossiblyUsed
                    | taovm_install::ubuntu::DiskProvenance::Unknown
            )
        );
        if let Some(record) = previous {
            status.last_mode = Some(mode_from_engine(record.mode));
            status.last_outcome = last_outcome(record);
            let failure_detail = record
                .failure_detail
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            if status.system_disk_unused && record.phase == UbuntuRunPhase::Exited {
                // 只说可证明的事实：来宾尚未运行，盘没有来宾写入；重试不会清空它。
                status.last_outcome = Some(match failure_detail {
                    Some(detail) => format!(
                        "上次安装没有启动成功：{detail}；来宾尚未运行，系统盘没有来宾写入，可用相同容量重试"
                    ),
                    None => "上次安装还没开始就失败了；系统盘仍是空的，可用相同容量重试".to_owned(),
                });
            }
            if provenance == Some(taovm_install::ubuntu::DiskProvenance::PossiblyUsed) {
                status.last_outcome = Some(match failure_detail {
                    Some(detail) => format!(
                        "上次启动结果未确认：{detail}；系统盘可能已被写入，TaoVM 不会清空或覆盖它"
                    ),
                    None => {
                        "上次启动结果未确认；系统盘可能已被写入，TaoVM 不会清空或覆盖它".to_owned()
                    }
                });
            }
        }
        // 会话观测：本进程有会话就取内存事实；否则按许可与进程身份对账。
        // `needs_reconciliation` 以对账结果为准：对账可能写回退出并结算，
        // 不能用对账前的阶段快照判定“仍需确认”。
        match self.ubuntu_engine().observe(id.as_uuid()) {
            Ok(Some(observation)) => {
                let running = matches!(observation.state, taovm_install::ubuntu::RunState::Running);
                let paused = matches!(observation.state, taovm_install::ubuntu::RunState::Paused);
                let unverified = matches!(
                    observation.state,
                    taovm_install::ubuntu::RunState::Unverified
                );
                if running || paused {
                    let console_session = self
                        .ubuntu_engine()
                        .console(id.as_uuid())
                        .map(|console| console.session)
                        .unwrap_or(0);
                    let mode = snapshot
                        .as_ref()
                        .and_then(|snapshot| snapshot.record.as_ref())
                        .map(|record| mode_from_engine(record.mode))
                        .unwrap_or(UbuntuMode::Trial);
                    status.session = Some(UbuntuSessionView {
                        session: observation.generation,
                        mode,
                        running,
                        paused,
                        pid: observation.pid,
                        console_session,
                        detail: observation.detail.clone(),
                    });
                }
                if unverified {
                    status.needs_reconciliation = true;
                }
            }
            Ok(None) => {}
            Err(error) => {
                // 对账失败不能把机器说成“已停止”；保留阻断原因。
                status.blocker = status
                    .blocker
                    .or(Some(format!("无法确认上次运行状态：{error}")));
                status.needs_reconciliation = true;
            }
        }
        let active = status.session.is_some();
        // Tools 只读介质选择按机器目录隔离读取；仅影响 Continue+Tools 的挂载，
        // 不阻塞普通断网 Continue/试用/安装。记录损坏或文件明显变化用独立 blocker
        // 提示，不伪装成全局安装阻断。
        let tools_media_busy = self.is_ubuntu_starting(id)
            || active
            || status.needs_reconciliation
            || machine.state().is_active();
        // 状态计算期间目录仍可能被替换：读取/展示记录前再次核对 marker 与真实目录。
        let machine_dir = self
            .store
            .data_root()
            .verify_machine_dir(id)
            .map_err(ServiceError::from)?;
        // 记录位可写/可安全移除分别计算：链接记录允许通过移除入口只删链接本身，
        // 普通目录等特殊文件既不能覆盖也不能递归删除，不显示必失败按钮。
        status.can_select_tools_media =
            !tools_media_busy && tools_media_storage_ready(&machine_dir);
        let record_clearable = tools_media_record_clearable(&machine_dir);
        match read_tools_media(&machine_dir) {
            Ok(Some(selection)) => {
                status.tools_media = Some(ubuntu_tools_media_view(&selection));
                status.tools_media_blocker = lightweight_tools_media_problem(&selection);
            }
            Ok(None) => {}
            Err(error) => {
                status.tools_media_blocker = Some(format!(
                    "Tools 只读介质选择记录不可用：{error}；重新选择或移除后重试"
                ));
            }
        }
        status.can_clear_tools_media = !tools_media_busy && record_clearable;
        // 保存的网络模式必须属于这台机器（Linux x64）的实际能力。旧试用记录可能
        // 存的是 NAT，而 Ubuntu 路径固定 `-nic none`：非破坏性降级为清楚的阻断，
        // 保留原记录，配置页改成「断开」即可继续。
        let network_scope = self.service.network_scope_for(machine.spec().guest);
        if !network_scope.supports(&machine.spec().network) {
            let message = format!(
                "Ubuntu 只支持「{}」网络；这台机器保存的是「{}」。在配置页改为「{}」即可，不需要重建磁盘。",
                network_scope.preferred_mode().label(),
                machine.spec().network.label(),
                network_scope.preferred_mode().label()
            );
            status.blocker = Some(match status.blocker.take() {
                Some(existing) => format!("{message}（另有：{existing}）"),
                None => message,
            });
        }
        // 本进程正在启动时保留的领域 Starting 是预留而非重启遗留；状态页
        // 不出可启动动作，也不在此处回滚会话。
        if self.is_ubuntu_starting(id) || machine.state() == LifecycleState::Starting {
            let message = "Ubuntu 会话正在启动；请稍候刷新状态".to_owned();
            status.blocker = Some(match status.blocker.take() {
                Some(existing) => format!("{message}（另有：{existing}）"),
                None => message,
            });
        }
        let verified = status.runtime_ready
            && status.image_verified
            && !active
            && !status.needs_reconciliation
            && status.blocker.is_none();
        status.can_trial = verified;
        // 有盘时只有“可证明未使用”才允许安装（无损重试）；否则拒绝，不覆盖。
        status.can_install =
            verified && (status.system_disk.is_none() || status.system_disk_unused);
        // 从系统盘启动需要盘的内容至少“可能被安装器使用过”；可证明为空（Unused）
        // 与来历不明（Unknown）都不提供这个入口。
        status.can_continue = verified
            && matches!(
                provenance,
                Some(
                    taovm_install::ubuntu::DiskProvenance::Used
                        | taovm_install::ubuntu::DiskProvenance::PossiblyUsed
                )
            );
        // 只有本进程真正持有 Ubuntu 内存会话控制句柄时才提供停止/暂停/继续；
        // 重开后只能观察的 adopted 许可没有控制句柄，不能显示必失败的按钮。
        let controlled = self.ubuntu_engine().has_active_session(id.as_uuid());
        status.can_stop = controlled && status.session.is_some();
        status.can_pause = controlled
            && status
                .session
                .as_ref()
                .is_some_and(|view| view.running && !view.paused);
        status.can_resume = controlled && status.session.as_ref().is_some_and(|view| view.paused);
        match provenance {
            Some(taovm_install::ubuntu::DiskProvenance::Used) => {
                status.install_blocker = Some(
                    "这台机器已经有系统盘；TaoVM 不会覆盖或格式化它。要重新安装请新建一台虚拟机。"
                        .to_owned(),
                );
            }
            Some(taovm_install::ubuntu::DiskProvenance::PossiblyUsed) => {
                status.install_blocker = Some(
                    "上次启动结果未确认，系统盘可能已被写入；TaoVM 不会覆盖它。可用“从系统盘启动”继续观察。"
                        .to_owned(),
                );
            }
            Some(taovm_install::ubuntu::DiskProvenance::Unknown) => {
                status.install_blocker = Some(
                    "系统盘存在，但没有可归属的运行记录；TaoVM 不会覆盖，也不会在来历不明的盘上启动。"
                        .to_owned(),
                );
            }
            _ => {}
        }
        // “标记结束”只在后端判定会成功时提供；避免“按钮必失败”的环路。
        // 领域 Unknown/Starting 且无控制会话时同样走放弃入口，避免重开后因
        // 许可对账成观察态而没有任何恢复路径。
        let domain_needs_attention = matches!(
            machine.state(),
            LifecycleState::Unknown | LifecycleState::Starting
        );
        if (status.needs_reconciliation || domain_needs_attention) && status.session.is_none() {
            match self.ubuntu_engine().abandon_precheck(id.as_uuid()) {
                Ok(taovm_install::ubuntu::AbandonPrecheck::Allowed) => {
                    status.can_abandon = true;
                }
                Ok(taovm_install::ubuntu::AbandonPrecheck::NotNeeded) => {}
                Ok(taovm_install::ubuntu::AbandonPrecheck::Blocked { reason }) => {
                    status.abandon_blocker = Some(reason);
                }
                Err(error) => {
                    status.abandon_blocker = Some(format!("无法确认能否标记结束：{error}"));
                }
            }
        }
        Ok(status)
    }

    /// 启动一次 Ubuntu 会话。所有证据在写许可之前复核；失败不留下运行观测。
    /// 待生效配置先投影成实际启动配置，启动确认后再提交，避免实际用值与
    /// 写入领域的新值不一致。
    pub(crate) fn start_ubuntu(
        &self,
        request: UbuntuStartRequest,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        request
            .validate()
            .map_err(|message| ServiceError::new(ServiceErrorCode::InvalidRequest, message))?;
        let machine = self.service.get_machine(request.machine_id)?;
        if !supports(self.host, &machine) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                unsupported_reason(self.host, &machine),
            ));
        }
        if machine.revision() != request.expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        // 状态里已经包含“镜像/运行时/磁盘/会话”的结论；直接复用，避免两套判断。
        let status = self.ubuntu_status(request.machine_id)?;
        if let Some(blocker) = status.blocker.clone() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                format!("现在不能开始：{blocker}"),
            )
            .with_hint("按阻断原因修正镜像、运行环境或网络配置后重试"));
        }
        if status.session.is_some() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "这台机器已有正在运行的会话",
            )
            .with_hint("先停止当前会话并等待确认退出"));
        }
        match request.mode {
            UbuntuMode::Install if !status.can_install => {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    status
                        .install_blocker
                        .clone()
                        .unwrap_or_else(|| "现在不能创建系统盘".to_owned()),
                ));
            }
            UbuntuMode::Continue if !status.can_continue => {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    if status.system_disk.is_some() {
                        "系统盘还没有被安装器使用过；先完成一次安装"
                    } else {
                        "这台机器还没有可启动的系统盘；先完成一次安装"
                    },
                )
                .with_hint("安装完成后由你手动选择“从系统盘启动”"));
            }
            UbuntuMode::Trial if !status.can_trial => {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    "现在不能开始只读试用",
                )
                .with_hint("检查镜像、运行环境与网络配置后重试"));
            }
            _ => {}
        }

        // 先复原状态同步可能推进的领域修订，再以“当前提交 + 待生效”投影出本次
        // 实际启动配置；CPU/内存/Tools 开关都在这里统一取值，确认运行时提交的
        // pending 才会与实际启动保持一致。
        let machine = self.service.get_machine(request.machine_id)?;
        if machine.revision() != request.expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        // 所有 Ubuntu 启动（含断网 Continue/试用/安装）都持有进程内启动标记：
        // 启动期间拒绝配置/放弃待生效写入，并让并发刷新/观测不把启动中误报为
        // 已停止；启动快照随后只提交仍与当前 pending 相同的项。
        let start_marker = self.begin_ubuntu_starting(machine.id());
        let launch_preview = self
            .service
            .preview_ubuntu_launch(request.machine_id, request.expected_revision)?;
        let mut launch_spec = launch_preview.spec;
        let mut pending_snapshot = launch_preview.pending_snapshot;
        let network_scope = self.service.network_scope_for(launch_spec.guest);
        if !network_scope.supports(&launch_spec.network) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                format!(
                    "Ubuntu 只支持「{}」网络；待生效配置为「{}」",
                    network_scope.preferred_mode().label(),
                    launch_spec.network.label()
                ),
            )
            .with_hint("把网络改为「断开」后保存，再启动这台 Ubuntu"));
        }

        let (pin, _) = self
            .ubuntu_runtime_pin(&machine)
            .map_err(|blocker| ServiceError::new(ServiceErrorCode::RuntimeUnavailable, blocker))?;
        let (medium, _, _, boot) = self.ubuntu_image(&machine)?;
        let Some(medium) = medium else {
            return Err(ServiceError::new(
                ServiceErrorCode::ImageStaleBinding,
                "这台机器没有可用的已校验安装镜像",
            )
            .with_hint("在概览里选择一个已验证的 Ubuntu ISO"));
        };
        if boot.is_none() {
            return Err(ServiceError::new(
                ServiceErrorCode::ImageRejected,
                "镜像没有可用的 UEFI 启动记录",
            )
            .with_hint("换一个 Ubuntu 官方 ISO 再试"));
        }

        // 宿主确认：WHPX 临时空分区 + 已测内存余量，与 macOS 引擎同一实现。
        let facts = probe_host_facts(&self.data_root, &CancelToken::new(), true)?;
        let whpx_ready = facts.whpx_api_present == Some(true)
            && facts.whpx_partition_passed == Some(true)
            && facts.whpx_partition_released;
        if !whpx_ready {
            return Err(ServiceError::new(
                ServiceErrorCode::EngineFailed,
                format!(
                    "宿主 WHPX 未通过启动前确认：{}",
                    facts
                        .whpx_partition_detail
                        .clone()
                        .or_else(|| facts.note.clone())
                        .unwrap_or_else(|| "未提供原因".to_owned())
                ),
            )
            .with_hint("在运行环境设置中重新检测硬件虚拟化；不会用纯软件模拟冒充"));
        }
        if let Some(available) = facts.commit_available_mib
            && launch_spec.memory_mib > available
        {
            return Err(ServiceError::new(
                ServiceErrorCode::EngineFailed,
                format!(
                    "宿主可提交内存不足：来宾需要 {} MiB，当前可用约 {available} MiB",
                    launch_spec.memory_mib
                ),
            )
            .with_hint("关闭占用内存的程序或降低来宾内存后重试"));
        }

        let cancel = CancelToken::new();
        // 重试安装时只能沿用已有盘的原容量（引擎会再核对一次）；新盘用请求值。
        let disk_gib = match request.mode {
            UbuntuMode::Install => status.system_disk_gib.unwrap_or(request.disk_gib),
            _ => request.disk_gib,
        };
        let id = machine.id();
        // 只有有效投影配置同时启用 Tools 与 Ubuntu 受限通道的 Continue 才接入；
        // 旧记录（缺 ubuntu_tools_network，默认 false）、未启用 Tools 或待生效关闭
        // 都保持 `-nic none` 的完全断网路径。显式选择并校验通过的 Tools 只读 ISO
        // 只在此路径挂载；普通断网 Continue/试用/安装绝不读取或挂载它。
        let tools_route = ubuntu_tools_route(request.mode, &launch_spec);
        let tools_media_selection: Option<UbuntuToolsMediaSelection> = if tools_route {
            let media_lock = self.ubuntu_tools_media_lock_for(id);
            let _media_guard = media_lock
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let machine_dir = self
                .store
                .data_root()
                .verify_machine_dir(id)
                .map_err(ServiceError::from)?;
            match read_tools_media(&machine_dir) {
                Ok(Some(selection)) => {
                    let verified = verify_selected_tools_media(
                        &machine_dir,
                        &selection,
                        &taovm_install::InstallCancelToken::new(),
                    )
                    .map_err(map_tools_media_error)?;
                    Some(verified)
                }
                Ok(None) => None,
                Err(error) => {
                    return Err(map_tools_media_error(error).with_hint(
                        "移除或重新选择 Tools 只读介质后重试；普通断网 Continue 不挂载 Tools",
                    ));
                }
            }
        } else {
            None
        };
        // 卷写入互斥：快照复制正在读同一系统盘时不能启动；同卷下载也不能。
        self.ensure_no_snapshot_run(machine.id(), "开始 Ubuntu 安装或试用")?;
        // holder 构造无 I/O；先取好避免后续失败分支遗留预绑定/租约。
        let holder = Self::holder()?;
        // 先拒绝同卷下载，再登记本会话的租约；失败不留下租约。
        self.begin_ubuntu_lease(machine.id())?;
        let mut prepared_tools = None;
        let mut tools_generation = None;
        if tools_route {
            let port = match self.guest.prepare_ubuntu_listener(id) {
                Ok(port) => port,
                Err(error) => {
                    self.release_ubuntu_lease(id);
                    return Err(error);
                }
            };
            prepared_tools = Some(port);
            let started = match self.service.begin_ubuntu_session_with_snapshot(
                id,
                request.expected_revision,
                holder,
            ) {
                Ok(started) => started,
                Err(error) => {
                    let _ = self.guest.release_prepared_listener(id);
                    self.release_ubuntu_lease(id);
                    return Err(error);
                }
            };
            launch_spec = started.launch_spec;
            pending_snapshot = started.pending_snapshot;
            tools_generation = Some(started.generation);
            // 必须在引擎启动前登记：监督线程可能在 start 返回前就写入终态。
            self.register_ubuntu_tools_session(id, started.generation);
        }
        let started = self.ubuntu_engine().start_with_generation(
            EngineStartRequest {
                machine_id: id.as_uuid(),
                mode: mode_to_engine(request.mode),
                cpus: u32::from(launch_spec.cpu_count),
                memory_mib: launch_spec.memory_mib,
                disk_gib,
                iso: medium,
                runtime: pin,
                whpx_ready,
                tools_host_port: prepared_tools,
                tools_iso: tools_media_selection,
            },
            tools_generation,
            &taovm_install::InstallCancelToken::from_shared_flag(cancel.shared_flag()),
        );
        let report = match started {
            Ok(report) => report,
            Err(failure) => {
                // 启动失败不能留下未接管的固定端口监听；领域会话只按引擎实际
                // 状态回滚/等待终态，不在 take/register 之间留出漏回调窗口。
                if prepared_tools.is_some() {
                    let _ = self.guest.release_prepared_listener(id);
                }
                if let Some(generation) = tools_generation {
                    self.handle_ubuntu_start_failure(
                        id,
                        generation,
                        failure.may_have_started,
                        &failure.error.to_string(),
                    );
                }
                self.reconcile_ubuntu_lease(id);
                return Err(map_start_failure(id, failure));
            }
        };
        if let Some(generation) = tools_generation {
            // 真实启动成功后才确认受控存活；授权仍要求用户在互通页主动配对。
            if let Err(error) = self.run_authority.confirm_live(id, generation) {
                self.cleanup_failed_ubuntu_tools_start(id, generation, report.session);
                return Err(ServiceError::new(
                    ServiceErrorCode::EngineUnverified,
                    format!("Ubuntu 运行代次在启动确认前已结束：{}", error.message()),
                )
                .with_hint("刷新状态后重新启动；未确认的代次不能用于配对"));
            }
            match self.service.confirm_ubuntu_session_running(
                id,
                generation,
                &pending_snapshot,
                Some("Ubuntu Continue 已在受限 Tools 模式下运行".to_owned()),
            ) {
                Ok(Some(confirmed))
                    if confirmed.state() == taovm_domain::LifecycleState::Running
                        && confirmed.session_generation() == Some(generation) => {}
                Ok(_) => {
                    self.cleanup_failed_ubuntu_tools_start(id, generation, report.session);
                    return Err(ServiceError::new(
                        ServiceErrorCode::EngineUnverified,
                        "Ubuntu 会话在写入领域会话前已结束",
                    )
                    .with_hint("刷新状态确认当前会话；已结束的代次不能用于配对"));
                }
                Err(error) => {
                    self.cleanup_failed_ubuntu_tools_start(id, generation, report.session);
                    return Err(error);
                }
            }
            // 领域 Running+已验证后用同一固定端口启动/接管通道；此时不开放
            // 配对窗口，真实配对仍由用户在互通页主动开始。
            if let Err(error) = self.guest.ensure_listening(id) {
                self.cleanup_failed_ubuntu_tools_start(id, generation, report.session);
                return Err(error.with_hint("受限 Tools 通道未能建立，已停止本次启动"));
            }
            let still_running = self.service.get_machine(id).ok().is_some_and(|current| {
                current.state() == taovm_domain::LifecycleState::Running
                    && current.session_generation() == Some(generation)
            });
            if !still_running {
                return Err(ServiceError::new(
                    ServiceErrorCode::EngineUnverified,
                    "Ubuntu 会话在启动确认后立即结束",
                )
                .with_hint("刷新状态确认当前会话；已结束的代次不能用于配对"));
            }
        } else if let Err(error) = self
            .service
            .commit_ubuntu_launch_snapshot(id, &pending_snapshot)
        {
            // 引擎已真正启动，但配置无法按启动快照落盘：请求停止本次会话，
            // 不把未提交的旧/新配置当成成功返回。
            let _ = self.ubuntu_engine().stop(id.as_uuid(), report.session);
            self.reconcile_ubuntu_lease(id);
            return Err(error.with_hint(
                "Ubuntu 已启动但待生效配置提交失败，已请求停止本次会话；刷新状态后重试",
            ));
        }
        // 领域与通道接线已完成，释放进程内“正在启动”标记后再读取最终状态。
        drop(start_marker);
        self.ubuntu_status(id)
    }

    /// 停止当前 Ubuntu 会话。
    pub(crate) fn stop_ubuntu(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        match self.ubuntu_engine().stop(id.as_uuid(), session) {
            Ok(exit) => {
                // 正常路径上监督线程的终态回调已经完成授权废止与领域结算；
                // 这里兜底处理回调未能运行的情况，保持与启动同一撤销顺序。
                self.settle_tracked_ubuntu_terminal(id, session, &RunState::Exited(exit));
                self.reconcile_ubuntu_lease(id);
                self.ubuntu_status(id)
            }
            Err(error) => {
                self.reconcile_ubuntu_lease(id);
                Err(map_engine_error(error))
            }
        }
    }

    /// 暂停当前 Ubuntu 会话。
    pub(crate) fn pause_ubuntu(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        self.ubuntu_engine()
            .pause(id.as_uuid(), session)
            .map_err(map_engine_error)?;
        if self.has_ubuntu_tools_session(id, session) {
            let _ = self.service.record_ubuntu_session(
                id,
                session,
                EngineState::Paused,
                Some("Ubuntu 会话已暂停".to_owned()),
            );
        }
        self.ubuntu_status(id)
    }

    /// 继续当前 Ubuntu 会话。
    pub(crate) fn resume_ubuntu(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        self.ubuntu_engine()
            .resume(id.as_uuid(), session)
            .map_err(map_engine_error)?;
        if self.has_ubuntu_tools_session(id, session) {
            let _ = self.service.record_ubuntu_session(
                id,
                session,
                EngineState::Running,
                Some("Ubuntu 会话已继续运行".to_owned()),
            );
        }
        self.ubuntu_status(id)
    }

    /// 放弃无法证明的 Ubuntu 运行许可（需要用户显式确认）。
    pub(crate) fn abandon_ubuntu(
        &self,
        id: MachineId,
        session: u64,
        confirmed: bool,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        self.ubuntu_engine()
            .abandon_unconfirmed(id.as_uuid(), session, confirmed)
            .map_err(map_engine_error)?;
        // 放弃意味着用户确认进程已不在：清掉可能残留的预绑定、授权登记，
        // 并把领域待确认会话结算到已停止。
        let _ = self.guest.release_prepared_listener(id);
        if let Ok(machine) = self.service.get_machine(id)
            && let Some(generation) = machine.session_generation()
        {
            if self.take_ubuntu_tools_session(id, generation) {
                self.run_authority.terminate(id, generation);
                let _ = self.guest.run_terminated(id, generation);
            } else {
                self.run_authority.terminate(id, generation);
            }
            self.service.record_ubuntu_session(
                id,
                generation,
                EngineState::Stopped,
                Some("用户确认进程不在并标记结束".to_owned()),
            )?;
        }
        self.reconcile_ubuntu_lease(id);
        self.ubuntu_status(id)
    }

    /// 只读快照；机器目录缺失或损坏时返回 None，而不是伪造空状态。
    fn ubuntu_snapshot(&self, id: MachineId) -> Result<Option<UbuntuSnapshot>, ServiceError> {
        match self.ubuntu_engine().snapshot(id.as_uuid()) {
            Ok(snapshot) => Ok(Some(snapshot)),
            Err(error) if error.code() == taovm_restore::ErrorCode::StateMissing => Ok(None),
            Err(error) => Err(map_engine_error(error)),
        }
    }

    /// 运行时锁 + 登记行 + 副本存在 → 引擎需要的 pin 与可读证据。
    ///
    /// 为什么先拒绝用户覆盖固件：那是另一条引导链，`runtime.lock` 的默认链才是
    /// 安装时核对过的那份 QEMU/EDK2；用覆盖固件启动需要重新验收。
    fn ubuntu_runtime_pin(&self, machine: &Machine) -> Result<(UbuntuRuntimePin, String), String> {
        let Some(lock) = machine.runtime() else {
            return Err("还没有绑定运行环境；在概览中绑定已校验的 QEMU 运行时".to_owned());
        };
        if !matches!(lock.kind, RuntimeKind::Stambha | RuntimeKind::Qemu) {
            return Err(format!(
                "运行环境类型 {} 不提供 QEMU/EDK2；换一个受信的 QEMU 运行时",
                lock.kind.label()
            ));
        }
        if !matches!(lock.firmware, FirmwareSelection::RuntimeDefault) {
            return Err("这台机器绑定了用户固件；Ubuntu 只使用运行时默认的 QEMU/EDK2".to_owned());
        }
        let Some(edk2_vars) = lock.firmware_digests.edk2_vars.as_ref() else {
            return Err("运行环境缺少 EDK2 vars 摘要；重新绑定已校验的运行时".to_owned());
        };
        let catalog = self
            .service
            .list_runtimes()
            .map_err(|error| error.message().to_owned())?;
        let Some(descriptor) = catalog.get(lock.runtime) else {
            return Err(format!("运行时 {} 不在已登记列表中", lock.runtime));
        };
        if !descriptor.verified {
            return Err("运行时尚未通过完整性校验；先在设置中重新校验".to_owned());
        }
        let root = self
            .store
            .data_root()
            .runtimes_dir()
            .join(&descriptor.install_rel);
        match std::fs::symlink_metadata(&root) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Err("数据根内的运行时路径不是目录".to_owned()),
            Err(_) => {
                return Err(format!(
                    "数据根内缺少运行时副本 {}；重新导入同一份运行时",
                    descriptor.install_rel
                ));
            }
        }
        // 清单摘要必须同时等于机器锁与登记行；这是“同一份副本”的最便宜证据。
        let manifest = taovm_stambha::manifest::Manifest::load(&root.join("manifest.json"))
            .map_err(|error| format!("运行时清单不可读：{error}"))?;
        if !manifest
            .manifest_sha256
            .eq_ignore_ascii_case(lock.manifest_sha256.as_str())
            || !manifest
                .manifest_sha256
                .eq_ignore_ascii_case(descriptor.manifest_sha256.as_str())
        {
            return Err("运行时清单摘要与机器锁不一致；不要替换已登记的运行时".to_owned());
        }
        let pin = UbuntuRuntimePin {
            root,
            manifest_sha256: lock.manifest_sha256.as_str().to_owned(),
            edk2_code: lock.firmware_digests.edk2_code.as_str().to_owned(),
            edk2_vars: edk2_vars.as_str().to_owned(),
        };
        let evidence = format!(
            "QEMU 与 EDK2 已绑定；清单 {}…；EDK2 code {}…",
            short(lock.manifest_sha256.as_str()),
            short(lock.firmware_digests.edk2_code.as_str())
        );
        Ok((pin, evidence))
    }

    /// 已绑定镜像 → 引擎需要的介质 + 展示信息 + UEFI 启动证据。
    ///
    /// `None` 介质表示“绑定仍指向库中记录，但当前无法作为安装介质使用”；调用方
    /// 必须把它当成阻断，而不是悄悄换一个镜像。
    fn ubuntu_image(
        &self,
        machine: &Machine,
    ) -> Result<
        (
            Option<UbuntuIsoMedium>,
            String,
            String,
            Option<taovm_application::ImageBootModes>,
        ),
        ServiceError,
    > {
        let Some(binding) = machine.spec().image.as_ref() else {
            return Ok((None, "未选择镜像".to_owned(), "—".to_owned(), None));
        };
        // 先确认绑定仍与库中内容一致（会重新 stat，不 hash）。
        let current = self.images.current_binding(binding)?;
        let record = self.images.record(binding.reference_id)?.ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::ImageStaleBinding,
                format!("镜像「{}」已不在镜像库中", binding.display_name),
            )
            .with_hint("重新导入或重新选择这个 ISO")
        })?;
        if record.container != ImageContainer::Iso {
            return Ok((
                None,
                current.display_name.clone(),
                current.product_version.clone(),
                record.boot,
            ));
        }
        if record.boot.as_ref().is_none_or(|boot| !boot.uefi) {
            return Ok((
                None,
                current.display_name.clone(),
                current.product_version.clone(),
                record.boot,
            ));
        }
        Ok((
            Some(UbuntuIsoMedium {
                path: std::path::PathBuf::from(&record.path),
                sha256: current.content_sha256.clone(),
                size_bytes: current.size_bytes,
            }),
            current.display_name.clone(),
            current.product_version.clone(),
            record.boot,
        ))
    }
}

/// 是否把这次启动接入 Ubuntu 固定受限 Tools 通道。
///
/// 仅 Continue 且有效投影配置同时启用 Tools 与受限通道位时成立；旧记录的
/// `guest_tools=true` 没有通道位（默认 false），不会静默接入网络。
pub(crate) fn ubuntu_tools_route(mode: UbuntuMode, spec: &taovm_domain::MachineSpec) -> bool {
    mode == UbuntuMode::Continue && spec.ubuntu_continue_tools_enabled()
}

/// 把 Tools 只读介质的选择/清除/启动复核错误映射成稳定的服务错误。
/// 取消保持独立码，ISO 校验失败不伪装成“已选择”或成功。
fn map_tools_media_error(error: taovm_restore::Error) -> ServiceError {
    let code = match error.code() {
        taovm_restore::ErrorCode::Cancelled => ServiceErrorCode::Cancelled,
        taovm_restore::ErrorCode::InvalidPath | taovm_restore::ErrorCode::InvalidInput => {
            ServiceErrorCode::InvalidRequest
        }
        taovm_restore::ErrorCode::PathConflict | taovm_restore::ErrorCode::StateCorrupt => {
            ServiceErrorCode::InvalidState
        }
        _ => ServiceErrorCode::ImageRejected,
    };
    let hint = match error.code() {
        taovm_restore::ErrorCode::Cancelled => {
            "已取消校验；此前通过校验的选择未被替换，可重新选择或移除"
        }
        taovm_restore::ErrorCode::PathConflict | taovm_restore::ErrorCode::StateCorrupt => {
            "移除这台机器的 Tools 只读介质选择后重新选择；不会改写 ISO 或其它机器"
        }
        _ => {
            "只选择经 cargo xtask linux-media 生成并通过当前 schema 2 完整校验的 .iso（含旁挂 .sha256）；不要修改文件"
        }
    };
    ServiceError::new(code, error.to_string()).with_hint(hint)
}

/// 本机选择记录 → 界面视图；只展示实际校验得到的摘要与固定未签名状态。
fn ubuntu_tools_media_view(selection: &UbuntuToolsMediaSelection) -> UbuntuToolsMediaView {
    let file_name = std::path::Path::new(&selection.path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("TaoVM-Tools.iso")
        .to_owned();
    UbuntuToolsMediaView {
        file_name,
        size_bytes: selection.size_bytes,
        iso_sha256: selection.iso_sha256.clone(),
        manifest_schema: selection.manifest_schema,
        manifest_sha256: selection.manifest_sha256.clone(),
        version: selection.version.clone(),
        signature_status: selection.signature_status.clone(),
        signature_reason: selection.signature_reason.clone(),
        unsigned: selection.signature_status == "unsigned"
            && selection.signature_reason == "no-signing-certificate",
        note: TOOLS_MEDIA_UNSIGNED_NOTE.to_owned(),
    }
}

/// 平台模式 → 执行模式。
fn mode_to_engine(mode: UbuntuMode) -> taovm_install::ubuntu::UbuntuMode {
    match mode {
        UbuntuMode::Trial => taovm_install::ubuntu::UbuntuMode::Trial,
        UbuntuMode::Install => taovm_install::ubuntu::UbuntuMode::Install,
        UbuntuMode::Continue => taovm_install::ubuntu::UbuntuMode::Continue,
    }
}

/// 执行模式 → 平台模式。
fn mode_from_engine(mode: taovm_install::ubuntu::UbuntuMode) -> UbuntuMode {
    match mode {
        taovm_install::ubuntu::UbuntuMode::Trial => UbuntuMode::Trial,
        taovm_install::ubuntu::UbuntuMode::Install => UbuntuMode::Install,
        taovm_install::ubuntu::UbuntuMode::Continue => UbuntuMode::Continue,
    }
}

/// 上一次运行的结论文本。只描述已记录的退出事实，不判断安装是否成功。
fn last_outcome(record: &taovm_install::ubuntu::UbuntuRunRecord) -> Option<String> {
    match record.phase {
        UbuntuRunPhase::Launching => Some("上次启动没有确认到进程，可能仍有残留".to_owned()),
        UbuntuRunPhase::Running => {
            let base = "上次运行没有写回退出记录；需要重新确认".to_owned();
            match record
                .failure_detail
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(detail) => Some(format!("{base}：{detail}")),
                None => Some(base),
            }
        }
        UbuntuRunPhase::Exited => {
            let reason = record.exit_reason?;
            Some(match reason {
                taovm_install::ubuntu::RunExitReason::GuestShutdown => {
                    format!("上次{}已结束（来宾关机）", record.mode.label())
                }
                taovm_install::ubuntu::RunExitReason::UserStop => {
                    format!("上次{}已由你停止", record.mode.label())
                }
                taovm_install::ubuntu::RunExitReason::EngineCrash => {
                    format!("上次{}异常退出", record.mode.label())
                }
                taovm_install::ubuntu::RunExitReason::LaunchFailed => {
                    let base = format!("上次{}没有启动成功", record.mode.label());
                    // 引擎 stderr 已由安装层脱敏且限长；这里只负责把原因带给用户。
                    match record
                        .failure_detail
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                    {
                        Some(detail) => format!("{base}：{detail}"),
                        None => base,
                    }
                }
                taovm_install::ubuntu::RunExitReason::ExplicitAbandon => {
                    format!("上次{}已按你的确认标记为结束", record.mode.label())
                }
            })
        }
    }
}

/// 启动失败 → 稳定服务错误。`may_have_started` 决定界面能否说“明确未执行”。
fn map_start_failure(
    machine_id: MachineId,
    failure: taovm_install::ubuntu::UbuntuStartFailure,
) -> ServiceError {
    let code = if failure.may_have_started {
        ServiceErrorCode::EngineUnverified
    } else {
        match failure.error.code() {
            taovm_restore::ErrorCode::WhpxUnavailable => ServiceErrorCode::EngineFailed,
            taovm_restore::ErrorCode::DiskSpaceInsufficient => ServiceErrorCode::InvalidState,
            taovm_restore::ErrorCode::MachineExists
            | taovm_restore::ErrorCode::LaunchAlreadyPending
            | taovm_restore::ErrorCode::MachineBusy => ServiceErrorCode::InvalidState,
            taovm_restore::ErrorCode::LaunchNotReconciled => ServiceErrorCode::EngineUnverified,
            taovm_restore::ErrorCode::RuntimeManifestMismatch
            | taovm_restore::ErrorCode::RuntimeHashMismatch
            | taovm_restore::ErrorCode::RuntimeFileMissing
            | taovm_restore::ErrorCode::RuntimeManifestMissing => {
                ServiceErrorCode::RuntimeUnavailable
            }
            taovm_restore::ErrorCode::MediaReceiptMismatch
            | taovm_restore::ErrorCode::MediaReceiptMissing
            | taovm_restore::ErrorCode::MediaFileMissing
            | taovm_restore::ErrorCode::MediaNotReady => ServiceErrorCode::ImageRejected,
            taovm_restore::ErrorCode::PathConflict | taovm_restore::ErrorCode::StateCorrupt => {
                ServiceErrorCode::InvalidState
            }
            taovm_restore::ErrorCode::IpswHashMismatch
            | taovm_restore::ErrorCode::IpswMissing
            | taovm_restore::ErrorCode::IpswNotRegular => ServiceErrorCode::ImageStaleBinding,
            taovm_restore::ErrorCode::Cancelled => ServiceErrorCode::Cancelled,
            _ => ServiceErrorCode::EngineFailed,
        }
    };
    let _ = machine_id;
    ServiceError::new(code, failure.error.to_string())
}

/// 引擎错误 → 服务错误。
fn map_engine_error(error: taovm_restore::Error) -> ServiceError {
    let code = match error.code() {
        taovm_restore::ErrorCode::LaunchNotReconciled => ServiceErrorCode::EngineUnverified,
        taovm_restore::ErrorCode::MachineBusy | taovm_restore::ErrorCode::LaunchAlreadyPending => {
            ServiceErrorCode::OperationInProgress
        }
        taovm_restore::ErrorCode::StageTransitionInvalid
        | taovm_restore::ErrorCode::InvalidInput => ServiceErrorCode::InvalidRequest,
        taovm_restore::ErrorCode::StateMissing => ServiceErrorCode::InvalidState,
        taovm_restore::ErrorCode::Cancelled => ServiceErrorCode::Cancelled,
        _ => ServiceErrorCode::EngineFailed,
    };
    ServiceError::new(code, error.to_string())
}

/// 摘要前缀；错误与证据里不铺满 64 位。
fn short(value: &str) -> &str {
    value.get(..12).unwrap_or(value)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 回归：启动失败清理会移除受控登记，后续重连/普通直连立即回退 Direct；
    /// 迟到旧代次失败不能误删同机新代次，避免模式残留或误降级。
    #[test]
    fn guestfwd_transport_failure_cleanup_falls_back_to_direct() {
        let root = tempfile::Builder::new()
            .prefix("taovm-ubuntu-route-failure-")
            .tempdir()
            .unwrap();
        let manager = crate::Manager::open(root.path().to_path_buf()).unwrap();
        let backend = manager.backend_handle();
        let id = MachineId::new_v4();
        backend.register_ubuntu_tools_session(id, 5);
        assert_eq!(
            backend.ubuntu_tools_sessions.channel_transport(id, 5),
            taovm_guest_host::GuestChannelTransport::Guestfwd
        );
        backend.handle_ubuntu_start_failure(id, 5, false, "合成启动失败");
        assert_eq!(
            backend.ubuntu_tools_sessions.channel_transport(id, 5),
            taovm_guest_host::GuestChannelTransport::Direct,
            "failure cleanup must remove guestfwd eligibility for the failed run"
        );

        backend.register_ubuntu_tools_session(id, 6);
        backend.handle_ubuntu_start_failure(id, 5, false, "迟到旧代次失败");
        assert_eq!(
            backend.ubuntu_tools_sessions.channel_transport(id, 6),
            taovm_guest_host::GuestChannelTransport::Guestfwd,
            "a late failure for an old generation must not remove the new run"
        );
        backend.handle_ubuntu_start_failure(id, 6, true, "本代次失败");
        assert_eq!(
            backend.ubuntu_tools_sessions.channel_transport(id, 6),
            taovm_guest_host::GuestChannelTransport::Direct
        );
    }

    /// 应用层与执行适配器的磁盘容量范围必须一致，否则界面会接受一个后端拒绝的值。
    #[test]
    fn disk_limits_match_the_engine() {
        assert_eq!(
            taovm_application::MIN_UBUNTU_DISK_GIB,
            taovm_install::ubuntu::MIN_DISK_GIB
        );
        assert_eq!(
            taovm_application::MAX_UBUNTU_DISK_GIB,
            taovm_install::ubuntu::MAX_DISK_GIB
        );
    }

    /// 模式映射必须双向一致；任何一边新增模式都会在这里被挡住。
    #[test]
    fn mode_mapping_roundtrips() {
        for mode in [UbuntuMode::Trial, UbuntuMode::Install, UbuntuMode::Continue] {
            assert_eq!(mode_from_engine(mode_to_engine(mode)), mode);
        }
    }

    /// 只有已退出记录才给出“上次结果”；未写回退出的事实必须明确说明待确认。
    #[test]
    fn last_outcome_distinguishes_unconfirmed_runs() {
        let mut record = taovm_install::ubuntu::UbuntuRunRecord::launch(
            "permit".to_owned(),
            uuid::Uuid::nil().to_string(),
            taovm_install::ubuntu::UbuntuMode::Trial,
            taovm_install::ubuntu::UbuntuLaunchEvidence {
                args_sha256: "a".repeat(64),
                engine_sha256: "b".repeat(64),
                iso_sha256: Some("c".repeat(64)),
                tools_iso_sha256: None,
                tools_iso_manifest_sha256: None,
                tools_iso_version: None,
                vars_sha256: "d".repeat(64),
                runtime_manifest_sha256: "e".repeat(64),
                runtime_rel: "stambha/synthetic".to_owned(),
                disk_rel: None,
                disk_gib: None,
            },
        );
        assert!(last_outcome(&record).unwrap().contains("没有确认到进程"));
        record.phase = UbuntuRunPhase::Running;
        assert!(last_outcome(&record).unwrap().contains("没有写回退出记录"));
        record.phase = UbuntuRunPhase::Exited;
        record.exit_reason = Some(taovm_install::ubuntu::RunExitReason::UserStop);
        assert_eq!(last_outcome(&record).unwrap(), "上次只读试用已由你停止");
        record.exit_reason = Some(taovm_install::ubuntu::RunExitReason::LaunchFailed);
        record.failure_detail = Some(
            "qemu-system-x86_64: -device ide-hd,drive=disk0: Can't create IDE unit 1".to_owned(),
        );
        assert!(
            last_outcome(&record)
                .unwrap()
                .contains("Can't create IDE unit 1")
        );
    }
}
