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
use std::sync::Arc;
use taovm_application::{
    CancelToken, ImageContainer, MachineOperationLock, ServiceError, ServiceErrorCode,
    UbuntuInstallStatus, UbuntuMode, UbuntuSessionView, UbuntuStartRequest,
};
use taovm_domain::{
    FirmwareSelection, GuestArch, GuestFamily, HostPlatform, Machine, MachineId, RuntimeKind,
};
use taovm_install::ubuntu::{
    UbuntuEngine, UbuntuIsoMedium, UbuntuRunPhase, UbuntuRuntimePin, UbuntuSnapshot,
    UbuntuStartRequest as EngineStartRequest,
};

/// 构造 Ubuntu 执行引擎。不启动进程、不创建目录。
pub(crate) fn build_engine(data_root: std::path::PathBuf) -> Arc<UbuntuEngine> {
    Arc::new(UbuntuEngine::new(data_root))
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
    /// 只读状态：机器、镜像、运行时、磁盘与持久化运行许可。
    pub(crate) fn ubuntu_status(&self, id: MachineId) -> Result<UbuntuInstallStatus, ServiceError> {
        let machine = self.service.get_machine(id)?;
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
        status.can_stop = status.session.is_some();
        status.can_pause = status
            .session
            .as_ref()
            .is_some_and(|view| view.running && !view.paused);
        status.can_resume = status.session.as_ref().is_some_and(|view| view.paused);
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
        if status.needs_reconciliation && status.session.is_none() {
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
            && machine.spec().memory_mib > available
        {
            return Err(ServiceError::new(
                ServiceErrorCode::EngineFailed,
                format!(
                    "宿主可提交内存不足：来宾需要 {} MiB，当前可用约 {available} MiB",
                    machine.spec().memory_mib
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
        // 卷写入互斥：快照复制正在读同一系统盘时不能启动；同卷下载也不能。
        self.ensure_no_snapshot_run(machine.id(), "开始 Ubuntu 安装或试用")?;
        // 先拒绝同卷下载，再登记本会话的租约；失败不留下租约。
        self.begin_ubuntu_lease(machine.id())?;
        let started = self.ubuntu_engine().start(
            EngineStartRequest {
                machine_id: machine.id().as_uuid(),
                mode: mode_to_engine(request.mode),
                cpus: u32::from(machine.spec().cpu_count),
                memory_mib: machine.spec().memory_mib,
                disk_gib,
                iso: medium,
                runtime: pin,
                whpx_ready,
            },
            &taovm_install::InstallCancelToken::from_shared_flag(cancel.shared_flag()),
        );
        if let Err(failure) = started {
            // 没启动就没有写盘；立即释放租约，不让后续下载无谓等待。
            self.release_ubuntu_lease(machine.id());
            return Err(map_start_failure(machine.id(), failure));
        }
        self.ubuntu_status(machine.id())
    }

    /// 停止当前 Ubuntu 会话。
    pub(crate) fn stop_ubuntu(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        self.ubuntu_engine()
            .stop(id.as_uuid(), session)
            .map_err(map_engine_error)?;
        self.reconcile_ubuntu_lease(id);
        self.ubuntu_status(id)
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
mod tests {
    use super::*;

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
