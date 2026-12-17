// @author kongweiguang

//! P09d：把已准备的 recovery 目录接到真实介质制作与分阶段恢复监督。
//!
//! 这个模块是唯一同时接触 `taovm-install`、P04 机器目录和镜像库的装配点：
//! - UI 只提交三项明确确认与恢复模式；没有确认时在触碰任何文件/宿主调用之前
//!   返回授权错误。
//! - 每次真实写盘/启动前，`taovm-install` 会重新复核受信运行时、P04 绑定、
//!   介质回执、官方来源配对、WHPX/临时分区与空间；本模块负责把最新宿主探测
//!   和镜像库实时证据传进去，并拒绝并发改配置/并发启动。
//! - 后台任务持有 recovery OS 锁；注销由 RAII guard 完成，异常/取消也不会留下
//!   “界面认为仍在运行”的假状态。
//! - 重开工作台时只做进程对账；`Launching`、孤立进程和未知身份都不会被自动
//!   重新启动，也不会按 PID 终止。
//!
//! 没有在这里执行真实安装：测试只覆盖拒绝路径、状态映射与并发/授权边界。

use crate::restore::{map_restore_error, next_action_text, stage_label, terminal_diagnostic_text};
use crate::{ManagerBackend, runtime::ensure_real_runtime_dir};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU64, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use taovm_application::install::{
    RestoreInstallObserver, RestoreInstallPhase, RestoreInstallProgress, RestoreInstallRequest,
    RestoreInstallResult, RestoreInstallStatus, RestoreLaunchAbandonRequest, RestorePendingLaunch,
    RestorePhaseSummary, RestoreReconciliationKind, RestoreRetryConfirmation, RestoreRetryOffer,
};
use taovm_application::restore::{RestoreAcceleratorPolicy, RestoreMode, RestorePreparationState};
use taovm_application::{ActivityKind, CancelToken, ServiceError, ServiceErrorCode};
use taovm_domain::{Machine, MachineId};
use taovm_images::{Progress, ProgressPhase, ProgressSink};
use taovm_install::console::ConsoleHub;
use taovm_install::{
    InstallAuthorization, InstallCancelToken, ObservedPhase, PrepareOptions, PreparedInstall,
    Reconciliation, RestoreMode as InstallRestoreMode, RetryAuthorization, SupervisorSettings,
    drive_with_defaults_console_and_media_progress, produce_media_with_default, reconcile,
};
use taovm_restore::command::LaunchPhase;
use taovm_restore::preflight::{CatalogTrustEvidence, MediaAuthorization};
use taovm_restore::serial::SerialFailureKind;
use taovm_restore::state::{InstallRecord, NextAction, Stage};
use taovm_restore::time::Timestamp;

/// 本进程内正在运行的安装任务。只保存进度与开始时间；实际的 recovery 锁由
/// `PreparedInstall` 持有，不能把会话状态复制到 UI。
pub(crate) struct ActiveInstall {
    pub(crate) progress: Arc<InstallProgressCell>,
    pub(crate) started_at: Instant,
    /// 控制台门面；桌面窗口通过它观察同一 QMP 会话。窗口关闭只 detach。
    pub(crate) console: Arc<ConsoleHub>,
    /// P09 取消令牌。桌面窗口的“停止任务”走同一取消路径，不直接 quit。
    pub(crate) cancel: Arc<Mutex<Option<InstallCancelToken>>>,
}

impl ActiveInstall {
    /// 测试/启动路径登记会话时使用；开始时间由这里统一记录。
    pub(crate) fn new(
        progress: Arc<InstallProgressCell>,
        console: Arc<ConsoleHub>,
        cancel: Arc<Mutex<Option<InstallCancelToken>>>,
    ) -> Self {
        Self {
            progress,
            started_at: Instant::now(),
            console,
            cancel,
        }
    }

    /// 供状态读取显示“已运行多久”；不参与授权或重试判断。
    pub(crate) fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }
}

/// 注销 guard。`Drop` 在正常返回、`?` 提前返回和 panic 展开时都会移除会话，
/// 避免后台任务结束后页面仍然显示“正在安装”。
pub(crate) struct ActiveInstallGuard {
    sessions: Arc<Mutex<HashMap<MachineId, Arc<ActiveInstall>>>>,
    machine_id: MachineId,
}

impl Drop for ActiveInstallGuard {
    fn drop(&mut self) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.remove(&self.machine_id);
    }
}

/// 共享给后台线程、状态读取和 UI observer 的进度单元。
///
/// `RestoreInstallObserver` 在 worker 上被频繁调用；这里只用原子量保存数值，
/// 文本放在短锁内，避免 UI 线程等待磁盘/哈希。`percent < 0` 表示未知。
pub(crate) struct InstallProgressCell {
    phase: AtomicU8,
    percent: AtomicI32,
    processed: AtomicU64,
    total: AtomicU64,
    step: Mutex<Option<String>>,
    detail: Mutex<String>,
    observer: Arc<dyn RestoreInstallObserver>,
}

impl InstallProgressCell {
    /// 新建进度单元；初始阶段为“正在复核 IPSW”之前的准备态。
    pub(crate) fn new(observer: Arc<dyn RestoreInstallObserver>) -> Self {
        Self {
            phase: AtomicU8::new(phase_code(RestoreInstallPhase::CheckingRuntime)),
            percent: AtomicI32::new(-1),
            processed: AtomicU64::new(0),
            total: AtomicU64::new(0),
            step: Mutex::new(None),
            detail: Mutex::new("正在准备安装".to_owned()),
            observer,
        }
    }

    /// 记录一次进度并转发给 UI；空文本也允许，界面用阶段标签兜底。
    fn emit(&self, progress: RestoreInstallProgress) {
        self.phase
            .store(phase_code(progress.phase), Ordering::Relaxed);
        self.percent
            .store(progress.percent.map_or(-1, i32::from), Ordering::Relaxed);
        self.processed
            .store(progress.processed_bytes.unwrap_or(0), Ordering::Relaxed);
        self.total
            .store(progress.total_bytes.unwrap_or(0), Ordering::Relaxed);
        *self
            .step
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = progress.step.clone();
        *self
            .detail
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = progress.detail.clone();
        self.observer.observe(progress);
    }

    /// 读取一致快照；字段之间允许有极短的时间差，因此只用于显示，不用于判定。
    pub(crate) fn snapshot(&self) -> RestoreInstallProgress {
        let total = self.total.load(Ordering::Relaxed);
        let processed = self.processed.load(Ordering::Relaxed);
        let percent = self.percent.load(Ordering::Relaxed);
        RestoreInstallProgress {
            phase: phase_from_code(self.phase.load(Ordering::Relaxed)),
            percent: (percent >= 0).then_some(percent as u8),
            processed_bytes: (processed > 0 || total > 0).then_some(processed),
            total_bytes: (total > 0).then_some(total),
            step: self
                .step
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone(),
            detail: self
                .detail
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone(),
        }
    }
}

/// 把镜像层的阶段映射成安装阶段；`Committing` 只表示即将调用 `stela-dev`。
struct ImageProgressSink(Arc<InstallProgressCell>);

impl ProgressSink for ImageProgressSink {
    fn on_progress(&mut self, progress: Progress) {
        let phase = match progress.phase {
            ProgressPhase::Hashing | ProgressPhase::Verifying => RestoreInstallPhase::VerifyingIpsw,
            ProgressPhase::Committing => RestoreInstallPhase::BuildingMedia,
            _ => RestoreInstallPhase::CheckingRuntime,
        };
        let mut value = RestoreInstallProgress::new(phase, phase.label());
        if phase == RestoreInstallPhase::VerifyingIpsw {
            value = value.with_bytes(progress.processed, progress.total);
        }
        self.0.emit(value);
    }
}

/// 阶段启动前的介质读取尚未启动 QEMU；复用非运行态并显示真实介质字节进度，
/// 不把它误标为 IPSW 哈希或来宾串口百分比。
struct MediaProgressSink(Arc<InstallProgressCell>);

impl ProgressSink for MediaProgressSink {
    /// 镜像层每次回调只报告当前文件字节，不泄漏路径或猜测总安装百分比。
    fn on_progress(&mut self, progress: Progress) {
        if matches!(
            progress.phase,
            ProgressPhase::Hashing | ProgressPhase::Verifying
        ) {
            self.0.emit(
                RestoreInstallProgress::new(
                    RestoreInstallPhase::CheckingRuntime,
                    "正在校验安装介质",
                )
                .with_bytes(progress.processed, progress.total),
            );
        }
    }
}

/// 把镜像层/QMP 层的取消令牌桥接到应用层单一取消标志。
///
/// `taovm-images` 与 `taovm-stambha` 的取消令牌没有共享标志的构造入口，而 UI
/// 只能拿到应用层 `CancelToken`。这个轻量线程只读应用标志并转调 `cancel()`；
/// 它不操作进程、不写文件，停止时由 `Drop` join，避免泄漏。
struct CancelBridge {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl CancelBridge {
    /// 启动桥接。轮询间隔很短，保证 QMP 握手/等待能看到取消；轮询本身不
    /// 产生磁盘或子进程副作用。
    fn new(application: CancelToken, install: InstallCancelToken) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let handle = std::thread::spawn(move || {
            while !worker_stop.load(Ordering::Relaxed) {
                if application.is_cancelled() {
                    install.cancel();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for CancelBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// 活跃会话表；`Arc` 让注销 guard 与状态读取共享同一份映射。
pub(crate) type InstallSessions = Arc<Mutex<HashMap<MachineId, Arc<ActiveInstall>>>>;

/// 新建空会话表；`Manager::open` 使用。
pub(crate) fn sessions() -> InstallSessions {
    Arc::new(Mutex::new(HashMap::new()))
}

/// 阶段枚举与原子字节的稳定映射；未知值按“复核运行时”处理，不伪造阶段。
const fn phase_code(phase: RestoreInstallPhase) -> u8 {
    match phase {
        RestoreInstallPhase::VerifyingIpsw => 1,
        RestoreInstallPhase::CheckingRuntime => 2,
        RestoreInstallPhase::BuildingMedia => 3,
        RestoreInstallPhase::Restore => 4,
        RestoreInstallPhase::FirstBoot => 5,
        RestoreInstallPhase::SetupAssistant => 6,
    }
}

/// 反向映射；未知值回到“复核运行时”，避免显示一个不存在的阶段。
const fn phase_from_code(code: u8) -> RestoreInstallPhase {
    match code {
        1 => RestoreInstallPhase::VerifyingIpsw,
        3 => RestoreInstallPhase::BuildingMedia,
        4 => RestoreInstallPhase::Restore,
        5 => RestoreInstallPhase::FirstBoot,
        6 => RestoreInstallPhase::SetupAssistant,
        _ => RestoreInstallPhase::CheckingRuntime,
    }
}

impl ManagerBackend {
    /// 当前是否有后台安装任务。持有锁的时间很短，不等待 worker。
    pub(crate) fn active_install(&self, machine_id: MachineId) -> Option<Arc<ActiveInstall>> {
        self.active_installs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&machine_id)
            .cloned()
    }

    /// 注册会话；同一机器已有任务时拒绝，防止并发启动/并发写状态。
    fn begin_install_session(
        &self,
        machine_id: MachineId,
        progress: Arc<InstallProgressCell>,
    ) -> Result<(ActiveInstallGuard, Arc<ActiveInstall>), ServiceError> {
        // 同卷下载会与介质制作/恢复争抢同一个卷的剩余空间；预检通过后再开始
        // 一个大下载可以让安装在半途失败。只拒绝写入数据根的下载，其他磁盘与
        // 只读查询不受影响。gate 与下载登记共用，避免“两边都检查通过”的窗口。
        let _coordination = self
            .coordination
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.ensure_no_download_on_install_volume()?;
        // 反向互斥：快照正在复制这块系统盘时不能开始安装。两个方向都在同一把协调
        // 锁内“检查对方 + 登记自己”，因此不会出现两边各自检查通过、同时写盘。
        self.ensure_no_snapshot_run(machine_id, "开始安装或恢复")?;
        let mut sessions = self
            .active_installs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(active) = sessions.get(&machine_id) {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                format!(
                    "这台虚拟机已有安装任务在运行（{}，{} 秒）",
                    active.progress.snapshot().phase.label(),
                    active.elapsed().as_secs()
                ),
            )
            .with_hint("等待当前任务结束或先请求取消；不要并发启动第二个恢复进程"));
        }
        let active = Arc::new(ActiveInstall::new(
            progress,
            Arc::new(ConsoleHub::new()),
            Arc::new(Mutex::new(None)),
        ));
        sessions.insert(machine_id, active.clone());
        Ok((
            ActiveInstallGuard {
                sessions: self.active_installs.clone(),
                machine_id,
            },
            active,
        ))
    }

    /// 配置/启动/绑定等写入前检查后台安装会话。
    ///
    /// 恢复期间修改 CPU/内存/镜像或启动同一台机器会让现场与 P04 投影不一致，
    /// 甚至在 QEMU 持锁时启动第二个进程。这里在应用层提前拒绝，P09 的
    /// recovery 锁仍是最后一道防线。
    pub(crate) fn ensure_no_install_session(
        &self,
        machine_id: MachineId,
        action: &str,
    ) -> Result<(), ServiceError> {
        if let Some(active) = self.active_install(machine_id) {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                format!(
                    "后台安装任务正在运行（{}），不能{action}",
                    active.progress.snapshot().phase.label()
                ),
            )
            .with_hint("先等待任务结束或请求取消；恢复期间不能并发修改配置或启动虚拟机"));
        }
        Ok(())
    }

    /// 镜像引用被任何活跃安装任务使用时，禁止移除/重新校验/重定位，避免运行中的
    /// 媒体门禁读到一半被改写。只读查询不在此列。
    pub(crate) fn ensure_image_not_in_active_install(
        &self,
        reference_id: i64,
    ) -> Result<(), ServiceError> {
        let active: Vec<MachineId> = self
            .active_installs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .keys()
            .copied()
            .collect();
        if active.is_empty() {
            return Ok(());
        }
        for machine_id in active {
            let machine = self.service.get_machine(machine_id)?;
            if machine
                .spec()
                .image
                .as_ref()
                .is_some_and(|binding| binding.reference_id == reference_id)
            {
                return Err(ServiceError::new(
                    ServiceErrorCode::OperationInProgress,
                    "该镜像正被运行中的安装任务使用",
                )
                .with_hint("等待安装任务结束后再移除、重定位或重新校验镜像"));
            }
        }
        Ok(())
    }

    /// 读取单一恢复状态：持久化准备 + 介质回执 + 进程对账。
    /// 对账可结算已退出的安装进程。Ready 保留安装终态，安装执行入口关闭。
    pub(crate) fn restore_install_status(
        &self,
        machine_id: MachineId,
    ) -> Result<RestoreInstallStatus, ServiceError> {
        let machine = self.service.get_machine(machine_id)?;
        if machine.spec().guest.family != taovm_domain::GuestFamily::Macos {
            // P09 恢复状态只描述 macOS 的 IPSW 链。Linux 的安装执行已经接入，
            // 但它属于另一条链（Ubuntu ISO + QEMU）；在这里返回“尚未接入”会让
            // CLI/MCP 把“已接入但入口不同”说成“未实现”，所以明确拒绝并指向
            // 正确的入口。界面不会调用这个方法（按家族分派）。
            return Err(macos_only_status_error(machine.spec().guest.family));
        }
        let machine_dir = self
            .store
            .data_root()
            .machine_dir(machine_id)
            .map_err(ServiceError::from)?;
        let preparation = self.restore_preparation(machine_id)?;
        let mut status = status_from_preparation(machine_id, &preparation);
        if !status.recovery_exists {
            return Ok(status);
        }
        let (record, layout) = self.read_install_record(&machine_dir)?;
        project_install_record(&mut status, &record, &layout);
        if record.accelerator_policy == taovm_restore::state::AcceleratorPolicy::TcgCompatibility {
            status
                .notes
                .push("本机恢复使用显式 TCG 兼容策略（隔离验收）；默认 WHPX 路径未改变".to_owned());
        }

        // 正常运行会话持有 recovery 的 OS 锁；在此调用 reconcile 会得到“另一个
        // 进程持有”，对用户没有意义。这里直接说明冲突来源，并禁止再次安装。
        if self
            .runtime_engine()
            .runtime()
            .active_session(machine_id.as_uuid())
        {
            status.reconciliation = RestoreReconciliationKind::Unknown;
            status.reconciliation_detail =
                "虚拟机正在正常运行；安装/恢复需要独占机器目录".to_owned();
            status.may_launch = false;
            status.pending_launch = None;
            status
                .notes
                .push("先关闭虚拟机，再继续安装或恢复；不要并发启动第二个 QEMU".to_owned());
            return Ok(status);
        }

        // 活跃会话持有 recovery 锁，不能再调用 reconcile；用无锁读取展示当前
        // 持久化阶段，并附上内存中的真实进度。
        if let Some(active) = self.active_install(machine_id) {
            status.active = true;
            status.progress = Some(active.progress.snapshot());
            status.reconciliation = RestoreReconciliationKind::Idle;
            status.reconciliation_detail = format!(
                "本进程内的后台任务正在运行（{} 秒），已持有恢复锁",
                active.elapsed().as_secs()
            );
            status.may_launch = false;
            status
                .notes
                .push("任务结束前不会并发启动第二个进程，也不能修改配置或镜像绑定".to_owned());
            return Ok(status);
        }

        match reconcile(&machine_dir) {
            Ok(reconciliation) => {
                let (kind, detail) = reconcile_kind(&reconciliation);
                status.reconciliation = kind;
                status.reconciliation_detail = detail.clone();
                status.may_launch = reconciliation.may_launch();
                status.pending_launch = pending_launch(&record, &detail);
                if matches!(reconciliation, Reconciliation::ProcessGone { .. }) {
                    // 对账已写入退出事实；重新读取阶段与重试提议，避免显示旧值。
                    let (record, layout) = self.read_install_record(&machine_dir)?;
                    project_install_record(&mut status, &record, &layout);
                    status.pending_launch = pending_launch(&record, &detail);
                }
            }
            Err(error) if error.code() == taovm_restore::ErrorCode::MachineBusy => {
                status.reconciliation = RestoreReconciliationKind::Unknown;
                status.reconciliation_detail =
                    "恢复目录正被另一个进程持有；本进程不能判断 QEMU 是否仍在运行".to_owned();
                status.may_launch = false;
                if let Some(pending) = status.pending_launch.as_mut() {
                    pending.can_abandon = false;
                    pending.reason = status.reconciliation_detail.clone();
                }
                status.notes.push(
                    "不要同时打开第二个 TaoVM 实例操作同一台机器；先关闭占用恢复目录的进程"
                        .to_owned(),
                );
            }
            Err(error) => {
                return Err(map_restore_error(
                    error,
                    ServiceErrorCode::RestoreInstallFailed,
                ));
            }
        }
        if status.stage.as_deref() == Some(Stage::Ready.as_str()) {
            status.may_launch = false;
        }
        Ok(status)
    }

    /// 读取持久化记录与只读布局；不取得 recovery 锁。
    fn read_install_record(
        &self,
        machine_dir: &std::path::Path,
    ) -> Result<(InstallRecord, taovm_restore::layout::RecoveryLayout), ServiceError> {
        let prepared = taovm_restore::store::read_prepared_state(machine_dir)
            .map_err(|error| map_restore_error(error, ServiceErrorCode::RestoreInstallFailed))?
            .ok_or_else(|| {
                ServiceError::new(
                    ServiceErrorCode::RestoreInstallBlocked,
                    "找不到已准备的恢复目录",
                )
                .with_hint("先完成恢复预检并准备恢复目录；安装执行不会自行创建恢复目录")
            })?;
        let layout = taovm_restore::layout::RecoveryLayout::open(machine_dir)
            .map_err(|error| map_restore_error(error, ServiceErrorCode::RestoreInstallFailed))?;
        Ok((prepared.record, layout))
    }

    /// 执行一次完整的后台安装：打开已准备 recovery → 制作介质（如未制作）→
    /// 分阶段监督。所有写入/启动前的重新校验在 `taovm-install` 内完成；终态
    /// 固件重试必须先持锁核对用户确认并保留原始失败证据。
    pub(crate) fn run_restore_install(
        &self,
        request: RestoreInstallRequest,
        cancel: &CancelToken,
        observer: Arc<dyn RestoreInstallObserver>,
    ) -> Result<RestoreInstallResult, ServiceError> {
        // 授权是第一步：缺少任何一项确认时，不探测宿主、不写盘。先只读机器
        // 家族，避免把 Linux/Windows 误带进 Apple 授权与恢复流程。
        let machine = self.service.get_machine(request.machine_id)?;
        if machine.spec().guest.family != taovm_domain::GuestFamily::Macos {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "当前安装执行只支持 macOS ARM64 IPSW",
            )
            .with_hint("Linux/Windows 目前只支持镜像识别、校验与建机绑定；尚未接入安装执行"));
        }
        if request.post_install.is_none() && !request.consent.all_confirmed() {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallAuthorizationRequired,
                "制作安装介质与联网签名需要三项明确确认",
            )
            .with_hint("请在安装卡片逐项确认 Apple 条款、联网签名和来源可信；TaoVM 不会代为确认")
            .retryable(false));
        }
        cancel.check()?;
        if machine.state().is_active() {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "虚拟机运行中不能启动恢复",
            )
            .with_hint("先正常关机；恢复执行需要独占机器目录"));
        }
        let machine_dir = self
            .store
            .data_root()
            .machine_dir(request.machine_id)
            .map_err(ServiceError::from)?;
        if !machine_dir.join("recovery").is_dir() {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "这台虚拟机还没有已准备的恢复目录",
            )
            .with_hint("先完成恢复预检并准备恢复目录；安装执行不会自行创建或覆盖目录"));
        }
        // 显示分类与执行门禁是两件事：名称/修订/投影变化仍可展示，但严格路径
        // 会拒绝打开旧准备；这里提前拒绝，避免先探测宿主/临时分区再失败。
        let preparation = self.restore_preparation(request.machine_id)?;
        if preparation.state != RestorePreparationState::Current {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "机器记录在准备后发生变化，旧恢复目录不能继续执行",
            )
            .with_hint("恢复原配置或创建新机器后重新准备；不要删除或覆盖恢复目录"));
        }
        self.ensure_no_install_session(request.machine_id, "启动安装")?;
        // 直接调用管理器也必须先结算失联/未 ACK 的进程；不能在 ReconcileLaunch
        // 上继续开车，也不能把旧的启动许可当成新的启动。
        match reconcile(&machine_dir) {
            Ok(Reconciliation::Idle { .. } | Reconciliation::ProcessGone { .. }) => {}
            Ok(
                Reconciliation::Launching { .. }
                | Reconciliation::OrphanRunning { .. }
                | Reconciliation::Unknown { .. },
            ) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::RestoreInstallBlocked,
                "当前记录还有未确认或仍在运行的启动许可，暂不能再次启动",
                )
                .with_hint("回到恢复状态卡片完成进程对账；未确认启动可按安全入口处理，已证明运行的进程必须等待/关闭"));
            }
            Err(error) if error.code() == taovm_restore::ErrorCode::MachineBusy => {
                return Err(ServiceError::new(
                    ServiceErrorCode::RestoreInstallBlocked,
                    "恢复目录正被另一个进程持有",
                )
                .with_hint("关闭占用恢复目录的窗口/进程后再试；不要并发启动"));
            }
            Err(error) => {
                return Err(map_restore_error(
                    error,
                    ServiceErrorCode::RestoreInstallFailed,
                ));
            }
        }

        let progress = Arc::new(InstallProgressCell::new(observer));
        let (guard, active) = self.begin_install_session(request.machine_id, progress.clone())?;
        // 只有真正取得安装会话后才记录“已开始”；预检/授权被拒的尝试由外层
        // 包装器只记失败，不把未开始的请求画成已开始。
        self.record_activity(request.machine_id, ActivityKind::InstallStarted);
        let install_cancel = InstallCancelToken::new();
        // 桌面窗口的“停止任务”使用同一个取消令牌；它只请求 P09 的正常停止
        // 路径，不直接发送 quit，也不按 PID 操作进程。
        *active
            .cancel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(install_cancel.clone());
        let _bridge = CancelBridge::new(cancel.clone(), install_cancel.clone());

        let mode = install_mode(request.mode);
        let authorization = if request.post_install.is_some() {
            InstallAuthorization::post_install(request.machine_id.as_uuid(), mode, Timestamp::now())
        } else {
            InstallAuthorization::explicit(
                request.machine_id.as_uuid(),
                mode,
                MediaAuthorization {
                    user_confirmed_terms: true,
                    network_confirmed: true,
                    trusted_source_confirmed: true,
                },
                Timestamp::now(),
            )
            .map_err(|error| {
                map_restore_error(error, ServiceErrorCode::RestoreInstallAuthorizationRequired)
            })?
        };

        progress.emit(RestoreInstallProgress::new(
            RestoreInstallPhase::VerifyingIpsw,
            "正在重新核对 IPSW、运行时与机器绑定",
        ));
        let (runtime_dir, ipsw_path, catalog_trust) = self.install_inputs(&machine)?;
        // 状态里记录的是准备时的现场路径；目录被重定位或换绑后必须拒绝，
        // 不能把当前目录/镜像当作原来那一份。
        let (record, _layout) = self.read_install_record(&machine_dir)?;
        let recorded_runtime = taovm_restore::fsx::canonicalize_existing(
            &record.source.runtime_dir,
            "recorded runtime",
        )
        .map_err(|error| map_restore_error(error, ServiceErrorCode::RestoreInstallBlocked))?;
        let current_runtime =
            taovm_restore::fsx::canonicalize_existing(&runtime_dir, "current runtime").map_err(
                |error| map_restore_error(error, ServiceErrorCode::RestoreInstallBlocked),
            )?;
        if recorded_runtime != current_runtime {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "机器绑定的运行时与准备恢复时记录的位置不同",
            )
            .with_hint("恢复原来的受信副本，或创建新机器后重新准备；不要就地替换运行时"));
        }
        let recorded_ipsw =
            taovm_restore::fsx::canonicalize_existing(&record.source.ipsw_path, "recorded IPSW")
                .map_err(|error| {
                    map_restore_error(error, ServiceErrorCode::RestoreInstallBlocked)
                })?;
        let current_ipsw = taovm_restore::fsx::canonicalize_existing(&ipsw_path, "current IPSW")
            .map_err(|error| map_restore_error(error, ServiceErrorCode::RestoreInstallBlocked))?;
        if recorded_ipsw != current_ipsw {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "镜像库当前引用与准备恢复时记录的 IPSW 路径不同",
            )
            .with_hint("恢复原镜像或创建新机器后重新准备；不要用另一个文件冒充同一份 IPSW"));
        }
        // 宿主探测包含一次临时空 WHPX 分区自检（创建后立即释放），不创建 VP、
        // 不分配来宾内存、不运行系统；失败会作为未验证事实阻断，不修改设置。
        let host = self.host_facts_for_preflight(cancel, true)?;
        cancel.check()?;

        let (mut install, open_report) = PreparedInstall::open(
            &machine_dir,
            authorization,
            PrepareOptions::default(),
            Some(host),
            catalog_trust,
        )
        .map_err(|error| map_restore_error(error, ServiceErrorCode::RestoreInstallFailed))?;
        progress.emit(RestoreInstallProgress::new(
            RestoreInstallPhase::CheckingRuntime,
            format!("已打开恢复目录（{}）", open_report.stage.as_str()),
        ));

        // 在独占锁内检查提交目标，再允许制作介质或启动。过期的安装后请求绝不能回落。
        let action = open_report.next_action;
        let offer = checked_launch_offer(install.record(), &action, &request)?;
        // 已到 Ready 的普通查询式调用只返回状态机结论。
        if install.record().stage.is_terminal_success() {
            let result = result_from_state(&install, false, false, false, None, Vec::new());
            drop(guard);
            return Ok(result);
        }

        if offer.is_some() && request.retry.is_none() {
            return Ok(result_from_state(
                &install,
                false,
                true,
                cancel.is_cancelled(),
                None,
                Vec::new(),
            ));
        }

        let mut media_built = false;
        if matches!(action, NextAction::BuildMedia { .. }) {
            progress.emit(RestoreInstallProgress::new(
                RestoreInstallPhase::VerifyingIpsw,
                "制作介质前重新计算 IPSW 摘要",
            ));
            let mut sink = ImageProgressSink(progress.clone());
            let report = produce_media_with_default(&mut install, &install_cancel, &mut sink)
                .map_err(|error| {
                    map_restore_error(error, ServiceErrorCode::RestoreInstallFailed)
                })?;
            media_built = true;
            progress.emit(RestoreInstallProgress::new(
                RestoreInstallPhase::BuildingMedia,
                format!(
                    "介质已制作：回执 {}…，安装尚未开始",
                    short_hash(&report.receipt_sha256)
                ),
            ));
        }

        // 介质制作可能持续很久；真正启动前再探测一次内存/WHPX/分区，避免用
        // 数小时前的宿主事实启动 QEMU。
        cancel.check()?;
        let host = self.host_facts_for_preflight(cancel, true)?;
        install.update_host_facts(host);

        let retry = offer
            .map(|offer| {
                RetryAuthorization::explicit(
                    request.machine_id.as_uuid(),
                    launch_phase(offer.phase),
                    offer.next_attempt,
                    Timestamp::now(),
                )
            })
            .transpose()
            .map_err(|error| {
                map_restore_error(error, ServiceErrorCode::RestoreInstallAuthorizationRequired)
            })?;

        // 终态固件重试必须在独占恢复锁内消费已核对的确认，保存旧尝试后才开放同阶段。
        if install.record().stage == Stage::Failed {
            let (Some(grant), Some(offer)) = (retry.as_ref(), offer) else {
                return Err(ServiceError::new(
                    ServiceErrorCode::RestoreInstallBlocked,
                    "终态没有经确认的安装后固件重试提议",
                ));
            };
            cancel.check()?;
            install
                .rearm_post_install_firmware_retry(
                    grant,
                    offer.preparation_revision,
                    Timestamp::now(),
                )
                .map_err(|error| {
                    map_restore_error(error, ServiceErrorCode::RestoreInstallBlocked)
                })?;
        }

        let phase_watch = install.phase_watch();
        let mut media_observer = MediaProgressSink(progress.clone());
        let mut serial_observer = move |serial: &taovm_restore::serial::SerialProgress| {
            let phase = observed_phase_to_install(phase_watch.load(Ordering::Relaxed));
            progress.emit(restore_progress_from_serial(phase, serial));
        };
        let report = drive_with_defaults_console_and_media_progress(
            &mut install,
            retry.as_ref(),
            &install_cancel,
            &mut serial_observer,
            &SupervisorSettings::default(),
            Some(&active.console),
            &mut media_observer,
        )
        .map_err(|error| map_restore_error(error, ServiceErrorCode::RestoreInstallFailed))?;

        let mut result = result_from_state(
            &install,
            media_built,
            report.retry_required,
            cancel.is_cancelled(),
            report.fault.as_ref().map(|fault| fault.message.clone()),
            report
                .phases
                .iter()
                .map(|phase| RestorePhaseSummary {
                    phase: launch_phase_to_install(phase.phase),
                    attempt: phase.attempt,
                    pid: phase.pid,
                    exit_code: phase.exit_code,
                    serial_bytes: phase.serial_bytes,
                    cleaned_up: phase.cleaned_up,
                    stop_reason: phase.stop_reason.clone(),
                })
                .collect(),
        );
        result.notes.push(format!(
            "状态机结论：{:?}；进程报告 {} 个阶段",
            report.decisions,
            report.phases.len()
        ));
        // Keep the guard alive until every state/report field was read; dropping it
        // earlier would let another run start while this one still holds the lock.
        drop(guard);
        Ok(result)
    }

    /// 解析运行时副本与镜像库实时证据。只读，不复制/不执行。
    fn install_inputs(
        &self,
        machine: &Machine,
    ) -> Result<(PathBuf, PathBuf, CatalogTrustEvidence), ServiceError> {
        // P09 install execution builds Apple recovery media from an IPSW. A Linux
        // ISO binding must not enter that contract; this is a clear "not yet"
        // rather than an Apple-specific error on a valid Ubuntu image.
        crate::restore::ensure_ipsw_guest(machine)?;
        let status = self.runtime_status_for(machine)?;
        if !status.ready {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "运行环境尚未就绪，不能开始安装",
            )
            .with_hint(status.blockers.join("；")));
        }
        let install_rel = status.install_rel.ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "机器已绑定运行时，但数据根内找不到已登记副本",
            )
        })?;
        let runtime_dir = self.store.data_root().runtimes_dir().join(install_rel);
        ensure_real_runtime_dir(&runtime_dir)?;

        let snapshot = machine.spec().image.as_ref().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "这台虚拟机还没有绑定安装镜像",
            )
            .with_hint("在机器配置中绑定已核对的 IPSW；安装执行不会猜测镜像")
        })?;
        let image = self.images.current_binding(snapshot)?;
        let record = self.images.record(image.reference_id)?.ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "镜像库中找不到这台虚拟机绑定的镜像引用",
            )
            .with_hint("刷新镜像库；不要按文件名猜测")
        })?;
        if !snapshot
            .content_sha256
            .eq_ignore_ascii_case(&image.content_sha256)
            || snapshot.size_bytes != image.size_bytes
        {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "机器记录的镜像摘要与镜像库当前引用不一致",
            )
            .with_hint("重新导入并绑定当前文件；不要只改绑定值"));
        }
        let source_url = record
            .source_reference
            .as_ref()
            .map(|reference| reference.source_url.clone());
        let catalog_trust = CatalogTrustEvidence {
            trust: record.trust.as_str().to_owned(),
            content_sha256: Some(record.content_sha256.clone()),
            source_url,
            source: "镜像库当前引用".to_owned(),
        };
        Ok((runtime_dir, PathBuf::from(&image.path), catalog_trust))
    }
}

/// 把 `RestorePreparationStatus` 转成安装状态骨架；媒体/对账字段随后填充。
fn status_from_preparation(
    machine_id: MachineId,
    preparation: &taovm_application::restore::RestorePreparationStatus,
) -> RestoreInstallStatus {
    let mut status = RestoreInstallStatus::absent(machine_id);
    status.recovery_exists = preparation.recovery_exists;
    status.mode = preparation.mode;
    status.stage = preparation.stage.clone();
    status.stage_label = preparation.stage_label.clone();
    status.next_action = preparation.next_action.clone();
    status.installation_label = preparation.installation_label.clone();
    status.digest_verified = preparation.digest_verified;
    status.image_sha256 = preparation.image_sha256.clone();
    status.preparation_state = preparation.state;
    status.changes = preparation.changes.clone();
    status.reconciliation_detail = if preparation.recovery_exists {
        "尚未对账".to_owned()
    } else {
        "尚无恢复目录".to_owned()
    };
    status
}

/// 从同一份记录和下一步动作生成展示与门禁，避免把进程空闲解释为可安装。
fn project_install_record(
    status: &mut RestoreInstallStatus,
    record: &InstallRecord,
    layout: &taovm_restore::layout::RecoveryLayout,
) {
    status.stage = Some(record.stage.as_str().to_owned());
    status.stage_label = stage_label(record.stage).to_owned();
    status.preparation_revision = Some(record.revision);
    status.accelerator_policy = map_accelerator_policy(record.accelerator_policy);
    status.post_install_phase = record
        .restored_post_install_phase()
        .map(launch_phase_to_install);
    status.post_install_interrupted = record.can_resume_interrupted_post_install();
    status.installation_label = installation_label(record);
    status.media_ready = record.media.is_some();
    status.media_label = if status.media_ready {
        "已制作"
    } else {
        "未制作"
    }
    .to_owned();
    status.media_receipt_sha256 = record
        .media
        .as_ref()
        .map(|receipt| receipt.receipt_sha256.clone());
    let action = record.next_action(layout).ok();
    status.start_phase = action.as_ref().and_then(start_phase);
    status.retry = action
        .as_ref()
        .and_then(|action| retry_offer(record, action));
    status.next_action = action.as_ref().map_or_else(
        || "无法计算下一步，请重新读取恢复状态".to_owned(),
        |action| install_next_action_text(record, action),
    );
}

/// 把内部持久化策略映射为应用层只读状态字段，避免 UI/验收端解析 notes 文本。
fn map_accelerator_policy(
    policy: taovm_restore::state::AcceleratorPolicy,
) -> RestoreAcceleratorPolicy {
    match policy {
        taovm_restore::state::AcceleratorPolicy::Whpx => RestoreAcceleratorPolicy::Whpx,
        taovm_restore::state::AcceleratorPolicy::TcgCompatibility => {
            RestoreAcceleratorPolicy::TcgCompatibility
        }
    }
}

/// 把 P09 串口进度转成应用层进度记录：负百分比保留为未知（不显示假 0%），
/// 已知步骤映射为简短中文放到 detail，未知新步骤安全回退到阶段标签；等待用户
/// 与失败信息也使用稳定中文，不把内部 Debug 文本直接写进实际记录。
fn restore_progress_from_serial(
    phase: RestoreInstallPhase,
    serial: &taovm_restore::serial::SerialProgress,
) -> RestoreInstallProgress {
    let detail = serial
        .step
        .as_deref()
        .and_then(RestoreInstallProgress::serial_step_label)
        .unwrap_or_else(|| phase.label());
    let mut value =
        RestoreInstallProgress::new(phase, detail).with_serial(serial.percent, serial.step.clone());
    if serial.phase_key == "waiting_for_user" {
        value.detail =
            "设置助理已出现；可打开桌面窗口通过 QMP 单帧查看/操作（关闭窗口不停止虚拟机），也可停止任务"
                .to_owned();
    } else if let Some(failure) = serial.failure.as_ref() {
        value.detail = serial_failure_detail(failure);
    }
    value
}

/// 把串口失败类别转成可读中文并标出能否重试；完整细节仍留在 serial.log，
/// 避免界面和验收记录出现原始 Rust Debug 结构或被误读成自动重试。
fn serial_failure_detail(failure: &taovm_restore::serial::SerialFailure) -> String {
    let message = match failure.kind {
        SerialFailureKind::TransferIncomplete => "恢复传输未完成；保留介质与系统盘，可在确认后重试",
        SerialFailureKind::FdrDenied => "Apple 设备授权被拒绝（FDR）；本次恢复不能继续",
        SerialFailureKind::InstallRefused => "Apple 恢复服务拒绝了本次恢复请求；请查看串口日志",
        SerialFailureKind::FirmwareFatal => "固件报告致命错误；请查看串口日志",
        SerialFailureKind::Unknown => "串口报告安装异常；请查看串口日志",
    };
    if failure.retryable {
        format!("{message}（可重试）")
    } else {
        format!("{message}（不可重试）")
    }
}

/// 把 `Reconciliation` 映射成不含内部路径/类型名的显示事实。
fn reconcile_kind(reconciliation: &Reconciliation) -> (RestoreReconciliationKind, String) {
    match reconciliation {
        Reconciliation::Idle {
            stage, media_ready, ..
        } => (
            RestoreReconciliationKind::Idle,
            format!(
                "无活动进程；阶段 {}，介质{}",
                stage.as_str(),
                if *media_ready {
                    "已制作"
                } else {
                    "未制作"
                }
            ),
        ),
        Reconciliation::Launching { phase, .. } => (
            RestoreReconciliationKind::Launching,
            format!("{phase} 启动许可已持久化但未确认；无法证明子进程是否存在，不会自动再次启动"),
        ),
        Reconciliation::OrphanRunning { phase, pid, .. } => (
            RestoreReconciliationKind::OrphanRunning,
            format!(
                "{phase} 有进程（PID {pid}）仍在运行；原始句柄已丢失，不能安全重连或按 PID 终止"
            ),
        ),
        Reconciliation::ProcessGone {
            phase,
            decision,
            percent,
            ..
        } => {
            let progress = if *percent < 0 {
                "未知".to_owned()
            } else {
                format!("{percent}%")
            };
            (
                RestoreReconciliationKind::ProcessGone,
                format!(
                    "{phase} 原进程已退出（串口进度 {progress}）；状态机结论 {decision:?}，退出码未由原始句柄提供"
                ),
            )
        }
        Reconciliation::Unknown { stage, message } => (
            RestoreReconciliationKind::Unknown,
            format!("阶段 {} 的进程身份无法确认：{message}", stage.as_str()),
        ),
    }
}

/// 从持久化进程状态提取“无法证明的启动许可”。使用实际启动阶段，避免首帧
/// 改变展示阶段后错报许可；已证明仍在运行的进程不能通过此入口放弃。
fn pending_launch(record: &InstallRecord, detail: &str) -> Option<RestorePendingLaunch> {
    let (phase, process) = if let Some(restore) = record.restore.as_ref()
        && restore.process.is_active()
    {
        (RestoreInstallPhase::Restore, &restore.process)
    } else if let Some(post) = record.post_install.as_ref()
        && post.process.is_active()
    {
        let phase = if post.launch_phase == Some(LaunchPhase::FirstBoot)
            || (post.launch_phase.is_none() && post.stage == Stage::FirstBoot)
        {
            RestoreInstallPhase::FirstBoot
        } else {
            RestoreInstallPhase::SetupAssistant
        };
        (phase, &post.process)
    } else {
        return None;
    };
    let (permit_id, can_abandon) = match process {
        taovm_restore::state::ProcessState::Launching { permit_id, .. } => (*permit_id, true),
        taovm_restore::state::ProcessState::Running {
            permit_id,
            process_start_time: None,
            ..
        } => (*permit_id, true),
        _ => return None,
    };
    Some(RestorePendingLaunch {
        permit_id: permit_id.hyphenated().to_string(),
        phase,
        reason: detail.to_owned(),
        can_abandon,
    })
}

/// 从一条持久化记录提取可证明的进程归属。只有活动 Running 且记录了启动时间
/// 才构成证据；Launching/Exited/缺失启动时间都不算。
fn known_owner_from_record(record: &InstallRecord) -> Option<taovm_install::KnownProcessOwner> {
    let process = if let Some(restore) = record.restore.as_ref()
        && restore.process.is_active()
    {
        Some(&restore.process)
    } else if let Some(post) = record.post_install.as_ref()
        && post.process.is_active()
    {
        Some(&post.process)
    } else {
        None
    };
    let taovm_restore::state::ProcessState::Running {
        pid,
        process_start_time: Some(start_time),
        ..
    } = process?
    else {
        return None;
    };
    Some(taovm_install::KnownProcessOwner {
        pid: *pid,
        start_time: *start_time,
        runtime_image: record
            .source
            .runtime_dir
            .join(taovm_restore::runtime::QEMU_SYSTEM),
    })
}

/// 用户显式放弃无法证明的启动许可。
///
/// 只在用户勾选确认、机器/模式/准备修订/permit 与当前记录一致、且系统进程表
/// 中没有该运行时 QEMU 时写回退出；不生成 permit、不删除介质。
impl ManagerBackend {
    pub(crate) fn abandon_restore_launch(
        &self,
        request: RestoreLaunchAbandonRequest,
        cancel: &CancelToken,
    ) -> Result<RestoreInstallStatus, ServiceError> {
        cancel.check()?;
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallAuthorizationRequired,
                "放弃未确认启动需要用户明确确认真实系统中没有该运行时的 QEMU",
            )
            .with_hint("先检查任务管理器/进程列表；本操作只写回退出状态，不删除文件"));
        }
        let _machine = self.service.get_machine(request.machine_id)?;
        self.ensure_no_install_session(request.machine_id, "放弃未确认启动")?;
        let machine_dir = self
            .store
            .data_root()
            .machine_dir(request.machine_id)
            .map_err(ServiceError::from)?;
        let (record, _layout) = self.read_install_record(&machine_dir)?;
        let persisted_mode = if record.resources.development_restore {
            RestoreMode::Development
        } else {
            RestoreMode::Standard
        };
        if persisted_mode != request.mode {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "恢复模式与持久化准备不一致",
            )
            .with_hint("刷新恢复状态后按当前模式重新确认"));
        }
        if record.revision != request.preparation_revision {
            return Err(ServiceError::new(
                ServiceErrorCode::StaleRevision,
                "恢复记录已更新，旧页面的放弃确认不再有效",
            )
            .with_hint("刷新恢复状态并检查新的启动许可"));
        }
        let Some(pending) = pending_launch(&record, "用户请求放弃未确认启动") else {
            return Err(ServiceError::new(
                ServiceErrorCode::RestoreInstallBlocked,
                "当前记录没有可安全放弃的未确认启动",
            )
            .with_hint("已证明仍在运行的进程必须等待/关闭；不要按 PID 终止"));
        };
        if pending.permit_id != request.permit_id {
            return Err(ServiceError::new(
                ServiceErrorCode::StaleRevision,
                "启动许可已变化，旧页面的确认不再有效",
            )
            .with_hint("刷新恢复状态后重新确认"));
        }
        let runtime_dir = record.source.runtime_dir.clone();
        ensure_real_runtime_dir(&runtime_dir)?;
        let qemu = runtime_dir.join(taovm_restore::runtime::QEMU_SYSTEM);
        let known_other = self.known_other_processes(request.machine_id);
        taovm_install::abandon_unreconciled_launch(
            &machine_dir,
            &request.permit_id,
            &qemu,
            &known_other,
        )
        .map_err(|error| map_restore_error(error, ServiceErrorCode::RestoreInstallBlocked))?;
        self.restore_install_status(request.machine_id)
    }

    /// 收集其他机器已持久化的运行会话身份：PID + 启动时间 + 已知运行时映像。
    /// 只读状态文件，不查命令行、不操作进程；读取失败的机器不会提供归属证据，
    /// 因而候选进程会 fail closed。
    fn known_other_processes(&self, current: MachineId) -> Vec<taovm_install::KnownProcessOwner> {
        // 已移除但尚未永久删除的机器也可能保留运行许可；进程归属核对必须把
        // 它们算入“其它机器”，不能因为从工作台列表隐藏就漏掉。
        let Ok(list) = self.service.list_all_machines_report() else {
            return Vec::new();
        };
        let mut owners = Vec::new();
        for machine in list.machines {
            if machine.id() == current {
                continue;
            }
            let Ok(machine_dir) = self.store.data_root().machine_dir(machine.id()) else {
                continue;
            };
            let Ok(Some(read)) = taovm_restore::store::read_prepared_state(&machine_dir) else {
                continue;
            };
            let record = read.record;
            if let Some(owner) = known_owner_from_record(&record) {
                owners.push(owner);
            }
        }
        owners
    }
}

/// 重试确认必须逐项匹配：机器、模式、准备修订、阶段、尝试号。任何一项不同
/// 都说明页面或状态已过期，不能把旧确认重放成新的擦写。
fn retry_confirmation_matches(
    record: &InstallRecord,
    mode: RestoreMode,
    offer: RestoreRetryOffer,
    confirmation: &RestoreRetryConfirmation,
) -> bool {
    confirmation.machine_id == MachineId::from_uuid(record.machine_id)
        && confirmation.mode == mode
        && confirmation.preparation_revision == record.revision
        && confirmation.phase == offer.phase
        && confirmation.next_attempt == offer.next_attempt
}

/// 从持久化记录与下一步动作算出唯一的重试提议；没有重试动作时返回 None。
fn retry_offer(record: &InstallRecord, action: &NextAction) -> Option<RestoreRetryOffer> {
    match action {
        NextAction::RetryRestore => Some(RestoreRetryOffer {
            phase: RestoreInstallPhase::Restore,
            next_attempt: record
                .restore
                .as_ref()
                .map_or(1, |restore| restore.attempt.saturating_add(1)),
            preparation_revision: record.revision,
        }),
        NextAction::RetryFirstBoot => Some(RestoreRetryOffer {
            phase: RestoreInstallPhase::FirstBoot,
            next_attempt: record.post_install.as_ref()?.attempt.checked_add(1)?,
            preparation_revision: record.revision,
        }),
        NextAction::RetrySetupAssistant => Some(RestoreRetryOffer {
            phase: RestoreInstallPhase::SetupAssistant,
            next_attempt: record.post_install.as_ref()?.attempt.checked_add(1)?,
            preparation_revision: record.revision,
        }),
        _ => None,
    }
}

/// 普通开始动作由状态机给出。终态、用户处理及对账动作没有提交阶段。
fn start_phase(action: &NextAction) -> Option<RestoreInstallPhase> {
    match action {
        NextAction::BuildMedia { .. } | NextAction::LaunchRestore => {
            Some(RestoreInstallPhase::Restore)
        }
        NextAction::LaunchFirstBoot => Some(RestoreInstallPhase::FirstBoot),
        NextAction::LaunchSetupAssistant => Some(RestoreInstallPhase::SetupAssistant),
        _ => None,
    }
}

/// 核对锁内的阶段、原盘恢复证据、修订与尝试号。任何重试都在制作介质之前验证。
fn checked_launch_offer(
    record: &InstallRecord,
    action: &NextAction,
    request: &RestoreInstallRequest,
) -> Result<Option<RestoreRetryOffer>, ServiceError> {
    let offer = retry_offer(record, action);
    let current_phase = offer
        .map(|offer| offer.phase)
        .or_else(|| start_phase(action));
    if let Some(target) = request.post_install
        && (!target.phase.is_post_install()
            || record.machine_id != request.machine_id.as_uuid()
            || current_phase != Some(target.phase)
            || record
                .restored_post_install_phase()
                .map(launch_phase_to_install)
                != Some(target.phase)
            || record.revision != target.preparation_revision
            || offer.is_some() != request.retry.is_some())
    {
        return Err(ServiceError::new(
            ServiceErrorCode::RestoreInstallBlocked,
            "安装后启动目标已变化或缺少恢复完成证据",
        )
        .with_hint("刷新状态后重新选择首次启动或设置助理"));
    }
    if let Some(confirmation) = request.retry.as_ref()
        && !offer.is_some_and(|offer| {
            *confirmation == offer.confirmation(request.machine_id, request.mode)
                && retry_confirmation_matches(record, request.mode, offer, confirmation)
        })
    {
        return Err(ServiceError::new(
            ServiceErrorCode::RestoreInstallBlocked,
            "重试确认与当前机器、模式、修订、阶段或尝试号不一致",
        )
        .with_hint("刷新恢复状态后重新确认当前尝试"));
    }
    if current_phase.is_none() && !matches!(action, NextAction::Done { .. }) {
        return Err(ServiceError::new(
            ServiceErrorCode::RestoreInstallBlocked,
            install_next_action_text(record, action),
        ));
    }
    Ok(offer)
}

/// 以持久化的次数解释阻断并保留原有错误，避免超限显示为可重试。
pub(crate) fn install_next_action_text(record: &InstallRecord, action: &NextAction) -> String {
    if matches!(action, NextAction::NeedsUserDecision { .. })
        && record.launch_attempt_limit_reached()
    {
        return match &record.last_error {
            Some(diagnostic) => format!(
                "已达本阶段尝试上限。请检查保留的系统盘和日志。{}",
                terminal_diagnostic_text(diagnostic)
            ),
            None => "已达本阶段尝试上限。请检查保留的系统盘和日志。".to_owned(),
        };
    }
    if record.stage == Stage::Failed
        && matches!(
            action,
            NextAction::RetryFirstBoot | NextAction::RetrySetupAssistant
        )
    {
        return "固件启动失败。请修复启动配置后，使用原系统盘重试当前阶段。".to_owned();
    }
    if record.can_resume_interrupted_post_install() {
        match action {
            NextAction::RetryFirstBoot => return "首次启动已停止。可使用原系统盘继续。".to_owned(),
            NextAction::RetrySetupAssistant => {
                return "设置已中断。可使用原系统盘继续。".to_owned();
            }
            _ => {}
        }
    }
    next_action_text(action)
}

/// 组装结果；所有字段来自持久化记录与本次监督报告。
fn result_from_state(
    install: &PreparedInstall,
    media_built: bool,
    retry_required: bool,
    cancelled: bool,
    fault: Option<String>,
    phases: Vec<RestorePhaseSummary>,
) -> RestoreInstallResult {
    let record = install.record();
    let action = install.next_action().ok();
    let fault = terminal_fault(record.stage, record.last_error.as_ref(), fault);
    RestoreInstallResult {
        machine_id: MachineId::from_uuid(record.machine_id),
        stage: record.stage.as_str().to_owned(),
        stage_label: stage_label(record.stage).to_owned(),
        next_action: action
            .as_ref()
            .map(|action| install_next_action_text(record, action))
            .unwrap_or_else(|| "无法计算下一步；请重新读取安装状态".to_owned()),
        installation_label: installation_label(record),
        media_built,
        retry_required,
        retry: action
            .as_ref()
            .and_then(|action| retry_offer(record, action)),
        cancelled,
        fault,
        phases,
        notes: vec![
            "介质已制作或恢复阶段已到达都仍不代表系统安装成功；只有状态机的桌面/登录证据才是 Ready"
                .to_owned(),
        ],
    }
}

/// 终态失败必须带回持久化诊断；监督故障只在没有更具体的终态原因时使用。
fn terminal_fault(
    stage: Stage,
    diagnostic: Option<&taovm_restore::error::Diagnostic>,
    supervision_fault: Option<String>,
) -> Option<String> {
    if matches!(stage, Stage::Failed | Stage::Blocked) {
        Some(
            diagnostic
                .map(terminal_diagnostic_text)
                .or(supervision_fault)
                .unwrap_or_else(|| "恢复失败或被阻止；请查看恢复状态".to_owned()),
        )
    } else {
        supervision_fault
    }
}

/// 活动记录以最终阶段为准；即使监督器没有独立 fault，失败终态也不能记为成功。
pub(crate) fn restore_install_activity(
    result: &RestoreInstallResult,
) -> (ActivityKind, Option<&'static str>) {
    if matches!(result.stage.as_str(), "failed" | "blocked") {
        (ActivityKind::InstallFailed, Some("STATE_FAILED"))
    } else if result.cancelled {
        (ActivityKind::InstallCancelled, None)
    } else if result.fault.is_some() {
        (ActivityKind::InstallFailed, Some("FAULT"))
    } else if result.retry_required {
        (ActivityKind::InstallFailed, Some("RETRY_REQUIRED"))
    } else {
        (ActivityKind::InstallFinished, None)
    }
}

/// 准备、执行结果与概览共用系统状态文案。只有 Ready 显示安装就绪。
pub(crate) fn installation_label(record: &InstallRecord) -> String {
    if record.stage.is_terminal_success() {
        "已安装就绪".to_owned()
    } else if record.restored_post_install_phase().is_some() {
        "系统已恢复，待完成首次设置".to_owned()
    } else if record.media.is_some() {
        "系统恢复尚未完成".to_owned()
    } else {
        "系统尚未恢复".to_owned()
    }
}

/// 监督阶段编码映射；未知值不回退到“恢复完成”。
const fn observed_phase_to_install(code: u8) -> RestoreInstallPhase {
    match ObservedPhase::from_code(code) {
        ObservedPhase::Restore | ObservedPhase::Unknown => RestoreInstallPhase::Restore,
        ObservedPhase::FirstBoot => RestoreInstallPhase::FirstBoot,
        ObservedPhase::SetupAssistant => RestoreInstallPhase::SetupAssistant,
    }
}

/// 应用层恢复模式映射到适配器；没有默认推荐。
const fn install_mode(mode: RestoreMode) -> InstallRestoreMode {
    match mode {
        RestoreMode::Development => InstallRestoreMode::Development,
        RestoreMode::Standard => InstallRestoreMode::Standard,
    }
}

/// 重试阶段映射到 P09 启动阶段；介质阶段不允许作为重试授权。
const fn launch_phase(phase: RestoreInstallPhase) -> LaunchPhase {
    match phase {
        RestoreInstallPhase::Restore => LaunchPhase::Restore,
        RestoreInstallPhase::FirstBoot => LaunchPhase::FirstBoot,
        RestoreInstallPhase::SetupAssistant => LaunchPhase::SetupAssistant,
        // 介质阶段没有破坏性重试；映射到 Restore 会在 P09 尝试号核对时被拒绝，
        // 而不是静默执行错误阶段。
        RestoreInstallPhase::VerifyingIpsw
        | RestoreInstallPhase::CheckingRuntime
        | RestoreInstallPhase::BuildingMedia => LaunchPhase::Restore,
    }
}

/// 非 macOS 家族读取 P09 安装/恢复状态的统一拒绝。
///
/// 为什么不返回“尚未接入”状态：P20c 起 Linux x86_64 的安装执行已经接入，只是
/// 入口不同（Ubuntu 卡片）；把它描述成“未实现”会让 CLI/MCP 给出错误结论。
/// Windows 与 Linux ARM64 确实尚未接入，但同一处拒绝仍需说明去哪里看。
pub(crate) fn macos_only_status_error(family: taovm_domain::GuestFamily) -> ServiceError {
    let hint = match family {
        taovm_domain::GuestFamily::Linux => {
            "Ubuntu 安装与试用在概览的安装卡片里；这里只读取 macOS 恢复状态"
        }
        taovm_domain::GuestFamily::Windows => {
            "Windows 11 只在概览提供只读预检与建机配置；缺少经核验的 UEFI/Secure Boot/TPM 2.0 组件，仅保存配置不等于可安装"
        }
        _ => "该系统的安装执行尚未接入；请在概览里查看可用入口",
    };
    ServiceError::new(
        ServiceErrorCode::RestorePreflightFailed,
        format!(
            "安装与恢复状态只适用于 macOS ARM64；当前是 {}",
            family.label()
        ),
    )
    .with_hint(hint)
}

/// 监督报告阶段反向映射；仅三个运行阶段会出现在报告里。
const fn launch_phase_to_install(phase: LaunchPhase) -> RestoreInstallPhase {
    match phase {
        LaunchPhase::Restore => RestoreInstallPhase::Restore,
        LaunchPhase::FirstBoot => RestoreInstallPhase::FirstBoot,
        LaunchPhase::SetupAssistant => RestoreInstallPhase::SetupAssistant,
    }
}

/// 短哈希只用于界面提示；完整值留在持久化回执/证据 JSON。
fn short_hash(hash: &str) -> String {
    if hash.len() > 12 {
        format!("{}…{}", &hash[..6], &hash[hash.len() - 6..])
    } else {
        hash.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 对账的未知进度是哨兵值，不能作为负百分比展示。
    #[test]
    fn p09_review_reconcile_unknown_percent_is_not_displayed_as_negative() {
        let value = Reconciliation::ProcessGone {
            phase: "restore".to_owned(),
            decision: taovm_restore::state::ExitDecision::RetryAvailable {
                phase: LaunchPhase::Restore,
            },
            serial_bytes: 123,
            percent: -1,
        };
        let (_, detail) = reconcile_kind(&value);
        assert!(!detail.contains("-1%"), "{detail}");
        assert!(detail.contains("未知"), "{detail}");
    }

    /// 失败状态重开后应保留可操作的 FDR 诊断，而非只显示通用用户决定。
    #[test]
    fn p09_review_failed_next_action_retains_fdr_diagnostic() {
        let diagnostic = taovm_restore::Error::new(
            taovm_restore::ErrorCode::FdrDenied,
            "Apple denied device provisioning",
        )
        .diagnostic;
        let action = NextAction::NeedsUserDecision {
            reason: "stage failed".to_owned(),
            diagnostic: Some(diagnostic),
        };
        let text = next_action_text(&action);
        assert!(text.contains("FDR"), "{text}");
    }

    /// 持久化失败原因和活动级别都应反映 FDR 拒绝，即使监督层没有独立 fault。
    #[test]
    fn p09_review_terminal_failure_keeps_reason_and_failure_activity() {
        let diagnostic =
            taovm_restore::Error::new(taovm_restore::ErrorCode::FdrDenied, "denied").diagnostic;
        assert!(
            terminal_fault(Stage::Failed, Some(&diagnostic), None)
                .unwrap()
                .contains("FDR")
        );
        let result = RestoreInstallResult {
            machine_id: MachineId::from_uuid(uuid::Uuid::new_v4()),
            stage: "failed".to_owned(),
            stage_label: "失败".to_owned(),
            next_action: String::new(),
            installation_label: String::new(),
            media_built: true,
            retry_required: false,
            retry: None,
            cancelled: false,
            fault: None,
            phases: Vec::new(),
            notes: Vec::new(),
        };
        let (kind, code) = restore_install_activity(&result);
        assert_eq!(kind, ActivityKind::InstallFailed);
        assert_eq!(code, Some("STATE_FAILED"));
    }
    use taovm_application::install::InstallConsent;

    /// 介质校验的真实字节进度必须到达观察者，且不能伪装成已启动 VM 或 IPSW。
    #[test]
    fn media_progress_reports_bytes_before_vm_launch() {
        let cell = Arc::new(InstallProgressCell::new(Arc::new(
            taovm_application::install::NoopRestoreInstallObserver,
        )));
        let mut sink = MediaProgressSink(cell.clone());
        sink.on_progress(Progress::new(ProgressPhase::Hashing, 25, Some(100)));
        let observed = cell.snapshot();
        assert_eq!(observed.phase, RestoreInstallPhase::CheckingRuntime);
        assert!(!observed.phase.runs_vm());
        assert_eq!(observed.processed_bytes, Some(25));
        assert_eq!(observed.total_bytes, Some(100));
        assert_eq!(observed.percent, None);
        assert_eq!(observed.detail, "正在校验安装介质");
    }

    /// 阶段原子映射必须可逆；未知值不能显示成“恢复完成”。
    #[test]
    fn phase_codes_round_trip() {
        for phase in [
            RestoreInstallPhase::VerifyingIpsw,
            RestoreInstallPhase::CheckingRuntime,
            RestoreInstallPhase::BuildingMedia,
            RestoreInstallPhase::Restore,
            RestoreInstallPhase::FirstBoot,
            RestoreInstallPhase::SetupAssistant,
        ] {
            assert_eq!(phase_from_code(phase_code(phase)), phase);
        }
        assert_eq!(phase_from_code(255), RestoreInstallPhase::CheckingRuntime);
    }

    /// 不分配真实资源的记录，用于验证管理器的状态与请求门禁。
    fn example_install_record() -> InstallRecord {
        let id = MachineId::new_v4().as_uuid();
        InstallRecord::new(
            id,
            "测试".to_owned(),
            Timestamp::from_unix_ms(0),
            taovm_restore::state::SourcePaths {
                runtime_dir: PathBuf::from("C:/runtime"),
                ipsw_path: PathBuf::from("C:/image.ipsw"),
            },
            taovm_restore::runtime::RuntimeIdentity {
                kind: "stambha-hosted".to_owned(),
                commit: "stambha-arm64-preview.3".to_owned(),
                full_commit: None,
                api: "0.1.0".to_owned(),
                manifest_sha256: "a".repeat(64),
                qemu_version: None,
                channel: None,
                origin: None,
                publisher: None,
                capabilities: Vec::new(),
                files: std::collections::BTreeMap::new(),
                full_manifest_verified: true,
                manifest_file_count: None,
                manifest_hash_count: 0,
            },
            taovm_restore::image::IpswIdentity {
                path: PathBuf::from("C:/image.ipsw"),
                bytes: 1,
                modified_unix_ms: None,
                platform: "macOS".to_owned(),
                product_version: "27.2.1".to_owned(),
                product_build: "26B131".to_owned(),
                display_name: "macOS".to_owned(),
                models: vec!["VirtualMac2,1".to_owned()],
                architectures: vec!["arm64".to_owned()],
                manifest_entry: "BuildManifest.plist".to_owned(),
                manifest_sha256: "b".repeat(64),
                manifest_bytes: 1,
                archive_entries: 1,
                warnings: Vec::new(),
                verified_content_sha256: Some("c".repeat(64)),
            },
            taovm_restore::state::ResourcePlan {
                cpus: 4,
                memory_mib: 16_384,
                disk_gib: 100,
                expected_build: "26B131".to_owned(),
                development_restore: true,
            },
            taovm_restore::p04::P04BindingRecord {
                machine_id: id,
                revision: 1,
                display_name: "测试".to_owned(),
                cpus: 4,
                memory_mib: 16_384,
                disk_gib: 100,
                guest_family: "macos".to_owned(),
                guest_arch: "aarch64".to_owned(),
                marker_sha256: "d".repeat(64),
                projection_sha256: "e".repeat(64),
                operations_empty: true,
                image: None,
            },
        )
    }

    /// 重试提议必须绑定阶段和下一次尝试号；普通启动动作不产生提议。
    #[test]
    fn retry_offer_uses_persisted_attempt() {
        let mut record = example_install_record();
        record.restore = Some(taovm_restore::state::RestoreAttempt {
            attempt: 2,
            started_at: Timestamp::from_unix_ms(0),
            last_serial_growth_at: Timestamp::from_unix_ms(0),
            progress_watch: Default::default(),
            log_offset: 0,
            wrote_any: true,
            development_restore: true,
            process: taovm_restore::state::ProcessState::NotStarted,
            completion: taovm_restore::state::CompletionEvidence::default(),
            last_progress: None,
            user_stopped: false,
            retry_pending: true,
            last_error: None,
            qemu_args_sha256: None,
            qmp_socket: None,
            port_forwards: Vec::new(),
            port_check_passed: false,
        });
        let offer = retry_offer(&record, &NextAction::RetryRestore).expect("offer");
        assert_eq!(offer.phase, RestoreInstallPhase::Restore);
        assert_eq!(offer.next_attempt, 3);
        assert!(retry_offer(&record, &NextAction::LaunchRestore).is_none());

        record.restore.as_mut().expect("restore").process =
            taovm_restore::state::ProcessState::Running {
                permit_id: MachineId::new_v4().as_uuid(),
                pid: 77,
                started_at: Timestamp::from_unix_ms(0),
                process_start_time: Some(11),
            };
        let owner = known_owner_from_record(&record).expect("owner");
        assert_eq!(owner.pid, 77);
        assert_eq!(owner.start_time, 11);
        assert!(
            owner
                .runtime_image
                .ends_with(taovm_restore::runtime::QEMU_SYSTEM)
        );

        let confirmation = offer.confirmation(
            MachineId::from_uuid(record.machine_id),
            RestoreMode::Development,
        );
        assert!(retry_confirmation_matches(
            &record,
            RestoreMode::Development,
            offer,
            &confirmation
        ));
        // 旧页面沿用新次数：尝试号/修订任一不同都必须拒绝。
        let mut stale = confirmation;
        stale.next_attempt = 4;
        assert!(!retry_confirmation_matches(
            &record,
            RestoreMode::Development,
            offer,
            &stale
        ));
        let mut other_revision = confirmation;
        other_revision.preparation_revision = record.revision.saturating_add(1);
        assert!(!retry_confirmation_matches(
            &record,
            RestoreMode::Development,
            offer,
            &other_revision
        ));
    }

    /// 介质阶段仍需完成恢复。只有 Ready 可报告系统就绪。
    #[test]
    fn media_ready_is_not_installed() {
        let mut record = example_install_record();
        record.stage = Stage::MediaReady;
        assert_ne!(installation_label(&record), "已安装就绪");
        record.stage = Stage::Ready;
        assert_eq!(installation_label(&record), "已安装就绪");
    }

    /// 使用无介质授权的安装后请求绝不能进入恢复或校验后误制作新介质。
    #[test]
    fn post_install_target_cannot_fall_back_to_restore() {
        use taovm_application::RestorePostInstallTarget;
        let record = example_install_record();
        for phase in [
            RestoreInstallPhase::FirstBoot,
            RestoreInstallPhase::SetupAssistant,
        ] {
            let request = RestoreInstallRequest::continue_post_install(
                MachineId::from_uuid(record.machine_id),
                RestoreMode::Development,
                RestorePostInstallTarget {
                    phase,
                    preparation_revision: record.revision,
                },
                None,
            );
            assert!(!request.consent.all_confirmed());
            for action in [
                NextAction::BuildMedia {
                    command: taovm_restore::command::ProcessCommand {
                        program: PathBuf::from("synthetic"),
                        args: Vec::new(),
                        cwd: PathBuf::new(),
                        path_prepend: Vec::new(),
                        env: Default::default(),
                        stdout_path: None,
                        stderr_path: None,
                        timeout_ms: 1,
                    },
                    receipt_path: PathBuf::new(),
                },
                NextAction::LaunchRestore,
                NextAction::RetryRestore,
                NextAction::LaunchFirstBoot,
                NextAction::LaunchSetupAssistant,
            ] {
                assert_eq!(
                    checked_launch_offer(&record, &action, &request)
                        .unwrap_err()
                        .code(),
                    ServiceErrorCode::RestoreInstallBlocked
                );
            }
        }
    }

    /// 三项确认全部为 true 才允许通过应用层前置检查；该测试不触碰磁盘。
    #[test]
    fn consent_gate_is_explicit() {
        assert!(!InstallConsent::new(true, true, false).all_confirmed());
        assert!(InstallConsent::new(true, true, true).all_confirmed());
    }

    /// 串口进度进入实际记录时：未知百分比保持 None、已知步骤是中文活动，
    /// 未知步骤安全回退到阶段标签，失败信息为中文且标注能否重试。
    #[test]
    fn serial_progress_records_human_activity_without_fake_percent() {
        let mut serial = taovm_restore::serial::SerialProgress::new(
            taovm_restore::serial::SerialMode::Restore {
                development_restore: true,
            },
        );
        serial.percent = -1;
        serial.step = Some("prepare_for_system_image".to_owned());
        let progress = restore_progress_from_serial(RestoreInstallPhase::Restore, &serial);
        assert_eq!(progress.percent, None);
        assert_eq!(progress.detail, "正在准备系统镜像写入");
        assert_eq!(progress.step.as_deref(), Some("prepare_for_system_image"));
        assert_eq!(progress.activity_label(), "正在准备系统镜像写入");

        serial.step = Some("future_unknown_step".to_owned());
        let unknown = restore_progress_from_serial(RestoreInstallPhase::Restore, &serial);
        assert_eq!(unknown.percent, None);
        assert_eq!(unknown.detail, RestoreInstallPhase::Restore.label());
        assert_eq!(unknown.step.as_deref(), Some("future_unknown_step"));
        assert_eq!(
            unknown.activity_label(),
            RestoreInstallPhase::Restore.label()
        );

        serial.step = Some("fdr_recover".to_owned());
        serial.failure = Some(taovm_restore::serial::SerialFailure {
            kind: SerialFailureKind::TransferIncomplete,
            message: "ignored".to_owned(),
            retryable: true,
            amr_error: None,
            checkpoint_failure: None,
        });
        let failed = restore_progress_from_serial(RestoreInstallPhase::Restore, &serial);
        assert!(failed.detail.contains("可重试"));
        assert!(!failed.detail.contains("SerialFailure"));
    }
}
