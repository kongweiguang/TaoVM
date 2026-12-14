// @author kongweiguang

//! 快照页（P21b）的视图状态与动作。
//!
//! 这一层只做四件事：把应用层的只读事实放进取景器、把点击转成真实用例调用、
//! 把阶段/阻断码翻成稳定中文、把正在跑的任务与取消令牌绑定。它不判断“能不能
//! 拍快照”——那由应用层的 `evaluate_quiescence` 决定，界面只显示阻断原因，不
//! 提供绕过入口。
//!
//! 约束：
//! - 所有磁盘 I/O 都在 GPUI 后台执行器上，界面线程只读进度快照。
//! - 取消只设置共享取消令牌；已写入的未完成快照由适配器保留，供用户显式重试。
//! - 本页不提供恢复/删除/克隆入口；这些属于后续阶段。

use ::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement as _, Styled as _, Window, div, px,
};
use gpui_kit::component::{ActiveTheme as _, input::InputState};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, AtomicU64, Ordering},
};
use std::time::Duration;
use taovm_application::{
    CancelToken, ServiceError, SnapshotCloneObserver, SnapshotCloneProgress, SnapshotCloneReport,
    SnapshotCloneRequest, SnapshotCloneStatus, SnapshotCreateRequest, SnapshotDeleteReport,
    SnapshotDeleteRequest, SnapshotEntry, SnapshotLibrary, SnapshotObservation, SnapshotObserver,
    SnapshotOrigin, SnapshotPhase, SnapshotProgress, SnapshotReadiness, SnapshotRestoreReport,
    SnapshotRestoreRequest, SnapshotRestoreStatus, SnapshotTaskStatus, SnapshotVerifyReport,
};
use taovm_domain::{MachineId, SnapshotId};

use super::{ToastKind, Workbench};
use crate::error::UiError;

/// 阶段编码；只在这个视图内部使用，不参与持久化。
const fn phase_code(phase: SnapshotPhase) -> u8 {
    match phase {
        SnapshotPhase::Preparing => 1,
        SnapshotPhase::Planning => 2,
        SnapshotPhase::Copying => 3,
        SnapshotPhase::Verifying => 4,
        SnapshotPhase::Publishing => 5,
    }
}

/// 反向映射；未知值按“核对来源”处理，不显示一个不存在的阶段。
const fn phase_from_code(code: u8) -> SnapshotPhase {
    match code {
        2 => SnapshotPhase::Planning,
        3 => SnapshotPhase::Copying,
        4 => SnapshotPhase::Verifying,
        5 => SnapshotPhase::Publishing,
        _ => SnapshotPhase::Preparing,
    }
}

/// 后台任务与视图共享的进度快照。
///
/// 为什么用无锁单元而不是消息通道：界面每帧都可能读一次进度，而观察者每秒会被
/// 调用很多次；一次原子写就够了，排队消息反而会积压。
#[derive(Default)]
pub(super) struct SnapshotProgressCell {
    phase: AtomicU8,
    done: AtomicU64,
    total: AtomicU64,
    written: AtomicU64,
}

impl SnapshotObserver for SnapshotProgressCell {
    /// 只写四个原子量，不做 I/O、不加锁。
    fn observe(&self, progress: SnapshotProgress) {
        self.phase
            .store(phase_code(progress.phase), Ordering::Relaxed);
        self.done.store(progress.bytes_done, Ordering::Relaxed);
        self.total.store(progress.bytes_total, Ordering::Relaxed);
        self.written
            .store(progress.written_bytes, Ordering::Relaxed);
    }
}

impl SnapshotCloneObserver for SnapshotProgressCell {
    /// 克隆进度复用同一组原子量；界面只显示一套阶段/字节。
    fn observe(&self, progress: SnapshotCloneProgress) {
        <Self as SnapshotObserver>::observe(
            self,
            SnapshotProgress {
                phase: progress.phase,
                bytes_done: progress.bytes_done,
                bytes_total: progress.bytes_total,
                written_bytes: progress.written_bytes,
            },
        );
    }
}

impl SnapshotProgressCell {
    /// 当前进度；界面只在有任务时调用。
    fn snapshot(&self) -> SnapshotProgress {
        SnapshotProgress {
            phase: phase_from_code(self.phase.load(Ordering::Relaxed)),
            bytes_done: self.done.load(Ordering::Relaxed),
            bytes_total: self.total.load(Ordering::Relaxed),
            written_bytes: self.written.load(Ordering::Relaxed),
        }
    }
}

/// 正在进行的任务类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SnapshotTaskKind {
    /// 新建或重试一个快照。
    Create,
    /// 重新校验一个已完成快照。
    Verify,
    /// 从已核验快照克隆成新机器。
    Clone,
    /// 把已核验停机快照就地恢复到本机。
    Restore,
    /// 删除一份本机快照。
    Delete,
}

impl SnapshotTaskKind {
    /// 界面文案；与进度阶段区分，表示“用户做了什么”。
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Create => "创建快照",
            Self::Verify => "校验快照",
            Self::Clone => "克隆虚拟机",
            Self::Restore => "恢复快照",
            Self::Delete => "删除快照",
        }
    }
}

/// 正在进行的任务：取消令牌 + 进度。
pub(super) struct SnapshotTask {
    kind: SnapshotTaskKind,
    cancel: CancelToken,
    progress: Arc<SnapshotProgressCell>,
}

/// 快照页取景器。
#[derive(Default)]
pub(super) struct SnapshotsPanel {
    machine: Option<MachineId>,
    pub(super) readiness: Option<SnapshotReadiness>,
    pub(super) library: Option<SnapshotLibrary>,
    pub(super) loading: bool,
    /// 是否已经为这台机器发起过自动读取。
    ///
    /// 为什么需要：页面在渲染路径上触发读取，如果读取一直失败（例如机器记录损坏），
    /// 只靠 `library.is_none()` 会导致每次重绘都重发一次请求。失败后只靠“刷新”
    /// 或重新选中机器重试。
    attempted: bool,
    generation: u64,
    pub(super) error: Option<UiError>,
    /// 创建/校验只用一条任务线：同一页面不允许并行两个动作。
    task: Option<SnapshotTask>,
    /// 控制通道受理的后台任务（只读展示 + 用户取消入口）。
    external: Option<SnapshotTaskStatus>,
    /// 最近一次显式校验的失败原因；成功后清空。
    pub(super) verify_error: Option<UiError>,
    /// 目标机器上的持久克隆现场；没有克隆记录时为 `None`。
    pub(super) clone_status: Option<SnapshotCloneStatus>,
    /// 最近一次快照恢复事务的持久状态（含旧盘备份位置/回退结果）。
    pub(super) restore_status: Option<SnapshotRestoreStatus>,
    /// 名称输入框；为空时使用自动名称。
    pub(super) label: Option<Entity<InputState>>,
}

impl SnapshotsPanel {
    /// 创建取景器与名称输入框。输入框随页面存活，切换机器不清空输入内容。
    pub(super) fn new(window: &mut Window, cx: &mut Context<Workbench>) -> Self {
        let label = cx.new(|cx| {
            InputState::new(window, cx).placeholder("可选：快照名称，例如“安装完成基线”")
        });
        Self {
            label: Some(label),
            ..Self::default()
        }
    }

    /// 切换选中机器：丢弃上一台的事实并递增代数，使在飞的响应作废。
    pub(super) fn select_machine(&mut self, id: MachineId) {
        if self.machine == Some(id) {
            return;
        }
        self.machine = Some(id);
        self.readiness = None;
        self.library = None;
        self.attempted = false;
        self.loading = false;
        self.error = None;
        self.verify_error = None;
        self.clone_status = None;
        self.restore_status = None;
        self.external = None;
        self.generation = self.generation.wrapping_add(1);
        // 任务属于上一台机器：切换后不再显示它的进度（它仍会自己结束并写回磁盘）。
        self.task = None;
    }

    /// 开始一次读取并返回代数。
    fn begin(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.loading = true;
        self.attempted = true;
        self.error = None;
        self.generation
    }

    /// 代数仍然匹配时才接受结果。
    fn accepts(&self, generation: u64) -> bool {
        self.generation == generation
    }

    /// 应用一次读取结果；三个事实必须来自同一次刷新，避免页面显示错配的清单。
    ///
    /// 第三个事实是**一次原子读取**得到的
    /// [`SnapshotObservation`](taovm_application::SnapshotObservation)：当前运行与上一条
    /// 终态不能分两次拿，否则可能把两次不同的运行拼在一起。这里只展示“别人
    /// （控制通道）受理的”运行，但读取路径仍与其他调用方相同。
    fn apply(
        &mut self,
        generation: u64,
        readiness: Result<SnapshotReadiness, ServiceError>,
        library: Result<SnapshotLibrary, ServiceError>,
        observation: Result<SnapshotObservation, ServiceError>,
        clone_status: Result<Option<SnapshotCloneStatus>, ServiceError>,
        restore_status: Result<Option<SnapshotRestoreStatus>, ServiceError>,
    ) -> bool {
        if !self.accepts(generation) {
            return false;
        }
        self.loading = false;
        if let Ok(observation) = &observation {
            // 只把**别人受理的**任务放进外部行：本窗口自己在跑的复制已经有进度条。
            self.external = observation
                .running
                .clone()
                .filter(|status| status.origin == SnapshotOrigin::Control);
        }
        if let Ok(status) = clone_status {
            self.clone_status = status;
        }
        if let Ok(status) = restore_status {
            self.restore_status = status;
        }
        match (readiness, library) {
            (Ok(readiness), Ok(library)) => {
                self.readiness = Some(readiness);
                self.library = Some(library);
                true
            }
            (readiness, library) => {
                // 任一读取失败都保留上一次成功的清单：宁可显示旧列表并标注错误，
                // 也不要让页面变成“没有快照”而让用户以为数据丢了。
                self.error = readiness.err().or(library.err()).map(UiError::from);
                false
            }
        }
    }

    /// 外部（控制通道受理）的后台任务；没有时为 `None`。
    pub(super) fn external_task(&self) -> Option<&SnapshotTaskStatus> {
        self.external.as_ref()
    }

    /// 是否有任务在跑。
    pub(super) fn busy(&self) -> bool {
        self.task.is_some()
    }

    /// 当前进度。
    pub(super) fn progress(&self) -> Option<SnapshotProgress> {
        self.task.as_ref().map(|task| task.progress.snapshot())
    }

    /// 当前任务类型（界面用来显示“正在创建/正在校验”）。
    pub(super) fn task_kind(&self) -> Option<SnapshotTaskKind> {
        self.task.as_ref().map(|task| task.kind)
    }

    /// 读取名称输入框的文本。
    fn label_text(&self, cx: &Context<Workbench>) -> String {
        self.label
            .as_ref()
            .map(|input| input.read(cx).value().to_string())
            .unwrap_or_default()
    }
}

impl Workbench {
    /// 快照页的进入点：只在需要时读取一次，不做写操作。
    pub(super) fn ensure_snapshot_status(
        &mut self,
        machine: &taovm_domain::Machine,
        cx: &mut Context<Self>,
    ) {
        self.snapshots.select_machine(machine.id());
        let needs_load = !self.snapshots.attempted && !self.snapshots.loading;
        if needs_load {
            self.request_snapshot_status(machine.id(), cx);
        }
    }

    /// 读取一致性、列表、后台任务、克隆/恢复现场。全部只读，失败都进错误区而不静默丢弃。
    pub(super) fn request_snapshot_status(&mut self, id: MachineId, cx: &mut Context<Self>) {
        // 只读取当前选中的机器：切换机器后旧请求的代次会失效，这里再挡一次，避免
        // 把上一台的清单写进新机器的页面。
        if self.snapshots.machine != Some(id) {
            return;
        }
        let generation = self.snapshots.begin();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let (readiness, library, observation, clone_status, restore_status) = cx
                .background_spawn(async move {
                    (
                        backend.snapshot_readiness(id),
                        backend.snapshot_library(id),
                        backend.snapshot_observation(id),
                        backend.snapshot_clone_status(id),
                        backend.snapshot_restore_status(id),
                    )
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.snapshots.apply(
                    generation,
                    readiness,
                    library,
                    observation,
                    clone_status,
                    restore_status,
                );
                cx.notify();
            });
        })
        .detach();
    }

    /// 取消控制通道受理的后台快照（用户拥有这台机器）。
    ///
    /// 为什么工作台要能做这件事：一键停止 AI 控制不能只停在“阻止新动作”。
    /// 已经受理的整盘复制如果只能等它自己结束，用户就没有真正的停止开关。
    pub(super) fn cancel_external_snapshot(&mut self, cx: &mut Context<Self>) {
        let Some(machine) = self.snapshots.machine else {
            return;
        };
        if self.snapshots.external.is_none() {
            return;
        }
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.snapshot_cancel_run(machine) })
                .await;
            let _ = this.update(cx, |this, cx| {
                match result {
                    Ok(status) => {
                        this.show_toast(
                            format!(
                                "已请求停止后台快照：{}；未完成内容保留可重试",
                                status.phase.label()
                            ),
                            ToastKind::Info,
                            cx,
                        );
                    }
                    Err(error) => {
                        this.snapshots.error = Some(UiError::from(error));
                    }
                }
                this.request_snapshot_status(machine, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 刷新：丢弃旧清单重新读取。
    pub(super) fn refresh_snapshots(&mut self, cx: &mut Context<Self>) {
        let Some(machine) = self.selected_machine() else {
            return;
        };
        if self.snapshots.busy() {
            self.show_toast("请等待当前快照任务结束", ToastKind::Info, cx);
            return;
        }
        // 保留旧清单：读取失败时页面继续显示上一份真实数据，只额外显示错误。
        self.snapshots.attempted = false;
        self.snapshots.verify_error = None;
        self.request_snapshot_status(machine.id(), cx);
        cx.notify();
    }

    /// 创建快照（或重试一个未完成的）。
    pub(super) fn start_snapshot_create(
        &mut self,
        machine: &taovm_domain::Machine,
        retry_of: Option<SnapshotEntry>,
        cx: &mut Context<Self>,
    ) {
        if self.snapshots.busy() {
            self.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
            return;
        }
        // 门禁未通过时不发请求：界面显示阻断原因，后端也会再判一次。
        let ready = self
            .snapshots
            .readiness
            .as_ref()
            .is_some_and(|readiness| readiness.ready);
        if !ready {
            self.show_toast(
                "当前无法创建快照；先处理页面列出的阻断项",
                ToastKind::Info,
                cx,
            );
            return;
        }
        let id = machine.id();
        let request = match &retry_of {
            Some(entry) => SnapshotCreateRequest::retry(id, entry.id, entry.label.clone()),
            None => {
                let typed = self.snapshots.label_text(cx);
                if typed.trim().is_empty() {
                    SnapshotCreateRequest::new(id)
                } else {
                    SnapshotCreateRequest::with_label(id, typed)
                }
            }
        };
        self.spawn_snapshot_action(id, SnapshotTaskKind::Create, Action::Create(request), cx);
    }

    /// 显式校验一个完整快照。
    pub(super) fn start_snapshot_verify(
        &mut self,
        machine: &taovm_domain::Machine,
        snapshot: SnapshotId,
        cx: &mut Context<Self>,
    ) {
        if self.snapshots.busy() {
            self.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
            return;
        }
        self.spawn_snapshot_action(
            machine.id(),
            SnapshotTaskKind::Verify,
            Action::Verify(snapshot),
            cx,
        );
    }

    /// 克隆前的桌面确认。
    ///
    /// 为什么需要专用确认：克隆不是“复制一个文件”，它会创建一台新 VM 并写入
    /// 一张整盘副本；用户必须看到来源、目标自动名称与“不继承授权/凭据/端口”的
    /// 边界。默认按钮仍是“取消”，确认只发起一次请求。
    pub(super) fn confirm_snapshot_clone(
        &mut self,
        machine: &taovm_domain::Machine,
        entry: SnapshotEntry,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !entry.can_clone() {
            self.snapshots.verify_error = Some(UiError::new(
                "TAOVM_UI_SNAPSHOT_CLONE_NOT_READY",
                "这个快照还不能克隆",
                Some("先在列表中执行“校验”；旧版本快照需要重新创建"),
            ));
            cx.notify();
            return;
        }
        let source = machine.name().as_str().to_owned();
        let label = entry.label.clone();
        let id = entry.id;
        let body = format!(
            "从「{source}」的快照「{label}」克隆一台新虚拟机。\n\n\
             新机器使用新的 UUID 与独立复制的新磁盘；不会继承宿主控制授权、授权凭据、\
             端口转发或共享目录，并保留快照记录的运行时与固件版本。原机与原快照不会被修改。\n\n\
             磁盘内的来宾账户、密钥与应用数据会随磁盘复制；克隆完成后请在新来宾中重设敏感身份。\n\n\
             目标名称将自动生成并保证唯一，完成后可在配置页重命名。"
        );
        let machine_id = machine.id();
        self.open_confirmation(
            "克隆为新的虚拟机？",
            body,
            "确认克隆",
            move |this, _window, cx| {
                this.start_snapshot_clone(machine_id, id, cx);
            },
            window,
            cx,
        );
    }

    /// 在后台执行克隆；成功后重新读取机器列表并选中新机器。
    fn start_snapshot_clone(
        &mut self,
        source: MachineId,
        snapshot: SnapshotId,
        cx: &mut Context<Self>,
    ) {
        if self.snapshots.busy() {
            self.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
            return;
        }
        self.spawn_snapshot_action(
            source,
            SnapshotTaskKind::Clone,
            Action::Clone(SnapshotCloneRequest::confirmed_as(source, snapshot, None)),
            cx,
        );
    }

    /// 恢复前的桌面确认。
    ///
    /// 确认框把机器修订、快照标识/摘要与目标盘一起展示；默认按钮是取消。确认后
    /// 构造的请求绑定这一组值，机器或快照在准备期间变化会被管理器拒绝。
    pub(super) fn confirm_snapshot_restore(
        &mut self,
        machine: &taovm_domain::Machine,
        entry: SnapshotEntry,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !entry.can_restore() {
            self.snapshots.verify_error = Some(UiError::new(
                "TAOVM_UI_SNAPSHOT_RESTORE_NOT_READY",
                "这个快照还不能就地恢复",
                Some("先执行“校验”；旧版本或缺少引导卷/固件/NVRAM 的快照需要重新创建"),
            ));
            cx.notify();
            return;
        }
        let ready = self
            .snapshots
            .readiness
            .as_ref()
            .is_some_and(|readiness| readiness.ready);
        if !ready {
            self.snapshots.verify_error = Some(UiError::new(
                "TAOVM_UI_SNAPSHOT_RESTORE_BLOCKED",
                "当前机器未满足停机恢复条件",
                Some("先正常关机并处理页面列出的阻断项；恢复不会在运行或未确认时覆盖系统盘"),
            ));
            cx.notify();
            return;
        }
        let Some(request) =
            SnapshotRestoreRequest::for_entry(machine.id(), machine.revision(), &entry)
        else {
            return;
        };
        let request = request.confirm();
        let source = machine.name().as_str().to_owned();
        let revision = machine.revision();
        let host = request.expected_disk_name.clone();
        let disk_gib = request.expected_disk_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let checksum = request
            .expected_disk_sha256
            .get(..12)
            .unwrap_or(&request.expected_disk_sha256)
            .to_owned();
        let label = entry.label.clone();
        let snapshot_id = entry.id.canonical();
        let body = format!(
            "把「{source}」（修订 {revision}）的系统盘恢复到快照「{label}」（{snapshot_id}）。\n\n\
             目标盘：{host}（{disk_gib:.1} GiB，SHA-256 {checksum}…）。\n\
             恢复会替换当前系统盘、引导卷、固件变量与 NVRAM；旧系统盘和旧启动链会保留在\
             recovery/snapshot-restore/backups/ 下的本次事务目录中，不会自动删除。\n\n\
             必须已关机且没有运行/安装/快照任务；恢复前会重新全量校验快照并预检空间，\
             失败或断电重开会安全回退到当前系统盘。恢复后请重新核对来宾账户、密钥与应用数据。\n\n\
             建议先把当前重要数据另存；确认只对此刻看到的这台机器/这块盘/这份快照有效。"
        );
        self.open_confirmation(
            "用这个快照就地恢复系统盘？",
            body,
            "确认恢复",
            move |this, _window, cx| {
                this.start_snapshot_restore(request.clone(), cx);
            },
            window,
            cx,
        );
    }

    /// 执行已确认的就地恢复。
    fn start_snapshot_restore(&mut self, request: SnapshotRestoreRequest, cx: &mut Context<Self>) {
        if self.snapshots.busy() {
            self.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
            return;
        }
        self.spawn_snapshot_action(
            request.machine_id,
            SnapshotTaskKind::Restore,
            Action::Restore(request),
            cx,
        );
    }

    /// 删除前的桌面确认。
    pub(super) fn confirm_snapshot_delete(
        &mut self,
        machine: &taovm_domain::Machine,
        entry: SnapshotEntry,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let request =
            SnapshotDeleteRequest::for_entry(machine.id(), machine.revision(), &entry).confirm();
        let source = machine.name().as_str().to_owned();
        let revision = machine.revision();
        let label = entry.label.clone();
        let snapshot_id = entry.id.canonical();
        let state = entry.state.label();
        let checksum = entry
            .checksum_sha256
            .as_ref()
            .map(|value| format!("SHA-256 {}…", value.get(..12).unwrap_or(value)))
            .unwrap_or_else(|| "未完成/无摘要".to_owned());
        let body = format!(
            "永久删除「{source}」（修订 {revision}）的快照「{label}」（{snapshot_id}，{state}，第 {} 次尝试，{checksum}）。\n\n\
             删除会回收该快照目录及其未完成/暂存内容；不会删除当前系统盘、恢复事务保留的旧盘备份\
             或其它快照。删除后不能从 TaoVM 恢复这份快照，只能重新创建。\n\n\
             必须已关机且没有运行/安装/快照任务；目录包含链接/重解析点、硬链接或未知条目时会拒绝删除并保留现场。\n\n\
             确认只对此刻看到的这条快照有效；若列表在确认后发生变化会拒绝删除。",
            entry.attempt
        );
        self.open_confirmation(
            "永久删除这份快照？",
            body,
            "确认删除",
            move |this, _window, cx| {
                this.start_snapshot_delete(request.clone(), cx);
            },
            window,
            cx,
        );
    }

    /// 执行已确认的删除。
    fn start_snapshot_delete(&mut self, request: SnapshotDeleteRequest, cx: &mut Context<Self>) {
        if self.snapshots.busy() {
            self.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
            return;
        }
        self.spawn_snapshot_action(
            request.machine_id,
            SnapshotTaskKind::Delete,
            Action::Delete(request),
            cx,
        );
    }

    /// 取消当前任务。只设置共享令牌：适配器会在块边界停下并保留现场。
    pub(super) fn cancel_snapshot_task(&mut self, cx: &mut Context<Self>) {
        if let Some(task) = self.snapshots.task.as_ref() {
            task.cancel.cancel();
            self.show_toast("已请求取消；未完成快照会保留可重试", ToastKind::Info, cx);
            cx.notify();
        }
    }

    /// 在后台执行一个快照动作并轮询结果。
    ///
    /// 与安装/准备流程同一模式：worker 把结果放进 `slot`，前台循环每 150ms 取一次
    /// 并刷新界面，因此 GPUI 主线程从不等待磁盘。
    fn spawn_snapshot_action(
        &mut self,
        id: MachineId,
        kind: SnapshotTaskKind,
        action: Action,
        cx: &mut Context<Self>,
    ) {
        let cancel = CancelToken::new();
        let progress = Arc::new(SnapshotProgressCell::default());
        self.snapshots.task = Some(SnapshotTask {
            kind,
            cancel: cancel.clone(),
            progress: progress.clone(),
        });
        self.snapshots.error = None;
        self.snapshots.verify_error = None;

        let backend = self.backend.clone();
        let slot: Arc<Mutex<Option<Result<Outcome, ServiceError>>>> = Arc::new(Mutex::new(None));
        let worker_slot = slot.clone();
        cx.spawn(async move |this, cx| {
            let observer: Arc<dyn SnapshotObserver> = progress.clone();
            let clone_observer: Arc<dyn SnapshotCloneObserver> = progress.clone();
            cx.background_spawn(async move {
                let result = match action {
                    Action::Create(request) => backend
                        .snapshot_create(request, &cancel, observer)
                        .map(Outcome::Created),
                    Action::Verify(snapshot) => backend
                        .snapshot_verify(id, snapshot, &cancel, observer)
                        .map(Outcome::Verified),
                    Action::Clone(request) => backend
                        .snapshot_clone(request, &cancel, clone_observer)
                        .map(Outcome::Cloned),
                    Action::Restore(request) => backend
                        .snapshot_restore(request, &cancel, observer)
                        .map(Outcome::Restored),
                    Action::Delete(request) => backend
                        .snapshot_delete(request, &cancel, observer)
                        .map(Outcome::Deleted),
                };
                *worker_slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(result);
            })
            .detach();
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(150))
                    .await;
                let finished = slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                let keep_running = this
                    .update(cx, |this, cx| match finished {
                        Some(result) => {
                            this.finish_snapshot_task(id, result, cx);
                            false
                        }
                        None => {
                            cx.notify();
                            true
                        }
                    })
                    .unwrap_or(false);
                if !keep_running {
                    break;
                }
            }
        })
        .detach();
        cx.notify();
    }

    /// 任务结束：更新列表、错误与提示。
    fn finish_snapshot_task(
        &mut self,
        id: MachineId,
        result: Result<Outcome, ServiceError>,
        cx: &mut Context<Self>,
    ) {
        let task_kind = self.snapshots.task_kind();
        self.snapshots.task = None;
        match result {
            Ok(outcome) => {
                self.snapshots.verify_error = None;
                match outcome {
                    Outcome::Created(entry) => {
                        let text = if entry.state.is_complete() {
                            // 已发布但辅助步骤失败时，成功仍然成立；提示校验而不是
                            // 报失败，否则用户会重复创建一份整盘副本。
                            if entry.warnings.is_empty() {
                                format!("快照「{}」已创建", entry.label)
                            } else {
                                format!(
                                    "快照「{}」已创建，但有 {} 条告警；建议在列表中执行“校验”",
                                    entry.label,
                                    entry.warnings.len()
                                )
                            }
                        } else {
                            format!("快照「{}」未完成，可以重试", entry.label)
                        };
                        self.show_toast(text, ToastKind::Success, cx);
                    }
                    Outcome::Verified(report) => {
                        if report.ok {
                            self.show_toast("校验通过：副本与清单摘要一致", ToastKind::Success, cx);
                        } else {
                            let message = report
                                .issues
                                .first()
                                .cloned()
                                .unwrap_or_else(|| "副本校验未通过".to_owned());
                            self.snapshots.verify_error = Some(UiError::new(
                                "TAOVM_UI_SNAPSHOT_VERIFY_FAILED",
                                message,
                                Some("保留该快照并重新创建；校验失败不会删除任何内容"),
                            ));
                        }
                    }
                    Outcome::Cloned(report) => {
                        self.show_toast(
                            format!(
                                "已克隆为「{}」；新机器不继承授权/凭据/端口，请在新来宾中重设敏感身份",
                                report.target_name
                            ),
                            ToastKind::Success,
                            cx,
                        );
                        // 目标机器是这次操作的真实产物：重新读取列表并选中它。
                        self.reload_machines(cx, Some(report.target_machine_id));
                    }
                    Outcome::Restored(report) => {
                        self.show_toast(
                            format!(
                                "已恢复快照「{}」；旧系统盘与旧启动链保留在 {}，可找回",
                                report.snapshot_label, report.backup_relative
                            ),
                            ToastKind::Success,
                            cx,
                        );
                    }
                    Outcome::Deleted(report) => {
                        self.show_toast(
                            format!("已删除快照「{}」", report.label),
                            ToastKind::Success,
                            cx,
                        );
                    }
                }
            }
            Err(error) => {
                let target = error.target_machine();
                // 取消不是失败：不弹错误，只提示现场已保留。
                if error.code() == taovm_application::ServiceErrorCode::Cancelled {
                    if task_kind == Some(SnapshotTaskKind::Restore) {
                        self.show_toast(
                            "已取消恢复；原系统盘未被修改，已暂存的内容保留",
                            ToastKind::Info,
                            cx,
                        );
                    } else if task_kind == Some(SnapshotTaskKind::Delete) {
                        self.show_toast("已取消删除；快照保持原样", ToastKind::Info, cx);
                    } else if target.is_some() {
                        self.show_toast(
                            "已取消；已创建的目标机器与未完成内容保留在列表里，本版本不自动删除",
                            ToastKind::Info,
                            cx,
                        );
                    } else {
                        self.show_toast(
                            "已取消；未完成快照保留在列表里可重试",
                            ToastKind::Info,
                            cx,
                        );
                    }
                } else {
                    self.snapshots.error = Some(UiError::from(error));
                }
                // 克隆在目标机器创建后失败/取消时，机器列表必须刷新并定位到目标：
                // 否则用户只能在列表里看到一个没有上下文的残留机器，甚至看不到它。
                if should_refresh_machines_after(task_kind) {
                    self.reload_machines(cx, target);
                }
            }
        }
        // 无论成功失败都重新读取：磁盘上的状态才是权威。任务可能在用户切走机器后
        // 才结束，此时不刷新（面板已经不属于这台机器）。
        if self.snapshots.machine == Some(id) {
            self.request_snapshot_status(id, cx);
        }
        cx.notify();
    }
}

/// 后台动作。
enum Action {
    Create(SnapshotCreateRequest),
    Verify(SnapshotId),
    Clone(SnapshotCloneRequest),
    Restore(SnapshotRestoreRequest),
    Delete(SnapshotDeleteRequest),
}

/// 后台结果。
enum Outcome {
    Created(SnapshotEntry),
    Verified(SnapshotVerifyReport),
    Cloned(SnapshotCloneReport),
    Restored(SnapshotRestoreReport),
    Deleted(SnapshotDeleteReport),
}

/// 克隆任务结束（无论成功、失败、取消）都必须刷新机器列表：目标机器可能已经
/// 创建，失败现场不能被留在一个看不见的列表里。创建/校验任务仍只刷新快照页。
pub(super) fn should_refresh_machines_after(kind: Option<SnapshotTaskKind>) -> bool {
    kind == Some(SnapshotTaskKind::Clone)
}

/// 单行进度摘要：包含阶段与写入量，避免只显示一个百分比。
pub(super) fn progress_text(progress: SnapshotProgress) -> String {
    let mut text = progress.phase.label().to_owned();
    if progress.bytes_total > 0 {
        text.push_str(&format!(
            " · {:.0}% · 已写入 {:.1} GiB",
            progress.fraction() * 100.,
            progress.written_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
        ));
    }
    text
}

/// 是否渲染唯一的创建入口。
///
/// 未就绪时不渲染创建控件：页面只留一条可执行的阻断说明，因此不会出现两个
/// 禁用按钮；已有快照的列表与“校验”不受影响。就绪时即使任务在跑也只渲染一个
/// 按钮（显示“正在创建…”）。
pub(super) fn can_offer_create(readiness: Option<&SnapshotReadiness>) -> bool {
    readiness.is_some_and(|readiness| readiness.ready)
}

/// 空的快照列表提示：把“为什么没有快照”说清楚。
pub(super) fn empty_hint(readiness: Option<&SnapshotReadiness>) -> String {
    match readiness {
        Some(readiness) if readiness.ready => {
            "这台机器已停机且没有未确认的安装/运行进程，可以创建一致性快照。".to_owned()
        }
        Some(_) => "当前无法创建快照：请先处理上面的阻断项。".to_owned(),
        None => "正在读取这台机器的快照…".to_owned(),
    }
}

/// 进度条：宽度按真实字节比例计算，不做动画插值。
pub(super) fn progress_bar(cx: &::gpui::App, progress: SnapshotProgress) -> impl IntoElement {
    let width = 220. * progress.fraction();
    div()
        .w(px(220.))
        .h(px(6.))
        .rounded(px(9999.))
        .bg(cx.theme().muted)
        .child(
            div()
                .h_full()
                .w(px(width))
                .rounded(px(9999.))
                .bg(cx.theme().primary),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 旧请求的结果不能覆盖新一次读取：代次不匹配时必须丢弃。
    #[test]
    fn stale_generation_is_ignored() {
        let mut panel = SnapshotsPanel::default();
        let first = panel.begin();
        let second = panel.begin();
        assert!(!panel.apply(
            first,
            Ok(SnapshotReadiness::default()),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation::default()),
            Ok(None),
            Ok(None),
        ));
        assert!(panel.library.is_none(), "旧响应不得写入取景器");
        assert!(panel.apply(
            second,
            Ok(SnapshotReadiness::default()),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation::default()),
            Ok(None),
            Ok(None),
        ));
        assert!(panel.library.is_some());
    }

    /// 读取失败时保留上一份清单：页面不能因为一次读错误就变成“没有快照”。
    #[test]
    fn failed_read_keeps_the_previous_library() {
        let mut panel = SnapshotsPanel::default();
        let generation = panel.begin();
        assert!(panel.apply(
            generation,
            Ok(SnapshotReadiness::default()),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation::default()),
            Ok(None),
            Ok(None),
        ));
        let generation = panel.begin();
        assert!(!panel.apply(
            generation,
            Err(ServiceError::new(
                taovm_application::ServiceErrorCode::SnapshotBlocked,
                "读不到",
            )),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation::default()),
            Ok(None),
            Ok(None),
        ));
        assert!(panel.library.is_some(), "旧清单必须保留");
        assert!(panel.error.is_some(), "错误必须可见");
        assert!(!panel.loading);
    }

    /// 控制通道受理的后台任务要显示为外部任务，且不影响本窗口自己的任务线。
    #[test]
    fn control_run_is_surfaced_but_not_owned() {
        let mut panel = SnapshotsPanel::default();
        let machine = MachineId::new_v4();
        let generation = panel.begin();
        let external = SnapshotTaskStatus {
            task_id: taovm_application::SnapshotRunId::from_counter(5),
            machine_id: machine,
            task_kind: taovm_application::SnapshotTaskKind::Create,
            origin: SnapshotOrigin::Control,
            label: None,
            phase: SnapshotPhase::Copying,
            bytes_done: 1,
            bytes_total: 2,
            written_bytes: 1,
            started_at: taovm_domain::Timestamp::from_millis(1),
            cancel_requested: false,
        };
        assert!(panel.apply(
            generation,
            Ok(SnapshotReadiness::default()),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation {
                running: Some(external),
                last: None,
            }),
            Ok(None),
            Ok(None),
        ));
        let shown = panel.external_task().expect("外部任务必须可见");
        assert_eq!(shown.origin, SnapshotOrigin::Control);
        assert!(!panel.busy(), "外部任务不是本窗口的任务线");

        // 任务结束后外部行必须清掉，否则界面会一直显示一个已经不在跑的复制。
        let generation = panel.begin();
        assert!(panel.apply(
            generation,
            Ok(SnapshotReadiness::default()),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation::default()),
            Ok(None),
            Ok(None),
        ));
        assert!(panel.external_task().is_none());
    }

    /// 进度文案必须包含阶段与真实写入量，不只给一个百分比。
    #[test]
    fn progress_text_reports_phase_and_written_bytes() {
        let progress = SnapshotProgress {
            phase: SnapshotPhase::Copying,
            bytes_done: 512,
            bytes_total: 1024,
            written_bytes: 1024 * 1024,
        };
        let text = progress_text(progress);
        assert!(text.contains(SnapshotPhase::Copying.label()), "{text}");
        assert!(text.contains("50%"), "{text}");
        assert!(text.contains("已写入"), "{text}");
    }

    /// 创建控件只在就绪时渲染：未安装/被阻断状态不得出现（重复的）禁用按钮。
    #[test]
    fn create_control_is_offered_only_when_ready() {
        assert!(!can_offer_create(None), "读取中不渲染创建控件");
        assert!(!can_offer_create(Some(&SnapshotReadiness::default())));
        let ready = SnapshotReadiness {
            ready: true,
            ..SnapshotReadiness::default()
        };
        assert!(can_offer_create(Some(&ready)));
    }

    /// 克隆失败/取消必须刷新机器列表；普通快照任务不改变机器列表。
    #[test]
    fn clone_task_refreshes_the_machine_list_on_any_terminal_result() {
        assert!(should_refresh_machines_after(Some(SnapshotTaskKind::Clone)));
        assert!(!should_refresh_machines_after(Some(
            SnapshotTaskKind::Create
        )));
        assert!(!should_refresh_machines_after(Some(
            SnapshotTaskKind::Verify
        )));
        assert!(!should_refresh_machines_after(None));
    }

    /// 空状态提示必须区分“可以创建”与“被阻断”，不笼统地写“暂无快照”。
    #[test]
    fn empty_hint_reflects_readiness() {
        let ready = SnapshotReadiness {
            ready: true,
            ..SnapshotReadiness::default()
        };
        assert!(empty_hint(Some(&ready)).contains("可以创建"));
        assert!(empty_hint(Some(&SnapshotReadiness::default())).contains("阻断"));
        assert!(empty_hint(None).contains("正在读取"));
    }

    /// 恢复事务状态进入取景器：完成后要保留旧盘备份相对路径；切机器清空。
    #[test]
    fn restore_status_is_kept_and_cleared_with_machine() {
        let mut panel = SnapshotsPanel::default();
        let machine = MachineId::new_v4();
        panel.select_machine(machine);
        let generation = panel.begin();
        let status = SnapshotRestoreStatus {
            txid: "tx-1".to_owned(),
            machine_id: machine,
            snapshot_id: taovm_domain::SnapshotId::new_v4(),
            snapshot_label: "基线".to_owned(),
            state: taovm_application::SnapshotRestoreState::Committed,
            backup_relative: Some("recovery/snapshot-restore/backups/tx-1".to_owned()),
            message: None,
            hint: None,
            updated_at: taovm_domain::Timestamp::from_millis(9),
        };
        assert!(panel.apply(
            generation,
            Ok(SnapshotReadiness::default()),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation::default()),
            Ok(None),
            Ok(Some(status)),
        ));
        assert_eq!(
            panel
                .restore_status
                .as_ref()
                .and_then(|status| status.backup_relative.as_deref()),
            Some("recovery/snapshot-restore/backups/tx-1")
        );
        panel.select_machine(MachineId::new_v4());
        assert!(
            panel.restore_status.is_none(),
            "切换机器不能带走上一台的旧盘位置"
        );
        assert!(!should_refresh_machines_after(Some(
            SnapshotTaskKind::Restore
        )));
        assert!(!should_refresh_machines_after(Some(
            SnapshotTaskKind::Delete
        )));
    }
}
