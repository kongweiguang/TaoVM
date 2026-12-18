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
//! - 本页同时提供克隆、单文件便携导出/导入，以及逐次确认的恢复/删除入口；
//!   控制通道仍不提供恢复/删除与整机迁移。

use ::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement as _, PathPromptOptions,
    Styled as _, Window, div, px,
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
    SnapshotOrigin, SnapshotPhase, SnapshotPortableExportReport, SnapshotPortableExportRequest,
    SnapshotPortableImportReport, SnapshotPortableImportRequest, SnapshotPortableImportStatus,
    SnapshotProgress, SnapshotReadiness, SnapshotRestoreReport, SnapshotRestoreRequest,
    SnapshotRestoreStatus, SnapshotTaskStatus, SnapshotVerifyReport,
};
use taovm_domain::{LifecycleState, Machine, MachineId, SnapshotId};

use super::{ToastKind, Workbench};
use crate::error::UiError;
use crate::model::{KeyedLoadState, LoadState};

/// Lifecycle and revision are part of the read key: a stopped/started machine
/// must never reuse readiness evidence from its previous session.
type SnapshotLoadKey = (MachineId, LifecycleState, u64);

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
    /// 从已核验快照导出单文件便携包。
    Export,
    /// 从单文件便携包导入新机器。
    Import,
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
            Self::Export => "导出便携包",
            Self::Import => "导入便携包",
            Self::Restore => "恢复快照",
            Self::Delete => "删除快照",
        }
    }
}

/// 正在进行的任务：标识 + 取消令牌 + 进度。
///
/// `task_id` 让任务完成回调只清理自己那一条任务；切换机器保留任务时，旧回调不能
/// 清掉后来任务或按错误类型刷新机器列表。
pub(super) struct SnapshotTask {
    task_id: u64,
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
    /// Legacy attempt flag retained for task/action compatibility; automatic
    /// fetching is governed by the keyed state below.
    attempted: bool,
    /// Readiness is invalidated by machine id, lifecycle and revision together.
    load: KeyedLoadState<SnapshotLoadKey, SnapshotReadiness>,
    generation: u64,
    pub(super) error: Option<UiError>,
    /// 创建/校验只用一条任务线：同一页面不允许并行两个动作。
    task: Option<SnapshotTask>,
    /// 控制通道受理的后台任务（只读展示 + 用户取消入口）。
    external: Option<SnapshotTaskStatus>,
    /// 最近一次显式校验的失败原因；成功后清空。
    pub(super) verify_error: Option<UiError>,
    /// 最近一次快照/便携动作的错误；与页面读取错误分开，避免状态刷新或切换
    /// 机器时被 `begin()` 清掉，导致用户看不到导出/导入前段失败原因。
    pub(super) action_error: Option<UiError>,
    /// 下一个进程内任务号；只用于区分先后任务，不参与持久化。
    next_task_id: u64,
    /// 目标机器上的持久克隆现场；没有克隆记录时为 `None`。
    pub(super) clone_status: Option<SnapshotCloneStatus>,
    /// 目标机器上的持久便携导入现场；没有导入记录时为 `None`。
    pub(super) portable_status: Option<SnapshotPortableImportStatus>,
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
        self.load.reset();
        self.loading = false;
        self.error = None;
        self.verify_error = None;
        self.clone_status = None;
        self.portable_status = None;
        self.restore_status = None;
        self.external = None;
        self.generation = self.generation.wrapping_add(1);
        // 正在进行的任务不随机器切换丢弃：后台仍在写盘，保留任务与取消令牌，
        // 快照页/空数据根都会继续显示进度和取消入口。
    }

    /// 开始一次读取并返回代数。
    fn begin(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.loading = true;
        self.attempted = true;
        self.error = None;
        self.generation
    }

    /// The only readiness key used by rendering and destructive actions.
    /// Keeping this in one place prevents a click between frames from using
    /// evidence for an older lifecycle or revision.
    fn key_for(machine: &Machine) -> SnapshotLoadKey {
        (machine.id(), machine.state(), machine.revision())
    }

    /// Return readiness only when it belongs to the current machine key and a
    /// settled successful read. A failed revalidation fails closed for create
    /// and restore even if the previous library remains visible for context.
    pub(super) fn readiness_for(&self, machine: &Machine) -> Option<&SnapshotReadiness> {
        let key = Self::key_for(machine);
        if self.machine != Some(machine.id())
            || self.load.key.as_ref() != Some(&key)
            || !matches!(&self.load.state, LoadState::Ready(_))
        {
            return None;
        }
        self.readiness.as_ref()
    }

    /// Start a read for a specific lifecycle/revision key. Keeping this
    /// separate from `begin` preserves the existing action/test generation
    /// path while making automatic cache invalidation explicit.
    fn begin_for(&mut self, key: SnapshotLoadKey) -> u64 {
        // Readiness is an authorization fact, not a cache that may be reused
        // across a lifecycle boundary. Keep the old library only for explicit
        // same-key revalidation; a new key must not offer create from stale data.
        if self.load.key != Some(key) {
            self.readiness = None;
            self.verify_error = None;
        }
        self.load.begin_fetch(key);
        self.begin()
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
    #[allow(clippy::too_many_arguments)]
    fn apply(
        &mut self,
        generation: u64,
        readiness: Result<SnapshotReadiness, ServiceError>,
        library: Result<SnapshotLibrary, ServiceError>,
        observation: Result<SnapshotObservation, ServiceError>,
        clone_status: Result<Option<SnapshotCloneStatus>, ServiceError>,
        portable_status: Result<Option<SnapshotPortableImportStatus>, ServiceError>,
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
        if let Ok(status) = portable_status {
            self.portable_status = status;
        }
        if let Ok(status) = restore_status {
            self.restore_status = status;
        }
        let load_key = self.load.key;
        match (readiness, library) {
            (Ok(readiness), Ok(library)) => {
                if let Some(key) = load_key {
                    self.load.finish_ok(key, readiness.clone());
                }
                self.readiness = Some(readiness);
                self.library = Some(library);
                self.error = None;
                true
            }
            (readiness, library) => {
                // 任一读取失败都保留上一次成功的清单：宁可显示旧列表并标注错误，
                // 也不要让页面变成“没有快照”而让用户以为数据丢了。
                let error = readiness.err().or(library.err()).map(UiError::from);
                if let (Some(key), Some(error)) = (load_key, error.clone()) {
                    self.load.finish_err(key, error);
                }
                self.error = error;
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

    /// 只有当前登记的同一个任务才能被完成回调清理并返回其类型。
    ///
    /// 为什么需要任务号：切换机器不再丢弃任务后，迟到或旧任务的完成事件必须
    /// 被识别出来，不能清掉新任务进度，也不能拿“当前任务类型”决定是否刷新机器。
    fn take_task_if_current(&mut self, task_id: u64) -> Option<SnapshotTaskKind> {
        if self
            .task
            .as_ref()
            .is_some_and(|task| task.task_id == task_id)
        {
            self.task.take().map(|task| task.kind)
        } else {
            None
        }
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
        let key = SnapshotsPanel::key_for(machine);
        // A lifecycle/revision change is a new key even when the machine id is
        // unchanged. Failed same-key reads stay settled until explicit retry.
        if self.snapshots.load.should_fetch(&key) {
            // A new key supersedes an older in-flight read; begin_for advances
            // the generation so the late old response cannot overwrite it.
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
        let key = self
            .machines
            .iter()
            .find(|machine| machine.id() == id)
            .map(SnapshotsPanel::key_for)
            .or(self.snapshots.load.key);
        let Some(key) = key else {
            return;
        };
        let generation = self.snapshots.begin_for(key);
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let (readiness, library, observation, clone_status, portable_status, restore_status) =
                cx.background_spawn(async move {
                    (
                        backend.snapshot_readiness(id),
                        backend.snapshot_library(id),
                        backend.snapshot_observation(id),
                        backend.snapshot_clone_status(id),
                        backend.snapshot_portable_import_status(id),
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
                    portable_status,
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
        // Marking stale is explicit user intent, not an automatic render retry.
        self.snapshots.load.mark_stale();
        self.snapshots.attempted = false;
        self.snapshots.verify_error = None;
        self.snapshots.action_error = None;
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
            .readiness_for(machine)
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
        self.spawn_snapshot_action(
            Some(id),
            SnapshotTaskKind::Create,
            Action::Create(request),
            cx,
        );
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
            Some(machine.id()),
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
            Some(source),
            SnapshotTaskKind::Clone,
            Action::Clone(SnapshotCloneRequest::confirmed_as(source, snapshot, None)),
            cx,
        );
    }

    /// 为一个快照选择导出目录，确认后发起单文件便携导出。
    ///
    /// 选择器只回填目录；真正的写入必须经过确认对话框。目标文件名由标签推导，
    /// 适配器仍会拒绝任何已存在目标，避免覆盖用户文件。
    pub(super) fn start_snapshot_portable_export_pick(
        &mut self,
        machine: &taovm_domain::Machine,
        entry: SnapshotEntry,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.snapshots.busy() {
            self.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
            return;
        }
        if !entry.can_clone() {
            self.snapshots.verify_error = Some(UiError::new(
                "TAOVM_UI_SNAPSHOT_EXPORT_NOT_READY",
                "这个快照还不能导出",
                Some("先在列表中执行“校验”；旧版本快照需要重新创建"),
            ));
            cx.notify();
            return;
        }
        let source_name = machine.name().as_str().to_owned();
        let label = entry.label.clone();
        let snapshot_id = entry.id;
        let machine_id = machine.id();
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("选择便携包导出目录".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update_in(cx, |this, window, cx| {
                match picked {
                    Ok(Ok(Some(paths))) => {
                        if let Some(folder) = paths.first() {
                            let destination = folder.join(portable_export_file_name(&label));
                            let destination = destination.to_string_lossy().into_owned();
                            let body = format!(
                                "将「{source_name}」的已校验快照「{label}」导出到：\n{destination}\n\n\
                                 包内包含系统盘、引导卷、固件变量模板、真实 NVRAM 与适用配置；\
                                 不包含机器标识、授权、凭据、密钥、端口转发、共享目录或宿主路径。\
                                 原机与原快照不会被修改，目标已存在时拒绝覆盖。\n\n\
                                 导入时需要本机同身份已验证运行时；镜像文件不随包携带，\
                                 需要在镜像库重新选择并校验。"
                            );
                            this.open_confirmation(
                                "导出便携机器包？",
                                body,
                                "确认导出",
                                move |this, _window, cx| {
                                    this.start_snapshot_portable_export(
                                        machine_id,
                                        snapshot_id,
                                        destination.clone(),
                                        cx,
                                    );
                                },
                                window,
                                cx,
                            );
                        }
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(error)) => {
                        this.snapshots.action_error = Some(UiError::new(
                            "TAOVM_UI_SNAPSHOT_EXPORT_PICK",
                            format!("无法打开目录选择器：{error}"),
                            Some("可以重新点击“导出…”"),
                        ));
                    }
                    Err(_) => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 在后台执行便携导出；进度与取消复用快照任务线。
    fn start_snapshot_portable_export(
        &mut self,
        source: MachineId,
        snapshot: SnapshotId,
        destination: String,
        cx: &mut Context<Self>,
    ) {
        if self.snapshots.busy() {
            self.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
            return;
        }
        self.spawn_snapshot_action(
            Some(source),
            SnapshotTaskKind::Export,
            Action::Export(SnapshotPortableExportRequest::confirmed_as(
                source,
                snapshot,
                destination,
            )),
            cx,
        );
    }

    /// 选择一个便携包，先只读预检，再弹确认对话框。
    ///
    /// 选择文件不会自动导入；预检失败只显示阻断原因，不创建机器。
    pub(super) fn pick_snapshot_portable_import(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.snapshots.busy() {
            self.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 TaoVM 便携包".into()),
        });
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let picked = receiver.await;
            let path = match picked {
                Ok(Ok(Some(paths))) => match paths.first() {
                    Some(path) => path.to_string_lossy().into_owned(),
                    None => return,
                },
                Ok(Ok(None)) => return,
                Ok(Err(error)) => {
                    let _ = this.update_in(cx, |this, _window, cx| {
                        this.snapshots.action_error = Some(UiError::new(
                            "TAOVM_UI_SNAPSHOT_IMPORT_PICK",
                            format!("无法打开文件选择器：{error}"),
                            Some("可以重新点击“导入便携包…”"),
                        ));
                        cx.notify();
                    });
                    return;
                }
                Err(_) => return,
            };
            // 预检也要进入同一条任务线：长运行时摘要按块检查取消，
            // 用户能在页面/空态点击“取消”，且取消后不创建任何机器。
            let started = this.update_in(cx, |this, _window, cx| {
                if this.snapshots.busy() {
                    this.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
                    return None;
                }
                let (task_id, cancel, _progress) =
                    this.begin_snapshot_task(SnapshotTaskKind::Import);
                cx.notify();
                Some((task_id, cancel))
            });
            let Ok(Some((task_id, cancel))) = started else {
                return;
            };
            let path_for_check = path.clone();
            let readiness = cx
                .background_spawn(async move {
                    backend.snapshot_portable_import_readiness_cancellable(
                        path_for_check,
                        &cancel,
                    )
                })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.snapshots.take_task_if_current(task_id).is_none() {
                    return;
                }
                match readiness {
                    Ok(readiness) if readiness.ready => {
                        let label = readiness.package_label.clone();
                        let body = format!(
                            "从便携包「{label}」导入一台新虚拟机。\n\n\
                             磁盘约 {:.1} GiB，引导卷约 {:.1} MiB。\n\n\
                             将创建新的 UUID 与独立新文件，不覆盖任何已有机器或文件；原包与原机不被修改。\
                             不继承宿主授权、凭据、端口或共享目录；旧来宾身份需重设。\
                             运行时已在本机重新核对；镜像绑定不会从包继承，需在本机镜像库重新选择并校验。",
                            readiness.disk_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                            readiness.boot_volume_bytes as f64 / (1024.0 * 1024.0),
                        );
                        let path = path.clone();
                        this.open_confirmation(
                            "导入便携机器包？",
                            body,
                            "确认导入",
                            move |this, _window, cx| {
                                this.start_snapshot_portable_import(path.clone(), cx);
                            },
                            window,
                            cx,
                        );
                    }
                    Ok(readiness) => {
                        let (message, hint) = match readiness.summary() {
                            Some(blocker) => (blocker.message.clone(), blocker.hint.clone()),
                            None => (
                                "便携包预检未通过".to_owned(),
                                "重新导出完整的便携包后再试".to_owned(),
                            ),
                        };
                        this.snapshots.action_error = Some(UiError::new(
                            "TAOVM_UI_SNAPSHOT_IMPORT_NOT_READY",
                            message,
                            Some(hint),
                        ));
                    }
                    Err(error)
                        if error.code() == taovm_application::ServiceErrorCode::Cancelled =>
                    {
                        this.show_toast(
                            "已取消便携包预检；未创建机器或写入文件",
                            ToastKind::Info,
                            cx,
                        );
                    }
                    Err(error) => {
                        this.snapshots.action_error = Some(UiError::from(error));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 在后台执行便携导入；完成后刷新机器列表并定位目标机器。
    ///
    /// 导入创建新机器，不依赖已经选中机器：全新数据根的空态入口没有选中机器也能
    /// 发起导入，任务完成后由机器列表选中新目标。
    fn start_snapshot_portable_import(&mut self, package_path: String, cx: &mut Context<Self>) {
        if self.snapshots.busy() {
            self.show_toast("已有一个快照任务在进行", ToastKind::Info, cx);
            return;
        }
        let associated = self
            .snapshots
            .machine
            .or_else(|| self.selected_machine().map(|machine| machine.id()));
        self.spawn_snapshot_action(
            associated,
            SnapshotTaskKind::Import,
            Action::Import(SnapshotPortableImportRequest::confirmed_as(
                package_path,
                None,
            )),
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
            .readiness_for(machine)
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
            Some(request.machine_id),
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
            Some(request.machine_id),
            SnapshotTaskKind::Delete,
            Action::Delete(request),
            cx,
        );
    }

    /// 取消当前任务。只设置共享令牌：适配器会在块边界停下并保留现场。
    pub(super) fn cancel_snapshot_task(&mut self, cx: &mut Context<Self>) {
        if let Some(task) = self.snapshots.task.as_ref() {
            task.cancel.cancel();
            self.show_toast("已请求取消；未完成内容会保留现场", ToastKind::Info, cx);
            cx.notify();
        }
    }

    /// 登记当前快照任务并返回任务号、取消令牌与进度单元。
    ///
    /// 导出的预检/导入/恢复/删除共用同一条任务线，确保页面与空态都能显示进度并
    /// 取消正在进行的长摘要；新任务开始时清掉上一轮动作错误，只保留新的真实结果。
    fn begin_snapshot_task(
        &mut self,
        kind: SnapshotTaskKind,
    ) -> (u64, CancelToken, Arc<SnapshotProgressCell>) {
        let cancel = CancelToken::new();
        let progress = Arc::new(SnapshotProgressCell::default());
        self.snapshots.next_task_id = self.snapshots.next_task_id.wrapping_add(1);
        if self.snapshots.next_task_id == 0 {
            self.snapshots.next_task_id = 1;
        }
        let task_id = self.snapshots.next_task_id;
        self.snapshots.task = Some(SnapshotTask {
            task_id,
            kind,
            cancel: cancel.clone(),
            progress: progress.clone(),
        });
        self.snapshots.error = None;
        self.snapshots.verify_error = None;
        self.snapshots.action_error = None;
        (task_id, cancel, progress)
    }

    /// 在后台执行一个快照动作并轮询结果。
    ///
    /// 与安装/准备流程同一模式：worker 把结果放进 `slot`，前台循环每 150ms 取一次
    /// 并刷新界面，因此 GPUI 主线程从不等待磁盘。
    fn spawn_snapshot_action(
        &mut self,
        machine_id: Option<MachineId>,
        kind: SnapshotTaskKind,
        action: Action,
        cx: &mut Context<Self>,
    ) {
        let (task_id, cancel, progress) = self.begin_snapshot_task(kind);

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
                    Action::Verify(snapshot) => {
                        let id = machine_id.expect("verify always has an associated machine");
                        backend
                            .snapshot_verify(id, snapshot, &cancel, observer)
                            .map(Outcome::Verified)
                    }
                    Action::Clone(request) => backend
                        .snapshot_clone(request, &cancel, clone_observer)
                        .map(Outcome::Cloned),
                    Action::Export(request) => backend
                        .snapshot_portable_export(request, &cancel, observer)
                        .map(Outcome::Exported),
                    Action::Import(request) => backend
                        .snapshot_portable_import(request, &cancel, observer)
                        .map(Outcome::Imported),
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
                            this.finish_snapshot_task(task_id, machine_id, result, cx);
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

    /// 任务结束：按任务号清理自己那一条任务并更新列表、错误与提示。
    fn finish_snapshot_task(
        &mut self,
        task_id: u64,
        machine_id: Option<MachineId>,
        result: Result<Outcome, ServiceError>,
        cx: &mut Context<Self>,
    ) {
        let Some(task_kind) = self.snapshots.take_task_if_current(task_id) else {
            // 迟到/旧任务完成不能清掉当前任务，也不能替当前任务决定刷新机器列表。
            return;
        };
        match result {
            Ok(outcome) => {
                self.snapshots.verify_error = None;
                self.snapshots.action_error = None;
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
                    Outcome::Exported(report) => {
                        self.show_toast(
                            format!(
                                "已导出便携包（{:.1} GiB）；原机与原快照未修改，目标已存在时不会覆盖",
                                report.package_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
                            ),
                            ToastKind::Success,
                            cx,
                        );
                    }
                    Outcome::Imported(report) => {
                        self.show_toast(
                            format!(
                                "已导入为「{}」；新机器不继承授权/凭据/端口，原便携包未修改",
                                report.target_name
                            ),
                            ToastKind::Success,
                            cx,
                        );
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
                    if task_kind == SnapshotTaskKind::Restore {
                        self.show_toast(
                            "已取消恢复；原系统盘未被修改，已暂存的内容保留",
                            ToastKind::Info,
                            cx,
                        );
                    } else if task_kind == SnapshotTaskKind::Delete {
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
                    // 单独保存动作错误：随后的状态刷新会调用 begin() 清阅读错误，
                    // 但用户仍必须看到导出/导入前段失败原因。
                    self.snapshots.action_error = Some(UiError::from(error));
                }
                // 克隆/导入在目标机器创建后失败/取消时，机器列表必须刷新并定位到目标：
                // 否则用户只能在列表里看到一个没有上下文的残留机器，甚至看不到它。
                if should_refresh_machines_after(Some(task_kind)) {
                    self.reload_machines(cx, target);
                }
            }
        }
        // 无论成功失败都重新读取：磁盘上的状态才是权威。任务只刷新自己关联且仍
        // 选中的机器；切换机器后旧任务完成不会覆盖新机器的快照事实或任务进度。
        if let Some(id) = machine_id
            && self.snapshots.machine == Some(id)
        {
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
    Export(SnapshotPortableExportRequest),
    Import(SnapshotPortableImportRequest),
    Restore(SnapshotRestoreRequest),
    Delete(SnapshotDeleteRequest),
}

/// 后台结果。
enum Outcome {
    Created(SnapshotEntry),
    Verified(SnapshotVerifyReport),
    Cloned(SnapshotCloneReport),
    Exported(SnapshotPortableExportReport),
    Imported(SnapshotPortableImportReport),
    Restored(SnapshotRestoreReport),
    Deleted(SnapshotDeleteReport),
}

/// 克隆/导入任务结束（无论成功、失败、取消）都必须刷新机器列表：目标机器可能已经
/// 创建，失败现场不能被留在一个看不见的列表里。创建/校验/导出任务仍只刷新快照页。
pub(super) fn should_refresh_machines_after(kind: Option<SnapshotTaskKind>) -> bool {
    matches!(
        kind,
        Some(SnapshotTaskKind::Clone | SnapshotTaskKind::Import)
    )
}

/// 由用户可见标签推导安全便携包文件名；只保留文件名安全字符并限制长度。
///
/// 不写入目录分隔符、控制字符或是 Windows 保留字符；空标签回退为固定名字。
/// 目标已存在时适配器会拒绝覆盖，调用方无需自己猜路径是否存在。
pub(super) fn portable_export_file_name(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .map(|ch| {
            if ch.is_control()
                || matches!(
                    ch,
                    '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '.'
                )
            {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_end_matches(['.', ' ']).trim();
    let stem = if trimmed.is_empty() {
        "机器"
    } else {
        trimmed
    };
    let bounded: String = stem.chars().take(40).collect();
    format!(
        "{bounded}.{}",
        taovm_application::SNAPSHOT_PORTABLE_EXTENSION
    )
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

    /// 克隆/便携导入失败或取消必须刷新机器列表；其它快照任务不改变机器列表。
    #[test]
    fn clone_task_refreshes_the_machine_list_on_any_terminal_result() {
        assert!(should_refresh_machines_after(Some(SnapshotTaskKind::Clone)));
        assert!(should_refresh_machines_after(Some(
            SnapshotTaskKind::Import
        )));
        assert!(!should_refresh_machines_after(Some(
            SnapshotTaskKind::Create
        )));
        assert!(!should_refresh_machines_after(Some(
            SnapshotTaskKind::Verify
        )));
        assert!(!should_refresh_machines_after(Some(
            SnapshotTaskKind::Export
        )));
        assert!(!should_refresh_machines_after(None));
    }

    /// 便携包文件名只保留安全字符；空名/非法字符不能变成路径片段。
    #[test]
    fn portable_export_name_is_sanitised_and_bounded() {
        let name = portable_export_file_name("安装完成:基线/../A?");
        assert!(name.ends_with(".taovm-portable"), "{name}");
        assert!(!name.contains(['/', ':', '?']), "{name}");
        assert!(!name.contains(".."), "{name}");
        assert_eq!(portable_export_file_name("   "), "机器.taovm-portable");
        let long = portable_export_file_name(&"名".repeat(100));
        assert!(long.chars().count() <= 40 + ".taovm-portable".chars().count());
    }

    /// 切换机器不能丢弃运行中的任务或取消令牌。
    #[test]
    fn switching_machine_preserves_running_task_and_cancel() {
        let cancel = CancelToken::new();
        let mut panel = SnapshotsPanel {
            task: Some(SnapshotTask {
                task_id: 7,
                kind: SnapshotTaskKind::Import,
                cancel: cancel.clone(),
                progress: Arc::new(SnapshotProgressCell::default()),
            }),
            ..Default::default()
        };
        panel.select_machine(MachineId::new_v4());
        panel.select_machine(MachineId::new_v4());
        assert!(panel.busy(), "切换机器后任务仍应存在");
        assert_eq!(panel.task_kind(), Some(SnapshotTaskKind::Import));
        panel.task.as_ref().expect("task").cancel.cancel();
        assert!(cancel.is_cancelled(), "取消令牌仍可停止旧任务");
    }

    /// 旧任务号的完成事件不能清掉当前任务或返回错误类型。
    #[test]
    fn stale_task_completion_does_not_clear_current_task() {
        let mut panel = SnapshotsPanel {
            task: Some(SnapshotTask {
                task_id: 2,
                kind: SnapshotTaskKind::Import,
                cancel: CancelToken::new(),
                progress: Arc::new(SnapshotProgressCell::default()),
            }),
            ..Default::default()
        };
        assert!(panel.take_task_if_current(1).is_none());
        assert!(panel.busy(), "旧任务完成不得清掉新任务");
        assert_eq!(
            panel.take_task_if_current(2),
            Some(SnapshotTaskKind::Import)
        );
        assert!(!panel.busy());
    }

    /// 动作错误独立于读取错误，不会被 begin/状态刷新清掉。
    #[test]
    fn action_error_survives_status_refresh() {
        let mut panel = SnapshotsPanel {
            action_error: Some(UiError::new(
                "TAOVM_UI_SNAPSHOT_EXPORT_FAILED",
                "导出目标已存在，拒绝覆盖",
                Some("换一个文件名"),
            )),
            ..Default::default()
        };
        let generation = panel.begin();
        assert!(panel.action_error.is_some(), "begin 不得清除动作错误");
        assert!(panel.apply(
            generation,
            Ok(SnapshotReadiness::default()),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation::default()),
            Ok(None),
            Ok(None),
            Ok(None),
        ));
        assert!(panel.action_error.is_some(), "状态刷新不得清除动作错误");
    }

    /// 持久导入状态随目标机器读取进页面；没有导入现场时为 None。
    #[test]
    fn portable_import_status_is_carried_into_the_panel() {
        let mut panel = SnapshotsPanel::default();
        let target = MachineId::new_v4();
        let status = SnapshotPortableImportStatus {
            package_label: "基线".to_owned(),
            target_machine_id: target,
            target_name: "基线 导入".to_owned(),
            state: taovm_application::SnapshotPortableState::Failed,
            phase: SnapshotPhase::Copying,
            disk_bytes: 1024,
            copied_bytes: 512,
            disk_sha256: None,
            boot_volume_bytes: 128,
            started_at: taovm_domain::Timestamp::from_millis(1),
            updated_at: taovm_domain::Timestamp::from_millis(2),
            code: Some("TAOVM_SNAPSHOT_IMPORT_INTERRUPTED".to_owned()),
            message: Some("中断".to_owned()),
            hint: None,
            warnings: Vec::new(),
        };
        let generation = panel.begin();
        assert!(panel.apply(
            generation,
            Ok(SnapshotReadiness::default()),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation::default()),
            Ok(None),
            Ok(Some(status)),
            Ok(None),
        ));
        assert_eq!(
            panel
                .portable_status
                .as_ref()
                .map(|value| value.target_machine_id),
            Some(target)
        );
        let generation = panel.begin();
        assert!(panel.apply(
            generation,
            Ok(SnapshotReadiness::default()),
            Ok(SnapshotLibrary::default()),
            Ok(SnapshotObservation::default()),
            Ok(None),
            Ok(None),
            Ok(None),
        ));
        assert!(panel.portable_status.is_none());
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

    #[test]
    fn snapshot_readiness_key_tracks_lifecycle_and_revision() {
        let mut panel = SnapshotsPanel::default();
        let id = MachineId::new_v4();
        let stopped = (id, LifecycleState::Stopped, 1);
        panel.load.begin_fetch(stopped);
        panel.load.finish_ok(
            stopped,
            SnapshotReadiness {
                ready: true,
                ..SnapshotReadiness::default()
            },
        );
        assert!(!panel.load.should_fetch(&stopped));

        let running = (id, LifecycleState::Running, 1);
        assert!(
            panel.load.should_fetch(&running),
            "starting the VM must invalidate stopped readiness"
        );
        panel.readiness = Some(SnapshotReadiness {
            ready: true,
            ..SnapshotReadiness::default()
        });
        let _ = panel.begin_for(running);
        assert!(
            panel.readiness.is_none(),
            "a new lifecycle key must not leave stale create authorization visible"
        );
        panel.load.finish_err(
            running,
            UiError::new(
                "TAOVM_APP_ENGINE_FAILED",
                "读取失败",
                Option::<String>::None,
            ),
        );
        assert!(
            !panel.load.should_fetch(&running),
            "a failed same-key read stays settled"
        );
        let revised = (id, LifecycleState::Running, 2);
        assert!(
            panel.load.should_fetch(&revised),
            "a revision change must refresh readiness"
        );
    }

    #[test]
    fn readiness_for_fails_closed_on_key_or_refresh_failure() {
        use taovm_domain::{
            GuestArch, GuestFamily, GuestProfile, HostPlatform, MachineName, MachineSpec, Timestamp,
        };

        let machine = Machine::create(
            MachineId::new_v4(),
            MachineSpec::new(
                MachineName::parse("Snapshot gate").unwrap(),
                GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
            ),
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap();
        let mut panel = SnapshotsPanel::default();
        panel.select_machine(machine.id());
        let key = SnapshotsPanel::key_for(&machine);
        let ready = SnapshotReadiness {
            ready: true,
            ..SnapshotReadiness::default()
        };
        panel.load.begin_fetch(key);
        panel.load.finish_ok(key, ready.clone());
        panel.readiness = Some(ready.clone());
        assert!(panel.readiness_for(&machine).is_some());

        // The old value may remain as context, but a failed revalidation must
        // not leave create/restore authorization armed.
        panel.load.finish_err(
            key,
            UiError::new(
                "TAOVM_APP_ENGINE_FAILED",
                "读取失败",
                Option::<String>::None,
            ),
        );
        assert!(panel.readiness_for(&machine).is_none());

        // Even a manually retained value cannot cross a revision key boundary.
        panel.load.begin_fetch((
            machine.id(),
            machine.state(),
            machine.revision().wrapping_add(1),
        ));
        panel.readiness = Some(ready);
        assert!(panel.readiness_for(&machine).is_none());
    }
}
