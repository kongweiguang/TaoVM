// @author kongweiguang

//! 快照运行登记表：跨入口（工作台 / CLI / MCP）的“这台机器正在拍快照”事实。
//!
//! 为什么需要这一层：
//!
//! 1. **跨入口互斥**。机器 OS 锁只证明“没有别的生命周期操作”，它挡不住安装
//!    （P09 的安装器不长期持有 `restore.lock`），也表达不出“工作台正在复制”。
//!    这里用同一张表登记两种来源的运行，启动与安装开始前都查它，两个方向都成立。
//! 2. **长任务**。复制一张几十 GiB 的系统盘远超一次控制请求的时限（默认 30 秒、
//!    上限 90 秒）。控制入口只**受理**并登记，真正的复制在工作线程上跑；状态、终态
//!    与取消都从这张表回答。
//! 3. **所有权**。每条运行记录“谁受理的”。策略停止（禁用入口、用户接管、撤销授权）
//!    与显式取消都只是置位**这条运行自己的**取消令牌；工作台的取消可以看到任何来源，
//!    控制通道只能取消自己受理的那条。
//!
//! 边界：
//! - 只记**本进程**事实。重启后运行与终态都不存在；磁盘上的清单与进度记录才是持久
//!   事实，由快照库（`library`）回答。
//! - 连接断开**不**收回运行：受理已经完成了一次请求，长任务继续并可被重新查询
//!   （计划 7.5：受理、执行成功、最终状态分开）。
//! - 终态保留到下一次运行或管理器退出。门禁拒绝发生在写任何字节之前，因此它只能
//!   是进程事实——这一点写在接口文档里，不假装它是磁盘事实。
//! - 运行与终态在**同一把锁**下：`begin` 的“登记运行 + 清掉上一条终态”与 `finish`
//!   的“移除运行 + 写终态”各自是一个临界区，旧终态没有机会落在新运行上；迟到的
//!   完成还会因为 `task_id` 不是当前运行而被丢弃。
//! - 取消只设置令牌，不 join、不强杀：复制在下一次块检查点停下，已写出的暂存文件按
//!   设计保留。

use crate::ServiceError;
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use taovm_application::{
    ActivityEvent, ActivityKind, CancelToken, Clock, ServiceErrorCode, SnapshotCloneReport,
    SnapshotCloneRequest, SnapshotCreateRequest, SnapshotDeleteReport, SnapshotEntry,
    SnapshotObserver, SnapshotOrigin, SnapshotPhase, SnapshotProgress, SnapshotRestoreReport,
    SnapshotRunId, SnapshotRunOutcome, SnapshotService, SnapshotTaskKind, SnapshotTaskStatus,
    normalize_snapshot_label,
};
use taovm_domain::{MachineId, Timestamp};

/// 运行中的进度快照。
///
/// 为什么用互斥量而不是无锁单元：观察者在每个 4 MiB 块回调一次，频率远低于界面与
/// 控制通道的读取频率；一次短锁比四个原子量加阶段编码更好读，也不会出现“阶段与
/// 字节数来自不同一帧”的撕裂读。
#[derive(Default)]
pub(crate) struct ProgressCell {
    last: Mutex<Option<SnapshotProgress>>,
}

impl SnapshotObserver for ProgressCell {
    /// 只替换最后一帧，不做 I/O、不等待。
    fn observe(&self, progress: SnapshotProgress) {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *last = Some(progress);
    }
}

impl taovm_application::SnapshotCloneObserver for ProgressCell {
    /// 克隆进度复用同一张阶段/字节表；界面和控制通道只需要一套进度事实。
    fn observe(&self, progress: taovm_application::SnapshotCloneProgress) {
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

impl ProgressCell {
    /// 最近一帧；还没进入适配器时为 `None`。
    fn last(&self) -> Option<SnapshotProgress> {
        *self
            .last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 当前阶段；没有任何进度时按“核对来源”报告，这是受理后的第一帧。
    fn phase(&self) -> SnapshotPhase {
        self.last()
            .map(|progress| progress.phase)
            .unwrap_or(SnapshotPhase::Preparing)
    }
}

/// 一个正在进行的运行。
struct Running {
    task_id: SnapshotRunId,
    machine_id: MachineId,
    origin: SnapshotOrigin,
    /// 这次运行是复制快照还是克隆新机器。终态必须按同一种类型构造。
    kind: SnapshotTaskKind,
    /// 受理这条运行的控制客户端；工作台受理时为 `None`。只用于精确撤销，不是凭据。
    client: Option<String>,
    label: Option<String>,
    started_at: Timestamp,
    cancel: CancelToken,
    progress: Arc<ProgressCell>,
}

impl Running {
    /// 当前事实。`cancel_requested` 只在取消入口置位，进度更新不会清掉它。
    fn status(&self) -> SnapshotTaskStatus {
        let base = SnapshotTaskStatus::accepted_with_kind(
            self.task_id,
            self.machine_id,
            self.kind,
            self.origin,
            self.label.clone(),
            self.started_at,
        );
        let mut status = match self.progress.last() {
            Some(progress) => base.with_progress(progress),
            None => base,
        };
        status.cancel_requested = self.cancel.is_cancelled();
        status
    }
}

/// 登记表的内部状态：运行与终态在**同一把锁**下。
///
/// 为什么不能分两把锁：`finish` 需要“移除运行 + 写终态”两步，`begin` 需要
/// “登记运行 + 清掉上一条终态”两步。分开拿锁时，两个两步动作可以交错成
/// “旧运行已移除 → 新运行已登记并清空终态 → 旧终态落盘”，于是列表里同时出现
/// 新运行与上一次的结局。把两个映射放进一个结构、只拿一次锁，这类交错在结构上
/// 不存在，不靠时序运气。
struct Registry {
    runs: BTreeMap<MachineId, Running>,
    last: BTreeMap<MachineId, SnapshotRunOutcome>,
}

/// 一次完成事件的结果类型。用来让同一张登记表收尾两种长任务，而不把克隆结果
/// 伪装成快照条目。
enum RunProduct<'a> {
    Snapshot(Result<&'a SnapshotEntry, &'a ServiceError>),
    Clone(Result<&'a SnapshotCloneReport, &'a ServiceError>),
    Restore(Result<&'a SnapshotRestoreReport, &'a ServiceError>),
    Delete(Result<&'a SnapshotDeleteReport, &'a ServiceError>),
}

/// 完成事件的归属：只有当前登记的同一个 `task_id` 才能写终态。
struct Owner {
    task_id: SnapshotRunId,
}

/// 运行登记表。所有方法都在调用线程上快速返回，不复制磁盘。
pub(crate) struct SnapshotRuns {
    registry: Mutex<Registry>,
    /// 本进程内的运行序号。受理时分配，`running` 与 `last_run` 用它对齐。
    next_id: AtomicU64,
    clock: Arc<dyn Clock>,
    /// 活动写入回调；不持有登记表锁时调用，避免 SQLite I/O 阻塞快照状态查询。
    activity: Option<Arc<dyn Fn(ActivityEvent) + Send + Sync>>,
    /// 跨开始/终态活动的顺序锁：终态先拿它再拿登记表锁，开始事件在登记后拿它
    /// 写库，保证旧运行终态一定落在新运行开始事件之前。只串行化活动写入，
    /// 不覆盖任何 SQLite 调用之外的临界区，也不进入全局协调锁。
    activity_order: Arc<Mutex<()>>,
}

impl std::fmt::Debug for SnapshotRuns {
    /// 只报告数量，不打印令牌、客户端标识与进度单元。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        formatter
            .debug_struct("SnapshotRuns")
            .field("running", &registry.runs.len())
            .field("finished", &registry.last.len())
            .finish()
    }
}

impl SnapshotRuns {
    /// 绑定一个时钟用于“受理时刻”与“结束时刻”。构造不创建线程，也不碰磁盘。
    #[cfg(test)]
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            registry: Mutex::new(Registry {
                runs: BTreeMap::new(),
                last: BTreeMap::new(),
            }),
            next_id: AtomicU64::new(1),
            clock,
            activity: None,
            activity_order: Arc::new(Mutex::new(())),
        }
    }

    /// 带活动回调的构造：管理器把同一次运行的开始与终态写进同一 SQLite；
    /// 测试与旧调用继续使用无回调的 `new`，不被迫依赖存储。
    pub(crate) fn new_with_activity(
        clock: Arc<dyn Clock>,
        activity: Arc<dyn Fn(ActivityEvent) + Send + Sync>,
    ) -> Self {
        Self {
            registry: Mutex::new(Registry {
                runs: BTreeMap::new(),
                last: BTreeMap::new(),
            }),
            next_id: AtomicU64::new(1),
            clock,
            activity: Some(activity),
            activity_order: Arc::new(Mutex::new(())),
        }
    }

    /// 共享活动顺序锁的句柄；管理器在工作线程启动前用它记录开始事件，
    /// 不把 SQLite 写入放进全局协调锁。
    pub(crate) fn activity_order(&self) -> Arc<Mutex<()>> {
        self.activity_order.clone()
    }

    /// 同一瞬间的运行与终态。
    ///
    /// 不变量：两者**不会同时存在**。`begin` 登记运行的同时清掉上一条终态，
    /// `finish` 移除运行的同时写终态，两步各自在一个临界区里完成。这里直接返回
    /// 应用层的 [`SnapshotObservation`]：对外只有这一个成对读取入口，调用方
    /// （UI / 控制通道）没有机会分两次查询再自行拼装。
    pub(crate) fn observe(
        &self,
        machine_id: MachineId,
    ) -> Result<taovm_application::SnapshotObservation, ServiceError> {
        let registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(taovm_application::SnapshotObservation {
            running: registry.runs.get(&machine_id).map(Running::status),
            last: registry.last.get(&machine_id).cloned(),
        })
    }

    /// 登记一次运行。返回的守卫在离开作用域时撤销登记。
    ///
    /// 调用方必须已经在同一临界区内确认“没有安装会话、没有别的运行”，否则两个
    /// 检查各自通过后仍会同时开始。守卫与运行同寿命，所以这里不接受“登记后忘记清理”。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin(
        self: &Arc<Self>,
        machine_id: MachineId,
        origin: SnapshotOrigin,
        client: Option<String>,
        request: &SnapshotCreateRequest,
        cancel: &CancelToken,
        progress: Arc<ProgressCell>,
    ) -> Result<(RunReservation, SnapshotTaskStatus), ServiceError> {
        self.begin_run(
            machine_id,
            SnapshotTaskKind::Create,
            origin,
            client,
            request.label.as_deref(),
            cancel,
            progress,
        )
    }

    /// 登记一次运行（创建快照或克隆）。返回的守卫在离开作用域时撤销登记。
    ///
    /// 调用方必须已经在同一临界区内确认“没有安装会话、没有别的运行”，否则两个
    /// 检查各自通过后仍会同时开始。守卫与运行同寿命，所以这里不接受“登记后忘记清理”。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_run(
        self: &Arc<Self>,
        machine_id: MachineId,
        kind: SnapshotTaskKind,
        origin: SnapshotOrigin,
        client: Option<String>,
        raw_label: Option<&str>,
        cancel: &CancelToken,
        progress: Arc<ProgressCell>,
    ) -> Result<(RunReservation, SnapshotTaskStatus), ServiceError> {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if registry.runs.contains_key(&machine_id) {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                "这台机器已有一个快照或克隆任务在进行",
            )
            .retryable(true)
            .with_hint("用 snapshot_list 查看进度，或先取消该任务；同一台机器不会并行复制磁盘"));
        }
        let task_id = SnapshotRunId::from_counter(self.next_id.fetch_add(1, Ordering::SeqCst));
        let running = Running {
            task_id,
            machine_id,
            origin,
            kind,
            client,
            label: raw_label.and_then(normalize_snapshot_label),
            started_at: self.clock.now(),
            cancel: cancel.clone(),
            progress,
        };
        let status = running.status();
        registry.runs.insert(machine_id, running);
        // 终态随新一次运行开始而失效：否则客户端会同时看到“正在跑第 2 次”与
        // “第 1 次失败”，并把旧结局当成这次的结局。清空与登记在同一个临界区里，
        // 因此不存在“先登记、后清空”的窗口。
        registry.last.remove(&machine_id);
        drop(registry);
        Ok((
            RunReservation {
                runs: self.clone(),
                machine_id,
                task_id,
                finished: false,
            },
            status,
        ))
    }

    /// 把事件交给已装配的活动回调；没有回调时静默忽略（测试替身）。
    fn emit_activity(&self, event: ActivityEvent) {
        if let Some(activity) = &self.activity {
            activity(event);
        }
    }

    /// 记录终态并撤销登记。成功、失败、取消三条路径都走这里。
    ///
    /// 原子性：移除运行与写终态在同一个临界区里，读者不会看到“运行已消失、终态还没写”
    /// 或反过来的半成品状态。
    ///
    /// `task_id` 是迟到事件的判断依据：只有当前登记的那条运行才能把自己的终态写进去。
    /// 如果一个旧守卫（或一个晚到的完成）带着已不存在的 `task_id` 进来，它既不会
    /// 移除新运行，也不会用旧结局覆盖新状态。
    fn finish_product(&self, product: RunProduct<'_>, machine_id: MachineId, owner: Owner) {
        // 先持有活动顺序锁再移除运行：新运行只能在本运行离开登记表后登记，
        // 因而它的开始事件必然排在本次终态之后；写库时登记表锁已释放。
        let _activity_order = self
            .activity_order
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let owns_machine = registry
            .runs
            .get(&machine_id)
            .is_some_and(|running| running.task_id == owner.task_id);
        if !owns_machine {
            // 迟到的完成（已被新运行取代、或这台机器没在跑）：丢弃，不改任何状态。
            return;
        }
        let Some(running) = registry.runs.remove(&machine_id) else {
            return;
        };
        let finished_at = self.clock.now();
        let activity_event = match &product {
            RunProduct::Snapshot(Ok(_)) => {
                ActivityEvent::new(machine_id, ActivityKind::SnapshotCreated)
            }
            RunProduct::Clone(Ok(_)) => {
                ActivityEvent::new(machine_id, ActivityKind::SnapshotCloned)
            }
            RunProduct::Restore(Ok(_)) => {
                ActivityEvent::new(machine_id, ActivityKind::SnapshotRestored)
            }
            RunProduct::Delete(Ok(_)) => {
                ActivityEvent::new(machine_id, ActivityKind::SnapshotDeleted)
            }
            RunProduct::Snapshot(Err(error))
            | RunProduct::Clone(Err(error))
            | RunProduct::Restore(Err(error))
            | RunProduct::Delete(Err(error)) => {
                if error.code() == ServiceErrorCode::Cancelled {
                    ActivityEvent::new(machine_id, ActivityKind::SnapshotCancelled)
                } else {
                    ActivityEvent::from_error(machine_id, ActivityKind::SnapshotFailed, error)
                }
            }
        };
        let outcome = match product {
            RunProduct::Snapshot(Ok(entry)) => SnapshotRunOutcome::succeeded(
                running.task_id,
                entry,
                running.origin,
                running.started_at,
                finished_at,
            ),
            RunProduct::Snapshot(Err(error)) => SnapshotRunOutcome::failed(
                running.task_id,
                running.machine_id,
                running.origin,
                running.kind,
                running.label.clone(),
                running.progress.phase(),
                error,
                running.started_at,
                finished_at,
            ),
            RunProduct::Clone(Ok(report)) => SnapshotRunOutcome::clone_succeeded(
                running.task_id,
                running.machine_id,
                report,
                running.origin,
                running.started_at,
                finished_at,
            ),
            RunProduct::Clone(Err(error)) => {
                let mut outcome = SnapshotRunOutcome::failed(
                    running.task_id,
                    running.machine_id,
                    running.origin,
                    running.kind,
                    running.label.clone(),
                    running.progress.phase(),
                    error,
                    running.started_at,
                    finished_at,
                );
                // 目标机器已经创建时，失败终态也必须带出它的标识；否则控制端只能
                // 看到失败，不能定位需要用户检查/保留的目标机器。
                outcome.target_machine_id = error.target_machine();
                outcome
            }
            RunProduct::Restore(Ok(report)) => SnapshotRunOutcome::restore_succeeded(
                running.task_id,
                running.machine_id,
                report,
                running.origin,
                running.started_at,
                finished_at,
            ),
            RunProduct::Restore(Err(error)) | RunProduct::Delete(Err(error)) => {
                SnapshotRunOutcome::failed(
                    running.task_id,
                    running.machine_id,
                    running.origin,
                    running.kind,
                    running.label.clone(),
                    running.progress.phase(),
                    error,
                    running.started_at,
                    finished_at,
                )
            }
            RunProduct::Delete(Ok(report)) => SnapshotRunOutcome::delete_succeeded(
                running.task_id,
                report,
                running.origin,
                running.started_at,
                finished_at,
            ),
        };
        registry.last.insert(machine_id, outcome);
        drop(registry);
        self.emit_activity(activity_event);
    }

    /// 测试与旧调用使用的快照完成入口；保留原来的形状，内部转成产品事件。
    #[cfg(test)]
    fn finish(
        &self,
        task_id: SnapshotRunId,
        machine_id: MachineId,
        result: Result<&SnapshotEntry, &ServiceError>,
    ) {
        self.finish_product(RunProduct::Snapshot(result), machine_id, Owner { task_id });
    }

    /// 工作台取消：用户拥有这台机器，可以停止任何来源的运行。
    ///
    /// 只用于工作台入口（包括“一键停止 AI 受理的复制”）：不比较客户端，因为用户
    /// 不存在“别人的任务”这个概念。控制入口不得调用它，见 [`Self::cancel_control`]。
    pub(crate) fn cancel(&self, machine_id: MachineId) -> Result<SnapshotTaskStatus, ServiceError> {
        let registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(running) = registry.runs.get(&machine_id) else {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "这台机器没有正在进行的快照任务",
            )
            .with_hint(
                "用 snapshot_list 查看磁盘上的真实状态与上一条终态；复制结束后的取消不再改变结果",
            ));
        };
        running.cancel.cancel();
        Ok(running.status())
    }

    /// 控制入口取消：只取消**同一客户端受理、且调用方刚观察到的那一次**运行。
    ///
    /// 三个条件（来源、客户端、`task_id`）都在同一把登记表锁内核对：
    /// - 来源必须是控制入口（工作台发起的不归控制通道管）；
    /// - `client` 必须是受理时记录的客户端——A 不能取消 B 的复制；
    /// - 当前 `task_id` 必须等于 `expected`。这最后一条是防“观察后运行换代”的关键：
    ///   若 A 结束、B 已受理，旧观察带来的旧 id 会不匹配，**不会**取消 B。
    ///
    /// 只设置取消令牌，不等待、不强杀；已写入的暂存文件保留。拒绝时不碰任何令牌，
    /// 因此下一次运行也不会被误停。
    pub(crate) fn cancel_control(
        &self,
        machine_id: MachineId,
        expected: Option<SnapshotRunId>,
        client: &str,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        let registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(running) = registry.runs.get(&machine_id) else {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "这台机器没有正在进行的快照任务",
            )
            .with_hint(
                "用 snapshot_list 查看磁盘上的真实状态与上一条终态；复制结束后的取消不再改变结果",
            ));
        };
        if running.origin != SnapshotOrigin::Control {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotNotOwned,
                "这个快照任务由工作台发起，控制通道不能取消它",
            )
            .with_hint(format!(
                "请在 TaoVM 工作台的快照页取消（当前阶段：{}）",
                running.status().phase.label()
            )));
        }
        if running.client.as_deref() != Some(client) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotNotOwned,
                "这个快照任务由另一个客户端受理，当前客户端不能取消它",
            )
            .with_hint("由发起它的客户端取消；用户接管、禁用入口或撤销授权会停止它"));
        }
        if expected != Some(running.task_id) {
            // 观察与取消之间运行已经换代：旧 id 绝不能落到新任务上。
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "快照任务已经变化（上一次可能已结束并开始了新一次）",
            )
            .retryable(true)
            .with_hint("重新读取 snapshot_list，确认当前的 task_id 后再取消"));
        }
        running.cancel.cancel();
        Ok(running.status())
    }

    /// 策略级停止：取消控制入口受理的运行；`client` 为 `None` 时全部。
    ///
    /// 为什么按客户端过滤：撤销一个客户端不应顺手停掉另一个客户端正在做的复制。
    /// 返回被置位的运行数，供控制台说清“停了几件事”。
    pub(crate) fn stop_control(&self, client: Option<&str>) -> usize {
        let registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut stopped = 0;
        for running in registry.runs.values() {
            if running.origin != SnapshotOrigin::Control {
                continue;
            }
            if let Some(wanted) = client
                && running.client.as_deref() != Some(wanted)
            {
                continue;
            }
            running.cancel.cancel();
            stopped += 1;
        }
        stopped
    }

    /// 在后台线程上受理并开始一次由控制入口发起的运行。
    ///
    /// 为什么先登记再启动线程：登记是“这台机器已被占用”的唯一判据，先登记才能让
    /// 紧接着的第二个请求立刻被拒；线程启动失败时守卫随闭包一起析构，登记自动撤销，
    /// 不会留下一个永远在跑的假状态。
    ///
    /// 门禁（一致性、空间、快照数量上限）在适配器里、真正写盘之前执行；它们被拒时
    /// 不会写任何磁盘记录，所以结果写进 `last`（进程事实）。客户端看到的是失败原因，
    /// 而不是一个假装在跑的任务。
    #[cfg(test)]
    pub(crate) fn start(
        self: &Arc<Self>,
        service: Arc<SnapshotService>,
        request: SnapshotCreateRequest,
        client: Option<String>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        self.start_gated(service, request, client, None)
    }

    /// 带开始闸门的受理：工作线程先等管理器在全局协调锁外写完开始事件再
    /// 真正进入适配器，既避免锁内 SQLite I/O，也避免开始/终态顺序颠倒。
    pub(crate) fn start_gated(
        self: &Arc<Self>,
        service: Arc<SnapshotService>,
        request: SnapshotCreateRequest,
        client: Option<String>,
        start_gate: Option<std::sync::mpsc::Receiver<()>>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        let machine_id = request.machine_id;
        let cancel = CancelToken::new();
        let progress = Arc::new(ProgressCell::default());
        let (reservation, status) = self.begin(
            machine_id,
            SnapshotOrigin::Control,
            client,
            &request,
            &cancel,
            progress.clone(),
        )?;
        let worker_progress: Arc<dyn SnapshotObserver> = progress;
        let worker_cancel = cancel;
        let worker_request = request;
        let spawned = std::thread::Builder::new()
            .name("taovm-snapshot".to_owned())
            .spawn(move || {
                if let Some(gate) = start_gate
                    && gate.recv().is_err()
                {
                    return;
                }
                // 守卫随线程存活：线程结束（成功/失败/取消/panic 展开）都会撤销登记；
                // 正常路径把结果写回登记表，panic 路径至少不会留下“在跑”的假状态。
                let mut reservation = reservation;
                let result =
                    service.create(&worker_request, &worker_cancel, worker_progress.as_ref());
                reservation.complete(result);
            });
        match spawned {
            Ok(_) => Ok(status),
            Err(error) => Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法启动快照工作线程：{error}"),
            )
            .retryable(true)
            .with_hint("确认系统资源充足后重试；没有启动任何复制")),
        }
    }

    /// 在后台线程上受理并开始一次由控制入口发起的克隆。
    ///
    /// 与 `start` 共用同一张登记表：同一台来源机器不会同时拍快照又克隆；取消/接管/撤销
    /// 也走同一套所有权检查。克隆结果不是 `SnapshotEntry`，所以终态单独构造。
    #[cfg(test)]
    pub(crate) fn start_clone(
        self: &Arc<Self>,
        service: Arc<SnapshotService>,
        request: SnapshotCloneRequest,
        client: Option<String>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        self.start_clone_gated(service, request, client, None)
    }

    /// 带开始闸门的克隆受理；同 `start_gated`，把开始事件写入放到协调锁外。
    pub(crate) fn start_clone_gated(
        self: &Arc<Self>,
        service: Arc<SnapshotService>,
        request: SnapshotCloneRequest,
        client: Option<String>,
        start_gate: Option<std::sync::mpsc::Receiver<()>>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        let machine_id = request.source_machine_id;
        let cancel = CancelToken::new();
        let progress = Arc::new(ProgressCell::default());
        let (reservation, status) = self.begin_run(
            machine_id,
            SnapshotTaskKind::Clone,
            SnapshotOrigin::Control,
            client,
            request.name.as_deref(),
            &cancel,
            progress.clone(),
        )?;
        let worker_progress: Arc<dyn taovm_application::SnapshotCloneObserver> = progress;
        let worker_cancel = cancel;
        let worker_request = request;
        let spawned = std::thread::Builder::new()
            .name("taovm-clone".to_owned())
            .spawn(move || {
                if let Some(gate) = start_gate
                    && gate.recv().is_err()
                {
                    return;
                }
                let mut reservation = reservation;
                let result = service.clone_from_snapshot(
                    &worker_request,
                    &worker_cancel,
                    worker_progress.as_ref(),
                );
                reservation.complete_clone(result);
            });
        match spawned {
            Ok(_) => Ok(status),
            Err(error) => Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法启动克隆工作线程：{error}"),
            )
            .retryable(true)
            .with_hint("确认系统资源充足后重试；没有创建新机器")),
        }
    }
}

impl Drop for SnapshotRuns {
    /// 退出时先请求取消所有运行。
    ///
    /// 为什么不 join：进程退出路径上不能阻塞几十秒；每个块检查点都是 4 MiB，令牌
    /// 置位后工作线程会很快停下并写回“已取消”。即使没来得及停下，也不会产生
    /// “看起来完整”的快照——清单只在发布阶段用 `create_new` 写一次。
    fn drop(&mut self) {
        let registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for running in registry.runs.values() {
            running.cancel.cancel();
        }
    }
}

/// 一次运行的登记守卫。离开作用域时撤销登记；显式 [`Self::complete`] 时写入终态。
pub(crate) struct RunReservation {
    runs: Arc<SnapshotRuns>,
    machine_id: MachineId,
    /// 本守卫拥有的运行。撤销登记时只认这一条，避免误删后来登记的新运行。
    task_id: SnapshotRunId,
    /// 已经交过终态：析构时不再重复撤销（`complete` 已经移除）。
    finished: bool,
}

impl RunReservation {
    /// 写入终态并释放登记。成功/失败/取消都由同一条路径收尾。
    ///
    /// 终态只写一次：`complete` 把本守卫的 `task_id` 交给登记表，登记表按它判断
    /// 这条运行是否仍然是这台机器的当前运行。
    pub(crate) fn complete(&mut self, result: Result<SnapshotEntry, ServiceError>) {
        self.runs.finish_product(
            RunProduct::Snapshot(match &result {
                Ok(entry) => Ok(entry),
                Err(error) => Err(error),
            }),
            self.machine_id,
            Owner {
                task_id: self.task_id,
            },
        );
        self.finished = true;
    }

    /// 克隆运行的终态。目标机器标识随结果返回，调用方不需要再猜。
    pub(crate) fn complete_clone(&mut self, result: Result<SnapshotCloneReport, ServiceError>) {
        self.runs.finish_product(
            RunProduct::Clone(match &result {
                Ok(report) => Ok(report),
                Err(error) => Err(error),
            }),
            self.machine_id,
            Owner {
                task_id: self.task_id,
            },
        );
        self.finished = true;
    }

    /// 就地恢复运行的终态。
    pub(crate) fn complete_restore(&mut self, result: Result<SnapshotRestoreReport, ServiceError>) {
        self.runs.finish_product(
            RunProduct::Restore(match &result {
                Ok(report) => Ok(report),
                Err(error) => Err(error),
            }),
            self.machine_id,
            Owner {
                task_id: self.task_id,
            },
        );
        self.finished = true;
    }

    /// 快照删除运行的终态。
    pub(crate) fn complete_delete(&mut self, result: Result<SnapshotDeleteReport, ServiceError>) {
        self.runs.finish_product(
            RunProduct::Delete(match &result {
                Ok(report) => Ok(report),
                Err(error) => Err(error),
            }),
            self.machine_id,
            Owner {
                task_id: self.task_id,
            },
        );
        self.finished = true;
    }
}

impl Drop for RunReservation {
    /// 撤销登记（没有交过终态时）。只移除**自己的**那条运行：
    /// 如果这台机器已经属于一条更新的运行，旧守卫不能把它抹掉。
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut registry = self
            .runs
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let owns_machine = registry
            .runs
            .get(&self.machine_id)
            .is_some_and(|running| running.task_id == self.task_id);
        if owns_machine {
            registry.runs.remove(&self.machine_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use taovm_application::{
        SnapshotLibrary, SnapshotReadiness, SnapshotVerifyReport, SnapshotWorkspace,
    };
    use taovm_domain::SnapshotId;

    /// 固定时钟：受理与结束时刻必须来自时钟，而不是系统时间。
    struct FixedClock;

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(99)
        }
    }

    /// 会阻塞到测试放行的假适配器，用来观察“已受理但未完成”的真实形态。
    struct BlockingWorkspace {
        entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        /// 让 `create` 直接拒绝（模拟门禁失败：什么都没有写）。
        reject: bool,
        observed_cancel: Mutex<bool>,
    }

    impl SnapshotWorkspace for BlockingWorkspace {
        fn readiness(&self, _id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
            Ok(SnapshotReadiness::default())
        }

        fn library(&self, _id: MachineId) -> Result<SnapshotLibrary, ServiceError> {
            Ok(SnapshotLibrary::default())
        }

        fn create(
            &self,
            _request: &SnapshotCreateRequest,
            cancel: &CancelToken,
            _observer: &dyn SnapshotObserver,
        ) -> Result<SnapshotEntry, ServiceError> {
            if self.reject {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "这台机器正在运行，无法保证系统盘静止",
                ));
            }
            if let Some(sender) = self
                .entered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                let _ = sender.send(());
            }
            if let Some(receiver) = self
                .release
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                let _ = receiver.recv_timeout(std::time::Duration::from_secs(5));
            }
            *self
                .observed_cancel
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = cancel.is_cancelled();
            Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "假的失败",
            ))
        }

        fn verify(
            &self,
            machine_id: MachineId,
            id: SnapshotId,
            _cancel: &CancelToken,
            _observer: &dyn SnapshotObserver,
        ) -> Result<SnapshotVerifyReport, ServiceError> {
            Ok(SnapshotVerifyReport {
                machine_id,
                id,
                ok: true,
                checked_bytes: 0,
                checksum_sha256: None,
                manifest_sha256: None,
                verified_at: Timestamp::from_millis(1),
                issues: Vec::new(),
            })
        }
    }

    /// 建一套“受理后阻塞”的装置。
    fn harness() -> (
        Arc<SnapshotRuns>,
        Arc<SnapshotService>,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        harness_with(false)
    }

    /// 同上，可让适配器直接拒绝（门禁失败）。
    fn harness_with(
        reject: bool,
    ) -> (
        Arc<SnapshotRuns>,
        Arc<SnapshotService>,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = channel();
        let (release_tx, release_rx) = channel();
        let workspace = Arc::new(BlockingWorkspace {
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(Some(release_rx)),
            reject,
            observed_cancel: Mutex::new(false),
        });
        let service = Arc::new(SnapshotService::new(workspace, Arc::new(FixedClock)));
        let runs = Arc::new(SnapshotRuns::new(Arc::new(FixedClock)));
        (runs, service, entered_rx, release_tx)
    }

    /// 等终态出现：工作线程是分离的，测试必须等它把结果写回登记表。
    fn wait_finished(runs: &SnapshotRuns, machine: MachineId) -> SnapshotRunOutcome {
        for _ in 0..200 {
            if let Some(outcome) = runs.observe(machine).unwrap().last {
                return outcome;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("终态在 2 秒内没有出现");
    }

    /// 带闸门的控制入口受理在开始事件写入前不会进入适配器，避免开始/终态乱序。
    #[test]
    fn gated_start_waits_for_start_event_signal() {
        let (runs, service, entered, release) = harness();
        let machine = MachineId::new_v4();
        let (start_tx, start_rx) = std::sync::mpsc::channel();
        let status = runs
            .start_gated(
                service.clone(),
                SnapshotCreateRequest::new(machine),
                Some("client-a".to_owned()),
                Some(start_rx),
            )
            .unwrap();
        assert!(
            entered
                .recv_timeout(std::time::Duration::from_millis(80))
                .is_err(),
            "worker must wait for the start-event gate"
        );
        assert!(runs.observe(machine).unwrap().running.is_some());
        start_tx.send(()).unwrap();
        entered
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("worker enters after the gate is signalled");
        release.send(()).unwrap();
        let outcome = wait_finished(&runs, machine);
        assert_eq!(outcome.task_id, status.task_id);
    }

    /// 受理只报告“已受理”，不伪造进度；同一台机器第二次受理被拒绝。
    #[test]
    fn start_reports_accepted_and_refuses_a_second_run() {
        let (runs, service, entered, release) = harness();
        let machine = MachineId::new_v4();
        let status = runs
            .start(
                service.clone(),
                SnapshotCreateRequest::with_label(machine, "基线"),
                Some("client-a".to_owned()),
            )
            .unwrap();
        assert_eq!(status.machine_id, machine);
        assert_eq!(status.label.as_deref(), Some("基线"));
        assert_eq!(status.origin, SnapshotOrigin::Control);
        assert_eq!(status.phase, SnapshotPhase::Preparing);
        assert_eq!(status.started_at, Timestamp::from_millis(99));
        assert!(!status.cancel_requested);
        entered
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("工作线程没有进入适配器");
        let again = runs.start(service.clone(), SnapshotCreateRequest::new(machine), None);
        let error = again.expect_err("同机第二次受理必须被拒绝");
        assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
        assert!(runs.observe(machine).unwrap().running.is_some());
        release.send(()).unwrap();
    }

    /// 控制入口受理的任务可以取消，且重复取消仍返回同一个事实。
    #[test]
    fn cancel_marks_a_control_run_without_waiting() {
        let (runs, service, entered, release) = harness();
        let machine = MachineId::new_v4();
        let accepted = runs
            .start(
                service.clone(),
                SnapshotCreateRequest::new(machine),
                Some("client-a".to_owned()),
            )
            .unwrap();
        entered
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("工作线程没有进入适配器");
        let status = runs
            .cancel_control(machine, Some(accepted.task_id), "client-a")
            .unwrap();
        assert!(status.cancel_requested);
        assert!(
            runs.cancel_control(machine, Some(accepted.task_id), "client-a")
                .unwrap()
                .cancel_requested
        );
        release.send(()).unwrap();
    }

    /// 工作台发起的运行可见、可被互斥检查看见，但不能被控制通道隔空取消。
    #[test]
    fn desktop_run_is_visible_but_not_cancellable_from_control() {
        let (runs, _service, _entered, _release) = harness();
        let machine = MachineId::new_v4();
        let cancel = CancelToken::new();
        let progress = Arc::new(ProgressCell::default());
        let (_reservation, status) = runs
            .begin(
                machine,
                SnapshotOrigin::Desktop,
                None,
                &SnapshotCreateRequest::new(machine),
                &cancel,
                progress,
            )
            .unwrap();
        assert_eq!(status.origin, SnapshotOrigin::Desktop);
        let error = runs
            .cancel_control(machine, Some(status.task_id), "client-a")
            .expect_err("工作台任务不得被控制通道隔空取消");
        assert_eq!(error.code(), ServiceErrorCode::SnapshotNotOwned);
        assert!(!cancel.is_cancelled(), "拒绝时不得置位取消令牌");
        // 用户自己可以停下它：桌面入口不区分来源。
        assert!(runs.cancel(machine).unwrap().cancel_requested);
    }

    /// 策略停止（接管/禁用/撤销）只能停控制来源，且可按客户端精确停止。
    #[test]
    fn stop_control_targets_only_the_matching_control_runs() {
        let (runs, service, _entered, _release) = harness();
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        runs.start(
            service.clone(),
            SnapshotCreateRequest::new(first),
            Some("client-a".to_owned()),
        )
        .unwrap();
        runs.start(
            service.clone(),
            SnapshotCreateRequest::new(second),
            Some("client-b".to_owned()),
        )
        .unwrap();

        assert_eq!(runs.stop_control(Some("client-a")), 1);
        assert!(
            runs.observe(first)
                .unwrap()
                .running
                .unwrap()
                .cancel_requested,
            "被撤销的客户端自己的运行必须停下"
        );
        assert!(
            !runs
                .observe(second)
                .unwrap()
                .running
                .unwrap()
                .cancel_requested,
            "另一个客户端的运行不受影响"
        );
        // 接管/禁用不带客户端：它停的是**所有**仍在跑的控制来源运行（包括已经要求
        // 停止但还没退出的那条），这样用户看到的“已停止 N 个”总是当下的总数。
        assert_eq!(runs.stop_control(None), 2);
        assert!(
            runs.observe(second)
                .unwrap()
                .running
                .unwrap()
                .cancel_requested
        );
    }

    /// 克隆受理走同一张登记表：终态必须指向新机器，而不是伪造一个快照条目。
    #[test]
    fn clone_run_records_the_target_machine_in_its_outcome() {
        struct CloneWorkspace;
        impl SnapshotWorkspace for CloneWorkspace {
            fn readiness(&self, _id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
                Ok(SnapshotReadiness::default())
            }
            fn library(&self, _id: MachineId) -> Result<SnapshotLibrary, ServiceError> {
                Ok(SnapshotLibrary::default())
            }
            fn create(
                &self,
                _request: &SnapshotCreateRequest,
                _cancel: &CancelToken,
                _observer: &dyn SnapshotObserver,
            ) -> Result<SnapshotEntry, ServiceError> {
                Err(ServiceError::new(ServiceErrorCode::SnapshotFailed, "不用"))
            }
            fn verify(
                &self,
                _machine_id: MachineId,
                _id: SnapshotId,
                _cancel: &CancelToken,
                _observer: &dyn SnapshotObserver,
            ) -> Result<SnapshotVerifyReport, ServiceError> {
                Err(ServiceError::new(ServiceErrorCode::SnapshotFailed, "不用"))
            }
            fn clone_from_snapshot(
                &self,
                request: &taovm_application::SnapshotCloneRequest,
                _cancel: &CancelToken,
                _observer: &dyn taovm_application::SnapshotCloneObserver,
            ) -> Result<taovm_application::SnapshotCloneReport, ServiceError> {
                let target = MachineId::new_v4();
                Ok(taovm_application::SnapshotCloneReport {
                    source_machine_id: request.source_machine_id,
                    snapshot_id: request.snapshot_id,
                    target_machine_id: target,
                    target_name: "副本".to_owned(),
                    target_revision: 3,
                    disk_bytes: 1,
                    copied_bytes: 1,
                    disk_sha256: "a".repeat(64),
                    boot_volume_bytes: 0,
                    completed_at: Timestamp::from_millis(2),
                    warnings: Vec::new(),
                })
            }
        }
        let service = Arc::new(SnapshotService::new(
            Arc::new(CloneWorkspace),
            Arc::new(FixedClock),
        ));
        let runs = Arc::new(SnapshotRuns::new(Arc::new(FixedClock)));
        let source = MachineId::new_v4();
        let snapshot = SnapshotId::new_v4();
        let status = runs
            .start_clone(
                service,
                taovm_application::SnapshotCloneRequest::confirmed_as(source, snapshot, None),
                Some("client-a".to_owned()),
            )
            .expect("clone accepted");
        assert_eq!(status.machine_id, source);
        let outcome = wait_finished(&runs, source);
        assert_eq!(outcome.task_id, status.task_id);
        assert_eq!(outcome.task_kind, SnapshotTaskKind::Clone);
        assert!(outcome.target_machine_id.is_some());
        assert_eq!(outcome.target_name.as_deref(), Some("副本"));
        assert_eq!(outcome.snapshot_id, Some(snapshot));
    }

    /// 失败克隆已创建目标机器时，终态必须带出目标标识供控制端定位。
    #[test]
    fn failed_clone_outcome_keeps_the_created_target_machine_id() {
        struct FailCloneWorkspace {
            target: MachineId,
        }
        impl SnapshotWorkspace for FailCloneWorkspace {
            fn readiness(&self, _id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
                Ok(SnapshotReadiness::default())
            }
            fn library(&self, _id: MachineId) -> Result<SnapshotLibrary, ServiceError> {
                Ok(SnapshotLibrary::default())
            }
            fn create(
                &self,
                _request: &SnapshotCreateRequest,
                _cancel: &CancelToken,
                _observer: &dyn SnapshotObserver,
            ) -> Result<SnapshotEntry, ServiceError> {
                Err(ServiceError::new(ServiceErrorCode::SnapshotFailed, "不用"))
            }
            fn verify(
                &self,
                _machine_id: MachineId,
                _id: SnapshotId,
                _cancel: &CancelToken,
                _observer: &dyn SnapshotObserver,
            ) -> Result<SnapshotVerifyReport, ServiceError> {
                Err(ServiceError::new(ServiceErrorCode::SnapshotFailed, "不用"))
            }
            fn clone_from_snapshot(
                &self,
                _request: &taovm_application::SnapshotCloneRequest,
                _cancel: &CancelToken,
                _observer: &dyn taovm_application::SnapshotCloneObserver,
            ) -> Result<taovm_application::SnapshotCloneReport, ServiceError> {
                Err(
                    ServiceError::new(ServiceErrorCode::SnapshotFailed, "复制失败")
                        .with_target_machine(self.target),
                )
            }
        }
        let target = MachineId::new_v4();
        let service = Arc::new(SnapshotService::new(
            Arc::new(FailCloneWorkspace { target }),
            Arc::new(FixedClock),
        ));
        let runs = Arc::new(SnapshotRuns::new(Arc::new(FixedClock)));
        let source = MachineId::new_v4();
        runs.start_clone(
            service,
            taovm_application::SnapshotCloneRequest::confirmed_as(
                source,
                SnapshotId::new_v4(),
                None,
            ),
            None,
        )
        .expect("clone accepted");
        let outcome = wait_finished(&runs, source);
        assert_eq!(outcome.state, taovm_application::SnapshotRunState::Failed);
        assert_eq!(outcome.target_machine_id, Some(target));
    }

    /// 门禁失败也必须留下可查的终态：客户端受理后不能“什么也查不到”。
    #[test]
    fn rejected_start_leaves_a_queryable_failed_outcome() {
        let (runs, service, _entered, _release) = harness_with(true);
        let machine = MachineId::new_v4();
        runs.start(
            service.clone(),
            SnapshotCreateRequest::with_label(machine, "基线"),
            Some("client-a".to_owned()),
        )
        .unwrap();
        let outcome = wait_finished(&runs, machine);
        assert_eq!(outcome.state, taovm_application::SnapshotRunState::Failed);
        assert_eq!(outcome.code.as_deref(), Some("TAOVM_APP_SNAPSHOT_BLOCKED"));
        assert!(
            outcome
                .message
                .as_deref()
                .unwrap_or("")
                .contains("正在运行")
        );
        assert_eq!(outcome.origin, SnapshotOrigin::Control);
        assert_eq!(outcome.label.as_deref(), Some("基线"));
        assert!(!outcome.cancel_requested, "门禁拒绝不是取消");
        assert!(
            runs.observe(machine).unwrap().running.is_none(),
            "终态之后不应再显示为在跑"
        );
    }

    /// 复制中途失败也会记终态，并从“在跑”里移除；`task_id` 必须与受理时一致。
    #[test]
    fn failed_copy_records_the_terminal_state() {
        let (runs, service, entered, release) = harness();
        let machine = MachineId::new_v4();
        let accepted = runs
            .start(service.clone(), SnapshotCreateRequest::new(machine), None)
            .unwrap();
        entered
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("工作线程没有进入适配器");
        release.send(()).unwrap();
        let outcome = wait_finished(&runs, machine);
        assert_eq!(outcome.state, taovm_application::SnapshotRunState::Failed);
        assert_eq!(outcome.code.as_deref(), Some("TAOVM_APP_SNAPSHOT_FAILED"));
        assert_eq!(
            outcome.task_id, accepted.task_id,
            "终态必须指向受理时给出的那个运行"
        );
        assert!(runs.observe(machine).unwrap().running.is_none());
    }

    /// 开始新一次运行必须让上一条终态失效。
    ///
    /// 否则客户端会在同一次读取里看到“正在跑第 2 次”与“第 1 次失败”，把旧结局当成本次
    /// 结局。用例用阻塞的假适配器把第二次运行固定在运行中，因此这条断言不靠时序。
    #[test]
    fn starting_a_new_run_clears_the_previous_outcome() {
        let (runs, service, entered, release) = harness();
        let machine = MachineId::new_v4();

        let first = runs
            .start(service.clone(), SnapshotCreateRequest::new(machine), None)
            .unwrap();
        entered
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("第一次运行没有进入适配器");
        release.send(()).unwrap();
        let finished = wait_finished(&runs, machine);
        assert_eq!(finished.task_id, first.task_id);

        // 第二次受理：运行仍在进行（适配器阻塞），但上一条终态必须已经消失。
        let second = runs
            .start(service.clone(), SnapshotCreateRequest::new(machine), None)
            .unwrap();
        assert_ne!(second.task_id, first.task_id, "每次运行都有独立的标识");
        // 必须在**同一次** observation 里断言：分两次读会重新引入“在跑第 2 次 +
        // 第 1 次失败”的假状态。
        let observed = runs.observe(machine).unwrap();
        assert!(observed.running.is_some(), "第二次运行应该已登记");
        assert!(observed.last.is_none(), "上一条终态必须随新运行开始而失效");
        assert_eq!(
            observed.running.unwrap().task_id,
            second.task_id,
            "running 必须就是刚受理的那条运行"
        );
    }

    /// 登记守卫离开作用域后必须释放，否则这台机器会被自己挡住。
    #[test]
    fn reservation_releases_the_registration() {
        let (runs, _service, _entered, _release) = harness();
        let machine = MachineId::new_v4();
        let cancel = CancelToken::new();
        let progress = Arc::new(ProgressCell::default());
        let (reservation, _status) = runs
            .begin(
                machine,
                SnapshotOrigin::Desktop,
                None,
                &SnapshotCreateRequest::new(machine),
                &cancel,
                progress,
            )
            .unwrap();
        assert!(runs.observe(machine).unwrap().running.is_some());
        drop(reservation);
        assert!(runs.observe(machine).unwrap().running.is_none());
        assert!(
            runs.observe(machine).unwrap().last.is_none(),
            "没有终态的运行不应伪造一条"
        );
    }

    /// 没有登记过的机器不能被“隔空取消”。
    #[test]
    fn cancel_without_a_run_is_refused() {
        let (runs, _service, _entered, _release) = harness();
        let error = runs
            .cancel_control(MachineId::new_v4(), None, "client-a")
            .expect_err("没有运行时必须拒绝");
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
    }

    /// 控制取消必须同时核对客户端与 `task_id`，且整次核对在同一把锁内。
    ///
    /// 这是审查复现的跨客户端边界：A 受理的复制不能被 B 取消；即使同一客户端，
    /// “观察 → 取消”之间运行换代（旧 id 已结束、新 id 已受理）也不能把取消落到
    /// 新任务上。两种拒绝都不允许置位令牌；用户入口仍可以停止任何来源。
    #[test]
    fn control_cancel_checks_client_and_task_id_inside_the_lock() {
        let (runs, _service, _entered, _release) = harness();
        let machine = MachineId::new_v4();
        let cancel_a = CancelToken::new();
        let progress = Arc::new(ProgressCell::default());
        let (reservation_a, first) = runs
            .begin(
                machine,
                SnapshotOrigin::Control,
                Some("client-a".to_owned()),
                &SnapshotCreateRequest::new(machine),
                &cancel_a,
                progress,
            )
            .unwrap();

        // 另一个客户端不能取消 A 的复制。
        let denied = runs
            .cancel_control(machine, Some(first.task_id), "client-b")
            .expect_err("B 不得取消 A 的复制");
        assert_eq!(denied.code(), ServiceErrorCode::SnapshotNotOwned);
        assert!(!cancel_a.is_cancelled(), "拒绝时不得置位 A 的令牌");

        // A 自己可以取消刚观察到的那一条。
        assert!(
            runs.cancel_control(machine, Some(first.task_id), "client-a")
                .unwrap()
                .cancel_requested
        );
        drop(reservation_a);
        assert!(runs.observe(machine).unwrap().running.is_none());

        // 同一客户端开始下一条：旧观察带来的旧 task_id 不得取消它。
        let cancel_b = CancelToken::new();
        let progress_b = Arc::new(ProgressCell::default());
        let (reservation_b, second) = runs
            .begin(
                machine,
                SnapshotOrigin::Control,
                Some("client-a".to_owned()),
                &SnapshotCreateRequest::new(machine),
                &cancel_b,
                progress_b,
            )
            .unwrap();
        let stale = runs
            .cancel_control(machine, Some(first.task_id), "client-a")
            .expect_err("旧 task_id 不得落到新任务上");
        assert_eq!(stale.code(), ServiceErrorCode::InvalidState);
        assert!(stale.is_retryable());
        assert!(!cancel_b.is_cancelled(), "下一步运行不得被旧观察取消");
        assert_eq!(
            runs.observe(machine).unwrap().running.unwrap().task_id,
            second.task_id
        );

        // 用户接管/工作台入口仍可停止任何来源，包括这一步控制运行。
        assert!(runs.cancel(machine).unwrap().cancel_requested);
        assert!(cancel_b.is_cancelled());
        drop(reservation_b);
    }

    /// 迟到的完成事件不得改写新运行的状态（审查复现的那条交错）。
    ///
    /// 旧实现的 `finish` 先移除运行、再（另拿一次锁）写终态；两步之间新的 `begin`
    /// 登记了运行并清空终态，旧终态随后落盘，列表就同时有“新一轮在跑”与“上一条失败”。
    /// 本用例按那个顺序驱动 API：只有当前 `task_id` 才能收尾。
    #[test]
    fn late_finish_cannot_overwrite_the_next_run() {
        let (runs, service, entered, release) = harness();
        let machine = MachineId::new_v4();

        // 第一次运行：正常收尾，留下终态。
        let first = runs
            .start(service.clone(), SnapshotCreateRequest::new(machine), None)
            .unwrap();
        entered
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("第一次运行没有进入适配器");
        release.send(()).unwrap();
        let first_outcome = wait_finished(&runs, machine);
        assert_eq!(first_outcome.task_id, first.task_id);

        // 第二次运行：登记并清掉上一条终态，但它还在跑（适配器阻塞）。
        let second = runs
            .start(service.clone(), SnapshotCreateRequest::new(machine), None)
            .unwrap();
        let running = runs.observe(machine).unwrap();
        assert_eq!(
            running.running.as_ref().map(|status| status.task_id),
            Some(second.task_id)
        );
        assert!(running.last.is_none(), "新运行开始时旧终态必须已经消失");

        // 迟到的旧完成：既不能移除第二次运行，也不能把旧结局写回去。
        let stale = ServiceError::new(ServiceErrorCode::SnapshotFailed, "旧运行的结局");
        runs.finish(first.task_id, machine, Err(&stale));
        let after_stale = runs.observe(machine).unwrap();
        assert_eq!(
            after_stale.running.as_ref().map(|status| status.task_id),
            Some(second.task_id),
            "迟到事件不能拿下正在跑的运行"
        );
        assert!(
            after_stale.last.is_none(),
            "迟到事件不能写出旧终态：{:?}",
            after_stale.last
        );

        // 只有第二次自己的 `task_id` 能收尾。
        let current = ServiceError::new(ServiceErrorCode::SnapshotFailed, "本次的结局");
        runs.finish(second.task_id, machine, Err(&current));
        let finished = runs.observe(machine).unwrap();
        assert!(finished.running.is_none());
        assert_eq!(
            finished.last.as_ref().map(|outcome| outcome.task_id),
            Some(second.task_id)
        );
    }

    /// 旧守卫（没交终态就析构的那条）不得抹掉后来登记的新运行。
    #[test]
    fn stale_reservation_cannot_remove_a_newer_run() {
        let (runs, _service, _entered, _release) = harness();
        let machine = MachineId::new_v4();
        let cancel = CancelToken::new();
        let progress = Arc::new(ProgressCell::default());

        let (stale_reservation, first) = runs
            .begin(
                machine,
                SnapshotOrigin::Desktop,
                None,
                &SnapshotCreateRequest::new(machine),
                &cancel,
                progress.clone(),
            )
            .unwrap();
        // 模拟“运行已收尾但守卫还没析构”的路径：直接写终态并移除运行。
        let error = ServiceError::new(ServiceErrorCode::SnapshotFailed, "旧运行");
        runs.finish(first.task_id, machine, Err(&error));

        // 新的运行接管了这台机器（begin 会清掉上一条终态）。
        let (new_reservation, second) = runs
            .begin(
                machine,
                SnapshotOrigin::Desktop,
                None,
                &SnapshotCreateRequest::new(machine),
                &cancel,
                progress,
            )
            .unwrap();
        assert_ne!(first.task_id, second.task_id);

        // 旧守卫现在才析构：它只能看，不能动手。
        drop(stale_reservation);
        assert_eq!(
            runs.observe(machine)
                .unwrap()
                .running
                .map(|status| status.task_id),
            Some(second.task_id),
            "旧守卫必须按 task_id 拒绝自己"
        );
        drop(new_reservation);
    }

    /// 并发读写时，“运行”与“终态”不会同时出现：观察是原子的。
    ///
    /// 旧实现把两个映射放在两把锁下，读者可以在 `status` 与 `last` 之间看到过渡态。
    /// 这里让写入者反复 begin/finish、观察者反复原子读取，固定那个不变量。
    #[test]
    fn observation_never_pairs_a_run_with_an_outcome() {
        let (runs, _service, _entered, _release) = harness();
        let machine = MachineId::new_v4();
        let writer = runs.clone();
        let cancel = CancelToken::new();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer_done = done.clone();

        let handle = std::thread::spawn(move || {
            for round in 0..300_u64 {
                let progress = Arc::new(ProgressCell::default());
                let (reservation, status) = writer
                    .begin(
                        machine,
                        SnapshotOrigin::Desktop,
                        None,
                        &SnapshotCreateRequest::new(machine),
                        &cancel,
                        progress,
                    )
                    .expect("单线程写入者不应被自己的上一次登记挡住");
                if round % 2 == 0 {
                    let error = ServiceError::new(ServiceErrorCode::SnapshotFailed, "轮次失败");
                    writer.finish(status.task_id, machine, Err(&error));
                }
                // 一半轮次靠守卫析构收尾，一半靠显式终态：两条路径都不能留下混合状态。
                drop(reservation);
            }
            writer_done.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        loop {
            let observation = runs.observe(machine).unwrap();
            assert!(
                !(observation.running.is_some() && observation.last.is_some()),
                "运行与终态不得同时出现：{observation:?}"
            );
            if done.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
        }
        handle.join().expect("写入线程不应 panic");
    }

    /// 进度只影响阶段与字节，不改写受理时刻与来源。
    #[test]
    fn progress_updates_keep_identity() {
        let (runs, _service, _entered, _release) = harness();
        let machine = MachineId::new_v4();
        let cancel = CancelToken::new();
        let progress = Arc::new(ProgressCell::default());
        let (_reservation, accepted) = runs
            .begin(
                machine,
                SnapshotOrigin::Control,
                Some("client-a".to_owned()),
                &SnapshotCreateRequest::new(machine),
                &cancel,
                progress.clone(),
            )
            .unwrap();
        progress.observe(SnapshotProgress {
            phase: SnapshotPhase::Copying,
            bytes_done: 3,
            bytes_total: 9,
            written_bytes: 3,
        });
        let status = runs.observe(machine).unwrap().running.expect("登记应仍在");
        assert_eq!(status.phase, SnapshotPhase::Copying);
        assert_eq!(status.bytes_total, 9);
        assert_eq!(status.started_at, accepted.started_at);
        assert_eq!(status.origin, SnapshotOrigin::Control);
    }
}
