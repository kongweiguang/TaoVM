// @author kongweiguang

//! Long-running tasks (install, migrate, snapshot, image import).
//!
//! Task cancellation has a deliberate two-phase shape:
//!
//! * A request during a cancellable stage stops work at the next checkpoint.
//! * A request during a non-cancellable stage records the intent but the task
//!   keeps running until it reaches a cancellable checkpoint. Claiming "已取消"
//!   while an installer is still writing a disk would be a lie.
//!
//! `Interrupted` is persisted by recovery so a restart can distinguish
//! "resumable from this stage" from "must be restarted or abandoned".

use crate::{
    error::{DomainError, DomainResult, ErrorCode},
    ids::OperationId,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Task families. The list is the plan's task surface; P04 only stores and
/// transitions them, it does not execute any of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Install,
    Migrate,
    SnapshotCreate,
    SnapshotRestore,
    Clone,
    ImageImport,
    ImageVerify,
    RuntimeInstall,
}

impl OperationKind {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Install => "安装系统",
            Self::Migrate => "迁移虚拟机",
            Self::SnapshotCreate => "创建快照",
            Self::SnapshotRestore => "恢复快照",
            Self::Clone => "克隆虚拟机",
            Self::ImageImport => "导入镜像",
            Self::ImageVerify => "校验镜像",
            Self::RuntimeInstall => "安装运行时",
        }
    }

    /// Whether an interrupted task of this kind may continue from its persisted
    /// stage. Disk-restoring work can resume; integrity verification is cheap and
    /// safer to repeat, so it is marked non-resumable.
    pub const fn resumable(self) -> bool {
        !matches!(self, Self::ImageVerify)
    }
}

impl fmt::Display for OperationKind {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Stages shared by all task kinds. `Verifying` and `Finalizing` are never
/// cancellable because they must leave a consistent on-disk result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStage {
    Queued,
    Preparing,
    Transferring,
    Installing,
    Verifying,
    Finalizing,
}

impl OperationStage {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Queued => "排队中",
            Self::Preparing => "准备中",
            Self::Transferring => "传输中",
            Self::Installing => "安装中",
            Self::Verifying => "校验中",
            Self::Finalizing => "收尾中",
        }
    }

    /// Hard prohibition: these stages must complete once entered.
    pub const fn cancellable_by_default(self) -> bool {
        !matches!(self, Self::Verifying | Self::Finalizing)
    }

    /// Callers may make an inherently cancellable stage non-cancellable (for
    /// example a critical install step), but never the other way round.
    pub const fn allows_cancellable(self, requested: bool) -> bool {
        !requested || self.cancellable_by_default()
    }
}

/// Persisted task status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationStatus {
    Queued,
    Running,
    CancelRequested,
    Cancelled,
    Succeeded,
    Failed,
    Interrupted,
}

impl OperationStatus {
    /// 供调用方判断是否还需要轮询。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Cancelled | Self::Succeeded | Self::Failed)
    }

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Queued => "排队中",
            Self::Running => "执行中",
            Self::CancelRequested => "等待取消",
            Self::Cancelled => "已取消",
            Self::Succeeded => "已完成",
            Self::Failed => "已失败",
            Self::Interrupted => "已中断",
        }
    }
}

impl fmt::Display for OperationStatus {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// What the caller must do after asking to cancel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelDisposition {
    /// Stop work now and call `confirm_cancelled`.
    Immediate,
    /// Finish the current non-cancellable stage; cancellation is honoured at the
    /// next cancellable checkpoint.
    Deferred,
    /// The task already finished; the request changed nothing.
    AlreadyFinished,
}

/// Result of advancing to the next stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvanceOutcome {
    Running,
    Cancelled,
}

/// One persisted task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    id: OperationId,
    kind: OperationKind,
    stage: OperationStage,
    status: OperationStatus,
    progress: Option<u8>,
    cancellable: bool,
    /// Survives interruption: a cancel requested before a restart must still be
    /// honoured at the next cancellable checkpoint, otherwise resuming would
    /// silently revoke the user's request.
    #[serde(default)]
    cancel_requested: bool,
    resumable: bool,
    message: Option<String>,
    created_at: Timestamp,
    updated_at: Timestamp,
}

impl Operation {
    /// New tasks start queued and cancellable; the executor picks them up later.
    pub fn new(kind: OperationKind, now: Timestamp) -> Self {
        Self {
            id: OperationId::new_v4(),
            kind,
            stage: OperationStage::Queued,
            status: OperationStatus::Queued,
            progress: None,
            cancellable: true,
            cancel_requested: false,
            resumable: kind.resumable(),
            message: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// 只读标识；调用方无法借此替换聚合身份。
    pub fn id(&self) -> OperationId {
        self.id
    }

    /// 只读任务/运行时类型，用于选择执行器与展示。
    pub fn kind(&self) -> OperationKind {
        self.kind
    }

    /// 只读阶段；阶段推进只能经过状态机方法。
    pub fn stage(&self) -> OperationStage {
        self.stage
    }

    /// 只读状态；调用方不能直接写入终态。
    pub fn status(&self) -> OperationStatus {
        self.status
    }

    /// 只读进度；未知进度保持 None，不伪造 0 或 100。
    pub fn progress(&self) -> Option<u8> {
        self.progress
    }

    /// 供执行器判断当前阶段能否真正停止。
    pub fn is_cancellable(&self) -> bool {
        self.cancellable
    }

    /// 取消意图跨重启保留，不能只看当前状态推断。
    pub fn is_cancel_requested(&self) -> bool {
        self.cancel_requested
    }

    /// 只有可续作任务允许从中断处继续，避免重跑破坏性步骤。
    pub fn is_resumable(&self) -> bool {
        self.resumable
    }

    /// 任务诊断消息；可能为空，不参与状态判定。
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// 创建时间只读，便于审计与诊断。
    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// 更新时间只读，便于判断记录新鲜度。
    pub fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    /// The executor's cooperative cancellation check. Only true when the current
    /// stage may actually stop.
    pub fn should_abort(&self) -> bool {
        self.cancel_requested && self.cancellable
    }

    /// Start executing from `Queued`.
    pub fn start(
        &mut self,
        stage: OperationStage,
        cancellable: bool,
        now: Timestamp,
    ) -> DomainResult<()> {
        if self.status != OperationStatus::Queued {
            return Err(self.transition_error("开始"));
        }
        self.enter_stage(stage, cancellable)?;
        self.status = OperationStatus::Running;
        self.updated_at = now;
        Ok(())
    }

    /// Move to the next stage. At entry to a cancellable stage, a pending cancel
    /// request wins and the task becomes `Cancelled` without starting that stage.
    pub fn advance(
        &mut self,
        stage: OperationStage,
        cancellable: bool,
        progress: Option<u8>,
        now: Timestamp,
    ) -> DomainResult<AdvanceOutcome> {
        if !matches!(
            self.status,
            OperationStatus::Running | OperationStatus::CancelRequested
        ) {
            return Err(self.transition_error("推进"));
        }
        if !OperationStage::allows_cancellable(stage, cancellable) {
            return Err(DomainError::new(
                ErrorCode::OperationNotCancellable,
                format!("「{}」阶段不允许取消，不能标记为可取消", stage.label()),
            )
            .with_hint("校验与收尾阶段必须完成；在之前的可取消阶段处理取消"));
        }
        if let Some(progress) = progress
            && progress > 100
        {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                format!("任务进度 {progress} 超出 0 至 100"),
            ));
        }
        self.updated_at = now;
        if self.is_cancel_pending() && cancellable {
            // The next stage is not entered: the checkpoint is exactly where the
            // task stops, so its persisted stage must not claim otherwise.
            self.progress = progress;
            self.status = OperationStatus::Cancelled;
            self.cancellable = false;
            self.message = Some(format!("在「{}」后的可取消检查点停止", self.stage.label()));
            return Ok(AdvanceOutcome::Cancelled);
        }
        self.enter_stage(stage, cancellable)?;
        self.progress = progress;
        Ok(AdvanceOutcome::Running)
    }

    /// Record a cancel request. During a non-cancellable stage the request is
    /// remembered but the task keeps running.
    pub fn request_cancel(&mut self, now: Timestamp) -> DomainResult<CancelDisposition> {
        match self.status {
            OperationStatus::Queued => {
                self.cancel_requested = true;
                self.status = OperationStatus::Cancelled;
                self.cancellable = false;
                self.message = Some("在开始前取消".to_owned());
                self.updated_at = now;
                Ok(CancelDisposition::Immediate)
            }
            OperationStatus::Running => {
                self.cancel_requested = true;
                self.status = OperationStatus::CancelRequested;
                self.message = Some(if self.cancellable {
                    "已请求取消，将在当前检查点停止".to_owned()
                } else {
                    format!("当前「{}」步骤不可中断，完成后再取消", self.stage.label())
                });
                self.updated_at = now;
                Ok(if self.cancellable {
                    CancelDisposition::Immediate
                } else {
                    CancelDisposition::Deferred
                })
            }
            OperationStatus::CancelRequested => {
                self.cancel_requested = true;
                self.updated_at = now;
                Ok(if self.cancellable {
                    CancelDisposition::Immediate
                } else {
                    CancelDisposition::Deferred
                })
            }
            status if status.is_terminal() => Ok(CancelDisposition::AlreadyFinished),
            _ => Err(self.transition_error("取消")),
        }
    }

    /// Confirm that the executor stopped. Only valid after a request.
    pub fn confirm_cancelled(&mut self, now: Timestamp) -> DomainResult<()> {
        if !self.cancel_requested {
            return Err(self.transition_error("确认取消"));
        }
        if !self.cancellable {
            return Err(DomainError::new(
                ErrorCode::OperationNotCancellable,
                format!("「{}」步骤不可中断，不能确认取消", self.stage.label()),
            )
            .with_hint("等待该步骤完成，或等任务进入可取消检查点"));
        }
        self.status = OperationStatus::Cancelled;
        self.updated_at = now;
        Ok(())
    }

    /// Work finished. A cancel request that lost the race does not turn a genuine
    /// success into a fake cancellation.
    pub fn complete(&mut self, now: Timestamp) -> DomainResult<()> {
        if !matches!(
            self.status,
            OperationStatus::Running | OperationStatus::CancelRequested
        ) {
            return Err(self.transition_error("完成"));
        }
        self.status = OperationStatus::Succeeded;
        self.progress = Some(100);
        self.cancellable = false;
        self.cancel_requested = false;
        self.updated_at = now;
        Ok(())
    }

    /// 失败是终态；取消意图与可取消标记不再有效。
    pub fn fail(&mut self, message: impl Into<String>, now: Timestamp) -> DomainResult<()> {
        if self.status.is_terminal() {
            return Err(self.transition_error("标记失败"));
        }
        self.status = OperationStatus::Failed;
        self.message = Some(message.into());
        self.cancellable = false;
        self.cancel_requested = false;
        self.updated_at = now;
        Ok(())
    }

    /// Restart recovery. Queued tasks stay queued (nothing has run); active
    /// tasks become `Interrupted` so the next executor decides resume/abandon.
    pub fn interrupt(&mut self, now: Timestamp) -> bool {
        match self.status {
            OperationStatus::Running | OperationStatus::CancelRequested => {
                self.status = OperationStatus::Interrupted;
                self.cancellable = false;
                self.message = Some(if self.resumable {
                    "客户端重启，任务已中断，可从当前阶段继续".to_owned()
                } else {
                    "客户端重启，任务已中断，需要重新开始".to_owned()
                });
                self.updated_at = now;
                true
            }
            _ => false,
        }
    }

    /// Continue an interrupted, resumable task at a caller-supplied stage.
    pub fn resume(
        &mut self,
        stage: OperationStage,
        cancellable: bool,
        now: Timestamp,
    ) -> DomainResult<()> {
        if self.status != OperationStatus::Interrupted {
            return Err(self.transition_error("继续"));
        }
        if !self.resumable {
            return Err(DomainError::new(
                ErrorCode::OperationNotCancellable,
                format!("{}不支持从中断处继续", self.kind.label()),
            )
            .with_hint("放弃该任务并重新开始"));
        }
        self.enter_stage(stage, cancellable)?;
        self.status = if self.cancel_requested {
            OperationStatus::CancelRequested
        } else {
            OperationStatus::Running
        };
        self.message = self
            .cancel_requested
            .then(|| "继续后将按重启前的取消请求停止".to_owned());
        self.updated_at = now;
        Ok(())
    }

    /// Explicitly give up an interrupted task.
    pub fn abandon(&mut self, now: Timestamp) -> DomainResult<()> {
        if self.status != OperationStatus::Interrupted {
            return Err(self.transition_error("放弃"));
        }
        self.status = OperationStatus::Cancelled;
        self.updated_at = now;
        Ok(())
    }

    /// 取消意图独立于状态保存，重启后仍可判断。
    fn is_cancel_pending(&self) -> bool {
        self.cancel_requested
    }

    /// 阶段入口统一拒绝不可取消阶段被错误标记。
    fn enter_stage(&mut self, stage: OperationStage, cancellable: bool) -> DomainResult<()> {
        if stage == OperationStage::Queued {
            return Err(DomainError::new(
                ErrorCode::OperationTransition,
                "执行阶段不能是排队",
            ));
        }
        if !OperationStage::allows_cancellable(stage, cancellable) {
            return Err(DomainError::new(
                ErrorCode::OperationNotCancellable,
                format!("「{}」阶段不允许取消", stage.label()),
            )
            .with_hint("校验与收尾阶段不可中断"));
        }
        self.stage = stage;
        self.cancellable = cancellable;
        Ok(())
    }

    /// 任务状态错误统一携带当前状态与动作。
    fn transition_error(&self, action: &str) -> DomainError {
        DomainError::new(
            ErrorCode::OperationTransition,
            format!(
                "任务「{}」在状态「{}」时不能{action}",
                self.kind.label(),
                self.status.label()
            ),
        )
        .with_hint("刷新任务状态后再操作")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试固定时间，保证生命周期断言可复现。
    fn now() -> Timestamp {
        Timestamp::from_millis(1_000)
    }

    /// 测试构造运行中的任务，覆盖取消检查点。
    fn running_operation() -> Operation {
        let mut operation = Operation::new(OperationKind::Install, now());
        operation
            .start(OperationStage::Preparing, true, now())
            .unwrap();
        operation
    }

    /// A cancel request inside a non-cancellable install step must not pretend
    /// the task stopped; it is remembered for the next checkpoint.
    #[test]
    fn cancel_during_non_cancellable_stage_is_deferred() {
        let mut operation = running_operation();
        operation
            .advance(OperationStage::Installing, false, Some(30), now())
            .unwrap();
        assert_eq!(
            operation.request_cancel(now()).unwrap(),
            CancelDisposition::Deferred
        );
        assert_eq!(operation.status(), OperationStatus::CancelRequested);
        assert!(!operation.should_abort());
        assert_eq!(
            operation.confirm_cancelled(now()).unwrap_err().code(),
            ErrorCode::OperationNotCancellable
        );
    }

    /// At the next cancellable checkpoint the pending request wins and the task
    /// does not enter that stage.
    #[test]
    fn pending_cancel_is_honoured_at_a_cancellable_checkpoint() {
        let mut operation = running_operation();
        operation
            .advance(OperationStage::Installing, false, Some(30), now())
            .unwrap();
        operation.request_cancel(now()).unwrap();
        let deferred = operation
            .advance(OperationStage::Finalizing, false, None, now())
            .unwrap();
        assert_eq!(deferred, AdvanceOutcome::Running);
        assert_eq!(operation.status(), OperationStatus::CancelRequested);

        let outcome = operation
            .advance(OperationStage::Transferring, true, Some(40), now())
            .unwrap();
        assert_eq!(outcome, AdvanceOutcome::Cancelled);
        assert_eq!(operation.status(), OperationStatus::Cancelled);
    }

    /// Cancelling a queued task is immediate and requires no checkpoint.
    #[test]
    fn queued_task_cancels_immediately() {
        let mut operation = Operation::new(OperationKind::SnapshotCreate, now());
        assert_eq!(
            operation.request_cancel(now()).unwrap(),
            CancelDisposition::Immediate
        );
        assert_eq!(operation.status(), OperationStatus::Cancelled);
    }

    /// Work that finishes while a cancel is pending is reported as succeeded,
    /// because that is what actually happened.
    #[test]
    fn completion_wins_the_cancel_race() {
        let mut operation = running_operation();
        operation.request_cancel(now()).unwrap();
        operation.complete(now()).unwrap();
        assert_eq!(operation.status(), OperationStatus::Succeeded);
        assert_eq!(
            operation.request_cancel(now()).unwrap(),
            CancelDisposition::AlreadyFinished
        );
    }

    /// Recovery marks active tasks interrupted; resumable ones can continue and
    /// non-resumable ones must be abandoned.
    #[test]
    fn interrupted_tasks_declare_resumability() {
        let mut resumable = running_operation();
        assert!(resumable.interrupt(now()));
        assert_eq!(resumable.status(), OperationStatus::Interrupted);
        resumable
            .resume(OperationStage::Transferring, true, now())
            .unwrap();
        assert_eq!(resumable.status(), OperationStatus::Running);

        let mut verify = Operation::new(OperationKind::ImageVerify, now());
        verify
            .start(OperationStage::Verifying, false, now())
            .unwrap();
        assert!(verify.interrupt(now()));
        assert!(!verify.is_resumable());
        assert_eq!(
            verify
                .resume(OperationStage::Verifying, false, now())
                .unwrap_err()
                .code(),
            ErrorCode::OperationNotCancellable
        );
        verify.abandon(now()).unwrap();
        assert_eq!(verify.status(), OperationStatus::Cancelled);
    }

    /// Verification/finalization can never be declared cancellable, so a caller
    /// cannot create a state where a half-verified result is committed.
    #[test]
    fn integrity_stages_reject_cancellable_flag() {
        for stage in [OperationStage::Verifying, OperationStage::Finalizing] {
            assert!(!OperationStage::allows_cancellable(stage, true));
            assert!(OperationStage::allows_cancellable(stage, false));
        }
        let mut operation = running_operation();
        assert_eq!(
            operation
                .advance(OperationStage::Verifying, true, None, now())
                .unwrap_err()
                .code(),
            ErrorCode::OperationNotCancellable
        );
    }

    /// Cancellation intent must survive an interruption; resuming cannot silently
    /// revoke a request the user already made.
    #[test]
    fn cancel_intent_survives_interruption() {
        let mut operation = running_operation();
        operation
            .advance(OperationStage::Installing, false, Some(20), now())
            .unwrap();
        operation.request_cancel(now()).unwrap();
        assert!(operation.interrupt(now()));
        assert_eq!(operation.status(), OperationStatus::Interrupted);
        assert!(operation.is_cancel_requested());
        operation
            .resume(OperationStage::Installing, false, now())
            .unwrap();
        assert_eq!(operation.status(), OperationStatus::CancelRequested);
        assert!(!operation.should_abort());
        let outcome = operation
            .advance(OperationStage::Preparing, true, None, now())
            .unwrap();
        assert_eq!(outcome, AdvanceOutcome::Cancelled);
    }

    /// A running task cannot silently return to the queue, which would make
    /// progress and stage disagree.
    #[test]
    fn running_task_cannot_return_to_queue() {
        let mut operation = running_operation();
        assert_eq!(
            operation
                .advance(OperationStage::Queued, true, None, now())
                .unwrap_err()
                .code(),
            ErrorCode::OperationTransition
        );
    }
}
