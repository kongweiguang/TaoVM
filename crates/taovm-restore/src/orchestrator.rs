// @author kongweiguang
//!
//! 编排器：把纯状态机与持久化存储组合成 P08 可调用的窄接口。
//!
//! 每个修改动作都遵循“改内存 → 原子提交状态 → 追加事件 → 返回结果”。提交失败
//! 时重新读盘，避免把未落盘的状态继续传递。启动必须走 `begin_launch`，它先持久化
//! `Launching` 再返回命令；P08 不得自己生成 permit 或绕过这一步。

use crate::command::LaunchPhase;
use crate::error::{Diagnostic, Error, ErrorCode, Result};
use crate::layout::RecoveryLayout;
use crate::preflight::{PreflightReport, PreflightRequest};
use crate::serial::{
    SerialMode, SerialProgress, progress_has_meaningful_change, read_serial_from,
    read_serial_tail_from,
};
use crate::state::{
    AcceleratorPolicy, ExitDecision, InstallRecord, LaunchAck, LaunchSpec, MediaReceipt,
    NextAction, Stage, serial_mode_for,
};
use crate::store::{OrchestratorEvent, PreparedMachine, StateStore};
use crate::time::Timestamp;
use std::path::{Path, PathBuf};
use taovm_images::{CancelToken as ImageCancelToken, NoopProgress, ProgressSink};

/// 可持久化的安装编排器。持有机器目录排它锁，直到 drop 或进程退出。
#[derive(Debug)]
pub struct Orchestrator {
    store: StateStore,
    record: InstallRecord,
    /// 原始文件增长独立于完整行消费偏移，只在当前持锁会话中跟踪。
    observed_serial_size: Option<u64>,
}

impl Orchestrator {
    /// 从预检报告创建全新机器。报告必须允许 prepare，且机器 ID 与请求一致。
    pub fn prepare(report: &PreflightReport, request: &PreflightRequest) -> Result<Self> {
        Self::prepare_with_accelerator_policy(report, request, AcceleratorPolicy::Whpx)
    }

    /// 以显式加速器兼容策略创建全新机器。策略在 `prepare` 时写入并持久化，
    /// 之后的 `open`/阶段规划只读取该记录，不能由调用方在启动阶段临时覆盖。
    pub fn prepare_with_accelerator_policy(
        report: &PreflightReport,
        request: &PreflightRequest,
        accelerator_policy: AcceleratorPolicy,
    ) -> Result<Self> {
        let PreparedMachine { store, record } =
            StateStore::prepare_with_accelerator_policy(report, request, accelerator_policy)?;
        Ok(Self {
            store,
            record,
            observed_serial_size: None,
        })
    }

    /// 打开安装状态并严格核对准备时的 P04 快照。
    pub fn open(machine_dir: &Path) -> Result<Self> {
        Self::from_existing_store(StateStore::open(machine_dir)?)
    }

    /// 用于进程对账。未到 Ready 时仍须通过完整的安装快照校验。
    pub fn open_for_reconciliation(machine_dir: &Path) -> Result<Self> {
        Self::from_existing_store(StateStore::open_for_reconciliation(machine_dir)?)
    }

    /// 从已持锁的存储加载状态，确保后续结算与打开时使用相同的校验。
    fn from_existing_store(store: StateStore) -> Result<Self> {
        let record = store.load()?;
        Ok(Self {
            store,
            record,
            observed_serial_size: None,
        })
    }

    /// 当前内存状态。调用方只读；修改必须走本类型的方法以持久化。
    pub fn record(&self) -> &InstallRecord {
        &self.record
    }

    /// 受控机器布局。
    pub fn layout(&self) -> &RecoveryLayout {
        self.store.layout()
    }

    /// 重新从磁盘读取状态；重置会话内串口大小基线，避免旧观测掩盖未消费分片。
    pub fn refresh(&mut self) -> Result<()> {
        self.record = self.store.load()?;
        self.observed_serial_size = None;
        Ok(())
    }

    /// 下一步动作；不生成 permit，不执行命令。
    pub fn next_action(&self) -> Result<NextAction> {
        self.record.next_action(self.layout())
    }

    /// 持锁保存固件终态与显式确认，再开放同一安装后阶段；旧修订不能重复消费。
    pub fn rearm_post_install_firmware_retry(
        &mut self,
        machine_id: uuid::Uuid,
        phase: LaunchPhase,
        next_attempt: u32,
        revision: u64,
        now: Timestamp,
    ) -> Result<()> {
        let before = self.record.clone();
        if let Err(error) = self.record.rearm_post_install_firmware_retry(
            machine_id,
            phase,
            next_attempt,
            revision,
            now.clone(),
        ) {
            self.record = before;
            return Err(error);
        }
        let to = self.record.stage;
        self.commit_at(
            &now,
            "post_install_firmware_retry_confirmed",
            Some(before.stage),
            Some(to),
            &format!(
                "phase={} previous_attempt={} next_attempt={next_attempt} revision={revision}",
                phase.as_str(),
                next_attempt - 1
            ),
        )
    }

    /// 显式退役恢复专用 installer.raw。只在已完成恢复/已安装阶段可用；只删这一个
    /// 普通文件，保留可写系统盘、启动卷和所有未知路径。
    pub fn retire_installer_media(&mut self, now: Timestamp) -> Result<()> {
        let before = self.record.clone();
        if let Err(error) = self.record.retire_installer_media(now.clone()) {
            self.record = before;
            return Err(error);
        }
        let stage = self.record.stage;
        self.commit_at(
            &now,
            "installer_retired",
            Some(stage),
            Some(stage),
            "explicit installer.raw retirement after promotion",
        )?;
        Ok(())
    }

    /// 为某阶段持久化 `Launching` 并返回带 permit 的启动描述。调用方必须先提交
    /// 本方法返回的状态，再让 P08 spawn；顺序不能颠倒。
    pub fn begin_launch(&mut self, phase: LaunchPhase, now: Timestamp) -> Result<LaunchSpec> {
        // Preserve the original one-shot behavior; the cancellable variant below
        // is used by the install adapter immediately after its own gate checks.
        let cancel = ImageCancelToken::new();
        let mut progress = NoopProgress;
        self.begin_launch_with(phase, now, &cancel, &mut progress)
    }

    /// Cancellable variant of [`Self::begin_launch`]. Media verification can
    /// hash tens of gigabytes; the shared cancel token lets the caller stop
    /// before or between bounded reads while the state still transitions only
    /// after verification succeeds.
    pub fn begin_launch_with(
        &mut self,
        phase: LaunchPhase,
        now: Timestamp,
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
    ) -> Result<LaunchSpec> {
        self.begin_launch_inner(phase, now, cancel, progress, None)
    }

    /// 安装执行把可取消的介质校验和空间预算合并为一次事务；任一失败都保留
    /// 原状态，不能先持久化许可再报告空间不足。
    pub fn begin_launch_with_space(
        &mut self,
        phase: LaunchPhase,
        now: Timestamp,
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
        policy: &crate::space::SpacePolicy,
    ) -> Result<LaunchSpec> {
        self.begin_launch_inner(phase, now, cancel, progress, Some(policy))
    }

    /// 保持成功才提交、失败恢复内存状态的既有事务边界。
    fn begin_launch_inner(
        &mut self,
        phase: LaunchPhase,
        now: Timestamp,
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
        policy: Option<&crate::space::SpacePolicy>,
    ) -> Result<LaunchSpec> {
        let serial_size = self.serial_size()?;
        let before = self.record.clone();
        // 先克隆布局，避免可变借用 record 时同时借用 store 中的 layout。
        let layout = self.layout().clone();
        let result = match policy {
            Some(policy) => self.record.begin_launch_with_space(
                phase,
                now.clone(),
                serial_size,
                &layout,
                cancel,
                progress,
                policy,
            ),
            None => self.record.begin_launch_with(
                phase,
                now.clone(),
                serial_size,
                &layout,
                cancel,
                progress,
            ),
        };
        let spec = match result {
            Ok(spec) => spec,
            Err(error) => {
                self.record = before;
                return Err(error);
            }
        };
        let from = before.stage;
        let to = self.record.stage;
        self.commit_at(
            &now,
            "launch_requested",
            Some(from),
            Some(to),
            &format!(
                "phase={} attempt={} permit={} command={}",
                phase.as_str(),
                spec.attempt,
                spec.permit.id,
                spec.boot_plan_command.display()
            ),
        )?;
        self.observed_serial_size = Some(serial_size);
        Ok(spec)
    }

    /// 确认 P08 已启动。重复 ACK 幂等；不同 permit 拒绝。
    pub fn acknowledge_launch(&mut self, ack: LaunchAck) -> Result<()> {
        let before = self.record.clone();
        if let Err(error) = self.record.acknowledge_launch(ack.clone()) {
            self.record = before;
            return Err(error);
        }
        let stage = self.record.stage;
        self.commit_at(
            &ack.started_at,
            "launch_acknowledged",
            Some(stage),
            Some(stage),
            &format!("permit={} pid={}", ack.permit_id, ack.pid),
        )?;
        Ok(())
    }

    /// 从当前阶段偏移读取新增串口行、提交进度并返回累计解析结果。没有新字节
    /// 不提交；只有普通遥测、耗时变化而没有阶段/百分比/证据变化时也不重写状态，
    /// 避免高频落盘，同时仍在内存中记录偏移与串口增长时间。终态阶段不再合并新证据，
    /// 直接返回保留进度，避免尾读抛出“stage has no serial mode”覆盖原始失败。
    pub fn poll_serial(&mut self, now: Timestamp) -> Result<SerialProgress> {
        if !matches!(
            self.record.stage,
            Stage::Restoring | Stage::FirstBoot | Stage::SetupAssistant
        ) && let Some(progress) = self.record.last_progress()
        {
            return Ok(progress.clone());
        }
        let mode = serial_mode_for(&self.record).ok_or_else(|| {
            Error::new(
                ErrorCode::StageTransitionInvalid,
                format!("stage {} has no serial mode", self.record.stage.as_str()),
            )
        })?;
        let offset = self.current_log_offset()?;
        let previous = self.record.last_progress().cloned();
        let (progress, next_offset) =
            read_serial_from(&self.layout().serial_log(), offset, mode, previous.as_ref())?;
        let observed = self.serial_size()?;
        let last_observed = self.observed_serial_size.unwrap_or(offset);
        if observed < last_observed {
            return Err(Error::new(
                ErrorCode::SerialUnreadable,
                "serial log became shorter than the previously observed size",
            ));
        }
        self.observed_serial_size = Some(observed);
        if observed > last_observed {
            self.note_serial_growth(now.clone());
        }
        if next_offset == offset {
            return Ok(previous.unwrap_or(progress));
        }
        self.apply_serial_progress(progress, next_offset, now)
    }

    /// 未完成行也表示串口仍有增长；仅记录字节活动，不推进完整行偏移，也不把
    /// 任意分片当成能够延长看门狗的安装进展。
    fn note_serial_growth(&mut self, now: Timestamp) {
        match self.record.stage {
            Stage::Restoring => {
                if let Some(restore) = self.record.restore.as_mut() {
                    restore.wrote_any = true;
                    restore.last_serial_growth_at = now;
                }
            }
            Stage::FirstBoot | Stage::SetupAssistant => {
                if let Some(post) = self.record.post_install.as_mut() {
                    post.last_serial_growth_at = now;
                }
            }
            _ => {}
        }
    }

    /// 在确认进程已结束后只读最后的完整行和无换行尾行；由 `on_process_exit`
    /// 统一合并，避免首帧提前改变阶段导致首次启动按设置助理退出结算。
    pub fn read_serial_tail(&self) -> Result<(SerialProgress, u64)> {
        let (mode, offset) = self.record.serial_attempt_cursor().ok_or_else(|| {
            Error::new(
                ErrorCode::StageTransitionInvalid,
                format!("stage {} has no serial cursor", self.record.stage.as_str()),
            )
        })?;
        read_serial_tail_from(
            &self.layout().serial_log(),
            offset,
            mode,
            self.record.last_progress(),
        )
    }

    /// 合并外部已解析的串口进度，供模拟后端/测试使用。`next_offset` 必须来自
    /// 同一份 serial.log，且不小于已记录偏移；无有意义变化时不追加事件或写盘。
    pub fn observe_serial(
        &mut self,
        progress: SerialProgress,
        next_offset: u64,
        now: Timestamp,
    ) -> Result<()> {
        self.apply_serial_progress(progress, next_offset, now)
            .map(|_| ())
    }

    /// 记录当前 QEMU 系统盘写入计数；只更新内存，下一次状态提交或退出时一并保存，
    /// 避免每次 QMP 采样都写状态文件。重开后旧进程必须先对账，不能直接续用计数。
    pub fn observe_disk_writes(&mut self, bytes: u64, now: Timestamp) {
        self.record.observe_disk_writes(bytes, now);
    }

    /// 在退出结算前持久化首个监督故障，重开后仍可解释停止原因；已有根因优先。
    pub fn record_supervision_fault(
        &mut self,
        diagnostic: Diagnostic,
        now: Timestamp,
    ) -> Result<()> {
        if self.record.record_supervision_fault(diagnostic.clone()) {
            let stage = self.record.stage;
            self.commit_at(
                &now,
                "supervision_fault",
                Some(stage),
                Some(stage),
                &diagnostic.message,
            )?;
        }
        Ok(())
    }

    /// 应用串口观察并按需持久化：先合并到内存状态，再只在阶段、失败/完成证据
    /// 或真实进度变化时提交状态与事件。普通遥测仍会推进内存偏移和串口活动时间，
    /// 后续任何真实变化/退出提交都会一并落盘，且不丢失退出前证据。
    fn apply_serial_progress(
        &mut self,
        progress: SerialProgress,
        next_offset: u64,
        now: Timestamp,
    ) -> Result<SerialProgress> {
        let before = self.record.clone();
        if let Err(error) = self
            .record
            .observe_serial(progress.clone(), next_offset, now.clone())
        {
            self.record = before;
            return Err(error);
        }
        let merged = self.record.last_progress().cloned().unwrap_or(progress);
        let meaningful = serial_state_changed(&before, &self.record)
            || progress_has_meaningful_change(before.last_progress(), &merged);
        if meaningful {
            let from = before.stage;
            let to = self.record.stage;
            let detail = format!(
                "stage={} phase={} percent={} step={:?} failure={:?}",
                to.as_str(),
                merged.phase_key,
                merged.percent,
                merged.step,
                merged.failure.as_ref().map(|failure| failure.kind)
            );
            self.commit_at(&now, "serial_progress", Some(from), Some(to), &detail)?;
        }
        Ok(merged)
    }

    /// 处理 QEMU 退出并返回自动续接/重试/失败决策。
    pub fn on_process_exit(
        &mut self,
        exit_code: Option<i32>,
        progress: &SerialProgress,
        serial_size: u64,
        now: Timestamp,
    ) -> Result<ExitDecision> {
        let before = self.record.clone();
        let decision =
            match self
                .record
                .on_process_exit(exit_code, progress, serial_size, now.clone())
            {
                Ok(decision) => decision,
                Err(error) => {
                    self.record = before;
                    return Err(error);
                }
            };
        let from = before.stage;
        let to = self.record.stage;
        self.commit_at(
            &now,
            "process_exited",
            Some(from),
            Some(to),
            &format!("exit_code={exit_code:?} decision={decision:?}"),
        )?;
        Ok(decision)
    }

    /// 记录已校验回执；相同回执幂等，不同回执拒绝。
    pub fn record_media(&mut self, receipt: MediaReceipt, now: Timestamp) -> Result<()> {
        let before = self.record.clone();
        if let Err(error) = self.record.record_media(receipt.clone(), now.clone()) {
            self.record = before;
            return Err(error);
        }
        let from = before.stage;
        let to = self.record.stage;
        self.commit_at(
            &now,
            "media_validated",
            Some(from),
            Some(to),
            &format!(
                "build={} development_restore={} receipt_sha256={}",
                receipt.build, receipt.development_restore, receipt.receipt_sha256
            ),
        )?;
        Ok(())
    }

    /// 标记用户主动停止；不自动重跑。
    pub fn mark_user_stopped(&mut self, now: Timestamp) -> Result<()> {
        self.record.mark_user_stopped();
        let stage = self.record.stage;
        self.commit_at(
            &now,
            "user_stopped",
            Some(stage),
            Some(stage),
            "user requested stop",
        )?;
        Ok(())
    }

    /// 检查超时；若产生诊断则提交一次状态并返回。P08 看到 `NextAction::Stop` 后
    /// 负责停止 QEMU，再调用 `on_process_exit` 完成阶段决策。
    pub fn evaluate_timers(&mut self, now: Timestamp) -> Option<Diagnostic> {
        let diagnostic = self.record.evaluate_timers(now.clone())?;
        let stage = self.record.stage;
        if self
            .commit_at(
                &now,
                "timer_expired",
                Some(stage),
                Some(stage),
                &diagnostic.message,
            )
            .is_err()
        {
            return Some(diagnostic);
        }
        Some(diagnostic)
    }

    /// 当前串口文件大小；缺失视为 0，供启动尝试记录起始偏移。
    pub fn serial_size(&self) -> Result<u64> {
        match std::fs::metadata(self.layout().serial_log()) {
            Ok(metadata) => Ok(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(Error::io(
                format!("stat {}", self.layout().serial_log().display()),
                &error,
            )),
        }
    }

    /// 当前阶段的已读串口偏移。
    fn current_log_offset(&self) -> Result<u64> {
        match self.record.stage {
            Stage::Restoring => self
                .record
                .restore
                .as_ref()
                .map(|restore| restore.log_offset)
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::StateCorrupt,
                        "restoring stage has no restore attempt",
                    )
                }),
            Stage::FirstBoot | Stage::SetupAssistant => self
                .record
                .post_install
                .as_ref()
                .map(|post| post.log_offset)
                .ok_or_else(|| {
                    Error::new(ErrorCode::StateCorrupt, "post-install stage has no state")
                }),
            _ => Err(Error::new(
                ErrorCode::StageTransitionInvalid,
                "stage has no serial offset",
            )),
        }
    }

    /// 提交当前内存状态并追加事件。提交失败时重新读盘并重置串口观察基线；事件
    /// 写入失败不影响已发布状态（诊断日志是辅助，不是业务真相）。
    fn commit_at(
        &mut self,
        now: &Timestamp,
        action: &str,
        from: Option<Stage>,
        to: Option<Stage>,
        detail: &str,
    ) -> Result<()> {
        let expected = self.record.revision;
        match self.store.commit(&self.record, expected, now.clone()) {
            Ok(published) => {
                self.record = published;
                let event = OrchestratorEvent::new(now.clone(), action, from, to, detail);
                let _ = self.store.append_event(&event);
                Ok(())
            }
            Err(error) => {
                // 冲突时重新读盘，让下一次 next_action 基于真实状态。
                if let Ok(current) = self.store.load() {
                    self.record = current;
                }
                self.observed_serial_size = None;
                Err(error)
            }
        }
    }

    /// 机器目录路径，供调用方输出。
    pub fn machine_dir(&self) -> PathBuf {
        self.layout().machine_dir().to_path_buf()
    }

    /// 当前阶段对应的串口解析模式；无串口阶段返回 None。
    pub fn serial_mode(&self) -> Option<SerialMode> {
        serial_mode_for(&self.record)
    }
}

/// 判断状态机证据（而不只是串口字节）是否发生变化；用于避免普通遥测触发提交，
/// 同时确保失败、完成、阶段推进和重试标记一定会落盘。
fn serial_state_changed(before: &InstallRecord, after: &InstallRecord) -> bool {
    if before.stage != after.stage
        || before.last_error != after.last_error
        || before.notices != after.notices
    {
        return true;
    }
    let restore_changed = match (&before.restore, &after.restore) {
        (Some(before), Some(after)) => {
            before.completion != after.completion
                || before.retry_pending != after.retry_pending
                || before.last_error != after.last_error
                || before.user_stopped != after.user_stopped
        }
        (None, None) => false,
        _ => true,
    };
    if restore_changed {
        return true;
    }
    match (&before.post_install, &after.post_install) {
        (Some(before), Some(after)) => {
            before.stage != after.stage
                || before.repair_restarted != after.repair_restarted
                || before.retry_pending != after.retry_pending
                || before.last_error != after.last_error
                || before.user_stopped != after.user_stopped
        }
        (None, None) => false,
        _ => true,
    }
}
