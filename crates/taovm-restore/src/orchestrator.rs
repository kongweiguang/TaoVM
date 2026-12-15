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
use crate::serial::{SerialMode, SerialProgress, read_serial};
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
        Ok(Self { store, record })
    }

    /// 打开已有机器；状态损坏/机器繁忙时拒绝，不自动修复。
    pub fn open(machine_dir: &Path) -> Result<Self> {
        let store = StateStore::open(machine_dir)?;
        let record = store.load()?;
        Ok(Self { store, record })
    }

    /// 当前内存状态。调用方只读；修改必须走本类型的方法以持久化。
    pub fn record(&self) -> &InstallRecord {
        &self.record
    }

    /// 受控机器布局。
    pub fn layout(&self) -> &RecoveryLayout {
        self.store.layout()
    }

    /// 重新从磁盘读取状态；外部只读检查后使用。
    pub fn refresh(&mut self) -> Result<()> {
        self.record = self.store.load()?;
        Ok(())
    }

    /// 下一步动作；不生成 permit，不执行命令。
    pub fn next_action(&self) -> Result<NextAction> {
        self.record.next_action(self.layout())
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
        let serial_size = self.serial_size()?;
        let before = self.record.clone();
        // 先克隆布局，避免可变借用 record 时同时借用 store 中的 layout。
        let layout = self.layout().clone();
        let spec = match self.record.begin_launch_with(
            phase,
            now.clone(),
            serial_size,
            &layout,
            cancel,
            progress,
        ) {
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

    /// 从当前阶段偏移读取新增串口行、提交进度并返回解析结果。
    /// 没有新字节时不提交状态，避免无意义地刷新 revision。
    pub fn poll_serial(&mut self, now: Timestamp) -> Result<SerialProgress> {
        let mode = serial_mode_for(&self.record).ok_or_else(|| {
            Error::new(
                ErrorCode::StageTransitionInvalid,
                format!("stage {} has no serial mode", self.record.stage.as_str()),
            )
        })?;
        let offset = self.current_log_offset()?;
        let (progress, next_offset) = read_serial(&self.layout().serial_log(), offset, mode)?;
        if next_offset == offset {
            return Ok(self.record.last_progress().cloned().unwrap_or(progress));
        }
        self.observe_serial(progress.clone(), next_offset, now)?;
        Ok(progress)
    }

    /// 合并外部已解析的串口进度，供模拟后端/测试使用。`next_offset` 必须来自
    /// 同一份 serial.log，且不小于已记录偏移。
    pub fn observe_serial(
        &mut self,
        progress: SerialProgress,
        next_offset: u64,
        now: Timestamp,
    ) -> Result<()> {
        let before = self.record.clone();
        if let Err(error) = self
            .record
            .observe_serial(progress.clone(), next_offset, now.clone())
        {
            self.record = before;
            return Err(error);
        }
        let from = before.stage;
        let to = self.record.stage;
        self.commit_at(
            &now,
            "serial_progress",
            Some(from),
            Some(to),
            &format!(
                "stage={} phase={} percent={} step={:?} failure={:?}",
                to.as_str(),
                progress.phase_key,
                progress.percent,
                progress.step,
                progress.failure.as_ref().map(|failure| failure.kind)
            ),
        )?;
        Ok(())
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

    /// 提交当前内存状态并追加事件。提交失败时调用方应恢复旧快照；事件写入失败
    /// 不影响已发布状态（诊断日志是辅助，不是业务真相）。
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
