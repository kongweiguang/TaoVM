// @author kongweiguang
//!
//! QEMU 进程与 QMP 会话的真实驱动。
//!
//! 传输选择：QMP 只走子进程 stdin/stdout（`-qmp stdio`）。这是 preview.3 的
//! 无盘探测已经验证过的通道，也避免在 Windows 上假设 QEMU 支持 Unix socket
//! 或需要额外的命名管道实现。`LaunchAck.qmp_socket` 仍记录 P09 声明的每机
//! 端点路径作为状态证据，但本驱动不会去连接它；实际传输在报告里明确写
//! `stdio`，不把未使用的路径伪装成活动通道。
//!
//! 所有终止/等待都走 `Child` 句柄；QMP 失败不会被解释为安装成功，也不会按
//! PID 清理。QMP 客户端复用 `taovm-stambha::qmp` 的长度上限、id 匹配、事件与
//! 超时语义。

use crate::cancel::InstallCancelToken;
use crate::error::{Result, blocked, map_stambha};
use crate::exec::{CommandSpec, SupervisedChild, WaitOutcome};
use crate::plan::FinalBootPlan;
use std::path::{Path, PathBuf};
use std::time::Duration;
use taovm_console::{
    Channel as ConsoleChannel, ConsoleError, QmpFail as ConsoleQmpFail, Result as ConsoleResult,
};
use taovm_images::CancelToken;
use taovm_restore::ErrorCode;
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::state::LaunchSpec;
use taovm_stambha::manifest::{REL_QEMU, resolve_within};
use taovm_stambha::process::ExitInfo;
use taovm_stambha::qmp::{
    DEFAULT_MAX_LINE_BYTES, QmpClient, QmpEvent, QmpOptions, QueryStatus, QuitOutcome,
};

/// 一次 spawn 的证据。`qmp_socket` 是状态声明的端点路径；传输固定为 stdio。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverSpawn {
    pub pid: u32,
    pub args_sha256: String,
    pub qmp_socket: PathBuf,
}

/// `request_stop` 的观测结果。`quit` 只记录 QMP 语义，真正的停止判据是
/// `exit` 是否存在；两者都不代表安装成功。
#[derive(Debug, Clone)]
pub struct StopReport {
    pub quit: String,
    pub exit: Option<ExitInfo>,
    pub terminated: bool,
}

/// 一次 QMP 状态采样。`running=false` 在恢复期 `-S`/暂停语义下是正常观测，
/// 不能据此断言安装失败或成功。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmpStatus {
    pub status: String,
    pub running: bool,
}

/// 保留的 QMP 事件证据（有界，由客户端限制条数）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmpEventInfo {
    pub name: String,
    pub reason: Option<String>,
}

/// `guest` 是计划校验后绑定 system.raw 的唯一 drive id；其他盘、父节点和重复项
/// 都不能作为系统盘进展，缺失或畸形统计则返回无证据。
fn guest_disk_written(value: &serde_json::Value) -> Option<u64> {
    let mut matches = value
        .as_array()?
        .iter()
        .filter(|entry| entry.get("device").and_then(serde_json::Value::as_str) == Some("guest"));
    let entry = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    entry.get("stats")?.get("wr_bytes")?.as_u64()
}

/// QEMU 驱动接口。生产实现持有真实子进程/QMP；测试替身按脚本推进，不启动
/// 外部程序。命令计划在进入驱动前已由 `finalize_boot_plan` 校验。
pub trait MachineDriver: Send {
    /// 启动受控 QEMU，返回 PID、argv 指纹与状态端点证据；实现方不得接受
    /// 计划之外的程序或参数。
    fn spawn(
        &mut self,
        plan: &FinalBootPlan,
        spec: &LaunchSpec,
        cancel: &InstallCancelToken,
    ) -> Result<DriverSpawn>;
    /// 启动错误本身不能证明子进程不存在；未知实现默认保守保留启动许可和介质。
    fn spawn_may_have_started(&self) -> bool {
        true
    }
    /// 生产驱动保留启动时间以防 PID 复用；合成驱动可覆盖此入口，避免测试
    /// 查询宿主真实进程。缺失时间仍按现有身份不可证明规则处理。
    fn process_start_time(&self, pid: u32) -> Option<u64> {
        taovm_stambha::process::ProcessIdentity::capture(pid).start_time
    }
    /// 建立 QMP 会话；失败不改变“进程已启动”的事实，由监督层停止并写回。
    fn handshake(&mut self, cancel: &InstallCancelToken) -> Result<()>;
    /// 采样 QMP 状态；只作证据，不能据此推断安装成功/失败。
    fn query_status(&mut self) -> Result<QmpStatus>;
    /// 可选采样本次 QEMU 的受控系统盘累计写入；无此能力时不得伪造进度。
    fn query_guest_disk_written(&mut self) -> Result<Option<u64>> {
        Ok(None)
    }
    /// 非阻塞查询进程退出；返回 Some 后监督层只读扫描串口再写回状态。
    fn try_wait(&mut self) -> Result<Option<ExitInfo>>;
    /// 先尝试 QMP quit，再按句柄等待/终止；返回真实退出证据。
    fn request_stop(&mut self, cancel: &InstallCancelToken) -> Result<StopReport>;
    /// 按句柄强制终止并回收；实现方不得改为按 PID 操作。
    fn terminate(&mut self) -> Result<ExitInfo>;
    /// 关闭 QMP/管道资源；不改变状态机。
    fn join(&mut self);
    /// 返回有界 QMP 事件证据。
    fn qmp_events(&self) -> Vec<QmpEventInfo>;
    /// 控制台借用同一个 QMP 会话。默认不提供：脚本化测试驱动没有真实画面。
    /// 生产驱动必须返回内部唯一的 `QmpClient` 适配器，禁止另开连接。
    fn console_channel(&mut self) -> Option<&mut dyn ConsoleChannel> {
        None
    }
}

/// 把 P09 已持有的 `QmpClient` 适配成控制台通道。
///
/// 这个类型不拥有传输之外的生命周期：它只是同一 `QmpClient` 的借用包装，
/// 随驱动里的 `Option` 存在。控制台因此不可能建立第二路 QMP，也不能在
/// 通道作废后自行重连。
struct QmpConsoleChannel {
    qmp: QmpClient,
}

impl QmpConsoleChannel {
    /// 接管已由 P09 启动的 QMP 客户端。
    fn new(qmp: QmpClient) -> Self {
        Self { qmp }
    }

    /// 供驱动自身的握手/状态/停止复用同一会话。
    fn qmp(&mut self) -> &mut QmpClient {
        &mut self.qmp
    }
}

impl ConsoleChannel for QmpConsoleChannel {
    fn execute(
        &mut self,
        command: &str,
        arguments: Option<serde_json::Value>,
    ) -> ConsoleResult<serde_json::Value> {
        match arguments {
            Some(arguments) => self.qmp.execute_with(command, arguments),
            None => self.qmp.execute(command),
        }
        .map_err(map_console_qmp)
    }

    fn is_usable(&self) -> bool {
        self.qmp.is_usable()
    }
}

/// 把 stambha 的 QMP 失败映射成控制台错误，保留“未发出 / 已发出未确认 /
/// 明确拒绝”的语义。不能压成 `not_sent`：那会让界面在超时后自动重放点击。
fn map_console_qmp(error: taovm_stambha::Error) -> ConsoleError {
    match error {
        taovm_stambha::Error::Qmp {
            phase,
            kind,
            command,
            id,
            detail,
            timed_out,
        } => {
            let kind = match kind {
                taovm_stambha::QmpFail::NotSent => ConsoleQmpFail::NotSent,
                taovm_stambha::QmpFail::SentUnacknowledged => ConsoleQmpFail::SentUnacknowledged,
                taovm_stambha::QmpFail::CommandRejected => ConsoleQmpFail::CommandRejected,
                taovm_stambha::QmpFail::Transport => ConsoleQmpFail::Transport,
                taovm_stambha::QmpFail::Malformed => ConsoleQmpFail::Malformed,
                taovm_stambha::QmpFail::Unsupported => ConsoleQmpFail::CommandRejected,
            };
            ConsoleError::Qmp {
                phase,
                kind,
                command,
                id,
                detail: if timed_out {
                    format!("{detail} (timed out before acknowledgement)")
                } else {
                    detail
                },
                timed_out,
            }
        }
        taovm_stambha::Error::Cancelled { phase } => ConsoleError::Timeout {
            phase,
            waited_ms: 0,
        },
        taovm_stambha::Error::Timeout { phase, waited_ms } => {
            ConsoleError::Timeout { phase, waited_ms }
        }
        other => ConsoleError::qmp(
            "console",
            ConsoleQmpFail::Transport,
            None,
            None,
            other.to_string(),
        ),
    }
}

/// 真实 QEMU/QMP 驱动。持有子进程句柄和 QMP 会话，直到被显式停止或 drop。
pub(crate) struct RealMachineDriver {
    runtime_root: PathBuf,
    workspace_root: PathBuf,
    expected_engine_sha256: String,
    expected_firmware_code_sha256: String,
    trusted_manifest: taovm_stambha::manifest::Manifest,
    spawn_started: bool,
    child: Option<SupervisedChild>,
    qmp: Option<QmpConsoleChannel>,
    events: Vec<QmpEventInfo>,
    qmp_socket: PathBuf,
}

impl RealMachineDriver {
    /// 绑定受信运行时根、recovery 工作根与启动前复核过的 QEMU 哈希。
    /// 最后一次哈希检查放在 spawn 前，关闭 boot-plan 执行期间的 TOCTOU 窗口。
    pub fn new(
        runtime_root: impl Into<PathBuf>,
        workspace_root: impl Into<PathBuf>,
        qmp_socket: impl Into<PathBuf>,
        expected_engine_sha256: impl Into<String>,
        expected_firmware_code_sha256: impl Into<String>,
        trusted_manifest: taovm_stambha::manifest::Manifest,
    ) -> Result<Self> {
        let runtime_root = runtime_root.into();
        let workspace_root = workspace_root.into();
        if !runtime_root.is_absolute() || !workspace_root.is_absolute() {
            return Err(blocked(
                ErrorCode::InvalidPath,
                "driver runtime/workspace roots must be absolute",
                "fix the recovery layout",
            ));
        }
        let expected_engine_sha256 = expected_engine_sha256.into();
        let expected_firmware_code_sha256 = expected_firmware_code_sha256.into();
        if !taovm_stambha::sha256::is_sha256_hex(&expected_engine_sha256)
            || !taovm_stambha::sha256::is_sha256_hex(&expected_firmware_code_sha256)
            || !taovm_stambha::sha256::is_sha256_hex(&trusted_manifest.manifest_sha256)
        {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "driver expected manifest/QEMU/firmware hashes must be 64-character hex digests",
                "pass the verified runtime snapshot; do not skip the gate",
            ));
        }
        Ok(Self {
            runtime_root,
            workspace_root,
            expected_engine_sha256,
            expected_firmware_code_sha256,
            trusted_manifest,
            spawn_started: false,
            child: None,
            qmp: None,
            events: Vec::new(),
            qmp_socket: qmp_socket.into(),
        })
    }

    /// 从已打开的 P09 布局构造；qmp 路径仅作状态证据，实际使用 stdio。
    pub fn for_layout(
        layout: &RecoveryLayout,
        runtime_root: impl Into<PathBuf>,
        expected_engine_sha256: impl Into<String>,
        expected_firmware_code_sha256: impl Into<String>,
        trusted_manifest: taovm_stambha::manifest::Manifest,
    ) -> Result<Self> {
        Self::new(
            runtime_root,
            layout.recovery_dir(),
            layout.qmp_socket(),
            expected_engine_sha256,
            expected_firmware_code_sha256,
            trusted_manifest,
        )
    }

    /// 只读查询驱动是否仍持有子进程；供测试/交接核对，不泄露句柄。
    #[cfg(test)]
    pub(crate) fn has_child(&self) -> bool {
        self.child.is_some()
    }
}

impl MachineDriver for RealMachineDriver {
    /// 启动前保持运行时与固件校验，并仅按已验证的阶段策略选择 GPU 环境。
    /// 子进程创建后只有确认回收才允许清理单次 Tools 介质。
    fn spawn(
        &mut self,
        plan: &FinalBootPlan,
        spec: &LaunchSpec,
        cancel: &InstallCancelToken,
    ) -> Result<DriverSpawn> {
        if self.child.is_some() {
            return Err(blocked(
                ErrorCode::LaunchAlreadyPending,
                "driver already owns a QEMU child",
                "stop and reconcile the existing process before spawning another",
            ));
        }
        self.spawn_started = false;
        if plan.phase() != spec.phase {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "boot plan phase does not match the launch spec",
                "rebuild the plan for the same phase; do not reuse another phase's argv",
            ));
        }
        if !taovm_restore::fsx::same_canonical_path(
            plan.work_dir(),
            &spec.boot_plan_expectation.work_dir,
            "QEMU work dir",
        )? {
            return Err(blocked(
                ErrorCode::PathEscape,
                "boot plan work dir does not match the launch spec",
                "use the machine recovery as QEMU's only work directory",
            ));
        }
        let expected_qemu = resolve_within(&self.runtime_root, REL_QEMU).map_err(|error| {
            blocked(
                ErrorCode::RuntimeFileMissing,
                format!("resolve runtime QEMU: {error}"),
                "re-import the verified runtime",
            )
        })?;
        if !taovm_restore::fsx::same_canonical_path(
            plan.exe_path(),
            &expected_qemu,
            "driver QEMU program",
        )? {
            return Err(blocked(
                ErrorCode::RuntimeHashMismatch,
                "driver program is not the QEMU inside the verified runtime",
                "never execute another QEMU binary",
            ));
        }
        // boot-plan 可能运行数分钟；现场 manifest 可能被重写。先对现场 manifest
        // 原始字节算 SHA-256 并对比最初信任的 manifest_sha256，禁止重新采信现场
        // 清单；完整复核只使用初始信任的 manifest 快照。
        let manifest_path = self.runtime_root.join("manifest.json");
        let live_manifest = taovm_stambha::fsutil::read_bounded(
            &manifest_path,
            taovm_stambha::manifest::MAX_MANIFEST_BYTES,
        )
        .map_err(|error| {
            blocked(
                ErrorCode::RuntimeHashMismatch,
                format!("read live runtime manifest before spawn: {error}"),
                "do not spawn when the runtime manifest cannot be read",
            )
        })?;
        let live_manifest_sha256 = taovm_stambha::sha256::hash_bytes(&live_manifest);
        if !live_manifest_sha256.eq_ignore_ascii_case(&self.trusted_manifest.manifest_sha256) {
            return Err(blocked(
                ErrorCode::RuntimeHashMismatch,
                format!(
                    "runtime manifest changed after the execution gate: expected {}, got {live_manifest_sha256}",
                    self.trusted_manifest.manifest_sha256
                ),
                "do not re-adopt a live manifest; restore the approved runtime copy",
            ));
        }
        taovm_stambha::integrity::verify_for_execution(&self.runtime_root, &self.trusted_manifest)
            .map_err(|error| {
                blocked(
                    ErrorCode::RuntimeHashMismatch,
                    format!("runtime changed after boot-plan: {error}"),
                    "re-import the runtime; do not spawn with added/changed runtime files",
                )
            })?;
        // TOCTOU 闸门：boot-plan 可能运行数分钟，刷新执行前闸门时的哈希不能代表
        // 现在的文件。spawn 之前对实际要执行的 QEMU 再算一次 SHA-256。
        let (actual_engine_sha256, _) = taovm_stambha::sha256::hash_file(
            plan.exe_path(),
            taovm_stambha::sha256::MAX_HASH_FILE_BYTES,
        )
        .map_err(|error| {
            blocked(
                ErrorCode::RuntimeHashMismatch,
                format!("hash QEMU before spawn: {error}"),
                "re-import the runtime and retry; do not execute an unverified engine",
            )
        })?;
        if !actual_engine_sha256.eq_ignore_ascii_case(&self.expected_engine_sha256) {
            return Err(blocked(
                ErrorCode::RuntimeHashMismatch,
                format!(
                    "QEMU changed after the execution gate: expected {}, got {actual_engine_sha256}",
                    self.expected_engine_sha256
                ),
                "do not spawn a QEMU that changed during boot-plan; re-verify the runtime",
            ));
        }
        let firmware_code = self.runtime_root.join("firmware").join("edk2-code.fd");
        let (actual_firmware_sha256, _) = taovm_stambha::sha256::hash_file(
            &firmware_code,
            taovm_stambha::sha256::MAX_HASH_FILE_BYTES,
        )
        .map_err(|error| {
            blocked(
                ErrorCode::RuntimeHashMismatch,
                format!("hash firmware code before spawn: {error}"),
                "re-import the runtime and retry; do not execute with unverified firmware",
            )
        })?;
        if !actual_firmware_sha256.eq_ignore_ascii_case(&self.expected_firmware_code_sha256) {
            return Err(blocked(
                ErrorCode::RuntimeHashMismatch,
                format!(
                    "firmware code changed after the execution gate: expected {}, got {actual_firmware_sha256}",
                    self.expected_firmware_code_sha256
                ),
                "do not spawn with firmware that changed during boot-plan; re-verify the runtime",
            ));
        }
        // 最终参数已经过 plan 校验；这里只把 argv 交给真实进程，不重新拼接。
        let command = CommandSpec::for_qemu(
            plan.exe_path().to_path_buf(),
            plan.args().to_vec(),
            plan.work_dir().to_path_buf(),
            &self.workspace_root,
            spec.qemu_stderr_log.clone(),
            plan.uses_hosted_reims(),
        )?;
        let mut child = SupervisedChild::spawn(&command)?;
        self.spawn_started = true;
        let pid = child.pid();
        let (Some(stdout), Some(stdin)) = (child.take_stdout(), child.take_stdin()) else {
            if child.terminate().is_ok() {
                self.spawn_started = false;
            }
            return Err(blocked(
                ErrorCode::ProcessFailed,
                "QEMU stdio pipes are not available",
                "inspect the child creation; QMP cannot be established without stdio",
            ));
        };
        self.qmp = Some(QmpConsoleChannel::new(QmpClient::start(
            stdout,
            stdin,
            QmpOptions {
                max_line_bytes: DEFAULT_MAX_LINE_BYTES,
                handshake_timeout: Duration::from_secs(20),
                command_timeout: Duration::from_secs(5),
                cancel: Some(cancel.qemu()),
            },
        )));
        self.child = Some(child);
        Ok(DriverSpawn {
            pid,
            args_sha256: plan.args_sha256().to_owned(),
            qmp_socket: self.qmp_socket.clone(),
        })
    }

    /// The bit changes only after the OS returned a child handle; a failed
    /// post-spawn cleanup remains uncertain unless the child was reaped.
    fn spawn_may_have_started(&self) -> bool {
        self.spawn_started
    }

    fn handshake(&mut self, _cancel: &InstallCancelToken) -> Result<()> {
        let qmp = self.qmp.as_mut().ok_or_else(|| {
            blocked(
                ErrorCode::ProcessFailed,
                "QMP session is not available for handshake",
                "spawn QEMU first; do not acknowledge a process that was never started",
            )
        })?;
        qmp.qmp()
            .handshake()
            .map(|_| ())
            .map_err(|error| map_stambha("QMP handshake", error))
    }

    fn query_status(&mut self) -> Result<QmpStatus> {
        let qmp = self.qmp.as_mut().ok_or_else(|| {
            blocked(
                ErrorCode::ProcessFailed,
                "QMP session is not available for query-status",
                "the process may have exited; reconcile before continuing",
            )
        })?;
        let QueryStatus {
            status, running, ..
        } = qmp
            .qmp()
            .query_status()
            .map_err(|error| map_stambha("QMP query-status", error))?;
        Ok(QmpStatus { status, running })
    }

    /// 使用现有唯一 QMP 会话查询系统盘统计；明确不支持时退回串口证据，
    /// 通道错误仍交给监督层停止并保留诊断。
    fn query_guest_disk_written(&mut self) -> Result<Option<u64>> {
        let qmp = self.qmp.as_mut().ok_or_else(|| {
            blocked(
                ErrorCode::ProcessFailed,
                "QMP session is not available for query-blockstats",
                "reconcile the process before continuing",
            )
        })?;
        match qmp.qmp().execute("query-blockstats") {
            Ok(value) => Ok(guest_disk_written(&value)),
            Err(taovm_stambha::Error::Qmp {
                kind: taovm_stambha::QmpFail::CommandRejected | taovm_stambha::QmpFail::Unsupported,
                ..
            }) => Ok(None),
            Err(error) => Err(map_stambha("QMP query-blockstats", error)),
        }
    }

    fn try_wait(&mut self) -> Result<Option<ExitInfo>> {
        self.child
            .as_mut()
            .map(SupervisedChild::try_wait)
            .unwrap_or(Ok(None))
    }

    fn request_stop(&mut self, cancel: &InstallCancelToken) -> Result<StopReport> {
        let mut quit = "not_started".to_owned();
        if let Some(qmp) = self.qmp.as_mut() {
            quit = match qmp.qmp().quit() {
                Ok(QuitOutcome::Replied) => "replied".to_owned(),
                Ok(QuitOutcome::ShutdownEvent(reason)) => {
                    format!("shutdown_event({reason})")
                }
                Ok(QuitOutcome::Eof) => "eof".to_owned(),
                Ok(QuitOutcome::Ambiguous(detail)) => format!("ambiguous({detail})"),
                Err(error) => format!("error({error})"),
            };
            self.events = qmp
                .qmp()
                .events()
                .iter()
                .map(|event| QmpEventInfo {
                    name: event.name.clone(),
                    reason: event.reason.clone(),
                })
                .collect();
        }
        self.qmp = None;
        let _ = cancel;
        let Some(child) = self.child.as_mut() else {
            return Ok(StopReport {
                quit,
                exit: None,
                terminated: false,
            });
        };
        // QMP quit 是礼貌请求；给一个独立宽限窗，不受用户取消标志影响，否则
        // 用户一按取消就永远拿不到“自然退出”的证据。超时后按句柄终止。
        let grace = CancelToken::new();
        let outcome = child.wait_exit(Duration::from_secs(15), &grace)?;
        let mut report = match outcome {
            WaitOutcome::Exited(exit) => StopReport {
                quit,
                exit: Some(exit),
                terminated: false,
            },
            WaitOutcome::TimedOut | WaitOutcome::Cancelled => StopReport {
                quit,
                exit: Some(child.terminate()?),
                terminated: true,
            },
        };
        if report.terminated {
            report.quit.push_str("; terminated_by_handle");
        }
        Ok(report)
    }

    fn terminate(&mut self) -> Result<ExitInfo> {
        self.qmp = None;
        self.child
            .as_mut()
            .ok_or_else(|| {
                blocked(
                    ErrorCode::ProcessFailed,
                    "cannot terminate: no QEMU child is owned by this driver",
                    "reconcile the machine; never kill by PID",
                )
            })?
            .terminate()
    }

    fn join(&mut self) {
        self.qmp = None;
    }

    fn qmp_events(&self) -> Vec<QmpEventInfo> {
        if let Some(qmp) = self.qmp.as_ref() {
            return qmp
                .qmp
                .events()
                .iter()
                .map(|event: &QmpEvent| QmpEventInfo {
                    name: event.name.clone(),
                    reason: event.reason.clone(),
                })
                .collect();
        }
        self.events.clone()
    }

    fn console_channel(&mut self) -> Option<&mut dyn ConsoleChannel> {
        self.qmp.as_mut().map(|qmp| qmp as &mut dyn ConsoleChannel)
    }
}

/// 把 QMP 端点路径限制在 recovery 内，防止状态里的路径被替换成用户目录。
/// 该检查只用于证据路径，不建立连接。
///
/// 使用 `is_within_canonical` 消除 8.3 短路径/长路径混用误报：`layout.recovery_dir()`
/// 经 P04 绑定时已 canonicalize 为长路径，而状态里读出的 `path` 可能仍是短路径。
pub fn validate_qmp_socket(layout: &RecoveryLayout, path: &Path) -> Result<()> {
    if !path.is_absolute()
        || !taovm_restore::fsx::is_within_canonical(layout.recovery_dir(), path, "QMP socket path")?
    {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!(
                "QMP socket path {} is outside the machine recovery",
                path.display()
            ),
            "keep control endpoints inside recovery; stdio is used for transport",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只有精确匹配且唯一的系统盘统计能续期，安装介质与格式错误必须忽略。
    #[test]
    fn p09_blockstats_selects_only_unambiguous_guest_disk() {
        let stats = serde_json::json!([
            {"device": "volume", "stats": {"wr_bytes": 999999999}},
            {"device": "guest", "stats": {"wr_bytes": 1234567}}
        ]);
        assert_eq!(guest_disk_written(&stats), Some(1234567));
        for bad in [
            serde_json::json!([{"device":"volume", "stats":{"wr_bytes":10}}]),
            serde_json::json!([{"device":"guest", "stats":{"wr_bytes":-1}}]),
            serde_json::json!([{"device":"guest", "stats":{"wr_bytes":1}}, {"device":"guest", "stats":{"wr_bytes":2}}]),
            serde_json::json!({"device":"guest", "stats":{"wr_bytes":10}}),
        ] {
            assert_eq!(guest_disk_written(&bad), None);
        }
    }

    /// QMP 端点必须位于 recovery；不接受外部路径作为状态证据。
    #[test]
    fn qmp_socket_must_stay_inside_recovery() {
        // 只校验纯路径规则，不构造 P04 目录。
        let layout_path = PathBuf::from("C:/data/machines/uuid/recovery");
        assert!(taovm_restore::fsx::is_within(
            &layout_path,
            &layout_path.join("qmp.sock")
        ));
        assert!(!taovm_restore::fsx::is_within(
            &layout_path,
            Path::new("C:/Users/other/qmp.sock")
        ));
    }
}
