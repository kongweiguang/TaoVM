// @author kongweiguang

//! Read-only restore preflight and P09 preparation contracts.
//!
//! The machine's runtime and image must already be bound in P04. This module
//! never invents a runtime, never downloads an IPSW and never accepts terms on
//! the user's behalf. `media_execution_allowed` stays false in the product wiring
//! because no caller supplies media authorization; the preflight can still say
//! that a read-only preparation is allowed.

use serde::{Deserialize, Serialize};
use taovm_domain::{ImageTrust, MachineId};

/// Explicit restore mode. There is no default recommendation: the user chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMode {
    Development,
    Standard,
}

/// 恢复启动计划使用的显式加速器策略。默认 WHPX 完全保持既有产品路径；
/// TCG 兼容策略只供受控隔离验收入口在准备恢复目录时显式选择，不通过界面或任意
/// QEMU 参数透传，并且必须随安装记录持久化后由全部后续阶段沿用。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreAcceleratorPolicy {
    /// 产品默认：WHPX，保持既有预检与启动参数改写。
    #[default]
    Whpx,
    /// 隔离验收专用：要求上游 boot-plan 原始 TCG 模板后逐字重建固定参数。
    TcgCompatibility,
}

impl RestoreAcceleratorPolicy {
    /// 稳定字段文本，供日志与测试断言；不改变认证或能力结论。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Whpx => "whpx",
            Self::TcgCompatibility => "tcg_compatibility",
        }
    }
}

impl RestoreMode {
    /// 界面文案；不暗示哪一种必然成功。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Development => "开发恢复",
            Self::Standard => "标准恢复",
        }
    }
}

/// Request one read-only preflight for a P04 machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePreflightRequest {
    pub machine_id: MachineId,
    pub mode: RestoreMode,
}

/// Severity of one preflight check. `Unverified` is not a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreCheckStatus {
    Pass,
    Warn,
    Fail,
    Unverified,
}

impl RestoreCheckStatus {
    /// 稳定中文标签；颜色之外必须有文字。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "通过",
            Self::Warn => "警告",
            Self::Fail => "失败",
            Self::Unverified => "未验证",
        }
    }
}

/// One preflight finding. `evidence` never contains credentials or whole logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreCheck {
    pub id: String,
    pub status: RestoreCheckStatus,
    pub summary: String,
    pub remediation: Option<String>,
}

/// Result of one read-only preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePreflightResult {
    pub machine_id: MachineId,
    pub mode: RestoreMode,
    pub overall: RestoreCheckStatus,
    pub checks: Vec<RestoreCheck>,
    pub prepare_allowed: bool,
    pub media_plan_ready: bool,
    pub media_execution_allowed: bool,
    pub launch_prerequisites_met: bool,
    pub blocking: Vec<String>,
    /// True when the runtime used by preflight is the same runtime identity that
    /// P04 bound to this machine.
    pub runtime_matches_binding: bool,
    /// Catalog row digest equals the machine's historical binding. This is a
    /// consistency fact, not proof that the file on disk is unchanged.
    pub historical_digest_matches: bool,
    /// True only after `prepare` streams the IPSW and compares the actual
    /// SHA-256. Ordinary preflight leaves this false.
    pub actual_digest_verified: bool,
    /// True when the catalog's historical digest was used and prepare must
    /// re-read the image before creating recovery.
    pub digest_recheck_required: bool,
    /// True when the catalog's live row was promoted against a reviewed Apple
    /// reference record. This is live evidence from the image library, not the
    /// machine's historical binding value.
    pub source_trusted: bool,
    /// Trust stored in the machine record when the image was bound. It is
    /// historical: it must be shown for audit but never used as live proof.
    pub binding_trust: ImageTrust,
    /// Trust derived from the live catalog row. A machine created before an
    /// upgrade inherits this value by reading the catalog, without rewriting its
    /// own configuration.
    pub live_trust: ImageTrust,
    /// Official URL from the reviewed record when the live row is verified.
    /// Display only; the digest comparison is the proof.
    pub source_reference_url: Option<String>,
    /// Explicit user authorization for media creation. Product wiring never
    /// sets this; it is separate from the historical digest and prepare gate.
    pub media_execution_authorized: bool,
    /// A checked/prepared restore is still not an installed guest.
    pub installed: bool,
    pub installation_label: String,
    pub notes: Vec<String>,
}

impl RestorePreflightResult {
    /// 阶段结果统一为四种之一；"无盘检查成功"与"已安装"必须分开。
    pub fn stage_label(&self) -> &'static str {
        if self.installed {
            "已安装"
        } else if self.prepare_allowed {
            "预检通过 · 未安装"
        } else {
            "预检未通过 · 未安装"
        }
    }
}

/// How the persisted preparation relates to the current P04 projection.
///
/// `Changed` covers name/revision/projection-only changes and stays displayable;
/// `Blocked` means a launch-relevant field changed and execution must remain
/// prohibited. Neither variant bypasses the strict execution-path checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorePreparationState {
    #[default]
    Current,
    Changed,
    Blocked,
}

/// Read-only view of an existing P09 recovery directory.
///
/// Reopening the workbench must not claim "recovery already exists" without a
/// place to see what it is. This value is read from `restore-state.json` (never
/// written by the status read), so it can show the mode and stage of a
/// preparation created in an earlier session. It is not an installation proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePreparationStatus {
    pub machine_id: MachineId,
    /// False when this machine has no `recovery/` directory yet.
    pub recovery_exists: bool,
    /// Mode persisted by the preparation, when it can be read.
    pub mode: Option<RestoreMode>,
    /// Stable stage name from P09, for diagnostics.
    pub stage: Option<String>,
    /// Chinese stage label for the compact view.
    pub stage_label: String,
    /// Next action text from P09, without internal phase abbreviations.
    pub next_action: String,
    /// Installation is not implied by preparation; this label says so.
    pub installation_label: String,
    /// True when the persisted preparation recorded the actual streamed IPSW
    /// digest and it matches the machine's binding. This is how the preflight's
    /// "actual digest" gate survives a restart without re-reading 25 GiB.
    #[serde(default)]
    pub digest_verified: bool,
    /// The persisted actual digest, display only.
    #[serde(default)]
    pub image_sha256: Option<String>,
    /// Whether the persisted preparation still matches the current machine.
    #[serde(default)]
    pub state: RestorePreparationState,
    /// User-facing differences from the current P04 projection.
    #[serde(default)]
    pub changes: Vec<String>,
}

impl RestorePreparationStatus {
    /// No recovery directory: the restore actions remain available.
    pub fn absent(machine_id: MachineId) -> Self {
        Self {
            machine_id,
            recovery_exists: false,
            mode: None,
            stage: None,
            stage_label: "尚未准备".to_owned(),
            next_action: "选择恢复模式并完成预检".to_owned(),
            installation_label: "未安装".to_owned(),
            digest_verified: false,
            image_sha256: None,
            state: RestorePreparationState::Current,
            changes: Vec::new(),
        }
    }

    /// 当前系统家族未接入恢复/安装时的中性状态。不是错误，也不是“已准备”。
    /// 当前系统家族尚未接入安装执行时的稳定状态。
    ///
    /// P20c 起 Linux x86_64 有独立的安装链（Ubuntu），这个值只用于完全没有
    /// 安装执行入口的系统家族；管理器不会再把它当成“已接入”的答复。
    #[allow(dead_code)]
    pub fn not_connected(machine_id: MachineId, family_label: &str) -> Self {
        let mut status = Self::absent(machine_id);
        status.stage_label = "尚未接入".to_owned();
        status.next_action =
            format!("当前版本只支持识别、校验与绑定 {family_label} 安装镜像；安装执行尚未接入");
        status.installation_label = "未接入".to_owned();
        status
    }

    /// 界面上的恢复模式文案；状态读取失败时为未知。
    pub fn mode_label(&self) -> &'static str {
        match self.mode {
            Some(mode) => mode.label(),
            None => "未记录",
        }
    }
}

/// Streaming IPSW digest phase, reported to the view during `prepare`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorePreparePhase {
    VerifyingIpsw,
    VerifyingRuntime,
    CreatingRecovery,
}

impl RestorePreparePhase {
    /// 界面文案；进度只在真实读取/校验时上报。
    pub const fn label(self) -> &'static str {
        match self {
            Self::VerifyingIpsw => "正在重新计算 IPSW 摘要",
            Self::VerifyingRuntime => "正在复查运行时",
            Self::CreatingRecovery => "正在创建恢复目录",
        }
    }

    /// Whether a user cancellation can still stop this phase before recovery is
    /// published. The publish step is atomic: once it starts, a late request is
    /// reported instead of pretending the operation was cancelled.
    pub const fn cancellable(self) -> bool {
        !matches!(self, Self::CreatingRecovery)
    }
}

/// Progress callback for prepare. Implementations must not block; the manager
/// calls them on the worker between bounded reads.
pub trait RestorePrepareObserver: Send + Sync {
    /// Report bounded progress. `total == None` means the phase has no byte total.
    fn observe(&self, phase: RestorePreparePhase, processed: u64, total: Option<u64>);
}

/// No-op observer for CLI/tests that do not render progress.
pub struct NoopRestorePrepareObserver;

impl RestorePrepareObserver for NoopRestorePrepareObserver {
    fn observe(&self, _phase: RestorePreparePhase, _processed: u64, _total: Option<u64>) {}
}

/// Result of creating P09's own recovery directory. This is not a media build
/// and not an install: media execution still requires separate authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePrepareResult {
    pub prepared: bool,
    pub stage: String,
    pub next_action: String,
    pub installation_label: String,
    /// True when the user requested cancellation after the non-cancellable
    /// publish step had already completed. The recovery is valid and remains;
    /// the UI must say that cancellation no longer applies instead of showing a
    /// silent success.
    #[serde(default)]
    pub cancellation_ignored: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A passing preflight is never labeled as an installed guest.
    #[test]
    fn preflight_stage_never_claims_installation() {
        let result = RestorePreflightResult {
            machine_id: MachineId::new_v4(),
            mode: RestoreMode::Development,
            overall: RestoreCheckStatus::Pass,
            checks: Vec::new(),
            prepare_allowed: true,
            media_plan_ready: true,
            media_execution_allowed: false,
            launch_prerequisites_met: false,
            blocking: Vec::new(),
            runtime_matches_binding: true,
            historical_digest_matches: true,
            actual_digest_verified: false,
            digest_recheck_required: true,
            source_trusted: false,
            binding_trust: ImageTrust::Unverified,
            live_trust: ImageTrust::Unverified,
            source_reference_url: None,
            media_execution_authorized: false,
            installed: false,
            installation_label: "未安装".to_owned(),
            notes: Vec::new(),
        };
        assert!(result.stage_label().contains("未安装"));
        assert_eq!(result.installation_label, "未安装");
    }

    /// A prepared recovery read back after reopening carries the persisted mode
    /// and stage; it is still explicitly not an installed guest.
    #[test]
    fn prepared_status_keeps_mode_and_non_installation_label() {
        let status = RestorePreparationStatus {
            machine_id: MachineId::new_v4(),
            recovery_exists: true,
            mode: Some(RestoreMode::Standard),
            stage: Some("prepared".to_owned()),
            stage_label: "已准备".to_owned(),
            next_action: "等待制作介质".to_owned(),
            installation_label: "未安装".to_owned(),
            digest_verified: true,
            image_sha256: Some("a".repeat(64)),
            state: RestorePreparationState::Current,
            changes: Vec::new(),
        };
        assert_eq!(status.mode_label(), "标准恢复");
        assert!(status.installation_label.contains("未安装"));
        let absent = RestorePreparationStatus::absent(MachineId::new_v4());
        assert!(!absent.recovery_exists);
        assert_eq!(absent.mode_label(), "未记录");
    }

    /// The publish phase is the only non-cancellable part; the UI must be able to
    /// state that boundary before the user clicks cancel.
    #[test]
    fn publish_phase_is_not_cancellable() {
        assert!(RestorePreparePhase::VerifyingIpsw.cancellable());
        assert!(RestorePreparePhase::VerifyingRuntime.cancellable());
        assert!(!RestorePreparePhase::CreatingRecovery.cancellable());
    }
}
