// @author kongweiguang

//! Read-only restore preflight and P09 preparation contracts.
//!
//! The machine's runtime and image must already be bound in P04. This module
//! never invents a runtime, never downloads an IPSW and never accepts terms on
//! the user's behalf. `media_execution_allowed` stays false in the product wiring
//! because no caller supplies media authorization; the preflight can still say
//! that a read-only preparation is allowed.

use serde::{Deserialize, Serialize};
use taovm_domain::MachineId;

/// Explicit restore mode. There is no default recommendation: the user chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMode {
    Development,
    Standard,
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
    /// The catalog's digest was matched against a user-supplied expected value.
    pub source_trusted: bool,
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
            media_execution_authorized: false,
            installed: false,
            installation_label: "未安装".to_owned(),
            notes: Vec::new(),
        };
        assert!(result.stage_label().contains("未安装"));
        assert_eq!(result.installation_label, "未安装");
    }
}
