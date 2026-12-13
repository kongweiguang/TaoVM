// @author kongweiguang

//! Stambha runtime inspection, import and per-machine status contracts.
//!
//! The view consumes only these plain values. Hashing, staging, process control
//! and registry writes stay in `taovm-manager`/`taovm-stambha`; the UI never
//! reads a file, spawns a process or passes an executable path. The stage labels
//! are deliberately separate from "installed": a checked or registered runtime
//! is not an installed macOS guest, and the diskless QMP check only proves the
//! backend control channel.

use serde::{Deserialize, Serialize};
use taovm_domain::RuntimeId;

/// Runtime progress as shown in the workbench. The ordering is meaningful: a
/// later stage implies the earlier checks passed, but never implies an OS install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeStage {
    NotChecked,
    Checked,
    Registered,
    DisklessCheckPassed,
}

impl RuntimeStage {
    /// 稳定的中文阶段文案；"已注册"仍不等于"已安装"。
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotChecked => "未检查",
            Self::Checked => "已检查",
            Self::Registered => "已注册",
            Self::DisklessCheckPassed => "无盘检查成功",
        }
    }

    /// Whether a stage is at least the requested one.
    pub const fn reached(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }

    const fn rank(self) -> u8 {
        match self {
            Self::NotChecked => 0,
            Self::Checked => 1,
            Self::Registered => 2,
            Self::DisklessCheckPassed => 3,
        }
    }
}

/// Firmware hashes pinned by the inspected manifest. They describe the package,
/// not the file currently on disk; the manager re-hashes files before binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeFirmware {
    pub stambha_efi: String,
    pub edk2_code: String,
    pub edk2_vars: String,
    pub official_efi: bool,
}

/// Read-only inspection of one user-selected trusted directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInspection {
    pub source: String,
    pub kind: String,
    pub version: String,
    pub commit: String,
    pub full_commit: String,
    pub runtime_api: String,
    pub manifest_sha256: String,
    pub engine_sha256: String,
    pub engine_path: String,
    pub firmware: RuntimeFirmware,
    pub verified_files: usize,
    pub total_bytes: u64,
    pub warnings: Vec<String>,
    /// True only when the package matches the reviewed preview.3 manifest,
    /// engine and firmware constants.
    pub approved: bool,
    pub notes: Vec<String>,
}

/// A user-supplied boot EFI observation. It is never copied or executed here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserFirmwareInfo {
    pub origin: String,
    pub label: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub bindable: bool,
}

/// Request to stage and register a runtime. The source path is the directory the
/// user explicitly chose; there is no scan or default search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeImportRequest {
    pub source_dir: String,
    /// Explicit confirmation that the selected directory is the trusted package
    /// the user intends to import. The UI sets this from the click that starts
    /// the import; CLI/MCP must ask the user separately.
    pub trusted_source_confirmed: bool,
    /// Optional path to the local `stambha-amd-wire3.efi` sample. When present
    /// the manager re-hashes it and refuses to treat unknown firmware as approved.
    pub user_firmware_path: Option<String>,
}

/// Registered runtime identity plus the separate user-firmware observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeRegistration {
    pub runtime_id: RuntimeId,
    pub kind: String,
    pub version: String,
    pub build: String,
    pub api: String,
    pub commit: String,
    pub manifest_sha256: String,
    pub install_rel: String,
    pub destination: String,
    pub verified: bool,
    pub already_registered: bool,
    pub user_firmware: Option<UserFirmwareInfo>,
}

/// Per-machine runtime readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineRuntimeStatus {
    pub bound: bool,
    pub runtime_id: Option<RuntimeId>,
    pub runtime_label: Option<String>,
    pub manifest_sha256: Option<String>,
    pub install_rel: Option<String>,
    pub runtime_present: bool,
    pub manifest_matches: bool,
    pub engine_hash_matches: bool,
    pub firmware_matches: bool,
    pub firmware_label: String,
    pub ready: bool,
    pub blockers: Vec<String>,
    pub notes: Vec<String>,
}

/// Diskless QMP result. `ok` is true only for `completed`; cancellation and
/// timeout are terminal, not failures of the user's runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisklessCheckResult {
    pub outcome: String,
    pub ok: bool,
    pub summary: String,
    pub engine_sha256: Option<String>,
    pub expected_engine_sha256: Option<String>,
    pub verified_files: Option<usize>,
    pub status_queries: usize,
    pub elapsed_ms: u64,
    pub cleaned_up: bool,
    pub notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stage ordering is a promise to the view: "registered" implies "checked",
    /// while neither implies "installed".
    #[test]
    fn stage_order_is_monotonic_and_not_an_install_claim() {
        assert!(RuntimeStage::Registered.reached(RuntimeStage::Checked));
        assert!(RuntimeStage::DisklessCheckPassed.reached(RuntimeStage::Registered));
        assert!(!RuntimeStage::Checked.reached(RuntimeStage::Registered));
        assert_eq!(RuntimeStage::Registered.label(), "已注册");
        assert_ne!(RuntimeStage::DisklessCheckPassed.label(), "已安装");
    }
}
