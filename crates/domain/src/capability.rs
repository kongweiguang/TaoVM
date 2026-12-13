// @author kongweiguang

//! Capability reporting.
//!
//! The default report is "unverified", not "everything works". A capability may
//! only be `Available` when an engine source is present *and* carries evidence
//! text. That structural rule is what stops a UI-only or engine-less build from
//! advertising real-machine abilities, and it is why `Machine::begin_start`
//! refuses to run without a verified `MachineStart` capability.

use crate::{
    error::{DomainError, DomainResult, ErrorCode},
    ids::RuntimeId,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Capabilities the workbench asks about. New entries are additive; unknown
/// stored values degrade to "unverified" rather than failing a whole report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityId {
    MachineStart,
    MachinePause,
    MachineStop,
    Display,
    Clipboard,
    SharedFolders,
    BridgedNetwork,
    GuestTools,
    Snapshot,
    RemoteSsh,
}

impl CapabilityId {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::MachineStart => "启动虚拟机",
            Self::MachinePause => "暂停与继续",
            Self::MachineStop => "关闭虚拟机",
            Self::Display => "桌面显示",
            Self::Clipboard => "剪贴板同步",
            Self::SharedFolders => "共享文件夹",
            Self::BridgedNetwork => "桥接网络",
            Self::GuestTools => "TaoVM Tools",
            Self::Snapshot => "快照",
            Self::RemoteSsh => "远程登录",
        }
    }
}

impl fmt::Display for CapabilityId {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Which engine produced a report. Kept alongside the entries so a report from
/// one runtime cannot be mistaken for another after a switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySource {
    pub engine: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeId>,
}

impl CapabilitySource {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new(engine: impl Into<String>, version: impl Into<String>) -> DomainResult<Self> {
        let engine = engine.into();
        let version = version.into();
        if engine.trim().is_empty() || version.trim().is_empty() {
            return Err(DomainError::new(
                ErrorCode::CapabilityUnverified,
                "能力来源必须包含引擎名称与版本",
            )
            .with_hint("由引擎适配层填写实际引擎与版本，不允许留空或使用占位值"));
        }
        Ok(Self {
            engine,
            version,
            runtime: None,
        })
    }

    /// 绑定运行时来源，防止能力报告跨引擎混用。
    pub fn with_runtime(mut self, runtime: RuntimeId) -> Self {
        self.runtime = Some(runtime);
        self
    }

    /// Validate a source that may have come from storage rather than the
    /// constructor; empty engine/version cannot be used as evidence.
    pub fn validate(&self) -> DomainResult<()> {
        if self.engine.trim().is_empty() || self.version.trim().is_empty() {
            return Err(DomainError::new(
                ErrorCode::CapabilityUnverified,
                "能力来源缺少引擎名称或版本",
            )
            .with_hint("由引擎适配层填写实际引擎信息，不允许留空或使用占位值"));
        }
        Ok(())
    }
}

/// One capability claim. `Available` cannot exist without evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CapabilityStatus {
    Available {
        evidence: String,
    },
    Unavailable {
        reason: String,
        remedy: Option<String>,
    },
    Unverified,
}

impl CapabilityStatus {
    /// Evidence is a concrete, checkable fact (version, device, test id), never
    /// a restatement of "it works".
    pub fn available(evidence: impl Into<String>) -> DomainResult<Self> {
        let evidence = evidence.into();
        if evidence.trim().is_empty() || evidence.chars().count() > 512 {
            return Err(DomainError::new(
                ErrorCode::CapabilityUnverified,
                "可用能力必须附带具体依据（1 至 512 个字符）",
            )
            .with_hint("写明引擎版本、设备或实际检测结果"));
        }
        Ok(Self::Available { evidence })
    }

    /// 不可用项必须说明原因与处理方式，不能只返回 false。
    pub fn unavailable(reason: impl Into<String>, remedy: Option<String>) -> Self {
        Self::Unavailable {
            reason: reason.into(),
            remedy,
        }
    }

    /// 缺失能力按未验证处理，不能默认可用。
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }

    /// UI text for an unavailable/unverified entry; `None` when available.
    pub fn blocking_text(&self) -> Option<String> {
        match self {
            Self::Available { .. } => None,
            Self::Unavailable { reason, remedy } => Some(match remedy {
                Some(remedy) => format!("{reason}；处理方式：{remedy}"),
                None => reason.clone(),
            }),
            Self::Unverified => Some("尚未由实际引擎验证，当前不可用".to_owned()),
        }
    }
}

/// One capability row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityEntry {
    pub id: CapabilityId,
    pub status: CapabilityStatus,
}

/// Complete report for one machine. Absence of an entry means unverified, which
/// is why an empty report is safe and a fabricated `Available` is not.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityReport {
    // Crate-visible so `machine` tests can construct a hand-edited record and
    // prove it is rejected; external callers must use the validated constructors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source: Option<CapabilitySource>,
    #[serde(default)]
    pub(crate) entries: Vec<CapabilityEntry>,
}

impl CapabilityReport {
    /// Default state for a machine that has never talked to an engine.
    pub fn unverified() -> Self {
        Self::default()
    }

    /// Build a report from engine output. Duplicate ids are rejected instead of
    /// "last one wins", because two answers for one capability means the adapter
    /// is wrong and the result cannot be trusted.
    pub fn from_engine(
        source: CapabilitySource,
        entries: Vec<CapabilityEntry>,
    ) -> DomainResult<Self> {
        let report = Self {
            source: Some(source),
            entries,
        };
        report.validate()?;
        Ok(report)
    }

    /// 能力/观测来源；缺失来源不能证明可用。
    pub fn source(&self) -> Option<&CapabilitySource> {
        self.source.as_ref()
    }

    /// 只读能力项；替换报告必须整体进行。
    pub fn entries(&self) -> &[CapabilityEntry] {
        &self.entries
    }

    /// 查询某项能力状态；缺失项按未验证处理，不能视为可用。
    pub fn status(&self, id: CapabilityId) -> CapabilityStatus {
        self.entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.status.clone())
            .unwrap_or(CapabilityStatus::Unverified)
    }

    /// 缺失能力按未验证处理，不能默认可用。
    pub fn is_available(&self, id: CapabilityId) -> bool {
        self.status(id).is_available()
    }

    /// Start gating: an available claim is necessary but not sufficient. The
    /// caller also needs a runtime lock, which `Machine::begin_start` checks.
    pub fn require(&self, id: CapabilityId) -> DomainResult<()> {
        if self.is_available(id) {
            return Ok(());
        }
        let reason = self
            .status(id)
            .blocking_text()
            .unwrap_or_else(|| "尚未验证".to_owned());
        Err(DomainError::new(
            ErrorCode::CapabilityUnverified,
            format!("{}不可用：{reason}", id.label()),
        )
        .with_hint("在设置中检查运行环境，或等待引擎完成能力探测"))
    }

    /// Structural validation shared by construction and deserialization.
    pub fn validate(&self) -> DomainResult<()> {
        if let Some(source) = &self.source {
            source.validate()?;
        }
        for entry in &self.entries {
            if let CapabilityStatus::Available { evidence } = &entry.status
                && (evidence.trim().is_empty() || evidence.chars().count() > 512)
            {
                return Err(DomainError::new(
                    ErrorCode::CapabilityUnverified,
                    format!("能力 `{}` 的可用依据无效", entry.id.label()),
                )
                .with_hint("可用能力必须附带引擎版本、设备或实际检测结果"));
            }
        }
        if self.entries.iter().any(|entry| entry.status.is_available()) && self.source.is_none() {
            return Err(DomainError::new(
                ErrorCode::CapabilityUnverified,
                "能力报告包含可用能力，但没有记录实际引擎来源",
            )
            .with_hint("由引擎适配层通过 CapabilityReport::from_engine 生成报告"));
        }
        for (index, entry) in self.entries.iter().enumerate() {
            if self.entries[..index]
                .iter()
                .any(|other| other.id == entry.id)
            {
                return Err(DomainError::new(
                    ErrorCode::CapabilityUnverified,
                    format!("能力 `{}` 在报告中重复出现", entry.id.label()),
                ));
            }
        }
        Ok(())
    }

    /// Replace the report when the engine re-probes. The whole report is
    /// replaced, so a capability that disappeared cannot linger as available.
    pub fn replace(&mut self, next: CapabilityReport) -> DomainResult<()> {
        next.validate()?;
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default report must answer "unverified" for every capability; an
    /// absent entry is never treated as available.
    #[test]
    fn empty_report_is_unverified() {
        let report = CapabilityReport::unverified();
        assert_eq!(
            report.status(CapabilityId::MachineStart),
            CapabilityStatus::Unverified
        );
        let error = report.require(CapabilityId::MachineStart).unwrap_err();
        assert_eq!(error.code(), ErrorCode::CapabilityUnverified);
    }

    /// Available without an engine source is exactly the "fake capability" this
    /// layer exists to reject.
    #[test]
    fn available_requires_engine_source() {
        let report = CapabilityReport {
            source: None,
            entries: vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::Available {
                    evidence: "自检通过".to_owned(),
                },
            }],
        };
        assert_eq!(
            report.validate().unwrap_err().code(),
            ErrorCode::CapabilityUnverified
        );
    }

    /// Available without evidence is rejected at construction time.
    #[test]
    fn available_requires_evidence_text() {
        assert!(CapabilityStatus::available("   ").is_err());
        let status = CapabilityStatus::available("stambha preview.3 已启动 3 次").unwrap();
        assert!(status.is_available());
    }

    /// A report with a real source can be consumed by callers; duplicates are
    /// still a defect.
    #[test]
    fn report_from_engine_is_usable_but_duplicate_ids_fail() {
        let source = CapabilitySource::new("stambha", "preview.3").unwrap();
        let entry = CapabilityEntry {
            id: CapabilityId::MachineStart,
            status: CapabilityStatus::available("引擎自检 3 次成功").unwrap(),
        };
        let report = CapabilityReport::from_engine(source.clone(), vec![entry.clone()]).unwrap();
        assert!(report.is_available(CapabilityId::MachineStart));
        assert_eq!(report.require(CapabilityId::MachineStart), Ok(()));
        assert!(CapabilityReport::from_engine(source, vec![entry.clone(), entry]).is_err());
    }

    /// Replacing with a report from another engine must not leave the old
    /// capability available.
    #[test]
    fn replacement_drops_stale_availability() {
        let source = CapabilitySource::new("stambha", "preview.3").unwrap();
        let mut report = CapabilityReport::from_engine(
            source,
            vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::available("已启动").unwrap(),
            }],
        )
        .unwrap();
        report.replace(CapabilityReport::unverified()).unwrap();
        assert!(!report.is_available(CapabilityId::MachineStart));
        assert!(report.source().is_none());
    }

    /// A hand-edited report can deserialize an empty evidence string; validation
    /// must still reject it before the report is stored or used for start.
    #[test]
    fn hand_edited_available_entry_without_evidence_is_rejected() {
        let report = CapabilityReport {
            source: Some(CapabilitySource::new("stambha", "preview.3").unwrap()),
            entries: vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::Available {
                    evidence: "  ".to_owned(),
                },
            }],
        };
        assert_eq!(
            report.validate().unwrap_err().code(),
            ErrorCode::CapabilityUnverified
        );
    }
}
