// @author kongweiguang

//! Strongly typed identifiers.
//!
//! A bare `Uuid` lets a session id be passed where a machine id is required.
//! Each aggregate gets its own newtype, and parsing rejects anything but the
//! canonical hyphenated form so a value can never double as a path fragment
//! (`../`, `C:\`, NTFS streams). Storage uses the canonical string as the
//! directory name, which is why this guard belongs to the domain, not to the
//! filesystem layer.

use crate::error::{DomainError, DomainResult, ErrorCode};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};
use uuid::Uuid;

macro_rules! id_type {
    ($name:ident, $label:literal) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// UUIDv4 relies on the operating system CSPRNG. That is entropy,
            /// not I/O or UI, so the domain layer stays free of adapters while
            /// still never reusing an identifier after a crash.
            pub fn new_v4() -> Self {
                Self(Uuid::new_v4())
            }

            /// 供已经持有 Uuid 的内部调用使用，避免再次经过字符串解析。
            pub fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// 供需要 uuid 原值的调用方使用；领域内仍应使用强类型标识。
            pub fn as_uuid(self) -> Uuid {
                self.0
            }

            /// Accept only the canonical lowercase hyphenated rendering. Other
            /// spellings (braced, urn, simple) are rejected instead of being
            /// normalized, so two strings cannot name the same stored machine.
            pub fn parse(value: &str) -> DomainResult<Self> {
                let uuid = Uuid::try_parse(value).map_err(|error| {
                    DomainError::new(
                        ErrorCode::InvalidId,
                        format!("{}标识 `{value}` 不是合法 UUID：{error}", $label),
                    )
                    .with_hint("标识由 TaoVM 生成，不应手工输入")
                })?;
                if value != uuid.hyphenated().to_string() {
                    return Err(DomainError::new(
                        ErrorCode::InvalidId,
                        format!("{}标识 `{value}` 不是规范的小写连字符形式", $label),
                    )
                    .with_hint("使用 TaoVM 返回的原始标识，不要改写大小写或分隔符"));
                }
                Ok(Self(uuid))
            }

            /// 规范小写连字符形式，可直接作为目录名且拒绝其他写法。
            pub fn canonical(self) -> String {
                self.0.hyphenated().to_string()
            }
        }

        impl fmt::Display for $name {
            /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}", self.0.hyphenated())
            }
        }

        impl fmt::Debug for $name {
            /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}(", $label)?;
                write!(formatter, "{}", self.0.hyphenated())?;
                write!(formatter, ")")
            }
        }

        impl FromStr for $name {
            type Err = DomainError;

            /// 解析失败返回结构化错误，不产生默认值或静默修正。
            fn from_str(value: &str) -> DomainResult<Self> {
                Self::parse(value)
            }
        }
    };
}

id_type!(MachineId, "虚拟机");
id_type!(SessionId, "运行会话");
id_type!(OperationId, "任务");
id_type!(RuntimeId, "运行时");
id_type!(LeaseId, "操作租约");
// P21b：快照同样用规范 UUID 作为目录名，因此沿用同一套拒绝路径片段的解析规则。
id_type!(SnapshotId, "快照");

#[cfg(test)]
mod tests {
    use super::*;

    /// Canonical round-trip is the only accepted spelling; this keeps the
    /// identifier usable as a directory name without a second validation step.
    #[test]
    fn canonical_uuid_round_trips() {
        let id = MachineId::new_v4();
        let text = id.canonical();
        assert_eq!(MachineId::parse(&text).unwrap(), id);
        assert_eq!(id.to_string(), text);
    }

    /// Traversal and platform-specific path syntax must fail at parse time.
    #[test]
    fn path_like_values_are_rejected() {
        for value in ["../x", "C:\\machines", "..", "a/b", "{}", ""] {
            let error = MachineId::parse(value).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidId);
        }
    }

    /// The uuid crate accepts braced and URN spellings; those must not become a
    /// second name for an existing machine.
    #[test]
    fn non_canonical_spellings_are_rejected() {
        let canonical = MachineId::new_v4().canonical();
        let upper = canonical.to_uppercase();
        let braced = format!("{{{canonical}}}");
        let urn = format!("urn:uuid:{canonical}");
        for value in [upper, braced, urn] {
            assert!(
                MachineId::parse(&value).is_err(),
                "{value} unexpectedly parsed"
            );
        }
    }

    /// 快照目录同样落在机器目录内，必须遵守同一套规范化与遍历拒绝规则。
    #[test]
    fn snapshot_ids_are_canonical_and_not_path_syntax() {
        let id = SnapshotId::new_v4();
        assert_eq!(SnapshotId::parse(&id.canonical()).unwrap(), id);
        assert!(SnapshotId::parse("../snapshots").is_err());
    }

    /// Distinct aggregates must not be interchangeable even though all wrap a
    /// UUID; this is the compile-time half of the strong-typing guarantee.
    #[test]
    fn identifier_types_are_distinct() {
        let machine = MachineId::new_v4();
        let operation = OperationId::new_v4();
        assert_eq!(machine.canonical().len(), operation.canonical().len());
        assert_ne!(machine.canonical(), operation.canonical());
    }
}
