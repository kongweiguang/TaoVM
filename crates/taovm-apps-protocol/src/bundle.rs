// @author kongweiguang

//! Validated bundle identifiers and display names.
//!
//! The protocol only accepts a bundle identifier as the app handle. No message
//! carries a filesystem path, which keeps the helper from becoming a generic
//! file reader and keeps the host from depending on user directory layout.
//! Display names come from the guest and are therefore validated as untrusted
//! text: bounded, trimmed, and free of control characters.

use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// Reverse-DNS application identifier, e.g. `com.apple.Safari`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BundleId(String);

impl BundleId {
    /// 只接受反向域名形式的安全字符集。路径分隔符、空白、控制字符和空标签
    /// 在这里被拒绝，后续所有消息因此无需再次做路径检查。
    pub fn parse(value: &str) -> ProtocolResult<Self> {
        let bytes = value.as_bytes();
        if bytes.len() < 3 || bytes.len() > 255 {
            return Err(invalid(
                ProtocolErrorCode::InvalidBundleId,
                format!("长度必须在 3 至 255 字节之间，实际 {}", bytes.len()),
            ));
        }
        if !bytes.is_ascii() {
            return Err(invalid(
                ProtocolErrorCode::InvalidBundleId,
                "只允许 ASCII 字符",
            ));
        }
        let mut labels = 0_usize;
        for label in value.split('.') {
            labels += 1;
            if label.is_empty() || label.len() > 63 {
                return Err(invalid(
                    ProtocolErrorCode::InvalidBundleId,
                    "标签不能为空且不得超过 63 字节",
                ));
            }
            if !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(invalid(
                    ProtocolErrorCode::InvalidBundleId,
                    "标签只允许字母、数字和连字符",
                ));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(invalid(
                    ProtocolErrorCode::InvalidBundleId,
                    "标签不能以连字符开头或结尾",
                ));
            }
        }
        if labels < 2 {
            return Err(invalid(
                ProtocolErrorCode::InvalidBundleId,
                "必须包含至少一个点号",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// 只读文本；调用方无法借此替换内部值。
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 大小写不敏感比较用于查找，但保存与回传保留原始大小写，
    /// 否则 `com.apple.Safari` 可能被错误地改写成全小写。
    pub fn matches(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl fmt::Display for BundleId {
    /// 原样输出已校验的标识，便于日志与错误定位。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for BundleId {
    type Err = crate::error::ProtocolError;

    /// 与 `parse` 等价，便于 `"…".parse()` 在测试和适配层使用。
    fn from_str(value: &str) -> ProtocolResult<Self> {
        Self::parse(value)
    }
}

impl Serialize for BundleId {
    /// 线上形式就是普通字符串，避免嵌套对象增加解析分支。
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BundleId {
    /// 反序列化必须复用同一套校验，防止绕过构造函数注入非法标识。
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Human-facing application name reported by the guest catalog.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppDisplayName(String);

impl AppDisplayName {
    /// 展示名会进入界面与日志，因此限制字符集与长度；换行和控制字符一律拒绝，
    /// 避免多行条目破坏列表高度或在日志中伪造新行。
    pub fn parse(value: &str) -> ProtocolResult<Self> {
        let trimmed = value.trim();
        let count = trimmed.chars().count();
        if count == 0 || count > 96 {
            return Err(invalid(
                ProtocolErrorCode::InvalidDisplayName,
                format!("展示名长度必须在 1 至 96 字符之间，实际 {count}"),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(invalid(
                ProtocolErrorCode::InvalidDisplayName,
                "展示名不得包含控制字符",
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// 已裁剪的只读文本。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AppDisplayName {
    /// 直接输出经过校验的展示名。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for AppDisplayName {
    /// 线上形式为普通字符串；校验在构造函数完成。
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AppDisplayName {
    /// 反序列化同样裁剪与校验，拒绝未被构造期检查过的值。
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Acceptance identifiers contain uppercase segments; rejecting them would
    /// silently hide Safari, Terminal and VS Code from the real catalog.
    #[test]
    fn accepts_first_acceptance_bundle_ids() {
        for value in [
            "com.apple.finder",
            "com.apple.TextEdit",
            "com.apple.Terminal",
            "com.apple.Safari",
            "com.apple.dt.Xcode",
            "com.microsoft.VSCode",
        ] {
            assert!(BundleId::parse(value).is_ok(), "{value}");
        }
    }

    /// A path, a slash or a traversal segment must never become an app handle;
    /// these are exactly the strings that would turn the helper into a file API.
    #[test]
    fn rejects_paths_and_traversal() {
        for value in [
            "/Applications/Safari.app",
            "..\\..\\Windows",
            "com.apple.Safari/../../etc",
            "com..apple",
            ".com.apple",
            "com.apple.",
            "com.apple.Safari ",
            "com.apple.Safari\n",
            "com.apple.Säfari",
        ] {
            assert!(BundleId::parse(value).is_err(), "{value}");
        }
    }

    /// The 255-byte ceiling and 63-byte label ceiling bound every downstream
    /// copy and keep a hostile catalog entry from growing memory per message.
    #[test]
    fn rejects_oversized_identifiers() {
        let long_label = "a".repeat(64);
        assert!(BundleId::parse(&format!("com.{long_label}")).is_err());
        let long_total = format!("com.{}", "a".repeat(260));
        assert!(BundleId::parse(&long_total).is_err());
    }

    /// Lookup is case-insensitive because macOS bundle identifiers are, while
    /// persistence keeps the original spelling for display and logs.
    #[test]
    fn lookup_is_case_insensitive_but_storage_is_not_rewritten() {
        let safari = BundleId::parse("com.apple.Safari").unwrap();
        let lower = BundleId::parse("com.apple.safari").unwrap();
        assert!(safari.matches(&lower));
        assert_eq!(safari.as_str(), "com.apple.Safari");
    }

    /// Guest display names are untrusted. Control characters would allow a
    /// forged log line or a broken list row, so they are rejected, not escaped.
    #[test]
    fn display_name_rejects_control_and_blank_values() {
        assert!(AppDisplayName::parse("  TextEdit  ").is_ok());
        assert_eq!(
            AppDisplayName::parse(" TextEdit ").unwrap().as_str(),
            "TextEdit"
        );
        assert!(AppDisplayName::parse("").is_err());
        assert!(AppDisplayName::parse("   ").is_err());
        assert!(AppDisplayName::parse("Text\nEdit").is_err());
        assert!(AppDisplayName::parse(&"名".repeat(97)).is_err());
    }

    /// JSON must round-trip through the same validation path; a hand-written
    /// payload cannot bypass `BundleId::parse`.
    #[test]
    fn deserialization_reuses_validation() {
        let ok: BundleId = serde_json::from_str("\"com.apple.finder\"").unwrap();
        assert_eq!(ok.as_str(), "com.apple.finder");
        let bad = serde_json::from_str::<BundleId>("\"/Applications\"");
        assert!(bad.is_err());
    }
}
