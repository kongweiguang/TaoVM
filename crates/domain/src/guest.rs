// @author kongweiguang

//! Guest operating systems, architectures and the host support matrix.
//!
//! The matrix below is the product scope from the plan, not a claim that an
//! engine exists. `Supported` means "intended first-class target"; whether a
//! machine can actually start is decided by the runtime lock and the engine's
//! `CapabilityReport`. Keeping these two questions separate prevents a domain
//! rule from being mistaken for a working virtualization backend.

use crate::error::{DomainError, DomainResult, ErrorCode};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Guest system family. macOS deliberately has no version field here: the
/// concrete release comes from the install medium, not from the machine spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestFamily {
    Macos,
    Windows,
    Linux,
}

impl GuestFamily {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Macos => "macOS",
            Self::Windows => "Windows",
            Self::Linux => "Linux",
        }
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Linux => "linux",
        }
    }
}

impl fmt::Display for GuestFamily {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Guest architecture. 32-bit guests are out of scope by decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestArch {
    Aarch64,
    X86_64,
}

impl GuestArch {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Aarch64 => "ARM64",
            Self::X86_64 => "x86_64",
        }
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86_64",
        }
    }
}

impl fmt::Display for GuestArch {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Guest family plus architecture, validated against the fixed product rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GuestProfile {
    pub family: GuestFamily,
    pub arch: GuestArch,
}

impl GuestProfile {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub const fn new(family: GuestFamily, arch: GuestArch) -> Self {
        Self { family, arch }
    }

    /// macOS guests are ARM64 only. This is a hard product boundary, so it is
    /// rejected here rather than rendered as an unavailable option later.
    pub fn validate(&self) -> DomainResult<()> {
        if self.family == GuestFamily::Macos && self.arch != GuestArch::Aarch64 {
            return Err(DomainError::new(
                ErrorCode::UnsupportedGuest,
                format!(
                    "{} 客体只支持 ARM64，收到 {}",
                    self.family,
                    self.arch.label()
                ),
            )
            .with_hint("为 macOS 选择 ARM64；Intel macOS 不在支持范围"));
        }
        Ok(())
    }
}

impl fmt::Display for GuestProfile {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.family, self.arch.label())
    }
}

/// Host platform as far as domain rules are concerned. Detailed hardware facts
/// stay in the host probe; the domain only needs the compatibility matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPlatform {
    WindowsX64,
    WindowsArm64,
    MacOsAppleSilicon,
    LinuxX64,
    LinuxArm64,
}

impl HostPlatform {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::WindowsX64 => "Windows x64",
            Self::WindowsArm64 => "Windows ARM64",
            Self::MacOsAppleSilicon => "macOS Apple Silicon",
            Self::LinuxX64 => "Linux x64",
            Self::LinuxArm64 => "Linux ARM64",
        }
    }

    /// Product support level, not current backend availability. macOS on
    /// Windows x64 stays experimental because the plan treats that chain as a
    /// research target, while Linux hosts do not promise macOS guests at all.
    pub const fn support_level(self, guest: GuestProfile) -> SupportLevel {
        match (self, guest.family, guest.arch) {
            (Self::WindowsX64, GuestFamily::Windows | GuestFamily::Linux, _) => {
                SupportLevel::Supported
            }
            (Self::WindowsX64, GuestFamily::Macos, GuestArch::Aarch64) => {
                SupportLevel::Experimental
            }
            (Self::WindowsX64, GuestFamily::Macos, GuestArch::X86_64) => SupportLevel::Unsupported,
            (Self::WindowsArm64, _, _) => SupportLevel::Planned,
            (Self::MacOsAppleSilicon, GuestFamily::Windows, GuestArch::Aarch64)
            | (Self::MacOsAppleSilicon, GuestFamily::Linux, GuestArch::Aarch64)
            | (Self::MacOsAppleSilicon, GuestFamily::Macos, GuestArch::Aarch64) => {
                SupportLevel::Planned
            }
            (Self::MacOsAppleSilicon, _, _) => SupportLevel::Unsupported,
            (Self::LinuxX64 | Self::LinuxArm64, GuestFamily::Macos, _) => SupportLevel::Unsupported,
            (Self::LinuxX64 | Self::LinuxArm64, _, _) => SupportLevel::Planned,
        }
    }
}

impl fmt::Display for HostPlatform {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// How far the product commits to a host/guest combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportLevel {
    Supported,
    Experimental,
    Planned,
    Unsupported,
}

impl SupportLevel {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Supported => "支持",
            Self::Experimental => "实验性",
            Self::Planned => "计划中",
            Self::Unsupported => "不支持",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// macOS must never be paired with x86_64, regardless of the host.
    #[test]
    fn macos_requires_arm64() {
        let intel = GuestProfile::new(GuestFamily::Macos, GuestArch::X86_64);
        let error = intel.validate().unwrap_err();
        assert_eq!(error.code(), ErrorCode::UnsupportedGuest);
        assert!(
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)
                .validate()
                .is_ok()
        );
    }

    /// Windows x64 is the first acceptance host: Windows/Linux are first-class,
    /// macOS ARM is experimental, and no combination is silently "supported".
    #[test]
    fn windows_x64_matrix_matches_the_plan() {
        let host = HostPlatform::WindowsX64;
        assert_eq!(
            host.support_level(GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64)),
            SupportLevel::Supported
        );
        assert_eq!(
            host.support_level(GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64)),
            SupportLevel::Supported
        );
        assert_eq!(
            host.support_level(GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)),
            SupportLevel::Experimental
        );
    }

    /// A Linux host does not promise macOS; this keeps an accidental future
    /// edit from turning "not committed" into "supported".
    #[test]
    fn linux_host_does_not_promise_macos() {
        let host = HostPlatform::LinuxX64;
        assert_eq!(
            host.support_level(GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)),
            SupportLevel::Unsupported
        );
        assert_eq!(
            host.support_level(GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64)),
            SupportLevel::Planned
        );
    }

    /// Apple hosts only list ARM guests in the planned scope; x86_64 emulation
    /// is not committed and must not appear as a supported option.
    #[test]
    fn apple_silicon_x86_guest_is_unsupported() {
        let host = HostPlatform::MacOsAppleSilicon;
        assert_eq!(
            host.support_level(GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64)),
            SupportLevel::Unsupported
        );
        assert_eq!(
            host.support_level(GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64)),
            SupportLevel::Planned
        );
    }
}
