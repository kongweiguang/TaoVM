// @author kongweiguang
//! 协议版本与协商规则。
//!
//! 版本采用「主版本.次版本」：主版本不兼容，次版本只允许新增可选字段与能力。
//! 协商取双方区间的最高共同版本；任何「尽力兼容」的降级都会让旧端误判新语义，
//! 因此无交集时明确拒绝并提示升级。

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{DenialReason, ProtocolError, ProtocolResult};

/// 协议版本。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ProtocolVersion {
    /// 主版本：语义不兼容时递增。
    pub major: u16,
    /// 次版本：只做向后兼容的增量。
    pub minor: u16,
}

impl ProtocolVersion {
    /// 构造版本号，便于常量与测试使用。
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }
}

impl fmt::Display for ProtocolVersion {
    /// 用 `major.minor` 输出，错误提示与文档使用同一格式。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

/// 本实现版本。
///
/// 3.1 让首次配对可以在没有运行秘密的来宾上完成；3.2 把登记改为两阶段
/// （`pairing_receipt` + `pairing_committed`），宿主只在回执后写入注册表。
/// 3.3（P12i 引入，P12j–P12l 演变为用户批准）：在已配对设备上增加“运行凭据刷新”：
/// 来宾用持久身份签名的新鲜性证明请求宿主为**当前**运行代次重新签发运行秘密；
/// 没有持久计数/水位，必须由本机用户对单次活跃会话显式批准并在同连接回执一次。
/// 3.2 端不认识 `refresh`/`run_credential`/`refresh_confirm` 字段，因此最低
/// 版本一并提升到 3.3：无交集时在协商阶段明确返回 `version_unsupported`。
pub const CURRENT_VERSION: ProtocolVersion = ProtocolVersion::new(3, 3);

/// 本实现支持的最低版本。
pub const MIN_SUPPORTED_VERSION: ProtocolVersion = ProtocolVersion::new(3, 3);

/// 双方可接受的版本区间（闭区间）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ProtocolRange {
    /// 最低可接受版本。
    pub min: ProtocolVersion,
    /// 最高可接受版本。
    pub max: ProtocolVersion,
}

impl ProtocolRange {
    /// 本实现的默认区间。
    pub const CURRENT: Self = Self {
        min: MIN_SUPPORTED_VERSION,
        max: CURRENT_VERSION,
    };

    /// 校验区间自洽。
    ///
    /// 对端提供的区间来自不可信输入，先拒绝 `min > max`，避免后续协商得出
    /// 隐含的“空区间成功”。
    pub fn validate(&self) -> ProtocolResult<()> {
        if self.min > self.max {
            return Err(ProtocolError::InvalidInput {
                reason: "protocol range min is greater than max",
            });
        }
        Ok(())
    }

    /// 计算双方最高的共同版本。
    ///
    /// 只有真正的交集才返回；无交集或区间非法都按版本不支持处理，并保留双方
    /// 原始区间供界面显示，不猜测对端能力。
    pub fn negotiate(&self, peer: &Self) -> ProtocolResult<ProtocolVersion> {
        self.validate()?;
        peer.validate()?;
        let low = self.min.max(peer.min);
        let high = self.max.min(peer.max);
        if low <= high {
            Ok(high)
        } else {
            Err(ProtocolError::VersionUnsupported {
                local: *self,
                peer: *peer,
            })
        }
    }

    /// 供拒绝帧使用的稳定原因。
    pub fn denial_reason(&self) -> DenialReason {
        DenialReason::VersionUnsupported
    }
}

impl fmt::Display for ProtocolRange {
    /// 输出为 `min..=max`，便于日志与错误定位（不包含任何身份信息）。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}..={}", self.min, self.max)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 验证协商取最高共同版本，而不是固定本端版本。
    #[test]
    fn negotiates_highest_common_minor() {
        let local = ProtocolRange {
            min: ProtocolVersion::new(3, 0),
            max: ProtocolVersion::new(3, 4),
        };
        let peer = ProtocolRange {
            min: ProtocolVersion::new(3, 2),
            max: ProtocolVersion::new(3, 3),
        };
        assert_eq!(local.negotiate(&peer).unwrap(), ProtocolVersion::new(3, 3));
    }

    /// 主版本没有交集必须拒绝，不能降级到未知语义。
    #[test]
    fn rejects_when_major_versions_disjoint() {
        let local = ProtocolRange::CURRENT;
        let peer = ProtocolRange {
            min: ProtocolVersion::new(4, 0),
            max: ProtocolVersion::new(4, 1),
        };
        let error = local.negotiate(&peer).unwrap_err();
        assert!(matches!(error, ProtocolError::VersionUnsupported { .. }));
        assert_eq!(error.code(), "version_unsupported");
    }

    /// 3.1 端必须在协商阶段被拒：它不认识回执/提交帧，会单侧保存已配对。
    ///
    /// 这条测试锁定“上一轮协议不兼容”的事实，防止以后为了“兼容”把最低版本
    /// 悄悄降回 3.1。
    #[test]
    fn previous_minor_without_receipt_flow_is_rejected() {
        let peer = ProtocolRange {
            min: ProtocolVersion::new(3, 1),
            max: ProtocolVersion::new(3, 1),
        };
        let error = ProtocolRange::CURRENT.negotiate(&peer).unwrap_err();
        assert!(matches!(error, ProtocolError::VersionUnsupported { .. }));
        assert_eq!(error.code(), "version_unsupported");
        assert_eq!(CURRENT_VERSION, ProtocolVersion::new(3, 3));
    }

    /// 3.2 端不认识刷新字段，也会在协商阶段被拒，避免半套续期语义。
    #[test]
    fn previous_minor_without_refresh_flow_is_rejected() {
        let peer = ProtocolRange {
            min: ProtocolVersion::new(3, 2),
            max: ProtocolVersion::new(3, 2),
        };
        assert!(matches!(
            ProtocolRange::CURRENT.negotiate(&peer),
            Err(ProtocolError::VersionUnsupported { .. })
        ));
    }

    /// 对端构造反向区间属于非法输入，必须在协商前拒绝。
    #[test]
    fn rejects_inverted_peer_range() {
        let peer = ProtocolRange {
            min: ProtocolVersion::new(3, 3),
            max: ProtocolVersion::new(3, 1),
        };
        assert!(matches!(
            ProtocolRange::CURRENT.negotiate(&peer),
            Err(ProtocolError::InvalidInput { .. })
        ));
    }
}
