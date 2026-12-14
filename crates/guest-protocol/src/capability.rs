// @author kongweiguang
//! 能力协商。
//!
//! 能力名是字符串而不是位图：字符串允许旧端安全忽略未知「可选」能力，
//! 同时把「必须」能力单独列出，缺少时必须拒绝而不是猜测对端行为。
//! 配对、连接状态、心跳与撤销属于核心能力；剪贴板、文件与来宾命令都是
//! **可选**能力，只有两端显式声明并完成协商后才有交叉，任何要求这些能力的
//! 一端都会得到明确拒绝而不是静默降级。

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{ProtocolError, ProtocolResult};

/// 本实现真正具备的能力。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    /// 一次性配对。
    Pairing,
    /// 连接状态上报。
    ConnectionState,
    /// 心跳与静默检测。
    Heartbeat,
    /// 身份撤销。
    Revocation,
    /// 纯文本剪贴板数据面。
    ClipboardText,
    /// 图片剪贴板数据面。
    ClipboardImage,
    /// 文件剪贴板数据面。
    ClipboardFiles,
    /// 挂载文件传输数据面。
    FileTransfer,
    /// 受限共享目录列举与按标识取回文件。
    ///
    /// 它只表示两端都实现了共享目录规则；是否有可访问目录仍由宿主逐次
    /// 授权检查，不能因为协商成功就把任何宿主目录当成已共享。
    SharedFolders,
    /// 来宾命令与终端生命周期数据面。
    GuestExec,
    /// 来宾端显式授权根内的受控文件操作数据面。
    ///
    /// 与共享目录不同：根由**来宾**配置显式授权，宿主只能按根标识与相对路径
    /// 访问；协商成功也不代表宿主能访问任意路径。
    GuestFiles,
    /// 受控的 macOS 应用助手中继（经已配对会话的 Data 帧）。
    /// 它不打开端口、不执行宿主命令；只有两端显式启用才进入交集。
    Apps,
}

impl Capability {
    /// 本版本实现的能力全集。新增能力必须同时有实现与验收，不能先声明。
    pub const SUPPORTED: [Self; 12] = [
        Self::Pairing,
        Self::ConnectionState,
        Self::Heartbeat,
        Self::Revocation,
        Self::ClipboardText,
        Self::ClipboardImage,
        Self::ClipboardFiles,
        Self::FileTransfer,
        Self::SharedFolders,
        Self::GuestExec,
        Self::GuestFiles,
        Self::Apps,
    ];

    /// 默认会话必需的基础能力；传输与命令能力必须显式启用并双方协商。
    pub const CORE: [Self; 4] = [
        Self::Pairing,
        Self::ConnectionState,
        Self::Heartbeat,
        Self::Revocation,
    ];

    /// 线上能力名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pairing => "pairing",
            Self::ConnectionState => "connection_state",
            Self::Heartbeat => "heartbeat",
            Self::Revocation => "revocation",
            Self::ClipboardText => "clipboard_text",
            Self::ClipboardImage => "clipboard_image",
            Self::ClipboardFiles => "clipboard_files",
            Self::FileTransfer => "file_transfer",
            Self::SharedFolders => "shared_folders",
            Self::GuestExec => "guest_exec",
            Self::GuestFiles => "guest_files",
            Self::Apps => "apps",
        }
    }

    /// 解析线上能力名；未知名称返回 `None`，由调用方决定忽略还是拒绝。
    pub fn from_name(name: &str) -> Option<Self> {
        Self::SUPPORTED
            .into_iter()
            .find(|capability| capability.as_str() == name)
    }
}

impl fmt::Display for Capability {
    /// 输出线上名称，保证日志与协议字段一致。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// 一端声明的能力集合。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct CapabilityOffer {
    /// 已实现并愿意使用的能力名。
    pub advertised: Vec<String>,
    /// 本端要求对端必须实现的能力名。
    pub required: Vec<String>,
}

impl CapabilityOffer {
    /// 本端默认声明：只包含真实实现的能力，要求对端同样支持配对与连接状态。
    ///
    /// 要求集合故意保持最小：要求越多，和旧版本的兼容面越小。心跳与撤销是
    /// 本阶段协议的一部分，必须要求，避免对端静默跳过安全检查。
    pub fn implemented() -> Self {
        Self {
            advertised: Capability::CORE
                .into_iter()
                .map(|capability| capability.as_str().to_owned())
                .collect(),
            required: vec![
                Capability::Pairing.as_str().to_owned(),
                Capability::ConnectionState.as_str().to_owned(),
                Capability::Heartbeat.as_str().to_owned(),
                Capability::Revocation.as_str().to_owned(),
            ],
        }
    }

    /// 构造一个测试或工具端自定义的声明。
    pub fn new(advertised: Vec<String>, required: Vec<String>) -> Self {
        Self {
            advertised,
            required,
        }
    }

    /// 在默认声明上增加可选能力，不把它们加入必需集合。
    ///
    /// 传输与命令能力由宿主和来宾两端显式启用后才进入协商交集；未启用的一端
    /// 会让交集缺少对应能力，数据面操作返回 `unsupported_capability`，
    /// 而不是默认放开剪贴板、文件或来宾命令。命令能力尤其需要这一层：宿主
    /// 不配置执行策略时既不上线 `guest_exec`，也不会接受执行帧。
    pub fn with_optional(mut self, capabilities: &[Capability]) -> Self {
        for capability in capabilities {
            let name = capability.as_str().to_owned();
            if !self.advertised.iter().any(|existing| existing == &name) {
                self.advertised.push(name);
            }
        }
        self
    }

    /// 校验名称数量与字符集，供本地配置与测试在发送前发现非法能力名。
    ///
    /// 只检查形状，不做交集协商：协商需要真实对端声明，不能由单端自证。
    pub fn validate_shape(&self) -> ProtocolResult<()> {
        self.validate("advertised")
    }

    /// 校验名称数量与字符集，避免把任意字符串写进日志或界面。
    fn validate(&self, label: &'static str) -> ProtocolResult<()> {
        for list in [&self.advertised, &self.required] {
            if list.len() > 32 {
                return Err(ProtocolError::InvalidInput {
                    reason: "capability list too long",
                });
            }
            for name in list {
                let valid = !name.is_empty()
                    && name.len() <= 48
                    && name.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                    });
                if !valid {
                    return Err(ProtocolError::InvalidInput {
                        reason: match label {
                            "advertised" => "advertised capability name invalid",
                            _ => "required capability name invalid",
                        },
                    });
                }
            }
        }
        Ok(())
    }

    /// 与对端协商共同能力。
    ///
    /// 规则与取舍：
    /// - 未知「可选」能力被忽略，保证次版本可以安全扩展；
    /// - 未知「必须」能力直接拒绝，因为本端无法确认对端依赖的安全或语义前提；
    /// - 本端要求的能力必须出现在对端声明中，否则同样拒绝。
    pub fn negotiate(&self, peer: &Self) -> ProtocolResult<CapabilitySet> {
        self.validate("advertised")?;
        peer.validate("advertised")?;

        let mut missing = Vec::new();
        for name in peer.required.iter().chain(self.required.iter()) {
            if Capability::from_name(name).is_none() && !missing.iter().any(|seen| seen == name) {
                missing.push(name.clone());
            }
        }
        if !missing.is_empty() {
            return Err(ProtocolError::CapabilityRequiredUnsupported { missing });
        }

        let peer_advertised: BTreeSet<&str> = peer.advertised.iter().map(String::as_str).collect();
        let mut unmet = Vec::new();
        for name in &self.required {
            if !peer_advertised.contains(name.as_str()) {
                unmet.push(name.clone());
            }
        }
        if !unmet.is_empty() {
            return Err(ProtocolError::CapabilityRequiredUnsupported { missing: unmet });
        }

        let own_advertised: BTreeSet<&str> = self.advertised.iter().map(String::as_str).collect();
        let mut common = BTreeSet::new();
        for name in &peer.advertised {
            if own_advertised.contains(name.as_str())
                && let Some(capability) = Capability::from_name(name)
            {
                common.insert(capability);
            }
        }
        Ok(CapabilitySet { common })
    }
}

/// 协商后的能力交集。
///
/// 只在本进程内使用；线上仍以字符串名称传输，避免位图与枚举序号漂移。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySet {
    common: BTreeSet<Capability>,
}

impl CapabilitySet {
    /// 判断协商结果是否包含某项能力。
    pub fn contains(&self, capability: Capability) -> bool {
        self.common.contains(&capability)
    }

    /// 按字典序输出能力名，保证两端比较与文档示例稳定。
    pub fn names(&self) -> Vec<String> {
        self.common
            .iter()
            .map(|capability| capability.as_str().to_owned())
            .collect()
    }

    /// 协商结果是否为空。
    pub fn is_empty(&self) -> bool {
        self.common.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 两端默认声明应得到同一组已实现能力，且不包含未实现能力。
    #[test]
    fn implemented_capabilities_negotiate_to_themselves() {
        let offer = CapabilityOffer::implemented();
        let negotiated = offer.negotiate(&offer).unwrap();
        assert!(negotiated.contains(Capability::Pairing));
        assert!(negotiated.contains(Capability::Heartbeat));
        assert!(negotiated.contains(Capability::Revocation));
        assert!(
            offer.required.iter().any(|name| name == "revocation"),
            "revocation must be a required capability"
        );
        assert!(
            !negotiated
                .names()
                .iter()
                .any(|name| name == "clipboard_text")
        );
        assert!(
            !negotiated.names().iter().any(|name| name == "guest_exec"),
            "guest exec must stay optional and default-off"
        );
        assert!(
            !negotiated.names().iter().any(|name| name == "guest_files"),
            "guest files must stay optional and default-off"
        );
    }

    /// 来宾受控根文件能力同样是可选能力：只有两端显式声明才有交集。
    #[test]
    fn guest_files_is_optional_and_negotiates_explicitly() {
        let base = CapabilityOffer::implemented();
        let enabled = base.clone().with_optional(&[Capability::GuestFiles]);
        assert!(!base.advertised.iter().any(|name| name == "guest_files"));
        assert!(!enabled.required.iter().any(|name| name == "guest_files"));
        assert!(
            enabled
                .negotiate(&enabled)
                .unwrap()
                .contains(Capability::GuestFiles)
        );
        assert!(
            !enabled
                .negotiate(&base)
                .unwrap()
                .contains(Capability::GuestFiles),
            "one side alone must not enable guest file access"
        );
    }

    /// 传输能力只有两端显式启用才进入交集，且不会成为必需项。
    #[test]
    fn optional_transfer_capabilities_require_both_sides() {
        let base = CapabilityOffer::implemented();
        let enabled = base.clone().with_optional(&[
            Capability::ClipboardText,
            Capability::ClipboardImage,
            Capability::FileTransfer,
        ]);
        assert!(!base.advertised.iter().any(|name| name == "clipboard_text"));
        assert!(!enabled.required.iter().any(|name| name == "clipboard_text"));
        let enabled_negotiated = enabled.negotiate(&enabled).unwrap();
        assert!(enabled_negotiated.contains(Capability::ClipboardText));
        assert!(enabled_negotiated.contains(Capability::FileTransfer));
        let one_side = enabled.negotiate(&base).unwrap();
        assert!(!one_side.contains(Capability::ClipboardText));
        assert!(!one_side.contains(Capability::FileTransfer));
    }

    /// 来宾命令能力是可选能力：两端显式声明才有交集，且不进入必需集合。
    #[test]
    fn guest_exec_is_optional_and_negotiates_explicitly() {
        let base = CapabilityOffer::implemented();
        let enabled = base.clone().with_optional(&[Capability::GuestExec]);
        assert!(!base.advertised.iter().any(|name| name == "guest_exec"));
        assert!(!enabled.required.iter().any(|name| name == "guest_exec"));
        assert!(
            enabled
                .negotiate(&enabled)
                .unwrap()
                .contains(Capability::GuestExec)
        );
        assert!(
            !enabled
                .negotiate(&base)
                .unwrap()
                .contains(Capability::GuestExec),
            "one side alone must not enable guest execution"
        );
    }

    /// 未知可选能力必须被忽略，而不是让整个连接失败。
    #[test]
    fn ignores_unknown_optional_capability() {
        let local = CapabilityOffer::implemented();
        let mut peer = CapabilityOffer::implemented();
        peer.advertised.push("clipboard_text".to_owned());
        assert!(local.negotiate(&peer).is_ok());
    }

    /// 应用助手中继和传输能力一样是可选的：只有两端都声明才协商成功。
    #[test]
    fn app_relay_requires_both_sides() {
        let base = CapabilityOffer::implemented();
        let enabled = base.clone().with_optional(&[Capability::Apps]);
        assert!(!base.advertised.iter().any(|name| name == "apps"));
        assert!(
            enabled
                .negotiate(&enabled)
                .unwrap()
                .contains(Capability::Apps)
        );
        assert!(!enabled.negotiate(&base).unwrap().contains(Capability::Apps));
    }

    /// 未知「必须」能力无法安全实现，必须拒绝并列出名称。
    #[test]
    fn rejects_unknown_required_capability() {
        let local = CapabilityOffer::implemented();
        let mut peer = CapabilityOffer::implemented();
        peer.required.push("future_capability".to_owned());
        let error = local.negotiate(&peer).unwrap_err();
        assert_eq!(error.code(), "capability_required_unsupported");
        match error {
            ProtocolError::CapabilityRequiredUnsupported { missing } => {
                assert_eq!(missing, vec!["future_capability".to_owned()]);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    /// 本端要求但对端未声明时必须拒绝，不能默认对端具备。
    #[test]
    fn rejects_unadvertised_required_capability() {
        let local = CapabilityOffer::new(
            vec!["pairing".to_owned(), "connection_state".to_owned()],
            vec!["pairing".to_owned(), "connection_state".to_owned()],
        );
        let mut peer = CapabilityOffer::implemented();
        peer.advertised.retain(|name| name != "connection_state");
        let error = local.negotiate(&peer).unwrap_err();
        assert_eq!(error.code(), "capability_required_unsupported");
    }
}
