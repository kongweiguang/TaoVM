// @author kongweiguang
//! 认证会话事实与身份边界。
//!
//! 本 crate 不负责认证，只接收 P12 通道已经验证过的事实：共享会话标识、
//! 双向机器 UUID、运行代次、角色与协商能力。所有后续帧都拿这些事实复核，
//! 防止跨会话读取、旧代次重放或把一台虚拟机的内容路由到另一台。
//!
//! 运行代次从 1 开始，0 表示调用方漏填，必须在建立会话时拒绝。

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::TransferError;

/// 通道协议主版本。与 P12 的 `taovm-guest/3` 对齐。
pub const SUPPORTED_PROTOCOL_MAJOR: u16 = 3;

/// 纯文本剪贴板能力名。
pub const CAPABILITY_CLIPBOARD_TEXT: &str = "clipboard_text";
/// 图片剪贴板能力名。
pub const CAPABILITY_CLIPBOARD_IMAGE: &str = "clipboard_image";
/// 文件剪贴板能力名。
pub const CAPABILITY_CLIPBOARD_FILES: &str = "clipboard_files";
/// 文件传输能力名。
pub const CAPABILITY_FILE_TRANSFER: &str = "file_transfer";
/// 受限共享目录能力名。
///
/// 它只表示两端都实现了“列出已批准共享目录、按相对路径取回文件”的规则；
/// 是否真的存在可访问目录仍由宿主逐次授权检查，不能因为协商成功就默认
/// 任何宿主目录可用。
pub const CAPABILITY_SHARED_FOLDERS: &str = "shared_folders";

/// 运行代次。
///
/// 用 newtype 而不是裸 `u64`，避免把机器 UUID、内容 UUID 和代次混用；反序列化
/// 时也直接拒绝 0，减少旧端把缺省值当成合法代次的可能。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct Generation(u64);

impl Generation {
    /// 构造函数拒绝 0。
    pub fn new(value: u64) -> Result<Self, TransferError> {
        if value == 0 {
            return Err(TransferError::InvalidInput {
                reason: "runtime generation must be at least 1",
            });
        }
        Ok(Self(value))
    }

    /// 读取原始值，供日志与比较使用。
    pub fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<u64> for Generation {
    type Error = TransferError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Generation> for u64 {
    fn from(value: Generation) -> Self {
        value.0
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// 机器身份：持久 UUID + 本次运行代次。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointIdentity {
    /// 机器持久 UUID。
    pub machine: Uuid,
    /// 本次运行代次。
    pub generation: Generation,
}

impl EndpointIdentity {
    /// 校验 UUID 非 nil；代次已在构造时保证。
    pub fn validate(&self) -> Result<(), TransferError> {
        if self.machine.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "machine uuid must not be nil",
            });
        }
        Ok(())
    }
}

/// 本端在会话中的角色。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// 宿主机侧。
    Host,
    /// 来宾侧。
    Guest,
}

/// 认证通道确认后的会话事实。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGrant {
    /// 通道分配、两端共享的会话标识。
    pub session_id: Uuid,
    /// 本端身份。
    pub local: EndpointIdentity,
    /// 对端身份。
    pub peer: EndpointIdentity,
    /// 本端角色。
    pub role: Role,
    /// 协商后的协议主版本。
    pub protocol_major: u16,
    /// 协商后的能力名；未知能力允许存在，由本 crate 忽略。
    pub capabilities: Vec<String>,
}

impl SessionGrant {
    /// 校验全部认证事实。
    ///
    /// 会话标识与两台机器必须非空且不同；代次由 [`Generation`] 保证。协议
    /// 主版本不一致时拒绝而不是降级，避免新字段被旧端误读。
    pub fn validate(&self) -> Result<(), TransferError> {
        if self.session_id.is_nil() {
            return Err(TransferError::GrantRejected {
                reason: "session id must not be nil",
            });
        }
        self.local.validate()?;
        self.peer.validate()?;
        if self.local.machine == self.peer.machine {
            return Err(TransferError::GrantRejected {
                reason: "local and peer machines must differ",
            });
        }
        if self.protocol_major != SUPPORTED_PROTOCOL_MAJOR {
            return Err(TransferError::UnsupportedProtocol {
                major: self.protocol_major,
            });
        }
        validate_capability_names(&self.capabilities)?;
        Ok(())
    }

    /// 判断某项能力是否已协商。
    pub fn has_capability(&self, name: &str) -> bool {
        self.capabilities.iter().any(|value| value == name)
    }

    /// 返回可供服务层使用的会话标识。
    pub fn session(&self) -> Result<SessionId, TransferError> {
        SessionId::new(self.session_id)
    }
}

/// 非空会话标识。
///
/// 作为 API 的键使用 newtype，避免把内容 UUID、传输 UUID 误传到会话参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "Uuid", into = "Uuid")]
pub struct SessionId(Uuid);

impl SessionId {
    /// 拒绝 nil 会话标识。
    pub fn new(value: Uuid) -> Result<Self, TransferError> {
        if value.is_nil() {
            return Err(TransferError::InvalidInput {
                reason: "session id must not be nil",
            });
        }
        Ok(Self(value))
    }

    /// 读取底层 UUID，供通道关联。
    pub fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl TryFrom<Uuid> for SessionId {
    type Error = TransferError;

    fn try_from(value: Uuid) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SessionId> for Uuid {
    fn from(value: SessionId) -> Self {
        value.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// 校验能力名集合。
///
/// 能力名是通道协商标识，不是用户文本：只允许小写 ASCII、数字和下划线，
/// 并拒绝重复项，避免同一能力被两端解释成不同含义。
fn validate_capability_names(capabilities: &[String]) -> Result<(), TransferError> {
    if capabilities.len() > 32 {
        return Err(TransferError::InvalidInput {
            reason: "too many capabilities",
        });
    }
    let mut seen = BTreeSet::new();
    for name in capabilities {
        if name.is_empty()
            || name.len() > 48
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            return Err(TransferError::InvalidInput {
                reason: "capability name is invalid",
            });
        }
        if !seen.insert(name.as_str()) {
            return Err(TransferError::InvalidInput {
                reason: "duplicate capability name",
            });
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn identity(machine: u128, generation: u64) -> EndpointIdentity {
        EndpointIdentity {
            machine: Uuid::from_u128(machine),
            generation: Generation::new(generation).unwrap(),
        }
    }

    fn grant() -> SessionGrant {
        SessionGrant {
            session_id: Uuid::from_u128(1),
            local: identity(10, 1),
            peer: identity(20, 1),
            role: Role::Host,
            protocol_major: SUPPORTED_PROTOCOL_MAJOR,
            capabilities: vec![CAPABILITY_CLIPBOARD_TEXT.to_owned()],
        }
    }

    /// 代次 0 不是“最低代次”而是漏填，必须拒绝。
    #[test]
    fn generation_zero_is_rejected() {
        assert!(Generation::new(0).is_err());
        assert!(Generation::new(1).is_ok());
    }

    /// 会话事实必须区分两台机器，否则会把本机剪贴板当成对端内容。
    #[test]
    fn grant_rejects_same_machine_and_old_protocol() {
        let mut value = grant();
        value.peer = value.local;
        assert!(value.validate().is_err());
        let mut value = grant();
        value.protocol_major = 1;
        assert!(matches!(
            value.validate(),
            Err(TransferError::UnsupportedProtocol { .. })
        ));
    }

    /// 能力名只允许线格式字符，重复项必须拒绝。
    #[test]
    fn grant_rejects_bad_capability_names() {
        let mut value = grant();
        value.capabilities = vec!["Clipboard Text".to_owned()];
        assert!(value.validate().is_err());
        let mut value = grant();
        value.capabilities = vec!["pairing".to_owned(), "pairing".to_owned()];
        assert!(value.validate().is_err());
    }
}
