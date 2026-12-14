// @author kongweiguang
//! TaoVM 来宾协作通道的协议层（P12）。
//!
//! 本 crate 只实现「配对」与「认证连接状态」：身份、凭证、版本与能力协商、
//! 心跳、断开、撤销与错误分类。能力协商会声明 `guest_exec` 这类**名称**，但
//! 本 crate 不提供任何执行入口，也不接受任意命令；命令与终端的规则、限额与
//! 状态机在 `taovm-guest-exec`，真实执行只在来宾工具里。
//!
//! 安全边界：
//! - 通道使用 rustls 的 TLS 1.3 双向证书认证（ring 后端），不自造密码学；
//! - 长期身份是 ECDSA P-256 自签证书，指纹与「机器 UUID」写入证书 SAN，
//!   连接时同时校验证书指纹、SAN 绑定与对端声明；
//! - 配对凭证是一次性、短时、仅存哈希的高熵令牌，通过 TLS exporter 做通道绑定，
//!   不在网络、命令行或普通日志中出现；
//! - 持久身份只经 [`secure_store::SecureStore`] 端口读写。仓库内的产品实现是
//!   `taovm-secure-store` 的平台适配器（Windows DPAPI / macOS Keychain）；本 crate 自带
//!   的 [`secure_store::ProtectedFileStore`] 只在 `test-store` feature 或本 crate
//!   自身测试中编译，且需要环境门禁，绝不作为产品的明文替代路径。

#![forbid(unsafe_code)]

pub mod application;
pub mod capability;
pub mod crypto;
pub mod error;
pub mod guest;
pub mod host;
pub mod identity;
pub mod pairing;
pub mod secure_store;
pub mod session;
pub mod tls;
pub mod transport;
pub mod version;
pub mod wire;

pub use application::{DataHandler, ObserverHandler, SessionDataContext, SessionObserver};
pub use crypto::{PairingToken, RunSecret};
pub use error::{CloseReason, DenialReason, ProtocolError, ProtocolResult};
pub use identity::{Fingerprint, IdentityRole, MachineIdentity};
pub use secure_store::{MemorySecureStore, SecureStore};
#[cfg(any(test, feature = "test-store"))]
pub use secure_store::{ProtectedFileStore, SecureStoreKey};
