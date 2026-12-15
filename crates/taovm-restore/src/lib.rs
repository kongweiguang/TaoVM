// @author kongweiguang
//!
//! TaoVM P09：macOS ARM 全新安装的安装准备与恢复编排产品库。
//!
//! P04 拥有 `machines/<uuid>/`、`.taovm-machine`、`machine.json`、`runtime.lock`
//! 与 SQLite 权威配置；P09 只读取这些事实以核对归属/身份，并把所有自己的文件放在
//! `machines/<uuid>/recovery/`。P08 的 `--vm-dir` 使用该 recovery 目录，从而共享
//! `serial.log`、`qemu.log`、`qmp.sock` 与 `firmware/edk2-vars.fd`。
//!
//! 本组件不启动虚拟机、不制作真实介质、不联系外部服务，也不代表用户接受任何条款。
//! 真实预检不传 accept 标志，不写 license 元数据；Apple/运行时许可由用户在产品或
//! 外部流程中自行处理。

pub mod command;
pub mod error;
pub mod fsx;
pub mod image;
pub mod layout;
pub mod network;
pub mod orchestrator;
pub mod p04;
pub mod preflight;
pub mod runtime;
pub mod serial;
pub mod space;
pub mod state;
pub mod store;
pub mod time;

pub use command::LaunchPhase;
pub use error::{Diagnostic, Error, ErrorCode, Result};
pub use network::{
    Attachment, ForwardCapability, LoopbackForward, LoopbackPortProbe, NetworkPlan,
    PortAvailability,
};
pub use orchestrator::Orchestrator;
pub use p04::{P04Binding, P04BindingRecord};
pub use preflight::{
    CatalogTrustEvidence, Check, CheckStatus, Gates, HostFacts, HostFeatureState,
    MediaAuthorization, PreflightPolicy, PreflightReport, PreflightRequest, ReviewedSource,
    run_preflight, run_preflight_with_reviewed_sources,
};
pub use state::{
    AcceleratorPolicy, CancelPolicy, ExitDecision, InstallRecord, LaunchAck, LaunchPermit,
    LaunchSpec, MediaFileRole, MediaReceipt, NextAction, Stage,
};
pub use store::RecoveryRunLock;
