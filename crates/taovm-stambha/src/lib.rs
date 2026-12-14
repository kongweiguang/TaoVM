// @author kongweiguang
#![forbid(unsafe_code)]

//! TaoVM Stambha 运行时检查、启动计划与无盘 QMP 的产品库。
//!
//! 能力边界：
//! 1. `manifest` —— 只读解析运行时清单的 kind/version/runtime_api/哈希，并做相对路径防护；
//! 2. `integrity` —— 全量哈希校验、"校验后再复制"的 stage，以及执行前闸门
//!    （无清单外文件、无重解析点，防止 stage 之后被追加 DLL 或链接重定向）；
//! 3. `lock` —— 运行时锁、实际固件、计划与未就绪状态的区分；
//! 4. `policy` —— 已批准运行时清单：probe 只能执行被显式批准的引擎；
//! 5. `plan` —— 固定绝对路径 + 独立参数的启动计划，以及未来全新恢复的预检参数与读写边界；
//! 6. `process` —— 子进程启动、身份（sysinfo 安全 API）、日志、超时、取消与按句柄清理；
//! 7. `qmp` —— 有界长度、握手、id 匹配、事件、错误分类的真实 QMP 客户端；
//! 8. `probe` —— 本次唯一允许的启动：无盘、无网络、无显示的后端探测；
//! 9. `firmware`、`preview3` —— 官方 EFI/本机 AMD wire3 样本的只读区分，以及
//!    preview.3 的已核对批准条目；
//! 10. `metrics` —— 按已核实的 pid + 启动时间读取 CPU、内存与磁盘 I/O（只读，
//!     复用 `process` 的身份口径；不决定采样频率）。
//!
//! 依赖取舍：SHA-256 用 `sha2`、JSON 用 `serde_json`（重复字段/深度/尾随数据由本 crate
//! 的 `json::parse_strict` 收紧）、进程身份用 `sysinfo`；本 crate **禁止 unsafe**，
//! 也不含任何自写 Win32 绑定或全局信号处理器。
//!
//! 明确不做：不加载任何来宾固件或用户磁盘，不安装/恢复/进入设置助理，不写原运行时，
//! 不修改系统或全局设置，不联网。无盘探测成功只证明"后端进程 + QMP 通道可用"，
//! 不代表正式虚拟机可用。

pub mod cancel;
pub mod error;
pub mod firmware;
pub mod fsutil;
pub mod integrity;
pub mod json;
pub mod lock;
pub mod manifest;
pub mod metrics;
pub mod plan;
pub mod policy;
pub mod preview3;
pub mod probe;
pub mod process;
pub mod qmp;
pub mod sha256;

pub use cancel::CancelToken;
pub use error::{Error, QmpFail, Result};
pub use firmware::{FirmwareOrigin, UserFirmware};
pub use integrity::{StageReport, VerifyOptions, VerifyReport};
pub use lock::{BootSource, LockedBoot, Readiness, RuntimeLock};
pub use manifest::{FirmwareHashes, Manifest, RuntimeRequirement};
pub use plan::{PrecheckPlan, ProbePlan, RestoreProfile, precheck_plan, probe_plan};
pub use policy::{ApprovalPolicy, ApprovedRuntime};
pub use probe::{ProbeReport, ProbeSettings, run_probe};

/// 报告与证据里使用的组件标识，避免被误认成产品版本号。
pub const COMPONENT: &str = "taovm-stambha";
