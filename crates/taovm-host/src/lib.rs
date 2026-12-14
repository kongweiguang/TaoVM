// @author kongweiguang
#![forbid(unsafe_code)]

//! TaoVM 宿主只读探测库。
//!
//! # 定位
//!
//! 报告契约（[`HostReport`]、[`Outcome`] 等）与 [`CancelToken`] 位于
//! `taovm_application::host`，由 UI、CLI 与后续 MCP 共用。本 crate 只负责把契约
//! 落成一次只读测量，并经管理器在后台执行；UI 不直接链接本 crate，因此无法在渲染
//! 回调里启动进程或读取文件。
//!
//! 一次探测覆盖：Windows 版本与构建号、CPU 型号/物理核/逻辑线程、内存总量与空闲
//! 量、指定数据盘容量、WHPX 实际能力查询、宿主固件类型/Secure Boot/TPM 2.0 三态事实、
//! GPU 与 Vulkan 物理设备、桥接所需物理网卡与 Npcap、显式运行时/固件的版本与 SHA-256
//! 完整性，以及基于检查清单阈值的兼容性建议。系统事实、平台安全与 Vulkan 各自使用
//! 固定只读脚本和独立子进程；每个脚本在 spawn 前检查合法 UTF-16LE+Base64 命令行长度，
//! 超过 Windows 安全预算时明确拒绝，单个分区失败不会吞掉其他已经取得的事实。
//!
//! # 设计边界
//!
//! - **只读**：不请求管理员权限、不安装驱动、不启动虚拟机、不执行运行时或固件
//!   中的任何二进制。
//! - **不把 OS 类型当能力**：WHPX、Vulkan、桥接都要求实际证据；缺少证据时报告
//!   [`ProbeState::Unknown`] 并保留原因。
//! - **可取消/可超时**：PowerShell 子进程只从受信任位置启动（MSI、官方商店包或
//!   系统 5.1 回退）并带 `CREATE_NO_WINDOW`，超时终止；文件哈希每 64 KiB 检查
//!   取消与总截止时间。商店包用固定 `Get-AppxPackage` 查询发现，并由 Rust 校验
//!   发布者与 WindowsApps 根目录；不使用 PATH、当前目录或应用执行别名。
//! - **不插值不可信路径**：固定脚本文本；数据目录通过环境变量作为纯数据传入。
//!   显式数据目录/运行时/固件必须是绝对路径，适配器不按当前目录拼接。
//! - **隐私**：报告不含主机名、用户名、MAC、IP、凭据、卷序列号；只回显调用方
//!   显式传入的运行时/固件路径。
//!
//! # 示例
//!
//! ```no_run
//! use taovm_host::{HostProbe, ProbeOptions};
//!
//! let options = ProbeOptions::new()
//!     .with_data_dir("D:\\TaoVM")
//!     .with_runtime_dir("D:\\TaoVM\\runtimes\\stambha-hosted\\preview.3")
//!     .with_firmware("D:\\TaoVM\\firmware\\stambha-amd-wire3.efi");
//! let report = HostProbe::new(options).probe()?;
//! assert_eq!(report.schema, taovm_host::REPORT_SCHEMA);
//! # Ok::<(), taovm_host::ProbeError>(())
//! ```
//!
//! # 报告状态
//!
//! [`Outcome`] 只有三种取值：`Available` 带实测值；`Unavailable` 表示已经确认
//! 不可用并带原因；`Unknown` 表示本次无法确认并带原因。调用方应显示原因，而不是
//! 把 `Unknown` 当成 `Unavailable` 或反之。

mod compat;
mod error;
mod firmware;
mod hash;
mod powershell;
mod probe;
mod runtime;
mod script;
#[cfg(test)]
mod test_support;
mod whpx_partition;

pub use error::ProbeError;
pub use probe::{HostProbe, ProbeOptions};
pub use whpx_partition::{WhpxPartitionReport, whpx_partition_self_check};
// The report contract and the cancellation handle live in `taovm-application`
// so the UI can consume them without linking this adapter. Re-exporting them
// keeps the adapter's own API self-contained for CLI/MCP entry points.
pub use taovm_application::CancelToken;
pub use taovm_application::host::*;
