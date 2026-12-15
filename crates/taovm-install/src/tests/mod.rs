// @author kongweiguang
//!
//! 隔离单元测试模块。测试夹具与合成策略只在 `cfg(test)` 下存在；生产调用方
//! 不能注入假的 PreflightPolicy/ApprovalPolicy。

// P10c 的正常运行引擎测试与 P09 测试共用同一套合成 P09 记录/受信运行时夹具。
// 这里做成 `pub(crate)`，让 `runtime` 子模块可以复用它们，而不是复制一份夹具。
pub(crate) mod common;
mod efi;
mod evidence;
mod full_flow;
mod gates;
mod media_retry;
mod production;
mod reconcile;
mod space_accounting;
