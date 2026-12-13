// @author kongweiguang
//!
//! 隔离单元测试模块。测试夹具与合成策略只在 `cfg(test)` 下存在；生产调用方
//! 不能注入假的 PreflightPolicy/ApprovalPolicy。

mod common;
mod evidence;
mod full_flow;
mod gates;
mod media_retry;
mod production;
mod reconcile;
