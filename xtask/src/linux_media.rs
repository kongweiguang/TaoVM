// @author kongweiguang
//!
//! xtask 的 `linux-media` 入口只做兼容转发；真正的打包与完整校验位于
//! `taovm-linux-media`，供 xtask 与产品启动/选择路径共用同一份实现，避免
//! 产品 crate 反向依赖 xtask。
pub use taovm_linux_media::run;
