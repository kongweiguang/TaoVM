// @author kongweiguang
//!
//! 控制台只借用调用方已经建立的 QMP 通道。
//!
//! 为什么不定入站连接/进程启动：P09 的 `RealMachineDriver` 已经持有唯一的
//! QEMU 子进程与 `-qmp stdio` 会话。若控制台再建一条 QMP/TCP/命名管道，就会
//! 出现第二路控制通道，两个客户端互相抢事件，也无法再保证“停止只按 Child
//! 句柄”。因此这里只有一条窄接口：发一条命令并等待匹配 id 的回包。
//!
//! 实现方负责把底层错误映射成 [`crate::ConsoleError`]；映射必须保留
//! “未发出 / 已发出未确认 / 引擎明确拒绝”的差别，控制台据此决定能否重试。

use crate::error::Result;
use serde_json::Value;

/// 已建立的 QMP 命令通道。实现只允许复用调用方持有的唯一会话。
pub trait Channel {
    /// 发送一条 QMP 命令并等待同 id 的回包。`arguments` 为 `None` 时不带参数。
    ///
    /// 约束：实现方不得在内部重连、重发或建立新的传输。超时/断连必须返回
    /// 对应错误，让控制台停止输入并通知界面重新连接。
    fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value>;

    /// 通道是否仍可发送命令。作废后只能由进程/阶段重建产生新会话。
    fn is_usable(&self) -> bool;
}
