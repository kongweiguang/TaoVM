// @author kongweiguang
//! 认证会话的应用数据交接面。
//!
//! P12 只负责认证、大小上限、心跳与关闭；剪贴板/文件数据面由调用方在
//! 认证完成后通过 [`DataHandler`] 接入。交接上下文里的机器 UUID、角色、
//! 宿主代次、会话标识与能力，全部来自 P12 已认证事实，数据面不得接受
//! 对端自报的替代值。

use serde_json::Value;
use uuid::Uuid;

use crate::error::{ProtocolError, ProtocolResult};
use crate::identity::PeerIdentity;
use crate::version::ProtocolVersion;
use crate::wire::MAX_APPLICATION_BYTES;

/// 已认证会话事实，交给数据面建立自己的会话。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDataContext {
    /// P12 会话标识；数据面记录与恢复必须绑定它，不能复用旧会话。
    pub session_id: Uuid,
    /// 本端持久机器 UUID。
    pub local_machine_uuid: Uuid,
    /// 对端持久身份。
    pub peer: PeerIdentity,
    /// 宿主本次运行代次（权威值）。
    pub host_generation: u64,
    /// 协商后的协议版本；数据面不能自行猜测。
    pub protocol: ProtocolVersion,
    /// P12 协商后的能力名（含可选传输能力）。
    pub capabilities: Vec<String>,
}

/// 认证连接上的数据面处理器。
///
/// 宿主为每条数据连接创建一个处理器；`on_open` 在发送 SessionAccept 前
/// 调用，失败则不会建立会话；`on_close` 在正常关闭、撤销、取代、心跳超时
/// 或错误返回时都会调用一次，供数据面清理/保留恢复记录。
pub trait DataHandler {
    /// 会话认证完成、能力协商完成，数据面可建立自己的会话状态。
    fn on_open(&mut self, context: &SessionDataContext) -> ProtocolResult<()>;

    /// 处理一个应用负载并返回可选响应。
    fn on_data(&mut self, payload: &Value) -> ProtocolResult<Option<Value>>;

    /// 会话结束；实现必须幂等并完成清理。
    fn on_close(&mut self);
}

/// 只观察已认证会话事实的钩子，不给调用方发送数据的入口。
///
/// 宿主界面需要显示「这条连接协商到了什么能力」，而不应该把最新一次协商
/// 当成所有连接的事实。没有数据面处理器时也能拿到这些事实，所以这里单独
/// 定义观察者，并由 [`ObserverHandler`] 拒绝任何数据帧。
pub trait SessionObserver: Send {
    /// 会话认证完成、能力协商完成；参数已由 P12 认证，不来自对端自报。
    fn on_open(&mut self, context: &SessionDataContext);

    /// 会话结束，调用时机与 [`DataHandler::on_close`] 一致。
    fn on_close(&mut self);
}

/// 把 [`SessionObserver`] 接入数据面处理位置的适配器。
///
/// 刻意不在 `on_data` 里静默丢弃：如果对端真的发来数据，说明能力协商或
/// 对端实现与契约不一致，必须按协议错误关闭会话，而不是假装接收成功。
pub struct ObserverHandler<'a> {
    observer: &'a mut dyn SessionObserver,
}

impl<'a> ObserverHandler<'a> {
    /// 包装一个观察者；生命周期只覆盖本次连接的 `serve` 调用。
    pub fn new(observer: &'a mut dyn SessionObserver) -> Self {
        Self { observer }
    }
}

impl DataHandler for ObserverHandler<'_> {
    /// 把已认证事实交给观察者；它不能拒绝会话，也不改变协商结果。
    fn on_open(&mut self, context: &SessionDataContext) -> ProtocolResult<()> {
        self.observer.on_open(context);
        Ok(())
    }

    /// 本通道没有声明数据传输能力；收到数据帧属于对端越界。
    fn on_data(&mut self, _payload: &Value) -> ProtocolResult<Option<Value>> {
        Err(ProtocolError::ProtocolViolation {
            reason: "application data is not enabled on this channel",
        })
    }

    /// 会话结束时通知观察者；同一连接只调用一次。
    fn on_close(&mut self) {
        self.observer.on_close();
    }
}

/// 校验应用负载的序列化大小。
pub(crate) fn validate_application_payload(payload: &Value) -> ProtocolResult<()> {
    let size = serde_json::to_vec(payload)
        .map_err(|_| ProtocolError::FrameInvalid {
            reason: "application payload is not serializable",
        })?
        .len();
    if size > MAX_APPLICATION_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            size,
            limit: MAX_APPLICATION_BYTES,
        });
    }
    Ok(())
}
