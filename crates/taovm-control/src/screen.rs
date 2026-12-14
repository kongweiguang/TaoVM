// @author kongweiguang

//! P16b 屏幕观察与唯一键鼠写入权。
//!
//! 控制面把“观察”和“写入”分成两件事：
//!
//! * **观察**（`screen_state` / `screen_capture` / `screen_region`）任意已配对客户端都可并发使用，
//!   用户接管期间仍然可用——那是 AI 唯一能看到人类操作结果的途径；三者共用同一条
//!   只读认证门、同一帧标记、同一会话/过期语义与同一 200ms 取帧限流。
//! * **写入**（鼠标/键盘）必须先取得唯一租约。租约绑定
//!   `客户端 + 持有连接 + 机器 + 启动代次 + 控制台会话 + 屏幕 + 显示尺寸 + 帧序号`，
//!   并发放一次性 `lease_token`。只凭配对 `client_id` 无法写入：令牌只回给取权
//!   的那次应答，而且每个输入都会重新核对“令牌是否仍指向当前租约”。
//!
//! 为什么这里没有自己的 QMP/进程/像素文件路径：P10 已经有一套成熟的控制台
//! （`taovm-console` 的 PPM 解析、输入闸门、按键账本、独占 QMP 会话），
//! `taovm-manager` 把它实现成应用层的 `console_*` 端口。本模块只通过
//! [`ScreenPort`] 借用那一个会话，**不另开第二通道**：截图来自正在工作的真实
//! QMP `screendump` 单帧，输入走同一个输入闸门。控制面因此永远无法让一台机器
//! 出现两条 QMP 连接，也不会因为关闭窗口或撤销授权而停止虚拟机。
//!
//! 关键安全取舍：
//!
//! 1. **失败即释放**。任何一次输入被拒绝、目标切换、用户接管、撤销授权、关闭
//!    入口、持有连接结束或租约空闲超时，都先撤销租约，再尽力发送
//!    `ReleaseAll` + `FocusLost`。宁可让调用方重新截图取权，也不把按住的
//!    Shift 留在来宾里。
//! 2. **旧输入不重发**。本模块从不重试输入；错误原样返回，由调用方重新观察。
//!    一次点击的重放会变成双击，一段移动的重放会把指针带偏。
//! 3. **旧帧不发**。输入必须引用当前帧序号，并同时满足会话、屏幕、显示尺寸与
//!    时效；任一不符都拒绝，坐标不会“套”到新画面上。同一代次里过时的帧同样
//!    拒绝——闸门看的是帧身份，不是“代次看起来一样”。
//! 4. **跨机器不续期**。持有者只有在自己那台机器上操作才续期；A 机的租约不会
//!    因为观察 B 机而存活，旧坐标也不会跨机发送。
//! 5. **不记录画面**。截图只在内存里编码成 PNG/base64；本模块没有日志，也不把
//!    base64 或 `lease_token` 放进错误或状态文本。
//! 6. **显示与接管是显式状态**。`screen_state` 明确给出 `taken_over`、
//!    `focus_owned`、当前持有者与租约剩余时限，界面与 AI 都不需要猜。

use crate::{codes, registry::now_ms, wire::ControlError};
use serde::{Deserialize, Serialize};
use std::{
    cell::Cell,
    collections::HashMap,
    io::Write as _,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use taovm_application::{
    ConsoleAiInput, ConsoleControl, ConsoleControlResult, ConsoleFrame, ConsoleFrameInfo,
    ConsoleModifier, ConsoleNamedKey, ConsolePointerButton, ConsoleSessionStatus, ConsoleStrokeKey,
    ServiceError, ServiceErrorCode, WorkbenchBackend,
};
use taovm_domain::MachineId;
use zeroize::Zeroizing;

/// 控制台截取的单块屏幕编号。当前 QMP 单帧只有一个虚拟显示；多屏需要后端提供
/// 独立编号后再扩展，不能用“想象的第 2 块屏”冒充。
pub const SCREEN_PRIMARY: u32 = 0;

/// 默认截图等待。足够覆盖一次 QMP `screendump` + PPM 解析；再长只会拖住一个
/// 已经过时的计算，调用方应重新取状态而不是无限等待。
pub const DEFAULT_CAPTURE_WAIT_MS: u64 = 1_500;

/// 单次取帧的等待上限。控制面请求时限更大，但控制台单命令不应无界等待。
pub const MAX_CAPTURE_WAIT_MS: u64 = 5_000;

/// 输入允许引用的帧年龄（毫秒）。这是 P10 输入闸门的窗口；控制面的做法是**在发送
/// 输入前重新采一帧**来满足它，而不是拒绝一张已经变老但内容没变的画面（见
/// [`ScreenCoordinator::input`] 与 [`REFRESH_WAIT_MS`]）。
pub const MAX_INPUT_FRAME_AGE_MS: u64 = 1_500;

/// 发送输入前重新采一帧的等待上限（毫秒）。
///
/// 为什么需要：AI 的“截图 → 计算 → 点击”可能花几秒，而 P10 闸门只接受 1.5 秒内的
/// 帧。与其拒绕（那会让模型根本无法点击），控制面在发送前请控制台采一帧新的：
/// 像素校验和不变 → 坐标仍然指向同一画面，把命令重新绑定到新帧序号；像素变了 →
/// 拒绝并要求重新截图。这样“旧图不重放”判的是画面对不对，而不是墙上指针。
/// 比 200 毫秒采帧间隔宽一些，留出一次 QMP 往返。
pub const REFRESH_WAIT_MS: u64 = 600;

/// 非持有型租约的空闲上限。MCP 的取权连接是持有型，其存活由连接本身保证；
/// 一次性取权（例如 CLI 的一次 `input`）用这个超时兜底。后台收割任务每秒执行
/// 一次，所以异常退出最多 15 秒被回收，而不是等下一次屏幕请求才结算。
pub const INPUT_LEASE_TTL: Duration = Duration::from_secs(15);

/// 单帧允许的像素字节上限（RGB24）。2560×1600 约 12.3 MB；再大就不是“桌面单帧”，
/// 而是需要显式支持的显示模式，宁可拒绝也不分配任意大的缓冲区。
pub const MAX_CAPTURE_PIXELS: u64 = 32 * 1024 * 1024;

/// 区域越界/溢出错误共用提示：固定说明坐标系与输入关系，避免调用方把局部图
/// 的左上角当成原图原点去点击。
const REGION_COORDINATE_HINT: &str = "区域与原图/键鼠都使用原图像素坐标、原点在左上角；x+width 与 y+height 必须不超过画面尺寸，输出只含所选区域；点击局部图 (rx, ry) 时输入坐标应为 (region.x+rx, region.y+ry)";

/// 客户端停止轮次表的上限。超过后清空：清空只会让后续取权看到“轮次变化”而
/// 重新校验，安全方向始终是拒绝，不会留下旧租约。
const MAX_CLIENT_STOP_EPOCHS: usize = 64;

/// 目标机器的只读事实。控制面用它核对“调用方以为的目标”和“机器记录里的目标”，
/// 也用它把启动代次写进租约，避免上一轮启动的控制台被当成当前目标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineTarget {
    /// 机器显示名。
    pub name: String,
    /// 生命周期状态代码（`stopped`/`running`/…）。
    pub state: String,
    /// 生命周期状态标签（本地化文案，仅用于显示）。
    pub state_label: String,
    /// 启动代次。每次启动递增；0 表示从未启动。
    pub generation: u64,
}

/// 控制面观察端口。
///
/// 唯一的正式实现是 [`ConsolePort`]，它转发到 `WorkbenchBackend` 上已有的
/// `console_*` 端口（即 P10 的真实 QMP 控制台）。抽成 trait 只为让控制面的
/// 计费、闸门与释放逻辑能在隔离临时根里用合成控制台验证，而不需要任何虚拟机、
/// QEMU 或真实桌面。
pub trait ScreenPort: Send + Sync {
    /// 读取机器记录的只读事实；不存在时返回 `NOT_FOUND`。
    fn target(&self, machine: MachineId) -> Result<MachineTarget, ServiceError>;

    /// 读取控制台状态。只读，不创建 QMP；没有会话时返回带原因的 `absent` 状态。
    fn status(&self, machine: MachineId) -> Result<ConsoleSessionStatus, ServiceError>;

    /// 等待一帧比 `after_seq` 新的画面。`Ok(None)` 表示时限内没有新帧
    /// （不是会话失败），调用方可稍后重试。
    fn capture(
        &self,
        machine: MachineId,
        session: u64,
        after_seq: u64,
        timeout_ms: u64,
    ) -> Result<Option<ConsoleFrame>, ServiceError>;

    /// 提交一条控制命令。实现方在拒绝时也必须尽力释放按住的键。
    fn control(
        &self,
        machine: MachineId,
        session: u64,
        control: ConsoleControl,
    ) -> Result<ConsoleControlResult, ServiceError>;
}

/// P10 控制台的真实适配器：只转发到应用层已有的端口。
///
/// 它不建立 QMP 连接、不启动进程、不按 PID 操作，也不接受宿主路径；截图文件
/// 与 PPM 解析仍由持有唯一会话的 P09/运行引擎负责。这样控制面与桌面窗口看到的
/// 是同一帧、同一个闸门、同一份按键账本。
pub struct ConsolePort {
    backend: Arc<dyn WorkbenchBackend>,
}

impl ConsolePort {
    /// 绑定管理器后端。生产路径由 `ManagerHost` 在启动时构造。
    pub fn new(backend: Arc<dyn WorkbenchBackend>) -> Self {
        Self { backend }
    }
}

impl ScreenPort for ConsolePort {
    /// 机器记录是唯一来源：控制面不缓存代次，避免“界面显示 3、实际已经 4”。
    fn target(&self, machine: MachineId) -> Result<MachineTarget, ServiceError> {
        let list = self.backend.list_machines()?;
        let damaged = list
            .issues
            .iter()
            .any(|issue| issue.machine_id == Some(machine));
        list.machines
            .into_iter()
            .find(|candidate| candidate.id() == machine)
            .map(|found| MachineTarget {
                name: found.name().as_str().to_owned(),
                state: found.state().as_str().to_owned(),
                state_label: found.state().label().to_owned(),
                generation: found.generation(),
            })
            .ok_or_else(|| {
                let error = ServiceError::new(
                    ServiceErrorCode::NotFound,
                    format!("找不到虚拟机 {machine}"),
                );
                if damaged {
                    error.with_hint("该记录存在但无法解码；在管理器诊断中查看并修复")
                } else {
                    error.with_hint("用 vm_list 列出可用标识")
                }
            })
    }

    /// 状态读取保持只读语义：不会因为 AI 问一次就创建 QMP 或唤醒监督线程。
    fn status(&self, machine: MachineId) -> Result<ConsoleSessionStatus, ServiceError> {
        self.backend.console_status(machine)
    }

    /// 取帧沿用门面的 `console_frame`：它会 `watch` 唯一会话并只保留最新一帧。
    fn capture(
        &self,
        machine: MachineId,
        session: u64,
        after_seq: u64,
        timeout_ms: u64,
    ) -> Result<Option<ConsoleFrame>, ServiceError> {
        self.backend
            .console_frame(machine, session, after_seq, timeout_ms)
    }

    /// 输入沿用门面的 `console_control`：会话代次与输入闸门由门面再次校验。
    fn control(
        &self,
        machine: MachineId,
        session: u64,
        control: ConsoleControl,
    ) -> Result<ConsoleControlResult, ServiceError> {
        self.backend.console_control(machine, session, control)
    }
}

/// 一帧画面在控制面的公开标记。字段与 P10 的 `ConsoleFrameInfo` 一一对应，
/// 并多出 `screen` 与 `age_ms`：输入必须同时绑定会话、屏幕和帧序号，否则旧坐标
/// 会被套到新画面上；`age_ms` 让调用方自己判断“还能不能对着这张图点”。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenFrame {
    /// 标记 schema 版本。
    pub schema: u32,
    /// 控制台会话代次；每次重连/切换阶段递增。
    pub session: u64,
    /// 会话内帧序号。
    pub seq: u64,
    /// 屏幕编号；当前恒为 [`SCREEN_PRIMARY`]。
    pub screen: u32,
    /// 来宾画面宽度（像素）。
    pub width: u32,
    /// 来宾画面高度（像素）。
    pub height: u32,
    /// RGB24 像素字节数。
    pub bytes: u64,
    /// 像素校验和（仅用于同一画面判定）。
    pub checksum: u64,
    /// 本机采集 Unix 毫秒；仅用于展示与次级时效校验。
    pub captured_unix_ms: u64,
    /// 该帧生成此应答时的年龄（毫秒）。
    pub age_ms: u64,
}

impl ScreenFrame {
    /// 由门面帧标记与实际年龄构造。年龄用墙钟差值计算：门面已经用单调时钟做过
    /// 权威判定，这里只把“图有多旧”如实告诉调用方。
    pub fn from_console(info: &ConsoleFrameInfo, age_ms: u64) -> Self {
        Self {
            schema: info.schema,
            session: info.session,
            seq: info.seq,
            screen: SCREEN_PRIMARY,
            width: info.width,
            height: info.height,
            bytes: info.bytes,
            checksum: info.checksum,
            captured_unix_ms: info.captured_unix_ms,
            age_ms,
        }
    }

    /// 画面尺寸。控制面用它核对调用方声明的显示尺寸和坐标范围。
    pub fn display(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// 帧是否属于一次完整的画面。零尺寸帧不能用于坐标换算。
    pub fn is_usable(&self) -> bool {
        self.width > 0 && self.height > 0 && self.screen == SCREEN_PRIMARY
    }
}

/// 唯一写入权的公开视图。令牌永远不在视图里：它是一次性能力，只回给取权实例。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WriterLeaseView {
    /// 非机密的租约展示标识（不是令牌）。
    pub lease_id: String,
    /// 目标机器。
    pub machine_id: String,
    /// 目标控制台会话代次。
    pub session: u64,
    /// 目标启动代次。
    pub generation: u64,
    /// 屏幕编号。
    pub screen: u32,
    /// 租约绑定的帧序号。
    pub frame_seq: u64,
    /// 绑定时的画面宽度。
    pub width: u32,
    /// 绑定时的画面高度。
    pub height: u32,
    /// 持有者的配对显示名（用户批准过的名称，不是每次请求的自报值）。
    pub label: String,
    /// 持有者类型（`cli`/`mcp`）。
    pub kind: String,
    /// 取权时刻的 Unix 毫秒。
    pub claimed_at_ms: i64,
    /// 距上次操作的毫秒数。
    pub idle_ms: u64,
    /// 非持有型租约的剩余时限；持有连接型租约为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_ms: Option<u64>,
    /// 是否有持有连接在维持租约。
    pub holding: bool,
    /// 是否由当前调用方持有。
    pub held_by_caller: bool,
}

/// 租约本体。只保存控制面已经复核过的事实。
#[derive(Debug, Clone)]
struct WriterLease {
    client_id: String,
    label: String,
    kind: String,
    machine: MachineId,
    session: u64,
    generation: u64,
    frame_seq: u64,
    width: u32,
    height: u32,
    claimed_at_ms: i64,
    refreshed: Instant,
    /// 取权时画面的像素校验和。每次输入都比对它：校验和不变 → 坐标仍然指向同一
    /// 画面；变了 → 画面已刷新，旧坐标不能再用。
    checksum: u64,
    /// 一次性写入能力，只回给取权实例；`Zeroizing` 保证内存副本被擦除。
    token: Zeroizing<String>,
    lease_id: String,
    /// 控制台发放的 AI 授权世代。释放时必须带上它：过期的释放会被控制台忽略，
    /// 所以一次旧租约的收尾不会清掉后来新取的授权。
    ai_grant: u64,
    /// 持有连接；取权时请求 `hold` 才有。连接结束即释放。
    holder: Option<u64>,
}

impl WriterLease {
    /// 转成可序列化视图。令牌不进入视图。
    fn view(&self, caller_id: &str, now: Instant) -> WriterLeaseView {
        let idle = now.saturating_duration_since(self.refreshed);
        let holding = self.holder.is_some();
        WriterLeaseView {
            lease_id: self.lease_id.clone(),
            machine_id: self.machine.canonical(),
            session: self.session,
            generation: self.generation,
            screen: SCREEN_PRIMARY,
            frame_seq: self.frame_seq,
            width: self.width,
            height: self.height,
            label: self.label.clone(),
            kind: self.kind.clone(),
            claimed_at_ms: self.claimed_at_ms,
            idle_ms: idle.as_millis() as u64,
            expires_in_ms: if holding {
                None
            } else {
                Some(INPUT_LEASE_TTL.saturating_sub(idle).as_millis() as u64)
            },
            holding,
            held_by_caller: caller_id == self.client_id,
        }
    }
}

/// 撤销租约的结果。`released=None` 表示调用方本来就不持有租约。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseOutcome {
    /// 被撤销的租约视图；没有可撤销的租约时为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub released: Option<WriterLeaseView>,
    /// `ReleaseAll` 是否得到门面确认。`released` 为空时该值无意义。
    pub release_acknowledged: bool,
    /// 释放未获确认的结构化原因。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_error: Option<String>,
}

impl ReleaseOutcome {
    /// 没有租约可撤销时的稳定结果。
    fn none() -> Self {
        Self {
            released: None,
            release_acknowledged: false,
            release_error: None,
        }
    }
}

/// 调用方标识。授权已在握手时决定；这里的 `label`/`kind` 来自管理器保存的
/// 配对记录（用户批准过的名称），不是每次请求自报的值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenCaller {
    /// 已配对的客户端标识。
    pub client_id: String,
    /// 用户批准过的显示名。
    pub label: String,
    /// 客户端类型（`cli`/`mcp`）。
    pub kind: String,
}

/// 控制台观察结果。控制面用这一份决定是否允许截图/输入，不自行推断。
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScreenSnapshot {
    /// 机器标识（规范 UUID）。
    pub machine_id: String,
    /// 机器显示名。
    pub vm_name: String,
    /// 生命周期状态代码。
    pub state: String,
    /// 生命周期状态标签。
    pub state_label: String,
    /// 启动代次。取权时必须用它核对。
    pub generation: u64,
    /// 控制台会话代次；0 表示没有可用会话。
    pub session: u64,
    /// 是否已绑定唯一 QMP 通道。不代表“桌面已就绪”。
    pub attached: bool,
    /// 阶段标签（恢复/首次启动/设置助理/已就绪），仅用于显示。
    pub phase: String,
    /// 是否有观察者正在取帧；关闭窗口后为 false，但虚拟机仍在运行。
    pub watching: bool,
    /// 控制台是否持有焦点（AI 取得写入权后由适配器置位）。
    pub focus_owned: bool,
    /// 用户是否已在本机接管键鼠（粘性）。
    pub taken_over: bool,
    /// 是否支持绝对指针。false 时鼠标不可用，键盘仍可用。
    pub absolute_pointer: bool,
    /// 最新帧标记；没有帧时为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<ScreenFrame>,
    /// 会话结束原因。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
    /// 最近一次控制台失败（仅结构化码与说明，不含像素）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<ScreenIssue>,
    /// 是否能观察：已连接且会话未结束。观察不要求写入权。
    pub can_observe: bool,
    /// **AI** 现在能不能发送键鼠：可观察 + 有可用帧 + 持写入权 + 未被用户接管。
    /// 不再以窗口焦点为前提（焦点是窗口属性，AI 没有窗口）。
    pub can_send_input: bool,
    /// 是否有本机控制台窗口在观察/操作。
    pub local_window: bool,
    /// AI 是否已取得写入权（用户一动手就会变成 false）。
    pub ai_authority: bool,
    /// 当前唯一写入权；没有人取权时为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writer: Option<WriterLeaseView>,
    /// 能力/降级说明。
    pub notes: Vec<String>,
    /// 固定画面来源说明。
    pub pixel_source: String,
    /// 是否已真机验证与托管 vGPU 桌面一致；当前恒为 false。
    pub verified_guest_pixels: bool,
}

/// 结构化控制台错误（来自 P10 门面/输入闸门）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScreenIssue {
    /// 稳定错误码（`input_stale_frame`、`console_busy` 等）。
    pub code: String,
    /// 用户可读说明。
    pub message: String,
    /// 是否可能已经发送/生效。
    pub ambiguous: bool,
}

/// 一次截图的结果：标记 + 编码后的图片 + 时效。图片只在这里出现一次。
#[derive(Debug, Clone)]
pub struct CaptureOutcome {
    /// 画面标记。
    pub frame: ScreenFrame,
    /// PNG 的 base64 文本；MCP 直接作为 image 内容的 `data`。
    pub image_base64: String,
    /// PNG 原始字节数（不含 base64 膨胀）。
    pub image_bytes: usize,
}

/// 一次局部截图的区域，坐标始终是**原始整帧像素**（原点左上角）。
///
/// 为什么不在局部图里使用 0 基坐标：`screen_region` 返回的帧标记与 `input_claim`
/// 绑定的是同一张原始帧；后续键鼠输入也按原始帧坐标发送。若把裁剪后的坐标当成
/// 输入坐标，点击会整体偏移 `(x, y)`。因此调用方从区域图像像素 `(rx, ry)` 换算到
/// 输入坐标时必须加回 `(region.x, region.y)`；这个关系写在应答与文档里，不靠猜。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenRegion {
    /// 区域左上角在原图中的 x 坐标（像素）。
    pub x: u32,
    /// 区域左上角在原图中的 y 坐标（像素）。
    pub y: u32,
    /// 区域宽度（像素），必须大于 0。
    pub width: u32,
    /// 区域高度（像素），必须大于 0。
    pub height: u32,
}

impl ScreenRegion {
    /// 校验与画面无关的形状：宽高非零，且坐标与尺寸相加不溢出 `u32`。
    ///
    /// 为什么先用 `checked_add`：`x + width` 在 `u32` 上回绕后会落进画面内，
    /// 若只做边界比较，`x = u32::MAX, width = 1` 会被误当成 0 而绕过拒绝。
    /// 这里先明确拒绝溢出，再由 [`Self::validate_for_frame`] 核对真实画面。
    pub fn validate(&self) -> Result<(), String> {
        if self.width == 0 || self.height == 0 {
            return Err(format!(
                "区域宽高必须大于 0（收到 {}x{}）",
                self.width, self.height
            ));
        }
        if self.x.checked_add(self.width).is_none() || self.y.checked_add(self.height).is_none() {
            return Err(format!(
                "区域坐标与尺寸相加溢出（x={} + width={}，y={} + height={}）",
                self.x, self.width, self.y, self.height
            ));
        }
        Ok(())
    }

    /// 校验区域完整落在给定原始帧内；越界明确拒绝，绝不裁切、缩放或回绕。
    ///
    /// 约束来自“输出只含该区域”的承诺：部分落在画面外的请求若被静默夹取，
    /// 调用方会以为拿到的尺寸就是请求尺寸，据此推算的输入坐标会错位。
    pub fn validate_for_frame(&self, frame_width: u32, frame_height: u32) -> Result<(), String> {
        self.validate()?;
        let right = self.x + self.width;
        let bottom = self.y + self.height;
        if right > frame_width || bottom > frame_height {
            return Err(format!(
                "区域越界：({}, {}) 大小 {}x{} 超出原图 {}x{}；不会裁切或缩放",
                self.x, self.y, self.width, self.height, frame_width, frame_height
            ));
        }
        Ok(())
    }
}

/// 一次局部截图的结果。
///
/// `frame` 是**原始整帧**的完整标记（会话、帧序号、尺寸、校验和），与
/// `screen_capture` 返回的同名字段同义；`region` 说明图像在原图中的矩形位置；
/// `image_base64` 只编码该区域的像素。这样调用方既能用 `frame.seq` 取权，
/// 也能把局部图坐标换算回原图坐标，又不会收到区域外的像素。
#[derive(Debug, Clone)]
pub struct RegionCaptureOutcome {
    /// 原始整帧的标记；输入接口仍引用这个帧序号与完整画面尺寸。
    pub frame: ScreenFrame,
    /// 本次裁剪的原图区域；PNG 尺寸等于这里的 `width` x `height`。
    pub region: ScreenRegion,
    /// 区域 PNG 的 base64 文本；只包含所选区域像素。
    pub image_base64: String,
    /// 区域 PNG 原始字节数（不含 base64 膨胀）。
    pub image_bytes: usize,
}

/// 取权请求。所有字段都参与复核，缺一不可。
#[derive(Debug, Clone)]
pub struct ClaimRequest {
    /// 调用方。
    pub caller: ScreenCaller,
    /// 目标机器。
    pub machine: MachineId,
    /// 本次请求所在的连接；`hold=true` 时成为租约的存活信号。
    pub connection: u64,
    /// 是否把当前连接作为租约持有连接。
    pub hold: bool,
    /// 调用方期望的会话代次；`None` 表示使用当前会话。
    pub expect_session: Option<u64>,
    /// 调用方期望的启动代次。
    pub expect_generation: Option<u64>,
    /// 调用方刚看过的那一帧。
    pub frame_seq: u64,
}

/// 取权结果。`lease_token` 只回给取权实例，调用方不得写入日志。
#[derive(Debug, Clone)]
pub struct ClaimOutcome {
    /// 租约视图。
    pub lease: WriterLeaseView,
    /// 一次性写入能力；只在本次响应中出现。
    pub lease_token: String,
    /// 取权时的画面标记（证明租约绑在哪一帧上）。
    pub frame: ScreenFrame,
    /// 目标切换时被撤销的上一个租约（已尽力释放按键）。
    pub released_previous: Option<WriterLeaseView>,
    /// 旧目标的释放未获确认时的说明。
    pub release_warning: Option<String>,
}

/// 一次输入请求。
#[derive(Debug, Clone)]
pub struct InputRequest {
    /// 发起输入的已配对客户端。
    pub client_id: String,
    /// 目标机器。
    pub machine: MachineId,
    /// `input_claim` 发放的一次性能力；配对标识本身不能代替它。
    pub lease_token: Option<String>,
    /// 命令行或工具参数解析出的命令。
    pub command: ScreenCommand,
}

/// 一次输入的结果。未发生的动作保持 `None`，不伪造成功。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputReceipt {
    /// 稳定动作名。
    pub action: &'static str,
    /// 命令执行时的会话代次。
    pub session: u64,
    /// 命令引用的帧序号。
    pub frame_seq: u64,
    /// 屏幕编号。
    pub screen: u32,
    /// 指针换算后的来宾像素位置。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pointer_guest: Option<(u32, u32)>,
    /// 本次之后租约的视图。
    pub lease: WriterLeaseView,
}

/// 鼠标按键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenPointerButton {
    /// 左键。
    Left,
    /// 中键。
    Middle,
    /// 右键。
    Right,
}

impl ScreenPointerButton {
    /// 稳定文本，用于 CLI/MCP 参数解析与回执。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Middle => "middle",
            Self::Right => "right",
        }
    }

    /// 解析按键名；未知值必须拒绝，不能默认成左键。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "left" => Some(Self::Left),
            "middle" => Some(Self::Middle),
            "right" => Some(Self::Right),
            _ => None,
        }
    }

    /// 应用层枚举。两个枚举都只表达语义，映射到 QMP `btn` 由后端负责。
    pub const fn to_console(self) -> ConsolePointerButton {
        match self {
            Self::Left => ConsolePointerButton::Left,
            Self::Middle => ConsolePointerButton::Middle,
            Self::Right => ConsolePointerButton::Right,
        }
    }
}

/// 修饰键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenModifier {
    /// Control。
    Ctrl,
    /// Alt / Option。
    Alt,
    /// Shift。
    Shift,
    /// Command / Windows 键。
    Meta,
}

impl ScreenModifier {
    /// 稳定文本，用于组合键回执与参数解析。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ctrl => "ctrl",
            Self::Alt => "alt",
            Self::Shift => "shift",
            Self::Meta => "meta",
        }
    }

    /// 解析修饰键名；大小写不敏感只为命令行方便，线上仍用规范小写。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => Some(Self::Ctrl),
            "alt" | "option" => Some(Self::Alt),
            "shift" => Some(Self::Shift),
            "meta" | "cmd" | "command" | "win" | "super" => Some(Self::Meta),
            _ => None,
        }
    }

    /// 应用层枚举。
    pub const fn to_console(self) -> ConsoleModifier {
        match self {
            Self::Ctrl => ConsoleModifier::Ctrl,
            Self::Alt => ConsoleModifier::Alt,
            Self::Shift => ConsoleModifier::Shift,
            Self::Meta => ConsoleModifier::Meta,
        }
    }
}

/// 具名键。范围只覆盖控制台真正需要的导航/确认键；字符键通过
/// [`ScreenStrokeKey::Char`] 表达，避免再维护一份键盘布局表。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenNamedKey {
    /// 回车。
    Return,
    /// Esc。
    Escape,
    /// Tab。
    Tab,
    /// Backspace。
    Backspace,
    /// 上。
    ArrowUp,
    /// 下。
    ArrowDown,
    /// 左。
    ArrowLeft,
    /// 右。
    ArrowRight,
}

impl ScreenNamedKey {
    /// 稳定文本，用于参数与回执。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Return => "return",
            Self::Escape => "escape",
            Self::Tab => "tab",
            Self::Backspace => "backspace",
            Self::ArrowUp => "arrow_up",
            Self::ArrowDown => "arrow_down",
            Self::ArrowLeft => "arrow_left",
            Self::ArrowRight => "arrow_right",
        }
    }

    /// 解析具名键。别名只覆盖常见写法，未知值拒绝。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "return" | "enter" => Some(Self::Return),
            "escape" | "esc" => Some(Self::Escape),
            "tab" => Some(Self::Tab),
            "backspace" => Some(Self::Backspace),
            "arrow_up" | "up" => Some(Self::ArrowUp),
            "arrow_down" | "down" => Some(Self::ArrowDown),
            "arrow_left" | "left" => Some(Self::ArrowLeft),
            "arrow_right" | "right" => Some(Self::ArrowRight),
            _ => None,
        }
    }

    /// 应用层枚举。
    pub const fn to_console(self) -> ConsoleNamedKey {
        match self {
            Self::Return => ConsoleNamedKey::Return,
            Self::Escape => ConsoleNamedKey::Escape,
            Self::Tab => ConsoleNamedKey::Tab,
            Self::Backspace => ConsoleNamedKey::Backspace,
            Self::ArrowUp => ConsoleNamedKey::ArrowUp,
            Self::ArrowDown => ConsoleNamedKey::ArrowDown,
            Self::ArrowLeft => ConsoleNamedKey::ArrowLeft,
            Self::ArrowRight => ConsoleNamedKey::ArrowRight,
        }
    }
}

/// 组合键目标：一个可打印 ASCII 字符或一个具名键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenStrokeKey {
    /// 可打印 ASCII 字符。
    Char(char),
    /// 具名键。
    Named(ScreenNamedKey),
}

impl ScreenStrokeKey {
    /// 稳定文本，用于参数回显与错误说明。
    pub fn as_string(self) -> String {
        match self {
            Self::Char(character) => character.to_string(),
            Self::Named(key) => key.as_str().to_owned(),
        }
    }

    /// 只允许可打印 ASCII（含空格，`Cmd+Space` 一类组合键需要它）。非 US 布局、
    /// 输入法与特殊字符尚未验证；与其发出一个可能落在错误键位上的事件，不如在
    /// 控制面拒绝。
    pub fn is_supported(self) -> bool {
        match self {
            Self::Char(character) => character.is_ascii_graphic() || character == ' ',
            Self::Named(_) => true,
        }
    }

    /// 应用层枚举。
    pub const fn to_console(self) -> ConsoleStrokeKey {
        match self {
            Self::Char(character) => ConsoleStrokeKey::Char(character),
            Self::Named(key) => ConsoleStrokeKey::Named(key.to_console()),
        }
    }
}

/// 一条键鼠命令。所有变体都必须携带会话与帧序号：这两个值一起才说明“这组坐标
/// 属于哪一张画面”。释放类命令由本模块内部生成，不对外暴露。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScreenCommand {
    /// 绝对指针移动。
    PointerMove {
        /// 会话代次。
        session: u64,
        /// 帧序号。
        frame_seq: u64,
        /// 来宾像素 x。
        x: u32,
        /// 来宾像素 y。
        y: u32,
    },
    /// 单击（按下 + 抬起，原子完成）。
    PointerClick {
        /// 会话代次。
        session: u64,
        /// 帧序号。
        frame_seq: u64,
        /// 来宾像素 x。
        x: u32,
        /// 来宾像素 y。
        y: u32,
        /// 按键。
        button: ScreenPointerButton,
    },
    /// 拖拽（按下 → 移动 → 抬起，原子完成）。
    PointerDrag {
        /// 会话代次。
        session: u64,
        /// 帧序号。
        frame_seq: u64,
        /// 起点 x。
        from_x: u32,
        /// 起点 y。
        from_y: u32,
        /// 终点 x。
        to_x: u32,
        /// 终点 y。
        to_y: u32,
        /// 按键。
        button: ScreenPointerButton,
    },
    /// 滚轮档数（正数向下/向后），使用当前指针位置。
    Scroll {
        /// 会话代次。
        session: u64,
        /// 帧序号。
        frame_seq: u64,
        /// 档数。
        notches: i32,
    },
    /// 具名键单击。
    Key {
        /// 会话代次。
        session: u64,
        /// 帧序号。
        frame_seq: u64,
        /// 键。
        key: ScreenNamedKey,
    },
    /// 组合键：修饰键依次按下 → 目标键 → 目标键抬起 → 修饰键逆序抬起。
    Hotkey {
        /// 会话代次。
        session: u64,
        /// 帧序号。
        frame_seq: u64,
        /// 修饰键。
        modifiers: Vec<ScreenModifier>,
        /// 目标键。
        key: ScreenStrokeKey,
    },
}

impl ScreenCommand {
    /// 绑定的会话代次。
    pub fn session(&self) -> u64 {
        match self {
            Self::PointerMove { session, .. }
            | Self::PointerClick { session, .. }
            | Self::PointerDrag { session, .. }
            | Self::Scroll { session, .. }
            | Self::Key { session, .. }
            | Self::Hotkey { session, .. } => *session,
        }
    }

    /// 引用的帧序号。
    pub fn frame_seq(&self) -> u64 {
        match self {
            Self::PointerMove { frame_seq, .. }
            | Self::PointerClick { frame_seq, .. }
            | Self::PointerDrag { frame_seq, .. }
            | Self::Scroll { frame_seq, .. }
            | Self::Key { frame_seq, .. }
            | Self::Hotkey { frame_seq, .. } => *frame_seq,
        }
    }

    /// 稳定动作名，用于回执、审计行与错误说明。不包含坐标或文本内容。
    pub fn action(&self) -> &'static str {
        match self {
            Self::PointerMove { .. } => "pointer_move",
            Self::PointerClick { .. } => "pointer_click",
            Self::PointerDrag { .. } => "pointer_drag",
            Self::Scroll { .. } => "scroll",
            Self::Key { .. } => "key_press",
            Self::Hotkey { .. } => "hotkey",
        }
    }

    /// 是否需要绝对指针支持。键盘/滚轮在只支持相对指针的环境仍可尝试。
    pub fn requires_absolute_pointer(&self) -> bool {
        matches!(
            self,
            Self::PointerMove { .. } | Self::PointerClick { .. } | Self::PointerDrag { .. }
        )
    }

    /// 校验命令自身的形状（不涉及会话/帧）。返回稳定错误文本，由应用层统一包装
    /// 成 `INVALID_REQUEST`，避免 CLI 与 MCP 各写一套上限。
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::PointerMove { .. } | Self::PointerClick { .. } => Ok(()),
            Self::PointerDrag {
                from_x,
                from_y,
                to_x,
                to_y,
                ..
            } => {
                if from_x == to_x && from_y == to_y {
                    return Err("拖拽的起点与终点相同；原地点击请用 mouse_click".to_owned());
                }
                Ok(())
            }
            Self::Scroll { notches, .. } => {
                if *notches == 0 {
                    return Err("滚轮档数不能为 0".to_owned());
                }
                if notches.unsigned_abs() > 10 {
                    return Err("单次滚轮档数上限为 ±10".to_owned());
                }
                Ok(())
            }
            Self::Key { .. } => Ok(()),
            Self::Hotkey { modifiers, key, .. } => {
                if modifiers.is_empty() {
                    return Err("组合键至少需要一个修饰键；普通按键请用 key_press".to_owned());
                }
                if modifiers.len() > 3 {
                    return Err("组合键最多三个修饰键".to_owned());
                }
                let mut seen = Vec::with_capacity(modifiers.len());
                for modifier in modifiers {
                    if seen.contains(modifier) {
                        return Err(format!("修饰键 {} 重复", modifier.as_str()));
                    }
                    seen.push(*modifier);
                }
                if !key.is_supported() {
                    return Err(
                        "组合键只支持可打印 ASCII 字符与方向/确认键；其他字符尚未验证".to_owned(),
                    );
                }
                Ok(())
            }
        }
    }

    /// 把命令重新绑定到同一画面的新帧序号。
    ///
    /// 为什么需要：控制台在发送前会再采一帧以满足输入闸门的新鲜度要求，像素校验和
    /// 不变时坐标仍然有效，但帧身份变了。闸门看的是帧身份，所以必须把序号换成
    /// 刚采到的那一帧；像素校验和已经由调用方比对过。
    pub fn rebound(&self, frame_seq: u64) -> Self {
        let mut rebound = self.clone();
        match &mut rebound {
            Self::PointerMove { frame_seq: seq, .. }
            | Self::PointerClick { frame_seq: seq, .. }
            | Self::PointerDrag { frame_seq: seq, .. }
            | Self::Scroll { frame_seq: seq, .. }
            | Self::Key { frame_seq: seq, .. }
            | Self::Hotkey { frame_seq: seq, .. } => *seq = frame_seq,
        }
        rebound
    }

    /// 命令里出现的所有坐标，用于统一做范围检查。
    fn points(&self) -> Vec<(u32, u32)> {
        match self {
            Self::PointerMove { x, y, .. } | Self::PointerClick { x, y, .. } => vec![(*x, *y)],
            Self::PointerDrag {
                from_x,
                from_y,
                to_x,
                to_y,
                ..
            } => vec![(*from_x, *from_y), (*to_x, *to_y)],
            Self::Scroll { .. } | Self::Key { .. } | Self::Hotkey { .. } => Vec::new(),
        }
    }
}

/// 控制面屏幕协调器：包住端口与唯一租约。
///
/// 所有修改租约的决定都在 `gate` 里做，端口调用都在门外做：端口一次命令最长
/// 会等 5 秒，绝不能在这期间持有会让“用户接管”排队的锁。
pub struct ScreenCoordinator {
    port: Arc<dyn ScreenPort>,
    lease: Mutex<Option<WriterLease>>,
    /// 串行化“安装租约”与“停止/释放”。固定顺序：先 `gate` 再 `lease`。
    gate: Mutex<()>,
    stop_global: AtomicU64,
    stop_clients: Mutex<HashMap<String, u64>>,
    lease_ttl: Duration,
}

impl ScreenCoordinator {
    /// 绑定端口。生产路径传入 [`ConsolePort`]，隔离测试传入合成控制台。
    pub fn new(port: Arc<dyn ScreenPort>) -> Self {
        Self {
            port,
            lease: Mutex::new(None),
            gate: Mutex::new(()),
            stop_global: AtomicU64::new(0),
            stop_clients: Mutex::new(HashMap::new()),
            lease_ttl: INPUT_LEASE_TTL,
        }
    }

    /// 缩短非持有型租约超时，仅供本模块的收割测试；生产值固定为
    /// [`INPUT_LEASE_TTL`]。
    #[cfg(test)]
    fn with_lease_ttl(port: Arc<dyn ScreenPort>, ttl: Duration) -> Self {
        let mut coordinator = Self::new(port);
        coordinator.lease_ttl = ttl;
        coordinator
    }

    /// 停止轮次：用户接管、关闭入口、撤销授权或宿主关闭时递增。
    ///
    /// 与取权安装共用一把门锁：取权在安装租约前后各读一次轮次，若停止发生在
    /// 中间则放弃安装；停止动作随后释放已安装的租约。这样不会出现“已接管却仍
    /// 显示该客户端持有写入权”的窗口。
    pub fn begin_stop(&self) -> u64 {
        let _gate = self.lock_gate();
        self.stop_global.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// 只让一个客户端的进行中取权失效（撤销授权时使用，不误伤其他客户端）。
    pub fn begin_stop_client(&self, client_id: &str) {
        let _gate = self.lock_gate();
        let mut epochs = self.lock_client_epochs();
        if epochs.len() >= MAX_CLIENT_STOP_EPOCHS {
            // 清空只会让后续取权看到一个不同的轮次并重新校验；安全方向是拒绝。
            epochs.clear();
        }
        *epochs.entry(client_id.to_owned()).or_insert(0) += 1;
    }

    /// 当前租约视图（先收割过期租约）。
    pub fn lease(&self, caller_id: &str) -> Option<WriterLeaseView> {
        self.reap();
        let guard = self.lock_lease();
        guard
            .as_ref()
            .map(|lease| lease.view(caller_id, Instant::now()))
    }

    /// 用户通道用的一句话：谁持有键鼠写入权。
    ///
    /// 本地用户必须能一眼看出“现在是 AI 在按键”，否则接管就变成了盲操作。
    /// 这里只显示用户批准过的名称与空闲时间，不显示令牌、坐标或画面内容。
    pub fn holder_line(&self) -> Option<String> {
        self.reap();
        let guard = self.lock_lease();
        guard.as_ref().map(|lease| {
            format!(
                "{}（{}，租约 {}）持有键鼠写入权，空闲 {} 毫秒{}",
                lease.label,
                lease.kind,
                lease.lease_id,
                Instant::now()
                    .saturating_duration_since(lease.refreshed)
                    .as_millis(),
                if lease.holder.is_some() {
                    "，连接保持中"
                } else {
                    ""
                }
            )
        })
    }

    /// 观察控制台。没有会话时返回带原因的 `absent` 状态，不创建 QMP。
    pub fn observe(
        &self,
        machine: MachineId,
        caller_id: &str,
    ) -> Result<ScreenSnapshot, ControlError> {
        self.reap();
        let target = self.port.target(machine).map_err(ControlError::from)?;
        let status = self
            .port
            .status(machine)
            .map_err(|error| console_failure(None, error))?;
        self.invalidate_stale(machine, &status);
        let writer = self.lease(caller_id);
        Ok(self.snapshot(machine, &target, &status, writer))
    }

    /// 截图。
    ///
    /// 顺序固定为“先观察 → 复核调用方声明 → 取帧 → 复核帧”，这样过期会话、
    /// 显示尺寸变化和旧帧都会在图片离开管理器前被拒绝；不会出现“返回一张图但
    /// 元数据属于另一台机器/另一个会话”。
    ///
    /// 默认取一帧**比当前状态更新**的画面：调用方没有给 `after_frame` 时，用当前
    /// 状态里的帧序号作为下界。否则“截图”会一直返回缓存里那张越来越旧的图，而
    /// AI 以为自己在看现在的屏幕。
    pub fn capture(
        &self,
        machine: MachineId,
        expect_session: Option<u64>,
        expect_generation: Option<u64>,
        after_frame: Option<u64>,
        timeout_ms: Option<u64>,
    ) -> Result<CaptureOutcome, ControlError> {
        let (frame, pixels) = self.capture_frame(
            machine,
            None,
            expect_session,
            expect_generation,
            after_frame,
            timeout_ms,
        )?;
        let rows = CaptureRows::full(frame.width, frame.height, &pixels)?;
        let (image_base64, image_bytes) = encode_png_base64(&rows)?;
        Ok(CaptureOutcome {
            frame,
            image_base64,
            image_bytes,
        })
    }

    /// 取一帧新画面的局部区域。
    ///
    /// 权限、认证、`expect_session`/`expect_generation`、`after_frame`/时限、帧年龄、
    /// 会话与显示尺寸复核全部复用 [`Self::capture_frame`]，与 `screen_capture` 走
    /// 同一条 `ScreenPort::capture` 路径：P10 `ConsoleHub` 的 200ms 采帧间隔
    /// （约 5 帧/秒）与“只保留最新一帧”因此自动生效，不另开采集循环或第二条
    /// QMP。区域边界在取帧前按当前状态已知尺寸先拒一次、取帧后再按真实返回帧
    /// 复核一次，防止等待期间分辨率变化绕过检查。
    ///
    /// 返回的 `frame` 是原始整帧标记；`image` 只编码区域像素。调用方拿 `frame.seq`
    /// 去 `input_claim`，输入坐标仍用原始整帧像素，不从局部图坐标直接发送。
    pub fn capture_region(
        &self,
        machine: MachineId,
        region: ScreenRegion,
        expect_session: Option<u64>,
        expect_generation: Option<u64>,
        after_frame: Option<u64>,
        timeout_ms: Option<u64>,
    ) -> Result<RegionCaptureOutcome, ControlError> {
        // 先做与画面无关的形状/溢出检查：越界或零宽高不触发任何取帧。
        region.validate().map_err(invalid_region)?;
        let (frame, pixels) = self.capture_frame(
            machine,
            Some(&region),
            expect_session,
            expect_generation,
            after_frame,
            timeout_ms,
        )?;
        let rows = CaptureRows::region(frame.width, frame.height, region, &pixels)?;
        let (image_base64, image_bytes) = encode_png_base64(&rows)?;
        Ok(RegionCaptureOutcome {
            frame,
            region,
            image_base64,
            image_bytes,
        })
    }

    /// 整帧截图与局部截图共用的取帧流程。
    ///
    /// 顺序固定为“先观察 → 复核调用方声明 → 取帧 → 复核帧”：过期会话、显示
    /// 尺寸变化和旧帧都在图片离开管理器前被拒绝，不会返回“图属于另一台机器/
    /// 另一个会话”。可选的 `region` 只增加边界复核，不改变取帧、限流或台账。
    fn capture_frame(
        &self,
        machine: MachineId,
        region: Option<&ScreenRegion>,
        expect_session: Option<u64>,
        expect_generation: Option<u64>,
        after_frame: Option<u64>,
        timeout_ms: Option<u64>,
    ) -> Result<(ScreenFrame, Arc<[u8]>), ControlError> {
        self.reap();
        let target = self.port.target(machine).map_err(ControlError::from)?;
        let status = self
            .port
            .status(machine)
            .map_err(|error| console_failure(None, error))?;
        self.invalidate_stale(machine, &status);
        self.ensure_observable(&status)?;
        self.verify_generation(&target, expect_generation)?;
        let session = expect_session.unwrap_or(status.session);
        if session != status.session {
            return Err(stale_session(status.session, session));
        }
        // 已知当前帧尺寸时先拒越界：避免为注定失败的请求触发一次 QMP 截屏，
        // 也保证合成/真实控制台都不会把区域外像素先算进来。取帧后仍按返回帧
        // 再校验一次，捕获等待期间可能发生的分辨率变化。
        if let (Some(region), Some(info)) = (region, status.frame.as_ref())
            && info.width > 0
            && info.height > 0
        {
            region
                .validate_for_frame(info.width, info.height)
                .map_err(invalid_region)?;
        }
        let after_seq =
            after_frame.unwrap_or_else(|| status.frame.as_ref().map_or(0, |frame| frame.seq));
        let wait = timeout_ms
            .unwrap_or(DEFAULT_CAPTURE_WAIT_MS)
            .clamp(1, MAX_CAPTURE_WAIT_MS);
        let frame = self
            .port
            .capture(machine, session, after_seq, wait)
            .map_err(|error| console_failure(Some(&status), error))?
            .ok_or_else(|| {
                ControlError::new(
                    codes::SCREEN_STALE,
                    format!("{wait} 毫秒内没有拿到新的画面"),
                )
                .with_hint("重新调用 screen_capture 或 screen_region；不要用旧画面计算坐标")
                .retryable(true)
            })?;
        if frame.info.session != session {
            return Err(stale_session(frame.info.session, session));
        }
        if frame.info.seq <= after_seq {
            return Err(ControlError::new(
                codes::SCREEN_STALE,
                format!("返回帧序号 {} 不大于请求的下界 {after_seq}", frame.info.seq),
            )
            .with_hint("重新截图后再计算坐标"));
        }
        let marker = ScreenFrame::from_console(&frame.info, frame_age_ms(&frame.info));
        if !marker.is_usable() {
            return Err(ControlError::new(
                codes::SCREEN_MISMATCH,
                format!("返回帧尺寸无效（{}x{}）", marker.width, marker.height),
            )
            .with_hint("控制台可能尚未进入桌面；等待阶段就绪后重新截图"));
        }
        let expected_bytes = u64::from(marker.width)
            .saturating_mul(u64::from(marker.height))
            .saturating_mul(3);
        if expected_bytes > MAX_CAPTURE_PIXELS {
            return Err(ControlError::new(
                codes::SCREEN_MISMATCH,
                format!(
                    "画面 {}x{} 超过单帧上限；控制面不传输任意大的显示模式",
                    marker.width, marker.height
                ),
            )
            .with_hint("降低来宾分辨率后再截图"));
        }
        if frame.pixels.len() as u64 != expected_bytes {
            return Err(ControlError::new(
                ServiceErrorCode::ConsoleCaptureFailed.as_str(),
                format!(
                    "画面像素长度 {} 与 {}x{} RGB24 不符",
                    frame.pixels.len(),
                    marker.width,
                    marker.height
                ),
            )
            .with_hint("控制台适配器的帧数据不完整；不要使用该帧"));
        }
        if let Some(region) = region {
            region
                .validate_for_frame(marker.width, marker.height)
                .map_err(invalid_region)?;
        }
        Ok((marker, frame.pixels))
    }

    /// 取得唯一写入权。
    ///
    /// 不同客户端即使已经配对也只能观察；同客户端换连接会接过旧租约，旧连接不会
    /// 因此得到任何能力（令牌只有当前租约认）。目标切换先释放旧租约，再授予新
    /// 租约，并报告旧目标释放是否确认。
    pub fn claim(&self, request: &ClaimRequest) -> Result<ClaimOutcome, ControlError> {
        self.reap();
        let epochs = self.stop_epochs(&request.caller.client_id);
        let target = self
            .port
            .target(request.machine)
            .map_err(ControlError::from)?;
        let mut status = self
            .port
            .status(request.machine)
            .map_err(|error| console_failure(None, error))?;
        self.invalidate_stale(request.machine, &status);
        if status.taken_over {
            return Err(ControlError::new(
                codes::AI_CONTROL_STOPPED,
                "用户已接管控制台键鼠，AI 写入被停止",
            )
            .with_hint("由用户在本机控制台交回控制权后再重新截图取权"));
        }
        self.ensure_observable(&status)?;
        self.verify_generation(&target, request.expect_generation)?;
        if let Some(expect) = request.expect_session
            && expect != status.session
        {
            return Err(stale_session(status.session, expect));
        }
        let frame_info = status.frame.clone().ok_or_else(|| {
            ControlError::new(codes::SCREEN_STALE, "控制台还没有可用画面")
                .with_hint("先调用 screen_capture 取得一帧，再用该帧序号取权")
        })?;
        let frame = ScreenFrame::from_console(&frame_info, frame_age_ms(&frame_info));
        if !frame.is_usable() {
            return Err(ControlError::new(
                codes::SCREEN_MISMATCH,
                format!("画面尺寸无效（{}x{}）", frame.width, frame.height),
            ));
        }
        if frame.seq != request.frame_seq {
            return Err(stale_frame(frame.seq, request.frame_seq));
        }
        // 这里不再用墙钟年龄拒绕：真正的安全边界在每次输入时的像素一致性比对
        // （见 `input`）。取权只是把一个具体画面绑给一个客户端，而“引用的是不是
        // 当前帧”已经是最强的事实。
        // 先看冲突再去碰焦点：别人持有写入权时不能因为我们的取权尝试而抢走焦点。
        {
            let guard = self.lock_lease();
            if let Some(existing) = guard.as_ref()
                && existing.client_id != request.caller.client_id
            {
                return Err(lease_held(existing, Instant::now()));
            }
        }

        // 取权必须在同一个会话上还能发命令：先建立视口（1:1 像素），再取焦点。
        // 视口设成帧尺寸，AI 的坐标就是捕获帧的像素坐标，不需要第二套换算。
        // 取权用**AI 自己的**视口（捕获帧像素）：不能改窗口的缩放，
        // 否则用户在同一帧上的点击会按错位置。
        self.port
            .control(
                request.machine,
                status.session,
                ConsoleControl::SetAiViewport {
                    width: f64::from(frame.width),
                    height: f64::from(frame.height),
                },
            )
            .map_err(|error| console_failure(Some(&status), error))?;
        // 写入权靠显式申请，**不**靠窗口焦点：AI 没有窗口，也不能用自报焦点换权限。
        let granted = self
            .port
            .control(request.machine, status.session, ConsoleControl::AiClaim)
            .map_err(|error| console_failure(Some(&status), error))?;
        let ai_grant = granted.ai_grant;
        if ai_grant == 0 {
            // 没有世代号就无法安全释放（过期释放会清掉后来的授权），直接失败。
            return Err(
                ControlError::new(codes::INTERNAL, "控制台接受了取权但未发放授权世代")
                    .with_hint("这是适配器契约不一致；不要重试本次取权"),
            );
        }
        status.ai_authority = true;
        status.ai_write_allowed = !status.taken_over;
        status.ai_grant = ai_grant;

        let now = Instant::now();
        let token = crate::wire::fresh_nonce()?;
        let lease_id = crate::secret::to_hex(&crate::secret::random_bytes::<4>()?);
        let holder = if request.hold {
            Some(request.connection)
        } else {
            None
        };
        let fresh = WriterLease {
            client_id: request.caller.client_id.clone(),
            label: request.caller.label.clone(),
            kind: request.caller.kind.clone(),
            machine: request.machine,
            session: status.session,
            generation: target.generation,
            frame_seq: frame.seq,
            width: frame.width,
            height: frame.height,
            claimed_at_ms: now_ms(),
            refreshed: now,
            checksum: frame.checksum,
            ai_grant,
            token: Zeroizing::new(token),
            lease_id,
            holder,
        };

        // 决策与安装在同一临界区，并在门内复核停止轮次：接管/撤销要么在安装前
        // 让取权放弃，要么在安装后释放，不存在“释放先、租约后装上”。
        let (view, previous, lease_token) = {
            let _gate = self.lock_gate();
            if let Some(change) = self.stop_changed(epochs, &request.caller.client_id) {
                drop(_gate);
                if request.hold {
                    let _ = self.port.control(
                        request.machine,
                        status.session,
                        ConsoleControl::FocusLost,
                    );
                }
                return Err(stop_changed(change));
            }
            let mut guard = self.lock_lease();
            if let Some(existing) = guard.as_ref()
                && existing.client_id != request.caller.client_id
            {
                // 竞态兜底：另一个客户端在复核之后取到了写入权。焦点归它，不释放。
                return Err(lease_held(existing, Instant::now()));
            }
            let same_target = guard
                .as_ref()
                .is_some_and(|existing| existing.machine == request.machine);
            let mut previous = None;
            if !same_target {
                previous = guard.take();
            }
            if let Some(lease) = guard.as_mut() {
                lease.refreshed = now;
                lease.frame_seq = frame.seq;
                lease.width = frame.width;
                lease.height = frame.height;
                lease.generation = target.generation;
                lease.holder = holder;
                lease.session = status.session;
                lease.checksum = frame.checksum;
                lease.ai_grant = ai_grant;
            } else {
                *guard = Some(fresh);
            }
            let lease = guard
                .as_ref()
                .ok_or_else(|| ControlError::new(codes::INTERNAL, "写入权状态在授予后丢失"))?;
            (
                lease.view(&request.caller.client_id, Instant::now()),
                previous,
                lease.token.as_str().to_owned(),
            )
        };
        let released_previous = previous.as_ref().map(|lease| self.release_taken(lease));
        let release_warning = released_previous
            .as_ref()
            .and_then(|outcome| outcome.release_error.clone());
        Ok(ClaimOutcome {
            lease: view,
            lease_token,
            frame,
            released_previous: released_previous.and_then(|outcome| outcome.released),
            release_warning,
        })
    }

    /// 发送一条输入。调用方必须持有该机器/会话的租约并出示发放的令牌。
    ///
    /// 任何一步复核失败都先撤销租约并尽力释放按键，再返回结构化的拒绝：调用方
    /// 必须重新截图取权，绝不重发本次输入。
    pub fn input(&self, request: &InputRequest) -> Result<InputReceipt, ControlError> {
        self.reap();
        let command = &request.command;
        command.validate().map_err(ControlError::invalid)?;
        let session = command.session();
        let frame_seq = command.frame_seq();

        // 授权：配对标识不够，必须出示取权时发放的令牌。令牌只给取权实例。
        let (
            holder_client,
            holder_token,
            holder_lease_id,
            holder_session,
            holder_frame_seq,
            holder_checksum,
        ) = {
            let guard = self.lock_lease();
            match guard.as_ref() {
                Some(lease) => (
                    lease.client_id.clone(),
                    lease.token.clone(),
                    lease.lease_id.clone(),
                    lease.session,
                    lease.frame_seq,
                    lease.checksum,
                ),
                None => {
                    return Err(ControlError::new(
                        codes::WRITER_LEASE_REQUIRED,
                        "发送键鼠前必须先取得该机器的唯一写入权",
                    )
                    .with_hint(
                        "先 screen_capture，再 input_claim；切换目标会撤销旧写入权并释放按键",
                    ));
                }
            }
        };
        if holder_client != request.client_id {
            let guard = self.lock_lease();
            let error = guard
                .as_ref()
                .map(|lease| lease_held(lease, Instant::now()))
                .unwrap_or_else(|| ControlError::new(codes::WRITER_LEASE_REQUIRED, "写入权已变化"));
            return Err(error);
        }
        // 令牌先于“目标是否相同”的检查：另一个进程不能凭同一个 client_id 触发
        // 旧目标释放（那是拒绝服务），也不能猜令牌。
        let Some(token) = request.lease_token.as_deref() else {
            return Err(ControlError::new(
                codes::WRITER_LEASE_REQUIRED,
                "缺少 lease_token；配对标识本身不能代替写入能力",
            )
            .with_hint("使用 input_claim 返回的 lease_token；不要复用其他实例的令牌"));
        };
        if !crate::wire::proof_matches(holder_token.as_str(), token) {
            return Err(ControlError::new(
                codes::LEASE_TOKEN_INVALID,
                "lease_token 与当前写入权不匹配",
            )
            .with_hint("重新 input_claim 取得自己的令牌；旧实例的令牌不适用"));
        }

        // 跨机器：立即撤销旧目标的写入权并释放按键，旧坐标绝不跨机发送。
        let other_machine = {
            let guard = self.lock_lease();
            guard
                .as_ref()
                .is_some_and(|lease| lease.machine != request.machine)
        };
        if other_machine {
            let released = self.release_with_token(&request.client_id, token, &holder_lease_id);
            let mut error = ControlError::new(
                codes::WRITER_LEASE_REQUIRED,
                "发送键鼠前必须先取得该机器的唯一写入权",
            )
            .with_hint("先 screen_capture，再 input_claim；切换目标会撤销旧写入权并释放按键");
            if let Some(lease) = released.and_then(|outcome| outcome.released) {
                error = error.with_hint(format!(
                    "已撤销你在 {} 会话 {}（租约 {}）的旧写入权并释放按键；请对新目标重新截图取权",
                    lease.machine_id, lease.session, lease.lease_id
                ));
            }
            return Err(error);
        }
        if holder_session != session {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(stale_session(holder_session, session));
        }

        let target = self
            .port
            .target(request.machine)
            .map_err(ControlError::from)?;
        if let Some(generation) = self.lock_lease().as_ref().map(|lease| lease.generation)
            && generation != target.generation
        {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(ControlError::new(
                codes::SCREEN_MISMATCH,
                format!(
                    "机器启动代次已变成 {}，写入权属于上一轮启动",
                    target.generation
                ),
            )
            .with_hint("重新读取 screen_state；旧代次的输入不会被发送"));
        }

        let status = match self.port.status(request.machine) {
            Ok(status) => status,
            Err(error) => {
                self.release_with_token(&request.client_id, token, &holder_lease_id);
                return Err(console_failure(None, error));
            }
        };
        if status.session != session {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(stale_session(status.session, session));
        }
        if let Err(error) = self.ensure_observable(&status) {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(error);
        }
        if status.taken_over {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(ControlError::new(
                codes::AI_CONTROL_STOPPED,
                "用户已接管控制台键鼠，输入被停止",
            )
            .with_hint("由用户在本机控制台交回控制权后再重新截图取权"));
        }
        // AI 的写入前提交条件：显式写入权仍然在，且用户没有在本机动手。
        // 这里**不**看 `focus_owned`——焦点是窗口属性，AI 没有窗口。
        if !status.ai_write_allowed {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(ControlError::new(
                codes::WRITER_LEASE_REQUIRED,
                "AI 写入权已不在（可能已被本机键鼠操作收回）",
            )
            .with_hint(
                "重新 screen_capture 并 input_claim；用户在本机操作时写入权归用户，需用户交回控制权",
            ));
        }
        // 引用帧必须是租约绑定的那一帧：控制面不允许“拿着另一张画面算出来的坐标”
        // 借用当前写入权。
        if frame_seq != holder_frame_seq {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(stale_frame(holder_frame_seq, frame_seq));
        }
        let Some(current) = status.frame.clone() else {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(
                ControlError::new(codes::SCREEN_STALE, "控制台没有可用画面，输入被停止")
                    .with_hint("重新调用 screen_capture"),
            );
        };
        // 安全边界是“画面还是不是那一张”，不是墙钟：像素校验和不一致就是画面
        // 已经刷新，旧坐标绝不能再用。相反，画面没变时几秒前的坐标仍然指向同一
        // 位置（AI 的“截图-推理-点击”本来就比人手慢）。
        if current.checksum != holder_checksum {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(screen_changed());
        }
        // 再请控制台采一帧新的，让输入闸门绑定的帧是新鲜的；像素必须仍然一致。
        // 没有新帧或采帧失败时沿用当前帧，由输入闸门给出自己的判定。
        let mut effective_seq = current.seq;
        if let Ok(Some(fresh)) =
            self.port
                .capture(request.machine, session, current.seq, REFRESH_WAIT_MS)
        {
            if fresh.info.checksum != holder_checksum {
                self.release_with_token(&request.client_id, token, &holder_lease_id);
                return Err(screen_changed());
            }
            effective_seq = fresh.info.seq;
        }
        let age_ms = frame_age_ms(&current);
        if effective_seq == current.seq && age_ms > MAX_INPUT_FRAME_AGE_MS {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(stale_age(age_ms, MAX_INPUT_FRAME_AGE_MS));
        }
        let bound_display = {
            let guard = self.lock_lease();
            guard
                .as_ref()
                .map(|lease| (lease.width, lease.height))
                .filter(|bound| *bound != (current.width, current.height))
        };
        if let Some(bound) = bound_display {
            self.release_with_token(&request.client_id, token, &holder_lease_id);
            return Err(display_changed(bound, (current.width, current.height)));
        }
        if command.requires_absolute_pointer() && !status.absolute_pointer {
            return Err(ControlError::new(
                ServiceErrorCode::ConsoleInputRejected.as_str(),
                "控制台没有绝对指针设备，鼠标操作不可用；键盘仍可用",
            )
            .with_hint("用 screen_state 查看 absolute_pointer；不要伪造鼠标坐标"));
        }
        let (width, height) = (current.width, current.height);
        for (x, y) in command.points() {
            if x >= width || y >= height {
                return Err(ControlError::invalid(format!(
                    "坐标 ({x}, {y}) 超出画面 {width}x{height}"
                ))
                .with_hint("坐标是截取帧的像素位置，原点在左上角"));
            }
        }

        // 发送前的最后一道：本次令牌必须仍指向当前租约。校验期间可能发生接管、
        // 重新取权或目标切换，绝不能用已经失效的能力注入事件。
        let still_current = {
            let guard = self.lock_lease();
            guard.as_ref().is_some_and(|lease| {
                lease.client_id == request.client_id
                    && lease.lease_id == holder_lease_id
                    && crate::wire::proof_matches(lease.token.as_str(), token)
            })
        };
        if !still_current {
            return Err(
                ControlError::new(codes::WRITER_LEASE_REQUIRED, "写入权在输入前已被替换")
                    .with_hint("重新读取 screen_state 并重新 input_claim；本次输入未发送"),
            );
        }

        let rebound = command.rebound(effective_seq);
        match self.apply(request.machine, session, &rebound) {
            Ok(pointer_guest) => {
                // 注意：**不**推进租约的 `frame_seq`。调用方拿到的还是它当初截图
                // 那一帧；后续按键继续用同一个帧序号，只要像素校验和没变就仍然
                // 是“同一张画面”。只有重新 `input_claim` 才重新绑定帧。
                if let Some(lease) = self.lock_lease().as_mut() {
                    lease.refreshed = Instant::now();
                }
                let lease = self
                    .lock_lease()
                    .as_ref()
                    .map(|lease| lease.view(&request.client_id, Instant::now()))
                    .ok_or_else(|| ControlError::new(codes::INTERNAL, "写入权状态在输入后丢失"))?;
                Ok(InputReceipt {
                    action: command.action(),
                    session,
                    frame_seq: effective_seq,
                    screen: SCREEN_PRIMARY,
                    pointer_guest,
                    lease,
                })
            }
            Err(error) => {
                // 门面拒绝/超时可能意味着命令已部分写出；释放按键并撤销写入权。
                let release_error = self.release_keys(request.machine, session);
                self.release_with_token(&request.client_id, token, &holder_lease_id);
                let mut hint = error.hint().unwrap_or_default().to_owned();
                if !hint.is_empty() {
                    hint.push('；');
                }
                hint.push_str("写入权已撤销并释放按键；重新截图取权后再操作，不要重发本次输入");
                if let Some(detail) = release_error {
                    hint.push_str(&format!("（释放未确认：{detail}）"));
                }
                Err(error.with_hint(hint))
            }
        }
    }

    /// 调用方主动释放自己的写入权。没有令牌或租约时不报错，只返回“没有可撤销
    /// 的租约”：关闭动作不该因为“本来就没开”而失败。
    pub fn release(
        &self,
        client_id: &str,
        token: Option<&str>,
    ) -> Result<ReleaseOutcome, ControlError> {
        let taken = {
            let _gate = self.lock_gate();
            let mut guard = self.lock_lease();
            match guard.as_ref() {
                None => None,
                Some(lease) if lease.client_id != client_id => None,
                Some(lease) => match token {
                    Some(token) if crate::wire::proof_matches(lease.token.as_str(), token) => {
                        guard.take()
                    }
                    Some(_) => {
                        return Err(ControlError::new(
                            codes::LEASE_TOKEN_INVALID,
                            "lease_token 与当前写入权不匹配",
                        )
                        .with_hint("用取得写入权时的 lease_token；旧实例的令牌不适用"));
                    }
                    None => guard.take(),
                },
            }
        };
        Ok(taken
            .map(|lease| self.release_taken(&lease))
            .unwrap_or_else(ReleaseOutcome::none))
    }

    /// 撤销一个客户端的租约（授权撤销）。不看连接：撤销的是长期授权，共用该
    /// 授权的所有实例都必须立即停控。
    pub fn release_client(&self, client_id: &str) -> ReleaseOutcome {
        self.release_matching(|lease| lease.client_id == client_id)
            .unwrap_or_else(ReleaseOutcome::none)
    }

    /// 撤销任何租约（用户接管、关闭 AI 入口、宿主关闭）。
    pub fn release_every(&self) -> ReleaseOutcome {
        self.release_matching(|_| true)
            .unwrap_or_else(ReleaseOutcome::none)
    }

    /// 持有连接结束：只释放绑定到该连接的租约。
    ///
    /// 这是“连接断开不续期”的落地点：MCP 进程被杀、管道断开或空闲超时都会走到
    /// 这里，管理器立刻释放按键，而不是等租约空闲超时。
    pub fn release_connection(&self, connection: u64) -> ReleaseOutcome {
        self.release_matching(|lease| lease.holder == Some(connection))
            .unwrap_or_else(ReleaseOutcome::none)
    }

    /// 后台收割：不依赖下一次屏幕操作。
    ///
    /// 只有非持有型租约会被空闲超时回收；持有型租约的存活由连接本身保证，
    /// 连接结束会由服务端调用 [`Self::release_connection`]。
    pub fn reap(&self) {
        let _ = self.reap_expired();
    }

    /// 收割过期租约并返回被撤销的那一条（供后台任务写入用户通道）。
    ///
    /// 为何单独暴露：定时任务需要知道“刚才真的释放了谁的按键”才能提示用户；
    /// 普通调用点不需要，所以保留一个不返回值的 `reap`。
    pub fn reap_expired(&self) -> Option<ReleaseOutcome> {
        let expired = {
            let _gate = self.lock_gate();
            let mut guard = self.lock_lease();
            let should_release = guard.as_ref().is_some_and(|lease| {
                lease.holder.is_none() && lease.refreshed.elapsed() > self.lease_ttl
            });
            if should_release { guard.take() } else { None }
        };
        expired.map(|lease| self.release_taken(&lease))
    }

    /// 把命令交给端口。单击与拖拽拆成按下/移动/抬起三条命令；按下成功而后继
    /// 步骤失败时补一次 `ReleaseAll`，避免来宾里留下按住的键或鼠标键。
    fn apply(
        &self,
        machine: MachineId,
        session: u64,
        command: &ScreenCommand,
    ) -> Result<Option<(u32, u32)>, ControlError> {
        let send = |control: ConsoleControl| {
            self.port
                .control(machine, session, control)
                .map_err(|error| console_failure(None, error))
        };
        match command {
            ScreenCommand::PointerMove {
                frame_seq, x, y, ..
            } => {
                let result = send(ConsoleControl::Ai(ConsoleAiInput::PointerMove {
                    frame_seq: *frame_seq,
                    x: f64::from(*x),
                    y: f64::from(*y),
                }));
                match result {
                    Ok(result) => Ok(result.pointer_guest),
                    Err(error) => {
                        let _ = self.release_keys(machine, session);
                        Err(error)
                    }
                }
            }
            ScreenCommand::PointerClick {
                frame_seq,
                x,
                y,
                button,
                ..
            } => {
                let pressed = send(ConsoleControl::Ai(ConsoleAiInput::PointerPress {
                    frame_seq: *frame_seq,
                    x: f64::from(*x),
                    y: f64::from(*y),
                    button: button.to_console(),
                }))?;
                let released = send(ConsoleControl::Ai(ConsoleAiInput::PointerRelease {
                    button: button.to_console(),
                }));
                match released {
                    Ok(released) => Ok(released.pointer_guest.or(pressed.pointer_guest)),
                    Err(error) => {
                        let _ = self.release_keys(machine, session);
                        Err(error)
                    }
                }
            }
            ScreenCommand::PointerDrag {
                frame_seq,
                from_x,
                from_y,
                to_x,
                to_y,
                button,
                ..
            } => {
                let pressed = send(ConsoleControl::Ai(ConsoleAiInput::PointerPress {
                    frame_seq: *frame_seq,
                    x: f64::from(*from_x),
                    y: f64::from(*from_y),
                    button: button.to_console(),
                }))?;
                if let Err(error) = send(ConsoleControl::Ai(ConsoleAiInput::PointerMove {
                    frame_seq: *frame_seq,
                    x: f64::from(*to_x),
                    y: f64::from(*to_y),
                })) {
                    let _ = self.release_keys(machine, session);
                    return Err(error);
                }
                match send(ConsoleControl::Ai(ConsoleAiInput::PointerRelease {
                    button: button.to_console(),
                })) {
                    Ok(released) => Ok(released.pointer_guest.or(pressed.pointer_guest)),
                    Err(error) => {
                        let _ = self.release_keys(machine, session);
                        Err(error)
                    }
                }
            }
            ScreenCommand::Scroll {
                frame_seq, notches, ..
            } => {
                send(ConsoleControl::Ai(ConsoleAiInput::Wheel {
                    frame_seq: *frame_seq,
                    notches: *notches,
                }))?;
                Ok(None)
            }
            ScreenCommand::Key { frame_seq, key, .. } => {
                send(ConsoleControl::Ai(ConsoleAiInput::NamedKey {
                    frame_seq: *frame_seq,
                    key: key.to_console(),
                }))?;
                Ok(None)
            }
            ScreenCommand::Hotkey {
                frame_seq,
                modifiers,
                key,
                ..
            } => {
                send(ConsoleControl::Ai(ConsoleAiInput::Combo {
                    frame_seq: *frame_seq,
                    modifiers: modifiers
                        .iter()
                        .map(|modifier| modifier.to_console())
                        .collect(),
                    key: key.to_console(),
                }))?;
                Ok(None)
            }
        }
    }

    /// 尽力释放按住的键与鼠标键。返回未确认的原因。
    fn release_keys(&self, machine: MachineId, session: u64) -> Option<String> {
        self.port
            .control(machine, session, ConsoleControl::ReleaseAll)
            .err()
            .map(|error| describe(&error))
    }

    /// 在门内取出一条满足条件的租约，再在门外释放（端口调用不持锁）。
    fn release_matching(&self, predicate: impl Fn(&WriterLease) -> bool) -> Option<ReleaseOutcome> {
        let taken = {
            let _gate = self.lock_gate();
            let mut guard = self.lock_lease();
            match guard.as_ref() {
                Some(lease) if predicate(lease) => guard.take(),
                _ => None,
            }
        };
        taken.map(|lease| self.release_taken(&lease))
    }

    /// 凭令牌释放指定租约；令牌不匹配时不动别人的租约。
    fn release_with_token(
        &self,
        client_id: &str,
        token: &str,
        lease_id: &str,
    ) -> Option<ReleaseOutcome> {
        let taken = {
            let _gate = self.lock_gate();
            let mut guard = self.lock_lease();
            match guard.as_ref() {
                Some(lease)
                    if lease.client_id == client_id
                        && lease.lease_id == lease_id
                        && crate::wire::proof_matches(lease.token.as_str(), token) =>
                {
                    guard.take()
                }
                _ => None,
            }
        };
        taken.map(|lease| self.release_taken(&lease))
    }

    /// 真正撤销一条已经取出的租约：`ReleaseAll` → `FocusLost`。
    ///
    /// 即使释放未确认，失焦也会让门面丢弃帧绑定，并把按键账本留到下一会话再
    /// 补发；未确认的释放作为 `release_error` 如实返回，由用户与调用方看到，
    /// 不会被包装成“已释放”。
    /// 真正撤销一条已经取出的租约：先 `AiRelease`（收权 + 释放 AI 按住的键），
    /// 再确认结果。
    ///
    /// 为什么不发 `FocusLost`：焦点属于窗口，AI 从来没有窗口。旧实现用
    /// `FocusLost` 收尾会把窗口的共享焦点一并清掉，用户不点鼠标只打字就会收到
    /// `input_focus_lost`。`AiRelease` 只影响 AI 自己的写入权和它按住的键。
    fn release_taken(&self, lease: &WriterLease) -> ReleaseOutcome {
        let result = self.port.control(
            lease.machine,
            lease.session,
            ConsoleControl::AiRelease {
                grant: lease.ai_grant,
            },
        );
        let (acknowledged, error) = match result {
            Ok(_) => (true, None),
            Err(port_error) => (false, Some(describe(&port_error))),
        };
        ReleaseOutcome {
            released: Some(lease.view(&lease.client_id, Instant::now())),
            release_acknowledged: acknowledged,
            release_error: error,
        }
    }

    /// 清理已不适用的租约：会话切换、控制台结束或用户接管时，写入权不再有效。
    fn invalidate_stale(&self, machine: MachineId, status: &ConsoleSessionStatus) {
        let stale = |lease: &WriterLease| {
            lease.machine == machine
                && (lease.session != status.session || status.taken_over || !observable(status))
        };
        if self.lock_lease().as_ref().is_none_or(|lease| !stale(lease)) {
            return;
        }
        let _ = self.release_matching(stale);
    }

    /// 复核“当前能观察”。没有会话时用适配器给出的原因，而不是泛化“失败”。
    fn ensure_observable(&self, status: &ConsoleSessionStatus) -> Result<(), ControlError> {
        if observable(status) {
            return Ok(());
        }
        Err(ControlError::new(
            ServiceErrorCode::ConsoleUnavailable.as_str(),
            format!("没有可用的控制台画面：{}", unobservable_reason(status)),
        )
        .with_hint("在机器页启动/继续安装并等待画面；控制面不会自行启动进程或打开第二个 QMP"))
    }

    /// 机器记录与调用方声明的启动代次核对。
    fn verify_generation(
        &self,
        target: &MachineTarget,
        expect_generation: Option<u64>,
    ) -> Result<(), ControlError> {
        if let Some(expect) = expect_generation
            && expect != target.generation
        {
            return Err(ControlError::new(
                codes::SCREEN_MISMATCH,
                format!(
                    "请求的启动代次 {expect} 与机器记录的 {} 不一致",
                    target.generation
                ),
            )
            .with_hint("重新读取 vm_get/screen_state；旧代次的输入不会被发送"));
        }
        Ok(())
    }

    /// 组装 `screen_state` 的应答。
    fn snapshot(
        &self,
        machine: MachineId,
        target: &MachineTarget,
        status: &ConsoleSessionStatus,
        writer: Option<WriterLeaseView>,
    ) -> ScreenSnapshot {
        let mut notes = status.notes.clone();
        push_note(
            &mut notes,
            "画面来自 QMP screendump 单帧（PPM）；不是原生桌面采集，也不保证与托管 vGPU 画面一致",
        );
        push_note(
            &mut notes,
            "关闭控制面连接不会停止虚拟机；停止安装任务只在机器页面",
        );
        push_note(
            &mut notes,
            "输入前会重新采一帧：像素校验和不变则坐标仍指同一画面，变了就撤销写入权并拒绝",
        );
        ScreenSnapshot {
            machine_id: machine.canonical(),
            vm_name: target.name.clone(),
            state: target.state.clone(),
            state_label: target.state_label.clone(),
            generation: target.generation,
            session: status.session,
            attached: status.attached,
            phase: status.phase.clone(),
            watching: status.watching,
            focus_owned: status.focus_owned,
            taken_over: status.taken_over,
            absolute_pointer: status.absolute_pointer,
            frame: status
                .frame
                .as_ref()
                .map(|info| ScreenFrame::from_console(info, frame_age_ms(info))),
            ended: status.ended.clone(),
            last_error: status.last_error.as_ref().map(|error| ScreenIssue {
                code: error.code.clone(),
                message: error.message.clone(),
                ambiguous: error.ambiguous,
            }),
            can_observe: observable(status),
            can_send_input: status.can_send_ai_write(),
            local_window: status.local_window,
            ai_authority: status.ai_authority,
            writer,
            notes,
            pixel_source: taovm_application::CONSOLE_PIXEL_SOURCE_QMP_SCREENDUMP.to_owned(),
            verified_guest_pixels: false,
        }
    }

    /// 取门锁。
    fn lock_gate(&self) -> std::sync::MutexGuard<'_, ()> {
        self.gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 取租约锁。中毒时取回内部值：屏幕状态不是安全边界，拒绝方向由令牌保证。
    fn lock_lease(&self) -> std::sync::MutexGuard<'_, Option<WriterLease>> {
        self.lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 取每客户端停止轮次表。
    fn lock_client_epochs(&self) -> std::sync::MutexGuard<'_, HashMap<String, u64>> {
        self.stop_clients
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 读取当前轮次快照（全局 + 该客户端）。
    fn stop_epochs(&self, client_id: &str) -> (u64, u64) {
        let global = self.stop_global.load(Ordering::SeqCst);
        let client = self
            .lock_client_epochs()
            .get(client_id)
            .copied()
            .unwrap_or(0);
        (global, client)
    }

    /// 停止是否在取权过程中发生过。
    fn stop_changed(&self, before: (u64, u64), client_id: &str) -> Option<&'static str> {
        let after = self.stop_epochs(client_id);
        if after.0 != before.0 {
            Some("global")
        } else if after.1 != before.1 {
            Some("client")
        } else {
            None
        }
    }
}

/// 可观察的判定：已绑定通道且会话未结束。观察不要求焦点或写入权。
fn observable(status: &ConsoleSessionStatus) -> bool {
    status.attached && status.ended.is_none() && status.session > 0
}

/// 不可观察时的原因文本。
fn unobservable_reason(status: &ConsoleSessionStatus) -> String {
    status
        .ended
        .clone()
        .or_else(|| {
            status
                .last_error
                .as_ref()
                .map(|error| error.message.clone())
        })
        .unwrap_or_else(|| "控制台尚未连接到唯一 QMP 会话".to_owned())
}

/// 错误码 + 说明，用于释放回执。绝不含令牌或像素。
fn describe(error: &ServiceError) -> String {
    format!("{}: {}", error.code().as_str(), error.message())
}

/// 端口失败 → 控制面错误。
///
/// 门面已经把控制台的精确原因放在 `status.last_error` 里（`input_stale_frame`、
/// `console_busy` 等）；把它附到 hint 上，AI 才能区分“重截图”“不要重发”和
/// “引擎拒绝该命令”，而不是只看到一句泛化的失败。
fn console_failure(status: Option<&ConsoleSessionStatus>, error: ServiceError) -> ControlError {
    let mut control = ControlError::from(error);
    if let Some(detail) = status.and_then(|status| status.last_error.as_ref()) {
        let mut hint = control.hint().unwrap_or_default().to_owned();
        if !hint.is_empty() {
            hint.push('；');
        }
        hint.push_str(&format!("控制台：{}（{}）", detail.code, detail.message));
        if detail.ambiguous {
            hint.push_str("；该命令可能已经写出，不要自动重放");
        }
        control = control.with_hint(hint);
    }
    control
}

/// 画面内容已变化：像素校验和与取权时不一致。
fn screen_changed() -> ControlError {
    ControlError::new(
        codes::SCREEN_STALE,
        "屏幕内容自截图后已变化，旧坐标不再指向同一位置",
    )
    .with_hint("重新 screen_capture 并重新 input_claim；本次输入已撤销写入权")
}

/// 会话不符。
fn stale_session(actual: u64, expected: u64) -> ControlError {
    ControlError::new(
        codes::SCREEN_STALE,
        format!("控制台会话已切换（当前 {actual}，请求 {expected}）"),
    )
    .with_hint("重新读取 screen_state 并重新截图；旧会话的输入不会被发送")
}

/// 帧不符：同一代次里画面已经更新。
fn stale_frame(actual: u64, expected: u64) -> ControlError {
    ControlError::new(
        codes::SCREEN_STALE,
        format!("画面已更新（当前帧 {actual}，请求帧 {expected}）"),
    )
    .with_hint("重新截图取权后再操作；旧帧的坐标不会被发送")
}

/// 画面过旧。
fn stale_age(age_ms: u64, limit_ms: u64) -> ControlError {
    ControlError::new(
        codes::SCREEN_STALE,
        format!("画面已 {age_ms} 毫秒，超过 {limit_ms} 毫秒的输入时效"),
    )
    .with_hint("重新截图取权；不要对着旧画面点击")
    .retryable(true)
}

/// 显示尺寸变化。
fn display_changed(expected: (u32, u32), actual: (u32, u32)) -> ControlError {
    ControlError::new(
        codes::SCREEN_MISMATCH,
        format!(
            "画面尺寸已从 {}x{} 变为 {}x{}",
            expected.0, expected.1, actual.0, actual.1
        ),
    )
    .with_hint("重新截图取权；旧坐标属于另一套布局")
}

/// 构造一致的区域拒绝（`INVALID_REQUEST`）并附坐标系/输入关系提示。
///
/// 零宽高、坐标溢出与越界都是请求参数不允许，不是“暂时拿不到画面”，因此
/// 不复用 `SCREEN_STALE`；提示保持不变，避免调用方把局部图坐标直接当输入坐标。
fn invalid_region(message: impl Into<String>) -> ControlError {
    ControlError::invalid(message).with_hint(REGION_COORDINATE_HINT)
}

/// 别人正持有写入权。
fn lease_held(lease: &WriterLease, now: Instant) -> ControlError {
    ControlError::new(
        codes::WRITER_LEASE_HELD,
        format!(
            "{}（{}）正持有该机器的键鼠写入权，空闲 {} 毫秒",
            lease.label,
            lease.kind,
            now.saturating_duration_since(lease.refreshed).as_millis()
        ),
    )
    .with_hint("多个客户端可以同时观察；写入必须由持有者 input_release，或由用户接管后重新取权")
}

/// 停止轮次变化导致的取权失败。
fn stop_changed(change: &'static str) -> ControlError {
    let hint = match change {
        "client" => "该客户端的授权已被撤销或接管；重新配对并截图取权",
        _ => "用户已接管或关闭 AI 控制；恢复后重新截图取权",
    };
    ControlError::new(codes::AI_CONTROL_STOPPED, "取权期间控制已停止").with_hint(hint)
}

/// 帧年龄（毫秒）。墙钟回拨时按 0 处理，绝不产生负年龄。
fn frame_age_ms(info: &ConsoleFrameInfo) -> u64 {
    let now = now_ms();
    let captured = i64::try_from(info.captured_unix_ms).unwrap_or(i64::MAX);
    u64::try_from(now.saturating_sub(captured)).unwrap_or(0)
}

/// 追加一条说明，避免重复。
fn push_note(notes: &mut Vec<String>, note: &str) {
    if !notes.iter().any(|existing| existing == note) {
        notes.push(note.to_owned());
    }
}

/// 按行借用截图源像素的视图：整帧直接使用原帧切片，区域直接跳过原图行前缀/后缀。
///
/// 为什么不先复制一份区域 Vec：区域可达 `MAX_CAPTURE_PIXELS` 上界，额外 32 MiB 副本
/// 会在多个连接并发截图时显著推高内存峰值。行视图让 PNG 编码器逐行读取原图中的
/// 区域切片，既保证不夹带区域外像素，也不新增整块像素分配。
struct CaptureRows<'a> {
    width: u32,
    height: u32,
    pixels: &'a [u8],
    stride: usize,
    x_offset: usize,
    y_start: usize,
    row_bytes: usize,
    rows: usize,
    region: bool,
}

impl<'a> CaptureRows<'a> {
    /// 整帧视图：所有行都来自原始帧，输出尺寸等于原图尺寸。
    fn full(width: u32, height: u32, pixels: &'a [u8]) -> Result<Self, ControlError> {
        let width_usize = usize::try_from(width)
            .map_err(|_| ControlError::new(codes::INTERNAL, "画面宽度无法换算"))?;
        let height_usize = usize::try_from(height)
            .map_err(|_| ControlError::new(codes::INTERNAL, "画面高度无法换算"))?;
        let stride = width_usize
            .checked_mul(3)
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "画面行跨度溢出"))?;
        Ok(Self {
            width,
            height,
            pixels,
            stride,
            x_offset: 0,
            y_start: 0,
            row_bytes: stride,
            rows: height_usize,
            region: false,
        })
    }

    /// 区域视图：先复核边界与索引，再记录每个区域行在原图里的起点和长度。
    fn region(
        frame_width: u32,
        frame_height: u32,
        region: ScreenRegion,
        pixels: &'a [u8],
    ) -> Result<Self, ControlError> {
        region
            .validate_for_frame(frame_width, frame_height)
            .map_err(invalid_region)?;
        let frame_width = usize::try_from(frame_width)
            .map_err(|_| ControlError::new(codes::INTERNAL, "画面宽度无法换算"))?;
        let frame_height = usize::try_from(frame_height)
            .map_err(|_| ControlError::new(codes::INTERNAL, "画面高度无法换算"))?;
        let x = usize::try_from(region.x)
            .map_err(|_| ControlError::new(codes::INTERNAL, "区域 x 无法换算"))?;
        let y = usize::try_from(region.y)
            .map_err(|_| ControlError::new(codes::INTERNAL, "区域 y 无法换算"))?;
        let width = usize::try_from(region.width)
            .map_err(|_| ControlError::new(codes::INTERNAL, "区域宽度无法换算"))?;
        let height = usize::try_from(region.height)
            .map_err(|_| ControlError::new(codes::INTERNAL, "区域高度无法换算"))?;
        let stride = frame_width
            .checked_mul(3)
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "画面行跨度溢出"))?;
        let x_offset = x
            .checked_mul(3)
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "区域列偏移溢出"))?;
        let row_bytes = width
            .checked_mul(3)
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "区域行跨度溢出"))?;
        if y.checked_add(height)
            .is_none_or(|bottom| bottom > frame_height)
        {
            return Err(invalid_region("区域纵坐标超出画面"));
        }
        Ok(Self {
            width: region.width,
            height: region.height,
            pixels,
            stride,
            x_offset,
            y_start: y,
            row_bytes,
            rows: height,
            region: true,
        })
    }

    /// 取原图中的第 `row` 行区域像素。所有索引都先经过 checked 运算和有界切片。
    fn row(&self, row: usize) -> Result<&'a [u8], ControlError> {
        let source_row = self
            .y_start
            .checked_add(row)
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "区域行号溢出"))?;
        let start = source_row
            .checked_mul(self.stride)
            .and_then(|offset| offset.checked_add(self.x_offset))
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "区域像素偏移溢出"))?;
        let end = start
            .checked_add(self.row_bytes)
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "区域像素结束位置溢出"))?;
        self.pixels.get(start..end).ok_or_else(|| {
            ControlError::new(
                ServiceErrorCode::ConsoleCaptureFailed.as_str(),
                "原始帧像素不足以覆盖请求区域",
            )
        })
    }
}

/// 超过最终 JSON 帧/镜像预算时使用的统一拒绝。
///
/// 整帧与区域截图共用同一错误码与预算口径；`actual_frame_bytes` 是已经量到的
/// 最终帧长度，编码阶段提前截流时则为 `None`，不把半张图或未成形长度当成结果。
pub(crate) fn capture_too_large_error(
    region: bool,
    actual_frame_bytes: Option<usize>,
    limit: usize,
) -> ControlError {
    let hint = if region {
        "缩小 screen_region 的请求区域；图片不会被截断、降采样或拆包"
    } else {
        "降低来宾分辨率，或用 screen_region 取较小区域；图片不会被截断、降采样或拆包"
    };
    let message = match actual_frame_bytes {
        Some(bytes) => {
            format!("截图应答 {bytes} 字节，超过 {limit} 字节的最终 JSON 帧上限；整张拒绝")
        }
        None => format!("截图应答超过 {limit} 字节的最终 JSON 帧上限；整张拒绝"),
    };
    ControlError::new(codes::SCREEN_CAPTURE_TOO_LARGE, message).with_hint(hint)
}

/// 统计写入 PNG 的原始字节数，供应答的 `image.bytes` 使用；编码流中不保存第二份 PNG 字节。
struct CountingWriter<W: std::io::Write> {
    inner: W,
    bytes: usize,
}

impl<W: std::io::Write> CountingWriter<W> {
    /// 包装下游写入器并从 0 开始计数。
    fn new(inner: W) -> Self {
        Self { inner, bytes: 0 }
    }

    /// 取回下游写入器；计数保留在 `bytes` 字段。
    fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: std::io::Write> std::io::Write for CountingWriter<W> {
    /// 只统计下游真正接受的字节，失败写入不计入 PNG 长度。
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(data)?;
        self.bytes = self.bytes.saturating_add(written);
        Ok(written)
    }

    /// 刷新下游写入器。
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// 带硬上限的 base64 输出缓冲：超过预算立即置位并返回写入错误，
/// 防止把不可压缩的大图先完整展开成 6 MiB 以上的中间副本。
struct BoundedCaptureBuffer {
    inner: Vec<u8>,
    limit: usize,
    exceeded: Rc<Cell<bool>>,
}

impl BoundedCaptureBuffer {
    /// 绑定最终帧预算与共享超限标志。
    fn new(limit: usize, exceeded: Rc<Cell<bool>>) -> Self {
        Self {
            inner: Vec::with_capacity(64 * 1024),
            limit,
            exceeded,
        }
    }

    /// 取出已写入的 base64 字节；仅在未超限时调用。
    fn into_inner(self) -> Vec<u8> {
        self.inner
    }
}

impl std::io::Write for BoundedCaptureBuffer {
    /// 一次写入会跨过预算时整块拒绝并记录超限，不留下被截断的图片。
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self
            .inner
            .len()
            .checked_add(data.len())
            .is_none_or(|length| length > self.limit)
        {
            self.exceeded.set(true);
            return Err(std::io::Error::other("截图编码超过单帧上限"));
        }
        self.inner.extend_from_slice(data);
        Ok(data.len())
    }

    /// 内存缓冲无需刷新。
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 保持阶段信息并把写入器错误映射为结构化截图错误；超限优先返回统一错误码。
fn encode_failure<E: std::fmt::Display>(
    stage: &str,
    error: E,
    exceeded: &Rc<Cell<bool>>,
    region: bool,
) -> ControlError {
    if exceeded.get() {
        capture_too_large_error(region, None, crate::wire::MAX_CAPTURE_FRAME_BYTES)
    } else {
        ControlError::new(
            ServiceErrorCode::ConsoleCaptureFailed.as_str(),
            format!("{stage}：{error}"),
        )
    }
}

/// RGB24（整帧或区域行视图）→ PNG → base64，一次流式编码不落中间大缓冲。
///
/// 为什么在管理器里编码：像素只有一份（`Arc<[u8]>`），一旦离开进程就必须是
/// 某种自描述格式；PNG 是 MCP `image` 内容唯一被普遍支持的格式。
///
/// 为什么用流式链路 `PNG 行 → 压缩 → base64 → 有界缓冲`：`write_image_data` 会
/// 先在内存里压出完整 PNG，再完整编码 base64，最后才检查长度；区域截图还会再多
/// 一份裁剪 Vec。现在三者串成流水线，既不复制区域像素/PNG 字节，也在 base64
/// 超过 6 MiB 时尽早中止。最终 JSON 帧（含外层信封与换行）在服务端出口再按精确
/// 序列化长度复核，确保不会用错误响应之外的方式断开连接。
fn encode_png_base64(rows: &CaptureRows<'_>) -> Result<(String, usize), ControlError> {
    let limit = crate::wire::MAX_CAPTURE_FRAME_BYTES;
    let exceeded = Rc::new(Cell::new(false));
    let bounded = BoundedCaptureBuffer::new(limit, Rc::clone(&exceeded));
    let encoder_writer =
        base64::write::EncoderWriter::new(bounded, &base64::engine::general_purpose::STANDARD);
    let mut sink = CountingWriter::new(encoder_writer);
    let encode_result = (|| -> Result<(), ControlError> {
        let mut encoder = png::Encoder::new(&mut sink, rows.width, rows.height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|error| encode_failure("无法生成截图", error, &exceeded, rows.region))?;
        let mut stream = writer
            .stream_writer()
            .map_err(|error| encode_failure("无法生成截图", error, &exceeded, rows.region))?;
        for row in 0..rows.rows {
            let line = rows.row(row)?;
            stream.write_all(line).map_err(|error| {
                encode_failure("无法写入截图像素", error, &exceeded, rows.region)
            })?;
        }
        stream
            .finish()
            .map_err(|error| encode_failure("无法完成截图编码", error, &exceeded, rows.region))
    })();
    if let Err(error) = encode_result {
        return Err(if exceeded.get() {
            capture_too_large_error(rows.region, None, limit)
        } else {
            error
        });
    }
    let png_bytes = sink.bytes;
    let mut encoder_writer = sink.into_inner();
    let bounded = encoder_writer
        .finish()
        .map_err(|error| encode_failure("无法完成截图编码", error, &exceeded, rows.region))?;
    if exceeded.get() {
        return Err(capture_too_large_error(rows.region, None, limit));
    }
    let encoded = String::from_utf8(bounded.into_inner()).map_err(|error| {
        ControlError::new(
            ServiceErrorCode::ConsoleCaptureFailed.as_str(),
            format!("截图编码不是有效文本：{error}"),
        )
    })?;
    Ok((encoded, png_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use std::sync::Mutex as StdMutex;

    /// 合成控制台：用内存里的状态代替真实 QMP，让“取权/闸门/释放”的每个分支都能
    /// 在隔离临时根里重复执行。它故意不模拟 QMP 语法——那由 P10 的测试覆盖；
    /// 这里只验证控制面自己的规则。
    struct SyntheticPort {
        state: StdMutex<Synthetic>,
    }

    struct Synthetic {
        session: u64,
        generation: u64,
        seq: u64,
        width: u32,
        height: u32,
        attached: bool,
        ended: Option<String>,
        focus_owned: bool,
        taken_over: bool,
        /// AI 是否持写入权。合成控制台也要模拟“取权 → 收权”这个状态，
        /// 否则控制面的 `ai_write_allowed` 前置校验会永远是 false。
        ai_authority: bool,
        /// 当前授权世代（`AiClaim` 递增，`AiRelease` 匹配才清）。
        ai_grant: u64,
        absolute_pointer: bool,
        captured_unix_ms: u64,
        /// 当前画面的像素校验和。取帧与状态读取必须给出同一个值，否则
        /// “同一张画面”就无从判定。
        checksum: u64,
        /// 实际到达端口的命令序列，用来断言“拒绝后确实释放了按键”。
        events: Vec<String>,
        /// 让下一次控制调用失败，模拟门面拒绝。
        fail_next_control: bool,
    }

    impl SyntheticPort {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                state: StdMutex::new(Synthetic {
                    session: 7,
                    generation: 3,
                    seq: 1,
                    width: 8,
                    height: 6,
                    attached: true,
                    ended: None,
                    focus_owned: false,
                    taken_over: false,
                    ai_authority: false,
                    ai_grant: 0,
                    absolute_pointer: true,
                    captured_unix_ms: now_ms().try_into().unwrap_or(0),
                    checksum: 9,
                    events: Vec::new(),
                    fail_next_control: false,
                }),
            })
        }

        fn lock(&self) -> std::sync::MutexGuard<'_, Synthetic> {
            self.state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        }

        /// 记录命令并模拟它生效的部分（焦点、写入权、会话结束），返回是否成功。
        fn record(&self, control: &ConsoleControl) -> bool {
            let mut state = self.lock();
            let name = match control {
                ConsoleControl::SetViewport { .. } => "viewport",
                ConsoleControl::SetAiViewport { .. } => "ai_viewport",
                ConsoleControl::FocusGained => "focus_gained",
                ConsoleControl::FocusLost => "focus_lost",
                ConsoleControl::AiClaim => "ai_claim",
                ConsoleControl::AiRelease { .. } => "ai_release",
                ConsoleControl::PointerMove { .. } => "pointer_move",
                ConsoleControl::PointerPress { .. } => "pointer_press",
                ConsoleControl::PointerRelease { .. } => "pointer_release",
                ConsoleControl::Wheel { .. } => "wheel",
                ConsoleControl::NamedKey { .. } => "named_key",
                ConsoleControl::Combo { .. } => "combo",
                ConsoleControl::Text { .. } => "text",
                ConsoleControl::ReleaseAll => "release_all",
                ConsoleControl::Ai(inner) => match inner {
                    ConsoleAiInput::PointerMove { .. } => "pointer_move",
                    ConsoleAiInput::PointerPress { .. } => "pointer_press",
                    ConsoleAiInput::PointerRelease { .. } => "pointer_release",
                    ConsoleAiInput::Wheel { .. } => "wheel",
                    ConsoleAiInput::Text { .. } => "text",
                    ConsoleAiInput::NamedKey { .. } => "named_key",
                    ConsoleAiInput::Combo { .. } => "combo",
                },
                _ => "other",
            };
            state.events.push(name.to_owned());
            if state.fail_next_control {
                state.fail_next_control = false;
                return false;
            }
            match control {
                ConsoleControl::AiClaim => {
                    state.ai_grant = state.ai_grant.saturating_add(1).max(1);
                    state.ai_authority = true;
                }
                // 只剩自己那一次授权才作废：过期释放被忽略（与真实控制台一致）。
                ConsoleControl::AiRelease { grant } if *grant != 0 && *grant == state.ai_grant => {
                    state.ai_authority = false;
                    state.ai_grant = 0;
                }
                ConsoleControl::FocusGained => state.focus_owned = true,
                ConsoleControl::FocusLost => state.focus_owned = false,
                ConsoleControl::PointerMove { x, y, .. }
                | ConsoleControl::PointerPress { x, y, .. } => {
                    state.events.push(format!("at:{x},{y}"));
                }
                ConsoleControl::Ai(ConsoleAiInput::PointerMove { x, y, .. })
                | ConsoleControl::Ai(ConsoleAiInput::PointerPress { x, y, .. }) => {
                    state.events.push(format!("at:{x},{y}"));
                }
                _ => {}
            }
            true
        }

        fn events(&self) -> Vec<String> {
            self.lock().events.clone()
        }

        /// 让闸门看到“控制台自己捕获了新的一帧”，从而让旧帧失效。
        ///
        /// 同时改像素校验和：帧序号推进而画面不变时，坐标仍然有效；只有
        /// 内容变了才该拒绝。
        fn advance_frame(&self) {
            let mut state = self.lock();
            state.seq += 1;
            state.checksum += 1;
            state.captured_unix_ms = now_ms().try_into().unwrap_or(0);
        }

        fn set_taken_over(&self, taken_over: bool) {
            self.lock().taken_over = taken_over;
        }

        fn fail_next_control(&self) {
            self.lock().fail_next_control = true;
        }

        /// 把当前帧的时间倒退，模拟“模型想了几秒才发坐标”。
        fn backdate_frame(&self, age_ms: u64) {
            let mut state = self.lock();
            state.captured_unix_ms = u64::try_from(now_ms() - age_ms as i64).unwrap_or(0);
        }

        fn set_attached(&self, attached: bool) {
            let mut state = self.lock();
            state.attached = attached;
            if !attached {
                state.ended = Some("QMP 通道已断开".to_owned());
            }
        }
    }

    impl ScreenPort for SyntheticPort {
        fn target(&self, _machine: MachineId) -> Result<MachineTarget, ServiceError> {
            Ok(MachineTarget {
                name: "合成控制台".to_owned(),
                state: "running".to_owned(),
                state_label: "运行中".to_owned(),
                generation: self.lock().generation,
            })
        }

        fn status(&self, machine: MachineId) -> Result<ConsoleSessionStatus, ServiceError> {
            let state = self.lock();
            let mut status = ConsoleSessionStatus::absent(machine, "合成控制台没有会话");
            status.session = state.session;
            status.attached = state.attached;
            status.phase = "合成阶段".to_owned();
            status.absolute_pointer = state.absolute_pointer;
            status.watching = true;
            status.local_window = true;
            status.focus_owned = state.focus_owned;
            status.ai_authority = state.ai_authority;
            status.ai_grant = state.ai_grant;
            status.ai_write_allowed = state.ai_authority && !state.taken_over;
            status.taken_over = state.taken_over;
            status.ended = state.ended.clone();
            if state.attached {
                status.frame = Some(ConsoleFrameInfo {
                    schema: 1,
                    session: state.session,
                    seq: state.seq,
                    width: state.width,
                    height: state.height,
                    bytes: u64::from(state.width) * u64::from(state.height) * 3,
                    checksum: state.checksum,
                    captured_unix_ms: state.captured_unix_ms,
                });
            }
            Ok(status)
        }

        fn capture(
            &self,
            machine: MachineId,
            session: u64,
            after_seq: u64,
            _timeout_ms: u64,
        ) -> Result<Option<ConsoleFrame>, ServiceError> {
            let mut state = self.lock();
            if !state.attached || state.session != session {
                return Ok(None);
            }
            // 只有界面/调用方要看新帧时才“采集”：这模拟 P10 的按需取帧。
            state.seq += 1;
            state.captured_unix_ms = now_ms().try_into().unwrap_or(0);
            if state.seq <= after_seq {
                return Ok(None);
            }
            let width = state.width;
            let height = state.height;
            let info = ConsoleFrameInfo {
                schema: 1,
                session: state.session,
                seq: state.seq,
                width,
                height,
                bytes: u64::from(width) * u64::from(height) * 3,
                checksum: state.checksum,
                captured_unix_ms: state.captured_unix_ms,
            };
            drop(state);
            let pixels = synthetic_pixels(width, height);
            let _ = machine;
            Ok(Some(ConsoleFrame {
                info,
                pixels: pixels.into(),
            }))
        }

        fn control(
            &self,
            _machine: MachineId,
            _session: u64,
            control: ConsoleControl,
        ) -> Result<ConsoleControlResult, ServiceError> {
            if self.record(&control) {
                let ai_grant = self.lock().ai_grant;
                Ok(ConsoleControlResult {
                    status: ConsoleSessionStatus::absent(MachineId::new_v4(), "合成"),
                    ai_grant,
                    pointer_guest: None,
                    typed_strokes: None,
                    screenshot: None,
                })
            } else {
                Err(ServiceError::new(
                    ServiceErrorCode::ConsoleInputRejected,
                    "合成控制台拒绝了该命令",
                ))
            }
        }
    }

    fn caller() -> ScreenCaller {
        ScreenCaller {
            client_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            label: "codex".to_owned(),
            kind: "mcp".to_owned(),
        }
    }

    /// 合成帧的每个像素按原图坐标生成唯一 RGB，便于验证裁剪没有错位或夹带区域外像素。
    fn synthetic_pixels(width: u32, height: u32) -> Vec<u8> {
        let mut pixels = Vec::with_capacity((width as usize) * (height as usize) * 3);
        for y in 0..height {
            for x in 0..width {
                pixels.push((x % 256) as u8);
                pixels.push((y % 256) as u8);
                pixels.push(((x * 3 + y * 5) % 256) as u8);
            }
        }
        pixels
    }

    /// 解码应答里的 PNG 字节，返回 (宽, 高, RGB24 像素, PNG 原始字节数)。
    fn decode_png(encoded: &str) -> (u32, u32, Vec<u8>, usize) {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("base64");
        let png_len = bytes.len();
        let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
        let mut reader = decoder.read_info().expect("png info");
        let mut buffer = vec![0u8; reader.output_buffer_size()];
        let info = reader.next_frame(&mut buffer).expect("png frame");
        (
            info.width,
            info.height,
            buffer[..info.buffer_size()].to_vec(),
            png_len,
        )
    }

    fn other_caller() -> ScreenCaller {
        ScreenCaller {
            client_id: "22222222-2222-4222-8222-222222222222".to_owned(),
            label: "claude".to_owned(),
            kind: "mcp".to_owned(),
        }
    }

    /// 取一帧并返回它的序号：控制面的所有写入路径都从这张图开始。
    fn capture(coordinator: &ScreenCoordinator, machine: MachineId) -> u64 {
        coordinator
            .capture(machine, None, None, None, Some(10))
            .expect("capture")
            .frame
            .seq
    }

    fn claim(
        coordinator: &ScreenCoordinator,
        machine: MachineId,
        frame_seq: u64,
        hold: bool,
    ) -> ClaimOutcome {
        coordinator
            .claim(&ClaimRequest {
                caller: caller(),
                machine,
                connection: 5,
                hold,
                expect_session: None,
                expect_generation: None,
                frame_seq,
            })
            .expect("claim")
    }

    /// 截图必须是可用的 PNG，而元数据里带屏幕、尺寸与年龄。
    #[test]
    fn capture_returns_a_png_with_honest_metadata() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let outcome = coordinator
            .capture(machine, None, None, None, Some(10))
            .expect("capture");
        assert_eq!(outcome.frame.screen, SCREEN_PRIMARY);
        assert_eq!(outcome.frame.display(), (8, 6));
        assert!(outcome.frame.is_usable());
        assert!(outcome.frame.age_ms <= 5, "age {} ms", outcome.frame.age_ms);
        let (width, height, pixels, png_len) = decode_png(&outcome.image_base64);
        assert_eq!((width, height), (8, 6));
        assert_eq!(pixels, synthetic_pixels(8, 6));
        assert_eq!(outcome.image_bytes, png_len);
    }

    /// 局部截图只编码所选区域像素，同时保留原图帧标记与区域矩形供输入换算。
    #[test]
    fn region_capture_contains_only_the_requested_pixels() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port);
        let machine = MachineId::new_v4();
        let region = ScreenRegion {
            x: 2,
            y: 1,
            width: 4,
            height: 3,
        };
        let outcome = coordinator
            .capture_region(machine, region, None, None, None, Some(10))
            .expect("region capture");
        // 帧标记仍是完整原图（会话/尺寸/序号），后续 input_claim 引用的就是它。
        assert_eq!(outcome.frame.session, 7);
        assert_eq!(outcome.frame.display(), (8, 6));
        assert_eq!(outcome.frame.screen, SCREEN_PRIMARY);
        assert_eq!(outcome.region, region);
        let (width, height, pixels, png_len) = decode_png(&outcome.image_base64);
        assert_eq!((width, height), (4, 3), "PNG 必须只含区域尺寸");
        let full = synthetic_pixels(8, 6);
        let mut expected = Vec::new();
        for y in region.y..region.y + region.height {
            let start = ((y * 8 + region.x) * 3) as usize;
            expected.extend_from_slice(&full[start..start + (region.width * 3) as usize]);
        }
        assert_eq!(pixels, expected, "输出像素必须逐字节等于原图中的该区域");
        assert_eq!(outcome.image_bytes, png_len);
    }

    /// 零宽高、越界与坐标相加溢出都必须明确拒绝，且不触发取帧或夹取。
    #[test]
    fn region_bounds_and_overflow_are_refused_explicitly() {
        let cases = [
            (
                ScreenRegion {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 1,
                },
                "宽高必须大于 0",
            ),
            (
                ScreenRegion {
                    x: 7,
                    y: 0,
                    width: 2,
                    height: 1,
                },
                "越界",
            ),
            (
                ScreenRegion {
                    x: 0,
                    y: 5,
                    width: 1,
                    height: 2,
                },
                "越界",
            ),
            (
                ScreenRegion {
                    x: u32::MAX,
                    y: 0,
                    width: 1,
                    height: 1,
                },
                "溢出",
            ),
            (
                ScreenRegion {
                    x: 0,
                    y: 5,
                    width: 1,
                    height: u32::MAX,
                },
                "溢出",
            ),
        ];
        for (region, needle) in cases {
            let port = SyntheticPort::new();
            let coordinator = ScreenCoordinator::new(port.clone());
            let machine = MachineId::new_v4();
            let error = coordinator
                .capture_region(machine, region, None, None, None, Some(10))
                .expect_err("invalid region must be refused");
            assert_eq!(error.code(), codes::INVALID_REQUEST, "{region:?}");
            assert!(
                error.message().contains(needle),
                "{region:?}: {}",
                error.message()
            );
            assert!(
                error.hint().unwrap_or_default().contains("原图像素坐标"),
                "hint must explain original-frame coordinates"
            );
            // 已知当前帧尺寸时越界/溢出在取帧前就拒绝，不改帧序号。
            let snapshot = coordinator.observe(machine, "caller").expect("observe");
            assert_eq!(snapshot.frame.expect("frame").seq, 1);
        }
    }

    /// 区域截图复用 screen_capture 的会话与启动代次校验：声明不符必须拒绝。
    #[test]
    fn region_capture_keeps_session_and_generation_semantics() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port);
        let machine = MachineId::new_v4();
        let region = ScreenRegion {
            x: 0,
            y: 0,
            width: 2,
            height: 2,
        };
        let stale = coordinator
            .capture_region(machine, region, Some(99), None, None, Some(10))
            .expect_err("wrong session");
        assert_eq!(stale.code(), codes::SCREEN_STALE);
        let mismatch = coordinator
            .capture_region(machine, region, None, Some(99), None, Some(10))
            .expect_err("wrong generation");
        assert_eq!(mismatch.code(), codes::SCREEN_MISMATCH);
        // 正常路径仍按时间下界取到比当前更新的帧，且标记与被裁剪区域一致。
        let outcome = coordinator
            .capture_region(machine, region, Some(7), Some(3), None, Some(10))
            .expect("region capture");
        assert_eq!(outcome.frame.session, 7);
        assert!(outcome.frame.seq > 0);
    }

    /// 没有会话时观察返回带原因的状态，截图则明确拒绝，不伪造画面。
    #[test]
    fn absent_console_refuses_capture_with_a_reason() {
        let port = SyntheticPort::new();
        port.set_attached(false);
        let coordinator = ScreenCoordinator::new(port);
        let machine = MachineId::new_v4();
        let snapshot = coordinator.observe(machine, "caller").expect("observe");
        assert!(!snapshot.can_observe);
        assert!(snapshot.ended.is_some());
        let error = coordinator
            .capture(machine, None, None, None, Some(10))
            .expect_err("must refuse");
        assert_eq!(error.code(), ServiceErrorCode::ConsoleUnavailable.as_str());
    }

    /// 取权后可以输入；坐标落在画面内；输入到达端口。
    #[test]
    fn claim_then_input_reaches_the_port() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        assert!(outcome.lease.holding);
        let receipt = coordinator
            .input(&InputRequest {
                client_id: caller().client_id,
                machine,
                lease_token: Some(outcome.lease_token),
                command: ScreenCommand::PointerClick {
                    session: 7,
                    frame_seq,
                    x: 3,
                    y: 2,
                    button: ScreenPointerButton::Left,
                },
            })
            .expect("input");
        assert_eq!(receipt.action, "pointer_click");
        let events = port.events();
        assert!(events.iter().any(|event| event == "ai_viewport"));
        assert!(events.iter().any(|event| event == "ai_claim"));
        assert!(events.iter().any(|event| event == "pointer_press"));
        assert!(events.iter().any(|event| event == "pointer_release"));
    }

    /// 超出画面的坐标在发送前就被拒绝，且不产生任何事件。
    #[test]
    fn out_of_bounds_coordinates_are_refused_before_sending() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        let before = port.events().len();
        let error = coordinator
            .input(&InputRequest {
                client_id: caller().client_id,
                machine,
                lease_token: Some(outcome.lease_token),
                command: ScreenCommand::PointerMove {
                    session: 7,
                    frame_seq,
                    x: 99,
                    y: 0,
                },
            })
            .expect_err("refused");
        assert_eq!(error.code(), codes::INVALID_REQUEST);
        assert_eq!(port.events().len(), before, "no event may be sent");
    }

    /// 第二个客户端只能观察：取权得到 WRITER_LEASE_HELD，且旧租约不受影响。
    #[test]
    fn a_second_client_cannot_take_the_writer_lease() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        let error = coordinator
            .claim(&ClaimRequest {
                caller: other_caller(),
                machine,
                connection: 6,
                hold: true,
                expect_session: None,
                expect_generation: None,
                frame_seq,
            })
            .expect_err("held");
        assert_eq!(error.code(), codes::WRITER_LEASE_HELD);
        // 旧持有者仍是持有者。
        let lease = coordinator.lease(&caller().client_id).expect("lease");
        assert_eq!(lease.lease_id, outcome.lease.lease_id);
    }

    /// 同一客户端的另一个连接可以接过租约，旧连接因此立刻失去能力。
    #[test]
    fn the_same_client_can_hand_the_lease_to_a_new_connection() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port);
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let first = claim(&coordinator, machine, frame_seq, true);
        let second = coordinator
            .claim(&ClaimRequest {
                caller: caller(),
                machine,
                connection: 9,
                hold: true,
                expect_session: None,
                expect_generation: None,
                frame_seq,
            })
            .expect("hand over");
        assert_eq!(second.lease.lease_id, first.lease.lease_id);
        // 旧连接的释放不再影响当前租约。
        let released = coordinator.release_connection(5);
        assert!(released.released.is_none());
        assert!(coordinator.lease(&caller().client_id).is_some());
        // 新连接结束才释放。
        let released = coordinator.release_connection(9);
        assert!(released.released.is_some());
        assert!(coordinator.lease(&caller().client_id).is_none());
    }

    /// 旧帧输入被拒绝，并且写入权与按住的键一起被撤销。
    #[test]
    fn a_stale_frame_refuses_input_and_releases_the_lease() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        // 控制台自己捕获了新的一帧（例如桌面窗口也在观察）。
        port.advance_frame();
        let error = coordinator
            .input(&InputRequest {
                client_id: caller().client_id,
                machine,
                lease_token: Some(outcome.lease_token),
                command: ScreenCommand::Key {
                    session: 7,
                    frame_seq,
                    key: ScreenNamedKey::Return,
                },
            })
            .expect_err("stale");
        assert_eq!(error.code(), codes::SCREEN_STALE);
        assert!(coordinator.lease(&caller().client_id).is_none());
        assert!(port.events().iter().any(|event| event == "ai_release"));
    }

    /// 令牌不匹配时拒绝，且不动当前租约：旧实例猜不到、也抢不走。
    #[test]
    fn a_wrong_lease_token_is_refused_without_touching_the_lease() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port);
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        let error = coordinator
            .input(&InputRequest {
                client_id: caller().client_id,
                machine,
                lease_token: Some("0".repeat(64)),
                command: ScreenCommand::Key {
                    session: 7,
                    frame_seq,
                    key: ScreenNamedKey::Return,
                },
            })
            .expect_err("refused");
        assert_eq!(error.code(), codes::LEASE_TOKEN_INVALID);
        assert!(coordinator.lease(&caller().client_id).is_some());
        assert_eq!(
            coordinator
                .lease(&caller().client_id)
                .expect("lease")
                .lease_id,
            outcome.lease.lease_id
        );
    }

    /// 跨机器输入被拒绝，并先撤销旧目标：旧坐标不会跨机发送。
    #[test]
    fn input_on_another_machine_drops_the_old_lease() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        let error = coordinator
            .input(&InputRequest {
                client_id: caller().client_id,
                machine: MachineId::new_v4(),
                lease_token: Some(outcome.lease_token),
                command: ScreenCommand::Key {
                    session: 7,
                    frame_seq,
                    key: ScreenNamedKey::Return,
                },
            })
            .expect_err("refused");
        assert_eq!(error.code(), codes::WRITER_LEASE_REQUIRED);
        assert!(coordinator.lease(&caller().client_id).is_none());
        assert!(port.events().iter().any(|event| event == "ai_release"));
    }

    /// 同一帧可以连续发送多次输入（例如连续敲几个键、连击两下）：租约只在取权与
    /// 重新取权时重绑帧，每次输入只重新确认“画面还是那一张”。
    #[test]
    fn the_same_claim_allows_several_inputs() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        for _ in 0..3 {
            coordinator
                .input(&InputRequest {
                    client_id: caller().client_id,
                    machine,
                    lease_token: Some(outcome.lease_token.clone()),
                    command: ScreenCommand::Key {
                        session: 7,
                        frame_seq,
                        key: ScreenNamedKey::Return,
                    },
                })
                .expect("repeat input on the same frame");
        }
        // 租约仍绑定调用方当初那一帧，令牌不变。
        let lease = coordinator.lease(&caller().client_id).expect("lease");
        assert_eq!(lease.frame_seq, frame_seq);
        assert_eq!(
            port.events()
                .iter()
                .filter(|event| *event == "named_key")
                .count(),
            3
        );
    }

    /// 画面没变时，几秒前的坐标仍然有效：控制面在发送前重新采一帧，并把命令
    /// 重新绑定到新帧序号。这条用例锁住“AI 的推理时间不应等于按错键”。
    #[test]
    fn an_unchanged_screen_allows_input_after_the_freshness_window() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        port.backdate_frame(5_000);
        let receipt = coordinator
            .input(&InputRequest {
                client_id: caller().client_id,
                machine,
                lease_token: Some(outcome.lease_token),
                command: ScreenCommand::PointerClick {
                    session: 7,
                    frame_seq,
                    x: 3,
                    y: 2,
                    button: ScreenPointerButton::Left,
                },
            })
            .expect("input after a slow think");
        assert!(receipt.frame_seq > frame_seq, "命令必须重绑到新采的帧");
        assert!(port.events().iter().any(|event| event == "pointer_press"));
    }

    /// 用户接管后：观察仍可用，写入被拒绝并释放租约。
    #[test]
    fn user_takeover_stops_writes_but_not_observation() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        port.set_taken_over(true);
        let snapshot = coordinator
            .observe(machine, &caller().client_id)
            .expect("observe");
        assert!(snapshot.taken_over);
        assert!(snapshot.can_observe);
        assert!(!snapshot.can_send_input);
        // 观察已经让租约失效；此刻输入必须被拒绝。
        let error = coordinator
            .input(&InputRequest {
                client_id: caller().client_id,
                machine,
                lease_token: Some(outcome.lease_token),
                command: ScreenCommand::Key {
                    session: 7,
                    frame_seq,
                    key: ScreenNamedKey::Return,
                },
            })
            .expect_err("refused");
        assert_eq!(error.code(), codes::WRITER_LEASE_REQUIRED);
        assert!(port.events().iter().any(|event| event == "ai_release"));
    }

    /// 空闲超时由后台收割释放非持有型租约；持有型不受空闲时间影响。
    #[test]
    fn idle_leases_are_reaped_but_held_ones_are_not() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::with_lease_ttl(port.clone(), Duration::from_millis(0));
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let _outcome = claim(&coordinator, machine, frame_seq, false);
        std::thread::sleep(Duration::from_millis(5));
        assert!(coordinator.reap_expired().is_some());
        assert!(coordinator.lease(&caller().client_id).is_none());

        // 持有型：同一个 TTL 不会释放它。
        let frame_seq = capture(&coordinator, machine);
        let _held = claim(&coordinator, machine, frame_seq, true);
        std::thread::sleep(Duration::from_millis(5));
        assert!(coordinator.reap_expired().is_none());
        assert!(coordinator.lease(&caller().client_id).is_some());
    }

    /// 停止轮次：`release_every` 与 `release_client` 都能交回租约，并报告确认状态。
    #[test]
    fn stop_paths_release_the_lease_and_report_confirmation() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port);
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let _outcome = claim(&coordinator, machine, frame_seq, true);
        coordinator.begin_stop();
        let released = coordinator.release_every();
        let lease = released.released.expect("released");
        assert_eq!(lease.label, "codex");
        assert!(released.release_acknowledged);
        assert!(coordinator.lease(&caller().client_id).is_none());

        // 客户端级撤销只影响该客户端。
        let frame_seq = capture(&coordinator, machine);
        let _outcome = claim(&coordinator, machine, frame_seq, true);
        coordinator.begin_stop_client(&caller().client_id);
        assert!(
            coordinator
                .release_client(&other_caller().client_id)
                .released
                .is_none()
        );
        assert!(
            coordinator
                .release_client(&caller().client_id)
                .released
                .is_some()
        );
    }

    /// 门面拒绝时也撤销写入权并补一次释放：不让按住的键留在后台。
    #[test]
    fn a_refused_control_releases_keys_and_the_lease() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port.clone());
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        port.fail_next_control();
        let error = coordinator
            .input(&InputRequest {
                client_id: caller().client_id,
                machine,
                lease_token: Some(outcome.lease_token),
                command: ScreenCommand::Key {
                    session: 7,
                    frame_seq,
                    key: ScreenNamedKey::Return,
                },
            })
            .expect_err("refused");
        assert_eq!(
            error.code(),
            ServiceErrorCode::ConsoleInputRejected.as_str()
        );
        assert!(coordinator.lease(&caller().client_id).is_none());
        let events = port.events();
        assert!(events.iter().any(|event| event == "release_all"));
        assert!(events.iter().any(|event| event == "ai_release"));
    }

    /// 命令形状校验：滚轮、拖拽、组合键、字符集都在发送前拒绝。
    #[test]
    fn command_shapes_are_validated_before_sending() {
        let wheel = |notches| ScreenCommand::Scroll {
            session: 1,
            frame_seq: 1,
            notches,
        };
        assert!(wheel(1).validate().is_ok());
        assert!(wheel(-10).validate().is_ok());
        assert!(wheel(0).validate().is_err());
        assert!(wheel(11).validate().is_err());
        let drag = |from: (u32, u32), to: (u32, u32)| ScreenCommand::PointerDrag {
            session: 1,
            frame_seq: 1,
            from_x: from.0,
            from_y: from.1,
            to_x: to.0,
            to_y: to.1,
            button: ScreenPointerButton::Left,
        };
        assert!(drag((1, 1), (2, 2)).validate().is_ok());
        assert!(drag((1, 1), (1, 1)).validate().is_err());
        let combo = |modifiers: Vec<ScreenModifier>, key: ScreenStrokeKey| ScreenCommand::Hotkey {
            session: 1,
            frame_seq: 1,
            modifiers,
            key,
        };
        assert!(
            combo(vec![ScreenModifier::Meta], ScreenStrokeKey::Char(' '))
                .validate()
                .is_ok()
        );
        assert!(
            combo(Vec::new(), ScreenStrokeKey::Char('a'))
                .validate()
                .is_err()
        );
        assert!(
            combo(
                vec![ScreenModifier::Ctrl, ScreenModifier::Ctrl],
                ScreenStrokeKey::Char('a')
            )
            .validate()
            .is_err()
        );
        assert!(
            combo(vec![ScreenModifier::Meta], ScreenStrokeKey::Char('中'))
                .validate()
                .is_err(),
            "非 ASCII 必须留给了来宾文字通道"
        );
    }

    /// 参数解析不得默认：未知按钮/键/修饰键全部拒绝。
    #[test]
    fn parameter_parsing_never_defaults() {
        assert_eq!(
            ScreenPointerButton::parse("right"),
            Some(ScreenPointerButton::Right)
        );
        assert_eq!(ScreenPointerButton::parse("LEFT"), None);
        assert_eq!(ScreenNamedKey::parse("esc"), Some(ScreenNamedKey::Escape));
        assert_eq!(ScreenNamedKey::parse("f13"), None);
        assert_eq!(ScreenModifier::parse("Command"), Some(ScreenModifier::Meta));
        assert_eq!(ScreenModifier::parse("hyper"), None);
    }

    /// 用户通道的一句话只包含批准过的名称与空闲时间，不含令牌。
    #[test]
    fn holder_line_never_contains_the_token() {
        let port = SyntheticPort::new();
        let coordinator = ScreenCoordinator::new(port);
        let machine = MachineId::new_v4();
        let frame_seq = capture(&coordinator, machine);
        let outcome = claim(&coordinator, machine, frame_seq, true);
        let line = coordinator.holder_line().expect("holder");
        assert!(line.contains("codex"));
        assert!(line.contains(&outcome.lease.lease_id));
        assert!(
            !line.contains(&outcome.lease_token),
            "令牌不得进入用户可见文本"
        );
    }
}
