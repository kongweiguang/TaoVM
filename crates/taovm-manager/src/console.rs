// @author kongweiguang
//!
//! P10：把 P09 安装会话里的唯一 QMP 控制台接到应用契约。
//!
//! 这里不启动进程、不打开文件、不解析 PPM：`taovm-install` 的门面已经持有
//! 会话代次、最新帧与控制队列。Manager 只做三件事：
//! 1. 按机器找到活动安装会话，没有就返回带原因的 `ConsoleUnavailable`；
//! 2. 把应用层纯值命令映射成门面命令，并把结构化错误映射回稳定服务码；
//! 3. 把“停止任务”接到 P09 的取消令牌，绝不直接 quit 或按 PID 操作。
//!
//! 会话代次是硬边界：旧窗口/旧帧不能控制新阶段。关闭窗口只调用 `detach`，
//! 由门面停止观察并排一次释放，不会停止虚拟机。
//!
//! P10c：同一个控制台契约现在也可能由“正常运行会话”持有。路由顺序是
//! 安装会话优先（安装期间同一台机器不允许正常运行并行），否则查运行时会话。
//! 两者共用一个 QMP 会话与同一套帧/输入闸门；界面的区别只体现在阶段文案与
//! “停止任务”语义上。

use crate::ManagerBackend;
use crate::engine::WorkbenchEngine;
use crate::install::ActiveInstall;
use std::sync::Arc;
use std::time::Duration;
use taovm_application::{
    ConsoleAiInput, ConsoleControl, ConsoleControlResult, ConsoleErrorInfo, ConsoleFrame,
    ConsoleFrameInfo, ConsoleModifier, ConsoleNamedKey, ConsolePointerButton, ConsoleScreenshot,
    ConsoleSessionStatus, ConsoleStrokeKey, ServiceError, ServiceErrorCode,
};
use taovm_domain::MachineId;
use taovm_install::console::{
    AiInput as ConsoleAiCommand, ConsoleError, Control as ConsoleCommand,
    FrameId as ConsoleFrameId, FrameMarker, HubStatus, Modifier as ConsoleModifierKey,
    MouseButton as ConsoleMouseButton, NamedKey as ConsoleNamedKeyCode, StrokeKey as ConsoleStroke,
    ViewportPoint,
};

/// 控制请求等待上限。QMP 单命令超时是 5 s；留 3 s 给队列与文件写入，
/// 超过就按“可能已发送”返回，不能自动重放。
const CONTROL_TIMEOUT: Duration = Duration::from_secs(8);
/// 截图要落盘并 sync，给同一上限即可；它不是高频路径。
const SCREENSHOT_TIMEOUT: Duration = Duration::from_secs(10);
/// 文本输入等待上限。4000 字按当前 2 字/8ms 分组约 16s，另有 QMP 往返；
/// 普通控制仍 8s，长文本给 30s 有界上限，本地输入仍可在下一批前取消。
const TEXT_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

/// 按控制类型选择等待上限；文本是长任务，不能用普通 8s。
fn control_timeout(control: &ConsoleControl) -> Duration {
    match control {
        ConsoleControl::Screenshot => SCREENSHOT_TIMEOUT,
        ConsoleControl::Text { .. } | ConsoleControl::Ai(ConsoleAiInput::Text { .. }) => {
            TEXT_CONTROL_TIMEOUT
        }
        _ => CONTROL_TIMEOUT,
    }
}

impl ManagerBackend {
    /// 当前控制台归属：安装会话优先，否则是正常运行会话。
    ///
    /// 为什么安装优先：P09 安装/首次启动要求独占机器；同一台机器不应同时存在两
    /// 个控制台。若安装会话存在，它才是唯一权威（并持有 recovery 锁）。
    fn console_owner(&self, id: MachineId) -> Option<ConsoleOwner> {
        if let Some(active) = self.active_install(id) {
            return Some(ConsoleOwner::Install(active));
        }
        // Ubuntu 会话与 macOS 正常运行不会同时出现：前者只对 Linux 来宾生效。
        if let Some(console) = self.ubuntu_engine().console(id.as_uuid()) {
            return Some(ConsoleOwner::Ubuntu(console));
        }
        self.runtime_console(id).map(ConsoleOwner::Runtime)
    }

    /// 从正常运行引擎取控制台句柄；没有会话时返回 None（不创建 QMP）。
    fn runtime_console(&self, id: MachineId) -> Option<taovm_install::runtime::RunConsole> {
        self.runtime_engine().runtime().console(id.as_uuid())
    }

    /// 只读访问运行时引擎；控制台与引擎端口共用同一会话表。
    pub(crate) fn runtime_engine(&self) -> &Arc<WorkbenchEngine> {
        &self.runtime_engine
    }

    /// 工作台入口使用与取帧相同的会话归属，短锁内读取当前连接状态。
    pub(crate) fn has_live_console(&self, id: MachineId) -> bool {
        self.console_owner(id)
            .is_some_and(|owner| owner.hub().has_live_session())
    }

    /// 读取控制台状态。只读，不创建 QMP；没有活动会话时明确说明原因。
    pub(crate) fn console_status(
        &self,
        id: MachineId,
    ) -> Result<ConsoleSessionStatus, ServiceError> {
        let _ = self.service.get_machine(id)?;
        match self.console_owner(id) {
            Some(ConsoleOwner::Install(active)) => Ok(status_from_hub(
                id,
                &active.console.status(),
                ConsoleKind::Install,
            )),
            Some(ConsoleOwner::Runtime(console)) => Ok(status_from_hub(
                id,
                &console.hub.status(),
                ConsoleKind::Runtime,
            )),
            Some(ConsoleOwner::Ubuntu(console)) => Ok(status_from_hub(
                id,
                &console.hub.status(),
                ConsoleKind::Ubuntu,
            )),
            None => Ok(ConsoleSessionStatus::absent(
                id,
                "没有正在运行的控制台会话；安装阶段需等待 QEMU 启动，正常运行需先启动虚拟机",
            )),
        }
    }

    /// 等待一帧新画面。超时是“暂时没有新帧”，不是会话失败。
    pub(crate) fn console_frame(
        &self,
        id: MachineId,
        expected_session: u64,
        after_seq: u64,
        timeout_ms: u64,
    ) -> Result<Option<ConsoleFrame>, ServiceError> {
        let owner = self
            .console_owner(id)
            .ok_or_else(|| console_unavailable(id))?;
        let hub = owner.hub();
        hub.watch(expected_session).map_err(map_capture_error)?;
        let timeout = Duration::from_millis(timeout_ms.clamp(1, 5_000));
        match hub.wait_frame(expected_session, after_seq, timeout) {
            Ok(Some(frame)) => Ok(Some(ConsoleFrame {
                info: frame_info(&frame.marker),
                pixels: frame.pixels,
            })),
            Ok(None) => Ok(None),
            Err(error) => Err(map_capture_error(error)),
        }
    }

    /// 应用一条控制命令。门面在执行线程上再次校验代次与输入闸门。
    pub(crate) fn console_control(
        &self,
        id: MachineId,
        expected_session: u64,
        control: ConsoleControl,
    ) -> Result<ConsoleControlResult, ServiceError> {
        let owner = self
            .console_owner(id)
            .ok_or_else(|| console_unavailable(id))?;
        let hub = owner.hub();
        // 关闭窗口只停止观察；它不是停止虚拟机，也不进入 P09 取消路径。
        if matches!(control, ConsoleControl::Detach) {
            hub.detach(expected_session);
            return Ok(ConsoleControlResult {
                status: status_from_hub(id, &hub.status(), owner.kind()),
                ai_grant: 0,
                pointer_guest: None,
                typed_strokes: None,
                screenshot: None,
            });
        }
        let timeout = control_timeout(&control);
        let command = to_console_command(expected_session, control);
        let report = hub
            .submit(expected_session, command, timeout)
            .map_err(map_control_error)?;
        let status = status_from_hub(id, &hub.status(), owner.kind());
        Ok(ConsoleControlResult {
            status,
            // 取权时把世代号带回给控制面：它必须带着它才能释放这一次授权。
            ai_grant: report.ai_grant,
            pointer_guest: report
                .pointer
                .map(|pointer| (pointer.guest.x, pointer.guest.y)),
            typed_strokes: report.typed.map(|typed| typed.strokes),
            screenshot: report.screenshot.map(|receipt| ConsoleScreenshot {
                path: receipt.path.display().to_string(),
                bytes: receipt.bytes,
                frame: frame_info(&receipt.marker),
            }),
        })
    }

    /// 用户显式停止：安装会话走 P09 取消令牌；正常运行走机器页的关机入口。
    ///
    /// 为什么不在运行控制台里“停止任务”：桌面窗口的停止按钮语义是“中止安装
    /// 任务”，而正常运行的虚拟机没有任务可中止。直接停止会绕过应用层的代次、
    /// 租约与状态写回，因此这里明确要求回机器页操作。
    pub(crate) fn console_request_stop(
        &self,
        id: MachineId,
        expected_session: u64,
    ) -> Result<ConsoleSessionStatus, ServiceError> {
        let owner = self
            .console_owner(id)
            .ok_or_else(|| console_unavailable(id))?;
        let ConsoleOwner::Install(active) = owner else {
            return Err(ServiceError::new(
                ServiceErrorCode::ConsoleUnavailable,
                "正常运行的虚拟机没有可中止的安装任务",
            )
            .with_hint("回到虚拟机页面使用「关机」；桌面窗口不会停止虚拟机"));
        };
        let status = active.console.status();
        if status.session != expected_session {
            return Err(ServiceError::new(
                ServiceErrorCode::ConsoleUnavailable,
                format!(
                    "控制台会话已切换（当前 {}，请求 {expected_session}）",
                    status.session
                ),
            )
            .with_hint("刷新桌面窗口，新会话必须重新截图后才能输入"));
        }
        if !status.attached {
            // 介质制作阶段还没有 QMP，但安装任务仍持有取消令牌；窗口里的
            // “停止任务”仍应走同一 P09 路径，而不是要求用户回任务卡操作。
            active
                .console
                .note("当前阶段还没有 QMP 会话；停止任务仍会请求 P09 取消");
        }
        let cancel = active
            .cancel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .ok_or_else(|| {
                ServiceError::new(
                    ServiceErrorCode::ConsoleUnavailable,
                    "后台安装任务还没有登记停止入口",
                )
                .with_hint("等待任务开始后再停止；不要结束进程或关闭窗口来强行停止")
            })?;
        cancel.cancel();
        active.console.note_stop_requested();
        Ok(status_from_hub(
            id,
            &active.console.status(),
            ConsoleKind::Install,
        ))
    }
}

/// 控制台归属。
enum ConsoleOwner {
    Install(Arc<ActiveInstall>),
    Runtime(taovm_install::runtime::RunConsole),
    /// Ubuntu 试用/安装会话（P20c）。
    Ubuntu(taovm_install::ubuntu::UbuntuConsole),
}

impl ConsoleOwner {
    /// 控制台门面（三者共用同一个类型）。
    fn hub(&self) -> Arc<taovm_install::console::ConsoleHub> {
        match self {
            Self::Install(active) => active.console.clone(),
            Self::Runtime(console) => console.hub.clone(),
            Self::Ubuntu(console) => console.hub.clone(),
        }
    }

    /// 展示分类；只影响文案，不影响闸门。
    fn kind(&self) -> ConsoleKind {
        match self {
            Self::Install(_) => ConsoleKind::Install,
            Self::Runtime(_) => ConsoleKind::Runtime,
            Self::Ubuntu(_) => ConsoleKind::Ubuntu,
        }
    }
}

/// 控制台归属类别（文案用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsoleKind {
    Install,
    Runtime,
    Ubuntu,
}

/// 把门面状态映射成应用层状态。能力说明固定标注 QMP 单帧，未验证的一致性
/// 保持 `false`。
fn status_from_hub(
    machine_id: MachineId,
    status: &HubStatus,
    kind: ConsoleKind,
) -> ConsoleSessionStatus {
    let mut notes = status.notes.clone();
    let mut required = match kind {
        // Ubuntu 的入口与 macOS 不同：不展示恢复/首启或 PPM 实现细节，只说
        // 用户需要知道的“这是本次会话的画面、关窗口不会停会话”。
        ConsoleKind::Ubuntu => vec![
            "画面来自虚拟机的屏幕截图；与来宾实际显示是否完全一致尚未验证".to_owned(),
            "关闭窗口不会停止 Ubuntu 会话".to_owned(),
            "本机键鼠操作优先：窗口里的按键/点击会收回 AI 写入权".to_owned(),
        ],
        _ => vec![
            "画面来自 QMP screendump 单帧（PPM）；不是原生桌面采集，也不保证与托管 vGPU 画面一致"
                .to_owned(),
            "关闭桌面窗口不会停止虚拟机".to_owned(),
            "本机键鼠操作优先：AI 正在写入时，窗口里的一次按键/点击会立即收回 AI 写入权并释放它按住的键"
                .to_owned(),
        ],
    };
    required.push(match kind {
        ConsoleKind::Install => "停止任务才走 P09 的 QMP quit/Child 句柄停止与状态写回".to_owned(),
        ConsoleKind::Runtime => {
            "关机/暂停/重启请回虚拟机页面操作；它们由运行引擎按会话代次确认".to_owned()
        }
        ConsoleKind::Ubuntu => "停止/暂停本次 Ubuntu 会话请回虚拟机页面操作".to_owned(),
    });
    for note in required {
        if !notes.iter().any(|existing| existing == &note) {
            notes.push(note);
        }
    }
    ConsoleSessionStatus {
        machine_id,
        session: status.session,
        attached: status.attached,
        phase: status.phase.clone(),
        frame: status.frame.as_ref().map(frame_info),
        absolute_pointer: status.absolute_pointer,
        pointer_device: status.pointer_device.clone(),
        watching: status.watching,
        viewport: status.viewport,
        ai_viewport: status.ai_viewport,
        focus_owned: status.focus_owned,
        local_window: status.local_window,
        ai_authority: status.ai_authority,
        ai_grant: status.ai_grant,
        ai_write_allowed: status.ai_write_allowed,
        taken_over: status.taken_over,
        stop_requested: status.stop_requested,
        power_down_sent: status.power_down_sent,
        reset_sent: status.reset_sent,
        ended: status.ended.clone(),
        last_error: status.last_error.as_ref().map(|error| ConsoleErrorInfo {
            code: error.code.clone(),
            message: error.detail.clone(),
            ambiguous: error.ambiguous,
        }),
        notes,
        pixel_source: taovm_application::CONSOLE_PIXEL_SOURCE_QMP_SCREENDUMP.to_owned(),
        verified_guest_pixels: false,
    }
}

/// 门面帧标记 → 应用层帧标记。
fn frame_info(marker: &FrameMarker) -> ConsoleFrameInfo {
    ConsoleFrameInfo {
        schema: marker.schema,
        session: marker.session,
        seq: marker.seq,
        width: marker.width,
        height: marker.height,
        bytes: marker.bytes,
        checksum: marker.checksum,
        captured_unix_ms: marker.captured_unix_ms,
    }
}

/// 应用层纯值命令 → 门面命令。`frame_seq` 与会话分开，门面会用 `session+seq`
/// 校验；旧页码不能把旧坐标套到新会话。
fn to_console_command(session: u64, control: ConsoleControl) -> ConsoleCommand {
    let frame = |seq: u64| ConsoleFrameId { session, seq };
    match control {
        ConsoleControl::SetViewport { width, height } => {
            ConsoleCommand::SetViewport { width, height }
        }
        // AI 视口与窗口视口是两个字段：控制器设帧像素，窗口设逻辑像素，互不覆盖。
        ConsoleControl::SetAiViewport { width, height } => {
            ConsoleCommand::SetAiViewport { width, height }
        }
        ConsoleControl::FocusGained => ConsoleCommand::FocusGained,
        ConsoleControl::FocusLost => ConsoleCommand::FocusLost,
        ConsoleControl::Takeover => ConsoleCommand::Takeover,
        ConsoleControl::Resume => ConsoleCommand::Resume,
        ConsoleControl::AiClaim => ConsoleCommand::AiClaim,
        ConsoleControl::AiRelease { grant } => ConsoleCommand::AiRelease { grant },
        ConsoleControl::Ai(input) => ConsoleCommand::Ai(match input {
            ConsoleAiInput::PointerMove { frame_seq, x, y } => ConsoleAiCommand::PointerMove {
                frame: frame(frame_seq),
                at: ViewportPoint { x, y },
            },
            ConsoleAiInput::PointerPress {
                frame_seq,
                x,
                y,
                button,
            } => ConsoleAiCommand::PointerPress {
                frame: frame(frame_seq),
                at: ViewportPoint { x, y },
                button: mouse_button(button),
            },
            ConsoleAiInput::PointerRelease { button } => ConsoleAiCommand::PointerRelease {
                button: mouse_button(button),
            },
            ConsoleAiInput::Wheel { frame_seq, notches } => ConsoleAiCommand::Wheel {
                frame: frame(frame_seq),
                notches,
            },
            ConsoleAiInput::Text { frame_seq, text } => ConsoleAiCommand::Text {
                frame: frame(frame_seq),
                text,
            },
            ConsoleAiInput::NamedKey { frame_seq, key } => ConsoleAiCommand::NamedKey {
                frame: frame(frame_seq),
                key: named_key(key),
            },
            ConsoleAiInput::Combo {
                frame_seq,
                modifiers,
                key,
            } => ConsoleAiCommand::Combo {
                frame: frame(frame_seq),
                modifiers: modifiers.into_iter().map(modifier).collect(),
                key: stroke_key(key),
            },
        }),
        ConsoleControl::PointerMove { frame_seq, x, y } => ConsoleCommand::PointerMove {
            frame: frame(frame_seq),
            at: ViewportPoint { x, y },
        },
        ConsoleControl::PointerPress {
            frame_seq,
            x,
            y,
            button,
        } => ConsoleCommand::PointerPress {
            frame: frame(frame_seq),
            at: ViewportPoint { x, y },
            button: mouse_button(button),
        },
        ConsoleControl::PointerRelease { button } => ConsoleCommand::PointerRelease {
            button: mouse_button(button),
        },
        ConsoleControl::Wheel { frame_seq, notches } => ConsoleCommand::Wheel {
            frame: frame(frame_seq),
            notches,
        },
        ConsoleControl::Text { frame_seq, text } => ConsoleCommand::Text {
            frame: frame(frame_seq),
            text,
        },
        ConsoleControl::NamedKey { frame_seq, key } => ConsoleCommand::NamedKey {
            frame: frame(frame_seq),
            key: named_key(key),
        },
        ConsoleControl::Combo {
            frame_seq,
            modifiers,
            key,
        } => ConsoleCommand::Combo {
            frame: frame(frame_seq),
            modifiers: modifiers.into_iter().map(modifier).collect(),
            key: stroke_key(key),
        },
        ConsoleControl::ReleaseAll => ConsoleCommand::ReleaseAll,
        ConsoleControl::Screenshot => ConsoleCommand::Screenshot,
        ConsoleControl::PowerDown => ConsoleCommand::PowerDown,
        ConsoleControl::Reset => ConsoleCommand::Reset,
        // Detach 在 Manager 里提前处理；这里保留一个安全停止动作，不能落到
        // `quit`/取消令牌路径。
        ConsoleControl::Detach => ConsoleCommand::ReleaseAll,
    }
}

fn mouse_button(button: ConsolePointerButton) -> ConsoleMouseButton {
    match button {
        ConsolePointerButton::Left => ConsoleMouseButton::Left,
        ConsolePointerButton::Middle => ConsoleMouseButton::Middle,
        ConsolePointerButton::Right => ConsoleMouseButton::Right,
    }
}

fn modifier(modifier: ConsoleModifier) -> ConsoleModifierKey {
    match modifier {
        ConsoleModifier::Ctrl => ConsoleModifierKey::Ctrl,
        ConsoleModifier::Alt => ConsoleModifierKey::Alt,
        ConsoleModifier::Shift => ConsoleModifierKey::Shift,
        ConsoleModifier::Meta => ConsoleModifierKey::Meta,
    }
}

fn named_key(key: ConsoleNamedKey) -> ConsoleNamedKeyCode {
    match key {
        ConsoleNamedKey::Return => ConsoleNamedKeyCode::Return,
        ConsoleNamedKey::Escape => ConsoleNamedKeyCode::Escape,
        ConsoleNamedKey::Tab => ConsoleNamedKeyCode::Tab,
        ConsoleNamedKey::Backspace => ConsoleNamedKeyCode::Backspace,
        ConsoleNamedKey::ArrowUp => ConsoleNamedKeyCode::ArrowUp,
        ConsoleNamedKey::ArrowDown => ConsoleNamedKeyCode::ArrowDown,
        ConsoleNamedKey::ArrowLeft => ConsoleNamedKeyCode::ArrowLeft,
        ConsoleNamedKey::ArrowRight => ConsoleNamedKeyCode::ArrowRight,
    }
}

fn stroke_key(key: ConsoleStrokeKey) -> ConsoleStroke {
    match key {
        ConsoleStrokeKey::Char(ch) => ConsoleStroke::Char(ch),
        ConsoleStrokeKey::Named(key) => ConsoleStroke::Named(named_key(key)),
    }
}

/// 没有活动会话时的统一拒绝；重试需要先开始安装或启动虚拟机。
fn console_unavailable(id: MachineId) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::ConsoleUnavailable,
        format!("虚拟机 {id} 没有正在运行的 QMP 控制台"),
    )
    .with_hint("安装阶段等待 QEMU 启动；正常运行先启动虚拟机，不要并发启动第二个进程")
}

/// 取帧失败：通道/帧错误可显式重试；会话过期/结束必须先刷新状态。
fn map_capture_error(error: ConsoleError) -> ServiceError {
    let code = error.code();
    let unavailable = matches!(
        code,
        "console_not_attached" | "console_stale_session" | "console_ended" | "session_bind"
    );
    let (service_code, hint, retryable) = if unavailable {
        (
            ServiceErrorCode::ConsoleUnavailable,
            "刷新桌面窗口并按当前会话重新连接；旧帧不能用于输入",
            false,
        )
    } else {
        (
            ServiceErrorCode::ConsoleCaptureFailed,
            "可重新取帧；若引擎不支持 screendump，窗口会显示原因而不是伪造画面",
            true,
        )
    };
    ServiceError::new(service_code, format!("{code}: {error}"))
        .with_hint(hint)
        .retryable(retryable)
}

/// 控制失败：闸门拒绝/引擎拒绝不应自动重放；通道断开归为会话不可用。
fn map_control_error(error: ConsoleError) -> ServiceError {
    let code = error.code();
    let (service_code, hint, retryable) = match code {
        "console_not_attached"
        | "console_stale_session"
        | "console_ended"
        | "session_bind"
        | "qmp_not_sent"
        | "qmp_transport"
        | "qmp_malformed" => (
            ServiceErrorCode::ConsoleUnavailable,
            "刷新桌面窗口并按当前会话重新连接；旧坐标不会重放",
            false,
        ),
        "console_busy" => (
            ServiceErrorCode::ConsoleInputRejected,
            "输入可能已发送但未确认；不要自动重试，重新截图后再操作",
            false,
        ),
        "input_engine_rejected" | "qmp_command_rejected" => (
            ServiceErrorCode::ConsoleInputRejected,
            "引擎拒绝了输入；检查当前阶段是否提供键盘/绝对指针设备",
            false,
        ),
        _ => (
            ServiceErrorCode::ConsoleInputRejected,
            "输入被闸门拒绝；重新截图并确认窗口焦点后再操作",
            false,
        ),
    };
    ServiceError::new(service_code, format!("{code}: {error}"))
        .with_hint(hint)
        .retryable(retryable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_install::console::{FrameMarker, HubFail};

    /// 帧标记的会话/序号必须原样映射，界面不能用旧帧套新会话。
    #[test]
    fn frame_mapping_keeps_session_and_sequence() {
        let marker = FrameMarker {
            schema: 1,
            session: 9,
            seq: 4,
            width: 1280,
            height: 800,
            captured_unix_ms: 1,
            bytes: 1280 * 800 * 3,
            checksum: 7,
        };
        let info = frame_info(&marker);
        assert_eq!((info.session, info.seq), (9, 4));
        assert_eq!((info.width, info.height), (1280, 800));
    }

    /// 能力声明必须保留 QMP 单帧来源与“未验证真实桌面”。
    #[test]
    fn status_never_claims_real_guest_pixels() {
        let status = HubStatus {
            session: 2,
            attached: true,
            phase: "设置助理".to_owned(),
            frame: None,
            absolute_pointer: false,
            pointer_device: None,
            watching: true,
            viewport: None,
            ai_viewport: None,
            focus_owned: true,
            local_window: true,
            ai_authority: false,
            ai_grant: 0,
            ai_write_allowed: false,
            taken_over: false,
            stop_requested: false,
            power_down_sent: false,
            reset_sent: false,
            ended: None,
            last_error: None,
            notes: vec![],
        };
        let mapped = status_from_hub(MachineId::new_v4(), &status, ConsoleKind::Install);
        assert_eq!(
            mapped.pixel_source,
            taovm_application::CONSOLE_PIXEL_SOURCE_QMP_SCREENDUMP
        );
        assert!(!mapped.verified_guest_pixels);
        assert!(
            mapped
                .notes
                .iter()
                .any(|note| note.contains("QMP screendump")),
            "notes must name the actual pixel source: {:?}",
            mapped.notes
        );
        assert!(
            mapped
                .notes
                .iter()
                .any(|note| note.contains("关闭桌面窗口不会停止虚拟机")),
            "notes must state the close/window boundary: {:?}",
            mapped.notes
        );
        assert!(
            mapped
                .notes
                .iter()
                .any(|note| note.contains("本机键鼠操作优先")),
            "notes must state the local-priority rule: {:?}",
            mapped.notes
        );
    }

    /// 控制命令必须把当前会话写进 FrameId，而不是依赖界面序号。
    #[test]
    fn control_mapping_binds_the_session_generation() {
        let command = to_console_command(
            7,
            ConsoleControl::PointerMove {
                frame_seq: 3,
                x: 10.0,
                y: 20.0,
            },
        );
        match command {
            ConsoleCommand::PointerMove { frame, at } => {
                assert_eq!(frame.session, 7);
                assert_eq!(frame.seq, 3);
                assert_eq!((at.x, at.y), (10.0, 20.0));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    /// 会话过期是“不可用”，输入超时是“可能已发送”；二者都不能自动重放。
    /// 文本有独立有界等待上限，普通控制仍 8s，截图仍 10s。
    #[test]
    fn text_controls_get_bounded_long_timeout() {
        let ai_text = ConsoleControl::Ai(ConsoleAiInput::Text {
            frame_seq: 1,
            text: "x".to_owned(),
        });
        let local_text = ConsoleControl::Text {
            frame_seq: 1,
            text: "x".to_owned(),
        };
        assert_eq!(control_timeout(&ai_text), TEXT_CONTROL_TIMEOUT);
        assert_eq!(control_timeout(&local_text), TEXT_CONTROL_TIMEOUT);
        assert_eq!(
            control_timeout(&ConsoleControl::Screenshot),
            SCREENSHOT_TIMEOUT
        );
        assert_eq!(
            control_timeout(&ConsoleControl::SetViewport {
                width: 1.0,
                height: 1.0
            }),
            CONTROL_TIMEOUT
        );
        assert!(TEXT_CONTROL_TIMEOUT > CONTROL_TIMEOUT);
    }

    #[test]
    fn error_mapping_separates_unavailable_from_ambiguous_input() {
        let stale = map_capture_error(ConsoleError::hub(HubFail::StaleSession, "old generation"));
        assert_eq!(stale.code(), ServiceErrorCode::ConsoleUnavailable);
        assert!(!stale.is_retryable());

        let busy = map_control_error(ConsoleError::hub(
            HubFail::Busy,
            "no acknowledgement; may have been sent",
        ));
        assert_eq!(busy.code(), ServiceErrorCode::ConsoleInputRejected);
        assert!(!busy.is_retryable());
        assert!(busy.message().contains("console_busy"));
    }
}
