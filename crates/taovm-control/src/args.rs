// @author kongweiguang

//! Request payloads shared by the CLI and the MCP server.
//!
//! The same struct is serialized by the CLI and deserialized by the manager, and
//! it also defines the MCP tool input schema. That is deliberate: a field cannot
//! be accepted on one surface and silently dropped on the other, and
//! `deny_unknown_fields` turns a misspelled field into an explicit error instead
//! of an ignored argument.
//!
//! Fields that would need a separate user confirmation (shared folders, firmware
//! selection, disk replacement) are absent from these types. The refusal is
//! structural: there is nothing to send, so there is nothing to bypass.

use serde::{Deserialize, Serialize};

/// Reference to one machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmRefArgs {
    pub vm_id: String,
}

/// Create a machine configuration. No install task is created and nothing runs.
///
/// `guest_arch` defaults to the first-class architecture of the family (x86_64
/// for Windows/Linux, ARM64 for macOS). The domain still validates the pair, so a
/// macOS/x86_64 request is refused there rather than silently adjusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVmArgs {
    pub name: String,
    pub guest_family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u64>,
}

/// Edit immediate or next-start fields. At least one field must be present.
///
/// `expected_revision` is the compare-and-swap guard: when omitted the manager
/// reads the current revision first, which still goes through the same use case
/// and can fail with `STALE_REVISION` if another writer gets there first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateVmArgs {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u64>,
}

impl UpdateVmArgs {
    /// Whether the caller actually asked for a change. An empty edit is refused
    /// instead of being recorded as a successful no-op.
    pub fn has_change(&self) -> bool {
        self.name.is_some()
            || self.description.is_some()
            || self.cpu_count.is_some()
            || self.memory_mib.is_some()
            || self.disk_gib.is_some()
    }
}

/// Start one saved machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartVmArgs {
    pub vm_id: String,
    /// Revision the caller believes is current. Omitted means "read it now"; the
    /// use case still rejects a concurrent edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// Stop one machine. The generation pins the exact session; a stale caller must
/// not stop a later boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopVmArgs {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
}

/// Reboot a machine inside its existing controlled session.
///
/// 为什么不用 `StopVmArgs` 的停止/启动语义：重启必须是同一进程/代次的来宾内复位，
/// 不是两段可独立失败的 stop+start。`expected_generation` 只做可选代次守卫；
/// 真正的运行态与受控会话证明由共享应用用例复查，旧代次或未确认会话不会触达引擎。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartVmArgs {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
}

/// List tasks, optionally only one machine's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskListArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_id: Option<String>,
}

/// One task inside one machine. Task ids are machine-scoped, so both are required
/// and there is no global task lookup that could confuse two machines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRefArgs {
    pub vm_id: String,
    pub task_id: String,
}

/// Request cancellation of one task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCancelArgs {
    pub vm_id: String,
    pub task_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// 读取机器控制台状态。只读：不创建 QMP，不改变任何观察/写入状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenStateArgs {
    pub vm_id: String,
}

/// 取一帧新画面。
///
/// `after_frame` 省略时管理器用当前状态的帧序号作为下界，所以“不传参数”就是
/// “给我一张比现在更新的图”，不会反复返回同一张越来越旧的缓存帧。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenCaptureArgs {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_session: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_frame: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// 取原图中的一个矩形区域。
///
/// `x`/`y`/`width`/`height` 都使用原图像素坐标、原点在左上角；区域必须完整落在
/// 原图内，越界或坐标相加溢出由控制面明确拒绝，不裁切也不缩放。会话、帧下界、
/// 时限与权限沿用 `screen_capture`，因此两个接口共享同一帧标记与取帧限流。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenRegionArgs {
    pub vm_id: String,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_session: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_frame: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// 取得唯一键鼠写入权。
///
/// `frame_seq` 必填：没有哪张具体画面就不能算“要操作这个屏幕”。`hold=true` 把
/// 本次连接当作租约的存活信号（MCP 用），`false`/省略则是空闲超时型租约
/// （CLI 的一次性操作）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputClaimArgs {
    pub vm_id: String,
    pub frame_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_session: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<bool>,
}

/// 主动交回键鼠写入权。没有持有写入权时返回“没有可撤销的租约”，不算失败。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputReleaseArgs {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
}

/// 六个键鼠操作共用的请求形状。
///
/// 为什么用一个结构而不是六份：字段集完全重叠（只是每个操作只使用其中一部分），
/// 共享形状能让 CLI 与 MCP 用同一个解码器和同一个错误文本。代价是必须显式检查
/// “这个操作不允许那个字段“——`reject_foreign_fields` 就是那道门，防止一个
/// 错拼的 `notches` 被静默忽略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenInputArgs {
    pub vm_id: String,
    /// `input_claim` 发放的一次性能力。配对标识本身不能代替它。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    /// 目标控制台会话代次。
    pub session: u64,
    /// 目标帧序号（必须与当前帧一致）。
    pub frame_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_x: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_y: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_x: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_y: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notches: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modifiers: Option<Vec<String>>,
}

/// 每种键鼠操作允许出现的字段。用于拒绝“看起来这个操作支持那个参数”的请求。
///
/// 返回被拒绝的字段名，调用方把它写进 `INVALID_REQUEST`，而不是默默丢掉。
pub fn foreign_input_fields(op: crate::ControlOp, args: &ScreenInputArgs) -> Vec<&'static str> {
    use crate::ControlOp as Op;
    let mut foreign = Vec::new();
    let mut check = |present: bool, allowed: bool, name: &'static str| {
        if present && !allowed {
            foreign.push(name);
        }
    };
    let pointer = matches!(op, Op::MouseMove | Op::MouseClick);
    let drag = matches!(op, Op::MouseDrag);
    check(args.x.is_some(), pointer, "x");
    check(args.y.is_some(), pointer, "y");
    check(args.from_x.is_some(), drag, "from_x");
    check(args.from_y.is_some(), drag, "from_y");
    check(args.to_x.is_some(), drag, "to_x");
    check(args.to_y.is_some(), drag, "to_y");
    check(args.button.is_some(), pointer || drag, "button");
    check(args.notches.is_some(), matches!(op, Op::Scroll), "notches");
    check(
        args.key.is_some(),
        matches!(op, Op::KeyPress | Op::Hotkey),
        "key",
    );
    check(
        args.modifiers.is_some(),
        matches!(op, Op::Hotkey),
        "modifiers",
    );
    foreign
}

/// 受理一个停机一致性快照的复制任务。
///
/// 克隆有独立的 `vm_clone` 形状（必须带快照标识与确认），不会借用本结构。
/// `retry_of` 只能指向**未完成**条目：适配器先确认该目录没有清单，再由清单的
/// `create_new` 保证已发布的快照永远不会被覆盖。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCreateArgs {
    pub vm_id: String,
    /// 名称；留空表示由管理器按已有条目数生成默认名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// 重试一个未完成快照的标识（snapshot_list 输出）；已完成的条目会被拒绝。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_of: Option<String>,
}

/// 从已核验快照克隆成新机器。
///
/// `confirm` 必须为 `true`：克隆会写入一张新的整盘副本并创建新 UUID；控制客户端
/// 不能把“发一个请求”当成用户已确认磁盘占用。原机/原快照永远只读。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloneVmArgs {
    /// 快照所属的原虚拟机。
    pub vm_id: String,
    /// 要克隆的快照标识（snapshot_list 输出）。
    pub snapshot_id: String,
    /// 新机器名称；省略时按“<原名称> 副本”自动生成唯一名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// 用户已确认目标与磁盘影响；必须显式为 true。
    pub confirm: bool,
}

/// 取消本进程内由控制入口受理的快照任务。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCancelArgs {
    pub vm_id: String,
}

/// 列出应用目录、两个启动分组和代理窗口概况。只读：不启动应用、不采集画面。
///
/// `refresh` 只刷新本地目录缓存（一次有界的适配器读取），不改变来宾状态、布局或
/// 窗口；它不是“打开应用”的开关。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppListArgs {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<bool>,
}

/// 启动或复用应用。`mode` 省略时是快速启动（只在来宾桌面里激活）。
///
/// `expect_generation` 是代次守卫：旧代次必须被拒绝，不能把窗口路由进重启后的
/// 来宾。`wait_ms` 只影响等不等工作台确认展示，不改变是否启动。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppLaunchArgs {
    pub vm_id: String,
    pub bundle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

/// 为已运行的应用附着宿主独立窗口。打开方式固定为单独窗口，调用方不能改。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppAttachArgs {
    pub vm_id: String,
    pub bundle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

/// 列出一个虚拟机的代理窗口与它们的展示状态。只读。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowListArgs {
    pub vm_id: String,
}

/// 聚焦一个已存在的代理窗口。`window_key` 来自 `window_list`，不给名字或索引。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowFocusArgs {
    pub vm_id: String,
    pub window_key: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

/// 来宾命令/终端创建的参数。
///
/// 请求是结构化的：程序与参数分开，不接受整行命令；`env` 只带变量**名**，
/// 值不上线。`wait_ms` 只是“最多等多久看执行结果”，等待到期仍只表示已受理。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestExecArgs {
    /// 目标虚拟机。
    pub vm_id: String,
    /// 程序名或绝对路径（必须在宿主允许列表内）。
    pub program: String,
    /// 逐项参数，不做 shell 展开。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    /// 绝对工作目录。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// 只传名字的来宾环境变量。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<String>>,
    /// 超时毫秒数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// 输出字节上限。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u64>,
    /// 展示与审计标签（进入审计前会脱敏）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// 幂等键（UUID）；相同键与相同请求只返回同一终端。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// 最多等待执行结果多少毫秒（0 = 只受理）；到期仍是“已受理”。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

/// 开启/关闭 macOS 远程登录的参数。
///
/// 只接受目标虚拟机与期望持久性；没有 host/port/command/password 字段，
/// 因此不能把这组工具扩成任意宿主地址探测或任意命令执行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteLoginArgs {
    /// 目标虚拟机。
    pub vm_id: String,
    /// `persistent`（默认，重启后仍生效）或 `temporary`（仅本次启动）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence: Option<String>,
}

/// 向自己创建的终端写入 stdin。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalWriteArgs {
    /// 目标虚拟机。
    pub vm_id: String,
    /// 终端标识（terminal_create 返回）。
    pub terminal: String,
    /// UTF-8 文本，单次上限 8 KiB。
    pub data: String,
}

/// 读取终端：给 `terminal` 读该终端的输出与状态；省略时列出终端与最近审计。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalReadArgs {
    /// 目标虚拟机。
    pub vm_id: String,
    /// 终端标识；省略时返回终端列表与审计。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
    /// 从该序号之后开始读（默认 0，即从最新保留的起点开始）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_seq: Option<u64>,
    /// 本次最多返回几个分块（默认 1，最大 2）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_chunks: Option<u32>,
}

/// 关闭/取消终端。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalCloseArgs {
    /// 目标虚拟机。
    pub vm_id: String,
    /// 终端标识。
    pub terminal: String,
}

/// 列出来宾显式授权根内的目录一层（只读）。
///
/// `root` 是来宾 Tools 配置里的短标识，不是宿主路径；`path` 是根内相对目录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileListArgs {
    pub vm_id: String,
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// 读取来宾受控根内文件的有界分块（只读）。
///
/// 输入只有根标识与相对路径；`max_bytes` 上限由规则层固定为 16 KiB。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileReadArgs {
    pub vm_id: String,
    pub root: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// 一次性原子写入来宾受控根内一个小文件。
///
/// `data_base64` 是有界分块（编码前≤16 KiB）；结构里没有宿主路径字段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileWriteArgs {
    pub vm_id: String,
    pub root: String,
    pub path: String,
    pub data_base64: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// 上传一个来宾文件分块；首块省略 `upload_id` 时由管理器分配。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileUploadArgs {
    pub vm_id: String,
    pub root: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    pub data_base64: String,
    /// 是否结束并提交；省略时首块（无 upload_id）自动提交，续块由调用方显式指定。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish: Option<bool>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// 下载来宾受控根内文件的有界分块（只读）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileDownloadArgs {
    pub vm_id: String,
    pub root: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// 同一来宾授权根内移动文件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMoveArgs {
    pub vm_id: String,
    pub root: String,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Decode an operation argument object, mapping serde's message to the documented
/// `INVALID_REQUEST` code.
///
/// Used by the manager for every request, so a malformed payload from any client
/// produces the same error text and never reaches a use case with defaults.
pub fn decode<T>(args: serde_json::Value) -> Result<T, crate::ControlError>
where
    T: serde::de::DeserializeOwned,
{
    let args = match args {
        serde_json::Value::Null => serde_json::Value::Object(Default::default()),
        other => other,
    };
    serde_json::from_value(args).map_err(|error| {
        crate::ControlError::invalid(format!("请求参数不正确：{error}"))
            .with_hint("字段名与类型必须与控制接口文档一致；多余的字段会被拒绝")
    })
}

/// Encode arguments for a request. `Null` is kept for operations without fields
/// so the wire stays small and the manager can treat both forms the same way.
pub fn encode<T>(args: &T) -> serde_json::Value
where
    T: Serialize,
{
    serde_json::to_value(args).unwrap_or(serde_json::Value::Null)
}

/// Reject any payload for an operation that takes no fields.
///
/// Without this, an accidental `vm_list` with `{"include_secret": true}` would be
/// silently ignored, which trains callers to believe an argument was honoured.
pub fn decode_empty(args: serde_json::Value) -> Result<(), crate::ControlError> {
    match args {
        serde_json::Value::Null => Ok(()),
        serde_json::Value::Object(map) if map.is_empty() => Ok(()),
        _ => Err(crate::ControlError::invalid(
            "该操作不接受参数；字段会被拒绝而不是忽略",
        )),
    }
}
