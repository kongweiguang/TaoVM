<!-- @author kongweiguang -->

# QMP 桌面控制台接入

本文面向后续 CLI/MCP/独立应用接入方，说明如何复用安装阶段或正常运行会话的唯一 QMP 会话观察画面、发送键鼠与停止安装任务。示例是接口形状，不是实测调用记录；像素来源与真实验证范围见 `../business/QMP桌面控制台.md`。

## 1. 双方职责

| 方 | 职责 |
|---|---|
| `taovm-install::RealMachineDriver` | 拥有 QEMU 子进程与 `-qmp stdio`；提供唯一 `Channel`；停止只按 `Child` 句柄 |
| `taovm-console::ConsoleCore` | 解析 PPM、保留最新帧、视口换算、键鼠事件、输入闸门、截图 |
| `taovm-console::ConsoleHub` | 界面与监督线程之间的有界队列、最新帧、会话代次、detach/停止标记、外部监督唤醒钩子与调度提示 |
| `taovm-manager` | 按机器找活动安装会话或正常运行会话；映射应用层纯值命令与稳定错误码；安装停止走 P09 取消令牌 |
| 接入方（UI/CLI/MCP） | 只调用应用契约；不接触 QMP、进程、磁盘路径或像素文件 |

前置条件（满足其一）：

- 安装阶段：机器已有 P09 恢复目录并开始 `run_restore_install`，QEMU 已 spawn 且 QMP 握手成功。
- 运行阶段：机器已通过正常运行引擎启动（`Ready` 证据完整、运行时/介质门禁通过）。

路由顺序是安装会话优先（安装期间同一台机器不允许正常运行并行），否则查运行时会话。没有活动会话时接口返回 `TAOVM_APP_CONSOLE_UNAVAILABLE`，不会启动进程。

macOS 的首次启动、设置助理与正常运行固定使用 Reims 主显示头（`device=gfx, head=0`）。恢复阶段使用默认 VGA。精确选择器的错误由取帧接口返回，并可通过状态的 `last_error` 查询。下次采集继续请求 Reims 主显示头，接入方无需选择设备。

## 2. 应用契约

`WorkbenchBackend` 新增四个方法：

```rust
fn console_status(&self, id: MachineId) -> Result<ConsoleSessionStatus, ServiceError>;

fn console_frame(
    &self,
    id: MachineId,
    expected_session: u64,
    after_seq: u64,
    timeout_ms: u64,
) -> Result<Option<ConsoleFrame>, ServiceError>;

fn console_control(
    &self,
    id: MachineId,
    expected_session: u64,
    control: ConsoleControl,
) -> Result<ConsoleControlResult, ServiceError>;

fn console_request_stop(
    &self,
    id: MachineId,
    expected_session: u64,
) -> Result<ConsoleSessionStatus, ServiceError>;
```

### 2.1 状态

`ConsoleSessionStatus` 关键字段：

| 字段 | 语义 |
|---|---|
| `session` | 会话代次；0 表示没有会话。代次在进程内单调，重新开始任务也不会复用旧值；所有取帧/控制/停止都必须带当前值 |
| `attached` | 当前是否绑定唯一 QMP；不代表“桌面已就绪” |
| `phase` | 恢复/首次启动/设置助理/已就绪；只用于显示 |
| `frame` | 最新帧标记；没有帧时为空 |
| `absolute_pointer` / `pointer_device` | `query-mice` 数组中唯一当前设备的绝对定位能力与名称。相对设备保留名称，查不到当前设备时名称为空。`absolute_pointer=false` 时仍可键入 |
| `watching` | 是否有窗口在观察；关闭窗口后为 false，但虚拟机仍在运行 |
| `focus_owned` / `taken_over` | 本机画布焦点与 AI 接管状态。只有活动窗口的画布可通告本地焦点，画布失焦后停止本地输入并释放本地键鼠 |
| `stop_requested` | 是否已请求停止安装任务 |
| `power_down_sent` / `reset_sent` | 是否已发送正常关机/复位请求 |
| `ended` | 会话结束原因（阶段切换/进程退出/通道断开） |
| `last_error` | 最近一次结构化错误 |
| `pixel_source` | 当前固定为 `qmp_screendump_ppm` |
| `verified_guest_pixels` | 当前恒为 false；不得写成真实 vGPU 桌面已验收 |

`can_send_input()` 在 `attached && frame.is_some() && focus_owned` 时为真。AI 写入权单独校验。

### 2.2 取帧

- 必须在后台执行器调用，超时 `timeout_ms` 被限制在 1–5000 ms。
- 观察者持续调用时，空闲/基线采集间隔为 `CAPTURE_INTERVAL=200 ms`；`console_control` 成功提交来宾输入（本地或 AI 的指针、按键、组合键、滚轮、文本）后，门面合并一次有界提前刷新，最小间隔 `INTERACTIVE_CAPTURE_INTERVAL=50 ms`，并保留 `INPUT_REFRESH_GRACE=16 ms` 短合并窗口（以首个输入完成时刻为锚点，后续输入不推迟到期）：需同时满足距上次采集至少 50 ms 与距首个输入至少 16 ms，两者取较晚者；刷新挂起期间即使持续有观察取帧请求，基线期限也不会越过该窗口提前采集。窗口内的连续同帧控制先落地，避免新帧立即重绑导致紧随其后的 `frame_seq` 旧帧输入被拒；连续输入只保留一个待刷新标记，最多约 20 次/秒，不按输入条数无限 `screendump`；视口、焦点、接管、授权、截图、`ReleaseAll` 和关机/复位不触发提前刷新（`PointerRelease` 属于指针输入，会合并刷新），空闲/后台与无观察请求不增加采集负载。
- 采集与控制共用唯一执行线程并在同一状态锁内串行，一次只允许一个 `screendump` 在途；待处理控制队列未清空时先执行输入、不采集，避免新帧重绑导致引用旧帧的排队输入被拒绝。控制耗时较长时，post-control 采集时间戳按调用方入口时间加本次 `serve` 已耗真实时间推进，避免慢控制后突破 50 ms/200 ms 限速。关窗 `detach`、切会话或断线会取消待执行的提前刷新；在途取帧在 QMP 返回后的安全边界拒绝结果，最终取消检查+入预算/绑帧在短提交锁内与 detach/end 标记串行（不覆盖 QMP/读盘，关窗不等慢取帧），清理完成或新会话后可恢复采集。新的 `watch`/`wait_frame` 观察请求即使期限在未来也会唤醒外部监督线程重算睡眠期限。接入方仍只按 `after_seq` 取最新帧，不需要新接口。
- 返回 `Ok(None)` 表示“在时限内没有新帧”，不是会话成功或失败；可稍后重试。
- 返回 `Ok(Some(frame))` 时，`frame.info.session` 必须等于 `expected_session`，`seq` 大于 `after_seq`。
- 像素只保留最新一份（`Arc<[u8]>` RGB24）；接入方渲染完旧帧必须丢弃。不得把帧序列化成 JSON 视频流。
- 上述 50 ms 是调度目标，不是实测延迟承诺；真实 QMP 往返、来宾渲染与窗口呈现仍需实机验收。门面只保证自身调度：调用方必须以不超过刷新时限的周期调用 `serve`，用 `wait_for_work` 等待，或像当前运行时/Ubuntu 监督循环那样注册只做条件变量通知的唤醒钩子并用 `wait_timeout_hint` 合并等待；空闲时只阻塞一次，不能忙轮询或另起采集线程。进程自行退出仍由调用方有界轮询检测。

```json
{
  "schema": 1,
  "session": 3,
  "seq": 17,
  "width": 1280,
  "height": 800,
  "bytes": 3072000,
  "checksum": 123456789,
  "captured_unix_ms": 1760000000000
}
```

### 2.3 控制

`ConsoleControl` 是纯值枚举：

| 命令 | 说明 |
|---|---|
| `SetViewport { width, height }` | 指针坐标的视口；与 `Point` 使用同一单位 |
| `FocusGained` / `FocusLost` | 焦点交接；`FocusLost` 会先释放按住的键 |
| `Takeover` / `Resume` | 用户接管/交回；接管是粘性停止 |
| `PointerMove { frame_seq, x, y }` | 绝对指针移动 |
| `PointerPress { frame_seq, x, y, button }` | 拖拽起点 |
| `PointerRelease { button }` | 停止按住，不受帧/焦点闸门限制 |
| `Wheel { frame_seq, notches }` | 滚轮档数，±10 上限 |
| `Text { frame_seq, text }` | 模拟键入，永不追加回车；任一字符不可输入则整段拒绝 |
| `NamedKey { frame_seq, key }` | 回车/Esc/Tab/Backspace/方向键 |
| `Combo { frame_seq, modifiers, key }` | 修饰键 → 键 → 键抬起 → 修饰键逆序抬起 |
| `ReleaseAll` | 释放当前按住的全部键 |
| `Screenshot` | 当前帧写为 recovery 内 PPM；返回路径/字节数/帧标记 |
| `PowerDown` / `Reset` | 来宾正常关机/复位请求 |
| `Detach` | 窗口关闭：停止观察并释放按键；**不停止虚拟机** |

`ConsoleControlResult` 返回 `status` 与本次实际发生的指针/键入/截图结果。未发生的动作保持 `None`。控制前必须至少取过一帧（`console_frame` 会 `watch`）；未观察时门面返回 `console_not_attached`，不会把输入排到旧会话。

桌面窗口自身的本地输入队列在真正发送时才绑定当前已渲染帧；若仍因跨帧被后端闸门以 `input_frame_mismatch` 拒绝（写出前、非歧义），UI 会把原控制按顺序放回队首并等待更新帧后重发。该处理不改变后端闸门规则：外部/MCP 接入方仍必须使用当前帧，旧帧拒绝后只能重新取帧，不能自动重放。

### 2.4 停止

`console_request_stop` 只有用户明确点击“停止任务”后调用，且**只对安装会话有效**。它：

1. 校验 `expected_session` 与当前代次一致；
2. 取当前安装会话登记的 `InstallCancelToken` 并 `cancel()`；
3. 在不持有 QMP 锁的情况下返回“已请求停止”的状态。

真正的停止顺序仍由 P09 监督完成：记录停止 → QMP `quit` → 按 `Child` 句柄等待/必要时终止 → 写回 `Stopped`。接入方不得直接发 `quit`、按 PID 结束进程或删除 recovery。

正常运行会话没有“停止任务”：对它调用会返回 `TAOVM_APP_CONSOLE_UNAVAILABLE` 并提示回机器页使用关机。关机/暂停/继续/重启属于机器生命周期用例，不在控制台契约里。

桌面窗口内的 `PowerDown` / `Reset` 仍然只是来宾请求；它们导致的退出由持有 QMP 的监督者写回（安装阶段写 P09 状态，运行阶段写 `run-session.json`），机器状态需通过刷新状态对账。

## 3. 典型调用顺序

```text
console_status(id)
  → attached=true, session=S
console_frame(id, S, 0, 1500)
  → frame(seq=1)
console_control(id, S, SetViewport{...})
console_control(id, S, FocusGained)
console_control(id, S, PointerMove{frame_seq:1,...})
console_control(id, S, Text{frame_seq:1,text:"ls"})
  // 输入成功提交后合并一次有界提前刷新：先经过 16 ms 合并窗口，且距上次采集至少 50 ms
console_frame(id, S, 1, 1500)
  → frame(seq=2) 或 Ok(None)（重试）
console_control(id, S, Screenshot)
console_control(id, S, Detach)      // 关闭窗口，虚拟机继续运行
console_request_stop(id, S)         // 仅在用户明确停止时
```

## 4. 失败与重试

| 服务码/控制台码 | 可重试 | 处理 |
|---|---|---|
| `TAOVM_APP_CONSOLE_UNAVAILABLE` / `console_not_attached` / `console_ended` | 否（需新会话） | 刷新状态；不要自动重开进程 |
| `TAOVM_APP_CONSOLE_INPUT_REJECTED` / `input_*` / `pointer_*` | 否 | 重新取帧、确认焦点/接管状态后再操作；不要重放点击 |
| `TAOVM_APP_CONSOLE_INPUT_REJECTED` / `console_busy` | 否 | 请求可能已发出；先重新取帧，不要自动重发 |
| `TAOVM_APP_CONSOLE_CAPTURE_FAILED` / `frame_*` / `qmp_*` | 是（显式） | 显示原因；用户点击“重试”后重新取帧 |
| `pointer_not_absolute` | 否 | 只保留键盘；不要伪造鼠标坐标 |

禁止把 `qmp_sent_unacknowledged` 或 `console_busy` 当成“没有执行”自动重试：请求可能已经落到引擎，重放会把单击变成双击、把文本变成重复输入。

## 5. 关闭、断开与重开

- 窗口关闭：调用 `Detach`。它在 UI 侧异步提交，门面 `detach` 在短提交锁内写取消/detach 标记并唤醒监督线程，**不等待**正在进行的 QMP 取帧/磁盘写入（提交锁只覆盖微秒级最终提交）；同时取消待执行的输入后提前刷新，监督线程下一次 `serve` 停止观察、丢弃排队输入、在安全边界与最终提交锁内丢弃在途旧帧并释放按住的键。不发送 `quit`、不取消安装令牌。
- 阶段切换：P09 结束当前 `ConsoleHub` 会话；下一阶段 `begin_session` 递增代次并清除旧待刷新标记。旧 `expected_session` 返回 `console_stale_session`，接入方必须刷新状态并重新截图。
- 进程退出/通道断开：`attached=false`，`ended` 给出原因，待刷新标记被清除且不再重试 `screendump`；窗口保留本地最后画面但禁止输入。重新打开只读取状态，不重连已死亡的 stdio。
- 重新打开：同一进程内仍运行的控制台门面会被重新读取；没有活动会话时明确返回 absent，不创建假窗口。
- 重开客户端后，运行引擎没有控制句柄的会话只能由机器页“刷新状态”对账（进程身份仍一致时报告运行中但不可控制；无法证明时报 `TAOVM_APP_ENGINE_UNVERIFIED`）。

## 6. 安全边界

- 控制台不建立 QMP 连接、不启动进程、不按 PID 操作；只借用 `RealMachineDriver` 已持有的 `QmpClient`。
- `screendump` 临时文件与截图都限制在 `recovery/`；文件名由后端生成，脚本不能传入路径。每次采集都在唯一监督线程内串行执行，同一会话最多一个 `screendump` 在途，不会为提前刷新另起采集线程或第二条 QMP。
- 输入闸门拒绝旧帧、失焦、接管、留白和不可输入文本；后端的拒绝才是安全边界，界面预检只是提前提示。
- 不读取系统剪贴板、不注入宿主键鼠、不访问真实用户资料或真实来宾。测试只用隔离 fixture 子进程，由其自身 `Child` 句柄 RAII 收尾。
