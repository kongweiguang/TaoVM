<!-- @author kongweiguang -->

# QMP 桌面控制台接入

本文面向后续 CLI/MCP/独立应用接入方，说明如何复用安装阶段或正常运行会话的唯一 QMP 会话观察画面、发送键鼠与停止安装任务。示例是接口形状，不是实测调用记录；像素来源与真实验证范围见 `../business/QMP桌面控制台.md`。

## 1. 双方职责

| 方 | 职责 |
|---|---|
| `taovm-install::RealMachineDriver` | 拥有 QEMU 子进程与 `-qmp stdio`；提供唯一 `Channel`；停止只按 `Child` 句柄 |
| `taovm-console::ConsoleCore` | 解析 PPM、保留最新帧、视口换算、键鼠事件、输入闸门、截图 |
| `taovm-console::ConsoleHub` | 界面与监督线程之间的有界队列、最新帧、会话代次、detach/停止标记 |
| `taovm-manager` | 按机器找活动安装会话或正常运行会话；映射应用层纯值命令与稳定错误码；安装停止走 P09 取消令牌 |
| 接入方（UI/CLI/MCP） | 只调用应用契约；不接触 QMP、进程、磁盘路径或像素文件 |

前置条件（满足其一）：

- 安装阶段：机器已有 P09 恢复目录并开始 `run_restore_install`，QEMU 已 spawn 且 QMP 握手成功。
- 运行阶段：机器已通过正常运行引擎启动（`Ready` 证据完整、运行时/介质门禁通过）。

路由顺序是安装会话优先（安装期间同一台机器不允许正常运行并行），否则查运行时会话。没有活动会话时接口返回 `TAOVM_APP_CONSOLE_UNAVAILABLE`，不会启动进程。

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
| `absolute_pointer` / `pointer_device` | `query-mice` 结论；false 时鼠标不可用，键盘仍可 |
| `watching` | 是否有窗口在观察；关闭窗口后为 false，但虚拟机仍在运行 |
| `focus_owned` / `taken_over` | 输入闸门状态 |
| `stop_requested` | 是否已请求停止安装任务 |
| `power_down_sent` / `reset_sent` | 是否已发送正常关机/复位请求 |
| `ended` | 会话结束原因（阶段切换/进程退出/通道断开） |
| `last_error` | 最近一次结构化错误 |
| `pixel_source` | 当前固定为 `qmp_screendump_ppm` |
| `verified_guest_pixels` | 当前恒为 false；不得写成真实 vGPU 桌面已验收 |

`can_send_input()` 仅在 `attached && frame.is_some() && focus_owned && !taken_over` 时为真。

### 2.2 取帧

- 必须在后台执行器调用，超时 `timeout_ms` 被限制在 1–5000 ms。
- 返回 `Ok(None)` 表示“在时限内没有新帧”，不是会话成功或失败；可稍后重试。
- 返回 `Ok(Some(frame))` 时，`frame.info.session` 必须等于 `expected_session`，`seq` 大于 `after_seq`。
- 像素只保留最新一份（`Arc<[u8]>` RGB24）；接入方渲染完旧帧必须丢弃。不得把帧序列化成 JSON 视频流。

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

- 窗口关闭：调用 `Detach`。它在 UI 侧异步提交，门面 `detach` 只写原子标记并唤醒监督线程，**不等待**正在进行的 QMP 取帧/磁盘写入；监督线程下一次 `serve` 停止观察、丢弃排队输入并释放按住的键。不发送 `quit`、不取消安装令牌。
- 阶段切换：P09 结束当前 `ConsoleHub` 会话；下一阶段 `begin_session` 递增代次。旧 `expected_session` 返回 `console_stale_session`，接入方必须刷新状态并重新截图。
- 进程退出/通道断开：`attached=false`，`ended` 给出原因；窗口保留本地最后画面但禁止输入。重新打开只读取状态，不重连已死亡的 stdio。
- 重新打开：同一进程内仍运行的控制台门面会被重新读取；没有活动会话时明确返回 absent，不创建假窗口。
- 重开客户端后，运行引擎没有控制句柄的会话只能由机器页“刷新状态”对账（进程身份仍一致时报告运行中但不可控制；无法证明时报 `TAOVM_APP_ENGINE_UNVERIFIED`）。

## 6. 安全边界

- 控制台不建立 QMP 连接、不启动进程、不按 PID 操作；只借用 `RealMachineDriver` 已持有的 `QmpClient`。
- `screendump` 临时文件与截图都限制在 `recovery/`；文件名由后端生成，脚本不能传入路径。
- 输入闸门拒绝旧帧、失焦、接管、留白和不可输入文本；后端的拒绝才是安全边界，界面预检只是提前提示。
- 不读取系统剪贴板、不注入宿主键鼠、不访问真实用户资料或真实来宾。测试只用隔离 fixture 子进程，由其自身 `Child` 句柄 RAII 收尾。
