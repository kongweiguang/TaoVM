<!-- @author kongweiguang -->

# TaoVM macOS 应用助手（源码候选）

本目录是从 P17a 隔离交付原样纳入的 Swift helper 源码，用于后续在 macOS 上编译真实通道。

## 当前状态（如实）

| 项 | 状态 | 说明 |
|---|---|---|
| 源码纳入仓库 | 已完成 | `Package.swift`、`Sources/TaoVMAppsHelper/*` |
| Swift 编译 | **未执行** | 本机为 Windows，无 macOS SDK / `swiftc` |
| 目录、图标、窗口身份 | **未验证** | 需要真实 macOS 来宾 |
| ScreenCaptureKit 单窗采集 | **未验证** | 需要屏幕录制授权与真实窗口 |
| 输入注入 | 已实现源码，**未验证** | 协议 v2 `input` / `release_input`；需辅助功能授权、前台窗口与真实键盘/输入法 |
| 权限只读 | 已实现源码，**未验证** | `CGPreflightScreenCaptureAccess` / `AXIsProcessTrusted`，不请求 TCC |

因此不得把本目录描述为“编译通过”或“可用”。协议契约、中继信封、握手样例、能力映射与联调步骤见
[应用助手通道接入](../../.updeng/docs/integrations/应用助手通道接入.md)；产品侧目前的门禁行为见
[常用应用与独立窗口](../../.updeng/docs/business/常用应用与独立窗口.md)。

helper 与 TaoVM Tools 安装在同一 `bin/` 目录，由 `taovm-tools --apps` 以无参数方式启动；
宿主不发送路径、参数或命令行。输入实现位于 `InputController.swift`，键名表之外的按键一律拒绝，
不会猜 keycode。每次输入必须匹配宿主显式 `focus_window` 绑定的 stream/window，并通过 Accessibility
确认目标窗口是该应用的 key window；同应用的 W1/W2 不会互相接收输入。`release_input` 是不依赖焦点的
恢复路径，helper 在停止/关闭/EOF 时也会清空按键状态。Tools 重连时先向 helper 发送 `shutdown`
等待其释放并退出，超时才强制终止。

控制循环不做长同步等待：输入按 `stream_id` 进入各自管线，`controlQueue` 仅在锁外做校验/FIFO 调度，
并发输入工作池执行 AX/TCC/窗口查询；同一窗口保持一次一个且顺序不变，不同窗口互不阻塞。每窗排队上限 8、
在途上限 2（当前 + 至多一个失效孤儿 AX）、全局管线上限 8；溢出或双槽均挂起时新输入回 `accepted:false`。
`release_input` 立即递增 epoch、清理 held/发抬起并回 `accepted:true`，同时清空所有排队输入、摘除在途
active，使同窗新 epoch 可在第二槽恢复；两个槽都永不返回时需 `restart_helper`/重连重启 helper 才能恢复，
其他窗口仍可继续。`apply` 在每次 AX 后核对并在持有输入锁时再次核对 epoch/目标才提交事件，过期输入回
`accepted:false` 且不 post/不更新 held。`permissions` 的 TCC 查询与目录/图标/应用启动一起在 `workQueue`，
采集权限检查只在后台启动任务内执行；`release_input`/`stop_capture`/`shutdown` 不再被 AX/TCC/输入查询阻塞。
`start_capture` 校验并预约流后由独立 `Task` 启动 ScreenCaptureKit，
每个 pending start 有 8 秒超时（短于宿主 10 秒），超时/停止回收 pending、取消迟到 SCStream 并回报失败；
尚未返回的底层启动任务仍占用与活动流共享的 `maxStreams = 4` 容量槽位，持续挂起后新启动以 `stream_limit`
降级，不再无限创建悬挂任务；ScreenCaptureKit await 本身不可取消，完成结果回到串行控制队列再发
`capture_started`。`stop_capture` 先释放该流输入并立即标记取消，SCStream 停止异步执行；
`list_apps`/`list_windows`/`icon`/`open_app`/`permissions` 在工作队列执行、响应回控制队列。
`focus_window` 的激活与同步 AX `WindowLookup.raise` 移到有界并发 `focusQueue`（最多 2 个在途、4 秒助手超时），
`focusSerial`/`pendingFocus` 令牌在释放、停止同一流、新 Focus、超时与 shutdown 时失效，并在每次 AX 变更前
核对；迟到/超时回调只回报 `focused:false` 且不绑定输入，持续挂起饱和后新 Focus 立即降级且不创建新任务。
已经进入系统 API 的 AX 副作用无法撤销，代码与文档如实标注该限制；`release_input`、`stop_capture`、
`shutdown` 不会被上述调用阻塞。宿主应用层在启动失败/超时后仍补发同一 stream 的 `stop_capture`，
中继超时后的迟到 `CaptureStarted`/`FocusResult` 不回写流或证据。
该并发、超时、容量账本与令牌改动仍未在 macOS 编译或真机验证。

## 在 macOS 上的最小验证

```bash
cd swift
swift build -c release
# 产物：.build/release/taovm-apps-helper
```

随后按接入文档第 13 节发送 `hello → permissions → list_apps → ping → shutdown`，确认信封、版本、
能力位与权限状态。该步骤不会请求 TCC，也不会采集画面；采集与输入需要用户显式授权后单独验证。
