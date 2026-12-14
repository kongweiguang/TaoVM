<!-- @author kongweiguang -->

# P12 认证通道上的剪贴板/文件传输接线（P12b/P13b/P14b）

本文描述已实现的接线 crate `taovm-transfer-session`：它把 `taovm-transfer` 的
剪贴板与文件 DTO 放进 P12 已认证 TLS 会话，不重新认证、不读真实系统剪贴板。

## 1. 会话事实映射

| P13 `SessionGrant` 字段 | 来源 |
|---|---|
| `session_id` | P12 `SessionAccept.session_id` / `GuestSession::session_id()` |
| `local.machine` / `peer.machine` | P12 已认证的本端/对端机器 UUID |
| `local.generation` / `peer.generation` | P12 宿主提供的 `host_generation`（双方同值） |
| `role` | 宿主 `Host` / 来宾 `Guest` |
| `protocol_major` | 3（与 P12 ALPN `taovm-guest/3` 对齐） |
| `capabilities` | P12 协商后的能力名（含可选传输能力） |

来宾不上报代次；P13 的 generation 只取 P12 权威宿主代次，因此旧快照无法抬高
任何持久代次。

## 2. 能力

P12 新增可选能力名：`clipboard_text`、`clipboard_image`、`clipboard_files`、
`file_transfer`。基础能力仍是必需项；传输能力必须两端都显式声明才进入交集。
未协商的图片/文件操作返回 `unsupported_capability`，不会静默放开。

宿主用 `HostAuthority::with_capabilities(...)` 设置声明；来宾用
`GuestClient::set_capabilities(...)` 设置。默认 `implemented()` 只包含基础能力。
**产品宿主适配器（`taovm-guest-host`）当前不声明任何传输能力**：数据面接线
与界面属于 P13，宿主收到 Data 帧会按协议错误关闭。`taovm-tools` 需要显式
提供 `transfer` 对象才会启用数据面；两端都缺省关闭，不存在隐式开放共享
目录、系统剪贴板或文件能力的路径。隔离验收用的宿主启动配置（含
`enable_transfer`）不随本仓库发布。

## 3. 数据帧

P12 `GuestFrame::Data` / `HostFrame::Data` 承载应用 JSON；P12 检查序列化后的
应用负载不超过 `MAX_APPLICATION_BYTES = 48 KiB`，整帧仍受 64 KiB 上限。
请求/响应是单次交换：

```text
GuestRequest:
  clipboard{offer}
  file_offer{offer}
  file_chunk{chunk}
  file_finish{transfer_id}
  resume{transfer_id}
  cancel{transfer_id}
  poll{ack}

HostReply:
  clipboard_receipt{receipt}
  file_accept{accept}
  chunk_ack{ack}
  commit{receipt}
  resume_point{point}
  cancelled{cancelled,removed_staging}
  action{action}
  error{code}
```

双向数据面复用同一请求-响应通道：`GuestRequest::Poll{ack}` 取宿主主动动作，
下一次 Poll 携带上一条动作的确认（`GuestAck`）。宿主动作包括
`clipboard_offer`、`file_offer`、`file_chunk`、`file_finish`、`mounts` 与
`idle`。挂载动作只公布已批准挂载的 UUID，不公布宿主路径；来宾收到 `mounts`
后用 `GuestAck::Mounts` 回报自己已批准的挂载 UUID，宿主用
`HostTransferState::guest_mounts` 读取并通过 `queue_host_file_to_guest` 构造目的地。
剪贴板文件提交后宿主发送 `send_files` 引用，图片发送 `send_image` 引用，不会只把
文件留在暂存。

并发重连时宿主按 `SessionId` 分别登记会话；旧连接的 `on_close` 只删除它自己的
会话，不会关闭新连接。新会话打开前会同步退掉同一对端的旧 P13 会话，使
`resume`/`cancel` 立即可见恢复区，避免旧 TCP 尚存时的 `transfer_not_found`。
宿主动作按 `SessionId` FIFO 排队，剪贴板回执按 `content_id` 核对；已完成后迟到的
回执被忽略，不能删除队列中的后续内容。恢复取消会同时检查活动传输和恢复区。

所有 P13 DTO 保留其 `deny_unknown_fields`；错误只返回稳定原因码。

## 4. 接入 API

宿主：

```rust,ignore
let authority = HostAuthority::open(...)?.with_capabilities(transfer_caps())?;
let policy = ClipboardPolicy {
    direction: ClipboardDirection::Both,
    allow_text: true,
    allow_images: true,
    allow_files: true,
};
let state = Arc::new(Mutex::new(
    HostTransferState::new(service).with_clipboard_policy(policy),
));
let mut handler = HostDataHandler::new(state.clone());
authority.serve_with_data(tcp, stop, &mut handler)?;
```

`HostDataHandler::on_open` 在 P12 `SessionAccept` 前打开 P13 会话；`on_close`
关闭 P13 会话并保留可恢复共享文件。P12 撤销后，宿主调用
`HostTransferState::revoke_guest(machine)` 清除该机器会话与恢复区。

产品入口 `taovm-host-acceptance` 的启动配置新增：

```json
{
  "enable_transfer": true,
  "transfer_staging": "<隔离暂存目录>",
  "transfer_share": "<显式批准的来宾写入目录，可省略>"
}
```

`enable_transfer` 缺省为 `false`。启用时 `transfer_staging` 必填；
`transfer_share` 只在宿主明确给出时以读写权限加入挂载，否则仅提供剪贴板。
宿主数据会话关闭后只输出计数事件，不输出文本、图片或文件内容。

来宾：

```rust,ignore
let p12 = client.open_session()?;
let mut transfer = GuestTransferSession::open(p12, &mut service)?;
transfer.send_text(&mut service, "你好 👋".to_owned())?;
transfer.send_image(&mut service, "pixel.png", png_bytes)?;
let offer = transfer.begin_file(&mut service, source_mount, source, dest, name)?;
transfer.offer_file(offer.clone())?;
transfer.send_chunks(&mut service, offer.transfer_id, None)?;
transfer.finish_file(&mut service, offer.transfer_id)?;
let handled = transfer.receive_host_actions(&mut service, &mut sink)?;
```

产品入口 `taovm-tools` 的 `transfer` 配置给出暂存目录、只读源目录和固定操作
计划；没有该对象时仍只做配对/连接状态，不打开数据面。

```json
{
  "transfer": {
    "staging_root": "<隔离暂存目录>",
    "source_root": "<来宾只读源目录>",
    "plan": [
      {"op": "open_data"},
      {"op": "receive_host"},
      {"op": "send_text", "text": "..."},
      {"op": "send_file", "path": "payload.bin", "name": "payload.bin", "max_chunks": 1},
      {"op": "close_data"},
      {"op": "open_data"},
      {"op": "receive_host"},
      {"op": "resume_file"},
      {"op": "close_data"}
    ]
  }
}
```

计划只支持上述固定操作，不接受任意命令、真实系统剪贴板、目录递归或拖放。
`max_chunks` 用于有界断线恢复验收；正常发送省略该字段。

## 5. 流程

- 文本：`send_text` → `ClipboardOffer` 请求 → 宿主 `receive_clipboard`（内存落点）
  → `ClipboardReceipt` → 来宾 `handle_receipt`。
- 图片：`begin_attachment_send(Image)` → FileOffer → FileAccept → FileChunk/Ack →
  `finish_file` → CommitReceipt → `confirm_commit` → `send_image` → ClipboardOffer →
  回执。图片/文件策略默认关闭，测试显式打开。
- 文件：`begin_send` 到宿主挂载 → offer/accept → 分块/ack → finish/commit。
- 断线续传：部分分块后关闭 P12/P13 会话；恢复区按配额保留一条共享文件；
  新 P12 会话中 P13 会话标识改变，来宾 `resume_file` 发送 `resume` 请求，
  宿主 `resume_recoverable_receive` 返回 `ResumePoint`，来宾
  `resume_recoverable_send` 后从下一块继续；旧连接/旧会话标识的迟到帧返回
  `session_mismatch`，不能复用。
- 取消：来宾 `cancel_file` 删除本端暂存并发送 `cancel`；宿主取消对应接收，
  不产生目标文件或恢复记录。
- 撤销：P12 撤销关闭连接；宿主 `revoke_guest` 调用
  `TransferService::revoke_machine` 清除会话与恢复区；旧来宾无法重新建立会话。
  产品入口在收到 `revoke` 控制指令后显式调用该清理，并输出
  `transfer_revoked_cleanup` 事件。
- 并发重连：新 P12 连接打开新 P13 会话；打开前同步退掉同一对端旧会话，
  使恢复区先于新会话的 Resume/Cancel 可见；旧 TCP 的 `on_close` 只关闭旧
  `SessionId`，旧暂存随旧会话删除，新会话保持可用。
- 宿主→来宾：宿主 `queue_host_text` / `queue_host_file` / `queue_host_image`
  按 FIFO 排队；来宾 `receive_host_actions` 轮询，下一次 Poll 携带确认。
  来宾通过 `GuestAck::Mounts` 上报已批准挂载，宿主用 `guest_mounts` 发现后
  调用 `queue_host_file_to_guest`；文件剪贴板提交后发 `send_files`，图片发
  `send_image`。
- 迟到确认：剪贴板回执必须匹配队列中已发送的 `content_id`；完成后的重复回执
  被忽略，连续入队的内容不会被误删。
- 恢复取消：`cancel_file` 对恢复区记录发 `Cancel`，宿主先查活动表，再对恢复区
  调用 `cancel_recoverable`；两端删除暂存并释放配额。

## 6. 资源边界

- P12 应用负载 ≤ 48 KiB；P13 单帧保护线 60 KiB；分块默认 16 KiB（Base64 后仍
  低于应用负载上限）。
- P13 继续执行文本 24 KiB、图片 16 MiB、文件 4 GiB、活跃传输 4、剪贴板附件
  暂存 64 MiB/64 条、恢复 8 条/8 GiB 等硬上限；配置只能收紧。
- 续传配额测试使用 `max_recoverable_transfers = 1`，两条部分传输只保留一条。
- 取消/断线/撤销删除暂存；共享文件恢复只保留有界记录，跨进程不保留。

## 7. 验证

`crates/taovm-transfer-session/tests/tls_transfer.rs` 在进程内回环随机端口运行
真 TLS：

1. 文本（中文/emoji/多行）+ PNG 图片进入宿主 `MemoryClipboard`；
2. 两条部分共享文件在断线后按配额保留一条，新 P12 会话恢复并提交；
3. 宿主只开放文本时图片附件被 `unsupported_capability` 拒绝；超过 P12 应用
   负载上限的帧在发送前拒绝；
4. 取消文件后无目标文件、无恢复记录；
5. P12 撤销关闭数据会话，P13 撤销清理状态，旧来宾不能重新建会话；
6. 并发重连时旧 `on_close` 不影响新会话，旧暂存被清理；
7. 断线后取消恢复记录，两端暂存删除且配额释放；
8. 宿主主动发送文本/图片/文件，来宾轮询接收并提交；来宾挂载经 `GuestAck::Mounts`
   被宿主发现，文件剪贴板提交后收到 `ClipboardOffer`；
9. 连续入队两条宿主动作，迟到回执不删除第二条；
10. 旧 TCP 未关闭时新会话立即 Resume；
11. 旧 TCP 未关闭时新会话立即 Cancel 恢复记录。

真实双进程 TLS 数据面验收在隔离工作区完成（`host-acceptance` 未随本仓库发布）：
宿主与来宾工具各自显式启用数据通道，来宾发送文本/图片、部分文件后断线，新会话
恢复提交；随后宿主撤销，断言数据面清理事件，并能观察到旧来宾被
`identity_revoked` 拒绝。该验收由主控独立复验；本仓库只保留单进程回环用例。

未使用真实剪贴板、用户目录、外部进程或网络；临时文件由 `tempfile` 隔离目录
管理。
## 8. 未验证

- macOS/Windows 真实系统剪贴板、首次授权提示、真实图片格式转换。
- 真实虚拟机内挂载、跨进程续传、目录传输、拖放事件。
- macOS 端 Tools 安装、跨 VM 管理通道。
- 多来宾并发调度、按时间/地址限流、长时间稳定性。
