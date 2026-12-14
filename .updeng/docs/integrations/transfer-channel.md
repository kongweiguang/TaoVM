<!-- @author kongweiguang -->

# 剪贴板与文件传输通道对接契约（P12 → P13/P14）

本文让 P12 通道实现者与 P13/P14 业务实现者在不读内部代码的情况下完成接线。
本 crate 不实现网络，只提供域 API 和 serde DTO；帧长度、超时、重连、双向认证
由 P12 负责。

## 1. 职责划分

| 层 | 负责 | 不负责 |
|---|---|---|
| P12 `guest-protocol` | TLS 1.3、配对、会话 UUID、机器 UUID/代次、能力协商、心跳、关闭 | 剪贴板内容、文件分块、挂载批准 |
| 本 crate `taovm-transfer` | 会话绑定复核、策略、去重、回执、附件暂存、文件分块/摘要/提交、路径安全、清理 | 套接字、重连、超时、UI、系统剪贴板 |
| P13/P14 适配层 | OS 剪贴板 `ClipboardSink`、真实挂载/目录共享、拖放事件源、UI 状态 | 绕过本 crate 直接写目标文件或剪贴板 |

## 2. 前置条件

1. P12 已完成配对并建立 `Active` 会话，拿到：
   - 共享 `session_id`（UUID，非 nil）；
   - 本端与对端 `machine_uuid`；
   - 本端与对端运行 `generation`（≥ 1）；
   - 本端 `role`（Host/Guest）；
   - 协商后的协议主版本（必须为 3）；
   - 协商后的能力名集合。
2. 调用方为每个端点创建独立暂存根（例如
   `<app-data>/transfer-staging`）。目录必须已存在、不是链接/重解析点，且不得
   与任何共享目录重叠。
3. 双方能力集合包含本次操作所需名称：
   - `clipboard_text`：文本；
   - `clipboard_image`：图片附件；
   - `clipboard_files`：文件附件；
   - `file_transfer`：任何文件/附件分块传输。
4. P12 已把上述名称加入其 `Capability` 枚举与可选能力列表；默认不声明，需两端显式
   启用。未协商操作由 P13 返回 `unsupported_capability`。产品入口两处都默认关闭：
   宿主需 `enable_transfer`，工具需 `transfer` 配置。
5. 服务是单线程 `&mut self`。通道层用互斥锁或单线程 actor 串行化调用；不要在
   UI 线程执行大文件哈希/分块。

## 3. 会话事实映射

P12 `SessionAccept`（宿主持有）→ 本 crate `SessionGrant`：

```json
{
  "session_id": "6f1c2a7e-3d8b-4a21-9a5e-0f0d6b6b9b11",
  "local": { "machine": "aaaaaaaa-...", "generation": 3 },
  "peer":  { "machine": "bbbbbbbb-...", "generation": 7 },
  "role": "host",
  "protocol_major": 3,
  "capabilities": ["clipboard_text", "file_transfer", "clipboard_image"]
}
```

来宾侧使用同一 `session_id`，`local`/`peer` 交换，`role` 为 `guest`。双方都不
得自行改写代次或机器 UUID；本 crate 会在每个入站帧上重新比较。

打开会话：

```rust,ignore
let session = service.open_session(grant, SessionOptions::default())?;
```

宿主侧还需：

```rust,ignore
service.set_focus(guest_machine)?;   // 虚拟机获得焦点时
service.bind_focus(host_session)?;   // 焦点切回/首次聚焦后，必须显式绑定
```

`set_focus` 会取消其他来宾的排队剪贴板内容；`bind_focus` 不会自动发生。

## 4. 帧封装（已实现）

P12 新增共享 `Data` 变体，应用负载上限 48 KiB：

```text
type: "data"
payload: <application json>
```

`taovm-transfer-session` 在 `payload` 中定义单次请求/响应：

```text
GuestRequest:
  clipboard{offer}
  file_offer{offer}
  file_chunk{chunk}
  file_finish{transfer_id}
  resume{transfer_id}
  cancel{transfer_id}

HostReply:
  clipboard_receipt{receipt}
  file_accept{accept}
  chunk_ack{ack}
  commit{receipt}
  resume_point{point}
  cancelled{cancelled,removed_staging}
  error{code}
```

约束：

- P12 应用负载 ≤ 48 KiB；整帧仍受 64 KiB 限制；P13 自检线 60 KiB 更宽，
  实际以 P12 48 KiB 为准。
- `FileChunk.data` 是 Base64 字符串；分块默认 16 KiB，Base64 后仍低于上限。
- `deny_unknown_fields` 生效；旧端不能忽略新增字段。
- 错误只返回稳定原因码，不记录正文、分块内容、绝对路径。

## 5. 文本剪贴板调用顺序

```text
宿主                                         来宾
  send_text(text)
    -> ClipboardOffer  -------------------->
                                          receive_clipboard(offer, sink)
                                            = Applied / Rejected / Preempted
    <- ClipboardReceipt -------------------
  handle_receipt(receipt)
    = Confirmed / Rejected / Preempted / Discarded
```

规则：

- `receive_clipboard` 返回 `Ok(receipt)` 表示已完成本地判定（包括策略拒绝、
  上限、去重、落点失败）；只有会话/机器/代次绑定错误才返回 `Err`。
- `Err` 表示不能安全生成回执（或帧已不可信）：发送 `error`，按需关闭
  会话；不要伪造 `Applied`。
- `ReceiptStatus::Applied` 必须带 `content_digest`，发送端核对后才算完成。
- 落点 `ClipboardSink::apply` 返回错误 → 回执 `sink_unavailable`；附件暂存保留，
  发送端可用新的 `content_id` 重试。
- 内容 UUID 重放返回 `duplicate_content`；刚应用的内容原样发回也返回该原因。
  用户显式发送可调用 `send_text_explicit` 只跳过“刚应用摘要”窗口（仍执行
  能力、方向、焦点、上限与 pending 校验），用于 A→B→A。
- A→B→A 是合法的再次复制，必须按 A/B/A 正常应用；不要按历史摘要判回环。
- 宿主在焦点不匹配时发送会得到 `focus_lost`；接收时返回 `focus_lost` 回执。
  聚焦另一台机器（即使尚未启动/无通道）必须把已存在通道全部置为失焦；
  只接收方向的本地轮询不读剪贴板也不报错。
- 宿主中途取消图片附件时通过 `HostAction::Cancel { transfer_id }` 下一次 Poll
  优先通知来宾；来宾取消入站传输或丢弃已提交附件。宿主策略关闭清理入站后，
  来宾后续分块得到 `transfer_not_found`，按 `cancelled` 非瞬时处理并保留基线。
- 本地取消调用 `cancel_clipboard`；用户执行新的复制动作或主动停止发送时调用
  `preempt_clipboard` 清空本会话排队、附件与剪贴板附件传输；对端仍可能已应用，
  迟到回执会被标记 `Discarded`，不回滚已发生的本地粘贴。

示例：

```rust,ignore
let offer = host.send_text(host_session, "第一行\n第二行 🚀".to_owned())?;
channel.send(clipboard_offer_frame(&offer))?;

let receipt = guest.receive_clipboard(guest_session, offer, &mut os_sink)?;
channel.send(clipboard_receipt_frame(&receipt))?;

match host.handle_receipt(host_session, receipt)? {
    SendOutcome::Confirmed { .. } => { /* UI 显示已送达 */ }
    SendOutcome::Rejected { reason, .. } => { /* UI 显示原因 */ }
    SendOutcome::Discarded { .. } => { /* 已取消，忽略 */ }
    other => { /* Preempted / Cancelled */ }
}
```

## 6. 图片/文件附件调用顺序

附件先走文件传输，再走剪贴板引用；不要先发 `ClipboardOffer` 再补字节。

```text
发送端                                         接收端
 begin_attachment_send(kind, name, bytes)
   -> FileOffer  ----------------------------->
                                             accept_file(offer)
                                             = FileAccept / error
   loop next_chunk()
     -> FileChunk  --------------------------->
                                             receive_chunk(chunk)
                                             <- ChunkAck ------------
   finish_send()
   -> FileFinish -------------------------->
                                             finish_file()
                                             = CommitReceipt --------
   confirm_commit(receipt)
   send_image / send_files
     -> ClipboardOffer ---------------------->
                                             receive_clipboard(...)
                                             <- ClipboardReceipt ----
   handle_receipt(receipt)
```

- `accept_file` 失败（只读、同名、路径、策略、上限）时没有接收状态，直接发送
  `error`；不要继续发送分块。
- `finish_send` 后发送 `FileFinish`；接收端调用 `finish_file` 并回
  `CommitReceipt`。`confirm_commit` 成功之前，发送端不得用该 transfer 构造
  剪贴板 offer。
- `send_image` / `send_files` 成功后发送端会消费对应 outgoing 记录；同一
  transfer 不能重复引用，重复调用返回 `transfer_not_found`。`send_image_explicit`
  与自动 `send_image` 只差回环窗口，供用户显式图片动作使用。
- 产品宿主/来宾的图片协调器在调用 `begin_attachment_send` 前按有界 PNG
  （签名/块/Crc/尺寸/像素/字节上限，默认 16 MiB、单边 8192、总像素
  16,777,216）校验；接收写入系统剪贴板前再次校验；无效内容返回
  `invalid_content`/`limit_exceeded`，不进入暂存或 OS 剪贴板。
- `accept_file` 的目标挂载必须在接收端已批准且为读写；`Destination::Mount`
  的 `mount_id` 是接收端本地标识，发送端从会话/挂载配置获得，不能跨机器猜测。
- 同名目标在 `accept_file` 或 `finish_file` 返回 `already_exists`；原文件不变。

## 7. 挂载映射与批准

```text
UI: 用户选择目录
  -> service.request_mount(MountRequest::new(root, guest_machine))
  -> UI 展示目录、目标来宾、默认只读
  -> 用户点击“允许”（或勾选“允许写入”）
  -> service.confirm_mount(request, UserConfirmation::approve(request))
  -> UserApproval（只能留在本进程/本服务）
  -> service.add_mount(approval) -> MountId
```

要求：

- `confirm_mount` 只能从真实用户手势调用；不要在启动、重连或通道消息中自动
  确认。`UserApproval` 不可序列化、不可克隆，必须由同一服务消费。
- 默认 `MountAccess::ReadOnly`；读写只能在用户明确勾选时通过
  `MountRequest::with_access(MountAccess::ReadWrite)` 请求。
- 批准只对“规范化根 + 目标来宾 + 访问模式”有效；换目录、换来宾或换服务都
  会失败。
- 挂载根不能与暂存区重叠；不能是符号链接/重解析点。
- 挂载移除、自动挂载、重新连接与文件变化通知尚未实现。

## 8. 文件传输（挂载）

```text
发送端                                         接收端
 begin_send(source_mount, source_path,
            Destination::Mount { mount_id, path },
            name)
   -> FileOffer ------------------------------>
                                             accept_file(offer)
                                             = FileAccept
   loop next_chunk / FileChunk ------------->
                                             receive_chunk / ChunkAck
   finish_send / FileFinish --------------->
                                             finish_file / CommitReceipt
   confirm_commit(receipt)
```

- 源挂载只读即可发送；目标挂载必须读写。
- 源路径和目标路径都是相对路径，按 `/` 分隔；反斜杠被拒绝。
- 分块序号从 0 开始，不能跳号/重发；乱序或长度错误会中止并清理，需新 transfer。
- 取消：`cancel_file`；发送 `Cancel`。已确认/已提交不能取消。
- 中断（同一会话）：
  1. 同会话中断由 P13 `suspend_file` 提供；P12b 集成验证的是断线后的跨连接恢复，不使用单独的 suspend 帧；
  2. 发送端 `resume_send(point)`；
  3. 接收端 `resume_file` 得到相同 point；
  4. 从 `next_seq` 继续。
  接收端已收字节多于发送端、或 point 未对齐整块时拒绝；不要猜测续传。
- 空文件合法：`next_chunk` 直接返回 `None`，`finish_file` 提交空文件。

### 8.1 跨连接恢复（P14）

```text
旧连接断开
  close_session(old)                 // 共享挂载传输按配额保留；剪贴板附件删除
  report.retained_recoverable_transfers

新 P12 会话：同机器 UUID、同 generation、同 role
  recoverable_for_session(new)       // 只列匹配身份，不含剪贴板附件
  resume(id) ------------>
       resume_recoverable_receive(new, id)
       = ResumePoint ----------------
  resume_recoverable_send(new, id, point)
  loop next_chunk / receive_chunk ...
  finish_send / finish_file / confirm_commit
```

- 只有 `Destination::Mount` 的共享文件可恢复；临时剪贴板附件、剪贴板 offer 与
  系统剪贴板数据**不跨连接保留**，`close_session` 会删除自己的附件暂存。
- 恢复记录绑定本端/对端 machine UUID、双方 generation 与 role；新会话代次不同
  或机器/角色不同会返回 `generation_mismatch` / `machine_mismatch` 并删除暂存。
- 接收端恢复时重新检查：MountId 仍存在、目标来宾一致、读写权限、目标不存在、
  暂存长度与部分摘要；发送端重新检查源 MountId、源文件长度与完整摘要。任一项
  不符都删除恢复暂存，不提交目标。
- 取消：`cancel_recoverable(id)` 删除恢复暂存。P12 撤销身份时调用
  `revoke_machine(machine)`；应用退出调用 `shutdown` 或直接 `Drop`，清理全部
  自己的会话/恢复暂存，不影响源文件。
- 恢复限同一 `TransferService` 生命周期；进程重启后不保留，不能声称跨进程续传。
- 恢复区有独立配额（默认 8 条 / 8 GiB）；超限的传输按取消处理并删除暂存。
- 剪贴板附件暂存有会话级累计配额（默认 64 MiB / 64 条，含已提交未引用、
  在途接收与发送源）；超限时 `accept_file` / `begin_attachment_send` 返回
  `limit_exceeded`，不会留下新暂存。


## 9. 能力与版本协商

P12 需要新增能力名（建议同时登记，避免未知 required 直接失败）：

```text
clipboard_text
clipboard_image
clipboard_files
file_transfer
```

建议：

- 发布端在 `advertised` 中始终声明已实现能力；
- `required` 只放本版本协议确实依赖的能力，避免与旧版无法互联；
- 本 crate 按操作检查能力，缺少时返回 `unsupported_capability`，不降级为
  “本机即信任”；
- 协议主版本固定 3；与 P12 ALPN `taovm-guest/3` 对齐，版本不等即拒绝。

## 10. 错误处理与状态

`Err(TransferError)` → 发送 `error { code }`（不含路径/内容），然后：

| code | 处理 |
|---|---|
| `session_closed` / `session_mismatch` | 关闭通道，重新建立会话 |
| `machine_mismatch` / `generation_mismatch` | 拒绝帧，记录脱敏审计；不得重试为旧代次 |
| `focus_lost` | 等待用户聚焦并 `bind_focus` 后重试 |
| `policy_denied` / `unsupported_capability` | 显示原因，不重试同一帧 |
| `limit_exceeded` / `frame_too_large` | 显示上限；大文本改附件或缩小内容 |
| `already_exists` | 让用户改名或取消；绝不覆盖 |
| `path_rejected` / `access_denied` | 拒绝，不尝试绕过 |
| `digest_mismatch` | 丢弃该传输，要求重新发起 |
| `invalid_state` / `transfer_not_found` | 结束当前传输；不要重放旧分块 |
| `approval_invalid` | 重新走用户批准 |
| `staging_conflict` / `io_error` | 显示可操作错误；保留会话，按需关闭 |

回执中的 `RejectReason::code()` 用于 UI 展示，语义与上表对应。

## 11. 预期业务状态

- `send_text` 成功后：发送端有 pending；接收端尚未写入。UI 不应显示“已粘贴”。
- 收到 `Applied` 且 `handle_receipt` 返回 `Confirmed`：才算完成。
- `accept_file` 成功后：接收端进入 Receiving；目标文件尚不存在。
- `finish_file` 成功后：目标文件已排他提交；发送端尚未确认。
- `confirm_commit` 成功后：文件传输完成。
- `suspend_file`：接收端暂存保留，目标不存在；恢复前不能提交。
- `cancel_file` / `close_session`：目标不存在（或从未创建）。剪贴板附件暂存
  删除；共享挂载传输按配额进入恢复区，恢复前不提交。
- `resume_recoverable_receive` 成功后：接收端重新进入 Receiving，目标仍不存在；
  `resume_recoverable_send` 成功后才能继续分块。
- `cancel_recoverable` / `revoke_machine` / `shutdown`：删除恢复暂存，目标不存在，
  源文件不受影响。
- `same_name`：`already_exists`，目标原内容不变。

## 12. 联调步骤与判据

1. 在 P12 增加四个能力名并完成一次配对；确认 `SessionGrant` 的 session/机器/
   代次/角色/协议主版本与两端一致。
2. 文本：中文 + emoji + 多行往返，收到 `Applied` 且摘要一致；同一 content id
   重放得到 `duplicate_content`；A→B→A 必须正常应用；关闭方向后发送得到
   `policy_denied`。
3. 多虚拟机：焦点 A 时向 B 发送得到 `focus_lost`；切到 B 后必须 `bind_focus`；
   A 的 pending 被取消，迟到回执为 `Discarded`。
4. 图片/文件：附件传输完成并确认后发送剪贴板 offer；接收端落点字节与摘要
   一致；超限/策略关闭得到明确拒绝。
5. 文件：宿主只读目录 → 来宾读写目录，中文名/内容一致；同名不覆盖；取消后
   目标不存在；同会话中断续传后摘要一致；断开后剪贴板暂存为空，共享文件进入
   有界恢复区。
6. 跨连接：同一机器/代次新建会话，双方列出/恢复同一 transfer，续传完成后摘要
   一致；旧代次、源文件变化、目标被占用、撤销或退出必须拒绝并清理恢复暂存。
7. 挂载：默认只读上传被拒；用户显式读写批准后成功；批准重复使用/跨服务失败。
8. 记录实际命令、版本、结果与未覆盖项。没有真实通道与真实剪贴板证据时，不得
   写“已通过端到端验收”。

## 13. 已验证范围

本 crate 内已验证：

- `cargo fmt --all -- --check`；
- `cargo clippy --all-targets -- -D warnings`；
- `cargo test`：73 个数据面测试（27 单元 + 17 剪贴板 + 12 文件 + 8 恢复 + 9 会话线格式）；
- `taovm-transfer-session` 另有 14 个真 TLS 集成测试（含取回方向断线续传）：文本/图片、文件断线续传、能力/帧上限、取消、并发重连、宿主→来宾动作与挂载发现、恢复取消、迟到回执、旧连接未关时的立即恢复/取消、撤销清理，以及 P14e 共享目录列举/取回/写入/撤销与能力门禁。
- P13b 文本同步的协调器单测与宿主回环 TLS 验收见 `business/文本同步.md` 与 `integrations/transfer-session.md`。
- 两个本地自建隔离目录的真实文件读写、排他提交、取消、同会话续传与跨连接恢复；
- 会话级附件/恢复配额、未知字段拒绝、A→B→A 合法重复制；
- 进程内 `MemoryClipboard` 的文本/图片/文件落点，不涉及系统剪贴板。

未验证：

- 真实 OS 剪贴板与真实来宾文件系统；
- macOS/Windows 系统剪贴板适配与首次权限提示；
- 真实虚拟机、VirtioFS/WebDAV/Apple 目录共享；
- 符号链接/重解析点真实夹具（当前 Windows 账户无创建符号链接权限）；
- 目录递归、拖放事件、跨进程续传、超大文本流式传输；
- 宿主进程重启后的 P13 跨进程恢复与并发多会话；
- 性能、并发、8 小时稳定性。
