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
`file_transfer`、`shared_folders`。基础能力仍是必需项；传输能力必须两端都显式
声明才进入交集。未协商的图片/文件/共享目录操作返回 `unsupported_capability`，
不会静默放开。

`shared_folders`（P14e）只表示两端都实现了“列举已批准共享、按挂载 UUID 取回
文件”的规则；是否有目录可访问仍由宿主逐次授权检查，协商成功不等于任何宿主
目录已共享。

宿主用 `HostAuthority::with_capabilities(...)` 设置声明；来宾用
`GuestClient::set_capabilities(...)` 设置。默认 `implemented()` 只包含基础能力。
产品宿主适配器（`taovm-guest-host`）默认不声明传输能力。显式配置
`GuestChannelSettings::with_text_sync(...)` 且启动时系统适配器 `readiness`
为 `Ready` 时声明 `clipboard_text`；显式配置
`GuestChannelSettings::with_shares(...)` 时声明 `shared_folders` 与
`file_transfer`，但初始记录为空，协商成功不代表任何宿主目录可访问。
P13f 起，产品宿主在机器开启 `clipboard_images` 且图片适配器 `image_readiness`
为 `Ready` 时声明 `clipboard_image` 与 `file_transfer`；`clipboard_files` 仍只能
通过显式能力配置用于隔离验收。未验证平台的图片路径明确不可用。
`taovm-tools` 需要显式提供 `transfer` 对象才会启用数据面；两端都缺省关闭，
不存在隐式开放共享目录、系统剪贴板或文件能力的路径。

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
  share_list{mount_id,path?}
  share_fetch{mount_id,path,guest_mount}
  resume{transfer_id,point?}
  cancel{transfer_id}
  poll{ack}

HostReply:
  clipboard_receipt{receipt}
  file_accept{accept}
  chunk_ack{ack}
  commit{receipt}
  share_listing{listing}
  share_queued{transfer_id}
  resume_point{point}
  resume_queued{transfer_id}
  cancelled{cancelled,removed_staging}
  action{action}
  error{code}
```

双向数据面复用同一请求-响应通道：`GuestRequest::Poll{ack}` 取宿主主动动作，
下一次 Poll 携带上一条动作的确认（`GuestAck`）。宿主动作包括
`clipboard_offer`、`file_offer`、`file_chunk`、`file_finish`、`cancel`、`mounts` 与
`idle`；其中 `cancel { transfer_id }` 由宿主在失焦/锁屏/暂停/策略关闭/显式取消
时通知来宾清理中途附件或已提交未引用附件。挂载动作只公布已批准挂载的 UUID，不公布宿主路径；来宾收到 `mounts`
后用 `GuestAck::Mounts` 回报自己已批准的挂载 UUID，宿主用
`HostTransferState::guest_mounts` 读取并通过 `queue_host_file_to_guest` 构造目的地。

P14e 共享目录同样只使用 UUID 与相对路径：`share_list` 返回`ShareListing`，
`share_fetch` 把文件排入既有宿主动作 FIFO；它只表示受理，来宾必须继续 Poll
处理 offer/分块/提交。宿主可用 `HostTransferState::install_share_records` 在运行中
同步已确认集合；移除记录会取消在途传输并清理恢复暂存，下一次 Poll 重新公布挂载。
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

### 4.1 文本同步（P13b/P13c/P13d）

文本协调器是可选层，不复制数据面状态机：

```rust,ignore
let sync = TextSync::new(
    shared_text_clipboard(platform_adapter), // 产品必须注入真实适配器
    ClipboardPolicy { direction: ClipboardDirection::Both, allow_text: true, .. },
    TransferLimits::default(),
)?
.with_lock_probe(platform_session_lock_probe().expect("受支持平台"));
let state = Arc::new(Mutex::new(
    HostTransferState::new(service)
        .with_clipboard_policy(policy)
        .with_text_sync(sync),
));
```

- `HostTransferState::open` 在 P13 会话建立后调用 `TextSync::bind`。能力缺失
  （来宾没请求 `clipboard_text`）时**不关闭会话**，只让文本协调器保持未绑定：
  关掉整条数据会话会误伤文件/图片传输。只有其它绑定错误才关闭会话。
- 焦点可能先于会话到达（用户先选中/启动，来宾后连上）。`set_text_focus(true)`
  会记住意图，`open` 把它落到数据面焦点并绑定本会话的焦点代次；两种顺序
  都能真实发送。“连接在先、焦点在后”仍由同一个入口补上。
- `GuestChannelService` 新增 `text_sync_status`、`send_text`、`set_text_focus`、
  `set_text_locked`、`set_system_locked`、`set_text_suspended`、`cancel_text_pending`、
  `poll_local_text`；状态一定带 `ready`、blocker 与 `last_error`（最近一次内容级
  拒绝的稳定原因码，不降低 `ready`）；`ready` 还要求数据面焦点确实指向当前对端，
  避免“显示就绪、发送必 `focus_lost`”。聚焦一台机器会同步把同一服务里的其它
  机器置为失焦。
- 桌面入口通过
  `Manager::open_with_apps_and_text_clipboard(root, apps_mode, shared_platform_text_clipboard())`
  同时注入应用通道模式与真实 Windows/macOS 适配器；管理器测试调用
  `Manager::open` 不注入任何系统剪贴板。
- Windows 工作台用 `observe_window_activation` 与 500ms 轮询驱动焦点/失焦/
  暂停/恢复；锁屏由独立 WTS `WTSSessionInfoEx` 查询驱动（`Unknown` 也停止，
  每次读写前由 `SessionLockProbe` 重查）；macOS 宿主/来宾使用公开 CGSession
  字典，字典缺失/缺键/值非布尔一律 `Unknown`（保守不可用）。UI 展示
  `GuestInteropSnapshot.text`，未就绪时不显示发送按钮；Busy 与
  PermissionRequired 分开显示。
- 来宾用 `GuestTransferSession::send_text_synced`（显式）和
  `receive_host_actions_synced`（接收）；两者仍走同一 P12 请求/Poll 通道。
  宿主收到 `GuestAck::ClipboardReceipt` 时同时把结果交给 `TextSync::on_receipt`，
  `pending` 随回执归零（否则界面“待确认”会一直累加）。
- 宿主侧事件入口不变（`set_text_focus`/`set_text_locked`/`set_text_suspended`/
  `poll_local_text`），但解锁语义在 P13c 收紧：有 `SessionLockProbe` 时
  `set_text_locked(false)` 必须由探测当前值确认，探测为 `Locked/Unknown` 就
  拒绝且保持锁定；没有探测时只有装配把 `TextSyncSettings::caller_lock_evidence`
  显式设为 `true`（或直接调用 `TextSync::with_caller_lock_evidence()`）后才接受
  调用方报告。管理器注入平台探测且保持该字段为 `false`。这样“忘记注入探测”
  只会导致永不同步，而不会静默读写锁屏后的剪贴板。
- 解锁/恢复焦点/恢复暂停后的第一份内容只当基线；取基线失败时标记保留，
  下一次成功读取仍只记基线（不补发历史）。详见业务文档 6.1。
- 方向、重复/回环抑制、长度、取消、锁屏/失焦/接管/撤销/换代行为见
  [文本同步业务文档](../business/文本同步.md)。
- 图片剪贴板（P13f）：`HostTransferState` 可用 `with_image_sync(ImageSync)` 启用；
  `ImageSync::queue_image` / `poll_local` 先校验有界 PNG，再走附件分块与
  `send_image`/`send_image_explicit`；`HostTransferState::queue_host_image_checked`
  与 `poll_local_image` 分别服务显式发送与本地轮询，`image_status` 返回独立状态。
  `HostTransferState::dispatch` 把文本/图片分别交各自协调器，文件仍走 Memory/挂载
  路径；`apply_host_ack` 在提交/回执时通知图片协调器。来宾使用
  `GuestTransferSession::send_image_synced`、`poll_local_image` 与
  `receive_host_actions_synced_with_image`。图片接收先核对绑定/来源/目标/代次，
  再检查策略/锁屏/权限/焦点并写入适配器；失焦/锁屏/暂停/断线取消未提交附件与
  待回执图片。P13f2 补：`validate_file_offer` + `ImageSync::precheck_attachment`
  在 FileOffer/Chunk/Finish 前后拦截锁屏/策略附件，不落盘；非 Applied 回执调用
  `discard_clipboard_attachment` 回收暂存；`TextClipboardIo::image_digest`（Windows
  为解码 RGBA 像素摘要）用于不依赖 PNG 重编码的回环/重复抑制；运行中策略变化由
  `GuestChannelService::update_clipboard_policy` 立即生效。P13f3 新增 `HostAction::
  Cancel` 传播宿主中途取消、`TransferService::cancel_received_transfer` 清理来宾
  入站/已提交附件；`policy_denied`/`direction_disabled`/`transfer_not_found` 映射为
  非瞬时拒绝/取消以保留基线且不终止代理。PNG 校验规则与 Business 行为见
  [图片剪贴板](../business/图片剪贴板.md) 与 [P13f 设计](../design/P13f-图片剪贴板.md)。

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

P13b 产品宿主的文本同步是另一个显式配置：

```rust,ignore
GuestChannelSettings::in_data_root(data_root).with_text_sync(TextSyncSettings {
    staging_root,
    clipboard: shared_text_clipboard(adapter),
    policy: ClipboardPolicy { direction: ClipboardDirection::Both, allow_text: true, .. },
    limits: TransferLimits::default(),
})
```

未配置时状态为 `adapter_unavailable`；配置后若适配器不是 `Ready`，不声明
`clipboard_text`，`text_sync_status` 返回 `permission_required` 或
`adapter_unavailable`，不会显示就绪。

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
    "text_sync": {
      "direction": "both",
      "readiness": "ready",
      "focused": true,
      "locked": false
    },
    "plan": [
      {"op": "open_data"},
      {"op": "receive_host"},
      {"op": "send_text", "text": "..."},
      {"op": "send_file", "path": "payload.bin", "name": "payload.bin", "max_chunks": 1},
      {"op": "close_data"},
      {"op": "open_data"},
      {"op": "receive_host"},
      {"op": "resume_file"},
      {"op": "resume_fetch", "path": "文档/说明.txt"},
      {"op": "close_data"}
    ]
  }
}
```

`text_sync` 缺省关闭；给出时只使用进程内假适配器与合成焦点/锁屏，
`readiness=permission_required` 会阻止文本就绪与绑定；`text_sync.images` 默认
`false`，设为 `true` 且适配器图片就绪时才声明 `clipboard_image` 并轮询/接收
有界 PNG 图片；`system` 适配器在 Windows 同时支持文本与图片，macOS 图片路径
明确不可用（不声明能力）；计划只支持上述固定操作，
不接受任意命令、真实系统剪贴板正文、目录递归或拖放。`max_chunks` 用于有界断线
恢复验收；正常发送省略该字段。`SendImage` 先校验有界 PNG，再经显式图片协调器
（若配置）发送。

### 4.2 宿主拖放上传（P13/P14）

- 宿主 UI 通过 `WorkbenchBackend::guest_drop_prepare/confirm/progress/cancel/dismiss`
  进入专用拖放口，不经过 AI 控制面的 `ControlPolicy`/客户端授权，也不会自动
  确认宿主共享挂载。后端由 `GuestChannelService::drop_*` 实现，只操作已认证
  P13 会话内存状态。
- 预检先检查会话/能力/来宾已公布可写挂载（`GuestAck::Mounts.writable`），再
  逐个校验宿主普通文件并签发一次性源授权；目录/链接/重解析点/硬链接/超限
  文件返回稳定码 `drop_*`，界面翻成中文原因。
- 确认后作业按 FIFO 逐文件生成 `FileOffer`（`recoverable=false`，仅含名称、
  大小、摘要与来宾挂载 UUID），复用现有分块/摘要/排他提交；同名由来宾返回
  `GuestAck::FileRejected { code: "already_exists" }`，原文件不变。
- 进度来自真实分块发送计数；取消/失焦/暂停/断开删除宿主传输、排队
  `HostAction::Cancel` 清理来宾未提交暂存并释放剩余授权。来宾关闭会话时非
  恢复传输的 `.part` 直接丢弃，不进入恢复区。整文件 SHA-256 在 `HostTransferState`
  锁外按块执行并逐块检查作业取消标记：释放锁前的短阶段只校验身份/打开源句柄，
  取消/关闭可立即同步撤销剩余授权并中止哈希，不会等待整文件读完；被取消/替换/
  断线的预备句柄在重新取锁提交前复验失败后丢弃，不插入新传输。
- 来宾 Tools 的 `transfer.download_root` 仍是唯一写入目标：需要来宾本地显式
  配置真实私有目录（拒绝符号链接/重解析点，不在挂载前 canonicalize）；
  `taovm-tools` 后台代理/交互式计划会将目录登记为挂载、移除旧普通挂载，并在
  `Mounts` 回执中上报可写 UUID 与显式 `download` 目标；文本未就绪/忙/锁定路径
  仍继续消费宿主动作，避免拖放文件被剪贴板状态阻塞。
- 窗口侧：确认失败/预检响应过期会 dismiss 后端 Queued 作业；主工作台、桌面
  观察窗口与应用代理窗口关闭/退出时取消运行中作业并释放预览授权；UI 采用统一
  资源拥有者（`GuestDropUi` 内的 drop cleanup owner 与代理窗口 `ProxyWindowOwner`）
  在析构时同步撤销本地授权/展示记录，覆盖按钮、平台钩子、工作台程序化
  `remove_window`（快照失效/代次变化/同键重建）及主窗口“放弃并退出”。代理窗口
  为每个新建宿主窗口登记唯一所有权，管理器建窗只短锁登记、不等待机器服务锁；
  关闭与 Reopen/Retry/Rebind/Reattach/Reconnect、焦点/输入/尺寸以及帧轮询都携带
  所有权与原 stream 守护，并在服务锁内按同一唯一所有权表线性化校验：旧帧轮询的
  迟到失败/陈旧帧只退场，不标记新流失败也不释放新窗输入；系统重连推进代次时
  工作台同步通知同机其他代理窗口，旧代次快照/结果单调不得回退。关闭先同步撤销
  本地状态，若还有在途恢复命令则在后台等其完成（即使视图已销毁也计入）并采用
  新会话/身份后，只异步派发一次带原所有权的 `apps_close_window`；同一所有权下
  即使视图尚未刷新快照，Close 仍关闭它当前拥有的代理流（含重连后的新代次流），
  不会因旧会话代次静默失效而遗留采集。新建同键窗口登记新所有权后，旧窗口的
  全部迟到写回被拒绝；Reattach 由工作台领取所有权并让随后新窗口沿用。受控操作
  不在 UI 线程等待 input4 的 `release_held`/`stop_capture`；界面轮询只接受当前
  代次的目标，切机不串目标。终态拖放摘要写入后端有界表，会话关闭后仍可由 UI
  轮询到并以 dismiss 确认消费。

## 5. 流程

- 文本：`send_text` → `ClipboardOffer` 请求 → 宿主 `receive_clipboard`（内存落点）
  → `ClipboardReceipt` → 来宾 `handle_receipt`。
- 图片：`begin_attachment_send(Image)` → FileOffer → FileAccept → FileChunk/Ack →
  `finish_file` → CommitReceipt → `confirm_commit` → `send_image` → ClipboardOffer →
  回执。图片/文件策略默认关闭，测试显式打开。
- 文件：`begin_send` 到宿主挂载 → offer/accept → 分块/ack → finish/commit。
- 共享目录：`list_share` → `ShareListing`；`fetch_share` → `ShareQueued` →
  Poll/offer/分块/提交。只读共享可列举/取回，上传得到 `access_denied`；
  同名目标得到 `already_exists`，原文件不变。
- 断线续传：部分分块后关闭 P12/P13 会话；恢复区按配额保留一条共享文件；
  新 P12 会话中 P13 会话标识改变，来宾 `resume_file` 发送 `resume` 请求，
  宿主 `resume_recoverable_receive` 返回 `ResumePoint`，来宾
  `resume_recoverable_send` 后从下一块继续；旧连接/旧会话标识的迟到帧返回
  `session_mismatch`，不能复用。
- 宿主→来宾取回续传：来宾 `resume_fetch` 先恢复本端接收暂存，再把接收点放入
  `resume{point}`；宿主识别 `Outgoing` 记录后恢复发送并回 `resume_queued`，
  来宾继续 Poll 分块/提交。宿主拒绝时来宾取消本端已恢复的接收暂存。
- 恢复配额：满额时淘汰最旧记录并清理其暂存，新记录不再直接丢弃；恢复目录带
  `.taovm-owned` 标记，启动只清理带标记且目录内只含标记/part 的遗留目录。
- 取消：来宾 `cancel_file` 删除本端暂存并发送 `cancel`；宿主取消对应接收，
  同时按 transfer id 移除宿主动作队列中的 File 任务，后续文本/文件动作继续
  FIFO；不产生目标文件或恢复记录。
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
12. P14e 共享目录：真实回环 TLS 上列举、宿主→来宾取回、来宾→宿主写入、
    只读拒绝、同名不覆盖与运行中撤销；线上列表不含宿主路径；取回方向断线续传；
    请求式 Cancel 清理宿主动作队列后，后续文件仍可交付。
12. P13b 文本同步：宿主配置假适配器后，在真实回环 TLS 上双向发送中文/多行/
    emoji；锁屏与失焦返回拒绝且不写宿主；宿主持久文本在锁屏时取消；撤销解绑
    数据面；适配器权限缺失时不协商 `clipboard_text`、不报告就绪、不写入；
    来宾未请求文本能力时数据会话仍建立；两台虚拟机只有当前焦点能写入宿主。
    真实平台适配器代码在 `taovm-platform-clipboard`，但开发测试只使用 fake。
13. P13c 解锁证据：`textsync` 的 `unproven_unlock_never_touches_the_clipboard`
    断言无证据解锁被拒且剪贴板读/写计数为 0；
    `late_unlock_baseline_survives_a_busy_clipboard` 断言取基线失败也不补发；
    `interleaved_lifecycle_events_never_expose_or_replay_clipboard` 把锁定、
    接管、失焦与暂停交错在一起；`focus_switch_routes_only_the_current_machine`
    断言失焦机器不读取共用适配器。平台 crate 的纯映射测试覆盖 macOS
    缺键/非布尔与 WTS 未定义标志，均在合成输入上运行。
14. P13f 图片剪贴板：`taovm-transfer` 的 PNG 结构校验单测；
    `taovm-transfer-session` 的 `ImageSync` 单测（默认关闭/未授权零读写/历史基线/
    非法超限 PNG/旧会话零触碰/Debug 脱敏）与宿主图片任务接线；
    `taovm-guest-host` 真回环 TLS 图片双向、默认关闭与权限缺失不声明能力、
    失焦/锁屏拒绝且不写宿主、重聚焦历史基线、新图片自动发送、回执后 pending 归零、
    断线解绑；`taovm-tools` 图片配置默认关闭/严格/就绪门禁；平台 crate 图片错误映射
    与未验证平台初始不可用。全部使用合成 PNG、平台替身与本机受控 TLS 回环。

真实双进程 TLS 数据面验收在隔离工作区完成（`host-acceptance` 未随本仓库发布）：
宿主与来宾工具各自显式启用数据通道，来宾发送文本/图片、部分文件后断线，新会话
恢复提交；随后宿主撤销，断言数据面清理事件，并能观察到旧来宾被
`identity_revoked` 拒绝。该验收由主控独立复验；本仓库只保留单进程回环用例。

未使用真实剪贴板、用户目录、外部进程或网络；临时文件由 `tempfile` 隔离目录
管理。
## 8. 未验证

- Windows/macOS 真实系统剪贴板文本与图片的实际读写、首次授权提示与错误分类；
  适配器已通过 Windows 编译（Windows 图片经 `arboard` image-data + `image` 有界
  转换），但开发测试禁止真正读写；macOS 图片路径明确不可用，未在真实 Mac
  验收，不声称支持。
- 真实 macOS 来宾的 TCC/辅助功能授权、Keychain、LaunchAgent；桌面入口已注入
  真实 `TextClipboardIo`，但没有在真实操作系统会话中验收。
- Windows 锁屏由独立 WTS 查询驱动；查询代码已编译通过，但未在真实锁屏
  会话执行。`Unknown` 按锁屏停止，不继续读写。macOS CGSession 分支不在
  真实 Mac 上运行：只用一个只含 objc2 依赖的最小目标做了 `aarch64-apple-darwin`
  类型检查；“字典缺失/值非布尔即不可用”由合成映射测试保证，不是实机结论。
- 真实来宾端 `system` 适配器与 `run_text_sync` 的长时间运行、权限首次提示。
- 真实虚拟机内挂载、跨进程续传、目录传输、拖放事件。
- 多来宾并发调度、按时间/地址限流、长时间稳定性。
