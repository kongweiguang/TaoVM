<!-- @author kongweiguang -->

# TaoVM Tools 配对与连接对接说明（P12e，协议 3.2）

本文面向宿主端与来宾工具端接入方。P12e 的重点是**首次配对**：没有 SSH、没有
共享剪贴板、没有预先投递的运行秘密时，来宾如何用宿主互通页上一次性显示的授权
凭证换取本次运行凭据。未实现与未验证能力在文末单列。

## 1. 双方职责

| 角色 | 职责 |
|---|---|
| 宿主 | 为目标虚拟机配置目标 UUID、本次运行代次与运行秘密；只在用户主动操作时开启短时配对窗口；校验证书/目标/凭证证明；把本次运行秘密密封后随配对确认交付；维护注册表、撤销、会话取代与并发上限 |
| 来宾工具 | 保存持久身份与宿主代次下界；在控制终端无回显输入一次性配对码；解出运行凭据后只保存在内存；每个 Connect 提交运行证明；心跳、关闭、同次运行内重连 |
| 用户 | 在宿主互通页主动开始配对，核对宿主指纹，把一次性配对码输入到已确认虚拟机的来宾终端；需要时撤销设备 |

## 2. 授权模型（必读）

- **持久身份**：每台机器一个 ECDSA P-256 自签证书 + 机器 UUID；重启/同钥续期不变。
- **目标机器**：由宿主提供的 `target_machine_uuid` 指定（产品里就是该虚拟机的域内 UUID）；
  来宾 UUID 必须等于它，配对/会话前即校验。
- **一次性凭证**：只对目标机器有效；错误 UUID 即使持有令牌也不会登记；短时、单次、
  带失败预算，重新生成会立即作废旧码。
- **本次运行秘密**：宿主每次运行一份 32 字节随机秘密，不持久化。P12e 起由**配对确认帧**
  交付给来宾（见 §5.4），不再要求任何旁路投递；来宾只保存在内存，**不落配置、参数、
  环境变量、剪贴板或日志**。
- **运行证明**：每个 `Connect` 的 Hello 必须提交 `run_proof = HMAC(run_secret,
  exporter || run_transcript)`。首次 `Pair` **不提交**运行证明：来宾此时还没有本次运行的
  秘密，授权完全来自一次性凭证的通道绑定证明。宿主仍兼容带证明的配对 Hello（将来
  引擎投递经验证后使用），但错误的证明会被拒绝。配对本身不建立会话、不传数据。
- **两阶段登记**：宿主先发 `pairing_grant`（含密封秘密），来宾解出后回
  `pairing_receipt`（绑定秘密本体的回执），宿主校验回执后才写入注册表并回
  `pairing_committed`；来宾只有收到 committed 才保存本地记录。断线/崩溃不会留下
  “宿主已配对、来宾没拿到”的伪状态；重配失败也不会撤销旧记录。交换期间发生撤销
  时，回执被拒且不登记。
- **运行代次**：只由宿主提供并在挑战/接受中下发；来宾没有代次字段，不能上报或抬高
  任何持久代次。来宾只记录 `host_generation_floor`，用于拒绝宿主回滚。
- **同代次**：配对交付的凭据带宿主代次；会话接受帧的代次不一致时来宾丢弃凭据并返回
  `stale_generation`。宿主拒绝运行绑定时（`run_binding_mismatch`）来宾立即丢弃凭据。
- **进程/运行边界**：凭据只在内存。来宾进程重启或宿主新一次运行后，必须由用户在互通页
  重新生成一次性配对码；不存在“免配对重连”的旁路。
- 同一机器新会话取代旧会话；并发超限 `busy`。

## 3. 前置条件

- Rust 1.95（edition 2024）；工作区命令：`cargo test -p guest-protocol`、
  `cargo test -p taovm-guest-host`、`cargo test -p taovm-tools --bins`、
  `cargo test -p taovm-transfer-session`。
- **宿主只监听回环**：适配器绑定 `127.0.0.1:0` 并校验监听地址。
- **来宾对端策略**（`peer_transport`）：
  - `loopback`（默认）：`peer` 必须是回环地址；
  - `stambha_nat`：额外只允许 **`10.0.2.2`** 这一固定别名（Stambha 用户态 NAT 中映射到
    宿主的地址），端口必须非 0；其他 `10.0.2.x`、局域网、公网、`0.0.0.0`、`[::]` 一律拒绝。
    不提供地址扫描或自动发现。
  - `10.0.2.2` 能否真正到达宿主回环端口属于平台事实，**未在本轮验证**（见 §11）。
- 宿主持久身份：Windows DPAPI（用户范围）或 macOS 登录 Keychain；由
  `taovm-secure-store` 提供，宿主适配器与来宾工具共用同一实现。其他平台返回
  `secure_store_unavailable`。
- 来宾持久身份：生产配置用 `store.kind = "platform"`；`memory` 只用于测试。
  `protected_file` 只在 `test-store` feature（开发/测试构建）里存在，发布构建直接拒绝。
- 来宾工具需要控制终端才能配对（`rpassword` 直接打开 tty，不经过 stdin/stdout）。
  没有终端时返回 `protected_input_required`，不会退化成可见输入或读配置文件。

## 4. 传输与信任

- TLS 1.3（rustls/ring），ALPN 固定 `taovm-guest/3`（主版本不变；3.2 的次版本语义
  新增回执/提交帧，最低版本为 3.2）。
- 自签证书，无 CA 链；SAN 为 `host|guest.<machine_uuid>.taovm.invalid`。
- 指纹 = SPKI SHA-256；配对前可用 `host_fingerprint` 预先固定，配对后固定宿主指纹 + UUID；
  来宾由宿主目标/注册表约束。
- 帧：4 字节大端长度 + JSON，64 KiB 上限；半帧超时保留缓冲。
- 可选能力 `clipboard_text`、`clipboard_image`、`clipboard_files`、`file_transfer`、
  `shared_folders` 由两端显式声明才进入交集。产品宿主按配置声明：文本需窄适配器
  就绪；共享服务启用时声明 `shared_folders`/`file_transfer`，但初始记录为空，
  协商成功不代表任何宿主目录可访问。图片/文件剪贴板仍不进入产品默认路径。
- 不支持 TLS 会话恢复/0-RTT。

## 5. 消息

### 5.1 来宾 → 宿主

| type | 字段 | 说明 |
|---|---|---|
| `hello` | `intent`、`versions`、`capabilities`、`machine_uuid`、`fingerprint`、`client_nonce`、`run_proof?` | 每连接首帧；**无 generation 字段**；`run_proof` 首次配对可为 `null`/省略，`connect` 必填 |
| `pairing_proof` | `guest_proof` | 配对证明 |
| `pairing_receipt` | `receipt_proof` | 已解出运行秘密的回执（64 位十六进制） |
| `session_open` | `pairing_id`、`machine_uuid`、`fingerprint` | 已配对会话请求 |
| `ping` / `close` | `seq` / `reason` | 心跳/关闭 |

`run_proof` 转录：`{intent, machine_uuid, client_nonce}` 的紧凑 JSON；连同 TLS exporter
一起用运行秘密 HMAC。

### 5.2 宿主 → 来宾

| type | 字段 | 说明 |
|---|---|---|
| `pairing_challenge` | `session_id`、`pairing_id`、`host`、`host_generation`、`host_nonce`、`protocol`、`capabilities`、`expires_in_ms` | 配对挑战；代次由宿主提供 |
| `pairing_grant` | `pairing_id`、`host_proof`、`paired_at_unix_ms`、`host_generation`、`run_credential` | 配对确认；`run_credential` 为密封运行秘密（**此时尚未登记**） |
| `pairing_committed` | `pairing_id`、`host_generation`、`committed_at_unix_ms` | 回执校验并落盘成功；来宾收到后才保存本地记录 |
| `session_accept` | `session_id`、`protocol`、`capabilities`、`peer`、`host_generation`、心跳参数 | 会话接受 |
| `session_denied` | `reason`、`retry_after_ms` | 拒绝 |
| `pong` / `close` | `seq` / `reason` | 心跳/关闭（含 `superseded`） |

`run_credential` 字段：`host_generation`（必须等于 `pairing_grant.host_generation`）、
`nonce`（48 位十六进制，24 字节）、`ciphertext`（96 位十六进制，32 字节秘密 + 16 字节
认证标签）。长度不符属于协议违规，解密前拒绝。

### 5.3 配对转录

```text
protocol, pairing_id, session_id,
host { machine_uuid, fingerprint }, guest { machine_uuid, fingerprint },
host_generation, host_nonce, guest_nonce, capabilities(sorted)
```

序列化后：

```text
guest_mac = HMAC-SHA256(HKDF(exporter, token, "taovm/pairing/v1/guest-proof"),
                        "taovm-pairing-transcript-v1" || transcript)
host_mac  = 同一转录，domain 换成 "taovm/pairing/v1/host-proof"
```

### 5.4 运行凭据交接（3.2）

```text
key = HKDF-SHA256(salt = TLS exporter, ikm = one-time token,
                  info = "taovm/pairing/v1/run-credential-key")[0..32]
aad = "taovm-run-credential-v1" || transcript_bytes
sealed = XChaCha20-Poly1305(key, nonce=random 24B, aad, plaintext = run_secret 32B)
```

- 宿主只在**配对证明通过、凭证被消费**之后发送 `pairing_grant`；**登记发生在来宾回执之后**：
  密封在发送前完成，登记在回执校验通过、且在注册表锁内确认交换期间没有新增撤销
  后才进行；登记失败则不发 `pairing_committed`。
- 回执 = `HMAC-SHA256(key, "taovm-run-credential-receipt-v1" || transcript || run_secret)`：
  只有真正解出秘密的来宾才能算出它；它不是又一个可转发凭证（绑定本通道与本次转录）。
- 派生发生在 `PairingBook::verify_and_prove` 内部，凭证随即被清除；没有第二次机会
  拿到包装密钥。
- 来宾先验证宿主方向证明，再用自己输入的一次性凭证与当前 exporter 派生同一密钥解封；
  代次必须与挑战一致。任何一步失败都不写配对记录、不留凭据；收到 committed 前失败
  也不会在宿主侧留下登记。
- 密钥与转录同时绑定双方身份、会话标识、配对标识、宿主代次与能力集合：密文不能跨连接、
  跨代次、跨机器重放；被动窃听者即使看到密文也无法离线猜测（exporter 每连接唯一）。

## 6. 工具进程配置（stdin JSON，**不含秘密**）

```json
{
  "peer": "127.0.0.1:54321",
  "peer_transport": "loopback",
  "machine_uuid": "11111111-1111-4111-8111-111111111111",
  "heartbeat_interval_ms": 100,
  "heartbeat_timeout_ms": 600,
  "heartbeat_count": 2,
  "idle_ms": 0,
  "reconnect_attempts": 1,
  "renew_identity_days": 30,
  "host_fingerprint": "<可选：预先固定的宿主证书指纹（64 位十六进制）>",
  "transfer": {
    "staging_root": "<隔离暂存目录>",
    "source_root": "<来宾只读源目录>",
    "download_root": "<可选：取回宿主共享文件的来宾落点>",
    "plan": [
      { "op": "open_data" },
      { "op": "list_share", "mount_index": 0, "path": "文档" },
      { "op": "fetch_share", "mount_index": 0, "path": "文档/说明.txt" },
      { "op": "resume_fetch", "path": "文档/说明.txt" },
      { "op": "send_text", "text": "..." }
    ]
  },
  "store": {
    "kind": "platform",
    "path": "<可选：本用户持久数据目录>"
  }
}
```

| 字段 | 必填 | 约束 |
|---|---|---|
| `peer` | 是 | `ip:port`；按 `peer_transport` 约束，端口非 0 |
| `peer_transport` | 否 | `loopback`（默认）或 `stambha_nat`；后者只额外允许 `10.0.2.2` |
| `machine_uuid` | 是 | 持久身份 UUID，必须等于宿主目标 |
| `heartbeat_*` | 是 | 50ms ≤ 间隔 < 超时 ≤ 300000ms；会话以宿主下发为准 |
| `heartbeat_count` / `idle_ms` | 是/否 | 0 时按 `idle_ms` 空闲观察 |
| `reconnect_attempts` | 否 | 同一进程内、同一代次的重连次数（默认 0）；凭据被拒绝即停止 |
| `renew_identity_days` | 否 | 启动期同钥续期 1..=3650 天 |
| `host_fingerprint` | 否 | 64 位十六进制；给出后证书不一致会在提交配对证明前停止 |
| `reset_guest_identity` | 否 | 删除来宾本地身份与配对记录后重新配对（默认 `false`；只影响本地状态） |
| `transfer` | 否 | 显式启用隔离数据面；缺省完全关闭。共享目录计划只使用宿主公布的挂载序号与相对路径，不接受宿主路径；`fetch_share` 需要 `download_root`；`resume_fetch` 用于取回方向断线续传并核对摘要 |
| `store` | 是 | `platform`（产品）或 `memory`（测试）；`protected_file` 仅测试构建 |

**不存在 `run_secret`、`token`、`pairing_code`、`mode`、`generation` 字段**；携带任一字段会因
未知字段被拒绝。一次性配对码只在启动后由用户从控制终端输入（无回显）；输入允许带
分组 `-` 与空白，工具去掉后严格校验 64 位十六进制。

启动形态：无参数（交互式配对）或 `--agent`（LaunchAgent 入口）。其他参数一律拒绝，
避免秘密进入进程表。

事件（标准输出，只有结构化事实）：

| event | 字段 |
|---|---|
| `paired` | `host_machine_uuid`、`host_fingerprint`、`pairing_id`、`protocol`、`capabilities`、`host_generation`、`run_credential`（凭据所属代次；不输出秘密） |
| `session_opened` | 宿主 UUID/指纹、协议、能力 |
| `heartbeat_ack` | `seq` |
| `session_closed` | `reason` |
| `session_reconnecting` | `attempt` |
| `agent_unavailable` | `code`（`protected_input_required`）、`message`、`action` |
| `transfer_ready` | `host_generation`、`capabilities` |
| `transfer_text_sent` / `transfer_image_sent` / `transfer_file_sent` | 字节数/确认标记，不含内容 |
| `host_actions_received` | 动作数、文本/图片计数、宿主挂载数 |
| `transfer_file_partial` / `recovery_resumed` / `recovery_cancelled` | 恢复验收计数，不含内容 |
| `data_session_closed` | 无字段 |
| `error` | `code`、`message`、`action` |

退出码：0 成功；2 配置/存储/受保护输入/I/O；3 身份/目标/运行绑定/撤销/代次/缺少运行凭据；
4 配对/版本/能力；5 其他运行错误（busy、超时、取代等）；6 数据面/传输集成错误。

## 7. 宿主产品服务（`taovm-guest-host`）

```text
GuestChannelService::new(settings, store_factory)      // 不绑定端口、不读存储
.start(machine_uuid, RunBinding { generation, secret }) // 回环绑定 + 打开宿主权威；同代次且同秘密幂等
.begin_pairing(machine_uuid) -> PairingOffer            // 一次性码（code_hex/grouped）
.cancel_pairing(machine_uuid)                           // 关闭窗口，丢弃内存凭证
.status(machine_uuid) -> GuestHostStatus                // 只读：监听、窗口、宿主指纹、已配对（可离线）、连接、最后错误
.revoke(machine_uuid, fingerprint_hex) -> RevokeOutcome     // 运行中走内存，未启动走离线注册表；已撤销返回 AlreadyRevoked
.reset_local_identity(machine_uuid)                     // 删除宿主身份、通道 UUID 与配对记录（必须先停通道）
.stop(machine_uuid) -> Result<..>                       // 关闭监听与会话，保留身份；第二个实例得到 channel_busy
.generate_run_secret() -> [u8; 32]                      // 系统 CSPRNG；失败即错误，不生成弱随机
```

约束（P12c/P12e）：

- **运行秘密由宿主按引擎确认的存活代次签发**：适配器/manager 不缓存持久秘密；配对确认帧
  里的密文由内存中的 32 字节秘密生成。没有引擎确认就没有可交付的凭据，配对保持禁用。
  已终止的代次不会因为一次迟到确认而重新获得授权（发放器记“已终止最高代次”水位），
  用例在绑完端口后还会复核一次授权，不符合就关掉刚绑的监听。
- **监听准入有界**：`max_concurrent_connections` 同时限制 TLS 前的并发与线程数；满额时
  accept 线程不再取连接，新连接留在内核 backlog，来宾得到可重试的握手超时（不会无限
  建线程，也不会在未认证阶段伪装成身份失败）。
- 每次配对窗口只在用户主动操作时开启；窗口关闭/取消后未知证书在 TLS 阶段即被拒绝。
- **配对登记以回执为前提**：先发 grant，收到 `pairing_receipt` 并校验通过、且注册表锁内
  确认撤销证据（按身份与撤销事件计数，不看条目数）未变化后，才落盘登记并回
  `pairing_committed`。断开/失败不留下登记，也不会撤销旧指纹；交换中被撤销时回执被拒。
- 配对成功：注册表先落盘后替换内存；同机旧指纹撤销；未知证书宽限立即关闭、
  配对窗口被消费。
- 每台机器 `channel.owner.lock` 互斥；离线撤销/重置在锁内。
- `RunBinding::new` 拒绝代次 0；秘密不实现 `Clone`、`Debug` 打码、离开作用域清零。
- **克隆虚拟机**：来宾身份 SAN 绑旧 UUID，宿主以 `machine_identity_mismatch` 拒绝；
  来宾需 `reset_guest_identity: true` 后用新配对码重新配对。
- 适配器不提供“绑定到其他地址”的入口；监听失败只记录原因，不回退到非回环。
- 连接观察者只接收 P12 已认证事实；收到 Data 帧按协议错误关闭。

### 7.1 引擎 → manager 的存活事实与秘密签发（P12e）

P12e 改为**宿主签发**，引擎只提供存活事实：

```text
RunSessionAuthority::confirm_live(machine, generation)   // 引擎真实启动/接管成功且仍受控
RunSessionAuthority::terminate(machine, generation)      // 停止/崩溃/被取代；只清同代次
RunSecretSource::generate() -> [u8; 32]                  // 装配层提供系统 CSPRNG
GuestRunCredentials::state(machine)                      // 只读；不得生成秘密
GuestRunCredentials::issue_for_pairing(machine)          // 用户动作；按确认代次签发一次
```

- 实现：`taovm-application::RunSecretIssuer`（内存；每台机器保留最新代次的存活事实与秘密）。
- 只有 `confirm_live` 记录过的代次才可能签发；同一代次只签发一次（重发配对码/同次重连
  复用同一秘密）；`confirm_live` 新代次立即作废旧秘密；`terminate` 只清匹配代次。
- **仓储不是存活证明**：`ManagerRunCredentials` 仍检查“运行中 + 会话已确认 + 代次一致”，
  但这些只是一致性门槛；没有 `confirm_live` 时返回不可用（fail closed）。
- 当前引擎网关是 `NoEngine`，不会确认任何代次，因此真实配对仍被阻断；应用层与管理器
  都不生成替代秘密、不降级认证。这是**明确的前置条件**，不是可绕过的空实现。
- 接入真实引擎的接线点（正式库，只读参考）：`Manager::open` 先创建发放器，再把
  `RunSessionAuthority` 交给 `WorkbenchEngine`；`WorkbenchEngine::start` 成功后
  `confirm_live(machine, generation)`，`observe` 仅在 `ControlHandle::InProcess` 且状态为
  Running/Paused 时确认（Adopted/Unconfirmed 不确认），`stop` 在引擎确认终止后
  `terminate`。UI/CLI/MCP 不得调用该端口。
- 无回执/超时/存储失败都不会登记；`pairing_not_confirmed` 是可重试的稳定原因。

应用侧端口（`taovm-application::guest`）：`GuestChannelHost`、`GuestRunCredentials`、
`RunSessionAuthority`、`RunSecretSource`；用例外层只做前置条件与快照，不绑定端口、
不读写密钥。

## 8. 失败分支

| 场景 | 来宾 | 宿主 | 处理 |
|---|---|---|---|
| 首次配对，来宾没有运行秘密 | 配对成功并取得凭据 | 记录配对一次、登记身份、交付密封秘密（回执后才登记） | 正常路径；配对本身不开会话 |
| 已配对但本地没有凭据（新进程） | `run_credential_missing`（本地拒绝，不开连接） | 不感知 | 在互通页重新生成配对码 |
| 旧运行秘密 | `run_binding_mismatch`，凭据立即丢弃 | `session_denied` | 重新配对 |
| 宿主换代（新秘密） | `run_binding_mismatch` → 再试为 `run_credential_missing` | — | 重新配对 |
| 一次性码错误 | `pairing_token_mismatch`（消耗一次预算） | `session_denied` | 核对码；预算用尽需重新生成 |
| 一次性码过期 | `pairing_expired` | `session_denied` | 重新生成 |
| 重放已消费的码 | `pairing_already_used` | `session_denied` | 重新生成 |
| 用户取消窗口 | `peer_rejected_channel`（TLS 阶段拒绝） | 不再接受未知证书 | 重新开始配对 |
| 宿主指纹与 `host_fingerprint` 不符 | `host_identity_mismatch`（不提交证明） | 无记录 | 核对证书指纹来源后重试 |
| 非目标机器 UUID | `machine_identity_mismatch` | `session_denied` | 使用宿主目标 UUID；令牌未被消费 |
| 非目标/未知身份（窗口外） | `peer_rejected_channel` | 握手失败 | 先配对 |
| 客户端上报 generation（含 max） | `invalid_config`（工具）/配置未知字段 | — | 移除旧字段 |
| 宿主代次回滚 | `stale_generation` | 会话关闭 | 用新宿主运行实例 |
| 客户端代次与凭据代次不一致 | `stale_generation`，凭据丢弃 | 会话已关闭 | 重新配对 |
| 平台无安全存储 | 连接失败 | `secure_store_unavailable` | 使用受支持平台；不提供明文回退 |
| 没有控制终端（LaunchAgent） | `agent_unavailable` / `protected_input_required` | — | 在终端完成配对 |
| 命令行携带参数 | `arguments_not_accepted` | — | 只从 stdin 读配置 |
| `stambha_nat` 下使用其他地址 | `invalid_input`（本地） | 不触达 | 只能使用 `10.0.2.2` 或回环 |
| 身份槽丢失/损坏、跨机数据根、克隆磁盘 | 见 P12c 表 | 见 P12c 表 | 重置后重新配对，认证不降级 |

## 9. 测试入口（本仓库，单进程）

```powershell
cargo test -p guest-protocol --lib --test loopback
cargo test -p taovm-secure-store
cargo test -p taovm-guest-host
cargo test -p taovm-transfer-session
cargo test -p taovm-tools --bins
```

P12e 新增覆盖（都是真实回环 TCP + rustls，不使用外网）：

- `first_pairing_hands_off_the_run_credential`：无秘密来宾配对 → 取得凭据 → 会话 →
  同次重连 → 新进程返回 `run_credential_missing`；配对记录里不含秘密。
- `expired_or_cancelled_pairing_never_yields_a_credential`：过期与用户取消都不产生凭据。
- `old_run_credential_is_dropped_after_host_restart`：换代拒绝后凭据被丢弃，重新配对后
  绑定新代次。
- `pairing_stops_before_the_proof_when_the_pinned_fingerprint_differs`：指纹不符不提交证明。
- `first_pairing_through_the_service_hands_off_the_run_credential`：经过产品适配器
  （`GuestChannelService` + 回环监听 + 配对窗口）的同一路径。
- `re_pairing_after_a_host_restart_uses_the_new_code`：宿主换代后同一进程用新码重新配对。
- `pairing_is_not_registered_when_the_guest_never_confirms`、
  `revoke_during_the_exchange_blocks_registration`、
  `failed_re_pairing_keeps_the_existing_authorization`：真实 TLS 驱动到 `pairing_grant`
  后断线/撤销，断言持久层不登记、旧授权不丢、撤销不被回执恢复。
- `cleared_revocation_entries_still_block_a_late_receipt`：撤销后又清除条目（计数回到原值）
  时，晚到回执仍被拒绝；撤销证据不是条目数。
- `previous_protocol_3_1_is_rejected_before_pairing`：3.1 端在协商阶段被拒（无单侧已配对）。
- `listener_admission_bounds_workers_and_keeps_errors_retryable`：准入满额返回可重试超时。
- 应用层发放器：无存活事实 fail closed、快照不签发、同代次复用、新代次换秘密、
  迟到终止不降级；装配层验证仓储代次与引擎确认代次必须一致。
- 凭证密封/回执的单元测试：错误凭证/通道/转录/秘密都算不出或解不开，Debug 不输出密文。

双进程（真实宿主/工具进程）验收在隔离工作区完成，未随本仓库发布，由主控独立复验。

## 10. 已验证范围

Windows 11、Rust 1.95、回环随机端口、真实 rustls TLS 1.3；持久身份、目标 UUID、
一次性凭证、宿主代次、撤销/会话取代/并发上限、原子存储、Debug 脱敏、证书续期；
真实 DPAPI 密封与篡改拒绝；真实宿主服务上的配对/连接/撤销/停止；应用层前置条件
（未运行、会话未确认、无运行秘密、无会话）与界面取景器状态机；P12e 的首次配对
凭据交接与两阶段登记（协议库、产品适配器与应用发放器三层，均使用内存存储与回环
地址）；无回执不登记、交换中撤销不登记、重配失败不丢旧授权、准入满额可重试超时。

## 11. 未验证范围

- **真实引擎接线**：本仓库的 `NoEngine` 不会调用 `RunSessionAuthority`，宿主因此不会
  开启真实配对。正式库把 `WorkbenchEngine` 接到该端口的接线**不在本隔离库**；所需事实：
  引擎能在真实启动/接管成功后确认固定代次，并在停止/崩溃/被取代时终止同代次。
- **无 SSH 的真实首次配对**：本条链路的安装介质、真实来宾、真实 NAT/受限转发都未验证。
  `10.0.2.2` 别名只是被**策略允许**，没有实测连通性；需要 P10d 提供 Stambha 用户态 NAT
  的固定端口转发事实（宿主 `127.0.0.1:<port>` ↔ 来宾 `10.0.2.2:<port>`）后另行验收。
- **无回显终端输入**：实现使用 `rpassword` 直接打开 tty（`/dev/tty`、`CONIN$/CONOUT$`），
  单元测试只验证归一化与拒绝路径；未在真实交互终端、macOS 或 LaunchAgent 环境执行。
- **macOS Keychain 适配器**：代码只在 macOS 上编译，本轮在 Windows 上无法编译或运行；
  未在真实 Mac 来宾验证读写、覆盖、拒绝访问与卸载行为。
- **安装包与 LaunchAgent**：`packaging/macos/` 只提供构建/安装脚本与 plist 模板，
  未在 macOS 构建或安装；`--agent` 入口当前只报告“缺少受保护输入”。
- **两阶段配对的真实中断/恢复**：仅在进程内回环用真实 TLS 验证；未在真实来宾断网/
  杀进程场景下验收。
- **跨 VM 真实链路**：VSock/Virtio Serial、独立管理网卡、桥接、宿主入站转发。
- 产品宿主上的数据面接线（P13）、真实系统剪贴板、真实磁盘挂载/目录递归、拖放。
- 多来宾调度、按时间/地址速率限制、长时间运行。
- 应用目录、终端、命令执行、VM 生命周期。
- 跨进程双进程验收未在本仓库运行；由主控复验。
