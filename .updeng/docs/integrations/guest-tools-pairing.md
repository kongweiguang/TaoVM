<!-- @author kongweiguang -->

# TaoVM Tools 配对与连接对接说明（P12c，协议 3.0）

本文面向宿主端与来宾工具端接入方。配对/连接状态协议与 P12b 数据面接线均已在本仓库；
产品宿主服务、应用端口与界面接入见第 7 节。未实现能力在文末单列。

## 1. 双方职责

| 角色 | 职责 |
|---|---|
| 宿主 | 为目标虚拟机配置目标 UUID、本次运行代次与运行秘密；生成一次性凭证；校验证书/目标/运行证明；维护注册表、撤销、会话取代与并发上限 |
| 来宾工具 | 保存持久身份与宿主代次下界；用宿主提供的本次运行秘密证明运行绑定；发起配对/连接、心跳、关闭 |
| 用户 | 在虚拟机上主动开始配对并转述一次性配对码；需要时撤销设备 |

## 2. 授权模型（必读）

- **持久身份**：每台机器一个 ECDSA P-256 自签证书 + 机器 UUID；重启/同钥续期不变。
- **目标机器**：由宿主提供的 `target_machine_uuid` 指定（产品里就是该虚拟机的域内 UUID）；
  来宾 UUID 必须等于它，配对/会话前即校验。
- **一次性凭证**：只对目标机器有效；错误 UUID 即使持有令牌也不会登记。
- **本次运行秘密**：宿主每次运行提供 `run_secret`，来宾通过受保护启动路径获得；每个
  Hello 提交 `run_proof = HMAC(run_secret, exporter || transcript)`。
  **产品当前没有这条受保护投递路径**（见 11 节），因此真实配对保持未就绪。
- **运行代次**：只由宿主提供并在挑战/接受中下发；来宾没有代次字段，不能上报或抬高
  任何持久代次。来宾只记录 `host_generation_floor`，用于拒绝宿主回滚。
- 新宿主运行/新来宾进程使用新运行秘密可直接重连，不需要重新配对；旧秘密得到
  `run_binding_mismatch`。
- 同一机器新会话取代旧会话；并发超限 `busy`。

## 3. 前置条件

- Rust 1.95（edition 2024）；工作区命令：`cargo test -p guest-protocol`、
  `cargo test -p taovm-guest-host`、`cargo test -p taovm-transfer`、
  `cargo test -p taovm-transfer-session`、`cargo test -p taovm-tools --bins`。
- 仅回环：宿主适配器绑定 `127.0.0.1:0` 并校验监听地址；来宾 `peer` 必须是回环 IP。
- 宿主持久身份：Windows DPAPI（用户范围），由 `taovm-secure-store` 提供；宿主适配器与
  来宾工具共用同一实现。非 Windows 返回 `secure_store_unavailable`。
- 来宾持久身份：生产配置用 `store.kind = "platform"`（Windows DPAPI）；`memory` 只用于
  测试。测试专用的 `protected_file` 只在 `test-store` feature（开发/测试构建）里存在，
  发布构建直接拒绝该配置。

## 4. 传输与信任

- TLS 1.3（rustls/ring），ALPN 固定 `taovm-guest/3`。
- 自签证书，无 CA 链；SAN 为 `host|guest.<machine_uuid>.taovm.invalid`。
- 指纹 = SPKI SHA-256；已配对后固定宿主指纹 + UUID；来宾由宿主目标/注册表约束。
- 帧：4 字节大端长度 + JSON，64 KiB 上限；半帧超时保留缓冲。
- 可选能力 `clipboard_text`、`clipboard_image`、`clipboard_files`、`file_transfer`
  由两端显式声明才进入交集。**产品宿主适配器当前不声明这些能力**，数据面接线属于 P13。
- 不支持 TLS 会话恢复/0-RTT。

## 5. 消息

### 5.1 来宾 → 宿主

| type | 字段 | 说明 |
|---|---|---|
| `hello` | `intent`、`versions`、`capabilities`、`machine_uuid`、`fingerprint`、`client_nonce`、`run_proof` | 每连接首帧；**无 generation 字段** |
| `pairing_proof` | `guest_proof` | 配对证明 |
| `session_open` | `pairing_id`、`machine_uuid`、`fingerprint` | 已配对会话请求 |
| `ping` / `close` | `seq` / `reason` | 心跳/关闭 |

`run_proof` 转录：`{intent, machine_uuid, client_nonce}` 的紧凑 JSON；连同 TLS exporter
一起用运行秘密 HMAC。

### 5.2 宿主 → 来宾

| type | 字段 | 说明 |
|---|---|---|
| `pairing_challenge` | `session_id`、`pairing_id`、`host`、`host_generation`、`host_nonce`、`protocol`、`capabilities`、`expires_in_ms` | 配对挑战；代次由宿主提供 |
| `pairing_grant` | `pairing_id`、`host_proof`、`paired_at_unix_ms`、`host_generation` | 配对确认 |
| `session_accept` | `session_id`、`protocol`、`capabilities`、`peer`、`host_generation`、心跳参数 | 会话接受 |
| `session_denied` | `reason`、`retry_after_ms` | 拒绝 |
| `pong` / `close` | `seq` / `reason` | 心跳/关闭（含 `superseded`） |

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

## 6. 工具进程配置（stdin JSON）

```json
{
  "mode": "pair",
  "peer": "127.0.0.1:54321",
  "machine_uuid": "11111111-1111-4111-8111-111111111111",
  "heartbeat_interval_ms": 100,
  "heartbeat_timeout_ms": 600,
  "heartbeat_count": 2,
  "idle_ms": 0,
  "renew_identity_days": 30,
  "run_secret": "<64 位十六进制宿主本次运行秘密>",
  "token": "<64 位十六进制一次性凭证>",
  "transfer": {
    "staging_root": "<隔离暂存目录>",
    "source_root": "<来宾只读源目录>",
    "plan": [{ "op": "open_data" }, { "op": "send_text", "text": "..." }]
  },
  "store": {
    "kind": "platform",
    "path": "<可选：本用户持久数据目录>"
  }
}
```

| 字段 | 必填 | 约束 |
|---|---|---|
| `mode` | 是 | `pair` 或 `connect` |
| `peer` | 是 | 回环 `ip:port` |
| `machine_uuid` | 是 | 持久身份 UUID，必须等于宿主目标 |
| `heartbeat_*` | 是 | 50ms ≤ 间隔 < 超时 ≤ 300000ms；会话以宿主下发为准 |
| `heartbeat_count` / `idle_ms` | 是/否 | 0 时按 `idle_ms` 空闲观察 |
| `renew_identity_days` | 否 | 启动期同钥续期 1..=3650 天 |
| `reset_guest_identity` | 否 | 删除来宾本地身份与配对记录后重新配对（默认 `false`；只影响本地状态） |
| `run_secret` | 是 | 宿主本次运行秘密；不持久化、不打印 |
| `token` | pair 必填 | connect 携带会报错 |
| `transfer` | 否 | 显式启用隔离数据面；缺省完全关闭 |
| `store` | 是 | `platform`（产品，Windows DPAPI）或 `memory`（测试）；`protected_file` 仅测试构建 |

**没有 `generation` 字段**；携带它（包括 `u64::MAX`）会因未知字段被拒绝。配对码输入
允许带分组分隔符，工具解析前去掉 `-` 与空白。

事件：

| event | 字段 |
|---|---|
| `paired` | `host_machine_uuid`、`host_fingerprint`、`pairing_id`、`protocol`、`capabilities`、`host_generation` |
| `session_opened` | 宿主 UUID/指纹、协议、能力 |
| `heartbeat_ack` | `seq` |
| `session_closed` | `reason` |
| `transfer_ready` | `host_generation`、`capabilities` |
| `transfer_text_sent` / `transfer_image_sent` / `transfer_file_sent` | 字节数/确认标记，不含内容 |
| `host_actions_received` | 动作数、文本/图片计数、宿主挂载数 |
| `transfer_file_partial` / `recovery_resumed` / `recovery_cancelled` | 恢复验收计数，不含内容 |
| `data_session_closed` | 无字段 |
| `error` | `code`、`message`、`action` |

退出码：0 成功；2 配置/存储/I/O；3 身份/目标/运行绑定/撤销/代次；4 配对/版本/能力；
5 其他运行错误（busy、超时、取代等）；6 数据面/传输集成错误。

## 7. 宿主产品服务（`taovm-guest-host`）

```text
GuestChannelService::new(settings, store_factory)      // 不绑定端口、不读存储
.start(machine_uuid, RunBinding { generation, secret }) // 回环绑定 + 打开宿主权威；同代次且同秘密幂等
.begin_pairing(machine_uuid) -> PairingOffer            // 一次性码（code_hex/grouped）
.cancel_pairing(machine_uuid)                           // 关闭窗口，丢弃内存凭证
.status(machine_uuid) -> GuestHostStatus                // 只读：监听、窗口、已配对（可离线）、连接、最后错误
.revoke(machine_uuid, fingerprint_hex) -> RevokeOutcome     // 运行中走内存，未启动走离线注册表；已撤销返回 AlreadyRevoked
.reset_local_identity(machine_uuid)                     // 删除宿主身份、通道 UUID 与配对记录（必须先停通道）
.stop(machine_uuid) -> Result<..>                       // 关闭监听与会话，保留身份；第二个实例得到 channel_busy
```

约束：

- `settings.channel_root` 默认 `<数据根>/guest`；每台虚拟机在 `guest/<uuid>/` 下有独立
  平台安全存储（DPAPI）身份与配对注册表。
- **停止跟随虚拟机**：装配层在虚拟机停止成功后调用 `stop`；本进程没有该通道时也在
  owner 锁内确认没有其他实例在监听，否则返回 `channel_busy`。应用用例对“不在运行/暂停”
  的机器不再透传监听、地址、会话、配对窗口与代次（已配对列表与注册表错误保留）。
  重复 stop 时若机器已不在运行、通道仍被其他进程持有，错误会写明“虚拟机已停止，
  但来宾互通仍需处理”并指向另一个 TaoVM 进程。
- **旧代次通道**：应用用例每次读快照都核对通道绑定的运行代次；已不在运行/暂停，或
  绑定代次与当前已确认会话不符时，由服务端关闭该旧通道（同机同代次的新通道不关）。
  关闭失败时快照不展示旧监听/会话/配对窗口，给出 `channel_binding_stale` 阻断，
  刷新因此收敛；旧配对码随旧通道一起失效。
- **Tools 开关**：`spec.guest_tools=false` 时应用层不调用 `start`/`begin_pairing`，
  快照给出 `guest_tools_disabled`；适配器本身不自行启用能力。
- **身份缺失**：宿主身份槽不存在但注册表仍有已配对来宾时，`start` 返回
  `host_identity_missing`，不新建身份（新建会换掉宿主指纹，旧来宾全部失效）；
  只能由用户确认后 `reset_local_identity`。
- **离线注册表**：通道未启动时 `status()` 仍从安全存储读出已配对来宾；读取失败写入
  `registry_error`。应用重启后可列出并撤销，不再依赖内存通道。
- **互斥**：每台机器一把 OS 文件锁 `channel.owner.lock`。运行中的通道持有它；离线撤销/
  重置在锁内执行。另一个实例尝试同时操作时得到 `channel_busy`。
- **运行绑定**：`Channel` 只保存 `SHA-256(domain || generation || secret)` 摘要。同代次+
  同秘密才视为同一次运行；同代次换秘密（旧库恢复/引擎复用代次）会重建通道，旧秘密
  得到 `run_binding_mismatch`。
- **UUID 槽损坏**：跨机/跨用户复制数据根后 `HOST_UUID_SLOT` 无法解密，`start` 返回
  `host_uuid_corrupt` 并指向重置；重置会删除该槽（删除不需要解密），后续启动重建。
- **撤销结果**：适配器只返回“是否真实移除了记录”。应用层把它分为 `Revoked` /
  `AlreadyRevoked`；对已撤销指纹的再次撤销不改变任何状态，界面不得提示成功。
- **来宾身份重置**：来宾磁盘克隆导致 SAN 绑旧 UUID 时，`load_or_create_identity`
  返回 `guest_identity_reset_required`（宿主侧为 `host_identity_reset_required`），
  提示使用 `reset_guest_identity` 后重新配对。
- `RunBinding::new` 拒绝代次 0；秘密不实现 `Clone`、`Debug` 打码、离开作用域清零。
- **克隆虚拟机**：来宾身份证书 SAN 绑定旧机器 UUID，宿主会以 `machine_identity_mismatch`
  拒绝。来宾需要以 `reset_guest_identity: true` 丢弃本地身份与配对记录，再用新 UUID 与
  宿主的一次性码重新配对；宿主侧对应的是确认式 `reset_local_identity`。两者都不降低认证。
- 适配器不提供“绑定到其他地址”的入口；监听失败只记录原因，不回退到非回环。
- 连接观察者只接收 P12 已认证事实；收到 Data 帧按协议错误关闭（本版本不声明数据面能力）。

### 7.1 引擎→manager 运行秘密交付（窄契约）

```text
RunSessionCredentialSink::begin(machine, generation, secret)   // 会话开始，代次已固定
RunSessionCredentialSink::end(machine, generation)             // 停止/崩溃/被取代；只清除同代次
RunSessionCredentialQuery::credential(machine, generation)     // 只返回同代次记录
```

- 实现：`RunSessionCredentialLedger`（内存账本，每台机器只保留最新一次运行）。
- manager 持有同一实例：`Manager::run_session_credential_sink()` 是引擎适配器的唯一接线点；
  `ManagerRunCredentials` 只在机器运行中、会话被引擎确认、且账本有同代次记录时才返回可用。
- 当前引擎网关是 `NoEngine`，不会调用 sink，因此配对在真实会话出现之前保持禁用；
  应用层与管理器都不生成替代秘密、不降级认证。
- `end` 只删除匹配代次：迟到的旧会话关闭不能抹掉新会话的凭据。

应用侧端口（`taovm-application::guest`）：`GuestChannelHost`、`GuestRunCredentials`，
用例外层只做前置条件与快照，不绑定端口、不读写密钥。

隔离验收使用的宿主示例进程（`host-acceptance`）**不随本仓库发布**；它只是验收夹具，
不能当作产品宿主。

## 8. 失败分支

| 场景 | 来宾 | 宿主 | 处理 |
|---|---|---|---|
| 旧快照/旧运行秘密 | `run_binding_mismatch` | `session_denied` | 用宿主本次启动秘密重新启动来宾 |
| 非目标机器 UUID（窗口内） | `machine_identity_mismatch` | `session_denied` | 使用宿主目标 UUID；令牌未被消费 |
| 非目标/未知身份（窗口外） | `peer_rejected_channel` | 握手失败 | 先配对 |
| 客户端上报 generation（含 max） | `invalid_config`（工具）/配置未知字段 | — | 移除旧字段 |
| 宿主代次回滚 | `stale_generation` | 会话关闭 | 用新宿主运行实例 |
| 凭证错误/过期/重放/预算 | `pairing_*` | `session_denied` | 重新生成凭证 |
| 虚拟机已停止 | 会话断开 | 应用层抑制监听/会话，装配层已 `stop` | 重新启动并重新配对/重连 |
| 另一个实例持有通道 | — | `channel_busy` | 在持有者中停止，或等它退出 |
| 身份槽丢失但仍有配对 | 握手失败 | `host_identity_missing` | 确认后重置本机通道身份，再重新配对 |
| 未知必需能力/版本 | 对应稳定码 | `session_denied` | 升级或移除要求 |
| 已撤销 | `identity_revoked` | `session_denied` 或 `revoked` 关闭 | 重新配对 |
| 同机新会话 | `superseded` | `session_closed.reason=superseded` | 重建会话 |
| 并发超限 | `busy` | `session_denied` | 稍后重试 |
| 静默超时/宿主退出 | `heartbeat_timeout` / `server_shutdown` | `session_closed` | 新会话/重启后重连 |
| 平台无安全存储 | 连接失败 | `secure_store_unavailable` | 使用受支持平台；不提供明文回退 |
| 跨机/跨用户数据根 | 连接失败 | `host_uuid_corrupt` | 重置本机通道身份后重新配对 |
| 来宾磁盘克隆 | `guest_identity_reset_required` | — | 以 `reset_guest_identity` 重建来宾身份后重新配对 |
| 宿主身份与当前机器不符 | — | `host_identity_reset_required` | 宿主侧重置本机通道身份后重新配对 |

## 9. 测试入口（本仓库，单进程）

```powershell
cargo test -p guest-protocol --lib --test loopback
cargo test -p taovm-secure-store
cargo test -p taovm-guest-host
cargo test -p taovm-transfer
cargo test -p taovm-transfer-session
cargo test -p taovm-tools --bins
cargo test -p taovm-application --lib
cargo test -p taovm-manager --lib
cargo test -p taovm-ui --lib
```

`taovm-guest-host` 的用例使用进程内回环与内存存储工厂做配对/连接/撤销/离线撤销/
同代次换秘密/重置；`taovm-secure-store` 另有两条 Windows DPAPI 用例（往返与篡改拒绝），
真实调用系统保护接口，但不读写用户密钥库。`taovm-tools` 的默认测试构建断言测试专用
存储不在配置里；需要测试该夹具时显式加 `--features test-store`。

双进程（真实宿主/工具进程）验收在隔离工作区完成，未随本仓库发布，由主控独立复验。

## 10. 已验证范围

Windows 11、Rust 1.95、回环随机端口、真实 rustls TLS 1.3；持久身份、目标 UUID、
运行秘密、一次性凭证、宿主代次、撤销/会话取代/并发上限、原子存储、Debug 脱敏、
证书续期；真实 DPAPI 密封与篡改拒绝；真实宿主服务上的配对/连接/撤销/停止；
应用层前置条件（未运行、会话未确认、无运行秘密、无会话）与界面取景器状态机。

## 11. 未验证范围

- **运行秘密投递**：真实引擎把本次运行秘密经受保护启动路径交给来宾的链路未实现；
  窄契约（sink/ledger）已定义并在自有夹具测试，但 `NoEngine` 不会调用，产品内因此在
  配对前明确阻断。
- **跨 VM 真实链路**：VSock/Virtio Serial/独立管理网卡、NAT/桥接、宿主入站转发。
- **Tools 安装与首次引导**：安装包、只读安装介质、macOS LaunchAgent、TCC/Accessibility。
- **平台安全存储**：只有 Windows DPAPI 有实现与测试；macOS Keychain / Linux 密钥环
  未适配，`taovm-secure-store` 在那些平台返回“未适配”，不宣称验收。
- 产品宿主上的数据面接线（P13）、真实系统剪贴板、真实磁盘挂载/目录递归、拖放。
- 多来宾调度、按时间/地址速率限制、长时间运行。
- 应用目录、终端、命令执行、VM 生命周期。
- 跨进程双进程验收未在本仓库运行；由主控复验。
