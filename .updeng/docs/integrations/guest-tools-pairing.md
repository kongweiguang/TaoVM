<!-- @author kongweiguang -->

# TaoVM Tools 配对与连接对接说明（P12e/P12h/P12i，协议 3.3）

本文面向宿主端与来宾工具端接入方。P12e 的重点是**首次配对**：没有 SSH、没有
共享剪贴板、没有预先投递的运行秘密时，来宾如何用宿主互通页上一次性显示的授权
凭证换取本次运行凭据。未实现与未验证能力在文末单列。

## 1. 双方职责

| 角色 | 职责 |
|---|---|
| 宿主 | 为目标虚拟机配置目标 UUID、本次运行代次与运行秘密；每台机器固定一个回环端口并持久化（首次选取，后绪复用；被占用时阻断）；只在用户主动操作时开启短时配对窗口；校验证书/目标/凭证证明/设备刷新证明；维护注册表、撤销、会话取代与并发上限 |
| 来宾工具 | 保存持久身份与宿主代次下界；在控制终端无回显输入一次性配对码；配对成功后把运行凭据写入平台安全存储（绑定身份/宿主/配对/代次）；旧秘密失效时用持久身份与新鲜性证明向宿主续期；每个 Connect 提交运行证明或刷新证明；心跳、关闭、同次运行内与同代次重连；无终端的 `--agent` 只用已持久化凭据 |
| 用户 | 在宿主互通页主动开始配对，核对宿主指纹，把一次性配对码输入到已确认虚拟机的来宾终端；需要时撤销设备 |

## 2. 授权模型（必读）

- **持久身份**：每台机器一个 ECDSA P-256 自签证书 + 机器 UUID；重启/同钥续期不变。
- **目标机器**：由宿主提供的 `target_machine_uuid` 指定（产品里就是该虚拟机的域内 UUID）；
  来宾 UUID 必须等于它，配对/会话前即校验。
- **一次性凭证**：只对目标机器有效；错误 UUID 即使持有令牌也不会登记；短时、单次、
  带失败预算，重新生成会立即作废旧码。
- **本次运行秘密**：宿主每次运行一份 32 字节随机秘密，**宿主侧不持久化**。P12e 起由
  **配对确认帧**交付给来宾（见 §5.4），不再要求任何旁路投递；秘密本身不落配置、参数、
  环境变量、剪贴板或日志。来宾侧只按 P12h 的规则写入平台安全存储（见下），且只对
  同一宿主代次有效。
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
- **持久运行凭据（P12h）**：交互式配对成功后，来宾把运行秘密写入 `SecureStore` 的
  `credential.guest.v1` 槽位（产品为 DPAPI / Keychain），记录同时绑定来宾机器 UUID、
  宿主机 UUID + 指纹、配对标识与宿主代次。加载时逐项校验：`credential_identity_mismatch`、
  `credential_pairing_mismatch`、`credential_stale_generation`、`credential_corrupt`、
  `credential_version_unsupported` 都直接拒绝，不发任何帧。记录只对**同一宿主代次**
  有效：宿主换代时旧凭据被拒，来宾随即清除该槽位并发起一次续接请求。
- **续接需要本机用户批准（P12j/P12k，协议 3.3）**：已配对设备在旧运行秘密失效后，
  用持久身份对「TLS exporter + 客户端随机数 + 一次性尝试随机数」签名，向宿主请求
  **当前**代次的运行秘密。宿主**不会自动签发**：它先返回 `RefreshPending`（请求标识、
  绝对到期时间与**6 位临时确认码**），用户在互通页核对设备与确认码后选择允许；
  批准只对这条请求、当前代次与这份证明有效，短时且**原子消费一次**，其有效期与
  待批窗口**相互独立**（批准把请求寿命延长到批准结束；批准到期回到待批）。
  同一台来宾的**单槽拒绝竞争者**：另一实例/旧请求/无标识的尝试得到
  `refresh_conflict`，不能覆盖已有批准。拒绝/撤销/接管/离线/超时都会让请求作废；
  没有持久计数与水位。
- **进程/运行边界**：同代次、持有运行证明的正常断线直接重连，不需要批准；宿主新一次
  运行（新秘密、新代次）时需要用户在宿主互通页批准一次续接，**不需要**重新输入配对码。
  撤销、签名无效、请求被拒等例外会要求重新配对或重新发起。`--agent` 入口没有控制
  终端，只能读持久凭据并在批准窗口内等待，不能配对、不能重置身份，也**不能代批**。
- **稳定端点（P12i/P12j）**：每台虚拟机在首次开始配对时选取一个回环端口（`127.0.0.1`）
  并写入本机受保护状态；之后停止/重启/换代都复用同一端口，且永不与这台机器已配置的
  宿主端口转发抢同一端口（启动时作为避让列表）。端口被其他进程占用时返回
  `listener_port_in_use`，不换端口、不信任占用者；显式“重置通道端口”才会重新选取。
  监听永远只绑回环。Ubuntu Continue+Tools 因 QEMU argv 必须在启动前确定端口，会在
  `prepare_listener` 时预绑定并持久化同一固定端口（只监听 127.0.0.1、尚未授权、
  不可配对），QEMU 启动确认后由 `start` 接管；启动失败/取消由
  `release_prepared_listener` 释放。此时该端口由本机环境固定使用，不再等待“首次配对”
  才选端口；实例重置/预绑定未释放时重置端口会按“需先停止”拒绝。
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
  - `ubuntu_guestfwd`：Ubuntu Continue+Tools 的固定 guestfwd 入口，只额外允许
    **`10.0.2.100:47823`**（地址与端口都必须完全一致；回环仍可用于本机定向测试）；
    旧 `guestfwd` 名称、端口不符、`10.0.2.2`、其他 `10.0.2.x`、局域网/公网/未指定
    地址或默认模式一律拒绝。该端点与启动模板同步，**QEMU `guestfwd + restrict=on`
    组合、固定端口时序与真实可达性均未验证**，不得据此宣称 Linux 来宾网络可用。
  - `10.0.2.2` 与 `10.0.2.100:47823` 能否真正到达宿主回环端口属于平台事实，
    **未在本轮验证**（见 §11）；`ubuntu_guestfwd` 必须由宿主固定 guestfwd 参数配套，
    不能在普通 NAT 下使用。
- 宿主持久身份：Windows DPAPI（用户范围）、macOS 登录 Keychain 或 Linux 内核用户
  keyring 的 TaoVM 专用槽位；由 `taovm-secure-store` 提供，宿主适配器与来宾工具
  共用同一实现。Linux 只操作 TaoVM 命名空间下的专用 `user` key，不读取密码、
  Secret Service、现有密钥环条目或账户数据库，不落明文文件；keyring 被禁用/拒绝时
  在配对前返回 `secure_store_unavailable`，仅保证同一内核启动内同一用户可见（不承诺
  跨重启持久化）；`open` 会以 4096 字节探测 key（固定描述
  `taovm:guest-secret:v1:probe`，每次先清理上次强杀遗留的同一探测 key，异常最多
  残留一条、不按进程累积）完整验证 add/search/read/unlink 与当前配额，
  `EDQUOT`/seccomp 拦截 add_key 也在配对前映射为 `secure_store_unavailable`；
  后续运行中配额/权限变化 fail closed 为 `secure_store_failure`。其他平台返回
  `secure_store_unavailable`。
- 来宾持久身份：生产配置用 `store.kind = "platform"`；`memory` 只用于测试（Linux
  一次性验收可用显式 `memory`，但必须注明不验证重启持久化）。
  `protected_file` 只在 `test-store` feature（开发/测试构建）里存在，发布构建直接拒绝。
- 来宾工具需要控制终端才能配对（`rpassword` 直接打开 tty，不经过 stdin/stdout）。
  交互式提示使用简洁 ASCII `TaoVM pairing code (hidden input, Enter): `，避免
  Linux 纯文本控制台缺少 CJK 字库时中文乱码。没有终端时返回
  `protected_input_required`，不会退化成可见输入或读配置文件。
- 宿主 `taovm-guest-host`、`taovm-manager` 与 `guest-protocol` 仅对本进程已登记
  受控的 Ubuntu Continue+Tools `(machine, generation)` 使用 guestfwd 串行 TLS
  会话（直连保持原样）：管理器与宿主适配器共享登记表，每次启动/重连都按权威
  运行事实重新选择模式，停止通道后同代次重连仍为 guestfwd；停机、启动失败
  清理、新代次、普通直连与其它机器回退 Direct，`prepare_listener` 只预留端口。
  尚无首字节的空闲等待以
  100ms 切片检查停止并受 120 秒总上限约束，读到 ClientHello 后按实时配对窗口
  选择 TLS 策略；首字节后的半包补齐、旧记录丢弃（最多 8 条）与握手共用
  `handshake_timeout` 总 deadline，停止/关闭有界且配对登记前检查 stop。按 TLS
  记录边界缓冲，流对齐的协议拒绝、`PeerClosed` 与 TLS 握手期拒绝保留流供重试，
  流不对齐或其它 TLS/IO/超时错误关闭 TCP 让 QEMU 重连。冷启预连接 120 秒到期后
  宿主断开旧 TCP，chardev 的 1000ms 重连空窗内首次 TLS 可能以 `timeout at handshake`
  失败而宿主没有失败记录；只有显式配置 `peer_transport=ubuntu_guestfwd` 时，来宾
  才在 TLS 握手完成前（未发送 Hello/PairingProof）最多尝试 2 次，间隔 1100ms，
  只重试握手超时/对端断开/暂态连接错误；普通直连/回环不开启恢复并保持原错误
  分类。进入配对阶段后绝不自动重试、不重复使用码，也不执行任何操作。该复用不
  弱化 TLS/ALPN/Hello/运行证明/撤销校验，也不支持单条 guestfwd 流并发多路复用；
  Tools 配对与会话保持串行。真实 QEMU `restrict=on` 与 Ubuntu 来宾链路仍待实机验收。

## 4. 传输与信任

- TLS 1.3（rustls/ring），ALPN 固定 `taovm-guest/3`（主版本不变；3.3 的次版本语义
  新增 `refresh` 与 `session_accept.run_credential`，最低版本为 3.3，3.2 端在协商阶段
  被拒，避免半套续期语义）。
- 自签证书，无 CA 链；SAN 为 `host|guest.<machine_uuid>.taovm.invalid`。
- 指纹 = SPKI SHA-256；配对前可用 `host_fingerprint` 预先固定，配对后固定宿主指纹 + UUID；
  来宾由宿主目标/注册表约束。
- 帧：4 字节大端长度 + JSON，64 KiB 上限；有效等待期内半帧缓冲保留并在读后
  重新校验剩余期限。活动会话的 socket IO 超时（`heartbeat.poll_slice()`，≤500ms）
  只是轮询切片，不是单次请求或整帧发送的期限：`GuestSession::request_data`/
  `recv_data`/`wait_pong` 使用协商的 `heartbeat.timeout` 作为端到端期限，
  `send_data`/`ping` 的整帧写与宿主活动会话回复同样使用该总期限；底层读受剩余
  期限与轮询切片约束，写按剩余整帧期限约束（含 TLS 记录被 TCP 慢速拆片），慢速
  连续字节或对端不读不能绕过；宿主发送回复时以非阻塞就绪等待短切片检查 stop/
  撤销/会话取代，阻塞写也能及时按对应关闭原因中止半帧并 poison 传输，不等待
  心跳总期限；纯空闲到期为 `heartbeat_timeout`，半帧到期为
  `timeout at frame`，Close/断连/协议错误立即返回。真实发送失败统一 poison
  传输并硬中止套接字，不 flush 残留 TLS 缓冲、不发送 close_notify；会话置 Failed
  且不得再收发或重放（旧请求/旧响应无请求关联号）；本地序列化/帧大小/负载预检
  错误在写流前返回，保持原错误码且不终止会话。不重发非幂等请求、不自动重连；
  宿主活动读取、可取消回复发送与有界 stop/撤销检查同样受总期限约束，握手/配对阶段的
  超时、单帧上限与拒绝约束不变。
- 可选能力 `clipboard_text`、`clipboard_image`、`clipboard_files`、`file_transfer`、
  `shared_folders`、`guest_exec`、`apps` 由两端显式声明才进入交集（Tools 一次声明并集，不互相覆盖）。产品宿主按配置声明：文本需窄适配器
  就绪；共享服务启用时声明 `shared_folders`/`file_transfer`，但初始记录为空，
  协商成功不代表任何宿主目录可访问。文件剪贴板仍不进入产品默认路径；图片剪贴板需该机器 `clipboard_images=true` 且图片适配器 `image_readiness=Ready`（同时声明 `file_transfer`），未验证平台（如 macOS 图片路径）明确不可用，不会因文本就绪而声明。应用助手中继只在双方声明 `apps` 时启用，附着在同一已认证会话；宿主不发送 helper 路径/参数/命令行，也不新增监听。
- 来宾 Tools 的 	ransfer.text_sync.images 默认 alse；显式设为 	rue 且所选适配器图片就绪时，握手声明 clipboard_image 与 ile_transfer，事件 	ransfer_ready/gent_data_ready 带 image_adapter/image_capability/image_ready/image_blocker。系统适配器在 Windows 支持文本与有界 PNG 图片；macOS 图片路径报告不可用。SendImage 计划先按文件长度/上限做有界读取再校验 PNG；不接受任意命令或真实剪贴板正文。只接收方向不读本地剪贴板也不报错（避免后台代理因 direction_disabled 退出）。
- 不支持 TLS 会话恢复/0-RTT。

## 5. 消息

### 5.1 来宾 → 宿主

| type | 字段 | 说明 |
|---|---|---|
| `hello` | `intent`、`versions`、`capabilities`、`machine_uuid`、`fingerprint`、`client_nonce`、`run_proof?`、`refresh?` | 每连接首帧；**无 generation 字段**；`run_proof` 与 `refresh` 互斥；首次配对两者都省略，`connect` 必须二选一 |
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
| `session_accept` | `session_id`、`protocol`、`capabilities`、`peer`、`host_generation`、心跳参数、`run_credential?` | 会话接受；仅刷新的 Connect 携带新代次运行秘密 |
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

### 5.5 批准式续接（3.3）

已配对设备在旧运行秘密失效（宿主受控重启/换代）后，用持久身份请求**当前**代次的
运行秘密；**没有本机用户批准就不会签发**：

```text
proof 转录 = { intent: connect, machine_uuid, client_nonce, exporter(64 hex),
               attempt_nonce(64 hex), request_id? }
签名       = ECDSA-P256(guest 身份私钥,
                "taovm-device-refresh-proof-v1" || proof转录字节)

host → guest: RefreshPending { request_id, expires_in_ms, confirmation_code }   // 等待在本连接回执确认码并等待用户批准
guest → host: RefreshConfirm { request_id, confirmation_code }                  // 仅在同一条活跃 TLS 连接上回执/轮询
host → guest: SessionAccept { ..., run_credential }                             // 仅在已回执 + 用户批准 + 同连接轮询后

grant 转录 = { intent: connect, session_id, host, guest, host_generation,
               client_nonce, attempt_nonce, request_id, capabilities(sorted) }
key = HKDF-SHA256(salt = TLS exporter,
          ikm = "taovm-device-refresh-v1",
          info = "taovm/device-refresh/v1/run-credential-key")
aad = "taovm-device-refresh-grant-v1" || grant转录字节
sealed = XChaCha20-Poly1305(key, nonce=随机 24B, aad, plaintext = 当前 run_secret)
```

- 首次请求不带 `request_id`。宿主核对目标 UUID、注册表、撤销与签名后：
  - 若**已有一条活动请求**（待批或已批准），其它连接/进程（即使持有同一长期密钥）
    一律得到 `refresh_conflict`（`session_denied`，带 `retry_after_ms`），**不覆盖**、
    不延长、不发凭据；连接断开或超时释放请求，后来者只能发起需要新批准与新码的新请求；
  - 否则为该连接创建一条待批请求，生成 6 位**单次会话确认码**，在
    `GuestHostStatus.pending_refresh` 与 `RefreshPending` 中提供；此时不签发任何凭据。
    待批/已批准的 `RefreshRequestView`（以及应用层 `GuestRefreshRequest`）同时带出
    本次握手协商后的能力交集 `capabilities`；界面不得从本机配置或旧配对记录推断。
- **绑定单次活跃会话**：来宾必须在发起请求的同一连接上发送 `RefreshConfirm` 回执该确认码；
  宿主只接受来自该连接实例且代码匹配的回执，此后本机用户才可批准。审批期间连接保持
  打开，来宾每次 `retry_refresh` 都在同连接上重发同一回执来轮询；宿主在收到已批准后
  的下一次同连接回执时原子消费批准并立即返回 `SessionAccept`（接受帧总落在来宾正在
  读取的短窗口内）。确认回执等待最多 5 秒，等待循环 100ms 切片；每次有界读取
  （包括单个 TLS 记录被慢速分片）都受切片与确认期限约束，到期/停止/撤销时及时
  返回，不能用慢字节延长确认上限。
- 用户在互通页核对设备（完整机器 UUID、完整指纹）与单次会话确认码后选择“允许接入”。
  批准卡必须同时显示本次协商能力：包含 `guest_exec` 时必须明确列出命令/终端执行能力
  与风险（可能读取或修改来宾账户可访问数据、按宿主允许列表产生高影响操作），要求
  用户先勾选“我已知晓本次续接包含命令执行能力及风险”后批准按钮才可用，按钮文案
  改为“允许接入（含命令执行）”；未包含或旧快照空能力时必须明确显示“未协商
  `guest_exec`”、批准不会开启命令执行，按钮为“允许接入（不含命令执行）”。
  批准只对该 `request_id`、该设备、该连接实例、当前代次与该 `attempt_nonce` 有效；
  待批 180s / 批准 60s / 单会话绝对硬上界 300s，且只能被一次接入**原子消费**；批准会
  延长请求寿命到批准结束，待批到期不会删掉一个有效批准，但重复批准不会越过硬上界。
- **确认码不落盘**：它只存在于发起请求的来宾进程内存、该进程的交互终端（`/dev/tty` /
  `CONOUT$`）或系统界面与宿主界面；不写文件、不进事件/日志/自动化证据，协议与界面的
  `Debug` 固定打码。后台代理无可用交互终端时不会显示代码（`confirmation_displayed=false`）；
  长期身份密钥本身不足以自动接入，且 TaoVM 不保证区分同一来宾用户下的所有进程。
- 若连接在兑换前断开/被关闭/过期/用户“重新请求”，宿主释放该连接名下的请求与
  未消费批准；后来连接只能发起新请求并获得新确认码。旧证明跨连接不可重放（exporter
  绑定），旧快照必须得到新的用户批准才能接入。
- 待批/批准到期后请求回到待批（给新窗口），界面重新显示按钮；拒绝/过期/已被消费 /
  撤销/连接结束均清理对应内存状态；宿主状态只在内存中，因此离线/接管后自然作废。
- 没有持久引导计数或水位：不存在“持钥副本把水位推高、锁死真机”的路径。
- 固定端口只保证端点不变，**不**参与续接授权。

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
    "source_root": "<可选：来宾只读源目录>",
    "download_root": "<可选：取回宿主共享文件的来宾落点>",
    "text_sync": {
      "adapter": "system",
      "direction": "both",
      "readiness": "permission_required"
    },
    "plan": [
      { "op": "open_data" },
      { "op": "list_share", "mount_index": 0, "path": "文档" },
      { "op": "fetch_share", "mount_index": 0, "path": "文档/说明.txt" },
      { "op": "resume_fetch", "path": "文档/说明.txt" },
      { "op": "send_text", "text": "..." }
    ]
  },
  "agent": {
    "max_attempts": 12,
    "retry_window_ms": 30000,
    "slow_retry_ms": 30000,
    "approval_poll_ms": 1000,
    "approval_poll_max_ms": 5000,
    "poll_ms": 250
  },
  "store": {
    "kind": "platform",
    "path": "<可选：本用户持久数据目录>"
  },
  "apps": {
    "max_polls": 1
  }
}
```

| 字段 | 必填 | 约束 |
|---|---|---|
| `peer` | 是 | `ip:port`；按 `peer_transport` 约束，端口非 0。产品接入时用互通页显示的**来宾端点**（宿主固定端口；NAT 固定转发尚未实测） |
| `peer_transport` | 否 | `loopback`（默认）、`stambha_nat`（额外只允许 `10.0.2.2` 非 0 端口）或 `ubuntu_guestfwd`（额外只允许固定端点 `10.0.2.100:47823`）；未验证端点不得写成可用 |
| `machine_uuid` | 是 | 持久身份 UUID，必须等于宿主目标 |
| `heartbeat_*` | 是 | 50ms ≤ 间隔 < 超时 ≤ 300000ms；会话以宿主下发为准 |
| `heartbeat_count` / `idle_ms` | 是/否 | 0 时按 `idle_ms` 空闲观察 |
| `reconnect_attempts` | 否 | 同一进程内、同一代次的重连次数（默认 0）；凭据被拒绝即停止 |
| `renew_identity_days` | 否 | 启动期同钥续期 1..=3650 天 |
| `host_fingerprint` | 否 | 64 位十六进制；给出后证书不一致会在提交配对证明前停止 |
| `reset_guest_identity` | 否 | 删除来宾本地身份与配对记录后重新配对（默认 `false`；只影响本地状态；`--agent` 拒绝） |
| `transfer` | 否 | 显式启用隔离数据面；缺省完全关闭；`--agent` 必须提供。共享目录计划只使用宿主公布的挂载序号与相对路径，不接受宿主路径；`fetch_share` 需要 `download_root`；`resume_fetch` 用于取回方向断线续传并核对摘要 |
| `transfer.source_root` | 否 | 来宾只读源目录；给出时必须已存在。只做文本互通的代理不需要 |
| `transfer.download_root` | 否 | 可选：取回宿主共享文件的来宾落点；给出时必须已存在 |
| `transfer.plan` | 否 | 一次性验收计划（默认空）；非空时 `--agent` 拒绝 |
| `agent.max_attempts` | 否 | 断线后最多快速尝试建立会话的次数（含首次），1..=20，默认 12 |
| `agent.retry_window_ms` | 否 | 首次失败后的快速重试窗口，1000..=600000，默认 30000；与次数双上界 |
| `agent.slow_retry_ms` | 否 | 快速预算用完后等待宿主的轮询间隔，1000..=300000，默认 30000 |
| `agent.approval_poll_ms` | 否 | 等待本机批准续接时的初始轮询间隔，100..=5000，默认 1000 |
| `agent.approval_poll_max_ms` | 否 | 未操作时退避后的最大轮询间隔，100..=10000，默认 5000，且必须不小于 `approval_poll_ms`、严格小于 60 秒批准有效期；没有硬超时退出 |
| `agent.backoff_ms` | 否 | 首次退避毫秒，50..=5000，默认 200；指数递增并封顶 5s |
| `agent.poll_ms` | 否 | 文本轮询间隔，50..=5000，默认 250 |
| `agent.max_ticks` | 否 | 只用于有界验收：达到轮询次数后正常退出 |
| `store` | 是 | `platform`（产品；Windows DPAPI / macOS Keychain / Linux 内核 keyring 专用槽位）或 `memory`（测试）；`protected_file` 仅测试构建 |
| `apps` | 否 | 显式启用应用助手中继；与 `transfer`/`exec`/`agent` 同处一份配置时附着在同一条已认证会话上，不另开连接、不取代其他数据面；`--apps` 单独模式只启用中继。`apps.max_polls` 仅用于有界验收（省略即随会话持续轮询）；配置不接受 helper 路径/参数 |

**不存在 `run_secret`、`token`、`pairing_code`、`mode`、`generation` 字段**；携带任一字段会因
未知字段被拒绝。一次性配对码只在启动后由用户从控制终端输入（无回显）；交互提示
使用简洁 ASCII `TaoVM pairing code (hidden input, Enter): `，避免 Linux 纯文本
控制台中文乱码；输入允许带分组 `-` 与空白，工具去掉后严格校验 64 位十六进制。

启动形态：无参数（交互式配对）、`--agent`（后台入口）或 `--apps`（仅应用助手中继循环，或与显式 `transfer`/`exec` 配置组合）。其他参数与组合一律拒绝，
避免秘密进入进程表。两种形态都从 stdin 读同一份**不含秘密**的配置；launchd 用
`StandardInPath` 提供文件。

应用助手中继的 `--apps`/`apps` 不会为同一次运行再开一个 `open_session()`：`transfer` 计划、
`exec` 循环与 `--agent` 循环都把 `apps_poll` 推进并入同一 P12 会话（`data.p12_mut()`），
文本、共享文件、命令与应用控制共用一个 TLS 连接。仅当用户另起第二个 Tools 进程时，才按
同机新会话规则取代旧会话。宿主每会话最多 4 条采集流、32 条普通待取命令加 8 条优先恢复命令
（释放/停止采集/关闭/重启助手优先入队并先出队，普通队列满时仍可释放输入）；Tools 每轮先 poll 并处理
控制/用户接管，再最多转发 4 条助手控制响应（释放/停止回复优先，等待期间暂停帧批次至多 1 秒），
最后在多待发流间轮转、每次一块、合计最多 8 个 32 KiB 帧分块，画面不进入控制面/MCP 响应。
文件/图片每 4 块、宿主动作每 4 个切片一次，片间推进应用与命令控制面；切片尾未发出的 P13 ack 保存在
会话内于下一片首个 Poll 送出，真实回环 TLS 回归覆盖跨片确认与撤销优先。

### 6.1 `--agent`（P12h/P12j/P12l）

- **不读配对码**：没有控制终端时任何“读一行”都等于把一次性凭证交给文件或日志。
- 先检查持久身份：缺失时输出 `agent_pairing_required`（`guest_identity_missing`）
  并退出，不建连接、不创建身份。凭据槽缺失或不适时**发起一次续接请求**
  （配对记录 + 持久身份 + 一次性证明），然后等待用户在宿主互通页批准。
- 旧运行秘密被拒（`run_binding_mismatch` / `stale_generation`）→ 发起续接请求；
  **没有用户批准就不会拿到凭据**。工具不代批，也不从 CLI/MCP 绕过。
- 收到 `RefreshPending` 后，来宾在同一条活跃连接上回执单次会话确认码，并保持
  连接等待用户决定；输出 `agent_awaiting_approval`（带 `request_id` 与
  `confirmation_displayed`，**不带确认码**），按 `agent.approval_poll_ms` 起步、
  指数退避到 `agent.approval_poll_max_ms`（默认 5 秒、最大 10 秒，严格小于
  60 秒批准有效期），每次在同一连接上轮询；用户不操作也不退出。
- **确认码不落盘、不进事件/日志**：只在发起请求的来宾进程内存与交互终端
  （`/dev/tty` / `CONOUT$`，经 `ConfirmationSink`）或系统界面显示；后台代理
  没有可用交互终端时 `confirmation_displayed=false`，不伪造已展示。
- 宿主只把批准绑定到该条活跃连接：必须收到同连接确认回执才允许批准；连接
  结束、超时、拒绝或“重新请求”立刻释放请求与批准，后来连接只能发起需要
  新的用户批准与新确认码的请求。长期身份密钥本身不足以自动放行；TaoVM
  不保证区分同一来宾用户下的所有进程，宿主界面会明确提示该限制。
- 用户拒绝时输出 `agent_refresh_rejected` 并停止，不重新请求（不骚扰）；宿主
  互通页可对未批准请求“重新请求”，设备按退避重新发起并得到新确认码。
- 已认证会话建立后立刻接入文本数据面；未就绪只报告 blocker，不声称剪贴板
  可用，也不声称已获系统授权。
- 快速重试（`max_attempts` + `retry_window_ms`）用完后进入**慢等待**（默认 30s
  一次，输出 `agent_waiting_for_host`），不会静默永久退出，也不忙轮询；
  撤销、证明无效、身份不符是终局原因，不重试；断线、忙、首帧前关闭**不删凭据**。
- 宿主在引擎确认运行后会自动监听（P12j），代理不必等用户点“重新连接”；
  界面进入互通页时还会自动尝试一次恢复并把错误实际显示出来。
- 退出事件是 `agent_pairing_required`（退出码 3）或 `agent_stopped`（0/2/4/5/6），
  安装模板使用 `KeepAlive=false`；慢等待阶段进程不退出，直到宿主出现或进程被停止。
- `heartbeat_count`、`idle_ms` 与 `reconnect_attempts` 是一次性验收/交互式参数，
  后台入口忽略它们：心跳保持与重连节奏由 `agent.poll_ms`、重试参数与心跳策略决定。
- **端点**：用互通页“接入信息（手抄）”里的来宾端点填 `peer`。宿主端口按机器固定
  （P12i）且不会与这台机器已配置的端口转发冲突；端口被占用时宿主阻断，需要
  用户显式“重置通道端口”。候选 NAT 端点默认**未验证**。

事件（标准输出，只有结构化事实）：

| event | 字段 |
|---|---|
| `paired` | `host_machine_uuid`、`host_fingerprint`、`pairing_id`、`protocol`、`capabilities`、`host_generation`、`run_credential`（凭据所属代次；不输出秘密）、`reconnect_credential`（是否已写入平台安全存储） |
| `session_opened` | 宿主 UUID/指纹、协议、能力 |
| `heartbeat_ack` | `seq` |
| `session_closed` | `reason` |
| `session_reconnecting` | `attempt` |
| `reconnect_credential_unavailable` | `code`、`message`、`action`（配对已成功，但持久化失败） |
| `agent_session_opened` | 宿主 UUID/指纹、协议、能力、`host_generation`（仅 P12 认证后） |
| `agent_data_ready` | `host_generation`、`text_adapter`（`system`/`memory`）、`text_capability`、`text_ready`、`text_blocker` |
| `agent_text_blocked` | `blocker`（锁定/未授权/能力缺失等，去重后输出） |
| `agent_text_received` / `agent_text_sent` | 动作数/确认标记与累计计数，不含内容 |
| `agent_retrying` | `attempt`、`max_attempts`、`retry_window_ms`、`code` |
| `agent_refreshing` | `reason`（`credential_rejected` 或凭据校验的稳定原因码） |
| `agent_awaiting_approval` | `request_id`、`expires_in_ms`、`confirmation_displayed`（不含确认码） |
| `agent_waiting_for_host` | `retry_ms`、`code` |
| `agent_pairing_required` / `agent_stopped` | `code`、`message`、`action` |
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
.reset_local_identity(machine_uuid)                     // 删除宿主身份、通道 UUID、固定端口与配对记录（必须先停通道）
.reset_listener_port(machine_uuid) -> GuestHostStatus   // 显式重置固定回环端口（必须先停通道）；不自动换端口
.approve_refresh(machine_uuid, request_id)             // 本机用户批准当前续接请求
.reject_refresh(machine_uuid, request_id)              // 本机用户拒绝当前续接请求
.restart_refresh(machine_uuid, request_id)             // 清除未批准请求，让设备重新发起（已批准不能清）
.stop(machine_uuid) -> Result<..>                       // 关闭监听与会话，保留身份与端口；第二个实例得到 channel_busy
.generate_run_secret() -> [u8; 32]                      // 系统 CSPRNG；失败即错误，不生成弱随机
```

约束（P12c/P12e/P12h/P12j）：

- **每机固定回环端口**：首次开始配对时绑定端口 0 取得可用端口，绑定成功后才写入
  `channel.listener.v1`；之后只绑定该端口，且不会与这台虚拟机已配置的宿主端口转发
  冲突（避让列表来自 `MachineSpec.port_forwards`）。`AddrInUse` → `listener_port_in_use`
  （不换端口、不连接占用者、不开放局域网）；与转发冲突 →
  `listener_port_conflicts_with_forward`；记录损坏 → `listener_port_corrupt`。
  离线状态也读该端口，互通页在通道未启动时仍能给出同一个端点。
- **续接需要本机用户批准且绑定单次活跃会话（P12l）**：`HostAuthority` 在会话接受前校验身份签名与请求绑定，但
  **只有发起请求的来宾当前连接先回执单次确认码、且本机用户显式批准且未过期、未被消费时才签发**；
  未批准只回 `RefreshPending` 并保持该连接。待批 180 秒、批准 60 秒、单会话绝对硬上界 300 秒，
  确认回执等待 5 秒，等待循环 100ms 切片；待批/已批/拒绝状态只在内存，通道停止、撤销、
  连接结束或“重新请求”即释放（包括未消费的批准）；没有持久水位，也没有自动续期。
  同一台来宾只有一个活跃请求槽：另一个连接/进程（即使持有同一长期密钥）得到
  `refresh_conflict`，不能覆盖当前会话的待批或已批请求。确认码只存在于发起连接的进程
  内存、其交互终端/系统界面与宿主界面，不写文件、不进事件或日志。
  签名不符或确认码不匹配 → `refresh_proof_invalid` / `malformed_request`；拒绝/过期/已被消费 → `refresh_rejected`。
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
- **后台入口不改变宿主授权模型**：宿主不认识“代理”这个新角色，仍只按证书、注册表、
  目标 UUID、运行证明/续接请求与代次判断；续接不绕过注册表、撤销或用户批准，
  也不存在“靠固定端口复用旧凭据”的路径。

### 7.1 Ubuntu Continue 的固定受限 Tools 接线（P12/P20 A）

- **范围**：仅 Linux x86_64、`Continue` 且有效投影配置同时满足
  `guest_tools=true` 与 `ubuntu_tools_network=true`。新建 Ubuntu x64 两个开关
  默认关闭，必须由用户在向导或配置页主动启用；旧记录没有 `ubuntu_tools_network`
  字段，反序列化为 false，即使旧 `guest_tools=true` 也不会静默接入。试用/安装与
  `guest_tools=false` 或通道位为 false 的 Continue 仍 `-nic none`，不写领域会话
  也不确认授权。
- **固定网络**：QEMU 只允许固定模板
  `-netdev user,id=ubuntu-tools,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:47823-chardev:ubuntu-tools-chardev`、
  `-chardev socket,id=ubuntu-tools-chardev,host=127.0.0.1,port=<宿主固定端口>,reconnect-ms=1000`
  与固定 `virtio-net-pci,netdev=ubuntu-tools,mac=52:54:00:12:34:56,romfile=`；
  固定 MAC 保持来宾硬件身份稳定，空 `romfile=` 禁用网卡启动 ROM（无需网络启动，
  不依赖 `efi-virtio.rom` 等外部固件）。白名单拒绝任何 hostfwd/其它地址/其它
  端口/额外设备，不允许用户透传。来宾端配置使用
  `peer_transport: "ubuntu_guestfwd"`，只接受 `10.0.2.100:47823`（或回环测试）。
  宿主接口 `guest_endpoint` 对这类机器返回同一固定端点，`guest_endpoint_verified`
  保持 false，直到真实来宾验收。
- **待生效与失败/重开收敛**：启动前原子读取 `pending` 投影与快照，引擎参数与
  领域确认只提交仍与当前 pending 相同的这份启动快照（被放弃/被新配置覆盖的旧
  快照项跳过，不覆盖或复活）；所有 Ubuntu 启动模式在启动期间持有“正在启动”
  标记，Manager 拒绝配置/放弃待生效写入，并发刷新/观测/恢复不误判启动中；其它
  入口新增 pending 保留到下一次启动。不创建领域会话的试用/安装/断网 Continue
  成功后也按同一规则提交快照，不再永久保留旧 pending。启动确认或监听
  接线失败时，只有引擎确认退出才写 `Stopped/Crashed`，未确认回收写 `Unknown`
  且保留终态登记，避免伪造已关机。进程内“正在启动”标记使并发刷新/观测/恢复
  不把预留 `Starting` 当作重开遗留或拿旧许可提前结算。重开后领域 `Unknown` 按
  Ubuntu 持久化许可对账：进程不在则结算 `Stopped/Crashed`，身份未知保持
  `Unknown`；`observe_machine` / `recover_machine` / `abandon_unconfirmed_run`
  均覆盖 Ubuntu 路径，“标记结束”在无控制句柄且许可允许时可用；没有领域会话的
  试用/安装/旧 Continue 若引擎报告运行中，通用观测/恢复返回未确认错误而不再
  误报领域 `Stopped`。领域不变量强制 `ubuntu_tools_network => guest_tools`。
- **同一启动/关闭路径**：管理器在启动前预绑定并持久化固定端口、领域预留 Starting
  代次；引擎用预留代次启动（编号一致）。真实启动成功后先
  `RunSessionAuthority::confirm_live`，再记录领域 `Running` 与已验证 `RunSession`，
  然后 `ensure_listening` 接管同一端口（不开启配对窗口；为同代次代理恢复/续接
  可在内存中签发本次运行秘密，但不授予新设备、不产生配对码）。用户点击
  “开始配对”仍走既有 `begin_pairing` 现场生成配对码；批准/续接/撤销不变。
  监督线程进入自然关机/停止/崩溃/未确认回收时由终态桥先 `terminate`、关闭该代次
  通道并结算领域 `Stopped/Crashed`（未确认回收为 `Unknown`）；停止/放弃路径兜底
  同样释放固定端口。领域尚未确认受控存活时配对仍被阻断。
- **端口时序**：QEMU chardev 在启动时即可连接预绑定监听，此时只有内核 backlog，
  没有 `HostAuthority`；授权监听在启动确认后才开始 accept/TLS。启动失败/取消
  立即释放预绑定端口。该组合的真实 QEMU 接受性与“仅通指定宿主回环端口、阻断
  外网/LAN/其它宿主服务”需由主控另审的一次性无盘隔离探针与真实 Ubuntu 验收确认；
  当前离线测试只证明参数模板、端口预绑定/接管/释放与领域授权顺序。

### 7.2 引擎 → manager 的存活事实与秘密签发（P12e）

P12e 改为**宿主签发**，引擎只提供存活事实：

```text
RunSessionAuthority::confirm_live(machine, generation)   // 引擎真实启动/接管成功且仍受控
RunSessionAuthority::terminate(machine, generation)      // 停止/崩溃/被取代；只清同代次
RunSecretSource::generate() -> [u8; 32]                  // 装配层提供系统 CSPRNG
GuestRunCredentials::state(machine)                      // 只读；不得生成秘密
GuestRunCredentials::issue_for_pairing(machine)          // 用户配对或确认运行后的自动监听；不产生配对授权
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
| 交互式配对后重启后台入口 | 写/读 `credential.guest.v1`；同代次可直接重建会话 | 正常校验运行证明 | 无需新配对码；文本面重新绑定 |
| 已配对但本地没有凭据（新进程） | 发起续接请求；凭据与配对记录都缺失时 `run_credential_missing`（本地拒绝，不开连接） | 需用户批准 | 批准后无需配对码；否则重新配对 |
| 后台入口没有持久身份 | `agent_pairing_required` / `guest_identity_missing`（不建连接、不创建身份） | — | 在终端完成一次配对 |
| 后台入口凭据缺失/与本机或配对不符 | 发起续接请求；`credential_*` 原因随事件输出 | 按注册表验签 | 用户批准后完成；失败可重新发起 |
| 旧运行秘密 | `run_binding_mismatch`，凭据立即丢弃 | `session_denied` | 发起续接请求，等待用户批准 |
| 宿主受控重启（新秘密） | `RefreshPending` → 等待批准 → 建立当前代次会话 | 验签 + 用户批准后签发 | 无需配对码；新凭据写回受保护存储 |
| 待批/批准到期 | 请求回到待批（新窗口）或设备重新发起；代理按退避持续重试，不退出 | 过期状态自动清除 | 界面重新显示倒计时与按钮 |
| 同一密钥的第二实例 | `refresh_conflict`（可退避重试），不发凭据 | 单槽拒绝竞争者，不覆盖待批/已批准 | 先处理当前请求，或“重新请求”后再由设备发起 |
| 用户拒绝本次续接 | `refresh_rejected`，`agent_refresh_rejected`（退出 3） | 该请求终局 | 重新发起新请求并再次决定；**不删除配对** |
| 续接签名/转录/连接绑定不符 | `refresh_proof_invalid` | 不发凭据 | 确认身份未被复制/篡改；必要时重新配对 |
| 固定端口被其他进程占用 | — | `listener_port_in_use`（不换端口、不信任占用者） | 停止占用程序，或“重置通道端口”并更新来宾配置 |
| 固定端口与已配置的宿主端口转发冲突 | — | `listener_port_conflicts_with_forward`（不隐式换端口） | 修改/删除该转发，或显式重置端口 |
| 固定端口记录损坏 | — | `listener_port_corrupt` | 显式“重置通道端口” |
| 首帧前被关闭/重置、忙 | `peer_rejected_channel` / `busy`（可重试） | — | 快速预算内重连，之后慢等待；**不删凭据** |
| 宿主暂时不可达（连接被拒/超时） | `io_error` / `timeout`（可重试，凭据保留） | 不触达 | 快速预算后慢等待，不静默永久退出；不当作身份拒绝 |
| 旧快照恢复（撤销前复制的数据目录） | 本地看似有效，宿主拒绝 `identity_revoked` | 撤销记录仍在 | 重新配对；快照不恢复权限 |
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
| 平台无安全存储 | 配对前失败（工具事件码 `secure_store_unavailable`，退出码 2） | `secure_store_unavailable` | 使用受支持平台/启用来宾 keyring；不提供明文回退 |
| Linux keyring 重启后消失 | 图标缺失，需终端重新输入一次性配对码 | 读取不到槽位即按缺失处理 | 同一次开机内完成配对与使用；不承诺跨重启持久化 |
| 后台入口重试预算耗尽 | 已改为慢等待（`agent_waiting_for_host`），不再以 `agent_retry_exhausted` 永久退出 | — | 参数错时保留旧行为：确认通道与地址后重启代理；凭据已保留 |
| 反复会话中断或宿主暂时关闭 | 快速预算耗尽后低频等待，健康会话后重置连续预算 | 重新监听后仍验证原配对与代次 | 撤销、拒绝续接与新会话取代仍是终局，不自动恢复授权 |
| 后台入口缺少文本面/方向关闭/含一次性计划 | `invalid_config`（`agent_*_required`） | — | 补齐 `transfer.text_sync` 与方向；`plan` 只用于交互式验收 |
| 没有控制终端（LaunchAgent） | `--agent` 不读配对码；无凭据时 `agent_pairing_required` | — | 在终端完成配对 |
| 命令行携带参数 | `arguments_not_accepted` | — | 只从 stdin 读配置 |
| `stambha_nat` 下使用其他地址 | `invalid_input`（本地） | 不触达 | 只能使用 `10.0.2.2` 或回环 |
| `ubuntu_guestfwd` 下使用其他地址/端口或旧 `guestfwd` 名 | `invalid_input` / 配置解析失败（本地） | 不触达 | 只能使用 `10.0.2.100:47823` 或回环 |
| 身份槽丢失/损坏、跨机数据根、克隆磁盘 | 见 P12c 表 | 见 P12c 表 | 重置后重新配对，认证不降级 |

## 9. 测试入口（本仓库，单进程）

```powershell
cargo test -p guest-protocol --lib --test loopback
cargo test -p taovm-secure-store
cargo test -p taovm-guest-host
cargo test -p taovm-transfer-session
cargo test -p taovm-tools --bins
cargo test -p taovm-ui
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

P12/P20 A（Ubuntu 受限 Tools 接线，离线/合成）新增覆盖：

- `taovm-install`：Continue+Tools 固定 `user,restrict=on,ipv6=off,guestfwd` 与固定
  127.0.0.1 chardev 模板（`reconnect-ms=1000`）生成；拒绝试用/安装带 Tools、
  拒绝 hostfwd/其他地址/端口/chardev/去 restrict；未启用 Tools 保持 `-nic none`；
  显式代次与终态观察者恰好触发一次；Continue+Tools 报告记录宿主端口且证据写明
  固定配置与隔离效果未验。
- `taovm-guest-host`：预绑定监听只显示持久端口、无 HostAuthority 不能配对；
  显式传输模式接管同一监听；预绑定期间重置/端口冲突拒绝；`release_prepared_listener`
  立即释放端口且持久端口仍可复用；原有固定端口跨重启/换代/避让/占用阻断回归保持；
  传输模式不缓存在服务里，停止通道/新代次/模式切换时由调用方重算，普通 `start`
  保持 Direct 与原握手超时。
- `taovm-tools`：`ubuntu_guestfwd` 只允许 `10.0.2.100:47823`（或回环）；
  其它地址、其它端口与 `10.0.2.2` 一律拒绝。
- `taovm-application` / `taovm-manager`：新建 Ubuntu x64 默认关闭 Tools 与
  受限通道位；旧记录缺 `ubuntu_tools_network` 默认 false，即使旧 `guest_tools=true`
  也不接入也不覆写端点；领域预留 `Starting` → 记录 `Running` 后 `RunSession`
  已验证；未 `confirm_live` 时配对仍阻断，确认后可开始配对，`terminate` 后立即
  回收；迟到旧代次观测不复活；待生效配置投影驱动实际启动并在 `confirm_running`
  提交；重开领域 Unknown 按 Ubuntu 许可对账出 Crashed/Stopped/保持 Unknown，
  `observe_machine`/`recover_machine`/`abandon_unconfirmed_run` 均可收尾；
  Ubuntu 快照端点仅在同时启用两项时固定为 `10.0.2.100:47823` 且保持未验证；
  共享受控登记表只在精确 `(machine, generation)` 命中时选择 guestfwd，停止
  通道后重连仍保持 guestfwd，启动失败清理/新代次/普通直连/其它机器回退 Direct。

P12h 新增覆盖（真实回环 TCP + rustls + 受保护存储替身，不使用外网）：

- `persisted_credential_recovers_a_session_after_an_agent_restart`：交互式配对 → 写入
  受保护存储 → 新进程无注入秘密，加载凭据建立会话；断言密封目录里既无秘密本体
  也无十六进制文本，且可反复恢复。
- `persisted_credential_is_dropped_after_host_generation_change`：宿主换代后旧凭据被拒，
  槽位立即清除，下一次加载为 `Missing`。
- `persisted_credential_is_dropped_after_revocation`：撤销后会话被拒，代理丢弃凭据后
  只剩 `run_credential_missing`。
- `persisted_credential_binds_machine_host_pairing_and_generation`：篡改机器 UUID、
  冒充宿主、换 `pairing_id`、回退代次、抬版本号都被本地拒绝且不触网。
- `forged_run_secret_is_rejected_by_the_host_and_dropped_locally`：格式合法但非宿主签发
  的秘密只能由宿主拒绝。
- `restored_snapshot_cannot_reuse_a_revoked_authorization`：撤销前复制的整个密封目录在
  撤销后仍然失效（宿主注册表是权威事实）。
- `planted_credential_without_a_pairing_record_is_rejected`：没有配对记录时，凭空植入的
  凭据不构成授权。
- `persist_without_a_run_credential_is_refused`：未配对/内存凭据已丢弃时不能写出持久记录。
- `persist_failure_keeps_the_pairing_but_no_stored_credential`：平台存储写入失败时配对仍
  成立（宿主已登记、内存可用），但不会留下半个记录，下次启动得到 `Missing`。
- `connection_refused_stays_a_retryable_io_error`：宿主通道暂时不可达时保留可重试的
  `io_error`，不折叠成“对端拒绝”而让用户白做一次重新配对。
- `tls_agent_recovers_text_sync_from_a_persisted_credential`（`taovm-transfer-session`）：
  持久凭据恢复 P12 会话后真的接入 P13 文本数据面，宿主→来宾与来宾→宿主双向交换
  文本、历史候选不被补发，撤销后同一凭据不能再连接。
- `taovm-tools` 后台入口前置条件：无身份/无凭据 → `agent_pairing_required`；拒绝重置、
  一次性计划与越界重试参数；撤销/换代/身份不符必须重新配对；事件不含秘密字段。

P12j/P12k 追加覆盖（真实回环 TCP + rustls）：

- 批准式续接：`refresh_requires_local_user_approval_before_issuing_a_credential`
  （未批准不发凭据；错误 Debug 不含确认码；来宾侧 `take_pending_confirmation` 与
  宿主视图一致；批准后只消费一次）、
  `a_second_instance_cannot_replace_a_pending_or_approved_request`（同身份第二实例在
  待批阶段得到 `refresh_conflict`，不顶掉批准；原会话消费批准后后来者只能发起新请求）、
  `abandoning_the_active_session_discards_its_approval_and_code`（P12l：放弃活跃连接
  即释放未消费批准，后来者只能得到新请求与新确认码）、
  `rejecting_the_continuation_keeps_the_pairing_and_issues_a_new_request`、
  `refresh_recovers_a_lost_credential_only_after_approval`、
  `revocation_invalidates_a_pending_continuation_request`；签名绑定证书与转录的单元测试。
- `RefreshBook`（合成时间）：`refresh_book_rejects_competitors_and_keeps_approvals`
  （未回执单次确认码不能批准；错码/其他连接不能确认）、
  `refresh_approval_outlives_the_pending_window`（待批到期保留批准；批准到期回到待批）、
  `refresh_book_expires_rejection_and_rotates_confirmation`（拒绝窗口与新确认码）、
  `refresh_restart_only_clears_unapproved_requests`、`refresh_book_clears_for_the_guest`、
  `refresh_session_is_bound_to_one_owner_and_hard_bounded`（连接结束释放未消费批准；
  单条请求硬上界 = 待批 + 2×批准）。`wire::refresh_confirm_round_trips_and_redacts_debug`
  验证确认帧形状与 Debug 打码。
- 固定端口与转发：`stable_listener_port_survives_a_channel_restart`、
  `occupied_stable_port_blocks_without_switching_ports`、
  `stable_port_never_collides_with_a_configured_forward`、
  `reset_listener_port_selects_a_new_endpoint_only_on_request`、
  `corrupt_listener_port_record_fails_closed_and_can_be_reset`。
- 适配器：`continuation_requires_approval_through_the_service`（待批请求进状态、
  经服务批准后才建立会话）。
- 应用：`ensure_listening_starts_channel_for_a_confirmed_run`、
  `ensure_listening_does_nothing_for_a_stopped_machine`、
  `start_receives_configured_host_ports_to_avoid`、`refresh_decisions_forward_the_request_id`、
  `reset_channel_port_delegates_to_the_adapter`。
- 代理端到端：`agent_recovers_after_user_approves_the_continuation`（受控重启 → 待批 →
  来宾进程内存展示渠道的确认码与宿主视图一致 → 测试代替用户批准 → 同一活跃连接
  获接受并接入文本数据面 → 正常退出，临时目录中不存在 `approval-code` 文件；撤销后清凭据）、
  `agent_keeps_pairing_when_the_user_rejects_the_continuation`（拒绝后配对保留、
  无确认码文件）、`agent_slow_waits_for_the_host_and_keeps_the_credential`（快速预算后慢等待，
  停止时不删凭据）、`approval_code_is_displayed_outside_events`（确认码只进进程内展示渠道，
  不进事件也不落盘）、《agent_config_bounds_are_enforced》验证批准轮询上限严格小于批准有效期。
- 界面：`refresh_countdown_uses_the_absolute_deadline`、
  `pending_poll_budget_is_hard_bounded_and_not_reset_by_rereads`（P12l：15 分钟硬上界，
  快照重读不重置起点，待批消失或切机后清预算并令旧循环失效）。
- 分类回归：`peer_rejected_channel_is_transient`、
  `only_rejected_run_credentials_trigger_a_device_refresh`、
  `retry_budget_uses_attempts_and_window`、`rejected_refresh_does_not_require_a_new_pairing`。
- P17/P18 应用中继组合：`taovm-guest-host` 的真实回环 TLS 测试在同一会话上完成文本、
  固定命令、应用握手/512 条目录分块/分块帧/断线重连；`taovm-apps-host` 覆盖权限撤销降级、
  释放非输入证据与采集流上限；`taovm-tools` 覆盖固定 sibling helper、epoch 隔离、最新帧覆盖
  与配置/`--apps` 严格校验。

双进程（真实宿主/工具进程）验收在隔离工作区完成，未随本仓库发布，由主控独立复验。

## 10. 已验证范围

Windows 11、Rust 1.95、回环随机端口、真实 rustls TLS 1.3；持久身份、目标 UUID、
一次性凭证、宿主代次、撤销/会话取代/并发上限、原子存储、Debug 脱敏、证书续期；
真实 DPAPI 密封与篡改拒绝；真实宿主服务上的配对/连接/撤销/停止；应用层前置条件
（未运行、会话未确认、无运行秘密、无会话）与界面取景器状态机；P12e 的首次配对
凭据交接与两阶段登记（协议库、产品适配器与应用发放器三层，均使用内存存储与回环
地址）；无回执不登记、交换中撤销不登记、重配失败不丢旧授权、准入满额可重试超时。
P12h 追加：同代次内的持久凭据恢复（首次配对→断开→重启→重连）、换代与撤销后
立即失效、篡改记录与伪造秘密被拒、旧快照不恢复权限、恢复后真实文本数据面
双向可用；均使用进程内回环与受保护存储替身，**未**在真实来宾/真实 Keychain 上验收。
P12i 追加：每机固定端口跨停止/重启/换代保持、占用时阻断且不换端口、重置后新端点。
P12j/P12k/P12l 追加：续接必须由本机用户批准（未批准不发凭据、批准原子消费一次、
拒绝/撤销作废、无持久水位）、单槽拒绝同密钥竞争者、单次活跃会话确认码（只经
来宾进程内交互终端/系统界面与宿主界面展示，不写文件、不进事件/日志）、批准只绑定
当前连接且连接结束即释放、批准有效期独立于待批且到期回到待批、单条请求硬上界
300 秒、界面绝对到期倒计时与“重新请求”、代理批准轮询默认 5s/最大 10s 严格小于
60s 批准有效期且持续退避不退出、界面自动轮询 15 分钟硬上界；凭据丢失经批准恢复；
固定端口与已配置端口转发互斥；引擎确认后自动监听、界面自动恢复一次、代理快速
预算后慢等待；真实回环代理端到端（受控重启 → 待批 → 测试代用户批准 → 同一连接
获得会话与文本数据面 → 正常退出）、拒绝保留配对、不可达不删凭据。`taovm-ui` 视图
测试 162 项；新卡片与按钮已编译，未目视。

## 11. 未验证范围

- **真实引擎接线**：本仓库的 `NoEngine` 不会调用 `RunSessionAuthority`，宿主因此不会
  开启真实配对。正式库把 `WorkbenchEngine` 接到该端口的接线**不在本隔离库**；所需事实：
  引擎能在真实启动/接管成功后确认固定代次，并在停止/崩溃/被取代时终止同代次。
- **无 SSH 的真实首次配对**：本条链路的安装介质、真实来宾、真实 NAT/受限转发都未验证。
  `10.0.2.2` 别名只是被**策略允许**，没有实测连通性；需要 P10d 提供 Stambha 用户态 NAT
  的固定端口转发事实（宿主 `127.0.0.1:<port>` ↔ 来宾 `10.0.2.2:<port>`）后另行验收。
  `ubuntu_guestfwd` 只约束固定端点 `10.0.2.100:47823`，QEMU `guestfwd + restrict=on`
  固定宿主端口时序、显式选择且按 schema 2 完整校验的 Tools 只读介质（Q35 独立固定只读 `ide.2` CD-ROM，不从光盘引导、不自动执行/授权）已接入公共入口与 UI 并经离线合成测试验证；真实 QEMU/来宾的只读挂载、Rock Ridge 解析、网络隔离、固定端口时序与真实 Linux 终端配对仍未实机完成，不得据此宣布 Linux 来宾网络/Tools 可用。
- **Linux 平台安全存储**：内核 keyring 适配器只随 Linux 编译；本轮已用现有便携 Zig
  0.17.1 在新目录交叉编译 release ELF 及 Linux 目标测试二进制（仅 `--no-run`），
  但未在真实 Linux 来宾执行，因此 keyring 完整探测/权限/配额/容器拒绝/重启行为
  仍未验收。只读介质与离线校验见 `packaging/linux/` 及
  [Linux Tools 只读介质接入](Linux%20Tools只读介质接入.md)。
- **无回显终端输入**：实现使用 `rpassword` 直接打开 tty（`/dev/tty`、`CONIN$/CONOUT$`），
  单元测试只验证归一化与拒绝路径；未在真实交互终端、macOS 或 LaunchAgent 环境执行。
- **macOS Keychain 适配器**：代码只在 macOS 上编译，本轮在 Windows 上无法编译或运行；
  未在真实 Mac 来宾验证读写、覆盖、拒绝访问与卸载行为。
- **安装包与 LaunchAgent**：`packaging/macos/` 提供构建/安装脚本、plist 模板与
  非秘密示例配置，未在 macOS 构建或安装。`--agent` 已实现“同代次恢复、受控重启后
  请求批准并接入文本面”，但真实 launchd 会话、Keychain 首次访问、真实剪贴板与 TCC
  均未验证；不得据此声称已获系统授权。
- **应用助手通道**：Swift 未在 macOS 编译，真实目录/图标/窗口/采集/TCC/输入与
  `taovm-tools --apps` 真实 helper 子进程未验证；Windows 上只验证受控回环 TLS 双端
  （同一会话多数据面、断线重连、释放语义与权限降级），不能替代真实来宾验收。
- **固定端点的真实可达性**：宿主端口现在按机器固定，但“来宾 → 宿主”的最后一段
  仍需要可复现的转发（Stambha NAT 固定端口、Ubuntu 固定 guestfwd 或用户自备）。
  本轮没有实现端点发现，候选 `10.0.2.2:<port>` 与 Ubuntu 固定
  `10.0.2.100:47823` 都标记未验证；未在真实 NAT 或真实 Ubuntu 来宾下实测。
  QEMU `guestfwd + restrict=on` 是否在 preview.3 接受、是否仅通指定宿主回环端口、
  外网/LAN/其它宿主服务是否确实阻断，需主控另审的隔离探针与真实来宾验收。
- **Linux 平台安全存储**：`taovm-secure-store` 仍只支持 Windows/macOS；Ubuntu 实际
  配对验收只能用显式 `store.kind=memory`（一次性，不跨进程持久化），不得据此声称
  Linux 平台存储已支持。
- **界面新增卡片**：接入信息卡的完整值、窄窗口换行与 DPI 未在真实窗口中目视验收。
- **旧快照与临时确认码**：没有持久计数可依赖；恢复的旧快照必须发起新请求，由用户
  对照临时确认码后决定。确认码不是授权材料，也不能阻止拥有相同身份密钥的克隆
  重试（它会被单槽 `refresh_conflict` 挡住，直到当前请求处理完）。
- **两阶段配对的真实中断/恢复**：仅在进程内回环用真实 TLS 验证；未在真实来宾断网/
  杀进程场景下验收。
- **跨 VM 真实链路**：VSock/Virtio Serial、独立管理网卡、桥接、宿主入站转发。
- 产品宿主上的数据面接线（P13）、真实系统剪贴板、真实磁盘挂载/目录递归、拖放。
- 多来宾调度、按时间/地址速率限制、长时间运行。
- 应用目录、终端、命令执行、VM 生命周期。
- 跨进程双进程验收未在本仓库运行；由主控复验。
