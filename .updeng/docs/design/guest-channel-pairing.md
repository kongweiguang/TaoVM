<!-- @author kongweiguang -->

# P12 来宾协作通道：配对与连接状态设计（协议 3.2，已演进到 3.3）

> P12i 更新：协议升至 3.3，新增设备续期证明与每机固定回环端口；
> `Connect` 仍要求运行证明或刷新证明，旧运行秘密依旧不可复用。
> 最新取舍见 [P12i 设计](P12i-稳定端点与设备续期.md)。
>
> P12j–P12l 更新：自动续期与持久计数/水位已删除；刷新证明必须由本机用户在
> 互通页对**单次活跃会话**显式批准。宿主先发 `RefreshPending`（单次会话 6 位
> 确认码，不落盘/不进日志），来宾在同一条 TLS 连接上回 `RefreshConfirm` 回执并
> 轮询，用户批准后宿主才在同一连接返回带当前代次运行秘密的 `SessionAccept`；
> 连接结束、超时、拒绝、撤销或重新请求即释放请求与未消费批准。详见
> [P12l 单次会话确认与有界轮询](P12l-单次会话确认与有界轮询.md)。

> P12e 更新：首次配对不再要求来宾预先拿到运行秘密。`Pair` 的 Hello 可以省略
> 运行证明；一次性凭证证明通过后，宿主先发带密封运行秘密的 `PairingGrant`，
> 来宾解出后回 `PairingReceipt`，宿主才登记并回 `PairingCommitted`（两阶段）。
> `Connect` 仍无条件要求运行证明；完整取舍见
> [P12e 设计](P12e-首次配对与凭据交接.md)。

对应计划：第五章（宿主与虚拟机互通，§5.1 通信优先级）、第六章（独立应用后续复用同一认证连接）、
第八章（分层、端口、生命周期）、第九章（可靠性）、第十章 P12、第十一至十三章（验收与委派约束）。
对应技术验证清单：§3.6 F3/F7（配对、版本与能力）、§5（不继承明文长期令牌）、§9 已定决策 6。

本文是协议设计文档；产品接入（宿主适配器、application 端口、界面与密钥存储）见
[P12c 产品接入与宿主配对](P12c-产品接入与宿主配对.md)。业务/对接文档只写
**已实现且有测试依据**的行为。

## 1. 范围

实现：持久机器身份、宿主权威目标机器、一次性配对凭证、本次运行绑定、TLS 1.3 双向认证、
版本/能力协商、心跳、关闭、撤销、会话取代、并发上限、重连与错误分类、测试双进程验收。

应用数据接线（P12b/P13b/P14b）：P12 会话内提供有界应用数据帧；
`taovm-transfer-session` 把 P13 剪贴板/文件 DTO 接上已认证通道。文本/图片/文件
能力是可选能力，必须两端显式声明；未协商操作返回 `unsupported_capability`。
数据面 generation 取宿主权威 `host_generation`，不引入客户端代次。
不实现：剪贴板、文件、应用、终端、命令执行、VM 生命周期、安装器、非回环管理网络、
跨 VM 传输。产品宿主适配器、DPAPI 密钥存储与互通页属于
[P12c 产品接入](P12c-产品接入与宿主配对.md)，不改变本协议的授权模型。

## 2. 授权模型（本版核心）

| 要素 | 来源 | 是否持久化 | 作用 |
|---|---|---|---|
| 持久机器 UUID | 每台来宾的身份证书 SAN | 是 | 标识同一台机器，跨运行稳定 |
| 目标机器 UUID | **宿主启动配置** | 是（注册表校验） | 配对令牌/通道只对这台机器有效 |
| 持久身份密钥 | 来宾/宿主身份证书 | 是（安全存储） | TLS 双向认证与指纹固定 |
| 一次性配对凭证 | 宿主生成，用户确认 | 否 | 首次配对授权 |
| 本次运行秘密 `run_secret` | **宿主本次启动**；首次配对时在配对确认帧内密封交付（P12e），来宾只存内存 | 否 | 拒绝旧快照/旧进程 |
| 宿主运行代次 `host_generation` | **宿主启动配置**，挑战/接受下发 | 否（来宾记录下界） | 拒绝宿主回滚 |
| 来宾上报代次 | 无此字段 | — | 不允许客户端抬高任何持久状态 |

规则：

1. 来宾没有“运行代次”输入面。旧客户端若发送 `generation` 字段会被未知字段拒绝。
2. 每个已持有运行秘密的 `Hello` 必须携带 `run_proof = HMAC-SHA256(run_secret, TLS exporter || 转录)`；
   宿主用本次运行秘密校验。首次配对（来宾还没有秘密）可以用一次性凭证的通道绑定
   证明代替本阶段授权，但配对不打开会话；`Connect` 不接受缺失的证明。
3. 来宾 `machine_uuid` 必须等于宿主配置的目标；否则在配对/会话前拒绝，不登记 peer。
4. 配对凭证不携带“任意机器”语义：宿主只接受目标 UUID 的配对请求。
5. 宿主不保存客户端声明的代次下界，因此不存在 `u64::MAX` 抬高持久下界的路径。
6. 来宾只保存宿主提供的 `host_generation_floor`，用于拒绝宿主回滚；新宿主代次无需重配。

## 3. 协议流程

```mermaid
sequenceDiagram
    participant U as 用户
    participant H as 宿主 HostAuthority
    participant G as 来宾 TaoVM Tools
    U->>H: 确认配对，宿主生成一次性凭证并开启窗口
    G->>H: TCP + TLS1.3（来宾证书）
    G->>H: Hello{intent=pair, 版本, 能力, machine_uuid, 指纹, nonce, run_proof?}
    Note over H: 校验目标 UUID + 证书事实（首次配对无需运行秘密）
    H->>G: PairingChallenge{pairing_id, host 身份, host_generation, nonce, 版本, 能力}
    G->>H: PairingProof{HMAC(token, 通道绑定转录)}
    Note over H: 校验证明、注册目标机器、旧指纹撤销（落盘后提交）
    H->>G: PairingGrant{host_proof, host_generation, run_credential（密封运行秘密）}
    G->>H: Close
```

重连：

```mermaid
sequenceDiagram
    participant G as 来宾
    participant H as 宿主
    G->>H: TCP + TLS1.3（固定宿主指纹）
    G->>H: Hello{intent=connect, 目标 UUID, 指纹, nonce, run_proof}
    Note over H: 目标 UUID、运行秘密、注册表、撤销
    G->>H: SessionOpen{pairing_id, machine_uuid, 指纹}
    H->>G: SessionAccept{host_generation, 心跳参数, host 身份}
    Note over G: host_generation < 本地下界 -> stale_generation
    loop 心跳
        G->>H: Ping{seq}
        H->>G: Pong{seq}
    end
    G->>H: Close
```

## 4. 密码学组合

```text
run_transcript = JSON({intent, machine_uuid, client_nonce})
run_proof = HMAC-SHA256(run_secret,
              "taovm-run-proof-v1" || TLS_exporter || run_transcript)

pair_transcript = JSON({
  protocol, pairing_id, session_id,
  host{machine_uuid,fingerprint}, guest{machine_uuid,fingerprint},
  host_generation, host_nonce, guest_nonce, capabilities(sorted)
})
guest_mac = HMAC-SHA256(HKDF(exporter, token, "taovm/pairing/v1/guest-proof"),
                        "taovm-pairing-transcript-v1" || pair_transcript)
host_mac  = 同上，domain 换成 host-proof
```

- TLS exporter 绑定当前会话；运行证明与会话/通道绑定，旧会话无法重放。
- 配对凭证与 `run_secret` 都不进入日志、不落盘；`run_secret` 只经 stdin/受保护启动路径。
- 不使用静态共享密钥；运行秘密每次宿主启动重新生成。

## 5. 身份、目标与代次

- 证书 SAN：`host|guest.<machine_uuid>.taovm.invalid`；SPKI SHA-256 为指纹。
- 目标 UUID 由宿主配置；注册表加载时校验所有 peer/撤销记录都属于目标，否则失败关闭。
- 同一目标机器只保留一个当前身份；密钥轮换时旧指纹立即写入撤销表。
- 宿主运行代次由宿主配置；来宾只保存 `host_generation_floor`。宿主回滚被来宾拒绝。
- 来宾没有代次字段；旧的 `generation` 输入被拒绝。

## 6. 存储、应用数据与一致性

- 应用数据帧：`GuestFrame::Data` / `HostFrame::Data`，序列化负载上限 48 KiB；
  宿主 `serve_with_data` + `DataHandler`，来宾 `GuestSession::request_data`。
- 传输能力：`clipboard_text`、`clipboard_image`、`clipboard_files`、`file_transfer`
  为可选能力，基础能力仍必需；P13 数据面只使用 P12 协商结果。
- 剪贴板/文件正文、挂载、取消与续传由 `taovm-transfer` 负责；P12 不解析正文、
  不写系统剪贴板。

- `SecureStore` 端口；进程内 + 仅测试的 XChaCha20-Poly1305 临时文件实现。
- 注册表变更先序列化候选 → `put` 成功 → 替换内存；失败不改变内存。
- 存储写入使用同卷 `rename` 原子替换，失败清理临时文件。
- `run_secret`、凭证、私钥、存储密钥不持久化；配置与身份记录 Debug 脱敏。
- 旧 P12a 1.0/2.0 数据不迁移；协议 3.2 的两阶段配对帧与 3.1/3.0 不兼容，
  最低版本已提升，旧端在协商阶段得到 `version_unsupported`；TLS ALPN 主版本仍为 `taovm-guest/3`。

## 7. 状态与错误

阶段机同前：`Disconnected → TcpConnected → SecureChannel → Negotiated → Active → Closing → Closed`。
同机新会话使旧会话 `superseded`；并发超限返回 `busy`。

| 码 | 触发 | 自动重试 | 工具退出码 |
|---|---|---|---|
| `run_binding_mismatch` | 未证明宿主本次运行秘密（旧快照/旧进程） | 否 | 3 |
| `machine_identity_mismatch` | 来宾 UUID 不是宿主目标，或注册表身份不一致 | 否 | 3 |
| `stale_generation` | 宿主代次低于来宾记录下界（宿主回滚） | 否 | 3 |
| `identity_unknown` / `identity_revoked` | 未配对/已撤销 | 否 | 3 |
| `pairing_*` | 窗口/凭证/预算/证明 | 否 | 4 |
| `version_unsupported` / `capability_required_unsupported` | 协议/能力 | 否 | 4 |
| `busy` | 并发上限 | 是 | 5 |
| `heartbeat_timeout` / `peer_closed` / `timeout` | 运行期断开 | 是（新会话） | 5 |
| `superseded` | 同机新会话 | 否（重建） | 5 |

## 8. 取舍

1. **客户端代次/持久下界**：淘汰；改为宿主目标 + 运行秘密 + 宿主权威代次。
2. **Noise（snow）**：本机离线没有；使用 rustls TLS 1.3 + exporter + HMAC。
3. **长期 Bearer 令牌**：淘汰。
4. **撤销握手期直接断开**：已撤销身份完成 TLS 后应用层拒绝，便于区分原因。
5. **串行宿主 accept**：已改为每连接线程，busy 可被真实触发；尚无按时间/地址限流。
6. **单进程测试夹具吞异常**：已加 `Proc::Drop`、清理超时、panic 路径与目录删除断言。
7. **拒绝原因先于关闭送达**：应用层拒绝（如 `busy`）在读取首帧前就判定，关闭前先
   close_notify + 半关闭写方向，再读空对端已发出的入站字节（字节上限 3 帧，总耗时
   上界 1 秒、以单调时间算且每次读按剩余量设超时），最后按正常 FIN 收尾。直接关闭
   会让系统发 RST 并丢掉刚写出的拒绝帧，来宾只得到 `peer_rejected_channel`，把可重试
   的 `busy` 误报成需要重新配对的永久拒绝；只限字节数则会让每送一个字节就续期的
   慢速对端把收尾拖成秒级以上。

## 9. 未验证

- macOS 端 Tools 安装、LaunchAgent、TCC/Accessibility。
- 跨 VM 真实传输（VSock/Virtio Serial/管理网卡、NAT/桥接/入站）。
- DPAPI/Keychain、真实密钥库、证书续期 UI/提醒（启动期 `renew_identity_days` 已支持）。
- 多来宾并发调度、按时间/地址速率限制、长时间稳定性。
- UI、安装器、剪贴板、文件、应用、终端、命令执行。
- 后量子 TLS 套件。
- 旧 P12a 1.0/2.0 数据迁移。

## 10. 验证记录

见 [P12c 验收证据](P12c-验收证据.md)（本仓库实跑）与隔离工作区的 P12/P13/P14
验收合集（双进程用例由主控复验）。
