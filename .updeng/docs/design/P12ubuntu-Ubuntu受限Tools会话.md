<!-- @author kongweiguang -->
# P12/P20 A：Ubuntu 正常系统盘 Continue 的受限 Tools 会话

## 背景与范围

目标是在不改变默认断网行为的前提下，让**新建且用户主动启用 TaoVM Tools** 的
Ubuntu x64 虚拟机，仅在用户手动选择“从系统盘启动（Continue）”时接入受信任
Tools；试用、安装以及未启用 Tools 的 Continue 继续保持 `-nic none` 和完全断网。
仍然必须由用户在互通页主动开始配对并在来宾终端手输一次性配对码，不注入秘密、
不自动批准、不绕过身份与撤销。

## 决定与取舍

1. **固定受限网络而不是 NAT**：Continue+Tools 只用
   `-netdev user,id=ubuntu-tools,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:47823-chardev:ubuntu-tools-chardev`
   + 单条 `-chardev socket,id=ubuntu-tools-chardev,host=127.0.0.1,port=<固定端口>,reconnect-ms=1000`
   + 固定 `virtio-net-pci,netdev=ubuntu-tools,mac=52:54:00:12:34:56,romfile=`；
   空 `romfile=` 禁用网卡启动 ROM（无需网络启动，不引入或依赖 `efi-virtio.rom`
   等外部固件），固定 MAC 保持来宾硬件身份稳定。不使用 `hostfwd`，不允许用户
   传入地址/端口/额外设备，
   白名单拒绝任何取值改动或额外网络参数。`restrict=on` 用于切断来宾到外网、LAN
   与宿主其它服务的路径；该组合在 preview.3 的真实语义待一次性无盘探针与真实
   来宾验收确认，未验证前端点始终标为未验证，不宣布可用。默认 Linux x64 配置的
   网络仍是「断开」，只有 Continue 且显式启用受限通道才追加这张无 ROM 网卡。
2. **新建 Ubuntu Tools 默认关闭，网络能力独立显式启用**：`MachineSpec::new` 对
   Linux x86_64 生成 `guest_tools=false` 与 `ubuntu_tools_network=false`，旧的
   `guest_tools=true` 记录在缺失新字段时反序列化为 `ubuntu_tools_network=false`，
   升级后不会静默接入网络。向导中主动启用 Tools 会同时打开通道位；配置页提供
   “Ubuntu 受限 Tools 通道”独立开关，关闭 Tools 会同时关闭该位。
3. **固定端口时序**：QEMU argv 必须启动前确定 Tools 宿主端口，而运行秘密只能在
   引擎真实启动后确认签发。因此在 `GuestChannelService::prepare_listener` 预先
   绑定并持久化 `127.0.0.1:<port>`（仅监听、无 HostAuthority、不能配对），
   启动失败/取消立即 `release_prepared_listener`；真实启动确认后 `start` 接管
   同一 `TcpListener` 并开始 TLS/配对。避免先绑定占端口再换端口，也让 QEMU
   chardev 启动时即有确定目标且端口不会被别的进程抢走。
4. **领域会话与授权对齐**：Continue+Tools 预留领域 `Starting` 代次并把它作为
   引擎会话号，真实启动成功后 `RunSessionAuthority::confirm_live`，再把领域
   写成 `Running` 与已验证 `RunSession`，最后接管预绑定端口监听。自然关机、
   用户停止、崩溃、未确认回收由 Ubuntu 引擎终态观察者在监督线程直接 `terminate`
   同一代次、关闭该代次通道并结算领域（`Stopped/Crashed/Unknown`）；停止/放弃
   路径做兜底并释放预绑定端口。`GuestInteropService` 既有的运行状态/已确认会话/
   凭据门槛保持不变，真实配对仍只能由用户主动开始。
5. **端点展示**：应用层对 Ubuntu x64 且启用 Tools 的通道把候选端点显示为固定
   `10.0.2.100:47823`，`guest_endpoint_verified` 保持 false；Tools 侧新增
   `peer_transport = "ubuntu_guestfwd"`，只允许该固定端点（或回环测试）。
6. **启动快照与状态竞争**：领域要求 `ubuntu_tools_network => guest_tools`；启动前
   原子捕获有效投影与 pending 快照，确认/提交只应用仍与当前 pending 相同的快照
   项（被放弃/被新配置覆盖的旧项跳过）；所有启动模式都用进程内“正在启动”标记
   阻止并发刷新/恢复把启动中误报为已停止、把预留 `Starting` 当作重开遗留或消费
   旧许可，并拒绝配置与放弃待生效写入。无领域会话的试用/安装/断网 Continue 成功
   后也按同一规则提交 pending，且通用观测/恢复对引擎中仍在运行的这类会话返回
   未确认错误。
7. **Tools 只读 ISO 显式选择与固定只读槽位**：Continue+Tools 可以显式选择一个
   经自有 Linux 打包工具生成、按当前 schema 2 完整验证的 Tools 只读 ISO（不自动
   选择、不隐式挂载、不自动执行或自动授权）。完整校验从 xtask 抽到共享库
   `taovm-linux-media`，xtask 与产品安装/启动路径共用同一实现，产品不反向依赖
   xtask；校验拒绝文件名/卷标/清单自报身份，展示实际计算的 ISO/清单 SHA-256 与
   `unsigned/no-signing-certificate` 开发未签名状态及“不证明发布者身份”说明。
   每机 `ubuntu/tools-media.json` 保存选择与封存摘要，失败/取消保留旧选择，移除
   只删记录不删 ISO；启动前重新完整复核，变化即拒绝。Q35 单系统盘固定 `ide.0`，
   安装介质 `ide.1`，Tools CD 固定独立只读槽位 `ide.2`（`tools-cd0`），Continue
   启动顺序固定 `order=c`、无 bootindex、白名单拒绝光盘作为引导/磁盘角色；普通
   断网 Continue、试用、安装保持原行为且不读取/挂载 Tools。UI 提供选择/更换/
   移除/取消校验，启动中或会话活动/未确认时拒绝修改且不结束任何进程；移除/撤销
   配对/关机/重启仍走原有通道与领域清理，每台机器选择与监听互不串用。

8. **提前连接的 chardev 与串行 TLS 会话（握手超时根治）**：QEMU `guestfwd`
   chardev 在虚拟机启动时即连接固定宿主端口，且不向宿主转发来宾逻辑 TCP 的 FIN；
   旧实现按一次 accept 一次 TLS 处理，会在冷启空闲 10 秒后反复以 `timeout` 断开，
   并要求配对后立刻新建的下一条 socket 等待 QEMU 重连，Guest 的 ClientHello 因此
   丢失。仅本进程已登记的受控 Ubuntu Continue+Tools 运行代次使用 guestfwd
   持久传输：管理器与宿主适配器共享 `(machine, generation)` 登记表，每次启动/
   重连都按该权威运行事实显式选择 `GuestChannelTransport::Guestfwd`；停止通道后
   重连仍命中同一受控代次而保持 guestfwd，停机、启动失败清理、新代次、普通直连
   与其它机器回退 `Direct`。`prepare_listener` 只预留固定端口，不再单独决定
   传输模式；同代次/同秘密通道若模式变化会关闭并重建。直连保持原样。guestfwd
   单通道准入限额为 1；尚无首字节时以
   100ms 切片等待并受 120 秒空闲总上限约束（合法冷启超过 10 秒仍可握手，超时/
   EOF/停止会关闭连接释放槽位，不会无限占用）。首字节后的半包补齐、旧非
   Handshake 记录跳过（最多 8 条）与 TLS 握手共用同一 `handshake_timeout` 总
   deadline；所有 IO 切片检查停止，配对登记前再次检查 stop，关闭与配对中止均有界。
   看到 ClientHello 后才按实时配对窗口选 TLS 策略并完成原证书、ALPN、Hello、
   运行证明、一次性码与撤销校验。TLS 记录按边界缓冲；配对成功、`ClientClosed`、
   协议拒绝、正常 TLS 关闭与流对齐的 TLS 握手期拒绝（首次未开窗被拒后同流第二次
   重试可成功）保持流可复用且不写 close_notify/不关闭共享 TCP；流不对齐或其它
   错误/超时关闭 TCP 让 chardev 重连清场。不改变 `restrict=on`、固定端点/端口、
   TLS/白名单、运行秘密或确认流程；单条 guestfwd 流不支持 SLIRP 并发复用，Tools
   配对与会话保持串行。回归覆盖“启动 → 停止通道 → 同代次重连仍为 guestfwd →
   再停止 → 新代次/失败清理回退 Direct”，以及其它机器不串用。冷启预连接 120 秒
   到期后宿主关闭旧 TCP，chardev 按 1000ms 间隔重连；来宾恰在空窗发起 TLS 时会
   报 `timeout at handshake` 而宿主没有失败记录。只有工具显式配置
   `peer_transport=ubuntu_guestfwd` 时，配对才在 TLS 握手完成前、尚未发送任何
   配对协议帧时最多有界恢复一次（共 2 次尝试，间隔 1100ms，只接受传输超时/断开
   及暂态连接错误）；进入 Hello/PairingProof 后绝不自动重试、不重复消耗码，也
   不执行会话操作。普通直连/回环不开启恢复，原单次握手、超时/拒绝分类与准入
   回归保持不变。回归覆盖两种模式隔离、回环断线、首握手超时重试、原直连回归与
   PairingProof 发出后不重连/码只消费一次。Linux 控制台配对提示为简洁 ASCII，
   避免纯文本控制台无 CJK 字库时中文乱码。

## 待主控验证

- 由主控另审并运行工作区中的一次性无盘隔离探针（本任务不运行 QEMU），确认
  preview.3 接受上述 `guestfwd/restrict/ipv6=off/chardev` 组合、宿主回环端口
  可达行为，以及启动/退出清理。探针只把真实受信运行时的 `edk2-code.fd` /
  `edk2-vars.fd` 只读复制到本次新建目录并以 `if=pflash` 挂载（绝不写入来源，保留
  现场不清理），保持无来宾磁盘 `-S` 与 `restrict=on`。静态核对 preview.3 二进制
  帮助文本确认其 chardev socket 使用 `reconnect-ms=milliseconds`，产品模板已同步。
- 在独立临时数据根新建 Ubuntu 虚拟机并主动启用 Tools，完成真实安装后用
  Continue 验证：真实 TLS 配对、允许列表 `guest_exec`、共享目录/传输、
  外网/LAN/其它宿主服务阻断、关机与重开清理/恢复。在此之前该能力只能描述为
  代码接线与离线回归完成，不能称真机可用。
- Linux 平台安全存储已由任务 B 以当前用户内核 keyring 专用槽位实现并通过宿主
  离线/交叉编译检查，但真实 Linux 来宾的 keyring 配额/权限/重启生命周期与
  `/dev/tty` 一次性码输入仍未实机验证；本任务的真实 Ubuntu 验收仍只能用显式
  `store.kind=memory` 做一次性检查，不能表述为 Linux 持久化已验收。
- 新增离线回归覆盖了 QEMU chardev 会在真实链路呈现的“提前连接/冷启空闲、
  协议拒绝后重试、配对结束立即在同一条原始 TCP 上开会话、心跳与关闭”模式，
  以及 `stop` 不被空闲等待阻塞；这些仍是回环/合成证据，不替代真实 QEMU 参数、
  SLIRP `restrict=on` 与真实 Ubuntu 来宾验收。
