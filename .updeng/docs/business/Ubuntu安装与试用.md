<!-- @author kongweiguang -->

# Ubuntu 安装与只读试用（P20c）

本文只写当前代码已实现、已有测试或编译依据的行为。当前执行范围严格限定为：
**Windows x64 宿主 + Linux x86_64 来宾 + 已校验的 Ubuntu ISO + 已核对的受信
QEMU/EDK2**。主控已在隔离验收环境通过产品 Manager 完成真实 Ubuntu 24.04.5 LTS
全新安装、原盘冷启动、登录与关机，并验证网络断开、系统盘独立与混合输入；
产品仍不自动检测安装是否完成，也不把系统盘存在等同于“已安装”。

本轮新增（P12/P20 A/C）：新建 Ubuntu x64 的 Tools 默认关闭；用户主动启用 Tools
与“Ubuntu 受限 Tools 通道”后，只有“从系统盘启动（Continue）”会接入固定受限
`guestfwd + restrict=on` 的 Tools 通道，并接入领域 `RunSession` 与
`RunSessionAuthority`。Continue+Tools 还可以显式选择一个由 TaoVM Linux 打包工具
生成并在每次启动前按当前 schema（schema 2）完整验证通过的 Tools 只读 ISO；只有
该显式选择存在时，才以 Q35 独立固定盘位 `ide.2` 的只读 CD-ROM 挂载，绝不作为
引导设备。介质固定为开发未签名（`unsigned/no-signing-certificate`），界面展示
实际计算的 ISO/清单 SHA-256 与未签名提示；不自动执行介质内容、不自动授权配对。
试用、安装以及未启用受限通道（或未选择 Tools 介质）的 Continue 仍保持
`-nic none` 完全断网；未选择时不会隐式挂载任何 Tools 介质。该链路仍要求用户在
互通页主动开启配对并在来宾终端输入一次性码；真实 QEMU `guestfwd` 行为、固定
只读光驱挂载与真实 Ubuntu 来宾配对尚未运行验收，代码与离线测试通过不代表可用。

本轮继续根治真实 Ubuntu 来宾首次配对的握手超时：QEMU `guestfwd` chardev 会在
虚拟机启动时提前连接固定宿主端口，且来宾关闭逻辑 TCP 不向宿主转发 FIN；只有
本进程已登记的受控 Ubuntu Continue+Tools `(machine, generation)` 使用
`HostConnection` 串行复用 TLS 会话。管理器与宿主适配器共享该登记表，每次
启动/重连都按当前受控运行事实显式选择模式：停止通道后同代次重连仍保持
guestfwd，`prepare_listener` 只解决固定端口时序；停机、启动失败清理、新代次、
普通直连与其它机器都回退 Direct，同代次/同秘密模式变化会重建通道。直连保持
原有单次连接/宿主关闭语义。未认证
空闲以 100ms 切片等待并受 120 秒总上限约束（冷启超过 10 秒仍可握手，超时/EOF/
停止后关闭并释放唯一准入槽位）；首字节后的半包补齐、旧记录丢弃（最多 8 条）
与 TLS 握手共用 `handshake_timeout` 总 deadline；每个切片与配对登记前检查停止
标志，关闭与配对中止有界。读到 ClientHello 后才按实时配对窗口选择
`AnyValidSelfSigned`/`Known` 并保持全部证书、ALPN、Hello/运行证明、一次性码与
撤销校验；按 TLS 记录边界缓冲，流对齐的协议拒绝、`PeerClosed` 与 TLS 握手期
拒绝可继续重试（首次未开窗被拒后同流第二次重试可成功），流不对齐或其它错误
关闭 TCP 由 QEMU 重连清场。单条 guestfwd 流不能被 SLIRP 并发复用，Tools 配对
与会话保持串行；Linux 纯文本控制台配对提示改为简洁 ASCII
`TaoVM pairing code (hidden input, Enter): `。这些改动仍受 `restrict=on`、固定
端点/端口、TLS/白名单与一次性码约束，离线回归通过不等于真实 QEMU/来宾已验收。

## 1. 入口与可做/不可做

概览页的 Ubuntu 卡片是唯一动作入口（`WorkbenchBackend::ubuntu_install_status`
与四个动作方法）。卡片只列用户当前的动作与状态：当前动作、安装镜像、运行环境、
系统盘、上次运行，以及按归一入口排好序的可用动作。入口先由应用层事实归一为
`Loading / Active / NeedsAttention / ReadyToBoot / ReadyToInstall / ReadyToTrial /
Blocked`，页头、卡片、桌面预览与右键菜单共用同一入口，不再各自推导。

| 动作 | 行为 | 副作用 |
|---|---|---|
| 只读试用 | 只读挂载 ISO 启动安装器/试用环境 | 不挂任何磁盘、不接网络 |
| 安装到新系统盘 | 只读 ISO + 这台机器新建的独立系统盘 | 只在 `disks/system.raw` 创建一次新盘；必须经确认对话框 |
| 从系统盘启动 | 不挂安装 ISO，从已有系统盘启动；用户主动启用 Tools 时增加固定受限 guestfwd Tools 通道；仅用户显式选择并通过完整校验时以独立只读 CD-ROM 固定盘位挂载 Tools ISO | 以可写方式独占打开原盘；不清空/不覆盖；启动前由用户确认安装已完成或明确要引导该盘；Tools 通道只连本机固定回环端口，仍需真实配对；Tools 光盘不从光盘引导、不自动执行/授权 |

规则：

- **安装是否完成不由产品判断。** 引擎只记录“安装器运行过、以及它如何退出”。
  卡片显示的“上次运行”只描述退出事实；产品不会仅因系统盘存在或上次 Continue
  退出就自动声称“已安装”。要进入已安装系统，必须由用户显式点“从系统盘启动”，
  并在确认对话框确认安装已完成或明确要引导该盘；确认只启动原盘，不清空、不重建。
- **已有可启动系统盘时，从系统盘启动是主操作。** `ReadyToBoot` 的页头主动作是
  “从系统盘启动”，卡片第一行也是它的主按钮，只读试用排在其后；卡片不出现安装
  按钮，也不显示容量选择/重试安装；右键菜单同样不列安装项。
- **只在需要安装时显示安装入口。** `ReadyToInstall`（无盘或盘可证明未使用）
  卡片先列“安装到新系统盘…/重试安装…”，仍然经过确认对话框；`ReadyToTrial`
  只列只读试用。已有盘且不可证明为空时不渲染无效的禁用安装按钮。
- **已存在的任何盘都不覆盖。** 系统盘只用 `create_new` 创建一次；已存在时安装
  入口默认拒绝，不会清空、重格式化或换名复用。
- **失败后能否复用系统盘，取决于能否证明来宾没有运行。** 许可在创建任何数据
  文件之前先写入一条 `Launching` 意图（`spawn_intent=false`），随后才建盘；
  在真正调用 spawn 前再把 `spawn_intent` 置为 `true`。QEMU 固定以 `-S` 启动，
  只有 QMP 握手完成、写入 `cont` 意图并确认 `cont` 后才会执行来宾；因此：
  - 停在意图阶段（含崩溃）→ 盘可证明未被任何进程打开，可在标记结束后用原容量
    原样沿用——不打开写入、不截断、不改内容；容量不同则拒绝，不暗中扩容；
  - 新许可已写 spawn 意图、但 `guest_started=false` 且进程已回收（典型是 QEMU
    设备创建/QMP 握手失败）→ 来宾没有执行过，系统盘仍可同容量原样重试；
  - 已写 `cont` 意图（`guest_started=true`），或旧许可缺少 `guest_started` 且
    已有 PID/spawn 意图 → 来宾可能已写入，绝不重装；旧失败记录按“内容未确认”
    保留，可尝试从系统盘启动观察，或新建虚拟机重装。
- **创建文件前先持有跨进程机锁并记录意图。** 已存在的任何盘都不覆盖；没有许可时
  不创建数据文件。锁与 P04 的 `FileOperationLock` 使用同一 fs2 机制，锁文件在
  `machines/<uuid>/ubuntu/session.lock`，只保护“读许可 → 写意图 → 建盘/spawn”
  临界区，锁随进程退出自动释放。
- **无法归属就不启动、不覆盖、不放弃。** 盘存在但许可缺失或不是为它写的，一律
  视为来历不明：不提供安装、也不提供“从系统盘启动”；没有可归属证据时不会因为
  路径相同或长度相仿就复用。
- **“标记结束”只在会成功时出现。** 卡片按后端判定展示入口；判定为身份未知、
  进程仍存活或进程表不可读时只显示准确原因，不显示必失败的按钮。
- 产品**不删除任何盘或不明文件**；失败留下的空盘保留在原地，供无损重试。
  唯一会删的，是“本次调用刚 `create_new` 出来、设置长度就失败”的 0 字节文件
  （从未交付给任何进程），并在错误里说明。
- **默认保持断网；只有新建且主动启用受限通道的 Ubuntu 在 Continue 接入。**
  试用与安装的 argv 固定 `-nic none`、`-nodefaults`；Continue 仅在有效配置同时
  满足 `guest_tools=true` 与 `ubuntu_tools_network=true` 时追加固定
  `user,id=ubuntu-tools,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:47823-chardev:ubuntu-tools-chardev`、
  指向 `127.0.0.1:<固定端口>` 的单条 chardev 与固定 virtio 网卡；其它情况仍是
  `-nic none`。新建 Ubuntu x64 的 `MachineSpec::new` 默认 `guest_tools=false`、
  `ubuntu_tools_network=false`；向导中主动启用 Tools 会同时开启受限通道。旧记录
  没有 `ubuntu_tools_network` 字段，反序列化为 `false`：即使旧向导保存了
  `guest_tools=true`，升级后也不会静默接入网络；配置页新增“Ubuntu 受限 Tools
  通道”显式开关供用户主动启用；领域不变量要求开启通道必须同时开启 Tools，
  关闭 Tools 时同步清除通道位，且 Tools 关闭时配置页禁止仅打开通道（旧记录
  的 Tools 文案也会区分“Tools 已启用但受限通道未启用”）。任何路径都不提供
  `hostfwd`、NAT 外网、共享目录、内核/initrd 或宿主任意路径参数。因此 Ubuntu x64
  的配置只接受「断开」网络：新建时保存 NAT 会被拒绝并提示改为断开；旧版本已存成
  NAT 的记录不改写原值，只在卡片上说明原因，到配置页改为断开即可继续。
  该受限通道的真实 `guestfwd` 语义与外网/其它宿主服务阻断需由主控隔离探针与真实
  来宾验收确认，未验证前不对外宣告可用；界面文案只说明当前配置，不写“已阻断”。
- **Tools 只读 ISO 必须用户显式选择并完整校验，绝不隐式挂载。** 卡片提供
  “选择/更换 Tools ISO…、移除选择、取消校验”；文件选择器取消不改变已有选择。
  仅接受普通、非链接的 `.iso` 及其旁挂 `.sha256`，由共享校验库
  `taovm-linux-media`（与 `cargo xtask linux-media verify` 同一实现）按当前
  manifest schema 2 完整验证 PVD/Rock Ridge、固定文件集合、SHA256SUMS、ELF 动态
  运行时、模板无秘密字段与固定未签名状态；不凭文件名/卷标/清单自称身份放行。
  只有完整校验通过且未取消才写入本机选择记录
  `<machine>/ubuntu/tools-media.json`（按机器隔离，不复制 ISO）；失败/取消保留旧
  选择，同一台机器启动中或会话活动/未确认时拒绝修改，不结束任何进程。
  **目录身份与写入权限在检查到写入全程复核：** 选择/移除/状态入口通过 DataRoot
  的 `verify_machine_dir` 要求机器目录是真实目录且 `.taovm-machine` marker 属于
  本机 UUID，拒绝符号链接/junction、外来目录与被替换目录；`tools_media` 层自身
  也检查机器目录与 `ubuntu` 子目录均为真实目录链。长 ISO 哈希拆成准备与提交，
  提交前再次核对取消、启动中/活动状态、目录 marker 与记录位，绝不顺着链接写入
  或删除数据根之外；Tools 介质锁按机器隔离，一台机器哈希不阻塞其他机器。
  记录位损坏为文件/目录链接时，只有“移除选择”入口可安全删除链接本身且不跟随
  目标；损坏为普通目录/特殊文件时既不能覆盖也不递归删除，不显示必失败的按钮，
  普通损坏 JSON 文件可重新选择或移除。移除只删本机选择记录，不删除用户 ISO，
  不影响其他机器。记录损坏只提示在 Tools 介质区，不阻断试用/安装/断网 Continue。
  普通断网 Continue、试用/安装不读取/不挂载该选择；只有 Continue+Tools 且存在
  选择时，管理器在启动前再按记录摘要完整复核当前字节，变化/缺失/未签名状态不符
  一律拒绝启动（不静默卸载或信任缓存）。
- 卡片不出现内部阶段代号，也不复用 macOS 恢复链的术语（“介质回执”“恢复”
  “首启”“设置助理”等）；没有右栏时也不会写“右侧”。

非 Linux x86_64 的机器不进入这条路径：Linux ARM64 的卡片显示“不可用”并说明原因，
`ubuntu_install_status` 返回 `supported=false`；Windows 11 x64 使用独立的只读预检卡片
（见[Windows 11 来宾预检](Windows11来宾预检.md)），同样 `supported=false` 且不启用 Ubuntu 安装链。

## 2. 启动前复核（每次启动都重新做）

1. **镜像**：绑定必须在镜像库中仍存在、内容摘要一致、当前可读；必须是 ISO，
   且镜像内容里证明过 UEFI 启动记录（El Torito EFI 入口）。启动前再比对文件
   大小与流式 SHA-256；取消在读取之间被检查，取消后不会有任何写入。
2. **运行时**：机器 `runtime.lock` 必须已绑定，固件来源必须是运行时默认链
   （用户覆盖固件是另一条引导链，Linux 明确拒绝）。运行时副本必须位于
   `<data-root>/runtimes/` 内，并通过 P08 的批准条目与执行前闸门（副本标记、
   清单自哈希、全量文件哈希、无清单外文件/重解析点）。现场清单摘要、EDK2
   code 与 vars 摘要必须与机器锁逐项一致，否则拒绝启动。
3. **独立变量副本**：首次启动从锁定的 `edk2-vars.fd` 模板 `create_new` 复制到
   `machines/<uuid>/firmware/uefi-vars.fd` 并核对摘要；之后保留这台机器的
   NVRAM（来宾写 NVRAM 是正常行为），但拒绝链接与非普通文件。
4. **机锁与意图**：取得 `ubuntu/session.lock` 独占锁（被另一个进程持有时拒绝，
   并按“可能已有进程”处理），锁内重读许可，再做一次**纯读**盘计划，最后写
   `Launching` 意图（含 `disk_prior`）；意图写失败时不会创建任何数据文件。
5. **磁盘**：安装前检查 `fs2` 报告的真实可用空间 ≥ 容量 + 2 GiB 余量；不足时
   在创建文件之前阻断。创建后用 `create_new` 再确认目标确实不存在；已存在的盘
   只有在“可证明未使用（意图已写、spawn 意图未写、无 PID）且容量相同”时才原样
   沿用（不写入、不截断）。
6. **文件身份**：在 argv 生成前用 `same-file` 比较 ISO 与系统盘的真实文件身份
   （卷序号 + 文件索引），拒绝同一文件、同一文件的两个路径、硬链接；系统盘必须
   位于本机 `disks/`，安装/Tools ISO 不得位于机器目录内。Tools 只读介质还要与
   系统盘做同样的真实文件身份比较。字符串白名单再严也可能被链接绕过，所以这一步
   独立存在。
7. **Tools 只读介质（仅 Continue+Tools 且用户显式选择）**：读取本机选择记录后，
   在写许可/建盘前按 schema 2 完整校验 ISO 当前字节，并逐项比对选择时封存的 ISO
   摘要/大小、清单摘要、版本、schema 与 `unsigned/no-signing-certificate`；任何
   不一致、缺失或取消都拒绝启动并保留原记录。未选择记录时不挂载任何 Tools 介质，
   保留原受限网络路径。
8. **spawn 意图与暂停启动**：真正调用 spawn 前把 `spawn_intent=true` 写回许可
   （原子替换）。QEMU argv 固定带 `-S`，进程先停在复位状态；QMP 握手完成后
   先把 `guest_started=true` 写入许可（写失败则不发送 `cont`），再发送 `cont`
   并用 `query-status` 确认运行。这样“已 spawn 但未写 cont 意图”就能证明来宾
   没有执行过，而不是只凭 QMP 失败猜测空盘。
9. **宿主**：与 macOS 引擎同一实现（`probe_host_facts`）做一次 WHPX 临时空分区
   自检与提交内存检查；未通过时明确拒绝，不降级到纯软件模拟。

## 3. QEMU 参数（固定模板 + 白名单校验）

试用与安装共用同一套固定参数（与 P10 QMP 验收使用的参数一致）：

```text
-machine q35 -accel whpx,kernel-irqchip=off -cpu host
-m <MiB> -smp <N> -nodefaults -S -display none -monitor none -nic none -qmp stdio
-boot order=d
-drive if=pflash,format=raw,unit=0,readonly=on,file=<runtime>/firmware/edk2-code.fd
-drive if=pflash,format=raw,unit=1,file=<machine>/firmware/uefi-vars.fd
[-L <runtime>/qemu/share]
-drive file=<iso>,media=cdrom,format=raw,readonly=on,if=none,id=cd0 -device ide-cd,bus=ide.1,unit=0,drive=cd0
[-drive file=<machine>/disks/system.raw,format=raw,if=none,id=disk0 -device ide-hd,bus=ide.0,unit=0,drive=disk0]
-device VGA,id=ubuntu-console
```

“从系统盘启动”只把 `-boot` 换成 `order=c` 并去掉安装 CD 两行；磁盘始终固定在
`ide.0`，安装介质固定在 `ide.1`，因此安装后继续启动保持同一磁盘拓扑。Q35 的
IDE 每个 bus 只有一个 unit，不能依赖自动分配。若该机器已主动启用 Tools，
Continue 的固定差异是去掉 `-nic none`，加入

```text
-netdev user,id=ubuntu-tools,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:47823-chardev:ubuntu-tools-chardev
-chardev socket,id=ubuntu-tools-chardev,host=127.0.0.1,port=<固定宿主端口>,reconnect-ms=1000
-device virtio-net-pci,netdev=ubuntu-tools,mac=52:54:00:12:34:56,romfile=
```

若用户另外显式选择并通过校验 Tools 只读 ISO，再加入独立固定只读 CD-ROM（仅
Continue+Tools，与系统盘 `ide.0`、安装介质 `ide.1` 分开，绝不作为引导设备）：

```text
-drive file=<tools.iso>,media=cdrom,format=raw,readonly=on,if=none,id=tools-cd0
-device ide-cd,bus=ide.2,unit=0,drive=tools-cd0
```

启动顺序固定仍为 `-boot order=c`，Tools CD 设备字符串不允许 `bootindex`；白名单
拒绝把 Tools 介质改成磁盘角色、换到其它总线、去只读或修改启动顺序。未选择
Tools ISO 时上述两行完全不出现（不隐式挂载），试用/安装也不接受 `tools_iso`。

其中 `<固定宿主端口>` 由宿主 `GuestChannelService` 在启动前预绑定并持久化
（只绑 `127.0.0.1`，避开这台机器配置的端口转发；预绑定监听尚未安装宿主权威与
配对窗口）；不允许 `hostfwd`、别的 guestfwd 地址/端口、别的 chardev 主机或重放
任意网络参数。QEMU chardev 在虚拟机启动时就会提前连接该端口；只有本进程已
登记受控的 Ubuntu Continue+Tools 运行代次显式选择 guestfwd 传输，并在每次
停止通道后的同代次重连重新核对登记（停机/失败清理后立即回退 Direct）；该通道
对持久字节流按串行 TLS 会话处理：未认证空闲以 100ms 切片
等待并受 120 秒总上限约束（冷启超过 10 秒仍可握手，超时关闭并释放唯一槽位），
首字节后半包补齐、旧记录跳过与 TLS 握手共用 `handshake_timeout` 总期限，停止/
关闭有界；读到首个 ClientHello 后才按实时配对窗口套用 TLS 策略。配对成功或
`ClientClosed` 不写 close_notify、不关闭共享 TCP，下一次来宾逻辑 TCP（`open_session`）
可在同一流立即握手；旧会话残留的非 Handshake 记录由下一次会话前有界重同步跳过。
协议级拒绝、正常 TLS 关闭与流对齐的 TLS 握手期拒绝保留流可重试（首次未开窗
被拒后的同流第二次重试可成功）；流不对齐或 TLS/IO/超时错误关闭 TCP，让
`reconnect-ms=1000` 重连丢弃可能残留的半会话或服务端告警记录。冷启预连接
达到 120 秒上限后宿主关闭旧 TCP，来宾在 chardev 重连空窗内可能只看到
`timeout at handshake` 而宿主 `last_failure=null`；只有显式配置
`peer_transport=ubuntu_guestfwd` 时，配对才在 TLS 握手建立前、尚未发送
Hello/PairingProof 时最多恢复一次（共 2 次握手尝试，间隔 1100ms，只识别传输
超时/断开），进入配对阶段后绝不自动重试或重复使用码；普通直连不开启恢复，
保持单次握手与原错误分类。Linux 纯文本控制台配对提示固定为简洁 ASCII
`TaoVM pairing code (hidden input, Enter): `。直连通道不受此持久化影响，仍由宿主
按单次会话关闭 TCP。固定 virtio 网卡使用固定 MAC 保持来宾硬件身份稳定，空 `romfile=`
显式禁用网卡与网络启动 ROM（不引用 `pxe-virtio.rom`/`efi-virtio.rom`，不引入
外部固件）；默认 Linux x64 配置仍是「断开」网络，只有主动启用受限通道的 Continue
才带这张网卡。生成后会按白名单再
解析一遍，并且**按文件角色**校验，而不是只看出现过哪些参数：

- `<runtime>/firmware/edk2-code.fd` 只能是 `pflash,unit=0,readonly=on`；
- 本机 vars 只能是 `pflash,unit=1` 且可写；
- 安装/试用 ISO 只能是 `media=cdrom,readonly=on,if=none,id=cd0`（只读光驱）；
- Tools ISO 只能是 `media=cdrom,readonly=on,if=none,id=tools-cd0` 与固定设备
  `ide-cd,bus=ide.2,unit=0,drive=tools-cd0`（独立固定只读槽位，不从光盘引导）；
- 系统盘只能是 `if=none,id=disk0` 且可写、不得为光驱或只读；
- 未列出的开关（`-kernel`、`-virtfs`、`-append` 等）一律拒绝；`-netdev`/
  `-chardev` 只在 Continue+Tools 固定模板中按精确取值接受，其它模式或任一项取值
  被改动（例如去掉 `restrict=on`、改宿主地址/端口、追加 `hostfwd`）立即拒绝；
- 同一文件被声明成多个角色（例如把 ISO 改成 `id=disk0`）、重复挂载、重复键、
  光驱/硬盘设备与角色不匹配、缺少某个角色，全部拒绝；
- `-L` 只能等于受信运行时的 `qemu/share`；`-qmp` 只能是 `stdio`。

角色由文件身份决定：把 ISO 换成可写硬盘、去掉 `readonly=on`、或再挂一个同文件
的块设备都会被参数校验拦下；链接/大小写差异由启动前的文件身份比较拦下。
参数指纹写入运行许可，重开对账用它证明是同一次启动。

## 4. 会话、控制台与回收

- 每次启动分配一个会话编号（引擎内单调递增），暂停/继续/停止都必须带它；旧
  窗口不能控制新会话。
- 控制台与 macOS 安装/运行会话共用 `taovm-console`：同一路 QMP、同一帧预算、
  同一输入闸门；“打开控制台”打开同一原生窗口。控制台错误文案按来源区分，
  停止/暂停一律回机器页操作。
- 停止顺序：`system_powerdown` → 宽限 45 s → `quit` → 宽限 5 s → 按 `Child`
  句柄终止。只有真正拿到退出事实才写 `Exited`；未确认回收时保留 `Running`
  许可与 PID，界面显示“需要确认”。
- **Continue+Tools 的领域与授权接线：** 管理器只在 `Continue` 且有效投影配置
  同时满足 `guest_tools && ubuntu_tools_network` 时先预绑定固定端口、在领域
  预留 `Starting` 会话代次，再以同一代次启动引擎。启动前会先把 `pending` 变更
  投影为实际启动配置（CPU/内存/Tools/通道等），引擎参数与领域 `confirm_running`
  提交的内容一致；待生效关闭 Tools/通道时这次 Continue 不再接入网络。
  所有 Ubuntu 启动模式（含断网 Continue/试用/安装）在进程内持有“正在启动”标记，
  使并发 `ubuntu_status`、`observe_machine`、`recover_machine` 不会把启动中误报为
  已停止、把预留的领域 `Starting` 当作重开遗留或用磁盘旧许可提前结算；启动期间
  配置/放弃待生效写入全部被拒绝。确认与启动成功提交时只提交仍与当前 pending
  完全相同的启动快照项：已放弃、被立即生效新配置覆盖或改写的旧 pending 不会写回
  spec 覆盖新值/复活；并发新增的待生效项保留到下一次启动。不创建领域会话的
  试用/安装/断网 Continue 在引擎成功启动后也按同一规则提交快照，避免提交丢失或
  界面与实际配置不一致。
  引擎真实启动成功后先 `RunSessionAuthority::confirm_live`，再把领域会话写成
  `Running`（`RunSession` 已验证），随后用同一端口启动/接管宿主配对监听；配对
  仍必须由用户在互通页点击开始并在来宾终端输入一次性码，不注入秘密、不自动
  批准。暂停/继续同步领域 `Paused/Running`。监督线程进入正常关机、用户停止、
  崩溃或未确认回收时，通过终态桥先废止授权、关闭该代次通道，再把领域结算为
  `Stopped/Crashed`（未确认回收为 `Unknown`）；停止/放弃路径做同样兜底并释放
  预绑定端口。启动确认/接线失败时只有 `engine.stop` 取得确认退出才写
  `Stopped/Crashed`，未确认回收写 `Unknown` 并保留终态登记等待后续回调，不伪造
  已关机。试用/安装与未启用受限通道的 Continue 不写领域会话，也不触发授权。
  端口监听在启动失败/取消时立即释放，恢复后重开沿用持久固定端口。
- 许可文件 `<machine>/ubuntu/session.json` 记录：许可 id、模式、阶段、PID、
  进程启动时间、`spawn_intent`、argv 指纹、QEMU 摘要、安装 ISO 摘要（可选）、
  Tools 只读介质 ISO/清单摘要与版本（可选）、vars 摘要、运行时清单摘要、运行
  时相对路径、系统盘相对路径与容量、退出原因与备注。绝对路径不落盘。固定宿主
  端口本身由宿主通道安全存储保存，不写入 QEMU 许可。Tools 选择路径只保存在本机
  `ubuntu/tools-media.json`，不复制 ISO，不含任何配对秘密或授权。
- 工具只读介质选择与运行会话分离：移除选择/更换不会结束正在运行的 QEMU（运行中
  直接拒绝修改）；关机/重启后选择记录仍在，但下次 Continue 必须重新完整校验，
  失效即拒绝，撤销配对仍走互通页现有运行时撤销与终态清理路径。
- **启动时间是可选字段，缺省不等于已退出。** 刚 spawn 的子进程可能读不到启动
  时间；许可会重试读取（约 1 秒），仍读不到就保留 `None`，并在备注里写明。此后
  任何“跨进程对账”都把这种许可归为“身份未知”，只观察、不开第二个实例。

## 4.1 同卷写入互斥

Ubuntu 会话会向数据根写系统盘与 NVRAM。为避免与同卷下载/托管复制、macOS 安装
互相抢空间，装配层登记一个“数据根写入者”集合：

- 启动 Ubuntu 前：同卷下载或 macOS 安装任务在跑 → 拒绝，并说明是哪一类任务；
- 下载/托管复制开始前：同卷有 Ubuntu 会话 → 拒绝，并说明等待会话结束；
- macOS 安装开始前：同卷有 Ubuntu 会话 → 拒绝；
- 两个 Ubuntu 会话可以并存（与 P09 的多机安装模型一致），它们不互相阻断；
- 登记在会话结束后自动回收：所有写入入口（下载/托管复制、macOS 安装、Ubuntu
  启动、状态读取）在检查前都会先移除“引擎里已无活动会话”的登记。因此来宾自行
  关机又没人刷新状态时，同卷下载也不会被永久误拒。

同一台机器的跨进程互斥依赖三件事：`ubuntu/session.lock` 的独占锁（覆盖
“读许可 → 写意图 → 建盘/spawn”）、会话期间持有的**每机 OS 锁**，以及
`session.json` 的 `Launching`/`Running` 记录 + 进程身份判定。第二实例在锁上
或记录上都会被拒绝；“身份未知”一律 fail closed（见 §5）。两个锁都随进程退出
自动释放，不会留下需要手工清理的残留。

### 4.2 与停机一致性快照的交汇

P21b/P21c 的停机快照会复制系统盘，P20c 的 Ubuntu 会话会写系统盘；两者共用
同一把每机 OS 锁：

- Ubuntu 会话期间（含重开后仍被证明活着的许可）→ 快照源闸门直接拒绝，原因写
  “Ubuntu 安装/试用会话仍在运行”，而不是笼统的“另一个操作”；
- 快照复制期间 → Ubuntu 启动在每机锁上被拒；若本进程登记了快照任务，还会
  先给出“正在创建快照”的具体提示；
- 快照服务只对已安装到 `Ready` 的 P09 机器就绪；Linux 机器不会被误当成有
  可用系统盘，也不会因为“能读到一个文件”就允许复制；
- 快照通过后释放锁；Ubuntu 会话结束时由下一次状态读取/停止/放弃释放锁。

## 5. 重开、断电与放弃

重开客户端后没有控制句柄，只按许可与进程身份对账。判定是单一函数，三种结果
分别处理：

| 现场事实 | 结论 | 行为 |
|---|---|---|
| 记录无 PID | 未知 | 不改写许可，报告“未确认”，拒绝启动 |
| 进程表不可读 | 未知 | 同上 |
| 该 PID 不存在 | 已不在 | 写回 `EngineCrash` 退出（不猜成来宾正常关机） |
| 该 PID 存在，两侧启动时间可读且相同 | 存活 | 报告“运行中（只能观察）” |
| 该 PID 存在，两侧启动时间可读且不同 | 已不在（PID 复用） | 写回 `EngineCrash` 退出 |
| 该 PID 存在，任一側启动时间缺失 | 未知 | 不改写许可，拒绝启动与放弃 |

- 许可写着 `Exited` 但记录的进程仍被证明存活 → 按未确认处理，拒绝第二次启动；
  已退出但 PID 存活且时间不可比，同样按未确认处理。
- 许可停在 `Launching` 或缺少 PID → 拒绝启动，只能通过“已确认进程不在，标记
  结束”写回可区分的放弃记录（`ExplicitAbandon`）。
- **放弃入口保守归属：** 有 PID 时只看该 PID 的判定——证明已不在才允许放弃，
  身份未知直接拒绝并说明原因，不再做全局同映像扫描（否则其它机器在跑同一份
  QEMU 时会误伤这台机器）。只有“许可根本没有 PID”时才退回全局扫描，且本机
  有任何同映像进程就拒绝。放弃不终止进程、不删磁盘。
- **入口能力而不是“能点就行”：** 状态额外给出 `can_abandon` 与
  `abandon_blocker`。判定不允许时卡片只显示原因（例如“该 PID 仍存在且无法证明
  是当初的 QEMU；先结束该进程”），不显示按钮；该进程结束后刷新会自动结算，
  不需要放弃。
- **重开后的领域对账与恢复：** 管理器重开把活动领域会话置为 `Unknown`；
  `ubuntu_status`、`observe_machine`、`recover_machine`、`abandon_unconfirmed_run`
  会按 Ubuntu 持久化许可与进程身份对账。已确认进程不在（`Exited`）时结算为
  `Stopped/Crashed` 并清理授权/通道；`Unverified` 保持 `Unknown` 不伪造退出；
  没有许可的 `Starting/Unknown` 只有预留没有进程，按未启动回滚 `Stopped`。
  用户确认进程已不在后可通过“标记结束”或放弃入口写入 `ExplicitAbandon` 并结算
  领域 `Stopped`。重开后只能观察的 adopted 许可没有控制句柄，不显示必失败的
  停止/暂停/继续按钮；卡片“标记结束”条件覆盖领域 `Unknown/Starting` 且无活动
  内存会话的情况。
- **系统盘归属（`DiskProvenance`）**：只看许可里的 `disk_prior` 与本次尝试的
  阶段，不凭路径/长度推断：
  `Unused` → 可无损重试；`PossiblyUsed` → 可尝试从该盘启动观察，但不重装、不覆盖；
  `Used` → 已使用；`Unknown` → 既不重装也不启动。新许可在 `guest_started=false`
  时保持 `disk_prior`（暂停启动且未写 cont 可证明来宾未运行，即使已记录 PID）；
  写入 `cont` 意图（`guest_started=true`）即升级为 `Used`；旧许可
  `guest_started=None` 且已有 PID 也按 `Used` 处理。旧许可缺省 `guest_started=None`，
  没有暂停启动证据，失败安装盘按“内容未确认”保守处理，不假设为空。
- **崩溃窗口恢复：** 停在 `Launching`/未写 spawn 意图的机器，确认无同映像进程后
  可以“标记结束”；写回的 `ExplicitAbandon` 仍保持 `Unused`，随后可无损重试。
  已写 spawn 意图的崩溃窗口不能证明未交付，因此不重装；从该盘启动仍是安全入口。

## 6. 界面文案约定

- 状态：已有系统盘 / 可以开始 / 可以只读试用 / 正在运行 / 已暂停 / 需要确认 /
  不可用；卡片不再区分内部阶段。已有可引导盘时只给“从系统盘启动”与“只读试用”，
  不渲染无效的安装按钮或容量选择。
- 页头主动作按归一入口变化：`ReadyToBoot` 是主按钮“从系统盘启动”；
  `ReadyToInstall` 只打开安装卡片（确认对话框在卡内）；`ReadyToTrial` 直接开始
  只读试用；活动会话先提供“打开控制台”（运行中仍可在卡片/预览监控、暂停/继续/停止）。
- Ubuntu 卡片新增 Tools 只读介质区：显示已选文件名/版本/schema/字节数、完整
  ISO SHA-256 与清单 SHA-256、开发未签名（未提供发布签名证书）状态、
  选择时完整校验与每次启动前复核说明，以及“不从光盘引导/不自动执行/不自动
  授权”提示；提供选择/更换、移除与取消校验按钮，并说明未启用通道或未选择时不会
  隐式挂载。Continue 确认框同步说明本次是否会挂载 Tools CD 与仍需手动运行/配对。
- 安装与从系统盘启动都保留显式确认；确认文案不把盘称为“已安装”，
  盘内容未知时说明只会尝试引导、不会覆盖。
- 安装说明固定为“安装由你在 Ubuntu 安装器中完成；完成后由你选择从系统盘启动”。
- “标记结束”只在后端判定会成功时出现；否则显示具体原因（例如“该 PID 仍存在且
  无法证明是当初的 QEMU”）。盘内容未知时，“从系统盘启动”旁会说明只会尝试引导。
- 试用/安装仍不写领域生命周期；侧栏只在领域尚未反映活动会话时叠加显示
  “运行中 · Ubuntu 会话 / 已暂停 · Ubuntu 会话”。Continue+Tools 已写领域
  `Running/Paused`，侧栏直接使用领域状态，不再叠加或误称为安装会话。切到另一台
  机器后，前一台的试用/安装会话仍在运行但侧栏不再标注；重新选中它时卡片与侧栏
  恢复真实状态。Ubuntu 卡片增加 Tools 状态行与“Ubuntu 受限 Tools 通道”独立
  开关；从系统盘启动确认框在启用时说明按固定 guestfwd/restrict=on 配置接线且
  隔离效果仍待真实来宾验收，未启用时说明继续断网。互通页的来宾端点只在同时启用
  Tools 与受限通道且存在监听端口时显示固定 `10.0.2.100:47823`，并保持“未验证”。

## 7. 本轮运行过的检查

P12/P20 A/C 本轮在隔离副本只跑离线定向测试（不运行真实 QEMU/GUI、不联网）：

- `cargo check --locked --offline -j 2 --workspace --all-targets` 通过。
- `cargo test --locked --offline -j 2 -p taovm-linux-media`：10 项通过（共享
  schema 2 完整校验、PVD/Rock Ridge、ELF/glibc、模板严格契约、未签名状态、
  取消独立错误与篡改拒绝）。
- `cargo test --locked --offline -j 2 -p xtask`：72 项通过（architecture/ci/
  windows-package；Linux 介质测试随共享库迁移）。
- `cargo test --locked --offline -j 2 -p taovm-install --lib`：222 项通过、3 项
  既有真实夹具默认忽略；含固定 Tools 网络模板/白名单拒绝/显式代次/终态观察者/
  Continue+Tools 证据、Tools ISO 选择/启动前复核/取消/移除/机器隔离/篡改/损坏
  记录、固定独立只读 `ide.2` CD 槽位与禁止光盘引导回归。
- `cargo test --locked --offline -j 2 -p taovm-guest-host --lib`：70 项通过，
  含预绑定监听未授权、start 接管同端口、释放后端口可重绑回归。
- `cargo test --locked --offline -j 2 -p taovm-tools --bins`：71 项通过，含
  `ubuntu_guestfwd` 固定别名/端口拒绝回归。
- `cargo test --locked --offline -j 2 -p taovm-application --lib`：283 项通过，
  含 Ubuntu 端点固定且未验证、旧记录 guest_tools=true 不覆写端点、
  `UbuntuToolsMediaView` 保守默认回归。
- `cargo test --locked --offline -j 2 -p taovm-manager --lib`：367 项通过、1 项既有
  忽略；新增 Tools 只读介质按机器隔离/摘要与未签名展示/清除只删记录/损坏记录
  提示/启动中拒绝修改回归；启动标记覆盖断网启动并阻止旧许可提前结算/配置写入、
  启动快照只提交仍与 pending 相同的项（不覆盖/复活已放弃项）、断网启动提交快照、
  无领域会话运行中观测不误报 Stopped 回归保持；
  `cargo test --locked --offline -j 2 -p taovm-domain --lib`：88 项通过（含旧记录
  缺通道位默认 false、通道位必须同时启用 Tools）。
- `cargo test --locked --offline -j 2 -p taovm-ui --lib`：224 项通过（含 Continue+
  Tools 介质说明的未签名/只读/不自动执行/不自动授权/未选择不隐式挂载回归，以及
  旧机器确认文案区分 Tools 已启用但受限通道未启用回归）；
  `cargo fmt --all -- --check` 与 `cargo clippy --locked --offline -j 2 --workspace
  --all-targets -- -D warnings`、`cargo xtask architecture` 通过。

本轮路线修复独立审查返工离线复核（仍不运行真实 QEMU/GUI、不联网）：
`cargo test --locked --offline -j 2 -p guest-protocol -p taovm-guest-host -p taovm-tools`
通过：`guest-protocol` 94 项单元 + 43 项 loopback、`taovm-guest-host` 72 项、
`taovm-tools` 71 项；新增回归覆盖超过 10 秒冷启空闲后握手、首次未开窗 TLS
拒绝后同一流第二次重试成功（主机 `secure_channel_failed`/来宾
`peer_rejected_channel` 路径仍不绕过认证）、配对交换中 stop 在一秒内中止且不
登记、首字节半包/旧记录滴灌总 deadline、首条完整 ClientHello 后握手 stop
有界，以及原有空闲不记超时与停止上界；`cargo test --locked --offline -j 2 -p
taovm-ui --lib ubuntu` 7 项通过，`cargo fmt --all -- --check` 与
`cargo clippy --locked --offline -j 2 -p guest-protocol -p taovm-guest-host -p
taovm-tools -p taovm-ui --all-targets -- -D warnings` 通过。本轮未运行 workspace
全量检查与真实来宾验收。

此前基线记录（主控/前轮）：`cargo fmt --all -- --check`、
`cargo clippy --workspace --all-targets --offline -- -D warnings`、
`cargo xtask architecture`、各包定向测试与真实 Ubuntu 安装/冷启动验收。

真实 QEMU 参数探针与真实 Ubuntu 来宾的 Tools 配对/清理未在本轮运行，必须由主控
另行审查运行；不把本轮离线通过说成实机可用。

主控已在独立副本用真实 Ubuntu 24.04.5 Server amd64 官方 ISO 完成 Manager 只读
试用（2 核 4 GiB、WHPX、`-nic none`、无系统盘；145 s 内 609 帧，语言页可见；
重复启动被拒、停止后重开无盘无会话），并随后完成真实全新安装、原盘冷启动、
登录与关机；已验网络断开、系统盘独立与混合输入。产品仍不把“已安装”写成自动
结论，继续启动保留用户确认。

夹具全部位于隔离临时目录：合成 ISO 字节串、合成运行时与项目内 QMP 夹具子进程；
不加载真实固件/磁盘、不联网、不触碰用户数据目录。

## 8. 未验证 / 未覆盖

- 真实安装、原盘冷启动、登录与关机已由主控实机验收；自动检测安装完成（产品
  不做）、安装后的驱动/桌面细节未在离线测试覆盖。
- 真实 WHPX 临时分区自检耗时与失败原因（主控实机验收项）。
- 安装器在 45 s 宽限内是否总能正常退出；安装中对 IDE 磁盘的写入性能。
- 控制台画面与来宾实际显示是否一致（沿用 P10 未验证项：`screencap` 单帧不是
  原生桌面采集）。
- 安装后的网络、Tools 互通与持久化启动顺序仍未覆盖；普通断网 Continue、试用与安装
  不接网络也不挂载 Tools 介质。
- P12/P20 Linux Tools 只读介质由共享库 `crates/taovm-linux-media`（xtask 与
  产品启动共用同一 schema 2 完整校验）及 `cargo xtask linux-media` 提供；
  详见 [Linux Tools 与只读介质](LinuxTools与只读介质.md)。
- Ubuntu Continue+Tools 固定 `guestfwd + restrict=on` 与只读介质挂载仅通过参数白名单、
  预绑定端口时序、领域授权与合成/回环回归；宿主路由回归覆盖停止通道→同代次
  重连仍为 guestfwd、停机/失败清理/新代次/普通直连/其它机器回退 Direct；
  持久流回归覆盖 QEMU chardev 提前连接的空闲冷启等待、协议拒绝后重试、配对
  结束立即在同一条原始 TCP 上重新握手建立会话/心跳/关闭，以及停止不被空闲
  等待阻塞；配对前恢复回归覆盖显式 Ubuntu 模式与默认直连隔离、回环断线、首握手
  超时重试、原直连错误分类保持，以及 PairingProof 发出后不再自动重连/不重复
  消耗码；这些回环证据不替代
  真实 QEMU 参数、真实 QEMU 是否接受 `guestfwd/restrict/
  ipv6=off/channel` 与固定只读光驱组合、是否只通指定宿主回环端口并阻断外网/LAN/其它
  宿主服务、真实 Ubuntu 来宾能否挂载 Rock Ridge、经该端点完成 TLS 配对与 `guest_exec`、
  关机/重启后监听与授权是否清理干净，均未实测；验收探针与真实来宾验证由主控独立进行。
- 删除这台机器或系统盘的产品动作（当前不提供，避免误删用户数据）。
- 同卷互斥在多进程、多窗口与下载并发下的实机时序；离线回归只覆盖“下载阻断
  Ubuntu 启动”与“旧登记自动回收”；“有活动会话时阻断下载”依赖真实会话，未在
  管理器层离线构造。
- 跨进程机锁竞争目前只在同进程不同句柄上验证（Windows 上同样冲突）；真实两个
  TaoVM 进程同时启动未实机跑。
- “PID 存在但启动时间缺失”在真实 QEMU 上的复现频率（已用当前测试进程 PID 覆盖
  该路径，但未用真实 QEMU 子进程复现）。
