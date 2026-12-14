<!-- @author kongweiguang -->
# TaoVM

目标支持 Windows 与 macOS 宿主、多操作系统客体、桌面融合与本地 AI 自动化的原生虚拟机工作台。产品与仓库统一使用 TaoVM 名称。本目录是独立 Git 仓库，位于外层工作区的 `code/taovm/`。

本仓库不重复记录阶段状态。阶段划分、验收条件与唯一进度表见外层[实施计划](../../TaoVM-实施计划.md)与[实施进度](../../TaoVM-实施进度.md)；两份文件不在本仓库内。下文能力均为目标，未在真实环境验证前不承诺可用。

## 当前实现（P05 原生工作台、P04 持久化、P06b 宿主探测、P07b 本地镜像库、P07e HTTPS 下载、P08b/P09 运行环境与恢复预检、P09d 安装执行接入、P10 正常生命周期、P12/P20 Linux Tools 只读介质（B 范围）、P13b/P13c/P13d 文本剪贴板与 P13f 图片剪贴板（返工）、P15b CLI/MCP 控制、P17b/P18/P19 常用应用与独立窗口、P20win Windows 11 只读识别与预检、P21d 合入快照（P21b 实现））

P12/P20 任务 B 补齐 Linux Tools 的独立构建与只读介质路径：`taovm-tools` 的 `peer_transport` 只新增 `ubuntu_guestfwd`，除回环外只接受固定端点 `10.0.2.100:47823`（与任务 A 启动模板同步，旧 `guestfwd` 名/错误端口/其他地址拒绝；端点可达性仍待真实探针）；Linux 只读诊断只在规范化后的 `/usr/bin`、`/bin`、`/usr/sbin`、`/sbin` 解析并固定子进程 PATH，拒绝受信目录外路径/改名符号链接；staging/download 目录必须是当前有效 uid 所有的 0700 非链接目录，并校验关键祖先属于当前用户或 root、不可被组/其他用户改写（根粘滞共享目录除外），直接父目录须属于当前用户或 root 粘滞共享目录；缺省存储根缺失/空值不再拼出相对路径。`taovm-secure-store` 在 Linux 使用当前用户内核 keyring 的 TaoVM 专用槽位，不读取用户密码、Secret Service、现有密钥环条目或账户数据库；`open` 用固定描述 `taovm:guest-secret:v1:probe` 的 4096 字节探测 key 完整验证 add/search/read/unlink 与配额，每次先清理上次强杀遗留的同一探测 key（最多残留一条，不按进程累积），不可用/拒绝/`EDQUOT` 时在配对前返回 `secure_store_unavailable`，绝不回退明文；仅保证同一内核启动/同一用户，重启后需重新输入一次性配对码。`packaging/linux/`、共享库 `crates/taovm-linux-media` 与 `xtask linux-media` 提供严格无秘密模板（schema 2 清单记录动态 ELF 的 `PT_INTERP`/`DT_NEEDED`/最高 GLIBC 符号版本，校验强制禁止 `DT_RPATH`/`DT_RUNPATH` 并核对 `DT_VERNEED`/`DT_VERNEEDNUM` 与 `.gnu.version_r` 节地址、偏移和条目数一致）、PVD 标准偏移的确定性 ISO 9660/Rock Ridge 只读介质、内部 `manifest.json`/`SHA256SUMS`、安全 `--force` 归属核验与失败回滚。产品不依赖 xtask；Ubuntu Continue 卡片已接入显式选择/更换/移除/取消校验与每机选择记录，只有通过当前 schema 2 完整校验并显式选择时才以 Q35 独立固定只读 `ide.2` CD-ROM（`tools-cd0`，不从光盘引导、不自动执行/授权）挂载；普通断网 Continue、试用、安装不挂载 Tools。本轮以只读 `../candidateBridge`（`048837c`）为基线整合，保留来宾文件、受控应用助手（`apps` 中继/`--apps`）与命令通道等既有能力；保留旧 ELF/ISO（含 v3/v4），用现有本地便携 Zig 0.17.1 在新目录 `target/linux-rebuild-v5` 与 `target/linux-media-v5` 重新交叉编译并校验真实 ELF 只读 ISO（manifest schema 2，runtime 记录 glibc ≥ 2.30 与系统库），`taovm-tools` 70 项宿主测试通过（介质 9 项已迁到共享库 `taovm-linux-media`，现共 10 项；xtask 72 项），Linux 目标测试二进制也 `--no-run` 编译链接且 Linux clippy `-D warnings` 通过；本轮新增 Ubuntu Continue 显式选择 Tools ISO 的公共入口/UI、schema 2 完整复核与固定只读槽位离线回归。真实 Linux/Ubuntu 来宾运行（keyring 权限/配额/重启、`/dev/tty` 配对、`guestfwd` 网络、固定只读挂载、命令/文件路径）仍未实测；详见[Linux Tools 与只读介质](.updeng/docs/business/LinuxTools与只读介质.md)。

P12/P20 路线根治补丁（含独立审查返工）仅对本进程已登记受控的 Ubuntu Continue+Tools `(machine, generation)` 使用 guestfwd `HostConnection` 串行复用 TLS 会话：管理器与宿主适配器共享登记，每次启动/重连都按当前受控运行事实重新选择，停止通道后同代次重连仍保持 guestfwd，停机/启动失败清理/新代次/普通直连/其它机器回退 Direct，`prepare_listener` 只预留固定端口；同代次/同秘密模式变化会重建通道。直连保持原有单次连接/宿主关闭语义；guestfwd 通道准入限额为 1，尚无首字节时以 100ms 切片等待并受 120 秒空闲总上限约束（冷启超过 10 秒仍可握手，超时/停止关闭并归还槽位）；首字节后包含半包补全与丢弃旧非 Handshake 记录（最多 8 条）并共用 `handshake_timeout` 总 deadline，所有 IO 切片与配对登记前检查停止标志，关闭与配对中止有界。读到 ClientHello 后才按实时配对窗口选择 TLS 策略并保持全部证书、ALPN、Hello/运行证明、一次性码与撤销校验；按 TLS 记录边界缓冲，配对成功/`ClientClosed`/协议拒绝/`PeerClosed`/流对齐的 TLS 握手期拒绝保持流可重试（首次未开窗被拒后的同流第二次重试可成功），流不对齐或其它错误/超时关闭 TCP 由 QEMU 重连。Linux `taovm-tools` 终端配对提示改为简洁 ASCII `TaoVM pairing code (hidden input, Enter): `，避免纯文本控制台中文乱码；离线真实回环回归覆盖提前连接空闲超过 10 秒仍握手、首次 TLS 被拒后同流二次重试、协议拒绝后重试、配对停止不登记、首字节半包/旧记录 deadline、配对后同流立即开会话/心跳/关闭与停止上界，以及停止通道→同代次重连仍为 guestfwd、失败清理/新代次/直连/其它机器回退 Direct；真实 QEMU/Ubuntu 验收仍待主控执行。

P20win 把本地 Windows 11 x64 ISO 接入镜像库与建机：只读解析 ISO 9660（含 multi-extent 大 `install.wim`）、WIM/ESD 头与 XML 版本/架构、EFI 启动证据（EFI/BOOT/BOOTX64.EFI 或 efisys.bin）与摘要语义；Windows 11 x64 绑定到 Windows 来宾，镜像库与建机向导分别展示安装卷与 EFI 证据，不显示 SquashFS/Apple 官方措辞。概览“Windows 11 安装与预检”卡片首屏只给一次状态、当前镜像与四态摘要（未选择/未计算/已有本地值/已核验，未选 ISO 时不写“已计算 SHA-256”）、核实到的简短宿主与镜像事实、必要组件和一条可执行下一步；WIN 编号与逐项技术检查默认折叠可展开。生产缺少经核验的 Windows UEFI/Secure Boot/TPM 2.0 组件与安装执行器（现有 preview.3 仅含 Ubuntu EDK2，不能冒用）时，不显示授权勾选或无效安装按钮，也不引导用户登记不存在的组件；后台 `start_windows_install` 的授权门禁仍在读取机器/探测宿主前拒绝缺失确认。窄窗（含 790×600）建机成功后若遮罩式侧栏抽屉展开，成功回调只收起抽屉并聚焦侧栏开关以显示新机概览，保留未保存草稿保护和其他选择状态。详见[Windows 11 来宾预检](.updeng/docs/business/Windows11来宾预检.md)与设计/对接文档。

P15b 新增本地控制面与三个入口：`taovm-control` 提供命名管道、一次性配对、DPAPI 保护的长期授权、操作目录与桌面宿主线程；`taovm-cli` 与 `taovm-mcp` 都是经该通道调用同一批 `WorkbenchBackend` 用例的客户端。桌面工作台托管通道，并在“设置 → AI 与 MCP”提供真实的启用、逐客户端配对、撤销、一键停止与恢复入口；入口默认关闭，客户端无法自行批准。**每个 MCP 客户端一份身份**：片段带 `--client-label <名称>`，MCP 用名称派生出稳定目录；没有共享默认身份，未命名时拒绝启动，所以 Codex、Claude Desktop、Cursor 可以分别批准、分别撤销。名称只用于区分与撤销，授权仍由配对码与密钥决定。`manager-instance.lock` 保证同一数据根只允许一个管理器。控制接口覆盖虚拟机配置、电源请求、任务、能力、镜像库与安装状态（只读）；安装与破坏性重试仍必须由用户在机器页面逐项确认。电源请求由用例的真实预检决定：Windows x64 已接入运行引擎，但机器仍需完成 `Ready` 安装并绑定运行时；`host_info.engine.available=true` 只说明构建接入了引擎，不代替机器级门禁，未就绪时返回用例自身原因而不是“引擎不可用”。通道名由数据根与当前 Windows 用户的 DPAPI 通道令牌派生，连接前还要提交同一令牌的证明；其他账户无法解密或冒充，也不依赖“默认 DACL 已加固”这一未验证假设。设置页复制的 MCP 配置带规范绝对数据根（相对根会规范化，空格/中文按需加引号），从其他 cwd 启动的客户端也不会选错根；MCP 工具结果与 instructions 不回传数据根/身份目录等宿主绝对路径，配对提示只给身份选择器与“数据根用本配置中的同一目录”；`host_capabilities` 只发布脱敏报告（PowerShell 仅文件名、数据卷占位符、Vulkan 清单末级名、自由文本绝对路径为 `<路径>`）。首次生成身份由 `identity.lock` 文件锁串行化，跨进程也只会有一个 client_id；同一身份目录同时只允许一个 MCP 进程（`instance.lock`），复制同一份配置启动第二个宿主会被拒绝并提示换名称。`taovm-cli host` 在 stdin 结束时主动关闭通道；关闭不等待未结束的 accept/管道 I/O（桌面宿主最多等 2 秒）。桌面宿主线程在自己的 Tokio 运行时内绑定命名管道，`ControlService::start` 从 GPUI 主线程有界等待并确认后才开始服务，因此启动、退出和同根重开都不会在无 reactor 的 UI 线程创建 Tokio 资源。细节见[本地控制与配对](.updeng/docs/business/本地控制与配对.md)与[本地 CLI 与 MCP 控制接口](.updeng/docs/integrations/本地%20CLI%20与%20MCP%20控制接口.md)。

P21f 把 P21b 已验证、P21d/P21e 已修正的停机一致性快照合入本基线：`taovm-application::snapshot` 只放规则与契约（什么算“可以拍”、进度与条目类型），`taovm-manager::snapshot` 做只读来源核对、独立逐块复制、清单发布、列举与校验，`taovm-ui` 的快照页提供真实门禁与后台进度。创建前必须同时证明：机器已关机或异常退出、安装已到 `Ready`、安装/运行进程已可靠退出、机器 OS 锁与 recovery 锁都取得；拿不到任一项就明确阻断，没有“大致一致就继续”。未安装、准备中、已安装缺盘、安装记录不可核对（权限/损坏/身份不符）、锁真的被占用或无权限会分别给出可执行下一步，未就绪时只显示一条阻断并隐藏创建入口，不把 `stat`、宿主路径或 `os error` 带进界面。快照是独立复制的普通文件（不是硬链接、不是写时复制），发布后只读；清单在写入前完整校验，并在同目录唯一临时文件上写完、冲刷、回读比对后以不覆盖方式发布；发布后的辅助步骤失败只作为 `warnings` 告警并提示重新校验，不把成功报成失败。清单已存在但不完整/无法解析时不是“可重试条目”：保留现场，只能创建一个新快照。取消与失败只保留现场，重试复用同一目录但用全新的暂存文件；已发布的快照不会被覆盖。控制通道新增 `snapshot_list`（只读）、`snapshot_create`（受理后后台复制）、`snapshot_cancel`（只取消同一客户端受理且刚观察到的那一次运行）与 `vm_clone`（从已核验快照克隆成新机器；必须显式确认，终态由 `snapshot_list.last_run` 的 `target_machine_id` 回答）。P21 克隆把快照 v2 的引导卷、固件模板、真实 NVRAM 与运行时身份复制成新 UUID 的独立机器：系统盘/引导卷/固件/NVRAM 都是新文件，不继承宿主授权、凭据、端口或共享目录，保留同一运行时/固件版本；清单里的机器投影先清洗，不含共享目录或镜像宿主路径，校验记录绑定整份清单摘要，缺 `stela.cfg`/`edk2-vars.fd`/`uefi-vars.fd` 在创建目标前阻断；固件模板还必须与安装记录运行时批准的 `edk2-vars` 摘要一致，空间门禁计入真实 NVRAM 字节。失败/取消在目标机器建立后会带出目标标识，工作台刷新并选中目标；本版本不自动删除，现场保留。目标机器上的 `clone/clone.json` 记录状态；启动门禁只接受 `complete`，`running`/`failed`/`cancelled` 或损坏现场都拒绝启动；成功分支写不回完成标记时返回失败。旧来宾证书仍随磁盘存在，但绑定旧 UUID，来宾工具会要求显式重置；克隆机的 `guest_tools` 默认关闭，不带来新的宿主授权。就地恢复/覆盖、删除与整机迁移仍不在接口范围内。受理与完成分开：`snapshot_create` 返回本次运行的 `task_id`，复制阶段的结果写在磁盘清单/进度记录里（条目带结构化 `issue_kind`，文本限长 200 字符），门禁拒绝则不写任何字节，只能由 `snapshot_list.last_run` 作为**本进程**终态回答（`persisted=false`）。开始新一次运行会清掉上一条终态，所以 `running` 与 `last_run` 不会同时描述两次不同的运行；`task_id` 从 1 开始、不跨重启。每条运行记下自己的来源与客户端：接管、禁用入口与撤销授权会停掉控制入口受理的复制（撤销单个客户端只停它自己的），连接断开不会；接管期间查询与“停止”仍可用，工作台也能停止 AI 受理的复制。所有响应在出口统一脱敏，宿主绝对路径一律变成 `<路径>`；截图载荷（`screen_capture`/`screen_region` 的 `image.base64`）是 PNG 字节，整段跳过脱敏以免破坏图像。`snapshot_list` 的 `running` 与 `last_run` 由运行登记表的**一次**读取成对返回，不会混搭前后两次运行。真实 macOS 系统盘的复制耗时、稀疏洞占用、克隆后真实启动与停机一刻一致性仍未验收。细节见[停机一致性快照](.updeng/docs/business/快照与停机一致性.md)。

P07b 新增产品镜像库 crate 与原生接线：`taovm-images` 负责 IPSW 清单识别、流式 SHA-256 与独立引用库；`taovm-application` 新增镜像读模型/导入端口，`taovm-manager` 是唯一适配器，`taovm-ui` 的镜像库页与四步建机第二步只调用应用端口。导入、哈希、目录扫描与重定位都在 GPUI 后台执行器运行，有阶段进度、取消与失败重试。P07b 阶段只接本地 IPSW 引用，不复制、不删除真实镜像；网络下载由 P07e 单独接入。

P06b 把 P06a 隔离验收通过的只读宿主探测接入产品，形成 `taovm-host` 适配器、`taovm-application::host` 报告契约，以及设置·运行环境/开发与诊断的真实入口。P05 把 GPUI 工作台接到 P04 的真实 SQLite 用例。当前构建可以创建、保存、搜索、收藏、排序和重命名虚拟机配置，切换机器并重启读回；P09d/P10 已接入安装监督、安装/正常运行共用的同一 QMP 单帧观察窗口，以及已安装机器的启动/暂停/继续/重启/关机；P15b 已接入本地 CLI/MCP 控制通道，但入口默认关闭，需要用户逐客户端配对。P13b/P13c/P13d 已接入纯文本剪贴板数据面、宿主/来宾接线与互通页状态：四种方向、显式发送、回环与重复抑制、锁屏/失焦/暂停/接管取消与解锁基线隔离；`未证实解锁不读写` 由合成探测与交错测试覆盖，聚焦在先/连接在先两种顺序都有回环 TLS 数据面回归，真实 Windows/macOS 剪贴板与锁屏仍未在真机验收。P20a 把本地 Ubuntu ISO 的识别、校验与 Linux 建机绑定接进同一镜像库；P20c 把 Windows x64 上的 Ubuntu x64 只读试用与“安装到新系统盘”接进概览安装卡片，并使用受信运行时里的 QEMU 与 EDK2（真实安装与首次从系统盘启动未验收）。P13f 在文本路径上增加独立默认关闭的图片剪贴板：有界 PNG 校验、Windows 系统图片适配器（未验证平台明确不可用）、按每台机器独立的开关与方向、按机焦点/锁屏/权限/取消/基线隔离、运行中开关即时同步、跨机焦点失焦、只接收方向零读取、拒绝附件回收、有界发图读取与像素级去重摘要，以及宿主中途取消跨端传播、策略关闭期间不重试且重开不补发历史；仍只以合成图片、内存替身与受控回环 TLS 验收，Windows 真实系统图片剪贴板读写、macOS 图片路径与第三方应用互操作未实测。文件剪贴板、共享目录、快照恢复/删除与资源采样仍被明确阻断或标注为不可用；常用应用已通过已配对 Tools 会话接入受控应用中继，与文本/共享/命令共用同一条已认证连接（不新增监听、不另开会话）；未运行应用助手中继时保持未就绪，真实 macOS 助手、采集与输入未实机验证。Tools 已有首次配对/撤销链路（协议 3.3，两阶段登记）；运行秘密由宿主按引擎确认的受控存活代次签发，不再依赖引擎向真实来宾注入秘密。P12h 补全了 `--agent` 后台入口：手动首次配对会把运行凭据写入平台安全存储（绑定本机身份、宿主身份、配对标识与代次），后台入口只能在同代次内恢复连接并接回文本互通；宿主换代、撤销与旧快照仍要求重新配对，且不读配对码、不自动同意。P12i 把宿主通道端口改为每机固定并在互通页给出可手抄的虚拟机 UUID、宿主身份与端点，且与机器已配置的端口转发互斥；P12j/P12k 把“新代次续接”改为**本机用户一次批准**：同代次持运行证明的断线直接重连，无当前证明时宿主不凭设备私钥或自增计数自动签发，而是列出请求接入的设备与**只供用户对照的 6 位单次会话确认码**（不进入事件/日志），用户允许后短时、一次性生效；批准有效期独立于待批并到期回到待批，界面按绝对到期时间倒计时并可“重新请求”；代理在无人操作时退避重试而不是退出，拒绝后停止不骚扰。P12l 把批准改为绑定**单次活跃会话**：确认码只保留在发起请求的来宾进程内存、其交互终端/系统界面与宿主内存/界面中，绝不写入文件、事件或日志；来宾必须在同一条连接上回执确认码后本机用户才可批准，连接断开、超时、拒绝或“重新请求”即释放，后来连接只能发起需要新的用户批准与新确认码的请求。已配对只证明持有长期身份密钥，长期身份密钥本身不足以自动放行；TaoVM 不保证区分同一来宾用户下的所有进程，界面明确提示这一限制与后台代理无交互终端时无法显示确认码的事实。续接批准卡按本次握手协商出的能力交集披露命令能力：包含 `guest_exec` 时醒目显示命令/终端执行风险、要求勾选风险确认后批准按钮才可用，并把按钮标为“允许接入（含命令执行）”；未包含或旧快照空能力时明确显示未协商、批准不会开启命令执行，按钮标为“允许接入（不含命令执行）”，不以本机配置推断权限。超时、轮询与清理具有可测上界：待批 180 秒、批准 60 秒、单会话硬上界 300 秒、同连接确认回执等待 5 秒；代理批准轮询默认 5 秒、最大 10 秒且严格小于批准有效期；互通页自动轮询最多 15 分钟且不因快照重读重置，过期后暂停并保留手动刷新。macOS launchd、Keychain 首次授权与真实 NAT 转发仍未实测。真实来宾与安装介质仍未验收，因此不能声称“对真实来宾可用”。

P08b/P09 已实现：

- 新增 `taovm-stambha` 产品库：manifest/相对路径防护、全量哈希与清单外文件闸门、校验副本标记、运行时锁、批准条目、固定参数启动计划、有界 QMP 客户端、无盘探测与按句柄清理。引擎只能取副本内固定路径 `qemu/bin/qemu-system-x86_64.exe`，没有传入任意二进制的入口；`sysinfo` 只用于身份报告，不作为终止依据。
- 新增 `taovm-restore` 产品库：P04 marker/投影只读核对、IPSW 内部 BuildManifest 识别、运行时/空间/宿主/镜像绑定检查、四层门禁、`recovery/` 状态与 P08 兼容锁。P09 准备阶段只写 `machines/<uuid>/recovery/`，不创建机器、不写 P04 投影；介质制作与启动由 P09d 执行适配器在用户确认后独立完成。
- 设置·运行环境新增 preview.3 检查/导入卡片：只读检查来源，导入时重新校验并复制到数据根新目录，经 P04 注册；已有目录与登记不覆盖。阶段显示“未检查/已检查/已注册/无盘检查成功”，并固定显示“未安装”。内置批准常量绑定 preview.3 manifest、QEMU 与三份固件；AMD wire3 只按已知哈希记录为用户覆盖，不假装官方或已验证。
- 机器·概览新增“安装与恢复”卡片：显式绑定已登记运行时；已有锁不被自动替换。就绪后可执行无盘 QMP 检查（无盘、无固件、无网、无显示、`-machine none -S`、stdio QMP），以及只读恢复预检与“准备 recovery”。取消、超时、故障都会区分，并在报告里给出是否已清理；无盘成功只证明控制通道。
- 恢复预检先核对 SQLite 权威、marker、`machine.json`、`runtime.lock` 字节与 revision/资源一致性，再调用 P09。普通预检只显示 P07 目录/P04 绑定的历史摘要并标记“需重算”；prepare 必须流式重算 IPSW 实际 SHA-256（字节进度、1 小时超时、取消、文件变更检测），同时匹配目录与绑定后才写 recovery。普通预检不替用户接受许可，不联系 Apple 服务；P09d 安装入口只在用户逐项确认 Apple 条款、联网签名和来源可信后，才由后台执行层重新复核实际摘要/官方来源/宿主/空间并制作介质。
- P09d 新增 `taovm-install` 执行适配器与机器页“恢复状态”卡片：已准备恢复目录 → 用户明确单次授权 → 后台制作介质与恢复/首次启动/设置助理监督；提供阶段进度、按机器/代次隔离的任务与状态、取消、重开进程对账（系统无进程/PID 复用/无权限分开，未确认启动可安全放弃）、绑定尝试号的显式重试、单一状态卡与同机并发改配置/启动保护。不同机器可独立预检/启动，仅 WHPX 临时分区自检在探测瞬间互斥。`WaitingForUser` 显示等待与停止入口；不把首帧当成功。真实介质制作、QEMU/首帧/设置助理仍未在本机验证，不写成可用。
- P10b 新增 `taovm-console` 控制台后端与原生桌面窗口：只借用 `RealMachineDriver` 已持有的唯一 QMP 会话，`screendump` 取 PPM 单帧（只保留最新帧）、等比缩放/留白、绝对指针与 US 布局键鼠、失焦释放、用户接管、PPM 截图、会话代次重开与可观测停止。恢复/首次启动/设置助理期间可从概览、任务卡或右键菜单打开；关闭窗口只 detach，不停止虚拟机；“停止任务”走 P09 取消路径。画面明确标注 `qmp_screendump_ppm`、`verified_guest_pixels=false`，真实托管 vGPU 一致性与设置助理输入精度未验收。
- P10d 新增正常运行引擎 `taovm-install::runtime` 与 `taovm-manager::engine` 适配器：只对安装到 `Ready` 的机器启动，启动前重新核对安装记录、介质回执、P04 锁、受信运行时与 WHPX；启动许可先落盘（`recovery/run-session.json`），再生成 boot plan、spawn、QMP 握手并登记进程身份。暂停/继续/重启在同一 QMP 会话确认，重启不换代次；停止按礼貌关机 → `quit` → `Child` 句柄回收。重开后只能按许可与进程身份对账：没有控制句柄时只能观察，无法证明时保持待确认并提供显式“放弃未确认运行”。CPU/内存按最新配置在下次启动生效；磁盘/身份/绑定仍按安装记录校验；非 NAT 网络与用户覆盖固件被拒绝（历史桥接配置可改回 NAT，不需要重装）。每次启动/停止/观察/放弃与工作台恢复都按机器代次清理过期 Tools 监听与秘密（`stop_if_generation`），不要求先打开互通页、不误关新一代。P12e/P12f 之后，引擎只提供受控存活事实：启动成功与“仍持有控制句柄且运行/暂停”的观察确认代次，停止/崩溃/失控（重开后只能观察、许可无法证明）废止；监督线程的会话终态回调还会在该代次结束后立即关掉旧监听，不依赖界面刷新，也不使用明文 token 或本地推算的秘密。真实 macOS 来宾启动/桌面/关机时序未实机验收。
- P17b/P18 把 P17a 已验证的应用目录与会话规则接入产品：新增 `taovm-apps-protocol`、`taovm-apps`、`taovm-apps-host` 三个成员（原样复用，官方 165 项测试在新 workspace 复跑通过），`application::apps` 负责能力门禁、机器/代次路由、布局与快照、采集生命周期、帧与输入校验及释放，`manager::apps_helper` 把应用端口翻译成已配对的 Tools 中继请求，`manager::apps` 负责 `apps-state.json` 与仅测试构建的隔离夹具，`taovm-ui` 新增常用应用卡片（快速启动/单独打开分段、添加多选、管理排序）与多原生代理窗口（BGRA 单窗帧展示、输入只经绑定通道、焦点、跨 DPI 尺寸、换绑、重连、关闭保留来宾）。宿主不新增监听：已配对的 Tools 连接在同一 P12 会话上声明 `apps`，与文本、共享目录/文件、来宾命令、受控根文件（guest_files）共用一条 TLS 连接；`taovm-tools --apps` 或配置 `apps` 只附着在这一条会话上，不再另开连接把其他数据面踢下线。应用消息用 `apps_state/apps_control/apps_control_chunk/apps_frame/apps_poll` 转发固定路径 `taovm-apps-helper` 的目录、窗口、采集、权限与输入；宿主不发送路径、参数或命令行。应用帧每轮最多发送有界分块，多待发流轮转、释放/停止命令优先，文件/宿主动作按小片推进并在片间轮询控制面；单窗帧队列只保留最新一帧，控制面/MCP 不返回画面字节。代理窗的输入带修饰键（⌘/Ctrl 不合并），宿主输入法的组合结果按 GPUI 文本输入协议一次提交一个 `Text` 事件，组合期间不转发按键，失焦/关闭丢弃未提交文本；文本与按键共用同一条“助手已声明且已授权”的门禁。协议 v2 已声明输入，Swift `InputController` 在辅助功能、窗口身份、前台应用、key window 与代次检查通过后才 post 事件，并在停止/释放/断线时清理按键；运行中撤销辅助功能会降级并清除旧输入证据。真实 macOS 编译、TCC、采集与输入尚未验收；Windows 上用真实回环 TLS 验证了“配对 + 文本/命令/应用共享同一会话”的受控双端路径。`--apps-fixture --data-dir <私有目录>` 仅在测试/调试构建可用，缺少 `--data-dir` 时入口直接拒绝，发布构建拒绝该参数。
- P19a/P19b 增加显式宿主入口：快捷方式描述文件只含机器 UUID、bundle、打开方式与标签，严格 schema 拒绝未知字段（包括 `command`/`args`），导出用 `create_new` 不覆盖；Windows `.lnk` 由受限 Shell Link 创建，只指向当前产品 exe，参数为 `--data-dir "<导出时的数据根>" --open-shortcut "<描述文件>"`（描述文件必须在根内），不写注册表、不建文件关联、不写桌面。带根的意义：一个入口只能交付到导出它的数据根，不会落到默认根去失败；导出根被删除后双击会在打开管理器前报错退出，不创建空目录。冷启动只排队、不自动打开；同一数据根第二次启动不再新建管理器，而是经现有本地控制通道把这一条请求交给已打开的工作台，由用户在工作台里显式确认——交接帧不属于控制操作目录、不建立客户端身份、也不要求 AI 控制入口已启用，因此既不能提升授权也不能接收任意命令。该能力仍以真实 macOS 助手为前置，双击 Explorer、目录选择器视觉、安装包快捷方式与真实 MCP 调用均未验收。
- P19d/P19e/P19f 把应用启动/复用在 MCP、CLI、工作台与宿主快捷方式之间打通：控制操作目录新增 `app_list`/`app_launch`/`app_attach`/`window_list`/`window_focus`（合入 P16 来宾命令/终端、`screen_region` 局部截图与 P11 资源监控后共 42 项，含 P21 的 4 项快照/克隆、`vm_metrics` 与 P16 的 5 项来宾命令/终端），全部走同一个 `WorkbenchBackend`、同一个管理器、同一套配对与用户接管规则，不新增逐次确认（P15 的长期授权已覆盖应用控制）。应用侧仍用与磁贴相同的打开计划：已有代理窗口复用，已关闭的代理重新附着，只有真正没有窗口时才启动；`app_attach` 在应用未运行时拒绝，不会隐式启动。受信请求可以为**未选中/未显示**的虚拟机在后台建独立窗口，不改变工作台机器选择、不抢当前焦点；只有显式 `window_focus` 才把窗口置前，所以 `app_launch`/`app_attach` 最多返回 `presented`，`focused` 只来自显式 focus。控制应答不由控制通道推测：工作台由管理器的事件唤醒（与快捷方式交接共用容量 1 通道，空闲不轮询）拉取请求，主线程建窗后用 `apps_report_host_window` 回报；快捷方式首次开窗、本地磁贴与对话框在 GPUI 确认持有窗口句柄后也用会话戳与可选请求号回报（`apps_observe_host_window`）：观察只结算未完成的 `Ensure`，不会用 `Presented` 结算/伪造 `Focus`，`window_focus` 只接受真实置前的 `Focused`；窗口关闭清除当前会话展示记录，失败后恢复以最近事件为准；工作台保存完整来宾窗口身份（引擎代次、pid、bundle、角色）并在重启/多机切换时关闭旧窗口不补报；代理每次应用权威快照都更新会话戳并通知工作台（未选中/首次选中机器也更新条目，幸存窗口在新会话下补报 `Presented`），因此重连后关闭使用当前会话戳可清除展示记录；引擎代次在管理器应用服务锁内现读并贯穿 expected 检查、open/attach 副作用与宿主请求入队（锁外旧 None 不会让已启动应用因旧 route 报错），旧停机快照不能把运行代次回退；打开/附着前先清扫过期排队请求并在服务锁内预留宿主请求队列槽位（满队列不触达适配器，预留与释放由 RAII 守卫严格对应；快速启动 quick_launch 即使已有代理也不登记宿主请求/不占槽且直接 accepted/presentation=null，工作台本地磁贴与快捷方式也按原始 mode 屏蔽置前/新建/重附着/自动对话框等一切宿主窗口动作；代次/取消校验先于队列满），launch 与仅附着的 attach 使用独立单飞键避免结果/错误互相污染；打开/附着副作用与入队在同一应用服务锁内使用同一真实代次与会话戳完成，单飞跟随者复用请求号；帧、输入、焦点与尺寸热路径共用内存权威代次缓存，生命周期失效在服务锁内执行，旧解析结果不能回填缓存，不再逐事件/逐帧读 SQLite；`window_list` 按最近更新匹配同机器/引擎代次/会话/窗口键，旧未完成请求在断线或重启换代时立即过期、迟到回报不复活终态；交接点管理器用当前服务快照复核会话代次并合并权威窗口身份，视图不读面板缓存（修复了“视图缓存里没有新窗口 → MCP 启动永远无法呈现”的阻断缺陷）。取走后未回报的记录有独立期限；交接时机器列表/快照暂时读不到时最多重试 3 次（150/400/900 毫秒，工作台每次只按提示安排一次延时重拉），用尽后明确失败，不空闲轮询。去重后的同一条请求按等待者计数取消，单个客户端撤销只停它自己创建且无人共享的请求，不影响其他客户端共享的请求，全部撤销/用户接管则停止尚未执行的请求，已展示窗口不被关闭。五个工具不接受也不返回宿主路径、可执行文件、启动参数或命令；宿主 `.lnk` 仍需用户在工作台点击确认，MCP 不能代确认。真实 macOS 助手与真实 GUI 窗口的“MCP 发起 → 窗口出现”仍未验收；`--apps-fixture` 仅测试/调试构建、必须配私有数据根。
- 运行时在 prepare/绑定前复用执行前闸门，扫描清单外文件与重解析点；媒体回执新增 installer/system/stela.cfg 的 SHA-256，并按阶段校验：恢复只校验 installer+system 的来源内容（system 仅在首次未写盘时做内容比对）；首次启动/设置助理只校验 installed-boot 与可写 system 盘的硬链接身份（拒绝同尺寸换盘，不把安装后已变化的 system.raw 与旧介质哈希比较）。`begin_launch` 前逐文件重验；同尺寸介质替换被拒绝。
- prepare 在机器目录的 `recovery.prepare.lock` OS 锁下全程互斥，先在本次唯一的 `.recovery-prepare-<uuid>` 暂存目录构建，状态落盘后再发布为 `recovery/`；失败只清理本次暂存且不删除未知/已发布目录，崩溃留下的暂存不会被猜测回滚。
- `xtask` 增加两个成员、manager→stambha/restore 与 restore→images 依赖边、lib-only、直接依赖白名单；UI 禁止导入两个适配器。
- 本轮新增 `taovm-stambha` 72 项测试（另有 1 项真实运行时用例默认忽略）、`taovm-restore` 81 项、manager 4 项接线/真实用例与 UI 任务状态用例；`examples/preflight` 为只读预检示例，`examples/runtime_wiring` 供主控真实 P07 数据根接线验收（显式临时根、受信来源导入、绑定、QMP、预检；不做 prepare/安装/介质）。
- 真实 preview.3 已在独立临时副本完成只读复核与无盘 QMP：940 个文件、224,545,869 字节一致，`-nodefaults -display none -machine none -S -qmp stdio`，3 次 `query-status`，退出码 0，`cleaned_up=true`；manager 集成用例完成“检查 → 导入临时数据根 → 再导入幂等 → 绑定 → 无盘检查”。

P07b 已实现：

- `taovm-images`：根 `BuildManifest.plist` 识别（版本、Build、平台、机型与架构只来自内容）、ZIP 边界限制、流式 SHA-256、有界进度与取消、`images/catalog.sqlite` 内容去重、只读所有权/schema 校验、原子初始化、重定位与仅移除引用。
- 原生镜像库页：真实列表、搜索与家族筛选；文件选择、路径粘贴、拖入、单层目录扫描；可选期望摘要与显式“替换同一路径的旧引用”；阶段进度、取消、失败重试与取消后的重新导入；文件缺失/已变化/无法读取的派生状态；重新定位；显式重新校验；使用机器与使用中移除保护；损坏行进入 issues 并可按 id 移除；摘要状态为导入/校验时的历史记录，不称“已验证”。
- 四步建机第二步：镜像库选择（只列可用、可绑定且与当前系统匹配的记录）、本地文件导入并选择、稍后安装；切换家族或架构会清除不适用选择；创建前管理器在 catalog 写锁内重新读取目录并比对摘要，过期/不匹配绑定返回 `TAOVM_APP_IMAGE_STALE`，不创建机器。
- 关机态换绑：虚拟机概览“安装镜像”卡片可显式“更换镜像…”或“移除绑定…”，不通过删机释放引用；运行中禁用并说明原因。换绑/清绑定经 `ConfigField::Image`（关机后修改）走同一修订 CAS。
- 跨库一致性：建机/换绑与移除共用 catalog 的短 SQLite 写锁；移除在写事务内检查 usage，导入替换在提交事务内检查 usage，重定位在写事务内检查路径冲突；长哈希不持锁。同内容异身份导入刷新身份（保留 trust），不会出现“导入成功随即文件已变化”。损坏机器记录会阻止移除/替换，不猜测绑定。
- 机器配置新增可选安装介质快照（引用编号、摘要、路径、版本/Build、架构、摘要状态）；P04 旧记录没有该字段时按“未选择”读取，不迁移、不改写。
- `xtask` 增加 `taovm-images` 成员、manager→images 依赖边、lib-only 与直接依赖白名单；领域/应用/UI 不得导入镜像适配器。
- 测试新增 74 项镜像 crate 用例、15 项 manager 端到端接线用例与 7 项 UI 纯逻辑用例；真实 IPSW 只读元数据测试已在产品 workspace 重跑。

P07b 不声明：ISO、安装/恢复、Apple 签名或官方来源校验已经可用；本地 SHA-256 只是内容摘要。网络下载由 P07e 接入，见下节。

P07e 已实现：

- 新增 `taovm-download` 适配器：只接受 HTTPS，拒绝 URL 中的用户名/密码与含凭据的地址；手动跟随每一跳并拒绝重定向到本机/内网；无压缩编码、无 `Authorization`、不关闭 TLS 校验；内容上限 32 GiB；`Content-Length`/`Content-Range`/实际写入三重限长。
- 断点续传只在服务器以 `206`、`Content-Range` 和同一强校验器证明连续时追加；更换内容会从零重建，绝不拼接。暂停保留 `.part` 与只含来源指纹、校验器、总长度和实际前缀长度/SHA-256 的 sidecar；取消由用户确认后只删除来源与前缀都匹配的临时文件，不碰已发布镜像、同名文件或其他文件。无 sidecar、异源（含同路径不同 query）或前缀被替换时一律保留、不发布、不删除（`TAOVM_DOWNLOAD_PARTIAL_FOREIGN` / `TAOVM_DOWNLOAD_PARTIAL_CHANGED`）。
- 发布只使用 create-if-absent 硬链接，不用可覆盖的 `rename` 回退；目标已存在或并发创建时冲突，不支持硬链接的文件系统（部分 exFAT、网络共享）明确返回 `TAOVM_DOWNLOAD_PUBLISH_UNSUPPORTED`、保留临时文件并提示换到 NTFS/APFS 本地目录。托管副本同样只硬链接发布。
- 可选限速按累计字节与时间差节流，限速等待期间仍轮询暂停/取消；0 值在构造时拒绝，避免“永远不开始”。
- 镜像库页新增“下载镜像”内联面板：粘贴 HTTPS 地址、选择已有文件夹、可编辑文件名、限速预设、可选期望 SHA-256；开始前弹出确认（地址主机、目录、文件名、上限、暂停/取消语义、是否自动入库/托管复制、无官方凭据），确认前不建立任何连接。
- **显式托管副本**：下载面板、镜像库导入面板与建机向导第二步都可勾选（默认关闭）。复制到 `<数据根>/images/managed/<sha256>/<文件名>`，流式校验、进度、取消、内容去重、同名冲突拒绝；成功后导入来源为 `managed_copy`（“托管副本”），原文件保留。
- **自动入库范围明确**：只有 `.ipsw` 文件名且用户未关闭自动入库时才导入。ISO 等非 IPSW 下载成功但返回 `DownloadOnly`，只保存文件、不入库、不显示为失败；用户也可显式关闭 `.ipsw` 的自动入库。
- **已知摘要复用**：自动入库开启时，用户期望 SHA-256 或精确匹配内置 Apple 官方 URL 先查镜像库同摘要引用，并完整流式哈希验证现有文件后复用（25 GB 读取一次，不重新下载）；再验证目标路径已有文件，命中则直接复用/导入；显式“仅下载”且目标不存在时仍会传输文件。内置 URL 的摘要同时作为传输校验值。
- 应用层新增 `WorkbenchBackend::download_image`、`image_download_partial`、`image_download_status`、`discard_image_download` 与 `preserve_image_download`；URL 只存在内存任务中，不在错误、日志、镜像库或偏好里出现（`Debug` 也脱敏）。暂停记录只写目录、文件名、字节数、选项与用户期望摘要，不含 URL/query；重启后“继续/取消”都要求重新粘贴同一完整链接（含 query），取消先核对 sidecar 来源与检查点前缀摘要。
- **默认引用、可选复制**：镜像库页与概览的说明改为“默认引用原文件；需要时另选复制到托管目录”，不再用“不复制或删除原文件”与托管勾选并列。
- **有界检查点与崩溃恢复**：每 16 MiB（可配置 1–64 MiB）先 `fsync` 数据，再以 `create_new` 临时文件 + `fsync` + `rename` 原子替换 sidecar。硬杀或断电后 `.part` 最多比检查点长一个区间：下一次同链接尝试从检查点偏移重新请求 `Range` 并覆盖尾部，**不截断、不删除、不信任**这些字节；sidecar 无总长度时拒绝续传并原样保留。上一版 v2 sidecar 仍可续传，不会被误判为异源。
- **未知归属不删除**：来源不符、前缀被替换或旧 v1 sidecar 的文件一律保留；只有来源与前缀都能证明时才允许“取消并删除”。前缀被替换或尾部无法验证时，任务卡提供“保留并另存…”：以 create-if-absent 硬链接移动到 `<文件名>.part.recovered[-n]`，不覆盖已有 recovery 文件，并释放原文件名。
- **产品目录保留**：下载目标不能位于数据根（含 `images/managed`、`machines/<uuid>`）内，按绝对路径与规范路径比较，别名/短名同样拒绝；应用自己的托管复制不走该入口。
- **同卷互斥与磁盘余量**：下载与托管复制在开始前登记目标卷；安装开始前检查数据根卷；“检查另一类 + 登记自己”由同一把进程内锁串行化，不会出现两边同时通过检查。写同一卷时互相拒绝，避免安装预检后下载耗尽空间；只读浏览与其他磁盘不受影响。
- **真实退出前重查**：“放弃并退出”确认框在点击时重新检查全部后台任务（下载/导入、安装与恢复、设置窗运行环境导入、偏好写入、进行中的界面操作）；仍有任务时关闭对话框并提示，不调用退出。
- 失败可重试：传输/超时/磁盘/中断保留已下载字节并继续；摘要不符、目标已存在、异源临时文件与入库失败不提供“重试”，提示改用导入、修改期望值或换文件名。401/403 明确说明 TaoVM 不保存、不转发 Apple ID 等官方凭据。
- 拖入文件改为填入导入面板并等待“开始导入”，不再自动开始读取；单层文件夹扫描保留。
- 后台任务关闭保护覆盖下载与托管复制：运行中关闭主窗会被阻断，提示先暂停/取消或等待完成；暂停与取消是两条独立确认路径。
- 测试覆盖 `taovm-download` 28 项单元 + 35 项真实 loopback HTTP 集成（含崩溃尾部从检查点重取、无总长度尾部保留、带尾部取消删除、保留并另存、v2 sidecar 续传、数据根拒写、原子 sidecar、暂停/续传/取消/限速/重定向后 Range/完整 query 归属/替换前缀拒发/无硬链接拒绝/越界/路径穿越/连接挂起），manager 22 项下载与托管复制接线/策略/同卷互斥用例；P07f 返工后复跑：`taovm-images` 84 项通过，`taovm-manager` 85 项通过（另 1 项真实运行时用例默认忽略），`taovm-ui` 61 项通过，`taovm-application` 55 项通过。

P07e 不声明：真实公网来源、Apple 官方页面直链、代理/TLS 中间设备、25 GB 级下载/托管复制/前缀校验耗时与限速精度、真实原生窗口的下载面板/暂停记录卡片/托管勾选截图与键盘巡游、真实 exFAT/网络共享上的硬链接不可用提示与保留并另存、真实进程硬杀/断电后的检查点尾部与原子 sidecar 恢复（用“暂停后追加尾部”模拟）、真实双卷/挂载点上的同卷互斥（用合成卷键验证）、旧 v1 sidecar 升级数据已经验收；真实下载仍需主控在隔离桌面与临时目录完成。

P06b 已实现：

- 新增 `taovm-host`：系统/CPU/内存/数据盘、`WHvGetCapability`、GPU 与 Vulkan 物理设备、物理网卡/Npcap/桥接前置条件、显式运行时清单逐文件 SHA-256、显式固件哈希与 PE/固件卷头、检查清单建议。
- 报告契约与取消令牌位于 `taovm-application::host`；UI 只依赖应用层，由 `taovm-manager` 在 GPUI 后台执行器上调用适配器，渲染不等待进程或哈希。
- 设置·运行环境：首次进入自动探测一次；显示“正在检测/正在取消/检测完成/检测失败/已取消”、原因与“重新检测/取消”；取消是独立终态，提示“已取消，未更改设置”并可重试，不显示红色错误；可选填写绝对路径的运行时目录与固件文件，默认留空且不扫描旧环境；点击检测时把输入写入 `ui-state.json` 的 `host_probe`，重启回填。
- 设置·开发与诊断：同一份探测结果、探测边界说明和启动恢复提示；主窗口状态栏“诊断”对话框提供“打开运行环境”入口。
- WHPX API 与 Windows 可选功能分开展示，静态元数据与 API 冲突时保留“证据冲突”警告；内存同时显示总量与当前空闲，数据盘显示剩余空间；运行时显示 kind/commit/API、manifest SHA-256、完整性计数与五个关键文件角色；固件显示 SHA-256 与关联/已知样本说明。
- 安全：只运行库内固定 PowerShell 脚本（`-EncodedCommand`，数据目录经环境变量作为纯数据传入）；PowerShell 按“标准 MSI → 官方 Microsoft Store 包（发布者 `8wekyb3d8bbwe`，WindowsApps 根目录）→ 系统 5.1 回退”选择，商店发现只用 5.1 执行一次固定 `Get-AppxPackage` 只读查询并由 Rust 校验；不使用 PATH、当前目录或应用执行别名，5.1 回退在报告与设置页明确标注；清单条目拒绝 `..`/绝对路径/UNC 并做 realpath 包含检查；哈希按 64 KiB 分块检查取消与总截止时间；不请求管理员权限、不执行运行时或固件二进制。
- `xtask` 增加 `taovm-host` 成员、依赖边、lib-only、直接依赖白名单；新增 UI 源码门禁，禁止 `std::fs`/`std::process`/`std::net`/`taovm_host`/`taovm_infrastructure` 直接进入视图层。

P06b 不声明：探测到 WHPX API 成功、Vulkan 设备或运行时哈希一致，都不等于虚拟机可启动；未创建 WHPX 分区、未启动 VM、未渲染、未建立网络。

P05 已实现：

- 主窗口 1280 × 800，最小 790 × 600；236px 侧栏可拖到 204–320、可收起为 58px、双击复位；窄于 900px 自动用图标栏和可关闭抽屉。
- 浅色、深色、跟随系统三态与统一令牌；标题栏、侧栏、画布、卡片、选中态和状态色使用同一套颜色；主题、侧栏宽度/收起状态、收藏/排序与主窗口位置尺寸写入数据根下的 `ui-state.json`，跨重启恢复。
- 真实机器列表：搜索名称/系统/架构/描述；收藏与“我的虚拟机”分组；最近使用、名称、创建时间、手动排序；收藏、折叠状态和手动顺序持久化；内联重命名支持 Enter 提交、Esc 取消、F2 进入。
- 右键与“更多”菜单：收藏、编辑配置、重命名、启动、手动上移/下移；未接入的桌面、暂停、关机、快照恢复、目录、删除和日志均写明原因，不产生空点击；SSH 连接在机器详情的“连接”页（见 `虚拟机连接区域.md`），提供标准 SSH 命令复制与显式「使用 Kerminal 打开」（公开链接只含 host/port/user，不携带私钥/保存参数，失败时保留复制命令回退；真实 Kerminal 唤起未实机验收）。
- 页头、概览、配置、连接、快照、活动、互通、镜像库、任务中心、设置和 MCP 入口；概览只显示真实配置和“暂无画面/暂无采样”，不放置示例机器、假截图、假进度或假指标。
- 独立四步建机窗口：操作系统家族 → 安装镜像/版本 → 硬件与网络 → 预检确认；上一步保留输入；名称、CPU、内存、磁盘、桥接与 macOS 内存下限由领域校验；保存后立即选中并读回。第二步可选镜像库、本地 IPSW 或“稍后安装”；只有真实导入并与系统匹配的镜像会写入绑定，保存本身仍不会创建安装任务。
- 搜索式配置编辑：分类导航、字段生效时机、真实保存/放弃/恢复推荐；名称/描述/CPU/内存/磁盘/网络/端口转发/剪贴板/显示/工具/共享移除；固件、系统和架构按只读原因展示。端口转发只在 NAT 下可用，宿主地址固定 127.0.0.1。
- 后台执行列表、创建、改名、配置保存、启动、任务取消、偏好保存和诊断读取；请求带代次，关闭窗口后的回调因 weak entity 失效；保存/改名/创建/启动错误就地显示并给出安全重试。主窗关闭会拦截脏配置草稿、打开的新建向导和在途保存；偏好退出刷新在后台执行，旧代次不能覆盖新代次。
- 独立设置窗口：13 个分类、搜索、实际主题切换、数据目录/快捷键/宿主只读事实；“运行环境”与“开发与诊断”接真实宿主探测（含 PowerShell 来源、取消正常终态、重试与显式运行时/固件路径），其余未接入类别逐项说明，不使用假开关。

P04 已实现：

- `taovm-domain`：强类型 UUID、结构化错误；配置/待生效/观测/会话/租约/任务/能力/运行时锁分离；macOS ARM、Windows、Linux 宿主矩阵与资源、桥接校验；立即/下次启动/关机后/不可修改四类生效规则；运行中延迟修改只在成功启动后应用；任务两阶段取消与中断恢复。
- `taovm-application`：桌面、CLI、MCP 共用的 `MachineService`；修订号 CAS、启动代次校验、单控制租约、协作取消；每台机器持有 OS 级会话锁，其他连接不能 recover/observe/start 活跃会话；独立观测不能改写进行中的启动/停止/暂停；引擎事实与并发配置写入冲突时重读合并；确定未执行的失败回退，结果未知时保留意图并可用 `recover_machine` 同会话转入对账。
- `taovm-infrastructure`：SQLite WAL 单权威；独立 UUID 目录、`.taovm-machine` 标记；`machine.json` 与 `runtime.lock` 在数据库写事务内原子生成，跨连接按写锁串行；`open_with_recovery` 返回投影修复报告；`locks/` 下的 OS 文件锁随进程崩溃自动释放；陌生目录、链接/重解析点、越界路径、外来数据库、未知格式均被拒绝且不删除；单条损坏记录不遮蔽其他机器；运行时多版本并存，机器锁不被新版本覆盖。
- `taovm-manager`：唯一装配层；打开数据根并占用实例锁、修复投影、执行恢复、构造 `MachineService` 与运行引擎适配器（Windows x64 为 `WorkbenchEngine`，其余宿主为 `NoEngine`），并向 UI 暴露 `WorkbenchBackend`；偏好文件读写也在后台执行。
- `xtask`：成员、lib-only 目标、层依赖白名单、源码越层导入扫描；UI/desktop 只依赖应用/领域/管理器，不依赖基础设施。

未验证/未实现：真实 macOS 安装与启动、Ubuntu 安装完成与首次从系统盘启动、Windows 11 真实 ISO/真实宿主 UEFI/Secure Boot/TPM 探测/安装与启动（当前只实现只读识别、建机绑定与预检；只读解析用户显式选择的本地 ISO，不修改原文件、不挂载、不解压、不执行介质；本轮验证只用合成夹具，未读取真实镜像；缺少经核验组件与执行器）、完整桌面窗口与单应用窗口的真实采集/输入（宿主侧中继、输入门禁与快捷方式已接入；真实 macOS 助手/采集/TCC/输入未验收）、共享目录、快照就地恢复/删除、整机迁移、真实来宾上的 SSH 服务应答/指纹核对/登录、真实资源采样、删除入口。宿主探测只证明本机当前事实与显式资产的哈希/格式，不证明 macOS ARM 可启动；本地 IPSW/ISO 导入、P07e HTTPS 下载/托管复制与建机绑定只证明镜像引用、摘要和配置可用，不证明能安装或启动；P08b/P09 实现运行时导入、无盘 QMP 与恢复预检/准备，P09d 接入介质制作与恢复监督，但真实 `stela-dev`、QEMU/WHPX、首帧、设置助理和 Apple 签名尚未验证，不写成可用。P10d 已接入正常运行引擎，但启动仍需一台已 `Ready` 安装并绑定运行时的机器；未就绪时返回用例自身原因（缺运行时/介质/证据），状态保持已关机。P20c 的 Ubuntu 执行器在隔离测试里真实 spawn 子进程并走真实 QMP 行协议，但不加载固件/磁盘；主控已在独立副本用真实 Ubuntu 24.04.5 Server amd64 官方 ISO 完成 Manager 只读试用（2 核 4 GiB WHPX、`-nic none`、无系统盘、145 s/609 帧、语言页可见、重复启动被拒、停止与重开后无盘无会话），但真实安装、安装器交互与从系统盘首次启动仍未验收，产品不把“已安装”写成可用。P13b/P13c/P13d 的文本剪贴板只由合成适配器与合成锁屏验证（含“未证实解锁不读写”、聚焦在先/连接在先两种顺序、双向回执与解锁后历史不补发）；真实系统剪贴板、真实锁屏与 macOS CGSession 未在真机执行，macOS 侧缺键按 `Unknown` 保守判为不可用，不能写成“真机可用”。P11c/P14c 把 NAT 回环端口转发（只绑 `127.0.0.1`、默认关闭、启动前真实独占绑定与进程内预留账本）与机器详情「连接」页接入本候选：转发报告只引用启动证据，只有受控会话的「已确认监听」能确认 NAT 来源，重开后的「已观察到监听」只展示事实与缺项；真实 QEMU 的 `info usernet` 只按主控无盘验收证据做确切文本回归，本轮没有启动真实来宾，也没有做 SSH 握手或登录。连接页的「使用 Kerminal 打开」只把应用层严格校验后的公开链接经平台适配器交给系统默认处理程序（仅替身验证，未启动 Kerminal/终端或连接真实主机）。P11d 经主控批准，只在 `taovm-install` 的单一 Windows 模块用窄 API `GetExtendedTcpTable` 核对 IPv4 回环监听归属（只读系统表，不建连、不发包、不调外部命令）；它补的是「谁在听」，不替代 QEMU 自报，也不把「已观察到监听」升级成「已确认」。P21c 已把 P21b 的停机一致性快照合入本基线：创建/列举/校验/取消/重试有真实入口，P21 新增从已核验快照克隆成新机器；就地恢复/删除与整机迁移没有入口。真实 macOS 系统盘的复制耗时、稀疏洞占用与停机一刻一致性未验收，克隆后真实启动也未验收，因此不写成可用。P15b 的 CLI/MCP 可执行程序与本地控制通道已构建，并通过（返工前）进程内与真实子进程用例（含通道令牌、用户证明、stdin EOF 关闭、非默认数据根配置、外部 CLI+MCP 链路）；P15c 返工新增逐客户端 MCP 身份、文件层首次生成锁、读帧取消保留半帧与 MCP 路径脱敏，相关回归由主控复跑。真实第三方 MCP 客户端、桌面设置页点击路径、第二个 Windows 账户的负向验收与真实 `Ready` 安装后的经通道启动/停止尚未执行；自定义管道 DACL 未实现，不能写成“DACL 已加固”。“保存配置”不会创建安装任务。

未验证：可见窗口的视觉、焦点链、DPI、读屏、高对比度与多显示器由主控实机验收；领域/存储/管理器行为只在临时数据目录和无窗口测试中验证，未经真实引擎或用户数据验收。宿主探测在 P06a 隔离目录与本机真实运行时上只读复跑过，并确认使用官方商店 PowerShell 7.7；设置页可见交互、取消、Esc 关闭与真实点击仍需原生窗口验收。

## 开发与门禁

Windows x64 是当前验收平台；macOS 是目标平台，P05 原生窗口尚未实机验收。Rust edition 2024，workspace `rust-version = "1.95"`（默认 stable 实际通过；清单中的 1.98 基线未通过 `rust-toolchain.toml` 固定）。`gpui-pre =0.3.14`、`gpui-kit =0.11.0` 固定，`Cargo.lock` 提交。

```powershell
cargo run -p taovm-desktop
cargo run -p taovm-desktop -- --data-dir <隔离临时目录>
cargo run -p taovm-desktop -- --check
# 仅隔离验证（仅测试/调试构建）：应用目录夹具必须配私有数据根；不含真实来宾或输入
cargo run -p taovm-desktop -- --apps-fixture --data-dir <隔离临时目录>
cargo run -p taovm-host --example probe -- --data-dir <绝对临时目录>
cargo run -p taovm-host --example probe -- --data-dir <绝对临时目录> --runtime <绝对运行时目录> --firmware <绝对 efi> --compact
cargo run --release -p taovm-manager --example import_image -- --ipsw <ipsw> --data-dir <绝对临时目录> --machine-name <名称>
# 只读恢复预检示例：不创建 recovery、不制作介质、不启动 VM
cargo run -p taovm-restore --example preflight -- <机器目录> <运行时目录> <ipsw> [development|standard]
# 真实 P07 数据根接线验收：显式临时根、受信来源、绑定、无盘 QMP、只读预检
cargo run -p taovm-manager --example runtime_wiring -- --data-root <隔离临时根> --runtime <preview.3 目录> --machine <机器 UUID> --restore-mode development|standard --confirm-trusted-source
cargo test -p taovm-stambha
cargo test -p taovm-console
cargo test -p taovm-restore
cargo test -p taovm-images
cargo test -p taovm-apps-protocol -p taovm-apps -p taovm-apps-host
cargo test -p taovm-images --test real_ipsw -- --ignored --nocapture
cargo test -p taovm-control
cargo test -p taovm-mcp
cargo build -p taovm-desktop -p taovm-cli -p taovm-mcp
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask architecture
cargo xtask ci
```

`--check` 与 `--help` 不初始化 GPUI、不打开窗口，也不创建数据目录；`--data-dir` 只在该次运行和写入偏好时使用。默认数据根在 Windows 为 `%LOCALAPPDATA%\TaoVM`，macOS 为 `~/Library/Application Support/TaoVM`，Linux 按 `XDG_DATA_HOME`，不会回退到当前工作目录。

`cargo xtask ci` 串行执行 fmt、Clippy、测试、架构检查、桌面构建和无窗口 `--check`；任一步失败即停止并保留退出码，不递归 xtask。架构门禁读取真实 `cargo metadata` 与 `Cargo.lock`，按包名而非别名判断依赖；`[patch]`/`[replace]` 与 `.cargo/config.toml` 用 TOML 语义解析；GPUI 家族（含 `gpui`、`gpui-pre-*`、`gpui-kit-*`、`gpui-base`、`gpui-component`）只允许 UI crate 直接依赖。成员为 domain、application、infrastructure、images、download、stambha、console、restore、install、host、guest-protocol、guest-exec、transfer、transfer-session、tools、guest-host、secure-store、apps-protocol、apps、apps-host、manager、control、ui、desktop、cli、mcp、xtask；UI 可依赖应用/领域，桌面可依赖 UI/manager/应用/领域/control，control 可依赖 manager/应用/领域，cli 可依赖 control/manager/应用，mcp 可依赖 control/应用，manager 才可依赖基础设施、宿主探测适配器、镜像适配器、下载适配器、P08/P09 适配器、P09d 执行适配器与 P17b 应用适配器，`taovm-host` 只依赖应用层、serde、serde_json 与 sha2，`taovm-apps-protocol` 只依赖 serde/serde_json，`taovm-apps` 只依赖协议 crate，`taovm-apps-host` 只依赖协议 crate、serde_json 与 uuid（中继控制分块与会话键；端到端测试仅以 dev-dependency 引用规则 crate），`taovm-guest-host` 可依赖 apps-host/apps-protocol，`taovm-tools` 可依赖 apps-protocol，`taovm-guest-exec` 只依赖 serde/serde_json/thiserror/uuid，且只有 `taovm-tools`（来宾侧真实派生进程）与 `taovm-guest-host`（仅排队与收敛状态，不派生进程）可以链接它，`taovm-stambha` 只依赖 serde、serde_json、sha2 与 sysinfo，`taovm-restore` 只依赖 serde、serde_json、sha2、uuid、fs2、same-file、zip 与 `taovm-images`，`taovm-install` 只依赖 serde_json、same-file、uuid、`taovm-console`、`taovm-images`、`taovm-restore` 与 `taovm-stambha`，`taovm-console` 只依赖 serde_json 且不启动进程，`taovm-images` 与 `taovm-download` 不依赖任何 workspace crate（后者只用 reqwest/tokio/sha2/serde/serde_json/thiserror/fs2）；UI 源码不得导入 `std::fs`/`std::process`/`std::net`/`taovm_host`/`taovm_images`/`taovm_download`/`taovm_control`/`taovm_stambha`/`taovm_restore`/`taovm_infrastructure`/`taovm_apps`（应用状态只经 `taovm_application::apps`）。

P04 的 SQLite 通过 `rusqlite 0.43`（MIT）以 bundled 方式引入，内含 SQLite（public domain），Windows 与 macOS 使用同一版本；`uuid 1`（Apache-2.0/MIT）只用于强类型标识；`fs2 0.4`（MIT/Apache-2.0）提供进程崩溃自动释放的 OS 文件锁。首次构建会编译 SQLite，耗时高于纯 Rust crate。核心用例可用 `cargo test -p taovm-domain -p taovm-application -p taovm-infrastructure -p taovm-manager` 单独验证。

| 操作 | Windows 快捷键 |
|---|---|
| 新建虚拟机 | `Ctrl+N` |
| 重命名所选虚拟机 | `F2` |
| 收起 / 展开侧栏 | `Ctrl+B` |
| 聚焦搜索 | `Ctrl+F` |
| 循环切换外观 | `Ctrl+Shift+L` |
| 关于 | `F1` |
| 清除搜索 / 关闭弹层 | `Esc` |

窗口最小 790 × 600 逻辑像素。侧栏默认 236px，可拖到 204–320px，双击分隔条复位，收起为 58px；宽度低于 1150px 详情信息列下移，低于 900px 侧栏变为图标栏，展开时以 236px 抽屉覆盖并加遮罩。快捷键只在菜单和关于/设置中显示，不在搜索框或按钮上重复。

## 镜像库与建机绑定验收路径（P07b）

先启动一个隔离工作台，使用真实 IPSW 只导入一次；移动/重定位与缺失场景改用小的临时 IPSW，避免反复移动和哈希 25 GB 文件：

```powershell
$root = Join-Path $env:TEMP ("taovm-p07b-" + [guid]::NewGuid().ToString())
cargo run -p taovm-desktop -- --data-dir $root
```

1. 镜像库：左侧“镜像库”应显示空状态，不显示示例镜像。点“导入镜像”，粘贴真实 IPSW 的绝对路径（或“选择文件…”、拖入文件），点“开始导入”。观察“识别镜像内容 → 计算 SHA-256 → 写入镜像库”与百分比；取消应在当前读取结束后停止，并显示“未写入或修改任何引用”；失败可点“重试”。
2. 导入成功后应显示真实文件名、`27.2.1`/`26B131`、`ARM64`、约 `25.6 GB`、`可用`、`已计算 SHA-256（未收录于内置 Apple 参考记录）`；填写的期望摘要不匹配时应拒绝且不写库。文件名被改动不会改变版本显示。
3. “获取系统镜像”只列出 Apple/Microsoft/Ubuntu 官方 HTTPS 页面；“选择文件夹…”只列出该层的 `.ipsw`，不递归。
4. 建机绑定：`Ctrl+N` → 第一步 macOS（ARM64）→ 第二步“从镜像库选择”并选择刚导入的记录（显示版本/Build/摘要状态）→ 第三、四步确认镜像行 → 保存。概览应显示安装镜像与摘要状态；镜像库该行应显示“1 台虚拟机使用”。点“移除引用…”应被拒绝并列出使用机器。
5. 切家族：回到向导第一步改选 Windows，再进第二步；原先的 macOS 镜像应被清除并显示“已清除不再适用的镜像”，不能继续用旧选择保存。
6. 缺失与重定位：用一个小型临时 IPSW 导入，关闭工作台后在资源管理器把它移到另一目录；重开并刷新应显示“文件缺失”，“重新定位…”选择新位置后恢复“可用”；选错文件应提示身份不一致，原引用不变。
7. 换绑与释放：选中使用中的虚拟机（关机态）→ 概览“安装镜像”→“更换镜像…”选择另一张适用镜像；保存成功后镜像库使用关系从旧引用移到新引用，旧引用可移除；或“移除绑定…”后再移除库引用。运行中两按钮应禁用并说明先关机。
8. 替换与损坏行：对同一路径已变化的文件直接导入应被拒绝；勾选“替换同一路径的旧引用”后重试，未使用时替换成功、使用时提示先换绑。用小型临时 IPSW 构造一条损坏内容行（仅测试目录）后，镜像库仍显示健康行并报告 issues，可“移除损坏引用…”；原文件保留。
9. 重开：关闭并重新打开同一 `--data-dir`，机器、镜像绑定与使用关系应保留；旧 P04 记录（无镜像）仍可打开并显示“未选择”。

命令行真实导入（会流式计算一次整文件 SHA-256；建议 `--release`，debug 构建的哈希会明显更慢）：

```powershell
cargo run --release -p taovm-manager --example import_image -- `
  --ipsw '<UniversalMac_..._Restore.ipsw>' `
  --data-dir '<隔离临时数据根>' `
  --machine-name 'macOS 验收机'
```

只读元数据复验（不哈希整文件）：

```powershell
$env:TAOVM_TEST_IPSW = '<UniversalMac_..._Restore.ipsw>'
cargo test -p taovm-images --test real_ipsw -- --ignored --nocapture
```

无窗口用例：

```powershell
cargo test -p taovm-images
cargo test -p taovm-manager
cargo test -p taovm-ui
```

## 镜像下载验收路径（P07e）

下载只接受用户粘贴的 HTTPS 地址，且必须在确认框中点“开始下载”后才建立连接。验收使用隔离数据根与临时下载目录，不指向真实用户资料或真实镜像：

```powershell
$root = Join-Path $env:TEMP ("taovm-p07e-" + [guid]::NewGuid().ToString())
$downloads = Join-Path $env:TEMP ("taovm-p07e-downloads-" + [guid]::NewGuid().ToString())
New-Item -ItemType Directory $downloads | Out-Null
cargo run -p taovm-desktop -- --data-dir $root
```

1. 镜像库 → “下载镜像”：只应在确认后联网；只粘贴 `https://` 地址，`http://` 与带用户名/密码的地址应就地拒绝且不建连接。确认框应显示脱敏主机、目录、文件名、32 GB 上限与当前限速，并说明 TaoVM 不保存/转发官方凭据。
2. 暂停与跨重开：开始后点“暂停”，任务卡应显示“已暂停”和已保存字节；`<文件名>.part` 与 `.part.json` 保留，工作台偏好出现一条不含 URL 的暂停记录（若填写了期望 SHA-256，卡片显示“已保存期望摘要”，继续时摘要框应回填）。关闭并重开同一数据根：镜像库页应显示“未完成的下载”卡片；点“继续…”会清空地址并提示重新粘贴同一完整链接（含 query），粘贴后从断点续传（服务器不支持 `Range`/`If-Range` 时会从零重新开始）。
3. 取消与归属：运行中点“取消…”应弹出确认；确认后 `.part` 与 `.part.json` 被删除，不创建同名文件、不写镜像库。重启后的“取消…”同样要求重新粘贴链接；粘贴同路径但不同 query 的链接、或先手工把 `.part` 替换成同长度不同字节，再点“核对并删除临时文件”应提示归属/前缀不匹配，`.part` 原字节不变且不会发布；无法证明的临时文件永远保留。
4. 校验与 ISO：填写错误的 64 位期望摘要应下载完成后拒绝入库、删除临时文件并显示 `TAOVM_APP_IMAGE_DOWNLOAD_FAILED`，不提供重复下载的“重试”；留空时仍计算本地 SHA-256，入库状态不能显示为官方来源。下载 `.iso` 或不勾选“下载后自动入库”时，应成功保存文件、显示“未入库”，表格不出现镜像，也不显示为入库失败。
5. 托管副本：在导入面板勾选“复制到托管目录（可选）”导入一个小型 IPSW，应看到“复制到托管目录 → 校验托管副本 → 发布托管副本 → 入库”，记录路径位于数据根 `images/managed/<sha256>/`，原文件保留；再次导入同一文件应复用同一副本，不新增文件。下载面板勾选托管复制时同样验证；同名冲突应拒绝且不覆盖。
6. 已知摘要复用：先导入一个镜像，再用其 SHA-256 作为期望值发起“下载”到空目录；应直接显示“镜像库已有同一内容，未重新下载”，不建立网络连接、不产生新文件。目标目录已有同摘要文件时应在验证后直接入库；摘要不一致时拒绝且原文件不变。
7. 拒绝路径：目标目录已有同名文件时不得覆盖（已知摘要匹配时验证后复用）；并发创建同名目标时保留现有文件并报冲突；401/403 应说明需要登录且 TaoVM 不会转发 Apple ID 等凭据。把下载目录放到不支持硬链接的文件系统（如部分 exFAT/网络共享）时应返回 `TAOVM_DOWNLOAD_PUBLISH_UNSUPPORTED`，临时文件保留、不覆盖，并提示换到 NTFS/APFS 本地目录。
8. 拖入与扫描：拖入一个 IPSW 应只填入导入面板并等待“开始导入”，不再自动读取；“选择文件夹…”仍只列出一层的 `.ipsw`，点候选行的“导入”才启动。
9. 关闭保护：下载或托管复制进行中关闭主窗应被阻断并提示先暂停/取消或等待完成；暂停后关闭不应丢失已下载部分。
10. 窄窗与键盘：缩窄到最小窗口（790×600）时面板字段与按钮应换行且可点到，Tab 能依次到达地址、文件夹、文件名、限速、自动入库/托管、摘要与开始按钮；Esc 关闭确认框不启动下载。
11. 数据根拒写：把保存文件夹手工填成数据根或其 `images/managed` 子目录，点“开始下载”应就地拒绝并说明该目录属于 TaoVM，不建立连接、不创建 `.part`。
12. 同卷互斥：已准备恢复目录且允许安装时，先开始一个下载再启动该机器的安装任务，应被拒绝并提示先暂停/取消下载；下载到另一块磁盘时安装不受影响。反向（安装运行中开始下载到数据根所在卷）同样拒绝；镜像列表与暂停状态探测仍可打开。
13. 退出重查：让下载处于暂停状态（主窗可关闭），打开有未保存配置的退出确认框，再从独立设置窗口开始运行环境导入，点“放弃并退出”应被阻断并提示后台任务未结束；取消导入后再次退出才结束进程。
14. 崩溃尾部与保留并另存：由 `cargo test -p taovm-download` 的 loopback 用例覆盖（暂停后追加尾部、无总长度尾部、原子 sidecar、v2 sidecar、保留并另存）；本轮不以手工断电替代。
无窗口（真实 loopback 夹具，不访问公网）：

```powershell
cargo test -p taovm-download
cargo test -p taovm-application
cargo test -p taovm-manager download
cargo test -p taovm-manager managed
cargo test -p taovm-ui
```

## AI 与 MCP 控制验收路径（P15b）

全部步骤只使用临时数据根与临时客户端目录；不修改用户的真实客户端配置、不写默认数据根：

```powershell
$root = Join-Path $env:TEMP ("taovm-p15b-" + [guid]::NewGuid().ToString())
$cliHome = Join-Path $root "cli-home"
$mcpHome = Join-Path $root "mcp-home"
cargo build -p taovm-desktop -p taovm-cli -p taovm-mcp
.\target\debug\taovm-cli.exe host --data-root $root      # 无界面管理器 + 用户通道
```

1. 另开终端：`taovm-cli vm list --data-root $root --client-home $cliHome` → 退出码 2、`AI_CONTROL_STOPPED`（入口默认关闭）。
2. 在宿主窗口输入 `enable`；再执行 `vm list` → `PAIRING_REQUIRED`。
3. `taovm-cli pair --data-root $root --client-home $cliHome` 打印配对码；在宿主窗口输入该码 → “配对已批准”；再次 `vm list` 成功。
4. `vm create --name <名称> --guest linux` → 成功；`vm start <id>` → 未绑定运行时/未完成安装的拒绝（状态仍为 `STOPPED`），不会声称引擎不可用；`status` 的“运行引擎：”行说明已接入的引擎。
5. 宿主窗口输入 `takeover` → 写入被拒（`AI_CONTROL_STOPPED`）、读取仍成功；`resume` 恢复；`revoke all` 后 CLI 退出码 2、`AUTHORIZATION_REVOKED`。
6. `taovm-cli pair --kind mcp --client-home $mcpHome --client-label codex` 配对 MCP 身份（管理器显示“已批准客户端 codex”）；用 `--data-root $root --client-home $mcpHome --client-label codex` 启动 `taovm-mcp.exe --stdio`，`initialize` → `tools/list`（16 个）→ `tools/call` 可调。另一个 MCP 客户端用不同名称与目录即可独立配对与撤销；不给名称/目录的 MCP 进程拒绝启动。
7. `quit` 后宿主退出码 0；在同一数据根重新 `host`，入口重新关闭、授权仍有效。

自动化复跑：`cargo test -p taovm-control`、`cargo test -p taovm-control --test control_channel` 与 `cargo test -p taovm-mcp`（或 `cargo test --workspace`）。外部链路用例使用 Cargo 为 `taovm-mcp` 构建的 test-only example `taovm-cli-for-test` 和 `taovm-mcp` 本体，二者在同一次 `cargo test` 中从当前源码构建，不再依赖 `target/debug/taovm-cli.exe`；只使用测试自建临时根与两个临时 client home，输出已隐去配对码与标识。

## 主控实机验收路径（P05）

以下路径待主控在隔离桌面执行；本文不把未执行的步骤写成通过。使用临时数据根，避免触碰真实用户数据：

```powershell
$root = Join-Path $env:TEMP ("taovm-p05-" + [guid]::NewGuid().ToString())
cargo run -p taovm-desktop -- --data-dir $root
```

1. 首屏：标题栏左侧侧栏开关、蓝色叠层标志、新建按钮、外观菜单；侧栏搜索、收藏/我的虚拟机分组、排序下拉、底部镜像库/任务/设置；状态栏显示本机、0 台运行中、控制通道状态（默认“MCP 未启用”）、无运行任务、诊断。
2. 新建与保存：`Ctrl+N` 或标题栏按钮打开独立窗口；步骤 1 选 Windows/macOS/Linux，macOS 自动 ARM64 且内存低于 12GB 会阻止，Windows/Linux 的 ARM64 选项标注未验证；步骤 2 可选“从镜像库选择”“选择本地文件”或“稍后安装（仅保存配置）”，没有可用镜像时仍可稍后安装；步骤 3 输入名称、CPU、内存、磁盘、网络；步骤 4 查看预检并点“保存配置”（无需形式性勾选）。窗口关闭后列表出现新机器并自动选中，状态为已关机。`Esc` 或取消在有草稿时打开放弃确认；选择“继续编辑”回到原步骤，输入不丢。
3. 配置编辑：选中机器 → “编辑配置”；搜索“桥接”“内存”等；修改名称、CPU、内存、磁盘、网络、剪贴板、Tools；点“保存”后重启应用，字段仍在。重名、空名称、CPU 0、macOS 内存 8GB、桥接空网卡都应就地报错且不提交；离开再回来仍能继续修正。
4. 列表交互：搜索无结果显示“没有匹配的虚拟机”与清除入口；`Esc` 清空并回到列表；`Ctrl+F` 展开并聚焦搜索。点击行选中，`↑`/`↓`/`Home`/`End` 在列表获得焦点后移动；双击名称或 `F2` 进入内联重命名，Enter 提交、Esc 取消；右键与“更多”菜单中收藏、编辑、重命名、手动上移/下移可用；未配置运行环境时“启动”显示原因，不再是无反馈点击。
5. 收藏/排序/侧栏：收藏同一台机器后它同时出现在“收藏”和“我的虚拟机”，选中态同步；切换最近使用/名称/创建时间/手动后重启保持；拖动分隔条 204–320px、双击复位、`Ctrl+B` 收起为 58px，重启后宽度与收起状态保留。窗口缩到 790×600 检查无整页横向滚动、主操作可见；低于 900px 侧栏为图标栏，展开为抽屉并可点遮罩或 Esc 关闭。
6. 主题：外观菜单与 `Ctrl+Shift+L` 在跟随系统→浅色→深色间循环；设置→外观也可切换；重启后保留。检查标题栏、侧栏、卡片、选中行、错误/状态色与禁用项；深色不是浅色反相。
7. 阻断与错误：点击概览“启动”，应出现缺少运行时或能力未验证的就地错误并保持已关机；概览显示“暂无画面/暂无采样”，无示例机器、假截图或假指标。镜像库页面的导入按钮与“获取系统镜像”已是真实入口（见下一节）；快照页“创建快照”在机器未完成安装、未停机或存在未确认进程时逐条列出阻断原因并禁用，不再弹“暂不可用”；一次只允许一个快照任务，取消与失败保留现场供原地重试；控制通道受理的复制在页面单列一行（“后台快照（AI 受理）”）并可停止。快照本身的真实 macOS 系统盘耗时、稀疏盘空间表现与克隆后真实启动未验证；就地恢复/删除/迁移未实现。互通页“安装 Tools”与设置 → AI 与 MCP 在通道未启动时显示具体原因并禁用动作，不显示假连接。
8. 设置与关于：侧栏“设置”打开独立窗口，13 个分类可切换、搜索可过滤并保留分类上下文；进入“运行环境”自动开始只读检测并显示真实分区，可取消、重新检测、填写绝对路径的运行时/固件；PowerShell 行显示商店/MSI 来源；进入“开发与诊断”显示同一份结果、边界说明与启动恢复提示；AI 与 MCP 页可启用入口、看到“已关闭/已启用/已接管”变化、复制 MCP 配置；关于页显示版本、宿主和快捷键。设置窗口关闭不退出主窗口；主窗口关闭退出进程。
9. 宿主探测与诊断：状态栏“诊断”打开存储诊断，包含“宿主探测 → 设置·运行环境”和“打开运行环境”按钮；探测失败时页面保留错误码、原因与“重新检测”；取消后显示独立的“已取消”与“已取消，未更改设置”，可重新检测，不显示红色报错；`Esc` 关闭设置后不应继续跑探测；不填运行时/固件时仍显示系统、WHPX、GPU/Vulkan、网络与建议，并明确“未指定”。
10. 重开与恢复：关闭主窗口后重新运行同一 `--data-dir`，确认机器、收藏、排序、选择、主题、侧栏宽度和窗口位置/尺寸恢复；将某台机器的 `machines/<uuid>/machine.json` 改为非法 JSON 后重开，确认启动诊断报告修复、列表仍可用、投影被重写为合法 JSON。

无窗口可复跑用例：

```powershell
cargo test -p taovm-manager
cargo test -p taovm-ui
cargo test -p taovm-host
cargo test -p taovm-images
cargo test -p taovm-control
cargo test -p taovm-desktop --bin taovm-desktop
```

`taovm-manager` 测试用各自新建临时目录，覆盖真实创建、保存、切机选择、关闭重开、非法名称/资源、无引擎启动保持已关机、修订冲突不覆盖、损坏投影修复、偏好读回与宿主探测请求的路径/取消/错误分类，以及 P07b 的真实 IPSW 适配器导入、建机绑定/重开、使用中移除拒绝、过期/不匹配绑定拒绝、变化文件拒绝、取消零写入、无镜像旧记录、单层目录扫描与多机使用分组。`taovm-ui` 覆盖工作台视图状态与宿主探测行（WHPX 分行、冲突、PowerShell 来源与 5.1 回退、内存/磁盘、运行时/固件哈希、建议分级、代次、取消正常终态与重新发起、首次触发），以及镜像适用性筛选、家族/搜索过滤、大小/摘要文案与切家族后选择失效。`taovm-host` 覆盖真实本机探测、受信任 PowerShell 选择、相对路径/固件数量拒绝、运行时篡改/缺失/路径逃逸、固件格式与端到端资产关联。`taovm-images` 覆盖 IPSW 清单、ZIP 边界、哈希取消、引用库所有权/原子初始化/并发/去重/重定位/仅移除引用。它们不替代上面的原生窗口与真实引擎验收。

## 领域与持久化（P04）

详细已实现行为见[原生工作台](.updeng/docs/business/原生工作台.md)、[常用应用与独立窗口](.updeng/docs/business/常用应用与独立窗口.md)、[领域模型与持久化](.updeng/docs/business/领域模型与持久化.md)、[镜像库](.updeng/docs/business/镜像库.md)、[运行环境、无盘检查与恢复预检](.updeng/docs/business/运行环境与恢复预检.md)、[全新安装与恢复执行](.updeng/docs/business/全新安装与恢复执行.md)与[本地控制与配对](.updeng/docs/business/本地控制与配对.md)，接入约定见[Manager 接入安装后端](.updeng/docs/integrations/Manager接入全新安装后端.md)、[本地 CLI 与 MCP 控制接口](.updeng/docs/integrations/本地%20CLI%20与%20MCP%20控制接口.md)与[应用助手通道接入](.updeng/docs/integrations/应用助手通道接入.md)，取舍见[P04 设计](.updeng/docs/design/P04-领域与持久化设计.md)、[P17b/P18 设计](.updeng/docs/design/P17b-P18-应用窗口接入设计.md)与[P19a/P19b 设计](.updeng/docs/design/P19a-宿主快捷方式与并发激活设计.md)。

`MachineService` 是三个入口共用的用例接口。P05 已把这套装进 `taovm-manager`，桌面入口只打开数据根并取得 `WorkbenchBackend`：

```rust
let manager = taovm_manager::Manager::open(data_root)?;
let backend = manager.backend();
let preferences = backend.load_preferences().unwrap_or_default();
// 主窗口只持有 backend；SQLite、实例锁与引擎适配器都在 manager 内装配。
```

`Manager::open` 先调用 `SqliteStore::open_with_recovery` 修复派生投影，再调用 `MachineService::recover` 把活动会话改为待确认并中断运行中的任务；两件事都返回报告，不自动启动或继续。UI crate 不依赖 infrastructure，管理器也不做安装或启动。

- 数据目录内 `state.db` 是唯一权威；`machines/<uuid>/machine.json` 与 `runtime.lock` 是从已提交记录生成的投影，手工修改会在恢复时被覆盖并报告。
- 修改必须带 `expected_revision`；启停必须带当前 `generation`；控制租约只保证单写者，不是认证。
- 客户重启后活动会话变为“状态待确认”，租约释放；重新取得控制会重绑会话租约，观测确认后才能启动、暂停、继续或关机。“待确认”按可能仍在运行处理，危险配置变更仍被拒绝。运行中的会话由启动它的服务持有 OS 会话锁；其他连接不会把活跃启动/运行误判为孤儿。
- 未接引擎时能力全部为未验证，启动在调用引擎前即失败；不会出现虚假的“运行中”。引擎结果未知或响应不一致时保留意图，先调用 `recover_machine` 再观测；确定未执行的失败回退并允许重试。
- 运行时按版本并存，安装或激活新版本不改变既有机器锁；固件只随运行时锁更新，切换必须显式重绑，配置不能绕过摘要。
- 存储拒绝外来 SQLite 文件、未知格式、陌生机器目录、链接/重解析点（含数据根本身）与越界路径，不提供删除或迁移 API；单条损坏记录进入问题列表，不阻断其他机器。

上述行为由单元/集成测试覆盖，包括真实关闭重开后的接管与暂停/继续/关机、活跃启动/会话期间另一连接 recover/observe/start 被拒绝、持有者释放后恢复、两个独立 SQLite 连接的启动竞态、不确定启动/停止失败的同会话恢复、取消零写入、注入投影失败后恢复、损坏记录隔离、并发投影修订、运行时锁不漂移与原子写碰撞保留；仍未在真实引擎、真实 UI 或用户数据上验收。

## 能力矩阵

按计划第一章整理。同架构硬件虚拟化优先，跨架构模拟单独说明性能差异。

| 宿主平台 | Windows 客体 | Linux 客体 | macOS ARM64 客体 |
|---|---|---|---|
| Windows x64（首期实验基线） | QEMU + WHPX，目标 | QEMU + WHPX，目标 | Stambha + Reims vGPU，实验性，优先研究 |
| macOS Apple Silicon | Windows ARM + QEMU/HVF，后续 | Apple Virtualization 或 QEMU/HVF，后续 | Apple Virtualization，后续 |
| Windows ARM64 | 后续验证 | 后续验证 | 后续研究 |
| Linux | QEMU + KVM，后续 | QEMU + KVM，后续 | 暂不承诺 |

边界：

- macOS 客体只支持 ARM64，不投入 Intel macOS 客体；Windows 与 Linux 客体保留 x86_64 与 ARM64。
- 不自行分发系统镜像；不要求注册 TaoVM 账号，不依赖云端控制服务。
- 首期不建设插件市场，不提供云虚拟机售卖；插件化仅作内部能力注册。
- Apple 软件许可、硬件适用范围、Windows 授权和第三方驱动分发在发布前分别核验。

## 实验限制

Windows x64 上运行 macOS ARM64 是实验性技术路线，首条链路为 IPSW 全新安装。以下数据来自参考实现 Reims-Go 的 ARM 预览文档，只说明参考环境表现，不代表 TaoVM 已验证：

- 从 IPSW 安装至少需要数据目录 86 GiB 可用空间；若还要在客户端内下载约 25.6 GB 的 IPSW，建议预留 112 GiB 以上。空间不足时明确阻断，不擅自清理用户数据。
- 最低 12 GiB 内存，推荐 16 GiB 配 8 个 vCPU。配置 16G 时恢复环境可见约 8.9 GiB，安装完成后 macOS 可见物理内存约 9.6 GiB。
- 全新恢复加两次自动重启到设置助理，NVMe 上实测约 26 至 40 分钟；机械硬盘明显更慢，同一块慢速磁盘上不要并行多台恢复安装。
- 默认启用开发恢复模式：向 Apple 签名服务请求启动票据但跳过 FDR 设备配置，安装后没有 FDR 配置与激活记录。标准恢复在参考环境约 165 秒后于 `fdr_recover` 中止，返回 `AMRError: 53` 与 `INSTALL REFUSED`，尚不能区分虚拟设备被拒或网络代理中断。
- 设置助理静置约 11 小时后，来宾看门狗会复位并退出虚拟机；系统盘保持完整，可再次启动续作。
- 认证与 SEP/ACM 行为、GPU 加速与输入延迟、重复冷启动、长时间稳定性和许可合规均未在 TaoVM 中验证。上游 AMD 启动补丁不等于问题已解决，禁止把配置成功当作功能可用。

## 架构分层

目标分层见计划第八章。依赖自上而下，领域层不依赖 GPUI、Tokio 运行器、SQLite、QEMU 或 Win32。

- **入口层**：`taovm-desktop`（GPUI）、`taovm-cli`、`taovm-mcp`（本地 stdio）。
- **装配层**：`taovm-manager` 打开数据根、执行恢复、构造 `MachineService` 与偏好存储，并向 UI 提供 `WorkbenchBackend`；不包含视图或引擎。
- **统一应用接口**：三个入口共用同一用例，不复制业务逻辑。
- **用户级会话管理器**：桌面窗口关闭后仍能观察和控制现有虚拟机。
- **Application**：`taovm-application`，用例、任务编排与长任务进度；只依赖领域与端口。
- **Domain**：`taovm-domain`，领域模型、状态机与规则；不依赖文件、进程、数据库、UI 或异步运行时。
- **Ports**：能力契约 `HostProbe`、`GuestRecipe`、`EngineProvider`、`MachineController`、`ImageInspector`、`DisplayProvider`、`InputProvider`、`NetworkProvider`、`GuestChannel`、`AppProvider`、`SnapshotProvider`；P04 已落地仓储、运行时注册、引擎、时钟与取消。
- **适配层**：`taovm-infrastructure`，宿主平台、运行引擎（QEMU/WHPX/HVF、Stambha/Reims vGPU、Apple Virtualization）、来宾系统配方、来宾协作（TaoVM Tools）、存储与运行时（SQLite、虚拟磁盘）。P04 只有 SQLite 与 `NoEngine`。
- **宿主探测适配器**：`taovm-host`，只读宿主与显式资产测量，依赖 `taovm-application::host` 契约；由 `taovm-manager` 在后台执行器调用。UI 不链接它。
- **镜像适配器**：`taovm-images`，IPSW 清单识别、流式哈希与独立引用库；只由 `taovm-manager` 链接，UI 通过 `WorkbenchBackend` 使用读模型与导入任务。

约定：首版静态注册内置实现，配合独立运行时进程与版本化协议；同一个系统配方可匹配不同引擎，同一个引擎也可服务多种配方。虚拟化命令、文件操作与系统调用不得直接写在 UI 回调中。模块按真实依赖逐步拆分，不预建空 crate。

## 交互约束

- 单主窗口工作台：默认 1280 × 800，最小 790 × 600，适配 100% 至 200% DPI；侧栏 204 至 320px、可收起为 58px；只提供浅色、深色两套主题与跟随系统；不使用大面积装饰性渐变、无意义卡片和过度阴影。
- 新建虚拟机使用独立的四步窗口：操作系统 → 安装镜像与版本 → 硬件配置 → 确认与预检。系统类型与具体镜像版本分离；创建后可修改适用配置（安装镜像在本阶段创建时绑定，暂不提供更换入口）。
- 编辑配置在详情页按分类导航与搜索；更多操作为锚定下拉菜单；右键使用原生上下文菜单；重命名内联编辑；虚拟机桌面与单个应用各用独立原生窗口。
- 菜单、快捷键、CLI、MCP 必须调用同一个应用用例，不允许不同入口各自实现。
- 每项配置声明生效时机：立即生效、下次启动生效、关机后修改、创建后不可直接修改。运行中禁止直接修改不支持热更新的磁盘与固件；能力状态由后端返回。
- 不可用功能必须给出具体原因和处理方式；强制断电、删除磁盘、破坏性恢复需明确后果确认；成功提示短暂且非阻塞。

## 运行时参考

- [Reims-Go ARM 预览文档](../../ref/Reims-Go/docs/arm64-preview.md)：带有 macOS ARM64 实测记录的参考实现文档，涵盖 WHPX 前提、Vulkan 驱动、`stambha-hosted` 运行时导入、`vm create --restore-ipsw`、无窗口恢复、两次自动重启、看门狗与开发恢复模式。
- [Reims-Go 源码](../../ref/Reims-Go)：参考 ARM 安装、运行时管理、宿主检测、QMP、虚拟机配置、来宾工具与桥接网络。
- QEMU + WHPX 用于 Windows x64 上的 Windows/Linux 客体；Apple Virtualization 用于 Apple Silicon 宿主；Stambha + Reims vGPU 用于 macOS ARM 实验链路。

以上相对链接指向外层工作区的 `ref/`，不属于本仓库，单独克隆后不可用。参考工程只作源码依据，禁止整体复制、软链或作为路径依赖；复用前须完成 P02 技术验证，记录能力、依赖、许可证和复用边界。

## 独立仓库与数据边界

- 本仓库只包含产品代码、资源与文档。外层工作区另行保存实施计划、进度、设计原型与参考源码，不进入本仓库，也不随本仓库提交。
- 参考源码、历史设计原型与用户数据都不属于产品仓库；不得复制进仓库或写入仓库内路径。
- 虚拟机数据放在用户选择的数据目录，不在仓库内：

  ```text
  TaoVM/
  ├── machines/<uuid>/   # machine.json、runtime.lock、disks、firmware、snapshots、recovery、logs
  ├── locks/<uuid>.lock  # OS 会话/操作锁，崩溃自动释放，不自动删除
  ├── runtimes/          # P08b 校验副本（含 taovm-verified-copy.json）
  ├── images/catalog.sqlite # P07b 镜像引用库（独立于 state.db）
  ├── cache/            # 无盘 QMP 日志（stambha-diagnostics/）等可再生数据
  ├── ui-state.json      # 主题、侧栏宽度/收起、排序、收藏、上次选择、窗口位置与显式探测路径；非权威
  ├── apps-state.json    # 每台虚拟机的常用应用入口、手动顺序与排序方式；非权威，损坏时报告且不改写
  └── state.db
  ```

- 状态区分为 `MachineSpec`、`RuntimeLock`、`ObservedState`、`PendingChanges`、`RunSession`、`Operation`、`CapabilityReport`；运行不依赖 UI 窗口存活，重新打开客户端后可恢复观察与控制。P04 中 `state.db` 是唯一权威，`machine.json`/`runtime.lock` 只作派生投影；恢复与路径防护规则见[业务文档](.updeng/docs/business/领域模型与持久化.md)。
- `locks/` 只保存 OS 会话/操作锁，不自动删除；数据库提交失败可能留下无对应行的机器目录或锁文件，TaoVM 不自动删除孤儿目录，后续清理需单独授权设计。
- 镜像、磁盘、固件、运行时包、构建产物、日志与凭据一律不提交；`Cargo.lock`、源代码与文档必须可跟踪。具体忽略规则见 `.gitignore`。

## 进度与证据

阶段状态、已验证内容和提交一律以外层实施进度表为唯一来源，本仓库不维护副本。门禁只对实际存在的代码生效，阶段验收以可复现证据为准；参考实现的实测数据不等于 TaoVM 通过。
