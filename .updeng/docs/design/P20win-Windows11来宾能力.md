<!-- @author kongweiguang -->

# P20win 设计：Windows 11 x64 来宾能力（只读识别、预检与授权门禁）

## 1. 背景与边界

P20 要依次验证 Windows、Linux、macOS 原生与 Linux ARM，但当前 preview.3 运行时只有
用于 Ubuntu 的 EDK2 固件，没有经过核验的 Windows 11 UEFI/Secure Boot/TPM 2.0 组件，
也没有 Windows 安装执行器。产品不能把“镜像能被识别、配置能保存”说成“可以安装”，
也不能复用 Ubuntu 的固件或关闭 Secure Boot/TPM 来让流程看起来通过。

本轮范围限定为：

- 镜像：只读识别 ISO 9660 中的 Windows 安装卷（`sources/install.wim` 或
  `sources/install.esd`）、WIM/ESD 头与 XML 版本/架构、EFI 启动证据与摘要语义；
- 来宾能力：Windows 11 x64 最低资源要求、宿主固件/Secure Boot/TPM 2.0 实测事实与
  只读预检、经核验组件缺口、显式安装授权门禁；
- 工作台：镜像库行、四步建机第二步/第四步、Windows 概览预检卡片与文案；
- 设计、业务、对接文档与离线测试。

产品边界：只读解析用户显式选择的本地 ISO（不修改原文件、不挂载、不解压、不执行
介质）；不安装/启动 Windows、不写入用户数据、不新增固件或绕过 Secure Boot/TPM、不
接入 Windows 安装执行器。本轮实现验证只用合成夹具，未读取真实镜像（这是本轮
验证约束，不是产品不读取用户选中的 ISO）。无图形界面与真实硬件验收，所有 GUI/真机
结论留给主控。

## 2. 镜像证据链

### 2.1 ISO 9660 读取

沿用以太网块 2048 的安全读取器：只读卷描述符、目录树与元数据，不挂载/解压/执行。
为真实 Windows 安装 ISO 增加：

- **ISO 9660 multi-extent 文件**：真实 `install.wim` 常超过 32 位目录记录上限，ISO 用
  连续同名的多段记录表示。读取器要求同名分段连续、目录不得多段、尾段必须闭合，段
  总长不得超出声明卷；`WalkedEntry` 保存有序 extent 列表，任何元数据范围读取按段跨越，
  并继续校验读取前后文件身份。这避免了“截断/重复目录项”绕过或只读到前 4 GiB。
- **Windows 安装卷与混合信号**：仅当树中存在非空 `SOURCES/INSTALL.WIM` 或
  `SOURCES/INSTALL.ESD` 才读取 WIM 头；两者同时存在记警告并阻止绑定。存在
  `install.wim/esd` 与有效 Ubuntu 发布记录/live 树时，两者证据都会被解析并产生冲突
  警告，`bindable()` 为 false，不会静默绑定为 Windows。ESD 与 WIM 共用 WIM 容器头，
  区别只由 ISO 树中的安装卷条目记录（`WindowsWimKind::Wim/Esd`），不从宿主文件名推断。
- **WIM/ESD 头与 XML**：读取 208 字节固定头，校验 `MSWIM` 魔数、头长度、1.13+ 版本
  （major=高 16 位、minor=次 8 位、patch=低 8 位，1.12 拒绝）、仅单分卷、镜像数
  1..=64；读取 72..96 字节的 XML 资源描述符，校验未压缩、大小一致、范围落在安装卷内
  且不超过 `IsoLimits::max_wim_xml_bytes`（绝对上限 8 MiB）。XML 只支持 UTF-16LE（真实
  WIM）或 UTF-8 测试夹具，拒绝 UTF-16BE/压缩资源/未知编码。
- **XML 结构边界**：使用有界树解析，要求单一 `WIM` 根且无尾随内容，拒绝注释/CDATA/
  DOCTYPE、嵌套 `WIM`、错位/嵌套 `IMAGE`/`WINDOWS`/`VERSION`、重复的已用字段与嵌套的
  已用标量，深度与节点数有上限；提取 `NAME`、`WINDOWS/ARCH`、`VERSION/{MAJOR,MINOR,BUILD,UBR}`、
  `INSTALLATIONTYPE`、`PRODUCTTYPE`。标准无关节点（`CREATIONTIME`/`LASTMODIFICATIONTIME`
  的 `HIGHPART`/`LOWPART`、`LANGUAGES` 的 `LANGUAGE`/`DEFAULT`、显示/版本附加字段与未来
  节点）经解析器有界校验良构后安全跳过，不用封闭白名单拒绝标准 WIM。所有字段做长度、
  控制字符、数字范围校验，损坏元数据降级为不可绑定。所有镜像必须版本/架构一致，否则
  作为歧义媒体降级为不可绑定。
- **版本与架构**：架构码 9→x86_64、12→arm64，其它码保持 Unknown 并警告；仅当所有
  镜像都是 10.0、build≥22000、`INSTALLATIONTYPE=Client` 且非 Server 时标记
  `Windows 11`；Server、Windows 10 与混合版本保留事实但不可绑定。构建号在 UBR 存在
  时显示为 `build.ubr`，不编造缺失的修订号。
- **EFI 启动证据**：必须同时具备经校验的 El Torito EFI 启动条目与树内非空 EFI 启动
  文件（`EFI/BOOT/BOOTX64.EFI`、`EFI/MICROSOFT/BOOT/EFISYS.BIN`、
  `EFISYS_NOPROMPT.BIN` 或 arm64 `BOOTAA64.EFI`）。Windows x64 要求存在 x86_64 EFI
  文件且不矛盾；仅有 EFI 文件名、BIOS-only 目录或架构矛盾都阻止绑定。界面会标注
  “仅发现 EFI 文件，未发现 El Torito EFI 启动入口”。ISO 的 EFI 证据只证明介质引导
  路径，**不证明固件已核验或 Secure Boot 可用**。
- **摘要语义**：ISO 永不匹配内置 Apple 参考表；只保留本地 SHA-256（未与官方值比对）或
  用户期望 SHA-256 一致（非官方来源）。`reconcile_trust` 对伪造的 `verified_reference`
  继续降级为未验证；界面/预检不得称 Windows 摘要为官方校验成功。
- **事实版本**：`ISO_FACTS_REVISION` 升至 3；旧 ISO 行缺少 `windows` 字段时以 serde
  默认值解码，并在重新导入同一未变化路径时按既有刷新机制重读并写回，不迁移/改写旧行。

### 2.2 损坏与降级

ISO 结构（卷/目录/启动目录/重复 extent/both-endian）仍拒绝导入；WIM 头/XML 损坏
（非 MSWIM、分卷、压缩 XML、XML 缺失/字段非法/版本架构冲突）降级为警告并把镜像保留
为 `Windows（未识别版本）`，不可绑定；超过 XML 上限返回 `IsoLimit` 拒绝导入，避免
把超大资源藏在“可降级”后面。

## 3. 来宾能力与预检

应用层新增 `taovm_application::windows` 纯函数契约，输入机器规格、宿主机报告映射的
事实、镜像库 Windows 证据与经核验组件事实，输出预检结果：

| 维度 | 事实来源 | 判定 |
|---|---|---|
| 来宾最低配置 | 机器记录 | CPU≥2、内存≥4096 MiB、磁盘≥64 GiB；不足只阻断“可安装”，不阻止保存配置 |
| 镜像绑定与内容 | 镜像库当前绑定 + 已解析 Windows 元数据 | 必须是当前可用、可绑定、唯一的 x86_64、Windows 11 x64、EFI/UEFI 证据完整；`image_ready` 纳入必需前置条件；失效绑定保留原因 |
| 摘要语义 | 镜像库 trust | 仅与用户提供的期望 SHA-256 一致（非官方来源）通过来源前置检查；仅本地 SHA-256 失败并提示填写期望值；ISO 声称 Apple 参考记录直接失败；无内置 Windows 官方摘要/签名 |
| 宿主固件 | `GetFirmwareType`（只读） | UEFI 通过；BIOS 失败；未知未验证 |
| 宿主 Secure Boot | `Confirm-SecureBootUEFI`，失败回退只读注册表状态键 | 启用通过；未启用/不可用记录为警告；未知未验证；不据此放宽来宾要求 |
| 宿主 TPM | `Win32_Tpm` 只读 CIM | 版本含 2.0 且 enabled+activated 才 ready；缺失/非 2.0 警告；查询失败未验证 |
| WHPX | 现有 P06 API 结果 | 明确存在通过；明确不存在失败；未测未验证 |
| 资源余量 | P06 CPU 逻辑线程、物理可用/可用提交、数据盘可用空间 | 来宾 vCPU≤宿主逻辑线程；物理可用与可用提交都≥来宾内存+2 GiB；数据盘≥来宾磁盘+4 GiB；不足失败、未测未验证 |
| 经核验组件 | 生产固定空组件集 | **UEFI 固件、Secure Boot 策略、TPM 2.0 组件均为缺口**；说明 preview.3 仅有 Ubuntu EDK2，不能冒用，并给下一步 |
| 安装执行 | 生产固定未接入 | 缺口：Windows 11 安装执行尚未接入；仅配置/预检不等于可安装 |
| 授权 | 独立 `WindowsInstallAuthorization` | 3 项私有布尔值全部显式确认为真才是已授权；只读预检查询不带授权时恒为未授权 |

关键不变量：

- `installable = prerequisites_met && install_authorized`；`prerequisites_met` 要求所有
  必需检查为 Pass（包括三件经核验组件与执行适配器）。生产装配永远缺组件与执行器，
  因此 `installable=false`、`configuration_only=true`、`installation_label` 明确“仅已保存
  配置，未安装（安装前置条件未满足）”。
- `image_digest_state: WindowsImageDigestState` 与 `has_local_digest` 区分未选择/未计算/
  已有本地值/已核验（ISO 的非法 Apple 参考声明单列为不可采信）；未绑定镜像时 `image_digest_state=not_selected`，`image_trust_label` 不得写“已计算 SHA-256”。
- 镜像证据另导出 `image_boot_uefi` 与 `image_efi_boot_file` 供首屏简短事实展示；这些
  字段只回读已解析证据，不新增 I/O。
- `WindowsInstallAuthorization` 字段私有、无 `Default`；管理器 `start_windows_install`
  在读取机器、探测宿主或写任何文件之前检查缺失项，返回
  `TAOVM_APP_WINDOWS_INSTALL_AUTHORIZATION_REQUIRED` 并列出未确认项；授权齐全后仍因
  组件/执行器缺口返回 `TAOVM_APP_WINDOWS_INSTALL_BLOCKED` 与缺口下一步。
- 宿主 UEFI/Secure Boot/TPM 实测只作为事实展示与 Windows 宿主范围校验；宿主 Secure Boot
  未启用或宿主 TPM 非 2.0 不会被写成“可绕过”，因为来宾 Secure Boot/TPM 2.0 仍需独立
  的经核验组件，且这些组件缺失直接失败。
- 预检不重新读取 ISO 内容、不重新哈希、不执行介质、不启动虚拟机；它会启动固定的只读
  宿主探测 PowerShell/Vulkan 子进程（可取消，令牌传给 HostProbe），不创建临时 WHPX
  分区，不改系统设置；切机/重试/取消会取消旧任务并按机器+代次丢弃晚到结果。

## 4. 工作台交互

- 镜像库行显示 Windows 安装卷（WIM/ESD、ISO 内部条目、版本、版本数、构建号）与
  EFI 启动证据行；Windows 行不显示误导性的 SquashFS 结论，ISO 不出现 Apple 官方措辞。
- 镜像库筛选 Windows/macOS/Linux 按绑定家族工作；建机第二步只把 Windows 11 x64 ISO
  提供给 Windows x86_64，Linux/macOS 与 Windows ARM64 不会选中它。第四步预检新增
  “Windows 11 安装前置”警告，明确只保存配置，不把配置成可说成可安装。
- 概览 Windows 卡片改为紧凑首屏：只出现一次状态徽标（未预检/预检中/不适用/仅配置·不可安装/
  等待授权/前置满足·未安装）、当前镜像与四态摘要行、简短核实事实（宿主 UEFI/Secure Boot/
  TPM/WHPX、安装卷、EFI 启动证据）、一条“下一步”和必要组件短列表（UEFI 固件、
  Secure Boot 策略、TPM 2.0 组件、安装执行器：已核验/未接入）。不重复“不能视为可安装”，
  不显示假安装按钮或让用户登记不存在的组件。
- 长技术检查（WIN 编号、逐项状态/依据/恢复提示与 notes）默认折叠在“技术检查（N 项）”
  按钮下，切换机器/清空时重置；只有 `execution_connected && prerequisites_met` 时才
  展示授权勾选，生产缺执行器/组件时仅说明“当前无需确认安装授权”并清空草稿。加载时
  提供“取消预检”，失败有“重试预检/重新预检”；切到非 Windows、切换机器或重试会取消
  旧探测、丢弃旧代次结果并清空旧结果与授权草稿，取消后保留重新预检入口。
- 窄窗建机成功回调接收主窗口：790×600 下若遮罩式侧栏抽屉展开，只收起抽屉并聚焦
  侧栏开关以显示新机概览；宽窗侧栏偏好、其他选择状态与未保存草稿保护不变。
- 设置·运行环境页仍显示原有宿主探测分组；新增 `platform_security` 由同一只读探测报告
  承载，供 Windows 预检消费。

## 5. 取舍与未验证

- 不引入 XML/压缩依赖解析 WIM：只支持真实媒体中未压缩的 UTF-16LE XML 与有限标签结构，
  压缩/未知格式明确拒绝而不是引入未审计的解压路径。真实 ESD 若 XML 压缩会降级为不可
  绑定，需要后续单独评审。
- multi-extent 只读支持顺序分段，不支持交错文件（Windows 安装卷不使用）；目录仍拒绝
  多段与重复 extent。
- 没有接入 Windows 安装执行器、真实固件/Secure Boot/TPM 组件或 GUI 点击验收；宿主
  探测的真实 Windows 11 机器结果与原生窗口视觉/DPI/焦点需主控实机复验；主控已在
  790×600 私有桌面发现并反馈事实与首屏问题，本轮以四态摘要、紧凑首屏/折叠技术检查、
  隐藏无效授权与窄窗建机抽屉收起修正，实际窗口复验仍待主控。固定平台安全脚本单独
  子进程运行，避免与系统事实合并后超过 Windows 命令行上限，失败只降级该分区且由
  `TooLarge` 预算在 spawn 前拦截超长脚本。合成 ISO 与合成宿主 JSON 只证明规则与
  读取路径，不代表真实 Windows 11 ISO 已被本轮读取（本轮验证禁止读取真实镜像，但产品
  功能是只读解析用户选中的 ISO）。
- preview.3 的 EDK2 仅用于 Ubuntu 的结论由运行时绑定/预检文案与测试共同固定；未来接入
  Windows 组件必须新增独立批准条目与测试，不能把现有 EDK2 标记为 Windows 已核验。
