<!-- @author kongweiguang -->

# Windows 11 x64 来宾识别、预检与授权（P20win）

本文只写当前代码已实现、已有测试或编译依据的行为。范围严格限定为**只读识别与预检**：
产品只读解析用户显式选择的本地 ISO（不修改原文件、不挂载、不解压、不执行介质），
不安装、不启动、不改系统设置。当前没有经核验的 Windows 11 UEFI/Secure Boot/TPM 2.0
组件与安装执行器，所以产品只允许保存配置并做只读预检；**不会把“仅已保存配置”显示成
“可安装”**。本轮实现验证只用合成夹具，未读取真实镜像。

## 1. 镜像库中的 Windows 11 ISO

入口与 Ubuntu/IPSW 相同：镜像库导入本地 `.iso` 或四步建机第二步选择本地文件/从镜像库
选择。容器仍按内容探测；扩展名不决定格式。Windows 识别结果写入 `IsoMetadata.windows`，
与 `ubuntu`、`rootfs` 分开，`facts_revision` 当前为 3；旧行缺失该字段时以默认值解码，
重新导入同一路径会按既有旧事实刷新机制重新读取并写回。

识别证据（全部来自 ISO 内部，不读宿主文件名）：

1. ISO 9660 主卷/目录/El Torito 结构沿用 P20a 的有界校验；支持 multi-extent 文件记录，
   真实大 `install.wim` 可跨连续同名分段读取（目录不得多段，尾段必须闭合，总长不得超出
   声明卷）。
2. `SOURCES/INSTALL.WIM` 或 `SOURCES/INSTALL.ESD` 之一存在且非空；两者同时存在记警告并
   不可绑定。安装卷类型记为 WIM 或 ESD（共用 WIM 容器头）。与有效 Ubuntu 发布记录/live
   树同时出现时也判为混合信号冲突，`bindable()` 为 false（不会静默绑定为 Windows）。
3. 读取 208 字节 WIM 头：魔数 `MSWIM`、头长度 208..=4096、版本 1.13+（major=高 16 位、
   minor=次 8 位、patch=低 8 位，1.12 拒绝）、单分卷、镜像数 1..=64；XML 资源必须未压缩、
   `size_in_wim == original_size`、位于安装卷范围内且不超过 `IsoLimits.max_wim_xml_bytes`
   （绝对上限 8 MiB，默认 2 MiB）。超限返回 `IsoLimit` 拒绝导入；XML 损坏/压缩/未知编码
   降级为警告且不可绑定，不猜测版本。
4. XML 支持 UTF-16LE（真实 WIM 带 BOM）与 UTF-8 测试夹具；有界树解析要求单一 `WIM` 根、
   无尾随内容、拒绝注释/CDATA/DOCTYPE、嵌套 `WIM`、错位/嵌套 `IMAGE`/`WINDOWS`/`VERSION`、
   重复的已用字段与嵌套的已用标量，深度/节点数有上限；最多 64 个 `<IMAGE>`，提取名称、
   `ARCH`、版本 `MAJOR/MINOR/BUILD/UBR`、`INSTALLATIONTYPE`/`PRODUCTTYPE`。标准无关节点
   （`CREATIONTIME`/`LASTMODIFICATIONTIME` 的 `HIGHPART`/`LOWPART`、`LANGUAGES` 的
   `LANGUAGE`/`DEFAULT`、显示/版本附加字段与未来节点）经有界解析确认良构后安全跳过；
   所有镜像版本/架构必须一致；字段缺失、嵌套标记、未闭合标签、数字越界均视为无效元数据。
5. 架构码 9→x86_64，12→arm64，其它码保持 Unknown；仅当所有镜像是 `10.0`、build≥22000、
   `Client` 且非 Server 时记录 `Windows 11`。Windows 10、Server、混合版本保留可读事实但
   不可绑定。
6. EFI 证据：必须同时具备经校验的 El Torito EFI 启动条目与树内非空 EFI 启动文件；
   Windows x64 还需要 `EFI/BOOT/BOOTX64.EFI` 或 `EFI/MICROSOFT/BOOT/EFISYS.BIN` /
   `EFISYS_NOPROMPT.BIN` 之一（arm64 对应 `BOOTAA64.EFI`），且不能与 WIM 架构矛盾。
   仅有 EFI 文件名（BIOS-only 目录或缺少启动条目）不再被记为 UEFI，且不可绑定；界面
   会标注“仅发现 EFI 文件，未发现 El Torito EFI 启动入口”。该证据只说明介质启动路径，
   **不代表固件、Secure Boot 或签名已核验**。

版本/架构示例：单版本 `Windows 11 Pro (26100.1742)`，多版本
`Windows 11 · N 个版本 (26100.1742)`；UI 另显示
`Windows 安装卷：WIM（SOURCES/INSTALL.WIM）· Windows 11 Pro · N 个版本` 与
`EFI 启动证据：UEFI · EFI/BOOT/BOOTX64.EFI`。

摘要语义（概览与预检结果统一区分四态，另保留非法参考声明）：

- Windows/ISO 没有内置官方摘要表，也永不匹配内置 Apple 参考记录；
- **未选择**：未绑定镜像 → `未选择镜像（未计算 SHA-256）`；此时绝不显示“已计算”；
- **未计算**：已选镜像但绑定中没有完整 64 位十六进制本地摘要 → `已选择镜像，尚未计算 SHA-256`；
- **已有本地值**：本地 SHA-256 已记录但未与期望值比对 → `已有本地 SHA-256（未与官方校验值比对）`；
- **已核验**：提供期望值且流式摘要匹配 → `已核验：与提供的期望 SHA-256 一致（非官方来源）`；
- 记录中伪造的 `verified_reference` 对 ISO 会被降级为未验证且不标为已核验；界面显示
  `ISO 不能使用内置 Apple 参考记录；摘要记录不予采信`。镜像库行的本地摘要文案仍如实表示
  导入时已计算；Windows 概览/预检结果新增 `image_digest_state` 明确上述分态。

不可绑定的 Windows ISO 仍留在镜像库并给出明确原因：元数据损坏/非 WIM/ESD、非 Windows 11
客户端（Windows 10/Server）、非 x86_64、缺少 UEFI/EFI 启动证据、版本/架构冲突或同时
含 Ubuntu 证据。绑定只能为 `Windows x86_64`；建机第二步只把可绑定的 Windows 11 x64 ISO
提供给 Windows x86_64，其他家族/架构不会列出或自动选中。

## 2. 概览：Windows 11 安装与预检卡片

入口：选中 Windows 机器 → 概览“Windows 11 安装与预检”卡片。打开页面自动做一次只读
预检（按机器修订号缓存；配置变化后重新预检）；“重新预检/重试预检”是可恢复入口；
切换机器会清空旧结果和授权草稿。

结果状态只使用以下文案，不出现“已安装”：

| 状态 | 含义 |
|---|---|
| 未预检 / 正在预检 | 尚未读取或后台进行中 |
| 不适用 | 非 Windows x64 来宾或非 Windows x64 宿主；不启动宿主探测 |
| 仅配置 · 不可安装 | 前置证据未满足；`configuration_only=true`、`installable=false` |
| 等待显式授权 · 未安装 | 前置证据在合成测试中可全部满足，但只读预检没有授权；仍需授权且安装执行器尚未接入 |
| 前置条件已满足 · 未安装 | 仅纯函数合成输入在全部证据+授权+执行适配器均成立时出现；生产装配不可达 |

卡片首屏只呈现一次明确状态、当前镜像、核实到的简短事实、必要组件和一条可执行下一步：

- 标题旁仅出现一次状态徽标（未预检/正在预检/不适用/仅配置·不可安装/等待显式授权·未安装/
  前置条件已满足·未安装），不再重复“不能视为可安装”或 `installation_label` 长句；
- 当前镜像行（未选择时写“当前镜像：未选择 ISO”）与摘要四态行；预检结果未到时从当前
  绑定推导，未选择/未计算不会被写成“已计算 SHA-256”；概览右侧“镜像校验”信息行同样
  使用 Windows 四态文案；
- 简短核实事实：宿主固件、Secure Boot、TPM、WHPX 一行；有镜像时追加安装卷
  `WIM/ESD（条目）· 版本 · 版本数` 与 EFI 启动证据文件；
- 单独一条“下一步”提示。生产路径缺经核验组件/执行器时如实写“当前版本尚未接入…无需
  勾选授权或反复预检；可先保留配置，待后续版本支持后再安装”，不引导用户去“导入/登记/
  注册”实际不存在的组件；
- “必要组件”只列短名称与状态：`Windows UEFI 固件`、`Secure Boot 策略`、`TPM 2.0 组件`、
  `安装执行器`，每项为“已核验”或“未接入”；
- 没有执行器或除授权外的前置条件未满足时，不显示授权勾选/开始安装按钮，只显示一句
  “当前无需确认安装授权…”说明；只有 `execution_connected && prerequisites_met` 时才
  展示授权草稿控件（后台 `start_windows_install` 的独立门禁不变）；
- 长技术检查（`WIN-001..050` 的编号、状态、依据、恢复提示与 notes）默认折叠，点击
  “技术检查（N 项）/收起技术检查”展开；切换机器、清空状态时重新折叠。生产缺口的
  `gaps[].next_step` 也改为“当前版本未提供…无需重复预检”，不再让用户去“登记”或
  “导入”尚不存在的固件/策略/TPM 组件；
- 加载/取消/失败/重试入口保持不变：顶部“重新预检/取消预检”，失败时“重试预检”，取消后
  保留“重新预检”；切到非 Windows、切换机器、修订变化或重试仍取消旧探测、按代次丢弃
  旧结果并清空旧结果与授权草稿。

## 3. 宿主探测中的实际 UEFI / Secure Boot / TPM 2.0

`taovm-host` 新增独立的固定只读平台安全脚本（`SECURITY_SCRIPT`，在单独子进程中运行），
结果随 P06 报告返回 `HostReport.platform_security`，旧报告或该脚本失败时解码为 Unknown。
脚本与系统事实脚本（`SYSTEM_SCRIPT`）分开，原因是两者合并后经 UTF-16LE+Base64 的
`-EncodedCommand` 会超过 Windows 32767 字符命令行上限，导致整个系统事实无法启动；
拆分后安全脚本失败也只把 `platform_security` 降级为 Unknown，CPU/内存/数据盘等事实
保持可用。`taovm-host::powershell` 在 spawn 前估算解释器路径 + 固定开关 + Base64 的
长度，超过安全预算时明确返回 `TooLarge` 而不是让 CreateProcess 失败吞掉整个分区。

- 固件类型：通过固定 P/Invoke 调用 `GetFirmwareType`（1=BIOS，2=UEFI，其它=未知）；
- Secure Boot：仅在 UEFI 下调用 `Confirm-SecureBootUEFI`；失败时读取只读状态键
  `HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State` 的 `UEFISecureBootEnabled`；
  非 UEFI 记为 `Unavailable`，查询失败记为 `Unknown`，没有伪造 enabled/disabled；
- TPM：只读查询 `root\CIMV2\Security\MicrosoftTpm` 的 `Win32_Tpm`；记录 present、
  `IsEnabled_InitialValue`、`IsActivated_InitialValue`、`SpecVersion`。`ready` 要求 present
  且 enabled/activated 均为 true；`is_2_0` 要求版本字段含 `2.0` 精确词元；查询失败为
  Unknown，未报告为 Unavailable。

这些是**宿主**事实，不是来宾组件验证；报告和预检不会把它们当作已核验的 Windows 固件/
Secure Boot/TPM 组件。

## 4. 预检规则（应用层纯函数与后端装配）

- 来宾最低配置：CPU≥2、内存≥4096 MiB、磁盘≥64 GiB；低于要求可以保存配置，但预检
  `WIN-001` 失败并给出配置页提高资源的下一步。
- 宿主资源：宿主逻辑线程≥来宾 vCPU；物理可用与可用提交都需≥来宾内存+2048 MiB；
  数据盘可用≥来宾磁盘+4 GiB；任一明确不足为失败，未取得事实为未验证。
- WHPX：API 明确存在通过；明确不存在失败；未测未验证。不会降级到纯软件模拟。
- 授权门禁：`WindowsInstallAuthorization::new(许可确认, 来源确认, 不绕过确认)` 三个
  私有字段必须全为真；`all_confirmed()` 才通过。`WorkbenchBackend::start_windows_install`
  对缺失项在读取机器、探测宿主与写盘之前返回
  `TAOVM_APP_WINDOWS_INSTALL_AUTHORIZATION_REQUIRED`，提示逐项确认且声明本次未读取机器、
  未探测宿主、未写文件；授权齐全后仍因组件/执行器缺口返回
  `TAOVM_APP_WINDOWS_INSTALL_BLOCKED` 并附带缺口下一步。不存在默认授权或从旧状态继承。
- **界面授权控件门禁**：只有 `execution_connected && prerequisites_met`（执行器已接入且
  除授权外的前置条件全通过）时才渲染三项勾选；生产缺少执行器/组件时只显示一句“当前
  无需确认安装授权”，收到不可执行的结果也会清空草稿，避免用户为不会发生的安装做无效
  确认。后端授权门禁保持不变。
- 预检本身不重新读取 ISO 内容、不重新哈希、不执行介质、不启动虚拟机、不创建临时 WHPX
  分区、不改系统设置；它会启动固定的只读宿主探测 PowerShell/Vulkan 子进程（通过
  `windows_preflight_cancellable` 传入取消令牌，切机/重试/取消时取消旧任务，晚到结果按
  机器+代次丢弃）。运行时绑定/无盘检查对 Windows 仍是“不适用”，拒绝把 preview.3 的
  EDK2 绑定给 Windows。
- **来源门禁**：没有内置 Windows 官方摘要表或签名校验。只有镜像库记录为“导入/校验时与
  用户提供的期望 SHA-256 一致（非官方来源）”才通过 `WIN-005` 来源前置检查；仅有本地
  SHA-256 会失败并提示填写微软公布的期望摘要后重新校验。三项显式授权仍包含“确认 ISO
  来源可信”，授权与摘要比对不能互相替代。
- **取消与切机**：卡片加载时提供“取消预检”；切到非 Windows、切到另一台机器或重新
  预检/重试都会取消旧探测、按代次丢弃旧结果并清空旧结果与授权草稿，避免切回旧机器时
  恢复旧确认；取消后保留“重新预检”恢复入口。

## 4.1 窄窗建机成功回调

790×600（宽度 <900px）的私有桌面上侧栏是 236px 遮罩式抽屉。建机向导保存成功后，
工作台 `on_machine_created` 回调接收主窗口并只在“窄窗且抽屉当前展开”时收起侧栏、
清除搜索延迟聚焦与恢复列表焦点标记，把焦点交给侧栏开关，显示新机器概览；宽窗的
侧栏偏好、搜索/排序/收藏/其他选择状态不变。回调仍先执行原有未保存配置草稿保护：
草稿脏时保留当前页面与选择并提示，不跳转也不收起（既有保护未改）。

## 5. 四步建机与镜像库界面

- 建机第一步 Windows 卡改为“Windows 11 x64：支持只读 ISO 识别、建机配置与预检；
  安装组件未接入，仅保存配置不等于可安装”。
- 第二步镜像库行显示 WIM/ESD 安装卷与 EFI 证据；本地导入提示支持 IPSW、Ubuntu ISO 与
  Windows 11 ISO；不按文件名猜测版本。
- 第四步预检新增“Windows 11 安装前置”警告，写明只保存配置、需要经核验的 UEFI/
  Secure Boot/TPM 2.0 组件与显式授权，preview.3 的 Ubuntu EDK2 不能冒用；保存仍只
  写配置，不创建磁盘/不安装。
- 镜像库页面说明更新为 Windows 11 ISO 只读解析 WIM/ESD 与 EFI 证据；行内分别展示
  安装卷证据与 EFI 启动证据，不显示 SquashFS 失败或 Apple 官方来源措辞。

## 6. 测试与证据

本轮在隔离临时目录/合成夹具上离线执行，未访问网络、未读取真实镜像、未操作 GUI、
未启动真实 VM 或用户进程；宿主探测测试仅执行本机只读探测。本轮基于
212c87c + P16exec7 + P16region2 的整合结果（P20win5），针对主控 790×600 实测发现的
“未选镜像却显示已计算 SHA-256”、首屏重复长技术文案、无执行器仍可勾授权与窄窗建机
后遮罩抽屉未收起问题返工；保留 P16 的默认配置、来宾命令/终端、区域截图、批准门禁、
操作表以及既有草稿保护，仅修改自己工作副本与两个补丁：

- `cargo test -p taovm-images --offline`：20 单元 + 4 Apple 信任 + 39 引用库 + 11 哈希 +
  22 IPSW + 33 ISO = 129 项通过、1 项真实 IPSW 默认忽略（新增 Windows ISO 测试覆盖
  WIM/ESD 识别、`EFISYS.BIN` 证据、非 Windows 11/arm64/Server 不可绑定、BIOS-only+
  EFI 文件不可绑定、损坏 WIM 降级不编造版本、multi-extent 跨段读取、XML 上限拒绝、
  混合 Ubuntu/Windows 冲突不可绑定、严格 XML 结构 fail-closed、WIM 1.12 拒绝、已知可选
  元数据与带 HIGHPART/LOWPART、LANGUAGE/DEFAULT 及无关嵌套节点的标准 WIM 结构兼容）。
- `cargo test -p taovm-application --lib --offline --locked`：267 项通过（含 P16 基线
  能力与 Windows 纯逻辑：新增摘要四态测试覆盖未选择/未计算/已有本地值/已核验、非法
  Apple 参考声明与缺失本地值不得通过来源门禁；三项授权、缺失组件缺口含 preview.3 EDK2
  且下一步不再要求导入/登记/注册不可用组件、资源不足/未验证、宿主事实、非支持组合、
  报告映射、唯一 x86_64 与期望摘要来源门禁）。
- `cargo test --offline --locked -p taovm-host --lib`：55 项通过（含新增独立平台安全
  JSON 映射：UEFI/BIOS/旧夹具 Unknown、TPM 2.0 ready 判定；固定脚本编码后命令行均在
  Windows 安全预算内；超长脚本在 spawn 前返回 TooLarge）。
- `cargo test --offline --locked -p taovm-host --test end_to_end_assets` 与
  `--test system_probe`：分别 1 项通过（真实本机只读探测，数据盘与系统事实正常返回；
  修复前因系统脚本编码后命令行约 33020 字符超过 32767 上限而整段失败）。
- `cargo test -p taovm-manager --lib --offline --locked`：294 项通过、1 项真实 preview.3
  默认忽略（含 P16 基线与 Windows ISO 识别绑定/重开持久化/预检 gap/授权优先于
  读取不存在机器、arm64 不可绑定、非 Windows 预检不探测、预取消令牌不探测、未验证本地
  摘要来源门禁；本轮补充断言：未绑定预检为 `not_selected` 且文案不含“已计算”，组件
  gap `next_step` 不含导入/登记/注册）。
- `cargo test -p taovm-ui --lib --offline --locked`：207 项通过（含 P16 基线、Windows
  预检状态文案不宣称已安装、授权草稿、切机/非 Windows 清空、取消代次与防止自动重启、
  镜像可用性与 WIM/EFI 展示；新增五类回归：摘要行四态且无镜像不写“已计算”、首屏
  必要组件与下一步不引导登记/注册、授权控件要求执行器且除授权外前置条件通过、技术
  检查默认折叠并按机器重置、窄窗建机只在抽屉展开时收起且不改宽窗/其他状态）。
- `cargo test -p taovm-control --offline --locked`：库内 71 项、通道 52 项、桌面启动 2 项、
  屏幕区域 7 项全部通过（验证整合后既有批准门禁、来宾命令/终端与操作表未回退；只为
  Windows 镜像记录补齐两个测试夹具字段）。
- `cargo fmt --all -- --check`、上述受影响包 `cargo clippy --all-targets --offline --locked -- -D warnings`、
  `cargo run --locked -p xtask --offline -- architecture` 通过（架构检查列出完整 27 个
  workspace 包，包含 P16 的 `taovm-guest-exec`）。

## 7. 未验证 / 未覆盖

- 未读取任何真实 Windows 11 ISO/ESD，未在真实镜像上验证 multi-extent 大 `install.wim`、
  WIM XML 实际大小/编码、EFI 布局与不同版本（22H2/23H2/24H2）的 XML 差异；仅用合成
  ISO/WIM 夹具验证结构规则。ESD 若 XML 被压缩或加密会被明确拒绝/降级，需后续评审。
- 未在真实 Windows 11 宿主上运行新增的 `GetFirmwareType`/`Confirm-SecureBootUEFI`/
  `Win32_Tpm` 查询；仅验证固定脚本文本与 JSON 映射。无 UEFI 主机、TPM 权限受限、
  不同 PowerShell 7/5.1 的行为需主控实测。
- 未实现 Windows 11 安装、启动、磁盘创建或任何经核验的 Windows UEFI/Secure Boot/
  TPM 2.0 组件；`preview.3` 仍只用于 Ubuntu，Windows 安装入口保持未开放。
- 未做原生窗口点击/截图/DPI/键盘验收；主控已在 790×600 私有桌面复现事实与首屏/
  抽屉问题，本轮只完成代码、纯逻辑回归与离线检查，修复后的实际窗口视觉、焦点、
  技术检查展开、授权区隐藏与建机后抽屉收起仍需主控在同一私有桌面复验。
