<!-- @author kongweiguang -->

# Windows 离线分发与升级（P21pack）

本文只写当前代码已实现、有测试依据的行为。真实 release 二进制、签名、干净机器与真实
用户目录下的安装尚未验收，本文不把它们写成可用（见第 9 节）。

本阶段边界：**Windows x64 的离线打包、清单/摘要校验、用户级并排安装、回退与卸载保留
数据**。没有自动更新、增量更新、签名、MSI、注册表登记、开始菜单或服务。包内不含运行时、
固件、IPSW、虚拟磁盘、镜像或凭据。

## 1. 命令入口

宿主侧（需要在 Windows 上，且依赖已在本机 cargo 缓存里）：

| 命令 | 作用 |
|---|---|
| `cargo xtask windows-package build [--version <版本>] [--out <目录>] [--force]` | 执行 `cargo build --release --locked --offline -p taovm-desktop -p taovm-cli -p taovm-mcp`，然后用 `target/release` 里的产物打包 |
| `cargo xtask windows-package pack [--version <版本>] [--binaries <目录>] [--out <目录>] [--force]` | 只打包已有产物（默认 `target/release`） |
| `cargo xtask windows-package verify <包目录\|.zip> [--allow-unsigned]` | 校验必需文件集合、清单、摘要、旁挂摘要（归档）、注入文件与签名状态 |
| `cargo xtask windows-package help` | 打印命令面 |

默认值：版本取 xtask 的 workspace 版本（当前 `0.1.0`），`--out` 默认
`target\windows-package`，`--binaries` 默认 `target\release`。`build` 在非 Windows 主机上
直接拒绝（只声明 `x86_64-pc-windows-msvc` 一个目标）。

目标机（只需要 PowerShell，不需要 cargo、不需要管理员）：

| 脚本 | 参数 |
|---|---|
| `tools\install-user.ps1` | `[-Package <包目录\|.zip>] [-Root <安装根>] [-AllowUnsigned] [-LockTimeoutSeconds <秒>]`；`-Package` 省略时用脚本所在目录的上一级 |
| `tools\rollback-user.ps1` | `[-Root <安装根>] [-AllowUnsigned] [-LockTimeoutSeconds <秒>]` |
| `tools\uninstall-user.ps1` | `[-Root <安装根>] [-LockTimeoutSeconds <秒>]`，支持 `-WhatIf` |
| `tools\verify-package.ps1` | `-Package <包目录\|.zip>` 或 `-Installed`，`[-Root] [-AllowUnsigned] [-LockTimeoutSeconds <秒>]` |
| `packaging\windows\build-offline.ps1`（不随包分发） | `[-Out] [-Version] [-Binaries] [-Force]`，固定走 `cargo --offline run --locked -p xtask -- ...` |

进程退出码：`0` 成功；`1` 拒绝或失败（原因在最后一行 `TaoVM … 失败：<原因>` 或
`xtask: <原因>`）。

## 2. 产物

```
target\windows-package\
├── TaoVM-<版本>-windows-x64\            包目录（规范形态）
│   ├── manifest.json
│   ├── SHA256SUMS
│   ├── payload\bin\taovm-desktop.exe
│   ├── payload\bin\taovm-cli.exe
│   ├── payload\bin\taovm-mcp.exe
│   ├── payload\share\INSTALL.txt
│   └── tools\{TaoVmPackage.psm1,install-user.ps1,rollback-user.ps1,uninstall-user.ps1,verify-package.ps1}
├── TaoVM-<版本>-windows-x64.zip         与包目录逐字节对应的归档
└── TaoVM-<版本>-windows-x64.zip.sha256  归档摘要旁挂文件
```

归档是**确定性**的：条目按路径排序、全部 stored（不压缩）、时间戳固定为
1980-01-01、无目录条目、无 extra 字段。同样的输入重复打包得到相同的清单、摘要与归档
字节。包内固定 9 个文件（3 个可执行文件 + 安装说明 + 5 个脚本）。

`payload\share\INSTALL.txt` 由打包器生成，写明版本、签名状态与三条离线命令（回退命令
带 `-AllowUnsigned`，能直接跑通）；它和其它文件一样被清单覆盖。

打包先在一个暂存目录里做齐整套产物（目录 + 归档 + 旁挂摘要）并全部校验通过，再一次性
发布：旧产物先改名到同目录备份，三件新产物就位后才删备份；新产物就位失败时撤除已
就位的部分并把备份改回。因此 `--force` 重打包失败（包括归档路径被目录占用）不会
弄丢上一次的可用包。

## 3. 清单

```json
{
  "schema": 1,
  "package": {
    "id": "taovm-windows-x64",
    "version": "0.1.0",
    "target": "x86_64-pc-windows-msvc",
    "kind": "user",
    "layout": "side-by-side"
  },
  "payload": [
    { "path": "payload/bin/taovm-cli.exe", "size": 79, "sha256": "<64 位小写十六进制>" }
  ],
  "signature": {
    "status": "unsigned",
    "reason": "no-signing-certificate",
    "detail": "开发版未签名：未获得代码签名凭据授权；完整性校验不能证明发布者身份"
  }
}
```

字段语义：

| 字段 | 语义 |
|---|---|
| `schema` | 清单格式版本，当前只接受 `1` |
| `package.id` | 固定 `taovm-windows-x64`；安装器用它确认“这是 TaoVM 的 Windows 包” |
| `package.version` | 只允许字母、数字与 `.`、`-`、`+`、`_`，首字符必须是字母或数字（两侧一致，`-1`/`_x` 被拒），长度 1–32，不含 `..`；用于归档名与安装目录 |
| `package.target` | 固定 `x86_64-pc-windows-msvc` |
| `package.kind` | 固定 `user`：用户级安装，不需要管理员 |
| `package.layout` | 固定 `side-by-side`：多个构建并存，切换只改指针 |
| `payload[].path` | 正斜杠相对路径，只允许 `payload/…` 与 `tools/…`；拒绝反斜杠、盘符、控制字符、`.`/`..` 片段、片段尾空格/尾点、`< > " \| ? *` 与 Windows 保留设备名（`CON`/`PRN`/`AUX`/`NUL`/`COM1-9`/`LPT1-9`） |
| `payload` 集合 | 必须**恰好**是 9 个必需文件：3 个入口 exe、`payload/share/INSTALL.txt` 与 5 个 `tools/` 脚本；缺一个或添一个都拒绝 |
| `payload[].size` | 字节数，必须大于 0，与磁盘/归档条目一致 |
| `payload[].sha256` | 文件 SHA-256（小写十六进制） |
| `signature.status` | 当前只有 `unsigned`；其它值一律视为“无法验证”而拒绝 |

`SHA256SUMS` 只有一行：`<manifest.json 的 SHA-256>  manifest.json`。多写别的条目或写
重复条目都会被拒绝。

构建标识 = 清单 SHA-256 的前 16 个十六进制字符，用作安装目录名。

## 4. 校验规则与顺序

目录来源（`verify-package.ps1 -Package <目录>`、`Test-TaoVmPackageDirectory`、`cargo xtask windows-package verify <目录>`）：

1. `manifest.json` 与 `SHA256SUMS` 必须存在；
2. `manifest.json` 的摘要必须与 `SHA256SUMS` 记录一致（不一致即“包已被修改”）；
3. 清单可解析且字段合法（见第 3 节），`payload` 路径不重复（含仅大小写不同），且
   文件集合恰好等于 9 个必需文件（少一个报“清单缺少必需文件”，多一个报“清单含未规定的文件”）；
4. 签名状态必须是 `unsigned`，否则拒绝；未签名时缺少 `-AllowUnsigned`/`--allow-unsigned` 也拒绝；
5. 每个 `payload[]` 文件存在、大小一致、SHA-256 一致；
6. 包内不允许出现清单未记录的文件。

归档来源（`-Package <.zip>`、`Test-TaoVmArchive`、`cargo xtask windows-package verify <.zip>`）：

1. 归档的 `.sha256` 旁挂文件必须存在，记录的文件名必须与归档同名，摘要必须一致
   （**两侧都检查**：删旁挂文件、或只改 ZIP 的注释/中央目录字段而保留清单与载荷，
   Rust 与 PowerShell 都会拒绝）；
2. 逐条目读取（Rust 侧）：条目名归一化（`\` 视作分隔符）后按第 3 节的路径规则校验；
   拒绝绝对路径、盘符、目录条目、重复条目与仅大小写不同的条目；PowerShell 侧同样
   归一化并拒绝这些名字，只是允许用户重新压缩过的条目；
3. `manifest.json` 的摘要必须与归档内 `SHA256SUMS` 一致；
4. 清单字段、必需文件集合与签名状态同目录来源；
5. 每个清单文件在归档内存在、大小一致、流式算出的 SHA-256 一致；
6. 归档内不允许出现清单未记录的文件。

校验在**解包之前**完成，被篡改的内容不会写进磁盘。

已安装构建（`verify-package.ps1 -Installed`）：在安装根互斥体下读取 `state\current.json`，
校验 `packages\<构建标识>`，并要求“目录名 = 重新计算的清单摘要前缀 = 状态记录”，版本也必须
与状态记录一致；`current.json` 自身必须 `schema=1`、构建条目的 `path` 恰为
`packages\<构建标识>`（否则拒绝，不把形状相似的其它状态当成本工具的记录）；同时逐字节
核对三个启动器（`TaoVM.cmd` / `TaoVM-cli.cmd` / `TaoVM-mcp.cmd`）等于当前构建的模板。
只核构建与状态时，把 `TaoVM.cmd` 改指向另一个构建（或激活写到一半被强杀）会得到
“校验通过、却启动另一版本”的假阳性，因此启动器也是校验对象。

`cargo xtask windows-package verify` 与 PowerShell 侧对“哪些文件、大小、摘要、路径、
旁挂摘要合法”的判定一致；唯一差异是 Rust 侧只接受本工具写出的 **stored** 归档（拒绝
压缩、加密、data descriptor、Zip64），因为它是发布前的严格预检；安装脚本接受用户
自行重新压缩的归档。

## 5. 安装

`install-user.ps1`（`Install-TaoVmPackage`）依次执行：

1. 解析安装根（默认 `%LOCALAPPDATA%\Programs\TaoVM`），检查安装根与数据根互不包含；
2. 取得安装根互斥体（默认最多等 60 秒，`-LockTimeoutSeconds` 可改）；
3. 先校验来源：目录来源按第 4 节校验原目录；归档来源校验归档（含旁挂摘要与条目名）。
   来源不合法时直接失败，**不会创建安装根**（坏包首次安装不留任何目录）；
4. 创建安装根目录（`packages\`、`state\`、`.staging\`），并立即写入归属标记
   `state\events.log` 的首条 `init` 事件（已有非空日志时不写）。之后任何一步失败，
   残留目录都能被卸载识别并清除；
5. 归档来源解包到 `<安装根>\.staging\<16 位随机标识>`；目录来源逐项复制到同一暂存目录；
6. 对暂存目录做完整校验（第 4 节），并要求暂存清单摘要与第 3 步的来源校验结果一致；
7. 发布到 `packages\<构建标识>`：
   - 目录不存在 → 直接改名发布；
   - 已存在且内容一致 → 丢弃暂存，复用已安装构建；
   - 已存在但校验失败或内容不一致 → 先删除该目录，再发布暂存内容（提示“已替换受损构建”）；
8. 激活：重写三个启动器，原子替换 `state\current.json`，追加 `history.json` 与 `events.log`；
   启动器写失败/状态写失败时把启动器改回上一版（或删掉刚写的），不留下分裂状态；
9. 任何失败都清理暂存目录，当前构建保持不变；最后释放互斥体。

重复安装同一构建时不改状态、不重写激活时间，但会**核对并修复被改过的启动器**（状态
已经指向该构建、启动器却指向别的构建时，重装就是修复手段）。

安装不创建数据目录、不写注册表、不改 `PATH`、不建快捷方式、不联网。

### 5.1 并发与互斥

安装、回退、卸载、`verify-package.ps1 -Installed` 都在同一把跨进程互斥体下执行。
互斥体名字由规范化后的安装根路径派生（`Get-TaoVmRootMutexName`），优先 `Global\`，受限
会话建不了时退回 `Local\`；不同安装根互不影响。

- 两个安装同时启动时串行执行：后完成的一次成为当前构建，启动器与 `current.json` 始终
  指向同一个构建，不会出现“状态指向 A、启动器指向 B”。
- 安装进行中卸载会被互斥体拦住，不会删掉安装中的 `packages` / `state`。
- 等不到锁时默认等 60 秒后报错 `另一个 TaoVM 操作正在使用安装根…`，不继续往下做；
  `-LockTimeoutSeconds <秒>` 可改等待时间。
- 上一个持锁进程被强杀时，下一个操作会收到 abandoned 互斥体：按“已取得”处理并给出
  警告后继续，不会永久卡死。
- 启动器、`current.json` 都是“同目录临时文件 + 替换改名”写入；激活时先写启动器再写
  状态，状态写失败会把启动器改回上一版（或删掉刚写的），不留下分裂状态。

## 6. 安装根布局

```
<安装根>\
├── packages\<构建标识>\            已校验的构建（manifest.json、SHA256SUMS、payload\、tools\）
├── state\current.json             当前构建、可回退构建、激活时间
├── state\history.json             最近 200 条激活/安装/回退审计
├── state\events.log               追加式事件：<UTC> <action> <构建标识> <版本>；action 为 init/activate/install/rollback，init 行为 `<UTC> init - -`
├── TaoVM.cmd                      桌面启动器（start 分离启动）
├── TaoVM-cli.cmd                  CLI 启动器（透传退出码）
├── TaoVM-mcp.cmd                  MCP 启动器（透传退出码）
└── .staging\                      安装暂存；成功后为空
```

`current.json`：

```json
{
  "schema": 1,
  "build": {
    "buildId": "55162270845ac76f",
    "version": "0.1.0",
    "manifestSha256": "<64 位十六进制>",
    "path": "packages/55162270845ac76f"
  },
  "previous": { "buildId": "…", "version": "…", "manifestSha256": "…", "path": "packages/…" },
  "activatedAt": "2026-01-01T00:00:00Z"
}
```

`previous` 为 `null` 表示没有可回退的构建。状态文件里只记相对路径，不记本机绝对用户路径。

启动器模板（`<构建标识>` 在激活时填入）：

```bat
@echo off
rem generated by TaoVM installer; do not edit
start "" "%~dp0packages\<构建标识>\payload\bin\taovm-desktop.exe" %*
```

`%~dp0` 由 cmd 在运行时解析，因此安装根含中文或空格都不影响启动器；脚本本身是纯 ASCII。

`state\events.log` 与 `state\current.json` 合起来也是卸载时的“归属凭据”（见第 8 节）：
`events.log` 的第一条 `init` 事件在安装根刚创建时写入，因此即使首次安装或激活失败
（`current.json` 没写成），残留目录仍能被卸载识别并清除。

## 7. 回退

`rollback-user.ps1`（`Invoke-TaoVmRollback`，整个流程在安装根互斥体下）：

1. 读取 `state\current.json`；没有安装记录或 `previous` 为 `null` 时拒绝；
2. 校验当前构建（构建内容摘要 + 三个启动器是否指向它）：失败只打印警告并继续
   （回退正是恢复手段；启动器被改过时警告里会点名 `TaoVM-cli.cmd` 之类）；
3. 校验 `previous` 指向的构建：失败则**拒绝回退**，当前状态不变；未签名包的旧构建
   同样需要 `-AllowUnsigned`，缺开关时拒绝并提示带开关的命令；
4. 校验通过才激活：重写启动器（同时修复被改过的启动器）、原子替换 `current.json`
   （`previous` 变为刚才离开的构建）、追加审计记录。

回退是切换式：连续执行两次会回到原版本。回退不需要网络、不需要安装包、不需要 cargo。
安装输出、包内 `INSTALL.txt` 与 README 给出的回退命令都带 `-AllowUnsigned`，照抄即可执行。

## 8. 卸载

`uninstall-user.ps1`（`Remove-TaoVmInstallation`）只删除：

- `packages\`、`state\`、`.staging\`；
- `TaoVM.cmd`、`TaoVM-cli.cmd`、`TaoVM-mcp.cmd`。

安装根里其它内容（例如 `data\`）只列出并保留；安装根因此变空时连同空目录一起删除。

行为约定：

- 卸载同样先做“安装根与产品数据根互不包含”检查（重叠直接报错）；
- 安装根不存在 → 报告“未安装（目录不存在）”，不做任何删除（退出码 0）；
- 只有 `Test-TaoVmInstallRoot` 确认是 TaoVM 安装根才删：**不是卷根/UNC 共享根**、
  不与数据根重叠，并且下列两条之一成立：
  1. `state\current.json` 通过本工具状态校验（schema=1、构建标识与摘要前缀一致、
     `path` 必须恰好是 `packages\<构建标识>`），**并且**该构建目录里的清单带本工具
     包标识（构建确实存在且是自有的）——即使 `events.log` 被删仍可卸载，不会失去
     恢复手段；schema 不符、`path` 不指向对应构建、或构建目录不存在的目录都不会被
     这条认领；
  2. `state\events.log` 存在且每一行都符合本工具事件格式（`init`/`activate`/`install`/
     `rollback`，至少一行），并且 `packages\` 目录或 `state\current.json` 存在。
     首次安装/激活失败留下的根、以及 `current.json` 被改坏（如 schema 不符）的真实
     安装根靠这条被识别并清除（创建根时就写 `init` 事件）；
  否则报告“未删除任何内容”，不改任何文件（退出码 0）；仅有一个 `state\history.json`
  或一个同名 `packages\<16 位十六进制>` 目录不足以判定（`-Root C:\` 这类误用不会删到
  任何东西）；
- 数据根默认在安装根之外（`%LOCALAPPDATA%\TaoVM`），因此卸载**不可能**删除用户数据；
- 没有删除用户数据的参数。

## 9. 失败情形与提示

| 情形 | 退出码 | 提示关键字 |
|---|---|---|
| 未签名包未显式接受 | 1 | `未签名开发版`、`-AllowUnsigned` / `--allow-unsigned` |
| 清单被改 | 1 | `manifest.json 摘要不匹配` |
| 载荷被改 | 1 | `文件哈希不符` / `归档条目哈希不符` |
| 归档字节被改 | 1 | `归档摘要不匹配` |
| 缺少旁挂摘要（Rust 与 PowerShell 都拒绝） | 1 | `缺少摘要旁挂文件` / `缺少摘要旁挂文件` |
| 清单删掉必需组件（如回退脚本）并重写摘要 | 1 | `缺少必需文件` |
| 清单多出规定以外的文件 | 1 | `未规定的文件` |
| 包内注入文件 | 1 | `清单未记录的文件` |
| 清单列出的文件缺失 | 1 | `缺失` |
| 路径穿越或非法路径 | 1 | `非法片段` / `非法字符` / `必须以 payload/ 或 tools/ 开头` |
| 片段带尾空格/尾点或保留设备名 | 1 | `非法片段`（原因里说明 Windows 会改写 / 保留设备名） |
| 构建目录名与内容不一致 | 1 | `构建目录名与内容不一致` |
| 启动器被改指向别的构建或缺失 | 1 | `启动器 TaoVM.cmd 未指向当前构建` / `启动器缺失`（回退时只警告并重写） |
| 版本号以 `.`/`-`/`+`/`_` 开头 | 1 | `版本号必须以字母或数字开头` |
| 激活失败（`current.json` 写不成） | 1 | 失败原因；启动器已改回/删除，`init` 事件已写，卸载可清除残留 |
| 回退目标被改 | 1 | `文件哈希不符`（当前构建不变） |
| 回退/安装未带 `-AllowUnsigned` | 1 | `未签名开发版`（回退会打印带开关的完整命令） |
| 没有可回退构建 | 1 | `没有可回退的构建` |
| 重复卸载 / 非安装根 | 0 | `未删除任何内容`（目录不存在时为 `未安装`） |
| 安装根与数据根重叠 | 1 | `安装根不能位于产品数据根内` / `安装根不能包含产品数据根` |
| 另一个安装/回退/卸载占用安装根 | 1 | `正在使用安装根`（默认等 60 秒，`-LockTimeoutSeconds` 可改） |
| 打包目标已存在 | 1 | `换一个 --out 或显式加 --force` |
| `--force` 重打包中途失败 | 1 | 失败原因；旧目录/旧归档/旧旁挂摘要仍在原位且仍可校验 |
| `--force` 遇到归档路径被目录占用 | 1 | `已被占用`（不清理异物，旧包不动） |
| `--force` 指向非本工具目录 | 1 | `不是本工具生成的包目录` |
| 可执行文件不是 PE | 1 | `缺少 MZ 头` |

## 10. 实现位置

| 关注点 | 位置 |
|---|---|
| 参数、清单、摘要、归档读写与严格校验 | `xtask/src/windows_package.rs` |
| 命令分发 | `xtask/src/lib.rs` |
| 目标机校验/安装/回退/卸载 | `packaging/windows/TaoVmPackage.psm1` |
| 四个用户脚本与离线构建包装 | `packaging/windows/*.ps1` |
| 端到端检查（不随包分发） | `packaging/windows/tests/lifecycle-smoke.ps1` |

## 11. 已验证范围

本轮实际执行并通过：

- `cargo test -p xtask --offline --locked windows_package`：28 个用例（确定性、篡改、注入、
  路径穿越与 Windows 归一化片段、保留设备名、必需组件集合、旁挂摘要、版本规则与
  PowerShell 对齐、PE 头、覆盖保护与失败保留旧包/旧归档、归档路径被占用、归档形状
  与分隔符、脚本禁用能力、摘要向量）；
- `cargo test -p xtask --offline --locked`：全量 72 个用例通过；
- `cargo clippy -p xtask --all-targets --offline --locked -- -D warnings` 与
  `cargo fmt --all -- --check`；
- `cargo xtask architecture`；
- `cargo xtask windows-package pack/verify` 的实际产物与两次打包字节一致的对比；缺旁挂
  摘要的归档与 `--version -1` 在 CLI 下被拒绝；`--force` 覆盖重打后无暂存/备份残留；
- `packaging/windows/tests/lifecycle-smoke.ps1`：153 项检查，在 PowerShell 7.7 与
  Windows PowerShell 5.1 下各跑一遍通过；安装根路径包含中文与空格；覆盖从归档安装、
  重复安装、篡改拒绝、缺件/缺组件/多文件拒绝、Windows 归一化路径与保留设备名拒绝、
  版本号以符号开头拒绝、归档穿越条目拒绝且不写文件、旁挂摘要不匹配拒绝、并排安装、
  回退（含未带开关拒绝）、受损构建自愈与拒绝回退、**启动器被改指向别的构建时校验失败、
  重装修复启动器、回退重写启动器并先警告**、**坏包首次安装不创建安装根、激活写状态
  失败后的残留（init 事件）可被卸载清除、缺 events.log 但状态合法仍可卸载**、互斥体
  占用超时、abandoned 互斥体接管、两个安装并发后状态与启动器一致、非安装根卸载不删、
  卷根不识别、指向数据根被拒、**伪造 current.json（schema=99 / path 非法 / 构建缺失）
  的非 TaoVM 目录不被认领也不被删、schema 损坏的真实安装根退回 events.log 仍可卸载**、
  `-WhatIf` 预览、卸载保留 `data\`、重复卸载幂等。

未验证（不得当成可用）：真实 release 二进制的打包与启动、`build` 的编译段、签名与发布者
身份、干净机器与真实用户目录安装、安装后 GUI 运行、SmartScreen/企业执行策略行为、
“写入过程中被强杀”的崩溃恢复（只验证了被强杀后留下的 abandoned 互斥体可被接管）；
PowerShell 冒烟未接入 `cargo xtask ci`（需要在 CI 里先生成一份包）。详见
[设计文档第 9 节](../design/P21pack-Windows离线分发与可逆升级.md)。
