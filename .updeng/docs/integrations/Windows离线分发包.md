<!-- @author kongweiguang -->

# Windows 离线分发包接入说明（P21pack）

本文面向**使用离线包的人**（主控验收、离线试验、后续签名与更新实现），只靠本文即可
完成校验、安装、回退与卸载，不需要读内部代码。行为细节以
[Windows 离线分发与升级](../business/Windows离线分发与升级.md)为准。

## 1. 双方职责

| 角色 | 负责 |
|---|---|
| 打包方（有 cargo 与仓库的 Windows 主机） | 构建、生成清单与摘要、产出确定性归档与旁挂摘要；不安装、不发布 |
| 使用方（目标机，只需要 PowerShell） | 校验后安装到当前用户、必要时回退、卸载；不修改包内文件 |
| 后续签名/更新实现 | 真正验证 Authenticode 链与时间戳、检查新版本；不得把 `unsigned` 改成 `signed` 了事 |

## 2. 前置条件

- Windows x64；PowerShell 5.1 或 7.x（两者都已实测）。
- 打包方额外需要：Rust 1.95 工具链、`cargo`、**已在本机缓存**的全部依赖（打包固定
  `--locked --offline`）。
- 目标机：不需要管理员权限、不需要网络、不需要 cargo。
- 不需要预先创建任何目录；安装根由脚本创建。

## 3. 产物与命名

```
TaoVM-<版本>-windows-x64\                 包目录（可直接安装）
TaoVM-<版本>-windows-x64.zip              归档（推荐分发形态）
TaoVM-<版本>-windows-x64.zip.sha256       归档摘要（必须与 .zip 一起复制）
```

`<版本>` 只含字母、数字与 `.`、`-`、`+`、`_`，首字符必须是字母或数字（两侧一致，
`-1`、`_x` 这种会被直接拒绝），例如 `0.1.0`、`0.1.1-beta.2`。

包内固定 9 个文件：

| 路径 | 说明 |
|---|---|
| `manifest.json` | 清单（第 4 节） |
| `SHA256SUMS` | 清单摘要，只有一行 |
| `payload/bin/taovm-desktop.exe` | 桌面程序 |
| `payload/bin/taovm-cli.exe` | 命令行入口 |
| `payload/bin/taovm-mcp.exe` | MCP 入口 |
| `payload/share/INSTALL.txt` | 包内安装说明（版本、签名状态、三条命令） |
| `tools/TaoVmPackage.psm1` | 安装模块 |
| `tools/install-user.ps1`、`rollback-user.ps1`、`uninstall-user.ps1`、`verify-package.ps1` | 四个入口脚本 |

包内**不含**运行时、固件、IPSW、虚拟磁盘、镜像、配置、凭据或日志。

除 `manifest.json` 与 `SHA256SUMS` 外，上面 9 个文件是固定集合：清单必须恰好列出它们，
少一个（如删掉 `tools/rollback-user.ps1` 再重写清单与摘要）或多一个未规定的文件，
两侧校验器都拒绝。

## 4. 清单与摘要

`manifest.json`（示例；摘要为占位）：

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
    {
      "path": "payload/bin/taovm-cli.exe",
      "size": 12345678,
      "sha256": "<64 位小写十六进制>"
    }
  ],
  "signature": {
    "status": "unsigned",
    "reason": "no-signing-certificate",
    "detail": "开发版未签名：未获得代码签名凭据授权；完整性校验不能证明发布者身份"
  }
}
```

- `payload` 覆盖除 `manifest.json` 与 `SHA256SUMS` 之外的所有文件，按路径排序，且必须恰好是第 3 节列出的 9 个文件。
- 路径是正斜杠相对路径，只允许 `payload/…` 与 `tools/…`；拒绝反斜杠、盘符、控制字符、`.`/`..` 片段、片段尾空格/尾点（Windows 会静默改写）与保留设备名（`CON`/`NUL`/`COM1` 等）。
- `SHA256SUMS` 内容：`<manifest.json 的 SHA-256>  manifest.json`（两个空格）。
- 构建标识 = 清单摘要前 16 个十六进制字符，例如 `55162270845ac76f`；安装目录用它命名。
- 归档旁挂文件内容：`<归档的 SHA-256>  <归档文件名>`；Rust 与 PowerShell 两侧校验归档时都要求它存在且匹配。

`signature.status` 当前只可能是 `unsigned`。看到其它值请拒绝：本工具没有验证签名链的
能力。

## 5. 使用方流程（按顺序）

### 5.1 校验归档

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify-package.ps1 `
    -Package .\TaoVM-0.1.0-windows-x64.zip -AllowUnsigned
```

成功输出（关键行）：

```
TaoVM 离线包校验通过
  版本      0.1.0
  构建      55162270845ac76f
  清单摘要  55162270845ac76f…
  签名状态  unsigned（未签名开发版）
注意：校验通过只说明内容与清单一致，不证明发布者身份。
```

失败退出码为 `1`，最后一行是 `TaoVM 校验失败：<原因>`。常见原因见第 8 节。

用 Rust 侧交叉校验（有工具链时；同样要求旁挂摘要，且只接受不压缩条目）：

```powershell
cargo xtask windows-package verify .\TaoVM-0.1.0-windows-x64.zip --allow-unsigned
```

失败退出码为 `1`，输出以 `xtask: ` 开头的原因。

### 5.2 安装

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\install-user.ps1 `
    -Package .\TaoVM-0.1.0-windows-x64.zip -AllowUnsigned
```

- 默认安装到 `%LOCALAPPDATA%\Programs\TaoVM`；`-Root <目录>` 可改（安装根与产品数据根
  `%LOCALAPPDATA%\TaoVM` 不能互相包含，否则拒绝）。
- 从解包目录直接运行时 `-Package` 可省略（默认取脚本所在目录的上一级）。
- 成功输出包含安装根、构建标识、启动器路径、签名状态与用户数据位置；退出码 `0`。
- 重复安装同一构建不会重复发布，也不会改变激活时间。
- 失败退出码 `1`，最后一行 `TaoVM 安装失败：<原因>`；暂存目录会被清理，当前构建不变。
- 来源校验在创建安装根之前完成：坏包首次安装不会留下任何目录。安装根一旦创建就会
  写一条 `init` 事件，之后任何一步失败（包括 `current.json` 写入失败）留下的目录都能被
  `uninstall-user.ps1` 识别并清除。
- 重装同一构建不改状态/激活时间，但会核对并修复被改过的启动器。
- 安装、回退、卸载、`verify-package.ps1 -Installed` 共用一把按安装根命名的跨进程互斥体：
  并发安装会串行，不会出现“状态指向 A、启动器指向 B”；等不到锁默认 60 秒后失败，
  `-LockTimeoutSeconds <秒>` 可改；持锁进程被强杀后下一个操作会接管并警告。

### 5.3 运行

安装根下的启动器：

| 启动器 | 说明 |
|---|---|
| `TaoVM.cmd` | 启动桌面程序（`start` 分离，不占住控制台） |
| `TaoVM-cli.cmd` | 调用 `taovm-cli.exe` 并透传退出码 |
| `TaoVM-mcp.cmd` | 调用 `taovm-mcp.exe` 并透传退出码 |

启动器用 `%~dp0` 定位自身目录，因此安装根可以整体搬动（搬动后首次激活/回退会重写启动器）。

### 5.4 回退

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\rollback-user.ps1 -AllowUnsigned
```

- 只切到 `state\current.json` 里的 `previous`，并在切换前重新校验那份旧构建。
- 未签名包必须带 `-AllowUnsigned`（安装输出、`INSTALL.txt` 与 README 给出的命令都已带上）；
  缺失时拒绝并打印带开关的完整命令。
- 旧构建校验失败 → 拒绝，当前构建不变（退出码 `1`）。
- 当前构建被改过 → 打印警告后仍可回退。
- 连续执行两次会回到原版本。

### 5.5 卸载（保留数据）

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\uninstall-user.ps1
```

- 只删 `packages\`、`state\`、`.staging\` 与三个启动器；其它内容只列出并保留。
- 先检查安装根与数据根互不包含；再确认是 TaoVM 安装根：`state\current.json` 的
  `schema=1`、构建条目合法（`buildId` 与摘要前缀一致、`path=packages\<buildId>`）、且该
  构建目录里确实有带本工具包标识的清单（即使 `events.log` 被删）；或 `state\events.log`
  每行符合本工具事件格式（含 `init`，至少一行）且 `packages\` 目录或 `state\current.json`
  存在。盘符根与普通目录下恰巧同名的 `state\` / `packages\` 不会被删（`schema=99`、
  `path` 不指向对应构建或构建缺失的伪造状态也不会被认领）；首次安装/激活失败留下的
  残留根、以及 `current.json` 被改坏的真实安装根可被清除。
- 用户数据在 `%LOCALAPPDATA%\TaoVM`，与安装根互不包含，不会被删除。
- 没有“同时删除数据”的参数；需要清数据时由使用者自己确认后处理。
- 重复卸载或指向非安装根：退出码 `0`，输出 `未删除任何内容：… 不是 TaoVM 安装根（…）`，
  目录不存在时输出 `未安装（目录不存在）`。

## 6. 状态文件（只读核对用）

| 文件 | 内容 |
|---|---|
| `state\current.json` | `schema`、`build`（`buildId`/`version`/`manifestSha256`/`path`）、`previous`（同结构或 `null`）、`activatedAt` |
| `state\history.json` | 最近 200 条 `{sequence, action, buildId, version, at}`，`action` 为 `activate`/`install`/`rollback` |
| `state\events.log` | 每行 `<UTC> <action> <构建标识> <版本>`；`action` 为 `init`/`activate`/`install`/`rollback`，首条通常是 `<UTC> init - -` |

字段约束：`schema` 必须为 `1`；`buildId` 必须是 16 位小写十六进制且等于 `manifestSha256`
的前缀；`path` 必须恰为 `packages\<buildId>`（两处格式不符都会被 `verify -Installed`、
回退等入口拒绝）。状态文件用“临时文件 + 替换改名”发布，不会出现半截 JSON。

## 7. 校验一处构建是否仍然完好

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify-package.ps1 -Installed -AllowUnsigned
```

它会重新计算清单摘要，并要求“目录名 = 摘要前缀 = 状态记录”、版本一致，`current.json`
的 `schema=1` 且 `path` 指向该构建，还逐字节核对三个启动器（`TaoVM.cmd`/`TaoVM-cli.cmd`/
`TaoVM-mcp.cmd`）确实指向当前构建。被改动过的构建、状态或启动器会在这里失败；启动器
被改可用重装同一构建或回退修复，被改过的旧构建不会被回退启用。

## 8. 失败分支对照

| 现象 | 原因 | 处置 |
|---|---|---|
| `包为未签名开发版…加 -AllowUnsigned 重试` | 未显式接受未签名包 | 确认来源可信后加开关；不要在没有来源确认时加 |
| `manifest.json 摘要不匹配` | 清单被改，或 `SHA256SUMS` 与清单不是同一次生成 | 重新获取包 |
| `文件哈希不符` / `归档条目哈希不符` | 载荷被改或复制损坏 | 重新获取包；不要手工改清单 |
| `归档摘要不匹配` | 归档被改，或旁挂文件来自另一个包 | 重新获取 `.zip` 与 `.sha256` 两份 |
| `归档缺少摘要旁挂文件` | 只复制了 `.zip` | 一并复制 `.sha256` |
| `清单缺少必需文件` | 包缺了 9 个必需文件之一（如回退脚本），或清单被改成少列 | 拒绝该包；重新获取完整包 |
| `清单含未规定的文件` | 清单里多出规定以外的文件 | 拒绝该包；重新获取官方包 |
| `清单未记录的文件` | 包内被注入文件，或清单过期 | 重新获取包 |
| `清单列出的文件缺失` | 包不完整 | 重新获取包 |
| `非法片段` / `非法字符` / `必须以 payload/ 或 tools/ 开头` | 清单或归档条目名试图跳出包根，或带尾空格/尾点、保留设备名、Windows 不允许的字符 | 拒绝该包 |
| `构建目录名与内容不一致` | 安装区被手工搬动或替换 | 重新安装该版本 |
| `启动器 TaoVM.cmd 未指向当前构建` / `启动器缺失` | 启动器被改成指向另一构建，或激活写到一半被中断 | 重装同一构建或回退会重写启动器；`verify -Installed` 随后应通过 |
| `版本号必须以字母或数字开头` | 版本号以 `.`/`-`/`+`/`_` 开头（两侧都拒） | 改用正常版本号重新打包 |
| `没有可回退的构建` | 当前安装是第一个构建 | 安装需要回退的旧版本后再回退 |
| `正在使用安装根` | 另一个安装/回退/卸载已占用互斥体超过等待时间 | 等对方结束重试，或用 `-LockTimeoutSeconds` 调大 |
| `安装根不能位于产品数据根内` / `安装根不能包含产品数据根` | `-Root` 与数据根重叠 | 换一个安装根 |
| `未删除任何内容`（卸载） | 目录不是已确认的 TaoVM 安装根（卷根、无事件日志/安装状态等） | 无需处理；确认 `-Root` 是否指对 |

## 9. 离线试验（主控最小步骤）

```powershell
# 1) 有工具链的机器：打包到指定目录（不覆盖已有产物）
cargo xtask windows-package build --out D:\taovm-pkg

# 2) 校验 + 记录摘要（进入验收记录的是摘要，不是绝对路径；归档需旁挂 .sha256）
cargo xtask windows-package verify D:\taovm-pkg\TaoVM-0.1.0-windows-x64.zip --allow-unsigned

# 3) 复制 .zip 与 .zip.sha256 到目标机，解包
Expand-Archive D:\taovm-pkg\TaoVM-0.1.0-windows-x64.zip -DestinationPath D:\taovm-unpacked
# 4) 校验 → 安装 → 运行 → 回退演练 → 卸载（保留数据）
```

第 4 步的四条命令见 5.1、5.2、5.4、5.5。演练结束时应确认：
`%LOCALAPPDATA%\Programs\TaoVM\packages\` 下同时存在两个构建、回退后启动器指向旧构建、
卸载后 `%LOCALAPPDATA%\TaoVM`（若已由产品创建）与安装根内的 `data\` 都还在。

## 10. 已验证与待确认

已验证（PowerShell 7.7 与 5.1 各一遍、共 153 项检查，安装根含中文与空格，全部在系统临时
目录内）：包与归档校验、未签名拦截、必需组件缺失/多余文件拒绝、Windows 归一化路径
与保留设备名拒绝、版本号以符号开头拒绝、归档穿越条目拒绝且不写文件、缺旁挂摘要/摘要
不匹配拒绝、从归档/目录安装、重复安装幂等、篡改与缺件拒绝、并排安装、回退（含未带
`-AllowUnsigned` 拒绝）、启动器被改时校验失败与重装/回退修复、坏包首次安装不创建根、
激活失败残留可卸载、缺 `events.log` 仍可卸载、受损构建自愈、拒绝回退到被改构建、互斥体
占用超时、abandoned 互斥体接管、两个安装并发后状态与启动器一致、非安装根与卷根不删、
指向数据根被拒、`schema=99`/`path` 非法/构建缺失的伪造 `current.json` 目录不被认领也不
被删、`schema` 损坏的真实安装根退回 `events.log` 仍可卸载、`-WhatIf` 预览、卸载保留
`data\`、重复卸载幂等。

待确认（不要据此宣称可用）：

- 真实 release 二进制与 `windows-package build` 的编译段（本轮禁止完整 release 构建）；
- 签名与发布者身份（完全未实现，只有 `unsigned` 声明）；
- 干净 Windows 机器、真实用户目录、杀毒/SmartScreen、企业执行策略；
- 安装后的 GUI 实际运行（本轮禁止运行 GUI）；
- 写入/发布瞬时被强杀的崩溃恢复（只验证了 abandoned 互斥体接管与失败回退）；
- PowerShell 冒烟未接入 `cargo xtask ci`（需先生成包）。
