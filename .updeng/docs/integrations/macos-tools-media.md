<!-- @author kongweiguang -->

# macOS ARM64 Tools 实验性单次介质启动

这条入口用于离线准备和接线验证，**尚未证明 Stambha ARM 来宾能够看到新增设备**。它不代表 Tools 已安装、已配对或 MCP 已可操作来宾；真实 Finder 挂载、运行安装器、配对及通信均待实机验收。首次恢复和设置助理不使用这条路径，目标机器必须已经到达 `Ready` 并满足正常启动的所有闸门。

宿主需事先从可信来源取得 `taovm-tools-macos-arm64.tar.gz` 和 `Install.command`，以及分别可信的 SHA-256；两份输入均不得含明文令牌、密码或私钥。这里重新计算实际复制字节的摘要，但不能凭摘要证明发布者身份或判断压缩包内是否有秘密。源必须是绝对路径、非链接的普通文件，归档最大 128 MiB，安装脚本最大 1 MiB；实际文件名不影响介质内的固定名称。

## 准备机器和介质

目标机器须为已完成安装且 `Ready` 的 macOS ARM64，已启用 Tools，并且本次生效的网络
模式为 NAT。如果还在安装会话的 `SetupAssistant`，先在现有桌面控制台完成设置，等安装
卡片显示 `Ready`。如果设置完成后来宾仍在运行，先在来宾内正常关机，等待安装任务确认
旧进程已退出并完成对账。

如需为目标机器制包，先退出桌面工作台，等同一数据根的管理器锁释放，再用
`taovm-cli --data-root "$root" host` 打开该数据根。在 host 控制台输入
`mac-tools prepare <机器UUID>`，记下机器 UUID、宿主指纹和固定端口。用这些值和独立取得的可信
二进制摘要运行 `build-bootstrap.ps1`，保存输出的归档和安装脚本 SHA-256，再运行
`verify-bootstrap.ps1`。验收诊断与工作目录读写时选择 `-AllowDiagnostics -FileAccess read_write`。
确需远程登录时，再为已确认包含固定参数约束的可信二进制加上
`-AllowRemoteLogin -ConfirmMacSshGuard`。这两个选项只授权后续的远程登录请求。
[安装包说明](../../../packaging/macos/README.md)

## 桌面单次启动和配对

制包后，在 CLI host 控制台输入 `mac-tools release <机器UUID>`，再输入 `quit` 并等待进程退出。
使用原数据根和验证过的两份输入启动桌面工作台。PowerShell 示例中的变量分别指向原数据根、
目标机器 UUID、两份输入的绝对路径及其可信 SHA-256。

```powershell
taovm-desktop --data-dir "$root" `
  --experimental-macos-tools-vm "$machineId" `
  --tools-archive "$archive" --tools-archive-sha256 "$archiveSha256" `
  --tools-installer "$installer" --tools-installer-sha256 "$installerSha256"
```

五个介质参数必须全齐，只能用于打开工作台。工作台创建窗口后，由本地控制管道和「互通」页共用的
管理器在后台发起这一次启动。数据根已被工作台或 CLI host 占用时，进程会提示退出占用方后重试。
如果机器未满足启动前置条件，工作台会保留界面并显示拒绝原因。启动结果未知时，按提示完成
运行对账再重试。

1. 启动确认后，在工作台选中目标机器，点击「打开桌面」。登录来宾，在 Finder 中确认只读介质可见。
2. 回到该机「互通」页，点「开始首次配对」，从页面核对宿主指纹、端口并取得限时配对码。
   在来宾运行介质中的 `Install.command`，核对指纹和端口，确认安装器展示的权限，按提示输入
   一次性配对码。配对码仅在页面及受保护的输入提示中使用。配对过期时可重新生成，Tools 进程须保持运行。
3. 在同一个工作台打开「设置 → AI 与 MCP」，启用 AI 控制，并为要使用的 MCP 客户端填写名称、
   复制配置。从另一终端运行 `taovm-cli --data-root "$root" pair --kind mcp --client-label "$label"`，
   在设置页输入这条命令显示的码并批准。`taovm-mcp` 使用该配置的数据根和客户端名称连接桌面管理器。
   这次批准授权的是 MCP 客户端。来宾 Tools 使用上一步的独立配对。
   [本地控制接口](本地%20CLI%20与%20MCP%20控制接口.md)
4. 从 MCP 读取 `tools_status`，确认同代次连接和执行、文件能力就绪后，用 `guest_exec` 执行
   `uname` 并读取终态，再用 `file_write` 在授权的 `workspace` 写一个新文件，最后用 `file_read`
   核对内容。文件使用根内相对路径。写入超时且结果未知时，先读回再决定是否重试。需要远程登录时另行
   显式请求。[远程登录接口](macos-remote-login.md)

## CLI host 单次启动

继续使用 CLI host 时，可在已准备端点的控制台输入
`mac-tools start <机器UUID> <归档SHA256> <脚本SHA256> <包目录>`。包目录可含空格。
确认介质在来宾中可见后，输入 `mac-tools pair <机器UUID>` 开启限时配对，并在来宾安装器的
输入提示处使用该码。随后按本地控制接口启用控制并批准 MCP 客户端，再执行同样的能力核验。

准备后放弃时可输入 `mac-tools release <机器UUID>`。指纹准备失败或启动调用返回取消或错误后，
管理器会释放未接管的监听。运行确认后，已接管的监听随来宾会话管理。已保存的固定端口供下次重试使用。

也可由本地宿主启动参数显式请求一次启动（包必须已按上述机器端点制好）：

```powershell
taovm-cli host `
  --experimental-macos-tools-vm <机器UUID> `
  --tools-archive <归档绝对路径> --tools-archive-sha256 <可信SHA256> `
  --tools-installer <脚本绝对路径> --tools-installer-sha256 <可信SHA256>
```

桌面与 CLI host 都要求完整的五个参数，共用同一条介质启动流程。介质只用于本次显式请求，
后续普通启动沿用默认引导计划。MCP 客户端使用现有的本地控制操作。

## 引导计划和介质清理

正常启动先完成已有引导模板的严格校验，然后仅为这一次请求生成包含两个固定文件的 ISO 9660/Rock Ridge 镜像，追加独立 xHCI 和只读 USB 存储参数。QEMU 只接触生成的镜像文件，不接触源文件路径或宿主共享目录。ISO 内的 `Install.command` 具有只读执行权限；在来宾中如何识别、挂载和运行它必须按实际验收结果确定，不能根据宿主生成成功推断。

手动完成后，先在来宾中退出介质（如果来宾识别了它），再正常关闭虚拟机，并保持工作台或 `host` 进程运行直到关机确认。已确认进程回收后，会尝试清理本次临时镜像；下次不带这些选项启动即不再附带。`vm restart` 是同一进程内复位，不会移除本次介质。宿主崩溃、启动结果未知或清理失败可能留下 `recovery/tmp/taovm-tools-<随机ID>.iso`；不能仅凭文件存在判定 QEMU 已退出。应先按现有运行许可与进程身份流程确认回收，再由有权用户处理该明确命名的残留，不递归删除目录。

现有 Reims-Go Tools 盘接线属于 `reims-ctl` 驱动；Stambha 已安装模板禁用 SATA 且默认无 USB 控制器。新增设备是否穿过 Stambha 到 macOS、是否与固件兼容，以及真实安装器与 NAT/配对通道是否可用，均需要后续隔离实机验证。当前验证限于合成输入、Windows 独立 ISO 读取器、启动参数和受控进程夹具。
