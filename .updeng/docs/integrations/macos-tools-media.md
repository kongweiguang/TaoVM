<!-- @author kongweiguang -->

# macOS ARM64 Tools 回环下载与实验性介质

在 Windows 11、WHPX 和 Stambha macOS ARM64 的实机记录中，附加的 QEMU xHCI 和 USB 存储设备未被来宾枚举。`diskutil list` 只看到系统盘 `/dev/disk0`，`ioreg -p IOUSB` 只看到来宾原有的 `AppleT8112USBXHCI` 和 Stela 设备。同一环境的来宾可从 `10.0.2.2` 访问宿主回环端口。临时 HTTP 验证成功下载两份文件，用 `shasum -a 256` 得到与宿主一致的摘要。Stambha 实机验收可使用下文的回环入口。实验性只读 ISO 仍可用于校验介质和启动参数。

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

## 回环下载与安装

1. 为目标机器准备并验证安装包后，正常启动这台 NAT 来宾，在来宾桌面打开终端。保持管理该虚拟机的工作台运行，并在宿主另开一个直连 PowerShell 终端，使用两份输入的绝对路径及独立取得的可信 SHA-256。

   ```powershell
   taovm-desktop --experimental-macos-tools-bootstrap `
     --tools-archive "$archive" --tools-archive-sha256 "$archiveSha256" `
     --tools-installer "$installer" --tools-installer-sha256 "$installerSha256"
   ```

   这次桌面 EXE 调用只运行下载窗口，可与已有工作台同时运行。使用无界面管理器时，也可在启动 `taovm-cli host` 时附上同一组参数。回环参数与 ISO 选项 `--experimental-macos-tools-vm` 互斥。宿主会先校验实际供下载的两份文件，再显示一行来宾命令和单独的下载令牌。
2. 把整行命令粘贴到来宾终端，按无回显提示输入下载令牌。命令在私有临时目录用 `curl -fsSL` 下载两个固定文件，禁用代理和重定向，再用 `shasum -a 256` 核对双摘要。验证通过才运行 `/bin/bash Install.command`。脚本退出时，命令会清理本次暂存的文件。
3. 安装器显示目标机器 UUID、宿主指纹、Tools 端口和权限。核对后确认安装。在工作台「互通」页点「开始首次配对」，或在 CLI host 的本地控制台执行 `mac-tools pair <机器UUID>`。按来宾提示输入这次配对码，并保持 Tools 进程运行。诊断、文件与可选的远程登录仍按已授权的能力分别验证。

**下载窗口边界**

- 服务只绑定 `127.0.0.1` 的临时端口，来宾经 NAT 地址 `10.0.2.2` 访问。HTTP 采用 300 秒的临时持有者令牌。同一宿主上的客户端或来宾若取得令牌，也能在有效期内下载，因此仅在目标来宾终端使用。
- 每次只开放 `GET /<token>/Install.command` 和 `GET /<token>/taovm-tools-macos-arm64.tar.gz`。每个文件可领取一次，中断传输也消耗该次机会。两次领取结束、到期或手动退出后，端口自动释放。独立桌面下载模式可按 Ctrl+C 提前关闭。CLI host 可用 `quit` 退出。过期或下载中断时，重新发起下载窗口获取新令牌。
- 程序仅在直连终端显示令牌，在来宾无回显读取。请使用未开启录屏或终端转录的会话。复制的命令含两份文件摘要，下载令牌、配对码和 SSH 凭据都在命令之外。Tools 配对使用独立的一次性授权流程。

## 桌面单次启动和配对（实验性 ISO）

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

现有 Reims-Go Tools 盘接线属于 `reims-ctl` 驱动。Stambha 的 ISO 封装和引导参数可用合成输入与独立 ISO 读取器验证。回环下载入口的自动验证使用合成包与本机 TCP，来宾内执行新命令、安装和配对仍需在受控实机验收。
