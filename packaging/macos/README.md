<!-- @author kongweiguang -->

# TaoVM Tools macOS 用户安装包（P12h）

本目录只准备**普通用户**安装包的构建与安装脚本、一个用户级 LaunchAgent
模板与一份非秘密示例配置。它不包含安装介质、不自动安装，也没有在真实 macOS
来宾上运行过；后台入口本身未在真实 launchd 会话验证。

## 文件

| 文件 | 作用 |
|---|---|
| `build-user-package.sh` | 在 macOS 构建主机上编译 `taovm-tools` 与 Swift `taovm-apps-helper`，并打包成 `TaoVM-Tools-<版本>-aarch64-apple-darwin.tar.gz`；只打包，不安装 |
| `install-user.sh` | 由用户解包后手动运行；安装到 `~/Library/Application Support/TaoVM/Tools`，不需要 sudo |
| `com.taovm.tools.plist` | 用户级 LaunchAgent 模板；`install-user.sh --launch-at-login --agent-config <文件>` 时写入 `~/Library/LaunchAgents`，由用户自己 `launchctl bootstrap` |
| `agent-config.example.json` | 后台入口配置示例；**只有非秘密字段**，`__TAOVM_HOME__` 由安装脚本替换为 `$HOME` |

## 使用

```bash
# 构建主机：macOS（arm64），已安装 Rust 1.95 与 aarch64-apple-darwin target
./packaging/macos/build-user-package.sh --out ~/Desktop/taovm-pkg

# 来宾机：用户解包后自行执行
tar -xzf TaoVM-Tools-0.1.0-aarch64-apple-darwin.tar.gz -C ~/Downloads/taovm-tools
~/Downloads/taovm-tools/install-user.sh            # 只安装二进制
~/Downloads/taovm-tools/install-user.sh --launch-at-login \
    --agent-config ~/Downloads/taovm-tools/agent-config.example.json
```

首次配对必须在终端里完成：

```bash
"$HOME/Library/Application Support/TaoVM/Tools/bin/taovm-tools" < tools-config.json
# 应用助手/受控中继模式（与 tools 同目录的 taovm-apps-helper）：
"$HOME/Library/Application Support/TaoVM/Tools/bin/taovm-tools" --apps < tools-config.json
```

配置从 stdin 读取且**不含任何秘密**；一次性配对码由工具直接从控制终端无回显
读取。宿主互通页显示配对码与宿主指纹，用户核对后输入。`--apps` 只是在同一
已认证会话上启用应用助手中继：配置里的文本/共享/命令数据面仍共用这条连接，
不会另开会话把其他数据面踢下线。配对成功时工具会把
运行凭据写入平台安全存储（macOS 登录 Keychain；本构建未在真实 Mac 验证），
这是后台入口**唯一**可用的连接凭据来源。

## LaunchAgent 现在做什么（未验证）

- `--agent` 从 launchd 的 `StandardInPath` 读取**非秘密**配置，不会读取配对码，
  也不会创建身份或重置状态。
- 宿主侧回环端口按机器固定（首次开始配对时选取并写入本机状态）；重启不会
  换端口，端口被其他进程占用时宿主明确阻断并要求显式“重置通道端口”，不随机
  改绑、也不信任占用者。
- 它只使用已持久化的运行凭据，且该凭据绑定本机身份、宿主身份、配对标识与
  宿主当前运行代次。宿主受控重启（新代次）后，已配对设备发起**续接请求**，
  但宿主不会自动签发：用户必须在互通页看清设备（完整 UUID/指纹）与 6 位单次
  会话确认码后选择“允许接入”。确认码只在发起请求的来宾进程内存与该进程的
  交互终端（后台代理通常没有，因而不会显示）与宿主界面中出现，**不写文件、
  不进事件或日志**；长期身份密钥本身不足以自动接入，TaoVM 也不保证区分同一
  来宾用户下的所有进程。批准绑定当前活跃会话，连接断开/超时/拒绝即释放；
  同一台来宾的另一个实例会被 `refresh_conflict` 挡住，不能覆盖批准。
- 没有可用凭据时输出 `agent_pairing_required`；快速重试预算用完后进入慢等待
  （`agent_waiting_for_host`），不会静默永久退出也不忙轮询；等待批准时输出
  `agent_awaiting_approval`（不含确认码）并在同一活跃连接上按退避持续轮询
  （默认 5 秒、最大 10 秒，严格小于 60 秒批准有效期），没有硬超时退出。
  用户拒绝时输出 `agent_refresh_rejected` 并停止，不重新请求。短时断线、剪贴板
  被占用等瞬时故障不会删除凭据；模板使用 `KeepAlive=false`，进程只在终局状态
  或用户停止时退出。
- 连接成功后会接入现有文本互通数据面（`transfer.text_sync`），未就绪时只报告
  blocker（例如锁定、未授权、能力缺失），不会声称剪贴板可用。
- 稳定地址是前置条件：配置里的 `peer` 必须是宿主可复现的来宾可见地址
  （例如已由 P10d 提供的 `10.0.2.2:<固定端口>` 转发）。宿主每次运行随机取端口
  且没有固定转发时，后台入口无法自动找回端点；本仓库没有实现端点发现。

## 未验证

- 真实 Mac 来宾上的 launchd 加载、日志路径、Keychain 首次访问授权对话框、
  TCC/Accessibility、系统锁屏状态与真实剪贴板读写。
- 后台入口在真实 macOS 来宾上从配对到跨重启恢复的完整链路。
- 示例配置里的 `10.0.2.2` 转发是否真的可达宿主回环端口。

## 不在本目录范围

- 公证、签名、`.pkg` 安装器（需要 root 与 Apple 开发者凭据，属于发布阶段）。
- 任何密钥、配对码或用户数据的打包。
- Linux / Windows 来宾的安装包。
