<!-- @author kongweiguang -->

# TaoVM Tools macOS 用户安装包（P12e 准备物）

本目录只准备**普通用户**安装包的构建与安装脚本，以及一个用户级 LaunchAgent
模板。它不包含安装介质、不自动安装，也没有在真实 macOS 来宾上运行过。

## 文件

| 文件 | 作用 |
|---|---|
| `build-user-package.sh` | 在 macOS 构建主机上编译 `taovm-tools` 并打包成 `TaoVM-Tools-<版本>-aarch64-apple-darwin.tar.gz`；只打包，不安装 |
| `install-user.sh` | 由用户解包后手动运行；安装到 `~/Library/Application Support/TaoVM/Tools`，不需要 sudo |
| `com.taovm.tools.plist` | 用户级 LaunchAgent 模板；`install-user.sh --launch-at-login` 时写入 `~/Library/LaunchAgents`，由用户自己 `launchctl bootstrap` |

## 使用

```bash
# 构建主机：macOS（arm64），已安装 Rust 1.95 与 aarch64-apple-darwin target
./packaging/macos/build-user-package.sh --out ~/Desktop/taovm-pkg

# 来宾机：用户解包后自行执行
tar -xzf TaoVM-Tools-0.1.0-aarch64-apple-darwin.tar.gz -C ~/Downloads/taovm-tools
~/Downloads/taovm-tools/install-user.sh            # 安装二进制
~/Downloads/taovm-tools/install-user.sh --launch-at-login   # 同时写入 LaunchAgent
```

安装后，配对在终端里完成：

```bash
"$HOME/Library/Application Support/TaoVM/Tools/bin/taovm-tools" < tools-config.json
```

配置从 stdin 读取且**不含任何秘密**；一次性配对码由工具直接从控制终端无回显
读取。宿主互通页显示配对码与宿主指纹，用户核对后输入。

## LaunchAgent 的现状（未验证）

- 本版本的 `--agent` 入口只输出一条 `agent_unavailable`（原因
  `protected_input_required`）后正常退出：launchd 没有控制终端，本轮也没有实现
  来宾用户会话内的受保护输入界面。
- 因此后台代理**不能**代替用户完成配对；安装包默认不写 LaunchAgent。
- 需要真实 Mac 来宾才能验证 launchd 加载、日志路径、TCC/Accessibility 与
  Keychain 访问；这些在 Windows 上无法验证，见交付说明的未覆盖项。

## 不在本目录范围

- 公证、签名、`.pkg` 安装器（需要 root 与 Apple 开发者凭据，属于发布阶段）。
- 任何密钥、配置、配对码或用户数据的打包。
- Linux / Windows 来宾的安装包。
