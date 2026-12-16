<!-- @author kongweiguang -->

# macOS Tools 与远程登录对接（P12 / P14 / P16）

本接口使用已配对 MCP 客户端、同一工作台控制通道与已认证的 TaoVM Tools 会话。
命令和来宾文件操作不以 SSH 为前提。此处描述代码与隔离仿真结果；真实 macOS
来宾、Tools 投递、launchd、系统授权、NAT 和真实 SSH 登录仍需实机验收。

## 前置条件

1. 在运行中的目标机器启用 Tools；宿主已确认本次运行代次。用户按
   [配对契约](guest-tools-pairing.md) 完成来宾 Tools 首次配对；续接按既有规则
   由本机用户批准。MCP 客户端还须单独按
   [本地控制接口](本地%20CLI%20与%20MCP%20控制接口.md)配对并获得授权。
2. macOS 包的构建和安装见 [macOS 安装说明](../../../packaging/macos/README.md)；
   [单次只读介质流程](macos-tools-media.md)可在同一宿主管理器内准备端点并
   投递实验性介质，由用户在来宾运行安装器。来宾识别、挂载及完整投递尚未
   实机验收，不能把宿主生成介质描述为已完成安装。
3. 以 `agent-config.example.json` 为基础，填写目标机器 UUID 和互通页给出的来宾
   端点；NAT 使用 `stambha_nat` 与固定的 `10.0.2.2` 别名，端口取该机器的固定
   端口。示例没有开启执行或文件面。用户需要时在同一份来宾配置中增加：

   ```json
   "exec": {
     "allowed_programs": ["uname", "sw_vers", "nc", "systemsetup", "launchctl"]
   },
   "files": {
     "roots": [{"id": "workspace", "path": "<来宾内已存在的授权目录>", "access": "read_write"}]
   }
   ```

   这只是配置片段，须与示例的 `peer`、`machine_uuid`、`store`、`transfer` 等
   字段放在同一个 JSON 对象里；目录占位符由用户替换。单次首启包由制包选项
   生成对应配置，启用远程登录需同时显式确认可信二进制包含 macSSH 参数约束。
   只需读取时改为
   `read_only`，不需要文件面时可省略 `files`。不要把密码、配对码或密钥写入
   配置。首次交互式配对和后续后台入口必须使用包含这些能力的配置；协商交集
   不含 `guest_exec` 或 `guest_files` 时对应功能不可用。

4. 启动普通用户 Tools 并确认 `tools_status` 的执行/文件面已连接。通用
   `guest_exec` 仍受宿主按来宾家族的只读诊断允许列表与来宾允许列表共同约束；
   `file_*` 只接受上述授权根的标识和根内相对路径，写入需要 `read_write`。

## MCP 操作

四个操作均只接受 `vm_id`；开启和关闭可另外传入 `persistence`，取值
`persistent`（默认）或 `temporary`。均不接受命令、密码或任意 host/port。

| 操作 | 行为 |
|---|---|
| `remote_login_status` | 用 Tools 查询 macOS 版本、能力和来宾回环 22 端口的 SSH 应答及系统开关；不依赖 SSH 已开启。 |
| `remote_login_enable` | 先观察再按请求开启；请求临时开启时，持久开关已开启或不可确认会返回冲突或未知，不当作成功。 |
| `remote_login_verify` | Tools 状态查询受阻或结果未知时原样返回；否则只探测连接区域已保存且来源确认的目标端点，读取 SSH 首行。 |
| `remote_login_disable` | 按固定系统命令处理受管服务；回环未应答不足以证明其他 SSH 监听已关闭。 |

`accepted` 代表请求是否受理，`completed` 代表本次编排是否结束，`changed` 为
`true`/`false`/`null`（证据不足时未知）。`service_running=true` 表示来宾回环
得到 SSH 首行；回环连接被拒不排除其他地址或端口仍有监听，此时返回 `null`
及 `loopback_refused` 或 `loopback_refused_global_unknown`，不会报告全局关闭。
`managed_stop_unverified` 也只说明受管命令完成和回环未应答。`persistence=unknown` 表示不能判断重启后的行为，
不得从调用参数推断。`ssh_probe.ssh_answered=true` 只证明宿主目标端点返回了
SSH 标识；`ssh_connected=null` 表示认证连接未知，首行应答不会将它置真或置假。
认证、主机指纹及实际登录仍须用户
在自己的 SSH 客户端完成和核对。

探测超时、无 SSH 标识、其他错误、缺少程序、撤销或用户接管都不能转换为成功。
如果系统命令明确拒绝普通用户权限，`needs_authorization` 返回一条由用户本人在
来宾完成的操作；TaoVM 不调用 sudo、不代填授权、不读取或保存密码。系统开关
不可读时可能只报告已运行或已停止、持久性未知，不会把未知当作所请求的设置。
已提交后连接中断、取消、接管或复测失败时返回 `outcome_unknown`、
`accepted=true`、`changed=null`；若控制服务已经停止等待则返回
`REMOTE_LOGIN_OUTCOME_UNKNOWN`。恢复控制后先重新查询，再决定是否重试。
临时模式使用固定 launchctl 操作；不同 macOS 版本的行为尚未实测。

命令经已认证 Tools 的既有执行队列、归属、审计和取消机制；每条提交均与控制
入口、客户端撤销和用户接管线性化，等待来宾结果时不持有全局策略锁。已经发送
到来宾的启动动作可能先于取消执行，撤销不能撤回已经发生的系统修改；这种在途
结果必须视为未知，而不是保证“撤销反馈后绝无副作用”。macOS
Tools 对 `nc`、`systemsetup`、`launchctl` 还限制固定参数、一次性执行与空环境/
工作目录，不允许借这些程序探测其他地址或执行任意子命令。

发现目录不能从 `guest_exec` 已连接推断各固定程序获得授权，因此四项远程登录
工具的 `available_now` 保守为 false，`reason_code` 表示执行面未就绪或程序许可
尚未核实；客户端仍可调用具体工具获取精确阻断。当前没有可复用的特权系统组件：
普通账户遭系统拒绝时，用户需本人完成对应操作，后续不同方向仍可能再次需要
系统授权；不能将一次手动操作描述为已授予 TaoVM 持久特权。

## 实机最短验证顺序

用户将包送入来宾并完成上面的配置、双重配对和能力协商后，在受信 MCP 客户端
依次调用 `remote_login_status`、`guest_exec`（例如 `uname`）、`file_list` 和
`file_read`。如确需远程登录，再调用 `remote_login_enable`，按实际拒绝返回的
指引由用户自行授权。为验证宿主端点，用户先在连接区域保存目标 VM 的 NAT
回环转发或自行确认的来宾地址，再调用 `remote_login_verify`；如需验证登录，
用户在独立 SSH 客户端核对指纹并自行登录。最后调用 `remote_login_disable`，
再执行一次状态、受限命令和授权文件读取，检查 Tools 仍连接。任何一步失败均
记录实际原因，不把模拟测试或首行应答记为实机登录成功。
