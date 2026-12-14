TaoVM Tools Linux x86_64 只读介质
================================

本介质只包含 Linux x86_64 的 TaoVM Tools、两份不含秘密的配置示例、本说明、
manifest.json 与 SHA256SUMS。介质本身按只读挂载；不含任何密钥、配对码、运行秘密、
用户数据或主机绝对路径。离线校验只证明内容与校验清单一致，不代表发布者身份。

文件
----
  taovm-tools                     Linux x86_64 来宾工具（交互式终端配对）
  tools-config.example.json       首次配对 + 只读诊断命令示例（exec 允许列表）
  transfer-config.example.json    显式共享目录/文件计划示例（路径需按机器修改）
  README.txt                      本说明
  manifest.json                   固定文件集合、版本、目标平台、运行时依赖与逐文件 SHA-256
  SHA256SUMS                      可直接用 sha256sum -c 校验的摘要清单

离线校验
--------
把 ISO 与同名 .iso.sha256 旁挂文件放在同一目录后，在宿主仓库执行：
  cargo run --locked --offline -j 2 -p xtask -- linux-media verify <路径>
ISO 以只读方式挂载后，在来宾终端也可执行：
  sha256sum -c SHA256SUMS

定位挂载点与运行前准备
----------------------
卷标固定为 TAOVM_TOOLS，但 Ubuntu 实际挂载点不固定，不要假设 /media/taovm-tools。
可用只读命令确认实际挂载点，例如：
  lsblk -o NAME,LABEL,MOUNTPOINT
随后设置 MOUNT 为该 ISO 的挂载目录。介质可能以 noexec 挂载，因此不要直接执行
挂载点内文件；复制工具到当前用户的私有可写目录：
  umask 077
  install -d -m 0700 /var/tmp/taovm-tools /var/tmp/taovm-tools/bin
  install -m 0700 "$MOUNT/taovm-tools" /var/tmp/taovm-tools/bin/taovm-tools
（taovm-tools 只接受无参数或 --agent；不要把 --help 或秘密放进命令行，实际配对用下方命令。）

准备一次性配对
--------------
1. 为本用户创建私有目录并确认所有者与权限（不要使用其他用户的预建目录）：
     umask 077
     install -d -m 0700 /var/tmp/taovm-tools
     install -d -m 0700 /var/tmp/taovm-tools/staging
     install -d -m 0700 /var/tmp/taovm-tools/source
     install -d -m 0700 /var/tmp/taovm-tools/download
     stat -c '%u %a %n' /var/tmp/taovm-tools /var/tmp/taovm-tools/staging \
       /var/tmp/taovm-tools/source /var/tmp/taovm-tools/download
   每行第一个字段应为 `id -u`，权限应为 700。若目录已存在但不属于当前用户或权限
   不是 700，不要继续使用该路径；改选当前用户的私有目录并同步修改配置里的三个根。
   TaoVM Tools 在 Linux 上还会检查关键祖先：除 root 所有的粘滞目录（如 /tmp、
   /var/tmp）外不得组/其他用户可写；直接父目录 /var/tmp/taovm-tools 必须属于
   当前用户（或为 root 粘滞共享目录）。他用户预建可写父目录、符号链接或权限不符
   都会以 transfer_directory_insecure 拒绝。
2. 复制模板到私有可写目录（不要修改只读介质原件）：
     install -m 0600 "$MOUNT/tools-config.example.json" /var/tmp/taovm-tools/config.json
3. 只修改 machine_uuid 为用户自己的目标 UUID；示例已固定：
     "peer": "10.0.2.100:47823"
     "peer_transport": "ubuntu_guestfwd"
   不要改成其他别名或端口，也不要把一次性配对码、运行秘密、token、密码等
   任何秘密写进配置。该固定端点与宿主启动模板同步，QEMU guestfwd + restrict=on
   与固定端口时序仍需由宿主启动/验收流程验证。
4. 在来宾交互终端运行绝对路径（stdin 只接收配置文件）：
     /var/tmp/taovm-tools/bin/taovm-tools < /var/tmp/taovm-tools/config.json
   工具只从控制终端无回显读取一次性配对码；没有终端会明确失败。按宿主互通页
   显示的虚拟机 UUID、固定端点和配对码操作，不复制配置充当凭据。
5. 读诊断模板的 exec 白名单只含 uname/whoami/id/pwd/echo/df/uptime 且禁止 shell；
   Linux 执行器只在规范化后的 /usr/bin、/bin、/usr/sbin、/sbin 中解析这些程序，
   拒绝受信目录外的绝对路径/符号链接别名，不使用可写 PATH 或下载目录查找程序。
6. 文件模板额外要求宿主已公布挂载 0 且共享中确有“说明.txt”；按实际验收共享
   调整 transfer-config.example.json 的挂载序号与相对路径后再使用，并为
   staging_root/download_root 保持当前用户 0700 私有目录。

平台存储、动态依赖与边界
------------------------
Linux 产品存储使用当前用户内核 keyring 的 TaoVM 专用槽位，不读取用户密码、
Secret Service、现有密钥环条目或账户数据库，也不写明文回退文件。keyring 不可用、
被容器/seccomp 禁用、权限不足或配额不足时，工具以 secure_store_unavailable 拒绝继续。
内核 keyring 只保证同一内核启动内同一用户可见，不承诺跨重启持久化；重启后需在
终端重新输入一次性配对码。`--agent` 后台入口依赖的 Linux 系统剪贴板与跨重启
凭据恢复尚未验证，本介质不把它宣传为可用。

taovm-tools 是动态链接的 Linux x86_64 ELF，依赖来宾的 x86_64 glibc 与动态加载器；
最低 glibc、解释器和所需系统库以 manifest.json 的 runtime 字段为准，介质不捆绑
加载器或 glibc。来宾缺少对应 glibc/系统库时工具无法启动，应先满足系统依赖。
