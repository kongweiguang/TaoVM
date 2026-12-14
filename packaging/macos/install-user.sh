#!/bin/bash
# @author kongweiguang
#
# TaoVM Tools 用户级安装（macOS）。必须由用户手动运行，安装器与构建脚本都不会
# 自动调用它。
#
# 设计取舍：
# - 只写当前用户目录（~/Library/Application Support），不需要 sudo，不动系统目录；
# - 不写任何配置、密钥或配对码：配对码只在 TaoVM Tools 的终端输入中出现；
# - LaunchAgent 必须显式 `--launch-at-login` 才安装，且只写入 plist，不立即
#   bootstrap：本版本的 --agent 入口只会报告“缺少受保护输入”，由用户决定是否启用；
# - 卸载路径同样由用户执行，脚本不做清理类副作用。
#
# 用法：
#   ./install-user.sh [--launch-at-login] [--prefix <目录>]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${HOME}/Library/Application Support/TaoVM/Tools"
LAUNCH_AT_LOGIN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --launch-at-login)
            LAUNCH_AT_LOGIN=1
            shift
            ;;
        --prefix)
            PREFIX="$2"
            shift 2
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

mkdir -p "${PREFIX}/bin" "${HOME}/Library/Logs/TaoVM"
install -m 0755 "${SCRIPT_DIR}/bin/taovm-tools" "${PREFIX}/bin/taovm-tools"

echo "installed: ${PREFIX}/bin/taovm-tools"
echo "运行方式：在终端里执行 \"${PREFIX}/bin/taovm-tools\"，按提示输入宿主互通页显示的一次性配对码。"

if [[ "${LAUNCH_AT_LOGIN}" == "1" ]]; then
    PLIST_DIR="${HOME}/Library/LaunchAgents"
    mkdir -p "${PLIST_DIR}"
    sed -e "s|__TAOVM_TOOLS_BIN__|${PREFIX}/bin/taovm-tools|g" \
        -e "s|__TAOVM_LOG_DIR__|${HOME}/Library/Logs/TaoVM|g" \
        "${SCRIPT_DIR}/share/LaunchAgents/com.taovm.tools.plist" \
        > "${PLIST_DIR}/com.taovm.tools.plist"
    echo "LaunchAgent 已写入：${PLIST_DIR}/com.taovm.tools.plist"
    echo "本版本的后台入口没有受保护终端输入，会记录一条 agent_unavailable 后退出。"
    echo "需要启用时由用户执行：launchctl bootstrap gui/\$(id -u) ${PLIST_DIR}/com.taovm.tools.plist"
fi
