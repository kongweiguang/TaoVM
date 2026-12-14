#!/bin/bash
# @author kongweiguang
#
# TaoVM Tools 用户级安装（macOS）。必须由用户手动运行，安装器与构建脚本都不会
# 自动调用它。
#
# 设计取舍：
# - 只写当前用户目录（~/Library/Application Support），不需要 sudo，不动系统目录；
# - 不写任何密钥或配对码：首次配对必须在终端里完成，后台入口只使用那次配对
#   写入平台安全存储的运行凭据；它不会代替用户配对，也不会自动同意授权；
# - LaunchAgent 必须显式 `--launch-at-login --agent-config <文件>` 才安装：
#   plist 通过 StandardInPath 读取非秘密配置；安装脚本只做占位符替换，不立即
#   bootstrap，是否启用由用户决定；
# - 配置只允许非秘密字段：脚本直接拒绝包含 run_secret / token / pairing_code
#   的 JSON，避免把秘密交给守护进程；
# - 后台入口依赖登录 Keychain 访问运行凭据；首次读取是否弹系统授权对话框
#   属于未验证项，脚本不会声称已经获得系统授权；
# - 卸载路径同样由用户执行，脚本不做清理类副作用。
#
# 用法：
#   ./install-user.sh [--prefix <目录>]
#   ./install-user.sh [--prefix <目录>] --launch-at-login --agent-config <配置文件>
#
# 配置文件见 agent-config.example.json：其中 __TAOVM_HOME__ 会被替换为 $HOME。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${HOME}/Library/Application Support/TaoVM/Tools"
LAUNCH_AT_LOGIN=0
AGENT_CONFIG=""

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
        --agent-config)
            AGENT_CONFIG="$2"
            shift 2
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "${LAUNCH_AT_LOGIN}" == "1" ]]; then
    if [[ -z "${AGENT_CONFIG}" ]]; then
        echo "--launch-at-login 需要 --agent-config <文件>：后台入口没有配对码输入，必须先完成终端配对并提供非秘密配置" >&2
        exit 2
    fi
    if [[ ! -f "${AGENT_CONFIG}" ]]; then
        echo "找不到配置文件：${AGENT_CONFIG}" >&2
        exit 2
    fi
    # 只做一次廉价的秘密字段拒绝：真正的严格校验在工具里（未知字段直接报错）。
    if grep -Eq '"(run_secret|run_secret_hex|token|pairing_code|pairing_token)"' "${AGENT_CONFIG}"; then
        echo "配置文件包含秘密字段；后台入口配置不允许运行秘密或配对码" >&2
        exit 2
    fi
fi

mkdir -p "${PREFIX}/bin" "${HOME}/Library/Logs/TaoVM"
install -m 0755 "${SCRIPT_DIR}/bin/taovm-tools" "${PREFIX}/bin/taovm-tools"
if [[ -f "${SCRIPT_DIR}/bin/taovm-apps-helper" ]]; then
    install -m 0755 "${SCRIPT_DIR}/bin/taovm-apps-helper" "${PREFIX}/bin/taovm-apps-helper"
fi

echo "installed: ${PREFIX}/bin/taovm-tools"
if [[ -x "${PREFIX}/bin/taovm-apps-helper" ]]; then
    echo "应用助手中继：在所有配置好的数据面之外加 "--apps" 或提供 apps 配置即可与文本/命令共用同一条会话，不另开连接。"
fi
echo "首次配对：在终端里执行 \"${PREFIX}/bin/taovm-tools\"，按提示输入宿主互通页显示的一次性配对码。"
echo "配对成功后，后台入口才能在同一宿主代次内恢复连接；跨代次仍需要重新配对。"

if [[ "${LAUNCH_AT_LOGIN}" == "1" ]]; then
    AGENT_JSON="${PREFIX}/agent.json"
    sed -e "s|__TAOVM_HOME__|${HOME}|g" "${AGENT_CONFIG}" > "${AGENT_JSON}"
    chmod 0600 "${AGENT_JSON}"
    if grep -q '00000000-0000-4000-8000-000000000000' "${AGENT_JSON}"; then
        echo "注意：agent.json 仍是示例里的 machine_uuid 占位值，需要替换成宿主互通页显示的虚拟机 UUID。" >&2
    fi

    PLIST_DIR="${HOME}/Library/LaunchAgents"
    mkdir -p "${PLIST_DIR}"
    sed -e "s|__TAOVM_TOOLS_BIN__|${PREFIX}/bin/taovm-tools|g" \
        -e "s|__TAOVM_AGENT_CONFIG__|${AGENT_JSON}|g" \
        -e "s|__TAOVM_LOG_DIR__|${HOME}/Library/Logs/TaoVM|g" \
        "${SCRIPT_DIR}/share/LaunchAgents/com.taovm.tools.plist" \
        > "${PLIST_DIR}/com.taovm.tools.plist"
    echo "LaunchAgent 已写入：${PLIST_DIR}/com.taovm.tools.plist"
    echo "后台入口只使用已持久化的配对凭据：没有配对时输出 agent_pairing_required 并退出；"
    echo "宿主换代、撤销或身份不符时要求重新配对，不会自动同意或放宽。"
    echo "需要启用时由用户执行：launchctl bootstrap gui/\$(id -u) ${PLIST_DIR}/com.taovm.tools.plist"
fi
