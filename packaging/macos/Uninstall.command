#!/bin/bash
# @author kongweiguang
# 只清理可核验的 Tools 程序；工作文件、共享暂存和无法确认的对象均保留。
set -euo pipefail
export LC_ALL=C
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
DIR="$(cd "$(dirname "$0")" && pwd -P)"
case "$HOME" in
    */) DEST="${HOME}Library/Application Support/TaoVM/Tools" ;;
    *) DEST="$HOME/Library/Application Support/TaoVM/Tools" ;;
esac
PROFILES="$DEST/.taovm-profiles"
MODE=uninstall
if [ "$#" -eq 1 ] && [ "$1" = '--reset-pairing' ]; then
    MODE=reset
elif [ "$#" -ne 0 ]; then
    echo '不支持的操作。' >&2
    exit 2
fi

# 不把文件路径传给摘要输出，避免特殊字符影响比对。
sha256_file() {
    /usr/bin/shasum -a 256 < "$1" | /usr/bin/awk '{print $1}'
}

# 只处理固定名称、固定清单且四个文件内容均未变化的版本；未知内容不递归删除。
verify_profile() {
    local path="$1" format machine archive binary config runner uninstaller share extra
    [ -d "$path" ] && [ ! -L "$path" ] && [ -f "$path/.taovm-profile" ] && [ ! -L "$path/.taovm-profile" ] || return 1
    IFS=: read -r format machine archive binary config runner uninstaller share extra < "$path/.taovm-profile" || return 1
    [ "$format" = taovm-profile-v3 ] && [ -z "${extra:-}" ] || return 1
    [[ "$machine" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || return 1
    [[ "$archive" =~ ^[0-9a-f]{64}$ ]] && [[ "$binary" =~ ^[0-9a-f]{64}$ ]] &&
    [[ "$config" =~ ^[0-9a-f]{64}$ ]] && [[ "$runner" =~ ^[0-9a-f]{64}$ ]] &&
    [[ "$uninstaller" =~ ^[0-9a-f]{64}$ ]] && [[ "$share" =~ ^[0-9a-f]{64}$ ]] &&
    [ "${path##*/}" = "$archive-$config" ] || return 1
    local name
    for name in taovm-tools config.json Run.command Uninstall.command Share.command; do
        [ -f "$path/$name" ] && [ ! -L "$path/$name" ] || return 1
    done
    [ "$(sha256_file "$path/taovm-tools")" = "$binary" ] &&
    [ "$(sha256_file "$path/config.json")" = "$config" ] &&
    [ "$(sha256_file "$path/Run.command")" = "$runner" ] &&
    [ "$(sha256_file "$path/Uninstall.command")" = "$uninstaller" ] &&
    [ "$(sha256_file "$path/Share.command")" = "$share" ]
}

# security 的 service 与 account 均精确限定到本用户 Tools 的一个槽位；
# 不读取密码值。任何失败都保持未确认，避免把钥匙串锁定误报为撤销成功。
delete_keychain_slot() {
    local namespace="$1" slot="$2" result status
    if result="$(/usr/bin/security delete-generic-password -s 'TaoVM/guest-secret/v1' \
        -a "$namespace/$slot" 2>&1)"; then
        return 0
    else
        status=$?
    fi
    # 只把 security 明确报告的 item-not-found 当作幂等成功；锁定、授权失败和
    # 不认识的输出仍保持未确认，不读取或打印任何钥匙串内容。
    if [ "$status" -eq 44 ] && [[ "$result" == *'The specified item could not be found in the keychain.' ]]; then
        return 0
    fi
    return 1
}

if [ "$(/usr/bin/uname -s)" != Darwin ] || [ "$(/usr/bin/uname -m)" != arm64 ] || [ ! -t 0 ]; then
    echo '请在 macOS ARM64 的交互终端运行卸载。' >&2
    exit 1
fi
if [ ! -d "$DEST" ] || [ -L "$DEST" ] || [ ! -d "$PROFILES" ] || [ -L "$PROFILES" ] ||
   [ "$(cd "$PROFILES" && pwd -P)" != "$(cd "$DIR/.." && pwd -P)" ] || ! verify_profile "$DIR"; then
    echo '当前卸载入口不是可核验的 TaoVM 安装版本。' >&2
    exit 1
fi
if [ "$MODE" = reset ]; then
    echo '将尝试删除本用户三个 TaoVM Keychain 槽位，保留程序、配置和工作文件。'
else
    echo '将移除可核验的 TaoVM 程序版本，保留 workspace、共享目录、暂存及其他未知文件。'
fi
echo '本脚本不会停止进程或撤销宿主配对；请先在宿主撤销该来宾，并自行停止 Tools。'
echo '系统远程登录状态不会自动更改；如曾开启，请先按需关闭并自行验证。'
read -r -p '确认已撤销宿主配对、停止 Tools，并继续？[y/N] ' CONFIRM
if [ "$CONFIRM" != y ] && [ "$CONFIRM" != Y ]; then
    echo '已取消；宿主撤销状态未由本脚本验证。'
    exit 1
fi
if [ "$MODE" = reset ]; then
    CLEAR_KEYS=y
else
    read -r -p '同时尝试删除本用户的三个 TaoVM Keychain 槽位？[y/N] ' CLEAR_KEYS
fi
if [ "$CLEAR_KEYS" = y ] || [ "$CLEAR_KEYS" = Y ]; then
    namespace="$(printf '%s%s' 'taovm-keychain-namespace-v1' "$DEST" | /usr/bin/shasum -a 256 | /usr/bin/awk '{print $1}')"
    if [[ ! "$namespace" =~ ^[0-9a-f]{64}$ ]]; then
        echo '无法计算 Keychain 命名空间；未删除程序。' >&2
        exit 1
    fi
    key_error=0
    for slot in identity.guest.v1 pairing.guest.v1 credential.guest.v1; do
        if ! delete_keychain_slot "$namespace" "$slot"; then
            echo "Keychain 槽位 $slot 删除未确认（可能不存在或被拒绝）；请自行核实。" >&2
            key_error=1
        fi
    done
    if [ "$key_error" -ne 0 ]; then
        echo '本地凭据清理未完全确认；程序和工作文件保留，可重试或自行核实。' >&2
        exit 1
    fi
    if [ "$MODE" = reset ]; then
        echo '本地三个槽位已处理；宿主撤销状态无法由本脚本验证。请重新开启配对窗口并运行 Run.command。'
        exit 0
    fi
else
    echo '本地 Keychain 记录保留；宿主撤销必须由用户另行确认。'
fi

incomplete=0
for profile in "$PROFILES"/*; do
    [ -e "$profile" ] || [ -L "$profile" ] || continue
    if ! verify_profile "$profile"; then
        echo '发现无法核验的版本，已保留。' >&2
        incomplete=1
        continue
    fi
    extra_file=0
    for item in "$profile"/* "$profile"/.[!.]* "$profile"/..?*; do
        [ -e "$item" ] || [ -L "$item" ] || continue
        case "${item##*/}" in
            taovm-tools|config.json|Run.command|Uninstall.command|Share.command|.taovm-profile) ;;
            *) extra_file=1 ;;
        esac
    done
    if [ "$extra_file" -ne 0 ]; then
        echo '版本目录含其他文件，整目录已保留。' >&2
        incomplete=1
        continue
    fi
    /bin/rm -f -- "$profile/taovm-tools" "$profile/config.json" "$profile/Run.command" \
        "$profile/Uninstall.command" "$profile/Share.command" "$profile/.taovm-profile"
    if ! /bin/rmdir "$profile" 2>/dev/null; then
        echo '版本目录含其他文件，已保留。' >&2
        incomplete=1
    fi
done
/bin/rmdir "$PROFILES" 2>/dev/null || true
if [ -f "$DEST/.taovm-legacy-adopted" ] && [ ! -L "$DEST/.taovm-legacy-adopted" ]; then
    IFS=: read -r legacy_tag legacy_archive legacy_binary legacy_config extra < "$DEST/.taovm-legacy-adopted"
    if [ "$legacy_tag" = taovm-legacy-v3 ] && [ -z "${extra:-}" ] &&
       [[ "$legacy_archive" =~ ^[0-9a-f]{64}$ ]] && [[ "$legacy_binary" =~ ^[0-9a-f]{64}$ ]] &&
       [[ "$legacy_config" =~ ^[0-9a-f]{64}$ ]] &&
       [ -f "$DEST/.taovm-bootstrap" ] && [ ! -L "$DEST/.taovm-bootstrap" ] &&
       [ "$(< "$DEST/.taovm-bootstrap")" = "taovm-bootstrap-v2:$legacy_archive" ] &&
       [ -f "$DEST/taovm-tools" ] && [ ! -L "$DEST/taovm-tools" ] &&
       [ -f "$DEST/config.json" ] && [ ! -L "$DEST/config.json" ] &&
       [ "$(sha256_file "$DEST/taovm-tools")" = "$legacy_binary" ] &&
       [ "$(sha256_file "$DEST/config.json")" = "$legacy_config" ]; then
        /bin/rm -f -- "$DEST/taovm-tools" "$DEST/.taovm-legacy-adopted"
        echo '旧版配置与工作文件已保留。'
    else
        echo '旧版程序或配置已变化，已保留。' >&2
        incomplete=1
    fi
fi
if [ "$incomplete" -ne 0 ]; then
    echo '部分对象无法核验，已保留；宿主配对撤销状态仍须自行核实。' >&2
    exit 1
fi
echo '已移除可核验的程序版本，工作文件和共享暂存已保留。'
echo '宿主撤销状态由宿主负责，本脚本无法验证。'
