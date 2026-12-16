#!/bin/bash
# @author kongweiguang
# 宿主以固定格式公开值生成本机专属脚本；脚本和压缩包由宿主独立校验。
# 来宾只确认权限并向现有 Tools 输入一次性配对码，不接收任何预置秘密。

set -euo pipefail
STAGE=''
READY_STAGE=''
umask 077
export LC_ALL=C
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

ARCHIVE_SHA256='__TAOVM_ARCHIVE_SHA256__'
BINARY_SHA256='__TAOVM_BINARY_SHA256__'
MACHINE_ID='__TAOVM_MACHINE_ID__'
HOST_FINGERPRINT='__TAOVM_HOST_FINGERPRINT__'
TOOLS_PORT='__TAOVM_TOOLS_PORT__'
DIAGNOSTICS='__TAOVM_DIAGNOSTICS__'
FILE_ACCESS='__TAOVM_FILE_ACCESS__'
SHARED_FOLDERS='__TAOVM_SHARED_FOLDERS__'
REMOTE_LOGIN='__TAOVM_REMOTE_LOGIN__'

# BEGIN TESTABLE FUNCTIONS
# 只删除本进程成功创建的私有临时目录；不能信任继承自环境的 STAGE。
cleanup() {
    if [ -n "$STAGE" ]; then
        /bin/rm -rf -- "$STAGE"
    fi
}

# 只对非秘密的单行路径做 JSON 转义；控制字符无法安全呈现给授权用户。
json_escape() {
    local value="$1"
    if [[ "$value" =~ [[:cntrl:]] ]]; then
        echo '路径包含不支持的控制字符。' >&2
        return 1
    fi
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    printf '%s' "$value"
}

# 使用系统摘要工具读取实际文件；调用方对失败和摘要不匹配都必须阻断。
sha256_file() {
    /usr/bin/shasum -a 256 < "$1" | /usr/bin/awk '{print $1}'
}

# macOS Foundation 的 moveItem 在目标已存在时失败；同卷发布不会退化成复制。
# 使用私有文件传 JXA 源码和独立 argv，避免依赖 osascript 的 stdin 参数解析。
publish_install() {
    local source="$1"
    local destination="$2"
    local target_parent="${destination%/*}"
    local source_device target_device
    source_device="$(/usr/bin/stat -f '%d' "$source")" || return 1
    target_device="$(/usr/bin/stat -f '%d' "$target_parent")" || return 1
    if [ "$source_device" != "$target_device" ]; then
        echo '临时目录与安装位置不在同一卷，无法安全安装。' >&2
        return 1
    fi
    /bin/cat > "$STAGE/publish.js" <<'JXA'
ObjC.import('Foundation');
// Foundation refuses an existing destination; arguments remain data, not script text.
function run(argv) {
    if (argv.length !== 2) throw new Error('invalid arguments');
    // No NSError** output is needed; avoiding Ref() also avoids a JXA bridge crash risk.
    if (!$.NSFileManager.defaultManager.moveItemAtPathToPathError($(argv[0]), $(argv[1]), null)) {
        throw new Error('installation destination already exists or cannot be moved');
    }
}
JXA
    /usr/bin/osascript -l JavaScript "$STAGE/publish.js" "$source" "$destination"
}

# 重试或迁移旧版时只读取 JSON 中的目标 UUID，不执行或重写旧配置。
read_legacy_machine() {
    /bin/cat > "$STAGE/read-legacy.js" <<'JXA'
ObjC.import('Foundation');
// JSON is data; output only a strictly shaped UUID and never expose other fields.
function run(argv) {
    if (argv.length !== 1) throw new Error('invalid arguments');
    var text = $.NSString.stringWithContentsOfFileEncodingError($(argv[0]), $.NSUTF8StringEncoding, null);
    if (!text || text.isNil()) throw new Error('cannot read configuration');
    var value = JSON.parse(ObjC.unwrap(text)).machine_uuid;
    if (typeof value !== 'string' || !/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(value)) {
        throw new Error('invalid machine UUID');
    }
    return value.toLowerCase();
}
JXA
    /usr/bin/osascript -l JavaScript "$STAGE/read-legacy.js" "$1"
}

# 只在不存在时创建专用目录；已有目录不改权限、不跟随链接、不删除内容。
ensure_private_path() {
    local path="$1"
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        /bin/mkdir -m 700 "$path" || return 1
    fi
    [ -d "$path" ] && [ ! -L "$path" ]
}

# 旧安装的配置原样保留；只有机器 UUID 一致才允许并列增加新版本。
validate_install_root() {
    local marker legacy_machine legacy_archive legacy_binary legacy_config
    [ -d "$DEST" ] && [ ! -L "$DEST" ] || return 1
    if [ -e "$DEST/.taovm-machine" ] || [ -L "$DEST/.taovm-machine" ]; then
        [ -f "$DEST/.taovm-machine" ] && [ ! -L "$DEST/.taovm-machine" ] &&
            [ "$(< "$DEST/.taovm-machine")" = "taovm-bootstrap-v3:$MACHINE_ID" ]
        return
    fi
    [ -f "$DEST/.taovm-bootstrap" ] && [ ! -L "$DEST/.taovm-bootstrap" ] || return 1
    marker="$(< "$DEST/.taovm-bootstrap")"
    if [ "$marker" = "taovm-bootstrap-v3:$MACHINE_ID" ]; then
        return 0
    fi
    [[ "$marker" =~ ^taovm-bootstrap-v2:[0-9a-f]{64}$ ]] || return 1
    [ -f "$DEST/config.json" ] && [ ! -L "$DEST/config.json" ] &&
        [ -f "$DEST/taovm-tools" ] && [ ! -L "$DEST/taovm-tools" ] || return 1
    legacy_machine="$(read_legacy_machine "$DEST/config.json")" || return 1
    [ "$legacy_machine" = "$MACHINE_ID" ] || return 1
    legacy_archive="${marker#taovm-bootstrap-v2:}"
    legacy_binary="$(sha256_file "$DEST/taovm-tools")" || return 1
    legacy_config="$(sha256_file "$DEST/config.json")" || return 1
    printf 'taovm-legacy-v3:%s:%s:%s\n' "$legacy_archive" "$legacy_binary" "$legacy_config" > "$STAGE/expected-legacy" || return 1
    if [ ! -e "$DEST/.taovm-legacy-adopted" ] && [ ! -L "$DEST/.taovm-legacy-adopted" ]; then
        /bin/cp "$STAGE/expected-legacy" "$STAGE/legacy-candidate" || return 1
        publish_install "$STAGE/legacy-candidate" "$DEST/.taovm-legacy-adopted" || return 1
    fi
    [ -f "$DEST/.taovm-legacy-adopted" ] && [ ! -L "$DEST/.taovm-legacy-adopted" ] &&
        /usr/bin/cmp -s "$DEST/.taovm-legacy-adopted" "$STAGE/expected-legacy" || return 1
    printf 'taovm-bootstrap-v3:%s\n' "$MACHINE_ID" > "$STAGE/machine-candidate" || return 1
    publish_install "$STAGE/machine-candidate" "$DEST/.taovm-machine" || return 1
}

# 复用版本只允许完整、逐字节一致的程序、配置与启动/卸载脚本。
verify_profile() {
    local directory="$1" name
    [ -d "$directory" ] && [ ! -L "$directory" ] || return 1
    for name in taovm-tools config.json Run.command Uninstall.command Share.command .taovm-profile; do
        [ -f "$directory/$name" ] && [ ! -L "$directory/$name" ] || return 1
        /usr/bin/cmp -s "$directory/$name" "$STAGE/expected-$name" || return 1
    done
    [ -x "$directory/taovm-tools" ]
}

# 新机器一次发布完整根目录；旧版只追加不可覆盖的版本，保留旧配置和用户数据。
ensure_installed() {
    local root_stage
    if [ ! -e "$DEST" ] && [ ! -L "$DEST" ]; then
        root_stage="$(/usr/bin/mktemp -d "$STAGE/root.XXXXXXXX")" || return 1
        /bin/mkdir -m 700 "$root_stage/.taovm-profiles" "$root_stage/workspace" || return 1
        if [ "$SHARED_FOLDERS" = yes ]; then
            /bin/mkdir -m 700 "$root_stage/.taovm-transfer" "$root_stage/workspace/shared-in" "$root_stage/workspace/shared-out" || return 1
        fi
        printf 'taovm-bootstrap-v3:%s\n' "$MACHINE_ID" > "$root_stage/.taovm-bootstrap" || return 1
        /bin/mv "$READY_STAGE" "$root_stage/.taovm-profiles/$PROFILE_ID" || return 1
        READY_STAGE=''
        publish_install "$root_stage" "$DEST" || return 1
    else
        validate_install_root || return 1
        ensure_private_path "$DEST/.taovm-profiles" || return 1
        ensure_private_path "$DEST/workspace" || return 1
        if [ "$SHARED_FOLDERS" = yes ]; then
            ensure_private_path "$DEST/.taovm-transfer" || return 1
            ensure_private_path "$DEST/workspace/shared-in" || return 1
            ensure_private_path "$DEST/workspace/shared-out" || return 1
        fi
        if [ ! -e "$PROFILE_DIR" ] && [ ! -L "$PROFILE_DIR" ]; then
            if publish_install "$READY_STAGE" "$PROFILE_DIR"; then READY_STAGE=''; fi
        fi
    fi
    verify_profile "$PROFILE_DIR"
}
# END TESTABLE FUNCTIONS
trap cleanup EXIT

# 两道检查分别约束生成器与来宾入口；未替换模板、畸形值均不能进入 shell 配置。
if [[ ! "$ARCHIVE_SHA256" =~ ^[0-9a-f]{64}$ ]] || [[ ! "$BINARY_SHA256" =~ ^[0-9a-f]{64}$ ]] ||
   [[ ! "$HOST_FINGERPRINT" =~ ^[0-9a-f]{64}$ ]] ||
   [[ ! "$MACHINE_ID" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
   [ "$MACHINE_ID" = '00000000-0000-0000-0000-000000000000' ] ||
   [[ ! "$TOOLS_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$TOOLS_PORT" -gt 65535 ]; then
    echo '安装包的机器信息无效。' >&2
    exit 1
fi
case "$DIAGNOSTICS:$SHARED_FOLDERS:$REMOTE_LOGIN" in
    yes:yes:yes|yes:yes:no|yes:no:yes|yes:no:no|no:yes:yes|no:yes:no|no:no:yes|no:no:no) ;;
    *) echo '安装包的权限配置无效。' >&2; exit 1 ;;
esac
case "$FILE_ACCESS" in none|read_only|read_write) ;; *) echo '文件权限无效。' >&2; exit 1 ;; esac
if [ "$DIAGNOSTICS:$SHARED_FOLDERS:$REMOTE_LOGIN:$FILE_ACCESS" = 'no:no:no:none' ]; then
    echo '安装包没有选择可用的数据面。' >&2
    exit 1
fi
if [ "$(/usr/bin/uname -s)" != Darwin ] || [ "$(/usr/bin/uname -m)" != arm64 ]; then
    echo '需要 macOS ARM64。' >&2
    exit 1
fi
if [ ! -t 0 ]; then
    echo '请在交互终端中运行，以便确认权限并输入配对码。' >&2
    exit 1
fi
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"
ARCHIVE="$SCRIPT_DIR/taovm-tools-macos-arm64.tar.gz"
if [ ! -f "$ARCHIVE" ] || [ -L "$ARCHIVE" ]; then
    echo '找不到同目录下的可信安装包。' >&2
    exit 1
fi
case "$HOME" in
    */) BASE="${HOME}Library/Application Support/TaoVM" ;;
    *) BASE="$HOME/Library/Application Support/TaoVM" ;;
esac
DEST="$BASE/Tools"
ESCAPED_WORKSPACE="$(json_escape "$DEST/workspace")"
ESCAPED_STAGING="$(json_escape "$DEST/.taovm-transfer")"
ESCAPED_SHARE_IN="$(json_escape "$DEST/workspace/shared-in")"
ESCAPED_SHARE_OUT="$(json_escape "$DEST/workspace/shared-out")"

echo "目标机器：$MACHINE_ID"
echo "宿主指纹：$HOST_FINGERPRINT；Tools 端口：$TOOLS_PORT"
if [ "$DIAGNOSTICS" = yes ]; then
    echo '诊断命令：允许 uname、whoami、id、pwd、echo、df、uptime；不允许 shell。'
else
    echo '诊断命令：关闭。'
fi
case "$FILE_ACCESS" in
    none) echo '文件访问：关闭。' ;;
    read_only) echo "文件访问：仅只读 $DEST/workspace。" ;;
    read_write) echo "文件访问：可读写 $DEST/workspace。" ;;
esac
if [ "$SHARED_FOLDERS" = yes ]; then
    echo "宿主共享：允许受信宿主共享通道，文件只使用 $DEST/workspace/shared-in 与 shared-out。"
    echo '同时允许宿主向来宾剪贴板发送文本；共享通道依赖该文本能力。'
else
    echo '宿主共享及该剪贴板通道：关闭。'
fi
if [ "$REMOTE_LOGIN" = yes ]; then
    echo '远程登录：允许受限查询和开关请求；不会自动开启，系统授权仍由用户完成。'
else
    echo '远程登录：不授予开关操作，不更改系统设置。'
fi
if [ -e "$DEST" ] || [ -L "$DEST" ]; then
    echo '现有工作文件和旧配置会保留；新参数将使用独立版本，请先自行停止旧 Tools 会话。'
fi
read -r -p '确认安装并配对？[y/N] ' CONFIRM
if [ "$CONFIRM" != y ] && [ "$CONFIRM" != Y ]; then
    echo '已取消。'
    exit 1
fi

STAGE="$(/usr/bin/mktemp -d /tmp/taovm-tools.XXXXXXXX)"
/bin/cp "$ARCHIVE" "$STAGE/package.tar.gz"
if [ "$(sha256_file "$STAGE/package.tar.gz")" != "$ARCHIVE_SHA256" ]; then
    echo '安装包摘要不匹配；未安装。' >&2
    exit 1
fi
LISTING="$(/usr/bin/tar -tzf "$STAGE/package.tar.gz")"
DETAIL="$(/usr/bin/tar -tvzf "$STAGE/package.tar.gz")"
EXPECTED_LIST="$(printf 'taovm-tools\nRun.command\nUninstall.command\nShare.command\n')"
if [ "$LISTING" != "$EXPECTED_LIST" ]; then
    echo '安装包内容无效；未安装。' >&2
    exit 1
fi
while IFS= read -r entry; do
    case "$entry" in -*) ;; *) echo '安装包包含非普通文件。' >&2; exit 1 ;; esac
done <<< "$DETAIL"
READY_STAGE="$(/usr/bin/mktemp -d "$STAGE/ready.XXXXXXXX")"
for name in taovm-tools Run.command Uninstall.command Share.command; do
    /usr/bin/tar -xOzf "$STAGE/package.tar.gz" "$name" > "$READY_STAGE/$name"
done
if [ "$(sha256_file "$READY_STAGE/taovm-tools")" != "$BINARY_SHA256" ]; then
    echo '程序摘要不匹配；未安装。' >&2
    exit 1
fi
/bin/chmod 700 "$READY_STAGE/taovm-tools" "$READY_STAGE/Run.command" "$READY_STAGE/Uninstall.command" "$READY_STAGE/Share.command"
PROGRAMS=''
if [ "$DIAGNOSTICS" = yes ]; then
    PROGRAMS='"uname","whoami","id","pwd","echo","df","uptime"'
fi
if [ "$REMOTE_LOGIN" = yes ]; then
    if [ -n "$PROGRAMS" ]; then PROGRAMS="$PROGRAMS,"; fi
    PROGRAMS="$PROGRAMS\"sw_vers\",\"nc\",\"systemsetup\",\"launchctl\""
fi
EXEC_JSON=''
if [ -n "$PROGRAMS" ]; then
    EXEC_JSON=",\"exec\":{\"allowed_programs\":[$PROGRAMS],\"allow_shell_interpreters\":false}"
fi
FILES_JSON=''
if [ "$FILE_ACCESS" != none ]; then
    FILES_JSON=",\"files\":{\"roots\":[{\"id\":\"workspace\",\"path\":\"$ESCAPED_WORKSPACE\",\"access\":\"$FILE_ACCESS\"}]}"
fi
TRANSFER_JSON=''
if [ "$SHARED_FOLDERS" = yes ]; then
    TRANSFER_JSON=",\"transfer\":{\"staging_root\":\"$ESCAPED_STAGING\",\"source_root\":\"$ESCAPED_SHARE_OUT\",\"download_root\":\"$ESCAPED_SHARE_IN\",\"text_sync\":{\"adapter\":\"system\",\"direction\":\"host_to_guest\"},\"plan\":[{\"op\":\"open_data\"},{\"op\":\"run_text_sync\"}]}"
fi
printf '{"peer":"10.0.2.2:%s","peer_transport":"stambha_nat","machine_uuid":"%s","host_fingerprint":"%s","heartbeat_interval_ms":5000,"heartbeat_timeout_ms":15000,"heartbeat_count":0,"reconnect_attempts":3,"store":{"kind":"platform"}%s%s%s}\n' \
    "$TOOLS_PORT" "$MACHINE_ID" "$HOST_FINGERPRINT" "$EXEC_JSON" "$FILES_JSON" "$TRANSFER_JSON" > "$READY_STAGE/config.json"
CONFIG_SHA256="$(sha256_file "$READY_STAGE/config.json")"
RUN_SHA256="$(sha256_file "$READY_STAGE/Run.command")"
UNINSTALL_SHA256="$(sha256_file "$READY_STAGE/Uninstall.command")"
SHARE_SHA256="$(sha256_file "$READY_STAGE/Share.command")"
printf 'taovm-profile-v3:%s:%s:%s:%s:%s:%s:%s\n' "$MACHINE_ID" "$ARCHIVE_SHA256" "$BINARY_SHA256" \
    "$CONFIG_SHA256" "$RUN_SHA256" "$UNINSTALL_SHA256" "$SHARE_SHA256" > "$READY_STAGE/.taovm-profile"
/bin/chmod 600 "$READY_STAGE/config.json" "$READY_STAGE/.taovm-profile"
PROFILE_ID="$ARCHIVE_SHA256-$CONFIG_SHA256"
PROFILE_DIR="$DEST/.taovm-profiles/$PROFILE_ID"
for name in taovm-tools config.json Run.command Uninstall.command Share.command .taovm-profile; do
    /bin/cp "$READY_STAGE/$name" "$STAGE/expected-$name"
done
/bin/mkdir -p "$BASE"
if ! ensure_installed; then
    echo '安装、迁移或版本核验失败；旧配置与工作文件未被覆盖。' >&2
    exit 1
fi
echo "本次版本：$PROFILE_DIR"
echo '之后可从本版本运行 Run.command、Share.command，或在撤销宿主配对后运行 Uninstall.command。'
/bin/bash "$PROFILE_DIR/Run.command"
