#!/bin/bash
# @author kongweiguang
# 用户主动执行一次固定的共享目录操作；路径作为 JSON 数据传递，不拼成 shell 或 JXA 代码。
set -euo pipefail
STAGE=''
umask 077
export LC_ALL=C
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
DIR="$(cd "$(dirname "$0")" && pwd -P)"

# 只清理本次 mktemp 返回的私有目录，不能使用继承的环境路径。
cleanup() {
    if [ -n "$STAGE" ]; then /bin/rm -rf -- "$STAGE"; fi
}
trap cleanup EXIT

# 仅接收共享根内的相对路径；Tools 仍会执行自己的链接、权限与路径复核。
valid_relative() {
    local value="$1"
    [ -n "$value" ] && [ "${#value}" -le 1024 ] || return 1
    [[ ! "$value" =~ [[:cntrl:]] ]] || return 1
    case "$value" in /*|*\\*|.|..|./*|../*|*/./*|*/../*|*/.|*/..|*//*|*/) return 1 ;; esac
    return 0
}

if [ "$(/usr/bin/uname -s)" != Darwin ] || [ "$(/usr/bin/uname -m)" != arm64 ] || [ ! -t 0 ]; then
    echo '请在 macOS ARM64 的交互终端运行。' >&2
    exit 1
fi
/bin/bash "$DIR/Run.command" --check
echo '共享操作需要宿主已批准共享目录，并重新打开本机 Tools 配对窗口。'
echo '请先自行停止旧 Tools 会话；新会话会取代它。'
echo '1 列出共享目录；2 取回文件到 shared-in；3 从 shared-out 上传到第一个共享。'
read -r -p '选择操作 [1/2/3]：' CHOICE
INDEX=0
RELATIVE=''
NAME=''
case "$CHOICE" in
    1|2)
        read -r -p '共享序号（从 0 开始）：' INDEX
        if [[ ! "$INDEX" =~ ^(0|[1-9][0-9]{0,2})$ ]]; then
            echo '共享序号无效。' >&2; exit 1
        fi
        if [ "$CHOICE" = 1 ]; then
            read -r -p '共享内相对目录（留空表示根）：' RELATIVE
            if [ -n "$RELATIVE" ] && ! valid_relative "$RELATIVE"; then
                echo '相对目录无效。' >&2; exit 1
            fi
        else
            read -r -p '共享内要取回的相对文件路径：' RELATIVE
            if ! valid_relative "$RELATIVE"; then echo '相对文件路径无效。' >&2; exit 1; fi
        fi
        ;;
    3)
        read -r -p 'shared-out 内要上传的相对文件路径：' RELATIVE
        if ! valid_relative "$RELATIVE"; then echo '相对文件路径无效。' >&2; exit 1; fi
        NAME="${RELATIVE##*/}"
        ;;
    *) echo '操作无效。' >&2; exit 1 ;;
esac
read -r -p '确认本次操作并配对？[y/N] ' CONFIRM
if [ "$CONFIRM" != y ] && [ "$CONFIRM" != Y ]; then echo '已取消。'; exit 1; fi

STAGE="$(/usr/bin/mktemp -d /tmp/taovm-share.XXXXXXXX)"
/bin/cat > "$STAGE/plan.js" <<'JXA'
ObjC.import('Foundation');
// The file path and user choices arrive as argv data; no value is evaluated as code.
function run(argv) {
    if (argv.length !== 5) throw new Error('invalid arguments');
    var text = $.NSString.stringWithContentsOfFileEncodingError($(argv[0]), $.NSUTF8StringEncoding, null);
    if (!text || text.isNil()) throw new Error('cannot read configuration');
    var config = JSON.parse(ObjC.unwrap(text));
    if (!config.transfer || !config.transfer.source_root || !config.transfer.download_root) {
        throw new Error('shared folders were not authorized');
    }
    var choice = argv[1], index = Number(argv[2]), path = argv[3], name = argv[4];
    var action;
    if (choice === '1') {
        action = {op: 'list_share', mount_index: index};
        if (path) action.path = path;
    } else if (choice === '2') {
        action = {op: 'fetch_share', mount_index: index, path: path};
    } else if (choice === '3') {
        action = {op: 'send_file', path: path, name: name};
    } else {
        throw new Error('invalid action');
    }
    // One-off share operations do not need command/file roots; retain the user's real clipboard policy.
    delete config.exec;
    delete config.files;
    delete config.apps;
    config.transfer.plan = [{op: 'open_data'}, action, {op: 'close_data'}];
    return JSON.stringify(config);
}
JXA
/usr/bin/osascript -l JavaScript "$STAGE/plan.js" "$DIR/config.json" "$CHOICE" "$INDEX" "$RELATIVE" "$NAME" > "$STAGE/config.json"
echo '请输入新的一次性配对码；操作结果由 Tools 实际报告。'
"$DIR/taovm-tools" < "$STAGE/config.json"
