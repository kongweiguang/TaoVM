#!/bin/bash
# @author kongweiguang
# 版本目录内启动：先检查非秘密清单与程序/配置，配对码仍由 Tools 读终端。
set -euo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
DIR="$(cd "$(dirname "$0")" && pwd -P)"

# 摘要从标准输入计算，避免路径中的转义字符影响摘要格式。
sha256_file() {
    /usr/bin/shasum -a 256 < "$1" | /usr/bin/awk '{print $1}'
}

if [ ! -f "$DIR/.taovm-profile" ] || [ -L "$DIR/.taovm-profile" ]; then
    echo '安装版本清单不可用。' >&2
    exit 1
fi
IFS=: read -r format machine archive binary config runner uninstaller share extra < "$DIR/.taovm-profile"
if [ "$format" != taovm-profile-v3 ] || [ -n "${extra:-}" ] ||
   [[ ! "$machine" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
   [[ ! "$archive" =~ ^[0-9a-f]{64}$ ]] || [[ ! "$binary" =~ ^[0-9a-f]{64}$ ]] ||
   [[ ! "$config" =~ ^[0-9a-f]{64}$ ]] || [[ ! "$runner" =~ ^[0-9a-f]{64}$ ]] ||
   [[ ! "$uninstaller" =~ ^[0-9a-f]{64}$ ]] || [[ ! "$share" =~ ^[0-9a-f]{64}$ ]] ||
   [ "${DIR##*/}" != "$archive-$config" ]; then
    echo '安装版本清单无效。' >&2
    exit 1
fi
for name in taovm-tools config.json Run.command Uninstall.command Share.command; do
    if [ ! -f "$DIR/$name" ] || [ -L "$DIR/$name" ]; then
        echo '安装版本文件缺失或为链接。' >&2
        exit 1
    fi
done
if [ "$(sha256_file "$DIR/taovm-tools")" != "$binary" ] ||
   [ "$(sha256_file "$DIR/config.json")" != "$config" ] ||
   [ "$(sha256_file "$DIR/Run.command")" != "$runner" ] ||
   [ "$(sha256_file "$DIR/Uninstall.command")" != "$uninstaller" ] ||
   [ "$(sha256_file "$DIR/Share.command")" != "$share" ]; then
    echo '安装版本文件已改变；请使用可信介质重新安装。' >&2
    exit 1
fi
if [ "${1:-}" = '--check' ] && [ "$#" -eq 1 ]; then exit 0; fi
if [ "$#" -ne 0 ] || [ ! -t 0 ]; then
    echo '请在终端运行并输入一次性配对码。' >&2
    exit 1
fi
echo '请输入宿主显示的一次性配对码；输入不会回显。'
echo '请保持此终端打开；配对及能力状态由 Tools 报告。'
exec "$DIR/taovm-tools" < "$DIR/config.json"
