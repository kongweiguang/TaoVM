#!/bin/bash
# @author kongweiguang
#
# 构建面向普通用户的 TaoVM Tools 来宾安装包（macOS ARM64）。
#
# 设计取舍：
# - 只产出压缩包，不执行安装、不调用 pkgbuild/productbuild（后者需要 root 且会写
#   系统目录），满足“普通用户安装、绝不自动安装”的约束；
# - 只支持 aarch64-apple-darwin：当前目标来宾是 macOS ARM64，未验证的架构不做
#   打包声明；
# - 包内只有二进制、LaunchAgent 模板、示例配置与用户安装脚本，**不含**任何密钥、
#   配对码、运行秘密或日志；示例配置只用占位值，不包含真实凭据。应用助手与
#   tools 安装在同一 bin/，由 tools 固定路径启动；
# - 构建失败即退出，不留下半成品；产物路径由调用方指定，不写用户数据目录。
#
# 用法：
#   ./build-user-package.sh [--out <目录>] [--target <triple>]
#
# 环境要求：macOS 构建主机、Rust 1.95、已安装目标 triple、cargo 可用且能访问
# 已锁定的依赖；Swift 5.9+ 与 Xcode Command Line Tools（构建应用助手）。
# 本脚本不联网安装工具链。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TARGET="aarch64-apple-darwin"
OUT_DIR="${REPO_ROOT}/target/macos-package"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)
            OUT_DIR="$2"
            shift 2
            ;;
        --target)
            TARGET="$2"
            shift 2
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo not found: install Rust 1.95 before building the package" >&2
    exit 1
fi

# 目标 triple 必须已经由用户安装；脚本不替用户改工具链。
if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed | grep -qx "${TARGET}"; then
        echo "missing Rust target ${TARGET}: run 'rustup target add ${TARGET}'" >&2
        exit 1
    fi
fi

# 版本号只从 workspace 清单读取，避免脚本里出现会漂移的第二份版本。
# workspace 内列首的 `version = "..."` 只出现在 `[workspace.package]`，依赖行
# 都是 `name = { version = ... }`，所以取第一条即可。
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "${REPO_ROOT}/Cargo.toml" | head -n 1)"
if [[ -z "${VERSION}" ]]; then
    echo "cannot read workspace version from Cargo.toml" >&2
    exit 1
fi

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/taovm-tools-stage.XXXXXX")"
cleanup() {
    rm -rf "${STAGE}"
}
trap cleanup EXIT

echo "==> build taovm-tools ${VERSION} for ${TARGET}"
cargo build --release --locked -p taovm-tools --target "${TARGET}" \
    --manifest-path "${REPO_ROOT}/Cargo.toml"

# The app helper is a Swift executable with the same fixed sibling name the
# guest relay resolves. It is built on this macOS host (no cross-compilation) and
# installed next to taovm-tools; the host never sends a path or an argument.
if ! command -v swift >/dev/null 2>&1; then
    echo "swift not found: install Xcode Command Line Tools before packaging the app helper" >&2
    exit 1
fi
echo "==> build taovm-apps-helper ${VERSION} for macOS"
( cd "${REPO_ROOT}/swift" && swift build -c release )
HELPER_BIN="$( cd "${REPO_ROOT}/swift" && swift build -c release --show-bin-path )/taovm-apps-helper"
if [[ ! -x "${HELPER_BIN}" ]]; then
    echo "helper binary not found: ${HELPER_BIN}" >&2
    exit 1
fi

mkdir -p "${STAGE}/bin" "${STAGE}/share/LaunchAgents"
install -m 0755 \
    "${REPO_ROOT}/target/${TARGET}/release/taovm-tools" \
    "${STAGE}/bin/taovm-tools"
install -m 0755 "${HELPER_BIN}" "${STAGE}/bin/taovm-apps-helper"
install -m 0644 \
    "${SCRIPT_DIR}/com.taovm.tools.plist" \
    "${STAGE}/share/LaunchAgents/com.taovm.tools.plist"
install -m 0755 \
    "${SCRIPT_DIR}/install-user.sh" \
    "${STAGE}/install-user.sh"
install -m 0644 \
    "${SCRIPT_DIR}/README.md" \
    "${STAGE}/README.md"
install -m 0644 \
    "${SCRIPT_DIR}/agent-config.example.json" \
    "${STAGE}/agent-config.example.json"

mkdir -p "${OUT_DIR}"
ARTIFACT="${OUT_DIR}/TaoVM-Tools-${VERSION}-${TARGET}.tar.gz"
tar -czf "${ARTIFACT}" -C "${STAGE}" .

echo "artifact: ${ARTIFACT}"
echo "安装需要用户自己解包并运行 ./install-user.sh；本脚本不做任何安装。"
