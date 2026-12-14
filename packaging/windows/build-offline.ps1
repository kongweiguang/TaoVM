# @author kongweiguang
#
# TaoVM Windows x64 离线构建与打包入口（P21 本地分发）。
#
# 真正的构建与清单生成在 `cargo xtask windows-package`：这里只是给手动操作和脚本
# 提供一个固定入口，并强制离线参数，避免“先联网拉一次依赖”变成隐式前置条件。
#
# 设计取舍：
# - 两种模式：默认 release 构建后打包；给出 -Binaries 时只打包已有产物（用于复验
#   一份已构建的二进制，不必重复编译）。
# - 不加 --allow-online 之类的逃生口：离线构建失败就明确失败，不悄悄改用缓存以外
#   的依赖。
# - 产物写在仓库 target 下（已被 .gitignore 排除），不写用户数据目录。
#
# 用法：
#   pwsh -NoProfile -File packaging\windows\build-offline.ps1
#   pwsh -NoProfile -File packaging\windows\build-offline.ps1 -Out D:\taovm-package -Force
#   pwsh -NoProfile -File packaging\windows\build-offline.ps1 -Binaries target\release -Version 0.1.0

[CmdletBinding()]
param(
    [string]$Out,
    [string]$Version,
    [string]$Binaries,
    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# 本脚本位于 packaging\windows，仓库根是上两级。
$repository = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Test-Path -LiteralPath (Join-Path $repository 'Cargo.toml') -PathType Leaf)) {
    Write-Host ("找不到仓库根（缺少 Cargo.toml）：{0}" -f $repository) -ForegroundColor Red
    exit 1
}

$cargo = $env:CARGO
if (-not $cargo) {
    $cargo = 'cargo'
}

# 走 xtask 的二进制而不是 `cargo xtask` 别名：别名里没有 --offline，本入口必须
# 显式离线，因此把完整的 cargo 调用写清楚。
$arguments = @('--offline', 'run', '--locked', '-p', 'xtask', '--', 'windows-package')
if ($Binaries) {
    $arguments += 'pack'
}
else {
    $arguments += 'build'
}
if ($Version) {
    $arguments += @('--version', $Version)
}
if ($Out) {
    $arguments += @('--out', $Out)
}
if ($Binaries) {
    $arguments += @('--binaries', $Binaries)
}
if ($Force) {
    $arguments += '--force'
}

Write-Host ("==> {0} {1}" -f $cargo, ($arguments -join ' '))
Push-Location $repository
try {
    & $cargo @arguments
    $exitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}

if ($exitCode -ne 0) {
    Write-Host '离线构建/打包失败，未生成新的可用包。' -ForegroundColor Red
    exit $exitCode
}

Write-Host ''
Write-Host '下一步（离线校验与安装）：'
Write-Host '  cargo xtask windows-package verify target\windows-package\TaoVM-<版本>-windows-x64.zip --allow-unsigned'
Write-Host '  pwsh -NoProfile -File packaging\windows\verify-package.ps1 -Package target\windows-package\TaoVM-<版本>-windows-x64.zip -AllowUnsigned'
Write-Host '  # 解包后：\tools\install-user.ps1 -AllowUnsigned'
exit 0
