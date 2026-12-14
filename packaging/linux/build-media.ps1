# @author kongweiguang
#
# TaoVM Tools Linux x86_64 只读介质的离线构建/打包入口（P12/P20）。
#
# 设计取舍：
# - 只调用仓库内 xtask，不安装交叉编译器、不联网拉依赖、不改系统配置；
# - 默认先构建 Linux 目标再打包；给出 -Binary 时只打包已有 ELF（用于隔离复验）；
# - 产物只写仓库 target 或显式 -Out 指定的目录，不写用户数据目录。
#
# 用法：
#   pwsh -NoProfile -File packaging\linux\build-media.ps1
#   pwsh -NoProfile -File packaging\linux\build-media.ps1 -Out D:\taovm-media -Force
#   pwsh -NoProfile -File packaging\linux\build-media.ps1 -Binary target\x86_64-unknown-linux-gnu\release\taovm-tools

[CmdletBinding()]
param(
    [string]$Out,
    [string]$Version,
    [string]$Binary,
    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Test-Path -LiteralPath (Join-Path $repository 'Cargo.toml') -PathType Leaf)) {
    Write-Host ("找不到仓库根（缺少 Cargo.toml）：{0}" -f $repository) -ForegroundColor Red
    exit 1
}

$cargo = $env:CARGO
if (-not $cargo) {
    $cargo = 'cargo'
}

$env:CARGO_INCREMENTAL = '0'
$cargoArguments = @('run', '--locked', '--offline', '-j', '2', '-p', 'xtask', '--', 'linux-media')
if ($Binary) {
    $cargoArguments += 'pack'
    $cargoArguments += @('--binary', $Binary)
}
else {
    $cargoArguments += 'build'
}
if ($Version) {
    $cargoArguments += @('--version', $Version)
}
if ($Out) {
    $cargoArguments += @('--out', $Out)
}
if ($Force) {
    $cargoArguments += '--force'
}

Write-Host ("==> {0} {1}" -f $cargo, ($cargoArguments -join ' '))
Push-Location $repository
try {
    & $cargo @cargoArguments
    $exitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}

if ($exitCode -ne 0) {
    Write-Host 'Linux Tools 只读介质制作失败，未生成新的可用产物（未安装任何工具链）。' -ForegroundColor Red
    exit $exitCode
}

Write-Host ''
Write-Host '下一步（离线校验）：'
Write-Host '  cargo run --locked --offline -j 2 -p xtask -- linux-media verify <目录或.iso>'
Write-Host '  pwsh -NoProfile -File packaging\linux\verify-media.ps1 -Media <目录或.iso>'
exit 0
