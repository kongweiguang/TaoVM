# @author kongweiguang
#
# TaoVM Tools Linux 只读介质的离线校验入口（P12/P20）。
#
# 只调用仓库内 xtask 的校验实现，验证镜像旁挂摘要、内部 SHA256SUMS、固定文件
# 集合、ELF 目标架构与配置模板无秘密字段；不挂载 ISO、不执行介质内二进制、
# 不访问真实虚拟机或用户数据。
#
# 用法：
#   pwsh -NoProfile -File packaging\linux\verify-media.ps1 -Media target\linux-media\TaoVM-Tools-0.1.0-linux-x64.iso

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Media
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
$cargoArguments = @('run', '--locked', '--offline', '-j', '2', '-p', 'xtask', '--', 'linux-media', 'verify', $Media)
Write-Host ("==> {0} {1}" -f $cargo, ($cargoArguments -join ' '))
Push-Location $repository
try {
    & $cargo @cargoArguments
    $exitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}

exit $exitCode
