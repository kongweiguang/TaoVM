# @author kongweiguang
#
# TaoVM Windows x64 用户级安装（P21 本地分发）。
#
# 这个脚本随离线包分发，目标机只需要 PowerShell：不需要 cargo、不需要管理员权限、
# 不联网。它把包安装到 `%LOCALAPPDATA%\Programs\TaoVM\packages\<构建标识>`，然后
# 用三个启动器把“当前版本”指向该构建。旧版本不会被删除，回退只是改指针。
#
# 设计取舍：
# - 不做 MSI/EXE 安装器、不写注册表、不建开始菜单快捷方式：这些都需要额外授权或
#   会留下系统级副作用，而本阶段的验收只覆盖用户级并排安装与回退。
# - 安装根与产品数据根（%LOCALAPPDATA%\TaoVM）互不包含，卸载因此不可能删除用户
#   数据，这一点由模块结构保证，而不是靠“别删”的约定。
# - 未签名包必须显式加 -AllowUnsigned：本阶段没有签名授权，脚本不会替用户把
#   未签名内容说成可信。
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File install-user.ps1 -AllowUnsigned
#   powershell -NoProfile -ExecutionPolicy Bypass -File install-user.ps1 -Package <包目录或 .zip> -Root <安装根>
#   … -LockTimeoutSeconds 5   # 自动化：另一个安装/回退/卸载占用时等多久就放弃

[CmdletBinding()]
param(
    [string]$Package,
    [string]$Root,
    [switch]$AllowUnsigned,
    [int]$LockTimeoutSeconds = 0
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# 模块与脚本同目录：包里是 tools\，安装后仍在 packages\<构建>\tools\。
Import-Module (Join-Path $PSScriptRoot 'TaoVmPackage.psm1') -Force

try {
    if (-not $Package) {
        # 从解包目录直接运行时，脚本所在目录的上一级就是包根。
        $parent = Split-Path -Parent $PSScriptRoot
        if (-not $parent) {
            throw '无法推断包根：请用 -Package 指定包目录或 .zip'
        }
        $Package = $parent
    }

    $parameters = @{ Package = $Package; AllowUnsigned = [bool]$AllowUnsigned; LockTimeoutSeconds = $LockTimeoutSeconds }
    if ($Root) {
        $parameters['Root'] = $Root
    }

    $result = Install-TaoVmPackage @parameters
    if ($null -eq $result) {
        # -WhatIf 只预览，不改变任何东西。
        exit 0
    }

    Write-Host ''
    Write-Host ("TaoVM {0} 已安装并激活" -f $result.Version) -ForegroundColor Green
    Write-Host ("  安装根    {0}" -f $result.Root)
    Write-Host ("  构建      {0}" -f $result.BuildId)
    Write-Host ("  启动器    {0}" -f (Join-Path $result.Root 'TaoVM.cmd'))
    Write-Host ("  签名状态  {0}（未签名开发版：只做了完整性校验）" -f $result.Signature) -ForegroundColor Yellow
    if ($result.Replaced) {
        Write-Host '  注意：同名构建此前内容不一致，已替换为本次校验通过的内容' -ForegroundColor Yellow
    }
    if ($result.DataRoot) {
        Write-Host ("  用户数据  {0}（本次安装未写；卸载同样保留）" -f $result.DataRoot)
    }
    Write-Host ''
    Write-Host '回退上一个构建： powershell -NoProfile -File tools\rollback-user.ps1 -AllowUnsigned'
    Write-Host '卸载程序保留数据：powershell -NoProfile -File tools\uninstall-user.ps1'
    exit 0
}
catch {
    Write-Host ("TaoVM 安装失败：{0}" -f $_.Exception.Message) -ForegroundColor Red
    Write-Host '当前激活的版本未改变。'
    exit 1
}
