# @author kongweiguang
#
# TaoVM Windows x64 回退到上一个已安装构建（P21 本地分发）。
#
# 只做一件事：把“当前构建”指针切回上一个构建，并在切换前重新校验那份旧构建的
# 清单与哈希。回退不是“再装一次旧包”，因此离线可用、不需要仓库、不需要网络。
#
# 设计取舍：
# - 目标构建校验失败就拒绝回退，当前状态保持不变；回退不能把损坏的旧版本变成
#   当前版本。
# - 当前构建被改过时只警告并继续：回退正是从受损版本恢复的手段。
# - 历史是切换式而不是栈：回退后“上一个构建”就是刚才离开的版本，这样每次回退都
#   有明确目标，也不会因为反复回退把指针留在不存在的目录上。
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File rollback-user.ps1 -AllowUnsigned
#   powershell -NoProfile -ExecutionPolicy Bypass -File rollback-user.ps1 -Root <安装根> -AllowUnsigned
#
# 未签名包的校验/安装/回退都要求显式接受未签名状态，回退也一样：它要重新校验目标
# 构建的清单与摘要，不能用“上次装过”代替确认。

[CmdletBinding()]
param(
    [string]$Root,
    [switch]$AllowUnsigned,
    [int]$LockTimeoutSeconds = 0
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'TaoVmPackage.psm1') -Force

try {
    $parameters = @{ AllowUnsigned = [bool]$AllowUnsigned; LockTimeoutSeconds = $LockTimeoutSeconds }
    if ($Root) {
        $parameters['Root'] = $Root
    }

    $result = Invoke-TaoVmRollback @parameters
    if ($null -eq $result) {
        # -WhatIf 只预览，不改变当前构建。
        exit 0
    }

    foreach ($warning in @($result.Warnings)) {
        Write-Host ("警告：{0}" -f $warning) -ForegroundColor Yellow
    }
    Write-Host ''
    Write-Host ("已回退并激活 TaoVM {0}（{1}）" -f $result.Version, $result.BuildId) -ForegroundColor Green
    Write-Host ("  安装根    {0}" -f $result.Root)
    Write-Host ("  构建目录  {0}" -f $result.Directory)
    Write-Host '  再次执行本脚本会切回刚才离开的版本。'
    exit 0
}
catch {
    Write-Host ("TaoVM 回退失败：{0}" -f $_.Exception.Message) -ForegroundColor Red
    if ($_.Exception.Message -match 'AllowUnsigned') {
        Write-Host '加 -AllowUnsigned 重试：powershell -NoProfile -ExecutionPolicy Bypass -File rollback-user.ps1 -AllowUnsigned'
    }
    Write-Host '当前激活的构建未改变。'
    exit 1
}
