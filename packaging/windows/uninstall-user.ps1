# @author kongweiguang
#
# TaoVM Windows x64 卸载（P21 本地分发）。
#
# 只删除本工具创建的东西：`packages\`、`state\`、`.staging\` 与三个启动器。
# 用户数据位于 `%LOCALAPPDATA%\TaoVM`，与安装根互不包含，所以**不可能**被这里删掉；
# 自定义安装根里若出现 `data` 或其它未知内容，脚本只列出并保留。
#
# 设计取舍：
# - 只删除本工具创建的东西：`packages\`、`state\`、`.staging\` 与三个启动器。
#   卸载同样重新检查“安装根与产品数据根互不包含”，并且只在确认是 TaoVM 安装根
#   （有本工具格式的事件日志 + 安装状态/自有构建）时才删，卷根与普通目录下恰巧
#   同名的子目录不会被当成本工具的产物。
# - 用户数据位于 `%LOCALAPPDATA%\TaoVM`，与安装根互不包含，所以不可能被这里删掉；
#   自定义安装根里若出现 `data` 或其它未知内容，脚本只列出并保留。
# - 不提供“同时删除数据”的开关：破坏性操作需要单独授权、单独阶段，不能作为卸载
#   的一个顺手参数存在。
# - 支持 -WhatIf 预览：先看会删什么，再执行。
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File uninstall-user.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File uninstall-user.ps1 -Root <安装根> -WhatIf

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Root,
    [int]$LockTimeoutSeconds = 0
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'TaoVmPackage.psm1') -Force

try {
    $parameters = @{ LockTimeoutSeconds = $LockTimeoutSeconds }
    if ($Root) {
        $parameters['Root'] = $Root
    }

    $result = Remove-TaoVmInstallation @parameters

    if ($null -eq $result) {
        # -WhatIf 只预览，没有结果对象。
        exit 0
    }

    if (-not $result.Removed) {
        switch ($result.Reason) {
            'absent' { Write-Host ("未安装（目录不存在）：{0}" -f $result.Root) }
            default {
                Write-Host ("未删除任何内容：{0} 不是 TaoVM 安装根（{1}）" -f $result.Root, $result.Detail) -ForegroundColor Yellow
            }
        }
        exit 0
    }

    Write-Host ("已卸载 TaoVM 程序文件：{0}" -f $result.Root) -ForegroundColor Green
    if (@($result.Kept).Count -gt 0) {
        Write-Host ("  安装根内保留（未删除）：{0}" -f (@($result.Kept) -join '、')) -ForegroundColor Yellow
    }
    if ($result.DataRoot) {
        Write-Host ("  用户数据保留在：{0}" -f $result.DataRoot)
        Write-Host '  需要删除数据时请自行确认后手动处理；本脚本没有删除数据的入口。'
    }
    exit 0
}
catch {
    Write-Host ("TaoVM 卸载失败：{0}" -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
