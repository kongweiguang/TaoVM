# @author kongweiguang
#
# TaoVM Tools Windows x64 用户级卸载（P12/P20）。
#
# 只删除固定程序文件白名单与可证明归属且未修改的生成配置（state.config.owned=
# true、source=example、配置/示例摘要一致且模板重算一致）；无法证明就保留并在
# 输出说明原因。不按可篡改的 state.files 路径表删除任意文件，不删除 logs 下日志
# 或安装根未知文件。
# 登录快捷方式只允许清理系统实际 Startup 目录或本次显式传入的 -StartupDir 下、
# 且 state 启用/摘要/完整命令结构均匹配的本安装产物；自定义 Startup 目录必须
# 卸载时再次明确传入，state 指向其它任意路径时整体预检失败且不删任何东西。
# 路径链/目标目录出现 junction 或符号链接时整体预检失败且不删任何文件；数据/
# 身份根（默认 %LOCALAPPDATA%\TaoVM\Tools 的 DPAPI 槽位）结构上不会触碰。
# 没有本工具 state\install.json 的目录不认领，不静默删除。

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Root,
    [string]$DataRoot,
    [string]$StartupDir,
    [int]$LockTimeoutSeconds = 0
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'TaoVmToolsPackage.psm1') -Force

try {
    $parameters = @{
        LockTimeoutSeconds = $LockTimeoutSeconds
    }
    if ($Root) { $parameters['Root'] = $Root }
    if ($DataRoot) { $parameters['DataRoot'] = $DataRoot }
    if ($StartupDir) { $parameters['StartupDir'] = $StartupDir }

    $result = Remove-TaoVmToolsInstallation @parameters
    if ($result.Reason -eq 'preview') {
        Write-Host '预览模式：未删除任何内容。'
        exit 0
    }
    if (-not $result.Removed) {
        switch ($result.Reason) {
            'absent' { Write-Host ("未安装（安装根不存在）：{0}" -f $result.Root) }
            default { Write-Host ("未删除任何内容：{0} 不是本工具的安装根（缺少 state\install.json）" -f $result.Root) }
        }
        exit 0
    }

    Write-Host ("已卸载 TaoVM Tools 程序文件：{0}" -f $result.Root) -ForegroundColor Green
    if ($result.StartupRemoved) {
        Write-Host ("  已移除本安装的登录快捷方式：{0}" -f $result.StartupPath)
    }
    if ($result.ConfigRemoved) {
        Write-Host '  已删除有归属且未修改的生成配置 config\agent.json'
    }
    elseif ($result.ConfigKept) {
        Write-Host ("  配置保留：{0}" -f $result.ConfigKeptReason) -ForegroundColor Yellow
    }
    if (@($result.Kept).Count -gt 0) {
        Write-Host ("  安装根内保留（未删除）：{0}" -f (@($result.Kept) -join '、')) -ForegroundColor Yellow
    }
    Write-Host ("  用户数据/身份保留在：{0}" -f $result.DataRoot)
    Write-Host '  DPAPI 身份与配对记录未读取、未修改；需要删除请由用户确认后单独处理。'
    exit 0
}
catch {
    Write-Host ("TaoVM Tools 卸载失败：{0}" -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
