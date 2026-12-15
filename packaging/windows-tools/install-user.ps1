# @author kongweiguang
#
# TaoVM Tools Windows x64 用户级安装（P12/P20 本地开发版，未签名）。
#
# 必须由用户手动运行；不需要管理员权限、不联网、不写注册表、不建计划任务。
# 安装只把固定工具文件放到调用方指定的用户前缀（默认
# %LOCALAPPDATA%\Programs\TaoVM Tools），并把包内非秘密示例配置交接成安装后的
# config\agent.json（store.kind=platform，由 taovm-secure-store 用 DPAPI 保存身份，
# store.path 指向数据根）。安装先冻结包快照并预检全部路径/重解析点/状态/配置/
# 启动项冲突，再以内存备份事务写入；失败回滚旧文件与新建空目录，不留半成品。
# 登录自启动只有显式 -LaunchAtLogin 才生成快捷方式；安装器不会启动 TaoVM Tools、
# 不会执行配对、不会读取或修改真实身份，也不会写入程序文件之外的日志/用户数据。

[CmdletBinding()]
param(
    [string]$Package,
    [string]$Root,
    [string]$DataRoot,
    [string]$AgentConfig,
    [switch]$LaunchAtLogin,
    [string]$StartupDir,
    [switch]$AllowUnsigned,
    [int]$LockTimeoutSeconds = 0
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'TaoVmToolsPackage.psm1') -Force

try {
    if (-not $Package) {
        # 包内脚本位于 tools\，上一级就是包含 manifest.json 的包根。
        $Package = Split-Path -Parent $PSScriptRoot
    }
    $parameters = @{
        Package        = $Package
        AllowUnsigned  = [bool]$AllowUnsigned
        LaunchAtLogin  = [bool]$LaunchAtLogin
        LockTimeoutSeconds = $LockTimeoutSeconds
    }
    if ($Root) { $parameters['Root'] = $Root }
    if ($DataRoot) { $parameters['DataRoot'] = $DataRoot }
    if ($AgentConfig) { $parameters['AgentConfig'] = $AgentConfig }
    if ($StartupDir) { $parameters['StartupDir'] = $StartupDir }

    $result = Install-TaoVmToolsPackage @parameters

    Write-Host ''
    Write-Host ("TaoVM Tools {0} 已安装（用户级）" -f $result.Version) -ForegroundColor Green
    Write-Host ("  安装根    {0}" -f $result.Root)
    Write-Host ("  构建      {0}" -f $result.BuildId)
    Write-Host ("  程序      {0}" -f (Join-Path $result.Root 'bin\taovm-tools.exe'))
    Write-Host ("  配置      {0}（非秘密；不含配对码/运行秘密/密钥）" -f $result.ConfigPath)
    Write-Host ("  数据/身份 {0}（DPAPI 由 taovm-secure-store 保存；本次安装未写）" -f $result.DataRoot)
    Write-Host ("  签名状态  {0}（未签名本地开发版：只做了完整性校验）" -f $result.Signature) -ForegroundColor Yellow
    if ($result.StartupPath) {
        Write-Host ("  登录启动  {0}（仅引用安装后的 taovm-tools 与非秘密配置）" -f $result.StartupPath) -ForegroundColor Yellow
    }
    else {
        Write-Host '  登录启动  未启用（如需要请显式加 -LaunchAtLogin 重新安装）'
    }
    Write-Host ''
    Write-Host '下一步：'
    Write-Host '  手动启动交互式配对： powershell -NoProfile -ExecutionPolicy Bypass -File tools\start-tools.ps1 -Root "<安装根>"'
    Write-Host '  手动启动后台代理：   powershell -NoProfile -ExecutionPolicy Bypass -File tools\start-tools.ps1 -Root "<安装根>" -Agent'
    Write-Host '  卸载程序保留数据：   powershell -NoProfile -ExecutionPolicy Bypass -File tools\uninstall-user.ps1 -Root "<安装根>"'
    exit 0
}
catch {
    Write-Host ("TaoVM Tools 安装失败：{0}" -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
