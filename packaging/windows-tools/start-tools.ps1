# @author kongweiguang
#
# TaoVM Tools Windows x64 手动启动入口（P12/P20）。
#
# 只做最小封装：读取安装后的非秘密配置，把配置从 stdin 交给已安装的
# taovm-tools.exe，绝不把配置内容或任何配对码/秘密放进命令行。默认交互式启动
# 由用户在控制终端无回显输入一次性配对码；-Agent 只走后台入口（只用已持久化
# DPAPI 运行凭据，不读配对码、不创建身份、不重置状态），并把 stdout/stderr 追加
# 到显式日志文件。脚本等待子进程退出并原样返回退出码，便于合成宿主验证退出回收；
# 不自动注册登录启动项，也不访问网络或真实身份（配置中的 store.path 决定存储根）。

[CmdletBinding()]
param(
    [string]$Root,
    [string]$Config,
    [string]$LogPath,
    [switch]$Agent
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'TaoVmToolsPackage.psm1') -Force

try {
    $formattedRoot = if ($Root) { Format-TaoVmToolsPath -Path $Root } else { Get-TaoVmToolsDefaultRoot }
    $exe = Join-Path $formattedRoot 'bin\taovm-tools.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "找不到已安装的 taovm-tools.exe：$exe（先运行 install-user.ps1）"
    }
    $configPath = if ($Config) { Format-TaoVmToolsPath -Path $Config } else { Join-Path $formattedRoot 'config\agent.json' }
    $configText = Assert-TaoVmToolsInstalledConfig -Path $configPath

    if ($Agent) {
        if (-not $LogPath) {
            $LogPath = Join-Path $formattedRoot 'logs\agent.log'
        }
        $logFile = Format-TaoVmToolsPath -Path $LogPath
        $logDirectory = Split-Path -Parent $logFile
        if ($logDirectory) {
            New-Item -ItemType Directory -Force -Path $logDirectory | Out-Null
        }
    }
    elseif ($LogPath) {
        throw '-LogPath 只用于 -Agent 模式；交互式配对直接在当前终端显示事件'
    }

    # 只传 --agent 或不传参数：不把配置、配对码或任何秘密放进 argv。
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $exe
    $startInfo.Arguments = if ($Agent) { '--agent' } else { '' }
    $startInfo.WorkingDirectory = $formattedRoot
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardInput = $true
    if ($Agent) {
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $startInfo.CreateNoWindow = $true
    }
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        [void]$process.Start()
        $stdoutTask = $null
        $stderrTask = $null
        if ($Agent) {
            # 先启动异步读取避免子进程输出填满管道阻塞；等待退出后再一次性追加日志。
            $stdoutTask = $process.StandardOutput.ReadToEndAsync()
            $stderrTask = $process.StandardError.ReadToEndAsync()
        }
        # 子进程按 UTF-8 读取 stdin（JSON 中可能含中文路径）；直接写 UTF-8 字节，
        # 避免 Windows PowerShell/.NET 的 StandardInput 文本编码随代码页变化。
        $inputBytes = [System.Text.Encoding]::UTF8.GetBytes($configText)
        $process.StandardInput.BaseStream.Write($inputBytes, 0, $inputBytes.Length)
        $process.StandardInput.BaseStream.Flush()
        $process.StandardInput.Close()
        $process.WaitForExit()
        if ($Agent) {
            $stdout = $stdoutTask.GetAwaiter().GetResult()
            $stderr = $stderrTask.GetAwaiter().GetResult()
            $combined = ''
            if ($stdout) { $combined += $stdout }
            if ($stderr) {
                if ($combined -and -not $combined.EndsWith("`n")) { $combined += "`n" }
                $combined += $stderr
            }
            if ($combined) {
                [System.IO.File]::AppendAllText($logFile, $combined, (New-Object System.Text.UTF8Encoding($false)))
                # 手动 -Agent 也把同一份结构化事件回显到当前输出，便于自动化捕获
                # pairing_required；启动快捷方式的 cmd 重定向仍只写入日志。
                [Console]::Out.Write($combined)
            }
        }
        exit $process.ExitCode
    }
    finally {
        $process.Dispose()
    }
}
catch {
    Write-Host ("TaoVM Tools 启动失败：{0}" -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
