# @author kongweiguang
#
# TaoVM Tools Windows x64 用户级安装生命周期冒烟（P12/P20，测试专用）。
#
# 这个脚本不随包分发；只在调用方给的 -WorkRoot（默认系统临时目录）下创建唯一
# 临时子目录，覆盖：确定性未签名打包、校验/篡改拒绝、固定文件集合与秘密/嵌套
# schema 拒绝、含中文/空格前缀的用户级安装、重复安装、模拟 Startup 目录中的可选
# 登录快捷方式、已安装校验、卸载保留模拟数据/身份与未知文件、junction 重解析点
# 隔离、安装预检/回滚事务、锁等待期间替换源包拒绝、篡改 state 路径表与启动项
# 归属保护，以及真实 taovm-tools 二进制的未配对 --agent（临时 store.path，期望
# agent_pairing_required 且不建身份）。所有夹具与安装根都在临时隔离根内，不读真实
# Windows 用户目录/启动项/DPAPI 身份、不启动 VM/GUI、不配对、不访问网络。

[CmdletBinding()]
param(
    [string]$ToolsBinary,
    [string]$WorkRoot,
    [switch]$RequireRealBinary
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:checks = 0
$script:failures = @()

function Assert-That {
    param([bool]$Condition, [Parameter(Mandatory)][string]$Description)

    # 每项断言都计数，结尾确认确实执行过检查，避免空跑被误判为通过。
    $script:checks++
    if ($Condition) {
        Write-Host ("  [ok]   {0}" -f $Description)
    }
    else {
        Write-Host ("  [fail] {0}" -f $Description) -ForegroundColor Red
        $script:failures += $Description
    }
}

function Assert-Contains {
    param([string]$Text, [string]$Needle, [string]$Description)

    # 包含断言同时打印期望/实际，便于离线定位失败原因；仍计入统一断言计数。

    Assert-That -Condition ($Text.Contains($Needle)) -Description $Description
    if (-not $Text.Contains($Needle)) {
        Write-Host ("         期望包含：{0}" -f $Needle) -ForegroundColor DarkGray
        Write-Host ("         实际输出：{0}" -f ($Text -replace "`r?`n", ' | ')) -ForegroundColor DarkGray
    }
}

function Get-TestPowerShell {
    # 使用当前宿主自己的 PowerShell 可执行文件，保证 PS 5.1 与 7 运行的是同一份
    # 子进程脚本，不在测试进程内 exit 影响测试会话。
    if ($PSVersionTable.PSEdition -eq 'Core') {
        return (Join-Path $PSHOME 'pwsh.exe')
    }
    return (Join-Path $PSHOME 'powershell.exe')
}

function Invoke-ScriptFile {
    param([Parameter(Mandatory)][string]$Script, [string[]]$Arguments = @())

    # 独立子进程执行，保留退出码与文本输出，用于验证脚本各入口的失败/成功语义。
    $executable = Get-TestPowerShell
    $all = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Script) + $Arguments
    $output = & $executable @all 2>&1
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output   = (@($output) -join "`n")
    }
}

function Get-Sha256 {
    param([Parameter(Mandatory)][string]$Path)

    # 统一小写 SHA-256 口径，用于确定性/保留策略的逐字节比较。
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-TextNoBom {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)

    # 测试夹具统一 UTF-8 无 BOM；路径父目录不存在时显式创建，全部位于临时根下。
    $directory = Split-Path -Parent $Path
    if ($directory) {
        New-Item -ItemType Directory -Force -Path $directory | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Copy-Tree {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)

    # 逐项复制到临时夹具目录（不复制链接属性），用于构造篡改/缺件等负向包。
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    foreach ($item in Get-ChildItem -LiteralPath $Source -Force) {
        $target = Join-Path $Destination $item.Name
        if ($item.PSIsContainer) {
            Copy-Tree -Source $item.FullName -Destination $target
        }
        else {
            Copy-Item -LiteralPath $item.FullName -Destination $target -Force
        }
    }
}

function New-FixtureBinary {
    param([Parameter(Mandatory)][string]$Path)

    # 打包器只检查 MZ 头；无真实构建时用确定字节夹具验证打包/校验/安装逻辑。
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    $bytes = [byte[]](0x4D, 0x5A) + [System.Text.Encoding]::ASCII.GetBytes("TaoVM synthetic taovm-tools fixture`n")
    [System.IO.File]::WriteAllBytes($Path, $bytes)
}

function Start-ScriptFile {
    param([Parameter(Mandatory)][string]$Script, [string[]]$Arguments = @())

    # 用于并发/锁等待场景的后台子进程；参数逐项加引号以支持中文和空格路径，
    # 子进程只写本次临时根，测试结束前等待退出避免遗留正在写入的进程。
    $executable = Get-TestPowerShell
    $parts = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $Script + '"'))
    foreach ($argument in $Arguments) {
        $parts += ('"' + $argument + '"')
    }
    return Start-Process -FilePath $executable -ArgumentList ($parts -join ' ') -PassThru -WindowStyle Hidden
}

function New-TestJunction {
    param([Parameter(Mandatory)][string]$Link, [Parameter(Mandatory)][string]$Target)

    # 只在临时隔离根内创建 NTFS junction，用于验证安装/卸载对重解析点的拒绝；
    # 不触碰任何真实用户目录。优先 .NET New-Item，失败时退回系统 mklink /J。
    try {
        New-Item -ItemType Junction -Path $Link -Target $Target -ErrorAction Stop | Out-Null
    }
    catch {
        & $env:ComSpec /d /c ('mklink /J "' + $Link + '" "' + $Target + '"') | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "无法创建临时 junction：$Link -> $Target"
        }
    }
    $item = Get-Item -LiteralPath $Link -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
        throw "临时 junction 未生效：$Link"
    }
}

function Set-TestShortcut {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$TargetPath,
        [Parameter(Mandatory)][string]$Arguments,
        [Parameter(Mandatory)][string]$WorkingDirectory,
        [string]$Description = 'test shortcut'
    )

    # 测试内构造/改写模拟启动目录中的 .lnk（只写临时模拟目录，不注册启动项）。
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    $shell = $null
    $shortcut = $null
    try {
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($Path)
        $shortcut.TargetPath = $TargetPath
        $shortcut.Arguments = $Arguments
        $shortcut.WorkingDirectory = $WorkingDirectory
        $shortcut.Description = $Description
        $shortcut.Save()
    }
    finally {
        if ($null -ne $shortcut) { [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($shortcut) }
        if ($null -ne $shell) { [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell) }
    }
}

$scriptDir = Split-Path -Parent $PSScriptRoot
$repository = Split-Path -Parent (Split-Path -Parent $scriptDir)
$modulePath = Join-Path $scriptDir 'TaoVmToolsPackage.psm1'
Import-Module $modulePath -Force

if (-not $WorkRoot) {
    $WorkRoot = $env:TEMP
}
$workBaseRoot = [System.IO.Path]::GetFullPath($WorkRoot)
if (-not (Test-Path -LiteralPath $workBaseRoot -PathType Container)) {
    New-Item -ItemType Directory -Force -Path $workBaseRoot | Out-Null
}
$work = Join-Path $workBaseRoot ('taovm-windows-tools-smoke-' + [guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$outA = Join-Path $work 'out-a'
$outB = Join-Path $work 'out-b'
$fixtureRoot = Join-Path $work 'fixtures'
New-Item -ItemType Directory -Force -Path $fixtureRoot | Out-Null

$realBinary = $null
if ($ToolsBinary) {
    $candidate = [System.IO.Path]::GetFullPath($ToolsBinary)
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw "指定的 -ToolsBinary 不存在：$candidate"
    }
    $realBinary = $candidate
}
else {
    foreach ($candidate in @(
        (Join-Path $repository 'target\release\taovm-tools.exe'),
        (Join-Path $repository 'target\debug\taovm-tools.exe')
    )) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $realBinary = $candidate
            break
        }
    }
}
if ($RequireRealBinary -and -not $realBinary) {
    throw '需要真实 taovm-tools.exe，但未提供 -ToolsBinary 且 target 下没有构建产物'
}

$packagingBinary = $realBinary
if (-not $packagingBinary) {
    $packagingBinary = Join-Path $fixtureRoot 'taovm-tools.exe'
    New-FixtureBinary -Path $packagingBinary
}

Write-Host ("TaoVM Tools 用户包生命周期冒烟")
Write-Host ("  临时根：{0}" -f $work)
Write-Host ("  打包用二进制：{0}" -f $packagingBinary)
if ($realBinary) {
    Write-Host ("  真实二进制：{0}" -f $realBinary)
}
else {
    Write-Host '  真实二进制：未找到（后续未配对 --agent 用例跳过；加 -RequireRealBinary 可强制要求）' -ForegroundColor Yellow
}

$success = $false
try {
    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[1] 确定性未签名打包与校验'
    # ------------------------------------------------------------------
    $buildScript = Join-Path $scriptDir 'build-user-package.ps1'
    $r = Invoke-ScriptFile -Script $buildScript -Arguments @('-Binary', $packagingBinary, '-Out', $outA, '-Version', '0.1.0')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '首次离线打包成功'
    if ($r.ExitCode -ne 0) { Write-Host $r.Output -ForegroundColor DarkGray }
    $r = Invoke-ScriptFile -Script $buildScript -Arguments @('-Binary', $packagingBinary, '-Out', $outB, '-Version', '0.1.0')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '第二次离线打包成功'
    if ($r.ExitCode -ne 0) { Write-Host $r.Output -ForegroundColor DarkGray }

    $dirA = Join-Path $outA 'TaoVM-Tools-0.1.0-windows-x64'
    $dirB = Join-Path $outB 'TaoVM-Tools-0.1.0-windows-x64'
    $zipA = "$dirA.zip"
    $zipB = "$dirB.zip"
    foreach ($relative in @('manifest.json', 'SHA256SUMS')) {
        Assert-That -Condition ((Get-Sha256 (Join-Path $dirA $relative)) -eq (Get-Sha256 (Join-Path $dirB $relative))) -Description ("两次打包的 {0} 逐字节一致" -f $relative)
    }
    Assert-That -Condition ((Get-Sha256 $zipA) -eq (Get-Sha256 $zipB)) -Description '两次打包的 ZIP 逐字节一致'
    Assert-That -Condition ((Get-Sha256 "$zipA.sha256") -eq (Get-Sha256 "$zipB.sha256")) -Description '两次打包的旁挂摘要一致'

    $manifest = Get-Content -LiteralPath (Join-Path $dirA 'manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $expectedFiles = @(
        'payload/bin/taovm-tools.exe',
        'payload/share/INSTALL.txt',
        'payload/share/agent-config.example.json',
        'tools/TaoVmToolsPackage.psm1',
        'tools/install-user.ps1',
        'tools/start-tools.ps1',
        'tools/uninstall-user.ps1',
        'tools/verify-package.ps1'
    )
    $actualFiles = @($manifest.payload | ForEach-Object { [string]$_.path })
    Assert-That -Condition (($actualFiles -join "`n") -eq ($expectedFiles -join "`n")) -Description '清单只包含固定二进制、说明、非秘密示例与用户脚本'
    Assert-That -Condition ($manifest.signature.status -eq 'unsigned' -and $manifest.signature.reason -eq 'no-signing-certificate') -Description '清单签名状态固定为 unsigned/no-signing-certificate'
    $example = Get-Content -LiteralPath (Join-Path $dirA 'payload\share\agent-config.example.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-That -Condition ($example.store.kind -eq 'platform') -Description '示例配置使用 platform/DPAPI 存储'
    Assert-That -Condition ((@($example.exec.allowed_programs | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object) -join ',') -eq 'hostname,whoami') -Description '示例配置受信命令只允许 whoami 与 hostname'
    Assert-That -Condition (-not [bool]$example.exec.allow_shell_interpreters) -Description '示例配置禁用 shell 解释器'
    $exampleText = Get-Content -LiteralPath (Join-Path $dirA 'payload\share\agent-config.example.json') -Raw -Encoding UTF8
    $secretPattern = '(?i)(run_secret|pairing_code|pairing_token|private_key|password|token)'
    Assert-That -Condition (-not ($exampleText -match $secretPattern)) -Description '示例配置不含配对码/运行秘密/密钥字段'

    $verifyScript = Join-Path $dirA 'tools\verify-package.ps1'
    $r = Invoke-ScriptFile -Script $verifyScript -Arguments @('-Package', $dirA)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '未签名包默认校验失败'
    Assert-Contains -Text $r.Output -Needle '未签名' -Description '校验失败原因说明未签名'
    $r = Invoke-ScriptFile -Script $verifyScript -Arguments @('-Package', $dirA, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '显式接受未签名后可校验目录'
    $r = Invoke-ScriptFile -Script $verifyScript -Arguments @('-Package', $zipA, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '显式接受未签名后可校验 ZIP（旁挂摘要 + stored 条目）'
    if ($r.ExitCode -ne 0) { Write-Host $r.Output -ForegroundColor DarkGray }

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[2] 篡改、缺件与秘密配置拒绝'
    # ------------------------------------------------------------------
    $tamperRoot = Join-Path $fixtureRoot 'tampered-package'
    Copy-Tree -Source $dirA -Destination $tamperRoot
    $tamperedExe = Join-Path $tamperRoot 'payload\bin\taovm-tools.exe'
    $bytes = [System.IO.File]::ReadAllBytes($tamperedExe)
    $bytes[2] = [byte]($bytes[2] -bxor 0xFF)
    [System.IO.File]::WriteAllBytes($tamperedExe, $bytes)
    $r = Invoke-ScriptFile -Script $verifyScript -Arguments @('-Package', $tamperRoot, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '篡改载荷后目录校验失败'
    Assert-Contains -Text $r.Output -Needle '哈希不符' -Description '篡改拒绝原因指向文件哈希'
    $badRoot = Join-Path $work '不应创建'
    $r = Invoke-ScriptFile -Script (Join-Path $dirA 'tools\install-user.ps1') -Arguments @('-Package', $tamperRoot, '-Root', $badRoot, '-DataRoot', (Join-Path $work 'data-bad'), '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '篡改包安装失败'
    Assert-That -Condition (-not (Test-Path -LiteralPath $badRoot)) -Description '篡改包首次安装不创建安装根'

    $manifestTamper = Join-Path $fixtureRoot 'manifest-tamper'
    Copy-Tree -Source $dirA -Destination $manifestTamper
    $manifestPath = Join-Path $manifestTamper 'manifest.json'
    $manifestText = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)
    [System.IO.File]::WriteAllText($manifestPath, $manifestText.Replace('0.1.0', '0.1.1'), (New-Object System.Text.UTF8Encoding($false)))
    $r = Invoke-ScriptFile -Script $verifyScript -Arguments @('-Package', $manifestTamper, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '篡改清单后校验失败'
    Assert-Contains -Text $r.Output -Needle 'manifest.json 摘要不匹配' -Description '篡改拒绝原因指向 SHA256SUMS'

    $extraRoot = Join-Path $fixtureRoot 'extra-file'
    Copy-Tree -Source $dirA -Destination $extraRoot
    Write-TextNoBom -Path (Join-Path $extraRoot 'payload\bin\extra.dll') -Text 'not allowed'
    $r = Invoke-ScriptFile -Script $verifyScript -Arguments @('-Package', $extraRoot, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '包含清单未规定文件的包校验失败'
    Assert-Contains -Text $r.Output -Needle '未记录的文件' -Description '拒绝原因指向清单未记录文件'

    $missingRoot = Join-Path $fixtureRoot 'missing-file'
    Copy-Tree -Source $dirA -Destination $missingRoot
    Remove-Item -LiteralPath (Join-Path $missingRoot 'tools\start-tools.ps1') -Force
    $r = Invoke-ScriptFile -Script $verifyScript -Arguments @('-Package', $missingRoot, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '缺少固定脚本的包校验失败'
    Assert-Contains -Text $r.Output -Needle '缺失' -Description '拒绝原因指出文件缺失'

    $badConfig = Join-Path $fixtureRoot 'secret-config.json'
    $secretConfig = Get-Content -LiteralPath (Join-Path $dirA 'payload\share\agent-config.example.json') -Raw -Encoding UTF8
    Write-TextNoBom -Path $badConfig -Text ($secretConfig.Replace('"store": {', '"run_secret": "0123456789abcdef0123456789abcdef",' + "`n" + '  "store": {'))
    $secretRoot = Join-Path $work 'secret-should-not-exist'
    $r = Invoke-ScriptFile -Script (Join-Path $dirA 'tools\install-user.ps1') -Arguments @('-Package', $dirA, '-Root', $secretRoot, '-DataRoot', (Join-Path $work 'data-secret'), '-AgentConfig', $badConfig, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '含 run_secret 字段的配置安装被拒绝'
    Assert-Contains -Text $r.Output -Needle '秘密字段' -Description '配置拒绝原因指向秘密字段'
    Assert-That -Condition (-not (Test-Path -LiteralPath $secretRoot)) -Description '秘密配置被拒后不创建安装根'

    $badExecConfig = Join-Path $fixtureRoot 'bad-exec-config.json'
    Write-TextNoBom -Path $badExecConfig -Text ($secretConfig.Replace('"hostname"', '"cmd"'))
    $r = Invoke-ScriptFile -Script (Join-Path $dirA 'tools\install-user.ps1') -Arguments @('-Package', $dirA, '-Root', (Join-Path $work 'exec-should-not-exist'), '-DataRoot', (Join-Path $work 'data-exec'), '-AgentConfig', $badExecConfig, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '白名单外命令的配置安装被拒绝'
    Assert-Contains -Text $r.Output -Needle 'whoami 与 hostname' -Description '配置拒绝原因说明受信命令白名单'

    $tamperedZipDir = Join-Path $fixtureRoot 'tampered-zip'
    New-Item -ItemType Directory -Force -Path $tamperedZipDir | Out-Null
    $tamperedZip = Join-Path $tamperedZipDir 'TaoVM-Tools-0.1.0-windows-x64.zip'
    $zipBytes = [System.IO.File]::ReadAllBytes($zipA)
    $extended = New-Object byte[] ($zipBytes.Length + 1)
    [Array]::Copy($zipBytes, $extended, $zipBytes.Length)
    $extended[$zipBytes.Length] = 0
    [System.IO.File]::WriteAllBytes($tamperedZip, $extended)
    Copy-Item -LiteralPath "$zipA.sha256" -Destination "$tamperedZip.sha256" -Force
    $r = Invoke-ScriptFile -Script $verifyScript -Arguments @('-Package', $tamperedZip, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '归档字节被改后校验失败'
    Assert-Contains -Text $r.Output -Needle '归档摘要不匹配' -Description '拒绝原因指向归档旁挂摘要'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[3] 含中文/空格前缀的用户级安装与重复安装'
    # ------------------------------------------------------------------
    $installRoot = Join-Path $work '用户 空间\Tools 安装 前缀'
    $dataRoot = Join-Path $work '用户 空间\身份 数据 根'
    $startupDir = Join-Path $work '模拟 启动项 目录'
    $packageScripts = Join-Path $dirA 'tools'
    $installScript = Join-Path $packageScripts 'install-user.ps1'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $zipA, '-Root', $installRoot, '-DataRoot', $dataRoot, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '从 ZIP 安装到含中文/空格的自定义前缀成功'
    if ($r.ExitCode -ne 0) { Write-Host $r.Output -ForegroundColor DarkGray }
    $installedExe = Join-Path $installRoot 'bin\taovm-tools.exe'
    $installedConfig = Join-Path $installRoot 'config\agent.json'
    Assert-That -Condition (Test-Path -LiteralPath $installedExe -PathType Leaf) -Description '已安装 bin\taovm-tools.exe'
    Assert-That -Condition (Test-Path -LiteralPath $installedConfig -PathType Leaf) -Description '已交接生成 config\agent.json'
    Assert-That -Condition (-not (Test-Path -LiteralPath $dataRoot)) -Description '安装不创建数据/身份目录'
    Assert-That -Condition (-not (Test-Path -LiteralPath $startupDir)) -Description '未显式选择登录启动时不创建启动目录'
    $installedConfigText = Get-Content -LiteralPath $installedConfig -Raw -Encoding UTF8
    $installedConfigJson = $installedConfigText | ConvertFrom-Json
    Assert-That -Condition ($installedConfigJson.store.kind -eq 'platform') -Description '安装后配置仍用 platform/DPAPI 存储'
    Assert-That -Condition ((Format-TaoVmToolsPath -Path ([string]$installedConfigJson.store.path)) -eq (Format-TaoVmToolsPath -Path $dataRoot)) -Description '安装后 store.path 指向指定数据根'
    Assert-That -Condition (-not $installedConfigText.Contains('__TAOVM_')) -Description '安装后配置无残留占位符'
    Assert-That -Condition (-not ($installedConfigText -match $secretPattern)) -Description '安装后配置不含秘密字段'

    $r = Invoke-ScriptFile -Script (Join-Path $packageScripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '已安装目录校验通过'
    $configHashBefore = Get-Sha256 -Path $installedConfig
    $stateHashBefore = Get-Sha256 -Path (Join-Path $installRoot 'state\install.json')
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $zipA, '-Root', $installRoot, '-DataRoot', $dataRoot, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '重复安装同一包成功'
    Assert-That -Condition ((Get-Sha256 -Path $installedConfig) -eq $configHashBefore) -Description '重复安装保留已有合法配置'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $installRoot 'state\install.json')) -eq $stateHashBefore) -Description '重复安装同一构建不改变安装状态/时间'

    # 已安装二进制被改：verify -Installed 拒绝；重装同一包修复。
    $origBytes = [System.IO.File]::ReadAllBytes($installedExe)
    $damaged = [System.IO.File]::ReadAllBytes($installedExe)
    $damaged[3] = [byte]($damaged[3] -bxor 0x5A)
    [System.IO.File]::WriteAllBytes($installedExe, $damaged)
    $r = Invoke-ScriptFile -Script (Join-Path $packageScripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '已安装文件被改后校验失败'
    Assert-Contains -Text $r.Output -Needle '哈希不符' -Description '已安装篡改拒绝原因指向文件哈希'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $zipA, '-Root', $installRoot, '-DataRoot', $dataRoot, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '重复安装修复被改的已安装文件'
    Assert-That -Condition ((Get-Sha256 -Path $installedExe) -eq (Get-Sha256 -Path (Join-Path $dirA 'payload\bin\taovm-tools.exe'))) -Description '重装后二进制哈希恢复'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[4] 可选登录自启动（临时模拟 Startup 目录）'
    # ------------------------------------------------------------------
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $zipA, '-Root', $installRoot, '-DataRoot', $dataRoot, '-AllowUnsigned', '-LaunchAtLogin', '-StartupDir', $startupDir)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '显式 -LaunchAtLogin 在模拟启动目录生成快捷方式'
    if ($r.ExitCode -ne 0) { Write-Host $r.Output -ForegroundColor DarkGray }
    $shortcutPath = Join-Path $startupDir 'TaoVM Tools.lnk'
    Assert-That -Condition (Test-Path -LiteralPath $shortcutPath -PathType Leaf) -Description '模拟启动目录存在 TaoVM Tools.lnk'
    $shortcut = Get-TaoVmToolsLogonShortcut -Path $shortcutPath
    Assert-That -Condition ($null -ne $shortcut) -Description '快捷方式可被 Shell 只读解析'
    if ($null -ne $shortcut) {
        Assert-Contains -Text $shortcut.Arguments -Needle $installedExe -Description '启动项引用安装后的 taovm-tools.exe'
        Assert-Contains -Text $shortcut.Arguments -Needle $installedConfig -Description '启动项引用安装后的非秘密配置'
        Assert-Contains -Text $shortcut.Arguments -Needle '--agent' -Description '启动项使用 --agent 后台入口'
        Assert-That -Condition (-not ($shortcut.Arguments -match '(?i)(run_secret|pairing_code|pairing_token|private_key|password)')) -Description '启动项命令行不含秘密字段'
        $shortcutRaw = [System.Text.Encoding]::Unicode.GetString([System.IO.File]::ReadAllBytes($shortcutPath))
        Assert-That -Condition (-not ($shortcutRaw -match '(?i)(run_secret|pairing_code|pairing_token|private_key|password)')) -Description '启动项文件不含秘密字段'
    }
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $zipA, '-Root', $installRoot, '-DataRoot', $dataRoot, '-AllowUnsigned', '-LaunchAtLogin', '-StartupDir', $startupDir)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '重复开启登录启动（覆盖本安装自己的快捷方式）成功'

    # 别的同名快捷方式：不覆盖也不认领。
    $foreignStartup = Join-Path $work '外部 启动项'
    New-Item -ItemType Directory -Force -Path $foreignStartup | Out-Null
    Write-TextNoBom -Path (Join-Path $foreignStartup 'TaoVM Tools.lnk') -Text 'foreign shortcut placeholder'
    $foreignRoot = Join-Path $work 'foreign-install'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $foreignRoot, '-DataRoot', (Join-Path $work 'foreign-data'), '-AllowUnsigned', '-LaunchAtLogin', '-StartupDir', $foreignStartup)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '已有外部同名启动项时拒绝覆盖'
    Assert-Contains -Text $r.Output -Needle '同名但不是本安装' -Description '拒绝原因说明启动项归属不符'
    Assert-That -Condition ((Get-Content -LiteralPath (Join-Path $foreignStartup 'TaoVM Tools.lnk') -Raw -Encoding UTF8).Contains('foreign shortcut placeholder')) -Description '外部同名启动项保持原样'
    Assert-That -Condition (-not (Test-Path -LiteralPath $foreignRoot)) -Description '启动项预检失败不创建安装根（无半成品）'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[5] 卸载保留模拟用户数据/身份与未知文件'
    # ------------------------------------------------------------------
    New-Item -ItemType Directory -Force -Path $dataRoot | Out-Null
    Write-TextNoBom -Path (Join-Path $dataRoot 'identity.dpapi') -Text 'simulated dpapi identity sentinel'
    Write-TextNoBom -Path (Join-Path $dataRoot 'pairing.guest.v1.dpapi') -Text 'simulated pairing record sentinel'
    $identityHash = Get-Sha256 -Path (Join-Path $dataRoot 'identity.dpapi')
    $unknownDir = Join-Path $installRoot 'data'
    New-Item -ItemType Directory -Force -Path $unknownDir | Out-Null
    Write-TextNoBom -Path (Join-Path $unknownDir 'keep.txt') -Text 'unknown user data in prefix'

    $uninstallScript = Join-Path $packageScripts 'uninstall-user.ps1'
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $dataRoot, '-DataRoot', $dataRoot)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '把卸载根指向数据/身份根被拒绝'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $dataRoot 'identity.dpapi')) -eq $identityHash) -Description '被拒绝的卸载未触碰身份哨兵'

    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $installRoot, '-DataRoot', $dataRoot, '-StartupDir', $startupDir)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '卸载成功（显式传入自定义 -StartupDir 后移除启动项）'
    if ($r.ExitCode -ne 0) { Write-Host $r.Output -ForegroundColor DarkGray }
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $installRoot 'bin'))) -Description '卸载删除程序 bin 目录'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $installRoot 'tools'))) -Description '卸载删除 tools 目录'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $installRoot 'share'))) -Description '卸载删除 share 目录'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $installRoot 'state'))) -Description '卸载删除 state 目录'
    Assert-That -Condition (-not (Test-Path -LiteralPath $shortcutPath)) -Description '卸载移除本安装创建的模拟登录快捷方式'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $dataRoot 'identity.dpapi')) -eq $identityHash) -Description '卸载保留模拟 DPAPI 身份文件'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $dataRoot 'pairing.guest.v1.dpapi') -PathType Leaf) -Description '卸载保留模拟配对记录'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $installRoot 'data\keep.txt') -PathType Leaf) -Description '卸载保留安装根内未知用户文件'
    Assert-Contains -Text $r.Output -Needle '用户数据/身份保留' -Description '卸载输出说明数据/身份保留位置'

    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $installRoot, '-DataRoot', $dataRoot, '-StartupDir', $startupDir)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '重复卸载成功（幂等）'
    Assert-Contains -Text $r.Output -Needle '未删除任何内容' -Description '重复卸载说明无安装记录且不删除'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[6] 未配对 --agent 保持 pairing_required 且不创建身份（真实二进制）'
    # ------------------------------------------------------------------
    if ($realBinary) {
        $agentRoot = Join-Path $work '后台 代理\安装 根'
        $agentData = Join-Path $work '后台 代理\身份 存储'
        $agentStaging = Join-Path $work '后台 代理\暂存'
        $agentLog = Join-Path $work '后台 代理\日志\agent.log'
        $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $agentRoot, '-DataRoot', $agentData, '-AllowUnsigned')
        Assert-That -Condition ($r.ExitCode -eq 0) -Description '为未配对 --agent 用例安装真实二进制包'
        $agentConfigPath = Join-Path $agentRoot 'config\agent.json'
        # 生成测试专用非秘密配置：隔离 store.path/staging、内存文本适配器、绝不连接。
        $agentConfig = Get-Content -LiteralPath $agentConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $agentConfig.peer = '127.0.0.1:9'
        $agentConfig.peer_transport = 'loopback'
        $agentConfig.machine_uuid = [guid]::NewGuid().ToString()
        $agentConfig.transfer.staging_root = $agentStaging
        $agentConfig.transfer.text_sync.adapter = 'memory'
        $agentConfig.transfer.text_sync.direction = 'both'
        $agentConfig.store = [pscustomobject]@{ kind = 'platform'; path = $agentData }
        $agentConfig.exec = $null
        $agentConfig.agent = [pscustomobject]@{
            max_attempts = 1
            retry_window_ms = 1000
            slow_retry_ms = 1000
            approval_poll_ms = 100
            approval_poll_max_ms = 100
            backoff_ms = 50
            poll_ms = 50
            max_ticks = 1
        }
        $agentConfigText = ($agentConfig | ConvertTo-Json -Depth 16) + "`n"
        Write-TextNoBom -Path $agentConfigPath -Text $agentConfigText
        $r = Invoke-ScriptFile -Script (Join-Path $agentRoot 'tools\start-tools.ps1') -Arguments @('-Root', $agentRoot, '-Config', $agentConfigPath, '-Agent', '-LogPath', $agentLog)
        Assert-That -Condition ($r.ExitCode -eq 3) -Description '未配对 --agent 退出码为 3（pairing_required 类）'
        Assert-Contains -Text $r.Output -Needle 'agent_pairing_required' -Description '未配对 --agent 输出 agent_pairing_required'
        Assert-That -Condition (Test-Path -LiteralPath $agentLog -PathType Leaf) -Description '后台启动脚本写入事件日志'
        if (Test-Path -LiteralPath $agentLog -PathType Leaf) {
            $logText = Get-Content -LiteralPath $agentLog -Raw -Encoding UTF8
            Assert-Contains -Text $logText -Needle 'guest_identity_missing' -Description '日志记录 guest_identity_missing 原因'
            Assert-That -Condition (-not ($logText -match $secretPattern)) -Description '后台日志不含配对码/运行秘密/密钥字段'
        }
        $createdIdentity = @(Get-ChildItem -LiteralPath $agentData -Recurse -Force -Filter '*.dpapi' -ErrorAction SilentlyContinue)
        Assert-That -Condition ($createdIdentity.Count -eq 0) -Description '未配对 --agent 不在数据目录创建身份槽'
        Assert-That -Condition (-not (Test-Path -LiteralPath $agentData)) -Description '未配对 --agent 不创建数据/身份目录'
    }
    else {
        Write-Host '  [skip] 未提供真实 taovm-tools.exe，跳过 --agent 未配对用例' -ForegroundColor Yellow
    }

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[7] 重解析点（junction）隔离与越界删除拒绝'
    # ------------------------------------------------------------------
    $reparseBase = Join-Path $work 'reparse-tests'
    New-Item -ItemType Directory -Force -Path $reparseBase | Out-Null

    # 安装根本身是 junction 指向普通目录：必须预检拒绝，目标目录不能出现安装产物。
    $rootTarget = Join-Path $reparseBase 'root-target'
    New-Item -ItemType Directory -Force -Path $rootTarget | Out-Null
    Write-TextNoBom -Path (Join-Path $rootTarget 'keep.txt') -Text 'junction target sentinel'
    $junctionRoot = Join-Path $reparseBase 'junction-root'
    New-TestJunction -Link $junctionRoot -Target $rootTarget
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $junctionRoot, '-DataRoot', (Join-Path $reparseBase 'data-root-junction'), '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '安装根为 junction 时安装被拒绝'
    Assert-Contains -Text $r.Output -Needle '重解析点' -Description '拒绝原因说明重解析点'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $rootTarget 'bin'))) -Description 'junction 根安装失败不在目标目录创建程序文件'
    Assert-That -Condition ((Get-Content -LiteralPath (Join-Path $rootTarget 'keep.txt') -Raw -Encoding UTF8) -eq 'junction target sentinel') -Description 'junction 根目标哨兵保持原样'

    # 数据根是 junction（即使字符串与安装根不重叠）也必须拒绝，防止写入/卸载落到身份目录。
    $dataTarget = Join-Path $reparseBase 'data-target'
    New-Item -ItemType Directory -Force -Path $dataTarget | Out-Null
    Write-TextNoBom -Path (Join-Path $dataTarget 'identity.dpapi') -Text 'data target sentinel'
    $junctionData = Join-Path $reparseBase 'junction-data'
    New-TestJunction -Link $junctionData -Target $dataTarget
    $dataJunctionRoot = Join-Path $reparseBase 'normal-root-a'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $dataJunctionRoot, '-DataRoot', $junctionData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '数据根为 junction 时安装被拒绝'
    Assert-Contains -Text $r.Output -Needle '重解析点' -Description '数据根拒绝原因说明重解析点'
    Assert-That -Condition (-not (Test-Path -LiteralPath $dataJunctionRoot)) -Description '数据根 junction 预检失败不创建安装根'
    Assert-That -Condition ((Get-Content -LiteralPath (Join-Path $dataTarget 'identity.dpapi') -Raw -Encoding UTF8) -eq 'data target sentinel') -Description '数据根 junction 目标身份哨兵保持原样'

    # 正常安装后把 bin 换成指向外部目录的 junction：卸载必须整体预检失败且不删任何文件。
    $junctionInstalledRoot = Join-Path $reparseBase 'installed-root'
    $junctionInstalledData = Join-Path $reparseBase 'installed-data'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $junctionInstalledRoot, '-DataRoot', $junctionInstalledData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为重解析点卸载用例准备正常安装'
    $externalBin = Join-Path $reparseBase 'external-bin'
    New-Item -ItemType Directory -Force -Path $externalBin | Out-Null
    Write-TextNoBom -Path (Join-Path $externalBin 'taovm-tools.exe') -Text 'external bin sentinel'
    $externalBinHash = Get-Sha256 -Path (Join-Path $externalBin 'taovm-tools.exe')
    Rename-Item -LiteralPath (Join-Path $junctionInstalledRoot 'bin') -NewName 'bin-original'
    New-TestJunction -Link (Join-Path $junctionInstalledRoot 'bin') -Target $externalBin
    $stateBeforeReparseUninstall = Get-Sha256 -Path (Join-Path $junctionInstalledRoot 'state\install.json')
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $junctionInstalledRoot, '-DataRoot', $junctionInstalledData)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description 'bin 为 junction 时卸载被拒绝'
    Assert-Contains -Text $r.Output -Needle '重解析点' -Description '卸载拒绝原因说明重解析点'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $externalBin 'taovm-tools.exe')) -eq $externalBinHash) -Description 'bin junction 外部目标文件未被删除'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $junctionInstalledRoot 'state\install.json')) -eq $stateBeforeReparseUninstall) -Description '卸载预检失败不删除安装状态/其它程序文件'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $junctionInstalledRoot 'bin-original\taovm-tools.exe') -PathType Leaf) -Description '卸载预检失败保留原有 bin 目录'

    # 登录自启动安装后把 logs 换成 junction：卸载拒绝且不删启动快捷方式/外部日志。
    $junctionLogsRoot = Join-Path $reparseBase 'logs-root'
    $junctionLogsData = Join-Path $reparseBase 'logs-data'
    $junctionLogsStartup = Join-Path $reparseBase 'logs-startup'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $junctionLogsRoot, '-DataRoot', $junctionLogsData, '-AllowUnsigned', '-LaunchAtLogin', '-StartupDir', $junctionLogsStartup)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为 logs junction 卸载用例准备安装'
    $externalLogs = Join-Path $reparseBase 'external-logs'
    New-Item -ItemType Directory -Force -Path $externalLogs | Out-Null
    Write-TextNoBom -Path (Join-Path $externalLogs 'agent.log') -Text 'external log sentinel'
    $externalLogHash = Get-Sha256 -Path (Join-Path $externalLogs 'agent.log')
    Rename-Item -LiteralPath (Join-Path $junctionLogsRoot 'logs') -NewName 'logs-original'
    New-TestJunction -Link (Join-Path $junctionLogsRoot 'logs') -Target $externalLogs
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $junctionLogsRoot, '-DataRoot', $junctionLogsData, '-StartupDir', $junctionLogsStartup)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description 'logs 为 junction 时卸载被拒绝'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $externalLogs 'agent.log')) -eq $externalLogHash) -Description 'logs junction 外部日志未被删除'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $junctionLogsRoot 'state\install.json') -PathType Leaf) -Description 'logs junction 卸载失败保留安装状态'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $junctionLogsStartup 'TaoVM Tools.lnk') -PathType Leaf) -Description 'logs junction 卸载失败保留启动快捷方式'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[8] 嵌套配置 schema/秘密字段与现有坏配置预检（失败不写程序）'
    # ------------------------------------------------------------------
    $exampleText = Get-Content -LiteralPath (Join-Path $dirA 'payload\share\agent-config.example.json') -Raw -Encoding UTF8
    $nestedSecretConfig = Join-Path $fixtureRoot 'nested-secret-config.json'
    $nestedSecret = $exampleText | ConvertFrom-Json
    $nestedSecret | Add-Member -NotePropertyName 'files' -NotePropertyValue ([pscustomobject]@{
        roots = @([pscustomobject]@{
            id = 'r'
            path = (Join-Path $work 'files-root')
            access = 'read_only'
            secret_key = 'SENTINEL_SECRET_VALUE'
        })
    }) -Force
    Write-TextNoBom -Path $nestedSecretConfig -Text (($nestedSecret | ConvertTo-Json -Depth 16) + "`n")
    $nestedSecretRoot = Join-Path $work 'nested-secret-root'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $nestedSecretRoot, '-DataRoot', (Join-Path $work 'nested-secret-data'), '-AgentConfig', $nestedSecretConfig, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description 'files.roots 元素含 secret_key 时安装被拒绝'
    Assert-Contains -Text $r.Output -Needle '秘密字段' -Description '嵌套秘密字段拒绝原因指向秘密字段'
    Assert-That -Condition (-not $r.Output.Contains('SENTINEL_SECRET_VALUE')) -Description '拒绝输出不回显秘密字段值'
    Assert-That -Condition (-not (Test-Path -LiteralPath $nestedSecretRoot)) -Description '嵌套秘密配置被拒后不创建安装根/配置'

    $nestedUnknownConfig = Join-Path $fixtureRoot 'nested-unknown-config.json'
    $nestedUnknown = $exampleText | ConvertFrom-Json
    $nestedUnknown | Add-Member -NotePropertyName 'files' -NotePropertyValue ([pscustomobject]@{
        roots = @([pscustomobject]@{ id = 'r'; path = (Join-Path $work 'files-root'); access = 'read_only'; extra_field = 'x' })
    }) -Force
    Write-TextNoBom -Path $nestedUnknownConfig -Text (($nestedUnknown | ConvertTo-Json -Depth 16) + "`n")
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', (Join-Path $work 'nested-unknown-root'), '-DataRoot', (Join-Path $work 'nested-unknown-data'), '-AgentConfig', $nestedUnknownConfig, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description 'files.roots 元素含未知字段时安装被拒绝'
    Assert-Contains -Text $r.Output -Needle '不支持的字段' -Description '嵌套未知字段拒绝原因指向 schema'

    $apiKeyConfig = Join-Path $fixtureRoot 'apikey-config.json'
    $apiKeyConfigText = $exampleText.Replace('"store": {', '"client_secret": "x",' + "`n" + '  "store": {')
    Write-TextNoBom -Path $apiKeyConfig -Text $apiKeyConfigText
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', (Join-Path $work 'apikey-root'), '-DataRoot', (Join-Path $work 'apikey-data'), '-AgentConfig', $apiKeyConfig, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0 -and $r.Output.Contains('秘密字段')) -Description 'client_secret 等扩展秘密字段名也被拒绝'

    $validNestedConfig = Join-Path $fixtureRoot 'valid-nested-config.json'
    $validNested = $exampleText | ConvertFrom-Json
    $validNested | Add-Member -NotePropertyName 'files' -NotePropertyValue ([pscustomobject]@{
        roots = @([pscustomobject]@{ id = 'docs'; path = (Join-Path $work 'files-root'); access = 'read_only' })
    }) -Force
    Write-TextNoBom -Path $validNestedConfig -Text (($validNested | ConvertTo-Json -Depth 16) + "`n")
    $validNestedRoot = Join-Path $work 'valid-nested-root'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $validNestedRoot, '-DataRoot', (Join-Path $work 'valid-nested-data'), '-AgentConfig', $validNestedConfig, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description 'files.roots 符合 schema 的非秘密配置可安装'

    $invalidExistingRoot = Join-Path $work 'invalid-existing-root'
    $invalidConfigPath = Join-Path $invalidExistingRoot 'config\agent.json'
    Write-TextNoBom -Path $invalidConfigPath -Text ('{"peer":"bad"}' + "`n")
    $invalidExistingHash = Get-Sha256 -Path $invalidConfigPath
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $invalidExistingRoot, '-DataRoot', (Join-Path $work 'invalid-existing-data'), '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '已有无效 config/agent.json 时安装预检失败'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $invalidExistingRoot 'bin'))) -Description '坏配置预检失败不写任何程序文件'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $invalidExistingRoot 'state'))) -Description '坏配置预检失败不写 state'
    Assert-That -Condition ((Get-Sha256 -Path $invalidConfigPath) -eq $invalidExistingHash) -Description '坏配置预检失败保持原配置不变'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[9] 安装事务：升级冲突预检与中途失败回滚'
    # ------------------------------------------------------------------
    $v2Binary = Join-Path $fixtureRoot 'taovm-tools-v2.exe'
    New-FixtureBinary -Path $v2Binary
    $v2Bytes = [System.IO.File]::ReadAllBytes($v2Binary)
    $v2Extended = New-Object byte[] ($v2Bytes.Length + 1)
    [Array]::Copy($v2Bytes, $v2Extended, $v2Bytes.Length)
    $v2Extended[$v2Bytes.Length] = 0x2A
    [System.IO.File]::WriteAllBytes($v2Binary, $v2Extended)
    $outV2 = Join-Path $work 'out-v2'
    $r = Invoke-ScriptFile -Script $buildScript -Arguments @('-Binary', $v2Binary, '-Out', $outV2, '-Version', '0.1.1')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '生成第二版夹具包用于升级事务测试'
    $v2Dir = Join-Path $outV2 'TaoVM-Tools-0.1.1-windows-x64'

    $upgradeRoot = Join-Path $work 'upgrade-root'
    $upgradeData = Join-Path $work 'upgrade-data'
    $upgradeStartup = Join-Path $work 'upgrade-startup'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $upgradeRoot, '-DataRoot', $upgradeData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为升级冲突用例安装第一版'
    $upgradeBinPath = Join-Path $upgradeRoot 'bin\taovm-tools.exe'
    $upgradeStatePath = Join-Path $upgradeRoot 'state\install.json'
    $upgradeConfigPath = Join-Path $upgradeRoot 'config\agent.json'
    $upgradeBinHash = Get-Sha256 -Path $upgradeBinPath
    $upgradeStateHash = Get-Sha256 -Path $upgradeStatePath
    $upgradeConfigHash = Get-Sha256 -Path $upgradeConfigPath
    New-Item -ItemType Directory -Force -Path $upgradeStartup | Out-Null
    Write-TextNoBom -Path (Join-Path $upgradeStartup 'TaoVM Tools.lnk') -Text 'foreign shortcut'
    $foreignShortcutHash = Get-Sha256 -Path (Join-Path $upgradeStartup 'TaoVM Tools.lnk')
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $v2Dir, '-Root', $upgradeRoot, '-DataRoot', $upgradeData, '-AllowUnsigned', '-LaunchAtLogin', '-StartupDir', $upgradeStartup)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '升级时外部同名启动项冲突预检失败'
    Assert-That -Condition ((Get-Sha256 -Path $upgradeBinPath) -eq $upgradeBinHash) -Description '升级冲突失败后旧程序文件未被覆盖'
    Assert-That -Condition ((Get-Sha256 -Path $upgradeStatePath) -eq $upgradeStateHash) -Description '升级冲突失败后旧 state 未被切换'
    Assert-That -Condition ((Get-Sha256 -Path $upgradeConfigPath) -eq $upgradeConfigHash) -Description '升级冲突失败后旧配置保持原样'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $upgradeStartup 'TaoVM Tools.lnk')) -eq $foreignShortcutHash) -Description '升级冲突失败后外部启动项保持原样'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $upgradeRoot 'logs'))) -Description '升级冲突失败不创建日志目录等半成品'

    $rollbackRoot = Join-Path $work 'rollback-root'
    $rollbackData = Join-Path $work 'rollback-data'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $rollbackRoot, '-DataRoot', $rollbackData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为回滚用例安装第一版'
    $rollbackBin = Join-Path $rollbackRoot 'bin\taovm-tools.exe'
    $rollbackTools = Join-Path $rollbackRoot 'tools\TaoVmToolsPackage.psm1'
    $rollbackState = Join-Path $rollbackRoot 'state\install.json'
    $rollbackConfig = Join-Path $rollbackRoot 'config\agent.json'
    $rollbackHashes = @{
        bin = Get-Sha256 -Path $rollbackBin
        tools = Get-Sha256 -Path $rollbackTools
        state = Get-Sha256 -Path $rollbackState
        config = Get-Sha256 -Path $rollbackConfig
    }
    $configLock = [System.IO.File]::Open($rollbackConfig, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $v2Dir, '-Root', $rollbackRoot, '-DataRoot', $rollbackData, '-AgentConfig', $validNestedConfig, '-AllowUnsigned')
    }
    finally {
        $configLock.Dispose()
    }
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '写入配置中途失败时升级返回失败'
    Assert-That -Condition ((Get-Sha256 -Path $rollbackBin) -eq $rollbackHashes.bin) -Description '事务回滚恢复旧二进制'
    Assert-That -Condition ((Get-Sha256 -Path $rollbackTools) -eq $rollbackHashes.tools) -Description '事务回滚恢复旧脚本模块'
    Assert-That -Condition ((Get-Sha256 -Path $rollbackState) -eq $rollbackHashes.state) -Description '事务回滚保持旧 state'
    Assert-That -Condition ((Get-Sha256 -Path $rollbackConfig) -eq $rollbackHashes.config) -Description '事务回滚保持旧配置原样'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[10] 校验后替换源包不生效（冻结快照 + 锁内复验）'
    # ------------------------------------------------------------------
    $swapPkg = Join-Path $fixtureRoot 'swap-package'
    Copy-Tree -Source $dirA -Destination $swapPkg
    $swapRoot = Join-Path $work 'swap-root'
    $swapData = Join-Path $work 'swap-data'
    $heldLock = Lock-TaoVmToolsRoot -Root $swapRoot -TimeoutSeconds 5
    $swapProcess = $null
    try {
        $swapProcess = Start-ScriptFile -Script (Join-Path $swapPkg 'tools\install-user.ps1') -Arguments @('-Package', $swapPkg, '-Root', $swapRoot, '-DataRoot', $swapData, '-AllowUnsigned', '-LockTimeoutSeconds', '30')
        Start-Sleep -Milliseconds 800
        $swapBinary = Join-Path $swapPkg 'payload\bin\taovm-tools.exe'
        $swapBytes = [System.IO.File]::ReadAllBytes($swapBinary)
        $swapTampered = New-Object byte[] ($swapBytes.Length + 1)
        [Array]::Copy($swapBytes, $swapTampered, $swapBytes.Length)
        $swapTampered[$swapBytes.Length] = 0x5A
        [System.IO.File]::WriteAllBytes($swapBinary, $swapTampered)
    }
    finally {
        Unlock-TaoVmToolsRoot -Handle $heldLock
    }
    if ($null -ne $swapProcess) {
        Assert-That -Condition ($swapProcess.WaitForExit(30000)) -Description '等待锁的安装进程在锁释放后结束'
        Assert-That -Condition ($swapProcess.ExitCode -ne 0) -Description '锁等待期间被替换的源包安装失败'
    }
    Assert-That -Condition (-not (Test-Path -LiteralPath $swapRoot)) -Description '被替换源包安装失败不创建安装根'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[11] 篡改 state 路径表/启动项归属与用户数据严格保留'
    # ------------------------------------------------------------------
    $tamperedStateRoot = Join-Path $work 'tampered-state-root'
    $tamperedStateData = Join-Path $work 'tampered-state-data'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $tamperedStateRoot, '-DataRoot', $tamperedStateData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为篡改 state 卸载用例准备安装'
    $tamperedConfigPath = Join-Path $tamperedStateRoot 'config\agent.json'
    $tamperedConfig = Get-Content -LiteralPath $tamperedConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $tamperedConfig.peer = '127.0.0.1:12345'
    Write-TextNoBom -Path $tamperedConfigPath -Text (($tamperedConfig | ConvertTo-Json -Depth 16) + "`n")
    $tamperedConfigHash = Get-Sha256 -Path $tamperedConfigPath
    $userLogPath = Join-Path $tamperedStateRoot 'logs\agent.log'
    $otherLogPath = Join-Path $tamperedStateRoot 'logs\user.txt'
    Write-TextNoBom -Path $userLogPath -Text 'user log sentinel'
    Write-TextNoBom -Path $otherLogPath -Text 'other log sentinel'
    $userLogHash = Get-Sha256 -Path $userLogPath
    $otherLogHash = Get-Sha256 -Path $otherLogPath
    $stateJsonPath = Join-Path $tamperedStateRoot 'state\install.json'
    $stateJson = Get-Content -LiteralPath $stateJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $extraEntries = @(
        [pscustomobject][ordered]@{ path = 'config/agent.json'; size = 1; sha256 = ('a' * 64) },
        [pscustomobject][ordered]@{ path = 'logs/agent.log'; size = 1; sha256 = ('b' * 64) },
        [pscustomobject][ordered]@{ path = 'logs/user.txt'; size = 1; sha256 = ('c' * 64) }
    )
    $stateJson.files = @(@($stateJson.files) + $extraEntries)
    $stateJson.config.owned = $true
    $stateJson.config.sha256 = $tamperedConfigHash
    Write-TextNoBom -Path $stateJsonPath -Text (($stateJson | ConvertTo-Json -Depth 10) + "`n")
    $r = Invoke-ScriptFile -Script $verifyScript -Arguments @('-Installed', '-Root', $tamperedStateRoot, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -ne 0) -Description 'state 被注入额外文件记录时已安装校验失败'
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $tamperedStateRoot, '-DataRoot', $tamperedStateData)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '篡改 state 路径表时卸载仍只清固定程序文件且不报错'
    Assert-That -Condition ((Get-Sha256 -Path $tamperedConfigPath) -eq $tamperedConfigHash) -Description '卸载不删除用户修改过的配置（state 篡改无效）'
    Assert-That -Condition ((Get-Sha256 -Path $userLogPath) -eq $userLogHash) -Description '卸载不删除用户 logs\agent.log'
    Assert-That -Condition ((Get-Sha256 -Path $otherLogPath) -eq $otherLogHash) -Description '卸载不删除 logs 下未知用户文件'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $tamperedStateRoot 'bin'))) -Description '篡改 state 卸载仍移除固定程序 bin 目录'

    # 未修改的生成配置可以被安全识别并清理；普通安装卸载后根消失。
    $cleanRoot = Join-Path $work 'clean-root'
    $cleanData = Join-Path $work 'clean-data'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $cleanRoot, '-DataRoot', $cleanData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为干净卸载用例准备安装'
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $cleanRoot, '-DataRoot', $cleanData)
    Assert-That -Condition ($r.ExitCode -eq 0 -and -not (Test-Path -LiteralPath $cleanRoot)) -Description '未修改生成配置与空目录被卸载清除'

    # 用户修改过的快捷方式：不覆盖、不删除，重装失败不改旧程序。
    $modifiedStartupRoot = Join-Path $work 'modified-startup-root'
    $modifiedStartupData = Join-Path $work 'modified-startup-data'
    $modifiedStartupDir = Join-Path $work 'modified-startup-dir'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $modifiedStartupRoot, '-DataRoot', $modifiedStartupData, '-AllowUnsigned', '-LaunchAtLogin', '-StartupDir', $modifiedStartupDir)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为修改启动项用例准备安装'
    $modifiedShortcut = Join-Path $modifiedStartupDir 'TaoVM Tools.lnk'
    $existingShortcut = Get-TaoVmToolsLogonShortcut -Path $modifiedShortcut
    Set-TestShortcut -Path $modifiedShortcut -TargetPath $existingShortcut.TargetPath -Arguments $existingShortcut.Arguments -WorkingDirectory $existingShortcut.WorkingDirectory -Description 'user modified shortcut'
    $modifiedShortcutHash = Get-Sha256 -Path $modifiedShortcut
    $modifiedBinHash = Get-Sha256 -Path (Join-Path $modifiedStartupRoot 'bin\taovm-tools.exe')
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $v2Dir, '-Root', $modifiedStartupRoot, '-DataRoot', $modifiedStartupData, '-AllowUnsigned', '-LaunchAtLogin', '-StartupDir', $modifiedStartupDir)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '用户修改过的启动项存在时重装拒绝覆盖'
    Assert-That -Condition ((Get-Sha256 -Path $modifiedShortcut) -eq $modifiedShortcutHash) -Description '被拒绝的重装不改变用户修改过的启动项'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $modifiedStartupRoot 'bin\taovm-tools.exe')) -eq $modifiedBinHash) -Description '被拒绝的重装不替换旧程序文件'
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $modifiedStartupRoot, '-DataRoot', $modifiedStartupData, '-StartupDir', $modifiedStartupDir)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '用户修改过的启动项存在时卸载仍清理程序文件'
    Assert-That -Condition ((Get-Sha256 -Path $modifiedShortcut) -eq $modifiedShortcutHash) -Description '卸载保留用户修改过的启动项'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $modifiedStartupRoot 'bin'))) -Description '卸载清理固定程序文件不因启动项被修改而中止'

    # 未启用登录启动时，用户自建同名快捷方式绝不能被卸载删除。
    $foreignUninstallRoot = Join-Path $work 'foreign-uninstall-root'
    $foreignUninstallData = Join-Path $work 'foreign-uninstall-data'
    $foreignUninstallStartup = Join-Path $work 'foreign-uninstall-startup'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $foreignUninstallRoot, '-DataRoot', $foreignUninstallData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为未启用启动项卸载用例准备安装'
    $foreignShortcutPath = Join-Path $foreignUninstallStartup 'TaoVM Tools.lnk'
    New-Item -ItemType Directory -Force -Path $foreignUninstallStartup | Out-Null
    $foreignExpectedCommand = Get-TaoVmToolsLogonCommand -Root $foreignUninstallRoot -ConfigPath (Join-Path $foreignUninstallRoot 'config\agent.json') -LogPath (Join-Path $foreignUninstallRoot 'logs\agent.log')
    Set-TestShortcut -Path $foreignShortcutPath -TargetPath $foreignExpectedCommand.TargetPath -Arguments $foreignExpectedCommand.Arguments -WorkingDirectory $foreignExpectedCommand.WorkingDirectory -Description 'user own shortcut'
    $foreignUserShortcutHash = Get-Sha256 -Path $foreignShortcutPath
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $foreignUninstallRoot, '-DataRoot', $foreignUninstallData)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '未启用登录启动的安装卸载成功'
    Assert-That -Condition ((Get-Sha256 -Path $foreignShortcutPath) -eq $foreignUserShortcutHash) -Description '卸载不删除未记录在 state 中的用户自建同名快捷方式'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $foreignUninstallRoot 'bin'))) -Description '卸载仍清理程序文件'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[12] 配置归属闭环与启动项路径权限回归'
    # ------------------------------------------------------------------

    # A) 复制另一安装同数据根的生成配置到新根：安装保留但记 owned=false，卸载必须保留并说明。
    $ownerSourceRoot = Join-Path $work 'owner-source-root'
    $ownerSharedData = Join-Path $work 'owner-shared-data'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $ownerSourceRoot, '-DataRoot', $ownerSharedData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为配置归属回归准备源安装'
    $ownerTargetRoot = Join-Path $work 'owner-target-root'
    $ownerTargetConfig = Join-Path $ownerTargetRoot 'config\agent.json'
    $ownerSourceConfig = Join-Path $ownerSourceRoot 'config\agent.json'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ownerTargetConfig) | Out-Null
    Copy-Item -LiteralPath $ownerSourceConfig -Destination $ownerTargetConfig -Force
    $ownerCopiedHash = Get-Sha256 -Path $ownerTargetConfig
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $ownerTargetRoot, '-DataRoot', $ownerSharedData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '已有合法配置且无归属 state 时可安装'
    $ownerState = Get-Content -LiteralPath (Join-Path $ownerTargetRoot 'state\install.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-That -Condition (-not [bool]$ownerState.config.owned) -Description '安装保留既有配置时 state 记录 owned=false'
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $ownerTargetRoot, '-DataRoot', $ownerSharedData)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description 'owned=false 配置的卸载成功（仅清理程序文件）'
    Assert-That -Condition ((Get-Sha256 -Path $ownerTargetConfig) -eq $ownerCopiedHash) -Description '卸载保留 owned=false 的既有配置'
    Assert-Contains -Text $r.Output -Needle '配置保留' -Description '卸载输出说明配置保留'
    Assert-Contains -Text $r.Output -Needle '归属' -Description '配置保留原因说明无法证明归属'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $ownerTargetRoot 'bin'))) -Description 'owned=false 卸载仍清理固定程序文件'

    # B) 用户迁移数据根后重装：hash 变化使 state 记 owned=false，卸载保留修改过的配置。
    $migrateRoot = Join-Path $work 'migrate-root'
    $migrateDataA = Join-Path $work 'migrate-data-a'
    $migrateDataB = Join-Path $work 'migrate-data-b'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $migrateRoot, '-DataRoot', $migrateDataA, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为迁移数据根归属用例准备安装'
    $migrateConfigPath = Join-Path $migrateRoot 'config\agent.json'
    $migrateConfig = Get-Content -LiteralPath $migrateConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $migrateConfig.store.path = $migrateDataB
    $migrateConfig.transfer.staging_root = (Join-Path $migrateDataB 'staging')
    Write-TextNoBom -Path $migrateConfigPath -Text (($migrateConfig | ConvertTo-Json -Depth 16) + "`n")
    $migrateConfigHash = Get-Sha256 -Path $migrateConfigPath
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $migrateRoot, '-DataRoot', $migrateDataB, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '数据根迁移后的合法配置可重装保留'
    $migrateState = Get-Content -LiteralPath (Join-Path $migrateRoot 'state\install.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-That -Condition (-not [bool]$migrateState.config.owned) -Description '配置摘要变化后重装记 owned=false'
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $migrateRoot, '-DataRoot', $migrateDataB)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '迁移配置场景卸载成功'
    Assert-That -Condition ((Get-Sha256 -Path $migrateConfigPath) -eq $migrateConfigHash) -Description '卸载保留用户迁移后的配置'
    Assert-Contains -Text $r.Output -Needle '配置保留' -Description '迁移配置卸载输出说明保留'

    # C) 篡改已安装示例模板不能伪造“未修改”证明：配置必须保留并说明。
    $tamperTemplateRoot = Join-Path $work 'tamper-template-root'
    $tamperTemplateData = Join-Path $work 'tamper-template-data'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $tamperTemplateRoot, '-DataRoot', $tamperTemplateData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为示例模板篡改用例准备安装'
    $tamperTemplateConfig = Join-Path $tamperTemplateRoot 'config\agent.json'
    $tamperTemplateConfigHash = Get-Sha256 -Path $tamperTemplateConfig
    $installedExample = Join-Path $tamperTemplateRoot 'share\agent-config.example.json'
    $exampleRaw = Get-Content -LiteralPath $installedExample -Raw -Encoding UTF8
    Write-TextNoBom -Path $installedExample -Text ($exampleRaw + " " + "`n")
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $tamperTemplateRoot, '-DataRoot', $tamperTemplateData)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '示例模板被篡改时卸载仍完成程序文件清理'
    Assert-That -Condition ((Get-Sha256 -Path $tamperTemplateConfig) -eq $tamperTemplateConfigHash) -Description '示例模板被篡改时卸载保留未改动配置'
    Assert-Contains -Text $r.Output -Needle '配置保留' -Description '示例模板篡改场景输出说明配置保留'
    Assert-Contains -Text $r.Output -Needle '示例模板' -Description '配置保留原因指向示例模板无法证明'

    # D) 自定义 Startup 目录安装：卸载未显式传入时必须预检失败、不删任何文件；传入后才清理。
    $customStartupRoot = Join-Path $work 'custom-startup-root'
    $customStartupData = Join-Path $work 'custom-startup-data'
    $customStartupDir = Join-Path $work 'custom-startup-dir'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $customStartupRoot, '-DataRoot', $customStartupData, '-AllowUnsigned', '-LaunchAtLogin', '-StartupDir', $customStartupDir)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为自定义启动目录权限用例准备安装'
    $customShortcutPath = Join-Path $customStartupDir 'TaoVM Tools.lnk'
    $customShortcutHash = Get-Sha256 -Path $customShortcutPath
    $customBinHash = Get-Sha256 -Path (Join-Path $customStartupRoot 'bin\taovm-tools.exe')
    $customStateHash = Get-Sha256 -Path (Join-Path $customStartupRoot 'state\install.json')
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $customStartupRoot, '-DataRoot', $customStartupData)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '自定义 Startup 目录卸载未显式传入时被拒绝'
    Assert-Contains -Text $r.Output -Needle '显式传入' -Description '拒绝原因要求再次明确传入 -StartupDir'
    Assert-That -Condition ((Get-Sha256 -Path $customShortcutPath) -eq $customShortcutHash) -Description '未传 StartupDir 时自定义启动快捷方式保持原样'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $customStartupRoot 'bin\taovm-tools.exe')) -eq $customBinHash) -Description '预检失败不删除程序文件'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $customStartupRoot 'state\install.json')) -eq $customStateHash) -Description '预检失败不删除安装状态'
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $customStartupRoot, '-DataRoot', $customStartupData, '-StartupDir', $customStartupDir)
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '显式再次传入自定义 StartupDir 后卸载成功'
    Assert-That -Condition (-not (Test-Path -LiteralPath $customShortcutPath)) -Description '显式传入后移除本安装自定义启动项'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $customStartupRoot 'bin'))) -Description '显式传入后清理程序文件'

    # E) 篡改 state.startup 指向安装根外用户快捷方式：未显式传入对应目录时拒绝删除且不删任何文件。
    $stateStartupRoot = Join-Path $work 'state-startup-root'
    $stateStartupData = Join-Path $work 'state-startup-data'
    $r = Invoke-ScriptFile -Script $installScript -Arguments @('-Package', $dirA, '-Root', $stateStartupRoot, '-DataRoot', $stateStartupData, '-AllowUnsigned')
    Assert-That -Condition ($r.ExitCode -eq 0) -Description '为篡改 state.startup 用例准备安装'
    $stateStartupConfig = Join-Path $stateStartupRoot 'config\agent.json'
    $userStartupDir = Join-Path $work '用户 自建 启动'
    $userStartupPath = Join-Path $userStartupDir 'TaoVM Tools.lnk'
    $stateStartupCommand = Get-TaoVmToolsLogonCommand -Root $stateStartupRoot -ConfigPath $stateStartupConfig -LogPath (Join-Path $stateStartupRoot 'logs\agent.log')
    Set-TestShortcut -Path $userStartupPath -TargetPath $stateStartupCommand.TargetPath -Arguments $stateStartupCommand.Arguments -WorkingDirectory $stateStartupCommand.WorkingDirectory -Description $stateStartupCommand.Description
    $userStartupHash = Get-Sha256 -Path $userStartupPath
    $stateStartupStatePath = Join-Path $stateStartupRoot 'state\install.json'
    $stateStartupJson = Get-Content -LiteralPath $stateStartupStatePath -Raw -Encoding UTF8 | ConvertFrom-Json
    $stateStartupJson.startup = [pscustomobject][ordered]@{ enabled = $true; path = $userStartupPath; sha256 = $userStartupHash }
    Write-TextNoBom -Path $stateStartupStatePath -Text (($stateStartupJson | ConvertTo-Json -Depth 10) + "`n")
    $stateStartupStateHash = Get-Sha256 -Path $stateStartupStatePath
    $stateStartupBinHash = Get-Sha256 -Path (Join-Path $stateStartupRoot 'bin\taovm-tools.exe')
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $stateStartupRoot, '-DataRoot', $stateStartupData)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description 'state.startup 指向任意用户路径时卸载被拒绝'
    Assert-Contains -Text $r.Output -Needle '显式传入' -Description '拒绝原因说明不允许按 state 任意路径清理启动项'
    Assert-That -Condition ((Get-Sha256 -Path $userStartupPath) -eq $userStartupHash) -Description '被篡改 state 指向的用户快捷方式未被删除'
    Assert-That -Condition ((Get-Sha256 -Path (Join-Path $stateStartupRoot 'bin\taovm-tools.exe')) -eq $stateStartupBinHash) -Description '启动项路径预检失败不删程序文件'
    Assert-That -Condition ((Get-Sha256 -Path $stateStartupStatePath) -eq $stateStartupStateHash) -Description '启动项路径预检失败不删安装状态'
    $wrongStartupDir = Join-Path $work '另一个 启动目录'
    $r = Invoke-ScriptFile -Script $uninstallScript -Arguments @('-Root', $stateStartupRoot, '-DataRoot', $stateStartupData, '-StartupDir', $wrongStartupDir)
    Assert-That -Condition ($r.ExitCode -ne 0) -Description '传入不匹配的 -StartupDir 时仍拒绝按 state 任意路径清理'
    Assert-That -Condition ((Get-Sha256 -Path $userStartupPath) -eq $userStartupHash) -Description '不匹配 StartupDir 时用户快捷方式保持原样'

    $success = $true
}
finally {
    Write-Host ''
    Write-Host ("临时目录保留：{0}" -f $work)
}

Write-Host ''
Write-Host ("检查 {0} 项，失败 {1} 项" -f $script:checks, $script:failures.Count)
if ($script:failures.Count -gt 0 -or -not $success) {
    foreach ($failure in $script:failures) {
        Write-Host ("  - {0}" -f $failure) -ForegroundColor Red
    }
    exit 1
}
Write-Host 'Windows Tools 用户包生命周期冒烟通过' -ForegroundColor Green
exit 0
