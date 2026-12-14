# @author kongweiguang
#
# TaoVM Windows x64 安装 / 校验 / 回退 / 卸载端到端冒烟（P21 本地分发，测试专用）。
#
# 这个脚本**不随离线包分发**：`pack` 只复制五个用户脚本。它用一份已生成的包验证
# 随包脚本的真实行为，并且只写系统临时目录里的独立安装根——不接触真实安装、注册表、
# 真实用户数据、正在运行的程序，也不联网。
#
# 为什么要这样测：安装器的正确性取决于“校验失败时到底发生了什么”，而不是返回码。
# 因此每个反向用例都同时断言失败原因和安装区未被改变；正向用例都重新读回状态文件
# 与启动器，而不是相信脚本的输出。
#
# 用法：
#   pwsh -NoProfile -File packaging\windows\tests\lifecycle-smoke.ps1 `
#       -Package target\windows-package\TaoVM-0.1.0-windows-x64
#   pwsh -NoProfile -File ... -Keep      # 保留临时根用于排查

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [string]$WorkRoot,
    [switch]$Keep
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:checks = 0
$script:failures = @()

function Assert-That {
    param([bool]$Condition, [string]$Description)

    # 每个断言都计数：结尾确认“跑过多少个检查”，避免空跑被当成通过。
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

    Assert-That -Condition ($Text.Contains($Needle)) -Description $Description
    if (-not $Text.Contains($Needle)) {
        Write-Host ("         期望包含：{0}" -f $Needle) -ForegroundColor DarkGray
        Write-Host ("         实际输出：{0}" -f ($Text -replace "`r?`n", ' | ')) -ForegroundColor DarkGray
    }
}

function Get-TaoVmTestPowerShell {
    # 用当前宿主自己的 PowerShell 可执行文件跑子进程：这样 PS 5.1 与 7 都能验证，
    # 而不是“在 7 下测一遍就宣称 5.1 可用”。
    if ($PSVersionTable.PSEdition -eq 'Core') {
        return (Join-Path $PSHOME 'pwsh.exe')
    }
    return (Join-Path $PSHOME 'powershell.exe')
}

function Invoke-TaoVmScript {
    param([Parameter(Mandatory)][string]$Script, [string[]]$Arguments = @())

    # 子进程执行是刻意的：脚本用 exit 表达结果，进程内调用会把测试会话一起退出，
    # 也会把 $LASTEXITCODE 与状态混在一起。
    $executable = Get-TaoVmTestPowerShell
    $all = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Script) + $Arguments
    $output = & $executable @all 2>&1
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output   = (@($output) -join "`n")
    }
}

function Get-TaoVmSha256OfFile {
    param([Parameter(Mandatory)][string]$Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-TaoVmTextNoBom {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)

    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Copy-TaoVmTreeForTest {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)

    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    foreach ($item in Get-ChildItem -LiteralPath $Source -Force) {
        $target = Join-Path $Destination $item.Name
        if ($item.PSIsContainer) {
            Copy-TaoVmTreeForTest -Source $item.FullName -Destination $target
        }
        else {
            Copy-Item -LiteralPath $item.FullName -Destination $target -Force
        }
    }
}

function Update-TaoVmFixtureManifest {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Version)

    # 测试专用的“伪造第二版”：改内容后重算清单与摘要，让包在结构上依然自洽。
    # 这段逻辑故意不放进模块——随包分发一个“改写清单”的函数本身就是篡改工具。
    $manifestPath = Join-Path $Root 'manifest.json'
    $manifest = (Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8) | ConvertFrom-Json
    $manifest.package.version = $Version
    foreach ($entry in @($manifest.payload)) {
        $full = Join-Path $Root ($entry.path -replace '/', '\')
        $entry.size = [int64](Get-Item -LiteralPath $full -Force).Length
        $entry.sha256 = Get-TaoVmSha256OfFile -Path $full
    }
    $json = $manifest | ConvertTo-Json -Depth 8
    Write-TaoVmTextNoBom -Path $manifestPath -Text ($json + "`n")
    $digest = Get-TaoVmSha256OfFile -Path $manifestPath
    Write-TaoVmTextNoBom -Path (Join-Path $Root 'SHA256SUMS') -Text ("{0}  manifest.json`n" -f $digest)
    return $digest
}

function New-TaoVmFixturePackage {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination, [Parameter(Mandatory)][string]$Version)

    Copy-TaoVmTreeForTest -Source $Source -Destination $Destination

    # 追加一个字节即可改变内容摘要，不需要真实构建第二份二进制。
    $binary = Join-Path $Destination 'payload\bin\taovm-cli.exe'
    $bytes = [System.IO.File]::ReadAllBytes($binary)
    $extended = New-Object byte[] ($bytes.Length + 1)
    [Array]::Copy($bytes, $extended, $bytes.Length)
    $extended[$bytes.Length] = 0x2a
    [System.IO.File]::WriteAllBytes($binary, $extended)

    return (Update-TaoVmFixtureManifest -Root $Destination -Version $Version)
}

function New-TaoVmZipFromDirectory {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$ArchivePath)

    if (Test-Path -LiteralPath $ArchivePath) {
        Remove-Item -LiteralPath $ArchivePath -Force
    }
    if (-not ('System.IO.Compression.ZipFile' -as [type])) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    }
    [System.IO.Compression.ZipFile]::CreateFromDirectory($Source, $ArchivePath)
    $digest = Get-TaoVmSha256OfFile -Path $ArchivePath
    $name = Split-Path -Leaf $ArchivePath
    Write-TaoVmTextNoBom -Path "$ArchivePath.sha256" -Text ("{0}  {1}`n" -f $digest, $name)
    return $digest
}

function Get-TaoVmZipEntries {
    param([Parameter(Mandatory)][string]$Source)

    # 把包目录读成“条目名 + 字节”，用于在测试里构造异常归档（穿越条目、重复条目等）。
    $base = [System.IO.Path]::GetFullPath($Source).TrimEnd('\', '/')
    $entries = @()
    foreach ($file in Get-ChildItem -LiteralPath $base -Recurse -Force -File) {
        $relative = $file.FullName.Substring($base.Length).TrimStart('\', '/') -replace '\\', '/'
        $entries += [pscustomobject]@{ Name = $relative; Bytes = [System.IO.File]::ReadAllBytes($file.FullName) }
    }
    return $entries
}

function New-TaoVmZipFromEntries {
    param([Parameter(Mandatory)][string]$Destination, [Parameter(Mandatory)]$Entries)

    # 逐条 CreateEntry 才能写出指定名字的条目（例如带 `..` 的穿越名）；同时重算
    # 旁挂摘要，让测试能单独验证“名字校验”而不是被摘要挡在门外。
    if (Test-Path -LiteralPath $Destination) {
        Remove-Item -LiteralPath $Destination -Force
    }
    if (-not ('System.IO.Compression.ZipArchive' -as [type])) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    }
    $stream = [System.IO.File]::Open($Destination, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::ReadWrite)
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($entry in $Entries) {
                $zipEntry = $zip.CreateEntry([string]$entry.Name)
                $output = $zipEntry.Open()
                try {
                    $output.Write($entry.Bytes, 0, $entry.Bytes.Length)
                }
                finally {
                    $output.Dispose()
                }
            }
        }
        finally {
            $zip.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
    $digest = Get-TaoVmSha256OfFile -Path $Destination
    $name = Split-Path -Leaf $Destination
    Write-TaoVmTextNoBom -Path "$Destination.sha256" -Text ("{0}  {1}`n" -f $digest, $name)
    return $digest
}

function Write-TaoVmFixtureManifest {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Manifest)

    # 改写清单后重算 SHA256SUMS：这样测试才能区分“清单自洽但违反契约”与
    # “清单被改所以摘要对不上”两种拒绝。
    $manifestPath = Join-Path $Root 'manifest.json'
    Write-TaoVmTextNoBom -Path $manifestPath -Text ((($Manifest | ConvertTo-Json -Depth 8) + "`n"))
    $digest = Get-TaoVmSha256OfFile -Path $manifestPath
    Write-TaoVmTextNoBom -Path (Join-Path $Root 'SHA256SUMS') -Text ("{0}  manifest.json`n" -f $digest)
    return $digest
}

function Remove-TaoVmFixturePayload {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$RelativePath)

    # 删掉一个负载文件并从清单里去掉对应条目（模拟“删掉回退脚本并重写清单”）。
    $full = Join-Path $Root ($RelativePath -replace '/', '\')
    if (Test-Path -LiteralPath $full -PathType Leaf) {
        Remove-Item -LiteralPath $full -Force
    }
    $manifestPath = Join-Path $Root 'manifest.json'
    $manifest = (Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8) | ConvertFrom-Json
    $manifest.payload = @($manifest.payload | Where-Object { $_.path -ne $RelativePath })
    return (Write-TaoVmFixtureManifest -Root $Root -Manifest $manifest)
}

function Add-TaoVmFixturePayload {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$RelativePath,
        [Parameter(Mandatory)][byte[]]$Bytes
    )

    # 往包里加一个清单也记录、摘要也正确的额外文件（模拟“未规定的文件”）。
    $full = Join-Path $Root ($RelativePath -replace '/', '\')
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $full) | Out-Null
    [System.IO.File]::WriteAllBytes($full, $Bytes)
    $manifestPath = Join-Path $Root 'manifest.json'
    $manifest = (Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8) | ConvertFrom-Json
    $entry = [pscustomobject][ordered]@{
        path   = $RelativePath
        size   = [int64]$Bytes.Length
        sha256 = Get-TaoVmSha256OfFile -Path $full
    }
    $manifest.payload = @(@($manifest.payload) + $entry)
    return (Write-TaoVmFixtureManifest -Root $Root -Manifest $manifest)
}

function Write-TaoVmFixtureState {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][int]$Schema,
        [Parameter(Mandatory)][string]$BuildId,
        [Parameter(Mandatory)][string]$Sha256,
        [Parameter(Mandatory)][string]$Path
    )

    # 测试专用：写一份“字面形状像但未必合法”的 state\current.json（schema、path、
    # 摘要可指定），用于验证卸载的 current-state 判据不会仅凭文件名或形状就认领
    # 非 TaoVM 目录。
    New-Item -ItemType Directory -Force -Path (Join-Path $Root 'state') | Out-Null
    $current = [ordered]@{
        schema      = $Schema
        build       = [ordered]@{
            buildId        = $BuildId
            version        = '0.1.0'
            manifestSha256 = $Sha256
            path           = $Path
        }
        previous    = $null
        activatedAt = '2026-01-01T00:00:00Z'
    }
    Write-TaoVmTextNoBom -Path (Join-Path $Root 'state\current.json') -Text (($current | ConvertTo-Json -Depth 6) + "`n")
}

function Start-TaoVmScript {
    param([Parameter(Mandatory)][string]$Script, [string[]]$Arguments = @())

    # 并发用例需要两个子进程同时跑。Start-Process 把 -ArgumentList 用空格拼成命令
    # 行，所以带空格与中文的路径必须自己加引号。
    $executable = Get-TaoVmTestPowerShell
    $parts = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $Script + '"'))
    foreach ($argument in $Arguments) {
        $parts += ('"' + $argument + '"')
    }
    return Start-Process -FilePath $executable -ArgumentList ($parts -join ' ') -PassThru -WindowStyle Hidden
}

function Open-TaoVmTestMutex {
    param([Parameter(Mandatory)][string]$Root)

    # 与模块同一套命名规则（Get-TaoVmRootMutexName 是纯函数）：测试在进程内持锁，
    # 就能确定性地验证安装会被拦在超时上。
    $base = Get-TaoVmRootMutexName -Root $Root
    foreach ($prefix in @('Global\', 'Local\')) {
        try {
            $name = "$prefix$base"
            $mutex = New-Object System.Threading.Mutex($false, $name)
            return [pscustomobject]@{ Mutex = $mutex; Name = $name }
        }
        catch {
            continue
        }
    }
    throw "无法打开测试互斥体：$base"
}

function Read-TaoVmStateFile {
    param([Parameter(Mandatory)][string]$Root)

    $path = Join-Path $Root 'state\current.json'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return $null
    }
    return ((Get-Content -LiteralPath $path -Raw -Encoding UTF8) | ConvertFrom-Json)
}

function Get-TaoVmBuildCount {
    param([Parameter(Mandatory)][string]$Root)

    $packages = Join-Path $Root 'packages'
    if (-not (Test-Path -LiteralPath $packages -PathType Container)) {
        return 0
    }
    return @(Get-ChildItem -LiteralPath $packages -Directory).Count
}

$packageDirectory = (Resolve-Path -LiteralPath $Package).ProviderPath
$packageDirectory = [System.IO.Path]::GetFullPath($packageDirectory)
if (-not (Test-Path -LiteralPath (Join-Path $packageDirectory 'manifest.json') -PathType Leaf)) {
    throw "不是包目录（缺少 manifest.json）：$packageDirectory"
}
$scripts = Join-Path $packageDirectory 'tools'
foreach ($name in @('install-user.ps1', 'rollback-user.ps1', 'uninstall-user.ps1', 'verify-package.ps1', 'TaoVmPackage.psm1')) {
    if (-not (Test-Path -LiteralPath (Join-Path $scripts $name) -PathType Leaf)) {
        throw "包内缺少脚本 $name；请先用 cargo xtask windows-package pack 生成"
    }
}

if (-not $WorkRoot) {
    $WorkRoot = Join-Path $env:TEMP ("taovm-p21-smoke-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
}
$workBase = [System.IO.Path]::GetFullPath($WorkRoot)
$tempBase = [System.IO.Path]::GetFullPath($env:TEMP)
if (-not $workBase.StartsWith($tempBase, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "冒烟测试根必须位于系统临时目录内：$workBase"
}
if (Test-Path -LiteralPath $workBase) {
    Remove-Item -LiteralPath $workBase -Recurse -Force
}
# 安装根刻意带中文和空格：默认用户目录常含非 ASCII 字符，启动器用 %~dp0 就是为了
# 不在 cmd 的代码页上出问题；带到测试里才能算验证，而不是推理。
$work = Join-Path $workBase '用户 空间'
New-Item -ItemType Directory -Path $work -Force | Out-Null
$installRoot = Join-Path $work 'install'
$fixtureRoot = Join-Path $work 'fixtures'
New-Item -ItemType Directory -Path $fixtureRoot | Out-Null

Write-Host ("TaoVM 生命周期冒烟：包={0}" -f $packageDirectory)
Write-Host ("临时根：{0}" -f $work)
Write-Host ("Shell：{0} {1}" -f $PSVersionTable.PSEdition, $PSVersionTable.PSVersion)

$v1Version = ((Get-Content -LiteralPath (Join-Path $packageDirectory 'manifest.json') -Raw -Encoding UTF8) | ConvertFrom-Json).package.version
$v1Digest = Get-TaoVmSha256OfFile -Path (Join-Path $packageDirectory 'manifest.json')
$v1BuildId = $v1Digest.Substring(0, 16)

$success = $false
try {
    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[1] 包校验'
    # ------------------------------------------------------------------
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $packageDirectory)
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '未签名包默认校验失败'
    Assert-Contains -Text $result.Output -Needle '未签名' -Description '失败原因说明未签名'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $packageDirectory, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '显式接受后可校验包目录'
    Assert-Contains -Text $result.Output -Needle $v1BuildId -Description '校验输出包含构建标识'

    $v2Directory = Join-Path $fixtureRoot ("TaoVM-{0}-windows-x64" -f '0.1.1')
    $v2Digest = New-TaoVmFixturePackage -Source $packageDirectory -Destination $v2Directory -Version '0.1.1'
    $v2BuildId = $v2Digest.Substring(0, 16)
    Assert-That -Condition ($v2BuildId -ne $v1BuildId) -Description '第二版内容不同因而构建标识不同'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $v2Directory, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '第二版夹具通过校验'

    # 真实归档只从包目录生成一次：测试不依赖仓库里的 target 路径。
    $v1Archive = Join-Path $fixtureRoot 'TaoVM-0.1.0-windows-x64.zip'
    [void](New-TaoVmZipFromDirectory -Source $packageDirectory -ArchivePath $v1Archive)
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $v1Archive, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '归档校验通过（旁挂摘要 + 条目哈希）'

    # 删掉回退脚本并重写清单/摘要：清单自洽，但必需文件集合不完整，必须拒绝。
    $droppedDirectory = Join-Path $fixtureRoot 'dropped-rollback'
    Copy-TaoVmTreeForTest -Source $packageDirectory -Destination $droppedDirectory
    [void](Remove-TaoVmFixturePayload -Root $droppedDirectory -RelativePath 'tools/rollback-user.ps1')
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $droppedDirectory, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '缺必需组件（回退脚本）的包校验失败'
    Assert-Contains -Text $result.Output -Needle '缺少必需文件' -Description '失败原因说明缺少必需文件'
    Assert-Contains -Text $result.Output -Needle 'rollback-user.ps1' -Description '失败原因点名缺少的回退脚本'

    # 额外塞入清单未规定的文件（摘要正确）：同样拒绝。
    $extraDirectory = Join-Path $fixtureRoot 'extra-payload'
    Copy-TaoVmTreeForTest -Source $packageDirectory -Destination $extraDirectory
    [void](Add-TaoVmFixturePayload -Root $extraDirectory -RelativePath 'payload/bin/extra.dll' -Bytes ([byte[]](0x4D, 0x5A, 0x40)))
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $extraDirectory, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '含未规定载荷的包校验失败'
    Assert-Contains -Text $result.Output -Needle '未规定的文件' -Description '失败原因说明文件不在规定集合内'

    # Windows 会去掉片段尾空格：`payload/bin/taovm-cli.exe ` 与正常文件名指向同一文件。
    $trailingDirectory = Join-Path $fixtureRoot 'trailing-space'
    Copy-TaoVmTreeForTest -Source $packageDirectory -Destination $trailingDirectory
    $manifestPath = Join-Path $trailingDirectory 'manifest.json'
    $manifest = (Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8) | ConvertFrom-Json
    $manifest.payload[0].path = 'payload/bin/taovm-cli.exe '
    [void](Write-TaoVmFixtureManifest -Root $trailingDirectory -Manifest $manifest)
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $trailingDirectory, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '带尾空格的路径被拒绝'
    Assert-Contains -Text $result.Output -Needle '非法片段' -Description '失败原因说明路径片段非法'

    # 保留设备名（CON/NUL 等）在 Win32 上不能作为普通文件创建。
    $reservedDirectory = Join-Path $fixtureRoot 'reserved-name'
    Copy-TaoVmTreeForTest -Source $packageDirectory -Destination $reservedDirectory
    $manifestPath = Join-Path $reservedDirectory 'manifest.json'
    $manifest = (Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8) | ConvertFrom-Json
    $manifest.payload[0].path = 'payload/NUL'
    [void](Write-TaoVmFixtureManifest -Root $reservedDirectory -Manifest $manifest)
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $reservedDirectory, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description 'Windows 保留设备名被拒绝'
    Assert-Contains -Text $result.Output -Needle '保留设备名' -Description '失败原因说明是保留设备名'

    # 版本号规则两侧一致：`-1` 这类以符号开头的版本 Rust 侧不再产出，PowerShell 侧也拒绝。
    $versionDirectory = Join-Path $fixtureRoot 'bad-version'
    Copy-TaoVmTreeForTest -Source $v2Directory -Destination $versionDirectory
    $manifestPath = Join-Path $versionDirectory 'manifest.json'
    $manifest = (Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8) | ConvertFrom-Json
    $manifest.package.version = '-1'
    [void](Write-TaoVmFixtureManifest -Root $versionDirectory -Manifest $manifest)
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $versionDirectory, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '以符号开头的版本号被拒绝'
    Assert-Contains -Text $result.Output -Needle '版本号' -Description '失败原因说明版本号非法'

    # 归档里夹带穿越条目：校验拒绝，且不得写出任何文件。
    $traversalEntries = @(Get-TaoVmZipEntries -Source $packageDirectory)
    $traversalEntries += [pscustomobject]@{ Name = 'payload/../../escape.exe'; Bytes = [byte[]](0x4D, 0x5A, 0x40) }
    $traversalArchive = Join-Path $fixtureRoot 'traversal.zip'
    [void](New-TaoVmZipFromEntries -Destination $traversalArchive -Entries $traversalEntries)
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $traversalArchive, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '归档内穿越条目校验失败'
    Assert-Contains -Text $result.Output -Needle '非法片段' -Description '失败原因说明归档条目名非法'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $traversalArchive, '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '归档内穿越条目安装失败'
    $escaped = @(Get-ChildItem -LiteralPath $work -Recurse -Force -Filter 'escape.exe' -ErrorAction SilentlyContinue)
    Assert-That -Condition ($escaped.Count -eq 0) -Description '穿越条目没有写出任何文件'

    # 归档字节被改（追加一个字节）但清单与载荷仍自洽：旁挂摘要必须拦住。
    # 归档放回同名文件，让失败原因落在摘要不匹配上而不是文件名不一致。
    $editedDir = Join-Path $fixtureRoot 'edited-zip'
    New-Item -ItemType Directory -Path $editedDir -Force | Out-Null
    $editedZip = Join-Path $editedDir 'TaoVM-0.1.0-windows-x64.zip'
    $zipBytes = [System.IO.File]::ReadAllBytes($v1Archive)
    $appended = New-Object byte[] ($zipBytes.Length + 1)
    [Array]::Copy($zipBytes, $appended, $zipBytes.Length)
    $appended[$zipBytes.Length] = 0x00
    [System.IO.File]::WriteAllBytes($editedZip, $appended)
    Copy-Item -LiteralPath "$v1Archive.sha256" -Destination "$editedZip.sha256" -Force
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Package', $editedZip, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '归档字节被改后校验失败'
    Assert-Contains -Text $result.Output -Needle '归档摘要不匹配' -Description '失败原因指向归档摘要'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[2] 用户级并排安装'
    # ------------------------------------------------------------------
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v1Archive, '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '从归档安装第一版'
    if ($result.ExitCode -ne 0) {
        Write-Host $result.Output -ForegroundColor DarkGray
    }

    $state = Read-TaoVmStateFile -Root $installRoot
    Assert-That -Condition ($null -ne $state) -Description '安装后写入 state\current.json'
    if ($null -eq $state) {
        throw '安装成功但没有状态文件，后续检查无法继续'
    }
    Assert-That -Condition ($state.build.buildId -eq $v1BuildId) -Description '当前构建标识等于清单摘要前缀'
    Assert-That -Condition ((Get-TaoVmBuildCount -Root $installRoot) -eq 1) -Description '安装根只有一个构建目录'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $installRoot ("packages\{0}\manifest.json" -f $v1BuildId)) -PathType Leaf) -Description '构建目录内含清单'
    $launcherText = Get-Content -LiteralPath (Join-Path $installRoot 'TaoVM.cmd') -Raw -Encoding ASCII
    Assert-Contains -Text $launcherText -Needle "packages\$v1BuildId\payload\bin\taovm-desktop.exe" -Description '启动器指向当前构建'
    Assert-Contains -Text $launcherText -Needle '%~dp0' -Description '启动器用 %~dp0 而不写绝对路径'
    Assert-Contains -Text $result.Output -Needle 'rollback-user.ps1 -AllowUnsigned' -Description '安装输出里的回退命令带 -AllowUnsigned'
    $installNote = Get-Content -LiteralPath (Join-Path $packageDirectory 'payload\share\INSTALL.txt') -Raw -Encoding UTF8
    Assert-Contains -Text $installNote -Needle 'rollback-user.ps1 -AllowUnsigned' -Description '包内安装说明的回退命令带 -AllowUnsigned'
    $staging = Join-Path $installRoot '.staging'
    Assert-That -Condition (@(Get-ChildItem -LiteralPath $staging -Force).Count -eq 0) -Description '成功后不残留暂存目录'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $installRoot 'data'))) -Description '安装不创建数据目录'

    $stateText = Get-Content -LiteralPath (Join-Path $installRoot 'state\current.json') -Raw -Encoding UTF8
    if ($env:USERPROFILE) {
        Assert-That -Condition (-not $stateText.Contains($env:USERPROFILE)) -Description '状态文件不记录本机绝对用户路径'
    }

    # 数据目录哨兵：卸载后必须仍存在。它放在安装根内是刻意的“最坏情况”，
    # 用来证明卸载只删自己创建的东西。
    $sentinelDirectory = Join-Path $installRoot 'data'
    New-Item -ItemType Directory -Path $sentinelDirectory -Force | Out-Null
    Write-TaoVmTextNoBom -Path (Join-Path $sentinelDirectory 'sentinel.txt') -Text 'user data'

    $activatedBefore = $state.activatedAt
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v1Archive, '-Root', $installRoot, '-AllowUnsigned')
    $stateAfter = Read-TaoVmStateFile -Root $installRoot
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '重复安装同一构建成功'
    Assert-That -Condition ($stateAfter.activatedAt -eq $activatedBefore) -Description '重复安装不重新激活（状态时间不变）'
    Assert-That -Condition ((Get-TaoVmBuildCount -Root $installRoot) -eq 1) -Description '重复安装不产生第二个构建目录'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[3] 篡改与缺件拒绝'
    # ------------------------------------------------------------------
    $tamperedDirectory = Join-Path $fixtureRoot 'tampered'
    Copy-TaoVmTreeForTest -Source $v2Directory -Destination $tamperedDirectory
    $tamperedBinary = Join-Path $tamperedDirectory 'payload\bin\taovm-mcp.exe'
    $bytes = [System.IO.File]::ReadAllBytes($tamperedBinary)
    $bytes[8] = [byte]([int]$bytes[8] -bxor 0xFF)
    [System.IO.File]::WriteAllBytes($tamperedBinary, $bytes)
    $tamperedArchive = Join-Path $fixtureRoot 'tampered.zip'
    [void](New-TaoVmZipFromDirectory -Source $tamperedDirectory -ArchivePath $tamperedArchive)

    $buildsBefore = Get-TaoVmBuildCount -Root $installRoot
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $tamperedArchive, '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '内容被改的归档安装失败'
    Assert-Contains -Text $result.Output -Needle '哈希不符' -Description '失败原因指向条目哈希'
    Assert-That -Condition ((Get-TaoVmBuildCount -Root $installRoot) -eq $buildsBefore) -Description '失败安装不新增构建目录'
    Assert-That -Condition (@(Get-ChildItem -LiteralPath $staging -Force).Count -eq 0) -Description '失败安装清理暂存目录'
    $stateAfter = Read-TaoVmStateFile -Root $installRoot
    Assert-That -Condition ($stateAfter.build.buildId -eq $v1BuildId) -Description '失败安装不改变当前构建'

    $missingSidecar = Join-Path $fixtureRoot 'no-sidecar.zip'
    Copy-Item -LiteralPath $v1Archive -Destination $missingSidecar -Force
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $missingSidecar, '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '缺少摘要旁挂文件的归档被拒绝'
    Assert-Contains -Text $result.Output -Needle '旁挂文件' -Description '失败原因说明缺少旁挂摘要'

    $foreignRoot = Join-Path $work 'foreign'
    New-Item -ItemType Directory -Path $foreignRoot -Force | Out-Null
    Write-TaoVmTextNoBom -Path (Join-Path $foreignRoot 'keep.txt') -Text 'not a package'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $foreignRoot, '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '非包目录被拒绝'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $foreignRoot 'keep.txt') -PathType Leaf) -Description '被拒绝的来源目录保持原样'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[4] 并排安装与回退'
    # ------------------------------------------------------------------
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v2Directory, '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '从目录安装第二版'
    $state = Read-TaoVmStateFile -Root $installRoot
    Assert-That -Condition ($state.build.buildId -eq $v2BuildId) -Description '当前构建切到第二版'
    Assert-That -Condition ($state.previous.buildId -eq $v1BuildId) -Description '记录可回退的第一版'
    Assert-That -Condition ((Get-TaoVmBuildCount -Root $installRoot) -eq 2) -Description '两个构建并排存在'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '已安装构建校验通过'
    Assert-Contains -Text $result.Output -Needle $v2BuildId -Description '校验输出指向当前构建'

    # 启动器被改指向另一个构建：verify -Installed 必须发现（它逐字节核对启动器），
    # 重装同一构建要能修复启动器。
    $desktopLauncher = Join-Path $installRoot 'TaoVM.cmd'
    $healthyLauncher = Get-Content -LiteralPath $desktopLauncher -Raw -Encoding ASCII
    Write-TaoVmTextNoBom -Path $desktopLauncher -Text ($healthyLauncher.Replace($v2BuildId, $v1BuildId))
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '启动器指向别的构建时校验失败'
    Assert-Contains -Text $result.Output -Needle 'TaoVM.cmd' -Description '失败原因点名被改的启动器'
    Assert-Contains -Text $result.Output -Needle '未指向当前构建' -Description '失败原因说明启动器与当前构建不符'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v2Directory, '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '重装同一构建成功'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '重装同一构建修复了被改的启动器'
    $healthyLauncher = Get-Content -LiteralPath $desktopLauncher -Raw -Encoding ASCII
    Assert-Contains -Text $healthyLauncher -Needle "packages\$v2BuildId\payload\bin\taovm-desktop.exe" -Description '修复后 TaoVM.cmd 指回当前构建'

    # cli 启动器被改：校验失败；回退时当前构建校验给出警告，但仍能切到旧构建（重写启动器）。
    $cliLauncher = Join-Path $installRoot 'TaoVM-cli.cmd'
    $driftedCli = (Get-Content -LiteralPath $cliLauncher -Raw -Encoding ASCII).Replace($v2BuildId, $v1BuildId)
    Write-TaoVmTextNoBom -Path $cliLauncher -Text $driftedCli
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description 'cli 启动器被改时校验失败'
    Assert-Contains -Text $result.Output -Needle 'TaoVM-cli.cmd' -Description '失败原因点名 TaoVM-cli.cmd'

    # 回退同样要求显式接受未签名状态：不带开关必须拒绝，且不改当前构建。
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'rollback-user.ps1') -Arguments @('-Root', $installRoot)
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '回退不带 -AllowUnsigned 被拒绝'
    Assert-Contains -Text $result.Output -Needle '未签名' -Description '回退拒绝原因说明未签名'
    Assert-Contains -Text $result.Output -Needle 'rollback-user.ps1 -AllowUnsigned' -Description '回退失败提示给出带开关的命令'
    $stateBeforeRollback = Read-TaoVmStateFile -Root $installRoot
    Assert-That -Condition ($stateBeforeRollback.build.buildId -eq $v2BuildId) -Description '被拒绝的回退不改变当前构建'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'rollback-user.ps1') -Arguments @('-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '回退到第一版成功'
    Assert-Contains -Text $result.Output -Needle '当前构建未通过校验' -Description '回退提示当前构建（启动器）未通过校验'
    Assert-Contains -Text $result.Output -Needle 'TaoVM-cli.cmd' -Description '回退警告点名被改的启动器'
    $state = Read-TaoVmStateFile -Root $installRoot
    Assert-That -Condition ($state.build.buildId -eq $v1BuildId) -Description '回退后当前构建为第一版'
    Assert-That -Condition ($state.previous.buildId -eq $v2BuildId) -Description '回退后记录第二版为可回退目标'
    $launcherText = Get-Content -LiteralPath (Join-Path $installRoot 'TaoVM.cmd') -Raw -Encoding ASCII
    Assert-Contains -Text $launcherText -Needle "packages\$v1BuildId\payload\bin\taovm-desktop.exe" -Description '回退后启动器指向第一版'
    $cliAfterRollback = Get-Content -LiteralPath $cliLauncher -Raw -Encoding ASCII
    Assert-Contains -Text $cliAfterRollback -Needle "packages\$v1BuildId\payload\bin\taovm-cli.exe" -Description '回退重写了被改的 cli 启动器'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '回退后校验通过（启动器已重写）'

    # 回退目标被移走：必须拒绝，而不是激活一个不存在的目录。
    $v2Installed = Join-Path $installRoot ("packages\{0}" -f $v2BuildId)
    $parked = Join-Path $installRoot 'packages\deadbeefdeadbeef'
    Move-Item -LiteralPath $v2Installed -Destination $parked
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'rollback-user.ps1') -Arguments @('-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '回退目标缺失时拒绝回退'
    Assert-Contains -Text $result.Output -Needle '构建目录不存在' -Description '拒绝原因说明目标目录不存在'
    $state = Read-TaoVmStateFile -Root $installRoot
    Assert-That -Condition ($state.build.buildId -eq $v1BuildId) -Description '目标缺失时当前构建不变'
    Move-Item -LiteralPath $parked -Destination $v2Installed

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[5] 受损构建的自愈与拒绝'
    # ------------------------------------------------------------------
    $installedCli = Join-Path $installRoot ("packages\{0}\payload\bin\taovm-cli.exe" -f $v1BuildId)
    $originalBytes = [System.IO.File]::ReadAllBytes($installedCli)
    $damagedBytes = [System.IO.File]::ReadAllBytes($installedCli)
    $damagedBytes[16] = [byte]([int]$damagedBytes[16] -bxor 0xFF)
    [System.IO.File]::WriteAllBytes($installedCli, $damagedBytes)

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '已安装构建被改后校验失败'
    Assert-Contains -Text $result.Output -Needle '哈希不符' -Description '失败原因指向文件哈希'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v2Directory, '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '受损时仍可切到健康的第二版'
    $state = Read-TaoVmStateFile -Root $installRoot
    Assert-That -Condition ($state.build.buildId -eq $v2BuildId) -Description '当前构建为第二版'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'rollback-user.ps1') -Arguments @('-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '拒绝回退到被改过的旧构建'
    Assert-Contains -Text $result.Output -Needle '哈希不符' -Description '拒绝原因指向旧构建哈希'
    $state = Read-TaoVmStateFile -Root $installRoot
    Assert-That -Condition ($state.build.buildId -eq $v2BuildId) -Description '拒绝回退后当前构建不变'

    [System.IO.File]::WriteAllBytes($installedCli, $originalBytes)
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $packageDirectory, '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '用完好包修复受损构建成功'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '修复后校验通过'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[6] 卸载保留数据'
    # ------------------------------------------------------------------
    # 卸载保护：只读判据与“非安装根不删任何东西”。
    Import-Module (Join-Path $scripts 'TaoVmPackage.psm1') -Force
    $rootShape = Test-TaoVmInstallRoot -Root $installRoot
    Assert-That -Condition ($rootShape.IsInstallRoot) -Description '已安装目录被识别为 TaoVM 安装根'
    $driveLetter = (Split-Path -Qualifier $installRoot).Substring(0, 1)
    $driveRoot = (Get-PSDrive -Name $driveLetter).Root
    $driveShape = Test-TaoVmInstallRoot -Root $driveRoot
    Assert-That -Condition (-not $driveShape.IsInstallRoot -and $driveShape.Reason -eq 'volume-root') -Description '卷根永远不被识别为安装根'

    $fakeRoot = Join-Path $work 'fake-root'
    New-Item -ItemType Directory -Path (Join-Path $fakeRoot 'state') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $fakeRoot 'packages\deadbeefdeadbeef') -Force | Out-Null
    Write-TaoVmTextNoBom -Path (Join-Path $fakeRoot 'state\history.json') -Text "[]`n"
    Write-TaoVmTextNoBom -Path (Join-Path $fakeRoot 'packages\deadbeefdeadbeef\keep.txt') -Text 'not owned'
    $fakeShape = Test-TaoVmInstallRoot -Root $fakeRoot
    Assert-That -Condition (-not $fakeShape.IsInstallRoot) -Description '只有 history.json 与同名 packages 目录的目录不是安装根'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $fakeRoot)
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '对非安装根卸载不报错（幂等）'
    Assert-Contains -Text $result.Output -Needle '未删除任何内容' -Description '非安装根卸载说明未删除任何内容'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $fakeRoot 'state\history.json') -PathType Leaf) -Description '非安装根的 state 目录未被删除'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $fakeRoot 'packages\deadbeefdeadbeef\keep.txt') -PathType Leaf) -Description '非安装根的 packages 目录未被删除'

    $dataRoot = Get-TaoVmDataRoot
    if ($dataRoot) {
        # 带 -WhatIf 只是多一层保险：分隔检查在 ShouldProcess 之前就会拒绝。
        $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $dataRoot, '-WhatIf')
        Assert-That -Condition ($result.ExitCode -ne 0) -Description '把卸载指向产品数据根被拒绝'
        Assert-Contains -Text $result.Output -Needle '安装根不能' -Description '拒绝原因说明安装根与数据根重叠'
    }

    # 安装/激活失败留下的残留必须能被卸载清除（审查反例：首次失败后 events.log 不存在）。
    # (a) 坏包首次安装：来源校验在创建安装根之前完成，根不应被创建。
    $badFreshRoot = Join-Path $work 'fresh-failed'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $traversalArchive, '-Root', $badFreshRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '坏包首次安装失败'
    Assert-That -Condition (-not (Test-Path -LiteralPath $badFreshRoot)) -Description '坏包首次安装不创建安装根'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $badFreshRoot)
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '对未创建的安装根卸载不报错'

    # (b) 激活写 current.json 失败：把 current.json 先占成目录，让原子替换必定失败。
    $brokenRoot = Join-Path $work 'failed-activation'
    New-Item -ItemType Directory -Path (Join-Path $brokenRoot 'state\current.json') -Force | Out-Null
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v2Directory, '-Root', $brokenRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description 'current.json 无法写入时安装失败'
    $brokenShape = Test-TaoVmInstallRoot -Root $brokenRoot
    Assert-That -Condition ($brokenShape.IsInstallRoot) -Description '激活失败留下的目录仍被识别为安装根（init 事件）'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $brokenRoot 'TaoVM.cmd') -PathType Leaf)) -Description '激活失败后不留下启动器'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $brokenRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '激活失败后的目录没有已安装构建'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $brokenRoot)
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '激活失败残留可被卸载'
    Assert-Contains -Text $result.Output -Needle '已卸载' -Description '卸载确认清理了失败残留'
    Assert-That -Condition (-not (Test-Path -LiteralPath $brokenRoot)) -Description '失败残留的安装根已清除'

    # (c) 只有 init 事件 + packages 目录（根创建后立刻中断）：同样可卸载。
    $initOnlyRoot = Join-Path $work 'init-only'
    New-Item -ItemType Directory -Path (Join-Path $initOnlyRoot 'state') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $initOnlyRoot 'packages') -Force | Out-Null
    Write-TaoVmTextNoBom -Path (Join-Path $initOnlyRoot 'state\events.log') -Text "2026-01-01T00:00:00Z init - -`n"
    $initShape = Test-TaoVmInstallRoot -Root $initOnlyRoot
    Assert-That -Condition ($initShape.IsInstallRoot) -Description '只有 init 事件与 packages 目录的根被识别为安装根'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $initOnlyRoot)
    Assert-That -Condition ($result.ExitCode -eq 0 -and -not (Test-Path -LiteralPath $initOnlyRoot)) -Description '只有 init 事件的残留根被卸载清除'

    # (d) events.log 被删但 current.json 合法：仍能识别并卸载（不因为丢日志就失去恢复手段）。
    $noLogRoot = Join-Path $work 'no-log'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v1Archive, '-Root', $noLogRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '为缺事件日志用例准备安装'
    Remove-Item -LiteralPath (Join-Path $noLogRoot 'state\events.log') -Force
    $noLogShape = Test-TaoVmInstallRoot -Root $noLogRoot
    Assert-That -Condition ($noLogShape.IsInstallRoot -and $noLogShape.Reason -eq 'current-state') -Description '缺 events.log 但状态合法时仍识别为安装根'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $noLogRoot)
    Assert-That -Condition ($result.ExitCode -eq 0 -and -not (Test-Path -LiteralPath $noLogRoot)) -Description '缺事件日志的安装根仍可卸载'

    # (e) 伪造 current.json（schema=99，buildId/摘要/path 形状合法，构建目录里还有带本工具
    #     包标识的清单）：schema 不对就不能凭 current-state 认领目录，卸载不得删除。
    $forgedId = '0123456789abcdef'
    $forgedSha = $forgedId + ('0' * 48)
    $forgedStateRoot = Join-Path $work 'forged-schema'
    New-Item -ItemType Directory -Path (Join-Path $forgedStateRoot "packages\$forgedId") -Force | Out-Null
    Write-TaoVmTextNoBom -Path (Join-Path $forgedStateRoot "packages\$forgedId\manifest.json") -Text '{"package":{"id":"taovm-windows-x64"}}'
    Write-TaoVmFixtureState -Root $forgedStateRoot -Schema 99 -BuildId $forgedId -Sha256 $forgedSha -Path "packages\$forgedId"
    $forgedShape = Test-TaoVmInstallRoot -Root $forgedStateRoot
    Assert-That -Condition (-not $forgedShape.IsInstallRoot) -Description 'schema=99 的伪造 current.json 不被当作安装根'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $forgedStateRoot)
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '对伪造 current.json 目录卸载不报错'
    Assert-Contains -Text $result.Output -Needle '未删除任何内容' -Description '伪造 current.json 的目录不被删除'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $forgedStateRoot 'state\current.json') -PathType Leaf) -Description '伪造 current.json 的 state 目录未被删除'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $forgedStateRoot "packages\$forgedId\manifest.json") -PathType Leaf) -Description '伪造 current.json 的 packages 目录未被删除'

    # (f) schema=1 但 path 不指向 buildId 对应的构建：条目校验就拒绝。
    $forgedPathRoot = Join-Path $work 'forged-path'
    New-Item -ItemType Directory -Path (Join-Path $forgedPathRoot "packages\$forgedId") -Force | Out-Null
    Write-TaoVmTextNoBom -Path (Join-Path $forgedPathRoot "packages\$forgedId\manifest.json") -Text '{"package":{"id":"taovm-windows-x64"}}'
    Write-TaoVmFixtureState -Root $forgedPathRoot -Schema 1 -BuildId $forgedId -Sha256 $forgedSha -Path 'packages\deadbeefdeadbeef'
    $forgedPathShape = Test-TaoVmInstallRoot -Root $forgedPathRoot
    Assert-That -Condition (-not $forgedPathShape.IsInstallRoot) -Description 'path 与 buildId 不一致的 current.json 不被当作安装根'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $forgedPathRoot)
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '对 path 非法的状态目录卸载不报错'
    Assert-Contains -Text $result.Output -Needle '未删除任何内容' -Description 'path 非法的状态目录不被删除'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $forgedPathRoot 'state\current.json') -PathType Leaf) -Description 'path 非法目录的 state 未被删除'

    # (g) schema/path 都合法，但对应的构建目录不存在且没有 events.log：归属无法证明，不删。
    $forgedMissingRoot = Join-Path $work 'forged-missing-build'
    Write-TaoVmFixtureState -Root $forgedMissingRoot -Schema 1 -BuildId $forgedId -Sha256 $forgedSha -Path "packages\$forgedId"
    $forgedMissingShape = Test-TaoVmInstallRoot -Root $forgedMissingRoot
    Assert-That -Condition (-not $forgedMissingShape.IsInstallRoot) -Description '状态指向的构建不存在的目录不被当作安装根'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $forgedMissingRoot)
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '对缺构建的状态目录卸载不报错'
    Assert-Contains -Text $result.Output -Needle '未删除任何内容' -Description '缺构建的状态目录不被删除'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $forgedMissingRoot 'state\current.json') -PathType Leaf) -Description '缺构建目录的 state 未被删除'

    # (h) 真实安装后把 current.json 的 schema 改坏：verify -Installed 报 schema；卸载退回
    #     events.log 判据（失败残留的明确恢复路径），仍能清除整个根。
    $schemaBrokenRoot = Join-Path $work 'schema-broken'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v1Archive, '-Root', $schemaBrokenRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '为损坏状态用例准备安装'
    $realState = Read-TaoVmStateFile -Root $schemaBrokenRoot
    Write-TaoVmFixtureState -Root $schemaBrokenRoot -Schema 99 -BuildId $realState.build.buildId -Sha256 $realState.build.manifestSha256 -Path $realState.build.path
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $schemaBrokenRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description 'schema 不符的状态使已安装构建校验失败'
    Assert-Contains -Text $result.Output -Needle 'schema' -Description '失败原因说明 schema 不受支持'
    $schemaBrokenShape = Test-TaoVmInstallRoot -Root $schemaBrokenRoot
    Assert-That -Condition ($schemaBrokenShape.IsInstallRoot -and $schemaBrokenShape.Reason -eq 'events-log') -Description '状态损坏时退回 events.log 判据仍识别为安装根'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $schemaBrokenRoot)
    Assert-That -Condition ($result.ExitCode -eq 0 -and -not (Test-Path -LiteralPath $schemaBrokenRoot)) -Description '状态损坏的真实安装根仍可卸载清除'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $installRoot, '-WhatIf')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '-WhatIf 预览不报错'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $installRoot 'packages') -PathType Container) -Description '-WhatIf 不删除构建目录'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $installRoot)
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '卸载成功'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $installRoot 'packages'))) -Description '卸载删除构建目录'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $installRoot 'state'))) -Description '卸载删除状态目录'
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $installRoot 'TaoVM.cmd'))) -Description '卸载删除启动器'
    Assert-That -Condition (Test-Path -LiteralPath (Join-Path $sentinelDirectory 'sentinel.txt') -PathType Leaf) -Description '卸载保留安装根内的 data 目录'
    Assert-Contains -Text $result.Output -Needle '用户数据' -Description '卸载说明数据保留位置'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'uninstall-user.ps1') -Arguments @('-Root', $installRoot)
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '重复卸载不报错'
    Assert-Contains -Text $result.Output -Needle '未删除任何内容' -Description '重复卸载说明未删除任何内容'

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $installRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -ne 0) -Description '卸载后校验已安装构建失败'
    Assert-Contains -Text $result.Output -Needle '没有安装记录' -Description '失败原因说明没有安装记录'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[7] 安装根互斥体与并发安装'
    # ------------------------------------------------------------------
    $concurrentRoot = Join-Path $work 'concurrent'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v1Archive, '-Root', $concurrentRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '为并发用例准备初始安装'

    $held = Open-TaoVmTestMutex -Root $concurrentRoot
    try {
        [void]$held.Mutex.WaitOne(2000)
        $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v2Directory, '-Root', $concurrentRoot, '-AllowUnsigned', '-LockTimeoutSeconds', '1')
        Assert-That -Condition ($result.ExitCode -ne 0) -Description '安装根被占用时安装超时失败'
        Assert-Contains -Text $result.Output -Needle '正在使用安装根' -Description '失败原因说明安装根被另一个操作占用'
        $stateHeld = Read-TaoVmStateFile -Root $concurrentRoot
        Assert-That -Condition ($stateHeld.build.buildId -eq $v1BuildId) -Description '被锁拒绝的安装不改变当前构建'
        $held.Mutex.ReleaseMutex()
    }
    finally {
        $held.Mutex.Dispose()
    }

    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v2Directory, '-Root', $concurrentRoot, '-AllowUnsigned', '-LockTimeoutSeconds', '5')
    $stateAfterLock = Read-TaoVmStateFile -Root $concurrentRoot
    Assert-That -Condition ($result.ExitCode -eq 0 -and $stateAfterLock.build.buildId -eq $v2BuildId) -Description '锁释放后安装成功并切换构建'

    # 持锁进程被强杀会留下 abandoned 互斥体：下一个操作必须能接管并继续。
    $keeper = Open-TaoVmTestMutex -Root $concurrentRoot
    try {
        $executable = Get-TaoVmTestPowerShell
        $code = "`$m = New-Object System.Threading.Mutex(`$false, '$($keeper.Name)'); [void]`$m.WaitOne(3000); exit 0"
        & $executable -NoProfile -NonInteractive -Command $code | Out-Null
        $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $packageDirectory, '-Root', $concurrentRoot, '-AllowUnsigned', '-LockTimeoutSeconds', '5')
        Assert-That -Condition ($result.ExitCode -eq 0) -Description '接手被中断进程留下的互斥体后安装成功'
    }
    finally {
        $keeper.Mutex.Dispose()
    }

    # 两个安装同时启动：最终状态必须自洽（启动器指向的构建 = 状态记录的构建）。
    $raceRoot = Join-Path $work 'race'
    $procA = Start-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v1Archive, '-Root', $raceRoot, '-AllowUnsigned', '-LockTimeoutSeconds', '60')
    $procB = Start-TaoVmScript -Script (Join-Path $scripts 'install-user.ps1') -Arguments @('-Package', $v2Directory, '-Root', $raceRoot, '-AllowUnsigned', '-LockTimeoutSeconds', '60')
    $procA.WaitForExit()
    $procB.WaitForExit()
    Assert-That -Condition ($procA.ExitCode -eq 0 -and $procB.ExitCode -eq 0) -Description '并发安装的两个进程都成功退出'
    $raceState = Read-TaoVmStateFile -Root $raceRoot
    if ($null -eq $raceState) {
        throw '并发安装后缺少状态文件'
    }
    Assert-That -Condition ((Get-TaoVmBuildCount -Root $raceRoot) -eq 2) -Description '并发安装后两个构建都在'
    $raceLauncher = Get-Content -LiteralPath (Join-Path $raceRoot 'TaoVM.cmd') -Raw -Encoding ASCII
    Assert-Contains -Text $raceLauncher -Needle ("packages\{0}\payload\bin\taovm-desktop.exe" -f $raceState.build.buildId) -Description '并发安装后启动器指向状态记录的构建'
    $result = Invoke-TaoVmScript -Script (Join-Path $scripts 'verify-package.ps1') -Arguments @('-Installed', '-Root', $raceRoot, '-AllowUnsigned')
    Assert-That -Condition ($result.ExitCode -eq 0) -Description '并发安装后已安装构建校验通过'
    $raceStaging = Join-Path $raceRoot '.staging'
    Assert-That -Condition (@(Get-ChildItem -LiteralPath $raceStaging -Force).Count -eq 0) -Description '并发安装后不残留暂存目录'

    # ------------------------------------------------------------------
    Write-Host ''
    Write-Host '[8] 安装脚本没有系统级副作用'
    # ------------------------------------------------------------------
    $forbidden = @('hklm:', 'hkcu:', 'registry::', 'reg add', 'reg.exe', 'new-itemproperty', 'set-itemproperty', 'schtasks', 'new-service', 'setx ', 'netsh ', 'invoke-webrequest', 'invoke-restmethod', 'downloadstring', 'start-bitstransfer', 'c:\users\')
    $violations = @()
    foreach ($file in (Get-ChildItem -LiteralPath $scripts -File)) {
        $text = (Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8).ToLowerInvariant()
        foreach ($token in $forbidden) {
            if ($text.Contains($token)) {
                $violations += ("{0}: {1}" -f $file.Name, $token)
            }
        }
    }
    Assert-That -Condition ($violations.Count -eq 0) -Description '随包脚本未使用注册表/网络/计划任务能力'
    if ($violations.Count -gt 0) {
        Write-Host ($violations -join "`n") -ForegroundColor DarkGray
    }
    Assert-That -Condition (-not (Test-Path -LiteralPath (Join-Path $installRoot 'TaoVM.exe'))) -Description '卸载后未留下替代启动器'

    $success = $true
}
finally {
    Write-Host ''
    if ($Keep) {
        Write-Host ("保留临时根：{0}" -f $workBase)
    }
    else {
        if (Test-Path -LiteralPath $workBase) {
            Remove-Item -LiteralPath $workBase -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host ''
Write-Host ("检查 {0} 项，失败 {1} 项" -f $script:checks, $script:failures.Count)
if ($script:failures.Count -gt 0 -or -not $success) {
    foreach ($failure in $script:failures) {
        Write-Host ("  - {0}" -f $failure) -ForegroundColor Red
    }
    exit 1
}
Write-Host '生命周期冒烟通过' -ForegroundColor Green
exit 0
