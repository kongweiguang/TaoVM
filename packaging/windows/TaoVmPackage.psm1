# @author kongweiguang
#
# TaoVM Windows x64 用户级安装模块（P21 本地分发）。
#
# 为什么安装逻辑在 PowerShell 而不是 xtask：目标机通常只有 PowerShell，没有 Rust
# 工具链；离线回退与卸载必须能在只拿到安装目录的机器上完成。清单与摘要的生成在
# `cargo xtask windows-package`，两侧独立实现、互为对照：任一侧的路径或摘要规则
# 出错，都会表现为“打包通过但安装拒绝”，而不是装进一个内容不对的程序。
#
# 硬约束（改动前先读）：
# - 只写调用方指定的安装根（默认 %LOCALAPPDATA%\Programs\TaoVM）；不写注册表、
#   不改 PATH、不建计划任务、不联网、不写产品数据根 %LOCALAPPDATA%\TaoVM；
# - 安装根与数据根必须互不包含，卸载因此**结构上**不可能删除用户数据；
# - 每次激活（安装或回退）前都重新校验目标构建的清单与摘要，被改过的旧构建不会
#   被“回退”启用；激活失败不改变当前状态；
# - 未签名包必须由调用方显式确认（-AllowUnsigned），模块不会自行放宽。

Set-StrictMode -Version 2.0

$script:TaoVmPackageId = 'taovm-windows-x64'
$script:TaoVmTarget = 'x86_64-pc-windows-msvc'
$script:TaoVmManifestSchema = 1
$script:TaoVmBuildIdPattern = '^[0-9a-f]{16}$'
$script:TaoVmLaunchers = @('TaoVM.cmd', 'TaoVM-cli.cmd', 'TaoVM-mcp.cmd')
$script:TaoVmHistoryLimit = 200
# 必需载荷集合：清单必须恰好列出这九个文件。清单与摘要表可以一起被改写，如果只把
# 清单当全集，删掉回退脚本再重写清单的包仍会“校验通过”；安装侧与 xtask 按同一
# 集合判定，增删文件必须同时改两边。
$script:TaoVmRequiredPayload = @(
    'payload/bin/taovm-cli.exe',
    'payload/bin/taovm-desktop.exe',
    'payload/bin/taovm-mcp.exe',
    'payload/share/INSTALL.txt',
    'tools/TaoVmPackage.psm1',
    'tools/install-user.ps1',
    'tools/rollback-user.ps1',
    'tools/uninstall-user.ps1',
    'tools/verify-package.ps1'
)
# 包操作默认等待安装根互斥体的秒数；调用方可用 -LockTimeoutSeconds 改。
$script:TaoVmDefaultLockTimeoutSeconds = 60

# ---------------------------------------------------------------------------
# 路径与基础事实
# ---------------------------------------------------------------------------

function Get-TaoVmTimestamp {
    # 状态与日志统一用 UTC：本地时间的夏令时切换会让“哪次激活在前”变得不可比。
    return [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Format-TaoVmPath {
    param([Parameter(Mandatory)][string]$Path)

    # 统一成绝对路径并去掉末尾分隔符，使包含判断不受 `C:\a` 与 `C:\a\` 影响；
    # 盘符根保持 `C:\` 形式，否则会退化成“当前目录所在的 C:”。
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($full -match '^[A-Za-z]:\\?$') {
        return $full.Substring(0, 2) + '\'
    }
    if ($full.Length -gt 1 -and ($full.EndsWith('\') -or $full.EndsWith('/'))) {
        return $full.TrimEnd('\', '/')
    }
    return $full
}

function Test-TaoVmPathWithin {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Container)

    # 判断 Path 是否等于或位于 Container 之内。只做字符串前缀比较，不解析符号
    # 链接或 8.3 短名：这是“安装根与数据根互不包含”的结构检查，不是安全边界，
    # 保守方向是宁可拦住也不放行。
    $candidate = Format-TaoVmPath -Path $Path
    $parent = Format-TaoVmPath -Path $Container
    if ($candidate.Equals($parent, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    $prefix = $parent
    if (-not $prefix.EndsWith('\')) {
        $prefix = $prefix + '\'
    }
    return $candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-TaoVmDefaultRoot {
    # 与产品数据根并列但不同目录：Windows 上程序放 %LOCALAPPDATA%\Programs，
    # 数据留在 %LOCALAPPDATA%\TaoVM。两者分开是“卸载保留数据”的结构前提。
    $base = $env:LOCALAPPDATA
    if (-not $base -and $env:USERPROFILE) {
        $base = Join-Path $env:USERPROFILE 'AppData\Local'
    }
    if (-not $base) {
        throw '无法确定 %LOCALAPPDATA%：请显式指定 -Root'
    }
    return (Format-TaoVmPath -Path (Join-Path $base 'Programs\TaoVM'))
}

function Get-TaoVmDataRoot {
    # 产品数据根只用于提示与边界判断，安装器绝不在其中写文件。无法确定时返回
    # $null（调用方跳过边界检查），而不是猜一个可能错误的路径。
    $base = $env:LOCALAPPDATA
    if (-not $base -and $env:USERPROFILE) {
        $base = Join-Path $env:USERPROFILE 'AppData\Local'
    }
    if (-not $base) {
        return $null
    }
    return (Format-TaoVmPath -Path (Join-Path $base 'TaoVM'))
}

function Assert-TaoVmRootSeparation {
    param([Parameter(Mandatory)][string]$Root)

    # 安装根与数据根互不包含。若安装根落在数据根内，卸载会与用户数据混在一起；
    # 若数据根落在安装根内，卸载会删掉数据。两种情况都直接拒绝，不给“小心一点”
    # 的余地。
    $data = Get-TaoVmDataRoot
    if ($null -eq $data) {
        return
    }
    if (Test-TaoVmPathWithin -Path $Root -Container $data) {
        throw "安装根不能位于产品数据根内：$data"
    }
    if (Test-TaoVmPathWithin -Path $data -Container $Root) {
        throw "安装根不能包含产品数据根：$data（卸载会删除用户数据）"
    }
}

function Assert-TaoVmVersion {
    param([Parameter(Mandatory)][string]$Version)

    # 版本号进入安装目录名与状态文件，只允许不会破坏路径的字符。
    if ($Version.Length -lt 1 -or $Version.Length -gt 32) {
        throw "版本号长度必须在 1..=32 之间：$Version"
    }
    if ($Version -notmatch '^[0-9A-Za-z][0-9A-Za-z._+-]*$') {
        throw "版本号只允许字母、数字与 . - + _：$Version"
    }
    if ($Version.Contains('..')) {
        throw "版本号不能包含两个连续的点：$Version"
    }
}

function Assert-TaoVmPackagePath {
    param([Parameter(Mandatory)][string]$Path)

    # 清单与归档条目名都是外部输入。只允许 payload/… 与 tools/… 的正斜杠相对
    # 路径：拒绝反斜杠、盘符、控制字符与相对片段，解包因此不可能写出安装根之外。
    # Windows 会静默去掉片段结尾的空格与点（`.. ` 等价 `..`，`x.` 等价 `x`），
    # 只按字面比较 `.`/`..` 拦不住穿越与重名混淆，因此在片段层面再加尾点/尾空格、
    # 非法字符与保留设备名的规则。
    if ($Path.Length -lt 1 -or $Path.Length -gt 200) {
        throw "包内路径长度非法：$Path"
    }
    if ($Path.Contains('\') -or $Path.Contains(':') -or $Path -match '[\x00-\x1f]') {
        throw "包内路径含非法字符：$Path"
    }
    if ($Path -notmatch '^(payload|tools)/') {
        throw "包内路径必须以 payload/ 或 tools/ 开头：$Path"
    }
    foreach ($segment in $Path.Split('/')) {
        if ($segment -eq '') {
            throw "包内路径含非法片段：$Path（为空片段）"
        }
        if ($segment -eq '.' -or $segment -eq '..') {
            throw "包内路径含非法片段：$Path（是相对路径片段）"
        }
        if ($segment.EndsWith('.') -or $segment.EndsWith(' ')) {
            throw "包内路径含非法片段：$Path（以点或空格结尾，Windows 会改写它）"
        }
        if ($segment -match '[<>"|?*]') {
            throw "包内路径含非法片段：$Path（含 Windows 不允许的字符）"
        }
        if ($segment -match '[\x00-\x1f]') {
            throw "包内路径含非法片段：$Path（含控制字符）"
        }
        $stem = $segment.Split('.')[0]
        if ($stem -match '^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') {
            throw "包内路径含非法片段：$Path（是 Windows 保留设备名）"
        }
    }
}

# ---------------------------------------------------------------------------
# 摘要
# ---------------------------------------------------------------------------

function Get-TaoVmSha256 {
    param([Parameter(Mandatory)][string]$Path)

    # 用系统实现而不是自写摘要：目标机只有 PowerShell，系统实现随 Windows 更新
    # 修复，且结果与 certutil、Rust 侧的 sha2 一致。
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "文件不存在：$Path"
    }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-TaoVmStreamSha256 {
    param([Parameter(Mandatory)]$Stream)

    # 归档里的条目在解包前就要算出摘要：被篡改的字节不该先落盘再判断。分块读取
    # 保证内存占用与文件大小无关。
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $buffer = New-Object byte[] 131072
        while ($true) {
            $read = $Stream.Read($buffer, 0, $buffer.Length)
            if ($read -le 0) {
                break
            }
            [void]$sha.TransformBlock($buffer, 0, $read, $buffer, 0)
        }
        [void]$sha.TransformFinalBlock($buffer, 0, 0)
        return ([System.BitConverter]::ToString($sha.Hash) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Get-TaoVmSha256FromBytes {
    param([Parameter(Mandatory)][byte[]]$Bytes)

    # 小段字节（清单）用内存摘要，避免为了复用文件哈希而写临时文件。
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Get-TaoVmTextFile {
    param([Parameter(Mandatory)][string]$Path)

    # 显式按 UTF-8 解码：PS 5.1 的 Get-Content 默认按本地代码页读，中文说明会变
    # 乱码；清单与摘要由打包工具写成 UTF-8，这里也接受 BOM。
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $offset = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $offset = 3
    }
    return [System.Text.Encoding]::UTF8.GetString($bytes, $offset, $bytes.Length - $offset)
}

function Get-TaoVmSumsDigestFromText {
    param([Parameter(Mandatory)][string]$Text)

    # SHA256SUMS 只允许记录 manifest.json 一行：多写别的条目等于把完整性结论交给
    # 另一份同样可被改写的文件。文本入口让归档校验不必先落盘一份临时文件。
    $lines = @()
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line.Trim().Length -eq 0) {
            continue
        }
        $lines += $line
    }
    if ($lines.Count -ne 1) {
        throw "SHA256SUMS 应只有 manifest.json 一行，实际 $($lines.Count) 行"
    }
    if ($lines[0] -notmatch '^([0-9a-fA-F]{64})  manifest\.json$') {
        throw "SHA256SUMS 格式错误：$($lines[0])"
    }
    return $Matches[1].ToLowerInvariant()
}

function Get-TaoVmSumsDigest {
    param([Parameter(Mandatory)][string]$Path)

    return (Get-TaoVmSumsDigestFromText -Text (Get-TaoVmTextFile -Path $Path))
}

# ---------------------------------------------------------------------------
# 清单
# ---------------------------------------------------------------------------

function Get-TaoVmProperty {
    param($Object, [Parameter(Mandatory)][string]$Name)

    # StrictMode 下访问不存在的属性会直接抛错，无法用来“探测”。这里统一走
    # PSObject.Properties，缺失时返回 $null，由调用方给出可读的拒绝原因。
    if ($null -eq $Object) {
        return $null
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $null
    }
    return $property.Value
}

function Read-TaoVmManifestText {
    param([Parameter(Mandatory)][string]$Text)

    try {
        return ($Text | ConvertFrom-Json)
    }
    catch {
        throw "manifest.json 不是合法 JSON：$($_.Exception.Message)"
    }
}

function Assert-TaoVmManifestFields {
    param([Parameter(Mandatory)]$Manifest)

    # 清单字段是安装判定的全部依据，缺任何一项都必须报错，不能按默认值补齐。
    foreach ($name in @('schema', 'package', 'payload', 'signature')) {
        if ($null -eq (Get-TaoVmProperty -Object $Manifest -Name $name)) {
            throw "清单缺少字段 $name"
        }
    }
    $schema = [int](Get-TaoVmProperty -Object $Manifest -Name 'schema')
    if ($schema -ne $script:TaoVmManifestSchema) {
        throw "清单 schema 为 $schema，本工具只支持 $($script:TaoVmManifestSchema)"
    }

    $package = Get-TaoVmProperty -Object $Manifest -Name 'package'
    foreach ($name in @('id', 'version', 'target', 'kind', 'layout')) {
        if ($null -eq (Get-TaoVmProperty -Object $package -Name $name)) {
            throw "清单 package 缺少字段 $name"
        }
    }
    if ([string]$package.id -ne $script:TaoVmPackageId) {
        throw "清单包标识为 $($package.id)，要求 $($script:TaoVmPackageId)"
    }
    if ([string]$package.target -ne $script:TaoVmTarget) {
        throw "清单目标为 $($package.target)，要求 $($script:TaoVmTarget)"
    }
    if ([string]$package.kind -ne 'user') {
        throw "清单安装类型为 $($package.kind)，要求 user（用户级安装）"
    }
    if ([string]$package.layout -ne 'side-by-side') {
        throw "清单布局为 $($package.layout)，要求 side-by-side（并排安装）"
    }
    Assert-TaoVmVersion -Version ([string]$package.version)

    $signature = Get-TaoVmProperty -Object $Manifest -Name 'signature'
    foreach ($name in @('status', 'reason')) {
        if ([string]::IsNullOrWhiteSpace([string](Get-TaoVmProperty -Object $signature -Name $name))) {
            throw "清单 signature.$name 为空"
        }
    }

    $payload = @(Get-TaoVmProperty -Object $Manifest -Name 'payload')
    if ($payload.Count -lt 1) {
        throw '清单没有任何文件'
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $caseFolded = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $payload) {
        foreach ($name in @('path', 'size', 'sha256')) {
            if ($null -eq (Get-TaoVmProperty -Object $entry -Name $name)) {
                throw "清单文件条目缺少字段 $name"
            }
        }
        $relative = [string]$entry.path
        Assert-TaoVmPackagePath -Path $relative
        if (-not $seen.Add($relative)) {
            throw "清单重复记录文件：$relative"
        }
        if (-not $caseFolded.Add($relative)) {
            throw "清单存在仅大小写不同的文件：$relative"
        }
        if ([int64]$entry.size -le 0) {
            throw "清单文件大小为 0：$relative"
        }
        if (([string]$entry.sha256) -notmatch '^[0-9a-fA-F]{64}$') {
            throw "清单文件摘要不是 SHA-256：$relative"
        }
    }

    # 必需文件集合是契约：少一个（例如回退脚本）就不能回退，多一个就是未规定的文件。
    foreach ($required in $script:TaoVmRequiredPayload) {
        if (-not $seen.Contains($required)) {
            throw "清单缺少必需文件：$required（包内文件集合是固定契约，不能靠改写清单去掉组件）"
        }
    }
    foreach ($relative in $seen) {
        if ($script:TaoVmRequiredPayload -notcontains $relative) {
            throw "清单含未规定的文件：$relative（本版本只接受固定文件集合）"
        }
    }
}

function Assert-TaoVmSignature {
    param([Parameter(Mandatory)]$Manifest, [switch]$AllowUnsigned)

    # 本轮没有签名授权，因此只接受 unsigned，并且必须由调用方显式确认。真实的
    # Authenticode 校验需要证书链与时间戳，不是本工具能给出的结论。
    $signature = Get-TaoVmProperty -Object $Manifest -Name 'signature'
    $status = [string](Get-TaoVmProperty -Object $signature -Name 'status')
    if ($status -ne 'unsigned') {
        throw ("不支持的签名状态 '{0}'：本工具只识别 unsigned（真实签名属于发布阶段）" -f $status)
    }
    if (-not $AllowUnsigned) {
        $reason = [string](Get-TaoVmProperty -Object $signature -Name 'reason')
        $detail = [string](Get-TaoVmProperty -Object $signature -Name 'detail')
        throw ("包为未签名开发版（{0}）：{1}；确认来源可信后加 -AllowUnsigned 重试" -f $reason, $detail)
    }
}

function New-TaoVmVerification {
    param([Parameter(Mandatory)]$Manifest, [Parameter(Mandatory)][string]$ManifestSha256)

    # 构建标识是清单摘要前缀，安装目录用它做内容寻址名字：同一版本的不同内容不会
    # 互相覆盖，目录名本身就是一条完整性线索。
    return [pscustomobject]@{
        Manifest       = $Manifest
        ManifestSha256 = $ManifestSha256
        BuildId        = $ManifestSha256.Substring(0, 16)
        Version        = [string]$Manifest.package.version
        Signature      = [string]$Manifest.signature.status
    }
}

# ---------------------------------------------------------------------------
# 目录校验
# ---------------------------------------------------------------------------

function Get-TaoVmTreeFiles {
    param([Parameter(Mandatory)][string]$Root, [string]$Prefix = '')

    # 自己递归而不是 Get-ChildItem -Recurse：后者可能跟随链接，而包目录里出现
    # 链接就意味着“校验一个文件、安装另一个文件”。这里遇到重解析点直接拒绝。
    $files = @()
    $directory = $Root
    if ($Prefix) {
        $directory = Join-Path $Root ($Prefix -replace '/', '\')
    }
    foreach ($item in Get-ChildItem -LiteralPath $directory -Force) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "包内含链接或重解析点：$($item.Name)"
        }
        if ($Prefix) {
            $relative = "$Prefix/$($item.Name)"
        }
        else {
            $relative = $item.Name
        }
        if ($item.PSIsContainer) {
            # 空目录不产生条目；先收集再追加，避免把“没有输出”当成 $null 元素。
            $nested = @(Get-TaoVmTreeFiles -Root $Root -Prefix $relative)
            if ($nested.Count -gt 0) {
                $files += $nested
            }
        }
        else {
            $files += [pscustomobject]@{ Relative = $relative; FullName = $item.FullName; Size = [int64]$item.Length }
        }
    }
    return $files
}

function Assert-TaoVmPayloadFiles {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Manifest)

    # 先枚举整棵树（枚举时就拒绝链接与重解析点），再按清单核对大小与摘要，最后
    # 反查“有没有清单未记录的文件”。先枚举再读有两个好处：链接文件不会在发现之前
    # 被读内容；注入文件与缺失文件用同一份目录快照判定，不会自相矛盾。
    $files = @(Get-TaoVmTreeFiles -Root $Root)
    $index = @{}
    foreach ($file in $files) {
        $index[$file.Relative] = $file
    }

    $expected = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    [void]$expected.Add('manifest.json')
    [void]$expected.Add('SHA256SUMS')

    foreach ($entry in @(Get-TaoVmProperty -Object $Manifest -Name 'payload')) {
        $relative = [string]$entry.path
        [void]$expected.Add($relative)
        if (-not $index.ContainsKey($relative)) {
            throw "清单列出的文件缺失：$relative"
        }
        $file = $index[$relative]
        if ([int64]$file.Size -ne [int64]$entry.size) {
            throw "文件大小不符：$relative（清单 $($entry.size)，实际 $($file.Size)）"
        }
        $actual = Get-TaoVmSha256 -Path $file.FullName
        if ($actual -ne ([string]$entry.sha256).ToLowerInvariant()) {
            throw "文件哈希不符：$relative（清单 $($entry.sha256)，实际 $actual）"
        }
    }

    foreach ($file in $files) {
        if (-not $expected.Contains($file.Relative)) {
            throw "包内存在清单未记录的文件：$($file.Relative)（可能被注入或清单过期）"
        }
    }
}

function Test-TaoVmPackageDirectory {
    param([Parameter(Mandatory)][string]$PackageRoot, [switch]$AllowUnsigned)

    # 目录校验是安装、回退与显式检查共用的入口：先让摘要表与清单互相印证，再验
    # 结构和签名状态，最后核对每个文件。顺序固定，失败原因因此可解释。
    $root = Format-TaoVmPath -Path $PackageRoot
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        throw "包目录不存在：$root"
    }
    $manifestPath = Join-Path $root 'manifest.json'
    $sumsPath = Join-Path $root 'SHA256SUMS'
    foreach ($path in @($manifestPath, $sumsPath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "包缺少 $(Split-Path -Leaf $path)"
        }
    }

    $manifestHash = Get-TaoVmSha256 -Path $manifestPath
    $recorded = Get-TaoVmSumsDigest -Path $sumsPath
    if ($recorded -ne $manifestHash) {
        throw "manifest.json 摘要不匹配：SHA256SUMS 记录 $recorded，实际 $manifestHash；包已被修改"
    }

    $manifest = Read-TaoVmManifestText -Text (Get-TaoVmTextFile -Path $manifestPath)
    Assert-TaoVmManifestFields -Manifest $manifest
    Assert-TaoVmSignature -Manifest $manifest -AllowUnsigned:$AllowUnsigned
    Assert-TaoVmPayloadFiles -Root $root -Manifest $manifest
    return (New-TaoVmVerification -Manifest $manifest -ManifestSha256 $manifestHash)
}

# ---------------------------------------------------------------------------
# 归档校验与解包
# ---------------------------------------------------------------------------

function Get-TaoVmArchiveDigest {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ArchiveName)

    # 旁挂摘要只防复制损坏与误配：未签名时它挡不住能同时改写两个文件的人。
    # 文件名必须与归档一致，避免把另一个包的摘要错配过来。
    $lines = @()
    foreach ($line in ((Get-TaoVmTextFile -Path $Path) -split "`r?`n")) {
        if ($line.Trim().Length -eq 0) {
            continue
        }
        $lines += $line
    }
    if ($lines.Count -ne 1) {
        throw "归档摘要文件应只有一行：$Path"
    }
    if ($lines[0] -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
        throw "归档摘要文件格式错误：$Path"
    }
    $digest = $Matches[1].ToLowerInvariant()
    $recordedName = $Matches[2].Trim()
    if ($recordedName -ne $ArchiveName) {
        throw "归档摘要记录的文件名 '$recordedName' 与归档 '$ArchiveName' 不一致"
    }
    return $digest
}

function Open-TaoVmArchive {
    param([Parameter(Mandatory)][string]$ArchivePath)

    # 先确认 ZIP 类型已加载，再返回只读句柄；PS 5.1 需要在缺类型时显式加载程序集。
    if (-not ('System.IO.Compression.ZipFile' -as [type])) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    }
    return [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
}

function Get-TaoVmZipText {
    param([Parameter(Mandatory)]$Stream)

    # 归档里的清单同样按 UTF-8 解码；StreamReader 默认会识别 BOM。
    $reader = New-Object System.IO.StreamReader($Stream, [System.Text.Encoding]::UTF8)
    try {
        return $reader.ReadToEnd()
    }
    finally {
        $reader.Dispose()
    }
}

function Test-TaoVmArchive {
    param([Parameter(Mandatory)][string]$ArchivePath, [switch]$AllowUnsigned)

    # 校验在解包之前完成：先按旁挂摘要确认归档字节，再逐条目流式核对清单哈希，
    # 这样被篡改的内容根本不会写进磁盘。条目名在这里全部校验（穿越、绝对路径、
    # 重复、目录条目），解包就不用依赖 .NET 的历史穿越防护。
    $archive = Format-TaoVmPath -Path $ArchivePath
    if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
        throw "归档不存在：$archive"
    }
    $sidecar = "$archive.sha256"
    if (-not (Test-Path -LiteralPath $sidecar -PathType Leaf)) {
        throw "归档缺少摘要旁挂文件：$sidecar（请与 .zip 一并复制）"
    }
    $recorded = Get-TaoVmArchiveDigest -Path $sidecar -ArchiveName (Split-Path -Leaf $archive)
    $actual = Get-TaoVmSha256 -Path $archive
    if ($recorded -ne $actual) {
        throw "归档摘要不匹配：旁挂文件记录 $recorded，实际 $actual；归档已被修改或复制不完整"
    }

    $zip = Open-TaoVmArchive -ArchivePath $archive
    try {
        $entries = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
        # Windows 文件系统大小写不敏感，因此“只差大小写”的两个条目解包时会互相
        # 覆盖；这里按忽略大小写再查一次重名，避免归档在解包阶段静默丢文件。
        $caseFolded = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $zip.Entries) {
            # ZIP 规范要求正斜杠，但 PowerShell 5.1 的 Compress-Archive 与部分
            # Windows 压缩工具会写反斜杠。先归一化再校验：归一化不会放过 `..`、
            # 盘符或绝对路径，因为它们仍会被相对路径规则拒绝。
            $name = $entry.FullName.Replace('\', '/')
            if ($name.Contains(':') -or $name.StartsWith('/')) {
                throw "归档条目名非法：$name"
            }
            if ($name.EndsWith('/')) {
                throw "归档含目录条目：$name"
            }
            if ($name -ne 'manifest.json' -and $name -ne 'SHA256SUMS') {
                Assert-TaoVmPackagePath -Path $name
            }
            if ($entries.ContainsKey($name)) {
                throw "归档存在重复条目：$name"
            }
            if (-not $caseFolded.Add($name)) {
                throw "归档存在仅大小写不同的条目：$name"
            }
            $entries[$name] = $entry
        }

        foreach ($name in @('manifest.json', 'SHA256SUMS')) {
            if (-not $entries.ContainsKey($name)) {
                throw "归档缺少 $name"
            }
        }

        $manifestEntry = $entries['manifest.json']
        if ($manifestEntry.Length -gt 1048576) {
            throw "归档内 manifest.json 异常大：$($manifestEntry.Length) 字节"
        }
        $manifestStream = $manifestEntry.Open()
        try {
            $manifestText = Get-TaoVmZipText -Stream $manifestStream
        }
        finally {
            $manifestStream.Dispose()
        }

        $manifestHash = Get-TaoVmSha256FromBytes -Bytes ([System.Text.Encoding]::UTF8.GetBytes($manifestText))
        $sumsStream = $entries['SHA256SUMS'].Open()
        try {
            $sumsText = Get-TaoVmZipText -Stream $sumsStream
        }
        finally {
            $sumsStream.Dispose()
        }
        $recordedManifest = Get-TaoVmSumsDigestFromText -Text $sumsText
        if ($recordedManifest -ne $manifestHash) {
            throw "manifest.json 摘要不匹配：SHA256SUMS 记录 $recordedManifest，实际 $manifestHash；归档已被修改"
        }

        $manifest = Read-TaoVmManifestText -Text $manifestText
        Assert-TaoVmManifestFields -Manifest $manifest
        Assert-TaoVmSignature -Manifest $manifest -AllowUnsigned:$AllowUnsigned

        $expected = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        [void]$expected.Add('manifest.json')
        [void]$expected.Add('SHA256SUMS')
        foreach ($entry in @(Get-TaoVmProperty -Object $manifest -Name 'payload')) {
            $relative = [string]$entry.path
            [void]$expected.Add($relative)
            if (-not $entries.ContainsKey($relative)) {
                throw "清单列出的文件在归档中缺失：$relative"
            }
            $zipEntry = $entries[$relative]
            if ([int64]$zipEntry.Length -ne [int64]$entry.size) {
                throw "归档条目大小不符：$relative（清单 $($entry.size)，实际 $($zipEntry.Length)）"
            }
            $stream = $zipEntry.Open()
            try {
                $digest = Get-TaoVmStreamSha256 -Stream $stream
            }
            finally {
                $stream.Dispose()
            }
            if ($digest -ne ([string]$entry.sha256).ToLowerInvariant()) {
                throw "归档条目哈希不符：$relative（清单 $($entry.sha256)，实际 $digest）"
            }
        }

        foreach ($name in $entries.Keys) {
            if (-not $expected.Contains($name)) {
                throw "归档内存在清单未记录的文件：$name（可能被注入或清单过期）"
            }
        }

        return (New-TaoVmVerification -Manifest $manifest -ManifestSha256 $manifestHash)
    }
    finally {
        $zip.Dispose()
    }
}

function Expand-TaoVmArchive {
    param([Parameter(Mandatory)][string]$ArchivePath, [Parameter(Mandatory)][string]$Destination)

    # 条目名已在 Test-TaoVmArchive 中逐条校验，这里只负责落盘；目标目录必须是
    # 全新的暂存目录，避免覆盖任何已有文件。
    if (Test-Path -LiteralPath $Destination) {
        throw "解包目标已存在：$Destination"
    }
    $zip = Open-TaoVmArchive -ArchivePath $ArchivePath
    $zip.Dispose()
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    [System.IO.Compression.ZipFile]::ExtractToDirectory($ArchivePath, $Destination)
}

# ---------------------------------------------------------------------------
# 安装根内的文件操作
# ---------------------------------------------------------------------------

function Copy-TaoVmTree {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)

    # 逐项复制内容而不是 Copy-Item -Recurse 整个目录：后者在目标已存在时会把源
    # 目录名再加一层，包布局就变了。链接/重解析点一律拒绝。
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    foreach ($item in Get-ChildItem -LiteralPath $Source -Force) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "包内含链接或重解析点：$($item.Name)"
        }
        $target = Join-Path $Destination $item.Name
        if ($item.PSIsContainer) {
            Copy-TaoVmTree -Source $item.FullName -Destination $target
        }
        else {
            Copy-Item -LiteralPath $item.FullName -Destination $target -Force
        }
    }
}

function Write-TaoVmFileAtomic {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Text,
        [Parameter(Mandatory)]$Encoding
    )

    # 同目录临时文件 + 替换改名：中途失败只会留下旧文件，不会留下截断的启动器或
    # 半截 JSON。File.Replace 在同卷上是原子的，文件系统不支持时退回删除后改名。
    # 调用方必须已经持有安装根互斥体，临时名带进程号只是额外一道防线。
    $directory = Split-Path -Parent $Path
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
    $temporary = "$Path.tmp-$PID"
    [System.IO.File]::WriteAllText($temporary, $Text, $Encoding)
    if (Test-Path -LiteralPath $Path) {
        try {
            [System.IO.File]::Replace($temporary, $Path, $null)
            return
        }
        catch {
            [System.IO.File]::Delete($Path)
        }
    }
    [System.IO.File]::Move($temporary, $Path)
}

function Write-TaoVmJsonAtomic {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Value)

    # 状态文件统一走原子写：中途失败只会留下旧状态，不会留下半截 JSON 让下一次
    # 安装无法启动。
    $text = $Value | ConvertTo-Json -Depth 8
    if (-not $text.EndsWith("`n")) {
        $text = $text + "`n"
    }
    Write-TaoVmFileAtomic -Path $Path -Text $text -Encoding (New-Object System.Text.UTF8Encoding($false))
}

function Add-TaoVmEvent {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Action, [string]$BuildId = '', [string]$Version = '')

    # 事件日志只记录动作、构建标识与版本，不写绝对路径或凭据：它会被用户贴进
    # 问题报告，泄露 home 路径没有价值。
    $state = Join-Path $Root 'state'
    New-Item -ItemType Directory -Force -Path $state | Out-Null
    $line = "{0} {1} {2} {3}`n" -f (Get-TaoVmTimestamp), $Action, $BuildId, $Version
    [System.IO.File]::AppendAllText((Join-Path $state 'events.log'), $line, (New-Object System.Text.UTF8Encoding($false)))
}

function Add-TaoVmInitEvent {
    param([Parameter(Mandatory)][string]$Root)

    # 安装根第一次被本工具创建时先写一条 init 事件：它是“这个目录由 TaoVM 创建”的
    # 第一份凭据。没有它，首次安装或激活失败留下的 packages/state 目录无法被卸载
    # 识别，只能手工删。已有非空事件日志时不重复写，日志保持干净。
    $state = Join-Path $Root 'state'
    New-Item -ItemType Directory -Force -Path $state | Out-Null
    $path = Join-Path $state 'events.log'
    if ((Test-Path -LiteralPath $path -PathType Leaf) -and ((Get-Item -LiteralPath $path -Force).Length -gt 0)) {
        return
    }
    $line = "{0} init - -`n" -f (Get-TaoVmTimestamp)
    [System.IO.File]::WriteAllText($path, $line, (New-Object System.Text.UTF8Encoding($false)))
}

function Add-TaoVmHistory {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Action, [Parameter(Mandatory)][string]$BuildId, [string]$Version = '')

    # 历史是有界审计记录：只保留最近 200 条，避免状态文件随使用无限增长。真正
    # 决定“回退到哪一版”的是 current.json 里的 previous，不是这份日志。
    $path = Join-Path $Root 'state\history.json'
    $entries = @()
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        try {
            $parsed = Get-TaoVmTextFile -Path $path | ConvertFrom-Json
            foreach ($record in @($parsed)) {
                $entries += [pscustomobject]$record
            }
        }
        catch {
            # 历史损坏不应该阻止安装：重建一份新的，事件日志仍保留。
            $entries = @()
        }
    }
    $sequence = 1
    if ($entries.Count -gt 0) {
        $sequence = [int]$entries[$entries.Count - 1].sequence + 1
    }
    $entries += [pscustomobject][ordered]@{
        sequence = $sequence
        action   = $Action
        buildId  = $BuildId
        version  = $Version
        at       = (Get-TaoVmTimestamp)
    }
    if ($entries.Count -gt $script:TaoVmHistoryLimit) {
        $entries = $entries[($entries.Count - $script:TaoVmHistoryLimit)..($entries.Count - 1)]
    }
    Write-TaoVmJsonAtomic -Path $path -Value $entries
    Add-TaoVmEvent -Root $Root -Action $Action -BuildId $BuildId -Version $Version
}

function Get-TaoVmLauncherDefinitions {
    param([Parameter(Mandatory)][string]$BuildId)

    # 三个启动器的定义只此一份：写启动器与核对启动器共用它，才能保证“校验的预期
    # 内容”就是“安装时写出的内容”，不会两边各写一套模板而逐渐漂移。
    return @(
        [pscustomobject]@{ Name = 'TaoVM.cmd'; Target = "packages\$BuildId\payload\bin\taovm-desktop.exe"; Detach = $true },
        [pscustomobject]@{ Name = 'TaoVM-cli.cmd'; Target = "packages\$BuildId\payload\bin\taovm-cli.exe"; Detach = $false },
        [pscustomobject]@{ Name = 'TaoVM-mcp.cmd'; Target = "packages\$BuildId\payload\bin\taovm-mcp.exe"; Detach = $false }
    )
}

function Get-TaoVmLauncherText {
    param([Parameter(Mandatory)]$Definition)

    # 启动器只含 `%~dp0` 加相对路径，文件本身是纯 ASCII：用户名或安装根里有中文
    # 也不会被 cmd 的代码页读坏，也不需要把绝对路径写进脚本。
    $lines = @('@echo off', 'rem generated by TaoVM installer; do not edit')
    if ($Definition.Detach) {
        $lines += "start `"`" `"%~dp0$($Definition.Target)`" %*"
    }
    else {
        $lines += "`"%~dp0$($Definition.Target)`" %*"
        $lines += 'exit /b %ERRORLEVEL%'
    }
    return (($lines -join "`r`n") + "`r`n")
}

function New-TaoVmLaunchers {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$BuildId)

    # 激活只重写这三个文件，运行中的程序不受影响；每个文件都是原子写。
    $encoding = New-Object System.Text.ASCIIEncoding
    foreach ($definition in Get-TaoVmLauncherDefinitions -BuildId $BuildId) {
        Write-TaoVmFileAtomic -Path (Join-Path $Root $definition.Name) -Text (Get-TaoVmLauncherText -Definition $definition) -Encoding $encoding
    }
}

function Assert-TaoVmLaunchers {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$BuildId)

    # 启动器内容必须与当前构建的模板逐字节一致。只核对状态与构建目录时，把
    # TaoVM.cmd 改指向另一个构建（或激活写到一半被强杀）发现不了：verify 通过，
    # 但双击启动的是另一个版本。
    foreach ($definition in Get-TaoVmLauncherDefinitions -BuildId $BuildId) {
        $path = Join-Path $Root $definition.Name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "启动器缺失：$($definition.Name)（当前构建 $BuildId）"
        }
        $expected = Get-TaoVmLauncherText -Definition $definition
        $actual = [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::ASCII)
        if ($actual -cne $expected) {
            throw "启动器 $($definition.Name) 未指向当前构建 $BuildId（被修改，或上次激活未完成）"
        }
    }
}

function Get-TaoVmRootMutexName {
    param([Parameter(Mandatory)][string]$Root)

    # 互斥体名字由“规范化后的安装根”派生：同一个安装根的所有安装/回退/卸载/核对
    # 抢同一把锁，不同安装根互不影响。用 SHA-256 前缀只是因为 Mutex 名字不允许
    # 路径字符，不涉机密；名字公开以便诊断与测试。
    $formatted = (Format-TaoVmPath -Path $Root).ToLowerInvariant()
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($formatted))
        $digest = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant().Substring(0, 32)
    }
    finally {
        $sha.Dispose()
    }
    return "TaoVM-package-$digest"
}

function Lock-TaoVmRoot {
    param(
        [Parameter(Mandatory)][string]$Root,
        [int]$TimeoutSeconds = 0
    )

    # 安装、回退、卸载、核对已安装构建都在同一把跨进程互斥体下进行：否则 A/B
    # 两次安装会交错成“current 指向 A、启动器指向 B”，并发卸载会删掉安装中的
    # 目录。优先 Global\ 让不同会话的同一用户也互斥；受限会话建不了时退回 Local\。
    # 等待超时直接报错，不继续往下做；上一个持锁进程被强杀时 WaitOne 抛
    # AbandonedMutexException，此时锁已归调用方，按“已取得”处理并给出警告。
    if ($TimeoutSeconds -le 0) {
        $TimeoutSeconds = $script:TaoVmDefaultLockTimeoutSeconds
    }
    $base = Get-TaoVmRootMutexName -Root $Root
    $mutex = $null
    $lastError = $null
    foreach ($prefix in @('Global\', 'Local\')) {
        try {
            $mutex = New-Object System.Threading.Mutex($false, "$prefix$base")
            break
        }
        catch [System.UnauthorizedAccessException] {
            $lastError = $_.Exception.Message
        }
        catch [System.IO.IOException] {
            $lastError = $_.Exception.Message
        }
    }
    if ($null -eq $mutex) {
        throw ("无法创建安装根互斥体（{0}）：{1}" -f $base, $lastError)
    }

    $acquired = $false
    $abandoned = $false
    try {
        $acquired = $mutex.WaitOne([TimeSpan]::FromSeconds($TimeoutSeconds))
    }
    catch [System.Threading.AbandonedMutexException] {
        $acquired = $true
        $abandoned = $true
    }
    if (-not $acquired) {
        $mutex.Dispose()
        throw ("另一个 TaoVM 操作正在使用安装根（{0}）；等待 {1} 秒后放弃" -f (Format-TaoVmPath -Path $Root), $TimeoutSeconds)
    }
    if ($abandoned) {
        Write-Warning '上一个占用安装根的操作未正常结束（被中断）；已取得互斥体并继续'
    }
    return [pscustomobject]@{ Mutex = $mutex; Owned = $true; Root = (Format-TaoVmPath -Path $Root) }
}

function Unlock-TaoVmRoot {
    param($Handle)

    # 释放失败不掩盖主流程的错误：只尽力释放并关闭句柄（内核在句柄关闭时也会
    # 释放互斥体）。没有取得句柄时安静返回，方便 finally 直接调用。
    if ($null -eq $Handle) {
        return
    }
    try {
        if ($Handle.Owned) {
            $Handle.Mutex.ReleaseMutex()
            $Handle.Owned = $false
        }
    }
    catch {
        # 句柄关闭后内核会释放；这里不把释放异常升级成新的错误。
    }
    finally {
        $Handle.Mutex.Dispose()
    }
}

function Get-TaoVmBuildRecord {
    param($Value)

    # 状态文件里的构建条目形状固定；缺字段或标识非法就报错，不猜默认值。
    # path 必须恰好是 `packages\<buildId>`：卸载的 current-state 判据会拿它定位构建
    # 目录，不绑定的话一个指向任意目录的状态就能把别的目录算成 TaoVM 的。
    if ($null -eq $Value) {
        return $null
    }
    $buildId = [string](Get-TaoVmProperty -Object $Value -Name 'buildId')
    if ($buildId -notmatch $script:TaoVmBuildIdPattern) {
        throw "状态文件构建标识非法：$buildId"
    }
    $sha = [string](Get-TaoVmProperty -Object $Value -Name 'manifestSha256')
    if ($sha -notmatch '^[0-9a-f]{64}$') {
        throw "状态文件清单摘要非法：$sha"
    }
    if ($buildId -ne $sha.Substring(0, 16)) {
        throw "状态文件构建标识与清单摘要不一致：$buildId / $sha"
    }
    $path = [string](Get-TaoVmProperty -Object $Value -Name 'path')
    if ($path -ne "packages\$buildId") {
        throw "状态文件构建路径非法：'$path'（要求 packages\$buildId）"
    }
    return [pscustomobject]@{
        BuildId        = $buildId
        Version        = [string](Get-TaoVmProperty -Object $Value -Name 'version')
        ManifestSha256 = $sha
        Path           = $path
    }
}

function Get-TaoVmInstalledBuild {
    param([Parameter(Mandatory)][string]$Root)

    # 返回 $null 表示未安装。current.json 是本地可写内容，所以按“不可信但可校验”
    # 处理：形状不对就报错，而不是用一个默认值继续激活。schema 必须匹配当前格式：
    # 否则同形状的其它版本/别的程序写的状态也会被当成已安装记录。
    $root = Format-TaoVmPath -Path $Root
    $path = Join-Path $root 'state\current.json'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return $null
    }
    try {
        $current = Get-TaoVmTextFile -Path $path | ConvertFrom-Json
    }
    catch {
        throw "state\current.json 不是合法 JSON：$($_.Exception.Message)"
    }
    $schema = [string](Get-TaoVmProperty -Object $current -Name 'schema')
    if ($schema -ne [string]$script:TaoVmManifestSchema) {
        throw ("state\current.json schema 为 '{0}'，本工具只支持 {1}" -f $schema, $script:TaoVmManifestSchema)
    }
    $build = Get-TaoVmBuildRecord -Value (Get-TaoVmProperty -Object $current -Name 'build')
    if ($null -eq $build) {
        throw 'state\current.json 缺少 build'
    }
    $previous = Get-TaoVmBuildRecord -Value (Get-TaoVmProperty -Object $current -Name 'previous')
    return [pscustomobject]@{
        Build       = $build
        Previous    = $previous
        ActivatedAt = [string](Get-TaoVmProperty -Object $current -Name 'activatedAt')
    }
}

function Set-TaoVmActiveBuild {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Verified)

    # 激活只做三件事：重写启动器、原子替换 current.json、追加审计记录。调用方必须
    # 已经持有安装根互斥体（见 Lock-TaoVmRoot），否则两个安装会交错成“状态指向 A、
    # 启动器指向 B”。启动器先写、状态后写：状态写失败时把启动器改回上一版（或删掉
    # 刚写的），不留下分裂状态；审计与事件日志写失败只警告，不回滚已成功的激活。
    $root = Format-TaoVmPath -Path $Root
    $buildId = [string]$Verified.BuildId
    $existing = Get-TaoVmInstalledBuild -Root $root
    if ($null -ne $existing -and $existing.Build.BuildId -eq $buildId) {
        # 同一构建重装/再激活：状态不动，但启动器必须重新核对并修复。否则被改掉的
        # TaoVM.cmd（或上次激活写到一半就被强杀的残留）会一直留着，而重装也治不好。
        $launcherHealthy = $true
        try {
            Assert-TaoVmLaunchers -Root $root -BuildId $buildId
        }
        catch {
            $launcherHealthy = $false
        }
        if (-not $launcherHealthy) {
            New-TaoVmLaunchers -Root $root -BuildId $buildId
            try {
                Add-TaoVmHistory -Root $root -Action 'activate' -BuildId $buildId -Version ([string]$existing.Build.Version)
            }
            catch {
                Write-Warning ("审计记录写入失败：{0}" -f $_.Exception.Message)
            }
        }
        return $existing.Build
    }

    $previous = $null
    if ($null -ne $existing) {
        $previous = [ordered]@{
            buildId        = $existing.Build.BuildId
            version        = $existing.Build.Version
            manifestSha256 = $existing.Build.ManifestSha256
            path           = $existing.Build.Path
        }
    }
    $record = [ordered]@{
        buildId        = $buildId
        version        = [string]$Verified.Version
        manifestSha256 = [string]$Verified.ManifestSha256
        path           = "packages\$buildId"
    }

    New-TaoVmLaunchers -Root $root -BuildId $buildId
    $current = [ordered]@{
        schema      = 1
        build       = $record
        previous    = $previous
        activatedAt = (Get-TaoVmTimestamp)
    }
    try {
        Write-TaoVmJsonAtomic -Path (Join-Path $root 'state\current.json') -Value $current
    }
    catch {
        # 状态没换成功就把启动器换回去：否则会出现“状态指向旧构建、启动器指向新构建”
        # 的分裂，让 verify 的结论与用户实际运行的程序不一致。
        if ($null -ne $existing) {
            New-TaoVmLaunchers -Root $root -BuildId $existing.Build.BuildId
        }
        else {
            foreach ($name in $script:TaoVmLaunchers) {
                $path = Join-Path $root $name
                if (Test-Path -LiteralPath $path -PathType Leaf) {
                    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
                }
            }
        }
        throw
    }

    # 审计记录是辅助信息：写不进去不应该把一次已成功的激活报成失败，但必须提示。
    try {
        Add-TaoVmHistory -Root $root -Action 'activate' -BuildId $buildId -Version ([string]$Verified.Version)
    }
    catch {
        Write-Warning ("审计记录写入失败：{0}" -f $_.Exception.Message)
    }
    return ([pscustomobject]$record)
}

function Test-TaoVmBuildDirectory {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$BuildId, [switch]$AllowUnsigned)

    # 只按内容寻址目录名定位构建，并在返回前重新校验：状态文件不能成为“指向任意
    # 目录”的入口，被改过的构建也不会被当作可回退版本。
    if ($BuildId -notmatch $script:TaoVmBuildIdPattern) {
        throw "构建标识非法：$BuildId"
    }
    $directory = Join-Path $Root "packages\$BuildId"
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        throw "构建目录不存在：$directory（可能已被清理）"
    }
    $verified = Test-TaoVmPackageDirectory -PackageRoot $directory -AllowUnsigned:$AllowUnsigned
    if ($verified.BuildId -ne $BuildId) {
        throw "构建目录名与内容不一致：$directory 的实际构建标识为 $($verified.BuildId)"
    }
    return $verified
}

# ---------------------------------------------------------------------------
# 安装 / 回退 / 卸载
# ---------------------------------------------------------------------------

function Install-TaoVmPackage {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory)][string]$Package,
        [string]$Root,
        [switch]$AllowUnsigned,
        [int]$LockTimeoutSeconds = 0
    )

    # 安装流程：来源校验 → 解包/复制到安装根内的暂存目录 → 暂存目录全量校验 →
    # 内容寻址发布 → 激活。被篡改的内容在发布前就被拒绝；损坏的同名构建会先被
    # 隔离再替换，避免“装过了但内容不对”无法自愈。
    # 整个发布与激活过程在安装根互斥体下进行：并发安装 A/B 必须串行，否则会出现
    # “current 指向 A、启动器指向 B”的分裂状态（verify -Installed 还会通过）。
    if (-not $Root) {
        $Root = Get-TaoVmDefaultRoot
    }
    $root = Format-TaoVmPath -Path $Root
    Assert-TaoVmRootSeparation -Root $root

    if (-not (Test-Path -LiteralPath $Package)) {
        throw "安装来源不存在：$Package"
    }
    $source = (Resolve-Path -LiteralPath $Package).ProviderPath
    $source = Format-TaoVmPath -Path $source
    $sourceIsDirectory = Test-Path -LiteralPath $source -PathType Container
    if (-not $sourceIsDirectory -and -not ($source.EndsWith('.zip', [System.StringComparison]::OrdinalIgnoreCase))) {
        throw "安装来源必须是包目录或 .zip：$source"
    }

    if (-not $PSCmdlet.ShouldProcess($root, "安装 TaoVM 包 $source")) {
        return
    }
    $lock = Lock-TaoVmRoot -Root $root -TimeoutSeconds $LockTimeoutSeconds
    try {
        # 先校验来源：坏包在首次安装时不应该留下任何目录（连安装根都不创建）。
        # 进入安装根之前的验证与进入后的暂存验证用同一套规则，两者摘要必须一致。
        if ($sourceIsDirectory) {
            $preverified = Test-TaoVmPackageDirectory -PackageRoot $source -AllowUnsigned:$AllowUnsigned
        }
        else {
            $preverified = Test-TaoVmArchive -ArchivePath $source -AllowUnsigned:$AllowUnsigned
        }

        $packages = Join-Path $root 'packages'
        $state = Join-Path $root 'state'
        $stagingRoot = Join-Path $root '.staging'
        foreach ($directory in @($root, $packages, $state, $stagingRoot)) {
            New-Item -ItemType Directory -Force -Path $directory | Out-Null
        }
        # 安装根一创建就写归属标记：之后任何一步失败（包括激活写 current.json 失败）
        # 留下的目录都能被卸载识别并清除，而不是变成只能手工删的残留。
        Add-TaoVmInitEvent -Root $root

        $staging = Join-Path $stagingRoot ([guid]::NewGuid().ToString('N').Substring(0, 16))
        try {
            if ($sourceIsDirectory) {
                if (Test-TaoVmPathWithin -Path $staging -Container $source) {
                    throw "包目录不能包含安装根：$source"
                }
                Copy-TaoVmTree -Source $source -Destination $staging
                $verified = Test-TaoVmPackageDirectory -PackageRoot $staging -AllowUnsigned:$AllowUnsigned
            }
            else {
                # 归档已先校验再解包：被篡改的字节不会落盘；解包后的暂存副本重新校验
                # 并与归档校验的清单摘要对账，防的是解包环节出意外。
                Expand-TaoVmArchive -ArchivePath $source -Destination $staging
                $verified = Test-TaoVmPackageDirectory -PackageRoot $staging -AllowUnsigned:$AllowUnsigned
            }
            if ($verified.ManifestSha256 -ne $preverified.ManifestSha256) {
                throw '暂存副本的清单摘要与来源校验结果不一致'
            }

            $destination = Join-Path $packages $verified.BuildId
            $replaced = $false
            if (Test-Path -LiteralPath $destination -PathType Container) {
                $healthy = $false
                try {
                    $installed = Test-TaoVmPackageDirectory -PackageRoot $destination -AllowUnsigned:$AllowUnsigned
                    $healthy = ($installed.ManifestSha256 -eq $verified.ManifestSha256)
                }
                catch {
                    $healthy = $false
                }
                if ($healthy) {
                    Remove-Item -LiteralPath $staging -Recurse -Force
                }
                else {
                    # 同名构建内容不对（被改或被旧版本写坏）：先移走再发布。新内容
                    # 已在暂存目录校验通过，因此替换不会让可用状态退化。
                    Remove-Item -LiteralPath $destination -Recurse -Force
                    Move-Item -LiteralPath $staging -Destination $destination
                    $replaced = $true
                }
            }
            else {
                Move-Item -LiteralPath $staging -Destination $destination
            }

            $activated = Set-TaoVmActiveBuild -Root $root -Verified $verified
            try {
                Add-TaoVmEvent -Root $root -Action 'install' -BuildId $verified.BuildId -Version $verified.Version
            }
            catch {
                Write-Warning ("事件日志写入失败：{0}" -f $_.Exception.Message)
            }
            return [pscustomobject]@{
                Root           = $root
                BuildId        = $verified.BuildId
                Version        = $verified.Version
                ManifestSha256 = $verified.ManifestSha256
                Directory      = $destination
                Replaced       = $replaced
                Signature      = $verified.Signature
                DataRoot       = (Get-TaoVmDataRoot)
                Activated      = $activated
            }
        }
        finally {
            if (Test-Path -LiteralPath $staging) {
                Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
    finally {
        Unlock-TaoVmRoot -Handle $lock
    }
}

function Invoke-TaoVmRollback {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Root,
        [switch]$AllowUnsigned,
        [int]$LockTimeoutSeconds = 0
    )

    # 回退只切到一个“已验证过”的旧构建：先校验 previous 目录，成功后才改状态。
    # 当前构建被改过时给出警告但继续回退，因为回退正是恢复手段；目标构建被改过
    # 则直接拒绝，绝不把损坏的旧版本设成当前。整个“读状态 → 校验 → 切换”在安装根
    # 互斥体下完成，否则可能与一次并发安装/卸载交错。
    if (-not $Root) {
        $Root = Get-TaoVmDefaultRoot
    }
    $root = Format-TaoVmPath -Path $Root
    Assert-TaoVmRootSeparation -Root $root

    $lock = Lock-TaoVmRoot -Root $root -TimeoutSeconds $LockTimeoutSeconds
    try {
        $existing = Get-TaoVmInstalledBuild -Root $root
        if ($null -eq $existing) {
            throw "没有安装记录：$root"
        }
        if ($null -eq $existing.Previous) {
            throw '没有可回退的构建：当前安装是这台机器上的第一个构建'
        }

        $warnings = @()
        try {
            [void](Test-TaoVmBuildDirectory -Root $root -BuildId $existing.Build.BuildId -AllowUnsigned:$AllowUnsigned)
            Assert-TaoVmLaunchers -Root $root -BuildId $existing.Build.BuildId
        }
        catch {
            $warnings += "当前构建未通过校验：$($_.Exception.Message)"
        }

        $verified = Test-TaoVmBuildDirectory -Root $root -BuildId $existing.Previous.BuildId -AllowUnsigned:$AllowUnsigned

        if ($PSCmdlet.ShouldProcess($root, "回退到 $($verified.Version)（$($verified.BuildId)）")) {
            $activated = Set-TaoVmActiveBuild -Root $root -Verified $verified
            try {
                Add-TaoVmEvent -Root $root -Action 'rollback' -BuildId $verified.BuildId -Version $verified.Version
            }
            catch {
                Write-Warning ("事件日志写入失败：{0}" -f $_.Exception.Message)
            }
            return [pscustomobject]@{
                Root      = $root
                BuildId   = $verified.BuildId
                Version   = $verified.Version
                Directory = (Join-Path $root "packages\$($verified.BuildId)")
                Warnings  = $warnings
                Activated = $activated
            }
        }
    }
    finally {
        Unlock-TaoVmRoot -Handle $lock
    }
}

function Test-TaoVmOwnedBuildDirectory {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$BuildId)

    # 轻量归属核对：不校验文件摘要（被改过的构建也必须能卸载），只看“构建目录里
    # 有清单且清单的包标识是本工具的”。卸载的 current-state 分支用它确认状态指针
    # 确实落在一个自有构建上，而不是仅凭 current.json 形状就认领目录。
    if ($BuildId -notmatch $script:TaoVmBuildIdPattern) {
        return $false
    }
    $manifestPath = Join-Path $Root "packages\$BuildId\manifest.json"
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        return $false
    }
    try {
        $manifest = Read-TaoVmManifestText -Text (Get-TaoVmTextFile -Path $manifestPath)
        $package = Get-TaoVmProperty -Object $manifest -Name 'package'
        return ([string](Get-TaoVmProperty -Object $package -Name 'id') -eq $script:TaoVmPackageId)
    }
    catch {
        return $false
    }
}

function Test-TaoVmInstallRoot {
    param([Parameter(Mandatory)][string]$Root)

    # 只读判断：这个目录是不是 TaoVM 安装根。卸载只允许删“确认过的安装根”：
    # 仅看同名子目录或单个 history.json 会让 -Root C:\ 且 C:\ 下恰巧有
    # state\history.json、packages\<16 位十六进制> 时递归删掉别人东西；但只认
    # events.log 又会让“首次安装/激活失败留下的目录”无法卸载。两条路都堵上：
    #
    # 1) 不是盘符根或 UNC 共享根；
    # 2) 不与产品数据根互相包含；
    # 3) 下列之一成立：
    #    a) state\current.json 通过本工具状态校验（schema=1、构建标识与摘要前缀一致、
    #       path=packages\<构建标识>），**且**该构建目录里确实有带本工具包标识的清单；
    #       即使 events.log 被删仍可卸载，不会失去恢复手段；
    #    b) state\events.log 存在且每一行都是本工具事件格式（init/activate/install/
    #       rollback，至少一行），且 packages\ 目录或 state\current.json 存在。
    #       创建根时就写 init 事件，因此失败残留的目录能被卸载清除。
    $formatted = Format-TaoVmPath -Path $Root
    if ($formatted -match '^[A-Za-z]:\\$' -or $formatted -match '^\\\\[^\\]+\\[^\\]+\\?$') {
        return [pscustomobject]@{ IsInstallRoot = $false; Reason = 'volume-root' }
    }
    $data = Get-TaoVmDataRoot
    if ($null -ne $data) {
        if ((Test-TaoVmPathWithin -Path $formatted -Container $data) -or (Test-TaoVmPathWithin -Path $data -Container $formatted)) {
            return [pscustomobject]@{ IsInstallRoot = $false; Reason = 'overlaps-data-root' }
        }
    }

    $currentPath = Join-Path $formatted 'state\current.json'
    $hasCurrent = Test-Path -LiteralPath $currentPath -PathType Leaf
    if ($hasCurrent) {
        try {
            $installed = Get-TaoVmInstalledBuild -Root $formatted
            if ($null -ne $installed -and (Test-TaoVmOwnedBuildDirectory -Root $formatted -BuildId $installed.Build.BuildId)) {
                return [pscustomobject]@{ IsInstallRoot = $true; Reason = 'current-state' }
            }
        }
        catch {
            # schema/路径/构建条目不对时退回事件日志判据；两条都不成立才拒绝。
        }
    }

    $eventsLog = Join-Path $formatted 'state\events.log'
    if (-not (Test-Path -LiteralPath $eventsLog -PathType Leaf)) {
        return [pscustomobject]@{ IsInstallRoot = $false; Reason = 'no-events-log' }
    }
    $lines = 0
    foreach ($line in ((Get-TaoVmTextFile -Path $eventsLog) -split "`r?`n")) {
        if ($line.Trim().Length -eq 0) {
            continue
        }
        if ($line -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z (init|activate|install|rollback) ([0-9a-f]{16}|-) \S+$') {
            return [pscustomobject]@{ IsInstallRoot = $false; Reason = 'events-log-shape' }
        }
        $lines++
    }
    if ($lines -lt 1) {
        return [pscustomobject]@{ IsInstallRoot = $false; Reason = 'events-log-empty' }
    }

    $hasPackages = Test-Path -LiteralPath (Join-Path $formatted 'packages') -PathType Container
    if (-not $hasPackages -and -not $hasCurrent) {
        return [pscustomobject]@{ IsInstallRoot = $false; Reason = 'no-ownership-marker' }
    }
    return [pscustomobject]@{ IsInstallRoot = $true; Reason = 'events-log' }
}

function Remove-TaoVmInstallation {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Root,
        [int]$LockTimeoutSeconds = 0
    )

    # 卸载只删本工具创建的东西：packages、state、.staging 与三个启动器。数据根
    # 不在安装根内（每次卸载都重新做互不包含检查），所以这里不可能删到用户数据；
    # 安装根里若出现 data 或其它未知内容，一律保留并列出，不做“顺手清理”。
    if (-not $Root) {
        $Root = Get-TaoVmDefaultRoot
    }
    $root = Format-TaoVmPath -Path $Root
    $dataRoot = Get-TaoVmDataRoot
    Assert-TaoVmRootSeparation -Root $root

    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        return [pscustomobject]@{ Root = $root; Removed = $false; Reason = 'absent'; Kept = @(); DataRoot = $dataRoot }
    }

    $lock = Lock-TaoVmRoot -Root $root -TimeoutSeconds $LockTimeoutSeconds
    try {
        $shape = Test-TaoVmInstallRoot -Root $root
        if (-not $shape.IsInstallRoot) {
            # 不是本工具确认过的安装根：不改任何东西，也不假装删除成功。重复卸载
            # （安装记录已不存在）也因此像成功一样幂等。
            $detail = switch ($shape.Reason) {
                'volume-root' { '目录是卷根' }
                'overlaps-data-root' { '与产品数据根重叠' }
                'no-events-log' { '没有 state\events.log，也没有有效的 state\current.json' }
                'events-log-empty' { 'state\events.log 为空' }
                default { '找不到本工具创建的安装记录（events.log 与安装状态）' }
            }
            return [pscustomobject]@{ Root = $root; Removed = $false; Reason = 'unrecognised'; Detail = $detail; Kept = @(); DataRoot = $dataRoot }
        }

        $known = @()
        foreach ($relative in @('packages', 'state', '.staging')) {
            $path = Join-Path $root $relative
            if (Test-Path -LiteralPath $path) {
                $known += $path
            }
        }

        if (-not $PSCmdlet.ShouldProcess($root, '卸载 TaoVM 程序文件（保留用户数据）')) {
            return
        }

        foreach ($path in $known) {
            Remove-Item -LiteralPath $path -Recurse -Force
        }
        foreach ($name in $script:TaoVmLaunchers) {
            $path = Join-Path $root $name
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                Remove-Item -LiteralPath $path -Force
            }
        }

        $kept = @()
        foreach ($item in Get-ChildItem -LiteralPath $root -Force) {
            $kept += $item.Name
        }
        if ($kept.Count -eq 0) {
            Remove-Item -LiteralPath $root -Force
        }

        return [pscustomobject]@{
            Root     = $root
            Removed  = $true
            Reason   = 'removed'
            Kept     = $kept
            DataRoot = $dataRoot
        }
    }
    finally {
        Unlock-TaoVmRoot -Handle $lock
    }
}

function Test-TaoVmInstalled {
    param(
        [string]$Root,
        [switch]$AllowUnsigned,
        [int]$LockTimeoutSeconds = 0
    )

    # 显式核对“当前激活的构建”：目录名、状态记录、重新计算的清单摘要，以及三个
    # 启动器是否确实指向这个构建。只核前三项时，把 TaoVM.cmd 改成指向另一个构建
    # （或激活写到一半被强杀）会得到“校验通过、却启动另一版本”的假阳性。在安装根
    # 互斥体下读取，避免正好碰上另一次激活写到一半。
    if (-not $Root) {
        $Root = Get-TaoVmDefaultRoot
    }
    $root = Format-TaoVmPath -Path $Root
    $lock = Lock-TaoVmRoot -Root $root -TimeoutSeconds $LockTimeoutSeconds
    try {
        $existing = Get-TaoVmInstalledBuild -Root $root
        if ($null -eq $existing) {
            throw "没有安装记录：$root"
        }
        $verified = Test-TaoVmBuildDirectory -Root $root -BuildId $existing.Build.BuildId -AllowUnsigned:$AllowUnsigned
        if ($verified.ManifestSha256 -ne $existing.Build.ManifestSha256) {
            throw '当前构建的清单摘要与状态记录不一致'
        }
        if ($verified.Version -ne $existing.Build.Version) {
            throw "当前构建的版本与状态记录不一致：$($verified.Version) / $($existing.Build.Version)"
        }
        Assert-TaoVmLaunchers -Root $root -BuildId $verified.BuildId
        return [pscustomobject]@{
            Root           = $root
            BuildId        = $verified.BuildId
            Version        = $verified.Version
            ManifestSha256 = $verified.ManifestSha256
            Directory      = (Join-Path $root "packages\$($verified.BuildId)")
            Signature      = $verified.Signature
            Previous       = $existing.Previous
            Launchers      = @($script:TaoVmLaunchers | ForEach-Object { Join-Path $root $_ })
            DataRoot       = (Get-TaoVmDataRoot)
        }
    }
    finally {
        Unlock-TaoVmRoot -Handle $lock
    }
}

Export-ModuleMember -Function @(
    'Get-TaoVmDefaultRoot',
    'Get-TaoVmDataRoot',
    'Get-TaoVmRootMutexName',
    'Test-TaoVmInstallRoot',
    'Test-TaoVmPackageDirectory',
    'Test-TaoVmArchive',
    'Test-TaoVmInstalled',
    'Install-TaoVmPackage',
    'Invoke-TaoVmRollback',
    'Remove-TaoVmInstallation'
)
