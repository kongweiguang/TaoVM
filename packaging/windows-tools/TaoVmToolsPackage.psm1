# @author kongweiguang
#
# TaoVM Tools Windows x64 用户级安装模块（P12/P20）。
#
# 设计取舍：
# - 只写调用方指定的安装前缀与显式请求的模拟/真实用户启动目录；不写注册表、
#   不建计划任务、不解释 shell、不联网、不自动启动或配对；
# - 程序文件与产品数据/身份目录（默认 %LOCALAPPDATA%\TaoVM\Tools）必须互不包含：
#   身份由 taovm-secure-store 的 DPAPI 槽位保存，卸载结构上不可能碰到它；
# - 登录启动项只有调用方显式传 -LaunchAtLogin 才生成，内容只引用安装后的
#   taovm-tools.exe、非秘密配置与日志重定向；配对码/运行秘密/密钥永不进入命令行、
#   配置、日志或启动项；
# - 未签名本地开发包必须显式 -AllowUnsigned；校验只证明内容与清单一致，不代表
#   发布者身份，也没有任何签名或发布入口。

Set-StrictMode -Version 2.0

$script:TaoVmToolsPackageId = 'taovm-windows-tools-x64'
$script:TaoVmToolsTarget = 'x86_64-pc-windows-msvc'
$script:TaoVmToolsManifestSchema = 1
$script:TaoVmToolsBuildIdPattern = '^[0-9a-f]{16}$'
$script:TaoVmToolsStartupFileName = 'TaoVM Tools.lnk'
$script:TaoVmToolsDefaultLockTimeoutSeconds = 60
# 固定文件集合必须与 build-user-package.ps1 的 REQUIRED_FILES 完全一致；少一个
# 或注入一个未规定文件都要在安装前拒绝，避免“改写清单就能去掉校验脚本”。
$script:TaoVmToolsRequiredPayload = @(
    'payload/bin/taovm-tools.exe',
    'payload/share/INSTALL.txt',
    'payload/share/agent-config.example.json',
    'tools/TaoVmToolsPackage.psm1',
    'tools/install-user.ps1',
    'tools/start-tools.ps1',
    'tools/uninstall-user.ps1',
    'tools/verify-package.ps1'
)
$script:TaoVmToolsInstalledFileMap = @{
    'payload/bin/taovm-tools.exe'        = 'bin/taovm-tools.exe'
    'payload/share/INSTALL.txt'          = 'share/INSTALL.txt'
    'payload/share/agent-config.example.json' = 'share/agent-config.example.json'
    'tools/TaoVmToolsPackage.psm1'       = 'tools/TaoVmToolsPackage.psm1'
    'tools/install-user.ps1'             = 'tools/install-user.ps1'
    'tools/start-tools.ps1'              = 'tools/start-tools.ps1'
    'tools/uninstall-user.ps1'           = 'tools/uninstall-user.ps1'
    'tools/verify-package.ps1'           = 'tools/verify-package.ps1'
}
# 安装/卸载/已安装校验共用同一固定程序文件白名单；卸载绝不按本地可篡改的
# state.files 路径表删除任意文件，config/logs 也按固定路径与独立校验处理。
$script:TaoVmToolsInstalledFixedFiles = @(
    'bin/taovm-tools.exe',
    'share/INSTALL.txt',
    'share/agent-config.example.json',
    'tools/TaoVmToolsPackage.psm1',
    'tools/install-user.ps1',
    'tools/start-tools.ps1',
    'tools/uninstall-user.ps1',
    'tools/verify-package.ps1'
)

# ---------------------------------------------------------------------------
# 路径与基础事实
# ---------------------------------------------------------------------------

function Format-TaoVmToolsPath {
    param([Parameter(Mandatory)][string]$Path)

    # 统一成绝对路径并去掉末尾分隔符，使包含判断不受 C:\a 与 C:\a\ 影响；
    # 盘符根保留 C:\ 形式，避免退化成“当前目录所在的 C:”。
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($full -match '^[A-Za-z]:\\?$') {
        return $full.Substring(0, 2) + '\'
    }
    if ($full.Length -gt 1 -and ($full.EndsWith('\') -or $full.EndsWith('/'))) {
        return $full.TrimEnd('\', '/')
    }
    return $full
}

function Test-TaoVmToolsPathWithin {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Container)

    # 规范化后的前缀包含判断只做结构隔离；任何可能被 NTFS junction/符号链接
    # 改写真实落点的路径还必须经过 Assert-TaoVmToolsNoReparseChain，二者缺一不可。
    $candidate = Format-TaoVmToolsPath -Path $Path
    $parent = Format-TaoVmToolsPath -Path $Container
    if ($candidate.Equals($parent, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    $prefix = $parent
    if (-not $prefix.EndsWith('\')) {
        $prefix = $prefix + '\'
    }
    return $candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Assert-TaoVmToolsNoReparseChain {
    param([Parameter(Mandatory)][string]$Path, [string]$Context = '路径')

    # 字符串前缀比较不能阻止 NTFS junction 把安装根/子目录指向数据根或任意目录。
    # 从目标逐级向上检查所有已存在组件的 ReparsePoint 属性；父目录是链接时
    # 即使目标叶子尚不存在也会在检查父级时被拒绝，避免创建/删除越界。
    $current = Format-TaoVmToolsPath -Path $Path
    while ($true) {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "$Context 含链接或重解析点：$current"
            }
        }
        $parent = Split-Path -Parent $current
        if ([string]::IsNullOrWhiteSpace($parent)) {
            break
        }
        $formattedParent = Format-TaoVmToolsPath -Path $parent
        if ($formattedParent.Equals($current, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $current = $formattedParent
    }
}

function Test-TaoVmToolsVolumeRoot {
    param([Parameter(Mandatory)][string]$Path)

    # 卷根永远不能作为安装根/数据根：卸载或复制不能污染整个驱动器。
    $full = Format-TaoVmToolsPath -Path $Path
    if ($full -match '^[A-Za-z]:\\?$') {
        return $true
    }
    $root = [System.IO.Path]::GetPathRoot($full)
    if (-not $root) {
        return $false
    }
    return (Format-TaoVmToolsPath -Path $root).Equals($full, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-TaoVmToolsLocalAppData {
    # 只读取环境变量路径用于默认值与隔离检查，不枚举或读取用户目录内容；
    # 自动化测试总是传显式 -Root/-DataRoot，因此不会落到真实用户目录。
    $base = $env:LOCALAPPDATA
    if (-not $base -and $env:USERPROFILE) {
        $base = Join-Path $env:USERPROFILE 'AppData\Local'
    }
    if (-not $base) {
        throw '无法确定 %LOCALAPPDATA%：请显式指定 -Root 与 -DataRoot'
    }
    return (Format-TaoVmToolsPath -Path $base)
}

function Get-TaoVmToolsDefaultRoot {
    # 默认与宿主包 %LOCALAPPDATA%\Programs\TaoVM 分开，避免两个卸载器互相认领目录。
    return (Format-TaoVmToolsPath -Path (Join-Path (Get-TaoVmToolsLocalAppData) 'Programs\TaoVM Tools'))
}

function Get-TaoVmToolsDefaultDataRoot {
    # 与 taovm-tools 的默认平台存储根一致：%LOCALAPPDATA%\TaoVM\Tools，身份由 DPAPI 保存。
    return (Format-TaoVmToolsPath -Path (Join-Path (Get-TaoVmToolsLocalAppData) 'TaoVM\Tools'))
}

function Get-TaoVmToolsProductDataRoot {
    # 产品数据总根只用于结构隔离检查，安装/卸载脚本绝不在其中创建或删除文件。
    return (Format-TaoVmToolsPath -Path (Join-Path (Get-TaoVmToolsLocalAppData) 'TaoVM'))
}

function Resolve-TaoVmToolsDataRoot {
    param([string]$DataRoot)

    # 显式 -DataRoot 只用于测试隔离或用户自定义位置；默认仍指向产品 DPAPI 根。
    if ($DataRoot) {
        return (Format-TaoVmToolsPath -Path $DataRoot)
    }
    return (Get-TaoVmToolsDefaultDataRoot)
}

function Assert-TaoVmToolsRootSeparation {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$DataRoot
    )

    # 三类重叠都拒绝：安装根/数据根互为父子会令卸载删掉身份；安装根碰到默认
    # 产品数据总根会破坏宿主数据；卷根则可能删掉无关文件。
    $formattedRoot = Format-TaoVmToolsPath -Path $Root
    $formattedData = Format-TaoVmToolsPath -Path $DataRoot
    if (Test-TaoVmToolsVolumeRoot -Path $formattedRoot) {
        throw "安装根不能是卷根：$formattedRoot"
    }
    if (Test-TaoVmToolsVolumeRoot -Path $formattedData) {
        throw "数据根不能是卷根：$formattedData"
    }
    if (Test-TaoVmToolsPathWithin -Path $formattedRoot -Container $formattedData) {
        throw "安装根不能位于产品数据/身份目录内：$formattedData"
    }
    if (Test-TaoVmToolsPathWithin -Path $formattedData -Container $formattedRoot) {
        throw "安装根不能包含产品数据/身份目录：$formattedData（卸载会删除身份）"
    }
    $productData = Get-TaoVmToolsProductDataRoot
    if (Test-TaoVmToolsPathWithin -Path $formattedRoot -Container $productData) {
        throw "安装根不能位于产品数据目录内：$productData"
    }
    if (Test-TaoVmToolsPathWithin -Path $productData -Container $formattedRoot) {
        throw "安装根不能包含产品数据目录：$productData（卸载会删除用户数据）"
    }
    # 真实落点必须由普通目录组成：安装根/数据根及其已存在祖先出现 junction/
    # 符号链接时直接拒绝，不能先相信字符串路径再创建或删除。
    Assert-TaoVmToolsNoReparseChain -Path $formattedRoot -Context '安装根'
    Assert-TaoVmToolsNoReparseChain -Path $formattedData -Context '数据根'
}

function Assert-TaoVmToolsVersion {
    param([Parameter(Mandatory)][string]$Version)

    # 版本号进入目录名、清单和状态文件，只允许不会破坏路径的 ASCII 字符。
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

function Assert-TaoVmToolsPackagePath {
    param([Parameter(Mandatory)][string]$Path)

    # 包内条目名来自外部归档。只允许 payload/ 与 tools/ 的正斜杠相对路径，
    # 拒绝反斜杠、盘符、控制字符、相对片段、尾点/尾空格与 Windows 保留设备名。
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

function Assert-TaoVmToolsInstalledRelativePath {
    param([Parameter(Mandatory)][string]$Path)

    # 已安装状态文件同样是本地可写输入：只允许本工具写出的相对路径前缀，
    # 防止伪造 state 引导卸载器删除安装根之外的文件。
    if ($Path.Length -lt 1 -or $Path.Length -gt 200) {
        throw "已安装文件路径长度非法：$Path"
    }
    if ($Path.Contains('\') -or $Path.Contains(':') -or $Path -match '[\x00-\x1f]') {
        throw "已安装文件路径含非法字符：$Path"
    }
    if ($Path -notmatch '^(bin|share|tools|config|logs)/') {
        throw "已安装文件路径前缀非法：$Path"
    }
    foreach ($segment in $Path.Split('/')) {
        if ($segment -eq '' -or $segment -eq '.' -or $segment -eq '..') {
            throw "已安装文件路径含非法片段：$Path"
        }
        if ($segment.EndsWith('.') -or $segment.EndsWith(' ')) {
            throw "已安装文件路径含非法片段：$Path"
        }
        if ($segment -match '[<>"|?*\x00-\x1f]') {
            throw "已安装文件路径含非法字符：$Path"
        }
    }
}

# ---------------------------------------------------------------------------
# 摘要与文本
# ---------------------------------------------------------------------------

function Get-TaoVmToolsSha256 {
    param([Parameter(Mandatory)][string]$Path)

    # 使用系统 SHA-256 实现，结果与清单里的 Rust/PowerShell 摘要一致。
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "文件不存在：$Path"
    }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-TaoVmToolsStreamSha256 {
    param([Parameter(Mandatory)]$Stream)

    # 归档条目在落盘前流式核对哈希，避免把被篡改的大二进制整个读入内存。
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

function Get-TaoVmToolsSha256FromBytes {
    param([Parameter(Mandatory)][byte[]]$Bytes)

    # 清单与短文本用内存摘要，避免为了算哈希在磁盘上留下额外临时文件。
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Get-TaoVmToolsTextFile {
    param([Parameter(Mandatory)][string]$Path)

    # 显式 UTF-8 解码（接受 BOM），避免 PS 5.1 按本地代码页读坏中文说明/示例。
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $offset = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $offset = 3
    }
    return [System.Text.Encoding]::UTF8.GetString($bytes, $offset, $bytes.Length - $offset)
}

function Get-TaoVmToolsTextFromBytes {
    param([Parameter(Mandatory)][byte[]]$Bytes)

    # 归档条目文本与磁盘文本使用同一 UTF-8/BOM 规则，清单摘要保持原始字节口径。
    $offset = 0
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        $offset = 3
    }
    return [System.Text.Encoding]::UTF8.GetString($Bytes, $offset, $Bytes.Length - $offset)
}

function Get-TaoVmToolsSumsDigestFromText {
    param([Parameter(Mandatory)][string]$Text)

    # SHA256SUMS 只接受 manifest.json 一行，避免把完整性结论分散到多份可改写文件。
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

function Get-TaoVmToolsSumsDigest {
    param([Parameter(Mandatory)][string]$Path)

    return (Get-TaoVmToolsSumsDigestFromText -Text (Get-TaoVmToolsTextFile -Path $Path))
}

function Get-TaoVmToolsProperty {
    param($Object, [Parameter(Mandatory)][string]$Name)

    # StrictMode 下直接访问缺失属性会抛错；统一走 PSObject.Properties 并返回 $null。
    if ($null -eq $Object) {
        return $null
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $null
    }
    return $property.Value
}

function Get-TaoVmToolsPropertyRaw {
    param($Object, [Parameter(Mandatory)][string]$Name)

    # PowerShell 函数返回单元素数组会被管道展开成标量，导致 JSON 数组字段无法
    # 与对象区分；需要严格类型判断（plan/allowed_programs/files.roots）时用
    # 一元逗号原样返回数组，其余调用方仍用 Get-TaoVmToolsProperty + @() 语义。
    if ($null -eq $Object) {
        return $null
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $null
    }
    if ($property.Value -is [System.Array]) {
        return ,$property.Value
    }
    return $property.Value
}

function Read-TaoVmToolsJsonText {
    param([Parameter(Mandatory)][string]$Text, [string]$What = 'JSON')

    # 解析失败只报告是什么文档坏了，不回显可能含秘密的原文。
    try {
        return ($Text | ConvertFrom-Json)
    }
    catch {
        throw "$What 不是合法 JSON：$($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------------
# 非秘密配置校验
# ---------------------------------------------------------------------------

function Assert-TaoVmToolsNoSecretFields {
    param($Value, [string]$Path = '$')

    # 配置从 stdin 交给进程，任何秘密字段都必须在安装/校验阶段拒绝，不能靠
    # 运行时“工具应该会拒绝”来兜底。这里递归检查字段名，覆盖嵌套的 transfer/exec/store。
    if ($null -eq $Value) {
        return
    }
    if ($Value -is [string] -or $Value -is [ValueType]) {
        return
    }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in $Value.Keys) {
            $name = [string]$key
            if ($name -match '(?i)(pairing|secret|token|passw|private|credential|api|auth|cookie|bearer|key)') {
                throw "配置包含秘密字段：$Path.$name（配对码/运行秘密/密钥不得进入配置）"
            }
            Assert-TaoVmToolsNoSecretFields -Value $Value[$key] -Path ("$Path.$name")
        }
        return
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $index = 0
        foreach ($item in $Value) {
            Assert-TaoVmToolsNoSecretFields -Value $item -Path ("$Path[$index]")
            $index++
        }
        return
    }
    foreach ($property in $Value.PSObject.Properties) {
        $name = [string]$property.Name
        if ($name -match '(?i)(pairing|secret|token|passw|private|credential|api|auth|cookie|bearer|key)') {
            throw "配置包含秘密字段：$Path.$name（配对码/运行秘密/密钥不得进入配置）"
        }
        Assert-TaoVmToolsNoSecretFields -Value $property.Value -Path ("$Path.$name")
    }
}

function Assert-TaoVmToolsNoTemplatePlaceholder {
    param($Value, [string]$Path = '$')

    # 安装后的配置/启动项必须已经替换 __TAOVM_DATA_ROOT__；残留占位符说明
    # 配置交接没完成，直接拒绝而不是让工具把占位符当成相对路径写进磁盘。
    if ($null -eq $Value) {
        return
    }
    if ($Value -is [string]) {
        if ($Value.Contains('__TAOVM_')) {
            throw "配置仍包含未替换的占位符：$Path"
        }
        return
    }
    if ($Value -is [ValueType]) {
        return
    }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in $Value.Keys) {
            Assert-TaoVmToolsNoTemplatePlaceholder -Value $Value[$key] -Path ("$Path.$([string]$key)")
        }
        return
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $index = 0
        foreach ($item in $Value) {
            Assert-TaoVmToolsNoTemplatePlaceholder -Value $item -Path ("$Path[$index]")
            $index++
        }
        return
    }
    foreach ($property in $Value.PSObject.Properties) {
        Assert-TaoVmToolsNoTemplatePlaceholder -Value $property.Value -Path ("$Path.$($property.Name)")
    }
}

function Assert-TaoVmToolsPropertySet {
    param($Object, [Parameter(Mandatory)][string[]]$Allowed, [Parameter(Mandatory)][string]$Context)

    # 与 taovm-tools 的 deny_unknown_fields 对齐：不认识的字段一律拒绝，避免
    # 旧字段或秘密字段被静默忽略而让用户误以为配置生效。
    if ($null -eq $Object) {
        throw "$Context 缺失"
    }
    foreach ($property in $Object.PSObject.Properties) {
        $name = [string]$property.Name
        $matched = $false
        foreach ($allowedName in $Allowed) {
            if ($name.Equals($allowedName, [System.StringComparison]::OrdinalIgnoreCase)) {
                $matched = $true
                break
            }
        }
        if (-not $matched) {
            throw "$Context 包含不支持的字段：$name"
        }
    }
}

function Assert-TaoVmToolsIntegerField {
    param($Value, [Parameter(Mandatory)][string]$Name, [long]$Min = 0, [long]$Max = [long]::MaxValue)

    # JSON 数字在 StrictMode/不同 PowerShell 版本里可能是 int/long/double；只接受
    # 可无损转成整数且在上下界内的值，拒绝字符串/布尔值掩盖非法配置。
    if ($null -eq $Value -or $Value -is [bool] -or $Value -is [string]) {
        throw "配置字段 $Name 必须是整数"
    }
    $number = 0L
    try {
        $number = [long]$Value
    }
    catch {
        throw "配置字段 $Name 必须是整数"
    }
    if ([double]$Value -ne [double]$number) {
        throw "配置字段 $Name 必须是整数"
    }
    if ($number -lt $Min -or $number -gt $Max) {
        throw "配置字段 $Name 超出范围 $Min..=$Max：$number"
    }
    return $number
}

function Test-TaoVmToolsHasProperty {
    param($Object, [Parameter(Mandatory)][string]$Name)

    # 区分“字段缺失使用默认值”和“显式 null/错误类型”：非 Option 字段显式
    # null 在 taovm-tools 的 serde 中同样会失败，预检必须提前拒绝。
    if ($null -eq $Object) {
        return $false
    }
    return ($null -ne $Object.PSObject.Properties[$Name])
}

function Assert-TaoVmToolsStringField {
    param($Value, [Parameter(Mandatory)][string]$Name, [switch]$AllowEmpty)

    # 配置字符串必须真是字符串；拒绝数字/布尔/对象/数组被隐式转成文本。
    if (-not ($Value -is [string])) {
        throw "配置字段 $Name 必须是字符串"
    }
    if (-not $AllowEmpty -and [string]::IsNullOrWhiteSpace([string]$Value)) {
        throw "配置字段 $Name 不能为空"
    }
}

function Assert-TaoVmToolsBoolField {
    param($Value, [Parameter(Mandatory)][string]$Name)

    # 显式布尔字段必须是 JSON true/false，不能被字符串或数字冒充。
    if (-not ($Value -is [bool])) {
        throw "配置字段 $Name 必须是布尔值"
    }
}

function Assert-TaoVmToolsObjectField {
    param($Value, [Parameter(Mandatory)][string]$Name)

    # JSON 对象在 PowerShell 中是 PSCustomObject；字符串/数组/值类型都不能当对象。
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [ValueType] -or $Value -is [System.Collections.IEnumerable]) {
        throw "配置字段 $Name 必须是对象"
    }
}

function Assert-TaoVmToolsArrayField {
    param($Value, [Parameter(Mandatory)][string]$Name)

    # JSON 数组只接受真正的数组；对象/字符串/单个标量不能被当作列表遍历。
    if ($null -eq $Value -or -not ($Value -is [System.Array])) {
        throw "配置字段 $Name 必须是数组"
    }
}

function Assert-TaoVmToolsConfigDocument {
    param(
        $Config,
        [switch]$AllowTemplatePlaceholders,
        [switch]$RequireMaterialized
    )

    # 校验的是“交给 taovm-tools 的 stdin 配置”：只允许非秘密字段、平台 DPAPI
    # 存储、后台代理所需的 transfer、以及 Windows 受信命令白名单（仅 whoami 与
    # hostname，且禁止 shell 解释器；空参数约束由执行器安全任务保证）。
    if ($null -eq $Config) {
        throw '配置为空'
    }
    Assert-TaoVmToolsNoSecretFields -Value $Config
    if ($RequireMaterialized) {
        Assert-TaoVmToolsNoTemplatePlaceholder -Value $Config
    }
    Assert-TaoVmToolsPropertySet -Object $Config -Allowed @(
        'peer', 'peer_transport', 'machine_uuid',
        'heartbeat_interval_ms', 'heartbeat_timeout_ms', 'heartbeat_count', 'idle_ms',
        'reconnect_attempts', 'renew_identity_days', 'reset_guest_identity',
        'host_fingerprint', 'transfer', 'exec', 'apps', 'files', 'agent', 'store'
    ) -Context '顶层配置'

    $peer = Get-TaoVmToolsProperty -Object $Config -Name 'peer'
    Assert-TaoVmToolsStringField -Value $peer -Name 'peer'
    if (([string]$peer) -match '[\r\n\x00]') {
        throw '配置字段 peer 不能包含控制字符'
    }
    if (Test-TaoVmToolsHasProperty -Object $Config -Name 'peer_transport') {
        $transport = Get-TaoVmToolsProperty -Object $Config -Name 'peer_transport'
        Assert-TaoVmToolsStringField -Value $transport -Name 'peer_transport'
        if (@('loopback', 'stambha_nat', 'ubuntu_guestfwd') -notcontains [string]$transport) {
            throw "配置字段 peer_transport 不受支持：$transport"
        }
    }
    $machineUuid = Get-TaoVmToolsProperty -Object $Config -Name 'machine_uuid'
    Assert-TaoVmToolsStringField -Value $machineUuid -Name 'machine_uuid'
    $parsedUuid = [Guid]::Empty
    if (-not [Guid]::TryParse([string]$machineUuid, [ref]$parsedUuid)) {
        throw '配置字段 machine_uuid 必须是 UUID'
    }
    $interval = Assert-TaoVmToolsIntegerField -Value (Get-TaoVmToolsProperty -Object $Config -Name 'heartbeat_interval_ms') -Name 'heartbeat_interval_ms' -Min 50 -Max 300000
    $timeout = Assert-TaoVmToolsIntegerField -Value (Get-TaoVmToolsProperty -Object $Config -Name 'heartbeat_timeout_ms') -Name 'heartbeat_timeout_ms' -Min 51 -Max 300000
    if ($interval -ge $timeout) {
        throw '配置字段 heartbeat_interval_ms 必须小于 heartbeat_timeout_ms'
    }
    [void](Assert-TaoVmToolsIntegerField -Value (Get-TaoVmToolsProperty -Object $Config -Name 'heartbeat_count') -Name 'heartbeat_count' -Min 0 -Max 1000000)
    if (Test-TaoVmToolsHasProperty -Object $Config -Name 'idle_ms') {
        [void](Assert-TaoVmToolsIntegerField -Value (Get-TaoVmToolsProperty -Object $Config -Name 'idle_ms') -Name 'idle_ms' -Min 0 -Max 1000000000)
    }
    if (Test-TaoVmToolsHasProperty -Object $Config -Name 'reconnect_attempts') {
        [void](Assert-TaoVmToolsIntegerField -Value (Get-TaoVmToolsProperty -Object $Config -Name 'reconnect_attempts') -Name 'reconnect_attempts' -Min 0 -Max 1000)
    }
    if (Test-TaoVmToolsHasProperty -Object $Config -Name 'renew_identity_days') {
        $renewDays = Get-TaoVmToolsProperty -Object $Config -Name 'renew_identity_days'
        if ($null -ne $renewDays) {
            [void](Assert-TaoVmToolsIntegerField -Value $renewDays -Name 'renew_identity_days' -Min 1 -Max 3650)
        }
    }
    if (Test-TaoVmToolsHasProperty -Object $Config -Name 'reset_guest_identity') {
        $reset = Get-TaoVmToolsProperty -Object $Config -Name 'reset_guest_identity'
        Assert-TaoVmToolsBoolField -Value $reset -Name 'reset_guest_identity'
        if ([bool]$reset) {
            throw '后台配置不能包含 reset_guest_identity=true（重置只允许交互式终端执行）'
        }
    }
    if (Test-TaoVmToolsHasProperty -Object $Config -Name 'host_fingerprint') {
        $fingerprint = Get-TaoVmToolsProperty -Object $Config -Name 'host_fingerprint'
        if ($null -ne $fingerprint) {
            Assert-TaoVmToolsStringField -Value $fingerprint -Name 'host_fingerprint'
            if ([string]$fingerprint -notmatch '^[0-9a-fA-F]{64}$') {
                throw '配置字段 host_fingerprint 必须是 64 位十六进制'
            }
        }
    }

    $transfer = Get-TaoVmToolsProperty -Object $Config -Name 'transfer'
    Assert-TaoVmToolsObjectField -Value $transfer -Name 'transfer'
    Assert-TaoVmToolsPropertySet -Object $transfer -Allowed @('staging_root', 'source_root', 'download_root', 'text_sync', 'plan') -Context 'transfer'
    $stagingRoot = Get-TaoVmToolsProperty -Object $transfer -Name 'staging_root'
    Assert-TaoVmToolsStringField -Value $stagingRoot -Name 'transfer.staging_root'
    if ($RequireMaterialized) {
        if (-not [System.IO.Path]::IsPathRooted([string]$stagingRoot) -or ([string]$stagingRoot).Contains('__TAOVM_')) {
            throw '安装后的 transfer.staging_root 必须是已替换占位符的绝对路径'
        }
    }
    $hasRoot = $false
    foreach ($rootField in @('source_root', 'download_root')) {
        if (Test-TaoVmToolsHasProperty -Object $transfer -Name $rootField) {
            $rootValue = Get-TaoVmToolsProperty -Object $transfer -Name $rootField
            if ($null -ne $rootValue) {
                Assert-TaoVmToolsStringField -Value $rootValue -Name ("transfer.$rootField")
                if ($RequireMaterialized -and (-not [System.IO.Path]::IsPathRooted([string]$rootValue) -or ([string]$rootValue).Contains('__TAOVM_'))) {
                    throw "安装后的 transfer.$rootField 必须是已替换占位符的绝对路径"
                }
                $hasRoot = $true
            }
        }
    }
    if (Test-TaoVmToolsHasProperty -Object $transfer -Name 'plan') {
        $plan = Get-TaoVmToolsPropertyRaw -Object $transfer -Name 'plan'
        Assert-TaoVmToolsArrayField -Value $plan -Name 'transfer.plan'
        if ($plan.Count -ne 0) {
            throw '后台配置不能包含 transfer.plan（一次性计划只用于交互式验收）'
        }
    }
    $hasTextSync = Test-TaoVmToolsHasProperty -Object $transfer -Name 'text_sync'
    $textSync = Get-TaoVmToolsProperty -Object $transfer -Name 'text_sync'
    if ($null -eq $textSync) {
        $hasTextSync = $false
    }
    # Option<TextSyncConfig> 允许显式 null；此时按没有 text_sync 处理，下面
    # 若也没有目录数据面仍会拒绝。
    if (-not $hasTextSync) {
        if (-not $hasRoot) {
            throw '配置必须有 transfer.text_sync，或至少提供 source_root/download_root'
        }
    }
    else {
        Assert-TaoVmToolsObjectField -Value $textSync -Name 'transfer.text_sync'
        Assert-TaoVmToolsPropertySet -Object $textSync -Allowed @('adapter', 'direction', 'readiness', 'focused', 'locked', 'images') -Context 'transfer.text_sync'
        if (Test-TaoVmToolsHasProperty -Object $textSync -Name 'adapter') {
            $adapter = Get-TaoVmToolsProperty -Object $textSync -Name 'adapter'
            Assert-TaoVmToolsStringField -Value $adapter -Name 'transfer.text_sync.adapter'
            if (@('memory', 'system') -notcontains [string]$adapter) {
                throw "transfer.text_sync.adapter 不受支持：$adapter"
            }
        }
        if (Test-TaoVmToolsHasProperty -Object $textSync -Name 'direction') {
            $direction = Get-TaoVmToolsProperty -Object $textSync -Name 'direction'
            Assert-TaoVmToolsStringField -Value $direction -Name 'transfer.text_sync.direction'
            if (@('both', 'host_to_guest', 'guest_to_host', 'off') -notcontains [string]$direction) {
                throw "transfer.text_sync.direction 不受支持：$direction"
            }
        }
        if (Test-TaoVmToolsHasProperty -Object $textSync -Name 'readiness') {
            $readiness = Get-TaoVmToolsProperty -Object $textSync -Name 'readiness'
            Assert-TaoVmToolsStringField -Value $readiness -Name 'transfer.text_sync.readiness'
            if (@('ready', 'permission_required', 'busy', 'adapter_unavailable') -notcontains [string]$readiness) {
                throw "transfer.text_sync.readiness 不受支持：$readiness"
            }
        }
        foreach ($boolField in @('focused', 'locked', 'images')) {
            if (Test-TaoVmToolsHasProperty -Object $textSync -Name $boolField) {
                Assert-TaoVmToolsBoolField -Value (Get-TaoVmToolsProperty -Object $textSync -Name $boolField) -Name ("transfer.text_sync.$boolField")
            }
        }
    }

    $store = Get-TaoVmToolsProperty -Object $Config -Name 'store'
    Assert-TaoVmToolsObjectField -Value $store -Name 'store'
    Assert-TaoVmToolsPropertySet -Object $store -Allowed @('kind', 'path') -Context 'store'
    $storeKind = Get-TaoVmToolsProperty -Object $store -Name 'kind'
    Assert-TaoVmToolsStringField -Value $storeKind -Name 'store.kind'
    if ([string]$storeKind -ne 'platform') {
        throw '配置 store.kind 必须是 platform（Windows 身份由 taovm-secure-store 的 DPAPI 保存）'
    }
    $storePath = Get-TaoVmToolsProperty -Object $store -Name 'path'
    if ($null -ne $storePath) {
        Assert-TaoVmToolsStringField -Value $storePath -Name 'store.path'
        $storePathText = [string]$storePath
        if ($RequireMaterialized -and (-not [System.IO.Path]::IsPathRooted($storePathText) -or $storePathText.Contains('__TAOVM_'))) {
            throw '安装后的 store.path 必须是已替换占位符的绝对路径'
        }
    }
    elseif ($RequireMaterialized) {
        throw '安装后的配置必须显式写入 store.path，便于验证 DPAPI 根与卸载边界'
    }

    $exec = Get-TaoVmToolsProperty -Object $Config -Name 'exec'
    if ($null -ne $exec) {
        Assert-TaoVmToolsObjectField -Value $exec -Name 'exec'
        Assert-TaoVmToolsPropertySet -Object $exec -Allowed @('allowed_programs', 'allow_shell_interpreters', 'max_polls', 'idle_ms') -Context 'exec'
        $programsValue = Get-TaoVmToolsPropertyRaw -Object $exec -Name 'allowed_programs'
        Assert-TaoVmToolsArrayField -Value $programsValue -Name 'exec.allowed_programs'
        $normalized = @()
        foreach ($program in $programsValue) {
            Assert-TaoVmToolsStringField -Value $program -Name 'exec.allowed_programs[]'
            $normalized += ([string]$program).Trim().ToLowerInvariant()
        }
        $normalized = @($normalized | Sort-Object)
        if ($normalized.Count -ne 2 -or $normalized[0] -ne 'hostname' -or $normalized[1] -ne 'whoami') {
            throw 'Windows 受信命令只允许 whoami 与 hostname（exec.allowed_programs 必须恰好是这两项）'
        }
        if (Test-TaoVmToolsHasProperty -Object $exec -Name 'allow_shell_interpreters') {
            $shell = Get-TaoVmToolsProperty -Object $exec -Name 'allow_shell_interpreters'
            Assert-TaoVmToolsBoolField -Value $shell -Name 'exec.allow_shell_interpreters'
            if ([bool]$shell) {
                throw '配置不能启用 shell 解释器（exec.allow_shell_interpreters 必须为 false）'
            }
        }
        foreach ($intField in @('max_polls', 'idle_ms')) {
            if (Test-TaoVmToolsHasProperty -Object $exec -Name $intField) {
                $intValue = Get-TaoVmToolsProperty -Object $exec -Name $intField
                if ($null -ne $intValue) {
                    [void](Assert-TaoVmToolsIntegerField -Value $intValue -Name ("exec.$intField") -Min 0 -Max 1000000000)
                }
            }
        }
    }

    if (Test-TaoVmToolsHasProperty -Object $Config -Name 'apps') {
        $apps = Get-TaoVmToolsProperty -Object $Config -Name 'apps'
        if ($null -ne $apps) {
            Assert-TaoVmToolsObjectField -Value $apps -Name 'apps'
            Assert-TaoVmToolsPropertySet -Object $apps -Allowed @('max_polls') -Context 'apps'
            if (Test-TaoVmToolsHasProperty -Object $apps -Name 'max_polls') {
                $appMaxPolls = Get-TaoVmToolsProperty -Object $apps -Name 'max_polls'
                if ($null -ne $appMaxPolls) {
                    [void](Assert-TaoVmToolsIntegerField -Value $appMaxPolls -Name 'apps.max_polls' -Min 0 -Max 1000000000)
                }
            }
        }
    }
    if (Test-TaoVmToolsHasProperty -Object $Config -Name 'files') {
        $files = Get-TaoVmToolsProperty -Object $Config -Name 'files'
        if ($null -ne $files) {
            Assert-TaoVmToolsObjectField -Value $files -Name 'files'
            Assert-TaoVmToolsPropertySet -Object $files -Allowed @('roots', 'idle_ms', 'max_polls') -Context 'files'
            $rootsValue = Get-TaoVmToolsPropertyRaw -Object $files -Name 'roots'
            Assert-TaoVmToolsArrayField -Value $rootsValue -Name 'files.roots'
            $rootIndex = 0
            foreach ($rootEntry in $rootsValue) {
                $rootContext = "files.roots[$rootIndex]"
                Assert-TaoVmToolsObjectField -Value $rootEntry -Name $rootContext
                Assert-TaoVmToolsPropertySet -Object $rootEntry -Allowed @('id', 'path', 'access') -Context $rootContext
                $rootId = Get-TaoVmToolsProperty -Object $rootEntry -Name 'id'
                Assert-TaoVmToolsStringField -Value $rootId -Name ("$rootContext.id")
                $rootPath = Get-TaoVmToolsProperty -Object $rootEntry -Name 'path'
                Assert-TaoVmToolsStringField -Value $rootPath -Name ("$rootContext.path")
                if (Test-TaoVmToolsHasProperty -Object $rootEntry -Name 'access') {
                    $access = Get-TaoVmToolsProperty -Object $rootEntry -Name 'access'
                    Assert-TaoVmToolsStringField -Value $access -Name ("$rootContext.access")
                    if (@('read_only', 'read_write') -notcontains [string]$access) {
                        throw "$rootContext.access 不受支持：$access"
                    }
                }
                $rootIndex++
            }
            foreach ($intField in @('idle_ms', 'max_polls')) {
                if (Test-TaoVmToolsHasProperty -Object $files -Name $intField) {
                    $intValue = Get-TaoVmToolsProperty -Object $files -Name $intField
                    if ($null -ne $intValue) {
                        [void](Assert-TaoVmToolsIntegerField -Value $intValue -Name ("files.$intField") -Min 0 -Max 1000000000)
                    }
                }
            }
        }
    }
    if (Test-TaoVmToolsHasProperty -Object $Config -Name 'agent') {
        $agent = Get-TaoVmToolsProperty -Object $Config -Name 'agent'
        Assert-TaoVmToolsObjectField -Value $agent -Name 'agent'
        Assert-TaoVmToolsPropertySet -Object $agent -Allowed @(
            'max_attempts', 'retry_window_ms', 'slow_retry_ms',
            'approval_poll_ms', 'approval_poll_max_ms', 'backoff_ms', 'poll_ms', 'max_ticks'
        ) -Context 'agent'
        foreach ($bound in @(
            @('max_attempts', 1, 20),
            @('retry_window_ms', 1000, 600000),
            @('slow_retry_ms', 1000, 300000),
            @('approval_poll_ms', 100, 5000),
            @('approval_poll_max_ms', 100, 10000),
            @('backoff_ms', 50, 5000),
            @('poll_ms', 50, 5000)
        )) {
            if (Test-TaoVmToolsHasProperty -Object $agent -Name ([string]$bound[0])) {
                $value = Get-TaoVmToolsProperty -Object $agent -Name ([string]$bound[0])
                [void](Assert-TaoVmToolsIntegerField -Value $value -Name ("agent." + [string]$bound[0]) -Min ([long]$bound[1]) -Max ([long]$bound[2]))
            }
        }
        if (Test-TaoVmToolsHasProperty -Object $agent -Name 'max_ticks') {
            $maxTicks = Get-TaoVmToolsProperty -Object $agent -Name 'max_ticks'
            if ($null -ne $maxTicks) {
                [void](Assert-TaoVmToolsIntegerField -Value $maxTicks -Name 'agent.max_ticks' -Min 1 -Max 1000000)
            }
        }
        if ((Test-TaoVmToolsHasProperty -Object $agent -Name 'approval_poll_ms') -and (Test-TaoVmToolsHasProperty -Object $agent -Name 'approval_poll_max_ms')) {
            $pollMin = [long](Get-TaoVmToolsProperty -Object $agent -Name 'approval_poll_ms')
            $pollMax = [long](Get-TaoVmToolsProperty -Object $agent -Name 'approval_poll_max_ms')
            if ($pollMax -lt $pollMin) {
                throw 'agent.approval_poll_max_ms 不能小于 approval_poll_ms'
            }
        }
    }
    return $Config
}

function Assert-TaoVmToolsConfigJsonText {
    param(
        [Parameter(Mandatory)][string]$Text,
        [string]$What = '配置',
        [switch]$AllowTemplatePlaceholders,
        [switch]$RequireMaterialized
    )

    # 包内示例与安装交接配置共用同一校验入口，保证“校验的配置”就是“交给启动
    # 项的配置”；AllowTemplatePlaceholders 只对包内示例开启，安装后必须已替换。
    $parsed = Read-TaoVmToolsJsonText -Text $Text -What $What
    [void](Assert-TaoVmToolsConfigDocument -Config $parsed -AllowTemplatePlaceholders:$AllowTemplatePlaceholders -RequireMaterialized:$RequireMaterialized)
    return $parsed
}

# ---------------------------------------------------------------------------
# 清单与包校验
# ---------------------------------------------------------------------------

function Assert-TaoVmToolsManifestFields {
    param([Parameter(Mandatory)]$Manifest)

    # 清单字段是安装判定的全部依据，缺一项都拒绝，不按默认值补齐。
    foreach ($name in @('schema', 'package', 'signature', 'payload')) {
        if ($null -eq (Get-TaoVmToolsProperty -Object $Manifest -Name $name)) {
            throw "清单缺少字段 $name"
        }
    }
    $schema = [int](Get-TaoVmToolsProperty -Object $Manifest -Name 'schema')
    if ($schema -ne $script:TaoVmToolsManifestSchema) {
        throw "清单 schema 为 $schema，本工具只支持 $($script:TaoVmToolsManifestSchema)"
    }
    $package = Get-TaoVmToolsProperty -Object $Manifest -Name 'package'
    foreach ($name in @('id', 'version', 'target', 'kind', 'layout')) {
        if ($null -eq (Get-TaoVmToolsProperty -Object $package -Name $name)) {
            throw "清单 package 缺少字段 $name"
        }
    }
    if ([string]$package.id -ne $script:TaoVmToolsPackageId) {
        throw "清单包标识为 $($package.id)，要求 $($script:TaoVmToolsPackageId)"
    }
    if ([string]$package.target -ne $script:TaoVmToolsTarget) {
        throw "清单目标为 $($package.target)，要求 $($script:TaoVmToolsTarget)"
    }
    if ([string]$package.kind -ne 'user') {
        throw "清单安装类型为 $($package.kind)，要求 user（用户级安装）"
    }
    if ([string]$package.layout -ne 'user-tools') {
        throw "清单布局为 $($package.layout)，要求 user-tools"
    }
    Assert-TaoVmToolsVersion -Version ([string]$package.version)

    $signature = Get-TaoVmToolsProperty -Object $Manifest -Name 'signature'
    foreach ($name in @('status', 'reason')) {
        if ([string]::IsNullOrWhiteSpace([string](Get-TaoVmToolsProperty -Object $signature -Name $name))) {
            throw "清单 signature.$name 为空"
        }
    }

    $payload = @(Get-TaoVmToolsProperty -Object $Manifest -Name 'payload')
    if ($payload.Count -lt 1) {
        throw '清单没有任何文件'
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $caseFolded = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $payload) {
        foreach ($name in @('path', 'size', 'sha256')) {
            if ($null -eq (Get-TaoVmToolsProperty -Object $entry -Name $name)) {
                throw "清单文件条目缺少字段 $name"
            }
        }
        $relative = [string]$entry.path
        Assert-TaoVmToolsPackagePath -Path $relative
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
    foreach ($required in $script:TaoVmToolsRequiredPayload) {
        if (-not $seen.Contains($required)) {
            throw "清单缺少必需文件：$required（包内文件集合是固定契约）"
        }
    }
    foreach ($relative in $seen) {
        if ($script:TaoVmToolsRequiredPayload -notcontains $relative) {
            throw "清单含未规定的文件：$relative（本版本只接受固定文件集合）"
        }
    }
}

function Assert-TaoVmToolsSignature {
    param([Parameter(Mandatory)]$Manifest, [switch]$AllowUnsigned)

    # 本阶段只产出 unsigned 本地开发版；校验/安装都必须显式 -AllowUnsigned，
    # 不提供“已签名”伪装开关。
    $signature = Get-TaoVmToolsProperty -Object $Manifest -Name 'signature'
    $status = [string](Get-TaoVmToolsProperty -Object $signature -Name 'status')
    if ($status -ne 'unsigned') {
        throw "不支持的签名状态 '$status'：本工具只识别 unsigned（真实签名属于发布阶段）"
    }
    if (-not $AllowUnsigned) {
        $reason = [string](Get-TaoVmToolsProperty -Object $signature -Name 'reason')
        $detail = [string](Get-TaoVmToolsProperty -Object $signature -Name 'detail')
        throw ("包为未签名开发版（{0}）：{1}；确认来源可信后加 -AllowUnsigned 重试" -f $reason, $detail)
    }
}

function New-TaoVmToolsVerification {
    param([Parameter(Mandatory)]$Manifest, [Parameter(Mandatory)][string]$ManifestSha256)

    # 构建标识是清单摘要前缀，安装状态用它标识这一份已校验内容。
    return [pscustomobject]@{
        Manifest       = $Manifest
        ManifestSha256 = $ManifestSha256
        BuildId        = $ManifestSha256.Substring(0, 16)
        Version        = [string]$Manifest.package.version
        Signature      = [string]$Manifest.signature.status
    }
}

function Get-TaoVmToolsTreeFiles {
    param([Parameter(Mandatory)][string]$Root, [string]$Prefix = '')

    # 自己递归并拒绝链接/重解析点：包的根、各级目录与文件都必须是真实普通
    # 路径组件，不能让目录中的链接指向标称载荷之外的文件。
    if (-not $Prefix) {
        Assert-TaoVmToolsNoReparseChain -Path $Root -Context '包目录'
    }
    $files = @()
    $directory = $Root
    if ($Prefix) {
        $directory = Join-Path $Root ($Prefix -replace '/', '\')
        Assert-TaoVmToolsNoReparseChain -Path $directory -Context '包目录'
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
            $nested = @(Get-TaoVmToolsTreeFiles -Root $Root -Prefix $relative)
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

function Read-TaoVmToolsFileBytesSafe {
    param([Parameter(Mandatory)][string]$Path, [string]$Context = '文件')

    # 读取前先确认路径链无重解析点，再以只读共享方式打开；返回冻结的字节副本，
    # 后续校验/安装都只使用这份内存快照，不再重新打开来源路径。
    Assert-TaoVmToolsNoReparseChain -Path $Path -Context $Context
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Context 不存在：$Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Context 是链接或重解析点：$Path"
    }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $memory = New-Object System.IO.MemoryStream
        try {
            $stream.CopyTo($memory)
            return ,([byte[]]$memory.ToArray())
        }
        finally {
            $memory.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
}

function Get-TaoVmToolsDirectorySnapshot {
    param([Parameter(Mandatory)][string]$PackageRoot, [switch]$AllowUnsigned)

    # 校验后立即把所有固定载荷字节冻结在内存中并随结果返回；安装阶段只写这份
    # 快照，不再回到源目录重读，避免校验后替换源目录/文件绕过篡改拒绝。
    $root = Format-TaoVmToolsPath -Path $PackageRoot
    Assert-TaoVmToolsNoReparseChain -Path $root -Context '包目录'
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
    $manifestBytes = Read-TaoVmToolsFileBytesSafe -Path $manifestPath -Context 'manifest.json'
    $sumsBytes = Read-TaoVmToolsFileBytesSafe -Path $sumsPath -Context 'SHA256SUMS'
    $manifestHash = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$manifestBytes)
    $recorded = Get-TaoVmToolsSumsDigestFromText -Text (Get-TaoVmToolsTextFromBytes -Bytes ([byte[]]$sumsBytes))
    if ($recorded -ne $manifestHash) {
        throw "manifest.json 摘要不匹配：SHA256SUMS 记录 $recorded，实际 $manifestHash；包已被修改"
    }
    $manifest = Read-TaoVmToolsJsonText -Text (Get-TaoVmToolsTextFromBytes -Bytes ([byte[]]$manifestBytes)) -What 'manifest.json'
    Assert-TaoVmToolsManifestFields -Manifest $manifest
    Assert-TaoVmToolsSignature -Manifest $manifest -AllowUnsigned:$AllowUnsigned

    $files = @(Get-TaoVmToolsTreeFiles -Root $root)
    $index = @{}
    foreach ($file in $files) {
        $index[$file.Relative] = $file
    }
    $expected = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    [void]$expected.Add('manifest.json')
    [void]$expected.Add('SHA256SUMS')
    $payloadBytes = @{}
    foreach ($entry in @(Get-TaoVmToolsProperty -Object $manifest -Name 'payload')) {
        $relative = [string]$entry.path
        [void]$expected.Add($relative)
        if (-not $index.ContainsKey($relative)) {
            throw "清单列出的文件缺失：$relative"
        }
        $file = $index[$relative]
        $bytes = Read-TaoVmToolsFileBytesSafe -Path $file.FullName -Context "包文件 $relative"
        if ([int64]$bytes.Length -ne [int64]$entry.size) {
            throw "文件大小不符：$relative（清单 $($entry.size)，实际 $($bytes.Length)）"
        }
        $actual = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$bytes)
        if ($actual -ne ([string]$entry.sha256).ToLowerInvariant()) {
            throw "文件哈希不符：$relative（清单 $($entry.sha256)，实际 $actual）"
        }
        $payloadBytes[$relative] = [byte[]]$bytes
    }
    foreach ($file in $files) {
        if (-not $expected.Contains($file.Relative)) {
            throw "包内存在清单未记录的文件：$($file.Relative)（可能被注入或清单过期）"
        }
    }
    $exampleBytes = $payloadBytes['payload/share/agent-config.example.json']
    [void](Assert-TaoVmToolsConfigJsonText -Text (Get-TaoVmToolsTextFromBytes -Bytes ([byte[]]$exampleBytes)) -What '包内示例配置' -AllowTemplatePlaceholders)
    return [pscustomobject]@{
        Verification = (New-TaoVmToolsVerification -Manifest $manifest -ManifestSha256 $manifestHash)
        Files        = $payloadBytes
    }
}

function Test-TaoVmToolsPackageDirectory {
    param([Parameter(Mandatory)][string]$PackageRoot, [switch]$AllowUnsigned)

    # 目录校验入口与安装共享同一份冻结快照逻辑；返回值只含校验摘要，不把大
    # 二进制暴露给仅需要 verify 的调用方。
    return (Get-TaoVmToolsDirectorySnapshot -PackageRoot $PackageRoot -AllowUnsigned:$AllowUnsigned).Verification
}

function Get-TaoVmToolsArchiveDigest {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ArchiveName)

    # 旁挂摘要防止复制损坏与错配；未签名时挡不住同时改写归档和摘要的人，
    # 文档不得把这种完整性校验说成发布者认证。读取前同样拒绝路径链重解析点。
    $lines = @()
    $sidecarBytes = Read-TaoVmToolsFileBytesSafe -Path $Path -Context '归档摘要'
    foreach ($line in ((Get-TaoVmToolsTextFromBytes -Bytes ([byte[]]$sidecarBytes)) -split "`r?`n")) {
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

function Open-TaoVmToolsArchive {
    param([Parameter(Mandatory)][string]$ArchivePath)

    # 显式加载压缩程序集，PS 5.1 默认不保证已加载。
    if (-not ('System.IO.Compression.ZipFile' -as [type])) {
        Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    }
    return [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
}

function Read-TaoVmToolsZipEntryBytes {
    param([Parameter(Mandatory)]$Entry, [long]$MaxBytes = 1048576)

    # 只把已按清单大小约束的条目读入内存；返回冻结字节数组供哈希校验与安装
    # 快照共用，避免第二次打开归档条目或重新读盘。
    if ([int64]$Entry.Length -gt $MaxBytes) {
        throw "归档条目异常大：$($Entry.FullName)（$($Entry.Length) 字节）"
    }
    $stream = $Entry.Open()
    try {
        $memory = New-Object System.IO.MemoryStream
        try {
            $stream.CopyTo($memory)
            return ,([byte[]]$memory.ToArray())
        }
        finally {
            $memory.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
}

function Get-TaoVmToolsArchiveSnapshot {
    param([Parameter(Mandatory)][string]$ArchivePath, [switch]$AllowUnsigned)

    # 归档用单个只读共享句柄完成摘要核对与条目读取，并在同一调用内把固定载荷
    # 冻结成内存字节快照；安装只使用快照，校验后再替换原 ZIP 不会生效。
    $archive = Format-TaoVmToolsPath -Path $ArchivePath
    Assert-TaoVmToolsNoReparseChain -Path $archive -Context '归档'
    if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
        throw "归档不存在：$archive"
    }
    $sidecar = "$archive.sha256"
    Assert-TaoVmToolsNoReparseChain -Path $sidecar -Context '归档摘要'
    if (-not (Test-Path -LiteralPath $sidecar -PathType Leaf)) {
        throw "归档缺少摘要旁挂文件：$sidecar（请与 .zip 一并复制）"
    }
    $recorded = Get-TaoVmToolsArchiveDigest -Path $sidecar -ArchiveName (Split-Path -Leaf $archive)

    $archiveStream = [System.IO.File]::Open($archive, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $actual = Get-TaoVmToolsStreamSha256 -Stream $archiveStream
        if ($recorded -ne $actual) {
            throw "归档摘要不匹配：旁挂文件记录 $recorded，实际 $actual；归档已被修改或复制不完整"
        }
        $archiveStream.Position = 0
        if (-not ('System.IO.Compression.ZipArchive' -as [type])) {
            Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        }
        $zip = New-Object System.IO.Compression.ZipArchive($archiveStream, [System.IO.Compression.ZipArchiveMode]::Read, $true)
        try {
            $entries = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
            $caseFolded = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($entry in $zip.Entries) {
                $name = $entry.FullName.Replace('\', '/')
                if ($name.Contains(':') -or $name.StartsWith('/') -or $name.EndsWith('/') -or $name.Length -eq 0) {
                    throw "归档条目名非法：$($entry.FullName)"
                }
                if ($name -ne 'manifest.json' -and $name -ne 'SHA256SUMS') {
                    Assert-TaoVmToolsPackagePath -Path $name
                }
                if ($entries.ContainsKey($name)) {
                    throw "归档存在重复条目：$name"
                }
                if (-not $caseFolded.Add($name)) {
                    throw "归档存在仅大小写不同的条目：$name"
                }
                if ([int64]$entry.CompressedLength -ne [int64]$entry.Length) {
                    throw "归档条目不是 stored 未压缩形式：$name"
                }
                $entries[$name] = $entry
            }
            foreach ($name in @('manifest.json', 'SHA256SUMS')) {
                if (-not $entries.ContainsKey($name)) {
                    throw "归档缺少 $name"
                }
            }

            $manifestBytes = Read-TaoVmToolsZipEntryBytes -Entry $entries['manifest.json']
            $sumsBytes = Read-TaoVmToolsZipEntryBytes -Entry $entries['SHA256SUMS']
            $manifestHash = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$manifestBytes)
            $recordedManifest = Get-TaoVmToolsSumsDigestFromText -Text (Get-TaoVmToolsTextFromBytes -Bytes ([byte[]]$sumsBytes))
            if ($recordedManifest -ne $manifestHash) {
                throw "manifest.json 摘要不匹配：SHA256SUMS 记录 $recordedManifest，实际 $manifestHash；归档已被修改"
            }
            $manifest = Read-TaoVmToolsJsonText -Text (Get-TaoVmToolsTextFromBytes -Bytes ([byte[]]$manifestBytes)) -What 'manifest.json'
            Assert-TaoVmToolsManifestFields -Manifest $manifest
            Assert-TaoVmToolsSignature -Manifest $manifest -AllowUnsigned:$AllowUnsigned

            $expected = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
            [void]$expected.Add('manifest.json')
            [void]$expected.Add('SHA256SUMS')
            $payloadBytes = @{}
            foreach ($entry in @(Get-TaoVmToolsProperty -Object $manifest -Name 'payload')) {
                $relative = [string]$entry.path
                [void]$expected.Add($relative)
                if (-not $entries.ContainsKey($relative)) {
                    throw "清单列出的文件在归档中缺失：$relative"
                }
                $zipEntry = $entries[$relative]
                if ([int64]$zipEntry.Length -ne [int64]$entry.size) {
                    throw "归档条目大小不符：$relative（清单 $($entry.size)，实际 $($zipEntry.Length)）"
                }
                $bytes = Read-TaoVmToolsZipEntryBytes -Entry $zipEntry -MaxBytes ([int64]$entry.size)
                if ([int64]$bytes.Length -ne [int64]$entry.size) {
                    throw "归档条目大小不符：$relative（清单 $($entry.size)，实际 $($bytes.Length)）"
                }
                $digest = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$bytes)
                if ($digest -ne ([string]$entry.sha256).ToLowerInvariant()) {
                    throw "归档条目哈希不符：$relative（清单 $($entry.sha256)，实际 $digest）"
                }
                $payloadBytes[$relative] = [byte[]]$bytes
            }
            foreach ($name in $entries.Keys) {
                if (-not $expected.Contains($name)) {
                    throw "归档内存在清单未记录的文件：$name（可能被注入或清单过期）"
                }
            }
            $exampleBytes = $payloadBytes['payload/share/agent-config.example.json']
            [void](Assert-TaoVmToolsConfigJsonText -Text (Get-TaoVmToolsTextFromBytes -Bytes ([byte[]]$exampleBytes)) -What '包内示例配置' -AllowTemplatePlaceholders)
            return [pscustomobject]@{
                Verification = (New-TaoVmToolsVerification -Manifest $manifest -ManifestSha256 $manifestHash)
                Files        = $payloadBytes
            }
        }
        finally {
            $zip.Dispose()
        }
    }
    finally {
        $archiveStream.Dispose()
    }
}

function Test-TaoVmToolsArchive {
    param([Parameter(Mandatory)][string]$ArchivePath, [switch]$AllowUnsigned)

    # 归档校验入口与安装共享同一份冻结快照；verify 只取校验摘要。
    return (Get-TaoVmToolsArchiveSnapshot -ArchivePath $ArchivePath -AllowUnsigned:$AllowUnsigned).Verification
}

function Expand-TaoVmToolsArchive {
    param([Parameter(Mandatory)][string]$ArchivePath, [Parameter(Mandatory)][string]$Destination)

    # 只在 Test-TaoVmToolsArchive 已通过后调用；逐条目写出并再次确认目标位于
    # 新暂存目录内，目标路径链也不得含重解析点。安装主路径已改用内存快照，
    # 此函数只保留给显式解包调用方。
    $dest = Format-TaoVmToolsPath -Path $Destination
    Assert-TaoVmToolsNoReparseChain -Path $dest -Context '解包目标'
    if (Test-Path -LiteralPath $dest) {
        throw "解包目标已存在：$dest"
    }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    $zip = Open-TaoVmToolsArchive -ArchivePath $ArchivePath
    try {
        foreach ($entry in $zip.Entries) {
            $relative = $entry.FullName.Replace('\', '/')
            $target = Join-Path $dest ($relative -replace '/', '\')
            $targetFull = Format-TaoVmToolsPath -Path $target
            if (-not (Test-TaoVmToolsPathWithin -Path $targetFull -Container $dest)) {
                throw "归档条目落在解包目录之外：$relative"
            }
            $directory = Split-Path -Parent $targetFull
            if ($directory) {
                New-Item -ItemType Directory -Force -Path $directory | Out-Null
            }
            $input = $entry.Open()
            try {
                $output = [System.IO.File]::Open($targetFull, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
                try {
                    $input.CopyTo($output)
                }
                finally {
                    $output.Dispose()
                }
            }
            finally {
                $input.Dispose()
            }
        }
    }
    finally {
        $zip.Dispose()
    }
}

# ---------------------------------------------------------------------------
# 配置交接与启动项
# ---------------------------------------------------------------------------

function Convert-TaoVmToolsJsonNode {
    param($Value, [Parameter(Mandatory)][string]$Replacement)

    # 递归替换模板占位符并返回普通 object[]/PSCustomObject 树，保持原有字段顺序；
    # 只用于已知非秘密 JSON 模板，不把副本值写回日志。
    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [string]) {
        return $Value.Replace('__TAOVM_DATA_ROOT__', $Replacement)
    }
    if ($Value -is [ValueType]) {
        return $Value
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $result = [ordered]@{}
        foreach ($key in $Value.Keys) {
            $result[[string]$key] = Convert-TaoVmToolsJsonNode -Value $Value[$key] -Replacement $Replacement
        }
        return [pscustomobject]$result
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @()
        foreach ($item in $Value) {
            $items += (Convert-TaoVmToolsJsonNode -Value $item -Replacement $Replacement)
        }
        # 保留 JSON 数组形态（尤其单元素数组）；直接返回会被 PowerShell 展开成
        # 标量对象，导致安装后的 files.roots/exec.allowed_programs 变成非数组。
        return ,$items
    }
    $result = [ordered]@{}
    foreach ($property in $Value.PSObject.Properties) {
        $result[[string]$property.Name] = Convert-TaoVmToolsJsonNode -Value $property.Value -Replacement $Replacement
    }
    return [pscustomobject]$result
}

function New-TaoVmToolsAgentConfigText {
    param([Parameter(Mandatory)][string]$TemplateText, [Parameter(Mandatory)][string]$DataRoot)

    # 安装时才确定 DPAPI 数据根：显式写入 store.path 与 staging_root，测试因此
    # 可以把身份完全隔离在临时目录；校验确保仍是 platform/DPAPI 且无秘密字段。
    $template = Read-TaoVmToolsJsonText -Text $TemplateText -What '配置模板'
    [void](Assert-TaoVmToolsConfigDocument -Config $template -AllowTemplatePlaceholders)
    $replacement = Format-TaoVmToolsPath -Path $DataRoot
    $node = Convert-TaoVmToolsJsonNode -Value $template -Replacement $replacement
    $store = Get-TaoVmToolsProperty -Object $node -Name 'store'
    if ($null -eq $store) {
        throw '配置模板缺少 store'
    }
    $store | Add-Member -NotePropertyName 'path' -NotePropertyValue $replacement -Force
    [void](Assert-TaoVmToolsConfigDocument -Config $node -RequireMaterialized)
    $json = $node | ConvertTo-Json -Depth 16
    if (-not $json.EndsWith("`n")) {
        $json = $json + "`n"
    }
    return $json
}

function Assert-TaoVmToolsInstalledConfig {
    param([Parameter(Mandatory)][string]$Path)

    # 已安装配置必须仍是非秘密、platform/DPAPI、已替换占位符；安装/启动/校验
    # 三个入口都复核，防止卸载前被替换成带配对码或 memory 存储的配置。
    Assert-TaoVmToolsNoReparseChain -Path $Path -Context '配置文件'
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "配置不存在：$Path"
    }
    $text = Get-TaoVmToolsTextFromBytes -Bytes (Read-TaoVmToolsFileBytesSafe -Path $Path -Context '配置文件')
    [void](Assert-TaoVmToolsConfigJsonText -Text $text -What '配置' -RequireMaterialized)
    return $text
}

function Get-TaoVmToolsStartupDirectory {
    param([string]$StartupDir)

    # 默认是当前用户 Startup 文件夹（无需管理员）；自动化测试必须传 -StartupDir
    # 指向临时模拟目录，绝不触碰真实启动项或用户目录。
    if ($StartupDir) {
        return (Format-TaoVmToolsPath -Path $StartupDir)
    }
    $appData = $env:APPDATA
    if (-not $appData) {
        $appData = [Environment]::GetFolderPath('ApplicationData')
    }
    if (-not $appData) {
        throw '无法确定当前用户 APPDATA；请显式指定 -StartupDir（仅测试/高级用法）'
    }
    return (Format-TaoVmToolsPath -Path (Join-Path $appData 'Microsoft\Windows\Start Menu\Programs\Startup'))
}

function Assert-TaoVmToolsSafePathText {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)

    # 启动快捷方式的参数是带引号的命令行片段：路径中不能有引号、控制字符或
    # 换行，否则可能改变重定向/命令结构。
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '["\r\n\x00-\x1f]') {
        throw "$Name 含启动项不允许的字符"
    }
}

function Get-TaoVmToolsLogonCommand {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$ConfigPath,
        [Parameter(Mandatory)][string]$LogPath
    )

    # 启动命令的唯一生成入口：目标 cmd.exe 只负责把非秘密配置重定向到 stdin 并
    # 追加日志，参数只引用安装后的 taovm-tools.exe、非秘密配置、日志与 --agent；
    # 创建、归属判定与卸载前核对都复用同一份精确期望值，不用子串匹配。
    $formattedRoot = Format-TaoVmToolsPath -Path $Root
    $exe = Format-TaoVmToolsPath -Path (Join-Path $formattedRoot 'bin\taovm-tools.exe')
    $config = Format-TaoVmToolsPath -Path $ConfigPath
    $log = Format-TaoVmToolsPath -Path $LogPath
    Assert-TaoVmToolsSafePathText -Path $formattedRoot -Name '安装根'
    Assert-TaoVmToolsSafePathText -Path $exe -Name '可执行文件路径'
    Assert-TaoVmToolsSafePathText -Path $config -Name '配置文件路径'
    Assert-TaoVmToolsSafePathText -Path $log -Name '日志路径'
    $comspec = $env:ComSpec
    if (-not $comspec) {
        $comspec = Join-Path $env:SystemRoot 'System32\cmd.exe'
    }
    $comspec = Format-TaoVmToolsPath -Path $comspec
    $arguments = '/d /c ""' + $exe + '" --agent < "' + $config + '" >> "' + $log + '" 2>&1"'
    if ($arguments -match '(?i)(run_secret|pairing_code|pairing_token|private_key|password=)') {
        throw '登录启动项参数包含不应出现的秘密字段名'
    }
    return [pscustomobject]@{
        TargetPath       = $comspec
        Arguments        = $arguments
        WorkingDirectory = $formattedRoot
        Description      = 'TaoVM Tools user logon launcher (non-secret config; no secrets)'
        LogPath          = $log
    }
}

function Test-TaoVmToolsPathTextEquals {
    param([string]$Left, [string]$Right)

    # 比较可能来自损坏快捷方式/状态文件的路径文本：空值或非法值直接视为不等，
    # 避免 Format-TaoVmToolsPath 在空字符串上抛错掩盖归属判定。
    if ([string]::IsNullOrWhiteSpace($Left) -or [string]::IsNullOrWhiteSpace($Right)) {
        return $false
    }
    try {
        return (Format-TaoVmToolsPath -Path $Left).Equals((Format-TaoVmToolsPath -Path $Right), [System.StringComparison]::OrdinalIgnoreCase)
    }
    catch {
        return $false
    }
}

function New-TaoVmToolsLogonShortcut {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$ConfigPath,
        [Parameter(Mandatory)][string]$StartupDir,
        [Parameter(Mandatory)][string]$LogPath
    )

    # 登录启动项由用户显式选择才生成：用 Unicode .lnk 保存中文/空格路径；
    # 目录创建与事务回滚由安装器负责，本函数只保存快捷方式并返回字节摘要，
    # 供 state 记录归属，卸载只在摘要与精确命令结构都匹配时删除。
    $formattedRoot = Format-TaoVmToolsPath -Path $Root
    $command = Get-TaoVmToolsLogonCommand -Root $formattedRoot -ConfigPath $ConfigPath -LogPath $LogPath
    $exe = Format-TaoVmToolsPath -Path (Join-Path $formattedRoot 'bin\taovm-tools.exe')
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "登录启动项引用的可执行文件不存在：$exe"
    }
    [void](Assert-TaoVmToolsInstalledConfig -Path $ConfigPath)
    $startup = Format-TaoVmToolsPath -Path $StartupDir
    Assert-TaoVmToolsNoReparseChain -Path $startup -Context '启动项目录'
    if (-not (Test-Path -LiteralPath $startup -PathType Container)) {
        throw "启动项目录尚未准备：$startup"
    }
    $shortcutPath = Join-Path $startup $script:TaoVmToolsStartupFileName
    Assert-TaoVmToolsNoReparseChain -Path $shortcutPath -Context '启动快捷方式'
    $shell = $null
    $shortcut = $null
    try {
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = $command.TargetPath
        $shortcut.Arguments = $command.Arguments
        $shortcut.WorkingDirectory = $command.WorkingDirectory
        $shortcut.WindowStyle = 7
        $shortcut.Description = $command.Description
        $shortcut.Save()
    }
    finally {
        if ($null -ne $shortcut) {
            [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($shortcut)
        }
        if ($null -ne $shell) {
            [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)
        }
    }
    return [pscustomobject]@{
        Path             = $shortcutPath
        Target           = $command.TargetPath
        Arguments        = $command.Arguments
        WorkingDirectory = $command.WorkingDirectory
        Description      = $command.Description
        Sha256           = Get-TaoVmToolsSha256 -Path $shortcutPath
    }
}

function Get-TaoVmToolsLogonShortcut {
    param([Parameter(Mandatory)][string]$Path)

    # 只读检查快捷方式；不存在返回 $null，供卸载/测试确认启动项归属。
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }
    $shell = $null
    $shortcut = $null
    try {
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($Path)
        return [pscustomobject]@{
            Path             = $Path
            TargetPath       = [string]$shortcut.TargetPath
            Arguments        = [string]$shortcut.Arguments
            WorkingDirectory = [string]$shortcut.WorkingDirectory
            Description      = [string]$shortcut.Description
        }
    }
    finally {
        if ($null -ne $shortcut) {
            [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($shortcut)
        }
        if ($null -ne $shell) {
            [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)
        }
    }
}

function Test-TaoVmToolsLogonShortcutMatchesExpected {
    param(
        [Parameter(Mandatory)][string]$ShortcutPath,
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$ConfigPath,
        [Parameter(Mandatory)][string]$LogPath
    )

    # 归属必须匹配安装器生成的完整命令结构（TargetPath/精确 Arguments/工作目录/
    # 描述），不能只看参数里是否碰巧出现三个子串；用户自建或改写过的快捷方式不认领。
    $shortcut = Get-TaoVmToolsLogonShortcut -Path $ShortcutPath
    if ($null -eq $shortcut) {
        return $false
    }
    $expected = Get-TaoVmToolsLogonCommand -Root $Root -ConfigPath $ConfigPath -LogPath $LogPath
    if (-not (Test-TaoVmToolsPathTextEquals -Left $shortcut.TargetPath -Right $expected.TargetPath)) {
        return $false
    }
    if ($shortcut.Arguments -cne $expected.Arguments) {
        return $false
    }
    if (-not (Test-TaoVmToolsPathTextEquals -Left $shortcut.WorkingDirectory -Right $expected.WorkingDirectory)) {
        return $false
    }
    if ($shortcut.Description -cne $expected.Description) {
        return $false
    }
    return $true
}

function Test-TaoVmToolsLogonShortcutOwned {
    param(
        [Parameter(Mandatory)][string]$ShortcutPath,
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$ConfigPath
    )

    # 兼容旧调用：不带日志路径时按默认 logs\agent.log 做完整结构校验；卸载主路径
    # 还会额外要求 state 记录的路径与文件 SHA-256 一致。
    $logPath = Join-Path (Format-TaoVmToolsPath -Path $Root) 'logs\agent.log'
    return (Test-TaoVmToolsLogonShortcutMatchesExpected -ShortcutPath $ShortcutPath -Root $Root -ConfigPath $ConfigPath -LogPath $logPath)
}

# ---------------------------------------------------------------------------
# 安装根互斥体
# ---------------------------------------------------------------------------

function Get-TaoVmToolsRootMutexName {
    param([Parameter(Mandatory)][string]$Root)

    # 互斥体名由规范化安装根哈希派生，避免路径字符不合法；同一安装根上的
    # 安装/卸载/核对串行，防止重复安装与卸载交错。
    $formatted = (Format-TaoVmToolsPath -Path $Root).ToLowerInvariant()
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($formatted))
        $digest = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant().Substring(0, 32)
    }
    finally {
        $sha.Dispose()
    }
    return "TaoVM-tools-$digest"
}

function Lock-TaoVmToolsRoot {
    param([Parameter(Mandatory)][string]$Root, [int]$TimeoutSeconds = 0)

    # 优先 Global\，受限会话退回 Local\；被强杀留下的 abandoned 互斥体可接管。
    if ($TimeoutSeconds -le 0) {
        $TimeoutSeconds = $script:TaoVmToolsDefaultLockTimeoutSeconds
    }
    $base = Get-TaoVmToolsRootMutexName -Root $Root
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
        throw ("另一个 TaoVM 操作正在使用安装根（{0}）；等待 {1} 秒后放弃" -f (Format-TaoVmToolsPath -Path $Root), $TimeoutSeconds)
    }
    if ($abandoned) {
        Write-Warning '上一个占用安装根的操作未正常结束（被中断）；已取得互斥体并继续'
    }
    return [pscustomobject]@{ Mutex = $mutex; Owned = $true; Root = (Format-TaoVmToolsPath -Path $Root) }
}

function Unlock-TaoVmToolsRoot {
    param($Handle)

    # 释放失败不掩盖主流程错误；没有句柄时安静返回，方便 finally 调用。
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
        # 句柄关闭后内核会释放；不把释放异常升级成新错误。
    }
    finally {
        $Handle.Mutex.Dispose()
    }
}

# ---------------------------------------------------------------------------
# 文件操作
# ---------------------------------------------------------------------------

function Write-TaoVmToolsFileAtomic {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][byte[]]$Bytes)

    # 写入前拒绝目标路径链上的重解析点；使用同目录唯一临时文件（含 GUID）
    # 再原子替换，失败时清理临时文件，不留下半截可执行文件/配置或复用可被
    # 预先放置的固定临时名。
    Assert-TaoVmToolsNoReparseChain -Path $Path -Context '写入目标'
    $directory = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        throw "写入目录不存在：$directory"
    }
    $temporary = "$Path.tmp-$PID-$([guid]::NewGuid().ToString('N'))"
    try {
        [System.IO.File]::WriteAllBytes($temporary, $Bytes)
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $item = Get-Item -LiteralPath $Path -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "写入目标是链接或重解析点：$Path"
            }
            try {
                [System.IO.File]::Replace($temporary, $Path, $null)
                return
            }
            catch {
                [System.IO.File]::Delete($Path)
            }
        }
        elseif (Test-Path -LiteralPath $Path -PathType Container) {
            throw "写入目标是目录：$Path"
        }
        [System.IO.File]::Move($temporary, $Path)
    }
    finally {
        if (Test-Path -LiteralPath $temporary -PathType Leaf) {
            Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
        }
    }
}

function Write-TaoVmToolsTextAtomic {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)

    # JSON/状态统一 UTF-8 无 BOM，保持字节确定性。
    $encoding = New-Object System.Text.UTF8Encoding($false)
    Write-TaoVmToolsFileAtomic -Path $Path -Bytes ($encoding.GetBytes($Text))
}

function Get-TaoVmToolsInstallState {
    param([Parameter(Mandatory)][string]$Root)

    # 状态文件是卸载/已安装校验的唯一归属凭据：只用本工具格式才认领安装根，
    # 不凭目录名或文件形状猜目录归属；读取前拒绝路径链重解析点并冻结字节。
    $statePath = Join-Path $Root 'state\install.json'
    Assert-TaoVmToolsNoReparseChain -Path $statePath -Context '安装状态'
    if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) {
        return $null
    }
    $stateText = Get-TaoVmToolsTextFromBytes -Bytes (Read-TaoVmToolsFileBytesSafe -Path $statePath -Context '安装状态')
    $state = Read-TaoVmToolsJsonText -Text $stateText -What 'state\install.json'
    $schema = [int](Get-TaoVmToolsProperty -Object $state -Name 'schema')
    if ($schema -ne $script:TaoVmToolsManifestSchema) {
        throw "state\install.json schema 为 $schema，本工具只支持 $($script:TaoVmToolsManifestSchema)"
    }
    if ([string](Get-TaoVmToolsProperty -Object $state -Name 'packageId') -ne $script:TaoVmToolsPackageId) {
        throw 'state\install.json 包标识不符'
    }
    $buildId = [string](Get-TaoVmToolsProperty -Object $state -Name 'buildId')
    if ($buildId -notmatch $script:TaoVmToolsBuildIdPattern) {
        throw "state\install.json 构建标识非法：$buildId"
    }
    $manifestSha = [string](Get-TaoVmToolsProperty -Object $state -Name 'manifestSha256')
    if ($manifestSha -notmatch '^[0-9a-f]{64}$' -or $buildId -ne $manifestSha.Substring(0, 16)) {
        throw 'state\install.json 构建标识与清单摘要不一致'
    }
    $files = @(Get-TaoVmToolsProperty -Object $state -Name 'files')
    foreach ($file in $files) {
        $relative = [string](Get-TaoVmToolsProperty -Object $file -Name 'path')
        Assert-TaoVmToolsInstalledRelativePath -Path $relative
        $size = Get-TaoVmToolsProperty -Object $file -Name 'size'
        if ($null -eq $size -or [int64]$size -le 0) {
            throw "state\install.json 文件大小非法：$relative"
        }
        $sha = [string](Get-TaoVmToolsProperty -Object $file -Name 'sha256')
        if ($sha -notmatch '^[0-9a-f]{64}$') {
            throw "state\install.json 文件摘要非法：$relative"
        }
    }
    $config = Get-TaoVmToolsProperty -Object $state -Name 'config'
    if ($null -ne $config) {
        $configPath = [string](Get-TaoVmToolsProperty -Object $config -Name 'path')
        Assert-TaoVmToolsInstalledRelativePath -Path $configPath
        if ($configPath -ne 'config/agent.json') {
            throw "state\install.json 配置路径非法：$configPath"
        }
    }
    $startup = $null
    if (Test-TaoVmToolsHasProperty -Object $state -Name 'startup') {
        $rawStartup = Get-TaoVmToolsProperty -Object $state -Name 'startup'
        if ($null -ne $rawStartup) {
            Assert-TaoVmToolsObjectField -Value $rawStartup -Name 'state.startup'
            Assert-TaoVmToolsPropertySet -Object $rawStartup -Allowed @('enabled', 'path', 'sha256') -Context 'state.startup'
            $enabled = Get-TaoVmToolsProperty -Object $rawStartup -Name 'enabled'
            Assert-TaoVmToolsBoolField -Value $enabled -Name 'state.startup.enabled'
            if ([bool]$enabled) {
                $startupPath = Get-TaoVmToolsProperty -Object $rawStartup -Name 'path'
                Assert-TaoVmToolsStringField -Value $startupPath -Name 'state.startup.path'
                if (-not [System.IO.Path]::IsPathRooted([string]$startupPath)) {
                    throw 'state.startup.path 必须是绝对路径'
                }
                $startupLeaf = [System.IO.Path]::GetFileName([string]$startupPath)
                if (-not $startupLeaf.Equals($script:TaoVmToolsStartupFileName, [System.StringComparison]::OrdinalIgnoreCase)) {
                    throw 'state.startup.path 文件名必须是 TaoVM Tools.lnk'
                }
                $startupSha = Get-TaoVmToolsProperty -Object $rawStartup -Name 'sha256'
                Assert-TaoVmToolsStringField -Value $startupSha -Name 'state.startup.sha256'
                if ([string]$startupSha -notmatch '^[0-9a-f]{64}$') {
                    throw 'state.startup.sha256 非法'
                }
                $startup = [pscustomobject]@{ Enabled = $true; Path = (Format-TaoVmToolsPath -Path ([string]$startupPath)); Sha256 = [string]$startupSha }
            }
            else {
                $startup = [pscustomobject]@{ Enabled = $false; Path = $null; Sha256 = $null }
            }
        }
    }
    $installedAtValue = Get-TaoVmToolsProperty -Object $state -Name 'installedAt'
    $installedAt = ''
    if ($installedAtValue -is [DateTime]) {
        # PowerShell 7 的 ConvertFrom-Json 会把 ISO 时间自动转成 DateTime；
        # 重新格式化为固定 UTC 文本，重复安装才能保持状态文件逐字节一致。
        $installedAt = $installedAtValue.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    elseif ($null -ne $installedAtValue) {
        $installedAt = [string]$installedAtValue
    }
    return [pscustomobject]@{
        StatePath      = $statePath
        Schema         = $schema
        PackageId      = [string]$state.packageId
        Version        = [string]$state.version
        BuildId        = $buildId
        ManifestSha256 = $manifestSha
        Signature      = [string]$state.signature
        InstalledAt    = $installedAt
        Files          = $files
        Config         = $config
        Startup        = $startup
    }
}

function Test-TaoVmToolsInstalled {
    param([Parameter(Mandatory)][string]$Root, [switch]$AllowUnsigned)

    # 已安装校验要求 state 文件表恰好等于固定 8 个程序文件（多/少一项都失败），
    # 再逐文件核对大小/摘要并验证配置非秘密平台存储；安装根路径链也必须无重解析点。
    $formattedRoot = Format-TaoVmToolsPath -Path $Root
    Assert-TaoVmToolsNoReparseChain -Path $formattedRoot -Context '安装根'
    if (-not (Test-Path -LiteralPath $formattedRoot -PathType Container)) {
        throw "安装根不存在：$formattedRoot"
    }
    $state = Get-TaoVmToolsInstallState -Root $formattedRoot
    if ($null -eq $state) {
        throw '安装根没有安装记录（state\install.json 缺失）'
    }
    if ($state.Signature -ne 'unsigned') {
        throw "不支持的签名状态 '$($state.Signature)'"
    }
    if (-not $AllowUnsigned) {
        throw '已安装构建来自未签名开发包；确认来源可信后加 -AllowUnsigned 重试'
    }
    $expected = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($relative in $script:TaoVmToolsInstalledFixedFiles) {
        [void]$expected.Add($relative)
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($file in $state.Files) {
        $relative = [string]$file.path
        if (-not $seen.Add($relative)) {
            throw "安装状态重复记录文件：$relative"
        }
        if (-not $expected.Contains($relative)) {
            throw "安装状态包含未规定的文件：$relative"
        }
        $path = Join-Path $formattedRoot ($relative -replace '/', '\')
        Assert-TaoVmToolsNoReparseChain -Path $path -Context "已安装文件 $relative"
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "已安装文件缺失：$relative"
        }
        $item = Get-Item -LiteralPath $path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "已安装文件是链接或重解析点：$relative"
        }
        if ([int64]$item.Length -ne [int64]$file.size) {
            throw "已安装文件大小不符：$relative"
        }
        $actual = Get-TaoVmToolsSha256 -Path $path
        if ($actual -ne ([string]$file.sha256).ToLowerInvariant()) {
            throw "已安装文件哈希不符：$relative"
        }
    }
    foreach ($required in $script:TaoVmToolsInstalledFixedFiles) {
        if (-not $seen.Contains($required)) {
            throw "安装状态缺少必需文件记录：$required"
        }
    }
    $configPath = Join-Path $formattedRoot 'config\agent.json'
    if ($null -ne $state.Config -and [string]$state.Config.path -ne 'config/agent.json') {
        throw "安装状态配置路径非法：$($state.Config.path)"
    }
    [void](Assert-TaoVmToolsInstalledConfig -Path $configPath)
    return [pscustomobject]@{
        Root           = $formattedRoot
        Version        = $state.Version
        BuildId        = $state.BuildId
        ManifestSha256 = $state.ManifestSha256
        Signature      = $state.Signature
        ConfigPath     = $configPath
    }
}

# ---------------------------------------------------------------------------
# 安装事务辅助
# ---------------------------------------------------------------------------

function Assert-TaoVmToolsDirectoryPreflight {
    param([Parameter(Mandatory)][string]$Path, [string]$Context = '目录')

    # 创建/写入前检查目标目录路径链：不能经过 junction/符号链接，已存在时
    # 必须是普通目录而不是同名的文件或重解析点。
    Assert-TaoVmToolsNoReparseChain -Path $Path -Context $Context
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "$Context 含链接或重解析点：$Path"
        }
        if (-not $item.PSIsContainer) {
            throw "$Context 路径已存在且不是目录：$Path"
        }
    }
}

function New-TaoVmToolsDirectoryTracked {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$CreatedDirs
    )

    # 只在事务应用阶段创建缺失目录并记录到回滚集合；已存在的目录先确认是
    # 普通目录且路径链无重解析点，避免沿 junction 写入或误把旧目录算作新建。
    $formatted = Format-TaoVmToolsPath -Path $Path
    Assert-TaoVmToolsDirectoryPreflight -Path $formatted -Context '安装目录'
    if (Test-Path -LiteralPath $formatted -PathType Container) {
        return
    }
    $parent = Split-Path -Parent $formatted
    if ($parent) {
        $formattedParent = Format-TaoVmToolsPath -Path $parent
        if (-not $formattedParent.Equals($formatted, [System.StringComparison]::OrdinalIgnoreCase)) {
            New-TaoVmToolsDirectoryTracked -Path $formattedParent -CreatedDirs $CreatedDirs
        }
    }
    Assert-TaoVmToolsNoReparseChain -Path $formatted -Context '安装目录'
    New-Item -ItemType Directory -Path $formatted -ErrorAction Stop | Out-Null
    if (-not $CreatedDirs.Contains($formatted)) {
        [void]$CreatedDirs.Add($formatted)
    }
}

function Save-TaoVmToolsFileBackup {
    param(
        [Parameter(Mandatory)][hashtable]$Backups,
        [Parameter(Mandatory)][string]$Path
    )

    # 事务开始前把每个将被覆盖/删除的文件冻结到内存；路径链先验无重解析点，
    # 目录占位直接拒绝。键统一用规范化绝对路径，缺失文件记录 null 以便回滚时删除。
    $formatted = Format-TaoVmToolsPath -Path $Path
    if ($Backups.ContainsKey($formatted)) {
        return
    }
    Assert-TaoVmToolsNoReparseChain -Path $formatted -Context '备份目标'
    if (Test-Path -LiteralPath $formatted -PathType Container) {
        throw "目标路径是目录：$formatted"
    }
    if (Test-Path -LiteralPath $formatted -PathType Leaf) {
        $Backups[$formatted] = Read-TaoVmToolsFileBytesSafe -Path $formatted -Context '现有文件'
    }
    else {
        $Backups[$formatted] = $null
    }
}

function Restore-TaoVmToolsTransaction {
    param(
        [Parameter(Mandatory)][hashtable]$Backups,
        [Parameter(Mandatory)]$CreatedDirs
    )

    # 任一写入/启动项/状态落盘失败时恢复此前所有文件字节并删除新建文件与空目录；
    # 回滚本身逐项容错并汇总警告，不掩盖原始失败，也不遍历/删除未知用户文件。
    $errors = New-Object 'System.Collections.Generic.List[string]'
    foreach ($path in @($Backups.Keys)) {
        try {
            $bytes = $Backups[$path]
            if ($null -ne $bytes) {
                $targetPath = [string]$path
                $needsWrite = $true
                if (Test-Path -LiteralPath $targetPath -PathType Leaf) {
                    $currentBytes = Read-TaoVmToolsFileBytesSafe -Path $targetPath -Context '回滚目标'
                    $currentHash = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$currentBytes)
                    $backupHash = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$bytes)
                    if ($currentHash -eq $backupHash) {
                        $needsWrite = $false
                    }
                }
                if ($needsWrite) {
                    $parent = Split-Path -Parent $targetPath
                    if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
                        New-Item -ItemType Directory -Force -Path $parent | Out-Null
                    }
                    Write-TaoVmToolsFileAtomic -Path $targetPath -Bytes ([byte[]]$bytes)
                }
            }
            else {
                Assert-TaoVmToolsNoReparseChain -Path ([string]$path) -Context '回滚目标'
                if (Test-Path -LiteralPath ([string]$path) -PathType Leaf) {
                    Remove-Item -LiteralPath ([string]$path) -Force -ErrorAction Stop
                }
            }
        }
        catch {
            $errors.Add("$path : $($_.Exception.Message)")
        }
    }
    foreach ($directory in @($CreatedDirs | Sort-Object { $_.Length } -Descending)) {
        try {
            if (Test-Path -LiteralPath $directory -PathType Container) {
                Assert-TaoVmToolsNoReparseChain -Path $directory -Context '回滚目录'
                $remaining = @(Get-ChildItem -LiteralPath $directory -Force)
                if ($remaining.Count -eq 0) {
                    Remove-Item -LiteralPath $directory -Force -ErrorAction Stop
                }
            }
        }
        catch {
            $errors.Add("$directory : $($_.Exception.Message)")
        }
    }
    if ($errors.Count -gt 0) {
        Write-Warning ("安装回滚有未完成项：{0}" -f ($errors -join '; '))
    }
}

function Get-TaoVmToolsOwnedStartupRecord {
    param(
        $State,
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$ConfigPath
    )

    # 只有 state 明确记录启用启动项、文件摘要与记录一致、且快捷方式完整命令
    # 结构仍与当前安装根/配置/日志精确匹配时，才认为该启动项仍归本安装所有；
    # 用户改写或替换过的快捷方式一律不认领、不覆盖、不卸载删除。
    if ($null -eq $State -or $null -eq $State.Startup -or -not [bool]$State.Startup.Enabled) {
        return $null
    }
    $path = [string]$State.Startup.Path
    if ([string]::IsNullOrWhiteSpace($path)) {
        return $null
    }
    try {
        Assert-TaoVmToolsNoReparseChain -Path $path -Context '启动快捷方式'
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            return $null
        }
        $bytes = Read-TaoVmToolsFileBytesSafe -Path $path -Context '启动快捷方式'
        $hash = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$bytes)
        if ($hash -ne [string]$State.Startup.Sha256) {
            return $null
        }
        $logPath = Join-Path (Format-TaoVmToolsPath -Path $Root) 'logs\agent.log'
        if (-not (Test-TaoVmToolsLogonShortcutMatchesExpected -ShortcutPath $path -Root $Root -ConfigPath $ConfigPath -LogPath $logPath)) {
            return $null
        }
        return [pscustomobject]@{ Path = (Format-TaoVmToolsPath -Path $path); Sha256 = $hash }
    }
    catch {
        return $null
    }
}

function Get-TaoVmToolsStateFileEntry {
    param($State, [Parameter(Mandatory)][string]$RelativePath)

    # 从 state.files 取指定相对路径的摘要记录（用于核对已安装示例模板未被篡改）；
    # state 是本地可写文件，这里只作为附加证据之一，不单独据此扩大删除范围。
    if ($null -eq $State) {
        return $null
    }
    foreach ($file in @($State.Files)) {
        if ([string]$file.path -eq $RelativePath) {
            return $file
        }
    }
    return $null
}

function Get-TaoVmToolsConfigRemovalDecision {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$ConfigPath,
        $State
    )

    # 生成配置卸载删除必须同时证明“有归属”且“未修改”，任一证据缺失/不一致
    # 都返回保留并说明原因，绝不静默删除用户配置：
    # 1) state.config.owned=true 且 source=example（安装器从包内示例生成）；
    # 2) 当前配置哈希等于 state.config.sha256；
    # 3) state.config.templateSha256 与 state.files 记录的已安装示例摘要均等于
    #    当前 share/agent-config.example.json 字节哈希（防篡改模板伪造匹配）；
    # 4) 用当前示例与配置自身 store.path 重算的期望内容与当前配置逐字节一致。
    $decision = [pscustomobject]@{ Exists = $false; Removable = $false; Reason = '' }
    Assert-TaoVmToolsNoReparseChain -Path $ConfigPath -Context '配置文件'
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        $decision.Reason = '配置不存在'
        return $decision
    }
    $decision.Exists = $true
    if ($null -eq $State -or $null -eq $State.Config) {
        $decision.Reason = 'state 未记录配置归属，无法证明由本安装生成'
        return $decision
    }
    if (-not [bool](Get-TaoVmToolsProperty -Object $State.Config -Name 'owned')) {
        $decision.Reason = 'state 记录该配置非本安装生成（owned=false 或缺失），无法证明归属'
        return $decision
    }
    $source = [string](Get-TaoVmToolsProperty -Object $State.Config -Name 'source')
    if ($source -ne 'example') {
        $decision.Reason = '配置不是由包内示例模板生成，无法证明未修改'
        return $decision
    }
    try {
        $stateConfigSha = [string](Get-TaoVmToolsProperty -Object $State.Config -Name 'sha256')
        if ($stateConfigSha -notmatch '^[0-9a-f]{64}$') {
            $decision.Reason = 'state 配置摘要非法，无法证明未修改'
            return $decision
        }
        $configBytes = Read-TaoVmToolsFileBytesSafe -Path $ConfigPath -Context '配置文件'
        $currentConfigHash = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$configBytes)
        if ($currentConfigHash -ne $stateConfigSha) {
            $decision.Reason = '配置内容与安装记录摘要不一致（已被修改），保留'
            return $decision
        }
        $examplePath = Join-Path (Format-TaoVmToolsPath -Path $Root) 'share\agent-config.example.json'
        Assert-TaoVmToolsNoReparseChain -Path $examplePath -Context '示例配置'
        if (-not (Test-Path -LiteralPath $examplePath -PathType Leaf)) {
            $decision.Reason = '缺少已安装示例模板，无法证明未修改'
            return $decision
        }
        $exampleBytes = Read-TaoVmToolsFileBytesSafe -Path $examplePath -Context '示例配置'
        $exampleHash = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$exampleBytes)
        $templateSha = [string](Get-TaoVmToolsProperty -Object $State.Config -Name 'templateSha256')
        if ($templateSha -notmatch '^[0-9a-f]{64}$' -or $templateSha -ne $exampleHash) {
            $decision.Reason = '已安装示例模板与配置归属摘要不一致，无法证明未修改'
            return $decision
        }
        $exampleEntry = Get-TaoVmToolsStateFileEntry -State $State -RelativePath 'share/agent-config.example.json'
        if ($null -eq $exampleEntry -or ([string]$exampleEntry.sha256).ToLowerInvariant() -ne $exampleHash) {
            $decision.Reason = '已安装示例模板与安装状态记录不一致，无法证明未修改'
            return $decision
        }
        $configText = Get-TaoVmToolsTextFromBytes -Bytes ([byte[]]$configBytes)
        $templateText = Get-TaoVmToolsTextFromBytes -Bytes ([byte[]]$exampleBytes)
        $parsed = Read-TaoVmToolsJsonText -Text $configText -What '配置'
        [void](Assert-TaoVmToolsConfigDocument -Config $parsed -RequireMaterialized)
        $store = Get-TaoVmToolsProperty -Object $parsed -Name 'store'
        $dataRoot = [string](Get-TaoVmToolsProperty -Object $store -Name 'path')
        if ([string]::IsNullOrWhiteSpace($dataRoot) -or -not [System.IO.Path]::IsPathRooted($dataRoot)) {
            $decision.Reason = '配置 store.path 无法用于重算校验，无法证明未修改'
            return $decision
        }
        $expected = New-TaoVmToolsAgentConfigText -TemplateText $templateText -DataRoot $dataRoot
        if ($configText -cne $expected) {
            $decision.Reason = '配置内容无法由安装示例模板重算确认未修改，保留'
            return $decision
        }
        $decision.Removable = $true
        return $decision
    }
    catch {
        $decision.Removable = $false
        $decision.Reason = '读取或校验配置归属证据失败，无法证明未修改'
        return $decision
    }
}

function Install-TaoVmToolsPackage {
    param(
        [Parameter(Mandatory)][string]$Package,
        [string]$Root,
        [string]$DataRoot,
        [string]$AgentConfig,
        [switch]$LaunchAtLogin,
        [string]$StartupDir,
        [switch]$AllowUnsigned,
        [int]$LockTimeoutSeconds = 0
    )

    # 安装事务：在安装根互斥体内先冻结/校验包快照与全部预检（路径隔离、
    # 重解析点、现有状态、配置、启动项冲突），再备份将被触碰的文件并写入；
    # 任何一步失败都按内存备份恢复旧程序/旧配置/旧状态/旧启动项并清理新建空目录。
    $formattedRoot = if ($Root) { Format-TaoVmToolsPath -Path $Root } else { Get-TaoVmToolsDefaultRoot }
    $formattedData = Resolve-TaoVmToolsDataRoot -DataRoot $DataRoot
    $packagePath = Format-TaoVmToolsPath -Path $Package
    $lock = Lock-TaoVmToolsRoot -Root $formattedRoot -TimeoutSeconds $LockTimeoutSeconds
    try {
        Assert-TaoVmToolsRootSeparation -Root $formattedRoot -DataRoot $formattedData
        Assert-TaoVmToolsDirectoryPreflight -Path $formattedRoot -Context '安装根'
        if ([System.IO.Path]::GetExtension($packagePath).Equals('.zip', [System.StringComparison]::OrdinalIgnoreCase)) {
            $snapshot = Get-TaoVmToolsArchiveSnapshot -ArchivePath $packagePath -AllowUnsigned:$AllowUnsigned
        }
        else {
            $snapshot = Get-TaoVmToolsDirectorySnapshot -PackageRoot $packagePath -AllowUnsigned:$AllowUnsigned
        }
        $verified = $snapshot.Verification

        # 配置预检在创建任何目录/写任何文件前完成；显式配置冻结为字节，现有配置
        # 先验证再决定保留，坏配置不会出现“程序已覆盖、state 未写”的半成品。
        $configPath = Join-Path $formattedRoot 'config\agent.json'
        $statePath = Join-Path $formattedRoot 'state\install.json'
        $logPath = Join-Path $formattedRoot 'logs\agent.log'
        $suppliedConfigBytes = $null
        if ($AgentConfig) {
            $configSourcePath = Format-TaoVmToolsPath -Path $AgentConfig
            Assert-TaoVmToolsNoReparseChain -Path $configSourcePath -Context '指定配置'
            if (-not (Test-Path -LiteralPath $configSourcePath -PathType Leaf)) {
                throw "找不到 -AgentConfig 指定的配置：$configSourcePath"
            }
            $suppliedText = Get-TaoVmToolsTextFromBytes -Bytes (Read-TaoVmToolsFileBytesSafe -Path $configSourcePath -Context '指定配置')
            [void](Assert-TaoVmToolsConfigJsonText -Text $suppliedText -What '指定配置' -AllowTemplatePlaceholders)
            $materialized = New-TaoVmToolsAgentConfigText -TemplateText $suppliedText -DataRoot $formattedData
            $suppliedConfigBytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($materialized)
        }

        # 现有安装状态：不存在才继续；损坏/路径被占用直接预检失败，不静默覆盖。
        $existingState = $null
        Assert-TaoVmToolsNoReparseChain -Path $statePath -Context '安装状态'
        if (Test-Path -LiteralPath $statePath -PathType Container) {
            throw "安装状态路径是目录：$statePath"
        }
        if (Test-Path -LiteralPath $statePath -PathType Leaf) {
            try {
                $existingState = Get-TaoVmToolsInstallState -Root $formattedRoot
            }
            catch {
                throw "现有安装状态损坏，拒绝覆盖：$($_.Exception.Message)"
            }
            if ($null -eq $existingState) {
                throw '现有安装状态无法读取，拒绝覆盖'
            }
        }

        # 所有将被写入/创建的目录与目标文件先预检重解析点/类型冲突。
        Assert-TaoVmToolsDirectoryPreflight -Path (Join-Path $formattedRoot 'bin') -Context '程序目录'
        Assert-TaoVmToolsDirectoryPreflight -Path (Join-Path $formattedRoot 'share') -Context '说明目录'
        Assert-TaoVmToolsDirectoryPreflight -Path (Join-Path $formattedRoot 'tools') -Context '脚本目录'
        Assert-TaoVmToolsDirectoryPreflight -Path (Join-Path $formattedRoot 'config') -Context '配置目录'
        Assert-TaoVmToolsDirectoryPreflight -Path (Join-Path $formattedRoot 'state') -Context '状态目录'
        $installedDestinations = @{}
        foreach ($relative in $script:TaoVmToolsRequiredPayload) {
            $installedRelative = $script:TaoVmToolsInstalledFileMap[$relative]
            $destination = Join-Path $formattedRoot ($installedRelative -replace '/', '\')
            Assert-TaoVmToolsNoReparseChain -Path $destination -Context "安装目标 $installedRelative"
            if (Test-Path -LiteralPath $destination -PathType Container) {
                throw "安装目标路径是目录：$destination"
            }
            $installedDestinations[$relative] = $destination
        }
        Assert-TaoVmToolsNoReparseChain -Path $configPath -Context '配置文件'
        if (Test-Path -LiteralPath $configPath -PathType Container) {
            throw "配置路径是目录：$configPath"
        }
        Assert-TaoVmToolsDirectoryPreflight -Path $formattedRoot -Context '安装根'

        $writeConfig = $false
        $configBytes = $null
        $configOwned = $false
        $configSource = ''
        $configTemplateSha = $null
        $exampleBytes = [byte[]]$snapshot.Files['payload/share/agent-config.example.json']
        $exampleHash = Get-TaoVmToolsSha256FromBytes -Bytes $exampleBytes
        if ($null -ne $suppliedConfigBytes) {
            $configBytes = [byte[]]$suppliedConfigBytes
            $writeConfig = $true
            $configOwned = $true
            $configSource = 'agent-config'
            $configTemplateSha = $null
        }
        elseif (Test-Path -LiteralPath $configPath -PathType Leaf) {
            # 预检现有配置合法性：不合法时在写任何程序文件之前失败，保留原目录。
            [void](Assert-TaoVmToolsInstalledConfig -Path $configPath)
            $configBytes = [byte[]](Read-TaoVmToolsFileBytesSafe -Path $configPath -Context '配置文件')
            $currentHash = Get-TaoVmToolsSha256FromBytes -Bytes $configBytes
            $configOwned = $false
            $configSource = 'existing'
            if ($null -ne $existingState -and $null -ne $existingState.Config) {
                if ([bool](Get-TaoVmToolsProperty -Object $existingState.Config -Name 'owned') -and
                    [string](Get-TaoVmToolsProperty -Object $existingState.Config -Name 'source') -eq 'example' -and
                    [string](Get-TaoVmToolsProperty -Object $existingState.Config -Name 'templateSha256') -eq $exampleHash) {
                    $previousHash = [string](Get-TaoVmToolsProperty -Object $existingState.Config -Name 'sha256')
                    if ($previousHash -eq $currentHash) {
                        $configOwned = $true
                        $configSource = 'example'
                        $configTemplateSha = $exampleHash
                    }
                }
            }
        }
        else {
            $templateText = Get-TaoVmToolsTextFromBytes -Bytes $exampleBytes
            $materialized = New-TaoVmToolsAgentConfigText -TemplateText $templateText -DataRoot $formattedData
            $configBytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($materialized)
            $writeConfig = $true
            $configOwned = $true
            $configSource = 'example'
            $configTemplateSha = $exampleHash
        }
        $configHash = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$configBytes)

        # 启动项归属/冲突预检：必须先用状态记录确认旧快捷方式归属，再决定覆盖、
        # 保留或拒绝；禁止触碰用户自建/改写或外部同名启动项。
        $existingOwnedStartup = Get-TaoVmToolsOwnedStartupRecord -State $existingState -Root $formattedRoot -ConfigPath $configPath
        $newStartup = [pscustomobject]@{ Enabled = $false; Path = $null; Sha256 = $null }
        $startupToCreate = $null
        $oldStartupToRemove = $null
        if ($LaunchAtLogin) {
            $effectiveStartupDir = $StartupDir
            if (-not $effectiveStartupDir -and $null -ne $existingState -and $null -ne $existingState.Startup -and [bool]$existingState.Startup.Enabled -and $existingState.Startup.Path) {
                $effectiveStartupDir = Split-Path -Parent ([string]$existingState.Startup.Path)
            }
            $startupDirectory = Get-TaoVmToolsStartupDirectory -StartupDir $effectiveStartupDir
            Assert-TaoVmToolsDirectoryPreflight -Path $startupDirectory -Context '启动项目录'
            if (Test-Path -LiteralPath $startupDirectory -PathType Leaf) {
                throw "启动项路径不是目录：$startupDirectory"
            }
            $candidatePath = Join-Path $startupDirectory $script:TaoVmToolsStartupFileName
            Assert-TaoVmToolsNoReparseChain -Path $candidatePath -Context '启动快捷方式'
            if (Test-Path -LiteralPath $candidatePath -PathType Container) {
                throw "启动快捷方式路径是目录：$candidatePath"
            }
            if (Test-Path -LiteralPath $candidatePath -PathType Leaf) {
                if ($null -eq $existingOwnedStartup -or -not (Test-TaoVmToolsPathTextEquals -Left $existingOwnedStartup.Path -Right $candidatePath)) {
                    throw "登录启动目录已有同名但不是本安装的快捷方式：$candidatePath"
                }
            }
            if ($null -ne $existingOwnedStartup -and -not (Test-TaoVmToolsPathTextEquals -Left $existingOwnedStartup.Path -Right $candidatePath)) {
                $oldStartupToRemove = $existingOwnedStartup.Path
                Assert-TaoVmToolsNoReparseChain -Path $oldStartupToRemove -Context '旧启动快捷方式'
                if (Test-Path -LiteralPath $oldStartupToRemove -PathType Container) {
                    throw "旧启动快捷方式路径是目录：$oldStartupToRemove"
                }
            }
            Assert-TaoVmToolsDirectoryPreflight -Path (Join-Path $formattedRoot 'logs') -Context '日志目录'
            Assert-TaoVmToolsNoReparseChain -Path $logPath -Context '日志文件'
            if (Test-Path -LiteralPath $logPath -PathType Container) {
                throw "日志文件路径是目录：$logPath"
            }
            $startupToCreate = [pscustomobject]@{ Directory = $startupDirectory; Path = $candidatePath }
        }
        elseif ($null -ne $existingOwnedStartup) {
            $newStartup = [pscustomobject]@{ Enabled = $true; Path = $existingOwnedStartup.Path; Sha256 = $existingOwnedStartup.Sha256 }
        }

        $installedEntries = @()
        foreach ($relative in $script:TaoVmToolsRequiredPayload) {
            $installedRelative = $script:TaoVmToolsInstalledFileMap[$relative]
            $bytes = [byte[]]$snapshot.Files[$relative]
            $installedEntries += [pscustomobject][ordered]@{
                path   = $installedRelative
                size   = [int64]$bytes.Length
                sha256 = Get-TaoVmToolsSha256FromBytes -Bytes $bytes
            }
        }
        $installedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        if ($null -ne $existingState -and $existingState.BuildId -eq $verified.BuildId -and $existingState.InstalledAt) {
            $installedAt = $existingState.InstalledAt
        }

        $backups = @{}
        $createdDirs = New-Object 'System.Collections.Generic.List[string]'
        try {
            foreach ($relative in $script:TaoVmToolsRequiredPayload) {
                Save-TaoVmToolsFileBackup -Backups $backups -Path $installedDestinations[$relative]
            }
            Save-TaoVmToolsFileBackup -Backups $backups -Path $configPath
            Save-TaoVmToolsFileBackup -Backups $backups -Path $statePath
            if ($null -ne $startupToCreate) {
                Save-TaoVmToolsFileBackup -Backups $backups -Path $startupToCreate.Path
                if ($oldStartupToRemove) {
                    Save-TaoVmToolsFileBackup -Backups $backups -Path $oldStartupToRemove
                }
            }

            New-TaoVmToolsDirectoryTracked -Path $formattedRoot -CreatedDirs $createdDirs
            foreach ($subdir in @('bin', 'share', 'tools', 'config', 'state')) {
                New-TaoVmToolsDirectoryTracked -Path (Join-Path $formattedRoot $subdir) -CreatedDirs $createdDirs
            }
            if ($null -ne $startupToCreate) {
                New-TaoVmToolsDirectoryTracked -Path (Join-Path $formattedRoot 'logs') -CreatedDirs $createdDirs
                New-TaoVmToolsDirectoryTracked -Path $startupToCreate.Directory -CreatedDirs $createdDirs
            }

            foreach ($relative in $script:TaoVmToolsRequiredPayload) {
                Write-TaoVmToolsFileAtomic -Path $installedDestinations[$relative] -Bytes ([byte[]]$snapshot.Files[$relative])
            }
            if ($writeConfig) {
                Write-TaoVmToolsFileAtomic -Path $configPath -Bytes ([byte[]]$configBytes)
            }
            if ($null -ne $startupToCreate) {
                $created = New-TaoVmToolsLogonShortcut -Root $formattedRoot -ConfigPath $configPath -StartupDir $startupToCreate.Directory -LogPath $logPath
                if (-not (Test-TaoVmToolsLogonShortcutMatchesExpected -ShortcutPath $created.Path -Root $formattedRoot -ConfigPath $configPath -LogPath $logPath)) {
                    throw '生成的登录快捷方式未通过精确命令结构复核'
                }
                $newStartup = [pscustomobject]@{ Enabled = $true; Path = $created.Path; Sha256 = $created.Sha256 }
                if ($oldStartupToRemove) {
                    Assert-TaoVmToolsNoReparseChain -Path $oldStartupToRemove -Context '旧启动快捷方式'
                    Remove-Item -LiteralPath $oldStartupToRemove -Force -ErrorAction Stop
                }
            }

            $startupState = if ([bool]$newStartup.Enabled) {
                [ordered]@{ enabled = $true; path = [string]$newStartup.Path; sha256 = [string]$newStartup.Sha256 }
            }
            else {
                [ordered]@{ enabled = $false }
            }
            $state = [ordered]@{
                schema          = 1
                packageId       = $script:TaoVmToolsPackageId
                version         = $verified.Version
                buildId         = $verified.BuildId
                manifestSha256  = $verified.ManifestSha256
                signature       = $verified.Signature
                installedAt     = $installedAt
                files           = $installedEntries
                config          = [ordered]@{
                    path           = 'config/agent.json'
                    sha256         = $configHash
                    owned          = [bool]$configOwned
                    source         = $configSource
                    templateSha256 = $configTemplateSha
                }
                startup         = $startupState
            }
            $stateText = ($state | ConvertTo-Json -Depth 8) + "`n"
            Write-TaoVmToolsTextAtomic -Path $statePath -Text $stateText

            return [pscustomobject]@{
                Root           = $formattedRoot
                Version        = $verified.Version
                BuildId        = $verified.BuildId
                ManifestSha256 = $verified.ManifestSha256
                Signature      = $verified.Signature
                ConfigPath     = $configPath
                DataRoot       = $formattedData
                StartupPath    = if ([bool]$newStartup.Enabled) { [string]$newStartup.Path } else { $null }
            }
        }
        catch {
            $failure = $_
            Restore-TaoVmToolsTransaction -Backups $backups -CreatedDirs $createdDirs
            throw $failure
        }
    }
    finally {
        Unlock-TaoVmToolsRoot -Handle $lock
    }
}

function Remove-TaoVmToolsInstallation {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Root,
        [string]$DataRoot,
        [string]$StartupDir,
        [int]$LockTimeoutSeconds = 0
    )

    # 卸载只操作固定程序文件白名单与可证明归属且未修改的生成配置；
    # 不按 state.files 删除任意路径，不删除用户改写过的配置/日志/未知文件。
    # 启动项只允许清理系统实际 Startup 目录或本次显式 -StartupDir 传入目录下、
    # 且 state 启用/摘要/精确命令结构均匹配的本安装产物；state 指向其它任意
    # 路径时整体预检失败并保留全部文件，自定义 Startup 目录必须卸载时再次传入。
    $formattedRoot = if ($Root) { Format-TaoVmToolsPath -Path $Root } else { Get-TaoVmToolsDefaultRoot }
    $formattedData = Resolve-TaoVmToolsDataRoot -DataRoot $DataRoot
    Assert-TaoVmToolsRootSeparation -Root $formattedRoot -DataRoot $formattedData
    if (-not (Test-Path -LiteralPath $formattedRoot -PathType Container)) {
        return [pscustomobject]@{ Removed = $false; Reason = 'absent'; Root = $formattedRoot; DataRoot = $formattedData; Kept = @(); StartupRemoved = $false; StartupPath = $null }
    }
    Assert-TaoVmToolsNoReparseChain -Path $formattedRoot -Context '安装根'

    $lock = Lock-TaoVmToolsRoot -Root $formattedRoot -TimeoutSeconds $LockTimeoutSeconds
    try {
        $statePath = Join-Path $formattedRoot 'state\install.json'
        Assert-TaoVmToolsNoReparseChain -Path $statePath -Context '安装状态'
        if (Test-Path -LiteralPath $statePath -PathType Container) {
            return [pscustomobject]@{ Removed = $false; Reason = 'not-installed'; Root = $formattedRoot; DataRoot = $formattedData; Kept = @(); StartupRemoved = $false; StartupPath = $null }
        }
        $state = $null
        try {
            $state = Get-TaoVmToolsInstallState -Root $formattedRoot
        }
        catch {
            $state = $null
        }
        if ($null -eq $state) {
            return [pscustomobject]@{ Removed = $false; Reason = 'not-installed'; Root = $formattedRoot; DataRoot = $formattedData; Kept = @(); StartupRemoved = $false; StartupPath = $null }
        }
        if (-not $PSCmdlet.ShouldProcess($formattedRoot, '卸载 TaoVM Tools 程序文件（保留用户数据与身份）')) {
            return [pscustomobject]@{ Removed = $false; Reason = 'preview'; Root = $formattedRoot; DataRoot = $formattedData; Kept = @(); StartupRemoved = $false; StartupPath = $null }
        }

        $configPath = Join-Path $formattedRoot 'config\agent.json'
        $logPath = Join-Path $formattedRoot 'logs\agent.log'
        $fixedFiles = @()
        foreach ($relative in $script:TaoVmToolsInstalledFixedFiles) {
            $path = Join-Path $formattedRoot ($relative -replace '/', '\')
            Assert-TaoVmToolsNoReparseChain -Path $path -Context "卸载目标 $relative"
            if (Test-Path -LiteralPath $path -PathType Container) {
                throw "卸载目标路径是目录，拒绝继续：$path"
            }
            $fixedFiles += $path
        }
        Assert-TaoVmToolsNoReparseChain -Path $configPath -Context '配置文件'
        if (Test-Path -LiteralPath $configPath -PathType Container) {
            throw "配置路径是目录，拒绝继续：$configPath"
        }
        foreach ($directoryName in @('bin', 'share', 'tools', 'config', 'state', 'logs')) {
            $directoryPath = Join-Path $formattedRoot $directoryName
            Assert-TaoVmToolsNoReparseChain -Path $directoryPath -Context "卸载目录 $directoryName"
        }

        # 启动项权限：只信任系统实际 Startup 目录或本次显式传入的 -StartupDir
        # 这一目录约束；state.startup.path 只作为候选，绝不能凭 state 任意路径
        # 删除安装根外的文件。路径不在允许目录时预检失败、不删任何东西。
        $startupPath = $null
        $removeStartup = $false
        if ($null -ne $state.Startup -and [bool]$state.Startup.Enabled) {
            $stateStartupPath = [string]$state.Startup.Path
            if ([string]::IsNullOrWhiteSpace($stateStartupPath)) {
                throw 'state.startup.path 为空，拒绝卸载；无法证明启动项归属'
            }
            $allowedStartupPaths = New-Object 'System.Collections.Generic.List[string]'
            try {
                $systemStartupDirectory = Get-TaoVmToolsStartupDirectory
                $allowedStartupPaths.Add((Join-Path $systemStartupDirectory $script:TaoVmToolsStartupFileName))
            }
            catch {
                # 拿不到系统实际 Startup 目录时只允许本次显式传入的目录，不猜其他路径。
            }
            if ($StartupDir) {
                $explicitStartupDirectory = Get-TaoVmToolsStartupDirectory -StartupDir $StartupDir
                $allowedStartupPaths.Add((Join-Path $explicitStartupDirectory $script:TaoVmToolsStartupFileName))
            }
            $matchedStartupPath = $null
            foreach ($candidateStartupPath in $allowedStartupPaths) {
                if (Test-TaoVmToolsPathTextEquals -Left $stateStartupPath -Right $candidateStartupPath) {
                    $matchedStartupPath = Format-TaoVmToolsPath -Path $candidateStartupPath
                    break
                }
            }
            if ($null -eq $matchedStartupPath) {
                throw "state.startup.path 不在系统 Startup 目录或显式传入的 -StartupDir 下，拒绝清理任意路径；自定义启动目录请在卸载时再次明确传入 -StartupDir：$stateStartupPath"
            }
            $startupPath = $matchedStartupPath
            Assert-TaoVmToolsNoReparseChain -Path $startupPath -Context '启动快捷方式'
            if (Test-Path -LiteralPath $startupPath -PathType Container) {
                throw "启动快捷方式路径是目录，拒绝继续：$startupPath"
            }
            if (Test-Path -LiteralPath $startupPath -PathType Leaf) {
                $shortcutBytes = Read-TaoVmToolsFileBytesSafe -Path $startupPath -Context '启动快捷方式'
                $shortcutHash = Get-TaoVmToolsSha256FromBytes -Bytes ([byte[]]$shortcutBytes)
                if ($shortcutHash -eq [string]$state.Startup.Sha256 -and
                    (Test-TaoVmToolsLogonShortcutMatchesExpected -ShortcutPath $startupPath -Root $formattedRoot -ConfigPath $configPath -LogPath $logPath)) {
                    $removeStartup = $true
                }
            }
        }

        # 配置删除必须有归属且未修改：state.owned/source/摘要、示例模板
        # 与安装记录摘要、重算内容全部一致才删除；无法证明就保留并给原因。
        $configDecision = Get-TaoVmToolsConfigRemovalDecision -Root $formattedRoot -ConfigPath $configPath -State $state
        $deleteConfig = [bool]$configDecision.Removable
        $configKept = [bool]$configDecision.Exists -and -not $deleteConfig
        $configKeptReason = if ($configKept) { [string]$configDecision.Reason } else { '' }

        $startupRemoved = $false
        if ($removeStartup) {
            Assert-TaoVmToolsNoReparseChain -Path $startupPath -Context '启动快捷方式'
            Remove-Item -LiteralPath $startupPath -Force -ErrorAction Stop
            $startupRemoved = $true
        }
        foreach ($path in $fixedFiles) {
            Assert-TaoVmToolsNoReparseChain -Path $path -Context '卸载目标'
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                Remove-Item -LiteralPath $path -Force -ErrorAction Stop
            }
        }
        $configRemoved = $false
        if ($deleteConfig -and (Test-Path -LiteralPath $configPath -PathType Leaf)) {
            Assert-TaoVmToolsNoReparseChain -Path $configPath -Context '配置文件'
            Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop
            $configRemoved = $true
        }
        if (Test-Path -LiteralPath $statePath -PathType Leaf) {
            Assert-TaoVmToolsNoReparseChain -Path $statePath -Context '安装状态'
            Remove-Item -LiteralPath $statePath -Force -ErrorAction Stop
        }
        foreach ($directoryName in @('state', 'share', 'tools', 'bin', 'config', 'logs')) {
            $directoryPath = Join-Path $formattedRoot $directoryName
            if (Test-Path -LiteralPath $directoryPath -PathType Container) {
                Assert-TaoVmToolsNoReparseChain -Path $directoryPath -Context "卸载目录 $directoryName"
                $remaining = @(Get-ChildItem -LiteralPath $directoryPath -Force)
                if ($remaining.Count -eq 0) {
                    Remove-Item -LiteralPath $directoryPath -Force -ErrorAction Stop
                }
            }
        }
        $kept = @()
        if (Test-Path -LiteralPath $formattedRoot -PathType Container) {
            Assert-TaoVmToolsNoReparseChain -Path $formattedRoot -Context '安装根'
            $children = @(Get-ChildItem -LiteralPath $formattedRoot -Force)
            if ($children.Count -eq 0) {
                Remove-Item -LiteralPath $formattedRoot -Force -ErrorAction Stop
            }
            else {
                $kept = @($children | ForEach-Object { $_.Name })
            }
        }
        return [pscustomobject]@{
            Removed        = $true
            Reason         = 'removed'
            Root           = $formattedRoot
            DataRoot       = $formattedData
            Kept             = $kept
            StartupRemoved   = $startupRemoved
            StartupPath      = $startupPath
            ConfigRemoved    = $configRemoved
            ConfigKept       = $configKept
            ConfigKeptReason = $configKeptReason
        }
    }
    finally {
        Unlock-TaoVmToolsRoot -Handle $lock
    }
}

Export-ModuleMember -Function @(
    'Format-TaoVmToolsPath', 'Test-TaoVmToolsPathWithin', 'Get-TaoVmToolsLocalAppData',
    'Get-TaoVmToolsDefaultRoot', 'Get-TaoVmToolsDefaultDataRoot', 'Resolve-TaoVmToolsDataRoot',
    'Assert-TaoVmToolsRootSeparation', 'Assert-TaoVmToolsVersion', 'Assert-TaoVmToolsPackagePath',
    'Assert-TaoVmToolsConfigDocument', 'Assert-TaoVmToolsConfigJsonText',
    'Test-TaoVmToolsPackageDirectory', 'Test-TaoVmToolsArchive', 'Expand-TaoVmToolsArchive',
    'Get-TaoVmToolsDirectorySnapshot', 'Get-TaoVmToolsArchiveSnapshot',
    'Test-TaoVmToolsInstalled', 'Assert-TaoVmToolsInstalledConfig',
    'New-TaoVmToolsAgentConfigText', 'Get-TaoVmToolsStartupDirectory',
    'Get-TaoVmToolsLogonCommand', 'New-TaoVmToolsLogonShortcut', 'Get-TaoVmToolsLogonShortcut',
    'Test-TaoVmToolsLogonShortcutOwned', 'Test-TaoVmToolsLogonShortcutMatchesExpected',
    'Assert-TaoVmToolsNoReparseChain',
    'Install-TaoVmToolsPackage', 'Remove-TaoVmToolsInstallation',
    'Lock-TaoVmToolsRoot', 'Unlock-TaoVmToolsRoot', 'Get-TaoVmToolsRootMutexName',
    'Get-TaoVmToolsSha256', 'Get-TaoVmToolsTextFile'
)
