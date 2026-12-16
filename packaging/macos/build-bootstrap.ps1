# @author kongweiguang
# 将来自可信来源的 macOS ARM64 TaoVM Tools 可执行文件打成最小离线首启包。
# 只接受可信来源的二进制和固定格式公开参数，不编译、不下载、不打包秘密。

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Binary,
    [Parameter(Mandatory)] [ValidatePattern('\A[a-fA-F0-9]{64}\z')] [string] $ExpectedSha256,
    [Parameter(Mandatory)] [ValidatePattern('\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z')] [string] $MachineId,
    [Parameter(Mandatory)] [ValidatePattern('\A[a-fA-F0-9]{64}\z')] [string] $HostFingerprint,
    [Parameter(Mandatory)] [ValidateRange(1, 65535)] [int] $ToolsPort,
    [switch] $AllowDiagnostics,
    [switch] $EnableSharedFolders,
    [switch] $AllowRemoteLogin,
    [switch] $ConfirmMacSshGuard,
    [ValidateSet('none', 'read_only', 'read_write')] [string] $FileAccess = 'none',
    [Parameter(Mandatory)] [string] $Out
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Guid]::ParseExact($MachineId, 'D') -eq [Guid]::Empty) {
    throw 'machine UUID must not be nil'
}
$MachineId = $MachineId.ToLowerInvariant()
$HostFingerprint = $HostFingerprint.ToLowerInvariant()
$ExpectedSha256 = $ExpectedSha256.ToLowerInvariant()
$FileAccess = $FileAccess.ToLowerInvariant()
if ($AllowRemoteLogin -ne $ConfirmMacSshGuard) {
    throw 'remote-login authorization requires explicit confirmation of a trusted macssh-guarded Tools binary'
}
if (-not $AllowDiagnostics -and -not $EnableSharedFolders -and -not $AllowRemoteLogin -and $FileAccess -eq 'none') {
    throw 'choose diagnostic commands or an explicitly authorized file workspace'
}

# 只接受带 macOS 平台标记的 arm64 Mach-O 可执行文件；头部检查只能排除明显
# 错架构或截断文件，来源信任仍由调用方提供的独立摘要负责。
function Assert-MacosArm64Executable {
    param([Parameter(Mandatory)] [System.IO.FileStream] $Stream)

    if ($Stream.Length -lt 32 -or $Stream.Length -gt 128MB) {
        throw 'binary size is outside the permitted range'
    }
    $Stream.Position = 0
    $reader = [System.IO.BinaryReader]::new($Stream, [System.Text.Encoding]::UTF8, $true)
    try {
        $magic = $reader.ReadUInt32()
        $cpu = $reader.ReadUInt32()
        [void] $reader.ReadUInt32()
        $kind = $reader.ReadUInt32()
        $count = $reader.ReadUInt32()
        $commandBytes = $reader.ReadUInt32()
        [void] $reader.ReadUInt32()
        [void] $reader.ReadUInt32()
        if ($magic -ne 0xfeedfacfL -or $cpu -ne 0x0100000c -or $kind -ne 2 -or
            $count -eq 0 -or $count -gt 65536 -or $commandBytes -gt 16MB -or
            $commandBytes -gt ($Stream.Length - 32)) {
            throw 'binary is not a bounded thin arm64 Mach-O executable'
        }
        $end = 32L + $commandBytes
        $hasMacos = $false
        $hasEntry = $false
        for ($index = 0; $index -lt $count; $index++) {
            $start = $Stream.Position
            if ($start + 8 -gt $end) { throw 'truncated Mach-O load command' }
            $command = $reader.ReadUInt32()
            $size = $reader.ReadUInt32()
            if ($size -lt 8 -or ($size % 8) -ne 0 -or $start + $size -gt $end) {
                throw 'invalid Mach-O load command size'
            }
            if ($command -eq 0x32) {
                if ($size -lt 24) { throw 'truncated LC_BUILD_VERSION' }
                if ($reader.ReadUInt32() -eq 1) { $hasMacos = $true }
            }
            if ($command -eq 0x24 -and $size -ge 16) { $hasMacos = $true }
            if (($command -eq 2147483688 -and $size -ge 24) -or
                ($command -eq 5 -and $size -ge 16)) { $hasEntry = $true }
            $Stream.Position = $start + $size
        }
        if ($Stream.Position -ne $end -or -not $hasMacos -or -not $hasEntry) {
            throw 'missing macOS platform or executable entry point'
        }
    }
    finally {
        $reader.Dispose()
        $Stream.Position = 0
    }
}

# 在同一打开句柄上先核对摘要再写入归档，避免检查与打包之间替换源文件；
# 固定 USTAR 元数据和单一文件集合，也避免把用户配置或凭据带入介质。
function Write-BootstrapArchive {
    param(
        [Parameter(Mandatory)] [System.IO.FileStream] $BinaryStream,
        [Parameter(Mandatory)] [string] $ArchivePath
    )

    $output = [System.IO.File]::Open($ArchivePath, [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $gzip = [System.IO.Compression.GZipStream]::new($output,
            [System.IO.Compression.CompressionLevel]::Optimal, $true)
        try {
            $tar = [System.Formats.Tar.TarWriter]::new($gzip, $true)
            try {
                $entry = [System.Formats.Tar.UstarTarEntry]::new(
                    [System.Formats.Tar.TarEntryType]::RegularFile, 'taovm-tools')
                $entry.Uid = 0
                $entry.Gid = 0
                $entry.UserName = ''
                $entry.GroupName = ''
                $entry.Mode = [System.IO.UnixFileMode] 493
                $entry.ModificationTime = [DateTimeOffset]::FromUnixTimeSeconds(0)
                $entry.DataStream = $BinaryStream
                $tar.WriteEntry($entry)
                foreach ($name in @('Run.command', 'Uninstall.command', 'Share.command')) {
                    $source = Get-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Force
                    if ($source.PSIsContainer -or
                        ($source.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                        throw "package helper must be a regular file: $name"
                    }
                    $inputStream = [System.IO.File]::OpenRead($source.FullName)
                    try {
                        $helper = [System.Formats.Tar.UstarTarEntry]::new(
                            [System.Formats.Tar.TarEntryType]::RegularFile, $name)
                        $helper.Uid = 0
                        $helper.Gid = 0
                        $helper.UserName = ''
                        $helper.GroupName = ''
                        $helper.Mode = [System.IO.UnixFileMode] 493
                        $helper.ModificationTime = [DateTimeOffset]::FromUnixTimeSeconds(0)
                        $helper.DataStream = $inputStream
                        $tar.WriteEntry($helper)
                    }
                    finally { $inputStream.Dispose() }
                }
            }
            finally { $tar.Dispose() }
        }
        finally { $gzip.Dispose() }
    }
    finally { $output.Dispose() }
}

$binaryItem = Get-Item -LiteralPath $Binary -Force
if ($binaryItem.PSIsContainer -or
    ($binaryItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
    throw 'binary must be a regular file, not a link'
}
$outputPath = [System.IO.Path]::GetFullPath($Out)
$parentPath = [System.IO.Path]::GetDirectoryName($outputPath)
if (-not (Test-Path -LiteralPath $parentPath -PathType Container) -or
    (Test-Path -LiteralPath $outputPath)) {
    throw 'output parent must exist and output directory must not exist'
}

$binaryStream = [System.IO.File]::Open($binaryItem.FullName, [System.IO.FileMode]::Open,
    [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
$stage = Join-Path $parentPath ('.taovm-macos-stage-' + [Guid]::NewGuid().ToString('N'))
try {
    $actual = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($binaryStream))
    if ($actual -ine $ExpectedSha256) { throw 'binary SHA-256 does not match trusted digest' }
    Assert-MacosArm64Executable -Stream $binaryStream
    [void] [System.IO.Directory]::CreateDirectory($stage)
    $archive = Join-Path $stage 'taovm-tools-macos-arm64.tar.gz'
    Write-BootstrapArchive -BinaryStream $binaryStream -ArchivePath $archive
    $archiveHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
    $template = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Install.command'),
        [System.Text.UTF8Encoding]::new($false, $true))
    $values = [ordered]@{
        '__TAOVM_ARCHIVE_SHA256__' = $archiveHash
        '__TAOVM_BINARY_SHA256__' = $ExpectedSha256
        '__TAOVM_MACHINE_ID__' = $MachineId
        '__TAOVM_HOST_FINGERPRINT__' = $HostFingerprint
        '__TAOVM_TOOLS_PORT__' = $ToolsPort.ToString([System.Globalization.CultureInfo]::InvariantCulture)
        '__TAOVM_DIAGNOSTICS__' = $(if ($AllowDiagnostics) { 'yes' } else { 'no' })
        '__TAOVM_FILE_ACCESS__' = $FileAccess
        '__TAOVM_SHARED_FOLDERS__' = $(if ($EnableSharedFolders) { 'yes' } else { 'no' })
        '__TAOVM_REMOTE_LOGIN__' = $(if ($AllowRemoteLogin) { 'yes' } else { 'no' })
    }
    # 只有固定格式的公开值可以替换唯一占位符；禁止把任意文本拼进 shell。
    foreach ($key in $values.Keys) {
        if ([regex]::Matches($template, [regex]::Escape($key)).Count -ne 1) {
            throw "missing or repeated installer placeholder: $key"
        }
        $template = $template.Replace($key, [string] $values[$key])
    }
    $installerBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($template)
    $installerHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($installerBytes)).ToLowerInvariant()
    [System.IO.File]::WriteAllBytes((Join-Path $stage 'Install.command'), $installerBytes)
    # 独立重读两文件；校验器还供介质接入方在挂载前再次调用。
    & (Join-Path $PSScriptRoot 'verify-bootstrap.ps1') -Directory $stage `
        -ArchiveSha256 $archiveHash -InstallerSha256 $installerHash | Out-Null
    [System.IO.Directory]::Move($stage, $outputPath)
    & (Join-Path $PSScriptRoot 'verify-bootstrap.ps1') -Directory $outputPath `
        -ArchiveSha256 $archiveHash -InstallerSha256 $installerHash | Out-Null
    [ordered]@{
        archive_sha256 = $archiveHash
        installer_sha256 = $installerHash
        machine_id = $MachineId
        host_fingerprint = $HostFingerprint
        tools_port = $ToolsPort
        diagnostics = [bool] $AllowDiagnostics
        file_access = $FileAccess
        shared_folders = [bool] $EnableSharedFolders
        remote_login = [bool] $AllowRemoteLogin
    } | ConvertTo-Json -Compress
}
finally {
    $binaryStream.Dispose()
    if ([System.IO.Directory]::Exists($stage)) {
        [System.IO.Directory]::Delete($stage, $true)
    }
}
