# @author kongweiguang
#
# TaoVM Tools Windows x64 用户级安装包打包入口（P12/P20 本地开发版）。
#
# 设计取舍：
# - 只打包本地已经构建好的 taovm-tools.exe（或用 -Build 离线构建本包），
#   不联网拉依赖、不签名、不发布；
# - 包内固定文件集合只含二进制、说明、非秘密示例配置与用户脚本/模块，不含
#   运行时、固件、密钥、配对码、运行秘密、日志或用户数据；
# - 产物为规范目录、确定性 stored ZIP 与 .zip.sha256 旁挂摘要；ZIP 固定时间戳
#   和条目顺序，同样输入重复打包得到逐字节相同结果；
# - 输出只写显式 -Out（默认仓库 target\windows-tools-package）或临时暂存目录，
#   不写用户目录；-Force 只替换本工具自己的同名产物，失败不破坏旧包。

[CmdletBinding()]
param(
    [string]$Binary,
    [string]$Out,
    [string]$Version,
    [switch]$Force,
    [switch]$Build
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$cargoManifest = Join-Path $repository 'Cargo.toml'
if (-not (Test-Path -LiteralPath $cargoManifest -PathType Leaf)) {
    Write-Host ("找不到仓库根（缺少 Cargo.toml）：{0}" -f $repository) -ForegroundColor Red
    exit 1
}

Import-Module (Join-Path $PSScriptRoot 'TaoVmToolsPackage.psm1') -Force

$requiredFiles = @(
    'payload/bin/taovm-tools.exe',
    'payload/share/INSTALL.txt',
    'payload/share/agent-config.example.json',
    'tools/TaoVmToolsPackage.psm1',
    'tools/install-user.ps1',
    'tools/start-tools.ps1',
    'tools/uninstall-user.ps1',
    'tools/verify-package.ps1'
)
$packageId = 'taovm-windows-tools-x64'
$target = 'x86_64-pc-windows-msvc'

function Get-TaoVmToolsWorkspaceVersion {
    param([Parameter(Mandatory)][string]$ManifestPath)

    # workspace 清单首条的 version = "..." 只出现在 [workspace.package]，依赖行
    # 都是 name = { version = ... }；与 macOS/Linux 打包脚本保持同一来源。
    foreach ($line in [System.IO.File]::ReadAllLines($ManifestPath)) {
        if ($line -match '^version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    throw '无法从 Cargo.toml 读取 workspace 版本'
}

function ConvertTo-TaoVmToolsManifestJson {
    param(
        [Parameter(Mandatory)][string]$PackageVersion,
        [Parameter(Mandatory)]$Entries
    )

    # 手工构造固定格式的清单 JSON：字段顺序固定、ASCII 文本、LF 换行，跨
    # PowerShell 5.1/7 的 ConvertTo-Json 格式差异不会改变包摘要。
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('{')
    $lines.Add('  "schema": 1,')
    $lines.Add('  "package": {')
    $lines.Add('    "id": "' + $packageId + '",')
    $lines.Add('    "version": "' + $PackageVersion + '",')
    $lines.Add('    "target": "' + $target + '",')
    $lines.Add('    "kind": "user",')
    $lines.Add('    "layout": "user-tools"')
    $lines.Add('  },')
    $lines.Add('  "signature": {')
    $lines.Add('    "status": "unsigned",')
    $lines.Add('    "reason": "no-signing-certificate",')
    $lines.Add('    "detail": "Local development package; integrity only, not signed or published."')
    $lines.Add('  },')
    $lines.Add('  "payload": [')
    for ($index = 0; $index -lt $Entries.Count; $index++) {
        $entry = $Entries[$index]
        $comma = if ($index -lt ($Entries.Count - 1)) { ',' } else { '' }
        $lines.Add('    {')
        $lines.Add('      "path": "' + [string]$entry.path + '",')
        $lines.Add('      "size": ' + [string]$entry.size + ',')
        $lines.Add('      "sha256": "' + [string]$entry.sha256 + '"')
        $lines.Add('    }' + $comma)
    }
    $lines.Add('  ]')
    $lines.Add('}')
    return (($lines -join "`n") + "`n")
}

function New-TaoVmToolsDeterministicArchive {
    param(
        [Parameter(Mandatory)][string]$SourceRoot,
        [Parameter(Mandatory)][string]$ArchivePath
    )

    # 只写 stored（未压缩）条目并固定时间戳/顺序：.NET Framework 的
    # CompressionLevel.NoCompression 仍会写 deflate method=8（长度+5 字节），
    # 因此自带一个极小的 stored ZIP 写入器，保证 PS 5.1/7、不同运行之间字节一致，
    # 同时满足校验侧 stored-only 约束；CRC32 在内存 C# 类型中计算，避免逐字节
    # PowerShell 循环拖慢大二进制。
    if (Test-Path -LiteralPath $ArchivePath) {
        throw "归档目标已存在：$ArchivePath"
    }
    $referenceBase = (Get-Item -LiteralPath $SourceRoot -Force).FullName.TrimEnd('\', '/')
    $relativeFiles = @()
    foreach ($file in (Get-ChildItem -LiteralPath $referenceBase -Recurse -Force -File)) {
        if (($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "暂存包内含链接或重解析点：$($file.FullName)"
        }
        $relativeFiles += ($file.FullName.Substring($referenceBase.Length).TrimStart('\', '/') -replace '\\', '/')
    }
    if (-not ('TaoVmStoredZip' -as [type])) {
        $zipSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

// Deterministic stored-only ZIP writer for the Windows Tools package: fixed
// timestamps, ordinal name order, no extra fields/comments/data descriptors.
// Avoids .NET Framework ZipArchive always using deflate method 8 for
// CompressionLevel.NoCompression, so PS 5.1 and PS 7 produce identical bytes.
public static class TaoVmStoredZip
{
    private static readonly uint[] CrcTable = BuildCrcTable();

    // Build the standard IEEE CRC-32 table once; deterministic and dependency-free.
    private static uint[] BuildCrcTable()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint value = i;
            for (int bit = 0; bit < 8; bit++)
            {
                value = (value & 1) != 0 ? (0xEDB88320u ^ (value >> 1)) : (value >> 1);
            }
            table[i] = value;
        }
        return table;
    }

    // Stream the file once to compute CRC-32 without loading the whole binary.
    private static uint ComputeCrc32(Stream stream)
    {
        uint crc = 0xFFFFFFFFu;
        var buffer = new byte[131072];
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            for (int i = 0; i < read; i++)
            {
                crc = CrcTable[(crc ^ buffer[i]) & 0xFF] ^ (crc >> 8);
            }
        }
        return crc ^ 0xFFFFFFFFu;
    }

    // Explicit little-endian helpers keep ZIP headers independent of host endianness.
    private static void WriteU16(Stream stream, ushort value)
    {
        stream.WriteByte((byte)(value & 0xFF));
        stream.WriteByte((byte)((value >> 8) & 0xFF));
    }

    // Write a 32-bit little-endian field into the archive/central directory.
    private static void WriteU32(Stream stream, uint value)
    {
        stream.WriteByte((byte)(value & 0xFF));
        stream.WriteByte((byte)((value >> 8) & 0xFF));
        stream.WriteByte((byte)((value >> 16) & 0xFF));
        stream.WriteByte((byte)((value >> 24) & 0xFF));
    }

    // Write sorted stored-only entries with a fixed timestamp; no extras/data descriptors.
    public static void Write(string archivePath, string root, string[] relativePaths)
    {
        var names = new List<string>(relativePaths);
        names.Sort(StringComparer.Ordinal);
        // Fixed DOS timestamp 2020-01-01 00:00:00 (no local time/zone dependence).
        const ushort dosTime = 0;
        const ushort dosDate = (ushort)(((2020 - 1980) << 9) | (1 << 5) | 1);
        using (var output = new FileStream(archivePath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
        using (var central = new MemoryStream())
        {
            int count = 0;
            foreach (var relative in names)
            {
                byte[] nameBytes = Encoding.ASCII.GetBytes(relative);
                string full = Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));
                long length = new FileInfo(full).Length;
                if (length <= 0 || length > uint.MaxValue)
                {
                    throw new InvalidOperationException("ZIP entry size out of range: " + relative);
                }
                uint size = (uint)length;
                uint crc;
                using (var input = File.OpenRead(full))
                {
                    crc = ComputeCrc32(input);
                }
                long offset = output.Position;
                WriteU32(output, 0x04034b50u);
                WriteU16(output, 20);
                WriteU16(output, 0);
                WriteU16(output, 0);
                WriteU16(output, dosTime);
                WriteU16(output, dosDate);
                WriteU32(output, crc);
                WriteU32(output, size);
                WriteU32(output, size);
                WriteU16(output, (ushort)nameBytes.Length);
                WriteU16(output, 0);
                output.Write(nameBytes, 0, nameBytes.Length);
                using (var input = File.OpenRead(full))
                {
                    input.CopyTo(output);
                }

                WriteU32(central, 0x02014b50u);
                WriteU16(central, 20);
                WriteU16(central, 20);
                WriteU16(central, 0);
                WriteU16(central, 0);
                WriteU16(central, dosTime);
                WriteU16(central, dosDate);
                WriteU32(central, crc);
                WriteU32(central, size);
                WriteU32(central, size);
                WriteU16(central, (ushort)nameBytes.Length);
                WriteU16(central, 0);
                WriteU16(central, 0);
                WriteU16(central, 0);
                WriteU16(central, 0);
                WriteU32(central, 0);
                WriteU32(central, (uint)offset);
                central.Write(nameBytes, 0, nameBytes.Length);
                count++;
            }
            long centralOffset = output.Position;
            central.Position = 0;
            central.CopyTo(output);
            WriteU32(output, 0x06054b50u);
            WriteU16(output, 0);
            WriteU16(output, 0);
            WriteU16(output, (ushort)count);
            WriteU16(output, (ushort)count);
            WriteU32(output, (uint)central.Length);
            WriteU32(output, (uint)centralOffset);
            WriteU16(output, 0);
        }
    }
}
'@
        Add-Type -TypeDefinition $zipSource -Language CSharp -ErrorAction Stop
    }
    [TaoVmStoredZip]::Write($ArchivePath, $referenceBase, [string[]]$relativeFiles)
}

function Test-TaoVmToolsOwnedArtifact {
    param([Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][string]$Archive)
    # -Force 只允许覆盖本工具产出的包目录（清单包标识一致），避免误删同名
    # 用户目录/文件。归档若存在则要求同目录旁挂摘要存在且文件名对应。
    if (Test-Path -LiteralPath $Directory) {
        $manifestPath = Join-Path $Directory 'manifest.json'
        if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
            throw "-Force 拒绝覆盖非本工具目录：$Directory"
        }
        $manifest = (Get-TaoVmToolsTextFile -Path $manifestPath | ConvertFrom-Json)
        if ([string]$manifest.package.id -ne $packageId) {
            throw "-Force 拒绝覆盖其它包的目录：$Directory"
        }
    }
    if (Test-Path -LiteralPath $Archive) {
        if (-not (Test-Path -LiteralPath "$Archive.sha256" -PathType Leaf)) {
            throw "-Force 拒绝覆盖没有摘要旁挂文件的归档：$Archive"
        }
    }
}

try {
    if (-not $Version) {
        $Version = Get-TaoVmToolsWorkspaceVersion -ManifestPath $cargoManifest
    }
    Assert-TaoVmToolsVersion -Version $Version

    if (-not $Binary) {
        $Binary = Join-Path $repository 'target\release\taovm-tools.exe'
    }
    if ($Build) {
        $cargo = $env:CARGO
        if (-not $cargo) {
            $cargo = 'cargo'
        }
        Write-Host ("==> {0} build --release --locked --offline -j 1 -p taovm-tools" -f $cargo)
        Push-Location $repository
        try {
            & $cargo build --release --locked --offline -j 1 -p taovm-tools
            $buildExit = $LASTEXITCODE
        }
        finally {
            Pop-Location
        }
        if ($buildExit -ne 0) {
            throw 'taovm-tools 离线构建失败，未生成安装包'
        }
    }

    $binaryPath = Format-TaoVmToolsPath -Path $Binary
    if (-not (Test-Path -LiteralPath $binaryPath -PathType Leaf)) {
        throw "找不到本地开发版 taovm-tools.exe：$binaryPath（先离线构建 taovm-tools，或用 -Binary 指定）"
    }
    $binaryItem = Get-Item -LiteralPath $binaryPath -Force
    if (($binaryItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "二进制不能是链接或重解析点：$binaryPath"
    }
    $binaryBytes = [System.IO.File]::ReadAllBytes($binaryPath)
    if ($binaryBytes.Length -lt 2 -or $binaryBytes[0] -ne 0x4D -or $binaryBytes[1] -ne 0x5A) {
        throw "不是 Windows 可执行文件（缺少 MZ 头）：$binaryPath"
    }

    if (-not $Out) {
        $Out = Join-Path $repository 'target\windows-tools-package'
    }
    $outDir = Format-TaoVmToolsPath -Path $Out
    $directoryName = "TaoVM-Tools-$Version-windows-x64"
    $archiveName = "$directoryName.zip"
    $finalDirectory = Join-Path $outDir $directoryName
    $finalArchive = Join-Path $outDir $archiveName
    $finalSidecar = "$finalArchive.sha256"
    if (-not $Force) {
        foreach ($existing in @($finalDirectory, $finalArchive, $finalSidecar)) {
            if (Test-Path -LiteralPath $existing) {
                throw "输出已存在：$existing（加 -Force 替换本工具自己的旧包）"
            }
        }
    }
    else {
        Test-TaoVmToolsOwnedArtifact -Directory $finalDirectory -Archive $finalArchive
    }

    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $stageDir = Join-Path $outDir ('.stage-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
    try {
        $stagedPackage = Join-Path $stageDir $directoryName
        $sourceMap = @{
            'payload/bin/taovm-tools.exe'             = $binaryPath
            'payload/share/INSTALL.txt'               = (Join-Path $PSScriptRoot 'INSTALL.txt')
            'payload/share/agent-config.example.json' = (Join-Path $PSScriptRoot 'agent-config.example.json')
            'tools/TaoVmToolsPackage.psm1'            = (Join-Path $PSScriptRoot 'TaoVmToolsPackage.psm1')
            'tools/install-user.ps1'                  = (Join-Path $PSScriptRoot 'install-user.ps1')
            'tools/start-tools.ps1'                   = (Join-Path $PSScriptRoot 'start-tools.ps1')
            'tools/uninstall-user.ps1'                = (Join-Path $PSScriptRoot 'uninstall-user.ps1')
            'tools/verify-package.ps1'                = (Join-Path $PSScriptRoot 'verify-package.ps1')
        }
        $entries = @()
        foreach ($relative in $requiredFiles) {
            if (-not $sourceMap.ContainsKey($relative)) {
                throw "未知固定载荷：$relative"
            }
            $source = Format-TaoVmToolsPath -Path $sourceMap[$relative]
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
                throw "找不到包源文件：$source"
            }
            $item = Get-Item -LiteralPath $source -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "包源文件不能是链接或重解析点：$source"
            }
            $targetPath = Join-Path $stagedPackage ($relative -replace '/', '\')
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $targetPath) | Out-Null
            [System.IO.File]::Copy($source, $targetPath, $false)
            $entries += [pscustomobject][ordered]@{
                path   = $relative
                size   = [int64](Get-Item -LiteralPath $targetPath -Force).Length
                sha256 = Get-TaoVmToolsSha256 -Path $targetPath
            }
        }
        $manifestText = ConvertTo-TaoVmToolsManifestJson -PackageVersion $Version -Entries $entries
        $manifestPath = Join-Path $stagedPackage 'manifest.json'
        [System.IO.File]::WriteAllText($manifestPath, $manifestText, (New-Object System.Text.UTF8Encoding($false)))
        $manifestHash = Get-TaoVmToolsSha256 -Path $manifestPath
        $sumsPath = Join-Path $stagedPackage 'SHA256SUMS'
        [System.IO.File]::WriteAllText($sumsPath, ("{0}  manifest.json`n" -f $manifestHash), (New-Object System.Text.UTF8Encoding($false)))

        # 打包后立即用随包校验逻辑自检，避免生成“能写出来但装不上”的包。
        $verification = Test-TaoVmToolsPackageDirectory -PackageRoot $stagedPackage -AllowUnsigned
        $stagedArchive = Join-Path $stageDir $archiveName
        New-TaoVmToolsDeterministicArchive -SourceRoot $stagedPackage -ArchivePath $stagedArchive
        $archiveHash = Get-TaoVmToolsSha256 -Path $stagedArchive
        $stagedSidecar = "$stagedArchive.sha256"
        [System.IO.File]::WriteAllText($stagedSidecar, ("{0}  {1}`n" -f $archiveHash, $archiveName), (New-Object System.Text.UTF8Encoding($false)))
        [void](Test-TaoVmToolsArchive -ArchivePath $stagedArchive -AllowUnsigned)

        $backupDir = $null
        $backupArchive = $null
        $backupSidecar = $null
        try {
            foreach ($existing in @($finalDirectory, $finalArchive, $finalSidecar)) {
                if (Test-Path -LiteralPath $existing) {
                    $suffix = '.old-' + [guid]::NewGuid().ToString('N')
                    Move-Item -LiteralPath $existing -Destination ($existing + $suffix)
                    if ($existing -eq $finalDirectory) { $backupDir = $existing + $suffix }
                    elseif ($existing -eq $finalArchive) { $backupArchive = $existing + $suffix }
                    else { $backupSidecar = $existing + $suffix }
                }
            }
            Move-Item -LiteralPath $stagedPackage -Destination $finalDirectory
            Move-Item -LiteralPath $stagedArchive -Destination $finalArchive
            Move-Item -LiteralPath $stagedSidecar -Destination $finalSidecar
        }
        catch {
            foreach ($pair in @(
                @($finalDirectory, $backupDir),
                @($finalArchive, $backupArchive),
                @($finalSidecar, $backupSidecar)
            )) {
                $current = [string]$pair[0]
                $backup = $pair[1]
                if ($backup -and (Test-Path -LiteralPath $backup)) {
                    if (Test-Path -LiteralPath $current) {
                        Remove-Item -LiteralPath $current -Recurse -Force -ErrorAction SilentlyContinue
                    }
                    Move-Item -LiteralPath $backup -Destination $current -ErrorAction SilentlyContinue
                }
            }
            throw
        }
        foreach ($backup in @($backupDir, $backupArchive, $backupSidecar)) {
            if ($backup -and (Test-Path -LiteralPath $backup)) {
                Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        Write-Host ''
        Write-Host ("TaoVM Tools 未签名本地开发包已生成（{0}）" -f $verification.Version) -ForegroundColor Green
        Write-Host ("  包目录    {0}" -f $finalDirectory)
        Write-Host ("  归档      {0}" -f $finalArchive)
        Write-Host ("  归档摘要  {0}" -f $finalSidecar)
        Write-Host ("  清单摘要  {0}" -f $verification.ManifestSha256)
        Write-Host ("  构建标识  {0}" -f $verification.BuildId)
        Write-Host '签名状态  unsigned（仅完整性校验，不证明发布者身份；未签名/未发布）' -ForegroundColor Yellow
        Write-Host ''
        Write-Host '离线校验：'
        Write-Host ("  pwsh -NoProfile -File packaging\windows-tools\verify-package.ps1 -Package `"{0}`" -AllowUnsigned" -f $finalArchive)
        Write-Host '  （包内等价入口：tools\verify-package.ps1 -Package <包目录或 .zip> -AllowUnsigned）'
        exit 0
    }
    finally {
        if ($stageDir -and (Test-Path -LiteralPath $stageDir)) {
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
catch {
    Write-Host ("TaoVM Tools 打包失败：{0}" -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
