# @author kongweiguang
# 介质构建前独立重读两个文件；期望摘要必须来自受信宿主的制包结果。

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Directory,
    [Parameter(Mandatory)] [ValidatePattern('\A[a-fA-F0-9]{64}\z')] [string] $ArchiveSha256,
    [Parameter(Mandatory)] [ValidatePattern('\A[a-fA-F0-9]{64}\z')] [string] $InstallerSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Get-Item -LiteralPath $Directory -Force
if (-not $root.PSIsContainer -or ($root.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
    throw 'package directory must be a real directory'
}
$items = @(Get-ChildItem -LiteralPath $root.FullName -Force)
if ($items.Count -ne 2) { throw 'package must contain exactly two files' }
foreach ($name in @('taovm-tools-macos-arm64.tar.gz', 'Install.command')) {
    $matches = @($items | Where-Object { $_.Name -ceq $name })
    if ($matches.Count -ne 1 -or $matches[0].PSIsContainer -or
        ($matches[0].Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw "package entry is missing or is not a regular file: $name"
    }
}
$archiveHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root.FullName 'taovm-tools-macos-arm64.tar.gz')).Hash
$installerHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root.FullName 'Install.command')).Hash
if ($archiveHash -ine $ArchiveSha256 -or $installerHash -ine $InstallerSha256) {
    throw 'package or installer SHA-256 does not match trusted host digests'
}
Write-Output 'verified'
