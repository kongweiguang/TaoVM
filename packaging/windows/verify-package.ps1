# @author kongweiguang
#
# TaoVM Windows x64 包校验（P21 本地分发）。
#
# 用途：拿到离线包或已安装目录后，在安装之前/之后确认“内容与清单一致”。它只做
# 完整性与结构校验；未签名包需要 -AllowUnsigned，且通过校验不代表发布者可信。
#
# 设计取舍：
# - 目录与 .zip 走同一份清单判断；.zip 先校验旁挂摘要再逐条目核对哈希，被改过的
#   内容不会被解包。
# - -Installed 另外核对“目录名 = 清单摘要前缀 = 状态记录”，所以手工搬动或替换
#   构建目录会被发现。
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File verify-package.ps1 -Package <包目录或 .zip> -AllowUnsigned
#   powershell -NoProfile -ExecutionPolicy Bypass -File verify-package.ps1 -Installed

[CmdletBinding()]
param(
    [string]$Package,
    [switch]$Installed,
    [string]$Root,
    [switch]$AllowUnsigned,
    [int]$LockTimeoutSeconds = 0
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'TaoVmPackage.psm1') -Force

try {
    if ($Installed) {
        $parameters = @{ AllowUnsigned = [bool]$AllowUnsigned; LockTimeoutSeconds = $LockTimeoutSeconds }
        if ($Root) {
            $parameters['Root'] = $Root
        }
        $result = Test-TaoVmInstalled @parameters
        Write-Host 'TaoVM 已安装构建校验通过' -ForegroundColor Green
        Write-Host ("  安装根    {0}" -f $result.Root)
        Write-Host ("  构建      {0}" -f $result.BuildId)
        Write-Host ("  版本      {0}" -f $result.Version)
        Write-Host ("  清单摘要  {0}" -f $result.ManifestSha256)
        Write-Host ("  签名状态  {0}（未签名开发版）" -f $result.Signature) -ForegroundColor Yellow
        if ($null -ne $result.Previous) {
            Write-Host ("  可回退到  {0}（{1}）" -f $result.Previous.Version, $result.Previous.BuildId)
        }
        if ($result.DataRoot) {
            Write-Host ("  用户数据  {0}（校验不读写）" -f $result.DataRoot)
        }
        Write-Host '注意：通过校验只说明内容与清单一致，不证明发布者身份。'
        exit 0
    }

    if (-not $Package) {
        throw '请用 -Package 指定包目录或 .zip，或用 -Installed 校验已安装构建'
    }

    $parameters = @{ AllowUnsigned = [bool]$AllowUnsigned }
    $extension = [System.IO.Path]::GetExtension($Package)
    if ($extension -eq '.zip') {
        $result = Test-TaoVmArchive @parameters -ArchivePath $Package
    }
    else {
        $result = Test-TaoVmPackageDirectory @parameters -PackageRoot $Package
    }

    Write-Host 'TaoVM 离线包校验通过' -ForegroundColor Green
    Write-Host ("  来源      {0}" -f $Package)
    Write-Host ("  版本      {0}" -f $result.Version)
    Write-Host ("  构建      {0}" -f $result.BuildId)
    Write-Host ("  清单摘要  {0}" -f $result.ManifestSha256)
    Write-Host ("  签名状态  {0}（未签名开发版）" -f $result.Signature) -ForegroundColor Yellow
    Write-Host '注意：通过校验只说明内容与清单一致，不证明发布者身份。'
    exit 0
}
catch {
    Write-Host ("TaoVM 校验失败：{0}" -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
