# @author kongweiguang
#
# TaoVM Tools Windows x64 包/已安装目录校验（P12/P20 本地开发版）。
#
# 校验只证明内容与清单一致，不证明发布者身份；unsigned 开发包必须显式传
# -AllowUnsigned。目录与 .zip 走同一套固定文件集合/哈希/非秘密示例配置校验，
# .zip 先核对旁挂摘要并要求 stored 未压缩条目，被篡改内容在解包前就拒绝。
# -Installed 核对 state\install.json 记录的文件大小/摘要与配置非秘密/platform
# 约束，不读取也不改动真实 DPAPI 身份。

[CmdletBinding()]
param(
    [string]$Package,
    [switch]$Installed,
    [string]$Root,
    [switch]$AllowUnsigned
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'TaoVmToolsPackage.psm1') -Force

try {
    if ($Installed) {
        $parameters = @{ AllowUnsigned = [bool]$AllowUnsigned }
        if ($Root) { $parameters['Root'] = $Root }
        $result = Test-TaoVmToolsInstalled @parameters
        Write-Host 'TaoVM Tools 已安装目录校验通过' -ForegroundColor Green
        Write-Host ("  安装根    {0}" -f $result.Root)
        Write-Host ("  版本      {0}" -f $result.Version)
        Write-Host ("  构建      {0}" -f $result.BuildId)
        Write-Host ("  清单摘要  {0}" -f $result.ManifestSha256)
        Write-Host '  注意：只检查程序文件与配置完整性，不读取真实身份。'
        exit 0
    }

    if (-not $Package) {
        throw '请用 -Package 指定包目录或 .zip，或用 -Installed -Root 指定已安装根'
    }
    if ([System.IO.Path]::GetExtension($Package).Equals('.zip', [System.StringComparison]::OrdinalIgnoreCase)) {
        $result = Test-TaoVmToolsArchive -ArchivePath $Package -AllowUnsigned:$AllowUnsigned
    }
    else {
        $result = Test-TaoVmToolsPackageDirectory -PackageRoot $Package -AllowUnsigned:$AllowUnsigned
    }
    Write-Host 'TaoVM Tools 离线包校验通过' -ForegroundColor Green
    Write-Host ("  来源      {0}" -f $Package)
    Write-Host ("  版本      {0}" -f $result.Version)
    Write-Host ("  构建      {0}" -f $result.BuildId)
    Write-Host ("  清单摘要  {0}" -f $result.ManifestSha256)
    Write-Host '  签名状态  unsigned（未签名本地开发版；仅完整性校验）' -ForegroundColor Yellow
    Write-Host '  注意：通过校验只说明内容与清单一致，不证明发布者身份。'
    exit 0
}
catch {
    Write-Host ("TaoVM Tools 校验失败：{0}" -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
