# @author kongweiguang
# 只在私有测试目录使用无害 Mach-O 夹具和替换平台接口的 shell 测试副本。
# 不运行真实来宾、GUI、服务或配对；测试副本在假定配对阶段固定返回失败。

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# 每个失败都中止测试，避免把空输出或错误退出码当作通过。
function Assert-Condition {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}

# 只写最小 Mach-O 头和两条载入命令，作为格式校验夹具；它没有可运行代码，
# 不代表 TaoVM 或可安装产物，也不触发任何交叉编译。
function New-MachOTestFixture {
    param([string] $Path)
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew)
    $writer = [System.IO.BinaryWriter]::new($stream)
    try {
        foreach ($field in @([uint32] 4277009103, [uint32] 16777228, [uint32] 0,
                [uint32] 2, [uint32] 2, [uint32] 48, [uint32] 0, [uint32] 0,
                [uint32] 50, [uint32] 24, [uint32] 1, [uint32] 720896,
                [uint32] 720896, [uint32] 0, [uint32] 2147483688, [uint32] 24)) {
            $writer.Write($field)
        }
        $writer.Write([uint64] 0)
        $writer.Write([uint64] 0)
    }
    finally { $writer.Dispose(); $stream.Dispose() }
}

# 在独立脚本作用域调用制包器，捕获终止错误；避免每个边界用例重启 PowerShell。
function Invoke-Package {
    param(
        [string] $InputBinary, [string] $Digest, [string] $Destination,
        [string] $Machine = '11111111-1111-4111-8111-111111111111',
        [string] $Fingerprint = ('ab' * 32), [string] $Port = '54321',
        [string] $Access = 'read_write', [bool] $Diagnostics = $true,
        [bool] $Shared = $false, [bool] $Remote = $false, [bool] $Guard = $true
    )
    $arguments = @{
        Binary = $InputBinary; ExpectedSha256 = $Digest; MachineId = $Machine
        HostFingerprint = $Fingerprint; ToolsPort = $Port; FileAccess = $Access; Out = $Destination
    }
    if ($Diagnostics) { $arguments.AllowDiagnostics = $true }
    if ($Shared) { $arguments.EnableSharedFolders = $true }
    if ($Remote) { $arguments.AllowRemoteLogin = $true; if ($Guard) { $arguments.ConfirmMacSshGuard = $true } }
    try {
        $output = & $builder @arguments 2>&1 | Out-String
        return @{ ExitCode = 0; Output = $output }
    }
    catch { return @{ ExitCode = 1; Output = ($_ | Out-String) } }
}

# 验证器独立重读文件，不能复用制包器的文件句柄或内存摘要。
function Invoke-Verify {
    param([string] $Directory, [string] $ArchiveHash, [string] $InstallerHash)
    try {
        $output = & $verifier -Directory $Directory -ArchiveSha256 $ArchiveHash `
            -InstallerSha256 $InstallerHash 2>&1 | Out-String
        return @{ ExitCode = 0; Output = $output }
    }
    catch { return @{ ExitCode = 1; Output = ($_ | Out-String) } }
}

# 构造仅供 Windows 测试的脚本副本：绕过平台/TTY 判断、用本地 sha256sum 和
# 不覆盖目标的 mv 代替 macOS 系统接口；绝不把此副本写入输出介质。
function New-TestInstaller {
    param([string] $InputPath, [string] $OutputPath, [string] $TempRoot)
    $body = [System.IO.File]::ReadAllText($InputPath)
    $platform = 'if [ "$(/usr/bin/uname -s)" != Darwin ] || [ "$(/usr/bin/uname -m)" != arm64 ]; then'
    $tty = 'if [ ! -t 0 ]; then'
    $launch = '/bin/bash "$PROFILE_DIR/Run.command"'
    foreach ($required in @($platform, $tty, $launch, '/usr/bin/shasum -a 256', '/tmp/taovm-tools.XXXXXXXX')) {
        Assert-Condition ($body.Contains($required)) "test adapter could not locate: $required"
    }
    $body = $body.Replace($platform, 'if false; then').Replace($tty, 'if false; then')
    # Git Bash on NTFS cannot report the Unix execute bit of this Mach-O fixture.
    $body = $body.Replace('[ -x "$directory/taovm-tools" ]', 'true')
    $body = $body.Replace('/usr/bin/shasum -a 256', '/usr/bin/sha256sum')
    $body = $body.Replace('/tmp/taovm-tools.XXXXXXXX', "$TempRoot/taovm-tools.XXXXXXXX")
    $body = $body.Replace($launch, 'echo "测试夹具：未执行来宾程序，也未进行配对。"; exit 51')
    $pattern = '(?s)publish_install\(\) \{.*?\n\}\n(?=\n# 重试)'
    Assert-Condition ([regex]::Matches($body, $pattern).Count -eq 1) 'could not isolate platform publish function'
    $fakePublish = @'
publish_install() {
    if [ "${TAOVM_SMOKE_FAIL_PUBLISH:-}" = yes ]; then return 1; fi
    /usr/bin/mv -n -T -- "$1" "$2"
}
'@
    $body = [regex]::Replace($body, $pattern, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $fakePublish + "`n" })
    $legacyPattern = '(?s)read_legacy_machine\(\) \{.*?\n\}\n(?=\n# 只在)'
    Assert-Condition ([regex]::Matches($body, $legacyPattern).Count -eq 1) 'could not isolate legacy JSON platform function'
    $legacyFixture = @'
read_legacy_machine() {
    /usr/bin/grep -oE '"machine_uuid":"[0-9a-f-]+"' "$1" | /usr/bin/cut -d '"' -f 4
}
'@
    $body = [regex]::Replace($body, $legacyPattern, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $legacyFixture + "`n" })
    [System.IO.File]::WriteAllText($OutputPath, $body, [System.Text.UTF8Encoding]::new($false))
}

# 使用隔离副本替换系统校验与钥匙串调用；真实 security、GUI 和凭据不会被触碰。
function New-TestUninstaller {
    param([string] $InputPath, [string] $OutputPath)
    $body = [System.IO.File]::ReadAllText($InputPath)
    $location = 'DIR="$(cd "$(dirname "$0")" && pwd -P)"'
    $platform = 'if [ "$(/usr/bin/uname -s)" != Darwin ] || [ "$(/usr/bin/uname -m)" != arm64 ] || [ ! -t 0 ]; then'
    Assert-Condition ($body.Contains($location) -and $body.Contains($platform)) 'could not isolate uninstall platform checks'
    $body = $body.Replace($location, 'DIR="$TAOVM_SMOKE_PROFILE"').Replace($platform, 'if false; then')
    $body = $body.Replace('/usr/bin/shasum -a 256', '/usr/bin/sha256sum')
    Assert-Condition ($body.Contains('/usr/bin/security delete-generic-password')) 'could not isolate Keychain command'
    $body = $body.Replace('/usr/bin/security delete-generic-password', '/bin/bash "$TAOVM_SMOKE_SECURITY" delete-generic-password')
    [System.IO.File]::WriteAllText($OutputPath, $body, [System.Text.UTF8Encoding]::new($false))
}

# 仅记录测试槽位并返回固定状态；测试替身永远不读取或删除真实凭据。
function New-TestSecurity {
    param([string] $OutputPath)
    $script = @'
#!/bin/bash
# @author kongweiguang
printf '%s\n' "$5" >> "$TAOVM_SMOKE_KEY_LOG"
slot="${5##*/}"
if [ "${TAOVM_SMOKE_MISSING_KEY:-}" = "$slot" ]; then
    echo 'security: The specified item could not be found in the keychain.' >&2
    exit 44
fi
if [ "${TAOVM_SMOKE_FAIL_KEY:-}" = "$slot" ]; then
    echo 'security: access was denied' >&2
    exit 44
fi
exit 0
'@
    [System.IO.File]::WriteAllText($OutputPath, $script.Replace("`r`n", "`n"), [System.Text.UTF8Encoding]::new($false))
}

# 真实介质只有两件；测试复制这两件到私有目录以模拟来宾读取。
function New-FixtureHarness {
    param([string] $Package, [string] $Name, [string] $TempRoot)
    $directory = Join-Path $scratch $Name
    [void] [System.IO.Directory]::CreateDirectory($directory)
    $script = Join-Path $directory 'Install.command'
    New-TestInstaller (Join-Path $Package 'Install.command') $script $TempRoot
    Copy-Item -LiteralPath (Join-Path $Package 'taovm-tools-macos-arm64.tar.gz') -Destination $directory
    return $script
}

# 测试进程的 HOME 和临时根都位于私有目录；输入只包含安装确认，不含配对码。
function Invoke-TestInstaller {
    param([string] $Script, [string] $TestHome, [string] $Answer, [bool] $FailPublish = $false)
    $env:HOME = $TestHome
    $env:TAOVM_SMOKE_FAIL_PUBLISH = if ($FailPublish) { 'yes' } else { 'no' }
    $scriptPosix = (& $cygpath -u $Script).Trim()
    $output = & $bash -c 'printf "%s\n" "$1" | /bin/bash "$2"' 'taovm-smoke' $Answer $scriptPosix 2>&1 | Out-String
    return @{ ExitCode = $LASTEXITCODE; Output = $output }
}

# 只向测试替身发送确认；失败注入不会访问真实钥匙串或其他进程。
function Invoke-TestUninstaller {
    param([string] $Script, [string] $TestHome, [string] $Profile, [string] $KeyLog,
        [string] $ClearKeys = 'y', [string] $FailKey = '', [string] $MissingKey = '', [bool] $Reset = $false)
    $env:HOME = $TestHome
    $env:TAOVM_SMOKE_PROFILE = $Profile
    $env:TAOVM_SMOKE_KEY_LOG = $KeyLog
    $env:TAOVM_SMOKE_FAIL_KEY = $FailKey
    $env:TAOVM_SMOKE_MISSING_KEY = $MissingKey
    $scriptPosix = (& $cygpath -u $Script).Trim()
    if ($Reset) {
        $output = & $bash -c 'printf "%s\n" "$1" | /bin/bash "$2" --reset-pairing' 'taovm-smoke' 'y' $scriptPosix 2>&1 | Out-String
    } else {
        $output = & $bash -c 'printf "%s\n%s\n" "$1" "$2" | /bin/bash "$3"' 'taovm-smoke' 'y' $ClearKeys $scriptPosix 2>&1 | Out-String
    }
    return @{ ExitCode = $LASTEXITCODE; Output = $output }
}

$repo = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$builder = Join-Path $repo 'packaging\macos\build-bootstrap.ps1'
$verifier = Join-Path $repo 'packaging\macos\verify-bootstrap.ps1'
$pwshPath = (Get-Process -Id $PID).Path
$testBase = if ($env:CARGO_TARGET_DIR) {
    Join-Path $env:CARGO_TARGET_DIR 'macos-bootstrap-test'
} else {
    Join-Path $repo 'target\macos-bootstrap-test'
}
[void] [System.IO.Directory]::CreateDirectory($testBase)
$scratch = Join-Path $testBase ([Guid]::NewGuid().ToString('N'))
[void] [System.IO.Directory]::CreateDirectory($scratch)

$originalOutputEncoding = [Console]::OutputEncoding
try {
    # 重定向时 Windows 控制台可能使用 GBK；Git Bash 的脚本输出始终是 UTF-8。
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $git = Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1 -ExpandProperty Source
    $gitRoot = Split-Path -Parent (Split-Path -Parent $git)
    $bash = Join-Path $gitRoot 'bin\bash.exe'
    $cygpath = Join-Path $gitRoot 'usr\bin\cygpath.exe'
    Assert-Condition ((Test-Path $bash -PathType Leaf) -and (Test-Path $cygpath -PathType Leaf)) 'Git Bash is required'
    $fixture = Join-Path $scratch 'synthetic-mach-o-header'
    New-MachOTestFixture $fixture
    $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $fixture).Hash
    $first = Join-Path $scratch 'first'
    $second = Join-Path $scratch 'second'
    $one = Invoke-Package $fixture $digest $first
    Assert-Condition ($one.ExitCode -eq 0) "first fixture package failed: $($one.Output)"
    $manifest = $one.Output | ConvertFrom-Json
    $featureOut = Join-Path $scratch 'features'
    $featurePackage = Invoke-Package $fixture $digest $featureOut -Shared $true -Remote $true
    Assert-Condition ($featurePackage.ExitCode -eq 0) "shared folders and guarded remote-login package failed: $($featurePackage.Output)"
    $two = Invoke-Package $fixture $digest $second
    Assert-Condition ($two.ExitCode -eq 0) "second fixture package failed: $($two.Output)"
    $secondManifest = $two.Output | ConvertFrom-Json
    Assert-Condition ($manifest.archive_sha256 -ceq $secondManifest.archive_sha256 -and
        $manifest.installer_sha256 -ceq $secondManifest.installer_sha256) 'same machine package is not deterministic'
    $archive = Join-Path $first 'taovm-tools-macos-arm64.tar.gz'
    $installer = Join-Path $first 'Install.command'
    Assert-Condition (@(Get-ChildItem -LiteralPath $first -Force).Count -eq 2) 'package output must have exactly two files'
    $verified = Invoke-Verify $first $manifest.archive_sha256 $manifest.installer_sha256
    Assert-Condition ($verified.ExitCode -eq 0 -and $verified.Output.Trim() -eq 'verified') 'independent host verification failed'
    $body = [System.IO.File]::ReadAllText($installer)
    Assert-Condition (-not $body.Contains('__TAOVM_')) 'generated installer contains unresolved placeholders'
    Assert-Condition ($body.Contains("ARCHIVE_SHA256='$($manifest.archive_sha256)'") -and
        $body.Contains("MACHINE_ID='$($manifest.machine_id)'") -and
        $body.Contains("HOST_FINGERPRINT='$($manifest.host_fingerprint)'") -and
        $body.Contains("TOOLS_PORT='$($manifest.tools_port)'")) 'installer did not pin the host inputs'
    Assert-Condition ([regex]::Matches($body, 'read -r -p ').Count -eq 1 -and
        $body.IndexOf("STAGE=''") -lt $body.IndexOf('trap cleanup EXIT')) 'installer should have one confirmation and initialize STAGE before the trap'
    $listing = & tar.exe -tzf $archive
    Assert-Condition ($LASTEXITCODE -eq 0 -and ($listing -join ',') -ceq 'taovm-tools,Run.command,Uninstall.command,Share.command') 'libarchive could not read the fixed entries'
    $stream = [System.IO.File]::OpenRead($archive)
    $gzip = [System.IO.Compression.GZipStream]::new($stream, [System.IO.Compression.CompressionMode]::Decompress)
    $reader = [System.Formats.Tar.TarReader]::new($gzip)
    try {
        foreach ($name in @('taovm-tools', 'Run.command', 'Uninstall.command', 'Share.command')) {
            $entry = $reader.GetNextEntry()
            Assert-Condition ($null -ne $entry -and $entry.Name -ceq $name -and
                $entry.EntryType -eq [System.Formats.Tar.TarEntryType]::RegularFile -and [int] $entry.Mode -eq 493) "invalid archive entry: $name"
            $contained = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($entry.DataStream))
            $expected = if ($name -eq 'taovm-tools') { $digest } else { (Get-FileHash (Join-Path $repo "packaging/macos/$name")).Hash }
            Assert-Condition ($contained -eq $expected) "archive entry differs from source: $name"
        }
        Assert-Condition ($null -eq $reader.GetNextEntry()) 'archive contains an extra entry'
    }
    finally { $reader.Dispose(); $gzip.Dispose(); $stream.Dispose() }

    $other = Join-Path $scratch 'other-machine'
    $otherResult = Invoke-Package $fixture $digest $other -Machine '22222222-2222-4222-8222-222222222222' -Access 'none'
    Assert-Condition ($otherResult.ExitCode -eq 0) 'second machine fixture package failed'
    $otherManifest = $otherResult.Output | ConvertFrom-Json
    Assert-Condition ($manifest.archive_sha256 -ceq $otherManifest.archive_sha256 -and
        $manifest.installer_sha256 -cne $otherManifest.installer_sha256) 'installer is not machine-specific'
    $badDigestOut = Join-Path $scratch 'bad-digest'
    $badDigest = Invoke-Package $fixture ('0' * 64) $badDigestOut
    Assert-Condition ($badDigest.ExitCode -ne 0 -and -not (Test-Path $badDigestOut)) 'incorrect binary digest was accepted'
    $wrongArchOut = Join-Path $scratch 'wrong-architecture'
    $wrongArch = Invoke-Package $pwshPath (Get-FileHash $pwshPath).Hash $wrongArchOut
    Assert-Condition ($wrongArch.ExitCode -ne 0 -and -not (Test-Path $wrongArchOut)) 'Windows PE was accepted'
    $existing = Invoke-Package $fixture $digest $first
    Assert-Condition ($existing.ExitCode -ne 0 -and (Test-Path $archive)) 'existing output was replaced'
    $noPermissionOut = Join-Path $scratch 'no-permission'
    $noPermission = Invoke-Package $fixture $digest $noPermissionOut -Access 'none' -Diagnostics $false
    Assert-Condition ($noPermission.ExitCode -ne 0 -and -not (Test-Path $noPermissionOut)) 'package without a persistent data plane was accepted'

    $badMachineOut = Join-Path $scratch 'bad-machine'
    $badMachine = Invoke-Package $fixture $digest $badMachineOut -Machine '11111111-1111-4111-8111-111111111111$(touch injected)'
    Assert-Condition ($badMachine.ExitCode -ne 0 -and -not (Test-Path $badMachineOut)) 'machine text injection was accepted'
    $badFingerprintOut = Join-Path $scratch 'bad-fingerprint'
    $badFingerprint = Invoke-Package $fixture $digest $badFingerprintOut -Fingerprint (('ab' * 32) + "`n")
    Assert-Condition ($badFingerprint.ExitCode -ne 0 -and -not (Test-Path $badFingerprintOut)) 'fingerprint with trailing newline was accepted'
    $badPortOut = Join-Path $scratch 'bad-port'
    $badPort = Invoke-Package $fixture $digest $badPortOut -Port '1234;touch injected'
    Assert-Condition ($badPort.ExitCode -ne 0 -and -not (Test-Path $badPortOut)) 'port text injection was accepted'
    $nilMachine = Invoke-Package $fixture $digest (Join-Path $scratch 'nil-machine') -Machine '00000000-0000-0000-0000-000000000000'
    Assert-Condition ($nilMachine.ExitCode -ne 0) 'nil machine UUID was accepted'
    foreach ($port in @('0', '65536')) {
        $invalid = Invoke-Package $fixture $digest (Join-Path $scratch "port-$port") -Port $port
        Assert-Condition ($invalid.ExitCode -ne 0) "invalid port $port was accepted"
    }
    $badAccess = Invoke-Package $fixture $digest (Join-Path $scratch 'bad-access') -Access 'read_write;touch injected'
    Assert-Condition ($badAccess.ExitCode -ne 0) 'file access text injection was accepted'
    $newlineDigest = Invoke-Package $fixture ($digest + "`n") (Join-Path $scratch 'newline-digest')
    Assert-Condition ($newlineDigest.ExitCode -ne 0) 'binary digest with trailing newline was accepted'
    $unguarded = Invoke-Package $fixture $digest (Join-Path $scratch 'unguarded') -Remote $true -Guard $false
    Assert-Condition ($unguarded.ExitCode -ne 0) 'remote-login option accepted without explicit patched-binary confirmation'

    $tampered = Join-Path $scratch 'tampered'
    [void] [System.IO.Directory]::CreateDirectory($tampered)
    Copy-Item -LiteralPath $archive,$installer -Destination $tampered
    [System.IO.File]::AppendAllText((Join-Path $tampered 'Install.command'), '# changed')
    $badInstaller = Invoke-Verify $tampered $manifest.archive_sha256 $manifest.installer_sha256
    Assert-Condition ($badInstaller.ExitCode -ne 0) 'tampered installer passed independent host verification'
    Copy-Item -LiteralPath $installer -Destination (Join-Path $tampered 'Install.command') -Force
    [System.IO.File]::AppendAllText((Join-Path $tampered 'taovm-tools-macos-arm64.tar.gz'), 'changed')
    $badArchive = Invoke-Verify $tampered $manifest.archive_sha256 $manifest.installer_sha256
    Assert-Condition ($badArchive.ExitCode -ne 0) 'tampered archive passed independent host verification'

    foreach ($scriptName in @('Install.command', 'Run.command', 'Uninstall.command', 'Share.command')) {
        $shellPath = if ($scriptName -eq 'Install.command') { $installer } else { Join-Path $repo "packaging/macos/$scriptName" }
        & $bash -n $shellPath
        Assert-Condition ($LASTEXITCODE -eq 0) "shell syntax is invalid: $scriptName"
    }
    $node = Get-Command node -CommandType Application -ErrorAction Stop | Select-Object -First 1 -ExpandProperty Source
    $jxaBlocks = [regex]::Matches($body, "(?s)<<'JXA'\n(.*?)\nJXA")
    Assert-Condition ($jxaBlocks.Count -eq 2) 'installer JXA helpers are missing'
    for ($index = 0; $index -lt $jxaBlocks.Count; $index++) {
        $jsPath = Join-Path $scratch "installer-jxa-$index.js"
        [System.IO.File]::WriteAllText($jsPath, $jxaBlocks[$index].Groups[1].Value, [System.Text.UTF8Encoding]::new($false))
        & $node --check $jsPath
        Assert-Condition ($LASTEXITCODE -eq 0) 'installer JXA JavaScript syntax is invalid'
    }
    & $node (Join-Path $repo 'packaging/macos/tests/share-plan-fixture.js') (Join-Path $repo 'packaging/macos/Share.command')
    Assert-Condition ($LASTEXITCODE -eq 0) 'share plan fixture failed'
    & $node (Join-Path $repo 'packaging/macos/tests/install-jxa-fixture.js') $installer
    Assert-Condition ($LASTEXITCODE -eq 0) 'installer JXA fixture failed'
    $shareBody = [System.IO.File]::ReadAllText((Join-Path $repo 'packaging/macos/Share.command'))
    $relativeFunction = [regex]::Match($shareBody, '(?s)valid_relative\(\) \{.*?\n\}').Value
    Assert-Condition ($relativeFunction.Length -gt 0) 'share path validator is missing'
    $pathHarness = Join-Path $scratch 'share-path-test.sh'
    [System.IO.File]::WriteAllText($pathHarness, ($relativeFunction + "`nvalid_relative `"`$1`"`n"), [System.Text.UTF8Encoding]::new($false))
    & $bash $pathHarness 'dir/文件.txt'
    Assert-Condition ($LASTEXITCODE -eq 0) 'valid share path rejected'
    foreach ($invalidPath in @('/absolute', '../escape', 'dir/../escape', 'dir\escape', 'dir//file')) {
        & $bash $pathHarness $invalidPath
        Assert-Condition ($LASTEXITCODE -ne 0) "unsafe share path accepted: $invalidPath"
    }
    $victim = Join-Path $scratch 'do-not-delete'
    [void] [System.IO.Directory]::CreateDirectory($victim)
    [System.IO.File]::WriteAllText((Join-Path $victim 'sentinel'), 'keep')
    $victimPosix = (& $cygpath -u $victim).Trim()
    $env:STAGE = $victimPosix
    $wrongPlatform = & $bash $installer 2>&1 | Out-String
    Assert-Condition ($LASTEXITCODE -ne 0 -and (Test-Path (Join-Path $victim 'sentinel'))) 'inherited STAGE was removed on platform failure'

    $harnessDir = Join-Path $scratch 'harness'
    $tempDir = Join-Path $scratch 'temp'
    $homeDir = Join-Path $scratch 'home'
    [void] [System.IO.Directory]::CreateDirectory($harnessDir)
    [void] [System.IO.Directory]::CreateDirectory($tempDir)
    [void] [System.IO.Directory]::CreateDirectory($homeDir)
    $harness = Join-Path $harnessDir 'Install.command'
    $tempPosix = (& $cygpath -u $tempDir).Trim()
    $homePosix = (& $cygpath -u $homeDir).Trim()
    New-TestInstaller $installer $harness $tempPosix
    Copy-Item -LiteralPath $archive -Destination $harnessDir
    $destination = Join-Path $homeDir 'Library\Application Support\TaoVM\Tools'
    $cancelled = Invoke-TestInstaller $harness $homePosix 'n'
    Assert-Condition ($cancelled.ExitCode -ne 0 -and -not (Test-Path $destination)) 'cancelled install wrote a destination'
    $harnessArchive = Join-Path $harnessDir 'taovm-tools-macos-arm64.tar.gz'
    [System.IO.File]::AppendAllText($harnessArchive, 'changed')
    $guestTamper = Invoke-TestInstaller $harness $homePosix 'y'
    Assert-Condition ($guestTamper.ExitCode -ne 0 -and -not (Test-Path $destination) -and
        @(Get-ChildItem -LiteralPath $tempDir -Force).Count -eq 0) 'guest accepted a changed archive or left a partial installation'
    Copy-Item -LiteralPath $archive -Destination $harnessArchive -Force
    $failedPublish = Invoke-TestInstaller $harness $homePosix 'y' $true
    Assert-Condition ($failedPublish.ExitCode -ne 0 -and -not (Test-Path $destination) -and
        @(Get-ChildItem -LiteralPath $tempDir -Force).Count -eq 0) 'failed publication left a partial installation'
    $failedPair = Invoke-TestInstaller $harness $homePosix 'y'
    Assert-Condition ($failedPair.ExitCode -eq 51 -and (Test-Path $destination)) "fixture did not reach the pairing failure: $($failedPair.Output)"
    $profileRoot = Join-Path $destination '.taovm-profiles'
    $profiles = @(Get-ChildItem -LiteralPath $profileRoot -Directory -Force)
    Assert-Condition ($profiles.Count -eq 1) 'first installation did not publish exactly one profile'
    $configPath = Join-Path $profiles[0].FullName 'config.json'
    $config = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
    Assert-Condition ($config.machine_uuid -ceq $manifest.machine_id -and $config.host_fingerprint -ceq $manifest.host_fingerprint -and
        $config.peer -ceq '10.0.2.2:54321' -and $config.files.roots[0].access -ceq 'read_write' -and
        $config.exec.allow_shell_interpreters -eq $false -and $config.store.kind -ceq 'platform' -and
        $null -eq $config.PSObject.Properties['pairing_code'] -and $null -eq $config.PSObject.Properties['run_secret']) 'generated config does not preserve machine or permission inputs'
    $configHash = (Get-FileHash $configPath).Hash
    $workspaceSentinel = Join-Path $destination 'workspace\user-file.txt'
    [System.IO.File]::WriteAllText($workspaceSentinel, 'user data')
    $retry = Invoke-TestInstaller $harness $homePosix 'y'
    Assert-Condition ($retry.ExitCode -eq 51 -and (Get-FileHash $configPath).Hash -eq $configHash -and
        (Get-Content -Raw $workspaceSentinel) -eq 'user data') 'retry changed existing config or workspace'

    $updatePackage = Join-Path $scratch 'updated-package'
    $updateResult = Invoke-Package $fixture $digest $updatePackage -Port '12345' -Fingerprint ('cd' * 32) `
        -Access 'read_only' -Diagnostics $false -Remote $true
    Assert-Condition ($updateResult.ExitCode -eq 0) 'updated machine package failed'
    $updateHarness = New-FixtureHarness $updatePackage 'updated-harness' $tempPosix
    $interruptedUpdate = Invoke-TestInstaller $updateHarness $homePosix 'y' $true
    Assert-Condition ($interruptedUpdate.ExitCode -ne 0 -and
        @(Get-ChildItem -LiteralPath $profileRoot -Directory -Force).Count -eq 1 -and
        (Get-FileHash $configPath).Hash -eq $configHash -and (Test-Path $workspaceSentinel)) 'failed update changed the existing profile or workspace'
    $update = Invoke-TestInstaller $updateHarness $homePosix 'y'
    $updatedProfiles = @(Get-ChildItem -LiteralPath $profileRoot -Directory -Force)
    Assert-Condition ($update.ExitCode -eq 51 -and $updatedProfiles.Count -eq 2 -and
        (Get-FileHash $configPath).Hash -eq $configHash -and (Test-Path $workspaceSentinel)) 'configuration recovery overwrote data or failed'
    $updatedProfile = @($updatedProfiles | Where-Object { $_.FullName -cne $profiles[0].FullName })[0]
    $updatedConfig = Get-Content -Raw -LiteralPath (Join-Path $updatedProfile.FullName 'config.json') | ConvertFrom-Json
    Assert-Condition ($updatedConfig.peer -ceq '10.0.2.2:12345' -and $updatedConfig.host_fingerprint -ceq ('cd' * 32) -and
        $updatedConfig.files.roots[0].access -ceq 'read_only' -and
        (($updatedConfig.exec.allowed_programs -join ',') -ceq 'sw_vers,nc,systemsetup,launchctl')) 'updated permissions or endpoint are incorrect'
    $wrongMachineHarness = New-FixtureHarness $other 'wrong-machine-harness' $tempPosix
    $wrongMachine = Invoke-TestInstaller $wrongMachineHarness $homePosix 'y'
    Assert-Condition ($wrongMachine.ExitCode -ne 0 -and $wrongMachine.ExitCode -ne 51 -and
        @(Get-ChildItem -LiteralPath $profileRoot -Directory -Force).Count -eq 2 -and (Test-Path $workspaceSentinel)) 'different machine was allowed to change the installation'

    [System.IO.File]::WriteAllText($configPath, 'existing configuration')
    $mismatch = Invoke-TestInstaller $harness $homePosix 'y'
    Assert-Condition ($mismatch.ExitCode -ne 0 -and $mismatch.ExitCode -ne 51 -and
        (Get-Content -Raw $configPath) -eq 'existing configuration' -and (Test-Path $workspaceSentinel)) 'different existing configuration was overwritten'
    Assert-Condition (Test-Path (Join-Path $victim 'sentinel')) 'inherited STAGE was removed during retry'

    $readOnly = Join-Path $scratch 'read-only-package'
    $readOnlyResult = Invoke-Package $fixture $digest $readOnly -Access 'read_only' -Diagnostics $false
    Assert-Condition ($readOnlyResult.ExitCode -eq 0) 'read-only file package failed'
    $readOnlyHarnessDir = Join-Path $scratch 'read-only-harness'
    $readOnlyHome = Join-Path $scratch 'read-only-home'
    [void] [System.IO.Directory]::CreateDirectory($readOnlyHarnessDir)
    [void] [System.IO.Directory]::CreateDirectory($readOnlyHome)
    $readOnlyHarness = Join-Path $readOnlyHarnessDir 'Install.command'
    New-TestInstaller (Join-Path $readOnly 'Install.command') $readOnlyHarness $tempPosix
    Copy-Item -LiteralPath (Join-Path $readOnly 'taovm-tools-macos-arm64.tar.gz') -Destination $readOnlyHarnessDir
    $readOnlyOutcome = Invoke-TestInstaller $readOnlyHarness ((& $cygpath -u $readOnlyHome).Trim()) 'y'
    $readOnlyRoot = Join-Path $readOnlyHome 'Library\Application Support\TaoVM\Tools\.taovm-profiles'
    $readOnlyProfiles = @(Get-ChildItem -LiteralPath $readOnlyRoot -Directory -Force)
    Assert-Condition ($readOnlyProfiles.Count -eq 1) 'read-only installation did not create exactly one profile'
    $readOnlyConfigPath = Join-Path $readOnlyProfiles[0].FullName 'config.json'
    Assert-Condition ($readOnlyOutcome.ExitCode -eq 51 -and (Test-Path $readOnlyConfigPath)) 'read-only fixture did not reach pairing failure'
    $readOnlyConfig = Get-Content -Raw -LiteralPath $readOnlyConfigPath | ConvertFrom-Json
    Assert-Condition ($null -eq $readOnlyConfig.PSObject.Properties['exec'] -and
        $readOnlyConfig.files.roots[0].access -ceq 'read_only' -and
        $readOnlyConfig.files.roots[0].path.EndsWith('/TaoVM/Tools/workspace')) 'read-only selection granted an unintended capability'

    $featureHarness = New-FixtureHarness $featureOut 'feature-harness' $tempPosix
    $featureHome = Join-Path $scratch 'feature-home'
    [void] [System.IO.Directory]::CreateDirectory($featureHome)
    $featureOutcome = Invoke-TestInstaller $featureHarness ((& $cygpath -u $featureHome).Trim()) 'y'
    $featureRoot = Join-Path $featureHome 'Library\Application Support\TaoVM\Tools'
    $featureProfiles = @(Get-ChildItem -LiteralPath (Join-Path $featureRoot '.taovm-profiles') -Directory -Force)
    Assert-Condition ($featureOutcome.ExitCode -eq 51 -and $featureProfiles.Count -eq 1) 'shared/remote fixture did not reach pairing failure'
    $featureConfig = Get-Content -Raw -LiteralPath (Join-Path $featureProfiles[0].FullName 'config.json') | ConvertFrom-Json
    Assert-Condition ($featureConfig.transfer.text_sync.adapter -ceq 'system' -and
        $featureConfig.transfer.text_sync.direction -ceq 'host_to_guest' -and
        ($featureConfig.transfer.plan.op -join ',') -ceq 'open_data,run_text_sync' -and
        $featureConfig.transfer.source_root.EndsWith('/workspace/shared-out') -and
        $featureConfig.transfer.download_root.EndsWith('/workspace/shared-in') -and
        (($featureConfig.exec.allowed_programs -join ',') -ceq 'uname,whoami,id,pwd,echo,df,uptime,sw_vers,nc,systemsetup,launchctl')) 'shared/remote configuration is incomplete'
    Assert-Condition ($featureOutcome.Output.Contains('剪贴板') -and $featureOutcome.Output.Contains('不会自动开启')) 'shared and remote permissions were not disclosed'

    $runnerBody = [System.IO.File]::ReadAllText((Join-Path $featureProfiles[0].FullName 'Run.command'))
    $runnerBody = [regex]::Replace($runnerBody, '(?m)^DIR=.*$', 'DIR="$TAOVM_SMOKE_PROFILE"')
    $runnerBody = $runnerBody.Replace('/usr/bin/shasum -a 256', '/usr/bin/sha256sum')
    $runnerHarness = Join-Path $scratch 'run-check-test.sh'
    [System.IO.File]::WriteAllText($runnerHarness, $runnerBody, [System.Text.UTF8Encoding]::new($false))
    $env:TAOVM_SMOKE_PROFILE = (& $cygpath -u $featureProfiles[0].FullName).Trim()
    & $bash $runnerHarness --check
    Assert-Condition ($LASTEXITCODE -eq 0) 'intact profile failed the runner integrity check'
    $featureConfigFile = Join-Path $featureProfiles[0].FullName 'config.json'
    $featureConfigBytes = [System.IO.File]::ReadAllBytes($featureConfigFile)
    [System.IO.File]::AppendAllText($featureConfigFile, ' ')
    $badRunner = & $bash $runnerHarness --check 2>&1 | Out-String
    Assert-Condition ($LASTEXITCODE -ne 0) 'runner accepted a modified configuration'
    [System.IO.File]::WriteAllBytes($featureConfigFile, $featureConfigBytes)

    $legacyHome = Join-Path $scratch 'legacy-home'
    $legacyRoot = Join-Path $legacyHome 'Library\Application Support\TaoVM\Tools'
    [void] [System.IO.Directory]::CreateDirectory((Join-Path $legacyRoot 'workspace'))
    $legacyConfig = Join-Path $legacyRoot 'config.json'
    [System.IO.File]::WriteAllText($legacyConfig, '{"machine_uuid":"11111111-1111-4111-8111-111111111111"}')
    [System.IO.File]::WriteAllText((Join-Path $legacyRoot '.taovm-bootstrap'), ('taovm-bootstrap-v2:' + ('a' * 64)))
    Copy-Item -LiteralPath $fixture -Destination (Join-Path $legacyRoot 'taovm-tools')
    $legacySentinel = Join-Path $legacyRoot 'workspace\user-file.txt'
    [System.IO.File]::WriteAllText($legacySentinel, 'legacy user data')
    $legacyHash = (Get-FileHash $legacyConfig).Hash
    $legacyOutcome = Invoke-TestInstaller $updateHarness ((& $cygpath -u $legacyHome).Trim()) 'y'
    Assert-Condition ($legacyOutcome.ExitCode -eq 51 -and (Get-FileHash $legacyConfig).Hash -eq $legacyHash -and
        (Test-Path $legacySentinel) -and (Test-Path (Join-Path $legacyRoot '.taovm-legacy-adopted')) -and
        (Test-Path (Join-Path $legacyRoot '.taovm-machine'))) "legacy migration did not preserve existing data: $($legacyOutcome.Output)"

    $featureWorkspace = Join-Path $featureRoot 'workspace\user-file.txt'
    $featureShared = Join-Path $featureRoot 'workspace\shared-in\received.txt'
    [System.IO.File]::WriteAllText($featureWorkspace, 'preserve workspace')
    [System.IO.File]::WriteAllText($featureShared, 'preserve shared files')
    $uninstallHarness = Join-Path $scratch 'uninstall-test.sh'
    New-TestUninstaller (Join-Path $featureProfiles[0].FullName 'Uninstall.command') $uninstallHarness
    $fakeSecurity = Join-Path $scratch 'security-test.sh'
    New-TestSecurity $fakeSecurity
    $env:TAOVM_SMOKE_SECURITY = (& $cygpath -u $fakeSecurity).Trim()
    $featureHomePosix = (& $cygpath -u $featureHome).Trim()
    $featureProfilePosix = (& $cygpath -u $featureProfiles[0].FullName).Trim()
    $keyLog = Join-Path $scratch 'keychain-test-log'
    $keyLogPosix = (& $cygpath -u $keyLog).Trim()
    $keyFailure = Invoke-TestUninstaller $uninstallHarness $featureHomePosix $featureProfilePosix $keyLogPosix 'y' 'pairing.guest.v1'
    Assert-Condition ($keyFailure.ExitCode -ne 0 -and (Test-Path (Join-Path $featureProfiles[0].FullName 'taovm-tools')) -and
        (Test-Path $featureWorkspace) -and (Test-Path $featureShared)) 'unconfirmed Keychain removal deleted programs or data'
    $featureDestPosix = $featureHomePosix + '/Library/Application Support/TaoVM/Tools'
    $namespace = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData(
        [System.Text.Encoding]::UTF8.GetBytes('taovm-keychain-namespace-v1' + $featureDestPosix))).ToLowerInvariant()
    $expectedKeys = @('identity.guest.v1', 'pairing.guest.v1', 'credential.guest.v1') | ForEach-Object { "$namespace/$_" }
    $actualKeys = @(Get-Content -LiteralPath $keyLog)
    Assert-Condition (($actualKeys -join ',') -ceq ($expectedKeys -join ',')) 'uninstaller targeted unexpected Keychain slots'
    $uninstalled = Invoke-TestUninstaller $uninstallHarness $featureHomePosix $featureProfilePosix $keyLogPosix 'y' '' 'identity.guest.v1'
    Assert-Condition ($uninstalled.ExitCode -eq 0 -and -not (Test-Path $featureProfiles[0].FullName) -and
        (Get-Content -Raw $featureWorkspace) -eq 'preserve workspace' -and
        (Get-Content -Raw $featureShared) -eq 'preserve shared files' -and
        $uninstalled.Output.Contains('无法验证')) 'uninstall did not preserve data or overstated host revocation'

    $legacyProfiles = @(Get-ChildItem -LiteralPath (Join-Path $legacyRoot '.taovm-profiles') -Directory -Force)
    Assert-Condition ($legacyProfiles.Count -eq 1) 'legacy migration did not publish one profile'
    $legacyUninstallHarness = Join-Path $scratch 'legacy-uninstall-test.sh'
    New-TestUninstaller (Join-Path $legacyProfiles[0].FullName 'Uninstall.command') $legacyUninstallHarness
    $legacyHomePosix = (& $cygpath -u $legacyHome).Trim()
    $legacyProfilePosix = (& $cygpath -u $legacyProfiles[0].FullName).Trim()
    $reset = Invoke-TestUninstaller $legacyUninstallHarness $legacyHomePosix $legacyProfilePosix $keyLogPosix 'y' '' '' $true
    Assert-Condition ($reset.ExitCode -eq 0 -and (Test-Path $legacyConfig) -and (Test-Path $legacySentinel) -and
        (Test-Path (Join-Path $legacyProfiles[0].FullName 'taovm-tools')) -and $reset.Output.Contains('无法由本脚本验证')) 'explicit pairing reset removed files or overstated host revocation'
    $legacyRemoved = Invoke-TestUninstaller $legacyUninstallHarness $legacyHomePosix $legacyProfilePosix $keyLogPosix 'n'
    Assert-Condition ($legacyRemoved.ExitCode -eq 0 -and (Get-FileHash $legacyConfig).Hash -eq $legacyHash -and
        -not (Test-Path (Join-Path $legacyRoot 'taovm-tools')) -and (Test-Path $legacySentinel) -and
        (Test-Path (Join-Path $legacyRoot '.taovm-machine'))) 'legacy uninstall did not preserve workspace and machine marker'
    $legacyReinstall = Invoke-TestInstaller $updateHarness $legacyHomePosix 'y'
    Assert-Condition ($legacyReinstall.ExitCode -eq 51 -and (Test-Path $legacySentinel)) 'legacy workspace could not be reused after uninstall'

    $unknownFile = Join-Path $readOnlyProfiles[0].FullName 'user-extra.txt'
    [System.IO.File]::WriteAllText($unknownFile, 'do not remove')
    $readOnlyUninstall = Join-Path $scratch 'readonly-uninstall-test.sh'
    New-TestUninstaller (Join-Path $readOnlyProfiles[0].FullName 'Uninstall.command') $readOnlyUninstall
    $unknownOutcome = Invoke-TestUninstaller $readOnlyUninstall ((& $cygpath -u $readOnlyHome).Trim()) `
        ((& $cygpath -u $readOnlyProfiles[0].FullName).Trim()) $keyLogPosix 'n'
    Assert-Condition ($unknownOutcome.ExitCode -ne 0 -and (Test-Path $unknownFile) -and
        (Test-Path (Join-Path $readOnlyProfiles[0].FullName 'taovm-tools'))) 'uninstall touched a profile containing unknown user files'

    Write-Host 'PASS: fixed metadata, trusted hashes, shared plans, remote options, changed-config recovery, legacy migration, safe uninstall and isolated Keychain failure paths.'
    Write-Host 'NOT TESTED: real TaoVM binary, macOS Foundation move, macOS installation, Keychain, pairing, network, command or file operations.'
}
finally {
    [Console]::OutputEncoding = $originalOutputEncoding
    if ([System.IO.Directory]::Exists($scratch)) { [System.IO.Directory]::Delete($scratch, $true) }
}
