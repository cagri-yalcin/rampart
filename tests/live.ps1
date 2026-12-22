# Proves the checks on a real Windows: breaks a setting, expects Rampart to say so,
# runs the fix that Rampart itself suggests, and expects it to be satisfied.
#
# THIS CHANGES THE COMPUTER. It is for a machine that is thrown away afterwards and
# refuses to start anywhere else than on a GitHub runner.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'only for a disposable GitHub runner' }
. (Join-Path (Split-Path $PSScriptRoot) 'Rampart.ps1')

$rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$box = 'C:\Rampart Test'
function Set-Value([string] $Key, [string] $Name, $Value, [string] $Type = 'DWord') {
    if (-not (Test-Path $Key)) { $null = New-Item $Key -Force }
    Set-ItemProperty $Key $Name $Value -Type $Type
}
function Remove-Value([string] $Key, [string] $Name) { Remove-ItemProperty $Key $Name -ErrorAction SilentlyContinue }
function Disable-Audit([string] $Guid) { auditpol /set "/subcategory:{$Guid}" /success:disable /failure:disable | Out-Null }

# NET-002 is missing here: the runners do not have SMB 1 installed, so it cannot be switched on.
# id = how to break it; Replace = what a person would fill in for a placeholder in the fix
$cases = [ordered]@{
    'NET-001' = @{ Break = { Set-NetFirewallProfile -Profile Public -Enabled False } }
    'NET-003' = @{ Break = { Set-SmbServerConfiguration -RequireSecuritySignature $false -Force } }
    'NET-004' = @{ Break = { Set-SmbClientConfiguration -EnableInsecureGuestLogons $true -Force } }
    'NET-005' = @{ Break = { Remove-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' EnableMulticast } }
    'RDP-001' = @{ Break = { Set-Value $rdp fDenyTSConnections 0; Set-Value "$rdp\WinStations\RDP-Tcp" UserAuthentication 0 } }
    'RDP-002' = @{ Break = { Set-Value $rdp fDenyTSConnections 0; Set-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -RemoteAddress Any -Enabled True } }
    'ACC-001' = @{ Break = { Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-*-501' } | Enable-LocalUser } }
    'ACC-002' = @{ Break = { net user rampart-test "Aa1!$([guid]::NewGuid().ToString('N').Substring(0, 9))" /add | Out-Null; net user rampart-test /passwordreq:no | Out-Null }; Replace = @{ 'NAME' = 'rampart-test' } }
    'ACC-004' = @{ Break = { net accounts /lockoutthreshold:0 | Out-Null } }
    'ACC-005' = @{ Break = { net accounts /minpwlen:0 | Out-Null } }
    'ACC-006' = @{ Break = { Set-Value 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' ConsentPromptBehaviorAdmin 0 } }
    'ACC-007' = @{ Break = { Set-Value 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' DefaultPassword 'not-a-real-one' String } }
    'CRED-001' = @{ Break = { Set-Value 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' UseLogonCredential 1 } }
    'CRED-002' = @{ Break = { Remove-Value 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' RunAsPPL } }
    'CRED-003' = @{ Break = { Set-Value 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' LmCompatibilityLevel 1 } }
    'DEF-001' = @{ Break = { Set-MpPreference -DisableRealtimeMonitoring $true }; Wait = $true }
    'DEF-004' = @{ Break = { $old = @((Get-MpPreference).ExclusionPath | Where-Object { $_ }); if ($old) { Remove-MpPreference -ExclusionPath $old }; Add-MpPreference -ExclusionPath 'C:\' -ExclusionExtension 'exe' }; Wait = $true; Each = @('C:\', 'exe') }
    'LOG-001' = @{ Break = { Remove-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' EnableScriptBlockLogging } }
    'LOG-002' = @{ Break = { Disable-Audit '0CCE922B-69AE-11D9-BED3-505054503030' } }
    'LOG-003' = @{ Break = { Disable-Audit '0CCE9215-69AE-11D9-BED3-505054503030' } }
    'LOG-004' = @{ Break = { wevtutil sl Security /ms:20971520 } }
    'SYS-001' = @{ Break = { foreach ($h in 'HKLM', 'HKCU') { Set-Value "${h}:\SOFTWARE\Policies\Microsoft\Windows\Installer" AlwaysInstallElevated 1 } } }
    'SYS-002' = @{
        Break = {
            $null = New-Item "$box\open" -ItemType Directory -Force
            Copy-Item "$env:SystemRoot\System32\svchost.exe" "$box\open\svc.exe"
            icacls "$box\open\svc.exe" /grant '*S-1-5-32-545:(M)' | Out-Null
            $null = New-Service RampartTest2 -BinaryPathName "`"$box\open\svc.exe`"" -StartupType Disabled
        }
        Finding = 'RampartTest2'; Replace = @{ 'FILE' = "$box\open\svc.exe" }
    }
    'SYS-003' = @{
        Break = {
            $null = New-Item "$box\my tools" -ItemType Directory -Force
            Copy-Item "$env:SystemRoot\System32\svchost.exe" "$box\my tools\svc.exe"
            icacls $box /grant '*S-1-5-32-545:(W)' | Out-Null
            $null = New-Service RampartTest3 -BinaryPathName "$box\my tools\svc.exe" -StartupType Disabled
        }
        Replace = @{ 'NAME' = 'RampartTest3'; 'FULL PATH' = "$box\my tools\svc.exe" }
    }
    'SYS-004' = @{
        Break = {
            $null = New-Item "$box\path" -ItemType Directory -Force
            icacls "$box\path" /grant '*S-1-5-11:(M)' | Out-Null
            # The runner's own path has some twenty open folders; those are not ours to repair.
            [Environment]::SetEnvironmentVariable('Path', "$env:SystemRoot\System32;$env:SystemRoot;$box\path", 'Machine')
        }
        Replace = @{ 'FOLDER' = "$box\path" }
    }
    'SYS-007' = @{ Break = { Set-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' NoAutoUpdate 1 }; Finding = 'NoAutoUpdate' }
    'SYS-008' = @{ Break = { Set-Value 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' NoDriveTypeAutoRun 145 } }
}

$checks = @(Get-Checks)
function Look([string] $Id) { Invoke-Checks @($checks | Where-Object { $_.Id -eq $Id }) }
function Test-Wrong($Result, $Case) {
    # Some findings of the runner itself may remain; then the one made here must be gone.
    if ($Case.Finding) { $Result.State -eq 'fail' -and $Result.Evidence.Contains($Case.Finding) } else { $Result.State -ne 'pass' }
}

Write-Host "PowerShell $($PSVersionTable.PSVersion), $((Get-SystemInfo).Name)`n"
$bad = 0; $done = 0; $left = @()
foreach ($id in $cases.Keys) {
    $case = $cases[$id]
    try {
        $before = Look $id
        if ($id -like 'DEF-*' -and $before.State -in 'n/a', 'unknown' -or $id -eq 'DEF-001' -and -not (Get-ActiveDefender)) { $left += "$id (Defender is not active on this runner)"; continue }
        & $case.Break
        if ($case.Wait) { Start-Sleep 8 }
        $broken = Look $id
        if ($broken.State -ne 'fail') { throw "not noticed: $($broken.State), $($broken.Evidence)" }
        if ($case.Finding -and -not (Test-Wrong $broken $case)) { throw "found something else: $($broken.Evidence)" }

        $fix = $broken.Fix -join "`n"
        if ($case.Replace) { foreach ($k in $case.Replace.Keys) { $fix = $fix.Replace($k, $case.Replace[$k]) } }
        if ($case.Each) { $fix = $fix.Replace("'PATH'", "'$($case.Each[0])'").Replace("'EXTENSION'", "'$($case.Each[1])'") }
        # A fix may change its own value only. A neighbour is put into every registry key it
        # touches and has to be there afterwards.
        $keys = @([regex]::Matches($fix, '(HKLM|HKCU):?(\\[^"'']+)') | ForEach-Object { "$($_.Groups[1].Value):$($_.Groups[2].Value)" } | Sort-Object -Unique)
        foreach ($k in $keys) { Set-Value $k RampartNeighbour 7 }
        $null = & ([scriptblock]::Create($fix))
        foreach ($k in $keys) {
            if ((Get-ItemProperty $k).RampartNeighbour -ne 7) { throw "the suggested fix deleted other values in $k" }
            Remove-Value $k RampartNeighbour
        }
        if ($case.Wait) { Start-Sleep 8 }
        $fixed = Look $id
        if (Test-Wrong $fixed $case) { throw "the suggested fix did not help: $($fixed.State), $($fixed.Evidence)" }
        $done++
        Write-Host ("ok    {0,-9} {1} -> {2} -> {3}" -f $id, $before.State, $broken.Evidence, $fixed.Evidence)
    }
    catch { $bad++; Write-Host "FAIL  $id $($_.Exception.Message)" -ForegroundColor Red }
}
$left += @($checks | Where-Object { -not $cases.Contains($_.Id) } | ForEach-Object Id)
Write-Host "`n$done of $($checks.Count) checks proven, $bad failed. Not tried here: $($left -join ', ')"
exit [int] ($bad -gt 0)
