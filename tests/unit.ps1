# Tests of the checks and reports with invented computers. Run on any system:
#   pwsh tests/unit.ps1
$ErrorActionPreference = 'Stop'
$script = Join-Path (Split-Path $PSScriptRoot) 'Rampart.ps1'
. $script
$script:passed = 0; $script:failed = 0

function Test([string] $Name, [scriptblock] $Body) {
    Reset-Computer
    try { & $Body; $script:passed++; Write-Host "ok    $Name" }
    catch { $script:failed++; Write-Host "FAIL  $Name`n      $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" -ForegroundColor Red }
}
function Same($Expected, $Actual, [string] $About = 'value') { if ("$Expected" -cne "$Actual") { throw "${About}: expected '$Expected', got '$Actual'" } }
function Yes($Condition, [string] $About) { if (-not $Condition) { throw $About } }

# ---- an invented, well set up computer; each test changes something
function Reset-Computer {
    $script:pc = @{
        Reg = @{
            'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMulticast' = 0
            'SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections' = 0
            'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp|UserAuthentication' = 1
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableLUA' = 1
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ConsentPromptBehaviorAdmin' = 5
            'SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL' = 2
            'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging' = 1
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoDriveTypeAutoRun' = 255
        }
        Client = $true; Sources = @('LocalSubnet'); Lockout = 10; MinLength = 12; Audit = 3; LogSize = 192MB
        Firewall = @('Domain', 'Private', 'Public' | ForEach-Object { [pscustomobject]@{ Name = $_; On = $true } })
        Server = [pscustomobject]@{ EnableSMB1Protocol = $false; RequireSecuritySignature = $true }
        SmbClient = [pscustomobject]@{ EnableInsecureGuestLogons = $false }
        Accounts = @(
            [pscustomobject]@{ Name = 'Yönetici'; Enabled = $false; PasswordRequired = $true; Sid = 'S-1-5-21-1-2-3-500'; Online = $false; PasswordLastSet = [datetime] '2025-03-01' }
            [pscustomobject]@{ Name = 'Konuk'; Enabled = $false; PasswordRequired = $false; Sid = 'S-1-5-21-1-2-3-501'; Online = $false; PasswordLastSet = [datetime] '2025-03-01' }
            [pscustomobject]@{ Name = 'ayse'; Enabled = $true; PasswordRequired = $true; Sid = 'S-1-5-21-1-2-3-1001'; Online = $false; PasswordLastSet = [datetime] '2025-03-01' }
        )
        Defender = [pscustomobject]@{ AntivirusEnabled = $true; RealTimeProtectionEnabled = $true; AntivirusSignatureAge = 1; IsTamperProtected = $true }
        Settings = [pscustomobject]@{ ExclusionPath = $null; ExclusionExtension = $null }
        OtherAntivirus = @()
        Services = @([pscustomobject]@{ Name = 'Good'; PathName = '"C:\Program Files\Good\a.exe" -k'; StartName = 'LocalSystem' })
        Writable = @{}; Folders = @('C:\', 'C:\Program Files', 'C:\Program Files\Good', 'C:\Windows'); Path = 'C:\Windows'
        BitLocker = 'On'; SecureBoot = $true; LastUpdate = (Get-Date).ToUniversalTime().AddDays(-3)
    }
}
function Get-Reg([string] $Path, [string] $Name, [string] $Hive) { $script:pc.Reg["$Path|$Name"] }
function Get-SystemInfo { [pscustomobject]@{ Name = 'Windows'; Build = 26100; Client = $script:pc.Client } }
function Get-FirewallState { $script:pc.Firewall }
function Get-SmbServer { $script:pc.Server }
function Get-SmbClient { $script:pc.SmbClient }
function Get-Accounts { $script:pc.Accounts }
function Get-Defender { if ($script:pc.Defender) { $script:pc.Defender } elseif ($script:pc.DefenderDenied) { throw 'Access denied' } else { Get-CommandThatDoesNotExist } }
function Get-DefenderSettings { $script:pc.Settings }
function Get-OtherAntivirus { $script:pc.OtherAntivirus }
function Get-Services { $script:pc.Services }
function Get-SecurityLogSize { $script:pc.LogSize }
function Get-SystemDriveProtection { $script:pc.BitLocker }
function Get-SecureBoot { if ($script:pc.SecureBoot -is [Exception]) { throw $script:pc.SecureBoot } $script:pc.SecureBoot }
function Get-LastUpdate { $script:pc.LastUpdate }
function Get-MachinePath { $script:pc.Path }
function Test-Folder([string] $Path) { $script:pc.Folders -contains $Path }
function Get-RemoteDesktopSources { $script:pc.Sources }
function Get-WritableBy([string] $Path) { if ($script:pc.Writable[$Path] -eq 'denied') { throw 'Access is denied' } $script:pc.Writable[$Path] }
function Get-MinimumPasswordLength { $script:pc.MinLength }
function Get-LockoutThreshold { $script:pc.Lockout }
function Get-AuditSetting { $script:pc.Audit }

function Look([string] $Id) { $r = @(Invoke-Checks @(Select-Checks (Get-Checks) $Id)); Same 1 $r.Count 'results'; $r[0] }
function Expect([string] $Id, [string] $State, [string] $Evidence = '') {
    $r = Look $Id
    Same $State $r.State "$Id ($($r.Evidence))"
    if ($Evidence) { Yes ($r.Evidence -like "*$Evidence*") "$Id evidence: $($r.Evidence)" }
}
function Reg([string] $Key, $Value) { if ($null -eq $Value) { $script:pc.Reg.Remove($Key) } else { $script:pc.Reg[$Key] = $Value } }

# ---- tests
Test 'a well set up computer passes everything' {
    $r = @(Invoke-Checks (Get-Checks))
    Same '' (@($r | Where-Object State -ne 'pass' | ForEach-Object { "$($_.Id) $($_.State) $($_.Evidence)" }) -join '; ')
    Same 100 (Get-Score $r)
}
Test 'every check is complete and has its own id' {
    $c = @(Get-Checks)
    Same $c.Count @($c.Id | Sort-Object -Unique).Count
    foreach ($x in $c) { Yes ($x.Id -match '^[A-Z]+-\d{3}$' -and $x.Severity -in 'high', 'medium', 'low' -and $x.Title -and $x.Why -and $x.Fix) $x.Id }
}
Test 'a check that breaks is not a pass' {
    $r = Invoke-Checks @(@{ Id = 'X-001'; Severity = 'high'; Title = 't'; Why = 'w'; Fix = 'f'; Check = { throw 'Access is denied' } })
    Same 'unknown' $r.State; Yes ($r.Evidence -like '*Access is denied*') $r.Evidence
    $r = Invoke-Checks @(@{ Id = 'X-001'; Severity = 'high'; Title = 't'; Why = 'w'; Fix = 'f'; Check = { } })
    Same 'unknown' $r.State 'no answer'
    Same '' (Get-Score @($r)) 'no score out of nothing'
}
Test 'a value that is not set counts as what Windows does then' {
    Reg 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMulticast' $null; Expect 'NET-005' 'fail' 'not set'
    Reg 'SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL' $null; Expect 'CRED-002' 'fail' 'not set'
    Expect 'CRED-001' 'pass' 'not set'
    Expect 'CRED-003' 'pass' 'not set'
    Expect 'SYS-001' 'pass' 'not set'
}
Test 'no answer from Windows is neither good nor bad news' {
    # Found by the first run on a real Windows 11: without administrator rights the
    # BitLocker command returned nothing, and nothing was reported as "off".
    $script:pc.BitLocker = ''; Expect 'SYS-005' 'unknown'
    $script:pc.Firewall = @(); Expect 'NET-001' 'unknown'
    $script:pc.Server = $null; Expect 'NET-002' 'unknown'; Expect 'NET-003' 'unknown'
    $script:pc.SmbClient = $null; Expect 'NET-004' 'unknown'
    $script:pc.Accounts = @(); Expect 'ACC-002' 'unknown'
    $script:pc.Services = @(); Expect 'SYS-002' 'unknown'; Expect 'SYS-003' 'unknown'
}
Test 'one firewall profile off is enough' { $script:pc.Firewall[2].On = $false; Expect 'NET-001' 'fail' 'Public' }
Test 'file sharing settings' {
    $script:pc.Server.EnableSMB1Protocol = $true; Expect 'NET-002' 'fail'
    $script:pc.Server.RequireSecuritySignature = $false; Expect 'NET-003' 'fail'
    $script:pc.SmbClient.EnableInsecureGuestLogons = $true; Expect 'NET-004' 'fail'
}
Test 'Remote Desktop checks do not apply when it is off' {
    Reg 'SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections' 1
    Expect 'RDP-001' 'n/a'; Expect 'RDP-002' 'n/a'
    Reg 'SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections' $null; Expect 'RDP-001' 'n/a'
}
Test 'Group Policy wins over the local setting' {
    Reg 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|UserAuthentication' 0; Expect 'RDP-001' 'fail' 'Policies'
    Reg 'SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections' 1
    Reg 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fDenyTSConnections' 0; Expect 'RDP-001' 'fail'
}
Test 'Remote Desktop open to everyone' {
    $script:pc.Sources = @('Any', 'LocalSubnet'); Expect 'RDP-002' 'fail'
    $script:pc.Sources = @(); Expect 'RDP-002' 'pass' 'none of the built-in'
}
Test 'accounts are recognised by number, not by their translated names' {
    $script:pc.Accounts[0].Enabled = $true; Expect 'ACC-003' 'fail' 'Yönetici'
    $script:pc.Accounts[1].Enabled = $true; Expect 'ACC-001' 'fail' 'Konuk'
}
Test 'only active accounts need a password' {
    Expect 'ACC-002' 'pass'
    $script:pc.Accounts[2].PasswordRequired = $false; Expect 'ACC-002' 'fail' 'ayse (has one since 2025-03-01)'
    $script:pc.Accounts[2].PasswordLastSet = $null; Expect 'ACC-002' 'fail' 'ayse (never had one)'
    $script:pc.Accounts[2].Online = $true; Expect 'ACC-002' 'pass' 'Microsoft account'
}
Test 'password rules' {
    foreach ($case in @(0, 'fail'), @(11, 'fail'), @(10, 'pass'), @(3, 'pass')) { $script:pc.Lockout = $case[0]; Expect 'ACC-004' $case[1] }
    foreach ($case in @(0, 'fail'), @(7, 'fail'), @(8, 'pass')) { $script:pc.MinLength = $case[0]; Expect 'ACC-005' $case[1] }
}
Test 'UAC off or silent' {
    Reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ConsentPromptBehaviorAdmin' 0; Expect 'ACC-006' 'fail' 'without asking'
    Reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableLUA' 0; Expect 'ACC-006' 'fail' 'UAC is off'
}
Test 'a stored password is reported and never shown' {
    Reg 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|DefaultPassword' 'Gizli-123'
    Reg 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|DefaultUserName' 'kiosk'
    Expect 'ACC-007' 'fail' 'kiosk'
    Yes (-not ((Look 'ACC-007' | ConvertTo-Json) -match 'Gizli')) 'the password is in the report'
}
Test 'readable credentials' {
    Reg 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential' 1; Expect 'CRED-001' 'fail'
    foreach ($case in @(0, 'fail'), @(2, 'fail'), @(3, 'pass'), @(5, 'pass')) { Reg 'SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel' $case[0]; Expect 'CRED-003' $case[1] }
}
Test 'antivirus: off, foreign or missing are three answers' {
    $script:pc.Defender.RealTimeProtectionEnabled = $false; Expect 'DEF-001' 'fail' 'off'
    $script:pc.Defender = $null; Expect 'DEF-001' 'fail' 'no active antivirus'
    Expect 'DEF-002' 'n/a'; Expect 'DEF-003' 'n/a'; Expect 'DEF-004' 'n/a'
    $script:pc.DefenderDenied = $true
    foreach ($id in 'DEF-001', 'DEF-002', 'DEF-003', 'DEF-004') { Expect $id 'unknown' 'Access denied' }
    $script:pc.OtherAntivirus = 'Falcon'; Expect 'DEF-001' 'unknown' 'Falcon'; Expect 'DEF-002' 'n/a'
}
Test 'antivirus age, including "never"' {
    foreach ($case in @(7, 'pass'), @(8, 'fail'), @(65535, 'fail'), @(4294967295, 'fail')) { $script:pc.Defender.AntivirusSignatureAge = $case[0]; Expect 'DEF-002' $case[1] }
    Expect 'DEF-002' 'fail' 'never'
}
Test 'broad exclusions are told from narrow ones' {
    foreach ($broad in 'C:\', 'd:', 'C:\*', '*', 'C:\Users', 'C:\Users\', 'C:\Windows\Temp', '%TEMP%', 'C:\Users\ayse\Downloads', 'C:\Users\ayse\AppData\*') {
        $script:pc.Settings.ExclusionPath = @($broad); Expect 'DEF-004' 'fail' $broad.Replace('*', '')
    }
    foreach ($narrow in 'C:\Program Files\SQL\data', 'C:\Users\ayse\repo', 'C:\Windows\System32\x.exe', 'D:\VMs') { $script:pc.Settings.ExclusionPath = @($narrow); Expect 'DEF-004' 'pass' }
    $script:pc.Settings.ExclusionPath = $null
    $script:pc.Settings.ExclusionExtension = @('exe'); Expect 'DEF-004' 'fail' '.exe'
    $script:pc.Settings.ExclusionExtension = @('vhdx'); Expect 'DEF-004' 'pass'
    $script:pc.Settings.ExclusionPath = @('N/A: Must be an administrator to view exclusions'); Expect 'DEF-004' 'unknown'
}
Test 'logging' {
    $script:pc.Audit = 4; Expect 'LOG-002' 'fail'; Expect 'LOG-003' 'fail'
    $script:pc.Audit = 1; Expect 'LOG-002' 'pass'; Expect 'LOG-003' 'fail'
    $script:pc.LogSize = 20MB; Expect 'LOG-004' 'fail' '20 MB'
}
Test 'a replaceable service program' {
    $script:pc.Writable['C:\Program Files\Good\a.exe'] = 'Users'; Expect 'SYS-002' 'fail' 'Good: C:\Program Files\Good\a.exe (Users)'
    $script:pc.Writable['C:\Program Files\Good\a.exe'] = 'denied'; Expect 'SYS-002' 'unknown'
}
Test 'the program is found in every kind of service command line' {
    foreach ($case in @('"C:\A B\c.exe" /x "y"', 'C:\A B\c.exe'), @('C:\A B\c.exe /x', 'C:\A B\c.exe'), @('C:\a\b.exe -k n', 'C:\a\b.exe'),
        @('\??\C:\a\b.exe', 'C:\a\b.exe'), @('C:\a.exe.old\b.exe x', 'C:\a.exe.old\b.exe'), @('C:\a\tool', 'C:\a\tool')) { Same $case[1] (Get-ProgramPath $case[0]) $case[0] }
}
Test 'unquoted service paths count only where users can write' {
    Same 'C:\My.exe C:\My Tools\a.exe' ((Get-UnquotedCandidates 'C:\My Tools\a b.exe -run now') -join ' ')
    Same 0 @(Get-UnquotedCandidates '"C:\My Tools\a b.exe"').Count 'quoted'
    Same 0 @(Get-UnquotedCandidates 'C:\Windows\svchost.exe -k a b').Count 'spaces in arguments only'
    $script:pc.Services = @([pscustomobject]@{ Name = 'Old'; PathName = 'C:\My Tools\a b.exe' })
    $script:pc.Folders = 'C:\', 'C:\My Tools'
    Expect 'SYS-003' 'pass' '1 unquoted path(s), none'
    $script:pc.Writable['C:\My Tools'] = 'Users'; Expect 'SYS-003' 'fail' 'Old: C:\My Tools\a.exe could be created'
}
Test 'the parent folder of a path' { Same 'C:\' (Get-ParentFolder 'C:\My.exe'); Same 'C:\a b' (Get-ParentFolder 'C:\a b\c.exe') }
Test 'a search path folder open to users' {
    $script:pc.Path = 'C:\Windows;C:\Tools;"C:\Tools";C:\Gone;'; $script:pc.Folders += 'C:\Tools'
    Expect 'SYS-004' 'pass'
    $script:pc.Writable['C:\Tools'] = 'Authenticated Users'; Expect 'SYS-004' 'fail' 'C:\Tools (Authenticated Users)'
}
Test 'disk encryption and secure start' {
    $script:pc.BitLocker = 'Off'; Expect 'SYS-005' 'fail'
    $script:pc.Client = $false; Expect 'SYS-005' 'n/a'
    $script:pc.SecureBoot = $false; Expect 'SYS-006' 'fail'
    $script:pc.SecureBoot = [PlatformNotSupportedException]::new('x'); Expect 'SYS-006' 'fail' 'BIOS'
    $script:pc.SecureBoot = [UnauthorizedAccessException]::new('Access was denied.'); Expect 'SYS-006' 'unknown'
}
Test 'updates' {
    $script:pc.LastUpdate = (Get-Date).ToUniversalTime().AddDays(-60); Expect 'SYS-007' 'fail' '60 days ago'
    $script:pc.LastUpdate = $null; Expect 'SYS-007' 'unknown'
    $script:pc.LastUpdate = [datetime] '1601-01-01'; Expect 'SYS-007' 'unknown' 'does not say'
    Reg 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU|NoAutoUpdate' 1; Expect 'SYS-007' 'fail' 'policy'
}
Test 'choosing checks' {
    Same 2 @(Select-Checks (Get-Checks) 'RDP').Count
    Same 3 @(Select-Checks (Get-Checks) @('RDP, net-001')).Count
    foreach ($bad in 'XYZ', '*', 'ACC-0') { $e = $null; try { $null = Select-Checks (Get-Checks) $bad } catch { $e = $_ }; Yes $e "'$bad' was accepted" }
}
Test 'the score weighs severity and ignores what was not checked' {
    $r = 'high', 'low', 'medium', 'high' | ForEach-Object { [pscustomobject]@{ Severity = $_; State = 'pass' } }
    $r[0].State = 'fail'; $r[2].State = 'n/a'; $r[3].State = 'unknown'
    Same 16 (Get-Score $r)   # 2 of 12 points
}

function Get-Sample {
    $script:pc.Accounts += [pscustomobject]@{ Name = "x<script>alert(1)</script>$([char]27)[2J`nRemove-Item C:\ -Recurse"; Enabled = $true; PasswordRequired = $false; Sid = 'S-1-5-21-1-2-3-1002'; Online = $false; PasswordLastSet = [datetime] '2025-03-01' }
    $script:pc.LogSize = 20MB
    $r = @(Invoke-Checks (Get-Checks))
    @{ Results = $r; Report = [pscustomobject]@{ Computer = 'PC'; System = 'Windows'; Time = 'now'; Administrator = $true; Score = 50; Results = $r } }
}
Test 'every line of the fix script is a comment' {
    $s = Get-Sample
    $text = (Get-FixScript $s.Results) -join "`n"
    Yes ($text -match 'wevtutil') 'contains the fixes'
    foreach ($line in $text -split '\r?\n') { Yes ($line -eq '' -or $line.StartsWith('#')) "not a comment: $line" }
}
Test 'hostile names stay text in the HTML report' {
    $s = Get-Sample
    $html = Get-HtmlReport $s.Results $s.Report
    Yes ($html -notmatch '<script' -and $html -match '&lt;script&gt;') 'escaped'
    Yes ($html -notmatch "$([char]27)") 'no control characters'
    $null = [xml] ($html -replace '(?s)^.*?<body>', '<body>' -replace '</html>\s*$', '' -replace '<br>', '<br/>' -replace "<details class='(\w*)' open>", "<details class='`$1'>")
}
Test 'every fix is valid PowerShell' {
    foreach ($c in Get-Checks) {
        $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseInput(($c.Fix -join "`n"), [ref] $null, [ref] $errors)
        Same 0 @($errors).Count "$($c.Id): $($errors | Select-Object -First 1)"
        Yes (($c.Fix -join ' ') -notmatch 'New-Item') "$($c.Id): New-Item -Force empties an existing key"
    }
}
Test 'Rampart calls nothing that could change the computer' {
    # Read-only is a promise, so it is checked in the code itself: every command
    # that appears outside the texts of the fixes has to be on this list.
    $ast = [Management.Automation.Language.Parser]::ParseFile($script, [ref] $null, [ref] $null)
    $own = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true).Name
    $harmless = 'Where-Object', 'ForEach-Object', 'Select-Object', 'Sort-Object', 'New-Object', 'Add-Type', 'Test-Path', 'Get-Date', 'Join-Path', 'Write-Host', 'ConvertTo-Json',
    'Get-CimInstance', 'Get-Acl', 'Get-WinEvent', 'Get-LocalUser', 'Get-MpComputerStatus', 'Get-MpPreference', 'Get-BitLockerVolume', 'Confirm-SecureBootUEFI',
    'Get-NetFirewallProfile', 'Get-NetFirewallRule', 'Get-NetFirewallAddressFilter', 'Get-SmbServerConfiguration', 'Get-SmbClientConfiguration'
    $used = $ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique
    Yes ($used.Count -gt 30) 'commands found'
    Same '' (($used | Where-Object { $_ -notin $harmless -and $_ -notin $own }) -join ', ') 'unexpected commands'
    # Commands from modules must stop at an error instead of returning nothing.
    $loose = $ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) |
        Where-Object { $_.GetCommandName() -match '^(Get|Confirm)-' -and $_.GetCommandName() -notin $own -and $_.GetCommandName() -ne 'Get-Date' -and $_.Extent.Text -notmatch '-ErrorAction Stop' }
    Same '' (($loose | ForEach-Object { $_.Extent.Text }) -join ', ') 'commands without -ErrorAction Stop'
    # Commands called through a variable have no name; only the checks themselves are.
    $unnamed = @($ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { -not $_.GetCommandName() } | ForEach-Object { $_.Extent.Text })
    Same '& $c.Check' ($unnamed -join ', ')
    # Methods that write: only the three report files, and error messages to the console.
    $writes = @($ast.FindAll({ $args[0] -is [Management.Automation.Language.InvokeMemberExpressionAst] }, $true) | ForEach-Object { "$($_.Member)" } | Where-Object { $_ -match '^(Write|Set|Create|Delete|Remove|Save|Append|Copy|Move)' } | Sort-Object -Unique)
    Same 'CreateDirectory, WriteAllText, WriteLine' ($writes -join ', ')
}

Write-Host "`n$script:passed passed, $script:failed failed"
exit [int] ($script:failed -gt 0)
