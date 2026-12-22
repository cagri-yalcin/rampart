#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only security audit of a Windows computer.
.DESCRIPTION
    Checks settings that attackers rely on, shows the value behind every result,
    says why it matters and how to change it. Rampart itself changes nothing.
.PARAMETER Out
    Folder for report.html, report.json and fixes.ps1 (every command commented out).
.PARAMETER Only
    Run some checks only: ids or the start of ids, for example NET or ACC-001,RDP.
.PARAMETER FailUnder
    Exit with code 1 if the score is below this number.
.PARAMETER All
    Also list the checks that passed or do not apply.
.PARAMETER List
    List the checks and stop.
.EXAMPLE
    .\Rampart.ps1 -Out report
.LINK
    https://github.com/cagri-yalcin/rampart
#>
[CmdletBinding()]
param(
    [string] $Out,
    [string[]] $Only,
    [ValidateRange(0, 100)] [int] $FailUnder = 0,
    [switch] $All,
    [switch] $List
)

$RampartVersion = '0.1.1'
$Policies = 'SOFTWARE\Policies\Microsoft'
$Lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
$Uac = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'

# ---------------------------------------------------------------- results

function New-Outcome([string] $State, [string] $Evidence) { [pscustomobject]@{ State = $State; Evidence = $Evidence } }
function Pass([string] $Evidence) { New-Outcome 'pass' $Evidence }
function Fail([string] $Evidence) { New-Outcome 'fail' $Evidence }
function Unknown([string] $Evidence) { New-Outcome 'unknown' $Evidence }
function NotApplicable([string] $Evidence) { New-Outcome 'n/a' $Evidence }

# ---------------------------------------------------------------- reading the system
# Everything Rampart knows about the computer comes through these functions.
# The tests replace them, which is how the checks run on Linux too.

function Get-Reg([string] $Path, [string] $Name, [string] $Hive = 'LocalMachine') {
    # Returns $null when the value does not exist and throws when it may not be read,
    # so that "not set" and "not allowed to look" never end up as the same answer.
    # The 64-bit view is named, or a 32-bit PowerShell would read other keys.
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive] $Hive, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey($Path)
        if ($null -eq $key) { return $null }
        try { return $key.GetValue($Name) } finally { $key.Dispose() }
    }
    finally { $base.Dispose() }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Commands that live in modules do not see this script's $ErrorActionPreference. Without
# -ErrorAction Stop, "access denied" only prints an error and returns nothing, and nothing
# looks like "off" or like "no problem found". The tests insist on it for every command.

function Get-SystemInfo {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    [pscustomobject]@{ Name = $os.Caption.Trim(); Build = [int] $os.BuildNumber; Client = $os.ProductType -eq 1; DomainController = $os.ProductType -eq 2 }
}

function Get-FirewallState { Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Select-Object Name, @{ n = 'On'; e = { "$($_.Enabled)" -eq 'True' } } }
function Get-SmbServer { Get-SmbServerConfiguration -ErrorAction Stop }
function Get-SmbClient { Get-SmbClientConfiguration -ErrorAction Stop }
function Get-Accounts { Get-LocalUser -ErrorAction Stop | Select-Object Name, Enabled, PasswordRequired, PasswordLastSet, @{ n = 'Sid'; e = { $_.SID.Value } }, @{ n = 'Online'; e = { "$($_.PrincipalSource)" -eq 'MicrosoftAccount' } } }
function Get-Defender { Get-MpComputerStatus -ErrorAction Stop }
function Get-DefenderSettings { Get-MpPreference -ErrorAction Stop }
function Get-OtherAntivirus {
    # Security Center exists on Windows 10 and 11 only; elsewhere there is nothing to ask.
    try { $all = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop } catch { return }
    $all | Where-Object { $_.displayName -notmatch 'Defender' } | ForEach-Object displayName
}
function Get-Services { Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name, PathName, StartName }
function Get-SecurityLogSize { (Get-WinEvent -ListLog Security -ErrorAction Stop).MaximumSizeInBytes }
function Get-SystemDriveProtection { "$((Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus)" }
function Get-SecureBoot { Confirm-SecureBootUEFI -ErrorAction Stop }
function Get-LastUpdate { (New-Object -ComObject Microsoft.Update.AutoUpdate -ErrorAction Stop).Results.LastInstallationSuccessDate }
function Get-MachinePath { [Environment]::GetEnvironmentVariable('Path', 'Machine') }
function Test-Folder([string] $Path) { Test-Path -LiteralPath $Path -PathType Container }

function Get-RemoteDesktopSources {
    # The built-in "Remote Desktop" rules, by their language-independent group name.
    try { $rules = Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -PolicyStore ActiveStore -ErrorAction Stop }
    catch { if ("$($_.CategoryInfo.Category)" -eq 'ObjectNotFound') { return }; throw }
    $rules | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Direction)" -eq 'Inbound' -and "$($_.Action)" -eq 'Allow' } |
        ForEach-Object { ($_ | Get-NetFirewallAddressFilter -ErrorAction Stop).RemoteAddress }
}

function Get-WritableBy([string] $Path) {
    # Which ordinary accounts may change this file, or add files to this folder?
    # Compared by SID: "Users" is called "Benutzer" or "Kullanıcılar" elsewhere.
    $ordinary = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-32-545' = 'Users'; 'S-1-5-4' = 'Interactive' }
    # Write data or create files, change permissions, take ownership, generic write, generic all.
    $changes = 0x2 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
    # 0x4 is "append" on a file, but only "create folders" on a folder. Users may do
    # that in C:\ on every Windows, and nobody can plant a program with it.
    if (-not (Test-Folder $Path)) { $changes = $changes -bor 0x4 }
    $allowed = @{}; $denied = @{}
    foreach ($rule in (Get-Acl -LiteralPath $Path -ErrorAction Stop).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        if (-not $ordinary.ContainsKey($sid)) { continue }
        if ("$($rule.PropagationFlags)" -match 'InheritOnly') { continue }   # about children, not this object
        $rights = [int] $rule.FileSystemRights -band $changes
        if ("$($rule.AccessControlType)" -eq 'Deny') { $denied[$sid] = $denied[$sid] -bor $rights } else { $allowed[$sid] = $allowed[$sid] -bor $rights }
    }
    foreach ($sid in $allowed.Keys) { if ($allowed[$sid] -band -bnot [int] $denied[$sid]) { $ordinary[$sid] } }
}

function Initialize-Native {
    if ('Rampart.Native' -as [type]) { return }
    Add-Type -Namespace Rampart -Name Native -MemberDefinition @'
        [StructLayout(LayoutKind.Sequential)] public struct Modals0 { public uint MinLength, MaxAge, MinAge, ForceLogoff, History; }
        [StructLayout(LayoutKind.Sequential)] public struct Modals3 { public uint Duration, Window, Threshold; }
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern int NetUserModalsGet(string server, int level, out IntPtr buffer);
        [DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr buffer);
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.U1)]
        static extern bool AuditQuerySystemPolicy(Guid[] sub, uint count, out IntPtr policy);
        [DllImport("advapi32.dll")] static extern void AuditFree(IntPtr buffer);

        static T Modals<T>(int level) {
            IntPtr p; int error = NetUserModalsGet(null, level, out p);
            if (error != 0) throw new System.ComponentModel.Win32Exception(error);
            try { return (T)Marshal.PtrToStructure(p, typeof(T)); } finally { NetApiBufferFree(p); }
        }
        public static uint MinimumPasswordLength() { return Modals<Modals0>(0).MinLength; }
        public static uint LockoutThreshold() { return Modals<Modals3>(3).Threshold; }
        public static uint AuditSetting(string subcategory) {
            IntPtr p;
            if (!AuditQuerySystemPolicy(new Guid[] { new Guid(subcategory) }, 1, out p)) throw new System.ComponentModel.Win32Exception();
            // AUDIT_POLICY_INFORMATION: subcategory (16 bytes), flags (4), category (16)
            try { return (uint)Marshal.ReadInt32(p, 16); } finally { AuditFree(p); }
        }
'@
}
# "net accounts" and "auditpol" print translated text; these calls return numbers.
function Get-MinimumPasswordLength { Initialize-Native; [int] [Rampart.Native]::MinimumPasswordLength() }
function Get-LockoutThreshold { Initialize-Native; [int] [Rampart.Native]::LockoutThreshold() }
function Get-AuditSetting([string] $Subcategory) { Initialize-Native; [int] [Rampart.Native]::AuditSetting($Subcategory) }

# ---------------------------------------------------------------- helpers for checks

function Test-Setting($Object, [string] $Name) {
    # True or false, and an error instead of a guess when there is no answer.
    if ($null -eq $Object -or $null -eq $Object.$Name) { throw "Windows gave no value for $Name" }
    [bool] $Object.$Name
}

function Format-Value($Value) { if ($null -eq $Value) { 'not set' } else { "$Value" } }

function Get-PolicyOr([string] $PolicyPath, [string] $Path, [string] $Name) {
    # Group Policy wins over the local setting when both exist.
    $value = Get-Reg $PolicyPath $Name
    if ($null -ne $value) { return [pscustomobject]@{ Value = $value; Source = "HKLM\$PolicyPath" } }
    [pscustomobject]@{ Value = (Get-Reg $Path $Name); Source = "HKLM\$Path" }
}

function Get-ActiveDefender {
    # Nothing when another antivirus is in charge or Defender is not installed. Not being
    # allowed to ask is neither, so that error goes on to the caller.
    try { $s = Get-Defender }
    catch {
        if ($_.FullyQualifiedErrorId -eq 'CommandNotFoundException' -or @(Get-OtherAntivirus)) { return }
        throw
    }
    if ($s -and $s.AntivirusEnabled) { $s }
}

function Get-RemoteDesktop {
    $terminal = 'SYSTEM\CurrentControlSet\Control\Terminal Server'
    Get-PolicyOr 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' $terminal 'fDenyTSConnections'
}

function Get-ProgramPath([string] $CommandLine) {
    # The program in a service's command line; $null if it cannot be told.
    $line = [Environment]::ExpandEnvironmentVariables($CommandLine).Trim() -replace '^\\\?\?\\', ''
    if ($line -match '^"([^"]+)"') { return $Matches[1] }
    if ($line -match '^(.+?\.(?:exe|com|bat|cmd))(?:\s|$)') { return $Matches[1] }
    if ($line -match '^(\S+)$') { return $line }
    $null
}

function Get-UnquotedCandidates([string] $CommandLine) {
    # For  C:\My Tools\a b.exe  Windows also tries  C:\My.exe  and  C:\My Tools\a.exe
    $line = [Environment]::ExpandEnvironmentVariables($CommandLine).Trim()
    if ($line.StartsWith('"')) { return }
    $program = Get-ProgramPath $line
    if (-not $program -or $program -notmatch '\s') { return }
    for ($i = $program.IndexOf(' '); $i -ge 0; $i = $program.IndexOf(' ', $i + 1)) { $program.Substring(0, $i) + '.exe' }
}

function Get-ParentFolder([string] $Path) {
    # Split-Path uses the separator of the system it runs on; service paths are always Windows paths.
    $i = $Path.LastIndexOf('\')
    if ($i -le 2) { $Path.Substring(0, 3) } else { $Path.Substring(0, $i) }
}

function Join-Some([object[]] $Items, [int] $Max = 5) {
    $shown = @($Items | Select-Object -First $Max) -join '; '
    if ($Items.Count -gt $Max) { "$shown; and $($Items.Count - $Max) more" } else { $shown }
}

# ---------------------------------------------------------------- the checks

function Get-Checks {
    # ---- network
    @{
        Id = 'NET-001'; Severity = 'high'; Title = 'The firewall is on for every network type'
        Why = 'Without it, every service on this computer can be reached by every computer on the same network.'
        Fix = 'Set-NetFirewallProfile -All -Enabled True'
        Check = {
            $profiles = @(Get-FirewallState)
            if ($profiles.Count -lt 3) { return Unknown "Windows described $($profiles.Count) of 3 network types" }
            $off = @($profiles | Where-Object { -not $_.On } | ForEach-Object Name)
            if ($off) { Fail "off for: $($off -join ', ')" } else { Pass 'on for domain, private and public networks' }
        }
    }
    @{
        Id = 'NET-002'; Severity = 'high'; Title = 'Old file sharing (SMB 1) is off'
        Why = 'SMB 1 is the version WannaCry spread through. Hardly anything but very old devices still needs it.'
        Fix = 'Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force'
        Check = { if (Test-Setting (Get-SmbServer) EnableSMB1Protocol) { Fail 'EnableSMB1Protocol is True' } else { Pass 'EnableSMB1Protocol is False' } }
    }
    @{
        Id = 'NET-003'; Severity = 'medium'; Title = 'File sharing requires signed messages'
        Why = 'Without signing, someone on the network can pass a login on to this computer and use it as their own (SMB relay).'
        Fix = 'Set-SmbServerConfiguration -RequireSecuritySignature $true -Force'
        Check = { if (Test-Setting (Get-SmbServer) RequireSecuritySignature) { Pass 'server side: required' } else { Fail 'server side: RequireSecuritySignature is False' } }
    }
    @{
        Id = 'NET-004'; Severity = 'medium'; Title = 'No guest logins to file servers'
        Why = 'A guest login checks neither side, so a fake server can hand out changed files.'
        Fix = 'Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force'
        Check = { if (Test-Setting (Get-SmbClient) EnableInsecureGuestLogons) { Fail 'EnableInsecureGuestLogons is True' } else { Pass 'EnableInsecureGuestLogons is False' } }
    }
    @{
        Id = 'NET-005'; Severity = 'medium'; Title = 'Name lookup by asking the neighbours (LLMNR) is off'
        Why = 'When a name is mistyped, Windows asks the whole network. Tools such as Responder answer and collect the password hash.'
        Fix = @(
            "New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Force | Out-Null"
            "Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' EnableMulticast 0 -Type DWord"
        )
        Check = {
            $v = Get-Reg "$Policies\Windows NT\DNSClient" 'EnableMulticast'
            if ($v -eq 0 -and $null -ne $v) { Pass 'EnableMulticast is 0' } else { Fail "EnableMulticast is $(Format-Value $v); Windows then uses LLMNR" }
        }
    }

    # ---- remote desktop
    @{
        Id = 'RDP-001'; Severity = 'high'; Title = 'Remote Desktop asks for the password before opening a session'
        Why = 'Without Network Level Authentication anyone who can connect reaches the login screen, where flaws such as BlueKeep were usable without a password.'
        Fix = "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' UserAuthentication 1 -Type DWord"
        Check = {
            $rdp = Get-RemoteDesktop
            if ($rdp.Value -ne 0 -or $null -eq $rdp.Value) { return NotApplicable 'Remote Desktop is off' }
            $nla = Get-PolicyOr "$Policies\Windows NT\Terminal Services" 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
            $text = "UserAuthentication is $(Format-Value $nla.Value) ($($nla.Source))"
            if ($nla.Value -eq 1) { Pass $text } else { Fail $text }
        }
    }
    @{
        Id = 'RDP-002'; Severity = 'medium'; Title = 'Remote Desktop accepts connections from chosen addresses only'
        Why = 'An open Remote Desktop port is found within hours and then guessed at without pause.'
        Fix = "Set-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -RemoteAddress LocalSubnet   # or your own addresses"
        Check = {
            $rdp = Get-RemoteDesktop
            if ($rdp.Value -ne 0 -or $null -eq $rdp.Value) { return NotApplicable 'Remote Desktop is off' }
            $from = @(Get-RemoteDesktopSources | Sort-Object -Unique)
            if (-not $from) { return Pass 'on, but none of the built-in firewall rules for it is active' }
            if ($from -contains 'Any') { Fail 'the firewall lets every address connect' } else { Pass "allowed from: $($from -join ', ')" }
        }
    }

    # ---- accounts
    @{
        Id = 'ACC-001'; Severity = 'high'; Title = 'The Guest account is off'
        Why = 'It lets people in without a password of their own.'
        Fix = "Get-LocalUser | Where-Object { `$_.SID.Value -like 'S-1-5-*-501' } | Disable-LocalUser"
        Check = {
            $guest = Get-Accounts | Where-Object { $_.Sid -like 'S-1-5-*-501' }
            if (-not $guest) { NotApplicable 'there is no Guest account' } elseif ($guest.Enabled) { Fail "'$($guest.Name)' is on" } else { Pass "'$($guest.Name)' is off" }
        }
    }
    @{
        Id = 'ACC-002'; Severity = 'high'; Title = 'Every active account must have a password'
        Why = 'Such an account may have an empty password, and nothing would complain.'
        Fix = 'net user "NAME" /passwordreq:yes   # then give the account a password'
        Check = {
            $accounts = @(Get-Accounts)
            if (-not $accounts) { return Unknown 'Windows listed no accounts' }
            $open = @($accounts | Where-Object { $_.Enabled -and -not $_.PasswordRequired })
            # For an account that signs in with Microsoft the password is kept, and required, there.
            $local = @($open | Where-Object { -not $_.Online } | ForEach-Object {
                    $set = if ($_.PasswordLastSet) { "has one since $($_.PasswordLastSet.ToString('yyyy-MM-dd'))" } else { 'never had one' }
                    "$($_.Name) ($set)"
                })
            if ($local) { Fail "allowed to have no password: $($local -join ', ')" }
            elseif ($open) { Pass "required everywhere; $(@($open | ForEach-Object Name) -join ', ') signs in with a Microsoft account" }
            else { Pass 'a password is required for all active accounts' }
        }
    }
    @{
        Id = 'ACC-003'; Severity = 'low'; Title = 'The built-in Administrator account is off'
        Why = 'Its name is known and it exists everywhere, so it is the first one tried.'
        Fix = "Get-LocalUser | Where-Object { `$_.SID.Value -like 'S-1-5-*-500' } | Disable-LocalUser   # only after another administrator works"
        Check = {
            $admin = Get-Accounts | Where-Object { $_.Sid -like 'S-1-5-*-500' }
            if (-not $admin) { NotApplicable 'not found' } elseif ($admin.Enabled) { Fail "'$($admin.Name)' is on" } else { Pass "'$($admin.Name)' is off" }
        }
    }
    @{
        Id = 'ACC-004'; Severity = 'medium'; Title = 'Accounts lock after repeated wrong passwords'
        Why = 'Otherwise passwords can be guessed for as long as it takes.'
        Fix = 'net accounts /lockoutthreshold:10'
        Check = {
            $n = Get-LockoutThreshold
            if ($n -eq 0) { Fail 'never locked' } elseif ($n -gt 10) { Fail "locked after $n attempts (10 or fewer is advised)" } else { Pass "locked after $n attempts" }
        }
    }
    @{
        Id = 'ACC-005'; Severity = 'medium'; Title = 'Passwords have at least 8 characters'
        Why = 'Shorter ones can be worked out from a stolen hash quickly.'
        Fix = 'net accounts /minpwlen:12'
        Check = { $n = Get-MinimumPasswordLength; if ($n -lt 8) { Fail "minimum length: $n" } else { Pass "minimum length: $n" } }
    }
    @{
        Id = 'ACC-006'; Severity = 'high'; Title = 'Programs ask before they get administrator rights (UAC)'
        Why = 'With this off, anything an administrator opens can change the whole system silently.'
        Fix = @(
            "Set-ItemProperty 'HKLM:\$Uac' EnableLUA 1 -Type DWord   # takes effect after a restart"
            "Set-ItemProperty 'HKLM:\$Uac' ConsentPromptBehaviorAdmin 5 -Type DWord"
        )
        Check = {
            $on = Get-Reg $Uac 'EnableLUA'; $ask = Get-Reg $Uac 'ConsentPromptBehaviorAdmin'
            if ($on -eq 0 -and $null -ne $on) { Fail 'EnableLUA is 0: UAC is off' }
            elseif ($ask -eq 0 -and $null -ne $ask) { Fail 'ConsentPromptBehaviorAdmin is 0: rights are given without asking' }
            else { Pass "EnableLUA is $(Format-Value $on), ConsentPromptBehaviorAdmin is $(Format-Value $ask)" }
        }
    }
    @{
        Id = 'ACC-007'; Severity = 'high'; Title = 'No password is stored for automatic login'
        Why = 'Every user of this computer can read that registry key.'
        Fix = @(
            "Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' DefaultPassword"
            "Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AutoAdminLogon '0'   # then change that password"
        )
        Check = {
            $key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            # The password itself never leaves this line.
            if (Get-Reg $key 'DefaultPassword') { Fail "a readable password is stored for '$(Get-Reg $key 'DefaultUserName')'" } else { Pass 'DefaultPassword is not set' }
        }
    }

    # ---- credentials in memory and on the wire
    @{
        Id = 'CRED-001'; Severity = 'high'; Title = 'Passwords are not kept readable in memory (WDigest)'
        Why = 'When this is on, Mimikatz shows the passwords of logged-in users as plain text. Attackers switch it on and wait.'
        Fix = "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' UseLogonCredential 0 -Type DWord"
        Check = {
            $v = Get-Reg 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
            if ($v -eq 1) { Fail 'UseLogonCredential is 1' } else { Pass "UseLogonCredential is $(Format-Value $v)" }
        }
    }
    @{
        Id = 'CRED-002'; Severity = 'medium'; Title = 'The process that holds logins is protected (LSA protection)'
        Why = 'Then even an administrator cannot simply read passwords and hashes out of its memory.'
        Fix = "Set-ItemProperty 'HKLM:\$Lsa' RunAsPPL 1 -Type DWord   # after a restart; old smart card or VPN modules may stop loading"
        Check = {
            $v = Get-Reg $Lsa 'RunAsPPL'
            if ($v -in 1, 2) { Pass "RunAsPPL is $v" } else { Fail "RunAsPPL is $(Format-Value $v)" }
        }
    }
    @{
        Id = 'CRED-003'; Severity = 'high'; Title = 'Outdated login methods (LM, NTLM 1) are not sent'
        Why = 'Their answers can be turned back into the password hash quickly.'
        Fix = "Set-ItemProperty 'HKLM:\$Lsa' LmCompatibilityLevel 5 -Type DWord"
        Check = {
            $v = Get-Reg $Lsa 'LmCompatibilityLevel'
            if ($null -eq $v) { Pass 'LmCompatibilityLevel is not set; Windows then uses 3 (NTLM 2 only)' }
            elseif ($v -lt 3) { Fail "LmCompatibilityLevel is $v" } else { Pass "LmCompatibilityLevel is $v" }
        }
    }

    # ---- Defender
    @{
        Id = 'DEF-001'; Severity = 'high'; Title = 'Antivirus scans files as they are opened'
        Why = 'Turning this off is one of the first things most ransomware does.'
        Fix = 'Set-MpPreference -DisableRealtimeMonitoring $false'
        Check = {
            $s = Get-ActiveDefender
            if ($s) { if ($s.RealTimeProtectionEnabled) { return Pass 'Defender real-time protection is on' } else { return Fail 'Defender real-time protection is off' } }
            $other = @(Get-OtherAntivirus)
            if ($other) { Unknown "another antivirus is registered: $($other -join ', '). Check it there." } else { Fail 'no active antivirus found' }
        }
    }
    @{
        Id = 'DEF-002'; Severity = 'medium'; Title = 'Antivirus knowledge is less than a week old'
        Why = 'New malware is recognised only after an update.'
        Fix = 'Update-MpSignature'
        Check = {
            $s = Get-ActiveDefender
            if (-not $s) { return NotApplicable 'Defender is not the active antivirus' }
            $days = [long] $s.AntivirusSignatureAge
            # Defender answers 4294967295 (or 65535) when it has never been updated.
            if ($days -ge 65535) { Fail 'never updated' } elseif ($days -gt 7) { Fail "$days days old" } else { Pass "$days day(s) old" }
        }
    }
    @{
        Id = 'DEF-003'; Severity = 'medium'; Title = 'Defender cannot be switched off by programs (tamper protection)'
        Why = 'Otherwise any program with administrator rights turns it off with one command.'
        Fix = '# Only by hand: Windows Security > Virus & threat protection > Manage settings > Tamper Protection'
        Check = {
            $s = Get-ActiveDefender
            if (-not $s) { NotApplicable 'Defender is not the active antivirus' } elseif ($s.IsTamperProtected) { Pass 'on' } else { Fail 'off' }
        }
    }
    @{
        Id = 'DEF-004'; Severity = 'high'; Title = 'No large areas are excluded from scanning'
        Why = 'Malware adds such exclusions for itself, and a folder everyone can write to is a safe place for any of it.'
        Fix = "Remove-MpPreference -ExclusionPath 'PATH' -ExclusionExtension 'EXTENSION'"
        Check = {
            if (-not (Get-ActiveDefender)) { return NotApplicable 'Defender is not the active antivirus' }
            $p = Get-DefenderSettings
            $paths = @($p.ExclusionPath | Where-Object { $_ }); $types = @($p.ExclusionExtension | Where-Object { $_ })
            if (($paths + $types) -match '^N/A') { return Unknown 'only an administrator can see the exclusions' }
            $broad = @($paths | Where-Object { $_ -match '^(?:[a-z]:|\*|%systemdrive%)?[\\/]*\*?$' -or $_ -match '\\(?:Users|Windows|Temp|ProgramData|Downloads|AppData|Public)(?:\\\*)?\\?$' -or $_ -match '^%(?:temp|tmp|userprofile|public|programdata|windir)%\\?$' })
            $broad += @($types | Where-Object { $_ -match '^\.?(?:exe|dll|ps1|bat|cmd|js|vbs|scr|com|msi|hta)$' } | ForEach-Object { "all .$($_.TrimStart('.')) files" })
            if ($broad) { Fail (Join-Some $broad) } else { Pass "$($paths.Count + $types.Count) exclusion(s), none of them broad" }
        }
    }

    # ---- logs
    @{
        Id = 'LOG-001'; Severity = 'low'; Title = 'PowerShell commands are recorded'
        Why = 'Many attacks run in PowerShell. Without this record there is nothing to look at afterwards.'
        Fix = @(
            "New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null"
            "Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' EnableScriptBlockLogging 1 -Type DWord"
        )
        Check = {
            $v = Get-Reg "$Policies\Windows\PowerShell\ScriptBlockLogging" 'EnableScriptBlockLogging'
            if ($v -eq 1) { Pass 'EnableScriptBlockLogging is 1' } else { Fail "EnableScriptBlockLogging is $(Format-Value $v)" }
        }
    }
    @{
        Id = 'LOG-002'; Severity = 'low'; Title = 'Started programs are recorded'
        Why = 'Event 4688 shows what ran, when and who started it.'
        Fix = "auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable"
        Check = {
            if ((Get-AuditSetting '0cce922b-69ae-11d9-bed3-505054503030') -band 1) { Pass 'process creation: success is recorded' } else { Fail 'process creation is not recorded' }
        }
    }
    @{
        Id = 'LOG-003'; Severity = 'low'; Title = 'Failed logins are recorded'
        Why = 'Event 4625 is how password guessing is noticed.'
        Fix = "auditpol /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable"
        Check = {
            if ((Get-AuditSetting '0cce9215-69ae-11d9-bed3-505054503030') -band 2) { Pass 'logon: failure is recorded' } else { Fail 'logon failures are not recorded' }
        }
    }
    @{
        Id = 'LOG-004'; Severity = 'low'; Title = 'The security log is large enough to look back'
        Why = 'At the default 20 MB a busy computer overwrites its records within days, or an attacker makes it do so.'
        Fix = 'wevtutil sl Security /ms:201326592'
        Check = {
            $mb = [math]::Round((Get-SecurityLogSize) / 1MB)
            if ($mb -lt 128) { Fail "$mb MB (128 MB or more is advised)" } else { Pass "$mb MB" }
        }
    }

    # ---- ways from an ordinary account to administrator
    @{
        Id = 'SYS-001'; Severity = 'high'; Title = 'Installers do not get administrator rights by themselves'
        Why = 'With AlwaysInstallElevated any user can write an installer and become administrator with it.'
        Fix = @(
            "Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' AlwaysInstallElevated 0 -Type DWord"
            "Set-ItemProperty 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' AlwaysInstallElevated 0 -Type DWord"
        )
        Check = {
            # Works only when both are set, and a user can set the second one alone.
            $machine = Get-Reg "$Policies\Windows\Installer" 'AlwaysInstallElevated'
            if ($machine -eq 1) { Fail 'AlwaysInstallElevated is 1 for the computer; each user can add the other half' } else { Pass "AlwaysInstallElevated is $(Format-Value $machine)" }
        }
    }
    @{
        Id = 'SYS-002'; Severity = 'high'; Title = 'Ordinary users cannot replace the program of a service'
        Why = 'Services usually run with full rights. Whoever can overwrite the file gets those rights.'
        # Rights that come from the folder above cannot be removed before they are turned into own ones.
        Fix = @('icacls "FILE" /inheritance:d', 'icacls "FILE" /remove:g *S-1-1-0 *S-1-5-11 *S-1-5-32-545 *S-1-5-4', 'icacls "FILE" /grant "*S-1-5-32-545:(RX)"   # users may still start it')
        Check = {
            $bad = @(); $unread = 0; $seen = @{}
            $services = @(Get-Services)
            if (-not $services) { return Unknown 'Windows listed no services' }
            foreach ($s in $services) {
                $program = Get-ProgramPath $s.PathName
                if (-not $program -or $seen[$program]) { continue }
                $seen[$program] = $true
                try { $who = @(Get-WritableBy $program) } catch { $unread++; continue }
                if ($who) { $bad += "$($s.Name): $program ($($who -join ', '))" }
            }
            if ($bad) { Fail (Join-Some $bad) }
            elseif ($unread) { Unknown "$($seen.Count - $unread) programs are fine, $unread could not be read" }
            else { Pass "$($seen.Count) service programs, none can be replaced" }
        }
    }
    @{
        Id = 'SYS-003'; Severity = 'high'; Title = 'No service can be hijacked through a missing quotation mark'
        Why = 'For C:\My Tools\a.exe without quotes Windows first tries C:\My.exe. If users can create that file, it runs with the rights of the service.'
        Fix = "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NAME' ImagePath '`"FULL PATH`"'"
        Check = {
            $bad = @(); $harmless = 0
            $services = @(Get-Services)
            if (-not $services) { return Unknown 'Windows listed no services' }
            foreach ($s in $services) {
                $candidates = @(Get-UnquotedCandidates $s.PathName)
                if (-not $candidates) { continue }
                $open = $candidates | Where-Object {
                    $folder = Get-ParentFolder $_
                    (Test-Folder $folder) -and @(Get-WritableBy $folder)
                } | Select-Object -First 1
                if ($open) { $bad += "$($s.Name): $open could be created" } else { $harmless++ }
            }
            if ($bad) { Fail (Join-Some $bad) } else { Pass "$harmless unquoted path(s), none in a folder that users can write to" }
        }
    }
    @{
        Id = 'SYS-004'; Severity = 'medium'; Title = 'Ordinary users cannot add programs to the shared search path'
        Why = 'Windows looks for commands and libraries there. A file placed in such a folder may be started by an administrator or a service.'
        Fix = @('icacls "FOLDER" /inheritance:d', 'icacls "FOLDER" /remove:g *S-1-1-0 *S-1-5-11 *S-1-5-32-545 *S-1-5-4', 'icacls "FOLDER" /grant "*S-1-5-32-545:(OI)(CI)(RX)"   # or take the folder out of the PATH')
        Check = {
            $bad = @(); $n = 0; $unread = 0
            foreach ($folder in ((Get-MachinePath) -split ';' | Where-Object { $_ } | Select-Object -Unique)) {
                $folder = [Environment]::ExpandEnvironmentVariables($folder).Trim('"')
                if (-not (Test-Folder $folder)) { continue }
                $n++
                try { $who = @(Get-WritableBy $folder) } catch { $unread++; continue }
                if ($who) { $bad += "$folder ($($who -join ', '))" }
            }
            if ($bad) { Fail (Join-Some $bad) } elseif ($unread) { Unknown "$unread of $n folders could not be read" } else { Pass "$n folders, none open to users" }
        }
    }
    @{
        Id = 'SYS-005'; Severity = 'medium'; Title = 'The system drive is encrypted'
        Why = 'Otherwise whoever has the computer has the files: a password does not protect a disk that is taken out.'
        Fix = '# By hand: Settings > Privacy & security > Device encryption, or "Manage BitLocker". Store the recovery key elsewhere first.'
        Check = {
            if (-not (Get-SystemInfo).Client) { return NotApplicable 'a server; usually protected by the place it stands in' }
            switch (Get-SystemDriveProtection) {
                { $_ -in 'On', '1' } { Pass 'BitLocker protection is on'; break }
                { $_ -in 'Off', '0' } { Fail 'BitLocker protection is off'; break }
                default { Unknown "Windows does not say whether BitLocker is on (answer: '$_')" }
            }
        }
    }
    @{
        Id = 'SYS-006'; Severity = 'low'; Title = 'Only signed systems can start (Secure Boot)'
        Why = 'It keeps malware from loading before Windows.'
        Fix = '# By hand, in the firmware (UEFI) settings of the computer'
        Check = {
            try { if (Get-SecureBoot) { Pass 'on' } else { Fail 'off' } }
            catch [PlatformNotSupportedException] { Fail 'this computer starts in the old BIOS mode, which has no Secure Boot' }
        }
    }
    @{
        Id = 'SYS-007'; Severity = 'high'; Title = 'Windows gets updates'
        Why = 'Most break-ins use flaws for which an update has existed for months.'
        Fix = @(
            "Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' NoAutoUpdate -ErrorAction SilentlyContinue"
            '# Then: Settings > Windows Update > Check for updates'
        )
        Check = {
            if ((Get-Reg "$Policies\Windows\WindowsUpdate\AU" 'NoAutoUpdate') -eq 1) { return Fail 'automatic updates are turned off by policy (NoAutoUpdate is 1)' }
            $last = Get-LastUpdate
            # "Never" arrives as 1601-01-01, the first day Windows can count.
            if (-not $last -or $last.Year -lt 2000) { return Unknown 'automatic updates are not turned off, but Windows does not say when it last installed one' }
            $days = [math]::Floor(((Get-Date).ToUniversalTime() - $last).TotalDays)
            $when = $last.ToString('yyyy-MM-dd')
            if ($days -gt 45) { Fail "last installed on $when, $days days ago" } else { Pass "last installed on $when" }
        }
    }
    @{
        Id = 'SYS-008'; Severity = 'low'; Title = 'USB sticks and discs do not start programs by themselves'
        Why = 'Nothing should run just because something was plugged in.'
        Fix = @(
            "New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Force -ErrorAction SilentlyContinue | Out-Null"
            "Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' NoDriveTypeAutoRun 255 -Type DWord"
        )
        Check = {
            $v = Get-Reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
            if ($v -eq 255) { Pass 'NoDriveTypeAutoRun is 255 (all drives)' } else { Fail "NoDriveTypeAutoRun is $(Format-Value $v)" }
        }
    }
}

# ---------------------------------------------------------------- running and reporting

$SeverityWeight = @{ high = 10; medium = 5; low = 2 }

function Select-Checks([object[]] $Checks, [string[]] $Wanted) {
    $Wanted = @($Wanted | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (-not $Wanted) { return $Checks }
    foreach ($w in $Wanted) {
        if (-not ($Checks | Where-Object { $_.Id -eq $w -or $_.Id -like "$([WildcardPattern]::Escape($w))-*" })) { throw "no check is called '$w' (see -List)" }
    }
    $Checks | Where-Object { $id = $_.Id; $Wanted | Where-Object { $id -eq $_ -or $id -like "$_-*" } }
}

function Invoke-Checks([object[]] $Checks) {
    foreach ($c in $Checks) {
        # A check that breaks is never a check that passed.
        try {
            $ErrorActionPreference = 'Stop'
            $r = @(& $c.Check)
            if ($r.Count -ne 1 -or -not $r[0].State) { $r = @(Unknown 'the check gave no clear answer') }
        }
        catch {
            $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
            $r = @(Unknown "could not be checked: $($e.Message.Trim())")
        }
        [pscustomobject]@{
            Id = $c.Id; Severity = $c.Severity; Title = $c.Title; State = $r[0].State
            Evidence = $r[0].Evidence; Why = $c.Why; Fix = @($c.Fix)
        }
    }
}

function Get-Score([object[]] $Results) {
    # Only what was really checked counts; $null when nothing was.
    $sum = 0; $good = 0
    foreach ($r in $Results | Where-Object { $_.State -in 'pass', 'fail' }) {
        $sum += $SeverityWeight[$r.Severity]
        if ($r.State -eq 'pass') { $good += $SeverityWeight[$r.Severity] }
    }
    if ($sum) { [int] [math]::Floor(100 * $good / $sum) } else { $null }
}

function Format-Safe([string] $Text) {
    # Service names and paths are written by whoever installed them. An escape
    # sequence in one must not be able to repaint the screen or end a comment line.
    -join ($Text.ToCharArray() | ForEach-Object { if ([char]::IsControl($_) -or [char]::GetUnicodeCategory($_) -in 'Format', 'LineSeparator', 'ParagraphSeparator') { '\u{0:x4}' -f [int] $_ } else { $_ } })
}

function ConvertTo-SafeHtml([string] $Text) { [Net.WebUtility]::HtmlEncode((Format-Safe $Text)) }

function Get-Counts([object[]] $Results) {
    $n = @{ pass = 0; fail = 0; unknown = 0; 'n/a' = 0 }
    foreach ($r in $Results) { $n[$r.State]++ }
    "$($n.fail) to fix, $($n.pass) fine, $($n.unknown) not checked, $($n.'n/a') not applicable"
}

function Get-Sorted([object[]] $Results) {
    $order = @{ fail = 0; unknown = 1; pass = 2; 'n/a' = 3 }
    $Results | Sort-Object @{ e = { $order[$_.State] } }, @{ e = { -$SeverityWeight[$_.Severity] } }, Id
}

function Write-TextReport([object[]] $Results, $Report, [bool] $Everything) {
    $color = @{ fail = 'Red'; unknown = 'Yellow'; pass = 'Green'; 'n/a' = 'DarkGray' }
    Write-Host "Rampart $RampartVersion - $(Format-Safe $Report.System) ($(Format-Safe $Report.Computer))`n"
    if (-not $Report.Administrator) { Write-Host "Not running as administrator: some checks cannot be decided.`n" -ForegroundColor Yellow }
    foreach ($r in Get-Sorted $Results) {
        if (-not $Everything -and $r.State -in 'pass', 'n/a') { continue }
        Write-Host ('{0,-8}' -f $r.State.ToUpperInvariant()) -ForegroundColor $color[$r.State] -NoNewline
        Write-Host (' {0,-7} {1,-9} {2}' -f $r.Severity, $r.Id, $r.Title)
        Write-Host "                            $(Format-Safe $r.Evidence)" -ForegroundColor DarkGray
    }
    $score = if ($null -eq $Report.Score) { 'none' } else { "$($Report.Score)/100" }
    Write-Host "`nScore: $score - $(Get-Counts $Results)"
}

function Get-FixScript([object[]] $Results) {
    '# Written by Rampart. Every command is commented out: read it, decide, then remove the #.'
    '# Run in a PowerShell window opened as administrator. Keep a second administrator login open.'
    foreach ($r in Get-Sorted $Results | Where-Object State -eq 'fail') {
        ''
        "# $($r.Id) ($($r.Severity)): $($r.Title)"
        "#   now: $(Format-Safe $r.Evidence)"
        foreach ($line in $r.Fix) { if ($line.StartsWith('#')) { $line } else { "# $line" } }
    }
}

function Get-HtmlReport([object[]] $Results, $Report) {
    $names = @{ fail = 'To fix'; unknown = 'Could not be checked'; pass = 'Fine'; 'n/a' = 'Does not apply here' }
    $sections = foreach ($state in 'fail', 'unknown', 'pass', 'n/a') {
        $group = @(Get-Sorted $Results | Where-Object State -eq $state)
        if (-not $group) { continue }
        "<h2>$($names[$state]) ($($group.Count))</h2>"
        if ($state -eq 'fail') { "<p class='meta'>Each title says how it should be, the line below it how it is.</p>" }
        foreach ($r in $group) {
            $open = if ($state -eq 'fail' -and $r.Severity -eq 'high') { ' open' } else { '' }
            $fix = if ($state -eq 'fail') { "<p>To change it:</p><pre>$(ConvertTo-SafeHtmlLines $r.Fix)</pre>" } else { '' }
            "<details class='$($state -replace '\W', '')'$open><summary><b>$(ConvertTo-SafeHtml $r.Title)</b> <span class='$($r.Severity)'>$($r.Severity)</span> <small>$($r.Id)</small><br><span class='evidence'>$(ConvertTo-SafeHtml $r.Evidence)</span></summary><p>$(ConvertTo-SafeHtml $r.Why)</p>$fix</details>"
        }
    }
    $score = if ($null -eq $Report.Score) { 'none' } else { $Report.Score }
    $note = if ($Report.Administrator) { '' } else { '<p class="note">Rampart did not run as administrator, so some checks could not be decided.</p>' }
@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Rampart: $(ConvertTo-SafeHtml $Report.Computer)</title>
<style>
:root{color-scheme:light dark;--text:#1d2733;--soft:#5b6875;--line:#d5dce3;--page:#fff;--fail:#b3261e;--unknown:#8a5a00;--pass:#1b6e3c}
@media(prefers-color-scheme:dark){:root{--text:#e4eaf0;--soft:#9fadba;--line:#36424e;--page:#161d25;--fail:#ff8a80;--unknown:#e9b64d;--pass:#74cf96}}
body{font:16px/1.5 "Segoe UI",system-ui,sans-serif;color:var(--text);background:var(--page);max-width:46rem;margin:2.5rem auto;padding:0 1.25rem}
h1{font-size:1.5rem;margin:0}h2{font-size:1.1rem;margin:2.2rem 0 .4rem}
.score{font-size:3.5rem;font-weight:600;line-height:1.1;margin:1.2rem 0 0}.score small{font-size:1.2rem;color:var(--soft);font-weight:400}
small,.evidence,.meta{color:var(--soft)}.evidence{overflow-wrap:anywhere}
details{border-top:1px solid var(--line);border-left:4px solid var(--soft);padding:.6rem .9rem}summary{cursor:pointer;list-style-position:outside;margin-left:1rem}
details.fail{border-left-color:var(--fail)}details.unknown{border-left-color:var(--unknown)}details.pass{border-left-color:var(--pass)}
.high{color:var(--fail);font-weight:600}.note{border:1px solid var(--unknown);padding:.6rem .9rem}
pre{white-space:pre-wrap;overflow-wrap:anywhere;border:1px solid var(--line);padding:.7rem;font:14px/1.45 Consolas,monospace}
</style></head><body>
<h1>$(ConvertTo-SafeHtml $Report.Computer)</h1>
<div class="meta">$(ConvertTo-SafeHtml $Report.System), checked $(ConvertTo-SafeHtml $Report.Time) with Rampart $RampartVersion</div>
<div class="score">$score<small> of 100</small></div>
<div class="meta">$(Get-Counts $Results)</div>
$note
$($sections -join "`n")
<p class="meta">Rampart changed nothing on this computer. A high score means that these settings are in order, not that the computer is safe.</p>
</body></html>
"@
}

function ConvertTo-SafeHtmlLines([string[]] $Lines) { ($Lines | ForEach-Object { ConvertTo-SafeHtml $_ }) -join "`n" }

function Save-Text([string] $Path, [string[]] $Lines) {
    # Windows PowerShell reads scripts without a byte order mark in the local code page.
    [IO.File]::WriteAllText($Path, ($Lines -join "`r`n") + "`r`n", (New-Object Text.UTF8Encoding $true))
}

function Invoke-Rampart {
    $checks = @(Get-Checks)
    if ($List) { foreach ($c in $checks) { '{0,-9} {1,-7} {2}' -f $c.Id, $c.Severity, $c.Title }; return 0 }
    try { $chosen = @(Select-Checks $checks $Only) } catch { [Console]::Error.WriteLine("rampart: $($_.Exception.Message)"); return 2 }
    if ($env:OS -ne 'Windows_NT') { [Console]::Error.WriteLine('rampart: this audits Windows; run it on the Windows computer itself'); return 2 }

    $results = @(Invoke-Checks $chosen)
    $system = Get-SystemInfo
    $report = [pscustomobject]@{
        Tool = "rampart $RampartVersion"; Computer = $env:COMPUTERNAME; System = "$($system.Name) build $($system.Build)"
        Time = (Get-Date).ToString('yyyy-MM-dd HH:mm'); Administrator = Test-Admin; Score = Get-Score $results; Results = $results
    }
    Write-TextReport $results $report $All.IsPresent
    if ($Out) {
        $folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
        [void] [IO.Directory]::CreateDirectory($folder)
        Save-Text (Join-Path $folder 'report.json') ($report | ConvertTo-Json -Depth 5)
        Save-Text (Join-Path $folder 'report.html') (Get-HtmlReport $results $report)
        Save-Text (Join-Path $folder 'fixes.ps1') (Get-FixScript $results)
        Write-Host "Written: report.html, report.json and fixes.ps1 in $folder"
    }
    if ($FailUnder -and ($null -eq $report.Score -or $report.Score -lt $FailUnder)) { return 1 }
    return 0
}

# Dot-sourced (by the tests), the file only defines its functions.
if ($MyInvocation.InvocationName -ne '.') {
    $answer = @(Invoke-Rampart)
    $answer | Select-Object -SkipLast 1
    exit $answer[-1]
}
