# Runs Rampart as administrator and as an ordinary user on the same computer. The
# ordinary user may get "unknown" more often, but never a different answer.
# Creates and removes a user, so: disposable GitHub runners only.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'only for a disposable GitHub runner' }
$shell = (Get-Process -Id $PID).Path
$box = Join-Path $env:PUBLIC 'rampart'
$null = New-Item $box -ItemType Directory -Force
icacls $box /grant '*S-1-5-32-545:(OI)(CI)(M)' | Out-Null
Copy-Item (Join-Path (Split-Path $PSScriptRoot) 'Rampart.ps1') $box

& $shell -NoProfile -ExecutionPolicy Bypass -File "$box\Rampart.ps1" -Out "$box\admin" | Out-Null

$word = "Aa1!$([guid]::NewGuid().ToString('N').Substring(0, 9))"
net user rampart-plain $word /add | Out-Null
$login = New-Object pscredential 'rampart-plain', (ConvertTo-SecureString $word -AsPlainText -Force)
$run = @{
    FilePath = $shell; Credential = $login; WorkingDirectory = $box; Wait = $true; PassThru = $true; LoadUserProfile = $true
    ArgumentList = "-NoProfile -ExecutionPolicy Bypass -File `"$box\Rampart.ps1`" -Out `"$box\plain`""
    RedirectStandardOutput = "$box\out.txt"; RedirectStandardError = "$box\err.txt"
}
$done = Start-Process @run
Get-Content "$box\out.txt" | Select-Object -Last 30
$errors = "$(Get-Content "$box\err.txt" -Raw)".Trim()

$admin = Get-Content "$box\admin\report.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$plain = Get-Content "$box\plain\report.json" -Raw -Encoding UTF8 | ConvertFrom-Json
net user rampart-plain /delete | Out-Null

$bad = @()
if ($done.ExitCode) { $bad += "exit code $($done.ExitCode)" }
if ($errors) { $bad += "errors on the screen: $errors" }
if (-not $admin.Administrator -or $plain.Administrator) { $bad += 'the two runs did not have different rights' }
$unknown = 0
foreach ($a in $admin.Results) {
    $p = $plain.Results | Where-Object Id -eq $a.Id
    if ($p.State -eq 'unknown') { $unknown++ } elseif ($p.State -ne $a.State) { $bad += "$($a.Id): administrator $($a.State) ($($a.Evidence)), ordinary user $($p.State) ($($p.Evidence))" }
}
if (-not $unknown) { $bad += 'an ordinary user could read everything, which cannot be true' }
$bad | ForEach-Object { Write-Host "FAIL  $_" -ForegroundColor Red }
Write-Host "`n$(@($admin.Results).Count) checks, $unknown of them undecided for an ordinary user, $($bad.Count) problem(s)"
exit [int] ($bad.Count -gt 0)
