# 🧱 Rampart

[![tests](https://img.shields.io/github/actions/workflow/status/cagri-yalcin/rampart/tests.yml?branch=main&label=tests&logo=github)](https://github.com/cagri-yalcin/rampart/actions/workflows/tests.yml)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20and%207-5391FE)
![modules](https://img.shields.io/badge/extra_modules-none-success)
![license](https://img.shields.io/badge/license-MIT-blue)

**A read-only security audit of a Windows computer, in one PowerShell file.**
33 checks, each with the value it found, the reason it matters and the command that
changes it. Rampart itself changes nothing.

![Rampart report of a Windows Server 2022 machine: 53 of 100, 18 settings to fix, the first ones opened with their reason and the command to change them](docs/report.png)

*Real results: the audit of a GitHub build machine, which is set up for convenience, not
for safety.*

## Use it

Download [`Rampart.ps1`](https://github.com/cagri-yalcin/rampart/releases/latest), open
PowerShell **as administrator** in that folder, and run:

```powershell
powershell -ExecutionPolicy Bypass -File Rampart.ps1 -Out report
```

`report\` then holds `report.html` to read, `report.json` for other programs, and
`fixes.ps1` with the suggested commands. **Every line in `fixes.ps1` is commented out**,
so running it by accident does nothing.

| | |
|---|---|
| `-All` | also show what is in order |
| `-Only NET,ACC-001` | some checks only |
| `-FailUnder 80` | exit code 1 below that score, for a scheduled check |
| `-List` | list the checks |

Without administrator rights it still works, but what it may not read is reported as
*not checked*, never as fine.

## What it checks

| Area | |
|---|---|
| Network | firewall, SMB 1, SMB signing, guest logins, LLMNR |
| Remote Desktop | login before session (NLA), open to every address |
| Accounts | Guest, accounts without a password, built-in Administrator, lockout, password length, UAC, password stored for automatic login |
| Credentials | WDigest, LSA protection, LM and NTLM 1 |
| Defender | real-time scanning, age, tamper protection, overly broad exclusions |
| Logs | PowerShell, started programs, failed logins, log size |
| System | AlwaysInstallElevated, replaceable service programs, unquoted service paths, open folders in the PATH, BitLocker, Secure Boot, updates, AutoRun |

Some details that a simple registry script gets wrong:

- **Not set is an answer.** If a value is missing, Rampart says what Windows does then.
- **Group Policy wins** over the local setting, and the report names the one that counted.
- **Works in every language.** Accounts and groups are recognised by number, so "Konuk" is
  still Guest; password rules and audit settings come from Windows functions, not from
  translated command output.
- **An unquoted service path is only reported if someone could use it**, that is, if
  ordinary users may create a file in the right place. In `C:\` they may create folders,
  not files, and Rampart knows the difference.
- A check that breaks is *not checked*. It is never a pass.

## How it is checked

**On real Windows, every push:** Windows Server 2022 and 2025, each with Windows
PowerShell 5.1 and PowerShell 7. For 27 of the 33 checks the
[live test](tests/live.ps1)

1. breaks the setting,
2. expects Rampart to notice,
3. runs **the fix that Rampart itself suggests** and makes sure nothing next to it changed,
4. expects the check to pass.

Six could not be tried on those machines and are covered with invented computers only:
SMB 1 (not installed there), the built-in Administrator, the age of Defender's knowledge,
tamper protection, BitLocker and Secure Boot.

Then an ordinary user runs Rampart on the same machine: some answers may be missing, but
none may differ from the administrator's.

These tests paid off on their first runs. The suggested fix for open service programs did
nothing when the rights came from the folder above, and a computer without any update
record was said to be "155,583 days" behind. The first run on somebody's own Windows 11, without
administrator rights, reported BitLocker as *off* when Rampart had only been refused an
answer; the ordinary-user test exists because of that, and found the same mistake in the
Defender checks at once.

**Read-only is tested too:** a test reads Rampart's own code and fails if it calls any
command that is not on a short list of reading ones. 33 tests with invented computers run
on Windows and Linux.

## What it does not do

- The automatic tests do not cover Windows 10 or 11, because GitHub offers Windows Server
  only. It has been run by hand on Windows 11 Home (Turkish). BitLocker and other
  antivirus products are asked for on those systems only.
- It checks settings, not whether the computer has already been broken into.
- It is not a CIS or Microsoft baseline. It looks at the settings that attacks use most;
  a company with rules to follow needs the full baseline.
- A domain controller has no local accounts; those checks come back as *not checked*.
- A high score means these settings are in order. It does not mean the computer is safe.
- It reads only, with one side note: to ask Windows for the password rules, PowerShell
  compiles a few lines of C#, and version 5.1 uses temporary files for that.

For Linux servers there is [Bastion](https://github.com/cagri-yalcin/bastion).

## Türkçe özet

Rampart, bir Windows bilgisayarın güvenlik ayarlarını **hiçbir şeyi değiştirmeden**
denetleyen tek dosyalık bir PowerShell aracıdır. 33 kontrolün her biri bulduğu değeri,
neden önemli olduğunu ve nasıl düzeltileceğini yazar. Düzeltme dosyasındaki her satır
yorum halindedir; siz okuyup seçersiniz. Türkçe Windows'ta da çalışacak biçimde yazıldı:
hesapları adıyla değil numarasıyla tanır. 27 kontrol, her gönderimde gerçek Windows
Server makinelerinde ayar bozulup aracın kendi önerisiyle düzeltilerek sınanır.

## License

MIT. Built with the help of Claude (AI); every claim above is backed by a test or a
command you can run.
