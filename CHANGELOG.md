# Changelog

## 0.1.2 (2026-12-22)

Fixed: three suggested commands (LLMNR, PowerShell logging, AutoRun) created their registry
key with `New-Item -Force`. If the key was already there, that deleted every other value in
it. They now change their own value only, and the live test checks this for every fix.


## 0.1.1 (2026-12-22)

Fixed, after the first run on a real Windows 11:

- When Windows refused an answer, BitLocker was reported as off and Defender as not in use.
  Now every such case is *not checked*. The firewall, file sharing, account and service
  checks could have gone wrong the same way and got the same treatment.
- An account that signs in with Microsoft is no longer reported as having no password. For
  other accounts the report says whether they ever had one.
- No more red error text in the middle of the report.

## 0.1.0 (2026-12-22)

First version: 33 checks, text, HTML and JSON reports, commented fix script,
`-Only`, `-FailUnder`. 27 checks and their fixes proven on Windows Server 2022 and 2025.
