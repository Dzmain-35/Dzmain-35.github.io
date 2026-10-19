---
title: LX RAT
aliases: [LxBase RAT]
category: Remote Access Trojan (RAT)
platform: Windows / .NET
analysis_date: 2026-10-19
identification: confirmed
summary: >-
  Commercially distributed .NET remote access trojan with credential, cookie and
  wallet theft capability. Analyzed infection used a JavaScript entry point and
  left CasPol.exe running as the suspected payload host.
# draft: true        # uncomment to keep an entry out of the published build
# yara: [lx_rat_strings]   # slugs of related rules in content/rules/
---

## Overview

LX RAT is a Windows-based .NET remote access trojan distributed commercially alongside
LX Crypter / LX Protector. Its reported capabilities include remote command execution,
file and process management, webcam access, proxy functionality, keylogging, and theft
of browser credentials, session cookies, authentication tokens, and cryptocurrency
wallet data.

The analyzed infection used a JavaScript entry point, staged a temporary executable,
and left `CasPol.exe` running as the suspected payload host. Activity included Chrome
credential and cookie database staging, subsequent cleanup, and creation of a dated
HTML log. Recovered strings contained explicit LX client branding and internal
namespaces, supporting the confirmed family identification.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Initial execution | `explorer.exe` launched `wscript.exe` to execute `C:\Users\REM\Desktop\FontMetrics.js`. |
| Script staging | A copy was written to `%LOCALAPPDATA%\FontMetrics\FontMetrics.js`. |
| Suspected persistence | `schtasks.exe` executed alongside creation of temporary task XML `5743127.xml`. The task action and trigger require confirmation. |
| Payload staging | `%TEMP%\audiostreamnkfm.exe` and `%TEMP%\digestnkfm.store` were created and later deleted. |
| Suspected payload host | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\CasPol.exe` remained running. The exact injection or loading technique was not established. |
| Browser-data collection | Chrome `Login Data`, `Login Data For Account`, `Network\Cookies`, and `Local State` were staged under a temporary directory. |
| Cleanup | Staged browser data, temporary databases, and supporting files were deleted. |
| Potential keylogging | `%LOCALAPPDATA%\WindowsTelemetry\Logs\2026-10-19.html` was created. Its contents must be inspected to confirm recorded keystrokes. |

Browser-data staging demonstrates collection activity; successful credential decryption
and exfiltration were not independently established.

## Identification Strings

The following strings were recovered from the analyzed material:

- `LX-CLIENT.app`
- `LXBASE.exe`
- `LX2-EMBED-HKDF`
- `LegacyLx2Pbkdf2Iterations`
- `Lx2InfoUtf8`
- `LxClient.Program.TaskScheduleData`
- `LxClient.RMR.ClDataColumn`
- `RmrlxPluginDllNeeded`
- `RmrlxPluginDllUpload`
- `LX_PYLD_08AFB55C`
- `LX_PYLD_08AFB55C.exe`

The assembly manifest contained:

```xml
<assemblyIdentity version="1.0.0.19" name="LX-CLIENT.app"/>
```

The manifest version should not be treated as a confirmed product release number.
The hexadecimal payload suffix may vary between builds.

## Host Artifacts

| Path | Observed role |
| --- | --- |
| `%LOCALAPPDATA%\FontMetrics\FontMetrics.js` | Staged JavaScript |
| `%LOCALAPPDATA%\WindowsTelemetry\installed.dat` | Possible installation marker |
| `%LOCALAPPDATA%\WindowsTelemetry\Logs\*.html` | Potential keylog output |
| `%LOCALAPPDATA%\Microsoft\Windows\Caches\msasn1.dll` | Dropped DLL; exact role unconfirmed |
| `%LOCALAPPDATA%\Microsoft\Windows\Caches\stub_ver.dat` | Possible component version marker |
| `%TEMP%\c376-95cl-adc1-7451\` | Temporary browser-data staging directory |

The temporary staging directory included `.users`, `.ipc_dbs`, `.temp`, `.done`,
`.msdata_2f720f60.dat`, and `.fontcache_6c502e0c.tmp`. These names should be treated
as sample-specific until corroborated across additional infections.

## Network Indicators

| Indicator | Context |
| --- | --- |
| tarxl[.]electronicracks[.]com | Domain associated with the observed remote address |
| 207[.]56[.]137[.]196:2683 | Suspected C2 endpoint; 231,371 bytes recorded in the observed telemetry |

These are campaign indicators, not universal family identifiers. Process ownership and
protocol details remain to be confirmed.

## Detection Guidance

Prioritize combinations of distinctive strings such as `LX-CLIENT.app`, `LX2-EMBED-HKDF`,
`LegacyLx2Pbkdf2Iterations`, and the `RmrlxPluginDll*` identifiers in unpacked payloads or
process memory. Search both ASCII and UTF-16 encodings.

Behavioral hunting opportunities include script execution followed by scheduled-task
creation, unexpected activity in .NET utility processes, browser database staging in
temporary directories, and creation of HTML logs under an application-data directory.

Avoid assigning the family from `CasPol.exe`, browser theft, or LX Crypter branding alone.
Validate candidate signatures against additional malicious and benign samples.

## References

- ZeroBEC — Introducing LX RAT: ITR Phishing Targets Finance and Tech
- BI.ZONE — Threat actors target Russian businesses with new malware
