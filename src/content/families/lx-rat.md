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

# Sample hashes are the durable identifier for this entry.
# Operator-chosen filenames vary per build and campaign, so they are referenced
# by extension and role in the body rather than by name.
hashes:
  - role: Initial script
    ext: .js
    sha256: ee9471bbec961f8548f0a9ec78d5f28db0b0e9f19ec3d18396dddcede0ba54eb
    md5: 3e0fbcb107e3043c13750c86115d01f5
    size: 1605068
  - role: Staged payload
    ext: .exe
    sha256: ea048c2811dcf63e5f5a3285d32884233c8abfbb02d585a4105e070700291cbf
    md5: 4ecb1ff364e28d61719744faf47f7657
    size: 367264
  - role: Companion data file
    ext: .store
    sha256: 9c9930905af51367424bad9ca66d927241ab951f376b8db10eab3fc77b36acef
    md5: 05cd0900ff05a8a2d1a82f9dab84d1a4
    size: 334065
# Still to add: dropped .dll

# draft: true        # uncomment to keep an entry out of the published build
diagram: lx-rat-flow.svg
yara: [mal_lx_rat]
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

> Dropped-file and staging-directory names observed in this infection were
> operator-chosen and varied arbitrarily. They are referenced below by extension and
> role rather than by name, since pivoting on them produces brittle detections.
> Legitimate Windows binaries in the execution chain are named, because those are not
> attacker-controlled and carry the behavioral signal.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Initial execution | `explorer.exe` launched `wscript.exe` to execute a `.js` file from the user's desktop. |
| Script staging | A copy of the `.js` was written to a newly created directory under `%LOCALAPPDATA%`. |
| Suspected persistence | `schtasks.exe` executed alongside creation of a temporary numeric-named task `.xml`. The task action and trigger require confirmation. |
| Payload staging | An `.exe` and a companion `.store` data file were created under `%TEMP%` and later deleted. |
| Suspected payload host | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\CasPol.exe` remained running. The exact injection or loading technique was not established. |
| Browser-data collection | Chrome `Login Data`, `Login Data For Account`, `Network\Cookies`, and `Local State` were staged under a temporary directory. |
| Cleanup | Staged browser data, temporary databases, and supporting files were deleted. |
| Potential keylogging | A date-stamped `.html` file was created under an application-data logging directory. Its contents must be inspected to confirm recorded keystrokes. |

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

These are internal identifiers compiled into the client, not filenames, and are the
stronger pivot. The hexadecimal payload suffix may vary between builds.

The assembly manifest contained:

```xml
<assemblyIdentity version="1.0.0.19" name="LX-CLIENT.app"/>
```

The manifest version should not be treated as a confirmed product release number.

## Host Artifacts

Paths are given by location and file type. The leaf names observed in this infection
were operator-chosen and should not be used as detection criteria.

| Location | Type | Observed role |
| --- | --- | --- |
| `%LOCALAPPDATA%\<created dir>\` | `.js` | Staged JavaScript |
| `%LOCALAPPDATA%\<created dir>\` | `.dat` | Possible installation marker |
| `%LOCALAPPDATA%\<created dir>\Logs\` | `.html` | Potential keylog output, date-stamped |
| `%LOCALAPPDATA%\Microsoft\Windows\Caches\` | `.dll` | Dropped DLL; exact role unconfirmed |
| `%LOCALAPPDATA%\Microsoft\Windows\Caches\` | `.dat` | Possible component version marker |
| `%TEMP%\<random dir>\` | mixed | Temporary browser-data staging directory |

The temporary staging directory contained dot-prefixed files with mixed `.dat` and
`.tmp` extensions alongside extensionless markers. The directory name and leaf names
were sample-specific; the structure — a randomly named `%TEMP%` subdirectory holding
staged browser databases — is the reusable observation.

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
temporary directories, and creation of date-stamped HTML logs under an application-data
directory.

Avoid assigning the family from `CasPol.exe`, browser theft, or LX Crypter branding alone.
Do not build detections on the dropped filenames observed here — they were operator-chosen
and will not survive a rebuild. Validate candidate signatures against additional malicious
and benign samples.

## References

- ZeroBEC — Introducing LX RAT: ITR Phishing Targets Finance and Tech
- BI.ZONE — Threat actors target Russian businesses with new malware
