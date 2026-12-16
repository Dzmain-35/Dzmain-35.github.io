---
title: NetLock RMM Abuse
aliases: [NetLock, NetLock RMM]
category: Abused RMM Software
platform: Windows / .NET
analysis_date: 2026-12-16
identification: confirmed
summary: >-
  Legitimate open-source RMM delivered by a Brazilian electronic-invoice lure. A
  shortcut rebuilds an obfuscated download command at runtime, pulls the vendor
  installer over cURL, and the install adds machine-wide logon persistence.

diagram: netlock-rmm-flow.svg

# Listed in delivery order. The installed components are the vendor's own binaries
# and can appear in authorized deployments — see Indicator Handling.
hashes:
  - role: Delivery archive (invoice-themed)
    ext: .zip
    sha256: bd7c304724a9f06400094e750ffc11128f0cc27352b19f9a8670d91dcaa23b17
    md5: 63fced79b11e218ac38d7703fb206e30
    size: 590
  - role: Malicious shortcut — carries the download command
    ext: .lnk
    sha256: e88cee4c45868e21bfb46846539cc23d7e31889a13240c6184a9e94c50df1bbe
    md5: 01bffd7cf75fa6f76e70c86d208c4306
    size: 1760
  - role: Campaign installer (vendor agent installer, externally hosted)
    ext: .exe
    sha256: c6775f04cfb000d46769f473021046275ac94cbc68cca29ca325c1ce7b841122
    md5: 128f2b100f0b85340139a0db5ea1e29c
    size: 13055458
  - role: Desktop component — vendor binary, occurs in approved installs
    ext: NetLock_RMM_User_Process.exe
    sha256: 697a1f1edc6e838aaafd94120cc7ca95c17e70c99cafba6ca00cac8aa7155048
    md5: 78d08582ac5ed01a5082a805fe0bb4d6
    size: 20279048
  - role: UAC helper — vendor binary, occurs in approved installs
    ext: NetLock_RMM_User_Process_UAC.exe
    sha256: 6a2ae97e1ade54c1013cd73f0287dda71b619781f9c158efe34c8384253d6b9e
    md5: ad8e2aaac68b56066615bd5c760b368a
    size: 20283144
  - role: Shared graphics library — NOT NetLock-specific, do not block
    ext: libSkiaSharp.dll
    sha256: 96a6d73dc9b641a2f391ad09f15c264a1d910004773d262aee7941a28e1a0029
    md5: c85cd7dad9c20cf5bd5e90a58840d8fa
    size: 11439160
---

## Overview

NetLock RMM is a legitimate open-source remote monitoring and management platform
published by 0x101 Cyber Security. In the observed campaign, a Windows shortcut
disguised as a Brazilian electronic invoice carried a command that downloads the
NetLock agent installer from attacker-controlled hosting and launches it minimized.
In the analysis environment the installer deployed a remote management service and
configured a user process to start at logon.

Product identification and installation are **confirmed**. The invoice disguise, the
obfuscated download command and the external hosting support a high-confidence
assessment of attempted RMM abuse.

> **What is not established:** successful enrollment, which management server the
> agent would have reported to, the tenant identifier, any live remote session, or
> any compromise outside the lab. NetLock supports self-contained installers with
> embedded server settings, which may be why the shortcut supplies no enrollment
> parameters — but the sample's server configuration remains unknown.

> Lure filenames are operator-chosen and referenced by theme; the hashes above
> identify the exact files. Vendor component names, install paths and registry
> locations are fixed, so those are named.

## Delivery and Execution

| Stage | Artifact or action |
| --- | --- |
| 1 · Archive | Invoice-themed `.zip`, 590 bytes |
| 2 · Shortcut | Invoice-themed `.lnk`, 1,760 bytes, icon drawn from `shell32.dll,13` |
| 3 · Command shell | `C:\Windows\System32\cmd.exe /v:on /c` |
| 4 · Transfer | `curl.exe` retrieves the installer over HTTPS |
| 5 · Launch | `start /min` requests a minimized installer window |

Decoded destination and output path:

```text
https://clubdanota.com/NetLock_RMM_Agent_Installer.exe
%TEMP%\NetLock_RMM_Agent_Installer.exe
```

No port is specified, so HTTPS defaults to 443.

| Indicator | Role |
| --- | --- |
| clubdanota[.]com | Delivery host — attacker-controlled |
| netlockrmm[.]com | Vendor website — **context only, never a blocking indicator** |
| Management server | **Unknown.** No tenant, server or enrollment destination was recovered |

The delivery URL identifies a **download** location only — nothing in the available
traffic ties it to agent management, and the two are separate questions. An endpoint
that fetched the installer from this host has not thereby been shown to have enrolled
anywhere.

### Command obfuscation

The shortcut does not contain the words it executes. Command names and the URL are
split across environment variables and reassembled at runtime under delayed
expansion:

| Fragment | Rebuilds to |
| --- | --- |
| `cur` + `l` | `curl` |
| `sta` + `rt` | `start` |
| `NetLock_RMM_A` + `gent_Installer` + `.exe` | installer filename |
| `hxxps://clubda` + `nota.com/NetLo` + `ck_RMM_Agent_` + `Installer.exe` | full URL |

**The detection consequence is the point:** a signature looking for `curl`, for the
domain, or for the installer name in the shortcut's command string will not fire.
What survives obfuscation is the structure — a `.lnk` invoking `cmd.exe` with
`/v:on`, followed by a download into a user-writable directory.

Notable flags:

| Flag | Effect |
| --- | --- |
| `/v:on /c` | Enables delayed variable expansion, which is what makes the fragment reassembly work |
| `-L` | Follows redirects, so the delivery host can relay elsewhere |
| `-o` | Writes to the specified output path |
| `--ssl-no-revoke` | **Disables certificate revocation checking** under Schannel |
| `/min` | Minimized startup, so the installer window is less likely to be noticed |

`--ssl-no-revoke` deserves attention. It means the download still succeeds after the
delivery site's certificate has been revoked — which is one of the faster responses
available once a domain is reported. The operator has pre-emptively removed that
control from the equation.

The command also ends with a trailing `rem` comment containing a short hex-like
token. Its significance is unknown; it is worth recording across samples in case it
functions as a build or campaign marker.

## Installed Components

Observed service tree:

```text
services.exe
└─ NetLock_RMM_Agent_Remote.exe
   └─ NetLock_RMM_User_Process.exe
      └─ NetLock_RMM_User_Process_UAC.exe
```

The Remote service launched the desktop component, which spawned the UAC helper. The
helper extracted `libSkiaSharp.dll` to disk. **Its presence alone does not establish
UAC bypass or DLL sideloading** — this is the vendor's own component chain, and the
extraction is consistent with ordinary .NET single-file behaviour.

Only the Remote service appeared here. NetLock documents separate communication and
health services, so check additional telemetry for `NetLock_RMM_Agent_Comm.exe` and
`NetLock_RMM_Agent_Health.exe`.

### Product identification

The installer carries product-specific .NET dependencies and a vendor reference to
`netlockrmm.com`:

```text
NetLock.Agent_Runtime.dll              NetLock.Agent_Runtime/1.0.0
NetLock.Ztep.dll                       NetLock.Ztep/1.0.0
NetLock_RMM_Agent_Installer.dll        NetLock_RMM_Agent_Installer/1.0.0
NetLock_RMM_Agent_Installer.deps.json
NetLock_RMM_Agent_Installer.runtimeconfig.json
```

The `1.0.0` assembly entries are default values and **do not establish a product
release version**, nor was the binary's signature verified.

## Persistence

A machine-wide Run value was added:

```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
  "NetLock RMM User Process Launcher"
  "C:\Program Files\0x101 Cyber Security\NetLock RMM\User Process\NetLock_RMM_User_Process.exe" --launch-uac
```

This is `HKLM`, not `HKCU` — it runs for **every user** who signs in, not just the one
who opened the shortcut. A subsequent logon was not captured, so execution from this
value was not directly observed.

### Runtime extraction

The UAC helper created directories and wrote a DLL under its own temporary extraction
path, then renamed the directory:

```text
%LOCALAPPDATA%\Temp\.net\NetLock_RMM_User_Process_UAC\<hex-pid>\libSkiaSharp.dll
```

The intermediate directory name is the **hexadecimal representation of the helper's
process ID** — host-specific per run, but a consistent pattern worth recognising. The
location is consistent with .NET single-file extraction.

Recorded write volume exceeded the collected DLL's size by roughly 2.3 MB. Repeated
writes could explain the difference; the available evidence does not resolve it.

### Forensic locations

```text
C:\Program Files\0x101 Cyber Security\NetLock RMM\User Process\
C:\ProgramData\0x101 Cyber Security\NetLock RMM\
HKLM\SOFTWARE\WOW6432Node\NetLock RMM
HKLM\SOFTWARE\0x101 Cyber Security
```

Check the Comm Agent, Remote Agent, Health Agent and User Process subfolders under
`ProgramData` for logs and configuration. Verify service creation time and startup
type separately.

## Indicator Handling

**Prioritise the archive, the shortcut and the delivery URL.** Those are
campaign-specific. Correlate the installer hash with the delivery chain rather than
treating it alone as malicious.

**The user process binaries occur in approved installations.** They identify NetLock,
not abuse.

**`libSkiaSharp.dll` must be excluded from standalone blocking.** It is a shared
.NET graphics library, and an unrelated open-source project ships a build with the
same hash. Blocking it would break software with no relationship to this campaign.

As with every abused-RMM case in this library, the question is not whether a binary is
malicious — it is whether the installation was authorised. That is answered against
deployment records and the management destination, not against a hash.

## Detection and Hunting

A high-severity Sigma alert fired on installer process creation, tagged
`attack.execution` and `attack.t1219`. Such a rule identifies NetLock execution;
**authorisation has to come from the delivery source, deployment records and the
management destination.**

Hunting structure, which survives the obfuscation:

- an invoice-themed `.lnk` invoking `cmd.exe` with `/v:on`
- followed by `curl.exe` writing an executable into a user-writable directory
- followed by NetLock service activity and the Run value on the same host
- correlated against outbound destinations from that host

## MITRE ATT&CK

| Technique | ID | Evidence or qualification |
| --- | --- | --- |
| User Execution: Malicious File | T1204.002 | User launch inferred from the lure |
| Masquerading | T1036 | Invoice-themed shortcut |
| Windows Command Shell | T1059.003 | CMD arguments in the shortcut |
| Command Obfuscation | T1027.010 | Fragmented variables |
| Ingress Tool Transfer | T1105 | Download specified in the command |
| Registry Run Keys / Startup Folder | T1547.001 | Run value added |
| Windows Service | T1543.003 | Service running; creation inferred |
| Remote Desktop Software | T1219.002 | RMM deployed; session unverified |

## Assessment

Confirmed: an invoice-themed archive and shortcut, an obfuscated command shell that
reassembles a cURL download at runtime, retrieval of the NetLock agent installer from
attacker-controlled hosting, a running remote management service, and a machine-wide
Run value pointing at the NetLock user process.

Unverified: successful enrollment, the management server and tenant, any interactive
remote session, service creation details, the installer's signature, and whether the
shortcut ever completed its download on a recipient's device rather than in the lab.

Once enrolled, a NetLock agent can provide remote desktop and shell access, file
transfer, software deployment, inventory, monitoring, screen capture and clipboard
interaction. **None of those were observed being used** — they describe what the
platform offers, not what happened here.

The unanswered question that matters most is which management server this agent would
have reported to. Answering it takes correlation of agent logs, DNS and network events
against the tenant and device enrollment history, plus session audit records for
operator activity.

## References

- NetLock RMM — vendor documentation (netlockrmm.com): product overview, agent
  deployment, agent debugging and uninstallation
- [Microsoft — Run and RunOnce registry keys](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)
- [MITRE ATT&CK — Command Obfuscation (T1027.010)](https://attack.mitre.org/techniques/T1027/010/)
- [MITRE ATT&CK — Registry Run Keys / Startup Folder (T1547.001)](https://attack.mitre.org/techniques/T1547/001/)
- [MITRE ATT&CK — Remote Desktop Software (T1219.002)](https://attack.mitre.org/techniques/T1219/002/)
