---
title: Phimozo RAT
aliases: [Phimozo]
category: Remote Access Trojan (RAT)
platform: Windows
analysis_date: 2026-12-01
identification: suspected
summary: >-
  Modular Windows remote access trojan with a web control panel, loading ten
  in-memory modules for desktop capture, filesystem browsing and shell access.
  Resolves its C2 over DNS-over-HTTPS to bypass local DNS inspection.

# No sample hashes were supplied with this analysis. The entry currently has no
# durable identifier — add them when available.
hashes: []
#  - role: Tax-themed installer (entry point)
#    ext: .exe
#    sha256: "<64 hex chars>"
---

## Overview

Phimozo RAT is a modular Windows remote access trojan that lets an operator monitor
a desktop, browse files, and issue commands through a web-based control panel. The
client requests modules in chunks and maps them into memory rather than writing them
to disk. During analysis it captured the desktop across two sessions and then
enumerated files and directories. Further module paths indicate support for file
transfer, keystroke and clipboard monitoring, process injection, and network
tunnelling.

> **The family name is provisional.** It is taken from the C2 domain, which also
> hosts the control panel, and is not a published family designation. This build may
> correspond to an already-named family under another label — the behaviour and
> artefacts below are what was observed, independent of what the family ends up
> being called. The `suspected` marking refers to that naming question, not to the
> analysis.

> Dropped filenames, the staging directory under `C:\Drivers\`, the scheduled-task
> name and the companion artefact name were all operator-chosen or per-build random
> in this sample, so they are referenced by extension and role rather than by name.
> Fixed paths and embedded strings, which are the durable indicators, are named.

## Delivery and Persistence

The observed sample used a tax-themed filename. Execution produced the following
chain:

| Stage | Observed activity |
| --- | --- |
| Initial execution | `explorer.exe` launched a tax-themed `.exe`. |
| Installer stage | The `.exe` spawned a `.tmp` sharing its own basename, alongside an `is-*.tmp` working file — the signature pattern of an Inno Setup installer. |
| Payload drop | The final payload `.exe` was written to a randomly named directory under `C:\Drivers\`. |
| Attempted persistence | `schtasks.exe` registered the payload under a 24-character random task name, with an `ONSTART` trigger and the `HIGHEST` run level. **Successful registration is unverified.** |

The fixed `C:\Drivers\` parent is the durable part of that path; the subdirectory
name is not.

## Runtime Behaviour

| Function | Evidence |
| --- | --- |
| In-memory module loading | Client diagnostics recorded ten distinct module IDs, `0x01` through `0x0A`, mapped through `MemoryLoadLibrary`. The loader invoked `Module_Init`. |
| System discovery | The `sysinfo` module logged collection of host information. The control panel displayed the analysis hostname and account. |
| Desktop capture | The `screen` module (`0x05`) captured one monitor across two sessions of roughly 18 and 24 seconds. The client unloaded the module after the first session and reloaded it for the second. |
| Filesystem enumeration | The `filemgr` module enumerated one drive, identified the user's home directory, and returned 28 entries for a subsequent directory request. The requested path was absent from the log. |
| Other capabilities | Module paths and handler strings indicate shell commands, file upload and download, keyboard and clipboard capture, service and process management, and process injection and hollowing. The pivot worker started and entered an idle state. |

Module paths and handler strings establish what the client is **built** to do.
Only system discovery, desktop capture and filesystem enumeration were observed
executing.

### Host process

Memory from `C:\Windows\System32\waitfor.exe` contained the agent's DNS response,
module paths, and a timestamped system-information message matching the client log
to the millisecond. That correspondence strongly supports `waitfor.exe` hosting the
client in that capture. **The method used to load the client into the process is
undetermined**, and the memory export and installer capture carry different dates,
so their exact relationship within the execution timeline remains unresolved.

`waitfor.exe` is a legitimate Windows binary — it is named here because it is the
observed host process, not because the name is attacker-controlled.

## Command and Control

| Indicator | Observed role |
| --- | --- |
| phimozo[.]com | Agent lookup domain and confirmed web panel |
| 206[.]187[.]200[.]118:8801/TCP | Suspected agent C2 endpoint. The DNS response recovered from `waitfor.exe` resolved the panel domain to this address, and host telemetry showed an established connection on port 8801. **The socket-owning PID is unverified.** |

### DNS-over-HTTPS resolution

The agent did not use the host's configured resolver. It resolved its C2 domain over
**DNS-over-HTTPS**, against two public providers:

```text
https://1.1.1.1/dns-query?name=phimozo.com&type=A
https://223.5.5.5/resolve?name=phimozo.com&type=A
https://223.5.5.5:443/resolve?name=phimozo.com&type=A
```

The recovered response:

```json
{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,
 "Question":[{"name":"phimozo.com","type":1}],
 "Answer":[{"name":"phimozo.com","type":1,"TTL":600,"data":"206.187.200.118"}]}
```

This is the most operationally significant behaviour in the sample. Resolving over
DoH means **the C2 lookup never appears in local DNS logs**, so any detection or
blocking that depends on passive DNS monitoring or an internal resolver's query log
will not see this host reaching out. Environments that rely on DNS visibility as a
primary control should expect a gap here.

The two providers are Cloudflare and AliDNS. Both are legitimate public resolvers
and must not be alerted on directly — an alert on either will generate false
positives at volume. The useful signal is an unexpected process making DoH requests
at all, rather than the destination.

### Control panel

The panel exposes per-module routes under a session identifier, in the form
`https://phimozo[.]com/#/win/<module>/<session>`. Routes observed include `screen`,
`shell`, `files` and `netconn`, which corroborates the module set recovered from the
client. The `/#/sessions` event log recorded the analysis host coming online twice
under the same session identifier.

## Detection and Clustering

The strongest host-side fingerprint for this build is the combination of:

- the embedded source tree path `D:\fa\client\src\modules\`
- module interface names such as `Module_GetCapability` and `Module_SetSystemToken`
- the `client_waitfor.log` string in `waitfor.exe` memory

These are build artefacts rather than campaign artefacts, so they give a way to
cluster future samples even if the panel domain and dropped filenames change —
which, given the domain is also the naming basis, they should be expected to.

Behavioural hunting opportunities:

- an unexpected process issuing DNS-over-HTTPS requests, particularly from a
  non-browser binary
- a payload executing from a randomly named subdirectory of `C:\Drivers\`
- `schtasks.exe` registering a long random task name with `ONSTART` and `HIGHEST`
- `waitfor.exe` holding an established outbound TCP connection

## Additional Artefacts

`C:\Drivers\drivers.dat` contained repeated `JELG` record markers. The fixed path and
the marker string are both durable, unlike the surrounding random directory names.

A companion file was found alongside the payload executable. Its displayed size
matched the bytes written to the Inno Setup `is-*.tmp` working file. **Its contents
and role remain unconfirmed.**

## Assessment

This sample demonstrates installer-based delivery under a tax-themed lure, payload
staging beneath a fixed `C:\Drivers\` parent, attempted scheduled-task persistence at
the highest run level, in-memory loading of ten modules, host discovery, desktop
capture, filesystem enumeration, and C2 resolved over DNS-over-HTTPS to a confirmed
web control panel.

Unverified: whether the scheduled task registered successfully, which process owns
the C2 socket, how the client was loaded into `waitfor.exe`, and whether any of the
remaining modules — keylogging, clipboard capture, injection, tunnelling — executed
rather than merely being present.
