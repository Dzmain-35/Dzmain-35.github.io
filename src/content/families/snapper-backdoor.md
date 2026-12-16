---
title: Snapper Backdoor
aliases: [Snapper]
category: Backdoor
platform: Windows / Electron
analysis_date: 2026-12-16
identification: suspected
summary: >-
  Backdoor carried inside a relocated GitHub Desktop package, persisting under the
  current user and polling a compromised government host for tasks. Two execution
  paths recovered from code — one of them fileless. No successful check-in observed.

diagram: snapper-backdoor-flow.svg

# The installer is the lure-themed dropper; the PowerShell script is the installed
# component. Hashes came from the original case submission and were not
# independently recomputed.
hashes:
  - role: Installer (Brazilian signed-document lure)
    ext: .exe
    sha256: 797a248cc79173b9e90d05032875f8b2402f12448e7ef3f70e5d6c7a650b37d8
    md5: f2b68541e4568feb398ff57ebe2b7e05
    size: 126384248
  - role: Dropped PowerShell installer script
    ext: .ps1
    sha256: 11ecb69092294dfa969b489bc5042058e17fc2dcaafa553f218078591e921510
    md5: 6d426c0db00296d57136928699287d0d
    size: 630
# A second PowerShell filename appeared in memory with no independently supplied hash.
---

## Overview

Snapper is a backdoor that ships inside a **relocated GitHub Desktop package**. An
Inno Setup installer under a Brazilian signed-document lure runs a short PowerShell
script, which copies the local GitHub Desktop install into a `Snapper` directory under
the user's roaming profile, writes a Run value, and starts the relocated executable.
The backdoor logic lives in the Electron application's `main.js`.

Persistence is confirmed, and code for two task-execution paths was recovered. **No
successful check-in and no delivered payload were observed.**

> **The name is provisional.** `Snapper` is taken from the sample itself — it appears
> in the script names, the destination directory and the Run value name — so it is a
> reliable label for this build, but not a published family designation. The
> `suspected` marking covers that and the relationship to prior reporting, not the
> backdoor functionality, which is high-confidence.

> The lure filename is operator-chosen and referenced by theme; the hashes identify
> the exact files. Fixed artefacts — the `Snapper` directory and Run value, the log
> filenames, the request path — are named, because those are the durable pivots.

## Why the Carrier Matters

The executable that runs is GitHub Desktop's own, in its own package layout, with
Chromium libraries beside it. The malicious code is JavaScript inside the application
bundle rather than a separate binary.

That has consequences worth stating:

- There is **no distinct malware executable** on disk to submit or hash. The
  interesting artefact is `resources\app\main.js`.
- The package manifest self-reports GitHub Desktop **3.5.7-beta2**. That version is
  self-reported, and **package identity does not establish that the executable is
  authentic** — a repackaged or modified binary would present the same way.
- Any detection keyed on process name sees `GitHubDesktop.exe`, which is exactly the
  point. The anomaly is the *path*, not the name.

The `main.js` excerpt uses a rotating string table with numeric array lookups to
obscure its logic. Process memory exposes the decoded names.

## Installation

The installer manifest identifies **JR.Inno.Setup**, x86, `asInvoker` — so it runs
without requesting elevation, consistent with the user-scoped persistence that
follows.

The dropped PowerShell script is six lines and does the following:

1. Stops any running GitHub Desktop processes
2. Waits two seconds
3. Creates the `Snapper` directory if absent
4. Recursively copies the entire local GitHub Desktop package into it
5. Writes the current user's Run value
6. Starts the relocated executable

The script is invoked with a hidden window, no profile, non-interactive, and
execution policy bypassed — recorded independently in the PowerShell host record
rather than only inferred from the command line.

Script filenames follow `Snapper_<unix-milliseconds>.ps1`. Two were seen, roughly 48
minutes apart. **Treat that interval as unexplained, not as a recurrence schedule** —
the timestamps are an interpretation of the filename suffix and do not establish
process start times.

SSL.com certificate strings and a possible timestamp appear in the installer. They
**do not establish the publisher, signature validity or signing time.**

## Persistence

| Artifact | Value |
| --- | --- |
| Key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| Value name | `Snapper` |
| Value data | `%APPDATA%\Snapper\GitHubDesktop.exe` |

This is **`HKCU`** — current user only, no elevation required, and it will not run for
other accounts on the machine. The registry write is confirmed; a subsequent logon was
not captured, so execution *from this value* was not directly observed.

## Command and Control

| Field | Finding |
| --- | --- |
| Destination | `hxxps://app.cidelparna.pr.gov[.]br/kqq/` |
| Request | HTTPS POST with a JSON body. **The client disables server certificate validation.** |
| Timing | 180-second wait after each attempt; request duration adds to the interval |
| Identity | An eight-character Base36 ID, read from or written to `%APPDATA%\daemon.log` |
| Check-in body | The ID plus `COMPUTERNAME` and `USERNAME` |
| Optional tags | Up to two alphanumeric values of ≤16 characters each, read from a `readme.txt` beside the executable |

### The host is a government domain

`pr.gov.br` is Brazilian state government space. **This is almost certainly a
compromised or otherwise abused legitimate host, not attacker-registered
infrastructure**, and it must be handled accordingly:

- **Do not block the parent domain.** Blocking `pr.gov.br` or `gov.br` would break
  legitimate government services for every user who needs them.
- The specific host and the `/kqq/` path are the indicator. Expect both to be
  replaceable.
- Nothing recovered establishes **who controlled the server**, and the presence of a
  government hostname says nothing about government involvement — it points at a
  second victim.

Client-side certificate validation being disabled is consistent with this picture: an
operator borrowing someone else's host does not control its certificate.

A `POST /kqq/` string alone cannot establish a successful exchange. No response body,
captured task or second-stage hash was available.

## Task Handling

The response is read as text and parsed as JSON. Two execution paths were recovered:

| Response field | Behaviour | Forensic trace |
| --- | --- | --- |
| `task.e` | The Electron process **evaluates supplied JavaScript** | Errors append to `error.log`. A successful evaluation may leave nothing. |
| `task.files` | Base64-decoded files written to `%TEMP%\<timestamp>\`, then the **last `.exe` listed** is launched | Dropped files and a matching child process |
| Invalid JSON | Response saved as `result.html` | File in the working directory |

**Only one of these two paths leaves files behind.** The `task.e` path executes
JavaScript inside an already-running, legitimately-named process — no dropped binary,
no new image to scan, and on success potentially no artefact at all. The absence of a
staged payload under `%TEMP%` therefore does not mean no task ran.

`error.log` is the asymmetry worth exploiting: it is written when evaluation *fails*.
Its presence is evidence that the eval path was exercised, even where nothing else
survived. Both log paths are relative to the working directory.

### An unresolved check

Process memory shows a checksum comparison repeated **every three seconds**, separate
from the 180-second network loop. The failure handler was not recovered. It may be an
integrity or anti-tamper check on the application files; this is unestablished and
worth resolving, since a short-interval self-check would affect how remediation
behaves.

## Host Evidence by Location

| Location | Interpretation |
| --- | --- |
| `%LOCALAPPDATA%\GitHubDesktop` | Source of the recursive copy |
| `%APPDATA%\Snapper\GitHubDesktop.exe` | Running image and logon target — correlate with the Run value |
| `resources\app\main.js` | Application entry point; obfuscated backdoor logic |
| `%APPDATA%\daemon.log` | Installation identifier — an eight-character alphanumeric value, **different on every host** |
| `%TEMP%\<timestamp>\` | Potential payload staging; requires a matching task to exist |
| `error.log`, `result.html` | Task-handling residue, relative to the working directory |

The identifier in `daemon.log` identifies one installation. It is a correlation value
within an investigation, **not a cross-environment indicator** — the literal value
from this case is deliberately not published for that reason.

## Detection and Hunting

Hunt for the **combination**, not any single element:

1. `GitHubDesktop.exe` running from a `Snapper` directory under a user's roaming
   profile. The binary is unremarkable; the path is not.
2. A `Snapper` Run value under `HKCU`, correlated with PowerShell referencing
   `Snapper_*.ps1`.
3. DNS and proxy records for the specific C2 host, with repeated attempts roughly
   three minutes apart where decrypted requests are available. **Scope to the host,
   never the parent government domain.**
4. Executables launched from numeric directories under `%TEMP%`. Preserve the files
   and correlate hashes with network responses before naming a second stage.

## Relationship to Published Reporting

ADAMnetworks documented a backdoor sharing the **same GitHub Desktop version,
identifier format, optional tag handling, polling delay and two task types**. Five
points of overlap is strong evidence of a related implementation.

Two points differ: that reporting describes **ClickFix delivery** and an **`/iny/`
endpoint**, where this case shows Inno Setup delivery and `/kqq/`.

The consistent picture is a shared implementation deployed across different campaigns
— the same tooling, different delivery and infrastructure. **Attribution to CaptchaEth
and delivery of HijackLoader remain unconfirmed here**, and nothing in this case
independently supports either.

## MITRE ATT&CK

| Technique | ID | Evidence |
| --- | --- | --- |
| Command and Scripting Interpreter | T1059.001 / .003 / .007 | PowerShell host record, decoded `cmd.exe` launch, Electron JavaScript |
| Hidden Window | T1564.003 | Hidden PowerShell window — observed |
| Registry Run Keys / Startup Folder | T1547.001, T1112 | Run value added under HKCU — observed |
| Obfuscated Files or Information | T1027 | Rotating string table and encoded strings — observed |
| System / Owner Discovery | T1082, T1033 | Host and user names in the check-in body — in code |
| Web Protocols | T1071.001 | HTTPS polling to the configured endpoint — in code |
| Ingress Tool Transfer / Deobfuscate | T1105, T1140 | Receive and decode secondary files — in code |

## Assessment

Confirmed: installation from an Inno Setup package under a document lure, a hidden
PowerShell script relocating the GitHub Desktop package, a `Snapper` Run value under
`HKCU`, and the relocated Electron application running.

In code but not observed executing: the check-in request, both task-execution paths,
host and user discovery, and secondary file delivery.

Unverified: any successful check-in or server response, any delivered task or second
stage, who controlled the C2 host, the authenticity of the packaged executable, the
delivery channel that put the installer on the host, the purpose of the three-second
checksum loop, and whether this is the same operator as in prior public reporting.

The carrier is the part worth carrying forward. A backdoor that lives as JavaScript
inside a legitimate application bundle, runs under that application's own process
name, and can execute its tasks without ever writing a file is a poor fit for
detection built around malicious binaries. The durable signal here is structural —
a well-known application running from the wrong directory, with a Run value that
should not exist.

## References

- ADAMnetworks — *CaptchaEth and the GitHub Desktop backdoor*, 28 November 2026
- [MITRE ATT&CK — Hidden Window (T1564.003)](https://attack.mitre.org/techniques/T1564/003/)
- [MITRE ATT&CK — Registry Run Keys / Startup Folder (T1547.001)](https://attack.mitre.org/techniques/T1547/001/)
- [MITRE ATT&CK — Obfuscated Files or Information (T1027)](https://attack.mitre.org/techniques/T1027/)
