---
title: Breeze RMM Abuse
aliases: [Breeze, Breeze Agent, Breeze RMM]
category: Abused RMM Software
platform: Windows / Go
analysis_date: 2026-12-15
identification: confirmed
summary: >-
  Legitimate open-source RMM platform deployed through an MSI impersonating Zoom,
  with the enrollment token and attacker management server concealed in the filename
  behind padded whitespace. The management connection succeeded.

diagram: breeze-rmm-flow.svg
yara: [rmm_breeze_agent, rmm_breeze_onlinepdfdrive]

# The MSI below may be byte-identical to a legitimate Breeze release — enrollment
# lives in the filename, not in the file. See Interpretation Cautions before using
# this hash anywhere.
hashes:
  - role: Zoom-impersonating installer — may match an unmodified vendor release
    ext: .msi
    sha256: 06f155315a094d3d9b0a013d0016d5649ad0011ef073bb7f6b90f55f7993e68d
    md5: 729b55f96f1543b0df6370a7fed22c34
    size: 44937216
---

## Overview

Breeze RMM is a legitimate open-source remote monitoring and management platform
(AGPL-3.0, published by LanternOps) offering remote desktop, script execution,
endpoint administration and monitoring across Windows, macOS and Linux, self-hosted
or vendor-managed.

In the observed campaign, an MSI impersonating Zoom carried a Breeze enrollment
configuration pointing at an attacker-associated management server. On execution it
deployed the Breeze agent, watchdog and helper processes, and established a WebSocket
connection to that server. **The management connection succeeded.** Interactive
operator activity and follow-on commands were not observed.

> The installer filename is the payload. Everything else — the MSI, the agent, the
> helpers, the watchdog — is the vendor's own unmodified software.

## Filename-Based Enrollment

This is the mechanism that makes the campaign work, and it defeats hash-based
detection by design.

Breeze supports supplying a bootstrap token and management server **in the installer
filename**, so an administrator can download one release MSI and rename it per
deployment. The documented convention is:

```text
Breeze Agent (TOKEN@HOST).msi
```

The observed sample followed that convention while impersonating Zoom:

```text
Zoom                    (XXXXXXXXXX@breeze.onlinepdfdrive.online).msi
```

| Component | Role |
| --- | --- |
| `Zoom` | Application impersonation |
| Padded whitespace | Pushes the enrollment block out of view in file dialogs, download prompts and mail clients that truncate long names |
| 10-character token | Bootstrap enrollment token (withheld — see Interpretation Cautions) |
| `@` | Token / server delimiter |
| breeze[.]onlinepdfdrive[.]online | Attacker-associated management server |

The consequences are worth stating plainly:

- **Legitimate and malicious deployments can share an identical SHA-256.** The file is
  not modified; only its name is.
- **The management server may be absent from the installer's static strings**, so
  static analysis of the MSI can yield nothing.
- **A valid vendor digital signature survives renaming.**
- Antivirus reasonably classifies the binary as legitimate administrative software.
  The observed sample returned **1/73 on VirusTotal** (as *HackTool*) and produced no
  static YARA matches.
- Two unrelated actors can run identical binaries against separate infrastructure.

**Renaming samples to their hash during automated ingestion destroys the only
campaign evidence this family carries.** That is the single most important operational
note here — preserve the original filename, whitespace included.

## Observed Execution and Behavior

Observed command lines:

```text
"C:\Program Files\Breeze\breeze-agent.exe" run
"C:\Program Files\Breeze\breeze-user-helper.exe" user-helper --role system
"C:\Program Files\Breeze\breeze-user-helper.exe" user-helper --role user
```

| Process | Function |
| --- | --- |
| `breeze-agent.exe` | Primary management agent |
| `breeze-user-helper.exe` (×2) | Session operations — one SYSTEM, one interactive user |
| `breeze-watchdog.exe` | Agent health monitoring and recovery |

Two helper processes running under separate roles is normal Breeze architecture: a
Windows service in Session 0 cannot reach interactive desktop sessions directly, so a
user-context helper bridges that gap.

## Installation Artifacts

Directories:

```text
C:\Program Files\Breeze\
C:\Program Files\Breeze Helper\
C:\ProgramData\Breeze\{data,logs,run}\
```

Executables: `breeze-agent.exe`, `breeze-user-helper.exe`, `breeze-watchdog.exe`,
`breeze-backup.exe`, and `breeze-helper.exe` under `Breeze Helper\`.

Configuration of investigative value:

| File | Why it matters |
| --- | --- |
| `C:\ProgramData\Breeze\agent.yaml` | Holds `server_url:` — check for additional management infrastructure |
| `C:\ProgramData\Breeze\secrets.yaml` | Enrollment and credential material |
| `C:\ProgramData\Breeze\logs\agent.log` | Connection history, including the successful WebSocket connection |
| `C:\ProgramData\Breeze\data\audit.jsonl` | Agent-side audit trail |
| `C:\ProgramData\Breeze\run\agent.lock` | Instance lock |

These paths were recovered from strings. Individual file creation should be confirmed
against filesystem or endpoint telemetry.

## Persistence

Service identifiers `BreezeAgent` and `BreezeWatchdog`, with the corresponding
registry keys under `HKLM\SYSTEM\CurrentControlSet\Services\`.

**The watchdog is the remediation problem.** It exists to restart the agent after
unexpected interruption, so terminating `breeze-agent.exe` alone will not remove
access — the watchdog brings it back. Remediation has to address the service
registrations and the watchdog together.

The watchdog was observed running. Direct service registration and restart behaviour
were not independently verified.

## Privileged Access Management

Breeze's PAM functionality uses a dedicated elevation account. The agent checked for
it and the check failed:

```text
elevation account does not exist:
NetUserGetInfo ~breeze_elev failed:
The user name could not be found.
```

So the agent looked for `~breeze_elev` and did not find it. **No account creation or
privilege escalation was confirmed** — but the account name is worth hunting for
across the estate, since its presence would indicate a deployment that got further
than this one.

Associated paths: `C:\ProgramData\Breeze\data\pam\intercept-queue\queue.jsonl`,
`pam-lifetime-ledger.json`, `pam-support-name.json`.

## Remote Desktop

Breeze supports WebRTC-based remote desktop. The agent attempted to initialise it and
hit a permissions problem:

```text
OpenH264 DLL not found next to the executable
agent data directory is not verified as SYSTEM/Administrators-only
remote desktop will use placeholder encoder
```

Associated strings include `desktop_ice_trickle` and
`openh264-2.4.1-win64.dll`, expected at
`C:\ProgramData\Breeze\data\openh264-2.4.1-win64.dll`.

Initialisation is established; **successful interactive remote access is not**.

## Command and Control

| Indicator | Role |
| --- | --- |
| breeze[.]onlinepdfdrive[.]online | Management server (suspected self-hosted panel) |
| onlinepdfdrive[.]online | Root domain |
| Port 443 | HTTPS / WSS |

Recovered URLs and configuration:

```text
https://breeze.onlinepdfdrive.online
https://breeze.onlinepdfdrive.online/api/v1/workspace/agent/crawl-config
wss://breeze.onlinepdfdrive.online/api/v1/agent-ws/<AGENT_ID>/ws

server_url: https://breeze.onlinepdfdrive.online
```

The connection log confirms the agent reached the configured infrastructure:

```text
level=INFO msg=connected component=websocket
server=https://breeze.onlinepdfdrive.online
```

A PDF-themed root domain carrying a Zoom-themed installer suggests an operator
building infrastructure around common business-productivity pretexts rather than
around one lure.

One further string, `wss://*.2breeze.app`, was recovered from a Content Security
Policy reference. **Treat it as a vendor product artefact** until evidence
establishes otherwise — it is not campaign infrastructure on the evidence here.

## Identification Strings

Product identification — these indicate Breeze, not abuse:

```text
Breeze RMM User Helper      Breeze-LUA-Discovery
Breeze RMM Watchdog         breeze-agent-ipc
Copyright (c) Breeze RMM    \\.\pipe\breeze-agent-ipc
BreezeAgent / BreezeWatchdog
```

Configuration: `BREEZE_SERVER_URL`, `BREEZE_BACKUP_SERVER_URL`, `BREEZE_AUTO_UPDATE`,
`BREEZE_ALLOW_DEV_UPDATE`, `BREEZE_OWNERSHIP_EPOCH`, `BREEZE_PAM_ENABLED`,
`BREEZE_TUNNEL_DIAG`, `BREEZE_CHANGE_TRACKER_IGNORE`.

Network: `/api/v1/agent-ws/`, `/api/v1/workspace/agent/crawl-config`,
`desktop_ice_trickle`, `server_url:`, `component=websocket`.

Subcommands: `breeze-agent bootstrap | enroll | containment | service | user-helper |
support`.

## Detection Opportunities

**Prioritise filename detection over file-based signatures for this campaign.** The
file is clean by design; the name is not.

Breeze enrollment pattern:

```text
(?i)\([a-z0-9]{10}@breeze\.[a-z0-9.-]+\)\.msi$
```

Suspicious padding plus an enrollment block — the stronger heuristic, since it keys on
concealment rather than on one vendor:

```text
(?i)\s{10,}\([a-z0-9_-]+@[a-z0-9.-]+\)\.msi$
```

Zoom impersonation specifically:

```text
(?i)^zoom\s{10,}\([a-z0-9_-]+@[a-z0-9.-]+\)\.msi$
```

A general heuristic worth building: **excessive filename whitespace followed by RMM
enrollment parameters**, scored independently of the file's own reputation. This
addresses the gap where a legitimate signed installer receives a low threat score
while carrying hostile enrollment configuration.

Two YARA rules accompany this entry — one for product identification, one for the
observed campaign. See the Related Rules below, and read the product rule's caveats
before deploying it.

## Interpretation Cautions

**The MSI hash is not a malicious indicator in isolation.** It may be byte-identical
to a legitimate Breeze release. It is recorded here to identify this sample during
triage, not to be fed to a blocklist — doing so would flag every legitimate Breeze
deployment that uses the same release.

**The enrollment token is withheld, because it is a credential rather than an
identifier.** A bootstrap token is the value that authorizes an agent to enroll into
a workspace — publishing it distributes a capability, not a pivot, and that holds
regardless of who controls the receiving workspace. This library's rule is to publish
tenant, team and workspace *identifiers*, which name an account and are what
defenders pivot on, and to withhold anything that authorizes enrollment or
authentication. The detection patterns above key on the token's *shape*, which is
what the hunt actually needs; the management server hostname is the discriminating
indicator here, and it is published in full.

**Product strings prove Breeze, not abuse.** `breeze-agent.exe`, `BreezeWatchdog`,
`\\.\pipe\breeze-agent-ipc` and the rest identify the product with high confidence and
say nothing about intent. The question in an abused-RMM case is never "is this binary
malicious" — it is "did this enrollment belong here," answered against the
organisation's own deployment records and tenant inventory.

Relative value of the indicators:

| Indicator | Identifies Breeze | Indicates abuse |
| --- | --- | --- |
| breeze[.]onlinepdfdrive[.]online | High | High |
| onlinepdfdrive[.]online | Medium | Medium |
| Observed enrollment token | High | High, within this campaign |
| Observed MSI SHA-256 | High | Low in isolation |
| `breeze-agent.exe`, `BreezeWatchdog`, `breeze-agent-ipc` | High | Low |
| Zoom filename with concealed enrollment block | High | High |

## Triage Checklist

1. Confirm whether Breeze RMM is authorised in the environment at all.
2. Preserve the original installer filename, **including whitespace**.
3. Extract the enrollment host and compare it against approved deployment records.
4. Validate the installer signature and official release checksum.
5. Review `agent.yaml` for additional management infrastructure, and preserve
   `agent.log` and `audit.jsonl`.
6. Review service creation events (Event ID 7045, 4697 where available).
7. Identify other endpoints reaching the same management domain.
8. Review child processes of `breeze-agent.exe` and its helpers, and any subsequent
   PowerShell, cmd or script execution.
9. Check for `~breeze_elev` account creation.
10. Determine the originating email, attachment or download source.
11. Coordinate removal of the services *and* the watchdog together.

## MITRE ATT&CK

| Technique | ID | Evidence |
| --- | --- | --- |
| Remote Access Tools | T1219 | Abuse of legitimate RMM software |
| Remote Desktop Software | T1219.002 | Breeze remote access functionality |
| Masquerading | T1036 | Zoom-themed installer |
| Match Legitimate Resource Name or Location | T1036.005 | Impersonation of legitimate software |
| Windows Service | T1543.003 | Service identifiers and running watchdog |
| Web Protocols | T1071.001 | HTTPS and WebSocket communication |
| User Execution: Malicious File | T1204.002 | Suspected execution of the disguised MSI |

Post-compromise techniques the platform would enable — command execution, discovery,
ingress tool transfer, screen capture, account creation — are **capability, not
observed activity**, and require further evidence before being attributed to this
campaign.

## Assessment

Confirmed: an MSI impersonating Zoom carrying Breeze enrollment configuration in its
filename behind padded whitespace; installation of the agent, watchdog and both helper
processes; and a successful WebSocket management connection to an
attacker-associated server.

Unverified: interactive operator activity, any commands issued, successful remote
desktop access, elevation-account creation, service registration behaviour, the
installer's signature against the official release checksum, and the original delivery
vector.

The filename-based enrollment is what makes this family worth tracking. It inverts the
usual assumption that a clean file is a safe file — here the binary is genuinely clean,
the signature is genuinely valid, and the entire hostile configuration travels in a
field most pipelines normalise away.

## References

- [LanternOps/breeze — source repository](https://github.com/lanternops/breeze)
- Breeze RMM documentation (docs.breezermm.com) — enrollment keys, silent install,
  installer verification, remote access architecture
- [MITRE ATT&CK T1219.002 — Remote Desktop Software](https://attack.mitre.org/techniques/T1219/002/)
